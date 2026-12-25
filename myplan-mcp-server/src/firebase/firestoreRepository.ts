import { randomUUID } from 'node:crypto';
import { FieldValue, type Firestore } from 'firebase-admin/firestore';
import { DEFAULT_USER_TIMEZONE } from '../preferences/timezoneStore.js';
import {
  DELETE_FIELD_SENTINEL,
  SERVER_TIMESTAMP_SENTINEL,
  buildScheduleBlockCreatePayload,
  buildScheduleBlockUpdatePayload,
  buildUpcomingActivityCreatePayload,
  buildUpcomingActivityUpdatePayload,
  decodeGoalItem,
  decodeScheduleBlock,
  decodeUserProfile,
  extractBaseBlockId,
  sanitizeFirestoreDocId,
  splitBlockRangeAcrossNoon,
  type FirestoreDocPayload,
} from './myplanCodec.js';
import {
  EntityNotFoundError,
  OwnershipViolationError,
  type ActivityFilter,
  type ActivityRecord,
  type CreateActivityInput,
  type CreateDailyPlanInput,
  type DailyPlanRecord,
  type DeleteActivityInput,
  type DeleteActivityResult,
  type GoalRecord,
  type MyPlanRepository,
  type UpdateActivityInput,
  type UserProfileRecord,
} from './repository.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  assertSchemaConfigured,
  type MyPlanSchemaMapping,
} from './schema.mapping.js';

const VALID_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

export interface FieldValueProvider {
  serverTimestamp(): unknown;
  delete(): unknown;
}

export interface FirestoreDocSnapshotLike {
  readonly id: string;
  readonly exists: boolean;
  data(): Record<string, unknown> | undefined;
}

export interface FirestoreQuerySnapshotLike {
  readonly docs: readonly FirestoreDocSnapshotLike[];
}

export interface FirestoreDocRefLike {
  readonly id: string;
  get(): Promise<FirestoreDocSnapshotLike>;
  set(data: Record<string, unknown>): Promise<unknown>;
  update(data: Record<string, unknown>): Promise<unknown>;
  delete(): Promise<unknown>;
}

export interface FirestoreCollectionRefLike {
  doc(id: string): FirestoreDocRefLike;
  get(): Promise<FirestoreQuerySnapshotLike>;
}

export interface FirestoreWriteBatchLike {
  set(ref: FirestoreDocRefLike, data: Record<string, unknown>): unknown;
  update(ref: FirestoreDocRefLike, data: Record<string, unknown>): unknown;
  delete(ref: FirestoreDocRefLike): unknown;
  commit(): Promise<unknown>;
}

export interface FirestoreRootDocRefLike {
  readonly id: string;
  get(): Promise<FirestoreDocSnapshotLike>;
  collection(name: string): FirestoreCollectionRefLike;
}

export interface FirestoreRootCollectionRefLike {
  doc(id: string): FirestoreRootDocRefLike;
}

/**
 * Minimal structural subset of firebase-admin Firestore matching the exact
 * operations issued against the existing MyPlan Android database.
 */
export interface FirestoreClientLike {
  collection(name: string): FirestoreRootCollectionRefLike;
  batch(): FirestoreWriteBatchLike;
}

export interface FirestoreRepositoryOptions {
  fieldValues?: FieldValueProvider;
  /** Verified email resolver backed strictly by Firebase/Google OAuth identity. */
  resolveAuthEmail?: (uid: string) => Promise<string | null>;
  /** Explicit per-user IANA timezone resolver (initial default: Asia/Tehran). */
  resolveUserTimezone?: (uid: string) => Promise<string> | string;
  /**
   * Authoritative runtime MYPLAN_SCHEMA_VERIFIED gate.
   * When false, all repository operations fail closed with SchemaNotConfiguredError
   * even if the static schema mapping specification has configured=true.
   */
  schemaVerified?: boolean;
}

const DEFAULT_FIELD_VALUES: FieldValueProvider = {
  serverTimestamp: () => FieldValue.serverTimestamp(),
  delete: () => FieldValue.delete(),
};

function isValidFirestoreId(id: string): boolean {
  return VALID_ID_REGEX.test(id);
}

function generateScheduleBlockBaseId(dateKey: string): string {
  const shortRand = randomUUID().replace(/-/g, '').slice(0, 12);
  return sanitizeFirestoreDocId(`${dateKey}_mcp-${Date.now()}-${shortRand}`);
}

/**
 * Production Firestore repository backed by the existing MyPlan Android database.
 *
 * Verified against:
 *   - firestore.rules
 *   - FirestoreWellnessDataSource.kt
 *   - SyncOutboxCoordinator.kt
 *   - WellnessCloudSyncManager.kt
 *   - WellnessRepository.kt
 *   - strings.xml (NOTE: does NOT contain R.string.firestore_database_id!)
 *
 * Safety guarantees:
 *   - All methods call assertSchemaConfigured() first, so MYPLAN_SCHEMA_VERIFIED=false
 *     (schema.configured === false) always fails closed until `firestore_database_id` is verified.
 *   - Every query and write is strictly scoped under `users/{authenticatedUid}/...`
 *     and rejects any document whose `userId` field disagrees with the authenticated UID.
 *   - Optional fields are omitted on create and removed with FieldValue.delete() on update
 *     (firestore.rules rejects explicit null values).
 *   - Immutable fields (`userId`, `createdAt`) are never included in update payloads.
 *   - Batch mutations are chunked at `schema.batchChunkSize` (350 docs), matching Android.
 *   - `deleteActivity` cascades hard deletes across split `-am`/`-pm` scheduleBlocks,
 *     linked `upcomingActivities`, and linked `scheduledActivities` (preserving `goalActivities`).
 */
export class FirestoreMyPlanRepository implements MyPlanRepository {
  private readonly db: FirestoreClientLike | null;
  private readonly fieldValues: FieldValueProvider;
  private readonly resolveAuthEmail?: (uid: string) => Promise<string | null>;
  private readonly resolveUserTimezone?: (uid: string) => Promise<string> | string;
  private readonly schemaVerified: boolean;

  constructor(
    db: Firestore | FirestoreClientLike | null,
    private readonly schema: MyPlanSchemaMapping = MYPLAN_SCHEMA_MAPPING,
    options: FirestoreRepositoryOptions = {},
  ) {
    this.db = db as FirestoreClientLike | null;
    this.fieldValues = options.fieldValues ?? DEFAULT_FIELD_VALUES;
    this.resolveAuthEmail = options.resolveAuthEmail;
    this.resolveUserTimezone = options.resolveUserTimezone;
    this.schemaVerified = options.schemaVerified ?? this.schema.configured;
  }

  private requireReady(operation: string, uid: string): FirestoreClientLike {
    if (!uid || uid.trim().length === 0) {
      throw new Error(`Authenticated Firebase UID is required for "${operation}".`);
    }
    if (!isValidFirestoreId(uid)) {
      throw new OwnershipViolationError(
        `Invalid Firebase UID format for Firestore path in "${operation}".`,
      );
    }
    assertSchemaConfigured(operation, this.schema, this.schemaVerified);
    if (!this.db) {
      throw new Error(`Firestore client is not initialized for "${operation}".`);
    }
    return this.db;
  }

  private userDoc(db: FirestoreClientLike, uid: string): FirestoreRootDocRefLike {
    return db.collection('users').doc(uid);
  }

  private subCollection(
    db: FirestoreClientLike,
    uid: string,
    collectionName: string,
  ): FirestoreCollectionRefLike {
    return this.userDoc(db, uid).collection(collectionName);
  }

  private assertOwnerField(uid: string, collectionName: string, docId: string, data: Record<string, unknown>): void {
    const ownerField = this.schema.syncMetadataFields.ownerUid;
    if (typeof data[ownerField] !== 'string' || data[ownerField] !== uid) {
      throw new OwnershipViolationError(
        `Access denied: document "${collectionName}/${docId}" does not belong to the authenticated user.`,
      );
    }
  }

  private translatePayload(payload: FirestoreDocPayload, mode: 'create' | 'update'): Record<string, unknown> {
    const translated: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(payload)) {
      if (value === SERVER_TIMESTAMP_SENTINEL) {
        translated[key] = this.fieldValues.serverTimestamp();
      } else if (value === DELETE_FIELD_SENTINEL) {
        if (mode === 'update') {
          translated[key] = this.fieldValues.delete();
        }
      } else if (value === null) {
        if (mode === 'update') {
          translated[key] = this.fieldValues.delete();
        }
      } else {
        translated[key] = value;
      }
    }
    return translated;
  }

  private resolveLocalMaterializedPayload(payload: FirestoreDocPayload, nowIso: string): Record<string, unknown> {
    const materialized: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(payload)) {
      if (value === SERVER_TIMESTAMP_SENTINEL) {
        materialized[key] = nowIso;
      } else if (value === DELETE_FIELD_SENTINEL || value === null) {
        continue;
      } else {
        materialized[key] = value;
      }
    }
    return materialized;
  }

  private async commitBatchOps(
    db: FirestoreClientLike,
    ops: Array<
      | { kind: 'delete'; ref: FirestoreDocRefLike }
      | { kind: 'set'; ref: FirestoreDocRefLike; data: Record<string, unknown> }
      | { kind: 'update'; ref: FirestoreDocRefLike; data: Record<string, unknown> }
    >,
  ): Promise<void> {
    const chunkSize = this.schema.batchChunkSize;
    for (let i = 0; i < ops.length; i += chunkSize) {
      const chunk = ops.slice(i, i + chunkSize);
      const batch = db.batch();
      for (const op of chunk) {
        if (op.kind === 'delete') {
          batch.delete(op.ref);
        } else if (op.kind === 'set') {
          batch.set(op.ref, op.data);
        } else {
          batch.update(op.ref, op.data);
        }
      }
      await batch.commit();
    }
  }

  private synthesizeDailyPlan(uid: string, date: string, activities: ActivityRecord[]): DailyPlanRecord | null {
    if (activities.length === 0) {
      return null;
    }
    const sorted = [...activities].sort((a, b) => a.startMinutes - b.startMinutes || a.id.localeCompare(b.id));
    let createdAt = sorted[0]!.createdAt;
    let updatedAt = sorted[0]!.updatedAt;
    for (const act of sorted) {
      if (act.createdAt < createdAt) createdAt = act.createdAt;
      if (act.updatedAt > updatedAt) updatedAt = act.updatedAt;
    }
    return {
      id: `plan_${sanitizeFirestoreDocId(date)}`,
      uid,
      date,
      summary: null, // MyPlan Firestore has no separate dailyPlans collection
      activityIds: sorted.map((a) => a.id),
      createdAt,
      updatedAt,
      syncVersion: 1,
    };
  }

  async getUserProfile(uid: string): Promise<UserProfileRecord | null> {
    const db = this.requireReady('getUserProfile', uid);
    const settingsDocId = this.schema.collections.settings.singletonDocId ?? 'main';

    const [profileSnap, settingsSnap] = await Promise.all([
      this.userDoc(db, uid).get(),
      this.subCollection(db, uid, 'settings').doc(settingsDocId).get(),
    ]);

    const profileData = profileSnap.exists ? (profileSnap.data() ?? null) : null;
    const settingsData = settingsSnap.exists ? (settingsSnap.data() ?? null) : null;

    if (profileData) {
      this.assertOwnerField(uid, 'users', uid, profileData);
    }
    if (settingsData) {
      this.assertOwnerField(uid, 'settings', settingsDocId, settingsData);
    }

    const authEmail = this.resolveAuthEmail ? await this.resolveAuthEmail(uid) : null;
    const explicitTimezone = this.resolveUserTimezone
      ? await this.resolveUserTimezone(uid)
      : DEFAULT_USER_TIMEZONE;
    return decodeUserProfile(uid, profileData, settingsData, authEmail, explicitTimezone);
  }

  async getGoals(uid: string, options?: { status?: string; limit?: number }): Promise<GoalRecord[]> {
    const db = this.requireReady('getGoals', uid);
    const snap = await this.subCollection(db, uid, 'goals').get();

    const withSort: Array<{ sortOrder: number; record: GoalRecord }> = [];
    for (const doc of snap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'goals', doc.id, data);
      const sortOrder = typeof data['sortOrder'] === 'number' ? data['sortOrder'] : 0;
      const record = decodeGoalItem(uid, doc.id, data);
      if (options?.status && record.status.toLowerCase() !== options.status.toLowerCase()) {
        continue;
      }
      withSort.push({ sortOrder, record });
    }

    withSort.sort((a, b) => a.sortOrder - b.sortOrder || a.record.id.localeCompare(b.record.id));
    const limit = options?.limit ? Math.max(1, Math.min(200, Math.trunc(options.limit))) : withSort.length;
    return withSort.slice(0, limit).map((entry) => entry.record);
  }

  async getActivities(uid: string, filter?: ActivityFilter): Promise<ActivityRecord[]> {
    const db = this.requireReady('getActivities', uid);
    const snap = await this.subCollection(db, uid, 'scheduleBlocks').get();

    const items: ActivityRecord[] = [];
    for (const doc of snap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'scheduleBlocks', doc.id, data);
      const record = decodeScheduleBlock(uid, doc.id, data);
      if (filter?.dateFrom && record.date < filter.dateFrom) continue;
      if (filter?.dateTo && record.date > filter.dateTo) continue;
      if (filter?.status && record.status !== filter.status) continue;
      if (filter?.goalId && record.goalId !== filter.goalId) continue;
      items.push(record);
    }

    items.sort((a, b) => {
      if (a.date !== b.date) return a.date.localeCompare(b.date);
      if (a.startMinutes !== b.startMinutes) return a.startMinutes - b.startMinutes;
      return a.id.localeCompare(b.id);
    });

    const limit = filter?.limit ? Math.max(1, Math.min(200, Math.trunc(filter.limit))) : items.length;
    return items.slice(0, limit);
  }

  async getDailyPlan(uid: string, date: string): Promise<DailyPlanRecord | null> {
    this.requireReady('getDailyPlan', uid);
    const activities = await this.getActivities(uid, { dateFrom: date, dateTo: date });
    return this.synthesizeDailyPlan(uid, date, activities);
  }

  /**
   * Creates `scheduleBlocks` segment(s) (split across noon when needed) and one
   * linked `upcomingActivities/act-${baseId}` document atomically in a single batch.
   *
   * Limitation (intentional schema safeguard):
   * Does NOT create `scheduledActivities` or `goalActivities`. Android's
   * `scheduledActivities` requires a non-null `activityId` referencing a canonical
   * `goalActivities/{gactId}` template, which MCP tools do not expose or collect.
   * Fabricating those records would either create dangling references or pollute
   * the user's goal template library. `deleteActivity` and `createDailyPlan`
   * (`replaceExisting: true`) continue to cascade deletes for any existing
   * Android-created `scheduledActivities` while preserving `goalActivities`.
   */
  async createActivity(uid: string, input: CreateActivityInput): Promise<ActivityRecord> {
    const db = this.requireReady('createActivity', uid);
    const baseId = generateScheduleBlockBaseId(input.date);
    const segments = splitBlockRangeAcrossNoon(
      baseId,
      input.startMinutes,
      input.startMinutes + input.durationMinutes,
    );
    const scheduleCol = this.subCollection(db, uid, 'scheduleBlocks');
    const upcomingCol = this.subCollection(db, uid, 'upcomingActivities');

    const prepared = segments.map((seg, idx) => {
      const payload = buildScheduleBlockCreatePayload(uid, input, idx, seg);
      return { docId: seg.id, payload, translated: this.translatePayload(payload, 'create') };
    });

    const first = prepared[0]!;
    const upcomingDocId = sanitizeFirestoreDocId(`act-${baseId}`);
    const upcomingPayload = buildUpcomingActivityCreatePayload(uid, input, first.docId, 0);
    const upcomingTranslated = this.translatePayload(upcomingPayload, 'create');

    await this.commitBatchOps(db, [
      ...prepared.map((item) => ({
        kind: 'set' as const,
        ref: scheduleCol.doc(item.docId),
        data: item.translated,
      })),
      {
        kind: 'set' as const,
        ref: upcomingCol.doc(upcomingDocId),
        data: upcomingTranslated,
      },
    ]);

    const nowIso = new Date().toISOString();
    const record = decodeScheduleBlock(uid, first.docId, this.resolveLocalMaterializedPayload(first.payload, nowIso));
    // When split across noon, report the caller's full duration on the returned DTO.
    return segments.length > 1 ? { ...record, durationMinutes: input.durationMinutes } : record;
  }

  async updateActivity(uid: string, input: UpdateActivityInput): Promise<ActivityRecord> {
    const db = this.requireReady('updateActivity', uid);
    const docId = sanitizeFirestoreDocId(input.activityId);
    const scheduleCol = this.subCollection(db, uid, 'scheduleBlocks');
    const upcomingCol = this.subCollection(db, uid, 'upcomingActivities');
    const docRef = scheduleCol.doc(docId);

    const snap = await docRef.get();
    if (!snap.exists) {
      throw new EntityNotFoundError('Activity', input.activityId);
    }
    const existing = snap.data() ?? {};
    this.assertOwnerField(uid, 'scheduleBlocks', docId, existing);

    const updatePayload = buildScheduleBlockUpdatePayload(input, existing);
    const translated = this.translatePayload(updatePayload, 'update');

    const baseId = extractBaseBlockId(docId);
    const existingDateKey = typeof existing['dateKey'] === 'string' ? existing['dateKey'] : '';
    const [allBlocksSnap, allUpcomingSnap] = await Promise.all([
      scheduleCol.get(),
      upcomingCol.get(),
    ]);

    let hasSiblingSegment = false;
    for (const doc of allBlocksSnap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'scheduleBlocks', doc.id, data);
      if (
        doc.id !== docId &&
        (!existingDateKey || data['dateKey'] === existingDateKey) &&
        extractBaseBlockId(doc.id) === baseId
      ) {
        hasSiblingSegment = true;
      }
    }

    const linkedUpcomingRefs: FirestoreDocRefLike[] = [];
    for (const doc of allUpcomingSnap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'upcomingActivities', doc.id, data);
      const linkedId = typeof data['linkedBlockId'] === 'string' ? data['linkedBlockId'] : null;
      const linkedBase = linkedId ? extractBaseBlockId(linkedId) : null;
      if (
        (!existingDateKey || data['dateKey'] === existingDateKey) &&
        linkedId !== null &&
        (linkedId === docId || linkedBase === baseId)
      ) {
        linkedUpcomingRefs.push(upcomingCol.doc(doc.id));
      }
    }

    if (linkedUpcomingRefs.length === 0) {
      await docRef.update(translated);
    } else {
      const upcomingPayload = buildUpcomingActivityUpdatePayload(input, existing, {
        updateDurationLabel: !hasSiblingSegment,
      });
      const upcomingTranslated = this.translatePayload(upcomingPayload, 'update');
      await this.commitBatchOps(db, [
        { kind: 'update' as const, ref: docRef, data: translated },
        ...linkedUpcomingRefs.map((ref) => ({
          kind: 'update' as const,
          ref,
          data: upcomingTranslated,
        })),
      ]);
    }

    const nowIso = new Date().toISOString();
    const merged: Record<string, unknown> = { ...existing };
    for (const [key, value] of Object.entries(updatePayload)) {
      if (value === SERVER_TIMESTAMP_SENTINEL) {
        merged[key] = nowIso;
      } else if (value === DELETE_FIELD_SENTINEL || value === null) {
        delete merged[key];
      } else {
        merged[key] = value;
      }
    }
    return decodeScheduleBlock(uid, docId, merged);
  }

  /**
   * Explicitly hard-deletes a scheduleBlock and cascades identically to Android's
   * `WellnessRepository.skipOrDeleteScheduleBlock`:
   *   1. Deletes the block and any sibling `-am`/`-pm` split segments sharing its baseId on the same date.
   *   2. Deletes linked `upcomingActivities` referencing that block/baseId.
   *   3. Deletes linked `scheduledActivities` referencing the collected `scheduledActivityId`(s).
   *   4. Preserves any canonical `goalActivities` template untouched.
   */
  async deleteActivity(uid: string, input: DeleteActivityInput): Promise<DeleteActivityResult> {
    const db = this.requireReady('deleteActivity', uid);
    const docId = sanitizeFirestoreDocId(input.activityId);
    const scheduleCol = this.subCollection(db, uid, 'scheduleBlocks');
    const upcomingCol = this.subCollection(db, uid, 'upcomingActivities');
    const scheduledCol = this.subCollection(db, uid, 'scheduledActivities');

    const targetSnap = await scheduleCol.doc(docId).get();
    if (!targetSnap.exists) {
      throw new EntityNotFoundError('Activity', input.activityId);
    }
    const targetData = targetSnap.data() ?? {};
    this.assertOwnerField(uid, 'scheduleBlocks', docId, targetData);

    const targetDateKey =
      typeof targetData['dateKey'] === 'string' && targetData['dateKey'].length > 0
        ? targetData['dateKey']
        : input.date ?? '';
    if (input.date && targetDateKey !== input.date) {
      throw new EntityNotFoundError('Activity', input.activityId);
    }

    const baseId = extractBaseBlockId(docId);
    const scheduledActivityIds = new Set<string>();
    if (typeof targetData['scheduledActivityId'] === 'string' && targetData['scheduledActivityId'].length > 0) {
      scheduledActivityIds.add(sanitizeFirestoreDocId(targetData['scheduledActivityId']));
    }

    const [allBlocksSnap, allUpcomingSnap] = await Promise.all([
      scheduleCol.get(),
      upcomingCol.get(),
    ]);

    const blockIdsToDelete = new Set<string>([docId]);
    for (const doc of allBlocksSnap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'scheduleBlocks', doc.id, data);
      if (data['dateKey'] === targetDateKey && (doc.id === docId || doc.id.startsWith(`${baseId}-`))) {
        blockIdsToDelete.add(doc.id);
        if (typeof data['scheduledActivityId'] === 'string' && data['scheduledActivityId'].length > 0) {
          scheduledActivityIds.add(sanitizeFirestoreDocId(data['scheduledActivityId']));
        }
      }
    }

    const upcomingIdsToDelete: string[] = [];
    for (const doc of allUpcomingSnap.docs) {
      const data = doc.data();
      if (!data) continue;
      this.assertOwnerField(uid, 'upcomingActivities', doc.id, data);
      const linkedId = typeof data['linkedBlockId'] === 'string' ? data['linkedBlockId'] : null;
      const linkedBase = linkedId ? extractBaseBlockId(linkedId) : null;
      if (
        data['dateKey'] === targetDateKey &&
        linkedId !== null &&
        (blockIdsToDelete.has(linkedId) || linkedBase === baseId)
      ) {
        upcomingIdsToDelete.push(doc.id);
        if (typeof data['scheduledActivityId'] === 'string' && data['scheduledActivityId'].length > 0) {
          scheduledActivityIds.add(sanitizeFirestoreDocId(data['scheduledActivityId']));
        }
      }
    }

    const scheduledIdsToDelete: string[] = [];
    for (const saId of scheduledActivityIds) {
      const saSnap = await scheduledCol.doc(saId).get();
      if (!saSnap.exists) continue;
      const saData = saSnap.data() ?? {};
      this.assertOwnerField(uid, 'scheduledActivities', saId, saData);
      scheduledIdsToDelete.push(saId);
    }

    const deletedBlockIds = [...blockIdsToDelete];
    const ops: Array<{ kind: 'delete'; ref: FirestoreDocRefLike }> = [
      ...deletedBlockIds.map((id) => ({ kind: 'delete' as const, ref: scheduleCol.doc(id) })),
      ...upcomingIdsToDelete.map((id) => ({ kind: 'delete' as const, ref: upcomingCol.doc(id) })),
      ...scheduledIdsToDelete.map((id) => ({ kind: 'delete' as const, ref: scheduledCol.doc(id) })),
    ];
    await this.commitBatchOps(db, ops);

    return {
      deletedActivityId: docId,
      deletedBlockIds,
      deletedUpcomingActivityIds: upcomingIdsToDelete,
      deletedScheduledActivityIds: scheduledIdsToDelete,
    };
  }

  async createDailyPlan(
    uid: string,
    input: CreateDailyPlanInput,
  ): Promise<{ plan: DailyPlanRecord; activities: ActivityRecord[]; replacedCount: number }> {
    const db = this.requireReady('createDailyPlan', uid);
    const scheduleCol = this.subCollection(db, uid, 'scheduleBlocks');
    const upcomingCol = this.subCollection(db, uid, 'upcomingActivities');

    // Build and validate all new payloads (scheduleBlocks + linked upcomingActivities,
    // including AM/PM noon splits) before touching Firestore.
    const preparedCreates: Array<{
      docId: string;
      payload: FirestoreDocPayload;
      translated: Record<string, unknown>;
    }> = [];
    const preparedUpcomingCreates: Array<{
      docId: string;
      translated: Record<string, unknown>;
    }> = [];
    let sortCursor = 0;
    for (let activityIdx = 0; activityIdx < input.activities.length; activityIdx++) {
      const activity = input.activities[activityIdx]!;
      const normalizedInput: CreateActivityInput = { ...activity, date: input.date };
      const baseId = generateScheduleBlockBaseId(input.date);
      const segments = splitBlockRangeAcrossNoon(
        baseId,
        normalizedInput.startMinutes,
        normalizedInput.startMinutes + normalizedInput.durationMinutes,
      );
      for (const seg of segments) {
        const payload = buildScheduleBlockCreatePayload(uid, normalizedInput, sortCursor++, seg);
        preparedCreates.push({
          docId: seg.id,
          payload,
          translated: this.translatePayload(payload, 'create'),
        });
      }
      const firstSeg = segments[0]!;
      const upcomingPayload = buildUpcomingActivityCreatePayload(
        uid,
        normalizedInput,
        firstSeg.id,
        activityIdx,
      );
      preparedUpcomingCreates.push({
        docId: sanitizeFirestoreDocId(`act-${baseId}`),
        translated: this.translatePayload(upcomingPayload, 'create'),
      });
    }

    const deletedBlockRefs: FirestoreDocRefLike[] = [];
    const deletedBlockIds = new Set<string>();
    const deletedBaseIds = new Set<string>();
    const candidateScheduledIds = new Set<string>();
    const otherDateScheduledIds = new Set<string>();
    const upcomingRefsToDelete: FirestoreDocRefLike[] = [];
    const scheduledRefsToDelete: FirestoreDocRefLike[] = [];

    if (input.replaceExisting) {
      const scheduledCol = this.subCollection(db, uid, 'scheduledActivities');

      const [existingBlocksSnap, existingUpcomingSnap] = await Promise.all([
        scheduleCol.get(),
        upcomingCol.get(),
      ]);

      for (const doc of existingBlocksSnap.docs) {
        const data = doc.data();
        if (!data) continue;
        this.assertOwnerField(uid, 'scheduleBlocks', doc.id, data);
        const saId =
          typeof data['scheduledActivityId'] === 'string' && data['scheduledActivityId'].length > 0
            ? sanitizeFirestoreDocId(data['scheduledActivityId'])
            : null;
        if (data['dateKey'] === input.date) {
          deletedBlockRefs.push(scheduleCol.doc(doc.id));
          deletedBlockIds.add(doc.id);
          deletedBaseIds.add(extractBaseBlockId(doc.id));
          if (saId) candidateScheduledIds.add(saId);
        } else if (saId) {
          otherDateScheduledIds.add(saId);
        }
      }

      for (const doc of existingUpcomingSnap.docs) {
        const data = doc.data();
        if (!data) continue;
        this.assertOwnerField(uid, 'upcomingActivities', doc.id, data);
        const linkedId = typeof data['linkedBlockId'] === 'string' ? data['linkedBlockId'] : null;
        const linkedBase = linkedId ? extractBaseBlockId(linkedId) : null;
        const saId =
          typeof data['scheduledActivityId'] === 'string' && data['scheduledActivityId'].length > 0
            ? sanitizeFirestoreDocId(data['scheduledActivityId'])
            : null;
        if (
          data['dateKey'] === input.date &&
          linkedId !== null &&
          (deletedBlockIds.has(linkedId) || (linkedBase !== null && deletedBaseIds.has(linkedBase)))
        ) {
          upcomingRefsToDelete.push(upcomingCol.doc(doc.id));
          if (saId) candidateScheduledIds.add(saId);
        } else if (saId) {
          otherDateScheduledIds.add(saId);
        }
      }

      for (const saId of candidateScheduledIds) {
        if (otherDateScheduledIds.has(saId)) continue;
        const saSnap = await scheduledCol.doc(saId).get();
        if (!saSnap.exists) continue;
        const saData = saSnap.data() ?? {};
        this.assertOwnerField(uid, 'scheduledActivities', saId, saData);
        scheduledRefsToDelete.push(scheduledCol.doc(saId));
      }
    }

    const ops = [
      ...deletedBlockRefs.map((ref) => ({ kind: 'delete' as const, ref })),
      ...upcomingRefsToDelete.map((ref) => ({ kind: 'delete' as const, ref })),
      ...scheduledRefsToDelete.map((ref) => ({ kind: 'delete' as const, ref })),
      ...preparedCreates.map(({ docId, translated }) => ({
        kind: 'set' as const,
        ref: scheduleCol.doc(docId),
        data: translated,
      })),
      ...preparedUpcomingCreates.map(({ docId, translated }) => ({
        kind: 'set' as const,
        ref: upcomingCol.doc(docId),
        data: translated,
      })),
    ];

    await this.commitBatchOps(db, ops);

    const nowIso = new Date().toISOString();
    const activities = preparedCreates.map(({ docId, payload }) =>
      decodeScheduleBlock(uid, docId, this.resolveLocalMaterializedPayload(payload, nowIso)),
    );
    const plan =
      this.synthesizeDailyPlan(uid, input.date, activities) ?? {
        id: `plan_${sanitizeFirestoreDocId(input.date)}`,
        uid,
        date: input.date,
        summary: input.summary ?? null,
        activityIds: [],
        createdAt: nowIso,
        updatedAt: nowIso,
        syncVersion: 1,
      };

    return {
      plan: input.summary ? { ...plan, summary: input.summary } : plan,
      activities,
      replacedCount: deletedBlockRefs.length,
    };
  }
}
