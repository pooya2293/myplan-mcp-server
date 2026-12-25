import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { deleteApp } from 'firebase-admin/app';
import { loadConfig } from '../src/config/env.js';
import {
  initializeFirebaseAdmin,
  resolveVerifiedFirebaseTarget,
} from '../src/firebase/admin.js';
import {
  FirestoreMyPlanRepository,
  type FirestoreClientLike,
  type FirestoreDocRefLike,
  type FirestoreDocSnapshotLike,
} from '../src/firebase/firestoreRepository.js';
import {
  DELETE_FIELD_SENTINEL,
  SERVER_TIMESTAMP_SENTINEL,
  buildScheduleBlockCreatePayload,
  buildScheduleBlockUpdatePayload,
  buildUpcomingActivityCreatePayload,
  buildUpcomingActivityUpdatePayload,
  buildUserCollectionPath,
  decodeGoalItem,
  decodeScheduleBlock,
  decodeUserProfile,
  extractBaseBlockId,
  formatDurationLabel,
  normalizeFillHex,
  parseTimeToMinutes,
  sanitizeFirestoreDocId,
  splitBlockRangeAcrossNoon,
} from '../src/firebase/myplanCodec.js';
import {
  EntityNotFoundError,
  OwnershipViolationError,
  UnsupportedSchemaFieldError,
} from '../src/firebase/repository.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  SchemaNotConfiguredError,
  type MyPlanSchemaMapping,
} from '../src/firebase/schema.mapping.js';

const MOCK_SERVER_TS = { __mock: 'SERVER_TIMESTAMP' };
const MOCK_DELETE_FIELD = { __mock: 'DELETE_FIELD' };

class InMemoryFirestore implements FirestoreClientLike {
  public readonly docs = new Map<string, Record<string, unknown>>();
  public readonly batchCommitSizes: number[] = [];
  public readonly pathsAccessed: string[] = [];

  private recordPath(path: string): void {
    this.pathsAccessed.push(path);
  }

  public seed(path: string, data: Record<string, unknown>): void {
    this.docs.set(path, { ...data });
  }

  private makeDocRef(fullPath: string, id: string): FirestoreDocRefLike {
    return {
      id,
      get: async (): Promise<FirestoreDocSnapshotLike> => {
        this.recordPath(fullPath);
        const data = this.docs.get(fullPath);
        return {
          id,
          exists: data !== undefined,
          data: () => (data ? { ...data } : undefined),
        };
      },
      set: async (data: Record<string, unknown>) => {
        this.recordPath(fullPath);
        const stored: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(data)) {
          assert.notEqual(v, null, `firestore.rules forbids explicit null on create for key "${k}" at ${fullPath}`);
          stored[k] = v === MOCK_SERVER_TS ? '2026-12-23T12:00:00.000Z' : v;
        }
        this.docs.set(fullPath, stored);
      },
      update: async (data: Record<string, unknown>) => {
        this.recordPath(fullPath);
        const current = this.docs.get(fullPath);
        if (!current) throw new Error(`Document missing at ${fullPath}`);
        assert.equal('userId' in data, false, 'Immutable userId must not be included in update payload');
        assert.equal('createdAt' in data, false, 'Immutable createdAt must not be included in update payload');
        const next: Record<string, unknown> = { ...current };
        for (const [k, v] of Object.entries(data)) {
          if (v === MOCK_DELETE_FIELD) {
            delete next[k];
          } else {
            assert.notEqual(v, null, `firestore.rules forbids explicit null on update for key "${k}" at ${fullPath}`);
            next[k] = v === MOCK_SERVER_TS ? '2026-12-23T12:05:00.000Z' : v;
          }
        }
        this.docs.set(fullPath, next);
      },
      delete: async () => {
        this.recordPath(fullPath);
        this.docs.delete(fullPath);
      },
    };
  }

  collection(name: string) {
    return {
      doc: (uid: string) => {
        const rootPath = `${name}/${uid}`;
        return {
          id: uid,
          get: async (): Promise<FirestoreDocSnapshotLike> => {
            this.recordPath(rootPath);
            const data = this.docs.get(rootPath);
            return {
              id: uid,
              exists: data !== undefined,
              data: () => (data ? { ...data } : undefined),
            };
          },
          collection: (subName: string) => {
            const subPath = `${rootPath}/${subName}`;
            return {
              doc: (id: string) => this.makeDocRef(`${subPath}/${id}`, id),
              get: async () => {
                this.recordPath(subPath);
                const prefix = `${subPath}/`;
                const matched: FirestoreDocSnapshotLike[] = [];
                for (const [k, v] of this.docs.entries()) {
                  if (k.startsWith(prefix)) {
                    const id = k.slice(prefix.length);
                    if (!id.includes('/')) {
                      matched.push({
                        id,
                        exists: true,
                        data: () => ({ ...v }),
                      });
                    }
                  }
                }
                return { docs: matched };
              },
            };
          },
        };
      },
    };
  }

  batch() {
    const ops: Array<() => Promise<unknown>> = [];
    return {
      set: (ref: FirestoreDocRefLike, data: Record<string, unknown>) => {
        ops.push(() => ref.set(data));
      },
      update: (ref: FirestoreDocRefLike, data: Record<string, unknown>) => {
        ops.push(() => ref.update(data));
      },
      delete: (ref: FirestoreDocRefLike) => {
        ops.push(() => ref.delete());
      },
      commit: async () => {
        this.batchCommitSizes.push(ops.length);
        for (const op of ops) {
          await op();
        }
      },
    };
  }
}

function makeTestSchema(configured: boolean): MyPlanSchemaMapping {
  return { ...MYPLAN_SCHEMA_MAPPING, configured };
}

describe('MyPlan Verified Firestore Schema & Codec', () => {
  it('sanitizes document IDs matching firestore.rules ^[a-zA-Z0-9_\\-]+$ (max 128)', () => {
    assert.equal(sanitizeFirestoreDocId('google:uid123::block/abc def'), 'block_abc_def');
    const longId = sanitizeFirestoreDocId('a'.repeat(200));
    assert.equal(longId.length, 128);
    assert.match(longId, /^[a-zA-Z0-9_-]{1,128}$/);
  });

  it('normalizes signed Kotlin ARGB colors to unsigned non-negative integers', () => {
    assert.equal(normalizeFillHex(-7684638), 4287282658);
    assert.equal(normalizeFillHex(0xff8abce2), 0xff8abce2);
  });

  it('builds verified scheduleBlocks create payloads using 24h HH:mm and ISO YYYY-MM-DD without nulls', () => {
    const payload = buildScheduleBlockCreatePayload('uid-alice', {
      title: 'Deep Focus',
      date: '2026-12-23',
      startMinutes: 810, // 13:30 PM
      durationMinutes: 90,
      status: 'planned',
      goalId: null,
      category: 'code',
    });

    assert.equal(payload['userId'], 'uid-alice');
    assert.equal(payload['label'], 'Deep Focus');
    assert.equal(payload['dateKey'], '2026-12-23');
    assert.equal(payload['periodName'], 'PM');
    assert.equal(payload['startTime'], '13:30');
    assert.equal(payload['endTime'], '15:00');
    assert.equal(payload['completed'], false);
    assert.equal(payload['executionStatus'], 'SCHEDULED');
    assert.equal(payload['iconKey'], 'code');
    assert.equal(payload['createdAt'], SERVER_TIMESTAMP_SENTINEL);
    assert.equal(payload['updatedAt'], SERVER_TIMESTAMP_SENTINEL);
    assert.equal('goalId' in payload, false, 'Optional null goalId must be omitted on create');
    assert.equal('notes' in payload, false, 'scheduleBlocks has no notes field');
    assert.equal('priority' in payload, false, 'scheduleBlocks has no priority field');
    assert.equal('title' in payload, false, 'scheduleBlocks uses label, not title');
  });

  it('rejects unsupported non-empty notes and non-default priority instead of silently dropping them', () => {
    assert.throws(
      () =>
        buildScheduleBlockCreatePayload('uid-alice', {
          title: 'Has notes',
          notes: 'Should not be dropped',
          date: '2026-12-23',
          startMinutes: 540,
          durationMinutes: 60,
        }),
      (err: unknown) => err instanceof UnsupportedSchemaFieldError && err.field === 'notes',
    );
    assert.throws(
      () =>
        buildScheduleBlockCreatePayload('uid-alice', {
          title: 'High priority',
          priority: 'high',
          date: '2026-12-23',
          startMinutes: 540,
          durationMinutes: 60,
        }),
      (err: unknown) => err instanceof UnsupportedSchemaFieldError && err.field === 'priority',
    );
    assert.throws(
      () =>
        buildScheduleBlockUpdatePayload(
          { activityId: 'blk-1', notes: 'Updated note' },
          { startTime: '09:00', endTime: '10:00' },
        ),
      (err: unknown) => err instanceof UnsupportedSchemaFieldError && err.field === 'notes',
    );
    assert.throws(
      () =>
        buildScheduleBlockUpdatePayload(
          { activityId: 'blk-1', priority: 'low' },
          { startTime: '09:00', endTime: '10:00' },
        ),
      (err: unknown) => err instanceof UnsupportedSchemaFieldError && err.field === 'priority',
    );

    // Omitted, null, empty notes and default "medium" priority remain accepted.
    const okCreate = buildScheduleBlockCreatePayload('uid-alice', {
      title: 'Compatible',
      notes: '',
      priority: 'medium',
      date: '2026-12-23',
      startMinutes: 540,
      durationMinutes: 60,
    });
    assert.equal('notes' in okCreate, false);
    assert.equal('priority' in okCreate, false);
  });

  it('builds verified upcomingActivities create/update payloads without nulls or fabricated refs', () => {
    assert.equal(formatDurationLabel(45), '45m');
    assert.equal(formatDurationLabel(60), '1h');
    assert.equal(formatDurationLabel(90), '1h 30m');

    const up = buildUpcomingActivityCreatePayload(
      'uid-alice',
      {
        title: 'Deep Focus',
        date: '2026-12-23',
        startMinutes: 600,
        durationMinutes: 90,
        status: 'planned',
        goalId: null,
        category: 'code',
      },
      '2026-12-23_mcp-1-am',
      2,
    );
    assert.equal(up['userId'], 'uid-alice');
    assert.equal(up['dateKey'], '2026-12-23');
    assert.equal(up['title'], 'Deep Focus');
    assert.equal(up['durationLabel'], '1h 30m');
    assert.equal(up['progressFraction'], 0);
    assert.equal(up['completed'], false);
    assert.equal(up['linkedBlockId'], '2026-12-23_mcp-1-am');
    assert.equal(up['sortOrder'], 2);
    assert.equal('goalId' in up, false);
    assert.equal('activityId' in up, false);
    assert.equal('scheduledActivityId' in up, false);

    const upPatch = buildUpcomingActivityUpdatePayload(
      { activityId: '2026-12-23_mcp-1-am', title: 'Renamed', status: 'completed', goalId: null },
      { startTime: '10:00', endTime: '11:30' },
    );
    assert.equal('userId' in upPatch, false);
    assert.equal('createdAt' in upPatch, false);
    assert.equal(upPatch['title'], 'Renamed');
    assert.equal(upPatch['completed'], true);
    assert.equal(upPatch['progressFraction'], 1);
    assert.equal(upPatch['goalId'], DELETE_FIELD_SENTINEL);
    assert.equal(upPatch['updatedAt'], SERVER_TIMESTAMP_SENTINEL);
  });

  it('splits blocks across noon (12:00) matching WellnessRepository.splitBlocksForRange', () => {
    const amOnly = splitBlockRangeAcrossNoon('2026-12-23_custom-1', 480, 600);
    assert.equal(amOnly.length, 1);
    assert.equal(amOnly[0]?.id, '2026-12-23_custom-1-am');
    assert.equal(amOnly[0]?.periodName, 'AM');

    const pmOnly = splitBlockRangeAcrossNoon('2026-12-23_custom-2', 780, 1440);
    assert.equal(pmOnly.length, 1);
    assert.equal(pmOnly[0]?.id, '2026-12-23_custom-2-pm');
    assert.equal(pmOnly[0]?.endTime, '24:00');

    const crossNoon = splitBlockRangeAcrossNoon('2026-12-23_custom-3', 660, 780);
    assert.equal(crossNoon.length, 2);
    assert.deepEqual(
      crossNoon.map((s) => [s.id, s.periodName, s.startTime, s.endTime]),
      [
        ['2026-12-23_custom-3-am', 'AM', '11:00', '12:00'],
        ['2026-12-23_custom-3-pm', 'PM', '12:00', '13:00'],
      ],
    );
    assert.equal(extractBaseBlockId('2026-12-23_custom-3-am'), '2026-12-23_custom-3');
    assert.equal(extractBaseBlockId('2026-12-23_custom-3-pm'), '2026-12-23_custom-3');
  });

  it('builds verified update payloads without immutable userId/createdAt and deletes cleared optionals', () => {
    const update = buildScheduleBlockUpdatePayload(
      {
        activityId: 'blk-1',
        startMinutes: 540,
        durationMinutes: 60,
        status: 'completed',
        goalId: null,
      },
      { startTime: '08:00', endTime: '08:30' },
    );

    assert.equal('userId' in update, false);
    assert.equal('createdAt' in update, false);
    assert.equal(update['periodName'], 'AM');
    assert.equal(update['startTime'], '09:00');
    assert.equal(update['endTime'], '10:00');
    assert.equal(update['executionStatus'], 'COMPLETED');
    assert.equal(update['completed'], true);
    assert.equal(update['goalId'], DELETE_FIELD_SENTINEL);
    assert.equal(update['updatedAt'], SERVER_TIMESTAMP_SENTINEL);
  });

  it('parses verified 24h HH:mm including 24:00 and rejects cross-UID documents during decode', () => {
    assert.equal(parseTimeToMinutes('08:30'), 510);
    assert.equal(parseTimeToMinutes('23:10'), 1390);
    assert.equal(parseTimeToMinutes('24:00'), 1440);
    // Does not silently parse unsupported 12h AM/PM strings (falls back)
    assert.equal(parseTimeToMinutes('1:15 PM', 480), 480);

    assert.throws(() =>
      decodeScheduleBlock('uid-bob', 'blk-1', {
        userId: 'uid-alice',
        label: 'Secret',
      }),
    );
    assert.throws(() =>
      decodeGoalItem('uid-bob', 'g-1', {
        userId: 'uid-alice',
        title: 'Private Goal',
      }),
    );
    assert.throws(() => decodeUserProfile('uid-bob', { userId: 'uid-alice' }, null));
  });

  it('defaults explicit timezone to Asia/Tehran and ignores settings/main.locationName', () => {
    const profile = decodeUserProfile(
      'uid-alice',
      { userId: 'uid-alice', username: 'Alice', authProvider: 'google' },
      { userId: 'uid-alice', locationName: 'London, UK', bedtimeMins: 1380 },
      'alice@example.com',
    );
    assert.equal(profile?.timezone, 'Asia/Tehran');
    assert.equal(profile?.email, 'alice@example.com');
  });

  it('constructs exact verified user-scoped collection paths', () => {
    assert.equal(buildUserCollectionPath('uid-alice', 'scheduleBlocks'), 'users/uid-alice/scheduleBlocks');
    assert.equal(buildUserCollectionPath('uid-alice', 'goals'), 'users/uid-alice/goals');
    assert.equal(buildUserCollectionPath('uid-alice', 'settings'), 'users/uid-alice/settings');
    assert.equal(buildUserCollectionPath('uid-alice', 'dayMetrics'), 'users/uid-alice/dayMetrics');
  });
});

describe('FirestoreMyPlanRepository (In-Memory Firestore Matching firestore.rules)', () => {
  it('verifies exact named Firestore database target and rejects (default) or mismatched IDs', async () => {
    assert.equal(MYPLAN_SCHEMA_MAPPING.configured, true);
    assert.equal(MYPLAN_SCHEMA_MAPPING.firebaseProjectId, 'gen-lang-client-0244131360');
    assert.equal(
      MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId,
      'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
    );

    // Omitting FIRESTORE_DATABASE_ID resolves to the exact named DB (never "(default)")
    const defaultResolved = resolveVerifiedFirebaseTarget(
      loadConfig({
        NODE_ENV: 'test',
        PORT: '8080',
        FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
      }),
    );
    assert.deepEqual(defaultResolved, {
      projectId: 'gen-lang-client-0244131360',
      databaseId: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
    });

    // Rejects "(default)"
    assert.throws(() =>
      resolveVerifiedFirebaseTarget(
        loadConfig({
          NODE_ENV: 'test',
          PORT: '8080',
          FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
          FIRESTORE_DATABASE_ID: '(default)',
        }),
      ),
    );

    // Rejects wrong project ID
    assert.throws(() =>
      resolveVerifiedFirebaseTarget(
        loadConfig({
          NODE_ENV: 'test',
          PORT: '8080',
          FIREBASE_PROJECT_ID: 'other-project-id',
          FIRESTORE_DATABASE_ID: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
        }),
      ),
    );

    // Rejects wrong service account project_id
    assert.throws(() =>
      resolveVerifiedFirebaseTarget(
        loadConfig({
          NODE_ENV: 'test',
          PORT: '8080',
          FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
          FIRESTORE_DATABASE_ID: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
          FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({ project_id: 'wrong-project' }),
        }),
      ),
    );

    // Verifies real firebase-admin SDK initializes exact named database ID & project ID
    const services = initializeFirebaseAdmin(
      loadConfig({
        NODE_ENV: 'test',
        PORT: '8080',
        FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
        FIRESTORE_DATABASE_ID: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
      }),
    );
    try {
      assert.equal(services.projectId, 'gen-lang-client-0244131360');
      assert.equal(
        services.databaseId,
        'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
      );
      assert.equal(services.app.options.projectId, 'gen-lang-client-0244131360');
      assert.equal(
        (services.db as unknown as { projectId?: string }).projectId,
        'gen-lang-client-0244131360',
      );
      assert.equal(
        services.db.databaseId,
        'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
      );
      assert.notEqual(services.db.databaseId, '(default)');
    } finally {
      await deleteApp(services.app);
    }
  });

  it('stays fail-closed when configured is explicitly false', async () => {
    const db = new InMemoryFirestore();
    const repo = new FirestoreMyPlanRepository(db, makeTestSchema(false));
    await assert.rejects(
      () => repo.getActivities('uid-alice'),
      (err: unknown) => err instanceof SchemaNotConfiguredError,
    );
    assert.equal(db.pathsAccessed.length, 0);
  });

  it('reads profile + settings/main, goals, and enforces strict UID isolation', async () => {
    const db = new InMemoryFirestore();
    db.seed('users/uid-alice', {
      userId: 'uid-alice',
      username: 'Alice',
      authProvider: 'google',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-22T00:00:00Z',
    });
    db.seed('users/uid-alice/settings/main', {
      userId: 'uid-alice',
      bedtimeMins: 1380,
      locationName: 'Paris, FR',
      updatedAt: '2026-12-23T00:00:00Z',
    });
    db.seed('users/uid-alice/goals/g-1', {
      userId: 'uid-alice',
      title: 'Run 10K',
      percent: 50,
      iconKey: 'run',
      sortOrder: 1,
      updatedAt: '2026-12-23T00:00:00Z',
    });
    db.seed('users/uid-alice/goals/g-2', {
      userId: 'uid-alice',
      title: 'Read 12 books',
      percent: 100,
      iconKey: 'book',
      sortOrder: 0,
      updatedAt: '2026-12-23T00:00:00Z',
    });
    // Poisoned cross-user document sitting inside Bob's subcollection must be rejected
    db.seed('users/uid-bob/goals/g-poison', {
      userId: 'uid-alice',
      title: 'Leaked Goal',
      percent: 10,
      iconKey: 'lock',
      sortOrder: 0,
      updatedAt: '2026-12-23T00:00:00Z',
    });

    const repo = new FirestoreMyPlanRepository(db, makeTestSchema(true), {
      fieldValues: { serverTimestamp: () => MOCK_SERVER_TS, delete: () => MOCK_DELETE_FIELD },
      resolveAuthEmail: async (uid) => (uid === 'uid-alice' ? 'alice@example.com' : null),
    });

    const profile = await repo.getUserProfile('uid-alice');
    assert.equal(profile?.displayName, 'Alice');
    assert.equal(profile?.email, 'alice@example.com');
    assert.equal(profile?.timezone, 'Asia/Tehran'); // Not inferred from locationName
    assert.equal(profile?.dayEndMinutes, 1380);

    const goals = await repo.getGoals('uid-alice');
    assert.deepEqual(
      goals.map((g) => g.id),
      ['g-2', 'g-1'],
    );
    assert.equal(goals[0]?.status, 'completed');
    assert.equal(goals[1]?.status, 'active');

    await assert.rejects(
      () => repo.getGoals('uid-bob'),
      (err: unknown) => err instanceof OwnershipViolationError,
    );

    // Invalid UID containing path traversal must be rejected before Firestore access
    await assert.rejects(
      () => repo.getGoals('uid-alice/../uid-bob'),
      (err: unknown) => err instanceof OwnershipViolationError,
    );
  });

  it('creates (splitting across noon), updates, and cascades hard deleteActivity matching Android', async () => {
    const db = new InMemoryFirestore();
    const repo = new FirestoreMyPlanRepository(db, makeTestSchema(true), {
      fieldValues: { serverTimestamp: () => MOCK_SERVER_TS, delete: () => MOCK_DELETE_FIELD },
    });

    const created = await repo.createActivity('uid-alice', {
      title: 'Coding Sprint',
      date: '2026-12-23',
      startMinutes: 660, // 11:00
      durationMinutes: 120, // crosses noon -> 11:00..12:00 (-am) & 12:00..13:00 (-pm)
      goalId: 'g-1',
      category: 'code',
    });

    assert.equal(created.id.endsWith('-am'), true);
    assert.equal(created.durationMinutes, 120);
    const baseId = extractBaseBlockId(created.id);
    assert.ok(db.docs.has(`users/uid-alice/scheduleBlocks/${baseId}-am`));
    assert.ok(db.docs.has(`users/uid-alice/scheduleBlocks/${baseId}-pm`));

    // createActivity atomically creates a linked upcomingActivity without fabricating scheduledActivities/goalActivities
    const autoUpcoming = db.docs.get(`users/uid-alice/upcomingActivities/act-${baseId}`);
    assert.ok(autoUpcoming);
    assert.equal(autoUpcoming['linkedBlockId'], `${baseId}-am`);
    assert.equal(autoUpcoming['durationLabel'], '2h');
    assert.equal(autoUpcoming['goalId'], 'g-1');
    assert.equal('activityId' in autoUpcoming, false);
    assert.equal('scheduledActivityId' in autoUpcoming, false);
    assert.equal(
      [...db.docs.keys()].some((k) => k.startsWith('users/uid-alice/scheduledActivities/')),
      false,
    );
    assert.equal(
      [...db.docs.keys()].some((k) => k.startsWith('users/uid-alice/goalActivities/')),
      false,
    );

    // Seed Android-style scheduledActivity link on the existing upcomingActivity and canonical goalActivity (must be preserved!)
    db.seed(`users/uid-alice/upcomingActivities/act-${baseId}`, {
      ...autoUpcoming,
      scheduledActivityId: 'sa-1',
    });
    db.seed('users/uid-alice/scheduledActivities/sa-1', {
      userId: 'uid-alice',
      activityId: 'gact-1',
      date: '2026-12-23',
      startTime: '11:00',
      endTime: '13:00',
      linkedBlockBaseId: baseId,
    });
    db.seed('users/uid-alice/goalActivities/gact-1', {
      userId: 'uid-alice',
      title: 'Coding Sprint',
      goalId: 'g-1',
      description: '',
      status: 'ACTIVE',
      fillHex: 0xff8abce2,
      iconKey: 'code',
      defaultDurationMins: 120,
      archived: false,
      sortOrder: 0,
    });

    // Bob cannot see, update, or delete Alice's block
    assert.equal((await repo.getActivities('uid-bob')).length, 0);
    await assert.rejects(
      () => repo.updateActivity('uid-bob', { activityId: created.id, title: 'Hijack' }),
      (err: unknown) => err instanceof EntityNotFoundError,
    );
    await assert.rejects(
      () => repo.deleteActivity('uid-bob', { activityId: created.id }),
      (err: unknown) => err instanceof EntityNotFoundError,
    );

    // Alice clears goalId -> removed with FieldValue.delete() (never null), marks completed
    const updated = await repo.updateActivity('uid-alice', {
      activityId: created.id,
      status: 'completed',
      goalId: null,
    });
    assert.equal(updated.status, 'completed');
    assert.equal(updated.goalId, null);
    const afterUpdate = db.docs.get(`users/uid-alice/scheduleBlocks/${created.id}`);
    assert.ok(afterUpdate);
    assert.equal('goalId' in afterUpdate, false);

    // Linked upcomingActivity stays synced on update (completed, progressFraction, goalId deleted)
    const afterUpcomingUpdate = db.docs.get(`users/uid-alice/upcomingActivities/act-${baseId}`);
    assert.ok(afterUpcomingUpdate);
    assert.equal(afterUpcomingUpdate['completed'], true);
    assert.equal(afterUpcomingUpdate['progressFraction'], 1);
    assert.equal('goalId' in afterUpcomingUpdate, false);

    // Alice explicitly deletes -> cascades to both -am/-pm blocks, upcomingActivity, scheduledActivity
    const deleted = await repo.deleteActivity('uid-alice', {
      activityId: created.id,
      date: '2026-12-23',
    });
    assert.equal(deleted.deletedBlockIds.length, 2);
    assert.deepEqual(deleted.deletedUpcomingActivityIds, [`act-${baseId}`]);
    assert.deepEqual(deleted.deletedScheduledActivityIds, ['sa-1']);
    assert.equal(db.docs.has(`users/uid-alice/scheduleBlocks/${baseId}-am`), false);
    assert.equal(db.docs.has(`users/uid-alice/scheduleBlocks/${baseId}-pm`), false);
    assert.equal(db.docs.has(`users/uid-alice/upcomingActivities/act-${baseId}`), false);
    assert.equal(db.docs.has('users/uid-alice/scheduledActivities/sa-1'), false);
    // Canonical GoalActivity template MUST remain preserved
    assert.equal(db.docs.has('users/uid-alice/goalActivities/gact-1'), true);
  });

  it('replaces only target date scheduleBlocks using hard deletes and chunks batches at 350 ops', async () => {
    const db = new InMemoryFirestore();
    db.seed('users/uid-alice/scheduleBlocks/old-today', {
      userId: 'uid-alice',
      dateKey: '2026-12-23',
      periodName: 'AM',
      startTime: '08:00',
      endTime: '09:00',
      label: 'Old block',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 0,
      executionStatus: 'SCHEDULED',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });
    db.seed('users/uid-alice/scheduleBlocks/keep-tomorrow', {
      userId: 'uid-alice',
      dateKey: '2026-12-24',
      periodName: 'AM',
      startTime: '09:00',
      endTime: '10:00',
      label: 'Tomorrow block',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 0,
      executionStatus: 'SCHEDULED',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });

    const repo = new FirestoreMyPlanRepository(db, makeTestSchema(true), {
      fieldValues: { serverTimestamp: () => MOCK_SERVER_TS, delete: () => MOCK_DELETE_FIELD },
    });

    const result = await repo.createDailyPlan('uid-alice', {
      date: '2026-12-23',
      summary: 'Focused Wednesday',
      replaceExisting: true,
      activities: [
        { title: 'Plan day', date: '2026-12-23', startMinutes: 540, durationMinutes: 30 },
        { title: 'Build API', date: '2026-12-23', startMinutes: 600, durationMinutes: 120 },
      ],
    });

    assert.equal(result.replacedCount, 1);
    assert.equal(result.activities.length, 2);
    assert.equal(result.plan.activityIds.length, 2);
    assert.equal(db.docs.has('users/uid-alice/scheduleBlocks/old-today'), false);
    assert.equal(db.docs.has('users/uid-alice/scheduleBlocks/keep-tomorrow'), true);

    const derived = await repo.getDailyPlan('uid-alice', '2026-12-23');
    assert.ok(derived);
    assert.deepEqual(derived.activityIds, result.plan.activityIds);
    assert.equal(await repo.getDailyPlan('uid-alice', '2026-12-30'), null);

    // Each created activity has a linked upcomingActivity created atomically
    const createdUpcoming = [...db.docs.entries()].filter(
      ([path, data]) =>
        path.startsWith('users/uid-alice/upcomingActivities/') && data['dateKey'] === '2026-12-23',
    );
    assert.equal(createdUpcoming.length, 2);

    // Chunk size verification: 360 single-period creates + 360 linked upcomingActivities = 720 ops -> [350, 350, 20]
    const bulkDb = new InMemoryFirestore();
    const bulkRepo = new FirestoreMyPlanRepository(bulkDb, makeTestSchema(true), {
      fieldValues: { serverTimestamp: () => MOCK_SERVER_TS, delete: () => MOCK_DELETE_FIELD },
    });
    const manyActivities = Array.from({ length: 360 }, (_, idx) => ({
      title: `Task ${idx}`,
      date: '2026-12-25',
      startMinutes: 780 + (idx % 300),
      durationMinutes: 15,
    }));
    await bulkRepo.createDailyPlan('uid-alice', {
      date: '2026-12-25',
      replaceExisting: false,
      activities: manyActivities,
    });
    assert.deepEqual(bulkDb.batchCommitSizes, [350, 350, 20]);
  });

  it('cleans up orphaned upcomingActivities and unreferenced scheduledActivities on replaceExisting=true without touching other dates or goal templates', async () => {
    const db = new InMemoryFirestore();
    db.seed('users/uid-alice/scheduleBlocks/today-block-1-am', {
      userId: 'uid-alice',
      dateKey: '2026-12-23',
      periodName: 'AM',
      startTime: '08:00',
      endTime: '09:00',
      label: 'Replaced today',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 0,
      executionStatus: 'SCHEDULED',
      scheduledActivityId: 'sa-only-today',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });
    db.seed('users/uid-alice/scheduleBlocks/today-block-shared-am', {
      userId: 'uid-alice',
      dateKey: '2026-12-23',
      periodName: 'AM',
      startTime: '10:00',
      endTime: '11:00',
      label: 'Shared series today',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 1,
      executionStatus: 'SCHEDULED',
      scheduledActivityId: 'sa-shared-other-day',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });
    db.seed('users/uid-alice/scheduleBlocks/tomorrow-block-shared-am', {
      userId: 'uid-alice',
      dateKey: '2026-12-24',
      periodName: 'AM',
      startTime: '10:00',
      endTime: '11:00',
      label: 'Shared series tomorrow',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 0,
      executionStatus: 'SCHEDULED',
      scheduledActivityId: 'sa-shared-other-day',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });
    db.seed('users/uid-alice/upcomingActivities/up-today-orphan', {
      userId: 'uid-alice',
      dateKey: '2026-12-23',
      linkedBlockId: 'today-block-1-am',
      scheduledActivityId: 'sa-only-today',
    });
    db.seed('users/uid-alice/upcomingActivities/up-tomorrow-keep', {
      userId: 'uid-alice',
      dateKey: '2026-12-24',
      linkedBlockId: 'tomorrow-block-shared-am',
      scheduledActivityId: 'sa-shared-other-day',
    });
    db.seed('users/uid-alice/scheduledActivities/sa-only-today', {
      userId: 'uid-alice',
      label: 'Only today instance',
    });
    db.seed('users/uid-alice/scheduledActivities/sa-shared-other-day', {
      userId: 'uid-alice',
      label: 'Referenced tomorrow too',
    });
    db.seed('users/uid-alice/goalActivities/ga-template', {
      userId: 'uid-alice',
      label: 'Canonical goal template',
    });
    db.seed('users/uid-bob/scheduleBlocks/bob-today', {
      userId: 'uid-bob',
      dateKey: '2026-12-23',
      periodName: 'AM',
      startTime: '08:00',
      endTime: '09:00',
      label: 'Bob untouched',
      fillHex: 0xff8abce2,
      iconKey: 'book',
      completed: false,
      sortOrder: 0,
      executionStatus: 'SCHEDULED',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    });

    const repo = new FirestoreMyPlanRepository(db, makeTestSchema(true), {
      fieldValues: { serverTimestamp: () => MOCK_SERVER_TS, delete: () => MOCK_DELETE_FIELD },
    });
    const res = await repo.createDailyPlan('uid-alice', {
      date: '2026-12-23',
      replaceExisting: true,
      activities: [
        { title: 'Fresh block', date: '2026-12-23', startMinutes: 540, durationMinutes: 60 },
      ],
    });

    assert.equal(res.replacedCount, 2);
    assert.equal(db.docs.has('users/uid-alice/scheduleBlocks/today-block-1-am'), false);
    assert.equal(db.docs.has('users/uid-alice/scheduleBlocks/today-block-shared-am'), false);
    assert.equal(db.docs.has('users/uid-alice/upcomingActivities/up-today-orphan'), false);
    assert.equal(db.docs.has('users/uid-alice/scheduledActivities/sa-only-today'), false);

    // Must preserve records referenced by other dates, goal templates, and other users.
    assert.equal(db.docs.has('users/uid-alice/scheduleBlocks/tomorrow-block-shared-am'), true);
    assert.equal(db.docs.has('users/uid-alice/upcomingActivities/up-tomorrow-keep'), true);
    assert.equal(db.docs.has('users/uid-alice/scheduledActivities/sa-shared-other-day'), true);
    assert.equal(db.docs.has('users/uid-alice/goalActivities/ga-template'), true);
    assert.equal(db.docs.has('users/uid-bob/scheduleBlocks/bob-today'), true);
  });
});
