import { DEFAULT_USER_TIMEZONE } from '../preferences/timezoneStore.js';
import {
  UnsupportedSchemaFieldError,
  type ActivityRecord,
  type ActivityStatus,
  type CreateActivityInput,
  type GoalRecord,
  type UpdateActivityInput,
  type UserProfileRecord,
} from './repository.js';
import { MYPLAN_SCHEMA_MAPPING } from './schema.mapping.js';

/**
 * Sentinel symbols replaced by firebase-admin FieldValue.serverTimestamp() /
 * FieldValue.delete() inside FirestoreMyPlanRepository. Keeping them symbolic
 * lets unit tests inspect payloads deterministically without live Firestore.
 */
export const SERVER_TIMESTAMP_SENTINEL = Symbol('SERVER_TIMESTAMP');
export const DELETE_FIELD_SENTINEL = Symbol('DELETE_FIELD');

export type FirestoreWriteValue =
  | string
  | number
  | boolean
  | null
  | typeof SERVER_TIMESTAMP_SENTINEL
  | typeof DELETE_FIELD_SENTINEL;

export type FirestoreDocPayload = Record<string, FirestoreWriteValue>;

export type MyPlanExecutionStatus = 'SCHEDULED' | 'IN_PROGRESS' | 'COMPLETED' | 'MISSED';

export interface SplitScheduleSegment {
  id: string;
  periodName: 'AM' | 'PM';
  startTime: string;
  endTime: string;
  startMinutes: number;
  endMinutes: number;
}

const INVALID_ID_CHARS = /[^a-zA-Z0-9_\-]/g;
const DEFAULT_FILL_HEX = 0xff8abce2;
const DEFAULT_ICON_KEY = 'book';
const DEFAULT_DAY_START_MINS = 480; // 08:00
const DEFAULT_BEDTIME_MINS = 1440; // 24:00 (matches firestore.rules max 1440)
const NOON_MINUTES = 720; // 12:00 boundary verified from WellnessRepository.splitBlocksForRange

/** Mirrors FirestoreWellnessRepository.sanitizeFirestoreDocId exactly. */
export function sanitizeFirestoreDocId(raw: string): string {
  const withoutOwnerPrefix = raw.includes('::') ? raw.slice(raw.indexOf('::') + 2) : raw;
  const cleaned = withoutOwnerPrefix.replace(INVALID_ID_CHARS, '_').slice(0, 128);
  return cleaned.length > 0 ? cleaned : `doc_${Date.now()}`;
}

export function sanitizeOptionalFirestoreDocId(raw: string | null | undefined): string | null {
  if (!raw || raw.trim().length === 0) return null;
  const trimmed = raw.trim();
  const withoutOwnerPrefix = trimmed.includes('::') ? trimmed.slice(trimmed.indexOf('::') + 2).trim() : trimmed;
  if (withoutOwnerPrefix.length === 0) return null;
  return sanitizeFirestoreDocId(withoutOwnerPrefix);
}

/** Mirrors ScheduleDecisionEngine.baseIdOf / WellnessRepository suffix stripping. */
export function extractBaseBlockId(blockId: string): string {
  if (blockId.endsWith('-am')) return blockId.slice(0, -3);
  if (blockId.endsWith('-pm')) return blockId.slice(0, -3);
  return blockId;
}

/** Matches Android normalizeFillHex: unsigned non-negative integer required by firestore.rules. */
export function normalizeFillHex(raw: number): number {
  return raw >= 0 ? Math.trunc(raw) : raw >>> 0;
}

/**
 * Formats minutes-from-midnight as verified 24-hour "HH:mm" matching Android `minsToHHMM`.
 * Allows 1440 -> "24:00" because WellnessRepository uses `coerceAtMost(1440)` for end times.
 */
export function minutesToHHmm(totalMinutes: number): string {
  const clamped = Math.max(0, Math.min(1440, Math.trunc(totalMinutes)));
  const hh = String(Math.floor(clamped / 60)).padStart(2, '0');
  const mm = String(clamped % 60).padStart(2, '0');
  return `${hh}:${mm}`;
}

/**
 * Parses verified 24-hour "HH:mm" (including "24:00" -> 1440) matching Android `toMins24`.
 */
export function parseTimeToMinutes(raw: string, fallback = 480): number {
  const trimmed = raw.trim();
  if (trimmed === '24:00') {
    return 1440;
  }
  const twentyFour = /^(\d{1,2}):(\d{2})$/.exec(trimmed);
  if (twentyFour) {
    const hours = Number(twentyFour[1]);
    const mins = Number(twentyFour[2]);
    if (hours >= 0 && hours <= 23 && mins >= 0 && mins <= 59) {
      return hours * 60 + mins;
    }
  }
  return fallback;
}

export function derivePeriodName(startMinutes: number): 'AM' | 'PM' {
  return startMinutes >= NOON_MINUTES ? 'PM' : 'AM';
}

/**
 * Mirrors WellnessRepository.splitBlocksForRange exactly:
 *   - endM <= 720  -> single `${baseId}-am`
 *   - startM >= 720 -> single `${baseId}-pm`
 *   - crosses noon -> `${baseId}-am` (start..12:00) + `${baseId}-pm` (12:00..end)
 */
export function splitBlockRangeAcrossNoon(
  baseId: string,
  startMinutes: number,
  endMinutes: number,
): SplitScheduleSegment[] {
  const safeStart = Math.max(0, Math.min(1439, Math.trunc(startMinutes)));
  const safeEnd = Math.max(safeStart + 1, Math.min(1440, Math.trunc(endMinutes)));

  if (safeEnd <= NOON_MINUTES) {
    return [
      {
        id: sanitizeFirestoreDocId(`${baseId}-am`),
        periodName: 'AM',
        startTime: minutesToHHmm(safeStart),
        endTime: minutesToHHmm(safeEnd),
        startMinutes: safeStart,
        endMinutes: safeEnd,
      },
    ];
  }
  if (safeStart >= NOON_MINUTES) {
    return [
      {
        id: sanitizeFirestoreDocId(`${baseId}-pm`),
        periodName: 'PM',
        startTime: minutesToHHmm(safeStart),
        endTime: minutesToHHmm(safeEnd),
        startMinutes: safeStart,
        endMinutes: safeEnd,
      },
    ];
  }
  return [
    {
      id: sanitizeFirestoreDocId(`${baseId}-am`),
      periodName: 'AM',
      startTime: minutesToHHmm(safeStart),
      endTime: '12:00',
      startMinutes: safeStart,
      endMinutes: NOON_MINUTES,
    },
    {
      id: sanitizeFirestoreDocId(`${baseId}-pm`),
      periodName: 'PM',
      startTime: '12:00',
      endTime: minutesToHHmm(safeEnd),
      startMinutes: NOON_MINUTES,
      endMinutes: safeEnd,
    },
  ];
}

export function mapActivityStatusToExecutionStatus(
  status: ActivityStatus | undefined,
): MyPlanExecutionStatus {
  switch (status) {
    case 'completed':
      return 'COMPLETED';
    case 'in_progress':
      return 'IN_PROGRESS';
    case 'skipped':
      return 'MISSED';
    case 'planned':
    case undefined:
      return 'SCHEDULED';
  }
}

export function mapExecutionStatusToActivityStatus(executionStatus: string, completed: boolean): ActivityStatus {
  const upper = executionStatus.trim().toUpperCase();
  if (upper === 'COMPLETED' || completed) return 'completed';
  if (upper === 'IN_PROGRESS') return 'in_progress';
  if (upper === 'MISSED') return 'skipped';
  return 'planned';
}

export function timestampToIso(value: unknown): string | null {
  if (!value) return null;
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return new Date(value).toISOString();
  if (typeof value === 'object' && value !== null) {
    const maybeTs = value as { toDate?: () => Date; seconds?: number; _seconds?: number };
    if (typeof maybeTs.toDate === 'function') {
      return maybeTs.toDate().toISOString();
    }
    const sec = maybeTs.seconds ?? maybeTs._seconds;
    if (typeof sec === 'number' && Number.isFinite(sec)) {
      return new Date(sec * 1000).toISOString();
    }
  }
  return null;
}

/**
 * Verifies exact Firestore subcollection path rooted at `users/{uid}/{collection}`.
 */
export function buildUserCollectionPath(
  uid: string,
  collection: keyof typeof MYPLAN_SCHEMA_MAPPING.collections,
): string {
  if (!uid || uid.trim().length === 0) {
    throw new Error('Authenticated Firebase UID is required to construct Firestore path.');
  }
  const spec = MYPLAN_SCHEMA_MAPPING.collections[collection];
  return spec.pathTemplate.replace('{uid}', uid);
}

/**
 * Enforces that unsupported MCP fields (`notes`, non-default `priority`) are
 * never silently discarded on writes to Android's `scheduleBlocks` schema.
 */
export function assertSupportedScheduleBlockFields(input: {
  notes?: string | null;
  priority?: 'low' | 'medium' | 'high';
}): void {
  if (typeof input.notes === 'string' && input.notes.trim().length > 0) {
    throw new UnsupportedSchemaFieldError(
      'notes',
      '"notes" is not supported by the MyPlan Android scheduleBlocks Firestore schema and cannot be persisted. Omit "notes" or pass null.',
    );
  }
  if (input.priority !== undefined && input.priority !== 'medium') {
    throw new UnsupportedSchemaFieldError(
      'priority',
      `"priority" value "${input.priority}" is not supported by the MyPlan Android scheduleBlocks Firestore schema and cannot be persisted. Omit "priority" or use default "medium".`,
    );
  }
}

/** Formats duration in minutes to a compact 1..40 char label matching `firestore.rules`. */
export function formatDurationLabel(durationMinutes: number): string {
  const safe = Math.max(1, Math.trunc(durationMinutes));
  const hours = Math.floor(safe / 60);
  const mins = safe % 60;
  if (hours === 0) return `${mins}m`;
  if (mins === 0) return `${hours}h`;
  return `${hours}h ${mins}m`;
}

/**
 * Builds a create payload strictly matching `firestore.rules` for
 * `users/{uid}/scheduleBlocks/{blockId}`:
 * - Rejects unsupported non-empty `notes` and non-default `priority`.
 * - Includes required `userId`, `createdAt`, `updatedAt`.
 * - Omits nullable optional fields (rules reject explicit `null` values!).
 * - Uses verified 24-hour `HH:mm` and ISO `YYYY-MM-DD` formats.
 */
export function buildScheduleBlockCreatePayload(
  uid: string,
  input: CreateActivityInput,
  sortOrder = 0,
  overrideSegment?: Pick<SplitScheduleSegment, 'periodName' | 'startTime' | 'endTime'>,
): FirestoreDocPayload {
  assertSupportedScheduleBlockFields(input);
  const startMinutes = Math.max(0, Math.min(1439, input.startMinutes));
  const endMinutes = Math.min(1440, startMinutes + input.durationMinutes);
  const executionStatus = mapActivityStatusToExecutionStatus(input.status);
  const payload: FirestoreDocPayload = {
    userId: uid,
    dateKey: input.date.trim().slice(0, 20),
    periodName: overrideSegment?.periodName ?? derivePeriodName(startMinutes),
    startTime: overrideSegment?.startTime ?? minutesToHHmm(startMinutes),
    endTime: overrideSegment?.endTime ?? minutesToHHmm(endMinutes),
    label: (input.title.trim() || 'Activity').slice(0, 140),
    fillHex: normalizeFillHex(DEFAULT_FILL_HEX),
    iconKey: (input.category?.trim() || DEFAULT_ICON_KEY).slice(0, 120),
    completed: executionStatus === 'COMPLETED',
    sortOrder: Math.max(0, Math.min(10000, Math.trunc(sortOrder))),
    executionStatus,
    focusElapsedMs: 0,
    focusPaused: false,
    startPromptSent: false,
    endPromptSent: false,
    manualFocus: false,
    createdAt: SERVER_TIMESTAMP_SENTINEL,
    updatedAt: SERVER_TIMESTAMP_SENTINEL,
  };

  const goalId = sanitizeOptionalFirestoreDocId(input.goalId);
  if (goalId) payload['goalId'] = goalId;

  return payload;
}

/**
 * Builds an update payload strictly matching `firestore.rules` for
 * `users/{uid}/scheduleBlocks/{blockId}`:
 * - NEVER touches immutable `userId` or `createdAt`.
 * - Sets cleared optional strings to DELETE_FIELD_SENTINEL (mapped to FieldValue.delete()).
 * - Always refreshes `updatedAt` with serverTimestamp().
 */
export function buildScheduleBlockUpdatePayload(
  input: UpdateActivityInput,
  existing: Record<string, unknown>,
): FirestoreDocPayload {
  assertSupportedScheduleBlockFields(input);
  const payload: FirestoreDocPayload = {
    updatedAt: SERVER_TIMESTAMP_SENTINEL,
  };

  if (input.date !== undefined) {
    payload['dateKey'] = input.date.trim().slice(0, 20);
  }
  if (input.title !== undefined) {
    payload['label'] = (input.title.trim() || 'Activity').slice(0, 140);
  }
  if (input.category !== undefined) {
    payload['iconKey'] = (input.category?.trim() || DEFAULT_ICON_KEY).slice(0, 120);
  }

  const baseStart =
    typeof existing['startTime'] === 'string'
      ? parseTimeToMinutes(existing['startTime'], 480)
      : 480;
  const baseEnd =
    typeof existing['endTime'] === 'string'
      ? parseTimeToMinutes(existing['endTime'], baseStart + 60)
      : baseStart + 60;
  const baseDuration = Math.max(5, baseEnd - baseStart);

  if (input.startMinutes !== undefined || input.durationMinutes !== undefined) {
    const startMinutes = input.startMinutes ?? baseStart;
    const durationMinutes = input.durationMinutes ?? baseDuration;
    const endMinutes = Math.min(1440, startMinutes + durationMinutes);
    payload['periodName'] = derivePeriodName(startMinutes);
    payload['startTime'] = minutesToHHmm(startMinutes);
    payload['endTime'] = minutesToHHmm(endMinutes);
  }

  if (input.status !== undefined) {
    const executionStatus = mapActivityStatusToExecutionStatus(input.status);
    payload['executionStatus'] = executionStatus;
    payload['completed'] = executionStatus === 'COMPLETED';
  }

  if (input.goalId !== undefined) {
    const cleaned = sanitizeOptionalFirestoreDocId(input.goalId);
    payload['goalId'] = cleaned ?? DELETE_FIELD_SENTINEL;
  }

  return payload;
}

/**
 * Builds a create payload strictly matching `firestore.rules` for
 * `users/{uid}/upcomingActivities/{activityId}`:
 * - Omits nullable optional fields (`activityId`, `scheduledActivityId`, null `goalId`).
 * - Links back to the primary created scheduleBlock via `linkedBlockId`.
 */
export function buildUpcomingActivityCreatePayload(
  uid: string,
  input: CreateActivityInput,
  linkedBlockId: string,
  sortOrder = 0,
): FirestoreDocPayload {
  assertSupportedScheduleBlockFields(input);
  const executionStatus = mapActivityStatusToExecutionStatus(input.status);
  const isCompleted = executionStatus === 'COMPLETED';
  const payload: FirestoreDocPayload = {
    userId: uid,
    dateKey: input.date.trim().slice(0, 20),
    title: (input.title.trim() || 'Activity').slice(0, 160),
    durationLabel: formatDurationLabel(input.durationMinutes),
    progressFraction: isCompleted ? 1 : 0,
    fillHex: normalizeFillHex(DEFAULT_FILL_HEX),
    iconKey: (input.category?.trim() || DEFAULT_ICON_KEY).slice(0, 120),
    completed: isCompleted,
    linkedBlockId: sanitizeFirestoreDocId(linkedBlockId),
    sortOrder: Math.max(0, Math.min(10000, Math.trunc(sortOrder))),
    createdAt: SERVER_TIMESTAMP_SENTINEL,
    updatedAt: SERVER_TIMESTAMP_SENTINEL,
  };

  const goalId = sanitizeOptionalFirestoreDocId(input.goalId);
  if (goalId) payload['goalId'] = goalId;

  return payload;
}

/**
 * Builds an update payload strictly matching `firestore.rules` for
 * `users/{uid}/upcomingActivities/{activityId}`:
 * - NEVER touches immutable `userId` or `createdAt`.
 * - Uses DELETE_FIELD_SENTINEL when clearing optional `goalId`.
 */
export function buildUpcomingActivityUpdatePayload(
  input: UpdateActivityInput,
  existingBlock: Record<string, unknown>,
  options?: { updateDurationLabel?: boolean },
): FirestoreDocPayload {
  assertSupportedScheduleBlockFields(input);
  const payload: FirestoreDocPayload = {
    updatedAt: SERVER_TIMESTAMP_SENTINEL,
  };

  if (input.date !== undefined) {
    payload['dateKey'] = input.date.trim().slice(0, 20);
  }
  if (input.title !== undefined) {
    payload['title'] = (input.title.trim() || 'Activity').slice(0, 160);
  }
  if (input.category !== undefined) {
    payload['iconKey'] = (input.category?.trim() || DEFAULT_ICON_KEY).slice(0, 120);
  }

  if (
    options?.updateDurationLabel !== false &&
    (input.startMinutes !== undefined || input.durationMinutes !== undefined)
  ) {
    const baseStart =
      typeof existingBlock['startTime'] === 'string'
        ? parseTimeToMinutes(existingBlock['startTime'], 480)
        : 480;
    const baseEnd =
      typeof existingBlock['endTime'] === 'string'
        ? parseTimeToMinutes(existingBlock['endTime'], baseStart + 60)
        : baseStart + 60;
    const baseDuration = Math.max(5, baseEnd - baseStart);
    const startMinutes = input.startMinutes ?? baseStart;
    const durationMinutes = input.durationMinutes ?? baseDuration;
    const endMinutes = Math.min(1440, startMinutes + durationMinutes);
    payload['durationLabel'] = formatDurationLabel(Math.max(1, endMinutes - startMinutes));
  }

  if (input.status !== undefined) {
    const isCompleted = mapActivityStatusToExecutionStatus(input.status) === 'COMPLETED';
    payload['completed'] = isCompleted;
    payload['progressFraction'] = isCompleted ? 1 : 0;
  }

  if (input.goalId !== undefined) {
    const cleaned = sanitizeOptionalFirestoreDocId(input.goalId);
    payload['goalId'] = cleaned ?? DELETE_FIELD_SENTINEL;
  }

  return payload;
}

export function decodeUserProfile(
  uid: string,
  profileData: Record<string, unknown> | null,
  settingsData: Record<string, unknown> | null,
  authEmail: string | null = null,
  explicitTimezone: string = DEFAULT_USER_TIMEZONE,
): UserProfileRecord | null {
  if (!profileData && !settingsData) return null;
  if (profileData?.['userId'] && profileData['userId'] !== uid) {
    throw new Error('Cross-user Firestore document detected in users/{uid}.');
  }
  const bedtime =
    typeof settingsData?.['bedtimeMins'] === 'number'
      ? Math.min(1440, Math.max(0, Math.trunc(settingsData['bedtimeMins'])))
      : DEFAULT_BEDTIME_MINS;
  return {
    uid,
    displayName: typeof profileData?.['username'] === 'string' ? profileData['username'] : null,
    // Email comes strictly from verified Firebase/Google OAuth identity, never Firestore or caller input.
    email: authEmail,
    // Explicit per-user IANA timezone; never inferred from settings/main.locationName.
    timezone: explicitTimezone,
    dayStartMinutes: DEFAULT_DAY_START_MINS,
    dayEndMinutes: bedtime,
    updatedAt: timestampToIso(settingsData?.['updatedAt'] ?? profileData?.['updatedAt']),
  };
}

export function decodeGoalItem(uid: string, docId: string, data: Record<string, unknown>): GoalRecord {
  if (data['userId'] && data['userId'] !== uid) {
    throw new Error(`Cross-user Firestore document detected in goals/${docId}.`);
  }
  const percent = typeof data['percent'] === 'number' ? data['percent'] : 0;
  return {
    id: docId,
    uid,
    title: typeof data['title'] === 'string' ? data['title'] : 'Goal',
    description: null,
    category: typeof data['iconKey'] === 'string' ? data['iconKey'] : null,
    status: percent >= 100 ? 'completed' : 'active',
    targetDate: null,
    progressPercent: percent,
    updatedAt: timestampToIso(data['updatedAt']),
  };
}

export function decodeScheduleBlock(
  uid: string,
  docId: string,
  data: Record<string, unknown>,
): ActivityRecord {
  if (data['userId'] && data['userId'] !== uid) {
    throw new Error(`Cross-user Firestore document detected in scheduleBlocks/${docId}.`);
  }
  const startMinutes =
    typeof data['startTime'] === 'string' ? parseTimeToMinutes(data['startTime'], 480) : 480;
  const endMinutes =
    typeof data['endTime'] === 'string'
      ? parseTimeToMinutes(data['endTime'], startMinutes + 60)
      : startMinutes + 60;
  const durationMinutes = Math.max(5, endMinutes > startMinutes ? endMinutes - startMinutes : 30);
  const completed = Boolean(data['completed']);
  const executionStatus =
    typeof data['executionStatus'] === 'string' ? data['executionStatus'] : 'SCHEDULED';
  const createdAt = timestampToIso(data['createdAt']) ?? new Date(0).toISOString();
  const updatedAt = timestampToIso(data['updatedAt']) ?? createdAt;

  return {
    id: docId,
    uid,
    goalId: typeof data['goalId'] === 'string' ? data['goalId'] : null,
    title: typeof data['label'] === 'string' ? data['label'] : 'Activity',
    notes: null, // scheduleBlocks in MyPlan Android has no notes/description field
    date: typeof data['dateKey'] === 'string' ? data['dateKey'] : '',
    startMinutes,
    durationMinutes,
    status: mapExecutionStatusToActivityStatus(executionStatus, completed),
    priority: 'medium', // scheduleBlocks in MyPlan Android has no priority field
    category: typeof data['iconKey'] === 'string' ? data['iconKey'] : null,
    createdAt,
    updatedAt,
    syncVersion: 1, // Android Firestore does not persist a syncVersion counter
  };
}
