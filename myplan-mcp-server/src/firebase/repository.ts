/**
 * Canonical domain DTOs returned by MCP tools.
 * Field translation between these DTOs and the existing Android Firestore
 * schema happens exclusively inside FirestoreMyPlanRepository / myplanCodec.ts.
 */

export interface UserProfileRecord {
  uid: string;
  displayName: string | null;
  /** Obtained exclusively from verified Firebase/Google OAuth identity, never from Firestore or caller input. */
  email: string | null;
  /** Explicit per-user IANA timezone (initial default: Asia/Tehran; never inferred from locationName). */
  timezone: string;
  dayStartMinutes: number;
  dayEndMinutes: number;
  updatedAt: string | null;
}

export interface GoalRecord {
  id: string;
  uid: string;
  title: string;
  description: string | null;
  category: string | null;
  status: string;
  targetDate: string | null;
  progressPercent: number | null;
  updatedAt: string | null;
}

/**
 * Strictly mirrors verified Android `firestore.rules` `executionStatus` enum:
 *   planned -> SCHEDULED
 *   in_progress -> IN_PROGRESS
 *   completed -> COMPLETED
 *   skipped -> MISSED
 * Note: Android has NO `cancelled` status; removal is an explicit hard delete via delete_activity.
 */
export type ActivityStatus = 'planned' | 'in_progress' | 'completed' | 'skipped';

export interface ActivityRecord {
  id: string;
  uid: string;
  goalId: string | null;
  title: string;
  notes: string | null;
  date: string; // YYYY-MM-DD (verified from LocalDate.now().toString())
  startMinutes: number; // minutes from midnight (0..1439)
  durationMinutes: number; // positive integer
  status: ActivityStatus;
  priority: 'low' | 'medium' | 'high';
  category: string | null;
  createdAt: string;
  updatedAt: string;
  syncVersion: number;
}

export interface DailyPlanRecord {
  id: string;
  uid: string;
  date: string; // YYYY-MM-DD
  summary: string | null;
  activityIds: string[];
  createdAt: string;
  updatedAt: string;
  syncVersion: number;
}

export interface ActivityFilter {
  dateFrom?: string;
  dateTo?: string;
  status?: ActivityStatus;
  goalId?: string;
  limit?: number;
}

export interface CreateActivityInput {
  goalId?: string | null;
  title: string;
  notes?: string | null;
  date: string;
  startMinutes: number;
  durationMinutes: number;
  priority?: 'low' | 'medium' | 'high';
  category?: string | null;
  status?: ActivityStatus;
}

export interface UpdateActivityInput {
  activityId: string;
  title?: string;
  notes?: string | null;
  date?: string;
  startMinutes?: number;
  durationMinutes?: number;
  status?: ActivityStatus;
  priority?: 'low' | 'medium' | 'high';
  category?: string | null;
  goalId?: string | null;
}

export interface DeleteActivityInput {
  activityId: string;
  date?: string;
}

export interface DeleteActivityResult {
  deletedActivityId: string;
  deletedBlockIds: string[];
  deletedUpcomingActivityIds: string[];
  deletedScheduledActivityIds: string[];
}

export interface CreateDailyPlanInput {
  date: string;
  summary?: string | null;
  activities: CreateActivityInput[];
  replaceExisting: boolean;
}

export interface UserStatisticsResult {
  rangeStart: string;
  rangeEnd: string;
  totalActivities: number;
  completedActivities: number;
  plannedActivities: number;
  skippedActivities: number;
  totalPlannedMinutes: number;
  totalCompletedMinutes: number;
  completionRate: number;
  activeGoalsCount: number;
}

export interface FreeTimeSlot {
  date: string;
  startMinutes: number;
  endMinutes: number;
  durationMinutes: number;
}

/**
 * Every method strictly requires an authenticated Firebase UID supplied by the
 * server's OAuth 2.1 verification middleware — never from tool caller input.
 */
export interface MyPlanRepository {
  getUserProfile(uid: string): Promise<UserProfileRecord | null>;
  getGoals(uid: string, options?: { status?: string; limit?: number }): Promise<GoalRecord[]>;
  getActivities(uid: string, filter?: ActivityFilter): Promise<ActivityRecord[]>;
  getDailyPlan(uid: string, date: string): Promise<DailyPlanRecord | null>;
  createActivity(uid: string, input: CreateActivityInput): Promise<ActivityRecord>;
  updateActivity(uid: string, input: UpdateActivityInput): Promise<ActivityRecord>;
  deleteActivity(uid: string, input: DeleteActivityInput): Promise<DeleteActivityResult>;
  createDailyPlan(uid: string, input: CreateDailyPlanInput): Promise<{
    plan: DailyPlanRecord;
    activities: ActivityRecord[];
    replacedCount: number;
  }>;
}

export class EntityNotFoundError extends Error {
  public readonly code = 'NOT_FOUND';
  constructor(entity: string, id: string) {
    super(`${entity} "${id}" was not found for the authenticated user.`);
    this.name = 'EntityNotFoundError';
  }
}

export class OwnershipViolationError extends Error {
  public readonly code = 'FORBIDDEN_OWNERSHIP';
  constructor(message = 'Access denied: resource does not belong to the authenticated user.') {
    super(message);
    this.name = 'OwnershipViolationError';
  }
}

export class UnsupportedSchemaFieldError extends Error {
  public readonly code = 'UNSUPPORTED_SCHEMA_FIELD';
  constructor(public readonly field: string, message: string) {
    super(message);
    this.name = 'UnsupportedSchemaFieldError';
  }
}
