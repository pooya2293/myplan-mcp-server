import { z } from 'zod';
import { ActivityStatusSchema, PrioritySchema } from '../validation/schemas.js';

export const PermissionCategorySchema = z.enum([
  'READ_ONLY',
  'SCHEDULING_WRITE',
  'HIGH_IMPACT',
]);

export const UserProfileRecordSchema = z.object({
  uid: z.string(),
  displayName: z.string().nullable(),
  email: z.string().nullable(),
  timezone: z.string(),
  dayStartMinutes: z.number().int(),
  dayEndMinutes: z.number().int(),
  updatedAt: z.string().nullable(),
});

export const GoalRecordSchema = z.object({
  id: z.string(),
  uid: z.string(),
  title: z.string(),
  description: z.string().nullable(),
  category: z.string().nullable(),
  status: z.string(),
  targetDate: z.string().nullable(),
  progressPercent: z.number().nullable(),
  updatedAt: z.string().nullable(),
});

export const ActivityRecordSchema = z.object({
  id: z.string(),
  uid: z.string(),
  goalId: z.string().nullable(),
  title: z.string(),
  notes: z.string().nullable(),
  date: z.string(),
  startMinutes: z.number().int(),
  durationMinutes: z.number().int(),
  status: ActivityStatusSchema,
  priority: PrioritySchema,
  category: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
  syncVersion: z.number().int(),
});

export const DailyPlanRecordSchema = z.object({
  id: z.string(),
  uid: z.string(),
  date: z.string(),
  summary: z.string().nullable(),
  activityIds: z.array(z.string()),
  createdAt: z.string(),
  updatedAt: z.string(),
  syncVersion: z.number().int(),
});

export const FreeTimeSlotSchema = z.object({
  date: z.string(),
  startMinutes: z.number().int(),
  endMinutes: z.number().int(),
  durationMinutes: z.number().int(),
});

function createToolOutputSchema<T extends z.ZodTypeAny>(toolName: string, dataSchema: T) {
  return z.object({
    ok: z.literal(true),
    tool: z.literal(toolName),
    permissionCategory: PermissionCategorySchema,
    deduplicated: z.boolean().optional(),
    data: dataSchema,
  });
}

export const TOOL_OUTPUT_SCHEMAS = {
  get_user_profile: createToolOutputSchema(
    'get_user_profile',
    z.object({
      profile: UserProfileRecordSchema.nullable(),
      email: z.string().optional(),
      timezone: z.string().optional(),
    }),
  ),

  get_goals: createToolOutputSchema(
    'get_goals',
    z.object({
      goals: z.array(GoalRecordSchema),
      count: z.number().int().min(0),
    }),
  ),

  get_activities: createToolOutputSchema(
    'get_activities',
    z.object({
      activities: z.array(ActivityRecordSchema),
      count: z.number().int().min(0),
    }),
  ),

  get_daily_schedule: createToolOutputSchema(
    'get_daily_schedule',
    z.object({
      date: z.string(),
      plan: DailyPlanRecordSchema.nullable(),
      activities: z.array(ActivityRecordSchema),
    }),
  ),

  get_weekly_schedule: createToolOutputSchema(
    'get_weekly_schedule',
    z.object({
      weekStartDate: z.string(),
      weekEndDate: z.string(),
      days: z.array(
        z.object({
          date: z.string(),
          activities: z.array(ActivityRecordSchema),
        }),
      ),
      totalActivities: z.number().int().min(0),
    }),
  ),

  get_statistics: createToolOutputSchema(
    'get_statistics',
    z.object({
      rangeStart: z.string(),
      rangeEnd: z.string(),
      totalActivities: z.number().int().min(0),
      completedActivities: z.number().int().min(0),
      plannedActivities: z.number().int().min(0),
      skippedActivities: z.number().int().min(0),
      totalPlannedMinutes: z.number().int().min(0),
      totalCompletedMinutes: z.number().int().min(0),
      completionRate: z.number().min(0).max(100),
      activeGoalsCount: z.number().int().min(0),
    }),
  ),

  find_free_time: createToolOutputSchema(
    'find_free_time',
    z.object({
      date: z.string(),
      windowStart: z.number().int().min(0).max(1440),
      windowEnd: z.number().int().min(0).max(1440),
      minDurationMinutes: z.number().int().min(1),
      freeSlots: z.array(FreeTimeSlotSchema),
    }),
  ),

  set_user_timezone: createToolOutputSchema(
    'set_user_timezone',
    z.object({
      uid: z.string(),
      timezone: z.string(),
      deduplicated: z.boolean(),
      permissionCategory: PermissionCategorySchema,
    }),
  ),

  create_activity: createToolOutputSchema(
    'create_activity',
    z.object({
      activity: ActivityRecordSchema,
      deduplicated: z.boolean(),
      permissionCategory: PermissionCategorySchema,
    }),
  ),

  update_activity: createToolOutputSchema(
    'update_activity',
    z.object({
      activity: ActivityRecordSchema,
      deduplicated: z.boolean(),
      permissionCategory: PermissionCategorySchema,
    }),
  ),

  delete_activity: createToolOutputSchema(
    'delete_activity',
    z.object({
      deletedActivityId: z.string(),
      deletedBlockIds: z.array(z.string()),
      deletedUpcomingActivityIds: z.array(z.string()),
      deletedScheduledActivityIds: z.array(z.string()),
      deduplicated: z.boolean(),
      permissionCategory: PermissionCategorySchema,
    }),
  ),

  create_daily_plan: createToolOutputSchema(
    'create_daily_plan',
    z.object({
      plan: DailyPlanRecordSchema,
      activities: z.array(ActivityRecordSchema),
      replacedCount: z.number().int().min(0),
      deduplicated: z.boolean(),
      permissionCategory: PermissionCategorySchema,
    }),
  ),
} as const;
