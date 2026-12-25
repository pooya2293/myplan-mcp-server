import { z } from 'zod';
import { isValidIanaTimezone } from '../preferences/timezoneStore.js';

const DateRegex = /^\d{4}-\d{2}-\d{2}$/;

export const IsoDateSchema = z
  .string()
  .regex(DateRegex, 'Date must be in YYYY-MM-DD format.')
  .refine((val) => {
    const d = new Date(`${val}T00:00:00Z`);
    return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === val;
  }, 'Date must be a valid calendar date.');

export const IanaTimezoneSchema = z
  .string()
  .trim()
  .min(1, 'Timezone is required.')
  .max(64, 'Timezone must be at most 64 characters.')
  .refine(isValidIanaTimezone, 'Timezone must be a valid IANA timezone (e.g., Asia/Tehran, UTC).');

export const MinutesFromMidnightSchema = z.number().int().min(0).max(1439);
export const DurationMinutesSchema = z.number().int().min(5).max(1440);

/**
 * Strictly matches verified Android `firestore.rules` `executionStatus` enum:
 *   planned -> SCHEDULED
 *   in_progress -> IN_PROGRESS
 *   completed -> COMPLETED
 *   skipped -> MISSED
 * Unsupported `cancelled` status is intentionally excluded; use `delete_activity` instead.
 */
export const ActivityStatusSchema = z.enum([
  'planned',
  'in_progress',
  'completed',
  'skipped',
]);

export const PrioritySchema = z.enum(['low', 'medium', 'high']);

export const IdempotencyKeySchema = z
  .string()
  .min(8, 'idempotencyKey must be at least 8 characters.')
  .max(128, 'idempotencyKey must be at most 128 characters.')
  .regex(/^[A-Za-z0-9\-_:.]+$/, 'idempotencyKey contains invalid characters.');

// Note: `.strict()` rejects any unexpected caller-supplied fields such as `uid`, `userId`, or `email`
// so callers cannot attempt to impersonate or target another user.

export const GetUserProfileInputSchema = z.object({}).strict();

export const SetUserTimezoneInputSchema = z
  .object({
    timezone: IanaTimezoneSchema,
    idempotencyKey: IdempotencyKeySchema,
  })
  .strict();

export const GetGoalsInputSchema = z
  .object({
    status: z.string().min(1).max(40).optional(),
    limit: z.number().int().min(1).max(100).default(50),
  })
  .strict();

export const GetActivitiesInputSchema = z
  .object({
    dateFrom: IsoDateSchema.optional(),
    dateTo: IsoDateSchema.optional(),
    status: ActivityStatusSchema.optional(),
    goalId: z.string().min(1).max(128).optional(),
    limit: z.number().int().min(1).max(200).default(100),
  })
  .strict()
  .refine(
    (v) => !v.dateFrom || !v.dateTo || v.dateFrom <= v.dateTo,
    'dateFrom must be on or before dateTo.',
  );

export const GetDailyScheduleInputSchema = z
  .object({
    date: IsoDateSchema,
  })
  .strict();

export const GetWeeklyScheduleInputSchema = z
  .object({
    weekStartDate: IsoDateSchema,
  })
  .strict();

export const GetStatisticsInputSchema = z
  .object({
    dateFrom: IsoDateSchema,
    dateTo: IsoDateSchema,
  })
  .strict()
  .refine((v) => v.dateFrom <= v.dateTo, 'dateFrom must be on or before dateTo.');

export const FindFreeTimeInputSchema = z
  .object({
    date: IsoDateSchema,
    minDurationMinutes: z.number().int().min(10).max(480).default(30),
    dayStartMinutes: MinutesFromMidnightSchema.optional(),
    dayEndMinutes: z.number().int().min(1).max(1440).optional(),
  })
  .strict()
  .refine(
    (v) =>
      v.dayStartMinutes === undefined ||
      v.dayEndMinutes === undefined ||
      v.dayStartMinutes < v.dayEndMinutes,
    'dayStartMinutes must be earlier than dayEndMinutes.',
  );

function validateSupportedActivityFields(
  value: { notes?: string | null; priority?: 'low' | 'medium' | 'high' },
  ctx: z.RefinementCtx,
): void {
  if (typeof value.notes === 'string' && value.notes.trim().length > 0) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['notes'],
      message:
        '"notes" is not supported by the MyPlan Android scheduleBlocks Firestore schema and cannot be persisted. Omit "notes" or pass null.',
    });
  }
  if (value.priority !== undefined && value.priority !== 'medium') {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['priority'],
      message: `"priority" value "${value.priority}" is not supported by the MyPlan Android scheduleBlocks Firestore schema and cannot be persisted. Omit "priority" or use default "medium".`,
    });
  }
}

const ActivityPayloadFields = {
  goalId: z.string().min(1).max(128).nullable().optional(),
  title: z.string().trim().min(1).max(200),
  notes: z
    .string()
    .max(2000)
    .nullable()
    .optional()
    .describe(
      'Unsupported by the MyPlan Android scheduleBlocks schema. Non-empty values are rejected; omit or pass null.',
    ),
  date: IsoDateSchema,
  startMinutes: MinutesFromMidnightSchema,
  durationMinutes: DurationMinutesSchema,
  priority: PrioritySchema.optional()
    .default('medium')
    .describe(
      'Unsupported by the MyPlan Android scheduleBlocks schema. Only omitted or default "medium" is accepted; "low"/"high" are rejected.',
    ),
  category: z.string().trim().max(80).nullable().optional(),
  status: ActivityStatusSchema.optional().default('planned'),
};

export const CreateActivityInputSchema = z
  .object({
    ...ActivityPayloadFields,
    idempotencyKey: IdempotencyKeySchema,
  })
  .strict()
  .superRefine((v, ctx) => {
    if (v.startMinutes + v.durationMinutes > 1440) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['durationMinutes'],
        message: 'Activity must end at or before midnight (1440 minutes).',
      });
    }
    validateSupportedActivityFields(v, ctx);
  });

export const UpdateActivityInputSchema = z
  .object({
    activityId: z.string().min(1).max(128),
    title: z.string().trim().min(1).max(200).optional(),
    notes: z
      .string()
      .max(2000)
      .nullable()
      .optional()
      .describe(
        'Unsupported by the MyPlan Android scheduleBlocks schema. Non-empty values are rejected; omit or pass null.',
      ),
    date: IsoDateSchema.optional(),
    startMinutes: MinutesFromMidnightSchema.optional(),
    durationMinutes: DurationMinutesSchema.optional(),
    status: ActivityStatusSchema.optional(),
    priority: PrioritySchema.optional().describe(
      'Unsupported by the MyPlan Android scheduleBlocks schema. Only omitted or default "medium" is accepted; "low"/"high" are rejected.',
    ),
    category: z.string().trim().max(80).nullable().optional(),
    goalId: z.string().min(1).max(128).nullable().optional(),
    idempotencyKey: IdempotencyKeySchema,
  })
  .strict()
  .superRefine((v, ctx) => {
    if (
      v.startMinutes !== undefined &&
      v.durationMinutes !== undefined &&
      v.startMinutes + v.durationMinutes > 1440
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['durationMinutes'],
        message: 'Updated activity must end at or before midnight (1440 minutes).',
      });
    }
    validateSupportedActivityFields(v, ctx);
  });

export const DeleteActivityInputSchema = z
  .object({
    activityId: z.string().min(1).max(128),
    date: IsoDateSchema.optional(),
    idempotencyKey: IdempotencyKeySchema,
    confirmationId: z.string().min(1).max(128).optional(),
  })
  .strict();

const DailyPlanItemSchema = z
  .object(ActivityPayloadFields)
  .strict()
  .superRefine((v, ctx) => {
    if (v.startMinutes + v.durationMinutes > 1440) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['durationMinutes'],
        message: 'Each planned activity must end at or before midnight (1440 minutes).',
      });
    }
    validateSupportedActivityFields(v, ctx);
  });

export const CreateDailyPlanInputSchema = z
  .object({
    date: IsoDateSchema,
    summary: z.string().max(1000).nullable().optional(),
    activities: z.array(DailyPlanItemSchema).min(1).max(30),
    replaceExisting: z.boolean().default(false),
    idempotencyKey: IdempotencyKeySchema,
    confirmationId: z.string().min(1).max(128).optional(),
  })
  .strict();
