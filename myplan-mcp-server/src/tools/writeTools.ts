import { assertScope, resolveEffectiveCategory } from '../permissions/policy.js';
import {
  CreateActivityInputSchema,
  CreateDailyPlanInputSchema,
  DeleteActivityInputSchema,
  SetUserTimezoneInputSchema,
  UpdateActivityInputSchema,
} from '../validation/schemas.js';
import type { ToolExecutionContext } from './types.js';

export async function runSetUserTimezone(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'set_user_timezone');
  const input = SetUserTimezoneInputSchema.parse(rawInput);
  const { idempotencyKey, timezone } = input;

  const { result, deduplicated } = await ctx.deps.idempotency.executeOnce({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'set_user_timezone',
    idempotencyKey,
    payload: { timezone },
    run: async () => ({
      uid: ctx.auth.firebaseUid,
      timezone: await ctx.deps.timezones.set(ctx.auth.firebaseUid, timezone),
    }),
  });

  return {
    ...result,
    deduplicated,
    permissionCategory: resolveEffectiveCategory('set_user_timezone', input),
  };
}

export async function runCreateActivity(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'create_activity');
  const input = CreateActivityInputSchema.parse(rawInput);
  const { idempotencyKey, ...payload } = input;

  const { result, deduplicated } = await ctx.deps.idempotency.executeOnce({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'create_activity',
    idempotencyKey,
    payload,
    run: () => ctx.deps.repository.createActivity(ctx.auth.firebaseUid, payload),
  });

  return {
    activity: result,
    deduplicated,
    permissionCategory: resolveEffectiveCategory('create_activity', input),
  };
}

function formatMinutes(minutes: number): string {
  const hh = Math.floor(minutes / 60);
  const mm = minutes % 60;
  return `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}`;
}

export async function runUpdateActivity(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'update_activity');
  const input = UpdateActivityInputSchema.parse(rawInput);
  const { idempotencyKey, ...payload } = input;
  const effectiveCategory = resolveEffectiveCategory('update_activity', input);

  const { result, deduplicated } = await ctx.deps.idempotency.executeOnce({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'update_activity',
    idempotencyKey,
    payload,
    run: () => ctx.deps.repository.updateActivity(ctx.auth.firebaseUid, payload),
  });

  return {
    activity: result,
    deduplicated,
    permissionCategory: effectiveCategory,
  };
}

export async function runDeleteActivity(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'delete_activity');
  const input = DeleteActivityInputSchema.parse(rawInput);
  const { idempotencyKey, confirmationId, ...payload } = input;
  const effectiveCategory = resolveEffectiveCategory('delete_activity', input);

  // Verify target exists strictly under the authenticated user before creating a challenge,
  // so the user sees the exact activity being permanently deleted.
  const userActivities = await ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
    ...(payload.date ? { dateFrom: payload.date, dateTo: payload.date } : {}),
    limit: 200,
  });
  const targetActivity = userActivities.find((item) => item.id === payload.activityId);

  const targetTitle = targetActivity
    ? `${targetActivity.title} (${formatMinutes(targetActivity.startMinutes)}–${formatMinutes(targetActivity.startMinutes + targetActivity.durationMinutes)})`
    : payload.activityId;
  const targetDate = targetActivity?.date ?? payload.date;

  const summary = targetDate
    ? `Permanently delete "${targetTitle}" on ${targetDate} and its linked schedule records.`
    : `Permanently delete "${targetTitle}" and its linked schedule records.`;

  // Permanent deletion ALWAYS requires an explicit, single-use user-approved confirmationId.
  await ctx.deps.confirmations.requireOrConsume({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'delete_activity',
    canonicalPayload: payload,
    confirmationId,
    summary,
    details: {
      operationTitle: 'Permanently Delete Activity',
      actionType: 'delete_activity',
      targetLabel: targetTitle,
      ...(targetDate ? { targetDate } : {}),
      targetId: payload.activityId,
      consequences: [
        'This activity and any linked split AM/PM blocks will be permanently deleted.',
        'Linked upcoming and scheduled activity instances for this block will also be removed.',
        'Goal templates are preserved. This action cannot be undone.',
      ],
    },
  });

  const { result, deduplicated } = await ctx.deps.idempotency.executeOnce({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'delete_activity',
    idempotencyKey,
    payload,
    run: () => ctx.deps.repository.deleteActivity(ctx.auth.firebaseUid, payload),
  });

  return {
    ...result,
    deduplicated,
    permissionCategory: effectiveCategory,
  };
}

export async function runCreateDailyPlan(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'create_daily_plan');
  const input = CreateDailyPlanInputSchema.parse(rawInput);
  const { idempotencyKey, confirmationId, ...payload } = input;
  const effectiveCategory = resolveEffectiveCategory('create_daily_plan', input);

  if (effectiveCategory === 'HIGH_IMPACT') {
    const existingForDate = await ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
      dateFrom: payload.date,
      dateTo: payload.date,
      limit: 200,
    });
    const affectedCount = existingForDate.length;
    const newActivityCount = payload.activities.length;
    const summary = `Replace ${affectedCount} existing scheduled item(s) on ${payload.date} with ${newActivityCount} new activities.`;

    await ctx.deps.confirmations.requireOrConsume({
      firebaseUid: ctx.auth.firebaseUid,
      toolName: 'create_daily_plan',
      canonicalPayload: payload,
      confirmationId,
      summary,
      details: {
        operationTitle: 'Replace Daily Plan',
        actionType: 'create_daily_plan',
        targetLabel: `Schedule for ${payload.date}`,
        targetDate: payload.date,
        affectedCount,
        newActivityCount,
        consequences: [
          `All ${affectedCount} existing schedule blocks on ${payload.date} will be permanently deleted and replaced.`,
          'Linked upcoming and unreferenced scheduled activity records for that date will also be cleaned up.',
          'Activities on other dates and goal templates will not be modified.',
        ],
      },
    });
  }

  const { result, deduplicated } = await ctx.deps.idempotency.executeOnce({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'create_daily_plan',
    idempotencyKey,
    payload,
    run: () => ctx.deps.repository.createDailyPlan(ctx.auth.firebaseUid, payload),
  });

  return {
    ...result,
    deduplicated,
    permissionCategory: effectiveCategory,
  };
}
