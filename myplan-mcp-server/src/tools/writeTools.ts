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
      timezone: ctx.deps.timezones.set(ctx.auth.firebaseUid, timezone),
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

export async function runUpdateActivity(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'update_activity');
  const input = UpdateActivityInputSchema.parse(rawInput);
  const { idempotencyKey, confirmationId: _unusedConfirmation, ...payload } = input;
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

  // Permanent deletion ALWAYS requires an explicit, single-use user-approved confirmationId.
  ctx.deps.confirmations.requireOrConsume({
    firebaseUid: ctx.auth.firebaseUid,
    toolName: 'delete_activity',
    canonicalPayload: payload,
    confirmationId,
    summary: payload.date
      ? `Permanently delete activity "${payload.activityId}" on ${payload.date} and any linked schedule records`
      : `Permanently delete activity "${payload.activityId}" and any linked schedule records`,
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
    ctx.deps.confirmations.requireOrConsume({
      firebaseUid: ctx.auth.firebaseUid,
      toolName: 'create_daily_plan',
      canonicalPayload: payload,
      confirmationId,
      summary: `Replace existing daily schedule for ${payload.date} with ${payload.activities.length} activities`,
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
