import type { FreeTimeSlot, UserStatisticsResult } from '../firebase/repository.js';
import { assertScope } from '../permissions/policy.js';
import {
  FindFreeTimeInputSchema,
  GetActivitiesInputSchema,
  GetDailyScheduleInputSchema,
  GetGoalsInputSchema,
  GetStatisticsInputSchema,
  GetUserProfileInputSchema,
  GetWeeklyScheduleInputSchema,
} from '../validation/schemas.js';
import type { ToolExecutionContext } from './types.js';

function addDays(dateStr: string, days: number): string {
  const date = new Date(`${dateStr}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

export async function runGetUserProfile(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'get_user_profile');
  GetUserProfileInputSchema.parse(rawInput ?? {});
  const profile = await ctx.deps.repository.getUserProfile(ctx.auth.firebaseUid);
  const explicitTimezone = await ctx.deps.timezones.get(ctx.auth.firebaseUid);
  if (!profile) {
    return {
      profile: null,
      email: ctx.auth.email,
      timezone: explicitTimezone,
    };
  }
  return {
    profile: {
      ...profile,
      // Email comes exclusively from verified Firebase/Google OAuth identity, never caller input.
      email: ctx.auth.email,
      // Explicit per-user IANA timezone (default: Asia/Tehran; never inferred from locationName).
      timezone: explicitTimezone,
    },
  };
}

export async function runGetGoals(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'get_goals');
  const input = GetGoalsInputSchema.parse(rawInput ?? {});
  const goals = await ctx.deps.repository.getGoals(ctx.auth.firebaseUid, input);
  return { goals, count: goals.length };
}

export async function runGetActivities(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'get_activities');
  const input = GetActivitiesInputSchema.parse(rawInput ?? {});
  const activities = await ctx.deps.repository.getActivities(ctx.auth.firebaseUid, input);
  return { activities, count: activities.length };
}

export async function runGetDailySchedule(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'get_daily_schedule');
  const input = GetDailyScheduleInputSchema.parse(rawInput);
  const [plan, activities] = await Promise.all([
    ctx.deps.repository.getDailyPlan(ctx.auth.firebaseUid, input.date),
    ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
      dateFrom: input.date,
      dateTo: input.date,
    }),
  ]);
  const sorted = [...activities].sort((a, b) => a.startMinutes - b.startMinutes);
  return { date: input.date, plan, activities: sorted };
}

export async function runGetWeeklySchedule(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'get_weekly_schedule');
  const input = GetWeeklyScheduleInputSchema.parse(rawInput);
  const weekEndDate = addDays(input.weekStartDate, 6);
  const activities = await ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
    dateFrom: input.weekStartDate,
    dateTo: weekEndDate,
    limit: 200,
  });

  const days: Array<{ date: string; activities: typeof activities }> = [];
  for (let i = 0; i < 7; i += 1) {
    const date = addDays(input.weekStartDate, i);
    const dayItems = activities
      .filter((item) => item.date === date)
      .sort((a, b) => a.startMinutes - b.startMinutes);
    days.push({ date, activities: dayItems });
  }

  return {
    weekStartDate: input.weekStartDate,
    weekEndDate,
    days,
    totalActivities: activities.length,
  };
}

export async function runGetStatistics(
  rawInput: unknown,
  ctx: ToolExecutionContext,
): Promise<UserStatisticsResult> {
  assertScope(ctx.auth.scopes, 'get_statistics');
  const input = GetStatisticsInputSchema.parse(rawInput);
  const [activities, goals] = await Promise.all([
    ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
      dateFrom: input.dateFrom,
      dateTo: input.dateTo,
      limit: 200,
    }),
    ctx.deps.repository.getGoals(ctx.auth.firebaseUid, { status: 'active' }),
  ]);

  let completedActivities = 0;
  let plannedActivities = 0;
  let skippedActivities = 0;
  let totalPlannedMinutes = 0;
  let totalCompletedMinutes = 0;

  for (const act of activities) {
    totalPlannedMinutes += act.durationMinutes;
    if (act.status === 'completed') {
      completedActivities += 1;
      totalCompletedMinutes += act.durationMinutes;
    } else if (act.status === 'skipped') {
      skippedActivities += 1;
    } else {
      plannedActivities += 1;
    }
  }

  const counted = completedActivities + plannedActivities + skippedActivities;
  const completionRate = counted === 0 ? 0 : Math.round((completedActivities / counted) * 1000) / 10;

  return {
    rangeStart: input.dateFrom,
    rangeEnd: input.dateTo,
    totalActivities: counted,
    completedActivities,
    plannedActivities,
    skippedActivities,
    totalPlannedMinutes,
    totalCompletedMinutes,
    completionRate,
    activeGoalsCount: goals.length,
  };
}

export async function runFindFreeTime(rawInput: unknown, ctx: ToolExecutionContext) {
  assertScope(ctx.auth.scopes, 'find_free_time');
  const input = FindFreeTimeInputSchema.parse(rawInput);
  const [profile, activities] = await Promise.all([
    ctx.deps.repository.getUserProfile(ctx.auth.firebaseUid),
    ctx.deps.repository.getActivities(ctx.auth.firebaseUid, {
      dateFrom: input.date,
      dateTo: input.date,
    }),
  ]);

  const windowStart = input.dayStartMinutes ?? profile?.dayStartMinutes ?? 480; // 08:00
  const windowEnd = input.dayEndMinutes ?? profile?.dayEndMinutes ?? 1320; // 22:00

  const busy = activities
    .filter((a) => a.status !== 'skipped')
    .map((a) => ({
      start: Math.max(windowStart, a.startMinutes),
      end: Math.min(windowEnd, a.startMinutes + a.durationMinutes),
    }))
    .filter((interval) => interval.end > interval.start)
    .sort((a, b) => a.start - b.start);

  // Merge overlapping intervals
  const merged: Array<{ start: number; end: number }> = [];
  for (const interval of busy) {
    const prev = merged[merged.length - 1];
    if (!prev || interval.start > prev.end) {
      merged.push({ ...interval });
    } else {
      prev.end = Math.max(prev.end, interval.end);
    }
  }

  const freeSlots: FreeTimeSlot[] = [];
  let cursor = windowStart;
  for (const interval of merged) {
    if (interval.start - cursor >= input.minDurationMinutes) {
      freeSlots.push({
        date: input.date,
        startMinutes: cursor,
        endMinutes: interval.start,
        durationMinutes: interval.start - cursor,
      });
    }
    cursor = Math.max(cursor, interval.end);
  }
  if (windowEnd - cursor >= input.minDurationMinutes) {
    freeSlots.push({
      date: input.date,
      startMinutes: cursor,
      endMinutes: windowEnd,
      durationMinutes: windowEnd - cursor,
    });
  }

  return {
    date: input.date,
    windowStart,
    windowEnd,
    minDurationMinutes: input.minDurationMinutes,
    freeSlots,
  };
}
