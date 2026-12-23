import crypto from 'node:crypto';
import {
  EntityNotFoundError,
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
} from '../../src/firebase/repository.js';

/**
 * In-memory test double implementing MyPlanRepository strictly for automated tests.
 * Never used in production runtime.
 */
export class FakeMyPlanRepository implements MyPlanRepository {
  public profiles = new Map<string, UserProfileRecord>();
  public goals = new Map<string, GoalRecord[]>();
  public activities = new Map<string, ActivityRecord[]>();
  public dailyPlans = new Map<string, DailyPlanRecord[]>();
  public createActivityCalls = 0;

  seedUser(profile: UserProfileRecord, goals: GoalRecord[] = [], activities: ActivityRecord[] = []) {
    this.profiles.set(profile.uid, { ...profile });
    this.goals.set(profile.uid, goals.map((g) => ({ ...g })));
    this.activities.set(profile.uid, activities.map((a) => ({ ...a })));
    this.dailyPlans.set(profile.uid, []);
  }

  async getUserProfile(uid: string): Promise<UserProfileRecord | null> {
    const profile = this.profiles.get(uid);
    return profile ? { ...profile } : null;
  }

  async getGoals(uid: string, options?: { status?: string; limit?: number }): Promise<GoalRecord[]> {
    const items = (this.goals.get(uid) ?? []).filter((g) =>
      options?.status ? g.status === options.status : true,
    );
    return items.slice(0, options?.limit ?? 50).map((g) => ({ ...g }));
  }

  async getActivities(uid: string, filter?: ActivityFilter): Promise<ActivityRecord[]> {
    const items = (this.activities.get(uid) ?? []).filter((a) => {
      if (filter?.dateFrom && a.date < filter.dateFrom) return false;
      if (filter?.dateTo && a.date > filter.dateTo) return false;
      if (filter?.status && a.status !== filter.status) return false;
      if (filter?.goalId && a.goalId !== filter.goalId) return false;
      return true;
    });
    return items.slice(0, filter?.limit ?? 100).map((a) => ({ ...a }));
  }

  async getDailyPlan(uid: string, date: string): Promise<DailyPlanRecord | null> {
    const plan = (this.dailyPlans.get(uid) ?? []).find((p) => p.date === date);
    return plan ? { ...plan, activityIds: [...plan.activityIds] } : null;
  }

  async createActivity(uid: string, input: CreateActivityInput): Promise<ActivityRecord> {
    this.createActivityCalls += 1;
    const now = new Date().toISOString();
    const record: ActivityRecord = {
      id: `act_${crypto.randomUUID()}`,
      uid,
      goalId: input.goalId ?? null,
      title: input.title,
      notes: input.notes ?? null,
      date: input.date,
      startMinutes: input.startMinutes,
      durationMinutes: input.durationMinutes,
      status: input.status ?? 'planned',
      priority: input.priority ?? 'medium',
      category: input.category ?? null,
      createdAt: now,
      updatedAt: now,
      syncVersion: 1,
    };
    const list = this.activities.get(uid) ?? [];
    list.push(record);
    this.activities.set(uid, list);
    return { ...record };
  }

  async updateActivity(uid: string, input: UpdateActivityInput): Promise<ActivityRecord> {
    const list = this.activities.get(uid) ?? [];
    const target = list.find((item) => item.id === input.activityId && item.uid === uid);
    if (!target) {
      throw new EntityNotFoundError('Activity', input.activityId);
    }

    if (input.title !== undefined) target.title = input.title;
    if (input.notes !== undefined) target.notes = input.notes;
    if (input.date !== undefined) target.date = input.date;
    if (input.startMinutes !== undefined) target.startMinutes = input.startMinutes;
    if (input.durationMinutes !== undefined) target.durationMinutes = input.durationMinutes;
    if (input.status !== undefined) target.status = input.status;
    if (input.priority !== undefined) target.priority = input.priority;
    if (input.category !== undefined) target.category = input.category;
    if (input.goalId !== undefined) target.goalId = input.goalId;
    target.updatedAt = new Date().toISOString();
    target.syncVersion += 1;
    return { ...target };
  }

  async deleteActivity(uid: string, input: DeleteActivityInput): Promise<DeleteActivityResult> {
    const list = this.activities.get(uid) ?? [];
    const idx = list.findIndex(
      (item) =>
        item.id === input.activityId &&
        item.uid === uid &&
        (!input.date || item.date === input.date),
    );
    if (idx === -1) {
      throw new EntityNotFoundError('Activity', input.activityId);
    }
    const [removed] = list.splice(idx, 1);
    this.activities.set(uid, list);
    return {
      deletedActivityId: removed!.id,
      deletedBlockIds: [removed!.id],
      deletedUpcomingActivityIds: [],
      deletedScheduledActivityIds: [],
    };
  }

  async createDailyPlan(uid: string, input: CreateDailyPlanInput) {
    const list = this.activities.get(uid) ?? [];
    let replacedCount = 0;

    if (input.replaceExisting) {
      const remaining = list.filter((item) => {
        if (item.date === input.date) {
          replacedCount += 1;
          return false;
        }
        return true;
      });
      this.activities.set(uid, remaining);
    }

    const created: ActivityRecord[] = [];
    for (const item of input.activities) {
      created.push(await this.createActivity(uid, item));
    }

    const now = new Date().toISOString();
    const plans = this.dailyPlans.get(uid) ?? [];
    const existing = plans.find((p) => p.date === input.date);
    const plan: DailyPlanRecord = {
      id: existing?.id ?? `plan_${input.date}`,
      uid,
      date: input.date,
      summary: input.summary ?? null,
      activityIds: created.map((c) => c.id),
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      syncVersion: (existing?.syncVersion ?? 0) + 1,
    };

    const nextPlans = plans.filter((p) => p.date !== input.date);
    nextPlans.push(plan);
    this.dailyPlans.set(uid, nextPlans);

    return { plan: { ...plan }, activities: created, replacedCount };
  }
}
