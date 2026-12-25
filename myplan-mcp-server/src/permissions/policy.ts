import crypto from 'node:crypto';
import type { OAuthScope } from '../auth/types.js';

export type PermissionCategory = 'READ_ONLY' | 'SCHEDULING_WRITE' | 'HIGH_IMPACT';

export interface ToolPermissionRule {
  toolName: string;
  baseCategory: PermissionCategory;
  requiredScope: OAuthScope;
  description: string;
}

export const TOOL_PERMISSION_RULES: Record<string, ToolPermissionRule> = {
  get_user_profile: {
    toolName: 'get_user_profile',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Read authenticated user profile, OAuth email, and explicit IANA timezone preference.',
  },
  get_goals: {
    toolName: 'get_goals',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Read authenticated user goals.',
  },
  get_activities: {
    toolName: 'get_activities',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Query authenticated user activities with date/status/goal filters.',
  },
  get_daily_schedule: {
    toolName: 'get_daily_schedule',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Read authenticated user schedule for a specific YYYY-MM-DD date.',
  },
  get_weekly_schedule: {
    toolName: 'get_weekly_schedule',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Read authenticated user schedule for a 7-day window.',
  },
  get_statistics: {
    toolName: 'get_statistics',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Calculate completion metrics over a date range.',
  },
  find_free_time: {
    toolName: 'find_free_time',
    baseCategory: 'READ_ONLY',
    requiredScope: 'myplan:read',
    description: 'Find unscheduled availability slots on a date.',
  },
  set_user_timezone: {
    toolName: 'set_user_timezone',
    baseCategory: 'SCHEDULING_WRITE',
    requiredScope: 'myplan:write',
    description: 'Update the authenticated user explicit IANA timezone preference.',
  },
  create_activity: {
    toolName: 'create_activity',
    baseCategory: 'SCHEDULING_WRITE',
    requiredScope: 'myplan:write',
    description: 'Create a single scheduled activity.',
  },
  update_activity: {
    toolName: 'update_activity',
    baseCategory: 'SCHEDULING_WRITE',
    requiredScope: 'myplan:write',
    description: 'Update an existing activity using Android-verified statuses only.',
  },
  delete_activity: {
    toolName: 'delete_activity',
    baseCategory: 'HIGH_IMPACT',
    requiredScope: 'myplan:write',
    description: 'Permanently delete a scheduled activity and linked instances (explicit confirmation required).',
  },
  create_daily_plan: {
    toolName: 'create_daily_plan',
    baseCategory: 'SCHEDULING_WRITE',
    requiredScope: 'myplan:write',
    description: 'Create a daily plan; escalates to HIGH_IMPACT when replaceExisting=true.',
  },
};

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function hashOperationPayload(payload: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(payload), 'utf8').digest('hex');
}

/**
 * Dynamically elevates permission category for high-impact mutations.
 * - `delete_activity` is ALWAYS HIGH_IMPACT (permanent deletion requires explicit confirmation).
 * - `create_daily_plan` with `replaceExisting: true` escalates to HIGH_IMPACT.
 */
export function resolveEffectiveCategory(
  toolName: string,
  input: Record<string, unknown>,
): PermissionCategory {
  const rule = TOOL_PERMISSION_RULES[toolName];
  if (!rule) {
    return 'HIGH_IMPACT';
  }
  if (toolName === 'create_daily_plan' && input['replaceExisting'] === true) {
    return 'HIGH_IMPACT';
  }
  return rule.baseCategory;
}

export class PermissionDeniedError extends Error {
  public readonly code = 'PERMISSION_DENIED';
  constructor(message: string) {
    super(message);
    this.name = 'PermissionDeniedError';
  }
}

export class ConfirmationRequiredError extends Error {
  public readonly code = 'CONFIRMATION_REQUIRED';
  constructor(
    public readonly confirmationId: string,
    public readonly expiresAt: string,
    public readonly toolName: string,
    public readonly summary: string,
    public readonly confirmationUrl?: string,
  ) {
    super(
      confirmationUrl
        ? `Explicit user confirmation is required before executing "${toolName}". ` +
          `Ask the user to open ${confirmationUrl}, sign in with their MyPlan Google account, review the details, and approve or reject before retrying.`
        : `Explicit user confirmation is required before executing "${toolName}". ` +
          `Ask the user to review and confirm operation ${confirmationId} before retrying.`,
    );
    this.name = 'ConfirmationRequiredError';
  }
}

export function assertScope(scopes: OAuthScope[], toolName: string): void {
  const rule = TOOL_PERMISSION_RULES[toolName];
  if (!rule) {
    throw new PermissionDeniedError(`Unknown tool "${toolName}".`);
  }
  if (!scopes.includes(rule.requiredScope)) {
    throw new PermissionDeniedError(
      `Token is missing required scope "${rule.requiredScope}" for "${toolName}".`,
    );
  }
}
