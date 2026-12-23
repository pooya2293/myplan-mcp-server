import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ZodError } from 'zod';
import { EntityNotFoundError, OwnershipViolationError } from '../firebase/repository.js';
import { SchemaNotConfiguredError } from '../firebase/schema.mapping.js';
import {
  ConfirmationRequiredError,
  PermissionDeniedError,
  type PermissionCategory,
} from '../permissions/policy.js';
import { IdempotencyConflictError } from '../validation/idempotency.js';
import {
  CreateActivityInputSchema,
  CreateDailyPlanInputSchema,
  DeleteActivityInputSchema,
  FindFreeTimeInputSchema,
  GetActivitiesInputSchema,
  GetDailyScheduleInputSchema,
  GetGoalsInputSchema,
  GetStatisticsInputSchema,
  GetUserProfileInputSchema,
  GetWeeklyScheduleInputSchema,
  SetUserTimezoneInputSchema,
  UpdateActivityInputSchema,
} from '../validation/schemas.js';
import {
  runFindFreeTime,
  runGetActivities,
  runGetDailySchedule,
  runGetGoals,
  runGetStatistics,
  runGetUserProfile,
  runGetWeeklySchedule,
} from './readTools.js';
import type { McpToolEnvelope, ToolExecutionContext } from './types.js';
import {
  runCreateActivity,
  runCreateDailyPlan,
  runDeleteActivity,
  runSetUserTimezone,
  runUpdateActivity,
} from './writeTools.js';

function toMcpResponse(envelope: McpToolEnvelope, isError = false) {
  return {
    isError,
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(envelope, null, 2),
      },
    ],
  };
}

function handleToolError(
  tool: string,
  permissionCategory: PermissionCategory,
  err: unknown,
) {
  if (err instanceof ConfirmationRequiredError) {
    return toMcpResponse(
      {
        ok: false,
        tool,
        permissionCategory: 'HIGH_IMPACT',
        error: {
          code: err.code,
          message: err.message,
          confirmationId: err.confirmationId,
          expiresAt: err.expiresAt,
          summary: err.summary,
        },
      },
      true,
    );
  }
  if (
    err instanceof PermissionDeniedError ||
    err instanceof SchemaNotConfiguredError ||
    err instanceof IdempotencyConflictError ||
    err instanceof EntityNotFoundError ||
    err instanceof OwnershipViolationError
  ) {
    return toMcpResponse(
      {
        ok: false,
        tool,
        permissionCategory,
        error: { code: err.code, message: err.message },
      },
      true,
    );
  }
  if (err instanceof ZodError) {
    return toMcpResponse(
      {
        ok: false,
        tool,
        permissionCategory,
        error: { code: 'VALIDATION_ERROR', message: err.message },
      },
      true,
    );
  }
  return toMcpResponse(
    {
      ok: false,
      tool,
      permissionCategory,
      error: {
        code: 'INTERNAL_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected tool execution failure.',
      },
    },
    true,
  );
}

/**
 * Registers all 12 MyPlan MCP tools on the provided McpServer instance,
 * permanently binding every invocation to the verified request's Firebase UID.
 */
export function registerMyPlanTools(server: McpServer, ctx: ToolExecutionContext): void {
  const wrap = <T>(
    toolName: string,
    defaultCategory: PermissionCategory,
    fn: (input: unknown, context: ToolExecutionContext) => Promise<T>,
  ) => {
    return async (input: unknown) => {
      try {
        const result = await fn(input, ctx);
        const maybeMeta = result as {
          deduplicated?: boolean;
          permissionCategory?: PermissionCategory;
        };
        return toMcpResponse({
          ok: true,
          tool: toolName,
          permissionCategory: maybeMeta?.permissionCategory ?? defaultCategory,
          ...(maybeMeta?.deduplicated !== undefined
            ? { deduplicated: maybeMeta.deduplicated }
            : {}),
          data: result,
        });
      } catch (err) {
        return handleToolError(toolName, defaultCategory, err);
      }
    };
  };

  server.tool(
    'get_user_profile',
    'Read the authenticated MyPlan user profile, verified OAuth email, and explicit IANA timezone.',
    GetUserProfileInputSchema.shape,
    wrap('get_user_profile', 'READ_ONLY', runGetUserProfile),
  );

  server.tool(
    'get_goals',
    'List goals belonging to the authenticated MyPlan user.',
    GetGoalsInputSchema.shape,
    wrap('get_goals', 'READ_ONLY', runGetGoals),
  );

  server.tool(
    'get_activities',
    'Query activities belonging to the authenticated MyPlan user.',
    GetActivitiesInputSchema.innerType().shape,
    wrap('get_activities', 'READ_ONLY', runGetActivities),
  );

  server.tool(
    'get_daily_schedule',
    'Get the daily plan and ordered activities for a specific YYYY-MM-DD date.',
    GetDailyScheduleInputSchema.shape,
    wrap('get_daily_schedule', 'READ_ONLY', runGetDailySchedule),
  );

  server.tool(
    'get_weekly_schedule',
    'Get a 7-day schedule starting at weekStartDate (YYYY-MM-DD).',
    GetWeeklyScheduleInputSchema.shape,
    wrap('get_weekly_schedule', 'READ_ONLY', runGetWeeklySchedule),
  );

  server.tool(
    'get_statistics',
    'Calculate activity completion statistics between dateFrom and dateTo.',
    GetStatisticsInputSchema.innerType().shape,
    wrap('get_statistics', 'READ_ONLY', runGetStatistics),
  );

  server.tool(
    'find_free_time',
    'Find open time windows on a specific date based on existing scheduled activities.',
    FindFreeTimeInputSchema.innerType().shape,
    wrap('find_free_time', 'READ_ONLY', runFindFreeTime),
  );

  server.tool(
    'set_user_timezone',
    'Update the authenticated user explicit IANA timezone preference (default: Asia/Tehran).',
    SetUserTimezoneInputSchema.shape,
    wrap('set_user_timezone', 'SCHEDULING_WRITE', runSetUserTimezone),
  );

  server.tool(
    'create_activity',
    'Create a scheduled activity for the authenticated MyPlan user (idempotencyKey required).',
    CreateActivityInputSchema.innerType().shape,
    wrap('create_activity', 'SCHEDULING_WRITE', runCreateActivity),
  );

  server.tool(
    'update_activity',
    'Update an existing activity using Android-verified statuses (planned, in_progress, completed, skipped). Use delete_activity to remove an activity.',
    UpdateActivityInputSchema.innerType().shape,
    wrap('update_activity', 'SCHEDULING_WRITE', runUpdateActivity),
  );

  server.tool(
    'delete_activity',
    'Permanently delete a scheduled activity and linked schedule records. Always requires explicit user confirmation.',
    DeleteActivityInputSchema.shape,
    wrap('delete_activity', 'HIGH_IMPACT', runDeleteActivity),
  );

  server.tool(
    'create_daily_plan',
    'Create a daily plan with activities. Setting replaceExisting=true requires explicit user confirmation.',
    CreateDailyPlanInputSchema.shape,
    wrap('create_daily_plan', 'SCHEDULING_WRITE', runCreateDailyPlan),
  );
}
