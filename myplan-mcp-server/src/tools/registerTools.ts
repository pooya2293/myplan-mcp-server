import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { ZodError } from 'zod';
import {
  EntityNotFoundError,
  OwnershipViolationError,
  UnsupportedSchemaFieldError,
} from '../firebase/repository.js';
import { SchemaNotConfiguredError } from '../firebase/schema.mapping.js';
import {
  ConfirmationRequiredError,
  PermissionDeniedError,
  type PermissionCategory,
} from '../permissions/policy.js';
import {
  IdempotencyConflictError,
  IdempotencyInProgressError,
} from '../validation/idempotency.js';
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
import { TOOL_OUTPUT_SCHEMAS } from './outputSchemas.js';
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

const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  openWorldHint: false,
};

const WRITE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  openWorldHint: false,
};

const DESTRUCTIVE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  openWorldHint: false,
};

function toMcpResponse(envelope: McpToolEnvelope, isError = false) {
  const content = [
    {
      type: 'text' as const,
      text: JSON.stringify(envelope, null, 2),
    },
  ];
  if (isError) {
    return { isError: true, content };
  }
  return {
    isError: false,
    content,
    structuredContent: envelope as unknown as Record<string, unknown>,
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
          ...(err.confirmationUrl ? { confirmationUrl: err.confirmationUrl } : {}),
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
    err instanceof IdempotencyInProgressError ||
    err instanceof EntityNotFoundError ||
    err instanceof OwnershipViolationError ||
    err instanceof UnsupportedSchemaFieldError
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
        message: 'Unexpected tool execution failure.',
      },
    },
    true,
  );
}

/**
 * Registers all 12 MyPlan MCP tools using `registerTool` with explicit
 * annotations and output schemas, permanently binding every invocation to the
 * verified request's Firebase UID.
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

  server.registerTool(
    'get_user_profile',
    {
      title: 'Get User Profile',
      description:
        'Read the authenticated MyPlan user profile, verified OAuth email, and explicit IANA timezone.',
      inputSchema: GetUserProfileInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_user_profile.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_user_profile', 'READ_ONLY', runGetUserProfile),
  );

  server.registerTool(
    'get_goals',
    {
      title: 'Get Goals',
      description: 'List goals belonging to the authenticated MyPlan user.',
      inputSchema: GetGoalsInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_goals.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_goals', 'READ_ONLY', runGetGoals),
  );

  server.registerTool(
    'get_activities',
    {
      title: 'Get Activities',
      description: 'Query activities belonging to the authenticated MyPlan user.',
      inputSchema: GetActivitiesInputSchema.innerType(),
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_activities.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_activities', 'READ_ONLY', runGetActivities),
  );

  server.registerTool(
    'get_daily_schedule',
    {
      title: 'Get Daily Schedule',
      description: 'Get the daily plan and ordered activities for a specific YYYY-MM-DD date.',
      inputSchema: GetDailyScheduleInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_daily_schedule.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_daily_schedule', 'READ_ONLY', runGetDailySchedule),
  );

  server.registerTool(
    'get_weekly_schedule',
    {
      title: 'Get Weekly Schedule',
      description: 'Get a 7-day schedule starting at weekStartDate (YYYY-MM-DD).',
      inputSchema: GetWeeklyScheduleInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_weekly_schedule.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_weekly_schedule', 'READ_ONLY', runGetWeeklySchedule),
  );

  server.registerTool(
    'get_statistics',
    {
      title: 'Get Statistics',
      description: 'Calculate activity completion statistics between dateFrom and dateTo.',
      inputSchema: GetStatisticsInputSchema.innerType(),
      outputSchema: TOOL_OUTPUT_SCHEMAS.get_statistics.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('get_statistics', 'READ_ONLY', runGetStatistics),
  );

  server.registerTool(
    'find_free_time',
    {
      title: 'Find Free Time',
      description: 'Find open time windows on a specific date based on existing scheduled activities.',
      inputSchema: FindFreeTimeInputSchema.innerType(),
      outputSchema: TOOL_OUTPUT_SCHEMAS.find_free_time.shape,
      annotations: READ_ONLY_ANNOTATIONS,
    },
    wrap('find_free_time', 'READ_ONLY', runFindFreeTime),
  );

  server.registerTool(
    'set_user_timezone',
    {
      title: 'Set User Timezone',
      description: 'Update the authenticated user explicit IANA timezone preference (default: Asia/Tehran).',
      inputSchema: SetUserTimezoneInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.set_user_timezone.shape,
      annotations: WRITE_ANNOTATIONS,
    },
    wrap('set_user_timezone', 'SCHEDULING_WRITE', runSetUserTimezone),
  );

  server.registerTool(
    'create_activity',
    {
      title: 'Create Activity',
      description:
        'Create a scheduled activity and linked upcomingActivity for the authenticated MyPlan user (idempotencyKey required). Non-empty notes and non-default priority values are rejected because Android scheduleBlocks does not support them.',
      inputSchema: CreateActivityInputSchema.innerType(),
      outputSchema: TOOL_OUTPUT_SCHEMAS.create_activity.shape,
      annotations: WRITE_ANNOTATIONS,
    },
    wrap('create_activity', 'SCHEDULING_WRITE', runCreateActivity),
  );

  server.registerTool(
    'update_activity',
    {
      title: 'Update Activity',
      description:
        'Update an existing activity using Android-verified statuses (planned, in_progress, completed, skipped). Non-empty notes and non-default priority values are rejected. Use delete_activity to remove an activity.',
      inputSchema: UpdateActivityInputSchema.innerType(),
      outputSchema: TOOL_OUTPUT_SCHEMAS.update_activity.shape,
      annotations: WRITE_ANNOTATIONS,
    },
    wrap('update_activity', 'SCHEDULING_WRITE', runUpdateActivity),
  );

  server.registerTool(
    'delete_activity',
    {
      title: 'Delete Activity',
      description:
        'Permanently delete a scheduled activity and linked schedule records. Always requires explicit user confirmation.',
      inputSchema: DeleteActivityInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.delete_activity.shape,
      annotations: DESTRUCTIVE_ANNOTATIONS,
    },
    wrap('delete_activity', 'HIGH_IMPACT', runDeleteActivity),
  );

  // Conditionally destructive: when replaceExisting=true, existing scheduleBlocks
  // for the target date are hard-deleted and replaced (guarded by HIGH_IMPACT confirmation).
  // Classified conservatively with destructiveHint=true without changing the tool contract.
  server.registerTool(
    'create_daily_plan',
    {
      title: 'Create Daily Plan',
      description:
        'Create a daily plan with activities. Setting replaceExisting=true deletes existing scheduled activities for that date and requires explicit user confirmation.',
      inputSchema: CreateDailyPlanInputSchema,
      outputSchema: TOOL_OUTPUT_SCHEMAS.create_daily_plan.shape,
      annotations: DESTRUCTIVE_ANNOTATIONS,
    },
    wrap('create_daily_plan', 'SCHEDULING_WRITE', runCreateDailyPlan),
  );
}
