import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { ZodError } from 'zod';
import {
  MISSING_TOKEN_FAILURE,
  buildMcpWwwAuthenticateChallenge,
  type AuthFailureInfo,
} from '../auth/middleware.js';
import type { OAuthScope } from '../auth/types.js';
import {
  EntityNotFoundError,
  OwnershipViolationError,
  UnsupportedSchemaFieldError,
} from '../firebase/repository.js';
import { SchemaNotConfiguredError } from '../firebase/schema.mapping.js';
import {
  ConfirmationRequiredError,
  PermissionDeniedError,
  TOOL_PERMISSION_RULES,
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
import type {
  McpServerToolContext,
  McpToolEnvelope,
  ToolExecutionContext,
} from './types.js';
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

/**
 * Returns OpenAI/MCP tool-level OAuth security scheme metadata derived directly
 * from `TOOL_PERMISSION_RULES`. None of the private MyPlan tools declare `noauth`.
 */
export function getToolSecurityMeta(toolName: string): {
  securitySchemes: Array<{ type: 'oauth2'; scopes: OAuthScope[] }>;
} {
  const rule = TOOL_PERMISSION_RULES[toolName];
  if (!rule) {
    throw new Error(`Missing permission rule for MCP tool "${toolName}".`);
  }
  return {
    securitySchemes: [{ type: 'oauth2', scopes: [rule.requiredScope] }],
  };
}

/**
 * Builds a safe MCP tool error envelope containing `_meta["mcp/www_authenticate"]`
 * to trigger ChatGPT's native OAuth sign-in / account-linking flow.
 * Never echoes tokens, secrets, Firebase IDs, or caller-supplied untrusted strings.
 */
export function buildMcpAuthChallengeResult(
  rawToolName: unknown,
  resourceMetadataUrl: string,
  failure: AuthFailureInfo,
) {
  const rule =
    typeof rawToolName === 'string' && Object.hasOwn(TOOL_PERMISSION_RULES, rawToolName)
      ? TOOL_PERMISSION_RULES[rawToolName]
      : undefined;
  const safeTool = rule ? rule.toolName : 'unknown';
  const permissionCategory: PermissionCategory = rule?.baseCategory ?? 'READ_ONLY';
  const envelope: McpToolEnvelope = {
    ok: false,
    tool: safeTool,
    permissionCategory,
    error: {
      code: failure.code === 'missing_token' ? 'AUTHENTICATION_REQUIRED' : 'INVALID_TOKEN',
      message: failure.errorDescription,
    },
  };
  return toMcpResponse(envelope, true, {
    'mcp/www_authenticate': [
      buildMcpWwwAuthenticateChallenge(resourceMetadataUrl, failure, rule?.requiredScope),
    ],
  });
}

function toMcpResponse(
  envelope: McpToolEnvelope,
  isError = false,
  meta?: Record<string, unknown>,
) {
  const content = [
    {
      type: 'text' as const,
      text: JSON.stringify(envelope, null, 2),
    },
  ];
  if (isError) {
    return {
      isError: true,
      content,
      ...(meta ? { _meta: meta } : {}),
    };
  }
  return {
    isError: false,
    content,
    structuredContent: envelope as unknown as Record<string, unknown>,
    ...(meta ? { _meta: meta } : {}),
  };
}

function handleToolError(
  tool: string,
  permissionCategory: PermissionCategory,
  resourceMetadataUrl: string,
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
  if (err instanceof PermissionDeniedError) {
    const rule = TOOL_PERMISSION_RULES[tool];
    const isMissingScope = Boolean(rule && err.message.includes('missing required scope'));
    const meta = isMissingScope && rule
      ? {
          'mcp/www_authenticate': [
            buildMcpWwwAuthenticateChallenge(
              resourceMetadataUrl,
              {
                code: 'invalid_token',
                oauthError: 'insufficient_scope',
                errorDescription: err.message,
              },
              rule.requiredScope,
            ),
          ],
        }
      : undefined;
    return toMcpResponse(
      {
        ok: false,
        tool,
        permissionCategory,
        error: { code: err.code, message: err.message },
      },
      true,
      meta,
    );
  }
  if (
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
 * annotations, output schemas, and `_meta.securitySchemes`.
 * When `ctx.auth` is null (discovery mode), every tool invocation fails closed
 * with `_meta["mcp/www_authenticate"]` and holds zero repository references.
 */
export function registerMyPlanTools(server: McpServer, ctx: McpServerToolContext): void {
  const wrap = <T>(
    toolName: string,
    defaultCategory: PermissionCategory,
    fn: (input: unknown, context: ToolExecutionContext) => Promise<T>,
  ) => {
    return async (input: unknown) => {
      if (!ctx.auth || !ctx.deps) {
        return buildMcpAuthChallengeResult(
          toolName,
          ctx.resourceMetadataUrl,
          ctx.authFailure ?? MISSING_TOKEN_FAILURE,
        );
      }
      try {
        const result = await fn(input, { auth: ctx.auth, deps: ctx.deps });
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
        return handleToolError(toolName, defaultCategory, ctx.resourceMetadataUrl, err);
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
      _meta: getToolSecurityMeta('get_user_profile'),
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
      _meta: getToolSecurityMeta('get_goals'),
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
      _meta: getToolSecurityMeta('get_activities'),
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
      _meta: getToolSecurityMeta('get_daily_schedule'),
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
      _meta: getToolSecurityMeta('get_weekly_schedule'),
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
      _meta: getToolSecurityMeta('get_statistics'),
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
      _meta: getToolSecurityMeta('find_free_time'),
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
      _meta: getToolSecurityMeta('set_user_timezone'),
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
      _meta: getToolSecurityMeta('create_activity'),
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
      _meta: getToolSecurityMeta('update_activity'),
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
      _meta: getToolSecurityMeta('delete_activity'),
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
      _meta: getToolSecurityMeta('create_daily_plan'),
    },
    wrap('create_daily_plan', 'SCHEDULING_WRITE', runCreateDailyPlan),
  );
}
