export interface McpToolSpec {
  name: string;
  operation: 'Read' | 'Write';
  baseCategory: 'READ_ONLY' | 'SCHEDULING_WRITE' | 'HIGH_IMPACT';
  scope: 'myplan:read' | 'myplan:write';
  escalationRule: string;
  description: string;
  parameters: Array<{ name: string; type: string; required: boolean; note: string }>;
  sourceFile: string;
}

export interface TestResultRow {
  suite: string;
  name: string;
  status: 'pass' | 'fail';
  durationMs: number;
}

export interface EnvVariableSpec {
  name: string;
  required: boolean;
  secret: boolean;
  defaultValue: string;
  description: string;
}

export const MCP_TOOLS: McpToolSpec[] = [
  {
    name: 'get_user_profile',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Returns the authenticated MyPlan user profile, timezone, and daily planning window.',
    parameters: [],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'get_goals',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Lists goals owned by the authenticated user with optional status filter.',
    parameters: [
      { name: 'status', type: 'string', required: false, note: 'Optional status filter (1-40 chars)' },
      { name: 'limit', type: 'integer', required: false, note: '1 to 100 (default 50)' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'get_activities',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Queries activities scoped to the authenticated user across dates, status, or goal.',
    parameters: [
      { name: 'dateFrom', type: 'YYYY-MM-DD', required: false, note: 'Inclusive start date' },
      { name: 'dateTo', type: 'YYYY-MM-DD', required: false, note: 'Inclusive end date' },
      { name: 'status', type: 'enum', required: false, note: 'planned | in_progress | completed | skipped | cancelled' },
      { name: 'goalId', type: 'string', required: false, note: 'Filter by goal ID' },
      { name: 'limit', type: 'integer', required: false, note: '1 to 200 (default 100)' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'get_daily_schedule',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Returns the daily plan and chronologically sorted activities for a given date.',
    parameters: [
      { name: 'date', type: 'YYYY-MM-DD', required: true, note: 'Target calendar date' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'get_weekly_schedule',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Returns a 7-day schedule bucketed by day starting from weekStartDate.',
    parameters: [
      { name: 'weekStartDate', type: 'YYYY-MM-DD', required: true, note: 'First day of the 7-day window' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'get_statistics',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Calculates planned vs completed minutes, completion rate, and active goals count.',
    parameters: [
      { name: 'dateFrom', type: 'YYYY-MM-DD', required: true, note: 'Inclusive start date' },
      { name: 'dateTo', type: 'YYYY-MM-DD', required: true, note: 'Inclusive end date' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'find_free_time',
    operation: 'Read',
    baseCategory: 'READ_ONLY',
    scope: 'myplan:read',
    escalationRule: 'Always allowed for owning Firebase UID',
    description: 'Merges busy intervals and returns open scheduling windows matching minDurationMinutes.',
    parameters: [
      { name: 'date', type: 'YYYY-MM-DD', required: true, note: 'Target calendar date' },
      { name: 'minDurationMinutes', type: 'integer', required: false, note: '10 to 480 (default 30)' },
      { name: 'dayStartMinutes', type: 'integer', required: false, note: 'Override start minute (0-1439)' },
      { name: 'dayEndMinutes', type: 'integer', required: false, note: 'Override end minute (1-1440)' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/readTools.ts',
  },
  {
    name: 'create_activity',
    operation: 'Write',
    baseCategory: 'SCHEDULING_WRITE',
    scope: 'myplan:write',
    escalationRule: 'Requires myplan:write scope and idempotencyKey',
    description: 'Creates a single scheduled activity while guarding against duplicate retry writes.',
    parameters: [
      { name: 'title', type: 'string', required: true, note: '1 to 200 chars' },
      { name: 'date', type: 'YYYY-MM-DD', required: true, note: 'Calendar date' },
      { name: 'startMinutes', type: 'integer', required: true, note: 'Minutes from midnight (0-1439)' },
      { name: 'durationMinutes', type: 'integer', required: true, note: '5 to 1440; ends <= 1440' },
      { name: 'idempotencyKey', type: 'string', required: true, note: 'Prevents duplicate creation on retries' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/writeTools.ts',
  },
  {
    name: 'update_activity',
    operation: 'Write',
    baseCategory: 'SCHEDULING_WRITE',
    scope: 'myplan:write',
    escalationRule: 'Escalates to HIGH_IMPACT when status = "cancelled"',
    description: 'Updates an activity owned by the authenticated user while preserving IDs and sync metadata.',
    parameters: [
      { name: 'activityId', type: 'string', required: true, note: 'Existing activity document ID' },
      { name: 'idempotencyKey', type: 'string', required: true, note: 'Prevents conflicting replay writes' },
      { name: 'confirmationId', type: 'string', required: false, note: 'Required when status is "cancelled"' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/writeTools.ts',
  },
  {
    name: 'create_daily_plan',
    operation: 'Write',
    baseCategory: 'SCHEDULING_WRITE',
    scope: 'myplan:write',
    escalationRule: 'Escalates to HIGH_IMPACT when replaceExisting = true',
    description: 'Creates a daily plan with 1-30 activities; overwriting existing items requires explicit approval.',
    parameters: [
      { name: 'date', type: 'YYYY-MM-DD', required: true, note: 'Target date for the plan' },
      { name: 'activities', type: 'array', required: true, note: '1 to 30 validated activity payloads' },
      { name: 'replaceExisting', type: 'boolean', required: false, note: 'Default false; true triggers HIGH_IMPACT' },
      { name: 'idempotencyKey', type: 'string', required: true, note: 'Prevents duplicate plan writes' },
      { name: 'confirmationId', type: 'string', required: false, note: 'Required when replaceExisting is true' },
    ],
    sourceFile: 'myplan-mcp-server/src/tools/writeTools.ts',
  },
];

export const VERIFIED_TEST_REPORT: TestResultRow[] = [
  { suite: 'OAuth 2.1 Authentication & Token Lifecycle', name: 'enforces PKCE S256 and single-use authorization codes', status: 'pass', durationMs: 5.4 },
  { suite: 'OAuth 2.1 Authentication & Token Lifecycle', name: 'rotates refresh tokens and revokes entire family on replay detection', status: 'pass', durationMs: 2.1 },
  { suite: 'OAuth 2.1 Authentication & Token Lifecycle', name: 'rejects non-S256 PKCE methods and unapproved redirect URIs', status: 'pass', durationMs: 1.0 },
  { suite: 'OAuth 2.1 Authentication & Token Lifecycle', name: 'immediately invalidates tokens on explicit revocation', status: 'pass', durationMs: 65.1 },
  { suite: 'Duplicate Request Protection (Idempotency)', name: 'returns cached response on identical retry without duplicating database writes', status: 'pass', durationMs: 5.1 },
  { suite: 'Firebase UID Isolation & Fail-Closed Schema Guard', name: 'isolates profiles, goals, and activities strictly by authenticated Firebase UID', status: 'pass', durationMs: 7.2 },
  { suite: 'Firebase UID Isolation & Fail-Closed Schema Guard', name: 'refuses Firestore operations until schema.mapping.ts is verified from Android source', status: 'pass', durationMs: 0.5 },
  { suite: 'Streamable HTTP MCP Server End-to-End', name: 'serves OAuth 2.1 discovery metadata and rejects unauthenticated /mcp requests', status: 'pass', durationMs: 62.3 },
  { suite: 'Streamable HTTP MCP Server End-to-End', name: 'registers and lists all 10 initial MCP tools over Streamable HTTP', status: 'pass', durationMs: 33.6 },
  { suite: 'Streamable HTTP MCP Server End-to-End', name: 'executes read tools, finds free time, computes statistics, and creates activities idempotently', status: 'pass', durationMs: 39.5 },
  { suite: 'Streamable HTTP MCP Server End-to-End', name: 'blocks access immediately after /oauth/revoke', status: 'pass', durationMs: 13.8 },
  { suite: 'Server-Enforced 3-Tier Permissions & Confirmations', name: 'blocks write tools when token only grants myplan:read', status: 'pass', durationMs: 1.2 },
  { suite: 'Server-Enforced 3-Tier Permissions & Confirmations', name: 'requires user-approved confirmation before replaceExisting=true daily plan overwrite', status: 'pass', durationMs: 6.2 },
  { suite: 'Server-Enforced 3-Tier Permissions & Confirmations', name: 'escalates cancelling an activity via update_activity to HIGH_IMPACT', status: 'pass', durationMs: 0.7 },
];

export const ENV_VARIABLES: EnvVariableSpec[] = [
  { name: 'PORT', required: false, secret: false, defaultValue: '8080', description: 'HTTP port the Express server binds to.' },
  { name: 'PUBLIC_BASE_URL', required: true, secret: false, defaultValue: 'https://...', description: 'Public HTTPS URL where myplan-mcp-server is hosted (no trailing slash).' },
  { name: 'FIREBASE_PROJECT_ID', required: true, secret: false, defaultValue: '(from Android)', description: 'Exact existing MyPlan Firebase project ID from google-services.json.' },
  { name: 'FIRESTORE_DATABASE_ID', required: false, secret: false, defaultValue: '(default)', description: 'Set only if the Android app uses a named non-default Firestore DB.' },
  { name: 'GOOGLE_OAUTH_CLIENT_ID', required: true, secret: false, defaultValue: '', description: 'Web OAuth 2.0 Client ID from the same Google Cloud / Firebase project.' },
  { name: 'GOOGLE_OAUTH_CLIENT_SECRET', required: true, secret: true, defaultValue: '', description: 'Server-only Web OAuth 2.0 Client Secret.' },
  { name: 'TOKEN_SIGNING_SECRET', required: true, secret: true, defaultValue: '', description: '32+ byte random secret for token/idempotency integrity.' },
  { name: 'MYPLAN_SCHEMA_VERIFIED', required: true, secret: false, defaultValue: 'false', description: 'Keep false until Phase 1 Android schema mapping is populated and approved.' },
  { name: 'OAUTH_ENABLE_DCR', required: false, secret: false, defaultValue: 'true', description: 'Enables RFC 7591 Dynamic Client Registration for ChatGPT connectors.' },
  { name: 'ACCESS_TOKEN_TTL_SECONDS', required: false, secret: false, defaultValue: '900', description: 'Short-lived Bearer access token lifetime (15 minutes default).' },
];

export const SCHEMA_CHECKLIST = [
  {
    group: 'Firebase Configuration',
    file: 'app/google-services.json',
    reason: 'Confirms the exact existing Firebase project_id and OAuth client metadata without creating a new project.',
  },
  {
    group: 'Security Rules & Indexes',
    file: 'firestore.rules & firestore.indexes.json',
    reason: 'Ensures MCP server queries match existing rules and indexes without weakening security.',
  },
  {
    group: 'Room Entities & DAOs',
    file: '*Entity.kt & *Dao.kt',
    reason: 'Documents exact column types, IDs, relationships, timestamps, and scheduling fields.',
  },
  {
    group: 'Firestore Repositories & Sync',
    file: '*Repository.kt / *SyncWorker.kt / *Outbox*.kt',
    reason: 'Captures exact collection paths, document field names, soft-delete tombstones, and sync version rules.',
  },
];

export const PROJECT_TREE: Array<{ path: string; role: string }> = [
  { path: 'myplan-mcp-server/src/config/env.ts', role: 'Zod-validated environment & HTTPS enforcement' },
  { path: 'myplan-mcp-server/src/firebase/admin.ts', role: 'Firebase Admin SDK initializer (existing project only)' },
  { path: 'myplan-mcp-server/src/firebase/schema.mapping.ts', role: 'Unconfigured schema slots awaiting Phase 1 inspection' },
  { path: 'myplan-mcp-server/src/firebase/repository.ts', role: 'UID-scoped MyPlanRepository contract & DTOs' },
  { path: 'myplan-mcp-server/src/firebase/firestoreRepository.ts', role: 'Fail-closed Firestore repository adapter' },
  { path: 'myplan-mcp-server/src/auth/tokenStore.ts', role: 'SHA-256 hashed tokens, rotation, PKCE S256 helpers' },
  { path: 'myplan-mcp-server/src/auth/googleVerifier.ts', role: 'Google OAuth -> existing Firebase Auth UID resolver' },
  { path: 'myplan-mcp-server/src/auth/oauthService.ts', role: 'OAuth 2.1 Auth Code, refresh rotation, reuse detection' },
  { path: 'myplan-mcp-server/src/auth/oauthRoutes.ts', role: 'Discovery metadata, DCR, authorize, callback, token, revoke' },
  { path: 'myplan-mcp-server/src/auth/middleware.ts', role: 'Bearer authentication guard populating req.authUser' },
  { path: 'myplan-mcp-server/src/permissions/policy.ts', role: '3-tier policy & dynamic HIGH_IMPACT escalation' },
  { path: 'myplan-mcp-server/src/permissions/confirmationStore.ts', role: 'Single-use user-approved confirmation tokens' },
  { path: 'myplan-mcp-server/src/validation/schemas.ts', role: 'Strict Zod tool schemas rejecting caller-supplied userId' },
  { path: 'myplan-mcp-server/src/validation/idempotency.ts', role: 'Per-user duplicate request & conflict protection' },
  { path: 'myplan-mcp-server/src/tools/readTools.ts', role: '7 read-only MCP tool handlers' },
  { path: 'myplan-mcp-server/src/tools/writeTools.ts', role: '3 write MCP tool handlers with safety checks' },
  { path: 'myplan-mcp-server/src/tools/registerTools.ts', role: 'Official McpServer registration & error envelopes' },
  { path: 'myplan-mcp-server/src/server/mcpFactory.ts', role: 'Per-request user-scoped McpServer factory' },
  { path: 'myplan-mcp-server/src/server/createApp.ts', role: 'Express + StreamableHTTPServerTransport app' },
  { path: 'myplan-mcp-server/src/index.ts', role: 'Standalone server bootstrap' },
];
