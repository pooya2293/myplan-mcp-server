import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Server } from 'node:http';
import { after, before, describe, it } from 'node:test';
import { OAuthService } from '../src/auth/oauthService.js';
import { OAuthTokenStore, computePkceS256Challenge } from '../src/auth/tokenStore.js';
import { loadConfig } from '../src/config/env.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { createApp } from '../src/server/createApp.js';
import { TOOL_OUTPUT_SCHEMAS } from '../src/tools/outputSchemas.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

let server: Server;
let baseUrl = '';
let accessToken = '';
let bobAccessToken = '';
let refreshToken = '';
let testClientId = '';
let confirmations: ConfirmationStore;

type ToolName = keyof typeof TOOL_OUTPUT_SCHEMAS;

async function mcpRpc(method: string, params: Record<string, unknown>, token?: string) {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const resp = await fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: crypto.randomUUID(),
      method,
      params,
    }),
  });

  const text = await resp.text();
  let json: Record<string, unknown> | null = null;
  if (resp.headers.get('content-type')?.includes('text/event-stream')) {
    const dataLine = text
      .split('\n')
      .find((line) => line.startsWith('data: '));
    if (dataLine) json = JSON.parse(dataLine.slice(6)) as Record<string, unknown>;
  } else if (text.length > 0) {
    json = JSON.parse(text) as Record<string, unknown>;
  }

  return { status: resp.status, json, headers: resp.headers };
}

function parseToolEnvelope(rpcResult: Record<string, unknown> | null) {
  const result = rpcResult?.['result'] as {
    isError?: boolean;
    content?: Array<{ text: string }>;
    structuredContent?: Record<string, unknown>;
  };
  const envelope = JSON.parse(result.content![0]!.text) as {
    ok: boolean;
    tool: string;
    permissionCategory: string;
    deduplicated?: boolean;
    data?: Record<string, unknown>;
    error?: { code: string; message: string; details?: Record<string, unknown> };
  };
  return {
    isError: Boolean(result.isError),
    envelope,
    structuredContent: result.structuredContent,
  };
}

function assertValidToolOutput(
  toolName: ToolName,
  parsed: ReturnType<typeof parseToolEnvelope>,
) {
  assert.equal(parsed.isError, false, `Expected ${toolName} to succeed`);
  assert.ok(parsed.structuredContent, `Expected ${toolName} to return structuredContent`);
  assert.deepEqual(parsed.structuredContent, parsed.envelope);
  TOOL_OUTPUT_SCHEMAS[toolName].parse(parsed.structuredContent);
}

describe('Streamable HTTP MCP Server End-to-End', () => {
  before(async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://mcp.example.test',
      GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
    });
    const repo = new FakeMyPlanRepository();
    repo.seedUser(
      {
        uid: 'uid-alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        timezone: 'UTC',
        dayStartMinutes: 480,
        dayEndMinutes: 1080,
        updatedAt: '2026-12-23T00:00:00Z',
      },
      [
        {
          id: 'goal-1',
          uid: 'uid-alice',
          title: 'Ship MyPlan MCP',
          description: 'Connect ChatGPT securely',
          category: 'Engineering',
          status: 'active',
          targetDate: '2026-12-31',
          progressPercent: 80,
          updatedAt: '2026-12-23T00:00:00Z',
        },
      ],
      [
        {
          id: 'act-existing',
          uid: 'uid-alice',
          goalId: 'goal-1',
          title: 'Design OAuth flow',
          notes: null,
          date: '2026-12-23',
          startMinutes: 540,
          durationMinutes: 120,
          status: 'completed',
          priority: 'high',
          category: 'Engineering',
          createdAt: '2026-12-23T00:00:00Z',
          updatedAt: '2026-12-23T00:00:00Z',
          syncVersion: 1,
        },
      ],
    );

    confirmations = new ConfirmationStore(300, config.publicBaseUrl);
    const store = new OAuthTokenStore();
    const oauth = new OAuthService(config, store, null);
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: repo,
        confirmations,
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr !== 'string') {
          baseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });

    const client = await oauth.registerDynamicClient({
      client_name: 'ChatGPT E2E',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/e2e'],
    });
    testClientId = client.client_id;

    const aliceVerifier = crypto.randomBytes(32).toString('base64url');
    const aliceCode = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(aliceVerifier),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });
    const alicePair = await oauth.exchangeAuthorizationCode({
      code: aliceCode,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: aliceVerifier,
    });
    accessToken = alicePair.access_token;
    refreshToken = alicePair.refresh_token;

    const bobVerifier = crypto.randomBytes(32).toString('base64url');
    const bobCode = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(bobVerifier),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'uid-bob',
      email: 'bob@example.com',
      displayName: 'Bob',
    });
    const bobPair = await oauth.exchangeAuthorizationCode({
      code: bobCode,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: bobVerifier,
    });
    bobAccessToken = bobPair.access_token;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('serves OAuth 2.1 and path-scoped protected resource metadata and rejects unauthenticated /mcp requests', async () => {
    const asMeta = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asMeta.status, 200);
    const asJson = (await asMeta.json()) as { code_challenge_methods_supported: string[] };
    assert.deepEqual(asJson.code_challenge_methods_supported, ['S256']);

    const prMetaRoot = await fetch(`${baseUrl}/.well-known/oauth-protected-resource`);
    assert.equal(prMetaRoot.status, 200);
    const prRootJson = (await prMetaRoot.json()) as { resource: string };
    assert.equal(prRootJson.resource, 'https://mcp.example.test/mcp');

    const prMetaScoped = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`);
    assert.equal(prMetaScoped.status, 200);
    const prScopedJson = (await prMetaScoped.json()) as { resource: string };
    assert.equal(prScopedJson.resource, 'https://mcp.example.test/mcp');

    const unauth = await mcpRpc('tools/list', {});
    assert.equal(unauth.status, 401);
    const wwwAuth = unauth.headers.get('www-authenticate') ?? '';
    assert.ok(wwwAuth.includes('Bearer'));
    assert.ok(wwwAuth.includes('/.well-known/oauth-protected-resource/mcp'));
  });

  it('renders dedicated Google Sign-In page and enforces CSRF cookie on /oauth/google/start', async () => {
    const challenge = computePkceS256Challenge(crypto.randomBytes(32).toString('base64url'));
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: testClientId,
      redirect_uri: 'https://chatgpt.com/connector_platform_oauth_redirect/e2e',
      state: 'client-csrf-state-1234',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      scope: 'myplan:read myplan:write',
    });

    const authResp = await fetch(`${baseUrl}/oauth/authorize?${params.toString()}`, {
      redirect: 'manual',
    });
    assert.equal(authResp.status, 200);
    assert.ok(authResp.headers.get('content-type')?.includes('text/html'));
    assert.ok(authResp.headers.get('content-security-policy')?.includes("default-src 'none'"));
    const html = await authResp.text();
    assert.ok(html.includes('Continue with Google'));
    assert.ok(html.includes('does <strong>not</strong> need to match'));

    const stateMatch = /name="state" value="([^"]+)"/.exec(html);
    assert.ok(stateMatch?.[1]);
    const setCookie = authResp.headers.get('set-cookie');
    assert.ok(setCookie?.includes('myplan_oauth_state_nonce='));
    const cookieHeader = setCookie!.split(';')[0]!;

    // Submitting without cookie must be rejected
    const missingCookieResp = await fetch(`${baseUrl}/oauth/google/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ state: stateMatch[1] }),
      redirect: 'manual',
    });
    assert.equal(missingCookieResp.status, 400);

    // Submitting with matching cookie redirects to Google with prompt=select_account
    const startResp = await fetch(`${baseUrl}/oauth/google/start`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: cookieHeader,
      },
      body: new URLSearchParams({ state: stateMatch[1] }),
      redirect: 'manual',
    });
    assert.equal(startResp.status, 302);
    const location = startResp.headers.get('location') ?? '';
    assert.ok(location.startsWith('https://accounts.google.com/o/oauth2/v2/auth?'));
    assert.ok(location.includes('prompt=select_account'));
  });

  it('registers all 12 tools with exact annotations and JSON outputSchemas', async () => {
    const resp = await mcpRpc('tools/list', {}, accessToken);
    assert.equal(resp.status, 200);
    const toolList = (resp.json?.['result'] as {
      tools: Array<{
        name: string;
        annotations?: {
          readOnlyHint?: boolean;
          destructiveHint?: boolean;
          openWorldHint?: boolean;
        };
        outputSchema?: {
          type?: string;
          properties?: Record<string, unknown>;
        };
      }>;
    }).tools ?? [];

    const expectedAnnotations: Record<
      ToolName,
      { readOnlyHint: boolean; destructiveHint: boolean; openWorldHint: boolean }
    > = {
      get_user_profile: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      get_goals: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      get_activities: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      get_daily_schedule: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      get_weekly_schedule: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      get_statistics: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      find_free_time: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
      set_user_timezone: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
      create_activity: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
      update_activity: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
      delete_activity: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
      create_daily_plan: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
    };

    const byName = new Map(toolList.map((tool) => [tool.name, tool]));
    assert.equal(byName.size, 12);

    for (const [name, expected] of Object.entries(expectedAnnotations)) {
      const tool = byName.get(name);
      assert.ok(tool, `Missing registered MCP tool: ${name}`);
      assert.deepEqual(
        {
          readOnlyHint: tool.annotations?.readOnlyHint,
          destructiveHint: tool.annotations?.destructiveHint,
          openWorldHint: tool.annotations?.openWorldHint,
        },
        expected,
        `Unexpected annotations for ${name}`,
      );
      assert.equal(tool.outputSchema?.type, 'object', `Missing object outputSchema for ${name}`);
      assert.ok(tool.outputSchema?.properties?.['ok'], `Missing ok property in outputSchema for ${name}`);
      assert.ok(tool.outputSchema?.properties?.['tool'], `Missing tool property in outputSchema for ${name}`);
      assert.ok(
        tool.outputSchema?.properties?.['permissionCategory'],
        `Missing permissionCategory property in outputSchema for ${name}`,
      );
      assert.ok(tool.outputSchema?.properties?.['data'], `Missing data property in outputSchema for ${name}`);
    }
  });

  it('returns schema-valid structuredContent for all 7 read tools and handles empty user results with UID isolation', async () => {
    // Alice (populated user)
    const profile = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_user_profile', arguments: {} }, accessToken)).json,
    );
    assertValidToolOutput('get_user_profile', profile);
    assert.equal((profile.envelope.data?.['profile'] as Record<string, unknown>)['uid'], 'uid-alice');

    const goals = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_goals', arguments: {} }, accessToken)).json,
    );
    assertValidToolOutput('get_goals', goals);
    assert.equal(goals.envelope.data?.['count'], 1);

    const activities = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_activities', arguments: {} }, accessToken)).json,
    );
    assertValidToolOutput('get_activities', activities);
    assert.equal(activities.envelope.data?.['count'], 1);

    const daily = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          { name: 'get_daily_schedule', arguments: { date: '2026-12-23' } },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('get_daily_schedule', daily);
    assert.equal((daily.envelope.data?.['activities'] as unknown[]).length, 1);

    const weekly = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          { name: 'get_weekly_schedule', arguments: { weekStartDate: '2026-12-21' } },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('get_weekly_schedule', weekly);
    assert.equal(weekly.envelope.data?.['totalActivities'], 1);

    const stats = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'get_statistics',
            arguments: { dateFrom: '2026-12-23', dateTo: '2026-12-23' },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('get_statistics', stats);
    assert.equal(stats.envelope.data?.['completedActivities'], 1);
    assert.equal(stats.envelope.data?.['activeGoalsCount'], 1);

    const free = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'find_free_time',
            arguments: { date: '2026-12-23', minDurationMinutes: 60 },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('find_free_time', free);
    assert.equal((free.envelope.data?.['freeSlots'] as unknown[]).length, 2);

    // Bob (empty user — tests both empty results and cross-user UID isolation)
    const bobProfile = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_user_profile', arguments: {} }, bobAccessToken)).json,
    );
    assertValidToolOutput('get_user_profile', bobProfile);
    assert.equal(bobProfile.envelope.data?.['profile'], null);

    const bobGoals = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_goals', arguments: {} }, bobAccessToken)).json,
    );
    assertValidToolOutput('get_goals', bobGoals);
    assert.equal(bobGoals.envelope.data?.['count'], 0);

    const bobActivities = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'get_activities', arguments: {} }, bobAccessToken)).json,
    );
    assertValidToolOutput('get_activities', bobActivities);
    assert.equal(bobActivities.envelope.data?.['count'], 0);

    const bobDaily = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          { name: 'get_daily_schedule', arguments: { date: '2026-12-23' } },
          bobAccessToken,
        )
      ).json,
    );
    assertValidToolOutput('get_daily_schedule', bobDaily);
    assert.equal(bobDaily.envelope.data?.['plan'], null);
    assert.deepEqual(bobDaily.envelope.data?.['activities'], []);

    const bobStats = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'get_statistics',
            arguments: { dateFrom: '2026-12-23', dateTo: '2026-12-23' },
          },
          bobAccessToken,
        )
      ).json,
    );
    assertValidToolOutput('get_statistics', bobStats);
    assert.equal(bobStats.envelope.data?.['totalActivities'], 0);
    assert.equal(bobStats.envelope.data?.['completionRate'], 0);

    // Caller-supplied userId/email must be rejected by strict inputSchema
    const injectedUidResp = await mcpRpc(
      'tools/call',
      { name: 'get_goals', arguments: { userId: 'uid-alice' } },
      bobAccessToken,
    );
    const injectedUidResult = injectedUidResp.json?.['result'] as {
      isError?: boolean;
      content?: Array<{ text: string }>;
      structuredContent?: Record<string, unknown>;
    };
    assert.equal(injectedUidResult.isError, true);
    assert.equal(injectedUidResult.structuredContent, undefined);
    assert.match(injectedUidResult.content?.[0]?.text ?? '', /userId|Unrecognized key/i);
  });

  it('returns schema-valid structuredContent for write and destructive tools and enforces confirmations', async () => {
    const tz = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'set_user_timezone',
            arguments: { timezone: 'Asia/Tehran', idempotencyKey: 'e2e-tz-001' },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('set_user_timezone', tz);
    assert.equal(tz.envelope.data?.['timezone'], 'Asia/Tehran');

    const createArgs = {
      title: 'Review test suite',
      date: '2026-12-23',
      startMinutes: 720,
      durationMinutes: 45,
      idempotencyKey: 'e2e-create-001',
    };
    const first = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'create_activity', arguments: createArgs }, accessToken))
        .json,
    );
    assertValidToolOutput('create_activity', first);
    assert.equal(first.envelope.deduplicated, false);

    const second = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'create_activity', arguments: createArgs }, accessToken))
        .json,
    );
    assertValidToolOutput('create_activity', second);
    assert.equal(second.envelope.deduplicated, true);

    const createdId = (first.envelope.data?.['activity'] as Record<string, unknown>)['id'] as string;

    const updated = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'update_activity',
            arguments: {
              activityId: createdId,
              title: 'Review MCP test suite',
              status: 'completed',
              idempotencyKey: 'e2e-update-001',
            },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('update_activity', updated);
    assert.equal(
      (updated.envelope.data?.['activity'] as Record<string, unknown>)['title'],
      'Review MCP test suite',
    );

    // Non-destructive daily plan succeeds without confirmationId
    const plan = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'create_daily_plan',
            arguments: {
              date: '2026-12-24',
              summary: 'Focus day',
              replaceExisting: false,
              activities: [
                {
                  title: 'Morning deep work',
                  date: '2026-12-24',
                  startMinutes: 540,
                  durationMinutes: 90,
                },
              ],
              idempotencyKey: 'e2e-plan-001',
            },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('create_daily_plan', plan);
    assert.equal(plan.envelope.data?.['replacedCount'], 0);

    // Replacing an existing daily plan requires explicit confirmation
    const replaceArgs = {
      date: '2026-12-24',
      summary: 'Updated focus day',
      replaceExisting: true,
      activities: [
        {
          title: 'Afternoon deep work',
          date: '2026-12-24',
          startMinutes: 780,
          durationMinutes: 90,
        },
      ],
      idempotencyKey: 'e2e-plan-replace-001',
    };
    const replaceChallenge = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          { name: 'create_daily_plan', arguments: replaceArgs },
          accessToken,
        )
      ).json,
    );
    assert.equal(replaceChallenge.isError, true);
    assert.equal(replaceChallenge.envelope.error?.code, 'CONFIRMATION_REQUIRED');
    assert.equal(replaceChallenge.structuredContent, undefined);
    const replaceConfirmId = (
      replaceChallenge.envelope.error as { confirmationId?: string; confirmationUrl?: string } | undefined
    )?.confirmationId;
    const replaceConfirmUrl = (
      replaceChallenge.envelope.error as { confirmationUrl?: string } | undefined
    )?.confirmationUrl;
    assert.ok(replaceConfirmId);
    assert.ok(replaceConfirmUrl?.includes('/confirmations/review?token='));

    // Bob cannot approve Alice's confirmation challenge
    await assert.rejects(() => confirmations.approve(replaceConfirmId, 'uid-bob'));

    await confirmations.approve(replaceConfirmId, 'uid-alice');
    const replaced = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'create_daily_plan',
            arguments: { ...replaceArgs, confirmationId: replaceConfirmId },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('create_daily_plan', replaced);
    assert.equal(replaced.envelope.data?.['replacedCount'], 1);

    // Deleting an activity requires explicit confirmation
    const deleteArgs = {
      activityId: createdId,
      idempotencyKey: 'e2e-delete-001',
    };
    const deleteChallenge = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'delete_activity', arguments: deleteArgs }, accessToken))
        .json,
    );
    assert.equal(deleteChallenge.isError, true);
    assert.equal(deleteChallenge.envelope.error?.code, 'CONFIRMATION_REQUIRED');
    assert.equal(deleteChallenge.structuredContent, undefined);
    const deleteConfirmId = (
      deleteChallenge.envelope.error as { confirmationId?: string; confirmationUrl?: string } | undefined
    )?.confirmationId;
    const deleteConfirmUrl = (
      deleteChallenge.envelope.error as { confirmationUrl?: string } | undefined
    )?.confirmationUrl;
    assert.ok(deleteConfirmId);
    assert.ok(deleteConfirmUrl?.includes('/confirmations/review?token='));

    // Bob cannot approve Alice's delete challenge
    await assert.rejects(() => confirmations.approve(deleteConfirmId, 'uid-bob'));

    await confirmations.approve(deleteConfirmId, 'uid-alice');
    const deleted = parseToolEnvelope(
      (
        await mcpRpc(
          'tools/call',
          {
            name: 'delete_activity',
            arguments: { ...deleteArgs, confirmationId: deleteConfirmId },
          },
          accessToken,
        )
      ).json,
    );
    assertValidToolOutput('delete_activity', deleted);
    assert.equal(deleted.envelope.data?.['deletedActivityId'], createdId);
  });

  it('blocks access immediately after /oauth/revoke', async () => {
    const revokeResp = await fetch(`${baseUrl}/oauth/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: refreshToken }),
    });
    assert.equal(revokeResp.status, 200);

    const afterRevoke = await mcpRpc('tools/list', {}, accessToken);
    assert.equal(afterRevoke.status, 401);
  });

  it('enforces OAuth endpoint rate limits with HTTP 429 and Retry-After', async () => {
    const rlConfig = loadConfig({
      NODE_ENV: 'test',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://mcp.example.test',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
      RATE_LIMIT_REGISTER_PER_HOUR: '2',
      OAUTH_MAX_CLIENTS: '10',
    });
    const rlApp = createApp({
      config: rlConfig,
      oauth: new OAuthService(rlConfig, new OAuthTokenStore(), null),
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations: new ConfirmationStore(300, rlConfig.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    const rlServer = await new Promise<Server>((resolve) => {
      const s = rlApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const addr = rlServer.address();
      assert.ok(addr && typeof addr !== 'string');
      const rlBase = `http://127.0.0.1:${addr.port}`;
      const body = JSON.stringify({
        client_name: 'RL Client',
        redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/rl'],
      });

      const r1 = await fetch(`${rlBase}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      });
      const r2 = await fetch(`${rlBase}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      });
      const r3 = await fetch(`${rlBase}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      });

      assert.equal(r1.status, 201);
      assert.equal(r1.headers.get('x-ratelimit-limit'), '2');
      assert.equal(r2.status, 201);
      assert.equal(r2.headers.get('x-ratelimit-remaining'), '0');
      assert.equal(r3.status, 429);
      assert.ok(Number(r3.headers.get('retry-after')) >= 1);
      const errJson = (await r3.json()) as { error: string };
      assert.equal(errJson.error, 'temporarily_unavailable');
    } finally {
      await new Promise<void>((resolve) => rlServer.close(() => resolve()));
    }
  });

  it('rejects unsupported non-empty notes and non-default priority in create_activity, update_activity, and create_daily_plan', async () => {
    // Use a fresh access token (since earlier test revoked Alice's initial refresh token).
    const testConfig = loadConfig({
      NODE_ENV: 'test',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://mcp.example.test',
      GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
    });
    const repo = new FakeMyPlanRepository();
    const oauth = new OAuthService(testConfig, new OAuthTokenStore(), null);
    const app = createApp({
      config: testConfig,
      oauth,
      tools: {
        repository: repo,
        confirmations: new ConfirmationStore(300, testConfig.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });
    const srv = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const addr = srv.address();
      assert.ok(addr && typeof addr !== 'string');
      const localBase = `http://127.0.0.1:${addr.port}`;
      const client = await oauth.registerDynamicClient({
        client_name: 'Validation Test',
        redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/val'],
      });
      const verifier = crypto.randomBytes(32).toString('base64url');
      const code = await oauth.issueAuthorizationCode({
        clientId: client.client_id,
        redirectUri: client.redirect_uris[0]!,
        codeChallenge: computePkceS256Challenge(verifier),
        scopes: ['myplan:read', 'myplan:write'],
        firebaseUid: 'uid-val',
        email: 'val@example.com',
        displayName: 'Val',
      });
      const pair = await oauth.exchangeAuthorizationCode({
        code,
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0]!,
        code_verifier: verifier,
      });

      const callTool = async (name: string, args: Record<string, unknown>) => {
        const resp = await fetch(`${localBase}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${pair.access_token}`,
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: crypto.randomUUID(),
            method: 'tools/call',
            params: { name, arguments: args },
          }),
        });
        const text = await resp.text();
        const dataLine = text.split('\n').find((line) => line.startsWith('data: '));
        const json = dataLine ? (JSON.parse(dataLine.slice(6)) as Record<string, unknown>) : (JSON.parse(text) as Record<string, unknown>);
        return json['result'] as { isError?: boolean; content?: Array<{ text: string }> };
      };

      const badCreateNotes = await callTool('create_activity', {
        title: 'Task with note',
        notes: 'Keep this note',
        date: '2026-12-23',
        startMinutes: 600,
        durationMinutes: 30,
        idempotencyKey: 'val-create-notes-1',
      });
      assert.equal(badCreateNotes.isError, true);
      assert.match(badCreateNotes.content?.[0]?.text ?? '', /notes.*not supported/i);

      const badCreatePriority = await callTool('create_activity', {
        title: 'Urgent task',
        priority: 'high',
        date: '2026-12-23',
        startMinutes: 600,
        durationMinutes: 30,
        idempotencyKey: 'val-create-prio-1',
      });
      assert.equal(badCreatePriority.isError, true);
      assert.match(badCreatePriority.content?.[0]?.text ?? '', /priority.*not supported/i);

      const badUpdateNotes = await callTool('update_activity', {
        activityId: 'act-1',
        notes: 'Updated note',
        idempotencyKey: 'val-update-notes-1',
      });
      assert.equal(badUpdateNotes.isError, true);
      assert.match(badUpdateNotes.content?.[0]?.text ?? '', /notes.*not supported/i);

      const badUpdatePriority = await callTool('update_activity', {
        activityId: 'act-1',
        priority: 'low',
        idempotencyKey: 'val-update-prio-1',
      });
      assert.equal(badUpdatePriority.isError, true);
      assert.match(badUpdatePriority.content?.[0]?.text ?? '', /priority.*not supported/i);

      const badPlan = await callTool('create_daily_plan', {
        date: '2026-12-24',
        replaceExisting: false,
        activities: [
          {
            title: 'Plan item',
            notes: 'Unsupported plan note',
            date: '2026-12-24',
            startMinutes: 600,
            durationMinutes: 30,
          },
        ],
        idempotencyKey: 'val-plan-notes-1',
      });
      assert.equal(badPlan.isError, true);
      assert.match(badPlan.content?.[0]?.text ?? '', /notes.*not supported/i);
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
