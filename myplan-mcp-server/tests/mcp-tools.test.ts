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
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

let server: Server;
let baseUrl = '';
let accessToken = '';
let refreshToken = '';
let testClientId = '';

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
  };
  const envelope = JSON.parse(result.content![0]!.text) as {
    ok: boolean;
    tool: string;
    permissionCategory: string;
    deduplicated?: boolean;
    data?: Record<string, unknown>;
    error?: { code: string; message: string };
  };
  return { isError: Boolean(result.isError), envelope };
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

    const store = new OAuthTokenStore();
    const oauth = new OAuthService(config, store, null);
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: repo,
        confirmations: new ConfirmationStore(300),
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
    const verifier = crypto.randomBytes(32).toString('base64url');
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(verifier),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });
    const pair = await oauth.exchangeAuthorizationCode({
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: verifier,
    });
    accessToken = pair.access_token;
    refreshToken = pair.refresh_token;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('serves OAuth 2.1 discovery metadata and rejects unauthenticated /mcp requests', async () => {
    const asMeta = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    assert.equal(asMeta.status, 200);
    const asJson = (await asMeta.json()) as { code_challenge_methods_supported: string[] };
    assert.deepEqual(asJson.code_challenge_methods_supported, ['S256']);

    const unauth = await mcpRpc('tools/list', {});
    assert.equal(unauth.status, 401);
    assert.ok(unauth.headers.get('www-authenticate')?.includes('Bearer'));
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

  it('registers and lists all 12 MyPlan MCP tools over Streamable HTTP', async () => {
    const resp = await mcpRpc('tools/list', {}, accessToken);
    assert.equal(resp.status, 200);
    const tools = ((resp.json?.['result'] as { tools: Array<{ name: string }> }).tools ?? []).map(
      (t) => t.name,
    );
    const expected = [
      'get_user_profile',
      'get_goals',
      'get_activities',
      'get_daily_schedule',
      'get_weekly_schedule',
      'get_statistics',
      'find_free_time',
      'set_user_timezone',
      'create_activity',
      'update_activity',
      'delete_activity',
      'create_daily_plan',
    ];
    for (const name of expected) {
      assert.ok(tools.includes(name), `Missing registered MCP tool: ${name}`);
    }
  });

  it('executes read tools, finds free time, computes statistics, and creates activities idempotently', async () => {
    const statsResp = await mcpRpc(
      'tools/call',
      {
        name: 'get_statistics',
        arguments: { dateFrom: '2026-12-23', dateTo: '2026-12-23' },
      },
      accessToken,
    );
    const stats = parseToolEnvelope(statsResp.json);
    assert.equal(stats.isError, false);
    assert.equal(stats.envelope.data?.['completedActivities'], 1);
    assert.equal(stats.envelope.data?.['activeGoalsCount'], 1);

    const freeResp = await mcpRpc(
      'tools/call',
      {
        name: 'find_free_time',
        arguments: { date: '2026-12-23', minDurationMinutes: 60 },
      },
      accessToken,
    );
    const free = parseToolEnvelope(freeResp.json);
    assert.equal(free.isError, false);
    assert.equal((free.envelope.data?.['freeSlots'] as unknown[]).length, 2);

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
    const second = parseToolEnvelope(
      (await mcpRpc('tools/call', { name: 'create_activity', arguments: createArgs }, accessToken))
        .json,
    );
    assert.equal(first.isError, false);
    assert.equal(first.envelope.deduplicated, false);
    assert.equal(second.envelope.deduplicated, true);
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
});
