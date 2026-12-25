import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Server } from 'node:http';
import { describe, it } from 'node:test';
import type { IdentityVerifier } from '../src/auth/googleVerifier.js';
import { OAuthService } from '../src/auth/oauthService.js';
import { OAuthTokenStore, computePkceS256Challenge } from '../src/auth/tokenStore.js';
import { loadConfig } from '../src/config/env.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { createApp } from '../src/server/createApp.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

function createOidcConfig() {
  return loadConfig({
    NODE_ENV: 'test',
    PORT: '8080',
    PUBLIC_BASE_URL: 'https://mcp.example.test',
    GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
    GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-placeholder-value',
    TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
    OAUTH_ENABLE_DCR: 'true',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
  });
}

async function withServer(
  app: ReturnType<typeof createApp>,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function issueToken(
  oauth: OAuthService,
  clientId: string,
  redirectUri: string,
  scopes: Array<'openid' | 'email' | 'myplan:read' | 'myplan:write'>,
  identity: { firebaseUid: string; email: string; emailVerified: boolean; displayName: string },
) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const code = await oauth.issueAuthorizationCode({
    clientId,
    redirectUri,
    codeChallenge: computePkceS256Challenge(verifier),
    scopes,
    firebaseUid: identity.firebaseUid,
    email: identity.email,
    emailVerified: identity.emailVerified,
    displayName: identity.displayName,
  });
  return oauth.exchangeAuthorizationCode({
    code,
    client_id: clientId,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
}

describe('Stage 6 OpenID Connect Discovery, Scopes, and UserInfo Security', () => {
  it('publishes accurate OAuth AS and OIDC discovery metadata advertising openid, email, and userinfo_endpoint without fake id_token claims', async () => {
    const config = createOidcConfig();
    const oauth = new OAuthService(config, new OAuthTokenStore(), null);
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations: new ConfirmationStore(300, config.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    await withServer(app, async (baseUrl) => {
      const asResp = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
      assert.equal(asResp.status, 200);
      const asMeta = (await asResp.json()) as Record<string, unknown>;
      assert.equal(asMeta['userinfo_endpoint'], 'https://mcp.example.test/oauth/userinfo');
      assert.equal(asMeta['registration_endpoint'], 'https://mcp.example.test/oauth/register');
      assert.deepEqual(asMeta['scopes_supported'], ['openid', 'email', 'myplan:read', 'myplan:write']);

      const oidcResp = await fetch(`${baseUrl}/.well-known/openid-configuration`);
      assert.equal(oidcResp.status, 200);
      const oidc = (await oidcResp.json()) as Record<string, unknown>;
      assert.equal(oidc['issuer'], 'https://mcp.example.test');
      assert.equal(oidc['authorization_endpoint'], 'https://mcp.example.test/oauth/authorize');
      assert.equal(oidc['token_endpoint'], 'https://mcp.example.test/oauth/token');
      assert.equal(oidc['userinfo_endpoint'], 'https://mcp.example.test/oauth/userinfo');
      assert.equal(oidc['registration_endpoint'], 'https://mcp.example.test/oauth/register');
      assert.deepEqual(oidc['subject_types_supported'], ['pairwise']);
      assert.deepEqual(oidc['scopes_supported'], ['openid', 'email', 'myplan:read', 'myplan:write']);
      assert.deepEqual(oidc['claims_supported'], ['sub', 'email', 'email_verified']);
      assert.equal(oidc['id_token_signing_alg_values_supported'], undefined);
    });
  });

  it('enforces auth, openid scope, email scope, genuine email_verified flag, and never leaks Firebase UID in UserInfo', async () => {
    const config = createOidcConfig();
    const verifierStub: IdentityVerifier = {
      exchangeGoogleCodeAndResolveFirebaseUid: async () => ({
        firebaseUid: 'internal-firebase-uid-secret-99',
        email: 'reviewer@example.com',
        emailVerified: true,
        displayName: 'Reviewer',
      }),
      assertFirebaseUserActive: async (uid) => ({
        firebaseUid: uid,
        email: 'reviewer@example.com',
        emailVerified: true,
        displayName: 'Reviewer',
      }),
    };
    const oauth = new OAuthService(config, new OAuthTokenStore(), verifierStub);
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations: new ConfirmationStore(300, config.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    const client = await oauth.registerDynamicClient({
      client_name: 'OIDC Test Client',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/oidc'],
    });
    const redirectUri = client.redirect_uris[0]!;

    const fullToken = await issueToken(
      oauth,
      client.client_id,
      redirectUri,
      ['openid', 'email', 'myplan:read'],
      {
        firebaseUid: 'internal-firebase-uid-secret-99',
        email: 'reviewer@example.com',
        emailVerified: true,
        displayName: 'Reviewer',
      },
    );
    const openIdOnlyToken = await issueToken(oauth, client.client_id, redirectUri, ['openid'], {
      firebaseUid: 'internal-firebase-uid-secret-99',
      email: 'reviewer@example.com',
      emailVerified: true,
      displayName: 'Reviewer',
    });
    const unverifiedToken = await issueToken(
      oauth,
      client.client_id,
      redirectUri,
      ['openid', 'email'],
      {
        firebaseUid: 'unverified-uid-42',
        email: 'pending@example.com',
        emailVerified: false,
        displayName: 'Pending',
      },
    );
    const mcpOnlyToken = await issueToken(
      oauth,
      client.client_id,
      redirectUri,
      ['myplan:read'],
      {
        firebaseUid: 'internal-firebase-uid-secret-99',
        email: 'reviewer@example.com',
        emailVerified: true,
        displayName: 'Reviewer',
      },
    );

    await withServer(app, async (baseUrl) => {
      // Unauthenticated -> 401
      const noAuth = await fetch(`${baseUrl}/oauth/userinfo`);
      assert.equal(noAuth.status, 401);

      // Invalid token -> 401
      const badAuth = await fetch(`${baseUrl}/oauth/userinfo`, {
        headers: { Authorization: 'Bearer not-a-real-token' },
      });
      assert.equal(badAuth.status, 401);

      // Missing openid scope -> 403 insufficient_scope
      const missingOpenId = await fetch(`${baseUrl}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${mcpOnlyToken.access_token}` },
      });
      assert.equal(missingOpenId.status, 403);
      assert.equal(((await missingOpenId.json()) as { error: string }).error, 'insufficient_scope');

      // openid only -> opaque sub, no email or internal UID
      const subOnly = await fetch(`${baseUrl}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${openIdOnlyToken.access_token}` },
      });
      assert.equal(subOnly.status, 200);
      assert.equal(subOnly.headers.get('cache-control'), 'no-store');
      const subOnlyJson = (await subOnly.json()) as Record<string, unknown>;
      assert.ok(typeof subOnlyJson['sub'] === 'string' && subOnlyJson['sub'].startsWith('mp_sub_'));
      assert.equal(subOnlyJson['email'], undefined);
      assert.equal(subOnlyJson['email_verified'], undefined);
      assert.ok(!JSON.stringify(subOnlyJson).includes('internal-firebase-uid-secret-99'));

      // openid + email + genuinely verified -> opaque sub + email + email_verified: true (GET & POST)
      for (const method of ['GET', 'POST'] as const) {
        const resp = await fetch(`${baseUrl}/oauth/userinfo`, {
          method,
          headers: { Authorization: `Bearer ${fullToken.access_token}` },
        });
        assert.equal(resp.status, 200);
        const body = (await resp.json()) as Record<string, unknown>;
        assert.equal(body['sub'], subOnlyJson['sub'], 'sub must be stable across tokens for same user');
        assert.equal(body['email'], 'reviewer@example.com');
        assert.equal(body['email_verified'], true);
        assert.ok(!JSON.stringify(body).includes('internal-firebase-uid-secret-99'));
        assert.ok(!JSON.stringify(body).includes('firebaseUid'));
        assert.ok(!JSON.stringify(body).includes('linkId'));
      }

      // email_verified: false when account was NOT verified via Google
      const unverifiedResp = await fetch(`${baseUrl}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${unverifiedToken.access_token}` },
      });
      assert.equal(unverifiedResp.status, 200);
      const unverifiedBody = (await unverifiedResp.json()) as Record<string, unknown>;
      assert.equal(unverifiedBody['email'], 'pending@example.com');
      assert.equal(unverifiedBody['email_verified'], false);
      assert.notEqual(unverifiedBody['sub'], subOnlyJson['sub']);

      // Revoked token -> 401 on UserInfo
      await oauth.revoke(fullToken.access_token);
      const revokedResp = await fetch(`${baseUrl}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${fullToken.access_token}` },
      });
      assert.equal(revokedResp.status, 401);
    });
  });

  it('rejects unsupported scopes and preserves emailVerified across refresh-token rotation', async () => {
    const config = createOidcConfig();
    const verifierStub: IdentityVerifier = {
      exchangeGoogleCodeAndResolveFirebaseUid: async () => ({
        firebaseUid: 'uid-alice',
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice',
      }),
      assertFirebaseUserActive: async (uid) => ({
        firebaseUid: uid,
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice',
      }),
    };
    const oauth = new OAuthService(config, new OAuthTokenStore(), verifierStub);
    assert.deepEqual(oauth.parseScopes('openid email myplan:read'), [
      'openid',
      'email',
      'myplan:read',
    ]);
    assert.deepEqual(oauth.parseScopes(undefined), ['myplan:read', 'myplan:write']);
    assert.throws(() => oauth.parseScopes('profile phone'));

    const client = await oauth.registerDynamicClient({
      client_name: 'Refresh OIDC Test',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/refresh-oidc'],
    });
    const pair = await issueToken(
      oauth,
      client.client_id,
      client.redirect_uris[0]!,
      ['openid', 'email'],
      {
        firebaseUid: 'uid-alice',
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice',
      },
    );
    const refreshed = await oauth.rotateRefreshToken({
      refresh_token: pair.refresh_token,
      client_id: client.client_id,
    });
    const validated = await oauth.validateAccessToken(refreshed.access_token);
    assert.ok(validated);
    assert.equal(validated.emailVerified, true);
    const claims = oauth.buildUserInfoResponse(validated);
    assert.equal(claims.email, 'alice@example.com');
    assert.equal(claims.email_verified, true);
    assert.ok(!claims.sub.includes('uid-alice'));
  });
});
