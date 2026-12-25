import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import type { Auth } from 'firebase-admin/auth';
import {
  FirestoreOAuthStore,
  OAUTH_COLLECTIONS,
  type OAuthCollectionLike,
  type OAuthDocRefLike,
  type OAuthDocSnapshotLike,
  type OAuthFirestoreLike,
  type OAuthQueryLike,
  type OAuthTransactionLike,
} from '../src/auth/firestoreTokenStore.js';
import {
  GoogleFirebaseIdentityVerifier,
  GOOGLE_JWKS_URI,
  IdentityVerificationError,
} from '../src/auth/googleVerifier.js';
import { OAuthError, OAuthService } from '../src/auth/oauthService.js';
import {
  FirestoreRateLimitStore,
  RATE_LIMIT_COLLECTION,
} from '../src/auth/rateLimiter.js';
import { renderGoogleSignInPage } from '../src/auth/signInPage.js';
import { OAuthTokenStore, computePkceS256Challenge } from '../src/auth/tokenStore.js';
import { loadConfig } from '../src/config/env.js';

function createTestConfig() {
  return loadConfig({
    NODE_ENV: 'test',
    PORT: '8080',
    PUBLIC_BASE_URL: 'https://mcp.example.test',
    GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
    GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-placeholder-value',
    OAUTH_ENABLE_DCR: 'true',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
    ACCESS_TOKEN_TTL_SECONDS: '900',
  });
}

function createTestOAuth() {
  const config = createTestConfig();
  const store = new OAuthTokenStore();
  const oauth = new OAuthService(config, store, null);
  return { config, store, oauth };
}

class FakePersistentFirestore implements OAuthFirestoreLike {
  public readonly docs = new Map<string, Record<string, unknown>>();
  public readonly collectionsAccessed = new Set<string>();

  private snapshot(path: string, id: string): OAuthDocSnapshotLike {
    const data = this.docs.get(path);
    return {
      id,
      exists: data !== undefined,
      data: () => (data ? structuredClone(data) : undefined),
    };
  }

  private docRef(colName: string, id: string): OAuthDocRefLike {
    const path = `${colName}/${id}`;
    return {
      id,
      get: async () => this.snapshot(path, id),
      set: async (data: Record<string, unknown>) => {
        this.docs.set(path, structuredClone(data));
      },
      update: async (data: Record<string, unknown>) => {
        const current = this.docs.get(path);
        if (!current) throw new Error(`Missing document at ${path}`);
        this.docs.set(path, { ...current, ...structuredClone(data) });
      },
      delete: async () => {
        this.docs.delete(path);
      },
    };
  }

  private buildQuery(
    colName: string,
    filters: Array<{ field: string; op: '==' | '<='; value: unknown }>,
  ): OAuthQueryLike {
    return {
      where: (field, op, value) => this.buildQuery(colName, [...filters, { field, op, value }]),
      get: async () => {
        const prefix = `${colName}/`;
        const matched: OAuthDocSnapshotLike[] = [];
        for (const [path, data] of this.docs.entries()) {
          if (!path.startsWith(prefix)) continue;
          const id = path.slice(prefix.length);
          const ok = filters.every((f) => {
            const actual = data[f.field];
            if (f.op === '==') return actual === f.value;
            if (f.op === '<=') return typeof actual === 'number' && typeof f.value === 'number' && actual <= f.value;
            return false;
          });
          if (ok) matched.push({ id, exists: true, data: () => structuredClone(data) });
        }
        return { docs: matched };
      },
    };
  }

  collection(name: string): OAuthCollectionLike {
    this.collectionsAccessed.add(name);
    const query = this.buildQuery(name, []);
    return {
      doc: (id: string) => this.docRef(name, id),
      where: (field, op, value) => query.where(field, op, value),
      get: () => query.get(),
    };
  }

  async runTransaction<T>(fn: (tx: OAuthTransactionLike) => Promise<T>): Promise<T> {
    const ops: Array<() => Promise<unknown>> = [];
    const tx: OAuthTransactionLike = {
      get: (ref) => ref.get(),
      set: (ref, data) => {
        ops.push(() => ref.set(data));
      },
      update: (ref, data) => {
        ops.push(() => ref.update(data));
      },
      delete: (ref) => {
        ops.push(() => ref.delete());
      },
    };
    const result = await fn(tx);
    for (const op of ops) await op();
    return result;
  }
}

interface MockFirebaseUser {
  uid: string;
  email: string;
  displayName?: string | null;
  disabled?: boolean;
}

function createFakeFirebaseAuth(users: MockFirebaseUser[]) {
  const byEmail = new Map(users.map((u) => [u.email.toLowerCase(), u]));
  const byUid = new Map(users.map((u) => [u.uid, u]));
  let createUserCalled = false;

  const auth = {
    getUserByEmail: async (email: string) => {
      const user = byEmail.get(email.toLowerCase());
      if (!user) {
        const err = new Error('User not found') as Error & { code: string };
        err.code = 'auth/user-not-found';
        throw err;
      }
      return {
        uid: user.uid,
        email: user.email,
        displayName: user.displayName ?? null,
        disabled: Boolean(user.disabled),
      };
    },
    getUser: async (uid: string) => {
      const user = byUid.get(uid);
      if (!user) {
        const err = new Error('User not found') as Error & { code: string };
        err.code = 'auth/user-not-found';
        throw err;
      }
      return {
        uid: user.uid,
        email: user.email,
        displayName: user.displayName ?? null,
        disabled: Boolean(user.disabled),
      };
    },
    createUser: async () => {
      createUserCalled = true;
      throw new Error('createUser must NEVER be called during MCP authentication');
    },
  } as unknown as Auth;

  return {
    auth,
    usersByUid: byUid,
    usersByEmail: byEmail,
    wasCreateUserCalled: () => createUserCalled,
  };
}

interface TestSigningKey {
  kid: string;
  privateKey: crypto.KeyObject;
  publicJwk: Record<string, unknown>;
}

function generateTestSigningKey(kid: string): TestSigningKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  return {
    kid,
    privateKey,
    publicJwk: { ...jwk, kid, alg: 'RS256', use: 'sig' },
  };
}

const DEFAULT_TEST_GOOGLE_KEY = generateTestSigningKey('test-google-kid-1');

function signTestJwt(
  claims: Record<string, unknown>,
  key: TestSigningKey = DEFAULT_TEST_GOOGLE_KEY,
  headerOverrides: Record<string, unknown> = {},
): string {
  const header = { alg: 'RS256', typ: 'JWT', kid: key.kid, ...headerOverrides };
  const headerB64 = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signature = crypto.sign('RSA-SHA256', signingInput, key.privateKey).toString('base64url');
  return `${headerB64}.${payloadB64}.${signature}`;
}

async function withMockedGoogleFetch<T>(
  claims: {
    aud: string;
    iss: string;
    sub?: string;
    email: string;
    email_verified: boolean | string;
    name?: string;
    exp?: number | string;
    nbf?: number;
    iat?: number;
  },
  fn: (stats: { jwksFetches: number }) => Promise<T>,
  options?: {
    signingKey?: TestSigningKey;
    jwksKeys?: TestSigningKey[];
    jwksResolver?: (fetchCount: number) => TestSigningKey[];
    headerOverrides?: Record<string, unknown>;
    rawIdToken?: string;
    tamperSignature?: boolean;
  },
): Promise<T> {
  const originalFetch = globalThis.fetch;
  const key = options?.signingKey ?? DEFAULT_TEST_GOOGLE_KEY;
  const nowSec = Math.floor(Date.now() / 1000);
  const jwtClaims: Record<string, unknown> = {
    sub: 'google-sub-123456',
    iat: nowSec - 10,
    ...claims,
    exp:
      claims.exp === undefined
        ? nowSec + 3600
        : typeof claims.exp === 'string'
          ? Number(claims.exp)
          : claims.exp,
  };

  let idToken = options?.rawIdToken ?? signTestJwt(jwtClaims, key, options?.headerOverrides);
  if (options?.tamperSignature) {
    const parts = idToken.split('.');
    const sigChar = parts[2]!.startsWith('A') ? 'B' : 'A';
    idToken = `${parts[0]}.${parts[1]}.${sigChar}${parts[2]!.slice(1)}`;
  }

  const stats = { jwksFetches: 0 };

  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(JSON.stringify({ id_token: idToken }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (url === GOOGLE_JWKS_URI) {
      stats.jwksFetches += 1;
      const activeKeys = options?.jwksResolver
        ? options.jwksResolver(stats.jwksFetches)
        : (options?.jwksKeys ?? [DEFAULT_TEST_GOOGLE_KEY]);
      return new Response(JSON.stringify({ keys: activeKeys.map((k) => k.publicJwk) }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'public, max-age=3600',
        },
      });
    }
    return originalFetch(input);
  }) as typeof fetch;

  try {
    return await fn(stats);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

describe('OAuth 2.1 Authentication & Token Lifecycle', () => {
  it('enforces PKCE S256 and single-use authorization codes', async () => {
    const { oauth } = createTestOAuth();
    const client = await oauth.registerDynamicClient({
      client_name: 'ChatGPT Test Client',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });

    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = computePkceS256Challenge(verifier);
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: challenge,
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'firebase-uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });

    // Wrong verifier must fail
    await assert.rejects(
      () =>
        oauth.exchangeAuthorizationCode({
          code,
          client_id: client.client_id,
          redirect_uri: client.redirect_uris[0]!,
          code_verifier: 'wrong-verifier-value-that-does-not-match',
        }),
      (err: unknown) => err instanceof OAuthError && err.oauthError === 'invalid_grant',
    );

    // Code was consumed on attempt above — issue a fresh code and test happy path + replay rejection
    const validCode = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: challenge,
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'firebase-uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });

    const pair = await oauth.exchangeAuthorizationCode({
      code: validCode,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: verifier,
    });

    assert.equal(pair.token_type, 'Bearer');
    assert.equal(pair.expires_in, 900);
    const validated = await oauth.validateAccessToken(pair.access_token);
    assert.equal(validated?.firebaseUid, 'firebase-uid-alice');
    assert.ok(validated?.linkId.startsWith('lnk_'));

    // Replaying the same authorization code must fail
    await assert.rejects(() =>
      oauth.exchangeAuthorizationCode({
        code: validCode,
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0]!,
        code_verifier: verifier,
      }),
    );
  });

  it('rotates refresh tokens and revokes entire family on replay detection', async () => {
    const { oauth } = createTestOAuth();
    const client = await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });
    const verifier = crypto.randomBytes(32).toString('base64url');
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(verifier),
      scopes: ['myplan:read'],
      firebaseUid: 'firebase-uid-bob',
      email: 'bob@example.com',
      displayName: 'Bob',
    });

    const pair1 = await oauth.exchangeAuthorizationCode({
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: verifier,
    });

    const pair2 = await oauth.rotateRefreshToken({
      refresh_token: pair1.refresh_token,
      client_id: client.client_id,
    });

    assert.notEqual(pair1.refresh_token, pair2.refresh_token);
    assert.ok(await oauth.validateAccessToken(pair2.access_token));

    // Presenting already-rotated refresh token must trigger family + link revocation
    await assert.rejects(() =>
      oauth.rotateRefreshToken({
        refresh_token: pair1.refresh_token,
        client_id: client.client_id,
      }),
    );
    assert.equal(await oauth.validateAccessToken(pair2.access_token), null);
  });

  it('rejects non-S256 PKCE methods and unapproved redirect URIs', async () => {
    const { oauth } = createTestOAuth();
    await assert.rejects(() =>
      oauth.registerDynamicClient({
        redirect_uris: ['https://evil.example.org/steal'],
      }),
    );

    const client = await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });
    await assert.rejects(() =>
      oauth.validateAuthorizeRequest({
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0]!,
        state: 'random-state-value-1234',
        code_challenge: 'plain-challenge-123456789012345678901234567890123',
        code_challenge_method: 'plain',
      }),
    );
  });

  it('forbids MCP Inspector HTTP callback in production and gates it behind OAUTH_ENABLE_DEV_CALLBACKS outside production', async () => {
    // Valid production baseline config rejects loopback HTTP dev callbacks by default.
    const defaultProdConfig = loadConfig({
      NODE_ENV: 'production',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
      FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
      FIRESTORE_DATABASE_ID: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
      GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
      GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-placeholder-secret',
      TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES:
        'https://chatgpt.com/connector_platform_oauth_redirect,https://chat.openai.com/aip/',
    });
    const defaultProdOAuth = new OAuthService(defaultProdConfig, new OAuthTokenStore(), null);
    assert.equal(
      defaultProdOAuth.isRedirectUriAllowed('http://127.0.0.1:6274/oauth/callback'),
      false,
    );
    await assert.rejects(() =>
      defaultProdOAuth.registerDynamicClient({
        client_name: 'MCP Inspector',
        redirect_uris: ['http://127.0.0.1:6274/oauth/callback'],
      }),
    );

    // Enabling dev callbacks in production MUST fail startup config validation.
    assert.throws(() =>
      loadConfig({
        NODE_ENV: 'production',
        PORT: '8080',
        PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
        FIREBASE_PROJECT_ID: 'gen-lang-client-0244131360',
        FIRESTORE_DATABASE_ID: 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
        GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
        GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-placeholder-secret',
        TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
        OAUTH_ENABLE_DEV_CALLBACKS: 'true',
      }),
    );

    // Explicit opt-in outside production enables ONLY the exact configured dev callback URI.
    const devOptInConfig = loadConfig({
      NODE_ENV: 'development',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ENABLE_DEV_CALLBACKS: 'true',
      OAUTH_ALLOWED_REDIRECT_URIS: 'https://exact.example.com/oauth/callback',
      OAUTH_ALLOWED_REDIRECT_PREFIXES:
        'https://chatgpt.com/connector_platform_oauth_redirect,https://chat.openai.com/aip/',
    });
    const devOptInOAuth = new OAuthService(devOptInConfig, new OAuthTokenStore(), null);

    assert.equal(devOptInOAuth.isRedirectUriAllowed('http://127.0.0.1:6274/oauth/callback'), true);
    const inspectorClient = await devOptInOAuth.registerDynamicClient({
      client_name: 'MCP Inspector',
      redirect_uris: ['http://127.0.0.1:6274/oauth/callback'],
    });
    assert.deepEqual(inspectorClient.redirect_uris, ['http://127.0.0.1:6274/oauth/callback']);

    // Exact HTTPS allowlist entry works, subpaths/queries/fragments do NOT
    assert.equal(
      devOptInOAuth.isRedirectUriAllowed('https://exact.example.com/oauth/callback'),
      true,
    );

    // Reject HTTP spoofing, localhost, wrong port, queries, fragments, userinfo, traversal,
    // encoded separators, and prefix-boundary bypasses.
    for (const rejected of [
      'http://127.0.0.1:6274/oauth/callback/',
      'http://127.0.0.1:6274/oauth/callback?extra=1',
      'http://127.0.0.1:6274/oauth/callback#frag',
      'http://127.0.0.1:6274/other',
      'http://127.0.0.1:3000/oauth/callback',
      'http://localhost:6274/oauth/callback',
      'http://evil.example.com/oauth/callback',
      'https://evil.example.com/connector_platform_oauth_redirect',
      'https://exact.example.com/oauth/callback/extra',
      'https://exact.example.com/oauth/callback?foo=bar',
      'https://exact.example.com/oauth/callback#hash',
      'https://chatgpt.com/connector_platform_oauth_redirect_evil/cb',
      'https://chatgpt.com/connector_platform_oauth_redirect/../evil',
      'https://chatgpt.com/connector_platform_oauth_redirect/%2e%2e/evil',
      'https://chatgpt.com/connector_platform_oauth_redirect/%2fevil',
      'https://chatgpt.com/connector_platform_oauth_redirect\\evil',
      'https://user:pass@chatgpt.com/connector_platform_oauth_redirect/test',
      'https://chatgpt.com:8443/connector_platform_oauth_redirect/test',
      'https://chat.openai.com/aip-evil/oauth/callback',
    ]) {
      assert.equal(
        devOptInOAuth.isRedirectUriAllowed(rejected),
        false,
        `Expected rejected: ${rejected}`,
      );
    }

    // Legacy allowed HTTPS path-segment prefixes remain permitted during migration
    assert.equal(
      devOptInOAuth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect/test'),
      true,
    );
    assert.equal(
      devOptInOAuth.isRedirectUriAllowed('https://chat.openai.com/aip/g-123/oauth/callback'),
      true,
    );
  });

  it('immediately invalidates tokens on explicit revocation', async () => {
    const { oauth } = createTestOAuth();
    const client = await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });
    const verifier = crypto.randomBytes(32).toString('base64url');
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(verifier),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'firebase-uid-carol',
      email: 'carol@example.com',
      displayName: 'Carol',
    });

    const pair = await oauth.exchangeAuthorizationCode({
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: verifier,
    });
    assert.ok(await oauth.validateAccessToken(pair.access_token));
    await oauth.revoke(pair.refresh_token);
    assert.equal(await oauth.validateAccessToken(pair.access_token), null);
  });

  it('escapes client names and includes cross-account guidance on the dedicated Sign-In page', () => {
    const html = renderGoogleSignInPage({
      clientName: '<script>alert(1)</script>ChatGPT',
      scopes: ['myplan:read', 'myplan:write'],
      pendingState: 'state" onclick="evil()',
    });
    assert.ok(!html.includes('<script>'));
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;ChatGPT'));
    assert.ok(html.includes('state&quot; onclick=&quot;evil()'));
    assert.ok(html.includes('does <strong>not</strong> need to match'));
    assert.ok(html.includes('action="/oauth/google/start"'));
  });
});

describe('Google Sign-In Only Verification & Durable Persistence', () => {
  it('authenticates an existing MyPlan Google account (even when different from ChatGPT email)', async () => {
    const config = createTestConfig();
    const fakeFirebase = createFakeFirebaseAuth([
      {
        uid: 'myplan-real-uid-123',
        email: 'myplan-user@gmail.com',
        displayName: 'MyPlan User',
      },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);
    const db = new FakePersistentFirestore();
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), verifier);

    const client = await oauth.registerDynamicClient({
      client_name: 'ChatGPT (signed in as other-account@gmail.com)',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });
    const pkceVerifier = crypto.randomBytes(32).toString('base64url');
    const pending = await oauth.createPendingGoogleLogin({
      clientId: client.client_id,
      clientName: client.client_name,
      redirectUri: client.redirect_uris[0]!,
      clientState: 'chatgpt-state-123456',
      codeChallenge: computePkceS256Challenge(pkceVerifier),
      scopes: ['myplan:read', 'myplan:write'],
    });

    const googleUrl = await oauth.buildGoogleAuthorizeUrlForPending(
      pending.pendingState,
      pending.browserNonce,
    );
    assert.ok(googleUrl.includes('prompt=select_account'));
    assert.ok(googleUrl.startsWith('https://accounts.google.com/o/oauth2/v2/auth?'));

    const { redirectUrl } = await withMockedGoogleFetch(
      {
        aud: config.googleOAuthClientId!,
        iss: 'https://accounts.google.com',
        email: 'myplan-user@gmail.com',
        email_verified: true,
        name: 'MyPlan User',
        exp: String(Math.floor(Date.now() / 1000) + 3600),
      },
      () =>
        oauth.completeGoogleCallback(
          pending.pendingState,
          pending.browserNonce,
          'google-auth-code-xyz',
        ),
    );

    const returned = new URL(redirectUrl);
    assert.equal(returned.searchParams.get('state'), 'chatgpt-state-123456');
    const authCode = returned.searchParams.get('code')!;
    const pair = await oauth.exchangeAuthorizationCode({
      code: authCode,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: pkceVerifier,
    });

    const authed = await oauth.validateAccessToken(pair.access_token);
    assert.equal(authed?.firebaseUid, 'myplan-real-uid-123');
    assert.equal(authed?.email, 'myplan-user@gmail.com');
    assert.equal(fakeFirebase.wasCreateUserCalled(), false);

    // Ensure durable OAuth storage uses only isolated mcp_oauth_* collections, never users/*
    for (const col of db.collectionsAccessed) {
      assert.ok(
        (Object.values(OAUTH_COLLECTIONS) as string[]).includes(col),
        `Unexpected collection accessed by OAuth store: ${col}`,
      );
    }
  });

  it('rejects Google emails not registered in MyPlan Firebase Auth without creating a user', async () => {
    const config = createTestConfig();
    const fakeFirebase = createFakeFirebaseAuth([]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);

    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          {
            aud: config.googleOAuthClientId!,
            iss: 'https://accounts.google.com',
            email: 'stranger@gmail.com',
            email_verified: true,
            exp: String(Math.floor(Date.now() / 1000) + 3600),
          },
          () => verifier.exchangeGoogleCodeAndResolveFirebaseUid('code', 'https://mcp.example.test/oauth/google/callback'),
        ),
      (err: unknown) =>
        err instanceof IdentityVerificationError &&
        err.code === 'user_not_found' &&
        err.statusCode === 403,
    );
    assert.equal(fakeFirebase.wasCreateUserCalled(), false);
  });

  it('rejects unverified Google emails before querying Firebase Auth', async () => {
    const config = createTestConfig();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'u1', email: 'unverified@gmail.com' },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);

    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          {
            aud: config.googleOAuthClientId!,
            iss: 'https://accounts.google.com',
            email: 'unverified@gmail.com',
            email_verified: false,
            exp: String(Math.floor(Date.now() / 1000) + 3600),
          },
          () => verifier.exchangeGoogleCodeAndResolveFirebaseUid('code', 'https://mcp.example.test/oauth/google/callback'),
        ),
      (err: unknown) =>
        err instanceof IdentityVerificationError &&
        err.code === 'unverified_email' &&
        err.statusCode === 403,
    );
  });

  it('rejects disabled Firebase users at sign-in and revokes deleted/disabled users on refresh', async () => {
    const config = createTestConfig();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'disabled-uid', email: 'disabled@gmail.com', disabled: true },
      { uid: 'active-uid', email: 'active@gmail.com', disabled: false },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);

    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          {
            aud: config.googleOAuthClientId!,
            iss: 'https://accounts.google.com',
            email: 'disabled@gmail.com',
            email_verified: true,
            exp: String(Math.floor(Date.now() / 1000) + 3600),
          },
          () => verifier.exchangeGoogleCodeAndResolveFirebaseUid('code', 'https://mcp.example.test/oauth/google/callback'),
        ),
      (err: unknown) =>
        err instanceof IdentityVerificationError &&
        err.code === 'user_disabled' &&
        err.statusCode === 403,
    );

    // Link an active user, then disable/delete them in Firebase Auth and verify refresh revokes access
    const db = new FakePersistentFirestore();
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
    const client = await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/test'],
    });
    const pkceVerifier = crypto.randomBytes(32).toString('base64url');
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(pkceVerifier),
      scopes: ['myplan:read'],
      firebaseUid: 'active-uid',
      email: 'active@gmail.com',
      displayName: 'Active User',
    });
    const pair = await oauth.exchangeAuthorizationCode({
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: pkceVerifier,
    });
    assert.ok(await oauth.validateAccessToken(pair.access_token));

    // Simulate user disabled/deleted in Firebase Auth
    fakeFirebase.usersByUid.delete('active-uid');
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken({
          refresh_token: pair.refresh_token,
          client_id: client.client_id,
        }),
      (err: unknown) => err instanceof OAuthError && err.statusCode === 401,
    );
    assert.equal(await oauth.validateAccessToken(pair.access_token), null);
  });

  it('survives server restarts with FirestoreOAuthStore and enforces persistent revocation', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'uid-alice', email: 'alice@gmail.com', displayName: 'Alice' },
      { uid: 'uid-bob', email: 'bob@gmail.com', displayName: 'Bob' },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);

    // Server instance #1 establishes connections for two separate users
    const oauth1 = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
    const client = await oauth1.registerDynamicClient({
      client_name: 'ChatGPT Prod',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/prod'],
    });
    const vAlice = crypto.randomBytes(32).toString('base64url');
    const cAlice = await oauth1.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(vAlice),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid: 'uid-alice',
      email: 'alice@gmail.com',
      displayName: 'Alice',
    });
    const pAlice = await oauth1.exchangeAuthorizationCode({
      code: cAlice,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: vAlice,
    });

    const vBob = crypto.randomBytes(32).toString('base64url');
    const cBob = await oauth1.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(vBob),
      scopes: ['myplan:read'],
      firebaseUid: 'uid-bob',
      email: 'bob@gmail.com',
      displayName: 'Bob',
    });
    const pBob = await oauth1.exchangeAuthorizationCode({
      code: cBob,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: vBob,
    });

    // Simulate full server restart — brand new OAuthService + FirestoreOAuthStore instances
    const oauth2 = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
    const aliceAfterRestart = await oauth2.validateAccessToken(pAlice.access_token);
    const bobAfterRestart = await oauth2.validateAccessToken(pBob.access_token);
    assert.equal(aliceAfterRestart?.firebaseUid, 'uid-alice');
    assert.equal(bobAfterRestart?.firebaseUid, 'uid-bob');

    // Refresh also works after restart
    const rotatedAlice = await oauth2.rotateRefreshToken({
      refresh_token: pAlice.refresh_token,
      client_id: client.client_id,
    });
    assert.equal(
      (await oauth2.validateAccessToken(rotatedAlice.access_token))?.firebaseUid,
      'uid-alice',
    );

    // Revoke Alice on instance #2; verify revocation persists on instance #3 while Bob stays valid
    await oauth2.revoke(rotatedAlice.refresh_token);
    const oauth3 = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
    assert.equal(await oauth3.validateAccessToken(rotatedAlice.access_token), null);
    assert.equal((await oauth3.validateAccessToken(pBob.access_token))?.firebaseUid, 'uid-bob');

    // No raw bearer tokens persisted in Firestore (hashed only)
    const serialized = JSON.stringify([...db.docs.entries()]);
    assert.ok(!serialized.includes(rotatedAlice.access_token));
    assert.ok(!serialized.includes(rotatedAlice.refresh_token));
  });
});

describe('Stage 3 OAuth Hardening: Resource Binding, DCR Cap, JWKS & Rate Limiting', () => {
  it('binds authorization codes, access tokens, and refresh tokens strictly to the canonical MCP resource (RFC 8707)', async () => {
    const { oauth } = createTestOAuth();
    const canonical = oauth.getCanonicalResourceUri();
    assert.equal(canonical, 'https://mcp.example.test/mcp');
    assert.equal(oauth.getProtectedResourceMetadata().resource, canonical);

    const client = await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/res'],
    });
    const pkceVerifier = crypto.randomBytes(32).toString('base64url');
    const challenge = computePkceS256Challenge(pkceVerifier);

    // Reject invalid/mismatched resource parameters on authorize
    for (const badResource of [
      'https://other.example.test/mcp',
      'https://mcp.example.test/other',
      'https://mcp.example.test/mcp?x=1',
      'https://mcp.example.test/mcp#frag',
      'https://user:pass@mcp.example.test/mcp',
      'not-a-url',
    ]) {
      await assert.rejects(
        () =>
          oauth.validateAuthorizeRequest({
            response_type: 'code',
            client_id: client.client_id,
            redirect_uri: client.redirect_uris[0]!,
            state: 'valid-state-1234',
            code_challenge: challenge,
            code_challenge_method: 'S256',
            resource: badResource,
          }),
        (err: unknown) => err instanceof OAuthError && err.oauthError === 'invalid_target',
      );
    }

    // Issue code bound to canonical resource, reject mismatching token exchange resource
    const code1 = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: challenge,
      scopes: ['myplan:read'],
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
      resource: canonical,
    });
    await assert.rejects(
      () =>
        oauth.exchangeAuthorizationCode({
          code: code1,
          client_id: client.client_id,
          redirect_uri: client.redirect_uris[0]!,
          code_verifier: pkceVerifier,
          resource: 'https://other.example.test/mcp',
        }),
      (err: unknown) => err instanceof OAuthError && err.oauthError === 'invalid_target',
    );

    // Fresh code -> valid token pair -> verify wrong resource audience rejected on validate & refresh
    const code2 = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: challenge,
      scopes: ['myplan:read'],
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });
    const pair = await oauth.exchangeAuthorizationCode({
      code: code2,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: pkceVerifier,
    });

    assert.equal((await oauth.validateAccessToken(pair.access_token, canonical))?.resource, canonical);
    assert.equal(await oauth.validateAccessToken(pair.access_token, 'https://other.example.test/mcp'), null);

    await assert.rejects(
      () =>
        oauth.rotateRefreshToken({
          refresh_token: pair.refresh_token,
          client_id: client.client_id,
          resource: 'https://other.example.test/mcp',
        }),
      (err: unknown) => err instanceof OAuthError && err.oauthError === 'invalid_target',
    );
  });

  it('enforces OAUTH_MAX_CLIENTS cap on dynamic client registration', async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://mcp.example.test',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_MAX_CLIENTS: '2',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
    });
    const oauth = new OAuthService(config, new OAuthTokenStore(), null);
    await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/c1'],
    });
    await oauth.registerDynamicClient({
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/c2'],
    });
    await assert.rejects(
      () =>
        oauth.registerDynamicClient({
          redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/c3'],
        }),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.statusCode === 429 &&
        err.oauthError === 'temporarily_unavailable',
    );
  });

  it('verifies RS256 Google ID tokens via JWKS, rejects tampering/alg:none/wrong claims, and handles key rotation', async () => {
    const config = createTestConfig();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'uid-alice', email: 'alice@gmail.com', displayName: 'Alice' },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);
    const nowSec = Math.floor(Date.now() / 1000);
    const baseClaims = {
      aud: config.googleOAuthClientId!,
      iss: 'https://accounts.google.com',
      sub: 'sub-alice',
      email: 'alice@gmail.com',
      email_verified: true,
      exp: nowSec + 300,
    };

    // Valid token fetches JWKS once and caches it for subsequent tokens with the same kid
    await withMockedGoogleFetch(baseClaims, async (stats) => {
      const first = await verifier.exchangeGoogleCodeAndResolveFirebaseUid(
        'code-1',
        'https://mcp.example.test/oauth/google/callback',
      );
      const second = await verifier.exchangeGoogleCodeAndResolveFirebaseUid(
        'code-2',
        'https://mcp.example.test/oauth/google/callback',
      );
      assert.equal(first.firebaseUid, 'uid-alice');
      assert.equal(second.firebaseUid, 'uid-alice');
      assert.equal(stats.jwksFetches, 1);
    });

    // Tampered signature rejected
    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          baseClaims,
          () =>
            verifier.exchangeGoogleCodeAndResolveFirebaseUid(
              'code-tampered',
              'https://mcp.example.test/oauth/google/callback',
            ),
          { tamperSignature: true },
        ),
      (err: unknown) => err instanceof IdentityVerificationError && err.code === 'invalid_google_token',
    );

    // alg: none rejected
    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          baseClaims,
          () =>
            verifier.exchangeGoogleCodeAndResolveFirebaseUid(
              'code-none',
              'https://mcp.example.test/oauth/google/callback',
            ),
          { headerOverrides: { alg: 'none' } },
        ),
      (err: unknown) => err instanceof IdentityVerificationError && err.code === 'invalid_google_token',
    );

    // Wrong aud / iss / expired / future nbf rejected
    for (const badClaims of [
      { ...baseClaims, aud: 'wrong-client-id' },
      { ...baseClaims, iss: 'https://evil.example.com' },
      { ...baseClaims, exp: nowSec - 120 },
      { ...baseClaims, nbf: nowSec + 300 },
      { ...baseClaims, sub: '' },
    ]) {
      await assert.rejects(
        () =>
          withMockedGoogleFetch(badClaims, () =>
            verifier.exchangeGoogleCodeAndResolveFirebaseUid(
              'code-bad-claim',
              'https://mcp.example.test/oauth/google/callback',
            ),
          ),
        (err: unknown) =>
          err instanceof IdentityVerificationError && err.code === 'invalid_google_token',
      );
    }

    // Key rotation: unknown kid triggers a single JWKS refresh and succeeds with new key
    const rotatedKey = generateTestSigningKey('test-google-kid-rotated');
    await withMockedGoogleFetch(
      baseClaims,
      async (stats) => {
        const res = await verifier.exchangeGoogleCodeAndResolveFirebaseUid(
          'code-rotated',
          'https://mcp.example.test/oauth/google/callback',
        );
        assert.equal(res.firebaseUid, 'uid-alice');
        assert.equal(stats.jwksFetches, 1);
      },
      { signingKey: rotatedKey, jwksKeys: [DEFAULT_TEST_GOOGLE_KEY, rotatedKey] },
    );

    // Unknown kid absent even after refresh is rejected
    const strangerKey = generateTestSigningKey('unknown-stranger-kid');
    await assert.rejects(
      () =>
        withMockedGoogleFetch(
          baseClaims,
          () =>
            verifier.exchangeGoogleCodeAndResolveFirebaseUid(
              'code-unknown-kid',
              'https://mcp.example.test/oauth/google/callback',
            ),
          { signingKey: strangerKey, jwksKeys: [DEFAULT_TEST_GOOGLE_KEY, rotatedKey] },
        ),
      (err: unknown) => err instanceof IdentityVerificationError && err.code === 'invalid_google_token',
    );
  });

  it('enforces multi-instance fixed-window rate limits in FirestoreRateLimitStore without storing raw IPs', async () => {
    const db = new FakePersistentFirestore();
    const storeA = new FirestoreRateLimitStore(db);
    const storeB = new FirestoreRateLimitStore(db);

    const r1 = await storeA.consume('register', 'ip:203.0.113.42', 2, 60);
    const r2 = await storeB.consume('register', 'ip:203.0.113.42', 2, 60);
    const r3 = await storeA.consume('register', 'ip:203.0.113.42', 2, 60);
    const otherIp = await storeA.consume('register', 'ip:198.51.100.7', 2, 60);

    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 1);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 0);
    assert.equal(r3.allowed, false);
    assert.ok(r3.retryAfterSeconds >= 1);
    assert.equal(otherIp.allowed, true);

    assert.ok(db.collectionsAccessed.has(RATE_LIMIT_COLLECTION));
    const serialized = JSON.stringify([...db.docs.entries()]);
    assert.ok(!serialized.includes('203.0.113.42'));
    assert.ok(!serialized.includes('198.51.100.7'));

    await storeA.purgeExpired(Date.now() + 120_000);
    assert.equal(db.docs.size, 0);
  });
});
