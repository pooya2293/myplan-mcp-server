import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Server } from 'node:http';
import { describe, it } from 'node:test';
import cookieParser from 'cookie-parser';
import express from 'express';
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
import { createOAuthRouter } from '../src/auth/oauthRoutes.js';
import {
  OAuthError,
  OAuthService,
  REFRESH_ROTATION_GRACE_MS,
  decryptReplacementTokenPair,
  deriveRefreshEncryptionKey,
  encryptReplacementTokenPair,
} from '../src/auth/oauthService.js';
import {
  FirestoreRateLimitStore,
  InMemoryRateLimitStore,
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
  public readonly versions = new Map<string, number>();
  public readonly collectionsAccessed = new Set<string>();
  public transactionAttempts = 0;
  public transactionRetries = 0;
  public beforeCommitHook:
    | ((attempt: number, reads: Set<string>) => Promise<void> | void)
    | null = null;
  public nextTransactionError: Error | null = null;

  private bumpVersion(path: string): void {
    this.versions.set(path, (this.versions.get(path) ?? 0) + 1);
  }

  private getVersion(path: string): number {
    return this.versions.get(path) ?? 0;
  }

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
    const ref: OAuthDocRefLike = {
      id,
      get: async () => this.snapshot(path, id),
      set: async (data: Record<string, unknown>) => {
        this.docs.set(path, structuredClone(data));
        this.bumpVersion(path);
      },
      update: async (data: Record<string, unknown>) => {
        const current = this.docs.get(path);
        if (!current) throw new Error(`Missing document at ${path}`);
        this.docs.set(path, { ...current, ...structuredClone(data) });
        this.bumpVersion(path);
      },
      delete: async () => {
        this.docs.delete(path);
        this.bumpVersion(path);
      },
    };
    this.refPaths.set(ref, path);
    return ref;
  }

  private readonly refPaths = new WeakMap<OAuthDocRefLike, string>();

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
    if (this.nextTransactionError) {
      const err = this.nextTransactionError;
      this.nextTransactionError = null;
      throw err;
    }

    const maxAttempts = 5;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      this.transactionAttempts += 1;
      if (attempt > 1) this.transactionRetries += 1;

      const readVersions = new Map<string, number>();
      const ops: Array<() => Promise<unknown>> = [];
      let wrote = false;

      const tx: OAuthTransactionLike = {
        get: async (ref) => {
          if (wrote) {
            throw new Error('Firestore transactions require all reads to be executed before all writes.');
          }
          const path = this.refPaths.get(ref);
          if (path && !readVersions.has(path)) {
            readVersions.set(path, this.getVersion(path));
          }
          return ref.get();
        },
        set: (ref, data) => {
          wrote = true;
          ops.push(() => ref.set(data));
        },
        update: (ref, data) => {
          wrote = true;
          ops.push(() => ref.update(data));
        },
        delete: (ref) => {
          wrote = true;
          ops.push(() => ref.delete());
        },
      };

      const result = await fn(tx);

      if (this.beforeCommitHook) {
        await this.beforeCommitHook(this.transactionAttempts, new Set(readVersions.keys()));
      }

      let conflicted = false;
      for (const [path, expectedVersion] of readVersions.entries()) {
        if (this.getVersion(path) !== expectedVersion) {
          conflicted = true;
          break;
        }
      }

      if (conflicted) {
        if (attempt === maxAttempts) {
          throw new Error('ABORTED: Transaction exceeded max contention retries.');
        }
        continue;
      }

      for (const op of ops) await op();
      return result;
    }

    throw new Error('ABORTED: Transaction failed.');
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

    const t0 = Date.now();
    const pair2 = await oauth.rotateRefreshToken(
      {
        refresh_token: pair1.refresh_token,
        client_id: client.client_id,
      },
      { now: t0 },
    );

    assert.notEqual(pair1.refresh_token, pair2.refresh_token);
    assert.ok(await oauth.validateAccessToken(pair2.access_token));

    // Retry within 30s grace window returns the exact same token pair idempotently
    const retryPair2 = await oauth.rotateRefreshToken(
      {
        refresh_token: pair1.refresh_token,
        client_id: client.client_id,
      },
      { now: t0 + 10_000 },
    );
    assert.deepEqual(retryPair2, pair2);
    assert.ok(await oauth.validateAccessToken(pair2.access_token));

    // Presenting already-rotated refresh token AFTER the grace window must trigger family + link revocation
    await assert.rejects(() =>
      oauth.rotateRefreshToken(
        {
          refresh_token: pair1.refresh_token,
          client_id: client.client_id,
        },
        { now: t0 + REFRESH_ROTATION_GRACE_MS + 1 },
      ),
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

describe('OAuth Route Diagnostic Logging Security', () => {
  it('logs correlated request/outcome entries for register, authorize, token, and rate-limits without leaking sensitive values', async () => {
    const config = loadConfig({
      NODE_ENV: 'test',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://mcp.example.test',
      GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
      GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-google-secret',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
      ACCESS_TOKEN_TTL_SECONDS: '900',
      RATE_LIMIT_REGISTER_PER_HOUR: '3',
    });
    const store = new OAuthTokenStore();
    const oauth = new OAuthService(config, store, null);
    const limiter = new InMemoryRateLimitStore();

    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    app.use(cookieParser());
    app.use(createOAuthRouter(oauth, config, undefined, limiter));

    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });

    const logs: Array<{ level: 'info' | 'warn' | 'error'; message: unknown; payload: Record<string, unknown> }> = [];
    const origInfo = console.info;
    const origWarn = console.warn;
    const origError = console.error;
    console.info = (msg: unknown, payload: unknown) => {
      logs.push({ level: 'info', message: msg, payload: (payload ?? {}) as Record<string, unknown> });
    };
    console.warn = (msg: unknown, payload: unknown) => {
      logs.push({ level: 'warn', message: msg, payload: (payload ?? {}) as Record<string, unknown> });
    };
    console.error = (msg: unknown, payload: unknown) => {
      logs.push({ level: 'error', message: msg, payload: (payload ?? {}) as Record<string, unknown> });
    };

    const sensitiveValues: string[] = [];

    try {
      const addr = server.address();
      assert.ok(addr && typeof addr !== 'string');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      const getCompleted = (path: string) =>
        logs.filter((l) => l.message === 'OAuth request completed' && l.payload['path'] === path);
      const getReceived = (path: string) =>
        logs.filter((l) => l.message === 'OAuth request received' && l.payload['path'] === path);

      // 1. POST /oauth/register success (confidential client to verify client_secret is never logged)
      const validRedirectUri = 'https://chatgpt.com/connector_platform_oauth_redirect/logging-ok';
      sensitiveValues.push(validRedirectUri);
      const regOkResp = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'ChatGPT Diag Test',
          redirect_uris: [validRedirectUri],
          token_endpoint_auth_method: 'client_secret_post',
        }),
      });
      assert.equal(regOkResp.status, 201);
      const client = (await regOkResp.json()) as {
        client_id: string;
        client_secret?: string;
        redirect_uris: string[];
      };
      assert.ok(client.client_secret);
      sensitiveValues.push(client.client_secret);

      const regOkDone = getCompleted('/oauth/register')[0]!;
      const regOkRecv = getReceived('/oauth/register')[0]!;
      assert.equal(typeof regOkDone.payload['requestId'], 'string');
      assert.equal(regOkDone.payload['requestId'], regOkRecv.payload['requestId']);
      assert.equal(regOkDone.payload['status'], 201);
      assert.equal(regOkDone.payload['outcome'], 'ok');

      // 2. POST /oauth/register rejected: invalid_redirect_uri
      const badRedirectUri = 'https://evil.example.org/steal-secret-redirect';
      sensitiveValues.push(badRedirectUri);
      const regBadUriResp = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          redirect_uris: [badRedirectUri],
        }),
      });
      assert.equal(regBadUriResp.status, 400);
      const regBadUriDone = getCompleted('/oauth/register')[1]!;
      assert.equal(regBadUriDone.level, 'warn');
      assert.equal(regBadUriDone.payload['status'], 400);
      assert.equal(regBadUriDone.payload['outcome'], 'rejected');
      assert.equal(regBadUriDone.payload['errorType'], 'invalid_redirect_uri');
      assert.equal(regBadUriDone.payload['reason'], 'redirect_uri_not_allowed');
      assert.notEqual(regBadUriDone.payload['requestId'], regOkDone.payload['requestId']);

      // 3. POST /oauth/register rejected: invalid_client_metadata (Zod error)
      const regBadMetaResp = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['not-a-valid-url-secret'] }),
      });
      sensitiveValues.push('not-a-valid-url-secret');
      assert.equal(regBadMetaResp.status, 400);
      const regBadMetaDone = getCompleted('/oauth/register')[2]!;
      assert.equal(regBadMetaDone.payload['errorType'], 'invalid_client_metadata');
      assert.equal(regBadMetaDone.payload['reason'], 'invalid_client_metadata');

      // 4. POST /oauth/register rate-limited (429)
      const regRateResp = await fetch(`${baseUrl}/oauth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [validRedirectUri] }),
      });
      assert.equal(regRateResp.status, 429);
      const regRateDone = getCompleted('/oauth/register')[3]!;
      assert.equal(regRateDone.payload['status'], 429);
      assert.equal(regRateDone.payload['outcome'], 'rejected');
      assert.equal(regRateDone.payload['errorType'], 'rate_limit_exceeded');
      assert.equal(regRateDone.payload['reason'], 'rate_limit_exceeded');

      // 5. GET /oauth/authorize success (200)
      const pkceVerifier = crypto.randomBytes(32).toString('base64url');
      const codeChallenge = computePkceS256Challenge(pkceVerifier);
      const clientState = 'super-secret-oauth-state-value-12345';
      const secretCookie = 'secret-cookie-value-98765';
      sensitiveValues.push(pkceVerifier, codeChallenge, clientState, secretCookie);

      const authParams = new URLSearchParams({
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: validRedirectUri,
        state: clientState,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
      });
      const authOkResp = await fetch(`${baseUrl}/oauth/authorize?${authParams.toString()}`, {
        headers: {
          Accept: 'text/html',
          Cookie: `myplan_oauth_state_nonce=${secretCookie}`,
        },
      });
      assert.equal(authOkResp.status, 200);
      const authOkDone = getCompleted('/oauth/authorize')[0]!;
      const authOkRecv = getReceived('/oauth/authorize')[0]!;
      assert.equal(authOkDone.payload['requestId'], authOkRecv.payload['requestId']);
      assert.equal(authOkDone.payload['status'], 200);
      assert.equal(authOkDone.payload['outcome'], 'ok');
      assert.equal(authOkDone.payload['validationResult'], 'valid');
      assert.equal(authOkDone.payload['errorType'], undefined);

      // 6. GET /oauth/authorize failure: invalid_request (missing params)
      const authMissingResp = await fetch(`${baseUrl}/oauth/authorize?state=${clientState}`, {
        headers: { Accept: 'application/json' },
      });
      assert.equal(authMissingResp.status, 400);
      const authMissingDone = getCompleted('/oauth/authorize')[1]!;
      assert.equal(authMissingDone.payload['validationResult'], 'invalid');
      assert.equal(authMissingDone.payload['errorType'], 'invalid_request');
      assert.equal(authMissingDone.payload['outcome'], 'rejected');

      // 7. GET /oauth/authorize failure: invalid_redirect_uri
      const authBadUriParams = new URLSearchParams({
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: badRedirectUri,
        state: clientState,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
      });
      const authBadUriResp = await fetch(
        `${baseUrl}/oauth/authorize?${authBadUriParams.toString()}`,
        { headers: { Accept: 'application/json' } },
      );
      assert.equal(authBadUriResp.status, 400);
      const authBadUriDone = getCompleted('/oauth/authorize')[2]!;
      assert.equal(authBadUriDone.payload['validationResult'], 'invalid');
      assert.equal(authBadUriDone.payload['errorType'], 'invalid_redirect_uri');

      // 8. POST /oauth/token success (authorization_code + refresh_token)
      const testEmail = 'secret-user-email@example.com';
      const testUid = 'secret-firebase-uid-777';
      const googleCode = 'secret-google-oauth-code-555';
      sensitiveValues.push(testEmail, testUid, googleCode);

      const authCode = await oauth.issueAuthorizationCode({
        clientId: client.client_id,
        redirectUri: validRedirectUri,
        codeChallenge,
        scopes: ['myplan:read'],
        firebaseUid: testUid,
        email: testEmail,
        displayName: 'Secret User',
      });
      sensitiveValues.push(authCode);

      const tokOkResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authCode,
          client_id: client.client_id,
          client_secret: client.client_secret,
          redirect_uri: validRedirectUri,
          code_verifier: pkceVerifier,
        }),
      });
      assert.equal(tokOkResp.status, 200);
      const pair1 = (await tokOkResp.json()) as { access_token: string; refresh_token: string };
      sensitiveValues.push(pair1.access_token, pair1.refresh_token);

      const tokOkDone = getCompleted('/oauth/token')[0]!;
      const tokOkRecv = getReceived('/oauth/token')[0]!;
      assert.equal(tokOkDone.payload['requestId'], tokOkRecv.payload['requestId']);
      assert.equal(tokOkDone.payload['status'], 200);
      assert.equal(tokOkDone.payload['outcome'], 'ok');

      const refreshResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: pair1.refresh_token,
          client_id: client.client_id,
          client_secret: client.client_secret,
        }),
      });
      assert.equal(refreshResp.status, 200);
      const pair2 = (await refreshResp.json()) as { access_token: string; refresh_token: string };
      sensitiveValues.push(pair2.access_token, pair2.refresh_token);
      assert.equal(getCompleted('/oauth/token')[1]!.payload['outcome'], 'ok');

      // 9. POST /oauth/token failures: missing client_id, invalid_grant, unsupported_grant_type
      const missingClientResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: googleCode,
          code_verifier: pkceVerifier,
        }),
      });
      assert.equal(missingClientResp.status, 400);
      const missingClientDone = getCompleted('/oauth/token')[2]!;
      assert.equal(missingClientDone.payload['outcome'], 'rejected');
      assert.equal(missingClientDone.payload['errorType'], 'invalid_request');

      const badGrantResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: authCode,
          client_id: client.client_id,
          client_secret: client.client_secret,
          redirect_uri: validRedirectUri,
          code_verifier: 'wrong-verifier-secret-value',
        }),
      });
      sensitiveValues.push('wrong-verifier-secret-value');
      assert.equal(badGrantResp.status, 400);
      assert.equal(getCompleted('/oauth/token')[3]!.payload['errorType'], 'invalid_grant');

      const unsupportedGrantResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: client.client_id,
        }),
      });
      assert.equal(unsupportedGrantResp.status, 400);
      assert.equal(getCompleted('/oauth/token')[4]!.payload['errorType'], 'unsupported_grant_type');

      // Verify zero sensitive values or query strings appear in ANY emitted log line
      const serializedLogs = JSON.stringify(logs);
      for (const secret of sensitiveValues) {
        assert.ok(
          !serializedLogs.includes(secret),
          `Sensitive value leaked into OAuth diagnostic logs`,
        );
      }
      assert.ok(!serializedLogs.includes('?'));
      assert.ok(!serializedLogs.includes('client_secret_post'));
      assert.ok(!serializedLogs.includes('ChatGPT Diag Test'));
      assert.ok(!serializedLogs.includes(client.client_id));
    } finally {
      console.info = origInfo;
      console.warn = origWarn;
      console.error = origError;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('logs safe redirect_uri diagnostic metadata with index on DCR rejection and omits full URI from error_description', async () => {
    const config = createTestConfig();
    const oauth = new OAuthService(config, new OAuthTokenStore(), null);

    // Allowed URI remains allowed and reports safe diagnostic shape
    const allowedUri = 'https://chatgpt.com/connector_platform_oauth_redirect/test-ok';
    assert.equal(oauth.isRedirectUriAllowed(allowedUri), true);
    assert.deepEqual(oauth.describeRedirectUriForDiagnostic(allowedUri), {
      protocol: 'https',
      hostClass: 'chatgpt',
      hasPort: false,
      pathClass: 'connector_platform_subpath',
      hasQuery: false,
      hasFragment: false,
      hasCredentials: false,
      allowed: true,
    });

    // Disallowed URIs remain rejected and classify accurately without leaking raw strings
    assert.deepEqual(
      oauth.describeRedirectUriForDiagnostic('https://user:pass@chatgpt.com:8443/connector/oauth/secret-id?k=secretval#fragsecret'),
      {
        protocol: 'https',
        hostClass: 'chatgpt',
        hasPort: true,
        pathClass: 'connector_oauth',
        hasQuery: true,
        hasFragment: true,
        hasCredentials: true,
        allowed: false,
      },
    );
    assert.deepEqual(
      oauth.describeRedirectUriForDiagnostic('http://localhost:6274/oauth/callback'),
      {
        protocol: 'http',
        hostClass: 'localhost',
        hasPort: true,
        pathClass: 'oauth_callback_exact',
        hasQuery: false,
        hasFragment: false,
        hasCredentials: false,
        allowed: false,
      },
    );
    assert.deepEqual(
      oauth.describeRedirectUriForDiagnostic('http://127.0.0.1:6274/oauth/callback'),
      {
        protocol: 'http',
        hostClass: 'loopback',
        hasPort: true,
        pathClass: 'oauth_callback_exact',
        hasQuery: false,
        hasFragment: false,
        hasCredentials: false,
        allowed: false,
      },
    );
    assert.deepEqual(
      oauth.describeRedirectUriForDiagnostic('https://chat.openai.com/aip/g-secret/oauth/callback'),
      {
        protocol: 'https',
        hostClass: 'chat_openai',
        hasPort: false,
        pathClass: 'aip_subpath',
        hasQuery: false,
        hasFragment: false,
        hasCredentials: false,
        allowed: false,
      },
    );
    assert.deepEqual(
      oauth.describeRedirectUriForDiagnostic('not-a-valid-uri-secret'),
      {
        protocol: 'other',
        hostClass: 'other',
        hasPort: false,
        pathClass: 'invalid_url',
        hasQuery: false,
        hasFragment: false,
        hasCredentials: false,
        allowed: false,
      },
    );

    const warnings: Array<{ message: unknown; payload: unknown }> = [];
    const origWarn = console.warn;
    console.warn = (message: unknown, payload: unknown) => {
      warnings.push({ message, payload });
    };

    try {
      const badUri =
        'https://secret-user:secret-pass@evil-custom.example.org:9443/private/custom/path?token=QUERY_SECRET#FRAG_SECRET';
      await assert.rejects(
        () =>
          oauth.registerDynamicClient({
            redirect_uris: [allowedUri, badUri],
          }),
        (err: unknown) => {
          assert.ok(err instanceof OAuthError);
          assert.equal(err.oauthError, 'invalid_redirect_uri');
          assert.equal(err.statusCode, 400);
          assert.equal(err.message, 'One or more redirect URIs are not permitted.');
          assert.ok(!err.message.includes(badUri));
          assert.ok(!err.message.includes('evil-custom.example.org'));
          assert.ok(!err.message.includes('secret-user'));
          assert.ok(!err.message.includes('secret-pass'));
          assert.ok(!err.message.includes('QUERY_SECRET'));
          assert.ok(!err.message.includes('FRAG_SECRET'));
          return true;
        },
      );

      assert.equal(warnings.length, 1);
      assert.equal(warnings[0]?.message, 'OAuth dynamic client registration redirect_uri rejected');
      assert.deepEqual(warnings[0]?.payload, {
        index: 1,
        diagnostic: {
          protocol: 'https',
          hostClass: 'other',
          hasPort: true,
          pathClass: 'other',
          hasQuery: true,
          hasFragment: true,
          hasCredentials: true,
          allowed: false,
        },
      });

      const serialized = JSON.stringify(warnings);
      for (const secret of [
        badUri,
        'evil-custom.example.org',
        '/private/custom/path',
        'secret-user',
        'secret-pass',
        'QUERY_SECRET',
        'FRAG_SECRET',
        allowedUri,
      ]) {
        assert.ok(!serialized.includes(secret), `Unexpected sensitive value in log: ${secret}`);
      }
    } finally {
      console.warn = origWarn;
    }

    // Allowed URI still registers successfully without warnings
    const client = await oauth.registerDynamicClient({
      redirect_uris: [allowedUri],
    });
    assert.deepEqual(client.redirect_uris, [allowedUri]);
  });

  it('classifies loopback redirect_uri paths safely without leaking URI details or relaxing policy', async () => {
    const config = createTestConfig();
    const oauth = new OAuthService(config, new OAuthTokenStore(), null);

    const cases: Array<{
      uri: string;
      expected: ReturnType<OAuthService['describeRedirectUriForDiagnostic']>;
    }> = [
      {
        uri: 'http://127.0.0.1:54321/',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'root',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/custom-secret-segment',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_single_segment',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://[::1]:54321/alpha/beta-secret/gamma',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_multi_segment',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/callback',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_exact',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/auth/callback?code=SECRET_CODE#SECRET_FRAG',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_auth_callback_exact',
          hasQuery: true,
          hasFragment: true,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/callback/subpath-secret/extra',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_other',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/auth/callback/',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_other',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/oauth-callback',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_other',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/custom/nested/callback',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_other',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321/oauth/secret-return',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_oauth',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:54321///',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'other',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://localhost:5173/oauth2/return',
        expected: {
          protocol: 'http',
          hostClass: 'localhost',
          hasPort: true,
          pathClass: 'loopback_oauth',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
      {
        uri: 'http://127.0.0.1:6274/oauth/callback',
        expected: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'oauth_callback_exact',
          hasQuery: false,
          hasFragment: false,
          hasCredentials: false,
          allowed: false,
        },
      },
    ];

    for (const tc of cases) {
      assert.equal(oauth.isRedirectUriAllowed(tc.uri), false, `Expected rejected: ${tc.uri}`);
      assert.deepEqual(oauth.describeRedirectUriForDiagnostic(tc.uri), tc.expected, tc.uri);
    }

    // Verify DCR rejection warning omits raw URI, host, port, pathname, query, fragment, and credentials
    const warnings: Array<{ message: unknown; payload: unknown }> = [];
    const origWarn = console.warn;
    console.warn = (message: unknown, payload: unknown) => {
      warnings.push({ message, payload });
    };
    try {
      const secretLoopback =
        'http://secret-user:secret-pass@127.0.0.1:54321/mcp/secret-callback-id/callback?token=TOK_SECRET#FRAG_SECRET';
      await assert.rejects(
        () => oauth.registerDynamicClient({ redirect_uris: [secretLoopback] }),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.oauthError === 'invalid_redirect_uri' &&
          err.message === 'One or more redirect URIs are not permitted.',
      );
      assert.equal(warnings.length, 1);
      assert.deepEqual(warnings[0]?.payload, {
        index: 0,
        diagnostic: {
          protocol: 'http',
          hostClass: 'loopback',
          hasPort: true,
          pathClass: 'loopback_callback_other',
          hasQuery: true,
          hasFragment: true,
          hasCredentials: true,
          allowed: false,
        },
      });
      const serialized = JSON.stringify(warnings);
      for (const secret of [
        secretLoopback,
        'secret-user',
        'secret-pass',
        '127.0.0.1',
        '54321',
        '/mcp/secret-callback-id/callback',
        'secret-callback-id',
        'TOK_SECRET',
        'FRAG_SECRET',
      ]) {
        assert.ok(!serialized.includes(secret), `Unexpected leak in log: ${secret}`);
      }
    } finally {
      console.warn = origWarn;
    }

    // Non-loopback allowlist and classification policy remain unchanged
    assert.equal(
      oauth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect/ok'),
      true,
    );
    assert.equal(oauth.isRedirectUriAllowed('https://evil.example.org/callback'), false);
    assert.equal(
      oauth.describeRedirectUriForDiagnostic('https://evil.example.org/callback').pathClass,
      'other',
    );
  });

  it('emits temporary local loopback pathname diagnostic only in non-production with exact opt-in and strict URI safeguards', async () => {
    // 1. Disabled by default and for non-exact flag values
    assert.equal(createTestConfig().oauthDiagnoseLoopbackCallback, false);
    for (const nonExact of ['false', 'TRUE', '1', 'yes', 'true ', '']) {
      const cfg = loadConfig({
        NODE_ENV: 'development',
        PORT: '8080',
        OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: nonExact,
      });
      assert.equal(cfg.oauthDiagnoseLoopbackCallback, false, `Expected disabled for ${JSON.stringify(nonExact)}`);
    }

    const defaultOAuth = new OAuthService(createTestConfig(), new OAuthTokenStore(), null);
    assert.equal(
      defaultOAuth.describeLocalLoopbackDiagnostic('http://127.0.0.1:54321/custom/cb', 0, 1),
      null,
    );

    // 2. Enabled in non-production ONLY when flag is strictly "true"
    const devConfig = loadConfig({
      NODE_ENV: 'development',
      PORT: '8080',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
      OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: 'true',
    });
    assert.equal(devConfig.oauthDiagnoseLoopbackCallback, true);
    const devOAuth = new OAuthService(devConfig, new OAuthTokenStore(), null);

    // 3. Valid loopback http URIs without query/fragment/credentials return ONLY the 5 allowed fields
    assert.deepEqual(
      devOAuth.describeLocalLoopbackDiagnostic('http://127.0.0.1:54321/mcp/local/callback', 1, 3),
      {
        index: 1,
        redirectUriCount: 3,
        hostClass: 'loopback',
        pathname: '/mcp/local/callback',
        hasPort: true,
      },
    );
    assert.deepEqual(
      devOAuth.describeLocalLoopbackDiagnostic('http://[::1]:54321/ipv6/callback', 0, 1),
      {
        index: 0,
        redirectUriCount: 1,
        hostClass: 'loopback',
        pathname: '/ipv6/callback',
        hasPort: true,
      },
    );
    assert.deepEqual(
      devOAuth.describeLocalLoopbackDiagnostic('http://localhost/no-port-callback', 0, 2),
      {
        index: 0,
        redirectUriCount: 2,
        hostClass: 'localhost',
        pathname: '/no-port-callback',
        hasPort: false,
      },
    );

    // 4. Rejects non-loopback hosts, non-http protocols, query, fragment (incl. empty ?/#), username, password
    const blockedUris = [
      'https://127.0.0.1:54321/secure-loopback/callback',
      'http://example.com:8080/non-loopback/callback',
      'http://127.0.0.2:54321/other-loopback/callback',
      'http://0.0.0.0:54321/wildcard/callback',
      'http://localhost.evil.example:54321/spoof/callback',
      'http://127.0.0.1:54321/with-query/callback?code=SECRET_CODE',
      'http://127.0.0.1:54321/trailing-query/callback?',
      'http://127.0.0.1:54321/with-frag/callback#SECRET_FRAG',
      'http://127.0.0.1:54321/trailing-frag/callback#',
      'http://user@127.0.0.1:54321/with-user/callback',
      'http://:pass@127.0.0.1:54321/with-pass/callback',
      'http://user:pass@127.0.0.1:54321/with-creds/callback',
      'not-a-valid-url',
    ];
    for (const uri of blockedUris) {
      assert.equal(
        devOAuth.describeLocalLoopbackDiagnostic(uri, 0, 1),
        null,
        `Expected null diagnostic for: ${uri}`,
      );
    }

    // 5. Fails closed in production even if config object is forced directly
    const forcedProdOAuth = new OAuthService(
      { ...devConfig, nodeEnv: 'production', oauthDiagnoseLoopbackCallback: true },
      new OAuthTokenStore(),
      null,
    );
    const warnings: Array<{ message: unknown; payload: unknown }> = [];
    const origWarn = console.warn;
    console.warn = (message: unknown, payload: unknown) => {
      warnings.push({ message, payload });
    };
    try {
      const prodTestUri = 'http://127.0.0.1:54321/secret-prod-callback-path';
      assert.equal(forcedProdOAuth.describeLocalLoopbackDiagnostic(prodTestUri, 0, 1), null);
      await assert.rejects(() =>
        forcedProdOAuth.registerDynamicClient({ redirect_uris: [prodTestUri] }),
      );
      assert.equal(warnings.length, 1);
      assert.ok(!JSON.stringify(warnings).includes('secret-prod-callback-path'));
      assert.ok(!JSON.stringify(warnings).includes('127.0.0.1'));
      assert.ok(!JSON.stringify(warnings).includes('54321'));

      // 6. Emits exactly the 5 allowed fields in dev DCR rejection without leaking URI/host/port/client metadata
      warnings.length = 0;
      const allowedUri = 'https://chatgpt.com/connector_platform_oauth_redirect/ok';
      const localTestUri = 'http://127.0.0.1:54321/exact-local-cb/step';
      assert.equal(devOAuth.isRedirectUriAllowed(localTestUri), false);
      await assert.rejects(
        () =>
          devOAuth.registerDynamicClient({
            client_name: 'SECRET_CLIENT_NAME',
            redirect_uris: [allowedUri, localTestUri],
          }),
        (err: unknown) =>
          err instanceof OAuthError && err.oauthError === 'invalid_redirect_uri',
      );
      assert.equal(warnings.length, 2);
      assert.equal(
        warnings[1]?.message,
        'TEMPORARY LOCAL OAuth loopback redirect_uri diagnostic',
      );
      assert.deepEqual(warnings[1]?.payload, {
        index: 1,
        redirectUriCount: 2,
        hostClass: 'loopback',
        pathname: '/exact-local-cb/step',
        hasPort: true,
      });
      const localPayloadJson = JSON.stringify(warnings[1]?.payload);
      assert.deepEqual(Object.keys(warnings[1]?.payload as Record<string, unknown>).sort(), [
        'hasPort',
        'hostClass',
        'index',
        'pathname',
        'redirectUriCount',
      ]);
      for (const forbidden of [
        localTestUri,
        allowedUri,
        '127.0.0.1',
        '54321',
        'SECRET_CLIENT_NAME',
      ]) {
        assert.ok(!localPayloadJson.includes(forbidden), `Unexpected leak: ${forbidden}`);
      }
    } finally {
      console.warn = origWarn;
    }
  });

  it('allows only narrowly scoped ChatGPT Desktop dynamic loopback callbacks while preserving strict HTTPS policy', async () => {
    const prodConfig = loadConfig({
      NODE_ENV: 'production',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
      FIREBASE_PROJECT_ID: 'myplan-prod-project',
      FIRESTORE_DATABASE_ID: 'myplan-db',
      GOOGLE_OAUTH_CLIENT_ID: 'test-client.apps.googleusercontent.com',
      GOOGLE_OAUTH_CLIENT_SECRET: 'test-secret-placeholder',
      TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
      OAUTH_ENABLE_DEV_CALLBACKS: 'false',
      OAUTH_ALLOWED_REDIRECT_URIS: 'https://chatgpt.com/connector_platform_oauth_redirect',
      OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chat.openai.com/aip/',
    });
    const oauth = new OAuthService(prodConfig, new OAuthTokenStore(), null);

    // 1. Exact observed callback pattern, host variants, dynamic ports, and token boundaries
    const minToken = 'a1B2c3D4'; // 8 chars
    const maxToken = 'A'.repeat(128); // 128 chars
    const allowedLoopbackUris = [
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu',
      'http://127.0.0.1:1/callback/GRddhx7LqmAu',
      'http://127.0.0.1:65535/callback/GRddhx7LqmAu',
      'http://127.0.0.1:8080/callback/GRddhx7LqmAu',
      'http://localhost:49152/callback/GRddhx7LqmAu',
      'http://[::1]:54321/callback/GRddhx7LqmAu',
      `http://127.0.0.1:51234/callback/${minToken}`,
      `http://127.0.0.1:51234/callback/${maxToken}`,
      'http://127.0.0.1:51234/callback/token_with-safe_CHARS-123',
    ];
    for (const uri of allowedLoopbackUris) {
      assert.equal(oauth.isRedirectUriAllowed(uri), true, `Expected allowed: ${uri}`);
    }

    // DCR accepts the observed ChatGPT Desktop callback cleanly in production config
    const registered = await oauth.registerDynamicClient({
      client_name: 'ChatGPT Desktop Test',
      redirect_uris: ['http://127.0.0.1:54321/callback/GRddhx7LqmAu'],
    });
    assert.deepEqual(registered.redirect_uris, ['http://127.0.0.1:54321/callback/GRddhx7LqmAu']);

    // 2. Existing HTTPS allowlist still works and rejects non-allowlisted HTTPS/empty delimiters
    assert.equal(
      oauth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect'),
      true,
    );
    assert.equal(
      oauth.isRedirectUriAllowed('https://chat.openai.com/aip/g-123/oauth/callback'),
      true,
    );
    assert.equal(
      oauth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect?'),
      false,
    );
    assert.equal(
      oauth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect#'),
      false,
    );
    assert.equal(
      oauth.isRedirectUriAllowed('https://evil.example.org/callback/GRddhx7LqmAu'),
      false,
    );
    assert.equal(
      oauth.isRedirectUriAllowed('https://127.0.0.1:54321/callback/GRddhx7LqmAu'),
      false,
    );

    // 3. Strictly reject invalid ports, tokens, hosts, paths, delimiters, creds, and parser tricks
    const rejectedUris = [
      // Missing / invalid / zero / default / out-of-range / leading-zero ports
      'http://127.0.0.1/callback/GRddhx7LqmAu',
      'http://localhost/callback/GRddhx7LqmAu',
      'http://[::1]/callback/GRddhx7LqmAu',
      'http://127.0.0.1:/callback/GRddhx7LqmAu',
      'http://127.0.0.1:0/callback/GRddhx7LqmAu',
      'http://127.0.0.1:80/callback/GRddhx7LqmAu',
      'http://127.0.0.1:65536/callback/GRddhx7LqmAu',
      'http://127.0.0.1:08080/callback/GRddhx7LqmAu',
      'http://127.0.0.1:abc/callback/GRddhx7LqmAu',
      // Empty / short / overlong / unsafe token characters
      'http://127.0.0.1:54321/callback/',
      'http://127.0.0.1:54321/callback',
      'http://127.0.0.1:54321/callback/short77',
      `http://127.0.0.1:54321/callback/${'A'.repeat(129)}`,
      'http://127.0.0.1:54321/callback/token.with.dots',
      'http://127.0.0.1:54321/callback/token~tilde',
      'http://127.0.0.1:54321/callback/token!bang',
      'http://127.0.0.1:54321/callback/token%20space',
      'http://127.0.0.1:54321/callback/token%2fslash',
      'http://127.0.0.1:54321/callback/token%2edot',
      'http://127.0.0.1:54321/callback/token%5cback',
      'http://127.0.0.1:54321/callback/token\\back',
      'http://127.0.0.1:54321/callback/..',
      // Extra segments, trailing slash, duplicate slash, unapproved paths
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu/',
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu/extra',
      'http://127.0.0.1:54321//callback/GRddhx7LqmAu',
      'http://127.0.0.1:54321/callback//GRddhx7LqmAu',
      'http://127.0.0.1:54321/oauth/callback',
      'http://127.0.0.1:54321/oauth/callback/GRddhx7LqmAu',
      'http://127.0.0.1:54321/auth/callback/GRddhx7LqmAu',
      'http://127.0.0.1:54321/Callback/GRddhx7LqmAu',
      'http://127.0.0.1:54321/callback/../callback/GRddhx7LqmAu',
      'http://localhost:6274/oauth/callback',
      'http://127.0.0.1:6274/oauth/callback',
      // Query strings and fragments (including empty delimiters)
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu?foo=bar',
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu?',
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu#frag',
      'http://127.0.0.1:54321/callback/GRddhx7LqmAu#',
      // Embedded credentials
      'http://user@127.0.0.1:54321/callback/GRddhx7LqmAu',
      'http://:pass@127.0.0.1:54321/callback/GRddhx7LqmAu',
      'http://user:pass@127.0.0.1:54321/callback/GRddhx7LqmAu',
      // Non-loopback hosts, spoofed hosts, alternate IPv4/IPv6 representations, uppercase scheme
      'http://example.com:54321/callback/GRddhx7LqmAu',
      'http://chatgpt.com:54321/callback/GRddhx7LqmAu',
      'http://127.0.0.2:54321/callback/GRddhx7LqmAu',
      'http://0.0.0.0:54321/callback/GRddhx7LqmAu',
      'http://localhost.evil.com:54321/callback/GRddhx7LqmAu',
      'http://sub.localhost:54321/callback/GRddhx7LqmAu',
      'http://127.1:54321/callback/GRddhx7LqmAu',
      'http://2130706433:54321/callback/GRddhx7LqmAu',
      'http://[0:0:0:0:0:0:0:1]:54321/callback/GRddhx7LqmAu',
      'HTTP://127.0.0.1:54321/callback/GRddhx7LqmAu',
      'ftp://127.0.0.1:54321/callback/GRddhx7LqmAu',
    ];
    for (const uri of rejectedUris) {
      assert.equal(oauth.isRedirectUriAllowed(uri), false, `Expected rejected: ${uri}`);
    }

    // 4. Privacy-safe diagnostic on rejected loopback variant never leaks raw URI, token, host, port, or client name
    const warnings: Array<{ message: unknown; payload: unknown }> = [];
    const origWarn = console.warn;
    console.warn = (message: unknown, payload: unknown) => {
      warnings.push({ message, payload });
    };
    try {
      const rejectedVariant = 'http://127.0.0.1:54321/callback/SecretToken99/extra';
      await assert.rejects(
        () =>
          oauth.registerDynamicClient({
            client_name: 'PrivateDesktopClient',
            redirect_uris: [rejectedVariant],
          }),
        (err: unknown) => err instanceof OAuthError && err.oauthError === 'invalid_redirect_uri',
      );
      const serialized = JSON.stringify(warnings);
      for (const secret of [
        rejectedVariant,
        'SecretToken99',
        '127.0.0.1',
        '54321',
        'PrivateDesktopClient',
      ]) {
        assert.ok(!serialized.includes(secret), `Unexpected leak in warning: ${secret}`);
      }
    } finally {
      console.warn = origWarn;
    }
  });
});

describe('Phase 2 Atomic Idempotent Refresh Token Rotation (Option A)', () => {
  async function issueInitialPair(
    oauth: OAuthService,
    firebaseUid = 'uid-phase2',
    email = 'phase2@example.com',
  ) {
    const client = await oauth.registerDynamicClient({
      client_name: 'Phase2 Client',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/p2'],
    });
    const pkceVerifier = crypto.randomBytes(32).toString('base64url');
    const code = await oauth.issueAuthorizationCode({
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0]!,
      codeChallenge: computePkceS256Challenge(pkceVerifier),
      scopes: ['myplan:read', 'myplan:write'],
      firebaseUid,
      email,
      emailVerified: true,
      displayName: 'Phase Two',
    });
    const pair1 = await oauth.exchangeAuthorizationCode({
      code,
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0]!,
      code_verifier: pkceVerifier,
    });
    return { client, pair1 };
  }

  it('encrypts/decrypts replacement token pairs with HKDF-derived AES-256-GCM key and enforces AAD & auth-tag verification', () => {
    const key1 = deriveRefreshEncryptionKey('secret-value-aaaaaaaaaaaaaaaaaaaa');
    const key2 = deriveRefreshEncryptionKey('secret-value-bbbbbbbbbbbbbbbbbbbb');
    assert.equal(key1.length, 32);
    assert.ok(!key1.equals(key2));

    const pair = {
      access_token: 'mpa_raw_access_should_be_encrypted',
      token_type: 'Bearer' as const,
      expires_in: 900,
      refresh_token: 'mpr_raw_refresh_should_be_encrypted',
      scope: 'myplan:read myplan:write',
    };
    const binding = {
      tokenHash: 'hash_r1_abc',
      familyId: 'fam_123',
      clientId: 'mcp_client_xyz',
    };

    const encrypted = encryptReplacementTokenPair(pair, binding, key1);
    assert.ok(encrypted.startsWith('v1.'));
    assert.ok(!encrypted.includes(pair.access_token));
    assert.ok(!encrypted.includes(pair.refresh_token));

    // Exact match decrypts cleanly
    assert.deepEqual(decryptReplacementTokenPair(encrypted, binding, key1), pair);

    // Wrong key fails
    assert.equal(decryptReplacementTokenPair(encrypted, binding, key2), null);

    // Wrong AAD binding fails
    assert.equal(
      decryptReplacementTokenPair(encrypted, { ...binding, tokenHash: 'hash_other' }, key1),
      null,
    );
    assert.equal(
      decryptReplacementTokenPair(encrypted, { ...binding, familyId: 'fam_other' }, key1),
      null,
    );
    assert.equal(
      decryptReplacementTokenPair(encrypted, { ...binding, clientId: 'mcp_client_other' }, key1),
      null,
    );

    // Tampered auth tag or ciphertext fails
    const parts = encrypted.split('.');
    const tamperedTag = Buffer.from(parts[2]!, 'base64url');
    tamperedTag[0] = (tamperedTag[0] ?? 0) ^ 0xff;
    assert.equal(
      decryptReplacementTokenPair(
        [parts[0], parts[1], tamperedTag.toString('base64url'), parts[3]].join('.'),
        binding,
        key1,
      ),
      null,
    );
    const tamperedCt = Buffer.from(parts[3]!, 'base64url');
    tamperedCt[0] = (tamperedCt[0] ?? 0) ^ 0xff;
    assert.equal(
      decryptReplacementTokenPair(
        [parts[0], parts[1], parts[2], tamperedCt.toString('base64url')].join('.'),
        binding,
        key1,
      ),
      null,
    );
  });

  it('handles normal rotation, network retries inside 30s grace window, contention retries, and zero raw tokens in Firestore', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'uid-phase2', email: 'phase2@example.com', displayName: 'Phase Two' },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);
    const store = new FirestoreOAuthStore(db);
    const oauth = new OAuthService(config, store, verifier);

    const { client, pair1 } = await issueInitialPair(oauth);
    const t0 = Date.now();

    // Inject a single real optimistic-concurrency conflict on the first transaction attempt
    let injected = false;
    db.beforeCommitHook = async (_attempt, reads) => {
      if (!injected) {
        injected = true;
        const firstRead = [...reads][0];
        if (firstRead) {
          // Bump version concurrently to force Firestore transaction retry
          db.versions.set(firstRead, (db.versions.get(firstRead) ?? 0) + 1);
        }
      }
    };

    const reasons: string[] = [];
    const pair2 = await oauth.rotateRefreshToken(
      { refresh_token: pair1.refresh_token, client_id: client.client_id },
      { now: t0, onOutcomeReason: (r) => reasons.push(r) },
    );
    db.beforeCommitHook = null;

    assert.ok(db.transactionRetries >= 1, 'Expected Firestore transaction retry on contention');
    assert.deepEqual(reasons, ['ok']);
    assert.notEqual(pair2.refresh_token, pair1.refresh_token);
    assert.ok(await oauth.validateAccessToken(pair2.access_token));

    // Confirm zero plaintext access/refresh tokens exist anywhere in Firestore
    const serializedBeforeExpiry = JSON.stringify([...db.docs.entries()]);
    assert.ok(!serializedBeforeExpiry.includes(pair1.access_token));
    assert.ok(!serializedBeforeExpiry.includes(pair1.refresh_token));
    assert.ok(!serializedBeforeExpiry.includes(pair2.access_token));
    assert.ok(!serializedBeforeExpiry.includes(pair2.refresh_token));

    // Network retry within 30-second grace window returns the EXACT same pair2
    const retryPair = await oauth.rotateRefreshToken(
      { refresh_token: pair1.refresh_token, client_id: client.client_id },
      { now: t0 + 15_000, onOutcomeReason: (r) => reasons.push(r) },
    );
    assert.deepEqual(retryPair, pair2);
    assert.deepEqual(reasons, ['ok', 'idempotent_retry']);
    assert.ok(await oauth.validateAccessToken(pair2.access_token));

    // After grace window expires, purgeExpired clears encrypted replacement ciphertext
    await store.purgeExpired(t0 + REFRESH_ROTATION_GRACE_MS + 1);
    const r1Doc = [...db.docs.entries()].find(([k]) =>
      k.startsWith(`${OAUTH_COLLECTIONS.refreshTokens}/`),
    )?.[1];
    assert.ok(r1Doc);
    for (const [k, v] of db.docs.entries()) {
      if (k.startsWith(`${OAUTH_COLLECTIONS.refreshTokens}/`) && v['rotated'] === true) {
        assert.equal(v['encryptedReplacement'], null);
        assert.equal(v['replacementExpiresAt'], null);
      }
    }
  });

  it('converges two concurrent refresh requests with the same token to the exact same replacement pair without revoking the family', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    const fakeFirebase = createFakeFirebaseAuth([
      { uid: 'uid-phase2', email: 'phase2@example.com', displayName: 'Phase Two' },
    ]);
    const verifier = new GoogleFirebaseIdentityVerifier(config, fakeFirebase.auth);
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), verifier);

    const { client, pair1 } = await issueInitialPair(oauth);
    const now = Date.now();
    const reasons: string[] = [];

    const [resA, resB] = await Promise.all([
      oauth.rotateRefreshToken(
        { refresh_token: pair1.refresh_token, client_id: client.client_id },
        { now, onOutcomeReason: (r) => reasons.push(r) },
      ),
      oauth.rotateRefreshToken(
        { refresh_token: pair1.refresh_token, client_id: client.client_id },
        { now, onOutcomeReason: (r) => reasons.push(r) },
      ),
    ]);

    assert.deepEqual(resA, resB);
    assert.deepEqual(reasons.sort(), ['idempotent_retry', 'ok']);
    assert.ok(await oauth.validateAccessToken(resA.access_token));

    // Only one replacement refresh token was committed for R1
    const unrotatedRefreshDocs = [...db.docs.entries()].filter(
      ([k, v]) => k.startsWith(`${OAUTH_COLLECTIONS.refreshTokens}/`) && v['rotated'] === false,
    );
    assert.equal(unrotatedRefreshDocs.length, 1);
  });

  it('detects genuine replay after grace window, after R2->R3 rotation (even inside grace), and after revocation', async () => {
    const config = createTestConfig();

    // Case A: Replay after grace window expires
    {
      const db = new FakePersistentFirestore();
      const oauth = new OAuthService(config, new FirestoreOAuthStore(db), null);
      const { client, pair1 } = await issueInitialPair(oauth);
      const t0 = Date.now();
      const pair2 = await oauth.rotateRefreshToken(
        { refresh_token: pair1.refresh_token, client_id: client.client_id },
        { now: t0 },
      );

      await assert.rejects(
        () =>
          oauth.rotateRefreshToken(
            { refresh_token: pair1.refresh_token, client_id: client.client_id },
            { now: t0 + REFRESH_ROTATION_GRACE_MS + 1 },
          ),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.statusCode === 401 &&
          err.diagnosticReason === 'refresh_token_reuse',
      );
      assert.equal(await oauth.validateAccessToken(pair2.access_token), null);
    }

    // Case B: Replay of R1 EVEN INSIDE 30s grace window once R2 has already rotated to R3
    {
      const db = new FakePersistentFirestore();
      const oauth = new OAuthService(config, new FirestoreOAuthStore(db), null);
      const { client, pair1 } = await issueInitialPair(oauth);
      const t0 = Date.now();
      const pair2 = await oauth.rotateRefreshToken(
        { refresh_token: pair1.refresh_token, client_id: client.client_id },
        { now: t0 },
      );
      const pair3 = await oauth.rotateRefreshToken(
        { refresh_token: pair2.refresh_token, client_id: client.client_id },
        { now: t0 + 5_000 },
      );

      // R1 encryptedReplacement must already be cleared when R2 rotated to R3
      for (const [k, v] of db.docs.entries()) {
        if (k.startsWith(`${OAUTH_COLLECTIONS.refreshTokens}/`) && v['previousRefreshHash'] === undefined) {
          assert.equal(v['encryptedReplacement'], null);
          assert.equal(v['replacementExpiresAt'], null);
        }
      }

      await assert.rejects(
        () =>
          oauth.rotateRefreshToken(
            { refresh_token: pair1.refresh_token, client_id: client.client_id },
            { now: t0 + 6_000 },
          ),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.statusCode === 401 &&
          err.diagnosticReason === 'refresh_token_reuse',
      );
      assert.equal(await oauth.validateAccessToken(pair3.access_token), null);
      assert.equal(await oauth.validateAccessToken(pair2.access_token), null);
    }

    // Case C: Replay after explicit revocation
    {
      const db = new FakePersistentFirestore();
      const oauth = new OAuthService(config, new FirestoreOAuthStore(db), null);
      const { client, pair1 } = await issueInitialPair(oauth);
      const t0 = Date.now();
      const pair2 = await oauth.rotateRefreshToken(
        { refresh_token: pair1.refresh_token, client_id: client.client_id },
        { now: t0 },
      );
      await oauth.revoke(pair2.refresh_token);

      await assert.rejects(
        () =>
          oauth.rotateRefreshToken(
            { refresh_token: pair1.refresh_token, client_id: client.client_id },
            { now: t0 + 5_000 },
          ),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.statusCode === 401 &&
          err.diagnosticReason === 'refresh_token_reuse',
      );
      assert.equal(await oauth.validateAccessToken(pair2.access_token), null);
    }
  });

  it('rejects invalid client_id and mismatched resource without revoking the legitimate token family', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), null);
    const { client, pair1 } = await issueInitialPair(oauth);
    const attackerClient = await oauth.registerDynamicClient({
      client_name: 'Other Client',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/other'],
    });
    const t0 = Date.now();

    // Rotate once so R1 is in grace window
    const pair2 = await oauth.rotateRefreshToken(
      { refresh_token: pair1.refresh_token, client_id: client.client_id },
      { now: t0 },
    );

    // Wrong client ID must NOT revoke pair2 or R1's family
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken(
          { refresh_token: pair1.refresh_token, client_id: attackerClient.client_id },
          { now: t0 + 5_000 },
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.diagnosticReason === 'refresh_token_client_mismatch',
    );
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken(
          { refresh_token: pair2.refresh_token, client_id: 'unknown_client_id' },
          { now: t0 + 5_000 },
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.statusCode === 401 &&
        err.diagnosticReason === 'client_not_found',
    );

    // Mismatched resource must NOT revoke pair2
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken(
          {
            refresh_token: pair2.refresh_token,
            client_id: client.client_id,
            resource: 'https://other.example.test/mcp',
          },
          { now: t0 + 5_000 },
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.oauthError === 'invalid_target' &&
        err.diagnosticReason === 'resource_mismatch',
    );

    // Legitimate user's access token and refresh token remain completely valid
    assert.ok(await oauth.validateAccessToken(pair2.access_token));
    const pair3 = await oauth.rotateRefreshToken(
      { refresh_token: pair2.refresh_token, client_id: client.client_id },
      { now: t0 + 6_000 },
    );
    assert.ok(await oauth.validateAccessToken(pair3.access_token));
  });

  it('preserves account link on temporary Firebase Auth and Firestore transaction failures', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    let failFirebaseTemporarily = false;
    const baseAuth = createFakeFirebaseAuth([
      { uid: 'uid-phase2', email: 'phase2@example.com', displayName: 'Phase Two' },
    ]).auth;
    const flakyAuth = {
      ...baseAuth,
      getUser: async (uid: string) => {
        if (failFirebaseTemporarily) {
          throw new Error('ECONNRESET temporary firebase network error');
        }
        return baseAuth.getUser(uid);
      },
    } as unknown as Auth;

    const oauth = new OAuthService(
      config,
      new FirestoreOAuthStore(db),
      new GoogleFirebaseIdentityVerifier(config, flakyAuth),
    );
    const { client, pair1 } = await issueInitialPair(oauth);
    const t0 = Date.now();

    // 1. Temporary Firebase Auth failure -> 503 retryable, link & R1 NOT revoked
    failFirebaseTemporarily = true;
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken(
          { refresh_token: pair1.refresh_token, client_id: client.client_id },
          { now: t0 },
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.statusCode === 503 &&
        err.diagnosticReason === 'firebase_check_failed',
    );
    assert.ok(await oauth.validateAccessToken(pair1.access_token));

    // 2. Temporary Firestore transaction failure -> 503 retryable, link & R1 NOT revoked
    failFirebaseTemporarily = false;
    db.nextTransactionError = new Error('UNAVAILABLE transient firestore error');
    await assert.rejects(
      () =>
        oauth.rotateRefreshToken(
          { refresh_token: pair1.refresh_token, client_id: client.client_id },
          { now: t0 + 1_000 },
        ),
      (err: unknown) =>
        err instanceof OAuthError &&
        err.statusCode === 503 &&
        err.diagnosticReason === 'unexpected_error',
    );
    assert.ok(await oauth.validateAccessToken(pair1.access_token));

    // 3. Once transient issues recover, R1 rotates cleanly
    const pair2 = await oauth.rotateRefreshToken(
      { refresh_token: pair1.refresh_token, client_id: client.client_id },
      { now: t0 + 2_000 },
    );
    assert.ok(await oauth.validateAccessToken(pair2.access_token));
  });

  it('logs only allowlisted grantType/reason/outcome/durationMs for POST /oauth/token without leaking sensitive values', async () => {
    const config = createTestConfig();
    const db = new FakePersistentFirestore();
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), null);
    const app = express();
    app.use(express.json());
    app.use(express.urlencoded({ extended: false }));
    app.use(cookieParser());
    app.use(createOAuthRouter(oauth, config));

    const server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const addr = server.address();
    assert.ok(addr && typeof addr !== 'string');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const logs: Array<{ level: string; message: unknown; payload?: unknown }> = [];
    const origInfo = console.info;
    const origWarn = console.warn;
    const origError = console.error;
    console.info = (message: unknown, payload?: unknown) => logs.push({ level: 'info', message, payload });
    console.warn = (message: unknown, payload?: unknown) => logs.push({ level: 'warn', message, payload });
    console.error = (message: unknown, payload?: unknown) => logs.push({ level: 'error', message, payload });

    try {
      const client = await oauth.registerDynamicClient({
        client_name: 'DiagClient',
        redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/diag'],
      });
      const pkceVerifier = crypto.randomBytes(32).toString('base64url');
      const authCode = await oauth.issueAuthorizationCode({
        clientId: client.client_id,
        redirectUri: client.redirect_uris[0]!,
        codeChallenge: computePkceS256Challenge(pkceVerifier),
        scopes: ['myplan:read'],
        firebaseUid: 'uid-secret-diag-123',
        email: 'secret-diag@example.com',
        emailVerified: true,
        displayName: 'Secret User',
      });

      // authorization_code exchange
      const codeResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: 'Bearer SUPER_SECRET_AUTH_HEADER',
        },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: client.client_id,
          code: authCode,
          redirect_uri: client.redirect_uris[0]!,
          code_verifier: pkceVerifier,
        }),
      });
      assert.equal(codeResp.status, 200);
      const pair1 = (await codeResp.json()) as { access_token: string; refresh_token: string };

      // refresh_token ok
      const refreshResp1 = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: pair1.refresh_token,
        }),
      });
      assert.equal(refreshResp1.status, 200);
      const pair2 = (await refreshResp1.json()) as { access_token: string; refresh_token: string };

      // refresh_token idempotent_retry inside 30s grace window
      const refreshResp2 = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: pair1.refresh_token,
        }),
      });
      assert.equal(refreshResp2.status, 200);
      assert.deepEqual(await refreshResp2.json(), pair2);

      // Missing client_id
      const missingClientResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: pair2.refresh_token,
        }),
      });
      assert.equal(missingClientResp.status, 400);

      // Unknown refresh token
      const unknownTokenResp = await fetch(`${baseUrl}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: 'mpr_unknown_secret_value_12345',
        }),
      });
      assert.equal(unknownTokenResp.status, 400);

      const completedTokenLogs = logs
        .filter((l) => l.message === 'OAuth request completed')
        .map((l) => l.payload as Record<string, unknown>)
        .filter((p) => p?.['path'] === '/oauth/token');

      assert.deepEqual(
        completedTokenLogs.map((p) => ({
          grantType: p['grantType'],
          outcome: p['outcome'],
          reason: p['reason'],
        })),
        [
          { grantType: 'authorization_code', outcome: 'ok', reason: 'ok' },
          { grantType: 'refresh_token', outcome: 'ok', reason: 'ok' },
          { grantType: 'refresh_token', outcome: 'ok', reason: 'idempotent_retry' },
          { grantType: 'refresh_token', outcome: 'rejected', reason: 'client_id_missing' },
          { grantType: 'refresh_token', outcome: 'rejected', reason: 'refresh_token_not_found' },
        ],
      );
      for (const entry of completedTokenLogs) {
        assert.equal(typeof entry['durationMs'], 'number');
      }

      const serialized = JSON.stringify(logs);
      for (const forbidden of [
        pair1.access_token,
        pair1.refresh_token,
        pair2.access_token,
        pair2.refresh_token,
        authCode,
        client.client_id,
        'uid-secret-diag-123',
        'secret-diag@example.com',
        pkceVerifier,
        'SUPER_SECRET_AUTH_HEADER',
        'mpr_unknown_secret_value_12345',
      ]) {
        assert.ok(!serialized.includes(forbidden), `Sensitive value leaked in logs: ${forbidden}`);
      }
    } finally {
      console.info = origInfo;
      console.warn = origWarn;
      console.error = origError;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
