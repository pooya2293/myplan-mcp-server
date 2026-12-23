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
  IdentityVerificationError,
} from '../src/auth/googleVerifier.js';
import { OAuthError, OAuthService } from '../src/auth/oauthService.js';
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

async function withMockedGoogleFetch<T>(
  claims: {
    aud: string;
    iss: string;
    email: string;
    email_verified: boolean | string;
    name?: string;
    exp?: string;
  },
  fn: () => Promise<T>,
): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url === 'https://oauth2.googleapis.com/token') {
      return new Response(JSON.stringify({ id_token: 'mock-id-token' }), { status: 200 });
    }
    if (url.startsWith('https://oauth2.googleapis.com/tokeninfo?id_token=')) {
      return new Response(JSON.stringify(claims), { status: 200 });
    }
    return originalFetch(input);
  }) as typeof fetch;

  try {
    return await fn();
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

  it('allows only the exact MCP Inspector callback over HTTP in production while preserving HTTPS allowlist rules', async () => {
    const prodConfig = loadConfig({
      NODE_ENV: 'production',
      PORT: '8080',
      PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
      OAUTH_ENABLE_DCR: 'true',
      OAUTH_ALLOWED_REDIRECT_PREFIXES:
        'https://chatgpt.com/connector_platform_oauth_redirect,https://chat.openai.com/aip/',
    });
    const prodOAuth = new OAuthService(prodConfig, new OAuthTokenStore(), null);

    // Exact MCP Inspector callback allowed in production
    assert.equal(prodOAuth.isRedirectUriAllowed('http://127.0.0.1:6274/oauth/callback'), true);
    const inspectorClient = await prodOAuth.registerDynamicClient({
      client_name: 'MCP Inspector',
      redirect_uris: ['http://127.0.0.1:6274/oauth/callback'],
    });
    assert.deepEqual(inspectorClient.redirect_uris, ['http://127.0.0.1:6274/oauth/callback']);

    // Other HTTP URLs, localhost, ports, paths, queries, and fragments rejected in production
    for (const rejected of [
      'http://127.0.0.1:6274/oauth/callback/',
      'http://127.0.0.1:6274/oauth/callback?extra=1',
      'http://127.0.0.1:6274/oauth/callback#frag',
      'http://127.0.0.1:6274/other',
      'http://127.0.0.1:3000/oauth/callback',
      'http://localhost:6274/oauth/callback',
      'http://evil.example.com/oauth/callback',
      'https://evil.example.com/connector_platform_oauth_redirect',
    ]) {
      assert.equal(prodOAuth.isRedirectUriAllowed(rejected), false, `Expected rejected: ${rejected}`);
    }

    // Existing allowed HTTPS redirects remain permitted
    assert.equal(
      prodOAuth.isRedirectUriAllowed('https://chatgpt.com/connector_platform_oauth_redirect/test'),
      true,
    );
    assert.equal(prodOAuth.isRedirectUriAllowed('https://chat.openai.com/aip/g-123/oauth/callback'), true);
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
