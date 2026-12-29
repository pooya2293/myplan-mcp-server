import assert from 'node:assert/strict';
import type { Server } from 'node:http';
import { describe, it } from 'node:test';
import { OAuthService } from '../src/auth/oauthService.js';
import { OAuthTokenStore } from '../src/auth/tokenStore.js';
import { EnvValidationError, loadConfig } from '../src/config/env.js';
import { resolveVerifiedFirebaseTarget } from '../src/firebase/admin.js';
import {
  FirestoreMyPlanRepository,
  type FirestoreClientLike,
} from '../src/firebase/firestoreRepository.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  SchemaNotConfiguredError,
  VERIFIED_FIREBASE_PROJECT_ID,
  VERIFIED_FIRESTORE_DATABASE_ID,
  createRuntimeSchemaMapping,
} from '../src/firebase/schema.mapping.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { createCachedFirestoreProbe } from '../src/index.js';
import { createApp, type ReadinessSnapshot } from '../src/server/createApp.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

function validProdEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    NODE_ENV: 'production',
    PORT: '8080',
    PUBLIC_BASE_URL: 'https://myplan-mcp.example.com',
    FIREBASE_PROJECT_ID: VERIFIED_FIREBASE_PROJECT_ID,
    FIRESTORE_DATABASE_ID: VERIFIED_FIRESTORE_DATABASE_ID,
    GOOGLE_OAUTH_CLIENT_ID: 'test-google-client-id.apps.googleusercontent.com',
    GOOGLE_OAUTH_CLIENT_SECRET: 'super-secret-oauth-value-should-never-leak',
    TOKEN_SIGNING_SECRET: '0123456789abcdef0123456789abcdef',
    OAUTH_ENABLE_DEV_CALLBACKS: 'false',
    OAUTH_ALLOWED_REDIRECT_URIS: 'https://chatgpt.example.com/oauth/callback',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: '',
    MYPLAN_SCHEMA_VERIFIED: 'false',
    ...overrides,
  };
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

describe('Stage 4 Production Config Validation & Schema Verification Consistency', () => {
  it('defaults MYPLAN_SCHEMA_VERIFIED to false and blocks FirestoreMyPlanRepository even when static mapping has configured=true', async () => {
    const config = loadConfig(validProdEnv({ MYPLAN_SCHEMA_VERIFIED: undefined }));
    assert.equal(config.schemaVerified, false);

    let dbAccessed = false;
    const fakeDb: FirestoreClientLike = {
      collection: () => {
        dbAccessed = true;
        throw new Error('Firestore should not be touched when MYPLAN_SCHEMA_VERIFIED=false');
      },
      batch: () => {
        dbAccessed = true;
        throw new Error('Firestore should not be touched when MYPLAN_SCHEMA_VERIFIED=false');
      },
    };

    // Pass static mapping (configured=true) with schemaVerified=false — MUST still fail closed!
    const repo = new FirestoreMyPlanRepository(fakeDb, MYPLAN_SCHEMA_MAPPING, {
      schemaVerified: config.schemaVerified,
    });
    await assert.rejects(
      () => repo.getUserProfile('uid-alice'),
      (err: unknown) =>
        err instanceof SchemaNotConfiguredError &&
        err.code === 'SCHEMA_NOT_CONFIGURED' &&
        err.message.includes('MYPLAN_SCHEMA_VERIFIED'),
    );
    assert.equal(dbAccessed, false);

    // Explicit MYPLAN_SCHEMA_VERIFIED=true activates repository access
    const enabledConfig = loadConfig(validProdEnv({ MYPLAN_SCHEMA_VERIFIED: 'true' }));
    assert.equal(enabledConfig.schemaVerified, true);
    const runtimeSchema = createRuntimeSchemaMapping(enabledConfig.schemaVerified);
    assert.equal(runtimeSchema.configured, true);

    const enabledRepo = new FirestoreMyPlanRepository(
      {
        collection: () => ({
          doc: () => ({
            id: 'uid-alice',
            get: async () => ({
              id: 'uid-alice',
              exists: true,
              data: () => ({
                userId: 'uid-alice',
                username: 'Alice',
                authProvider: 'google',
              }),
            }),
            collection: () => ({
              doc: () => ({
                id: 'main',
                get: async () => ({ id: 'main', exists: false, data: () => undefined }),
                set: async () => undefined,
                update: async () => undefined,
                delete: async () => undefined,
              }),
              get: async () => ({ docs: [] }),
            }),
          }),
        }),
        batch: () => ({
          set: () => undefined,
          update: () => undefined,
          delete: () => undefined,
          commit: async () => undefined,
        }),
      },
      runtimeSchema,
      { schemaVerified: enabledConfig.schemaVerified },
    );

    const profile = await enabledRepo.getUserProfile('uid-alice');
    assert.equal(profile?.uid, 'uid-alice');
  });

  it('rejects missing required production environment variables without leaking secrets', () => {
    const requiredKeys = [
      'PUBLIC_BASE_URL',
      'FIREBASE_PROJECT_ID',
      'FIRESTORE_DATABASE_ID',
      'GOOGLE_OAUTH_CLIENT_ID',
      'GOOGLE_OAUTH_CLIENT_SECRET',
      'TOKEN_SIGNING_SECRET',
    ] as const;

    for (const key of requiredKeys) {
      assert.throws(
        () => loadConfig(validProdEnv({ [key]: '' })),
        (err: unknown) => {
          assert.ok(err instanceof EnvValidationError);
          assert.ok(err.message.includes(key), `Expected error to mention ${key}`);
          assert.ok(!err.message.includes('super-secret-oauth-value-should-never-leak'));
          assert.ok(!err.message.includes('0123456789abcdef0123456789abcdef'));
          return true;
        },
        `Expected missing ${key} to fail production config validation`,
      );
    }

    // Short TOKEN_SIGNING_SECRET rejected
    assert.throws(
      () => loadConfig(validProdEnv({ TOKEN_SIGNING_SECRET: 'too-short' })),
      (err: unknown) => err instanceof EnvValidationError && err.message.includes('TOKEN_SIGNING_SECRET'),
    );
  });

  it('rejects invalid or insecure production PUBLIC_BASE_URL, dev callbacks, wildcard CORS, and (default) database', () => {
    for (const badUrl of [
      'http://myplan-mcp.example.com',
      'https://localhost:8080',
      'https://127.0.0.1:8080',
      'https://user:pass@myplan-mcp.example.com',
      'https://myplan-mcp.example.com?foo=bar',
      'https://myplan-mcp.example.com#frag',
    ]) {
      assert.throws(
        () => loadConfig(validProdEnv({ PUBLIC_BASE_URL: badUrl })),
        (err: unknown) => err instanceof EnvValidationError && err.message.includes('PUBLIC_BASE_URL'),
        `Expected invalid PUBLIC_BASE_URL rejected: ${badUrl}`,
      );
    }

    // Development callbacks forbidden in production
    assert.throws(
      () => loadConfig(validProdEnv({ OAUTH_ENABLE_DEV_CALLBACKS: 'true' })),
      (err: unknown) =>
        err instanceof EnvValidationError && err.message.includes('OAUTH_ENABLE_DEV_CALLBACKS'),
    );

    // Temporary local loopback diagnostic forbidden in production
    assert.throws(
      () => loadConfig(validProdEnv({ OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: 'true' })),
      (err: unknown) =>
        err instanceof EnvValidationError &&
        err.message.includes('OAUTH_DIAGNOSE_LOOPBACK_CALLBACK'),
    );
    assert.equal(loadConfig(validProdEnv()).oauthDiagnoseLoopbackCallback, false);
    assert.equal(
      loadConfig(validProdEnv({ OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: 'TRUE' }))
        .oauthDiagnoseLoopbackCallback,
      false,
    );
    assert.equal(
      loadConfig(validProdEnv({ OAUTH_DIAGNOSE_LOOPBACK_CALLBACK: '1' }))
        .oauthDiagnoseLoopbackCallback,
      false,
    );

    // Wildcard CORS rejected
    assert.throws(
      () => loadConfig(validProdEnv({ ALLOWED_CORS_ORIGINS: '*' })),
      (err: unknown) =>
        err instanceof EnvValidationError && err.message.includes('ALLOWED_CORS_ORIGINS'),
    );

    // Malformed service account JSON fails without leaking payload
    const secretPayload = '{"private_key":"NEVER_PRINT_THIS_KEY"';
    assert.throws(
      () => loadConfig(validProdEnv({ FIREBASE_SERVICE_ACCOUNT_JSON: secretPayload })),
      (err: unknown) =>
        err instanceof EnvValidationError &&
        err.message.includes('FIREBASE_SERVICE_ACCOUNT_JSON') &&
        !err.message.includes('NEVER_PRINT_THIS_KEY'),
    );

    // (default) Firestore DB rejected in both loadConfig and resolveVerifiedFirebaseTarget
    assert.throws(
      () => loadConfig(validProdEnv({ FIRESTORE_DATABASE_ID: '(default)' })),
      (err: unknown) => err instanceof EnvValidationError && err.message.includes('FIRESTORE_DATABASE_ID'),
    );

    assert.throws(() =>
      resolveVerifiedFirebaseTarget({
        ...loadConfig(validProdEnv()),
        firestoreDatabaseId: undefined,
      }),
    );

    // Existing dev/test workflow remains functional with minimal env
    const devConfig = loadConfig({ NODE_ENV: 'development', PORT: '8080' });
    assert.equal(devConfig.publicBaseUrl, 'http://localhost:8080');
    assert.equal(devConfig.schemaVerified, false);
  });

  it('distinguishes liveness (/health) from readiness (/ready) without leaking sensitive details', async () => {
    const unverifiedConfig = loadConfig(validProdEnv({ MYPLAN_SCHEMA_VERIFIED: 'false' }));
    const unverifiedApp = createApp({
      config: unverifiedConfig,
      oauth: new OAuthService(unverifiedConfig, new OAuthTokenStore(), null),
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations: new ConfirmationStore(300, unverifiedConfig.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    await withServer(unverifiedApp, async (baseUrl) => {
      // Liveness stays 200 and preserves existing fields without leaking secrets/IDs
      const healthResp = await fetch(`${baseUrl}/health`);
      assert.equal(healthResp.status, 200);
      const healthText = await healthResp.text();
      const healthJson = JSON.parse(healthText) as Record<string, unknown>;
      assert.equal(healthJson['status'], 'ok');
      assert.equal(healthJson['schemaConfigured'], false);
      assert.equal(healthJson['toolCount'], 12);
      assert.ok(!healthText.includes(VERIFIED_FIREBASE_PROJECT_ID));
      assert.ok(!healthText.includes(VERIFIED_FIRESTORE_DATABASE_ID));
      assert.ok(!healthText.includes('super-secret-oauth-value-should-never-leak'));

      // Readiness fails 503 with schema_not_verified
      const readyResp = await fetch(`${baseUrl}/ready`);
      assert.equal(readyResp.status, 503);
      const readyText = await readyResp.text();
      const readyJson = JSON.parse(readyText) as Record<string, unknown>;
      assert.equal(readyJson['status'], 'not_ready');
      assert.equal(readyJson['reason'], 'schema_not_verified');
      assert.ok(!readyText.includes(VERIFIED_FIREBASE_PROJECT_ID));
      assert.ok(!readyText.includes(VERIFIED_FIRESTORE_DATABASE_ID));
      assert.ok(!readyText.includes('super-secret-oauth-value-should-never-leak'));
    });

    // Verified config with healthy vs unavailable vs throwing readiness probe
    const verifiedConfig = loadConfig(validProdEnv({ MYPLAN_SCHEMA_VERIFIED: 'true' }));
    let snapshot: ReadinessSnapshot = {
      configValid: true,
      schemaVerified: true,
      firebaseInitialized: true,
      namedDatabaseVerified: true,
      persistentStoresReady: true,
      dependencyReachable: true,
    };
    let shouldThrow = false;

    const readyApp = createApp({
      config: verifiedConfig,
      oauth: new OAuthService(verifiedConfig, new OAuthTokenStore(), null),
      readiness: async () => {
        if (shouldThrow) throw new Error('internal-secret-db-host-timeout');
        return snapshot;
      },
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations: new ConfirmationStore(300, verifiedConfig.publicBaseUrl),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });

    await withServer(readyApp, async (baseUrl) => {
      const okResp = await fetch(`${baseUrl}/ready`);
      assert.equal(okResp.status, 200);
      assert.equal(((await okResp.json()) as { status: string }).status, 'ready');

      snapshot = { ...snapshot, dependencyReachable: false };
      const downResp = await fetch(`${baseUrl}/ready`);
      assert.equal(downResp.status, 503);
      assert.equal(((await downResp.json()) as { reason: string }).reason, 'dependency_unavailable');

      snapshot = { ...snapshot, dependencyReachable: true, namedDatabaseVerified: false };
      const badDbResp = await fetch(`${baseUrl}/ready`);
      assert.equal(badDbResp.status, 503);
      assert.equal(((await badDbResp.json()) as { reason: string }).reason, 'configuration_invalid');

      shouldThrow = true;
      const throwResp = await fetch(`${baseUrl}/ready`);
      assert.equal(throwResp.status, 503);
      const throwText = await throwResp.text();
      assert.ok(!throwText.includes('internal-secret-db-host-timeout'));
      assert.equal((JSON.parse(throwText) as { reason: string }).reason, 'dependency_unavailable');
    });
  });

  it('logs code, name, and truncated/sanitized message on Firestore probe failure while preserving cache, timeout, and fail-closed behavior', async () => {
    const logged: Array<{ args: unknown[] }> = [];
    const originalConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      logged.push({ args });
    };

    try {
      // 1. Logs code, name, and message (strictly no extra properties)
      const standardErr = Object.assign(new Error('7 PERMISSION_DENIED: Missing or insufficient permissions.'), {
        code: 'permission-denied',
        name: 'FirestoreError',
        stack: 'SHOULD_NOT_LOG_STACK',
        details: 'SHOULD_NOT_LOG_DETAILS',
      });
      let standardCalls = 0;
      const standardProbe = createCachedFirestoreProbe(async () => {
        standardCalls += 1;
        throw standardErr;
      });
      assert.equal(await standardProbe(), false);
      // Cached within 15s window — must not call probeFn again
      assert.equal(await standardProbe(), false);
      assert.equal(standardCalls, 1);
      assert.equal(logged.length, 1);
      assert.equal(logged[0]?.args[0], 'Firestore readiness probe failed');
      const standardPayload = logged[0]?.args[1] as Record<string, unknown>;
      assert.deepEqual(Object.keys(standardPayload).sort(), ['code', 'message', 'name']);
      assert.deepEqual(standardPayload, {
        code: 'permission-denied',
        name: 'FirestoreError',
        message: '7 PERMISSION_DENIED: Missing or insufficient permissions.',
      });

      // 2. Truncates message to max 300 characters
      const longMessage = 'x'.repeat(450);
      const longProbe = createCachedFirestoreProbe(async () => {
        throw new Error(longMessage);
      });
      assert.equal(await longProbe(), false);
      const longPayload = logged[1]?.args[1] as { code: string; name: string; message: string };
      assert.equal(longPayload.message.length, 300);
      assert.equal(longPayload.message, 'x'.repeat(300));

      // 3. Falls back to 'Unknown Firestore probe error' when message is not a string or error is null
      const nonStringCases: unknown[] = [
        { code: 'unavailable', name: 'ServiceError', message: 12345 },
        { code: 'internal', name: 'ObjectError', message: { nested: 'doc' } },
        null,
      ];
      for (const badError of nonStringCases) {
        const probe = createCachedFirestoreProbe(async () => {
          throw badError;
        });
        assert.equal(await probe(), false);
      }
      assert.deepEqual(logged[2]?.args[1], {
        code: 'unavailable',
        name: 'ServiceError',
        message: 'Unknown Firestore probe error',
      });
      assert.deepEqual(logged[3]?.args[1], {
        code: 'internal',
        name: 'ObjectError',
        message: 'Unknown Firestore probe error',
      });
      assert.deepEqual(logged[4]?.args[1], {
        code: 'unknown',
        name: 'UnknownError',
        message: 'Unknown Firestore probe error',
      });

      // 4. Redacts tokens, private keys, and service account/user emails inside message
      const secretErr = new Error(
        'Auth failed for svc@project.iam.gserviceaccount.com using Bearer secret-tok-123 ya29.abc-def {"private_key":"PEM_SECRET","custom_token":"CUSTOM_SECRET_999"}',
      );
      const secretProbe = createCachedFirestoreProbe(async () => {
        throw secretErr;
      });
      assert.equal(await secretProbe(), false);
      const secretPayload = logged[5]?.args[1] as { message: string };
      assert.ok(!secretPayload.message.includes('svc@project.iam.gserviceaccount.com'));
      assert.ok(!secretPayload.message.includes('secret-tok-123'));
      assert.ok(!secretPayload.message.includes('ya29.abc-def'));
      assert.ok(!secretPayload.message.includes('PEM_SECRET'));
      assert.ok(!secretPayload.message.includes('CUSTOM_SECRET_999'));
      assert.ok(secretPayload.message.length <= 300);

      // 5. Enforces 2s timeout and fails closed with probe_timeout
      const timeoutProbe = createCachedFirestoreProbe(
        () => new Promise<void>(() => undefined),
      );
      const startedAt = Date.now();
      const keepAlive = setTimeout(() => undefined, 3_000);
      try {
        assert.equal(await timeoutProbe(), false);
      } finally {
        clearTimeout(keepAlive);
      }
      const elapsedMs = Date.now() - startedAt;
      assert.ok(elapsedMs >= 1_900 && elapsedMs < 4_000, `Expected ~2s timeout, got ${elapsedMs}ms`);
      assert.deepEqual(logged[6]?.args[1], {
        code: 'unknown',
        name: 'Error',
        message: 'probe_timeout',
      });
    } finally {
      console.error = originalConsoleError;
    }
  });
});
