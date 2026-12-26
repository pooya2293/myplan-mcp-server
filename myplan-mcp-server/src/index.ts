import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FirestoreOAuthStore } from './auth/firestoreTokenStore.js';
import { GoogleFirebaseIdentityVerifier } from './auth/googleVerifier.js';
import { OAuthService } from './auth/oauthService.js';
import {
  FirestoreRateLimitStore,
  InMemoryRateLimitStore,
  RATE_LIMIT_COLLECTION,
  type RateLimitStoreLike,
} from './auth/rateLimiter.js';
import { OAuthTokenStore, type OAuthStore } from './auth/tokenStore.js';
import { loadConfig } from './config/env.js';
import { initializeFirebaseAdmin } from './firebase/admin.js';
import { FirestoreMyPlanRepository } from './firebase/firestoreRepository.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  VERIFIED_FIRESTORE_DATABASE_ID,
  createRuntimeSchemaMapping,
} from './firebase/schema.mapping.js';
import { ConfirmationStore, type ConfirmationStoreLike } from './permissions/confirmationStore.js';
import { FirestoreConfirmationStore } from './permissions/firestoreConfirmationStore.js';
import { FirestoreUserTimezoneStore } from './preferences/firestoreTimezoneStore.js';
import { UserTimezoneStore, type TimezoneStoreLike } from './preferences/timezoneStore.js';
import { createApp, type ReadinessSnapshot } from './server/createApp.js';
import { FirestoreIdempotencyStore } from './validation/firestoreIdempotencyStore.js';
import { IdempotencyStore, type IdempotencyStoreLike } from './validation/idempotency.js';

const READINESS_CACHE_MS = 15_000;
const READINESS_TIMEOUT_MS = 2_000;
const MAX_PROBE_ERROR_MESSAGE_LENGTH = 300;
const UNKNOWN_PROBE_ERROR_MESSAGE = 'Unknown Firestore probe error';

function sanitizeProbeErrorMessage(message: string): string {
  return message
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
      '[redacted]',
    )
    .replace(/\bBearer\s+[^\s,;]+/gi, 'Bearer [redacted]')
    .replace(/\bya29\.[A-Za-z0-9._-]+/g, '[redacted]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}/g, '[redacted]')
    .replace(
      /"(?:private_key|client_secret|[A-Za-z0-9_-]*_token)"\s*:\s*"[^"]*"/gi,
      '"[redacted]"',
    )
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[redacted]')
    .slice(0, MAX_PROBE_ERROR_MESSAGE_LENGTH);
}

export function createCachedFirestoreProbe(
  probeFn: () => Promise<unknown>,
): () => Promise<boolean> {
  let cachedAt = 0;
  let cachedResult = false;
  let inFlight: Promise<boolean> | null = null;

  return async () => {
    const now = Date.now();
    if (cachedAt > 0 && now - cachedAt < READINESS_CACHE_MS) {
      return cachedResult;
    }
    if (inFlight) return inFlight;

    inFlight = (async () => {
      let timer: NodeJS.Timeout | undefined;
      try {
        await Promise.race([
          probeFn(),
          new Promise<never>((_, reject) => {
            timer = setTimeout(
              () => reject(new Error('probe_timeout')),
              READINESS_TIMEOUT_MS,
            );
            timer.unref();
          }),
        ]);
        cachedResult = true;
      } catch (error: unknown) {
        const diagnostic =
          typeof error === 'object' && error !== null
            ? (error as {
                code?: unknown;
                name?: unknown;
                message?: unknown;
              })
            : {};

        const errorCode =
          typeof diagnostic.code === 'string'
            ? diagnostic.code
            : 'unknown';

        const errorName =
          typeof diagnostic.name === 'string'
            ? diagnostic.name
            : 'UnknownError';

        const errorMessage =
          typeof diagnostic.message === 'string'
            ? sanitizeProbeErrorMessage(diagnostic.message)
            : UNKNOWN_PROBE_ERROR_MESSAGE;

        console.error('Firestore readiness probe failed', {
          code: errorCode,
          name: errorName,
          message: errorMessage,
        });

        cachedResult = false;
      } finally {
        if (timer) clearTimeout(timer);
        cachedAt = Date.now();
        inFlight = null;
      }
      return cachedResult;
    })();

    return inFlight;
  };
}

function bootstrap(): void {
  const config = loadConfig();
  const runtimeSchema = createRuntimeSchemaMapping(config.schemaVerified, MYPLAN_SCHEMA_MAPPING);

  let tokenStore: OAuthStore;
  let confirmations: ConfirmationStoreLike;
  let rateLimiter: RateLimitStoreLike;
  let timezones: TimezoneStoreLike;
  let idempotency: IdempotencyStoreLike;
  let verifier: GoogleFirebaseIdentityVerifier | null = null;
  let repository: FirestoreMyPlanRepository;
  let connectedTarget: string | null = null;
  let firebaseInitialized = false;
  let namedDatabaseVerified = false;
  let persistentStoresReady = false;
  let checkFirestoreReachable: () => Promise<boolean> = async () => true;

  if (config.firebaseProjectId) {
    const firebase = initializeFirebaseAdmin(config);
    connectedTarget = `${firebase.projectId}/${firebase.databaseId}`;
    firebaseInitialized = true;
    namedDatabaseVerified =
      firebase.databaseId !== '(default)' &&
      firebase.databaseId === VERIFIED_FIRESTORE_DATABASE_ID;

    // Persist OAuth clients, tokens, refresh families, revocation state, UID
    // account links, rate limits, confirmations, user timezones, and idempotency
    // keys in isolated server-only collections inside the verified named DB.
    tokenStore = new FirestoreOAuthStore(firebase.db);
    confirmations = new FirestoreConfirmationStore(
      firebase.db,
      config.confirmationTokenTtlSeconds,
      config.publicBaseUrl,
    );
    rateLimiter = new FirestoreRateLimitStore(firebase.db);
    timezones = new FirestoreUserTimezoneStore(firebase.db);
    idempotency = new FirestoreIdempotencyStore(firebase.db, config.idempotencyTtlSeconds);
    persistentStoresReady = true;
    verifier = new GoogleFirebaseIdentityVerifier(config, firebase.auth);
    checkFirestoreReachable = createCachedFirestoreProbe(() =>
      firebase.db.collection(RATE_LIMIT_COLLECTION).doc('_readiness_probe').get(),
    );
    repository = new FirestoreMyPlanRepository(firebase.db, runtimeSchema, {
      schemaVerified: config.schemaVerified,
      resolveAuthEmail: async (uid) => {
        try {
          const user = await firebase.auth.getUser(uid);
          return user.email ?? null;
        } catch {
          return null;
        }
      },
      resolveUserTimezone: (uid) => timezones.get(uid),
    });
  } else {
    tokenStore = new OAuthTokenStore();
    confirmations = new ConfirmationStore(
      config.confirmationTokenTtlSeconds,
      config.publicBaseUrl,
    );
    rateLimiter = new InMemoryRateLimitStore();
    timezones = new UserTimezoneStore();
    idempotency = new IdempotencyStore(config.idempotencyTtlSeconds);
    repository = new FirestoreMyPlanRepository(null, runtimeSchema, {
      schemaVerified: config.schemaVerified,
      resolveUserTimezone: (uid) => timezones.get(uid),
    });
    console.warn(
      'FIREBASE_PROJECT_ID is not set; using volatile in-memory OAuth, rate-limit, confirmation, timezone, and idempotency storage for local development only.',
    );
  }

  const oauth = new OAuthService(config, tokenStore, verifier);

  const readiness = async (): Promise<ReadinessSnapshot> => ({
    configValid: true,
    schemaVerified: runtimeSchema.configured,
    firebaseInitialized,
    namedDatabaseVerified,
    persistentStoresReady,
    dependencyReachable: await checkFirestoreReachable(),
  });

  const app = createApp({
    config,
    oauth,
    rateLimiter,
    readiness,
    tools: { repository, confirmations, idempotency, timezones },
  });

  // Periodic cleanup of expired ephemeral OAuth, confirmation, rate-limit, and idempotency artifacts
  const cleanupTimer = setInterval(() => {
    void tokenStore.purgeExpired().catch(() => {
      // Avoid logging sensitive token details on background cleanup failures.
    });
    void confirmations.purgeExpired().catch(() => {
      // Avoid logging confirmation tokens on background cleanup failures.
    });
    void rateLimiter.purgeExpired().catch(() => {
      // Avoid logging client details on background cleanup failures.
    });
    void idempotency.purgeExpired().catch(() => {
      // Avoid logging idempotency keys on background cleanup failures.
    });
  }, 5 * 60 * 1000);
  cleanupTimer.unref();

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`myplan-mcp-server listening on ${config.publicBaseUrl} (port ${config.port})`);
    if (connectedTarget) {
      console.log(
        `Connected Firestore target: ${connectedTarget} (durable OAuth, rate-limit, confirmation, timezone, and idempotency stores active)`,
      );
    }
    if (!runtimeSchema.configured) {
      console.warn(
        'MYPLAN_SCHEMA_VERIFIED is false; Firestore repository operations are blocked and /ready returns 503 until MYPLAN_SCHEMA_VERIFIED=true is explicitly configured.',
      );
    }
  });
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  bootstrap();
}
