import { FirestoreOAuthStore } from './auth/firestoreTokenStore.js';
import { GoogleFirebaseIdentityVerifier } from './auth/googleVerifier.js';
import { OAuthService } from './auth/oauthService.js';
import { OAuthTokenStore, type OAuthStore } from './auth/tokenStore.js';
import { loadConfig } from './config/env.js';
import { initializeFirebaseAdmin } from './firebase/admin.js';
import { FirestoreMyPlanRepository } from './firebase/firestoreRepository.js';
import { MYPLAN_SCHEMA_MAPPING } from './firebase/schema.mapping.js';
import { ConfirmationStore } from './permissions/confirmationStore.js';
import { UserTimezoneStore } from './preferences/timezoneStore.js';
import { createApp } from './server/createApp.js';
import { IdempotencyStore } from './validation/idempotency.js';

function bootstrap(): void {
  const config = loadConfig();
  const timezones = new UserTimezoneStore();

  let tokenStore: OAuthStore;
  let verifier: GoogleFirebaseIdentityVerifier | null = null;
  let repository: FirestoreMyPlanRepository;
  let connectedTarget: string | null = null;

  if (config.firebaseProjectId) {
    const firebase = initializeFirebaseAdmin(config);
    connectedTarget = `${firebase.projectId}/${firebase.databaseId}`;
    // Persist OAuth clients, tokens, refresh families, revocation state, and UID
    // account links in isolated server-only collections inside the verified named DB.
    tokenStore = new FirestoreOAuthStore(firebase.db);
    verifier = new GoogleFirebaseIdentityVerifier(config, firebase.auth);
    repository = new FirestoreMyPlanRepository(firebase.db, MYPLAN_SCHEMA_MAPPING, {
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
    repository = new FirestoreMyPlanRepository(null, MYPLAN_SCHEMA_MAPPING, {
      resolveUserTimezone: (uid) => timezones.get(uid),
    });
    console.warn(
      'FIREBASE_PROJECT_ID is not set; using volatile in-memory OAuth storage for local development only.',
    );
  }

  const oauth = new OAuthService(config, tokenStore, verifier);
  const confirmations = new ConfirmationStore(config.confirmationTokenTtlSeconds);
  const idempotency = new IdempotencyStore(3600);

  const app = createApp({
    config,
    oauth,
    tools: { repository, confirmations, idempotency, timezones },
  });

  // Periodic cleanup of expired ephemeral OAuth artifacts
  const cleanupTimer = setInterval(() => {
    void tokenStore.purgeExpired().catch(() => {
      // Avoid logging sensitive token details on background cleanup failures.
    });
  }, 5 * 60 * 1000);
  cleanupTimer.unref();

  app.listen(config.port, '0.0.0.0', () => {
    console.log(`myplan-mcp-server listening on ${config.publicBaseUrl} (port ${config.port})`);
    if (connectedTarget) {
      console.log(`Connected Firestore target: ${connectedTarget} (durable OAuth store active)`);
    }
    if (!MYPLAN_SCHEMA_MAPPING.configured || !config.schemaVerified) {
      console.warn(
        'MYPLAN_SCHEMA_VERIFIED is false; set MYPLAN_SCHEMA_VERIFIED=true in runtime env to mark schema active.',
      );
    }
  });
}

bootstrap();
