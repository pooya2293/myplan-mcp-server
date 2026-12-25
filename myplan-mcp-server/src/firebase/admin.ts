import { applicationDefault, cert, getApps, initializeApp, type App } from 'firebase-admin/app';
import { getAuth, type Auth } from 'firebase-admin/auth';
import { getFirestore, type Firestore } from 'firebase-admin/firestore';
import type { ServerConfig } from '../config/env.js';
import {
  MYPLAN_SCHEMA_MAPPING,
  VERIFIED_FIREBASE_PROJECT_ID,
  VERIFIED_FIRESTORE_DATABASE_ID,
} from './schema.mapping.js';

export interface FirebaseServices {
  app: App;
  auth: Auth;
  db: Firestore;
  projectId: string;
  databaseId: string;
}

export interface ResolvedFirebaseTarget {
  projectId: string;
  databaseId: string;
}

/**
 * Validates that runtime configuration targets ONLY the verified MyPlan Android
 * Firebase project and its exact named Firestore database — NEVER the "(default)" database.
 */
export function resolveVerifiedFirebaseTarget(config: ServerConfig): ResolvedFirebaseTarget {
  const projectId = config.firebaseProjectId?.trim();
  if (!projectId) {
    throw new Error(
      `FIREBASE_PROJECT_ID is required and must equal "${VERIFIED_FIREBASE_PROJECT_ID}".`,
    );
  }
  if (projectId !== MYPLAN_SCHEMA_MAPPING.firebaseProjectId) {
    throw new Error(
      `FIREBASE_PROJECT_ID mismatch: expected "${MYPLAN_SCHEMA_MAPPING.firebaseProjectId}", received "${projectId}". ` +
        'Refusing to connect to a different Firebase project.',
    );
  }

  const rawDatabaseId = config.firestoreDatabaseId?.trim();
  if (!rawDatabaseId && config.nodeEnv === 'production') {
    throw new Error(
      `FIRESTORE_DATABASE_ID must be explicitly configured in production and equal "${VERIFIED_FIRESTORE_DATABASE_ID}".`,
    );
  }
  const databaseId = rawDatabaseId || MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId;
  if (!databaseId || databaseId === '(default)') {
    throw new Error(
      `FIRESTORE_DATABASE_ID must target the named MyPlan database "${VERIFIED_FIRESTORE_DATABASE_ID}", never "(default)".`,
    );
  }
  if (databaseId !== MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId) {
    throw new Error(
      `FIRESTORE_DATABASE_ID mismatch: expected "${MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId}", received "${databaseId}". ` +
        'Refusing to connect to an unverified Firestore database.',
    );
  }

  if (config.firebaseServiceAccountJson) {
    let parsed: { project_id?: unknown };
    try {
      const candidate: unknown = JSON.parse(config.firebaseServiceAccountJson);
      if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
        throw new Error('not an object');
      }
      parsed = candidate as { project_id?: unknown };
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON must contain valid JSON object credentials.');
    }
    if (
      typeof parsed.project_id === 'string' &&
      parsed.project_id !== MYPLAN_SCHEMA_MAPPING.firebaseProjectId
    ) {
      throw new Error(
        `FIREBASE_SERVICE_ACCOUNT_JSON belongs to project "${parsed.project_id}", expected "${MYPLAN_SCHEMA_MAPPING.firebaseProjectId}".`,
      );
    }
  }

  return { projectId, databaseId };
}

/**
 * Connects strictly to the existing MyPlan Firebase project and its exact named
 * Firestore database (`ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307`).
 * Never falls back to the `(default)` Firestore database.
 * Credentials are loaded exclusively from server-side environment variables
 * or Application Default Credentials — never hardcoded or exposed to clients.
 */
export function initializeFirebaseAdmin(config: ServerConfig): FirebaseServices {
  const { projectId, databaseId } = resolveVerifiedFirebaseTarget(config);

  const existing = getApps().find((candidate) => candidate.name === 'myplan-mcp');
  let credential;
  if (!existing) {
    if (config.firebaseServiceAccountJson) {
      try {
        credential = cert(JSON.parse(config.firebaseServiceAccountJson) as Record<string, string>);
      } catch {
        throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON could not be parsed as Firebase credentials.');
      }
    } else {
      credential = applicationDefault();
    }
  }

  const app =
    existing ??
    initializeApp(
      {
        projectId,
        credential,
      },
      'myplan-mcp',
    );

  const auth = getAuth(app);
  const db = getFirestore(app, databaseId);

  if (db.databaseId !== databaseId) {
    throw new Error(
      `Firebase Admin initialized unexpected Firestore database "${db.databaseId}" instead of "${databaseId}".`,
    );
  }
  const runtimeProjectId =
    (db as unknown as { projectId?: string }).projectId ?? app.options.projectId;
  if (runtimeProjectId !== projectId) {
    throw new Error(
      `Firebase Admin initialized unexpected Firebase project "${String(runtimeProjectId)}" instead of "${projectId}".`,
    );
  }

  return {
    app,
    auth,
    db,
    projectId,
    databaseId,
  };
}
