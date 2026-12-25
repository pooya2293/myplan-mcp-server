/**
 * Verified MyPlan Firestore Schema Mapping
 *
 * Derived strictly from the 7 inspected Android source files/definitions:
 *   1. firestore.rules
 *   2. app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt
 *   3. app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt
 *   4. app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt
 *   5. app/src/main/res/values/strings.xml
 *   6. app/src/main/java/com/example/data/repository/WellnessRepository.kt
 *   7. app/src/main/res/values/firebase_applet_config.xml
 *      (R.string.firestore_database_id = "ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307")
 *      Also referenced by UserProfileRepository.kt (line 90) and FirestoreWellnessDataSource.kt (line 332).
 */

export const VERIFIED_FIREBASE_PROJECT_ID = 'gen-lang-client-0244131360' as const;
export const VERIFIED_FIRESTORE_DATABASE_ID = 'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307' as const;

export interface CollectionSpec {
  /** Exact Firestore path template containing "{uid}" strictly bound to authenticated Firebase UID. */
  pathTemplate: string;
  /** Every document inside this path must satisfy `data.userId == request.auth.uid`. */
  ownerUidField: 'userId';
  /** All MyPlan user data is nested under `users/{uid}`. */
  scopingStrategy: 'user_subcollection' | 'user_root_document';
  /** Optional fixed singleton document ID (e.g. settings/main). */
  singletonDocId?: string;
}

export interface MyPlanSchemaMapping {
  /** True only after project ID, named database ID, paths, fields, and date/time formats are verified. */
  configured: boolean;
  schemaVersion: 'myplan-android-v1';
  inspectedFiles: string[];
  unresolvedFiles: string[];
  firebaseProjectId: string;
  /** Exact named database ID from Android `app/src/main/res/values/firebase_applet_config.xml`. */
  firestoreDatabaseId: string;
  /** Verified from WellnessRepository.kt: `LocalDate.now().toString()` (ISO-8601). */
  dateKeyFormat: 'YYYY-MM-DD';
  /** Verified from WellnessRepository.kt: `minsToHHMM` / `toMins24` (24-hour; end-of-day may reach "24:00"). */
  timeFormat: 'HH:mm';
  /** Initial default explicit IANA timezone (never inferred from `settings/main.locationName`). */
  defaultUserTimezone: 'Asia/Tehran';
  /** Verified from WellnessRepository.splitBlocksForRange. */
  blockSplitting: {
    noonBoundaryMinutes: 720;
    noonBoundaryLabel: '12:00';
    amSuffix: '-am';
    pmSuffix: '-pm';
  };
  /** App-enforced hierarchy limit in WellnessRepository (firestore.rules permits levels 1..5). */
  maxGoalHierarchyLevel: 3;
  timestampFormat: 'firestore_timestamp';
  deleteStrategy: 'hard_delete';
  batchChunkSize: 350;
  docIdPattern: string;
  maxDocIdLength: 128;
  syncMetadataFields: {
    createdAt: 'createdAt';
    updatedAt: 'updatedAt';
    ownerUid: 'userId';
    /** Room-only outbox table (`pending_sync_changes`); not persisted to Firestore. */
    hasFirestoreTombstone: false;
    /** Android does not persist a syncVersion integer in Firestore. */
    hasFirestoreSyncVersion: false;
  };
  enums: {
    authProvider: readonly ['google', 'password'];
    periodName: readonly ['AM', 'PM'];
    executionStatus: readonly ['SCHEDULED', 'IN_PROGRESS', 'COMPLETED', 'MISSED'];
    goalActivityStatus: readonly ['ACTIVE', 'NOT_STARTED', 'IN_PROGRESS', 'COMPLETED'];
    sleepSource: readonly [
      'ALARM_AND_INTERACTION',
      'SCREEN_INACTIVITY_FALLBACK',
      'MISSED_ALARM_FALLBACK',
      'POST_REBOOT_ESTIMATE',
      'USER_EDITED',
    ];
    sleepConfidence: readonly ['HIGH', 'MEDIUM', 'LOW'];
  };
  collections: {
    users: CollectionSpec;
    settings: CollectionSpec;
    dayMetrics: CollectionSpec;
    scheduleBlocks: CollectionSpec;
    upcomingActivities: CollectionSpec;
    goals: CollectionSpec;
    goalNodes: CollectionSpec;
    goalActivities: CollectionSpec;
    scheduledActivities: CollectionSpec;
    sleepRecords: CollectionSpec;
  };
  /** Verified Room-entity-to-Firestore field renames (never guess!). */
  roomToFirestoreFieldRenames: {
    scheduleBlocks: { isCompleted: 'completed'; isFocusPaused: 'focusPaused'; isManualFocus: 'manualFocus' };
    upcomingActivities: { isCompleted: 'completed' };
    goalActivities: { isArchived: 'archived' };
    sleepRecords: { isUserEdited: 'userEdited' };
  };
}

export const MYPLAN_SCHEMA_MAPPING: MyPlanSchemaMapping = {
  configured: true,
  schemaVersion: 'myplan-android-v1',
  inspectedFiles: [
    'firestore.rules',
    'app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt',
    'app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt',
    'app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt',
    'app/src/main/res/values/strings.xml',
    'app/src/main/java/com/example/data/repository/WellnessRepository.kt',
    'app/src/main/res/values/firebase_applet_config.xml',
  ],
  unresolvedFiles: [],
  firebaseProjectId: VERIFIED_FIREBASE_PROJECT_ID,
  firestoreDatabaseId: VERIFIED_FIRESTORE_DATABASE_ID,
  dateKeyFormat: 'YYYY-MM-DD',
  timeFormat: 'HH:mm',
  defaultUserTimezone: 'Asia/Tehran',
  blockSplitting: {
    noonBoundaryMinutes: 720,
    noonBoundaryLabel: '12:00',
    amSuffix: '-am',
    pmSuffix: '-pm',
  },
  maxGoalHierarchyLevel: 3,
  timestampFormat: 'firestore_timestamp',
  deleteStrategy: 'hard_delete',
  batchChunkSize: 350,
  docIdPattern: '^[a-zA-Z0-9_\\-]+$',
  maxDocIdLength: 128,
  syncMetadataFields: {
    createdAt: 'createdAt',
    updatedAt: 'updatedAt',
    ownerUid: 'userId',
    hasFirestoreTombstone: false,
    hasFirestoreSyncVersion: false,
  },
  enums: {
    authProvider: ['google', 'password'],
    periodName: ['AM', 'PM'],
    executionStatus: ['SCHEDULED', 'IN_PROGRESS', 'COMPLETED', 'MISSED'],
    goalActivityStatus: ['ACTIVE', 'NOT_STARTED', 'IN_PROGRESS', 'COMPLETED'],
    sleepSource: [
      'ALARM_AND_INTERACTION',
      'SCREEN_INACTIVITY_FALLBACK',
      'MISSED_ALARM_FALLBACK',
      'POST_REBOOT_ESTIMATE',
      'USER_EDITED',
    ],
    sleepConfidence: ['HIGH', 'MEDIUM', 'LOW'],
  },
  collections: {
    users: {
      pathTemplate: 'users/{uid}',
      ownerUidField: 'userId',
      scopingStrategy: 'user_root_document',
    },
    settings: {
      pathTemplate: 'users/{uid}/settings',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
      singletonDocId: 'main',
    },
    dayMetrics: {
      pathTemplate: 'users/{uid}/dayMetrics',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    scheduleBlocks: {
      pathTemplate: 'users/{uid}/scheduleBlocks',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    upcomingActivities: {
      pathTemplate: 'users/{uid}/upcomingActivities',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    goals: {
      pathTemplate: 'users/{uid}/goals',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    goalNodes: {
      pathTemplate: 'users/{uid}/goalNodes',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    goalActivities: {
      pathTemplate: 'users/{uid}/goalActivities',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    scheduledActivities: {
      pathTemplate: 'users/{uid}/scheduledActivities',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
    sleepRecords: {
      pathTemplate: 'users/{uid}/sleepRecords',
      ownerUidField: 'userId',
      scopingStrategy: 'user_subcollection',
    },
  },
  roomToFirestoreFieldRenames: {
    scheduleBlocks: {
      isCompleted: 'completed',
      isFocusPaused: 'focusPaused',
      isManualFocus: 'manualFocus',
    },
    upcomingActivities: {
      isCompleted: 'completed',
    },
    goalActivities: {
      isArchived: 'archived',
    },
    sleepRecords: {
      isUserEdited: 'userEdited',
    },
  },
};

export class SchemaNotConfiguredError extends Error {
  public readonly code = 'SCHEMA_NOT_CONFIGURED';

  constructor(operation: string, reason: 'mapping_disabled' | 'env_unverified' = 'env_unverified') {
    super(
      reason === 'mapping_disabled'
        ? `Cannot execute Firestore operation "${operation}": MyPlan schema mapping is disabled. ` +
          'Complete schema mapping inspection before enabling Firestore access.'
        : `Cannot execute Firestore operation "${operation}": MYPLAN_SCHEMA_VERIFIED is false. ` +
          'Confirm the target Firebase project and named Firestore database mapping, then set ' +
          'MYPLAN_SCHEMA_VERIFIED=true in runtime configuration to enable Firestore operations.',
    );
    this.name = 'SchemaNotConfiguredError';
  }
}

export function isSchemaVerificationActive(
  schemaVerified: boolean,
  mapping: MyPlanSchemaMapping = MYPLAN_SCHEMA_MAPPING,
): boolean {
  return mapping.configured && schemaVerified === true;
}

export function createRuntimeSchemaMapping(
  schemaVerified: boolean,
  base: MyPlanSchemaMapping = MYPLAN_SCHEMA_MAPPING,
): MyPlanSchemaMapping {
  return {
    ...base,
    configured: isSchemaVerificationActive(schemaVerified, base),
  };
}

export function assertSchemaConfigured(
  operation: string,
  mapping: MyPlanSchemaMapping = MYPLAN_SCHEMA_MAPPING,
  schemaVerified?: boolean,
): void {
  if (!mapping.configured) {
    throw new SchemaNotConfiguredError(operation, 'mapping_disabled');
  }
  if (schemaVerified === false) {
    throw new SchemaNotConfiguredError(operation, 'env_unverified');
  }
}
