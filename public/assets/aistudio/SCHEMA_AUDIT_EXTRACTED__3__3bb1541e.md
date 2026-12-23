# Extracted MyPlan Android Schema Audit

Generated: 2026-12-23T10:48:10.855Z
Status: ready_for_review (MYPLAN_SCHEMA_VERIFIED remains false until owner approval)
Files analyzed: 27 (693.8 KB)
Firebase project ID: gen-lang-client-0244131360
Android packages: com.aistudio.sketchbook.qrxmzk

## Missing Required Categories
- None (all required categories detected — ready for human review)

## Firestore Security Rule Paths
- `/databases/`
- `/users/`
- `/settings/`
- `/dayMetrics/`
- `/scheduleBlocks/`
- `/upcomingActivities/`
- `/goals/`
- `/goalNodes/`
- `/goalActivities/`
- `/scheduledActivities/`
- `/sleepRecords/`
- request.auth.uid ownership check detected: Yes

## Firestore Composite Indexes
- (none detected)

## Detected Firestore Collection Calls (from Kotlin/Java)
- `users`

## Detected Firestore Write & Sync Patterns
- FieldValue.serverTimestamp()
- WriteBatch
- Outbox reference
- Soft-delete tombstone
- Sync status flag
- createdAt timestamp
- updatedAt timestamp

## Detected Room @Entity Definitions
### DailyMetricsEntity (table: `daily_metrics`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey
- `id: Int`
- `calories: Int`
- `proteinGrams: Int`
- `waterLiters: Float`
- `waterMaxLiters: Float`
- `caffeineCount: Int`
- `caffeineMax: Int`
- `cigCount: Int`
- `cigMax: Int`
- `streakDays: Int`
- `earnedUsd: Double`
- `bedtimeMins: Int`
- `locationName: String`
- `activeQuickLogIdsCsv: String`
- `habitCountsCsv: String`
- `weeklyHolidaysCsv: String`
- `streakDailyRequirement: Int`
- `sleepTrackingStartMins: Int`
- `sleepConfirmMins: Int`
- `ownerKey: String`

### DayMetricsEntity (table: `day_metrics`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, dateKey
- `dateKey: String`
- `calories: Int`
- `proteinGrams: Int`
- `waterLiters: Float`
- `waterMaxLiters: Float`
- `caffeineCount: Int`
- `caffeineMax: Int`
- `cigCount: Int`
- `cigMax: Int`
- `activeQuickLogIdsCsv: String`
- `habitCountsCsv: String`
- `ownerKey: String`

### ScheduleBlockEntity (table: `schedule_blocks`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `dateKey: String`
- `periodName: String`
- `startTime: String`
- `endTime: String`
- `label: String`
- `fillHex: Long`
- `iconKey: String`
- `isCompleted: Boolean`
- `sortOrder: Int`
- `executionStatus: String`
- `focusStartedAtMillis: Long?`
- `focusElapsedMs: Long`
- `isFocusPaused: Boolean`
- `startPromptSent: Boolean`
- `endPromptSent: Boolean`
- `isManualFocus: Boolean`
- `activityId: String?`
- `goalId: String?`
- `scheduledActivityId: String?`
- `ownerKey: String`

### UpcomingActivityEntity (table: `upcoming_activities`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `dateKey: String`
- `title: String`
- `durationLabel: String`
- `progressFraction: Float`
- `fillHex: Long`
- `iconKey: String`
- `isCompleted: Boolean`
- `linkedBlockId: String?`
- `sortOrder: Int`
- `activityId: String?`
- `goalId: String?`
- `scheduledActivityId: String?`
- `ownerKey: String`

### GoalEntity (table: `goals`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `title: String`
- `percent: Int`
- `fillHex: Long`
- `iconKey: String`
- `sortOrder: Int`
- `ownerKey: String`

### GoalNodeEntity (table: `goal_nodes`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `title: String`
- `parentGoalId: String?`
- `level: Int`
- `fillHex: Long`
- `iconKey: String`
- `sortOrder: Int`
- `ownerKey: String`

### GoalActivityEntity (table: `goal_activities`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `title: String`
- `goalId: String`
- `description: String`
- `status: String`
- `fillHex: Long`
- `iconKey: String`
- `defaultDurationMins: Int`
- `isArchived: Boolean`
- `sortOrder: Int`
- `ownerKey: String`

### ScheduledActivityEntity (table: `scheduled_activities`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `activityId: String`
- `date: String`
- `startTime: String`
- `endTime: String`
- `linkedBlockBaseId: String?`
- `ownerKey: String`

### GoalSeedStateEntity (table: `goal_seed_state`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey
- `ownerKey: String`
- `seededAtMillis: Long`

### LegacyMigrationStateEntity (table: `legacy_migration_state`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): key
- `key: String`
- `claimedByOwnerKey: String?`
- `dismissedByOwnerKeysCsv: String`
- `updatedAtMillis: Long`

### LocalAccountEntity (table: `local_accounts`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): id
- `id: String`
- `username: String`
- `usernameLower: String`
- `passwordSaltBase64: String`
- `passwordHashBase64: String`
- `avatarUri: String?`
- `linkedGoogleUid: String?`
- `cloudMigrationPending: Boolean`
- `cloudMigrationStarted: Boolean`
- `createdAtMillis: Long`

### AuthSessionEntity (table: `auth_session`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): id
- `id: Int`
- `mode: String`
- `activeLocalAccountId: String?`
- `activeGoogleUid: String?`
- `googleAvatarOverrideUri: String?`
- `googleUsernameOverride: String?`

### PendingSyncChangeEntity (table: `pending_sync_changes`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, entityType, entityId
- `ownerKey: String`
- `entityType: String`
- `entityId: String`
- `operation: String`
- `updatedAtMillis: Long`
- `lastError: String?`

### SleepRecordEntity (table: `sleep_records`) — `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt`
- Primary key(s): ownerKey, id
- `id: String`
- `dateKey: String`
- `bedtimeEpochMs: Long`
- `wakeEpochMs: Long`
- `durationMinutes: Int`
- `source: String`
- `confidence: String`
- `detectedAlarmEpochMs: Long?`
- `isUserEdited: Boolean`
- `updatedAtEpochMs: Long`
- `ownerKey: String`

## Detected Room @Dao Interfaces
- `GoalTreeDao` (@Query, @Insert) -> tables: goal_nodes, goal_activities, scheduled_activities, goal_seed_state
- `SleepRecordDao` (@Query, @Insert) -> tables: sleep_records
- `SyncOutboxDao` (@Query, @Insert) -> tables: pending_sync_changes
- `WellnessDao` (@Query, @Insert) -> tables: daily_metrics, day_metrics, schedule_blocks, upcoming_activities, goals, legacy_migration_state, local_accounts, auth_session

## Cross-File Dependencies
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/auth/AuthRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LocalAccountEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/auth/AuthRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (AuthSessionEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/auth/AuthRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalSeedStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SleepRecordDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SyncOutboxDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (PendingSyncChangeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LegacyMigrationStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LocalAccountEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (AuthSessionEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalSeedStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LegacyMigrationStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LocalAccountEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (AuthSessionEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (PendingSyncChangeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` (GoalTreeDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SleepRecordDao.kt` (SleepRecordDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SyncOutboxDao.kt` (SyncOutboxDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDatabase.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalSeedStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (PendingSyncChangeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` (GoalTreeDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SleepRecordDao.kt` (SleepRecordDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SyncOutboxDao.kt` (SyncOutboxDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalSeedStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (LegacyMigrationStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` (GoalTreeDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SleepRecordDao.kt` (SleepRecordDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SyncOutboxDao.kt` (SyncOutboxDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalSeedStateEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/GoalTreeDao.kt` (GoalTreeDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SleepRecordDao.kt` (SleepRecordDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/SyncOutboxDao.kt` (SyncOutboxDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/repository/WellnessRepository.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/sleep/SleepActivityMonitor.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (PendingSyncChangeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/sleep/SleepActivityMonitor.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/notifications/ScheduleNotificationScheduler.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessDao.kt` (WellnessDao)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityEditorScreenTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityGoalLinkTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityGoalLinkTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityGoalLinkTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ActivityGoalLinkTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/CustomIconPersistenceAndSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/GoalsEditPlayModeTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/GoalsEditPlayModeTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/GoalsEditPlayModeTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/GoalsEditPlayModeTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/LegacyImportSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DailyMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduleBlockEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (UpcomingActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalNodeEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (GoalActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/ManualCloudSyncTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (ScheduledActivityEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/SleepTrackingSystemTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (DayMetricsEntity)
- `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/test/java/com/example/SleepTrackingSystemTest.kt` → `myplan-dec-23-2026-12-09-55-pm - Copy/app/src/main/java/com/example/data/local/WellnessEntities.kt` (SleepRecordEntity)

## Warnings & Errors