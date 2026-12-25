# MyPlan Schema Audit & Collection Configuration

**Runtime Enforcement Note:** `MYPLAN_SCHEMA_MAPPING` in `src/firebase/schema.mapping.ts` defines the static Android schema contract derived from the 7 inspected Android files below. It does **not** automatically enable production Firestore access. The single authoritative runtime gate is **`MYPLAN_SCHEMA_VERIFIED`** (default `false` in `src/config/env.ts` and `.env.example`). While `MYPLAN_SCHEMA_VERIFIED=false`, all `FirestoreMyPlanRepository` operations fail closed with `SCHEMA_NOT_CONFIGURED`, `/health` reports `schemaConfigured: false`, and `/ready` returns `503` (`reason: "schema_not_verified"`).

- **Firebase project ID:** `gen-lang-client-0244131360`
- **Android package:** `com.aistudio.sketchbook.qrxmzk`
- **Firestore database ID:** `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` (from `app/src/main/res/values/firebase_applet_config.xml`, referenced by `FirestoreWellnessDataSource.kt:332` and `UserProfileRepository.kt:90`)
- **Inspected Android source references (7):**
  1. `firestore.rules`
  2. `app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt`
  3. `app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt`
  4. `app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt`
  5. `app/src/main/res/values/strings.xml`
  6. `app/src/main/java/com/example/data/repository/WellnessRepository.kt`
  7. `app/src/main/res/values/firebase_applet_config.xml`

> **Security Rules Limitation:** The live deployed `firestore.rules` file is **not** present in this workspace/repository. While the Android contract assumes default-deny on unknown top-level paths and UID-scoped rules under `users/{userId}`, the currently deployed production ruleset cannot be independently verified from this repository and must be checked directly in Firebase Console before enabling production traffic.

---

## 1. Android Schedule & Field Rules

- **`dateKey` format:** ISO-8601 **`YYYY-MM-DD`** (`LocalDate.now().toString()`), e.g., `"2026-12-23"`.
- **`startTime` / `endTime` format:** 24-hour **`HH:mm`** (`minsToHHMM` / `toMins24`, e.g., `"00:25"`, `"06:45"`, `"12:00"`, `"23:10"`). End-of-day times may reach **`"24:00"`**.
- **Noon splitting (`splitBlocksForRange`):**
  - `endM <= 720` → single doc `${baseId}-am` (`periodName: "AM"`)
  - `startM >= 720` → single doc `${baseId}-pm` (`periodName: "PM"`)
  - Crosses `12:00` (`startM < 720 && endM > 720`) → two docs: `${baseId}-am` (`startTime..12:00`) and `${baseId}-pm` (`12:00..endTime`)
- **Cross-collection linkage:**
  - **Standalone custom activity** (`goalId == null`): creates `scheduleBlocks` (`${dateKey}_custom-${nanos}-am/-pm`) and `upcomingActivities` (`act-${uid}`, `linkedBlockId = firstBlock.id`).
  - **Goal-linked activity** (`goalId != null`): creates canonical `goalActivities` (`gact-${UUID}`), `scheduledActivities` (`sa-${UUID}`), `scheduleBlocks`, and `upcomingActivities`.
  - **Deletion cascade (`deleteActivity`):** hard-deletes the block, sibling `-am`/`-pm` segments sharing `baseId` on the same `dateKey`, linked `upcomingActivities`, and linked `scheduledActivities`, while **preserving** the canonical `goalActivities` template.
  - **Plan replacement (`createDailyPlan` with `replaceExisting: true`):** hard-deletes target-date `scheduleBlocks`, linked `upcomingActivities`, and unreferenced `scheduledActivities` without touching other dates, other users, or canonical `goalActivities` templates.
- **Goal hierarchy limit:** `WellnessRepository.MAX_GOAL_HIERARCHY_LEVEL = 3` (app-level limit; rules permit `1..5`).
- **`strings.xml` finding:** Contains UI strings only; does **not** contain `firestore_database_id`.

---

## 2. Android User-Scoped Firestore Schema (10 Paths)

Every Android path is scoped under `users/{userId}` with `userId == request.auth.uid` and `isValidId(id)` (`^[a-zA-Z0-9_\-]+$`, 1–128 chars). Explicit `null` values are forbidden (omit on create, `FieldValue.delete()` on update). `userId` and `createdAt` are immutable on update. Deletes are hard deletes chunked at `350` ops.

| Collection Path | Doc ID | Required Fields | Optional Fields | Immutable on Update |
|---|---|---|---|---|
| `users/{userId}` | UID | `userId`, `username` (3..30), `authProvider` (`google\|password`), `createdAt`, `updatedAt` | `photoUrl` (<=1000) | `userId`, `authProvider`, `createdAt` |
| `users/{userId}/settings/{settingId}` | `"main"` | `userId`, `streakDays`, `earnedUsd`, `bedtimeMins`, `locationName`, `weeklyHolidaysCsv`, `streakDailyRequirement`, `waterMaxLiters`, `caffeineMax`, `cigMax`, `defaultGoalTreeSeeded`, `defaultScheduleSeeded`, `createdAt`, `updatedAt` | `sleepTrackingStartMins`, `sleepConfirmMins` | `userId`, `createdAt` |
| `users/{userId}/dayMetrics/{dateKey}` | == `dateKey` | `userId`, `dateKey`, nutrition/hydration/caffeine/cig fields, quick-log/habit CSVs, `createdAt`, `updatedAt` | None | `userId`, `dateKey`, `createdAt` |
| `users/{userId}/scheduleBlocks/{blockId}` | `${baseId}-am/-pm` | `userId`, `dateKey` (`YYYY-MM-DD`), `periodName` (`AM\|PM`), `startTime` (`HH:mm`), `endTime` (`HH:mm`), `label`, `fillHex` (`>=0`), `iconKey`, `completed`, `sortOrder`, `executionStatus` (`SCHEDULED\|IN_PROGRESS\|COMPLETED\|MISSED`), focus/prompt flags, `createdAt`, `updatedAt` | `focusStartedAtMillis`, `activityId`, `goalId`, `scheduledActivityId` | `userId`, `createdAt` |
| `users/{userId}/upcomingActivities/{activityId}` | `act-${baseId}` | `userId`, `dateKey`, `title`, `durationLabel`, `progressFraction`, `fillHex`, `iconKey`, `completed`, `sortOrder`, `createdAt`, `updatedAt` | `linkedBlockId`, `activityId`, `goalId`, `scheduledActivityId` | `userId`, `createdAt` |
| `users/{userId}/goals/{goalId}` | Sanitized ID | `userId`, `title`, `percent` (0..100), `fillHex`, `iconKey`, `sortOrder`, `createdAt`, `updatedAt` | None | `userId`, `createdAt` |
| `users/{userId}/goalNodes/{nodeId}` | Sanitized ID | `userId`, `title`, `level` (app max 3; rules 1..5), `fillHex`, `iconKey`, `sortOrder`, `createdAt`, `updatedAt` | `parentGoalId` | `userId`, `createdAt` |
| `users/{userId}/goalActivities/{activityId}` | `gact-${UUID}` | `userId`, `title`, `goalId`, `description`, `status` (`ACTIVE\|NOT_STARTED\|IN_PROGRESS\|COMPLETED`), `fillHex`, `iconKey`, `defaultDurationMins`, `archived`, `sortOrder`, `createdAt`, `updatedAt` | None | `userId`, `createdAt` |
| `users/{userId}/scheduledActivities/{scheduledId}` | `sa-${UUID}` | `userId`, `activityId`, `date` (**not `dateKey`**), `startTime`, `endTime`, `createdAt`, `updatedAt` | `linkedBlockBaseId` | `userId`, `createdAt` |
| `users/{userId}/sleepRecords/{recordId}` | Deterministic | `userId`, `dateKey`, `bedtimeEpochMs`, `wakeEpochMs`, `durationMinutes`, `source` (5 enums), `confidence` (`HIGH\|MEDIUM\|LOW`), `userEdited`, `updatedAtEpochMs`, `createdAt`, `updatedAt` | `detectedAlarmEpochMs` | `userId`, `createdAt` |

Room-to-Firestore renames: `isCompleted → completed`, `isFocusPaused → focusPaused`, `isManualFocus → manualFocus`, `isArchived → archived`, `isUserEdited → userEdited`. No `dailyPlans` collection, no `syncVersion`, and no Firestore soft-delete tombstone exist.

---

## 3. MCP Server-Only Top-Level Collections (Named DB Only)

All MCP operational collections are initialized strictly from the single `firebase.db` instance created with `getFirestore(app, databaseId)` targeting **`ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307`** (never `(default)`). None modify Android `users/{uid}` documents, and no migration is required.

| Collection | Store | Keying & Stored Data | Access Assumption | Expiration & Cleanup |
|---|---|---|---|---|
| `mcp_confirmations` | `FirestoreConfirmationStore` | Doc ID = SHA-256 of confirmation token; stores owner UID, tool, payload hash, display summary, status, timestamps. | Server-only (Admin SDK); expected default-deny for clients. | TTL `CONFIRMATION_TOKEN_TTL_SECONDS` (default `300s`); purged every 5 min via `purgeExpired()`. |
| `mcp_confirmation_auth_sessions` | `FirestoreConfirmationStore` | Doc ID = SHA-256 of session cookie; stores CSRF token, owner UID, confirmation hash, expiry. | Server-only (Admin SDK); expected default-deny for clients. | TTL `CONFIRMATION_TOKEN_TTL_SECONDS` (default `300s`); deleted on submit/expiry and purged every 5 min. |
| `mcp_rate_limits` | `FirestoreRateLimitStore` | Doc ID = SHA-256 of `(bucket, clientKey, windowStart)`; stores counter and window expiry only (no raw IPs). | Server-only (Admin SDK); expected default-deny for clients. | Fixed window expiry (`60s` or `3600s`); purged every 5 min via `purgeExpired()`. |
| `mcp_user_preferences` | `FirestoreUserTimezoneStore` | Doc ID = validated Firebase UID; stores `{ firebaseUid, timezone, updatedAt }`. | Server-only (Admin SDK); expected default-deny for clients. | Persistent per-user preference (default `Asia/Tehran` when absent); no TTL expiration. |
| `mcp_idempotency_keys` | `FirestoreIdempotencyStore` | Doc ID = SHA-256 of `(firebaseUid, toolName, idempotencyKey)`; stores status (`in_progress`/`completed`), 60s lease, payload hash, cached result. | Server-only (Admin SDK); expected default-deny for clients. | 60s lease on `in_progress` (released on error); `IDEMPOTENCY_TTL_SECONDS` (default `3600s`) on `completed`; purged every 5 min. |
| `mcp_oauth_*` (6 collections) | `FirestoreOAuthStore` | `clients`, `pending_logins`, `auth_codes`, `account_links`, `access_tokens`, `refresh_tokens` (SHA-256 hashed tokens/codes/nonces + RFC 8707 `resource`). | Server-only (Admin SDK); expected default-deny for clients. | Configured TTLs (`AUTH_CODE_TTL_SECONDS`, `ACCESS_TOKEN_TTL_SECONDS`, `REFRESH_TOKEN_TTL_SECONDS`); purged every 5 min. |

---

## 4. Resolved Product & Security Decisions

| Decision | Implemented Resolution |
|---|---|
| Cancellation vs Deletion | Removed unsupported `cancelled` status from `update_activity`. Valid statuses match `firestore.rules`: `planned`, `in_progress`, `completed`, `skipped`. |
| Explicit Deletion | Dedicated `delete_activity` tool (`HIGH_IMPACT`, `destructiveHint: true`, always requires single-use Google-verified confirmation). |
| Email Source | Verified Firebase/Google OAuth identity only (`ctx.auth.email` / `firebase.auth.getUser(uid).email`). Caller-supplied `email` / `userId` / `uid` fields are rejected. |
| Timezone Policy | Never inferred from `settings/main.locationName`. Stored in isolated `mcp_user_preferences` collection via `FirestoreUserTimezoneStore` (default `Asia/Tehran`). |
| Named Database Enforcement | `src/firebase/admin.ts` requires explicit `FIRESTORE_DATABASE_ID` in production, rejects `(default)` or mismatched IDs/project IDs, and validates `db.databaseId` and `projectId` immediately after initialization. |
| Schema Gate Consistency | `MYPLAN_SCHEMA_VERIFIED` (`config.schemaVerified`, default `false`) is enforced directly inside `FirestoreMyPlanRepository.requireReady()` as well as `/health` and `/ready`. |
| Unsupported `notes` & `priority` | Android `scheduleBlocks` has no `notes` or `priority` fields. Non-empty `notes` and non-default `priority` (`low` / `high`) are explicitly rejected with validation errors (`VALIDATION_ERROR` / `UNSUPPORTED_SCHEMA_FIELD`) instead of silently discarded; omitted/`null`/`""` `notes` and omitted/`"medium"` `priority` remain accepted for compatibility. |
| Linked `upcomingActivities` Parity | `createActivity` and `createDailyPlan` atomically batch-create linked `upcomingActivities/act-${baseId}` records (`linkedBlockId = firstBlock.id`), and `updateActivity` syncs linked `upcomingActivities` when present. `scheduledActivities` and `goalActivities` are intentionally **not** created by MCP because `scheduledActivities.activityId` requires a canonical `goalActivities/{gactId}` template that MCP does not expose or collect. `deleteActivity` and `createDailyPlan` (`replaceExisting: true`) cascade deletes cleanly across existing linked `upcomingActivities` and `scheduledActivities` while preserving `goalActivities`. |
| Confirmation Identifier Contract | `GET /confirmations/pending` returns SHA-256 `tokenHash` (with backward-compatible alias `confirmationId`); raw `cfm_...` execution tokens are never persisted or listed. Store `approve()`/`reject()` accept raw `cfm_...` tokens only, while `approveByHash()`/`rejectByHash()` accept 64-char lowercase hex SHA-256 hashes only. Bearer `POST /confirmations/{approve,reject}` accept `{ tokenHash }` (explicit hash only) or `{ confirmationId }` (raw `cfm_...` token or `tokenHash` from `/pending`). |

*(Do **not** commit service account keys, `.env`, or keystores.)*
