# MyPlan Schema Audit (Phase 1 — Verified Complete)

**Status:** All Firestore paths, field names, types, sync/outbox rules, date/time formats, AM/PM split rules, cross-collection linkages, project ID, and named Firestore database ID are **fully verified**. `MYPLAN_SCHEMA_MAPPING.configured` is **`true`** and `.env.example` sets `MYPLAN_SCHEMA_VERIFIED=true`.

- **Firebase project ID:** `gen-lang-client-0244131360`
- **Android package:** `com.aistudio.sketchbook.qrxmzk`
- **Firestore database ID:** `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` (from `app/src/main/res/values/firebase_applet_config.xml`, referenced by `FirestoreWellnessDataSource.kt:332` and `UserProfileRepository.kt:90`)
- **Inspected files (7):**
  1. `firestore.rules`
  2. `app/src/main/java/com/example/data/repository/FirestoreWellnessDataSource.kt`
  3. `app/src/main/java/com/example/data/repository/SyncOutboxCoordinator.kt`
  4. `app/src/main/java/com/example/data/repository/WellnessCloudSyncManager.kt`
  5. `app/src/main/res/values/strings.xml`
  6. `app/src/main/java/com/example/data/repository/WellnessRepository.kt`
  7. `app/src/main/res/values/firebase_applet_config.xml`

---

## 1. Newly Verified Details from `WellnessRepository.kt` & `strings.xml`

- **`dateKey` format:** ISO-8601 **`YYYY-MM-DD`** (`LocalDate.now().toString()`), e.g., `"2026-12-23"`.
- **`startTime` / `endTime` format:** 24-hour **`HH:mm`** (`minsToHHMM` / `toMins24`, e.g., `"00:25"`, `"06:45"`, `"12:00"`, `"23:10"`). End-of-day times may reach **`"24:00"`** (`coerceAtMost(1440)` in manual/goal focus sessions). No 12-hour AM/PM string format is used.
- **Noon splitting (`splitBlocksForRange`):**
  - `endM <= 720` → single doc `${baseId}-am` (`periodName: "AM"`)
  - `startM >= 720` → single doc `${baseId}-pm` (`periodName: "PM"`)
  - Crosses `12:00` (`startM < 720 && endM > 720`) → two docs: `${baseId}-am` (`startTime..12:00`) and `${baseId}-pm` (`12:00..endTime`)
- **Cross-collection linkage:**
  - **Standalone custom activity** (`goalId == null`): creates `scheduleBlocks` (`${dateKey}_custom-${nanos}-am/-pm`) and `upcomingActivities` (`act-${uid}`, `linkedBlockId = firstBlock.id`). No `scheduledActivities` doc.
  - **Goal-linked activity** (`goalId != null`): creates canonical `goalActivities` (`gact-${UUID}`), `scheduledActivities` (`sa-${UUID}`, `activityId`, `date = dateKey`, `startTime`, `endTime`, `linkedBlockBaseId = ${dateKey}_goal-sched-${UUID}`), `scheduleBlocks` (`${baseId}-am/-pm` with `activityId`, `goalId`, `scheduledActivityId`), and `upcomingActivities` (`act-${baseId}` with `linkedBlockId`, `activityId`, `goalId`, `scheduledActivityId`).
  - **Manual focus session:** `scheduleBlocks` (`${dateKey}_manual-focus-${nanos}`, `manualFocus: true`), no `upcomingActivity` or `scheduledActivity`.
  - **Deletion cascade (`skipOrDeleteScheduleBlock`):** hard-deletes the block and sibling `-am`/`-pm` segments sharing `baseId` on the same `dateKey`, linked `upcomingActivities`, and linked `scheduledActivities`, while **preserving** the canonical `goalActivities` template.
- **Goal hierarchy limit:** `WellnessRepository.MAX_GOAL_HIERARCHY_LEVEL = 3` (app-level limit; `firestore.rules` permits levels `1..5`).
- **`strings.xml` finding:** Contains UI strings only (`app_name = "Sketchbook"`, notification prompts, sync labels, editor/stats/sleep strings). **Does NOT contain `firestore_database_id`.**

---

## 2. Verified Firestore Schema (All 10 Paths)

Global rules: default-deny; every path requires `request.auth.uid == userId` and `isValidId(id)` (`^[a-zA-Z0-9_\-]+$`, 1–128 chars). Explicit `null` values are forbidden (omit on create, `FieldValue.delete()` on update). `userId` and `createdAt` are immutable on update. Deletes are hard deletes chunked at `350` ops.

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

## 3. Resolved Product & Security Decisions

| Decision | Implemented Resolution |
|---|---|
| Cancellation vs Deletion | Removed unsupported `cancelled` status from `ActivityStatus`, Zod schemas, codec, and `update_activity`. Valid statuses strictly match `firestore.rules`: `planned` (`SCHEDULED`), `in_progress` (`IN_PROGRESS`), `completed` (`COMPLETED`), `skipped` (`MISSED`). |
| Explicit Deletion | Added dedicated `delete_activity` tool (`HIGH_IMPACT`, always requires explicit single-use `confirmationId`). `FirestoreMyPlanRepository.deleteActivity` hard-deletes split `-am`/`-pm` blocks + linked `upcomingActivities` + linked `scheduledActivities` in 350-op chunks while preserving `goalActivities`. |
| Email Source | Email is taken exclusively from verified Firebase/Google OAuth identity (`ctx.auth.email` / `firebase.auth.getUser(uid).email`). Caller-supplied `email` / `userId` / `uid` fields are rejected by `.strict()` Zod schemas. |
| Timezone Policy | Never inferred from `settings/main.locationName`. Managed via server-side per-UID `UserTimezoneStore` with explicit IANA validation (`Intl.DateTimeFormat`). Initial default is `Asia/Tehran`; users can change it via `set_user_timezone`. Production Firestore rules/schema remain untouched. |

---

## 4. Named Database Initialization & Live Credential Note

- `src/firebase/admin.ts` enforces strict matching against project `gen-lang-client-0244131360` and named database `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` via `getFirestore(app, databaseId)`.
- Omitting `FIRESTORE_DATABASE_ID` resolves to `ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307` (never falls back to `(default)`).
- Explicitly setting `(default)`, a different database ID, a different project ID, or a service account from another project throws an error immediately on startup.
- **Deployment requirement:** Local SDK initialization is verified with `db.databaseId === "ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307"` and `db.projectId === "gen-lang-client-0244131360"`. Live network access to production Firestore requires deploying with valid credentials (Application Default Credentials or a secret-injected service account) for project `gen-lang-client-0244131360`.

*(Do **not** commit service account keys, `.env`, or keystores.)*
