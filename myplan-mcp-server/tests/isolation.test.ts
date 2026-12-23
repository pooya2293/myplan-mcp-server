import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ZodError } from 'zod';
import { FirestoreMyPlanRepository } from '../src/firebase/firestoreRepository.js';
import { EntityNotFoundError } from '../src/firebase/repository.js';
import { MYPLAN_SCHEMA_MAPPING, SchemaNotConfiguredError } from '../src/firebase/schema.mapping.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { runGetActivities, runGetGoals, runGetUserProfile } from '../src/tools/readTools.js';
import { runUpdateActivity } from '../src/tools/writeTools.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

function makeContext(uid: string, repository: FakeMyPlanRepository, timezones = new UserTimezoneStore()) {
  return {
    auth: {
      firebaseUid: uid,
      email: `${uid}@example.com`,
      displayName: uid,
      scopes: ['myplan:read', 'myplan:write'] as const satisfies readonly ('myplan:read' | 'myplan:write')[],
      clientId: 'client-test',
      tokenId: `tok-${uid}`,
      familyId: `fam-${uid}`,
      linkId: `lnk-${uid}`,
    },
    deps: {
      repository,
      confirmations: new ConfirmationStore(300),
      idempotency: new IdempotencyStore(300),
      timezones,
    },
  };
}

describe('Firebase UID Isolation & Fail-Closed Schema Guard', () => {
  it('isolates profiles, goals, and activities strictly by authenticated Firebase UID', async () => {
    const repo = new FakeMyPlanRepository();
    repo.seedUser(
      {
        uid: 'uid-alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        timezone: 'UTC',
        dayStartMinutes: 480,
        dayEndMinutes: 1320,
        updatedAt: '2026-12-23T00:00:00Z',
      },
      [
        {
          id: 'g-alice',
          uid: 'uid-alice',
          title: 'Run 10K',
          description: null,
          category: 'Fitness',
          status: 'active',
          targetDate: '2027-01-31',
          progressPercent: 40,
          updatedAt: '2026-12-23T00:00:00Z',
        },
      ],
      [
        {
          id: 'a-alice',
          uid: 'uid-alice',
          goalId: 'g-alice',
          title: 'Morning jog',
          notes: null,
          date: '2026-12-23',
          startMinutes: 480,
          durationMinutes: 45,
          status: 'planned',
          priority: 'high',
          category: 'Fitness',
          createdAt: '2026-12-23T00:00:00Z',
          updatedAt: '2026-12-23T00:00:00Z',
          syncVersion: 1,
        },
      ],
    );
    repo.seedUser(
      {
        uid: 'uid-bob',
        displayName: 'Bob',
        email: 'bob@example.com',
        timezone: 'UTC',
        dayStartMinutes: 540,
        dayEndMinutes: 1260,
        updatedAt: '2026-12-23T00:00:00Z',
      },
      [],
      [],
    );

    const aliceCtx = makeContext('uid-alice', repo);
    const bobCtx = makeContext('uid-bob', repo);

    const bobProfile = await runGetUserProfile({}, { ...bobCtx, auth: { ...bobCtx.auth, scopes: [...bobCtx.auth.scopes] } });
    assert.equal(bobProfile.profile?.uid, 'uid-bob');

    const bobGoals = await runGetGoals({}, { ...bobCtx, auth: { ...bobCtx.auth, scopes: [...bobCtx.auth.scopes] } });
    assert.equal(bobGoals.count, 0);

    const bobActivities = await runGetActivities({}, { ...bobCtx, auth: { ...bobCtx.auth, scopes: [...bobCtx.auth.scopes] } });
    assert.equal(bobActivities.count, 0);

    // Bob attempting to modify Alice's activity ID must fail with EntityNotFoundError
    await assert.rejects(
      () =>
        runUpdateActivity(
          {
            activityId: 'a-alice',
            title: 'Tampered',
            idempotencyKey: 'bob-tamper-001',
          },
          { ...bobCtx, auth: { ...bobCtx.auth, scopes: [...bobCtx.auth.scopes] } },
        ),
      (err: unknown) => err instanceof EntityNotFoundError,
    );

    // Caller trying to sneak userId into strict tool input must be rejected by Zod
    await assert.rejects(
      () =>
        runGetActivities(
          { userId: 'uid-alice' },
          { ...bobCtx, auth: { ...bobCtx.auth, scopes: [...bobCtx.auth.scopes] } },
        ),
      (err: unknown) => err instanceof ZodError,
    );

    const aliceActivities = await runGetActivities({}, { ...aliceCtx, auth: { ...aliceCtx.auth, scopes: [...aliceCtx.auth.scopes] } });
    assert.equal(aliceActivities.activities[0]?.title, 'Morning jog');
  });

  it('keeps verified schema target locked and fails closed if configured is disabled', async () => {
    assert.equal(MYPLAN_SCHEMA_MAPPING.configured, true);
    assert.equal(MYPLAN_SCHEMA_MAPPING.firebaseProjectId, 'gen-lang-client-0244131360');
    assert.equal(
      MYPLAN_SCHEMA_MAPPING.firestoreDatabaseId,
      'ai-studio-android-9401f600-176b-4735-b10e-9a3a58dd2307',
    );
    const firestoreRepo = new FirestoreMyPlanRepository(null, {
      ...MYPLAN_SCHEMA_MAPPING,
      configured: false,
    });
    await assert.rejects(
      () => firestoreRepo.getUserProfile('uid-alice'),
      (err: unknown) => err instanceof SchemaNotConfiguredError && err.code === 'SCHEMA_NOT_CONFIGURED',
    );
  });
});
