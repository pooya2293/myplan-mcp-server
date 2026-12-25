import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ZodError } from 'zod';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { ConfirmationRequiredError, PermissionDeniedError } from '../src/permissions/policy.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { runGetUserProfile } from '../src/tools/readTools.js';
import {
  runCreateActivity,
  runCreateDailyPlan,
  runDeleteActivity,
  runSetUserTimezone,
  runUpdateActivity,
} from '../src/tools/writeTools.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

function createFixture() {
  const repo = new FakeMyPlanRepository();
  repo.seedUser(
    {
      uid: 'uid-alice',
      displayName: 'Alice',
      email: 'spoofed-firestore@example.com',
      timezone: 'Europe/London',
      dayStartMinutes: 480,
      dayEndMinutes: 1320,
      updatedAt: '2026-12-23T00:00:00Z',
    },
    [],
    [
      {
        id: 'act-1',
        uid: 'uid-alice',
        goalId: null,
        title: 'Existing Task',
        notes: null,
        date: '2026-12-23',
        startMinutes: 540,
        durationMinutes: 60,
        status: 'planned',
        priority: 'medium',
        category: null,
        createdAt: '2026-12-23T00:00:00Z',
        updatedAt: '2026-12-23T00:00:00Z',
        syncVersion: 1,
      },
    ],
  );
  const confirmations = new ConfirmationStore(300);
  const idempotency = new IdempotencyStore(300);
  const timezones = new UserTimezoneStore();
  const aliceWriteCtx = {
    auth: {
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
      scopes: ['myplan:read' as const, 'myplan:write' as const],
      clientId: 'client-1',
      tokenId: 'tok-1',
      familyId: 'fam-1',
      linkId: 'lnk-1',
    },
    deps: { repository: repo, confirmations, idempotency, timezones },
  };
  const readOnlyCtx = {
    ...aliceWriteCtx,
    auth: { ...aliceWriteCtx.auth, scopes: ['myplan:read' as const] },
  };
  return { repo, confirmations, idempotency, timezones, aliceWriteCtx, readOnlyCtx };
}

describe('Server-Enforced 3-Tier Permissions & Confirmations', () => {
  it('blocks write tools when token only grants myplan:read', async () => {
    const { readOnlyCtx } = createFixture();
    await assert.rejects(
      () =>
        runCreateActivity(
          {
            title: 'Should fail',
            date: '2026-12-23',
            startMinutes: 600,
            durationMinutes: 30,
            idempotencyKey: 'readonly-attempt-1',
          },
          readOnlyCtx,
        ),
      (err: unknown) => err instanceof PermissionDeniedError,
    );
    await assert.rejects(
      () =>
        runDeleteActivity(
          {
            activityId: 'act-1',
            idempotencyKey: 'readonly-delete-1',
          },
          readOnlyCtx,
        ),
      (err: unknown) => err instanceof PermissionDeniedError,
    );
  });

  it('requires user-approved confirmation before replaceExisting=true daily plan overwrite', async () => {
    const { confirmations, aliceWriteCtx } = createFixture();
    const baseInput = {
      date: '2026-12-23',
      summary: 'New plan',
      replaceExisting: true,
      idempotencyKey: 'replace-plan-001',
      activities: [
        {
          title: 'Deep work block',
          date: '2026-12-23',
          startMinutes: 600,
          durationMinutes: 90,
        },
      ],
    };

    let challengeId = '';
    await assert.rejects(
      () => runCreateDailyPlan(baseInput, aliceWriteCtx),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          challengeId = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    assert.ok(challengeId.startsWith('cfm_'));

    // Unapproved confirmation ID must still be blocked
    await assert.rejects(
      () => runCreateDailyPlan({ ...baseInput, confirmationId: challengeId }, aliceWriteCtx),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );

    // Approve as different user must fail
    await assert.rejects(() => confirmations.approve(challengeId, 'uid-bob'));

    // Re-issue challenge cleanly after rejected attempt and approve as owning user
    let secondChallengeId = '';
    await assert.rejects(
      () => runCreateDailyPlan(baseInput, aliceWriteCtx),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          secondChallengeId = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    await confirmations.approve(secondChallengeId, 'uid-alice');

    // Payload tampering with an approved confirmation ID must fail
    await assert.rejects(
      () =>
        runCreateDailyPlan(
          {
            ...baseInput,
            summary: 'Tampered summary',
            confirmationId: secondChallengeId,
          },
          aliceWriteCtx,
        ),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );

    // Issue fresh challenge, approve as Alice, execute successfully once
    let approvedId = '';
    await assert.rejects(
      () => runCreateDailyPlan(baseInput, aliceWriteCtx),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          approvedId = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    await confirmations.approve(approvedId, 'uid-alice');

    const executed = await runCreateDailyPlan(
      { ...baseInput, confirmationId: approvedId },
      aliceWriteCtx,
    );
    assert.equal(executed.permissionCategory, 'HIGH_IMPACT');
    assert.equal(executed.replacedCount, 1);
    assert.equal(executed.activities.length, 1);
  });

  it('rejects unsupported cancelled status in update_activity', async () => {
    const { aliceWriteCtx } = createFixture();
    await assert.rejects(
      () =>
        runUpdateActivity(
          {
            activityId: 'act-1',
            status: 'cancelled',
            idempotencyKey: 'cancel-act-001',
          },
          aliceWriteCtx,
        ),
      (err: unknown) => err instanceof ZodError,
    );

    // confirmationId was removed from update_activity and must be rejected by strict schema
    await assert.rejects(
      () =>
        runUpdateActivity(
          {
            activityId: 'act-1',
            title: 'Updated title',
            confirmationId: 'cfm_unused_token_value_123456789012345678901234',
            idempotencyKey: 'update-unused-confirm-1',
          },
          aliceWriteCtx,
        ),
      (err: unknown) => err instanceof ZodError,
    );
  });

  it('enforces explicit HIGH_IMPACT confirmation for delete_activity', async () => {
    const { confirmations, repo, aliceWriteCtx } = createFixture();
    const input = {
      activityId: 'act-1',
      date: '2026-12-23',
      idempotencyKey: 'delete-act-001',
    };

    let confirmationId = '';
    await assert.rejects(
      () => runDeleteActivity(input, aliceWriteCtx),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          confirmationId = err.confirmationId;
          return true;
        }
        return false;
      },
    );

    // Cross-user approval must fail
    await assert.rejects(() => confirmations.approve(confirmationId, 'uid-bob'));

    await confirmations.approve(confirmationId, 'uid-alice');
    const result = await runDeleteActivity({ ...input, confirmationId }, aliceWriteCtx);
    assert.equal(result.permissionCategory, 'HIGH_IMPACT');
    assert.equal(result.deletedActivityId, 'act-1');
    assert.equal((await repo.getActivities('uid-alice')).length, 0);
  });

  it('returns OAuth-verified email and explicit IANA timezone (default Asia/Tehran, updatable per user)', async () => {
    const { aliceWriteCtx } = createFixture();

    // Caller attempting to pass email or userId to get_user_profile is rejected
    await assert.rejects(
      () => runGetUserProfile({ email: 'attacker@evil.test' }, aliceWriteCtx),
      (err: unknown) => err instanceof ZodError,
    );

    const initial = await runGetUserProfile({}, aliceWriteCtx);
    assert.equal(initial.profile?.email, 'alice@example.com');
    assert.equal(initial.profile?.timezone, 'Asia/Tehran');

    // Invalid timezone rejected
    await assert.rejects(
      () =>
        runSetUserTimezone(
          { timezone: 'Mars/Olympus_Mons', idempotencyKey: 'tz-invalid-001' },
          aliceWriteCtx,
        ),
      (err: unknown) => err instanceof ZodError,
    );

    const updatedTz = await runSetUserTimezone(
      { timezone: 'Europe/Berlin', idempotencyKey: 'tz-update-001' },
      aliceWriteCtx,
    );
    assert.equal(updatedTz.timezone, 'Europe/Berlin');

    const after = await runGetUserProfile({}, aliceWriteCtx);
    assert.equal(after.profile?.timezone, 'Europe/Berlin');
    assert.equal(after.profile?.email, 'alice@example.com');
  });
});
