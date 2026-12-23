import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import { runCreateActivity } from '../src/tools/writeTools.js';
import { IdempotencyConflictError, IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

describe('Duplicate Request Protection (Idempotency)', () => {
  it('returns cached response on identical retry without duplicating database writes', async () => {
    const repo = new FakeMyPlanRepository();
    repo.seedUser({
      uid: 'uid-alice',
      displayName: 'Alice',
      email: 'alice@example.com',
      timezone: 'UTC',
      dayStartMinutes: 480,
      dayEndMinutes: 1320,
      updatedAt: '2026-12-23T00:00:00Z',
    });

    const ctx = {
      auth: {
        firebaseUid: 'uid-alice',
        email: 'alice@example.com',
        displayName: 'Alice',
        scopes: ['myplan:read' as const, 'myplan:write' as const],
        clientId: 'client-1',
        tokenId: 'tok-1',
        familyId: 'fam-1',
      },
      deps: {
        repository: repo,
        confirmations: new ConfirmationStore(300),
        idempotency: new IdempotencyStore(300),
      },
    };

    const payload = {
      title: 'Study Kotlin Coroutines',
      date: '2026-12-24',
      startMinutes: 600,
      durationMinutes: 60,
      idempotencyKey: 'create-kotlin-001',
    };

    const first = await runCreateActivity(payload, ctx);
    const second = await runCreateActivity(payload, ctx);

    assert.equal(first.deduplicated, false);
    assert.equal(second.deduplicated, true);
    assert.equal(first.activity.id, second.activity.id);
    assert.equal(repo.createActivityCalls, 1);

    // Reusing same key with modified payload must throw IdempotencyConflictError
    await assert.rejects(
      () =>
        runCreateActivity(
          {
            ...payload,
            title: 'Different activity title',
          },
          ctx,
        ),
      (err: unknown) => err instanceof IdempotencyConflictError,
    );
  });
});
