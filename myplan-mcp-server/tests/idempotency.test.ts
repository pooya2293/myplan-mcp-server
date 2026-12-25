import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type {
  OAuthCollectionLike,
  OAuthDocRefLike,
  OAuthDocSnapshotLike,
  OAuthFirestoreLike,
  OAuthQueryLike,
  OAuthTransactionLike,
} from '../src/auth/firestoreTokenStore.js';
import { ConfirmationStore } from '../src/permissions/confirmationStore.js';
import {
  FirestoreUserTimezoneStore,
  USER_PREFERENCES_COLLECTION,
} from '../src/preferences/firestoreTimezoneStore.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { runCreateActivity } from '../src/tools/writeTools.js';
import {
  FirestoreIdempotencyStore,
  IDEMPOTENCY_COLLECTION,
} from '../src/validation/firestoreIdempotencyStore.js';
import {
  IdempotencyConflictError,
  IdempotencyInProgressError,
  IdempotencyStore,
} from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

class SerializedFakeFirestore implements OAuthFirestoreLike {
  public readonly docs = new Map<string, Record<string, unknown>>();
  public readonly collectionsAccessed = new Set<string>();
  private txChain: Promise<unknown> = Promise.resolve();

  private snapshot(path: string, id: string): OAuthDocSnapshotLike {
    const data = this.docs.get(path);
    return {
      id,
      exists: data !== undefined,
      data: () => (data ? structuredClone(data) : undefined),
    };
  }

  private docRef(colName: string, id: string): OAuthDocRefLike {
    const path = `${colName}/${id}`;
    return {
      id,
      get: async () => this.snapshot(path, id),
      set: async (data: Record<string, unknown>) => {
        this.docs.set(path, structuredClone(data));
      },
      update: async (data: Record<string, unknown>) => {
        const current = this.docs.get(path);
        if (!current) throw new Error(`Missing document at ${path}`);
        this.docs.set(path, { ...current, ...structuredClone(data) });
      },
      delete: async () => {
        this.docs.delete(path);
      },
    };
  }

  private buildQuery(
    colName: string,
    filters: Array<{ field: string; op: '==' | '<='; value: unknown }>,
  ): OAuthQueryLike {
    return {
      where: (field, op, value) => this.buildQuery(colName, [...filters, { field, op, value }]),
      get: async () => {
        const prefix = `${colName}/`;
        const matched: OAuthDocSnapshotLike[] = [];
        for (const [path, data] of this.docs.entries()) {
          if (!path.startsWith(prefix)) continue;
          const id = path.slice(prefix.length);
          const ok = filters.every((f) => {
            const actual = data[f.field];
            if (f.op === '==') return actual === f.value;
            if (f.op === '<=')
              return typeof actual === 'number' && typeof f.value === 'number' && actual <= f.value;
            return false;
          });
          if (ok) matched.push({ id, exists: true, data: () => structuredClone(data) });
        }
        return { docs: matched };
      },
    };
  }

  collection(name: string): OAuthCollectionLike {
    this.collectionsAccessed.add(name);
    const query = this.buildQuery(name, []);
    return {
      doc: (id: string) => this.docRef(name, id),
      where: (field, op, value) => query.where(field, op, value),
      get: () => query.get(),
    };
  }

  async runTransaction<T>(fn: (tx: OAuthTransactionLike) => Promise<T>): Promise<T> {
    const prev = this.txChain;
    let release!: () => void;
    this.txChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      const ops: Array<() => Promise<unknown>> = [];
      const tx: OAuthTransactionLike = {
        get: (ref) => ref.get(),
        set: (ref, data) => {
          ops.push(() => ref.set(data));
        },
        update: (ref, data) => {
          ops.push(() => ref.update(data));
        },
        delete: (ref) => {
          ops.push(() => ref.delete());
        },
      };
      const result = await fn(tx);
      for (const op of ops) await op();
      return result;
    } finally {
      release();
    }
  }
}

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
        linkId: 'lnk-1',
      },
      deps: {
        repository: repo,
        confirmations: new ConfirmationStore(300),
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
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

  it('persists idempotency in Firestore across restarts, isolates users, and blocks concurrent duplicates', async () => {
    const db = new SerializedFakeFirestore();
    const storeInstance1 = new FirestoreIdempotencyStore(db, 300);
    let runs = 0;

    let releaseWork!: () => void;
    const workGate = new Promise<void>((resolve) => {
      releaseWork = resolve;
    });

    const slowFirst = storeInstance1.executeOnce({
      firebaseUid: 'uid-alice',
      toolName: 'create_activity',
      idempotencyKey: 'shared-key-001',
      payload: { title: 'Deep Work' },
      run: async () => {
        runs += 1;
        await workGate;
        return { id: 'act-101' };
      },
    });

    // Wait one microtask tick so the first call acquires its Firestore lease.
    await new Promise((r) => setTimeout(r, 15));

    // Concurrent duplicate request on a second instance must fail fast with IdempotencyInProgressError
    const storeInstance2 = new FirestoreIdempotencyStore(db, 300);
    await assert.rejects(
      () =>
        storeInstance2.executeOnce({
          firebaseUid: 'uid-alice',
          toolName: 'create_activity',
          idempotencyKey: 'shared-key-001',
          payload: { title: 'Deep Work' },
          run: async () => {
            runs += 1;
            return { id: 'act-dup' };
          },
        }),
      (err: unknown) => err instanceof IdempotencyInProgressError,
    );

    releaseWork();
    const firstResult = await slowFirst;
    assert.equal(firstResult.deduplicated, false);
    assert.deepEqual(firstResult.result, { id: 'act-101' });
    assert.equal(runs, 1);

    // After simulated restart (brand new store instance), identical replay returns cached result
    const storeInstance3 = new FirestoreIdempotencyStore(db, 300);
    const replayed = await storeInstance3.executeOnce({
      firebaseUid: 'uid-alice',
      toolName: 'create_activity',
      idempotencyKey: 'shared-key-001',
      payload: { title: 'Deep Work' },
      run: async () => {
        runs += 1;
        return { id: 'act-should-not-run' };
      },
    });
    assert.equal(replayed.deduplicated, true);
    assert.deepEqual(replayed.result, { id: 'act-101' });
    assert.equal(runs, 1);

    // Different payload for same user + key -> IdempotencyConflictError
    await assert.rejects(
      () =>
        storeInstance3.executeOnce({
          firebaseUid: 'uid-alice',
          toolName: 'create_activity',
          idempotencyKey: 'shared-key-001',
          payload: { title: 'Tampered Title' },
          run: async () => ({ id: 'nope' }),
        }),
      (err: unknown) => err instanceof IdempotencyConflictError,
    );

    // Different user reusing the exact same idempotencyKey is isolated and succeeds
    const bobResult = await storeInstance3.executeOnce({
      firebaseUid: 'uid-bob',
      toolName: 'create_activity',
      idempotencyKey: 'shared-key-001',
      payload: { title: 'Deep Work' },
      run: async () => {
        runs += 1;
        return { id: 'act-bob-1' };
      },
    });
    assert.equal(bobResult.deduplicated, false);
    assert.deepEqual(bobResult.result, { id: 'act-bob-1' });
    assert.equal(runs, 2);

    // Failed run releases lease cleanly so retry can succeed
    await assert.rejects(
      () =>
        storeInstance3.executeOnce({
          firebaseUid: 'uid-alice',
          toolName: 'create_activity',
          idempotencyKey: 'flaky-key-001',
          payload: { title: 'Retryable' },
          run: async () => {
            throw new Error('transient failure');
          },
        }),
      /transient failure/,
    );
    const retryOk = await storeInstance3.executeOnce({
      firebaseUid: 'uid-alice',
      toolName: 'create_activity',
      idempotencyKey: 'flaky-key-001',
      payload: { title: 'Retryable' },
      run: async () => ({ id: 'act-recovered' }),
    });
    assert.equal(retryOk.deduplicated, false);
    assert.deepEqual(retryOk.result, { id: 'act-recovered' });

    // Expiration cleanup removes old records and uses only isolated collection
    await storeInstance3.purgeExpired(Date.now() + 600_000);
    assert.equal(db.docs.size, 0);
    assert.deepEqual([...db.collectionsAccessed], [IDEMPOTENCY_COLLECTION]);
  });
});

describe('Persistent User Timezone Preferences (FirestoreUserTimezoneStore)', () => {
  it('defaults to Asia/Tehran, persists per user across restarts, and isolates users', async () => {
    const db = new SerializedFakeFirestore();
    const store1 = new FirestoreUserTimezoneStore(db);

    assert.equal(await store1.get('uid-alice'), 'Asia/Tehran');
    assert.equal(await store1.hasExplicit('uid-alice'), false);

    assert.equal(await store1.set('uid-alice', 'Europe/Berlin'), 'Europe/Berlin');
    assert.equal(await store1.hasExplicit('uid-alice'), true);

    // Simulate server restart with fresh store instance
    const store2 = new FirestoreUserTimezoneStore(db);
    assert.equal(await store2.get('uid-alice'), 'Europe/Berlin');
    assert.equal(await store2.get('uid-bob'), 'Asia/Tehran');

    await assert.rejects(() => store2.set('uid-alice', 'Invalid/Zone_Name'));
    await assert.rejects(() => store2.set('../evil', 'UTC'));

    assert.deepEqual([...db.collectionsAccessed], [USER_PREFERENCES_COLLECTION]);
  });
});
