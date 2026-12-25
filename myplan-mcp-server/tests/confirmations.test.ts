import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Server } from 'node:http';
import { after, describe, it } from 'node:test';
import {
  FirestoreOAuthStore,
  type OAuthCollectionLike,
  type OAuthDocRefLike,
  type OAuthDocSnapshotLike,
  type OAuthFirestoreLike,
  type OAuthQueryLike,
  type OAuthTransactionLike,
} from '../src/auth/firestoreTokenStore.js';
import type { IdentityVerifier, VerifiedIdentity } from '../src/auth/googleVerifier.js';
import { OAuthService } from '../src/auth/oauthService.js';
import { computePkceS256Challenge, sha256Hex } from '../src/auth/tokenStore.js';
import { loadConfig } from '../src/config/env.js';
import {
  ConfirmationOwnershipError,
  ConfirmationStateError,
  ConfirmationStore,
} from '../src/permissions/confirmationStore.js';
import {
  CONFIRMATION_COLLECTIONS,
  FirestoreConfirmationStore,
} from '../src/permissions/firestoreConfirmationStore.js';
import { ConfirmationRequiredError } from '../src/permissions/policy.js';
import { UserTimezoneStore } from '../src/preferences/timezoneStore.js';
import { createApp } from '../src/server/createApp.js';
import { runCreateDailyPlan, runDeleteActivity } from '../src/tools/writeTools.js';
import { IdempotencyStore } from '../src/validation/idempotency.js';
import { FakeMyPlanRepository } from './helpers/fakeRepository.js';

/**
 * Transactional in-memory Firestore implementing exact isolation & commit
 * semantics across recreated stores and multiple simulated server instances.
 */
class SharedTransactionalFirestore implements OAuthFirestoreLike {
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
            if (f.op === '<=') {
              return typeof actual === 'number' && typeof f.value === 'number' && actual <= f.value;
            }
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

  // Serialize transactions to accurately simulate optimistic/atomic Firestore commits.
  async runTransaction<T>(fn: (tx: OAuthTransactionLike) => Promise<T>): Promise<T> {
    const run = this.txChain.then(async () => {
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
      for (const op of ops) {
        await op();
      }
      return result;
    });
    this.txChain = run.catch(() => undefined);
    return run;
  }
}

class StubGoogleVerifier implements IdentityVerifier {
  private readonly codeToIdentity = new Map<string, VerifiedIdentity>();
  registerCode(code: string, identity: VerifiedIdentity) {
    this.codeToIdentity.set(code, identity);
  }
  async exchangeGoogleCodeAndResolveFirebaseUid(code: string): Promise<VerifiedIdentity> {
    const hit = this.codeToIdentity.get(code);
    if (!hit) throw new Error('Invalid test Google code');
    return hit;
  }
  async assertFirebaseUserActive(firebaseUid: string): Promise<VerifiedIdentity> {
    return { firebaseUid, email: `${firebaseUid}@example.test`, displayName: firebaseUid };
  }
}

function makeConfig(ttlSeconds = 300) {
  return loadConfig({
    NODE_ENV: 'test',
    PORT: '8080',
    PUBLIC_BASE_URL: 'https://mcp.example.test',
    GOOGLE_OAUTH_CLIENT_ID: 'google-client-id.apps.googleusercontent.com',
    GOOGLE_OAUTH_CLIENT_SECRET: 'test-only-placeholder-value',
    OAUTH_ENABLE_DCR: 'true',
    OAUTH_ALLOWED_REDIRECT_PREFIXES: 'https://chatgpt.com/connector_platform_oauth_redirect',
    CONFIRMATION_TOKEN_TTL_SECONDS: String(ttlSeconds),
  });
}

function extractCookie(setCookieHeaders: string[], name: string): string | undefined {
  for (const raw of setCookieHeaders) {
    if (raw.startsWith(`${name}=`)) {
      return raw.split(';')[0];
    }
  }
  return undefined;
}

describe('Persistent Firestore Confirmation Store & Google-Verified Approval Flow', () => {
  const serversToClose: Server[] = [];

  after(async () => {
    for (const s of serversToClose) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it('stores only SHA-256 token hashes in isolated collections and survives store recreation & multiple instances', async () => {
    const db = new SharedTransactionalFirestore();
    const instanceA = new FirestoreConfirmationStore(db, 300, 'https://mcp.example.test');
    const instanceB = new FirestoreConfirmationStore(db, 300, 'https://mcp.example.test');

    let rawToken = '';
    let confirmationUrl = '';
    await assert.rejects(
      () =>
        instanceA.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-1' },
          summary: 'Delete Morning Run',
        }),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          rawToken = err.confirmationId;
          confirmationUrl = err.confirmationUrl ?? '';
          return true;
        }
        return false;
      },
    );

    assert.match(rawToken, /^cfm_[A-Za-z0-9_-]{32,}$/);
    assert.ok(confirmationUrl.startsWith('https://mcp.example.test/confirmations/review?token='));

    // Raw token MUST NEVER exist anywhere in stored Firestore documents or keys.
    const serializedDb = JSON.stringify(Array.from(db.docs.entries()));
    assert.equal(serializedDb.includes(rawToken), false);
    assert.ok(db.docs.has(`${CONFIRMATION_COLLECTIONS.confirmations}/${sha256Hex(rawToken)}`));
    assert.deepEqual([...db.collectionsAccessed], [CONFIRMATION_COLLECTIONS.confirmations]);

    // Instance B (simulating a second Cloud Run container or post-restart instance) sees and approves it.
    await assert.rejects(
      () => instanceB.approve(rawToken, 'uid-bob'),
      (err: unknown) => err instanceof ConfirmationOwnershipError,
    );
    const approved = await instanceB.approve(rawToken, 'uid-alice');
    assert.equal(approved.status, 'approved');

    // Duplicate concurrent approvals cannot both succeed.
    await assert.rejects(
      () => instanceA.approve(rawToken, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'approved',
    );

    // Concurrent consume: exactly one succeeds, the second replay fails.
    const results = await Promise.allSettled([
      instanceA.requireOrConsume({
        firebaseUid: 'uid-alice',
        toolName: 'delete_activity',
        canonicalPayload: { activityId: 'act-1' },
        confirmationId: rawToken,
        summary: 'Delete Morning Run',
      }),
      instanceB.requireOrConsume({
        firebaseUid: 'uid-alice',
        toolName: 'delete_activity',
        canonicalPayload: { activityId: 'act-1' },
        confirmationId: rawToken,
        summary: 'Delete Morning Run',
      }),
    ]);
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
    assert.equal(results.filter((r) => r.status === 'rejected').length, 1);

    // Subsequent replay with the consumed token is rejected.
    await assert.rejects(
      () =>
        instanceA.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-1' },
          confirmationId: rawToken,
          summary: 'Delete Morning Run',
        }),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
  });

  it('enforces expiration, rejection, and exact operation/target binding', async () => {
    const db = new SharedTransactionalFirestore();
    const store = new FirestoreConfirmationStore(db, 1, 'https://mcp.example.test');

    // Rejected token cannot execute or be approved afterward
    let rejectedToken = '';
    await assert.rejects(
      () =>
        store.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-reject' },
          summary: 'Delete rejected task',
        }),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          rejectedToken = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    const rej = await store.reject(rejectedToken, 'uid-alice');
    assert.equal(rej.status, 'rejected');
    await assert.rejects(
      () => store.approve(rejectedToken, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'rejected',
    );
    await assert.rejects(
      () =>
        store.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-reject' },
          confirmationId: rejectedToken,
          summary: 'Delete rejected task',
        }),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );

    // Expired confirmation cannot be approved or executed
    let expiredToken = '';
    await assert.rejects(
      () =>
        store.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'create_daily_plan',
          canonicalPayload: { date: '2026-12-23', replaceExisting: true },
          summary: 'Replace 2026-12-23',
        }),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          expiredToken = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    const expiredPath = `${CONFIRMATION_COLLECTIONS.confirmations}/${sha256Hex(expiredToken)}`;
    const stored = db.docs.get(expiredPath)!;
    db.docs.set(expiredPath, { ...stored, expiresAt: Date.now() - 1000 });

    await assert.rejects(
      () => store.approve(expiredToken, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'expired',
    );

    // Target/tool tampering fails even for an approved confirmation
    const longStore = new FirestoreConfirmationStore(db, 300, 'https://mcp.example.test');
    let boundToken = '';
    await assert.rejects(
      () =>
        longStore.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-target-A' },
          summary: 'Delete A',
        }),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          boundToken = err.confirmationId;
          return true;
        }
        return false;
      },
    );
    await longStore.approve(boundToken, 'uid-alice');

    // Wrong tool name
    await assert.rejects(
      () =>
        longStore.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'create_daily_plan',
          canonicalPayload: { activityId: 'act-target-A' },
          confirmationId: boundToken,
          summary: 'Tampered tool',
        }),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
    // Wrong activityId
    await assert.rejects(
      () =>
        longStore.requireOrConsume({
          firebaseUid: 'uid-alice',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-target-B' },
          confirmationId: boundToken,
          summary: 'Tampered target',
        }),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
    // Wrong UID
    await assert.rejects(
      () =>
        longStore.requireOrConsume({
          firebaseUid: 'uid-bob',
          toolName: 'delete_activity',
          canonicalPayload: { activityId: 'act-target-A' },
          confirmationId: boundToken,
          summary: 'Tampered user',
        }),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
  });

  it('completes end-to-end Google-verified browser approval across simulated server restart and blocks GET auto-approval, wrong account, and replay', async () => {
    const db = new SharedTransactionalFirestore();
    const config = makeConfig(300);
    const repo = new FakeMyPlanRepository();
    repo.seedUser(
      {
        uid: 'uid-alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        timezone: 'Asia/Tehran',
        dayStartMinutes: 480,
        dayEndMinutes: 1320,
        updatedAt: '2026-12-23T00:00:00Z',
      },
      [],
      [
        {
          id: 'act-secret',
          uid: 'uid-alice',
          goalId: null,
          title: 'Private Therapy Session',
          notes: null,
          date: '2026-12-23',
          startMinutes: 600,
          durationMinutes: 60,
          status: 'planned',
          priority: 'high',
          category: null,
          createdAt: '2026-12-23T00:00:00Z',
          updatedAt: '2026-12-23T00:00:00Z',
          syncVersion: 1,
        },
      ],
    );

    const verifier = new StubGoogleVerifier();
    verifier.registerCode('google-code-alice', {
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });
    verifier.registerCode('google-code-bob', {
      firebaseUid: 'uid-bob',
      email: 'bob@example.com',
      displayName: 'Bob',
    });

    const startInstance = async () => {
      const oauth = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
      const confirmations = new FirestoreConfirmationStore(db, 300, config.publicBaseUrl);
      const app = createApp({
        config,
        oauth,
        tools: {
          repository: repo,
          confirmations,
          idempotency: new IdempotencyStore(300),
          timezones: new UserTimezoneStore(),
        },
      });
      let srv!: Server;
      const url = await new Promise<string>((resolve) => {
        srv = app.listen(0, '127.0.0.1', () => {
          const addr = srv.address();
          resolve(addr && typeof addr !== 'string' ? `http://127.0.0.1:${addr.port}` : '');
        });
      });
      serversToClose.push(srv);
      return { srv, url, confirmations };
    };

    // Instance 1 creates the confirmation challenge for delete_activity
    const inst1 = await startInstance();
    const aliceCtx = {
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
        confirmations: inst1.confirmations,
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    };

    let rawToken = '';
    await assert.rejects(
      () =>
        runDeleteActivity(
          { activityId: 'act-secret', date: '2026-12-23', idempotencyKey: 'browser-del-1' },
          aliceCtx,
        ),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          rawToken = err.confirmationId;
          return true;
        }
        return false;
      },
    );

    // Simulate server restart: close Instance 1 and boot Instance 2 against same Firestore
    await new Promise<void>((resolve) => inst1.srv.close(() => resolve()));
    const inst2 = await startInstance();

    // 1. Opening GET /confirmations/review?token=... MUST NOT leak private activity title or approve it
    const landing = await fetch(
      `${inst2.url}/confirmations/review?token=${encodeURIComponent(rawToken)}`,
    );
    assert.equal(landing.status, 200);
    assert.equal(landing.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(landing.headers.get('cache-control'), 'no-store');
    const landingHtml = await landing.text();
    assert.ok(landingHtml.includes('Continue with Google'));
    assert.equal(landingHtml.includes('Private Therapy Session'), false);
    assert.equal((await repo.getActivities('uid-alice')).length, 1);

    // 2. Wrong Google account (Bob) is rejected with 403 and sees NO private activity details
    const bobStart = await fetch(`${inst2.url}/confirmations/auth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: rawToken }),
      redirect: 'manual',
    });
    assert.equal(bobStart.status, 302);
    const bobState = new URL(bobStart.headers.get('location')!).searchParams.get('state')!;
    const bobNonceCookie = extractCookie(bobStart.headers.getSetCookie(), 'myplan_oauth_state_nonce')!;
    const bobCallback = await fetch(
      `${inst2.url}/oauth/google/callback?code=google-code-bob&state=${encodeURIComponent(bobState)}`,
      { headers: { Cookie: bobNonceCookie }, redirect: 'manual' },
    );
    assert.equal(bobCallback.status, 403);
    const bobHtml = await bobCallback.text();
    assert.ok(bobHtml.includes('Wrong MyPlan account'));
    assert.equal(bobHtml.includes('Private Therapy Session'), false);

    // 3. Owning Google account (Alice) completes verification -> redirected to clean review URL
    const aliceStart = await fetch(`${inst2.url}/confirmations/auth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: rawToken }),
      redirect: 'manual',
    });
    assert.equal(aliceStart.status, 302);
    const aliceState = new URL(aliceStart.headers.get('location')!).searchParams.get('state')!;
    const aliceNonceCookie = extractCookie(
      aliceStart.headers.getSetCookie(),
      'myplan_oauth_state_nonce',
    )!;
    const aliceCallback = await fetch(
      `${inst2.url}/oauth/google/callback?code=google-code-alice&state=${encodeURIComponent(aliceState)}`,
      { headers: { Cookie: aliceNonceCookie }, redirect: 'manual' },
    );
    assert.equal(aliceCallback.status, 302);
    assert.equal(aliceCallback.headers.get('location'), '/confirmations/review');
    const confirmSessionCookie = extractCookie(
      aliceCallback.headers.getSetCookie(),
      'myplan_confirm_session',
    )!;
    assert.ok(confirmSessionCookie);

    // 4. GET review page shows exact activity title, date, consequences, and CSRF token — still NOT approved!
    const reviewResp = await fetch(`${inst2.url}/confirmations/review`, {
      headers: { Cookie: confirmSessionCookie },
    });
    assert.equal(reviewResp.status, 200);
    const reviewHtml = await reviewResp.text();
    assert.ok(reviewHtml.includes('Private Therapy Session'));
    assert.ok(reviewHtml.includes('2026-12-23'));
    assert.ok(reviewHtml.includes('Approve and allow once'));
    assert.ok(reviewHtml.includes('Reject and cancel'));
    const csrfMatch = /name="csrf" value="([^"]+)"/.exec(reviewHtml);
    assert.ok(csrfMatch?.[1]);

    // Still unapproved before clicking Approve
    const statusBefore = await inst2.confirmations.getStatusByToken(rawToken);
    assert.equal(statusBefore.status, 'pending');

    // 5. Explicit POST /confirmations/decision with wrong Origin is rejected
    const badOrigin = await fetch(`${inst2.url}/confirmations/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: confirmSessionCookie,
        Origin: 'https://evil.example.test',
      },
      body: new URLSearchParams({ csrf: csrfMatch[1], decision: 'approve' }),
    });
    assert.equal(badOrigin.status, 403);

    // 6. Explicit POST /confirmations/decision with valid CSRF + cookie approves atomically
    const approveResp = await fetch(`${inst2.url}/confirmations/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: confirmSessionCookie,
        Origin: 'https://mcp.example.test',
      },
      body: new URLSearchParams({ csrf: csrfMatch[1], decision: 'approve' }),
    });
    assert.equal(approveResp.status, 200);
    const approveHtml = await approveResp.text();
    assert.ok(approveHtml.includes('Action approved'));

    // Replaying the decision POST is rejected (single-use review session)
    const replayDecision = await fetch(`${inst2.url}/confirmations/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: confirmSessionCookie,
      },
      body: new URLSearchParams({ csrf: csrfMatch[1], decision: 'approve' }),
    });
    assert.equal(replayDecision.status, 403);

    // 7. Retrying delete_activity on Instance 2 succeeds ONCE and deletes the exact activity
    const aliceCtx2 = {
      ...aliceCtx,
      deps: { ...aliceCtx.deps, confirmations: inst2.confirmations },
    };
    const deleted = await runDeleteActivity(
      {
        activityId: 'act-secret',
        date: '2026-12-23',
        idempotencyKey: 'browser-del-1',
        confirmationId: rawToken,
      },
      aliceCtx2,
    );
    assert.equal(deleted.deletedActivityId, 'act-secret');
    assert.equal((await repo.getActivities('uid-alice')).length, 0);

    // 8. Replaying the token after execution fails
    await assert.rejects(
      () =>
        runDeleteActivity(
          {
            activityId: 'act-secret',
            date: '2026-12-23',
            idempotencyKey: 'browser-del-replay',
            confirmationId: rawToken,
          },
          aliceCtx2,
        ),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
  });

  it('rejects create_daily_plan replacement when user clicks Reject on the review page and shows exact count', async () => {
    const db = new SharedTransactionalFirestore();
    const config = makeConfig(300);
    const repo = new FakeMyPlanRepository();
    repo.seedUser(
      {
        uid: 'uid-alice',
        displayName: 'Alice',
        email: 'alice@example.com',
        timezone: 'Asia/Tehran',
        dayStartMinutes: 480,
        dayEndMinutes: 1320,
        updatedAt: '2026-12-23T00:00:00Z',
      },
      [],
      [
        {
          id: 'act-keep-1',
          uid: 'uid-alice',
          goalId: null,
          title: 'Keep me',
          notes: null,
          date: '2026-12-24',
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

    const verifier = new StubGoogleVerifier();
    verifier.registerCode('code-alice-rej', {
      firebaseUid: 'uid-alice',
      email: 'alice@example.com',
      displayName: 'Alice',
    });

    const confirmations = new FirestoreConfirmationStore(db, 300, config.publicBaseUrl);
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), verifier);
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: repo,
        confirmations,
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });
    let srv!: Server;
    const url = await new Promise<string>((resolve) => {
      srv = app.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        resolve(addr && typeof addr !== 'string' ? `http://127.0.0.1:${addr.port}` : '');
      });
    });
    serversToClose.push(srv);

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
        confirmations,
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    };

    const planInput = {
      date: '2026-12-24',
      summary: 'Overwrite day',
      replaceExisting: true,
      activities: [
        { title: 'New item', date: '2026-12-24', startMinutes: 600, durationMinutes: 30 },
      ],
      idempotencyKey: 'plan-rej-1',
    };

    let rawToken = '';
    await assert.rejects(
      () => runCreateDailyPlan(planInput, ctx),
      (err: unknown) => {
        if (err instanceof ConfirmationRequiredError) {
          rawToken = err.confirmationId;
          return true;
        }
        return false;
      },
    );

    const start = await fetch(`${url}/confirmations/auth/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: rawToken }),
      redirect: 'manual',
    });
    const state = new URL(start.headers.get('location')!).searchParams.get('state')!;
    const nonceCookie = extractCookie(start.headers.getSetCookie(), 'myplan_oauth_state_nonce')!;
    const cb = await fetch(
      `${url}/oauth/google/callback?code=code-alice-rej&state=${encodeURIComponent(state)}`,
      { headers: { Cookie: nonceCookie }, redirect: 'manual' },
    );
    const sessionCookie = extractCookie(cb.headers.getSetCookie(), 'myplan_confirm_session')!;

    const review = await fetch(`${url}/confirmations/review`, {
      headers: { Cookie: sessionCookie },
    });
    const reviewHtml = await review.text();
    assert.ok(reviewHtml.includes('Replace Daily Plan'));
    assert.ok(reviewHtml.includes('2026-12-24'));
    assert.ok(reviewHtml.includes('All 1 existing schedule blocks on 2026-12-24'));
    const csrf = /name="csrf" value="([^"]+)"/.exec(reviewHtml)![1]!;

    const rejectResp = await fetch(`${url}/confirmations/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: sessionCookie,
      },
      body: new URLSearchParams({ csrf, decision: 'reject' }),
    });
    assert.equal(rejectResp.status, 200);
    assert.ok((await rejectResp.text()).includes('Action rejected'));

    // Rejected plan must NOT execute and existing activity must remain intact.
    await assert.rejects(
      () => runCreateDailyPlan({ ...planInput, confirmationId: rawToken }, ctx),
      (err: unknown) => err instanceof ConfirmationRequiredError,
    );
    const remaining = await repo.getActivities('uid-alice');
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0]?.id, 'act-keep-1');
  });

  it('keeps raw-token and SHA-256 tokenHash contracts consistent across getPendingForUser, store methods, and Bearer HTTP endpoints', async () => {
    const db = new SharedTransactionalFirestore();
    const config = makeConfig(300);
    const confirmations = new FirestoreConfirmationStore(db, 300, config.publicBaseUrl);
    const oauth = new OAuthService(config, new FirestoreOAuthStore(db), new StubGoogleVerifier());
    const app = createApp({
      config,
      oauth,
      tools: {
        repository: new FakeMyPlanRepository(),
        confirmations,
        idempotency: new IdempotencyStore(300),
        timezones: new UserTimezoneStore(),
      },
    });
    let srv!: Server;
    const url = await new Promise<string>((resolve) => {
      srv = app.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        resolve(addr && typeof addr !== 'string' ? `http://127.0.0.1:${addr.port}` : '');
      });
    });
    serversToClose.push(srv);

    const client = await oauth.registerDynamicClient({
      client_name: 'Confirm API Test',
      redirect_uris: ['https://chatgpt.com/connector_platform_oauth_redirect/confirm'],
    });
    const mintBearer = async (firebaseUid: string, email: string) => {
      const verifier = crypto.randomBytes(32).toString('base64url');
      const code = await oauth.issueAuthorizationCode({
        clientId: client.client_id,
        redirectUri: client.redirect_uris[0]!,
        codeChallenge: computePkceS256Challenge(verifier),
        scopes: ['myplan:read', 'myplan:write'],
        firebaseUid,
        email,
        displayName: firebaseUid,
      });
      const pair = await oauth.exchangeAuthorizationCode({
        code,
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0]!,
        code_verifier: verifier,
      });
      return pair.access_token;
    };

    const aliceToken = await mintBearer('uid-alice', 'alice@example.com');
    const bobToken = await mintBearer('uid-bob', 'bob@example.com');

    const issueChallenge = async (store: FirestoreConfirmationStore | ConfirmationStore, label: string) => {
      let raw = '';
      await assert.rejects(
        () =>
          store.requireOrConsume({
            firebaseUid: 'uid-alice',
            toolName: 'delete_activity',
            canonicalPayload: { activityId: label },
            summary: `Delete ${label}`,
          }),
        (err: unknown) => {
          if (err instanceof ConfirmationRequiredError) {
            raw = err.confirmationId;
            return true;
          }
          return false;
        },
      );
      return raw;
    };

    // 1. Create two pending confirmations for Alice
    const rawApprove = await issueChallenge(confirmations, 'act-approve');
    const rawReject = await issueChallenge(confirmations, 'act-reject');

    // GET /confirmations/pending returns tokenHash + legacy confirmationId alias (never raw cfm_ token)
    const pendingResp = await fetch(`${url}/confirmations/pending`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(pendingResp.status, 200);
    const pendingBody = (await pendingResp.json()) as {
      confirmations: Array<{ confirmationId: string; tokenHash: string; summary: string }>;
    };
    assert.equal(pendingBody.confirmations.length, 2);

    const approveItem = pendingBody.confirmations.find((c) => c.summary === 'Delete act-approve')!;
    const rejectItem = pendingBody.confirmations.find((c) => c.summary === 'Delete act-reject')!;
    assert.equal(approveItem.tokenHash, sha256Hex(rawApprove));
    assert.equal(approveItem.confirmationId, approveItem.tokenHash);
    assert.equal(approveItem.tokenHash.includes('cfm_'), false);
    assert.equal(rejectItem.tokenHash, sha256Hex(rawReject));
    assert.equal(rejectItem.confirmationId, rejectItem.tokenHash);

    // Store contract strictly separates raw tokens vs hashes
    await assert.rejects(
      () => confirmations.approve(approveItem.tokenHash, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'not_found',
    );
    await assert.rejects(
      () => confirmations.reject(rejectItem.tokenHash, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'not_found',
    );
    await assert.rejects(
      () => confirmations.approveByHash(rawApprove, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'not_found',
    );

    // Bob cannot see, approve, or reject Alice's pending confirmation
    const bobPendingResp = await fetch(`${url}/confirmations/pending`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(bobPendingResp.status, 200);
    const bobPending = (await bobPendingResp.json()) as { confirmations: unknown[] };
    assert.equal(bobPending.confirmations.length, 0);

    const bobApprove = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokenHash: approveItem.tokenHash }),
    });
    assert.equal(bobApprove.status, 403);

    const bobReject = await fetch(`${url}/confirmations/reject`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${bobToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationId: rejectItem.confirmationId }),
    });
    assert.equal(bobReject.status, 403);

    // Invalid/malformed tokens and ambiguous bodies are rejected
    const rawInHashField = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokenHash: rawApprove }),
    });
    assert.equal(rawInHashField.status, 404);

    const invalidToken = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationId: 'not-a-valid-token' }),
    });
    assert.equal(invalidToken.status, 404);

    const bothFields = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        confirmationId: approveItem.confirmationId,
        tokenHash: approveItem.tokenHash,
      }),
    });
    assert.equal(bothFields.status, 400);

    const neitherField = await fetch(`${url}/confirmations/reject`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(neitherField.status, 400);

    // Alice approves via explicit tokenHash returned by /pending
    const approveOk = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokenHash: approveItem.tokenHash }),
    });
    assert.equal(approveOk.status, 200);
    assert.equal(((await approveOk.json()) as { status: string }).status, 'approved');

    // Replaying approval fails with 409 conflict
    const approveReplay = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationId: approveItem.confirmationId }),
    });
    assert.equal(approveReplay.status, 409);

    // Alice rejects via backward-compatible confirmationId returned by /pending
    const rejectOk = await fetch(`${url}/confirmations/reject`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationId: rejectItem.confirmationId }),
    });
    assert.equal(rejectOk.status, 200);
    assert.equal(((await rejectOk.json()) as { status: string }).status, 'rejected');

    // Replaying rejection or attempting approval after rejection fails with 409
    const rejectReplay = await fetch(`${url}/confirmations/reject`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ tokenHash: rejectItem.tokenHash }),
    });
    assert.equal(rejectReplay.status, 409);

    const approveAfterReject = await fetch(`${url}/confirmations/approve`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ confirmationId: rawReject }),
    });
    assert.equal(approveAfterReject.status, 409);

    // Verify in-memory ConfirmationStore enforces identical tokenHash validation & contract
    const memStore = new ConfirmationStore(300, config.publicBaseUrl);
    const memRaw = await issueChallenge(memStore, 'mem-act');
    const [memItem] = await memStore.getPendingForUser('uid-alice');
    assert.ok(memItem);
    assert.equal(memItem.tokenHash, sha256Hex(memRaw));
    assert.equal(memItem.confirmationId, memItem.tokenHash);
    await assert.rejects(
      () => memStore.approve(memItem.tokenHash, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'not_found',
    );
    await assert.rejects(
      () => memStore.approveByHash('not-a-hash', 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'not_found',
    );
    await assert.rejects(
      () => memStore.approveByHash(memItem.tokenHash, 'uid-bob'),
      (err: unknown) => err instanceof ConfirmationOwnershipError,
    );
    const memApproved = await memStore.approveByHash(memItem.tokenHash, 'uid-alice');
    assert.equal(memApproved.status, 'approved');
    await assert.rejects(
      () => memStore.approveByHash(memItem.tokenHash, 'uid-alice'),
      (err: unknown) => err instanceof ConfirmationStateError && err.status === 'approved',
    );
  });
});
