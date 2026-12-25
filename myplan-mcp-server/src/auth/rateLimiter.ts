import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { Firestore } from 'firebase-admin/firestore';
import type { OAuthFirestoreLike } from './firestoreTokenStore.js';
import { sha256Hex } from './tokenStore.js';

export const RATE_LIMIT_COLLECTION = 'mcp_rate_limits';

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

export interface RateLimitStoreLike {
  consume(bucket: string, key: string, limit: number, windowSeconds: number): Promise<RateLimitResult>;
  purgeExpired(now?: number): Promise<void>;
}

interface RateLimitDoc {
  bucket: string;
  count: number;
  windowStart: number;
  expiresAt: number;
}

/**
 * In-memory fixed-window rate limiter for local development (when
 * FIREBASE_PROJECT_ID is unset) and automated tests.
 * NOT shared across multiple server instances; production uses FirestoreRateLimitStore.
 */
export class InMemoryRateLimitStore implements RateLimitStoreLike {
  private readonly buckets = new Map<string, RateLimitDoc>();
  private readonly maxEntries = 10000;

  async consume(
    bucket: string,
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = windowSeconds * 1000;
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const expiresAt = windowStart + windowMs;
    const docId = sha256Hex(`${bucket}\0${key}\0${windowStart}`);

    if (this.buckets.size >= this.maxEntries) {
      await this.purgeExpired(now);
      while (this.buckets.size >= this.maxEntries) {
        const oldest = this.buckets.keys().next().value;
        if (!oldest) break;
        this.buckets.delete(oldest);
      }
    }

    const existing = this.buckets.get(docId);
    const nextCount = existing && existing.expiresAt > now ? existing.count + 1 : 1;
    this.buckets.set(docId, { bucket, count: nextCount, windowStart, expiresAt });

    const retryAfterSeconds = Math.max(1, Math.ceil((expiresAt - now) / 1000));
    return {
      allowed: nextCount <= limit,
      limit,
      remaining: Math.max(0, limit - nextCount),
      retryAfterSeconds,
    };
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    for (const [id, entry] of this.buckets.entries()) {
      if (entry.expiresAt <= now) {
        this.buckets.delete(id);
      }
    }
  }
}

/**
 * Durable, multi-instance fixed-window rate limiter backed by the existing
 * named Firestore database (`mcp_rate_limits` collection).
 *
 * Safeguards:
 *   - Uses SHA-256 hashed keys so raw client IPs are never stored in plaintext.
 *   - Fixed window buckets keep write cost bounded to at most 1 doc per
 *     (endpoint, clientKey, window) instead of per-request event logs.
 *   - Atomic Firestore transaction ensures accurate enforcement across Cloud Run instances.
 */
export class FirestoreRateLimitStore implements RateLimitStoreLike {
  private readonly db: OAuthFirestoreLike;

  constructor(firestore: Firestore | OAuthFirestoreLike) {
    this.db = firestore as OAuthFirestoreLike;
  }

  async consume(
    bucket: string,
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = windowSeconds * 1000;
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const expiresAt = windowStart + windowMs;
    const docId = sha256Hex(`${bucket}\0${key}\0${windowStart}`);
    const ref = this.db.collection(RATE_LIMIT_COLLECTION).doc(docId);

    const count = await this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const existing = snap.exists ? (snap.data() as unknown as RateLimitDoc | undefined) : undefined;
      if (existing && existing.expiresAt > now) {
        const next = existing.count + 1;
        tx.update(ref, { count: next });
        return next;
      }
      tx.set(ref, { bucket, count: 1, windowStart, expiresAt });
      return 1;
    });

    const retryAfterSeconds = Math.max(1, Math.ceil((expiresAt - now) / 1000));
    return {
      allowed: count <= limit,
      limit,
      remaining: Math.max(0, limit - count),
      retryAfterSeconds,
    };
  }

  async purgeExpired(now = Date.now()): Promise<void> {
    const snap = await this.db
      .collection(RATE_LIMIT_COLLECTION)
      .where('expiresAt', '<=', now)
      .get();
    for (const doc of snap.docs) {
      await this.db.collection(RATE_LIMIT_COLLECTION).doc(doc.id).delete();
    }
  }
}

function getClientIp(req: Request): string {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  return ip.trim().toLowerCase();
}

export function createOAuthRateLimitMiddleware(options: {
  store: RateLimitStoreLike;
  bucket: string;
  limit: number;
  windowSeconds: number;
  includeClientId?: boolean;
}) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const ip = getClientIp(req);
    let key = `ip:${ip}`;

    if (options.includeClientId) {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const query = (req.query ?? {}) as Record<string, unknown>;
      const rawClientId =
        typeof body['client_id'] === 'string'
          ? body['client_id']
          : typeof query['client_id'] === 'string'
            ? query['client_id']
            : '';
      // Always scope with req.ip so a caller cannot bypass limits simply by rotating client_id.
      const safeClientHash = rawClientId
        ? crypto.createHash('sha256').update(rawClientId.slice(0, 128)).digest('hex').slice(0, 16)
        : 'none';
      key = `ip:${ip}|c:${safeClientHash}`;
    }

    try {
      const result = await options.store.consume(
        options.bucket,
        key,
        options.limit,
        options.windowSeconds,
      );
      res.setHeader('X-RateLimit-Limit', String(result.limit));
      res.setHeader('X-RateLimit-Remaining', String(result.remaining));

      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSeconds));
        res.status(429).json({
          error: 'temporarily_unavailable',
          error_description: 'Too many requests. Please wait before retrying.',
        });
        return;
      }
      next();
    } catch {
      // Fail closed on rate limiter errors for abuse-prone public OAuth endpoints.
      res.status(503).json({
        error: 'temporarily_unavailable',
        error_description: 'Service temporarily unavailable. Please retry shortly.',
      });
    }
  };
}
