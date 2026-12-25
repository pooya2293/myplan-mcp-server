import type { Firestore } from 'firebase-admin/firestore';
import type { OAuthFirestoreLike } from '../auth/firestoreTokenStore.js';
import {
  DEFAULT_USER_TIMEZONE,
  isValidIanaTimezone,
  type TimezoneStoreLike,
} from './timezoneStore.js';

export const USER_PREFERENCES_COLLECTION = 'mcp_user_preferences';
const VALID_UID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

interface UserPreferenceDoc {
  firebaseUid: string;
  timezone: string;
  updatedAt: string;
}

/**
 * Durable per-user IANA timezone preference store backed by an isolated,
 * server-only top-level collection (`mcp_user_preferences`) inside the
 * existing named MyPlan Firestore database.
 *
 * Security & schema guarantees:
 *   - Never reads or writes Android `users/{uid}` or `settings/main` documents.
 *   - Default-deny `firestore.rules` blocks all client access to `mcp_user_preferences`.
 *   - Strictly validates Firebase UID format and IANA timezone names.
 *   - Initial default remains `Asia/Tehran` when no preference has been explicitly saved.
 */
export class FirestoreUserTimezoneStore implements TimezoneStoreLike {
  private readonly db: OAuthFirestoreLike;

  constructor(
    firestore: Firestore | OAuthFirestoreLike,
    private readonly defaultTimezone: string = DEFAULT_USER_TIMEZONE,
  ) {
    if (!isValidIanaTimezone(defaultTimezone)) {
      throw new Error(`Invalid default IANA timezone: "${defaultTimezone}"`);
    }
    this.db = firestore as OAuthFirestoreLike;
  }

  private assertValidUid(uid: string): string {
    if (!uid || !VALID_UID_REGEX.test(uid)) {
      throw new Error('Authenticated Firebase UID is invalid or missing.');
    }
    return uid;
  }

  async get(uid: string): Promise<string> {
    if (!uid || !VALID_UID_REGEX.test(uid)) {
      return this.defaultTimezone;
    }
    const snap = await this.db.collection(USER_PREFERENCES_COLLECTION).doc(uid).get();
    if (!snap.exists) {
      return this.defaultTimezone;
    }
    const data = snap.data() as unknown as UserPreferenceDoc | undefined;
    if (
      !data ||
      data.firebaseUid !== uid ||
      typeof data.timezone !== 'string' ||
      !isValidIanaTimezone(data.timezone)
    ) {
      return this.defaultTimezone;
    }
    return data.timezone;
  }

  async set(uid: string, timeZone: string): Promise<string> {
    const safeUid = this.assertValidUid(uid);
    const trimmed = timeZone.trim();
    if (!isValidIanaTimezone(trimmed)) {
      throw new Error(
        `Invalid IANA timezone "${timeZone}". Expected a zone such as "Asia/Tehran" or "UTC".`,
      );
    }
    const record: UserPreferenceDoc = {
      firebaseUid: safeUid,
      timezone: trimmed,
      updatedAt: new Date().toISOString(),
    };
    await this.db
      .collection(USER_PREFERENCES_COLLECTION)
      .doc(safeUid)
      .set({ ...record });
    return trimmed;
  }

  async hasExplicit(uid: string): Promise<boolean> {
    if (!uid || !VALID_UID_REGEX.test(uid)) {
      return false;
    }
    const snap = await this.db.collection(USER_PREFERENCES_COLLECTION).doc(uid).get();
    if (!snap.exists) return false;
    const data = snap.data() as unknown as UserPreferenceDoc | undefined;
    return Boolean(
      data &&
        data.firebaseUid === uid &&
        typeof data.timezone === 'string' &&
        isValidIanaTimezone(data.timezone),
    );
  }
}
