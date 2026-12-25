export const DEFAULT_USER_TIMEZONE = 'Asia/Tehran';

export function isValidIanaTimezone(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 64) {
    return false;
  }
  try {
    Intl.DateTimeFormat(undefined, { timeZone: trimmed });
    return true;
  } catch {
    return false;
  }
}

export interface TimezoneStoreLike {
  get(uid: string): Promise<string>;
  set(uid: string, timeZone: string): Promise<string>;
  hasExplicit(uid: string): Promise<boolean>;
}

/**
 * Per-user explicit IANA timezone preference store managed server-side by the MCP server.
 *
 * Rationale:
 *   - Neither `users/{uid}` nor `settings/main` in the existing Android Firestore schema
 *     stores an IANA timezone field (and we do NOT modify production Firestore rules or schema).
 *   - We never guess timezone from `settings/main.locationName`.
 *   - Initial default is `Asia/Tehran`; users can explicitly update it to any valid IANA zone
 *     via `set_user_timezone`.
 *
 * In-memory implementation is used for local dev (when FIREBASE_PROJECT_ID is unset) and tests.
 * Production uses `FirestoreUserTimezoneStore`.
 */
export class UserTimezoneStore implements TimezoneStoreLike {
  private readonly zonesByUid = new Map<string, string>();

  constructor(private readonly defaultTimezone: string = DEFAULT_USER_TIMEZONE) {
    if (!isValidIanaTimezone(defaultTimezone)) {
      throw new Error(`Invalid default IANA timezone: "${defaultTimezone}"`);
    }
  }

  async get(uid: string): Promise<string> {
    if (!uid || uid.trim().length === 0) {
      return this.defaultTimezone;
    }
    return this.zonesByUid.get(uid) ?? this.defaultTimezone;
  }

  async set(uid: string, timeZone: string): Promise<string> {
    if (!uid || uid.trim().length === 0) {
      throw new Error('Authenticated Firebase UID is required to set user timezone.');
    }
    const trimmed = timeZone.trim();
    if (!isValidIanaTimezone(trimmed)) {
      throw new Error(`Invalid IANA timezone "${timeZone}". Expected a zone such as "Asia/Tehran" or "UTC".`);
    }
    this.zonesByUid.set(uid, trimmed);
    return trimmed;
  }

  async hasExplicit(uid: string): Promise<boolean> {
    return this.zonesByUid.has(uid);
  }
}
