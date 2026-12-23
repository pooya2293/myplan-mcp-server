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

/**
 * Per-user explicit IANA timezone preference store managed server-side by the MCP server.
 *
 * Rationale:
 *   - Neither `users/{uid}` nor `settings/main` in the existing Android Firestore schema
 *     stores an IANA timezone field (and we do NOT modify production Firestore rules or schema).
 *   - We never guess timezone from `settings/main.locationName`.
 *   - Initial default is `Asia/Tehran`; users can explicitly update it to any valid IANA zone
 *     via `set_user_timezone`.
 */
export class UserTimezoneStore {
  private readonly zonesByUid = new Map<string, string>();

  constructor(private readonly defaultTimezone: string = DEFAULT_USER_TIMEZONE) {
    if (!isValidIanaTimezone(defaultTimezone)) {
      throw new Error(`Invalid default IANA timezone: "${defaultTimezone}"`);
    }
  }

  get(uid: string): string {
    if (!uid || uid.trim().length === 0) {
      return this.defaultTimezone;
    }
    return this.zonesByUid.get(uid) ?? this.defaultTimezone;
  }

  set(uid: string, timeZone: string): string {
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

  hasExplicit(uid: string): boolean {
    return this.zonesByUid.has(uid);
  }
}
