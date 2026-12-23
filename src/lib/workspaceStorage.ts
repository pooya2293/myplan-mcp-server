import type {
  AndroidSchemaAuditReport,
  AuditLogEntry,
  AuditRunPhase,
  ImportedAndroidFile,
} from './androidSchemaAudit';

export interface StoredZipMeta {
  name: string;
  sizeBytes: number;
  mimeType: string;
  uploadedAt: string;
}

export interface PersistedWorkspaceSnapshot {
  version: 1;
  savedAt: string;
  zipMeta: StoredZipMeta | null;
  zipSummary: string | null;
  files: ImportedAndroidFile[];
  skippedSensitiveFiles: string[];
  report: AndroidSchemaAuditReport | null;
  extractedMarkdown: string | null;
  draftJson: string | null;
  auditPhase: AuditRunPhase;
  auditLogs: AuditLogEntry[];
}

export interface SaveWorkspaceResult {
  saved: boolean;
  zipStored: boolean;
  savedAt: string;
  warning?: string;
}

export interface LoadedWorkspaceResult {
  snapshot: PersistedWorkspaceSnapshot;
  hasZipBlob: boolean;
  zipMeta: StoredZipMeta | null;
}

const DB_NAME = 'myplan-mcp-console-workspace';
const DB_VERSION = 1;
const STORE_SNAPSHOTS = 'snapshots';
const STORE_ARCHIVES = 'archives';
const KEY_LATEST_SNAPSHOT = 'latest';
const KEY_LATEST_ZIP = 'latest_zip';
const MAX_STORED_ZIP_BYTES = 50 * 1024 * 1024; // 50 MB

interface StoredArchiveRecord extends StoredZipMeta {
  blob: Blob;
}

function openWorkspaceDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB is not available in this browser environment.'));
      return;
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_SNAPSHOTS)) {
        db.createObjectStore(STORE_SNAPSHOTS);
      }
      if (!db.objectStoreNames.contains(STORE_ARCHIVES)) {
        db.createObjectStore(STORE_ARCHIVES);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () =>
      reject(request.error ?? new Error('Failed to open IndexedDB workspace store.'));
  });
}

function requestToPromise<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB operation failed.'));
  });
}

export async function saveWorkspaceSnapshot(
  snapshot: Omit<PersistedWorkspaceSnapshot, 'version' | 'savedAt'>,
  zipFile?: File | null,
): Promise<SaveWorkspaceResult> {
  const savedAt = new Date().toISOString();
  const payload: PersistedWorkspaceSnapshot = {
    version: 1,
    savedAt,
    ...snapshot,
  };

  const db = await openWorkspaceDb();
  try {
    // 1. Always persist extracted files, reports, logs, and status first.
    const tx = db.transaction(STORE_SNAPSHOTS, 'readwrite');
    await requestToPromise(tx.objectStore(STORE_SNAPSHOTS).put(payload, KEY_LATEST_SNAPSHOT));

    // 2. Persist the raw ZIP archive if provided and within safe size bounds.
    let zipStored = false;
    let warning: string | undefined;

    if (zipFile) {
      if (zipFile.size > MAX_STORED_ZIP_BYTES) {
        warning = `Extracted files and audit were saved, but the raw ZIP (${(
          zipFile.size /
          (1024 * 1024)
        ).toFixed(1)} MB) exceeded the 50 MB local archive storage limit.`;
      } else {
        try {
          const archiveRecord: StoredArchiveRecord = {
            name: zipFile.name,
            sizeBytes: zipFile.size,
            mimeType: zipFile.type || 'application/zip',
            uploadedAt: savedAt,
            blob: zipFile,
          };
          const zipTx = db.transaction(STORE_ARCHIVES, 'readwrite');
          await requestToPromise(zipTx.objectStore(STORE_ARCHIVES).put(archiveRecord, KEY_LATEST_ZIP));
          zipStored = true;
        } catch {
          warning =
            'Extracted files and audit were saved, but browser storage quota prevented storing the raw ZIP archive.';
        }
      }
    }

    return { saved: true, zipStored, savedAt, ...(warning ? { warning } : {}) };
  } finally {
    db.close();
  }
}

export async function loadWorkspaceSnapshot(): Promise<LoadedWorkspaceResult | null> {
  const db = await openWorkspaceDb();
  try {
    const snapTx = db.transaction(STORE_SNAPSHOTS, 'readonly');
    const snapshot = (await requestToPromise(
      snapTx.objectStore(STORE_SNAPSHOTS).get(KEY_LATEST_SNAPSHOT),
    )) as PersistedWorkspaceSnapshot | undefined;

    if (!snapshot) return null;

    const zipTx = db.transaction(STORE_ARCHIVES, 'readonly');
    const archive = (await requestToPromise(
      zipTx.objectStore(STORE_ARCHIVES).get(KEY_LATEST_ZIP),
    )) as StoredArchiveRecord | undefined;

    const zipMeta: StoredZipMeta | null = archive
      ? {
          name: archive.name,
          sizeBytes: archive.sizeBytes,
          mimeType: archive.mimeType,
          uploadedAt: archive.uploadedAt,
        }
      : snapshot.zipMeta;

    return {
      snapshot,
      hasZipBlob: Boolean(archive?.blob),
      zipMeta,
    };
  } finally {
    db.close();
  }
}

export async function loadStoredZipFile(): Promise<File | null> {
  const db = await openWorkspaceDb();
  try {
    const tx = db.transaction(STORE_ARCHIVES, 'readonly');
    const archive = (await requestToPromise(
      tx.objectStore(STORE_ARCHIVES).get(KEY_LATEST_ZIP),
    )) as StoredArchiveRecord | undefined;

    if (!archive?.blob) return null;
    return new File([archive.blob], archive.name, {
      type: archive.mimeType || 'application/zip',
    });
  } finally {
    db.close();
  }
}

export async function clearWorkspaceStorage(): Promise<void> {
  const db = await openWorkspaceDb();
  try {
    const tx = db.transaction([STORE_SNAPSHOTS, STORE_ARCHIVES], 'readwrite');
    await Promise.all([
      requestToPromise(tx.objectStore(STORE_SNAPSHOTS).clear()),
      requestToPromise(tx.objectStore(STORE_ARCHIVES).clear()),
    ]);
  } finally {
    db.close();
  }
}
