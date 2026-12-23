import JSZip from 'jszip';

export type AndroidFileCategory =
  | 'google_services'
  | 'firestore_rules'
  | 'firestore_indexes'
  | 'room_entity'
  | 'room_dao'
  | 'firestore_repo'
  | 'sync_outbox'
  | 'firebase_auth'
  | 'other';

export type FileValidationStatus = 'valid' | 'warning' | 'invalid';

export type AuditRunPhase =
  | 'idle'
  | 'import_started'
  | 'files_received'
  | 'audit_running'
  | 'completed'
  | 'failed';

export type OverallSchemaStatus =
  | 'pending_input'
  | 'partial'
  | 'ready_for_review'
  | 'failed';

export interface ImportedAndroidFile {
  id: string;
  /** Relative path (e.g. app/src/main/java/.../TaskEntity.kt) or uploaded filename. */
  path: string;
  name: string;
  content: string;
  sizeBytes: number;
  source: 'file' | 'zip' | 'paste';
  categories: AndroidFileCategory[];
  validationStatus: FileValidationStatus;
  validationMessage: string;
  importedAt: string;
}

export interface RoomEntityInfo {
  filePath: string;
  className: string;
  tableName: string;
  fields: Array<{ name: string; type: string; columnInfo?: string }>;
  primaryKeys: string[];
  hasForeignKeys: boolean;
}

export interface RoomDaoInfo {
  filePath: string;
  interfaceName: string;
  annotations: string[];
  referencedTables: string[];
}

export interface FirestoreIndexInfo {
  collectionGroup: string;
  queryScope: string;
  fields: Array<{ fieldPath: string; order?: string; arrayConfig?: string }>;
}

export interface FileDependencyLink {
  fromPath: string;
  toPath: string;
  symbol: string;
}

export interface AndroidSchemaAuditReport {
  generatedAt: string;
  overallStatus: OverallSchemaStatus;
  schemaVerified: false; // Always false until human review populates server schema.mapping.ts
  filesAnalyzed: number;
  totalBytes: number;
  skippedSensitiveFiles: string[];
  projectId: string | null;
  storageBucket: string | null;
  androidPackages: string[];
  firestoreCollections: string[];
  collectionGroups: string[];
  firestoreWritePatterns: string[];
  rulePaths: string[];
  ruleUsesAuthUid: boolean;
  indexes: FirestoreIndexInfo[];
  roomEntities: RoomEntityInfo[];
  roomDaos: RoomDaoInfo[];
  syncSignals: string[];
  authSignals: string[];
  dependencies: FileDependencyLink[];
  missingCategories: AndroidFileCategory[];
  warnings: string[];
  errors: string[];
}

export interface AuditLogEntry {
  timestamp: string;
  phase: AuditRunPhase;
  message: string;
  level: 'info' | 'warning' | 'error' | 'success';
}

export interface ZipImportResult {
  files: ImportedAndroidFile[];
  totalEntriesInspected: number;
  ignoredBinaryOrBuildCount: number;
  skippedSensitiveFiles: string[];
  warnings: string[];
}

export const CATEGORY_LABELS: Record<AndroidFileCategory, string> = {
  google_services: 'google-services.json',
  firestore_rules: 'firestore.rules',
  firestore_indexes: 'firestore.indexes.json',
  room_entity: 'Room @Entity',
  room_dao: 'Room @Dao',
  firestore_repo: 'Firestore repository',
  sync_outbox: 'Sync / Outbox',
  firebase_auth: 'Firebase Auth',
  other: 'Other source',
};

export const REQUIRED_SCHEMA_CATEGORIES: AndroidFileCategory[] = [
  'google_services',
  'firestore_rules',
  'room_entity',
  'firestore_repo',
];

const MAX_ZIP_BYTES = 50 * 1024 * 1024; // 50 MB
const MAX_ZIP_ENTRIES = 5000;
const MAX_SINGLE_FILE_BYTES = 1 * 1024 * 1024; // 1 MB
const MAX_TOTAL_TEXT_BYTES = 10 * 1024 * 1024; // 10 MB

const IGNORED_PATH_SEGMENTS = [
  '/build/',
  '/.gradle/',
  '/.git/',
  '/.idea/',
  '/node_modules/',
  '/captures/',
  '/res/',
  '/assets/',
];

const RELEVANT_EXTENSIONS = ['.kt', '.java', '.json', '.rules', '.txt', '.md', '.gradle', '.kts'];

function normalizeZipPath(rawPath: string): string | null {
  const unified = rawPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
  if (!unified || unified.endsWith('/')) return null;
  const segments = unified.split('/');
  if (segments.some((s) => s === '..' || s.length === 0)) return null;
  return segments.join('/');
}

export function isSensitiveFilePath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = lower.split('/').pop() ?? lower;
  if (base === '.env' || (base.startsWith('.env.') && base !== '.env.example')) return true;
  if (base === 'local.properties') return true;
  if (base.includes('service-account') && base.endsWith('.json')) return true;
  if (base.includes('firebase-adminsdk') && base.endsWith('.json')) return true;
  if (
    base.endsWith('.jks') ||
    base.endsWith('.keystore') ||
    base.endsWith('.pem') ||
    base.endsWith('.key') ||
    base.endsWith('.p12')
  ) {
    return true;
  }
  return false;
}

function shouldIgnoreZipEntry(path: string): boolean {
  const wrapped = `/${path.toLowerCase()}`;
  if (IGNORED_PATH_SEGMENTS.some((seg) => wrapped.includes(seg))) return true;
  const lower = path.toLowerCase();
  const isNamedRule = lower.endsWith('firestore.rules') || lower.endsWith('google-services.json') || lower.endsWith('firestore.indexes.json');
  if (isNamedRule) return false;
  return !RELEVANT_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function classifyAndroidFile(path: string, content: string): AndroidFileCategory[] {
  const lower = path.toLowerCase();
  const base = lower.split('/').pop() ?? lower;
  const categories = new Set<AndroidFileCategory>();

  if (base === 'google-services.json') {
    categories.add('google_services');
  }
  if (base === 'firestore.rules' || base.endsWith('.rules')) {
    categories.add('firestore_rules');
  }
  if (base === 'firestore.indexes.json') {
    categories.add('firestore_indexes');
  }

  const isCode = base.endsWith('.kt') || base.endsWith('.java');
  if (isCode) {
    if (/@Entity\b/.test(content)) categories.add('room_entity');
    if (/@Dao\b/.test(content)) categories.add('room_dao');
    if (
      /FirebaseFirestore|Firebase\.firestore|\.collection\s*\(|collectionGroup\s*\(/.test(content)
    ) {
      categories.add('firestore_repo');
    }
    if (
      /CoroutineWorker|WorkManager|:\s*Worker\b|outbox|syncQueue|SyncWorker|pendingSync|isSynced|syncStatus/i.test(
        content,
      )
    ) {
      categories.add('sync_outbox');
    }
    if (
      /FirebaseAuth|Firebase\.auth|GoogleSignIn|GoogleAuthProvider|signInWithCredential/.test(
        content,
      )
    ) {
      categories.add('firebase_auth');
    }
  }

  if (categories.size === 0) categories.add('other');
  return Array.from(categories);
}

export function validateImportedFile(
  path: string,
  content: string,
  categories: AndroidFileCategory[],
): { status: FileValidationStatus; message: string } {
  if (content.trim().length === 0) {
    return { status: 'invalid', message: 'File is empty.' };
  }

  if (categories.includes('google_services')) {
    try {
      const parsed = JSON.parse(content) as {
        project_info?: { project_id?: string };
        client?: Array<{ client_info?: { android_client_info?: { package_name?: string } } }>;
      };
      const projectId = parsed.project_info?.project_id;
      if (!projectId) {
        return {
          status: 'invalid',
          message: 'Valid JSON, but missing project_info.project_id.',
        };
      }
      const pkgCount = parsed.client?.length ?? 0;
      return {
        status: 'valid',
        message: `Verified Firebase project_id "${projectId}" (${pkgCount} client entries). API keys are never displayed or stored.`,
      };
    } catch (err) {
      return {
        status: 'invalid',
        message: `Invalid JSON: ${err instanceof Error ? err.message : 'parse error'}.`,
      };
    }
  }

  if (categories.includes('firestore_indexes')) {
    try {
      const parsed = JSON.parse(content) as { indexes?: unknown[]; fieldOverrides?: unknown[] };
      if (!Array.isArray(parsed.indexes)) {
        return {
          status: 'warning',
          message: 'Valid JSON, but missing top-level "indexes" array.',
        };
      }
      const overrideCount = Array.isArray(parsed.fieldOverrides) ? parsed.fieldOverrides.length : 0;
      return {
        status: 'valid',
        message: `Parsed ${parsed.indexes.length} composite indexes and ${overrideCount} field overrides.`,
      };
    } catch (err) {
      return {
        status: 'invalid',
        message: `Invalid JSON: ${err instanceof Error ? err.message : 'parse error'}.`,
      };
    }
  }

  if (categories.includes('firestore_rules')) {
    if (!/service\s+cloud\.firestore/.test(content)) {
      return {
        status: 'warning',
        message: 'Does not contain "service cloud.firestore" declaration.',
      };
    }
    const matchCount = Array.from(content.matchAll(/match\s+\/[^{\n]+\s*\{/g)).length;
    if (matchCount === 0) {
      return { status: 'warning', message: 'No Firestore match paths detected.' };
    }
    return {
      status: 'valid',
      message: `Parsed ${matchCount} Firestore rule match block${matchCount === 1 ? '' : 's'}.`,
    };
  }

  const label = categories
    .filter((c) => c !== 'other')
    .map((c) => CATEGORY_LABELS[c])
    .join(', ');
  if (label) {
    return { status: 'valid', message: `Detected: ${label}.` };
  }
  return {
    status: 'warning',
    message: 'Imported, but no Room, Firestore, Sync, or Auth signatures were detected.',
  };
}

export function createImportedFileRecord(
  path: string,
  content: string,
  source: ImportedAndroidFile['source'],
): ImportedAndroidFile {
  const normalizedPath = path.replace(/\\/g, '/').replace(/^\.\//, '');
  const name = normalizedPath.split('/').pop() ?? normalizedPath;
  const categories = classifyAndroidFile(normalizedPath, content);
  const validation = validateImportedFile(normalizedPath, content, categories);
  const sizeBytes = new TextEncoder().encode(content).length;
  return {
    id: `${normalizedPath}::${sizeBytes}::${Math.random().toString(36).slice(2, 8)}`,
    path: normalizedPath,
    name,
    content,
    sizeBytes,
    source,
    categories,
    validationStatus: validation.status,
    validationMessage: validation.message,
    importedAt: new Date().toISOString(),
  };
}

export function mergeImportedFiles(
  existing: ImportedAndroidFile[],
  incoming: ImportedAndroidFile[],
): ImportedAndroidFile[] {
  const byPath = new Map<string, ImportedAndroidFile>();
  for (const file of existing) {
    byPath.set(file.path, file);
  }
  for (const file of incoming) {
    byPath.set(file.path, file);
  }
  return Array.from(byPath.values()).sort((a, b) => a.path.localeCompare(b.path));
}

export async function inspectAndroidProjectZip(zipFile: File): Promise<ZipImportResult> {
  if (!zipFile.name.toLowerCase().endsWith('.zip')) {
    throw new Error(`"${zipFile.name}" is not a .zip archive.`);
  }
  if (zipFile.size > MAX_ZIP_BYTES) {
    throw new Error(
      `Archive "${zipFile.name}" exceeds the 50 MB local inspection limit. Remove build/ and .gradle/ folders before zipping.`,
    );
  }

  const buffer = await zipFile.arrayBuffer();
  const zip = await JSZip.loadAsync(buffer);
  const entryNames = Object.keys(zip.files);

  if (entryNames.length > MAX_ZIP_ENTRIES) {
    throw new Error(
      `Archive contains ${entryNames.length} entries (limit is ${MAX_ZIP_ENTRIES}). Exclude build/, .gradle/, and .git/ when creating the ZIP.`,
    );
  }

  const discovered: ImportedAndroidFile[] = [];
  const skippedSensitiveFiles: string[] = [];
  const warnings: string[] = [];
  let ignoredBinaryOrBuildCount = 0;
  let totalTextBytes = 0;

  for (const rawName of entryNames) {
    const entry = zip.files[rawName];
    if (!entry || entry.dir) continue;

    const cleanPath = normalizeZipPath(rawName);
    if (!cleanPath) {
      warnings.push(`Skipped unsafe path entry: ${rawName}`);
      continue;
    }

    if (isSensitiveFilePath(cleanPath)) {
      skippedSensitiveFiles.push(cleanPath);
      continue;
    }

    if (shouldIgnoreZipEntry(cleanPath)) {
      ignoredBinaryOrBuildCount += 1;
      continue;
    }

    const content = await entry.async('string');
    const byteSize = new TextEncoder().encode(content).length;
    if (byteSize > MAX_SINGLE_FILE_BYTES) {
      warnings.push(`Skipped oversized file (>1 MB): ${cleanPath}`);
      continue;
    }
    if (totalTextBytes + byteSize > MAX_TOTAL_TEXT_BYTES) {
      warnings.push('Stopped extracting additional source files after reaching the 10 MB text safety limit.');
      break;
    }

    const categories = classifyAndroidFile(cleanPath, content);
    // Keep only relevant Android schema/sync/auth/config files from ZIP archives
    if (categories.length === 1 && categories[0] === 'other') {
      ignoredBinaryOrBuildCount += 1;
      continue;
    }

    totalTextBytes += byteSize;
    discovered.push(createImportedFileRecord(cleanPath, content, 'zip'));
  }

  return {
    files: discovered,
    totalEntriesInspected: entryNames.length,
    ignoredBinaryOrBuildCount,
    skippedSensitiveFiles,
    warnings,
  };
}

function extractBalancedParenBody(source: string, openIndex: number): string {
  let depth = 0;
  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(openIndex + 1, i);
    }
  }
  return '';
}

export function runAndroidSchemaAudit(
  files: ImportedAndroidFile[],
  skippedSensitiveFiles: string[] = [],
): AndroidSchemaAuditReport {
  const errors: string[] = [];
  const warnings: string[] = [];
  const collections = new Set<string>();
  const collectionGroups = new Set<string>();
  const writePatterns = new Set<string>();
  const rulePaths = new Set<string>();
  const syncSignals = new Set<string>();
  const authSignals = new Set<string>();
  const indexes: FirestoreIndexInfo[] = [];
  const roomEntities: RoomEntityInfo[] = [];
  const roomDaos: RoomDaoInfo[] = [];
  const androidPackages = new Set<string>();
  const presentCategories = new Set<AndroidFileCategory>();

  let projectId: string | null = null;
  let storageBucket: string | null = null;
  let ruleUsesAuthUid = false;
  let totalBytes = 0;

  for (const file of files) {
    totalBytes += file.sizeBytes;
    for (const cat of file.categories) {
      if (cat !== 'other') presentCategories.add(cat);
    }

    if (file.validationStatus === 'invalid') {
      errors.push(`${file.path}: ${file.validationMessage}`);
    } else if (file.validationStatus === 'warning') {
      warnings.push(`${file.path}: ${file.validationMessage}`);
    }

    if (file.categories.includes('google_services')) {
      try {
        const parsed = JSON.parse(file.content) as {
          project_info?: { project_id?: string; storage_bucket?: string };
          client?: Array<{ client_info?: { android_client_info?: { package_name?: string } } }>;
        };
        if (parsed.project_info?.project_id) {
          projectId = parsed.project_info.project_id;
        }
        if (parsed.project_info?.storage_bucket) {
          storageBucket = parsed.project_info.storage_bucket;
        }
        for (const client of parsed.client ?? []) {
          const pkg = client.client_info?.android_client_info?.package_name;
          if (pkg) androidPackages.add(pkg);
        }
      } catch {
        // Error already recorded from validationStatus
      }
    }

    if (file.categories.includes('firestore_indexes')) {
      try {
        const parsed = JSON.parse(file.content) as {
          indexes?: Array<{
            collectionGroup?: string;
            queryScope?: string;
            fields?: Array<{ fieldPath?: string; order?: string; arrayConfig?: string }>;
          }>;
        };
        for (const idx of parsed.indexes ?? []) {
          if (idx.collectionGroup) {
            indexes.push({
              collectionGroup: idx.collectionGroup,
              queryScope: idx.queryScope ?? 'COLLECTION',
              fields: (idx.fields ?? [])
                .filter((f): f is { fieldPath: string; order?: string; arrayConfig?: string } =>
                  Boolean(f.fieldPath),
                )
                .map((f) => ({
                  fieldPath: f.fieldPath,
                  ...(f.order ? { order: f.order } : {}),
                  ...(f.arrayConfig ? { arrayConfig: f.arrayConfig } : {}),
                })),
            });
            collectionGroups.add(idx.collectionGroup);
          }
        }
      } catch {
        // Already captured
      }
    }

    if (file.categories.includes('firestore_rules')) {
      for (const match of file.content.matchAll(/match\s+\/([^{\n]+)\s*\{/g)) {
        if (match[1]) rulePaths.add(`/${match[1].trim()}`);
      }
      if (/request\.auth\.uid/.test(file.content)) {
        ruleUsesAuthUid = true;
      }
    }

    const isCode = file.name.endsWith('.kt') || file.name.endsWith('.java');
    if (isCode) {
      for (const m of file.content.matchAll(/\.collection\(\s*["']([^"']+)["']\s*\)/g)) {
        if (m[1]) collections.add(m[1]);
      }
      for (const m of file.content.matchAll(/\.collectionGroup\(\s*["']([^"']+)["']\s*\)/g)) {
        if (m[1]) collectionGroups.add(m[1]);
      }
      if (/FieldValue\.serverTimestamp\(\)/.test(file.content)) writePatterns.add('FieldValue.serverTimestamp()');
      if (/SetOptions\.merge\(\)/.test(file.content)) writePatterns.add('SetOptions.merge()');
      if (/runTransaction\b/.test(file.content)) writePatterns.add('runTransaction');
      if (/\.batch\(\)|WriteBatch/.test(file.content)) writePatterns.add('WriteBatch');
      if (/addSnapshotListener/.test(file.content)) writePatterns.add('addSnapshotListener');

      // Room @Entity extraction (handles both @Entity(...) and bare @Entity)
      for (const match of file.content.matchAll(
        /@Entity(?:\s*\(([\s\S]*?)\))?\s*(?:@[\w().=\s,"']+)*\s*(?:public\s+|internal\s+|private\s+)?data\s+class\s+(\w+)\s*\(/g,
      )) {
        const annotationArgs = match[1] ?? '';
        const className = match[2] ?? '';
        const openParenIndex = (match.index ?? 0) + match[0].length - 1;
        const body = extractBalancedParenBody(file.content, openParenIndex);
        const tableMatch = /tableName\s*=\s*["']([^"']+)["']/.exec(annotationArgs);
        const tableName = tableMatch?.[1] ?? className;
        const primaryKeys: string[] = [];

        const pkMatch = /primaryKeys\s*=\s*\[([^\]]+)\]/.exec(annotationArgs);
        if (pkMatch?.[1]) {
          for (const k of pkMatch[1].matchAll(/["']([^"']+)["']/g)) {
            if (k[1]) primaryKeys.push(k[1]);
          }
        }

        const fields: RoomEntityInfo['fields'] = [];
        for (const f of body.matchAll(
          /(?:@ColumnInfo\s*\(\s*name\s*=\s*["']([^"']+)["'][^)]*\)\s*)?(?:@PrimaryKey(?:\([^)]*\))?\s*)?(?:val|var)\s+(\w+)\s*:\s*([^,\n)=]+)/g,
        )) {
          const columnInfo = f[1];
          const fieldName = f[2] ?? '';
          const fieldType = (f[3] ?? '').trim();
          if (fieldName) {
            fields.push({ name: fieldName, type: fieldType, ...(columnInfo ? { columnInfo } : {}) });
          }
          if (f[0].includes('@PrimaryKey') && fieldName) {
            primaryKeys.push(columnInfo ?? fieldName);
          }
        }

        roomEntities.push({
          filePath: file.path,
          className,
          tableName,
          fields,
          primaryKeys: Array.from(new Set(primaryKeys)),
          hasForeignKeys: /foreignKeys\s*=/.test(annotationArgs),
        });
      }

      // Room @Dao extraction
      for (const match of file.content.matchAll(
        /@Dao[\s\S]{0,120}?\binterface\s+(\w+)\b/g,
      )) {
        const interfaceName = match[1] ?? '';
        const annotations = Array.from(
          new Set(
            Array.from(file.content.matchAll(/@(Query|Insert|Update|Delete|Upsert|Transaction)\b/g)).map(
              (a) => `@${a[1]}`,
            ),
          ),
        );
        const tables = new Set<string>();
        for (const q of file.content.matchAll(/\b(?:FROM|INTO|UPDATE)\s+([A-Za-z_][A-Za-z0-9_]*)\b/gi)) {
          if (q[1]) tables.add(q[1]);
        }
        roomDaos.push({
          filePath: file.path,
          interfaceName,
          annotations,
          referencedTables: Array.from(tables),
        });
      }

      // Sync / Outbox signals
      const syncRegexes: Array<[RegExp, string]> = [
        [/CoroutineWorker|:\s*Worker\b/, 'WorkManager Worker'],
        [/outbox/i, 'Outbox reference'],
        [/syncVersion|versionCode|revision/i, 'Sync version field'],
        [/isDeleted|deletedAt|tombstone/i, 'Soft-delete tombstone'],
        [/updatedAt|lastModified/i, 'updatedAt timestamp'],
        [/createdAt/i, 'createdAt timestamp'],
        [/isSynced|syncStatus|pendingSync/i, 'Sync status flag'],
      ];
      for (const [rx, label] of syncRegexes) {
        if (rx.test(file.content)) syncSignals.add(label);
      }

      // Auth signals
      const authRegexes: Array<[RegExp, string]> = [
        [/FirebaseAuth|Firebase\.auth/, 'FirebaseAuth'],
        [/GoogleSignIn/, 'GoogleSignIn'],
        [/GoogleAuthProvider/, 'GoogleAuthProvider'],
        [/currentUser/, 'currentUser access'],
        [/\.uid\b/, 'Firebase UID reference'],
      ];
      for (const [rx, label] of authRegexes) {
        if (rx.test(file.content)) authSignals.add(label);
      }
    }
  }

  // Simple cross-file dependency discovery among discovered symbols
  const symbolToPath = new Map<string, string>();
  for (const e of roomEntities) symbolToPath.set(e.className, e.filePath);
  for (const d of roomDaos) symbolToPath.set(d.interfaceName, d.filePath);

  const dependencies: FileDependencyLink[] = [];
  for (const file of files) {
    if (!file.name.endsWith('.kt') && !file.name.endsWith('.java')) continue;
    for (const [symbol, targetPath] of symbolToPath.entries()) {
      if (targetPath === file.path) continue;
      const wordRegex = new RegExp(`\\b${symbol}\\b`);
      if (wordRegex.test(file.content)) {
        dependencies.push({ fromPath: file.path, toPath: targetPath, symbol });
      }
    }
  }

  const missingCategories = REQUIRED_SCHEMA_CATEGORIES.filter((cat) => !presentCategories.has(cat));

  let overallStatus: OverallSchemaStatus = 'pending_input';
  if (files.length === 0) {
    overallStatus = 'pending_input';
  } else if (errors.length > 0 && missingCategories.length === REQUIRED_SCHEMA_CATEGORIES.length) {
    overallStatus = 'failed';
  } else if (missingCategories.length > 0 || errors.length > 0) {
    overallStatus = 'partial';
    if (missingCategories.length > 0) {
      warnings.push(
        `Missing required categories for complete schema verification: ${missingCategories
          .map((c) => CATEGORY_LABELS[c])
          .join(', ')}.`,
      );
    }
  } else {
    overallStatus = 'ready_for_review';
  }

  return {
    generatedAt: new Date().toISOString(),
    overallStatus,
    schemaVerified: false,
    filesAnalyzed: files.length,
    totalBytes,
    skippedSensitiveFiles,
    projectId,
    storageBucket,
    androidPackages: Array.from(androidPackages),
    firestoreCollections: Array.from(collections).sort(),
    collectionGroups: Array.from(collectionGroups).sort(),
    firestoreWritePatterns: Array.from(writePatterns).sort(),
    rulePaths: Array.from(rulePaths),
    ruleUsesAuthUid,
    indexes,
    roomEntities,
    roomDaos,
    syncSignals: Array.from(syncSignals).sort(),
    authSignals: Array.from(authSignals).sort(),
    dependencies,
    missingCategories,
    warnings,
    errors,
  };
}

export function formatAuditMarkdown(report: AndroidSchemaAuditReport): string {
  const lines = [
    '# Extracted MyPlan Android Schema Audit',
    '',
    `Generated: ${report.generatedAt}`,
    `Status: ${report.overallStatus} (MYPLAN_SCHEMA_VERIFIED remains false until owner approval)`,
    `Files analyzed: ${report.filesAnalyzed} (${(report.totalBytes / 1024).toFixed(1)} KB)`,
    `Firebase project ID: ${report.projectId ?? '(not detected)'}`,
    `Android packages: ${report.androidPackages.length > 0 ? report.androidPackages.join(', ') : '(none detected)'}`,
    '',
    '## Missing Required Categories',
    ...(report.missingCategories.length > 0
      ? report.missingCategories.map((c) => `- ${CATEGORY_LABELS[c]}`)
      : ['- None (all required categories detected — ready for human review)']),
    '',
    '## Firestore Security Rule Paths',
    ...(report.rulePaths.length > 0 ? report.rulePaths.map((p) => `- \`${p}\``) : ['- (none detected)']),
    `- request.auth.uid ownership check detected: ${report.ruleUsesAuthUid ? 'Yes' : 'No'}`,
    '',
    '## Firestore Composite Indexes',
    ...(report.indexes.length > 0
      ? report.indexes.map(
          (idx) =>
            `- \`${idx.collectionGroup}\` (${idx.queryScope}): ${idx.fields
              .map((f) => `${f.fieldPath}:${f.order ?? f.arrayConfig ?? 'ASC'}`)
              .join(', ')}`,
        )
      : ['- (none detected)']),
    '',
    '## Detected Firestore Collection Calls (from Kotlin/Java)',
    ...(report.firestoreCollections.length > 0
      ? report.firestoreCollections.map((c) => `- \`${c}\``)
      : ['- (none detected — upload Firestore repository Kotlin files)']),
    '',
    '## Detected Firestore Write & Sync Patterns',
    ...(report.firestoreWritePatterns.length > 0
      ? report.firestoreWritePatterns.map((p) => `- ${p}`)
      : ['- (none detected)']),
    ...(report.syncSignals.length > 0 ? report.syncSignals.map((s) => `- ${s}`) : []),
    '',
    '## Detected Room @Entity Definitions',
    ...(report.roomEntities.length > 0
      ? report.roomEntities.flatMap((e) => [
          `### ${e.className} (table: \`${e.tableName}\`) — \`${e.filePath}\``,
          ...(e.primaryKeys.length > 0 ? [`- Primary key(s): ${e.primaryKeys.join(', ')}`] : []),
          ...e.fields.map(
            (f) =>
              `- \`${f.name}: ${f.type}\`${f.columnInfo ? ` (column: \`${f.columnInfo}\`)` : ''}`,
          ),
          '',
        ])
      : ['- (none detected — upload Room @Entity Kotlin files)']),
    '## Detected Room @Dao Interfaces',
    ...(report.roomDaos.length > 0
      ? report.roomDaos.map(
          (d) =>
            `- \`${d.interfaceName}\` (${d.annotations.join(', ') || 'no annotations'}) -> tables: ${
              d.referencedTables.join(', ') || 'none'
            }`,
        )
      : ['- (none detected)']),
    '',
    '## Cross-File Dependencies',
    ...(report.dependencies.length > 0
      ? report.dependencies.map((d) => `- \`${d.fromPath}\` → \`${d.toPath}\` (${d.symbol})`)
      : ['- (none detected)']),
    '',
    '## Warnings & Errors',
    ...report.errors.map((e) => `- ERROR: ${e}`),
    ...report.warnings.map((w) => `- WARNING: ${w}`),
    ...(report.skippedSensitiveFiles.length > 0
      ? [`- Skipped sensitive files (never extracted): ${report.skippedSensitiveFiles.join(', ')}`]
      : []),
  ];
  return lines.join('\n');
}

export function buildDraftSchemaMappingJson(report: AndroidSchemaAuditReport): string {
  return JSON.stringify(
    {
      configured: false,
      note: 'Draft extracted automatically from uploaded Android files. Verify every collection path, owner UID field, timestamp format, and field name manually before updating myplan-mcp-server/src/firebase/schema.mapping.ts and setting MYPLAN_SCHEMA_VERIFIED=true.',
      firebaseProjectId: report.projectId,
      detectedRulePaths: report.rulePaths,
      detectedCollections: report.firestoreCollections,
      detectedIndexes: report.indexes,
      detectedRoomEntities: report.roomEntities.map((e) => ({
        className: e.className,
        tableName: e.tableName,
        primaryKeys: e.primaryKeys,
        fields: e.fields,
      })),
      detectedSyncSignals: report.syncSignals,
      detectedAuthSignals: report.authSignals,
      missingCategories: report.missingCategories,
    },
    null,
    2,
  );
}
