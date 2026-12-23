import {
  AlertTriangle,
  ArchiveRestore,
  CheckCircle2,
  Copy,
  Download,
  FileArchive,
  FileCode2,
  HardDrive,
  Play,
  RotateCcw,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';
import { useRef, useState } from 'react';
import {
  CATEGORY_LABELS,
  REQUIRED_SCHEMA_CATEGORIES,
  buildDraftSchemaMappingJson,
  formatAuditMarkdown,
  type AndroidFileCategory,
  type AndroidSchemaAuditReport,
  type AuditLogEntry,
  type AuditRunPhase,
  type ImportedAndroidFile,
} from '../lib/androidSchemaAudit';
import type { StoredZipMeta } from '../lib/workspaceStorage';

export type PersistenceStatus = 'loading' | 'idle' | 'saving' | 'saved' | 'unsaved' | 'error';

export interface SchemaAnalyzerViewProps {
  files: ImportedAndroidFile[];
  skippedSensitiveFiles: string[];
  pastedName: string;
  pastedContent: string;
  zipSummary: string | null;
  auditPhase: AuditRunPhase;
  auditLogs: AuditLogEntry[];
  report: AndroidSchemaAuditReport | null;
  savedMarkdown: string | null;
  savedDraftJson: string | null;
  importError: string | null;
  persistenceStatus: PersistenceStatus;
  persistenceWarning: string | null;
  lastSavedAt: string | null;
  hasSavedSnapshot: boolean;
  hasStoredZip: boolean;
  storedZipMeta: StoredZipMeta | null;
  onPastedNameChange: (value: string) => void;
  onPastedContentChange: (value: string) => void;
  onUploadFiles: (fileList: File[]) => Promise<void>;
  onUploadZip: (zipFile: File) => Promise<void>;
  onAddPaste: () => void;
  onRemoveFile: (fileId: string) => void;
  onClearProjectData: () => Promise<void>;
  onRestorePreviousAudit: () => Promise<void>;
  onReauditStoredZip: () => Promise<void>;
  onRunAudit: () => Promise<void>;
}

const ALL_DISCOVERY_CATEGORIES: AndroidFileCategory[] = [
  'google_services',
  'firestore_rules',
  'firestore_indexes',
  'room_entity',
  'room_dao',
  'firestore_repo',
  'sync_outbox',
  'firebase_auth',
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatShortTime(iso: string | null): string {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function SchemaAnalyzerView({
  files,
  skippedSensitiveFiles,
  pastedName,
  pastedContent,
  zipSummary,
  auditPhase,
  auditLogs,
  report,
  savedMarkdown,
  savedDraftJson,
  importError,
  persistenceStatus,
  persistenceWarning,
  lastSavedAt,
  hasSavedSnapshot,
  hasStoredZip,
  storedZipMeta,
  onPastedNameChange,
  onPastedContentChange,
  onUploadFiles,
  onUploadZip,
  onAddPaste,
  onRemoveFile,
  onClearProjectData,
  onRestorePreviousAudit,
  onReauditStoredZip,
  onRunAudit,
}: SchemaAnalyzerViewProps) {
  const [copied, setCopied] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const zipInputRef = useRef<HTMLInputElement | null>(null);

  const isBusy =
    auditPhase === 'import_started' ||
    auditPhase === 'files_received' ||
    auditPhase === 'audit_running' ||
    persistenceStatus === 'saving';

  const presentCategories = new Set<AndroidFileCategory>();
  for (const file of files) {
    for (const c of file.categories) {
      if (c !== 'other') presentCategories.add(c);
    }
  }

  const effectiveMarkdown = savedMarkdown ?? (report ? formatAuditMarkdown(report) : '');
  const effectiveDraftJson = savedDraftJson ?? (report ? buildDraftSchemaMappingJson(report) : '');

  const handleIndividualFiles = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const selected = Array.from(event.target.files ?? []);
    event.target.value = '';
    if (selected.length === 0) return;
    await onUploadFiles(selected);
  };

  const handleZipChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0];
    event.target.value = '';
    if (!selected) return;
    await onUploadZip(selected);
  };

  const downloadTextFile = (filename: string, content: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyMarkdown = async () => {
    if (!effectiveMarkdown) return;
    await navigator.clipboard.writeText(effectiveMarkdown);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const statusBadgeText =
    auditPhase === 'idle'
      ? files.length > 0
        ? 'Ready to run audit'
        : 'Waiting for files'
      : auditPhase === 'import_started'
        ? 'Import started'
        : auditPhase === 'files_received'
          ? 'Files received'
          : auditPhase === 'audit_running'
            ? 'Audit running'
            : auditPhase === 'failed'
              ? 'Audit failed'
              : report?.overallStatus === 'ready_for_review'
                ? 'Audit completed · Ready for Phase 1 review'
                : 'Audit completed · Missing required files';

  const persistenceText =
    persistenceStatus === 'loading'
      ? 'Checking local IndexedDB storage...'
      : persistenceStatus === 'saving'
        ? 'Saving workspace to IndexedDB...'
        : persistenceStatus === 'saved'
          ? `Saved in browser IndexedDB${lastSavedAt ? ` · ${formatShortTime(lastSavedAt)}` : ''}`
          : persistenceStatus === 'unsaved'
            ? 'Unsaved changes in session'
            : persistenceStatus === 'error'
              ? 'Local save failed'
              : 'No saved workspace yet';

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6 flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-teal-700 mb-2">Phase 1 · Schema Verification</p>
          <h2 className="text-2xl font-semibold tracking-tight text-slate-900">
            Import and audit your Android schema
          </h2>
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-600">
            Uploaded ZIP archives, extracted source files, generated reports, and audit logs are automatically persisted in your browser&apos;s IndexedDB so refreshing the page restores your last completed audit.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void onRunAudit()}
            className="inline-flex items-center gap-2 rounded-md bg-teal-700 px-4 py-2 text-xs font-medium text-white hover:bg-teal-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {isBusy ? 'Working...' : 'Run schema audit'}
          </button>
          {hasSavedSnapshot && (
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void onRestorePreviousAudit()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ArchiveRestore className="w-3.5 h-3.5" />
              Restore previous audit
            </button>
          )}
          {(files.length > 0 || hasSavedSnapshot) && !confirmClear && (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Clear project data
            </button>
          )}
          {confirmClear && (
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => {
                  void onClearProjectData();
                  setConfirmClear(false);
                }}
                className="rounded-md bg-red-700 px-3 py-2 text-xs font-medium text-white hover:bg-red-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Confirm delete
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Cancel
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Persistent workspace status bar */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <HardDrive className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
            <div className="text-xs space-y-0.5">
              <p
                className={`font-medium ${
                  persistenceStatus === 'saved'
                    ? 'text-teal-800'
                    : persistenceStatus === 'error'
                      ? 'text-red-700'
                      : persistenceStatus === 'unsaved'
                        ? 'text-amber-800'
                        : 'text-slate-800'
                }`}
              >
                {persistenceText}
              </p>
              <p className="text-slate-500">
                {storedZipMeta
                  ? `Stored ZIP archive: ${storedZipMeta.name} (${formatBytes(storedZipMeta.sizeBytes)})${
                      hasStoredZip ? ' · ready for re-extraction without re-uploading.' : ' · metadata saved.'
                    }`
                  : 'Upload your Android project ZIP once to save the archive, extracted source files, and reports locally in IndexedDB.'}
              </p>
            </div>
          </div>

          {hasStoredZip && (
            <button
              type="button"
              disabled={isBusy}
              onClick={() => void onReauditStoredZip()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileArchive className="w-3.5 h-3.5" />
              Re-extract saved ZIP
            </button>
          )}
        </div>

        {persistenceWarning && (
          <div className="border border-amber-200 bg-amber-50 rounded-md p-3 text-xs text-amber-900">
            {persistenceWarning}
          </div>
        )}

        <div className="border-t border-slate-100 pt-3 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs text-slate-600">
          <div>
            <p className="font-medium text-slate-900">Browser IndexedDB (read-only ref)</p>
            <p className="mt-0.5">Persists ZIP, extracted files, Markdown, JSON, and logs across page reloads in this browser.</p>
          </div>
          <div>
            <p className="font-medium text-slate-900">AI Studio conversation</p>
            <p className="mt-0.5">Separate from IndexedDB. Attach exported reports or specific Kotlin files in chat when implementing backend mappers.</p>
          </div>
          <div>
            <p className="font-medium text-slate-900">myplan-mcp-server/ backend</p>
            <p className="mt-0.5">Standalone project. Never reads raw browser storage or modifies your Android app; keeps MYPLAN_SCHEMA_VERIFIED=false until reviewed.</p>
          </div>
        </div>
      </section>

      {/* Upload options */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div>
            <h3 className="text-base font-semibold text-slate-900">1. Upload files or Android project ZIP</h3>
            <p className="text-xs text-slate-500 mt-1">
              ZIP inspection runs locally, skips <code className="font-mono">build/</code>, <code className="font-mono">.gradle/</code>, <code className="font-mono">.git/</code>, binaries, and sensitive keys (<code className="font-mono">.env</code>, <code className="font-mono">*service-account*.json</code>, keystores), and saves automatically to IndexedDB.
            </p>
          </div>

          <input
            ref={zipInputRef}
            type="file"
            accept=".zip,application/zip"
            onChange={(e) => void handleZipChange(e)}
            className="hidden"
          />
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept=".kt,.java,.json,.rules,.txt"
            onChange={(e) => void handleIndividualFiles(e)}
            className="hidden"
          />

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={isBusy}
              onClick={() => zipInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileArchive className="w-3.5 h-3.5" />
              Upload Android ZIP
            </button>
            <button
              type="button"
              disabled={isBusy}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Select individual files
            </button>
          </div>

          {zipSummary && (
            <p className="text-xs text-slate-600 border-t border-slate-100 pt-3">{zipSummary}</p>
          )}

          {importError && (
            <div role="alert" className="border border-red-200 bg-red-50 rounded-md p-3 text-xs text-red-800 flex items-start gap-2">
              <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{importError}</span>
            </div>
          )}

          {skippedSensitiveFiles.length > 0 && (
            <div className="border border-amber-200 bg-amber-50 rounded-md p-3 text-xs text-amber-900 space-y-1">
              <p className="font-medium">Sensitive files automatically skipped ({skippedSensitiveFiles.length})</p>
              <p className="font-mono break-all">{skippedSensitiveFiles.join(', ')}</p>
            </div>
          )}

          <div className="border-t border-slate-100 pt-4 space-y-3">
            <label className="block text-xs font-medium text-slate-700">Or paste a Kotlin, rules, or JSON snippet</label>
            <input
              type="text"
              value={pastedName}
              onChange={(e) => onPastedNameChange(e.target.value)}
              placeholder="Filename (e.g. FirestoreWellnessDataSource.kt)"
              className="w-full rounded-md border border-slate-200 px-3 py-2 text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-700"
            />
            <textarea
              value={pastedContent}
              onChange={(e) => onPastedContentChange(e.target.value)}
              rows={4}
              placeholder='Paste @Entity, @Dao, .collection("..."), firestore.rules, firestore.indexes.json, or google-services.json...'
              className="w-full rounded-md border border-slate-200 px-3 py-2 text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-700 resize-y"
            />
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs text-slate-500">Never paste service account keys or private secrets.</span>
              <button
                type="button"
                onClick={onAddPaste}
                className="rounded-md border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Add snippet
              </button>
            </div>
          </div>
        </div>

        {/* Discovery checklist & live status log */}
        <div className="space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-base font-semibold text-slate-900">2. Project file discovery checklist</h3>
              <span className="text-xs text-slate-500 tabular-nums">
                {ALL_DISCOVERY_CATEGORIES.filter((c) => presentCategories.has(c)).length} / {ALL_DISCOVERY_CATEGORIES.length} found
              </span>
            </div>
            <div className="divide-y divide-slate-100 text-xs">
              {ALL_DISCOVERY_CATEGORIES.map((category) => {
                const found = presentCategories.has(category);
                const required = REQUIRED_SCHEMA_CATEGORIES.includes(category);
                return (
                  <div key={category} className="py-2.5 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2 min-w-0">
                      {found ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-teal-700 shrink-0" />
                      ) : (
                        <AlertTriangle className={`w-3.5 h-3.5 shrink-0 ${required ? 'text-amber-600' : 'text-slate-300'}`} />
                      )}
                      <span className={`font-medium truncate ${found ? 'text-slate-900' : 'text-slate-600'}`}>
                        {CATEGORY_LABELS[category]}
                      </span>
                    </div>
                    <span className={`shrink-0 ${found ? 'text-teal-800 font-medium' : required ? 'text-amber-800' : 'text-slate-400'}`}>
                      {found ? 'Imported' : required ? 'Required' : 'Recommended'}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-slate-900">Audit execution log</h3>
              <span className="text-xs font-medium text-slate-600">{statusBadgeText}</span>
            </div>
            {auditLogs.length === 0 ? (
              <p className="text-xs text-slate-500">
                Upload files or a ZIP archive, then click <span className="font-medium text-slate-700">Run schema audit</span>.
              </p>
            ) : (
              <ul className="space-y-1.5 text-xs max-h-48 overflow-y-auto">
                {auditLogs.map((entry, idx) => (
                  <li key={`${entry.timestamp}-${idx}`} className="flex items-start gap-2.5">
                    <span className="font-mono text-slate-400 tabular-nums shrink-0">
                      {entry.timestamp.slice(11, 19)}
                    </span>
                    <span
                      className={
                        entry.level === 'error'
                          ? 'text-red-700 font-medium'
                          : entry.level === 'warning'
                            ? 'text-amber-800'
                            : entry.level === 'success'
                              ? 'text-teal-800 font-medium'
                              : 'text-slate-700'
                      }
                    >
                      {entry.message}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Persisted imported files table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Imported files ({files.length})</h3>
            <p className="text-xs text-slate-500 mt-0.5">Preserved across tab switches and browser reloads via IndexedDB.</p>
          </div>
          <span className="text-xs text-slate-500 tabular-nums">
            {formatBytes(files.reduce((sum, f) => sum + f.sizeBytes, 0))} total
          </span>
        </div>

        {files.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-slate-500">
            No files imported yet. Upload your Android project ZIP or individual files such as <code className="font-mono text-slate-700">google-services.json</code>, <code className="font-mono text-slate-700">firestore.rules</code>, and Kotlin repository/entity files.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                  <th className="py-3 pl-5 pr-3">File path</th>
                  <th className="py-3 px-3">Detected role</th>
                  <th className="py-3 px-3">Validation</th>
                  <th className="py-3 px-3 text-right">Size</th>
                  <th className="py-3 pl-3 pr-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {files.map((file) => (
                  <tr key={file.id} className="hover:bg-slate-50 align-top">
                    <td className="py-3 pl-5 pr-3 font-mono text-slate-900">
                      <span className="inline-flex items-center gap-2 break-all">
                        <FileCode2 className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        {file.path}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-600 whitespace-nowrap">
                      {file.categories.map((c) => CATEGORY_LABELS[c]).join(' · ')}
                    </td>
                    <td className="py-3 px-3">
                      <p
                        className={`font-medium ${
                          file.validationStatus === 'valid'
                            ? 'text-teal-800'
                            : file.validationStatus === 'warning'
                              ? 'text-amber-800'
                              : 'text-red-700'
                        }`}
                      >
                        {file.validationStatus === 'valid'
                          ? 'Valid'
                          : file.validationStatus === 'warning'
                            ? 'Warning'
                            : 'Invalid'}
                      </p>
                      <p className="text-slate-500 mt-0.5">{file.validationMessage}</p>
                    </td>
                    <td className="py-3 px-3 text-right font-mono text-slate-600 tabular-nums whitespace-nowrap">
                      {formatBytes(file.sizeBytes)}
                    </td>
                    <td className="py-3 pl-3 pr-5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onRemoveFile(file.id)}
                        aria-label={`Remove ${file.path}`}
                        className="inline-flex items-center gap-1 text-slate-500 hover:text-red-700 transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Audit Report */}
      {report && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                Extracted schema audit report
              </h3>
              <p className="text-xs text-slate-500 mt-1 tabular-nums">
                Project ID: {report.projectId ?? 'not detected'} · {report.rulePaths.length} rule paths · {report.indexes.length} indexes · {report.firestoreCollections.length} collection calls · {report.roomEntities.length} Room entities · {report.roomDaos.length} DAOs
              </p>
              <p className="text-xs text-amber-800 font-medium mt-1">
                MYPLAN_SCHEMA_VERIFIED remains false until the real Firestore paths, fields, and sync timestamps are reviewed and implemented in myplan-mcp-server/src/firebase/schema.mapping.ts.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleCopyMarkdown()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                {copied ? 'Copied' : 'Copy Markdown'}
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    'SCHEMA_AUDIT_EXTRACTED.md',
                    effectiveMarkdown,
                    'text/markdown;charset=utf-8',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download Markdown
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    'schema.mapping.draft.json',
                    effectiveDraftJson,
                    'application/json;charset=utf-8',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download draft JSON
              </button>
            </div>
          </div>

          <pre className="bg-slate-50 border border-slate-200 rounded-md p-4 text-xs font-mono text-slate-800 overflow-x-auto leading-relaxed">
            {effectiveMarkdown}
          </pre>
        </section>
      )}
    </div>
  );
}
