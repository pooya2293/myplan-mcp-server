import {
  CheckCircle2,
  ClipboardList,
  Database,
  FileCode2,
  LayoutDashboard,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { OAuthDeployView } from './components/OAuthDeployView';
import { SchemaAnalyzerView, type PersistenceStatus } from './components/SchemaAnalyzerView';
import { TestReportView } from './components/TestReportView';
import { ToolsPermissionsView } from './components/ToolsPermissionsView';
import { PROJECT_TREE } from './data/serverCatalog';
import {
  CATEGORY_LABELS,
  buildDraftSchemaMappingJson,
  createImportedFileRecord,
  formatAuditMarkdown,
  inspectAndroidProjectZip,
  isSensitiveFilePath,
  mergeImportedFiles,
  runAndroidSchemaAudit,
  type AndroidSchemaAuditReport,
  type AuditLogEntry,
  type AuditRunPhase,
  type ImportedAndroidFile,
} from './lib/androidSchemaAudit';
import {
  clearWorkspaceStorage,
  loadStoredZipFile,
  loadWorkspaceSnapshot,
  saveWorkspaceSnapshot,
  type StoredZipMeta,
} from './lib/workspaceStorage';

type NavTab = 'overview' | 'schema' | 'tools' | 'oauth' | 'tests';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'schema', label: 'Schema audit', icon: Database },
  { id: 'tools', label: 'Tools & rules', icon: ShieldCheck },
  { id: 'oauth', label: 'OAuth & deploy', icon: Lock },
  { id: 'tests', label: 'Test report', icon: ClipboardList },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');

  // Lifted schema audit state persisted to browser IndexedDB across page reloads.
  const [importedFiles, setImportedFiles] = useState<ImportedAndroidFile[]>([]);
  const [skippedSensitiveFiles, setSkippedSensitiveFiles] = useState<string[]>([]);
  const [pastedName, setPastedName] = useState('FirestoreWellnessDataSource.kt');
  const [pastedContent, setPastedContent] = useState('');
  const [zipSummary, setZipSummary] = useState<string | null>(null);
  const [auditPhase, setAuditPhase] = useState<AuditRunPhase>('idle');
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditReport, setAuditReport] = useState<AndroidSchemaAuditReport | null>(null);
  const [savedMarkdown, setSavedMarkdown] = useState<string | null>(null);
  const [savedDraftJson, setSavedDraftJson] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);

  // IndexedDB persistence metadata
  const [persistenceStatus, setPersistenceStatus] = useState<PersistenceStatus>('loading');
  const [persistenceWarning, setPersistenceWarning] = useState<string | null>(null);
  const [lastSavedAt, setLastSavedAt] = useState<string | null>(null);
  const [hasSavedSnapshot, setHasSavedSnapshot] = useState(false);
  const [hasStoredZip, setHasStoredZip] = useState(false);
  const [storedZipMeta, setStoredZipMeta] = useState<StoredZipMeta | null>(null);

  const appendLog = useCallback(
    (phase: AuditRunPhase, message: string, level: AuditLogEntry['level'] = 'info') => {
      setAuditLogs((prev) => [
        ...prev,
        { timestamp: new Date().toISOString(), phase, message, level },
      ]);
    },
    [],
  );

  const persistSnapshot = useCallback(
    async (
      params: {
        files: ImportedAndroidFile[];
        skippedSensitiveFiles: string[];
        zipMeta: StoredZipMeta | null;
        zipSummary: string | null;
        report: AndroidSchemaAuditReport | null;
        extractedMarkdown: string | null;
        draftJson: string | null;
        auditPhase: AuditRunPhase;
        auditLogs: AuditLogEntry[];
      },
      zipFile?: File | null,
    ) => {
      setPersistenceStatus('saving');
      setPersistenceWarning(null);
      try {
        const result = await saveWorkspaceSnapshot(params, zipFile);
        setPersistenceStatus('saved');
        setLastSavedAt(result.savedAt);
        setHasSavedSnapshot(true);
        if (result.zipStored) setHasStoredZip(true);
        if (result.warning) setPersistenceWarning(result.warning);
      } catch (err) {
        setPersistenceStatus('error');
        setPersistenceWarning(
          err instanceof Error
            ? `Could not save workspace to IndexedDB: ${err.message}`
            : 'Could not save workspace to browser IndexedDB.',
        );
      }
    },
    [],
  );

  const restoreFromIndexedDb = useCallback(async (isInitialBoot: boolean) => {
    setPersistenceStatus('loading');
    setPersistenceWarning(null);
    try {
      const loaded = await loadWorkspaceSnapshot();
      if (!loaded) {
        setHasSavedSnapshot(false);
        setHasStoredZip(false);
        setStoredZipMeta(null);
        setPersistenceStatus('idle');
        return;
      }

      const { snapshot, hasZipBlob, zipMeta } = loaded;
      setImportedFiles(snapshot.files);
      setSkippedSensitiveFiles(snapshot.skippedSensitiveFiles);
      setZipSummary(snapshot.zipSummary);
      setAuditReport(snapshot.report);
      setSavedMarkdown(snapshot.extractedMarkdown);
      setSavedDraftJson(snapshot.draftJson);
      setAuditPhase(snapshot.auditPhase);
      setLastSavedAt(snapshot.savedAt);
      setHasSavedSnapshot(true);
      setHasStoredZip(hasZipBlob);
      setStoredZipMeta(zipMeta);
      setImportError(null);
      setPersistenceStatus('saved');
      setAuditLogs([
        ...snapshot.auditLogs,
        {
          timestamp: new Date().toISOString(),
          phase: snapshot.auditPhase,
          message: isInitialBoot
            ? `Restored previous saved workspace from IndexedDB (${snapshot.files.length} files).`
            : `Restored saved snapshot from ${new Date(snapshot.savedAt).toLocaleString()}.`,
          level: 'success',
        },
      ]);
    } catch (err) {
      setPersistenceStatus('error');
      setPersistenceWarning(
        err instanceof Error
          ? `Unable to read IndexedDB storage: ${err.message}`
          : 'Unable to read IndexedDB storage.',
      );
    }
  }, []);

  // Automatically restore the last saved workspace on initial load / browser reload.
  useEffect(() => {
    void restoreFromIndexedDb(true);
  }, [restoreFromIndexedDb]);

  const executeAudit = useCallback(
    async (
      filesToAudit: ImportedAndroidFile[],
      sensitiveList: string[] = skippedSensitiveFiles,
      options?: { zipMeta?: StoredZipMeta | null; zipSummary?: string | null; zipFile?: File | null; seedLogs?: AuditLogEntry[] },
    ) => {
      setImportError(null);
      const runLogs: AuditLogEntry[] = [...(options?.seedLogs ?? [])];
      const pushLog = (
        phase: AuditRunPhase,
        message: string,
        level: AuditLogEntry['level'] = 'info',
      ) => {
        const entry: AuditLogEntry = { timestamp: new Date().toISOString(), phase, message, level };
        runLogs.push(entry);
        setAuditLogs([...runLogs]);
      };

      setAuditPhase('import_started');
      pushLog('import_started', 'Import started.');

      if (filesToAudit.length === 0) {
        const msg =
          'No files imported yet. Upload your Android project ZIP or individual files before running the audit.';
        setImportError(msg);
        setAuditPhase('failed');
        pushLog('failed', msg, 'error');
        return;
      }

      const totalKb = (filesToAudit.reduce((s, f) => s + f.sizeBytes, 0) / 1024).toFixed(1);
      setAuditPhase('files_received');
      pushLog(
        'files_received',
        `Files received: ${filesToAudit.length} file${filesToAudit.length === 1 ? '' : 's'} (${totalKb} KB).`,
      );

      setAuditPhase('audit_running');
      pushLog(
        'audit_running',
        'Audit running: checking Firebase config, rules, indexes, Room entities/DAOs, Firestore calls, sync, and auth.',
      );

      await new Promise((resolve) => window.setTimeout(resolve, 100));

      try {
        const result = runAndroidSchemaAudit(filesToAudit, sensitiveList);
        const markdown = formatAuditMarkdown(result);
        const draftJson = buildDraftSchemaMappingJson(result);
        const nextPhase: AuditRunPhase = result.overallStatus === 'failed' ? 'failed' : 'completed';

        setAuditReport(result);
        setSavedMarkdown(markdown);
        setSavedDraftJson(draftJson);
        setAuditPhase(nextPhase);

        if (result.overallStatus === 'failed') {
          pushLog(
            'failed',
            `Audit failed: ${result.errors.join(' | ') || 'No valid schema files found.'}`,
            'error',
          );
        } else if (result.missingCategories.length > 0) {
          pushLog(
            'completed',
            `Audit completed (partial). Missing: ${result.missingCategories
              .map((c) => CATEGORY_LABELS[c])
              .join(', ')}. MYPLAN_SCHEMA_VERIFIED remains false.`,
            'warning',
          );
        } else {
          pushLog(
            'completed',
            'Audit completed. All required categories detected and saved to IndexedDB (MYPLAN_SCHEMA_VERIFIED remains false).',
            'success',
          );
        }

        await persistSnapshot(
          {
            files: filesToAudit,
            skippedSensitiveFiles: sensitiveList,
            zipMeta: options?.zipMeta !== undefined ? options.zipMeta : storedZipMeta,
            zipSummary: options?.zipSummary !== undefined ? options.zipSummary : zipSummary,
            report: result,
            extractedMarkdown: markdown,
            draftJson,
            auditPhase: nextPhase,
            auditLogs: runLogs,
          },
          options?.zipFile,
        );
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unexpected audit error.';
        setImportError(message);
        setAuditPhase('failed');
        pushLog('failed', `Audit failed: ${message}`, 'error');
      }
    },
    [persistSnapshot, skippedSensitiveFiles, storedZipMeta, zipSummary],
  );

  const handleUploadFiles = useCallback(
    async (selected: File[]) => {
      setImportError(null);
      setAuditPhase('import_started');
      const accepted: ImportedAndroidFile[] = [];
      const skipped: string[] = [];
      const readErrors: string[] = [];

      for (const file of selected) {
        const relative =
          (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
        if (isSensitiveFilePath(relative)) {
          skipped.push(relative);
          continue;
        }
        try {
          const text = await file.text();
          accepted.push(createImportedFileRecord(relative, text, 'file'));
        } catch (err) {
          readErrors.push(
            `Failed to read "${file.name}": ${err instanceof Error ? err.message : 'read error'}`,
          );
        }
      }

      const nextSkipped = Array.from(new Set([...skippedSensitiveFiles, ...skipped]));
      if (skipped.length > 0) setSkippedSensitiveFiles(nextSkipped);

      if (readErrors.length > 0) {
        setImportError(readErrors.join(' '));
        appendLog('failed', readErrors.join(' '), 'error');
      }

      if (accepted.length > 0) {
        const merged = mergeImportedFiles(importedFiles, accepted);
        setImportedFiles(merged);
        setAuditPhase('files_received');
        const nextLog: AuditLogEntry = {
          timestamp: new Date().toISOString(),
          phase: 'files_received',
          message: `Imported ${accepted.length} file(s). Total loaded: ${merged.length}. Saving to IndexedDB...`,
          level: 'success',
        };
        const nextLogs = [...auditLogs, nextLog];
        setAuditLogs(nextLogs);

        await persistSnapshot({
          files: merged,
          skippedSensitiveFiles: nextSkipped,
          zipMeta: storedZipMeta,
          zipSummary,
          report: auditReport,
          extractedMarkdown: savedMarkdown,
          draftJson: savedDraftJson,
          auditPhase: 'files_received',
          auditLogs: nextLogs,
        });
      } else if (readErrors.length === 0) {
        setAuditPhase('idle');
      }
    },
    [
      appendLog,
      auditLogs,
      auditReport,
      importedFiles,
      persistSnapshot,
      savedDraftJson,
      savedMarkdown,
      skippedSensitiveFiles,
      storedZipMeta,
      zipSummary,
    ],
  );

  const handleUploadZip = useCallback(
    async (zipFile: File) => {
      setImportError(null);
      setZipSummary(null);
      setAuditPhase('import_started');
      const seedLogs: AuditLogEntry[] = [
        {
          timestamp: new Date().toISOString(),
          phase: 'import_started',
          message: `Inspecting archive "${zipFile.name}" locally...`,
          level: 'info',
        },
      ];
      setAuditLogs(seedLogs);

      try {
        const result = await inspectAndroidProjectZip(zipFile);
        const mergedSensitive = Array.from(
          new Set([...skippedSensitiveFiles, ...result.skippedSensitiveFiles]),
        );
        setSkippedSensitiveFiles(mergedSensitive);

        if (result.files.length === 0) {
          const msg = `Scanned ${result.totalEntriesInspected} ZIP entries in "${zipFile.name}", but found no matching Android Firebase, rules, indexes, Room, or Kotlin repository files.`;
          setImportError(msg);
          setZipSummary(msg);
          setAuditPhase('failed');
          appendLog('failed', msg, 'error');
          return;
        }

        const merged = mergeImportedFiles(importedFiles, result.files);
        const nextZipMeta: StoredZipMeta = {
          name: zipFile.name,
          sizeBytes: zipFile.size,
          mimeType: zipFile.type || 'application/zip',
          uploadedAt: new Date().toISOString(),
        };
        const summary = `Inspected ${result.totalEntriesInspected} entries in "${zipFile.name}" · imported ${result.files.length} relevant source/config files · ignored ${result.ignoredBinaryOrBuildCount} build/binary/unrelated entries${
          result.skippedSensitiveFiles.length > 0
            ? ` · skipped ${result.skippedSensitiveFiles.length} sensitive files`
            : ''
        }.`;

        setImportedFiles(merged);
        setStoredZipMeta(nextZipMeta);
        setZipSummary(summary);
        seedLogs.push({
          timestamp: new Date().toISOString(),
          phase: 'files_received',
          message: summary,
          level: 'success',
        });
        for (const warn of result.warnings) {
          seedLogs.push({
            timestamp: new Date().toISOString(),
            phase: 'files_received',
            message: warn,
            level: 'warning',
          });
        }

        await executeAudit(merged, mergedSensitive, {
          zipMeta: nextZipMeta,
          zipSummary: summary,
          zipFile,
          seedLogs,
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to inspect ZIP archive.';
        setImportError(message);
        setAuditPhase('failed');
        appendLog('failed', message, 'error');
      }
    },
    [appendLog, executeAudit, importedFiles, skippedSensitiveFiles],
  );

  const handleReauditStoredZip = useCallback(async () => {
    setImportError(null);
    const savedZip = await loadStoredZipFile();
    if (!savedZip) {
      setImportError('No stored ZIP archive was found in IndexedDB. Upload the ZIP again.');
      setHasStoredZip(false);
      return;
    }
    await handleUploadZip(savedZip);
  }, [handleUploadZip]);

  const handleAddPaste = useCallback(() => {
    if (!pastedContent.trim()) {
      setImportError('Paste file contents before clicking "Add snippet".');
      return;
    }
    const cleanName = pastedName.trim() || 'snippet.kt';
    if (isSensitiveFilePath(cleanName)) {
      setImportError(`Refused to import sensitive file "${cleanName}".`);
      return;
    }
    setImportError(null);
    const record = createImportedFileRecord(cleanName, pastedContent, 'paste');
    const merged = mergeImportedFiles(importedFiles, [record]);
    setImportedFiles(merged);
    setPastedContent('');
    setAuditPhase('files_received');
    const nextLogs: AuditLogEntry[] = [
      ...auditLogs,
      {
        timestamp: new Date().toISOString(),
        phase: 'files_received',
        message: `Added pasted snippet "${cleanName}". Total loaded: ${merged.length}.`,
        level: 'success',
      },
    ];
    setAuditLogs(nextLogs);
    void persistSnapshot({
      files: merged,
      skippedSensitiveFiles,
      zipMeta: storedZipMeta,
      zipSummary,
      report: auditReport,
      extractedMarkdown: savedMarkdown,
      draftJson: savedDraftJson,
      auditPhase: 'files_received',
      auditLogs: nextLogs,
    });
  }, [
    auditLogs,
    auditReport,
    importedFiles,
    pastedContent,
    pastedName,
    persistSnapshot,
    savedDraftJson,
    savedMarkdown,
    skippedSensitiveFiles,
    storedZipMeta,
    zipSummary,
  ]);

  const handleRemoveFile = useCallback(
    (fileId: string) => {
      const next = importedFiles.filter((f) => f.id !== fileId);
      setImportedFiles(next);
      setPersistenceStatus('unsaved');
      if (next.length === 0) {
        setAuditReport(null);
        setSavedMarkdown(null);
        setSavedDraftJson(null);
        setAuditPhase('idle');
      } else if (auditReport) {
        const updated = runAndroidSchemaAudit(next, skippedSensitiveFiles);
        setAuditReport(updated);
        setSavedMarkdown(formatAuditMarkdown(updated));
        setSavedDraftJson(buildDraftSchemaMappingJson(updated));
      }
    },
    [auditReport, importedFiles, skippedSensitiveFiles],
  );

  const handleClearProjectData = useCallback(async () => {
    await clearWorkspaceStorage();
    setImportedFiles([]);
    setSkippedSensitiveFiles([]);
    setZipSummary(null);
    setAuditReport(null);
    setSavedMarkdown(null);
    setSavedDraftJson(null);
    setAuditLogs([]);
    setImportError(null);
    setAuditPhase('idle');
    setPersistenceStatus('idle');
    setPersistenceWarning(null);
    setLastSavedAt(null);
    setHasSavedSnapshot(false);
    setHasStoredZip(false);
    setStoredZipMeta(null);
  }, []);

  const handleHeaderAction = useCallback(() => {
    setActiveTab('schema');
    if (importedFiles.length > 0) {
      void executeAudit(importedFiles, skippedSensitiveFiles);
    } else {
      appendLog(
        'idle',
        'Upload your Android project ZIP or individual files below, then run the schema audit.',
        'info',
      );
    }
  }, [appendLog, executeAudit, importedFiles, skippedSensitiveFiles]);

  const activeLabel = NAV_ITEMS.find((i) => i.id === activeTab)?.label ?? 'Overview';

  const schemaStatusLabel =
    !auditReport
      ? importedFiles.length > 0
        ? `${importedFiles.length} loaded`
        : 'Pending'
      : auditReport.overallStatus === 'ready_for_review'
        ? 'Review ready'
        : auditReport.overallStatus === 'partial'
          ? `Partial (${auditReport.missingCategories.length} missing)`
          : auditReport.overallStatus === 'failed'
            ? 'Failed'
            : 'Pending';

  const schemaStatusSubtext =
    persistenceStatus === 'saved'
      ? 'Saved in browser IndexedDB'
      : !auditReport
        ? importedFiles.length > 0
          ? 'Click Run schema audit'
          : 'Fail-closed until verified'
        : 'MYPLAN_SCHEMA_VERIFIED=false';

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-slate-50 text-slate-900">
      <aside className="w-full lg:w-64 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col shrink-0">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <span className="font-display text-base font-semibold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            MyPlan MCP Server
          </span>
        </div>

        <nav className="flex lg:flex-col overflow-x-auto p-3 gap-1" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`inline-flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap shrink-0 text-left cursor-pointer ${
                  isActive
                    ? 'bg-teal-50 text-teal-800'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <span className="inline-flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  {item.label}
                </span>
                {item.id === 'schema' && importedFiles.length > 0 && (
                  <span className="text-xs font-mono text-teal-800 tabular-nums">
                    {importedFiles.length}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden lg:block mt-auto p-5 border-t border-slate-100 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">
            Phase 1 · {schemaStatusLabel}
          </p>
          <p>
            {persistenceStatus === 'saved'
              ? `Saved locally in IndexedDB (${importedFiles.length} file${importedFiles.length === 1 ? '' : 's'}).`
              : importedFiles.length > 0
                ? `${importedFiles.length} file${importedFiles.length === 1 ? '' : 's'} loaded (unsaved changes).`
                : 'Firestore mappings stay fail-closed until verified against source.'}
          </p>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-6 lg:px-10 bg-white border-b border-slate-200 flex items-center justify-between gap-8 shrink-0">
          <div className="text-sm text-slate-500 whitespace-nowrap truncate">
            <span>myplan-mcp-server</span>
            <span className="mx-2 text-slate-300">/</span>
            <span className="font-medium text-slate-900">{activeLabel}</span>
          </div>

          <button
            type="button"
            onClick={handleHeaderAction}
            className="px-4 py-2 rounded-md bg-teal-700 text-white text-xs font-medium hover:bg-teal-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {importedFiles.length > 0 ? 'Run schema audit' : 'Import Android schema'}
          </button>
        </header>

        <main className="flex-1 px-6 py-8 lg:px-10 lg:py-10 max-w-6xl w-full">
          {activeTab === 'overview' && (
            <div className="space-y-8">
              <div className="border-b border-slate-200 pb-6">
                <p className="text-xs font-medium text-teal-700 mb-2">Standalone Backend Architecture</p>
                <h1 className="text-3xl font-semibold tracking-tight text-slate-900 text-balance">
                  Secure remote MCP server for the existing MyPlan Android app
                </h1>
                <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-600">
                  The standalone <code className="font-mono text-xs text-slate-800">myplan-mcp-server/</code> package is built, type-checked, and passing all automated security and Streamable HTTP tests. Uploaded Android schema audits are now saved persistently in browser IndexedDB, while production Firestore mappings remain unconfigured until approved.
                </p>
              </div>

              <div className="grid grid-cols-2 lg:grid-cols-4 gap-5">
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Registered MCP tools</p>
                  <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">10</p>
                  <p className="mt-1 text-xs text-slate-500">7 read · 3 write</p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Automated tests</p>
                  <p className="mt-1 text-2xl font-semibold text-teal-800 tabular-nums">14 / 14</p>
                  <p className="mt-1 text-xs text-slate-500">5 suites passing</p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs text-slate-500">OAuth standard</p>
                  <p className="mt-1 text-2xl font-semibold text-slate-900">2.1 + PKCE</p>
                  <p className="mt-1 text-xs text-slate-500">S256 · rotating refresh</p>
                </div>
                <div className="bg-white border border-slate-200 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Firestore schema</p>
                  <p
                    className={`mt-1 text-2xl font-semibold tabular-nums ${
                      auditReport?.overallStatus === 'ready_for_review'
                        ? 'text-teal-800'
                        : auditReport?.overallStatus === 'failed'
                          ? 'text-red-700'
                          : 'text-amber-800'
                    }`}
                  >
                    {schemaStatusLabel}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">{schemaStatusSubtext}</p>
                </div>
              </div>

              <section className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
                <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
                  <h2 className="text-base font-semibold text-slate-900">Phase readiness</h2>
                  <div className="divide-y divide-slate-100 text-sm">
                    <div className="py-3 first:pt-0 flex items-start justify-between gap-4">
                      <div>
                        <p className="font-medium text-slate-900">Phase 1 · Android schema inspection</p>
                        <p className="text-xs text-slate-500 mt-0.5">
                          {importedFiles.length === 0
                            ? 'Upload your Android ZIP once to save and inspect it persistently in IndexedDB.'
                            : `${importedFiles.length} file(s) restored from local workspace. ${
                                auditReport
                                  ? auditReport.missingCategories.length > 0
                                    ? `Missing: ${auditReport.missingCategories.map((c) => CATEGORY_LABELS[c]).join(', ')}.`
                                    : 'All required categories detected — MYPLAN_SCHEMA_VERIFIED stays false until review.'
                                  : 'Click Run schema audit to generate report.'
                              }`}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => setActiveTab('schema')}
                        className="text-xs font-medium text-amber-800 hover:underline shrink-0 cursor-pointer"
                      >
                        {schemaStatusLabel}
                      </button>
                    </div>
                    <div className="py-3 flex items-start justify-between gap-4">
                      <div>
                        <p className="font-medium text-slate-900">Phase 2 · OAuth 2.1, permissions, and tools</p>
                        <p className="text-xs text-slate-500 mt-0.5">
                          PKCE S256, rotating tokens, UID isolation, confirmation gates, and idempotency built.
                        </p>
                      </div>
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 shrink-0">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Ready
                      </span>
                    </div>
                    <div className="py-3 last:pb-0 flex items-start justify-between gap-4">
                      <div>
                        <p className="font-medium text-slate-900">Phase 3 · Deployment & production wiring</p>
                        <p className="text-xs text-slate-500 mt-0.5">
                          Held intentionally until Phase 1 schema is approved by you.
                        </p>
                      </div>
                      <span className="text-xs font-medium text-slate-500 shrink-0">On hold</span>
                    </div>
                  </div>
                </div>

                <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-base font-semibold text-slate-900">Verified security safeguards</h2>
                    <button
                      type="button"
                      onClick={() => setActiveTab('tests')}
                      className="text-xs font-medium text-teal-700 hover:text-teal-800 cursor-pointer"
                    >
                      View test report
                    </button>
                  </div>
                  <ul className="space-y-2.5 text-sm text-slate-700">
                    <li>Every MCP request validates a short-lived Bearer token mapped strictly to the user&apos;s existing Firebase UID.</li>
                    <li>Strict Zod schemas reject unexpected fields such as caller-supplied <code className="font-mono text-xs">userId</code> or <code className="font-mono text-xs">uid</code>.</li>
                    <li>Destructive or high-impact changes require a single-use, user-approved confirmation ID bound to the exact payload hash.</li>
                    <li>Refreshing with an already-rotated token immediately revokes the entire token family.</li>
                    <li>Firestore operations fail closed with <code className="font-mono text-xs">SCHEMA_NOT_CONFIGURED</code> until verified against Android source.</li>
                  </ul>
                </div>
              </section>

              <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
                  <h2 className="text-base font-semibold text-slate-900">Project source layout</h2>
                  <span className="text-xs text-slate-500 tabular-nums">{PROJECT_TREE.length} core modules</span>
                </div>
                <div className="divide-y divide-slate-100 text-xs">
                  {PROJECT_TREE.map((file) => (
                    <div key={file.path} className="px-5 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
                      <span className="inline-flex items-center gap-2 font-mono text-slate-800">
                        <FileCode2 className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        {file.path}
                      </span>
                      <span className="text-slate-500">{file.role}</span>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          )}

          {activeTab === 'schema' && (
            <SchemaAnalyzerView
              files={importedFiles}
              skippedSensitiveFiles={skippedSensitiveFiles}
              pastedName={pastedName}
              pastedContent={pastedContent}
              zipSummary={zipSummary}
              auditPhase={auditPhase}
              auditLogs={auditLogs}
              report={auditReport}
              savedMarkdown={savedMarkdown}
              savedDraftJson={savedDraftJson}
              importError={importError}
              persistenceStatus={persistenceStatus}
              persistenceWarning={persistenceWarning}
              lastSavedAt={lastSavedAt}
              hasSavedSnapshot={hasSavedSnapshot}
              hasStoredZip={hasStoredZip}
              storedZipMeta={storedZipMeta}
              onPastedNameChange={setPastedName}
              onPastedContentChange={setPastedContent}
              onUploadFiles={handleUploadFiles}
              onUploadZip={handleUploadZip}
              onAddPaste={handleAddPaste}
              onRemoveFile={handleRemoveFile}
              onClearProjectData={handleClearProjectData}
              onRestorePreviousAudit={() => restoreFromIndexedDb(false)}
              onReauditStoredZip={handleReauditStoredZip}
              onRunAudit={() => executeAudit(importedFiles, skippedSensitiveFiles)}
            />
          )}
          {activeTab === 'tools' && <ToolsPermissionsView />}
          {activeTab === 'oauth' && <OAuthDeployView />}
          {activeTab === 'tests' && <TestReportView />}
        </main>
      </div>
    </div>
  );
}
