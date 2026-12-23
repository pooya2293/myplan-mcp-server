import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { useState } from 'react';
import { MCP_TOOLS, type McpToolSpec } from '../data/serverCatalog';

export function ToolsPermissionsView() {
  const [filter, setFilter] = useState<'all' | 'Read' | 'Write'>('all');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string>('create_daily_plan');

  const filtered = MCP_TOOLS.filter((tool) => {
    if (filter !== 'all' && tool.operation !== filter) return false;
    if (!query.trim()) return true;
    const needle = query.toLowerCase();
    return (
      tool.name.toLowerCase().includes(needle) ||
      tool.description.toLowerCase().includes(needle) ||
      tool.baseCategory.toLowerCase().includes(needle)
    );
  });

  const renderTierLabel = (tool: McpToolSpec) => {
    if (tool.baseCategory === 'READ_ONLY') {
      return <span className="text-xs font-medium text-teal-800">Read-only</span>;
    }
    if (tool.baseCategory === 'SCHEDULING_WRITE') {
      return <span className="text-xs font-medium text-amber-800">Scheduling write</span>;
    }
    return <span className="text-xs font-medium text-red-800">High impact</span>;
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <p className="text-xs font-medium text-teal-700 mb-2">Server-Enforced Policy</p>
        <h2 className="text-2xl font-semibold tracking-tight text-slate-900">
          MCP tool registry and three-tier permission rules
        </h2>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-600">
          Every incoming tool call runs through Bearer validation, OAuth scope checks, strict Zod schemas that reject unknown fields like <code className="font-mono text-xs text-slate-800">userId</code>, per-user idempotency keys for writes, and server-issued confirmation challenges for high-impact changes.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-teal-800">Tier A · Read-only</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">7 tools</p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600">
            Automatically allowed with <code className="font-mono text-slate-800">myplan:read</code> scope. Strictly scoped to the authenticated Firebase UID.
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-amber-800">Tier B · Scheduling write</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">3 tools</p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600">
            Requires <code className="font-mono text-slate-800">myplan:write</code> scope and a unique <code className="font-mono text-slate-800">idempotencyKey</code> to prevent duplicate writes on retry.
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs font-medium text-red-800">Tier C · High impact</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">2 escalations</p>
          <p className="mt-2 text-xs leading-relaxed text-slate-600">
            Triggered automatically for <code className="font-mono text-slate-800">replaceExisting: true</code> or cancelling an activity. Requires a user-approved single-use <code className="font-mono text-slate-800">confirmationId</code>.
          </p>
        </div>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {(['all', 'Read', 'Write'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  filter === tab
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tab === 'all' ? 'All tools (10)' : tab === 'Read' ? 'Read (7)' : 'Write (3)'}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter tools..."
              className="w-full rounded-md border border-slate-200 pl-8 pr-3 py-1.5 text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-teal-600/20 focus:border-teal-700"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Tool</th>
                <th className="py-3 px-3">Permission tier</th>
                <th className="py-3 px-3">OAuth scope</th>
                <th className="py-3 pl-3 pr-5">Enforcement rule</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filtered.map((tool) => {
                const isOpen = expanded === tool.name;
                return (
                  <FragmentRow
                    key={tool.name}
                    tool={tool}
                    isOpen={isOpen}
                    onToggle={() => setExpanded(isOpen ? '' : tool.name)}
                    tierLabel={renderTierLabel(tool)}
                  />
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function FragmentRow({
  tool,
  isOpen,
  onToggle,
  tierLabel,
}: {
  tool: McpToolSpec;
  isOpen: boolean;
  onToggle: () => void;
  tierLabel: React.ReactNode;
}) {
  return (
    <>
      <tr onClick={onToggle} className="hover:bg-slate-50 transition-colors cursor-pointer">
        <td className="py-3.5 pl-5 pr-3 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
          <span className="inline-flex items-center gap-2">
            {isOpen ? (
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
            )}
            {tool.name}
          </span>
        </td>
        <td className="py-3.5 px-3 whitespace-nowrap">{tierLabel}</td>
        <td className="py-3.5 px-3 font-mono text-xs text-slate-600 whitespace-nowrap">{tool.scope}</td>
        <td className="py-3.5 pl-3 pr-5 text-xs text-slate-600">{tool.escalationRule}</td>
      </tr>
      {isOpen && (
        <tr className="bg-slate-50/70">
          <td colSpan={4} className="px-10 py-4 space-y-3 border-t border-slate-100">
            <p className="text-xs text-slate-700 leading-relaxed">{tool.description}</p>
            {tool.parameters.length === 0 ? (
              <p className="text-xs text-slate-500">No parameters accepted. Unknown fields are rejected.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead>
                    <tr className="text-slate-500 border-b border-slate-200">
                      <th className="py-1.5 pr-4 font-medium">Parameter</th>
                      <th className="py-1.5 pr-4 font-medium">Type</th>
                      <th className="py-1.5 pr-4 font-medium">Required</th>
                      <th className="py-1.5 font-medium">Constraint</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/60">
                    {tool.parameters.map((param) => (
                      <tr key={param.name}>
                        <td className="py-1.5 pr-4 font-mono text-slate-800">{param.name}</td>
                        <td className="py-1.5 pr-4 font-mono text-slate-600">{param.type}</td>
                        <td className="py-1.5 pr-4 text-slate-700">{param.required ? 'Yes' : 'No'}</td>
                        <td className="py-1.5 text-slate-600">{param.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-xs text-slate-400 font-mono">{tool.sourceFile}</p>
          </td>
        </tr>
      )}
    </>
  );
}
