import { VERIFIED_TEST_REPORT } from '../data/serverCatalog';

export function TestReportView() {
  const passed = VERIFIED_TEST_REPORT.filter((r) => r.status === 'pass').length;
  const total = VERIFIED_TEST_REPORT.length;
  const totalMs = VERIFIED_TEST_REPORT.reduce((sum, r) => sum + r.durationMs, 0);

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <p className="text-xs font-medium text-teal-700 mb-2">Automated Verification</p>
        <h2 className="text-2xl font-semibold tracking-tight text-slate-900">
          Verified test suite report
        </h2>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-600">
          Executed via <code className="font-mono text-xs text-slate-800">npm --prefix myplan-mcp-server test</code> against an isolated in-memory <code className="font-mono text-xs text-slate-800">FakeMyPlanRepository</code>. Production Firebase was not touched.
        </p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-5">
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Tests passed</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">{passed} / {total}</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Test suites</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">5</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">TypeScript check</p>
          <p className="mt-1 text-2xl font-semibold text-teal-800">Passing</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <p className="text-xs text-slate-500">Total runtime</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">{totalMs.toFixed(1)} ms</p>
        </div>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <h3 className="text-base font-semibold text-slate-900">Test case breakdown</h3>
          <span className="text-xs text-slate-500 tabular-nums">0 failed · 0 skipped</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 pl-5 pr-3">Suite</th>
                <th className="py-3 px-3">Test case</th>
                <th className="py-3 px-3">Result</th>
                <th className="py-3 pl-3 pr-5 text-right">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {VERIFIED_TEST_REPORT.map((row) => (
                <tr key={`${row.suite}-${row.name}`} className="hover:bg-slate-50">
                  <td className="py-3 pl-5 pr-3 font-medium text-slate-700 whitespace-nowrap">{row.suite}</td>
                  <td className="py-3 px-3 text-slate-800">{row.name}</td>
                  <td className="py-3 px-3 whitespace-nowrap font-medium text-teal-800">
                    {row.status === 'pass' ? 'Passed' : 'Failed'}
                  </td>
                  <td className="py-3 pl-3 pr-5 text-right font-mono text-slate-600 tabular-nums whitespace-nowrap">
                    {row.durationMs.toFixed(1)} ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
