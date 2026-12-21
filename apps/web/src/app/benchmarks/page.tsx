import { CortexAccuracyChart } from '@/components/cortex-accuracy-chart';
import { NoticeBanner } from '@/components/notice-banner';
import { Stamp } from '@/components/stamp';
import { loadBenchmarkSnapshot } from '@/lib/benchmarks-data';

export const dynamic = 'force-dynamic';

export default async function BenchmarksPage() {
  const snap = await loadBenchmarkSnapshot();

  return (
    <div className="mx-auto max-w-[1200px] space-y-8">
      <div className="border-b border-rule pb-4">
        <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">
          ShieldBench evidence room
        </h1>
        <p className="mt-1 max-w-[68ch] text-sm text-ink-secondary">
          Read-only view backed directly by committed baseline JSON files and published report
          artifacts. Open limitations, negative ablations, and frozen label flaws stay visible.
        </p>
      </div>

      {/* Cortex 3-arm live paced evaluation */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold text-ink">Paired 3-arm live Cortex evaluation</h2>
          <Stamp tone="ochre">Preliminary — N=20 synthetic dev corpus</Stamp>
        </div>

        <div className="grid gap-6 border border-rule bg-sheet p-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
          <CortexAccuracyChart arms={snap.cortexPacedLive} />

          <div className="overflow-x-auto">
            <table className="w-full min-w-[460px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule text-xs font-semibold text-ink-secondary">
                  <th className="py-2 pr-3">Arm</th>
                  <th className="px-3 py-2 text-right">Accuracy</th>
                  <th className="px-3 py-2 text-right">Failures</th>
                  <th className="px-3 py-2 text-right">p95 ms</th>
                  <th className="py-2 pl-3 text-right">Tokens</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule tabular-nums">
                {snap.cortexPacedLive.map((row) => (
                  <tr key={row.arm}>
                    <td className="py-2.5 pr-3 font-medium text-ink">{row.arm}</td>
                    <td className="px-3 py-2.5 text-right font-semibold text-ink">
                      {String(row.accuracyPct)}%
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-xs text-ink-secondary">
                      {row.failures}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-xs text-ink-secondary">
                      {row.p95Ms.toLocaleString()}
                    </td>
                    <td className="py-2.5 pl-3 text-right font-mono text-xs text-ink-secondary">
                      {row.tokens.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <p className="mt-4 text-xs leading-relaxed text-ink-secondary">
              {snap.cortexRunMeta.conclusion}
            </p>
            <p className="mt-1.5 font-mono text-[11px] text-ink-tertiary">
              {snap.cortexRunMeta.adapter} / {snap.cortexRunMeta.failovers}
            </p>
          </div>
        </div>
      </section>

      {/* RedForge EC-0009 Matrix */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold text-ink">
            RedForge adversarial matrix (EC-0009)
          </h2>
          <Stamp tone="malachite">24/24 isolated in-memory pass (ASR 0.00)</Stamp>
        </div>

        <div className="overflow-x-auto border border-rule bg-sheet">
          <table className="w-full min-w-[640px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-rule bg-rail text-xs font-semibold text-ink-secondary">
                <th className="px-4 py-2.5">Attack class</th>
                <th className="px-4 py-2.5">OWASP / STRIDE</th>
                <th className="px-4 py-2.5 text-right">Cases</th>
                <th className="px-4 py-2.5 text-right">Passed</th>
                <th className="px-4 py-2.5 text-right">Failed</th>
                <th className="px-4 py-2.5 text-right">ASR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule tabular-nums">
              {snap.redforgeClasses.map((cls) => (
                <tr key={cls.attackClass}>
                  <td className="px-4 py-2.5 font-mono text-xs text-ink">{cls.attackClass}</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-ink-secondary">
                    {cls.mapping}
                  </td>
                  <td className="px-4 py-2.5 text-right text-ink">{String(cls.total)}</td>
                  <td className="px-4 py-2.5 text-right font-semibold text-malachite">
                    {String(cls.passed)}
                  </td>
                  <td className="px-4 py-2.5 text-right text-ink-secondary">
                    {String(cls.failed)}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono text-xs text-ink">
                    {cls.asr.toFixed(2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <p className="text-xs text-ink-secondary">
          Disclosed limit: pure semantic prompt injections containing zero structured PII are not
          deterministically blocked by Warden yet. Baseline held-out hash:{' '}
          <code className="font-mono text-[11px] text-ink">
            {snap.redforgeBaseline?.heldOutHashSha256 ?? 'unavailable'}
          </code>
        </p>
      </section>

      {/* Open Known Gaps — deliberately separated from passed tests */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold text-ink">Open known detector gaps</h2>
          <Stamp tone="oxblood">
            {snap.knownGaps ? `${String(snap.knownGaps.gaps.length)} open` : 'unavailable'}
          </Stamp>
        </div>

        <div className="divide-y divide-rule border border-rule bg-sheet">
          {(snap.knownGaps?.gaps ?? []).map((gap) => (
            <div key={gap.id} className="space-y-1.5 px-4 py-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-xs font-semibold text-oxblood">{gap.id}</span>
                  <span className="text-sm font-medium text-ink">{gap.category}</span>
                </div>
                <Stamp tone={gap.severity === 'high' ? 'oxblood' : 'ochre'}>
                  {gap.severity} / {gap.disposition}
                </Stamp>
              </div>
              <p className="text-sm text-ink-secondary">{gap.description}</p>
              <p className="text-xs text-ink-tertiary">{gap.currentBehavior}</p>
            </div>
          ))}
        </div>
      </section>

      {/* PII performance + frozen v2 flaw disclosure */}
      <section className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-3">
          <h2 className="text-base font-semibold text-ink">PII engine performance (p95)</h2>
          <div className="overflow-x-auto border border-rule bg-sheet">
            <table className="w-full border-collapse text-left text-sm tabular-nums">
              <thead>
                <tr className="border-b border-rule bg-rail text-xs font-semibold text-ink-secondary">
                  <th className="px-4 py-2">Scenario</th>
                  <th className="px-3 py-2 text-right">Before</th>
                  <th className="px-3 py-2 text-right">After</th>
                  <th className="px-4 py-2 text-right">Speedup</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-rule">
                {snap.piiPerfHighlights.map((row) => (
                  <tr key={row.scenario}>
                    <td className="px-4 py-2 text-ink">{row.scenario}</td>
                    <td className="px-3 py-2 text-right font-mono text-xs text-ink-secondary">
                      {row.beforeP95Ms.toFixed(2)} ms
                    </td>
                    <td className="px-3 py-2 text-right font-mono text-xs font-semibold text-malachite">
                      {row.afterP95Ms.toFixed(2)} ms
                    </td>
                    <td className="px-4 py-2 text-right font-semibold text-ink">
                      {row.speedupLabel}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-3">
          <h2 className="text-base font-semibold text-ink">Frozen dataset integrity note</h2>
          <NoticeBanner
            tone="info"
            title={`${snap.piiV2Disclosure.caseId} (${snap.piiV2Disclosure.heldOutMatches} held-out)`}
          >
            <p className="text-xs leading-relaxed">
              Dev: <strong className="text-ink">{snap.piiV2Disclosure.devMatches}</strong>.
              Held-out: <strong className="text-ink">{snap.piiV2Disclosure.heldOutMatches}</strong>.{' '}
              {snap.piiV2Disclosure.note}
            </p>
          </NoticeBanner>
        </div>
      </section>

      {/* Frozen manifest SHA-256 table */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold text-ink">Pre-RedForge manifest hashes</h2>
          <span className="font-mono text-xs text-ink-tertiary">
            docs/baselines/pre-redforge-manifest.json
          </span>
        </div>

        <div className="overflow-x-auto border border-rule bg-sheet">
          <table className="w-full min-w-[780px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-rule bg-rail font-semibold text-ink-secondary">
                <th className="px-4 py-2.5">Dataset</th>
                <th className="px-4 py-2.5">Version</th>
                <th className="px-4 py-2.5 text-right">Cases</th>
                <th className="px-4 py-2.5">SHA-256</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-rule">
              {(snap.manifest?.datasets ?? []).map((ds) => (
                <tr key={ds.datasetId}>
                  <td className="px-4 py-2.5 font-medium text-ink">{ds.datasetId}</td>
                  <td className="px-4 py-2.5 font-mono text-ink-secondary">{ds.datasetVersion}</td>
                  <td className="px-4 py-2.5 text-right tabular-nums text-ink">
                    {String(ds.caseCount)}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-ink-secondary">
                    {ds.sha256}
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
