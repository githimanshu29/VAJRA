import { gatewaySummary, loadBenchmarkSnapshot } from '@/lib/benchmarks-data';
import { CopyAction } from '@/components/controls';
export const dynamic = 'force-dynamic';
export default async function BenchmarksPage() {
  const s = await loadBenchmarkSnapshot();
  return (
    <>
      <h1>Benchmarks</h1>
      <p>
        Recorded experiments on synthetic cases. These results don’t predict production performance.
      </p>
      <section className="sheet stack">
        <h3>Gateway decisions</h3>
        <p>{gatewaySummary}</p>
        <a href="/evidence.json" download="vajra-evidence.json">
          Download the results ↓
        </a>
        <h3>Rules and AI agents</h3>
        <small>
          {s.cortexRunMeta.datasetVersion} · 20 cases · {s.cortexRunMeta.executedAt}
        </small>
        {s.cortexPacedLive.map((a) => (
          <div key={a.arm} className="bar">
            <div className="between">
              <b>{a.arm}</b>
              <b>{a.accuracyPct}% matched</b>
            </div>
            <div>
              <div style={{ width: String(a.accuracyPct) + '%' }} />
            </div>
            <small>
              {a.successfulMatches} matched without failure · {a.failures} failures · {a.p95Ms} ms
              p95 · {a.tokens.toLocaleString('en-IN')} tokens
            </small>
          </div>
        ))}
        <p>{s.cortexRunMeta.conclusion}</p>
      </section>
      <section className="sheet stack">
        <h3>Detection limits</h3>
        {s.knownGaps?.gaps.map((g) => (
          <details key={g.id}>
            <summary>
              {g.category} · {g.status}
            </summary>
            <p>
              {g.id} · {g.description}
            </p>
            <p>{g.currentBehavior}</p>
            <p>{g.notes}</p>
          </details>
        )) ?? <p>Gap registry unavailable.</p>}
        <p>
          {s.piiV2Disclosure.caseId} · {s.piiV2Disclosure.heldOutMatches} held-out ·{' '}
          {s.piiV2Disclosure.note}
        </p>
      </section>
      <section className="sheet">
        <h3>RedForge results</h3>
        {s.redforgeClasses.map((r) => (
          <div key={r.attackClass} className="row">
            <div>
              <b>{r.attackClass}</b>
              <small>{r.mapping}</small>
            </div>
            <span>
              {r.passed}/{r.total} passed · {r.failed} failed · ASR {r.asr}
            </span>
          </div>
        ))}
      </section>
      <section className="sheet">
        <h3>Detection latency</h3>
        {s.piiPerfHighlights.map((r) => (
          <div className="row" key={r.scenario}>
            <b>{r.scenario}</b>
            <p>
              p95 {r.beforeP95Ms} → {r.afterP95Ms} ms · {r.speedupLabel}
            </p>
          </div>
        ))}
      </section>
      <section className="sheet stack">
        <h3>Frozen evidence</h3>
        {s.redforgeBaseline ? (
          <>
            <code>{s.redforgeBaseline.heldOutHashSha256}</code>
            <CopyAction value={s.redforgeBaseline.heldOutHashSha256} label="Copy held-out hash" />
          </>
        ) : (
          <p>RedForge baseline unavailable.</p>
        )}
        {s.manifest?.datasets.map((d) => (
          <details key={d.datasetId}>
            <summary>
              {d.datasetId} · {d.caseCount} cases
            </summary>
            <p>
              {d.datasetVersion} · {d.limitations}
            </p>
            <code>{d.sha256}</code>
          </details>
        )) ?? <p>Manifest unavailable.</p>}
      </section>
    </>
  );
}
