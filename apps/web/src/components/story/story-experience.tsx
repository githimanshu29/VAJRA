'use client';
import {
  ArrowUpRight,
  ArrowRight,
  ArrowLeft,
  LockKeyhole,
  PencilLine,
  RotateCcw,
  Menu,
  X,
  Printer,
} from 'lucide-react';
import Link from 'next/link';
import { useMemo, useRef, useState } from 'react';
import type { CortexArmMetric } from '@/lib/benchmarks-data';
import { Brand } from '@/components/brand';
import { decisions, inspect, samples } from '@/lib/samples';
import { Press } from './press';
import { StoryDiaryChapter } from './story-diary-chapter';

const stages = [
  'Check authority',
  'Anonymize request records',
  'Remove scoped vectors',
  'Delete token mappings',
  'Expire caches',
  'Remove active consent',
];
const metrics = { accuracyPct: 'Matched', p95Ms: 'p95 latency', tokens: 'Tokens' } as const;
const links = [
  ['#read', 'Try a message'],
  ['#limits', 'Blind spots'],
  ['#agents', 'Evidence'],
  ['#diary', 'Ledger'],
  ['#forget', 'Erasure'],
] as const;
const descriptions = [
  'Your request stays readable without the phone number.',
  'The 6 and 5 use a different script. This needs a person to review it.',
  'An Aadhaar match stops the whole message, even if the rest looks ordinary.',
  'The name slipped through. A clean result can still reveal a person.',
];
export function StoryExperience({
  cortexArms,
  cortexDatasetVersion,
  gatewaySummary,
}: {
  cortexArms: readonly CortexArmMetric[];
  cortexDatasetVersion: string;
  gatewaySummary: string;
}) {
  const [step, setStep] = useState(0);
  const [message, setMessage] = useState<string>(samples[0][1]);
  const [draft, setDraft] = useState(message);
  const [editing, setEditing] = useState(false);
  const [open, setOpen] = useState(false);
  const [metric, setMetric] = useState<keyof typeof metrics>('accuracyPct');
  const [count, setCount] = useState(0);
  const [attempts, setAttempts] = useState({ runs: 0, found: 0 });
  const [detail, setDetail] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);
  const result = useMemo(() => inspect(message), [message]);
  const decision = result?.decision;
  const stop = decision === 'BLOCK' || decision === 'REQUIRE_HUMAN_APPROVAL';
  const reason = decision
    ? (descriptions[step] ??
      (decision === 'ALLOW_UNMODIFIED'
        ? 'No rule changed this text. Personal details can still slip through.'
        : decision === 'ALLOW_REDACTED'
          ? 'The preview replaces recognized identifiers.'
          : decision === 'BLOCK'
            ? 'Policy stops the whole message.'
            : 'A person would need to review this request.'))
    : 'Try a shorter sample.';
  const edit = () => {
    setDraft(message);
    setEditing(true);
    requestAnimationFrame(() => input.current?.focus());
  };
  const apply = (i: number, text = samples[i]?.[1] ?? '') => {
    setMessage(text);
    setStep(i);
    setEditing(false);
    setDetail(false);
    if (i < 0 || i > 3) {
      const found = inspect(text)?.findings.length;
      setAttempts((a) => ({ runs: a.runs + 1, found: a.found + Number(Boolean(found)) }));
    }
  };
  const max = metric === 'accuracyPct' ? 100 : Math.max(...cortexArms.map((a) => a[metric]), 1);
  return (
    <>
      <header className="mast wrap">
        <Brand />
        <nav className={open ? 'opened' : ''} aria-label="Story">
          {links.map(([href, name]) => (
            <a
              key={href}
              href={href}
              onClick={() => {
                setOpen(false);
              }}
            >
              {name}
            </a>
          ))}
        </nav>
        <Link href="/desk" className="console-link">
          Open console <ArrowUpRight size={18} />
        </Link>
        <button
          className="menu"
          aria-label={open ? 'Close menu' : 'Open menu'}
          aria-expanded={open}
          onClick={() => {
            setOpen(!open);
          }}
        >
          {open ? <X /> : <Menu />}
        </button>
      </header>
      <main className="wrap">
        <section id="read" className="lead">
          <div className="intro">
            <h1>
              What does AI
              <br /> get to see?
            </h1>
            <p>
              VAJRA checks for personal details before your message reaches AI. Try it with made-up
              data.
            </p>
          </div>
          <div className="compose" id="challenge">
            {editing ? (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (draft.trim()) apply(-1, draft);
                }}
              >
                <label>
                  Use fictional details
                  <textarea
                    ref={input}
                    required
                    rows={3}
                    maxLength={2000}
                    spellCheck={false}
                    autoComplete="off"
                    value={draft}
                    onChange={(e) => {
                      setDraft(e.target.value);
                    }}
                  />
                </label>
                <div className="actions">
                  <button className="primary" disabled={!draft.trim()}>
                    Check message <Printer size={18} />
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEditing(false);
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <>
                <div className="between">
                  <label htmlFor="sample">Your message</label>
                  <select
                    id="sample"
                    value={step}
                    onChange={(e) => {
                      apply(Number(e.target.value));
                    }}
                  >
                    {step < 0 ? <option value="-1">Custom</option> : null}
                    {samples.map(([label], i) => (
                      <option key={label} value={i}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
                <button className="note" onClick={edit} aria-label="Edit message">
                  <span>
                    {step === 0 || step === 1 ? (
                      <>
                        Move my visit to Friday. Call{' '}
                        <mark>९८७{step === 1 ? <b>65</b> : '६५'}४३२१०</mark>.
                      </>
                    ) : (
                      message
                    )}
                  </span>
                  <PencilLine size={19} />
                </button>
              </>
            )}
          </div>
          <div className="model">
            <Press decision={decision} step={step} />
          </div>
          <div className="receipt" aria-live="polite" aria-atomic="true">
            <div className="between">
              <strong data-decision={decision}>
                {decision ? decisions[decision] : 'Unable to inspect'}
              </strong>
              <button
                aria-expanded={detail}
                onClick={() => {
                  setDetail(!detail);
                }}
              >
                {detail ? 'Hide rules' : 'View rules'} {detail ? '−' : '+'}
              </button>
            </div>
            {result && !stop ? (
              <div className="output">
                {result.masked.split(/(\[REDACTED_[A-Z_]+\])/g).map((s, i) =>
                  i % 2 ? (
                    <span key={i} className="redact">
                      <span className="sr-only">{s}</span>
                    </span>
                  ) : (
                    s
                  ),
                )}
              </div>
            ) : null}
            <p>{reason}</p>
            {detail && result ? (
              <div className="rules">
                <code>
                  {decision} · v{result.engineVersion}
                  <br />
                  {result.ruleIds.join(' · ') || 'No triggered rules'}
                  <br />
                  {result.findings.map((f) => f.entityType + ' · ' + f.confidenceTier).join(', ')}
                </code>
                {!stop ? <p>{result.masked}</p> : null}
                <p>Local checks only. No provider request or approval was created.</p>
              </div>
            ) : null}
          </div>
          <div className="controls">
            {!editing ? (
              <div className="actions">
                {step > 0 && step < 4 ? (
                  <button
                    className="outline square"
                    aria-label="Previous example"
                    onClick={() => {
                      apply(step - 1);
                    }}
                  >
                    <ArrowLeft size={19} />
                  </button>
                ) : null}
                <button
                  className="primary"
                  onClick={() => {
                    apply(step >= 0 && step < 3 ? step + 1 : 0);
                  }}
                >
                  {['Change two digits', 'Try an Aadhaar number', 'Try a name'][step] ??
                    'Start again'}
                  {step >= 0 && step < 3 ? <ArrowRight size={19} /> : <RotateCcw size={18} />}
                </button>
              </div>
            ) : null}
            <small>
              <LockKeyhole size={15} /> Runs in your browser. Nothing is sent.
            </small>
            {attempts.runs ? (
              <small>
                {attempts.runs} extra tests · {attempts.found} with detections
              </small>
            ) : null}
          </div>
        </section>
        <section className="chapter" id="limits">
          <div>
            <h2>What slipped through?</h2>
            <p>
              A name can identify someone just as easily as a phone number. These checks cover
              specific patterns. Try a blind spot in the press.
            </p>
          </div>
          <div>
            {[3, 12, 11, 13].map((i) => (
              <a
                className="row"
                href="#read"
                onClick={() => {
                  apply(i);
                }}
                key={i}
              >
                {samples[i]?.[0]}
                <ArrowUpRight />
              </a>
            ))}
          </div>
        </section>
        <section id="agents" className="chapter">
          <div>
            <h2>Would another AI do better?</h2>
            <p>{gatewaySummary}</p>
            <p>
              We then tried 20 synthetic cases with live AI. Four agents matched seven decisions,
              but five of those matches came from fallbacks. Rate limits interrupted the run.
            </p>
            <small>{cortexDatasetVersion}</small>
            <p>
              <a href="/evidence.json" download="vajra-evidence.json">
                Download the results ↓
              </a>
            </p>
          </div>
          <div>
            <div className="actions">
              {(Object.keys(metrics) as (keyof typeof metrics)[]).map((k) => (
                <button
                  key={k}
                  className="outline"
                  aria-pressed={k === metric}
                  onClick={() => {
                    setMetric(k);
                  }}
                >
                  {metrics[k]}
                </button>
              ))}
            </div>
            {cortexArms.map((a) => (
              <div key={a.arm} className="bar">
                <div className="between">
                  <span>{a.arm}</span>
                  <b>
                    {a[metric].toLocaleString('en-IN')}
                    {metric === 'accuracyPct' ? '%' : metric === 'p95Ms' ? ' ms' : ''}
                  </b>
                </div>
                <div>
                  <div style={{ width: String((a[metric] * 100) / max) + '%' }} />
                </div>
                <small>
                  {a.successfulMatches} matched without failure · {a.failures} failed
                </small>
              </div>
            ))}
            <small>
              Latency includes failures. Token counts cover returned usage. These tests can’t
              predict production performance.
            </small>
          </div>
        </section>
        <StoryDiaryChapter />
        <section className="chapter" id="forget">
          <div>
            <h2>Can you take it back?</h2>
            <p>
              Follow an example erasure request through six internal steps. VAJRA can’t confirm
              deletion of copies held by an external provider.
            </p>
            <button
              className="primary"
              onClick={() => {
                setCount(count === 6 ? 0 : count + 1);
              }}
            >
              {count === 6 ? 'Reset example' : 'Next step'} <ArrowRight size={18} />
            </button>
          </div>
          <div>
            <small>Simulation · no records change</small>
            <ol>
              {stages.map((s, i) => (
                <li className="row" key={s}>
                  <span>
                    {i + 1} · {s}
                  </span>
                  <b>{count > i ? 'Done' : 'Pending'}</b>
                </li>
              ))}
            </ol>
            <p>External provider · Unconfirmed</p>
          </div>
        </section>
      </main>
      <footer className="wrap between">
        <Brand />
        <span>Technical prototype</span>
        <Link className="primary" href="/desk">
          Open console <ArrowUpRight size={18} />
        </Link>
      </footer>
    </>
  );
}
