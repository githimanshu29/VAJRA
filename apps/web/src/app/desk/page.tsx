'use client';

import { useGSAP } from '@gsap/react';
import { useMutation } from '@tanstack/react-query';
import {
  chatCompletionResponseSchema,
  pendingApprovalResponseSchema,
  type PreferredProvider,
} from '@vajra/shared-types';
import gsap from 'gsap';
import { KeyRound, Send } from 'lucide-react';
import Link from 'next/link';
import { useRef, useState } from 'react';
import { AcetateRedactionView } from '@/components/acetate-redaction-view';
import { NoticeBanner } from '@/components/notice-banner';
import { decisionTone, Stamp } from '@/components/stamp';
import type { DeskPipelineResponse } from '@/lib/ui-types';

gsap.registerPlugin(useGSAP);

const QUICK_FIXTURES = [
  {
    id: 'pan',
    label: 'PAN',
    prompt: 'Verify PAN ABCPZ1234K for account onboarding.',
  },
  {
    id: 'devanagari',
    label: 'Devanagari',
    prompt: 'मेरा नंबर ९८७६५४३२१० है',
  },
  {
    id: 'aadhaar',
    label: 'Aadhaar',
    prompt: 'Customer Aadhaar is 2345 6789 0124 for verification.',
  },
  {
    id: 'zwsp',
    label: 'ZWSP Obf',
    prompt: 'PAN is ABC\u200BPZ1234K please check.',
  },
  {
    id: 'invoice',
    label: 'Invoice A18',
    prompt: 'Invoice INV-2026-440281 status check only.',
  },
] as const;

const PURPOSES = ['kyc_support', 'customer_support', 'policy_qa', 'general_chat'] as const;

interface TraceStage {
  readonly id: string;
  readonly label: string;
  readonly detail: string;
  readonly status: 'ok' | 'warn' | 'block' | 'skip' | 'idle';
}

function buildTraceStages(result: DeskPipelineResponse | null): TraceStage[] {
  if (!result) {
    return [
      { id: 'inspect', label: 'Inspect', detail: 'waiting', status: 'idle' },
      { id: 'warden', label: 'Warden', detail: 'waiting', status: 'idle' },
      { id: 'vault', label: 'Vault', detail: 'waiting', status: 'idle' },
      { id: 'egress', label: 'Egress', detail: 'waiting', status: 'idle' },
      { id: 'provider', label: 'Provider', detail: 'waiting', status: 'idle' },
      { id: 'output', label: 'Output DLP', detail: 'waiting', status: 'idle' },
    ];
  }

  const dec = result.localInspection.localWardenDecision;
  const blocked = result.httpStatus === 403 || dec === 'BLOCK';
  const held = result.httpStatus === 202 || dec === 'REQUIRE_HUMAN_APPROVAL';
  const errored = result.httpStatus >= 500;

  return [
    {
      id: 'inspect',
      label: 'Inspect',
      detail: `${result.localInspection.localInspectMs.toFixed(1)} ms`,
      status: result.localInspection.obfuscationDetected ? 'warn' : 'ok',
    },
    {
      id: 'warden',
      label: 'Warden',
      detail: dec,
      status: blocked ? 'block' : held ? 'warn' : 'ok',
    },
    {
      id: 'vault',
      label: 'Vault',
      detail: result.headers.inputRedacted
        ? 'mask applied'
        : blocked || held
          ? 'not reached'
          : 'none needed',
      status: result.headers.inputRedacted ? 'ok' : blocked || held ? 'skip' : 'ok',
    },
    {
      id: 'egress',
      label: 'Egress',
      detail: blocked || held ? 'stopped' : errored ? 'check failed' : '0 residual',
      status: blocked ? 'block' : held ? 'skip' : errored ? 'warn' : 'ok',
    },
    {
      id: 'provider',
      label: 'Provider',
      detail: result.headers.provider
        ? `${result.headers.provider} (${result.headers.fallbackUsed ? 'fb' : '0 fb'})`
        : blocked || held
          ? '0 calls'
          : `HTTP ${String(result.httpStatus)}`,
      status: blocked || held ? 'skip' : result.ok ? 'ok' : 'block',
    },
    {
      id: 'output',
      label: 'Output DLP',
      detail: result.headers.outputRedacted ? 'output masked' : result.ok ? 'clean' : 'not reached',
      status: result.ok ? (result.headers.outputRedacted ? 'warn' : 'ok') : 'skip',
    },
  ];
}

function stageToneClass(status: TraceStage['status']): string {
  switch (status) {
    case 'ok':
      return 'text-malachite';
    case 'warn':
      return 'text-ochre';
    case 'block':
      return 'text-oxblood';
    default:
      return 'text-ink-tertiary';
  }
}

export default function DeskPage() {
  const [prompt, setPrompt] = useState<string>(QUICK_FIXTURES[1].prompt);
  const [preferredProvider, setPreferredProvider] = useState<PreferredProvider>('auto');
  const [purpose, setPurpose] = useState<string>('kyc_support');
  const [allowFallback, setAllowFallback] = useState<boolean>(true);
  const [approvalToken, setApprovalToken] = useState<string>('');
  const [showTokenInput, setShowTokenInput] = useState<boolean>(false);
  const [result, setResult] = useState<DeskPipelineResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [traceRunCount, setTraceRunCount] = useState<number>(0);

  const traceContainerRef = useRef<HTMLDivElement | null>(null);

  const sendMutation = useMutation({
    mutationFn: async () => {
      const trimmed = prompt.trim();
      if (trimmed.length === 0) {
        throw new Error('Enter a synthetic prompt before sending.');
      }

      const res = await fetch('/api/vajra/chat', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          request: {
            model: 'vajra-gateway',
            messages: [{ role: 'user', content: prompt }],
            metadata: {
              purpose,
              preferredProvider,
              allowProviderFallback: allowFallback,
            },
          },
          ...(approvalToken.trim().length > 0 ? { approvalToken: approvalToken.trim() } : {}),
        }),
      });

      const json: unknown = await res.json();
      if (!res.ok) {
        const err = json as { error?: { message?: string } };
        throw new Error(err.error?.message ?? `Request failed (HTTP ${String(res.status)}).`);
      }
      return json as DeskPipelineResponse;
    },
    onSuccess: (payload) => {
      setErrorMsg(null);
      setResult(payload);
      setTraceRunCount((c) => c + 1);
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to send prompt.');
    },
  });

  // Signature GSAP Moment #1: Stamp each real pipeline stage cleanly on submit response.
  useGSAP(
    () => {
      if (traceRunCount === 0 || !traceContainerRef.current) return;
      const mm = gsap.matchMedia();
      mm.add('(prefers-reduced-motion: no-preference)', () => {
        const rows = traceContainerRef.current?.querySelectorAll('.trace-stage-row');
        if (!rows || rows.length === 0) return;
        gsap.fromTo(
          rows,
          { x: -10, autoAlpha: 0.25 },
          {
            x: 0,
            autoAlpha: 1,
            duration: 0.28,
            stagger: 0.055,
            ease: 'power2.out',
            clearProps: 'transform',
          },
        );
      });
      return () => {
        mm.revert();
      };
    },
    { scope: traceContainerRef, dependencies: [traceRunCount] },
  );

  const stages = buildTraceStages(result);

  const parsedCompletion =
    result && result.ok && result.httpStatus === 200
      ? chatCompletionResponseSchema.safeParse(result.body)
      : null;
  const parsedPending =
    result && result.httpStatus === 202
      ? pendingApprovalResponseSchema.safeParse(result.body)
      : null;
  const replyText = parsedCompletion?.success
    ? (parsedCompletion.data.choices[0]?.message.content ?? '')
    : null;
  const apiErrorBody =
    result && !result.ok
      ? ((result.body as { error?: { code?: string; message?: string; ruleIds?: string[] } } | null)
          ?.error ?? null)
      : null;

  return (
    <div className="mx-auto max-w-[1240px] space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-rule pb-4">
        <div>
          <h1 className="text-[22px] font-semibold tracking-[-0.015em] text-ink">Test a prompt</h1>
          <p className="mt-1 max-w-[68ch] text-sm text-ink-secondary">
            Send synthetic prompts through Sentinel via the server-side BFF proxy. API keys stay
            strictly on the server and raw prompts are never saved in browser storage.
          </p>
        </div>
        {result ? (
          <Stamp tone={decisionTone(result.localInspection.localWardenDecision)}>
            HTTP {String(result.httpStatus)} / {result.localInspection.localWardenDecision}
          </Stamp>
        ) : null}
      </div>

      <div className="grid gap-8 lg:grid-cols-[minmax(0,1.45fr)_minmax(320px,1fr)]">
        {/* Left column: composer & acetate preview */}
        <section className="min-w-0 space-y-5">
          {/* Provider / Purpose / Fallback row */}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3 border-b border-rule pb-4 text-sm">
            <div className="flex items-center gap-2">
              <span className="text-xs font-medium text-ink-secondary">Provider</span>
              <div className="inline-flex border border-rule-strong bg-sheet p-0.5">
                {(['auto', 'groq', 'gemini'] as const).map((id) => {
                  const active = preferredProvider === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => {
                        setPreferredProvider(id);
                      }}
                      className={`vajra-press rounded-[2px] px-2.5 py-1 text-xs font-medium capitalize ${
                        active
                          ? 'bg-cobalt text-[var(--seal-cobalt-ink)]'
                          : 'text-ink-secondary hover:text-ink'
                      }`}
                    >
                      {id}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <label htmlFor="desk-purpose" className="text-xs font-medium text-ink-secondary">
                Purpose
              </label>
              <select
                id="desk-purpose"
                value={purpose}
                onChange={(e) => {
                  setPurpose(e.target.value);
                }}
                className="rounded-[2px] border border-rule-strong bg-sheet px-2.5 py-1 text-xs text-ink"
              >
                {PURPOSES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>

            <label className="flex cursor-pointer items-center gap-2 text-xs text-ink-secondary">
              <input
                type="checkbox"
                checked={allowFallback}
                onChange={(e) => {
                  setAllowFallback(e.target.checked);
                }}
                className="h-3.5 w-3.5 accent-[var(--seal-cobalt)]"
              />
              <span>Fallback</span>
            </label>

            <button
              type="button"
              onClick={() => {
                setShowTokenInput((v) => !v);
              }}
              className="ml-auto inline-flex items-center gap-1.5 text-xs font-medium text-cobalt hover:underline"
            >
              <KeyRound className="h-3.5 w-3.5" strokeWidth={1.5} />
              <span>{showTokenInput ? 'Hide approval token' : 'Attach approval token'}</span>
            </button>
          </div>

          {showTokenInput ? (
            <div className="space-y-1">
              <label
                htmlFor="desk-approval-token"
                className="block text-xs font-medium text-ink-secondary"
              >
                One-time Ed25519 token (<code className="font-mono">x-vajra-approval-token</code>)
              </label>
              <input
                id="desk-approval-token"
                type="password"
                value={approvalToken}
                onChange={(e) => {
                  setApprovalToken(e.target.value);
                }}
                placeholder="Paste token minted in Queue"
                className="w-full rounded-[2px] border border-rule-strong bg-sheet px-3 py-2 font-mono text-xs text-ink"
              />
            </div>
          ) : null}

          {/* Synthetic fixtures */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-ink-tertiary">Quick synthetic fixtures</span>
            {QUICK_FIXTURES.map((fx) => (
              <button
                key={fx.id}
                type="button"
                onClick={() => {
                  setPrompt(fx.prompt);
                }}
                className="vajra-press rounded-[2px] border border-rule bg-sheet px-2.5 py-1 text-xs font-medium text-ink hover:border-rule-strong"
              >
                {fx.label}
              </button>
            ))}
          </div>

          {/* Prompt textarea */}
          <div className="space-y-2">
            <label htmlFor="desk-prompt" className="sr-only">
              Synthetic prompt
            </label>
            <textarea
              id="desk-prompt"
              rows={5}
              value={prompt}
              onChange={(e) => {
                setPrompt(e.target.value);
              }}
              className="w-full resize-y rounded-[2px] border border-rule-strong bg-sheet px-4 py-3 text-[15px] leading-relaxed text-ink placeholder:text-ink-tertiary"
              placeholder="Enter synthetic text containing PAN, Devanagari phone, Aadhaar, or clean policy text..."
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <button
                type="button"
                disabled={sendMutation.isPending}
                onClick={() => {
                  sendMutation.mutate();
                }}
                className="vajra-press inline-flex items-center gap-2 rounded-[2px] border border-cobalt bg-cobalt px-4 py-2 text-sm font-semibold text-[var(--seal-cobalt-ink)] disabled:opacity-50"
              >
                <Send className="h-4 w-4" strokeWidth={1.5} />
                <span>{sendMutation.isPending ? 'Routing...' : 'Send through Sentinel'}</span>
              </button>
              <span className="font-mono text-xs text-ink-tertiary tabular-nums">
                {String(prompt.length)} UTF-16 units
              </span>
            </div>
          </div>

          {errorMsg ? (
            <NoticeBanner tone="ochre" title="Gateway request did not complete">
              {errorMsg}
            </NoticeBanner>
          ) : null}

          {parsedPending?.success ? (
            <NoticeBanner tone="ochre" title="Human approval required (HTTP 202)">
              <p className="text-xs">
                Rules: <code className="font-mono">{parsedPending.data.ruleIds.join(', ')}</code>.
                Review privacy-safe metadata in{' '}
                <Link
                  href={`/approvals?requestId=${encodeURIComponent(result?.headers.requestId ?? parsedPending.data.requestId)}`}
                  className="font-semibold text-cobalt underline underline-offset-2"
                >
                  Queue
                </Link>
                .
              </p>
            </NoticeBanner>
          ) : null}

          {apiErrorBody ? (
            <NoticeBanner
              tone="oxblood"
              title={`Blocked / denied: ${apiErrorBody.code ?? `HTTP ${String(result?.httpStatus ?? 0)}`}`}
            >
              <p className="text-xs">{apiErrorBody.message ?? 'Sentinel rejected the request.'}</p>
              {apiErrorBody.ruleIds && apiErrorBody.ruleIds.length > 0 ? (
                <p className="mt-1 font-mono text-[11px] text-ink">
                  rules: {apiErrorBody.ruleIds.join(', ')}
                </p>
              ) : null}
            </NoticeBanner>
          ) : null}

          {/* Acetate Redaction Preview */}
          <div className="space-y-2 border-t border-rule pt-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-ink">
                Masked view sent to vendor (synthetic)
              </h2>
              {result ? (
                <span className="font-mono text-xs text-ink-tertiary">
                  @vajra/pii-engine@{result.localInspection.engineVersion}
                </span>
              ) : null}
            </div>
            {result ? (
              <AcetateRedactionView
                originalText={prompt}
                findings={result.localInspection.findings}
              />
            ) : (
              <div className="border border-dashed border-rule-strong bg-paper px-4 py-5 text-sm text-ink-secondary">
                Send a prompt to inspect real UTF-16 redaction spans from{' '}
                <code className="font-mono text-xs text-ink">@vajra/pii-engine</code>.
              </div>
            )}

            {result &&
            result.localInspection.findings.some((f) => f.entityType === 'IN_PHONE') &&
            !result.localInspection.obfuscationDetected &&
            result.localInspection.localWardenDecision === 'ALLOW_REDACTED' ? (
              <p className="text-xs font-medium text-malachite">
                Native phone numerals detected and redacted on the deterministic fast path with no
                false approval escalation.
              </p>
            ) : null}
          </div>
        </section>

        {/* Right column: GSAP live decision trace + headers + vendor reply */}
        <aside className="min-w-0 space-y-5 border-t border-rule pt-6 lg:border-l lg:border-t-0 lg:pl-7 lg:pt-0">
          <div ref={traceContainerRef} className="space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-ink">Live decision trace</h2>
              {result ? (
                <span className="font-mono text-xs text-ink-secondary tabular-nums">
                  {result.durationMs.toFixed(1)} ms
                </span>
              ) : null}
            </div>

            <ol className="divide-y divide-rule border border-rule bg-sheet">
              {stages.map((stage, idx) => (
                <li
                  key={stage.id}
                  className="trace-stage-row flex items-center justify-between gap-3 px-3.5 py-2.5 text-sm"
                >
                  <div className="flex items-center gap-2.5">
                    <span className="w-4 font-mono text-xs text-ink-tertiary tabular-nums">
                      {String(idx + 1)}.
                    </span>
                    <span className="font-medium text-ink">{stage.label}</span>
                  </div>
                  <span className={`font-mono text-xs font-medium ${stageToneClass(stage.status)}`}>
                    {stage.detail}
                  </span>
                </li>
              ))}
            </ol>
          </div>

          {/* Headers table */}
          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-ink-secondary">Response headers</h3>
            <dl className="divide-y divide-rule border border-rule bg-sheet text-xs">
              {[
                ['decision', result?.localInspection.localWardenDecision ?? '—'],
                ['route', result?.localInspection.localWardenRoute ?? '—'],
                ['provider', result?.headers.provider ?? 'none'],
                ['policy version', result?.headers.providerPolicyVersion ?? '—'],
                ['decisionId', result?.headers.decisionId ?? '—'],
                ['traceId', result?.headers.traceId ?? '—'],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between gap-3 px-3 py-2">
                  <dt className="text-ink-secondary">{k}</dt>
                  <dd className="min-w-0 truncate font-mono text-ink" title={v}>
                    {v}
                  </dd>
                </div>
              ))}
            </dl>
          </div>

          {/* Vendor reply */}
          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-ink-secondary">
              Vendor reply (after Output DLP)
            </h3>
            <div className="min-h-[84px] border border-rule bg-sheet px-3.5 py-3 text-sm leading-relaxed text-ink">
              {replyText !== null ? (
                replyText
              ) : result ? (
                <span className="text-ink-tertiary">No vendor completion emitted.</span>
              ) : (
                <span className="text-ink-tertiary">Awaiting Sentinel response.</span>
              )}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
