'use client';

import { useMutation } from '@tanstack/react-query';
import {
  chatCompletionResponseSchema,
  pendingApprovalResponseSchema,
  type PreferredProvider,
} from '@vajra/shared-types';
import Link from 'next/link';
import { useState } from 'react';
import { CopyAction } from '@/components/controls';
import { useRole } from '@/components/console-shell';
import { inspect, samples, decisions } from '@/lib/samples';
import type { DeskPipelineResponse } from '@/lib/ui-types';

const PURPOSES = ['kyc_support', 'customer_support', 'policy_qa', 'general_chat'] as const;

interface ErrorBodyShape {
  readonly error?: {
    readonly code?: string;
    readonly message?: string;
    readonly ruleIds?: readonly string[];
  };
}

export default function DeskPage() {
  const [prompt, setPrompt] = useState<string>(samples[0][1]);
  const [provider, setProvider] = useState<PreferredProvider>('auto');
  const [purpose, setPurpose] = useState<string>('kyc_support');
  const [allowFallback, setAllowFallback] = useState<boolean>(true);
  const [idempotencyKey, setIdempotencyKey] = useState<string>('');
  const [approvalToken, setApprovalToken] = useState<string>('');
  const [optionsOpen, setOptionsOpen] = useState<boolean>(false);

  const [result, setResult] = useState<DeskPipelineResponse | null>(null);
  const [dirtySinceSend, setDirtySinceSend] = useState<boolean>(false);
  const [networkError, setNetworkError] = useState<string | null>(null);
  const canSend = useRole() === 'admin';
  const localPreview = inspect(prompt, purpose);
  const sendMutation = useMutation({
    mutationFn: async () => {
      const res = await fetch('/api/vajra/chat', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          request: {
            model: 'auto',
            messages: [{ role: 'user', content: prompt }],
            metadata: {
              purpose,
              preferredProvider: provider,
              allowProviderFallback: allowFallback,
            },
          },
          ...(idempotencyKey.trim().length > 0 ? { idempotencyKey: idempotencyKey.trim() } : {}),
          ...(approvalToken.trim().length > 0 ? { approvalToken: approvalToken.trim() } : {}),
        }),
      });
      const json: unknown = await res.json().catch(() => null);
      if (!res.ok) {
        const err = json as ErrorBodyShape | null;
        throw new Error(
          err?.error?.message ?? `Gateway request failed (HTTP ${String(res.status)}).`,
        );
      }
      return json as DeskPipelineResponse;
    },
    onMutate: () => {
      setNetworkError(null);
    },
    onSuccess: (payload) => {
      setResult(payload);
      setDirtySinceSend(false);
      setApprovalToken('');
    },
    onError: (err) => {
      setNetworkError(err instanceof Error ? err.message : 'Unable to reach BFF.');
    },
  });

  const activeResult = !networkError && !sendMutation.isPending && !dirtySinceSend ? result : null;
  const parsedCompletion =
    activeResult?.ok && activeResult.body
      ? chatCompletionResponseSchema.safeParse(activeResult.body)
      : null;
  const parsedPending =
    activeResult && activeResult.httpStatus === 202 && activeResult.body
      ? pendingApprovalResponseSchema.safeParse(activeResult.body)
      : null;
  const apiError =
    activeResult && !activeResult.ok && activeResult.httpStatus !== 202 && activeResult.body
      ? (activeResult.body as ErrorBodyShape).error
      : null;

  const reviewId = parsedPending?.success
    ? (activeResult?.headers.requestId ?? parsedPending.data.requestId)
    : null;
  const mutateDraft = () => {
    setDirtySinceSend(true);
    setNetworkError(null);
  };
  const pending = sendMutation.isPending;
  const preview = localPreview?.decision;
  return (
    <>
      <h1>Request desk</h1>
      <p>Check your draft locally. Sending it runs a live request through Sentinel.</p>
      <div className="split">
        <form
          className="sheet stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (canSend && prompt.trim() && !pending) sendMutation.mutate();
          }}
          onChange={mutateDraft}
        >
          <fieldset disabled={pending} className="stack">
            <label>
              Load a sample
              <select
                value={samples.findIndex((s) => s[1] === prompt)}
                onChange={(e) => {
                  setPrompt(samples[Number(e.target.value)]?.[1] ?? '');
                  setApprovalToken('');
                }}
              >
                <option value={-1}>Custom</option>
                {samples.map(([key], i) => (
                  <option key={key} value={i}>
                    {key}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Message
              <textarea
                rows={4}
                spellCheck={false}
                value={prompt}
                onChange={(e) => {
                  setPrompt(e.target.value);
                  setApprovalToken('');
                }}
                required
              />
            </label>
            <div className="pair">
              <label>
                Purpose
                <select
                  value={purpose}
                  onChange={(e) => {
                    setPurpose(e.target.value);
                  }}
                >
                  {PURPOSES.map((p) => (
                    <option key={p}>{p}</option>
                  ))}
                </select>
              </label>
              <label>
                Provider
                <select
                  value={provider}
                  onChange={(e) => {
                    setProvider(e.target.value);
                  }}
                >
                  <option value="auto">Policy order</option>
                  <option>groq</option>
                  <option>gemini</option>
                </select>
              </label>
            </div>
            <button
              type="button"
              aria-expanded={optionsOpen}
              onClick={() => {
                setOptionsOpen(!optionsOpen);
              }}
            >
              Routing &amp; approval {optionsOpen ? '−' : '+'}
            </button>
            {optionsOpen ? (
              <div className="stack">
                <label>
                  <input
                    type="checkbox"
                    checked={allowFallback}
                    onChange={(e) => {
                      setAllowFallback(e.target.checked);
                    }}
                  />{' '}
                  Allow policy fallback
                </label>
                <label>
                  Idempotency key
                  <input
                    value={idempotencyKey}
                    onChange={(e) => {
                      setIdempotencyKey(e.target.value);
                    }}
                  />
                </label>
                <label>
                  Single-use approval token
                  <input
                    type="password"
                    autoComplete="off"
                    value={approvalToken}
                    onChange={(e) => {
                      setApprovalToken(e.target.value);
                    }}
                  />
                </label>
              </div>
            ) : null}
            <button
              type="submit"
              className="primary"
              disabled={!canSend || pending || !prompt.trim()}
            >
              {pending ? 'Sending…' : 'Send live request'}
            </button>
            {!canSend ? <p>Only admins can send requests.</p> : null}
          </fieldset>
        </form>
        <div className="stack">
          <section className="sheet stack" aria-live="polite">
            <small>Live response</small>
            {pending ? (
              <h3>Waiting for Sentinel…</h3>
            ) : networkError ? (
              <p role="alert">{networkError}</p>
            ) : activeResult ? (
              <>
                <h3>
                  {activeResult.httpStatus} ·{' '}
                  {reviewId
                    ? 'Awaiting approval'
                    : activeResult.ok
                      ? 'Completed'
                      : (apiError?.code ?? 'Request failed')}
                </h3>
                {reviewId ? (
                  <Link
                    className="primary"
                    href={'/approvals?requestId=' + encodeURIComponent(reviewId)}
                  >
                    Review request ↗
                  </Link>
                ) : null}
                {apiError?.message ? <p>{apiError.message}</p> : null}
                {parsedCompletion?.success ? (
                  <p className="pre">{parsedCompletion.data.choices[0]?.message.content}</p>
                ) : null}
                <small>
                  {activeResult.headers.provider ?? 'No provider reported'} ·{' '}
                  {activeResult.durationMs} ms
                </small>
                <details>
                  <summary>Response details</summary>
                  <dl>
                    {Object.entries(activeResult.headers).map(([key, value]) => (
                      <div key={key} className="row">
                        <dt>{key}</dt>
                        <dd>
                          <code>{String(value ?? '—')}</code>
                        </dd>
                      </div>
                    ))}
                  </dl>
                </details>
                {activeResult.headers.requestId ? (
                  <CopyAction label="Copy request ID" value={activeResult.headers.requestId} />
                ) : null}
                {activeResult.headers.decisionId ? (
                  <CopyAction label="Copy decision ID" value={activeResult.headers.decisionId} />
                ) : null}
              </>
            ) : (
              <p>No response for this draft.</p>
            )}
          </section>
          <section className="sheet stack">
            <small>Local preview</small>
            {preview ? (
              <>
                <h3 data-decision={preview}>{decisions[preview]}</h3>
                {preview === 'ALLOW_REDACTED' || preview === 'ALLOW_UNMODIFIED' ? (
                  <p className="pre">{localPreview.masked}</p>
                ) : (
                  <p>Preview withheld.</p>
                )}
                <code>
                  {localPreview.ruleIds.join(' · ')}
                  <br />
                  {localPreview.findings
                    .map((f) => f.entityType + ' · ' + f.confidenceTier)
                    .join(', ')}
                </code>
              </>
            ) : (
              <p>
                {prompt.trim() ? 'Could not inspect this draft.' : 'Enter a message to inspect.'}
              </p>
            )}
          </section>
        </div>
      </div>
    </>
  );
}
