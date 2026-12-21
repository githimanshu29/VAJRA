'use client';

import type { PiiFinding } from '@vajra/shared-types';
import { useState, type ReactNode } from 'react';

interface AcetateRedactionViewProps {
  readonly originalText: string;
  readonly findings: readonly PiiFinding[];
}

function activeObfuscationLabels(finding: PiiFinding): string[] {
  const obf = finding.obfuscation;
  if (!obf) return [];
  const labels: string[] = [];
  if (obf.zeroWidthCharacter) labels.push('zero-width');
  if (obf.bidiControl) labels.push('bidi-control');
  if (obf.mixedScript) labels.push('mixed-script');
  if (obf.mixedDigitScripts) labels.push('mixed-digit-scripts');
  if (obf.homoglyphDetected) labels.push('homoglyph');
  if (obf.fullwidthNormalization) labels.push('fullwidth-info');
  return labels;
}

/**
 * Physical acetate redaction bar preview.
 * Actionable PII spans render as solid ink bars; clicking/toggling reveals ONLY
 * entity type, confidence tier, validation status, obfuscation signals, and UTF-16 range.
 */
export function AcetateRedactionView({ originalText, findings }: AcetateRedactionViewProps) {
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  const sorted = [...findings].sort((a, b) => a.start - b.start);
  const parts: ReactNode[] = [];
  let cursor = 0;

  for (let i = 0; i < sorted.length; i += 1) {
    const f = sorted[i];
    if (!f || f.start < cursor || f.end > originalText.length) continue;
    if (f.start > cursor) {
      parts.push(<span key={`t-${String(cursor)}`}>{originalText.slice(cursor, f.start)}</span>);
    }

    const isRevealed = selectedIdx === i;
    const isActionable = f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable';
    if (isActionable) {
      parts.push(
        <button
          key={`f-${String(i)}`}
          type="button"
          data-revealed={isRevealed ? 'true' : 'false'}
          onClick={() => {
            setSelectedIdx(isRevealed ? null : i);
          }}
          className="acetate-bar"
          aria-expanded={isRevealed}
          aria-label={`Redacted ${f.entityType} span ${String(f.start)} to ${String(f.end)}`}
        >
          {isRevealed
            ? `${f.entityType} [${String(f.start)}..${String(f.end)})`
            : '\u2588'.repeat(Math.min(10, Math.max(4, f.end - f.start)))}
        </button>,
      );
    } else {
      parts.push(
        <button
          key={`p-${String(i)}`}
          type="button"
          onClick={() => {
            setSelectedIdx(isRevealed ? null : i);
          }}
          className="mx-0.5 inline-flex items-center rounded-[2px] border border-dashed border-ochre bg-ochre-soft/70 px-1 text-xs font-medium text-ochre"
        >
          {f.entityType} (possible)
        </button>,
      );
    }

    cursor = f.end;
  }

  if (cursor < originalText.length) {
    parts.push(<span key="tail">{originalText.slice(cursor)}</span>);
  }

  const active = selectedIdx !== null ? sorted[selectedIdx] : undefined;
  const obfLabels = active ? activeObfuscationLabels(active) : [];

  return (
    <div className="space-y-2.5">
      <div className="min-h-[48px] rounded-[2px] border border-rule bg-paper px-3.5 py-3 text-[15px] leading-relaxed text-ink">
        {originalText.length === 0 ? (
          <span className="text-ink-tertiary">No prompt entered.</span>
        ) : (
          parts
        )}
      </div>

      {active ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border border-rule bg-sheet px-3.5 py-2 text-xs">
          <span className="font-semibold text-ink">{active.entityType}</span>
          <span className="text-ink-secondary">
            tier <strong className="text-ink">{active.confidenceTier}</strong>
          </span>
          <span className="text-ink-secondary">
            validation <strong className="text-ink">{active.validationStatus}</strong>
          </span>
          <span className="text-ink-secondary">
            sensitivity <strong className="text-ink">{active.sensitivity}</strong>
          </span>
          <span className="font-mono text-ink-secondary tabular-nums">
            UTF-16 [{String(active.start)}..{String(active.end)})
          </span>
          <span className="text-ink-secondary tabular-nums">
            score {active.confidence.toFixed(2)}
          </span>
          <span className="font-mono text-ink-tertiary">{active.viewId}</span>
          {obfLabels.length > 0 ? (
            <span className="font-medium text-ochre">signals: {obfLabels.join(', ')}</span>
          ) : (
            <span className="text-malachite">no evasion signal</span>
          )}
        </div>
      ) : sorted.length > 0 ? (
        <p className="text-xs text-ink-secondary">
          Click any solid redaction bar to inspect entity type, validation tier, and UTF-16 offset
          range. Raw PII values are never logged or persisted.
        </p>
      ) : (
        <p className="text-xs text-ink-secondary">No structured PII spans detected locally.</p>
      )}
    </div>
  );
}
