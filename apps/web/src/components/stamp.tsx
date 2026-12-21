import type { ReactNode } from 'react';

export type StampTone = 'neutral' | 'cobalt' | 'malachite' | 'ochre' | 'oxblood';

const TONE_CLASSES: Record<StampTone, string> = {
  neutral: 'border-rule-strong bg-rail text-ink-secondary',
  cobalt: 'border-cobalt bg-cobalt-soft text-cobalt',
  malachite: 'border-malachite bg-malachite-soft text-malachite',
  ochre: 'border-ochre bg-ochre-soft text-ochre',
  oxblood: 'border-oxblood bg-oxblood-soft text-oxblood',
};

export function Stamp({
  children,
  tone = 'neutral',
  mono = false,
}: {
  readonly children: ReactNode;
  readonly tone?: StampTone;
  readonly mono?: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-[2px] border px-2 py-0.5 text-xs font-semibold leading-tight tracking-[0.02em] ${TONE_CLASSES[tone]} ${mono ? 'font-mono' : ''}`}
    >
      {children}
    </span>
  );
}

export function decisionTone(decision: string | null | undefined): StampTone {
  switch (decision) {
    case 'ALLOW_UNMODIFIED':
      return 'neutral';
    case 'ALLOW_REDACTED':
      return 'malachite';
    case 'REQUIRE_HUMAN_APPROVAL':
    case 'pending_approval':
      return 'ochre';
    case 'BLOCK':
    case 'blocked':
      return 'oxblood';
    default:
      return 'neutral';
  }
}

export function providerStatusTone(status: string): StampTone {
  switch (status) {
    case 'available':
      return 'malachite';
    case 'cooldown':
      return 'ochre';
    default:
      return 'neutral';
  }
}

export function deletionStatusTone(status: string): StampTone {
  switch (status) {
    case 'completed':
      return 'malachite';
    case 'running':
    case 'queued':
      return 'cobalt';
    case 'partial':
      return 'ochre';
    case 'failed':
    case 'dead_letter':
      return 'oxblood';
    default:
      return 'neutral';
  }
}
