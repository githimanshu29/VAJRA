'use client';

import { useCallback, useEffect, useRef, useState } from 'react';

interface HoldConfirmButtonProps {
  readonly label: string;
  readonly holdingLabel?: string;
  readonly tone?: 'oxblood' | 'cobalt';
  readonly disabled?: boolean;
  readonly durationMs?: number;
  readonly onConfirm: () => void;
  readonly className?: string;
}

/**
 * Tactile hold-to-confirm control using a linear CSS clip-path sweep.
 * Prevents accidental clicks on irreversible actions (Reject approval, Queue erasure).
 */
export function HoldConfirmButton({
  label,
  holdingLabel = 'Keep holding to confirm',
  tone = 'oxblood',
  disabled = false,
  durationMs = 1200,
  onConfirm,
  className = '',
}: HoldConfirmButtonProps) {
  const [holding, setHolding] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const confirmedRef = useRef(false);

  const cancelHold = useCallback(() => {
    setHolding(false);
    confirmedRef.current = false;
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const startHold = useCallback(() => {
    if (disabled || holding) return;
    confirmedRef.current = false;
    setHolding(true);
    timerRef.current = setTimeout(() => {
      confirmedRef.current = true;
      setHolding(false);
      timerRef.current = null;
      onConfirm();
    }, durationMs);
  }, [disabled, durationMs, holding, onConfirm]);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, []);

  const borderClass =
    tone === 'oxblood'
      ? 'border-oxblood text-oxblood bg-sheet'
      : 'border-cobalt text-cobalt bg-sheet';
  const fillClass =
    tone === 'oxblood' ? 'bg-oxblood text-white' : 'bg-cobalt text-[var(--seal-cobalt-ink)]';

  return (
    <button
      type="button"
      disabled={disabled}
      onPointerDown={(e) => {
        if (e.button !== 0 && e.pointerType === 'mouse') return;
        startHold();
      }}
      onPointerUp={cancelHold}
      onPointerLeave={cancelHold}
      onPointerCancel={cancelHold}
      onKeyDown={(e) => {
        if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) {
          e.preventDefault();
          startHold();
        }
      }}
      onKeyUp={(e) => {
        if (e.key === ' ' || e.key === 'Enter') {
          e.preventDefault();
          if (!confirmedRef.current) cancelHold();
        }
      }}
      aria-label={`${label} (press and hold for ${(durationMs / 1000).toFixed(1)} seconds)`}
      className={`vajra-press relative inline-flex select-none items-center justify-center overflow-hidden rounded-[3px] border px-4 py-2 text-sm font-semibold disabled:cursor-not-allowed disabled:opacity-50 ${borderClass} ${className}`}
    >
      <span className="relative z-10">{holding ? holdingLabel : label}</span>
      <span
        aria-hidden="true"
        data-holding={holding ? 'true' : 'false'}
        style={{
          transitionDuration: holding ? `${String(durationMs)}ms` : '200ms',
        }}
        className={`hold-sweep pointer-events-none absolute inset-0 z-20 flex items-center justify-center ${fillClass}`}
      >
        {holding ? holdingLabel : label}
      </span>
    </button>
  );
}
