'use client';

import { X } from 'lucide-react';
import { useEffect, type ReactNode } from 'react';

interface InspectorSheetProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly title: string;
  readonly subtitle?: string;
  readonly children: ReactNode;
}

/**
 * Right-hand architectural inspection sheet (flat 1px rule boundary, no modal card stack).
 */
export function InspectorSheet({ open, onClose, title, subtitle, children }: InspectorSheetProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <button
        type="button"
        aria-label="Close inspector"
        onClick={onClose}
        className="vajra-sheet-backdrop fixed inset-0 bg-[#162028]/30"
      />
      <div
        data-state="open"
        className="vajra-sheet-panel relative z-10 flex h-full w-full max-w-[520px] flex-col border-l border-rule-strong bg-sheet"
      >
        <div className="flex items-start justify-between gap-4 border-b border-rule px-6 py-4">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-ink">{title}</h2>
            {subtitle ? <p className="mt-0.5 text-xs text-ink-secondary">{subtitle}</p> : null}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close panel"
            className="vajra-press inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-[3px] border border-rule bg-paper text-ink-secondary hover:text-ink"
          >
            <X className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-6 py-5">{children}</div>
      </div>
    </div>
  );
}
