'use client';
import { useState, useRef } from 'react';
export function CopyAction({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [status, set] = useState('');
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      set('Copied');
    } catch {
      set('Copy failed');
    }
    window.setTimeout(() => {
      set('');
    }, 1800);
  }
  return (
    <button type="button" className="outline" onClick={copy} aria-live="polite">
      {status || label}
    </button>
  );
}
export function Confirm({
  label,
  context,
  disabled,
  onConfirm,
}: {
  label: string;
  context: string;
  disabled: boolean;
  onConfirm: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  return (
    <>
      <button
        type="button"
        className="outline danger"
        disabled={disabled}
        onClick={() => ref.current?.showModal()}
      >
        {label}
      </button>
      <dialog ref={ref} aria-label={label}>
        <div className="stack">
          <h3>{label}?</h3>
          <p>{context}</p>
          <div className="actions">
            <button type="button" className="outline" onClick={() => ref.current?.close()}>
              Cancel
            </button>
            <button
              type="button"
              className="primary destructive"
              disabled={disabled}
              onClick={() => {
                ref.current?.close();
                onConfirm();
              }}
            >
              Confirm {label.toLowerCase()}
            </button>
          </div>
        </div>
      </dialog>
    </>
  );
}
