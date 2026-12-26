'use client';
import { useEffect, useRef } from 'react';
import type { mount } from './machine';
import type { DecisionLevel } from '@vajra/shared-types';

export function Press({ decision, step }: { decision?: DecisionLevel; step: number }) {
  const host = useRef<HTMLDivElement>(null);
  const api = useRef<ReturnType<typeof mount> | null>(null);
  const state = useRef({ decision, step });
  useEffect(() => {
    state.current = { decision, step };
    api.current?.print(decision, step);
  }, [decision, step]);
  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const canvas = document.createElement('canvas');
    if (!canvas.getContext('webgl2', { alpha: true, antialias: true })) return;
    let active = true;
    void import('./machine')
      .then(({ mount }) => {
        if (!active) return;
        api.current = mount(el, canvas);
        api.current.print(state.current.decision, state.current.step);
      })
      .catch(() => {
        el.classList.remove('ready');
      });
    return () => {
      active = false;
      api.current?.dispose();
      api.current = null;
    };
  }, []);
  return <div className="press" ref={host} aria-hidden="true" />;
}
