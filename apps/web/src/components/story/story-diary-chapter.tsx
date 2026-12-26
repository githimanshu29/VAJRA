'use client';

import type { DecisionLevel } from '@vajra/shared-types';
import { useEffect, useMemo, useState } from 'react';
import { decisions } from '@/lib/samples';

interface SyntheticDiaryEvent {
  readonly seq: number;
  readonly timeLabel: string;
  readonly outcome: DecisionLevel;
  readonly summary: string;
}

const CLEAN_DIARY: readonly SyntheticDiaryEvent[] = [
  {
    seq: 1,
    timeLabel: '10:12',
    outcome: 'ALLOW_UNMODIFIED',
    summary: 'Invoice lookup',
  },
  {
    seq: 2,
    timeLabel: '10:14',
    outcome: 'ALLOW_REDACTED',
    summary: 'Mobile number',
  },
  {
    seq: 3,
    timeLabel: '10:17',
    outcome: 'BLOCK',
    summary: 'Aadhaar',
  },
  {
    seq: 4,
    timeLabel: '10:19',
    outcome: 'REQUIRE_HUMAN_APPROVAL',
    summary: 'Disguised PAN',
  },
  {
    seq: 5,
    timeLabel: '10:24',
    outcome: 'ALLOW_REDACTED',
    summary: 'PAN',
  },
  {
    seq: 6,
    timeLabel: '10:29',
    outcome: 'BLOCK',
    summary: 'Unlisted provider',
  },
] as const;

const ALTERNATIVE_OUTCOME: Readonly<Record<DecisionLevel, DecisionLevel>> = {
  ALLOW_UNMODIFIED: 'BLOCK',
  ALLOW_REDACTED: 'ALLOW_UNMODIFIED',
  REQUIRE_HUMAN_APPROVAL: 'ALLOW_UNMODIFIED',
  BLOCK: 'ALLOW_UNMODIFIED',
};

interface HashedDiaryRow {
  readonly seq: number;
  readonly timeLabel: string;
  readonly outcome: DecisionLevel;
  readonly recordedPrevHash: string;
  readonly expectedPrevHash: string;
  readonly storedEventHash: string;
  readonly recomputedEventHash: string;
  readonly editedHere: boolean;
  readonly brokenChain: boolean;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await window.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function StoryDiaryChapter() {
  const [cleanChain, setCleanChain] = useState<readonly HashedDiaryRow[]>([]);
  const [editedOutcomes, setEditedOutcomes] = useState<Readonly<Record<number, DecisionLevel>>>({});
  const [liveRows, setLiveRows] = useState<readonly HashedDiaryRow[]>([]);

  const [unavailable, setUnavailable] = useState(false);
  useEffect(() => {
    let active = true;
    async function computeInitial() {
      const rows: HashedDiaryRow[] = [];
      let prev = '0'.repeat(64);
      for (const ev of CLEAN_DIARY) {
        const hash = await sha256Hex(`${String(ev.seq)}|${ev.timeLabel}|${ev.outcome}|${prev}`);
        rows.push({
          seq: ev.seq,
          timeLabel: ev.timeLabel,
          outcome: ev.outcome,
          recordedPrevHash: prev,
          expectedPrevHash: prev,
          storedEventHash: hash,
          recomputedEventHash: hash,
          editedHere: false,
          brokenChain: false,
        });
        prev = hash;
      }
      if (active) {
        setCleanChain(rows);
        setLiveRows(rows);
      }
    }
    void computeInitial().catch(() => {
      if (active) setUnavailable(true);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (cleanChain.length === 0) return;
    let active = true;
    async function recompute() {
      const next: HashedDiaryRow[] = [];
      let rollingHash = '0'.repeat(64);
      for (const base of cleanChain) {
        const currentOutcome = editedOutcomes[base.seq] ?? base.outcome;
        const editedHere = currentOutcome !== base.outcome;
        const recomputed = await sha256Hex(
          `${String(base.seq)}|${base.timeLabel}|${currentOutcome}|${rollingHash}`,
        );
        const prevMatches = base.recordedPrevHash === rollingHash;
        const selfMatches = recomputed === base.storedEventHash;
        const brokenChain = !prevMatches || !selfMatches;
        next.push({
          seq: base.seq,
          timeLabel: base.timeLabel,
          outcome: currentOutcome,
          recordedPrevHash: base.recordedPrevHash,
          expectedPrevHash: rollingHash,
          storedEventHash: base.storedEventHash,
          recomputedEventHash: recomputed,
          editedHere,
          brokenChain,
        });
        rollingHash = recomputed;
      }
      if (active) {
        setLiveRows(next);
      }
    }
    void recompute().catch(() => {
      if (active) setUnavailable(true);
    });
    return () => {
      active = false;
    };
  }, [cleanChain, editedOutcomes]);

  const brokenSeqs = useMemo(
    () => liveRows.filter((r) => r.brokenChain).map((r) => r.seq),
    [liveRows],
  );
  const firstBrokenSeq = brokenSeqs[0] ?? null;

  const toggleEditRow = (seq: number, cleanOutcome: DecisionLevel) => {
    setEditedOutcomes((prev) => {
      if (prev[seq]) {
        return Object.fromEntries(Object.entries(prev).filter(([k]) => Number(k) !== seq));
      }
      return {
        ...prev,
        [seq]: ALTERNATIVE_OUTCOME[cleanOutcome],
      };
    });
  };

  return (
    <section id="diary" className="chapter">
      <div>
        <h2>Would you spot an edit?</h2>
        <p>
          Change one decision in this sample ledger. Each entry includes the previous hash, so a
          single edit changes the chain from that point on.
        </p>
        <p role="status" className={firstBrokenSeq ? 'danger' : ''}>
          {unavailable
            ? 'Hashing is unavailable in this browser.'
            : !liveRows.length
              ? 'Preparing sample…'
              : firstBrokenSeq
                ? 'First mismatch at entry ' +
                  String(firstBrokenSeq) +
                  ' · ' +
                  String(brokenSeqs.length) +
                  ' affected'
                : 'All six sample hashes match.'}
        </p>
        <button
          className="outline"
          disabled={!brokenSeqs.length}
          onClick={() => {
            setEditedOutcomes({});
          }}
        >
          Restore entries
        </button>
      </div>
      <div>
        <ol>
          {liveRows.map((r, i) => (
            <li key={r.seq} className="row">
              <div>
                <b>
                  {r.seq} · {CLEAN_DIARY[i]?.summary}
                </b>
                <p className={r.brokenChain ? 'danger' : ''}>
                  {decisions[r.outcome]} · {r.brokenChain ? 'Mismatch' : 'Matches'}
                </p>
                <details>
                  <summary>Hashes</summary>
                  <code>
                    Stored {r.storedEventHash}
                    <br />
                    Computed {r.recomputedEventHash}
                    <br />
                    Previous {r.recordedPrevHash}
                    <br />
                    Expected {r.expectedPrevHash}
                  </code>
                </details>
              </div>
              <button
                aria-label={(r.editedHere ? 'Restore' : 'Edit') + ' entry ' + String(r.seq)}
                className="outline"
                onClick={() => {
                  toggleEditRow(r.seq, CLEAN_DIARY[i]?.outcome ?? r.outcome);
                }}
              >
                {r.editedHere ? 'Restore' : 'Edit'}
              </button>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
