import { describe, expect, it } from 'vitest';
import {
  buildInspectionViews,
  DEFAULT_MAX_INSPECTION_CHARS,
  InspectionPoolError,
  InspectionSizeLimitError,
  inspectChatMessages,
  inspectText,
  PiiInspectionPool,
  resolveOverlaps,
  runDetectorsOnView,
} from '@vajra/pii-engine';

function referenceInspectText(text: string) {
  const views = buildInspectionViews(text);
  const candidates = views.views.flatMap((v) => runDetectorsOnView(v));
  return {
    findings: resolveOverlaps(candidates).map((f) => ({
      entityType: f.entityType,
      start: f.start,
      end: f.end,
      confidence: f.confidence,
      confidenceTier: f.confidenceTier,
      validationStatus: f.validationStatus,
      viewId: f.viewId,
    })),
  };
}

describe('Task 2: PII performance, linear-time safety, size cap, and worker pool', () => {
  it('matches full 4-view reference inspection exactly across ASCII, Unicode, Devanagari, zero-width, and homoglyphs', () => {
    const samples = [
      'Clean English text with no personal identifiers at all.',
      'Customer PAN ABCPZ1234K email user@example.test phone 9876543210 IFSC HDFC0001234 UPI rahul@okaxis.',
      'मेरा नंबर ९८७६५४३२१० है और ईमेल user@example.test है।',
      'Fullwidth ＡＢＣＰＺ１２３４Ｋ and combining e\u0301 with NBSP\u00A09876543210',
      'Zero-width ABCP\u200BZ1234K and Cyrillic \u0410BCPZ1234K and bidi \u202E9876543210\u202C',
      'Emoji 😀😀 PAN ABCPZ1234K 😀 end',
    ];

    for (const sample of samples) {
      const fast = inspectText(sample);
      const ref = referenceInspectText(sample);
      expect(
        fast.findings.map((f) => ({
          entityType: f.entityType,
          start: f.start,
          end: f.end,
          confidence: f.confidence,
          confidenceTier: f.confidenceTier,
          validationStatus: f.validationStatus,
          viewId: f.viewId,
        })),
      ).toEqual(ref.findings);
    }
  });

  it('rejects oversized inputs with InspectionSizeLimitError when maxInspectionChars is exceeded', () => {
    expect(DEFAULT_MAX_INSPECTION_CHARS).toBeGreaterThanOrEqual(100_000);
    expect(() => inspectText('a'.repeat(1_001), { maxInspectionChars: 1_000 })).toThrow(
      InspectionSizeLimitError,
    );
    expect(() =>
      inspectChatMessages(
        [
          { role: 'user', content: 'a'.repeat(600) },
          { role: 'user', content: 'b'.repeat(600) },
        ],
        { maxInspectionChars: 1_000 },
      ),
    ).toThrow(InspectionSizeLimitError);
  });

  it('handles adversarial long repetitive inputs without catastrophic backtracking', () => {
    const adversarial = [
      'A'.repeat(40_000),
      'a'.repeat(20_000) + '@' + 'b-'.repeat(10_000),
      'A-'.repeat(20_000) + '1234-A',
      '9'.repeat(40_000),
    ];
    for (const payload of adversarial) {
      const started = performance.now();
      const result = inspectText(payload);
      const elapsedMs = performance.now() - started;
      expect(result.originalLength).toBe(payload.length);
      expect(elapsedMs).toBeLessThan(250);
    }
  });

  it('runs inspection in a bounded worker_threads pool with identical offsets, backpressure, cancellation, and recovery', async () => {
    const pool = new PiiInspectionPool({
      size: 1,
      maxQueueSize: 1,
      taskTimeoutMs: 2_000,
    });
    try {
      const messages = [
        { role: 'user' as const, content: 'मेरा नंबर ९८७६५४३२१० है' },
        { role: 'user' as const, content: 'PAN ABCPZ1234K' },
      ];
      const syncOut = inspectChatMessages(messages);
      const poolOut = await pool.inspectMessages(messages);
      expect(poolOut).toEqual(syncOut);

      // Verify bounded queue rejects overload fail-closed with queue_full.
      const big = [{ role: 'user' as const, content: 'PAN ABCPZ1234K '.repeat(4_000) }];
      const results = await Promise.allSettled([
        pool.inspectMessages(big),
        pool.inspectMessages(big),
        pool.inspectMessages(big),
        pool.inspectMessages(big),
        pool.inspectMessages(big),
      ]);
      const rejected = results.filter((r) => r.status === 'rejected');
      expect(rejected.length).toBeGreaterThan(0);
      for (const item of rejected) {
        expect(item.reason).toBeInstanceOf(InspectionPoolError);
      }

      // Verify AbortSignal cancellation before/during execution.
      const controller = new AbortController();
      controller.abort();
      await expect(pool.inspectMessages(messages, { signal: controller.signal })).rejects.toThrow(
        InspectionPoolError,
      );

      // Pool remains healthy and serves subsequent requests.
      const recovered = await pool.inspectMessages(messages);
      expect(recovered).toEqual(syncOut);
      const stats = pool.getStats();
      expect(stats.completedTasks).toBeGreaterThanOrEqual(2);
      expect(stats.rejectedQueueFull).toBeGreaterThan(0);
    } finally {
      await pool.close();
    }
  });

  it('separates cold-start worker spawn timeout from per-task execution timeout', async () => {
    const pool = new PiiInspectionPool({
      size: 1,
      maxQueueSize: 4,
      taskTimeoutMs: 50,
      startupTimeoutMs: 5_000,
    });
    try {
      const messages = [{ role: 'user' as const, content: 'मेरा नंबर ९८७६५४३२१० है' }];
      const out = await pool.inspectMessages(messages);
      expect(out).toEqual(inspectChatMessages(messages));
    } finally {
      await pool.close();
    }
  });
});
