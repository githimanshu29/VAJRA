import {
  hasSuspiciousObfuscation,
  type ChatMessage,
  type PiiFinding,
  type PiiInspectionResult,
} from '@vajra/shared-types';
import { PII_ENGINE_VERSION, runDetectorsOnView } from './detectors.js';
import { analyzeSpanObfuscation, buildCompactInspectionViews } from './normalization.js';
import { runObfuscationDetectors } from './obfuscation-detectors.js';
import { resolveOverlaps } from './overlap.js';

export const DEFAULT_MAX_INSPECTION_CHARS = 120_000;
/** Default per-edge UTF-16 code-unit window for multi-message boundary scanning. */
export const DEFAULT_CROSS_MESSAGE_WINDOW_CHARS = 256;
/** Default maximum consecutive messages inspected together for fragmented identifiers. */
export const DEFAULT_CROSS_MESSAGE_MAX_SPAN_MESSAGES = 5;

export class InspectionSizeLimitError extends Error {
  public readonly observedChars: number;
  public readonly maxChars: number;

  constructor(observedChars: number, maxChars: number) {
    super(
      `Inspection input size (${String(observedChars)} chars) exceeds maximum allowed (${String(maxChars)} chars).`,
    );
    this.name = 'InspectionSizeLimitError';
    this.observedChars = observedChars;
    this.maxChars = maxChars;
  }
}

export interface InspectOptions {
  readonly maxInspectionChars?: number | undefined;
  /** Per-edge UTF-16 code-unit window for cross-message detection (clamped 64..2048). */
  readonly crossMessageWindowChars?: number | undefined;
  /** Maximum consecutive messages combined in one bounded window (clamped 2..16). */
  readonly crossMessageMaxSpanMessages?: number | undefined;
  /** When true (default), also detects fragments split across adjacent user/assistant roles. */
  readonly enableCrossRoleInspection?: boolean | undefined;
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function sliceTailSafe(text: string, maxUnits: number): { start: number; text: string } {
  if (text.length <= maxUnits) {
    return { start: 0, text };
  }
  let start = text.length - maxUnits;
  if (
    start > 0 &&
    isLowSurrogate(text.charCodeAt(start)) &&
    isHighSurrogate(text.charCodeAt(start - 1))
  ) {
    start += 1;
  }
  return { start, text: text.slice(start) };
}

function sliceHeadSafe(text: string, maxUnits: number): string {
  if (text.length <= maxUnits) {
    return text;
  }
  let end = maxUnits;
  if (
    end < text.length &&
    isHighSurrogate(text.charCodeAt(end - 1)) &&
    isLowSurrogate(text.charCodeAt(end))
  ) {
    end -= 1;
  }
  return text.slice(0, end);
}

/**
 * Inspects text without mutating the original string.
 * Returns privacy-safe findings with UTF-16 [start, end) offsets and structured
 * per-finding `obfuscation` signals.
 */
export function inspectText(text: string, options?: InspectOptions): PiiInspectionResult {
  const maxChars = options?.maxInspectionChars ?? DEFAULT_MAX_INSPECTION_CHARS;
  if (text.length > maxChars) {
    throw new InspectionSizeLimitError(text.length, maxChars);
  }
  const {
    originalLength,
    views,
    obfuscationDetected: textSuspicious,
  } = buildCompactInspectionViews(text);
  const structuredCandidates = views.flatMap((view) => runDetectorsOnView(view));
  const obfuscationExtra = runObfuscationDetectors(text);
  const findings = resolveOverlaps([...structuredCandidates, ...obfuscationExtra.findings]).map(
    (finding) => ({
      ...finding,
      obfuscation: analyzeSpanObfuscation(text, finding.start, finding.end),
    }),
  );
  const obfuscationDetected =
    textSuspicious ||
    obfuscationExtra.suspiciousEncodingDetected ||
    findings.some((finding) => hasSuspiciousObfuscation(finding.obfuscation));

  return {
    engineVersion: PII_ENGINE_VERSION,
    originalLength,
    findings,
    obfuscationDetected,
  };
}

export interface MessageInspectionResult {
  readonly messageIndex: number;
  readonly role: ChatMessage['role'];
  readonly result: PiiInspectionResult;
}

interface SegmentProjection {
  readonly messageIndex: number;
  readonly originalStart: number;
  readonly joinedStart: number;
  readonly joinedEnd: number;
}

/**
 * Inspects every message individually AND scans bounded sliding windows of 2..N consecutive
 * messages (same-role runs and, by default, bounded cross-role boundaries within a single
 * conversation/request). Never combines messages across tenants or separate conversations.
 */
export function inspectChatMessages(
  messages: readonly ChatMessage[],
  options?: InspectOptions,
): MessageInspectionResult[] {
  const maxChars = options?.maxInspectionChars ?? DEFAULT_MAX_INSPECTION_CHARS;
  const windowChars = clampInt(
    options?.crossMessageWindowChars,
    DEFAULT_CROSS_MESSAGE_WINDOW_CHARS,
    64,
    2_048,
  );
  const maxSpanMessages = clampInt(
    options?.crossMessageMaxSpanMessages,
    DEFAULT_CROSS_MESSAGE_MAX_SPAN_MESSAGES,
    2,
    16,
  );
  const enableCrossRole = options?.enableCrossRoleInspection !== false;

  let totalChars = 0;
  for (const message of messages) {
    totalChars += message.content.length;
  }
  if (totalChars > maxChars) {
    throw new InspectionSizeLimitError(totalChars, maxChars);
  }

  const baseResults = messages.map((message) =>
    inspectText(message.content, { maxInspectionChars: maxChars }),
  );
  const candidatesByMessage: PiiFinding[][] = baseResults.map((res) => [...res.findings]);
  const obfuscatedByMessage: boolean[] = baseResults.map((res) => res.obfuscationDetected);

  const inspectWindow = (startIdx: number, endIdxInclusive: number): void => {
    const first = messages[startIdx];
    const last = messages[endIdxInclusive];
    if (first === undefined || last === undefined || endIdxInclusive <= startIdx) {
      return;
    }

    for (let k = startIdx + 1; k < endIdxInclusive; k += 1) {
      const mid = messages[k];
      if (mid === undefined || mid.content.length > windowChars) {
        return;
      }
    }

    const slices: Array<{ messageIndex: number; originalStart: number; text: string }> = [];
    const firstTail = sliceTailSafe(first.content, windowChars);
    if (firstTail.text.length === 0) return;
    slices.push({ messageIndex: startIdx, originalStart: firstTail.start, text: firstTail.text });

    for (let k = startIdx + 1; k < endIdxInclusive; k += 1) {
      const mid = messages[k];
      if (mid === undefined || mid.content.length === 0) continue;
      slices.push({ messageIndex: k, originalStart: 0, text: mid.content });
    }

    const lastHead = sliceHeadSafe(last.content, windowChars);
    if (lastHead.length === 0) return;
    slices.push({ messageIndex: endIdxInclusive, originalStart: 0, text: lastHead });

    if (slices.length < 2) return;

    for (const sepLen of [1, 0] as const) {
      const sep = sepLen === 1 ? ' ' : '';
      const segments: SegmentProjection[] = [];
      const parts: string[] = [];
      let cursor = 0;

      for (let s = 0; s < slices.length; s += 1) {
        const slice = slices[s];
        if (slice === undefined) continue;
        if (s > 0 && sepLen === 1) {
          parts.push(sep);
          cursor += 1;
        }
        const joinedStart = cursor;
        const joinedEnd = cursor + slice.text.length;
        segments.push({
          messageIndex: slice.messageIndex,
          originalStart: slice.originalStart,
          joinedStart,
          joinedEnd,
        });
        parts.push(slice.text);
        cursor = joinedEnd;
      }

      const joined = parts.join('');
      if (joined.length > maxChars) continue;
      const joinedInspection = inspectText(joined, { maxInspectionChars: maxChars });

      for (const finding of joinedInspection.findings) {
        const touched = segments.filter(
          (seg) => finding.start < seg.joinedEnd && finding.end > seg.joinedStart,
        );
        if (touched.length < 2) continue;

        for (const seg of touched) {
          const localStart = Math.max(finding.start, seg.joinedStart) - seg.joinedStart;
          const localEnd = Math.min(finding.end, seg.joinedEnd) - seg.joinedStart;
          if (localEnd <= localStart) continue;
          candidatesByMessage[seg.messageIndex]?.push({
            ...finding,
            start: seg.originalStart + localStart,
            end: seg.originalStart + localEnd,
          });
          if (joinedInspection.obfuscationDetected) {
            obfuscatedByMessage[seg.messageIndex] = true;
          }
        }
      }
    }
  };

  for (let startIdx = 0; startIdx < messages.length - 1; startIdx += 1) {
    const startRole = messages[startIdx]?.role;
    const maxEnd = Math.min(messages.length - 1, startIdx + maxSpanMessages - 1);
    for (let endIdx = startIdx + 1; endIdx <= maxEnd; endIdx += 1) {
      if (!enableCrossRole) {
        let sameRole = true;
        for (let k = startIdx + 1; k <= endIdx; k += 1) {
          if (messages[k]?.role !== startRole) {
            sameRole = false;
            break;
          }
        }
        if (!sameRole) break;
      }
      inspectWindow(startIdx, endIdx);
    }
  }

  return messages.map((message, messageIndex) => ({
    messageIndex,
    role: message.role,
    result: {
      engineVersion: PII_ENGINE_VERSION,
      originalLength: message.content.length,
      findings: resolveOverlaps(candidatesByMessage[messageIndex] ?? []),
      obfuscationDetected: obfuscatedByMessage[messageIndex] ?? false,
    },
  }));
}
