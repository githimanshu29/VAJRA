import {
  hasSuspiciousObfuscation,
  type ChatMessage,
  type PiiFinding,
  type PiiInspectionResult,
} from '@vajra/shared-types';
import { PII_ENGINE_VERSION, runDetectorsOnView } from './detectors.js';
import { analyzeSpanObfuscation, buildCompactInspectionViews } from './normalization.js';
import { resolveOverlaps } from './overlap.js';

export const DEFAULT_MAX_INSPECTION_CHARS = 120_000;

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
}

/**
 * Bounded per-side UTF-16 code-unit window used when inspecting adjacent same-role
 * message boundaries. Keeps cross-message scanning strictly O(messageCount).
 */
const MAX_CROSS_MSG_HALF_WINDOW = 64;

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
 *
 * `obfuscationDetected` is true ONLY for genuine suspicious evasion:
 * - suspicious zero-width / bidi controls (outside legitimate emoji/Indic joiners), OR
 * - per-finding `zeroWidthCharacter`, `bidiControl`, `mixedScript`, `mixedDigitScripts`,
 *   or `homoglyphDetected`.
 * Pure ASCII or pure Devanagari digits, ellipses, trademarks, ligatures, dashes, NBSP,
 * and standalone `fullwidthNormalization` do NOT trigger automatic human approval.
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
  const candidates = views.flatMap((view) => runDetectorsOnView(view));
  const findings = resolveOverlaps(candidates).map((finding) => ({
    ...finding,
    obfuscation: analyzeSpanObfuscation(text, finding.start, finding.end),
  }));
  const obfuscationDetected =
    textSuspicious || findings.some((finding) => hasSuspiciousObfuscation(finding.obfuscation));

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

/**
 * Inspects every message individually AND checks bounded boundary windows between
 * adjacent messages of the SAME role (never crossing role boundaries).
 * Boundary-crossing findings are projected back to exact `(messageIndex, [start, end))`
 * UTF-16 spans so downstream Vault redaction modifies only matched fragments.
 */
export function inspectChatMessages(
  messages: readonly ChatMessage[],
  options?: InspectOptions,
): MessageInspectionResult[] {
  const maxChars = options?.maxInspectionChars ?? DEFAULT_MAX_INSPECTION_CHARS;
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

  for (let i = 0; i < messages.length - 1; i += 1) {
    const left = messages[i];
    const right = messages[i + 1];
    if (left === undefined || right === undefined || left.role !== right.role) {
      continue;
    }

    const tail = sliceTailSafe(left.content, MAX_CROSS_MSG_HALF_WINDOW);
    const headText = sliceHeadSafe(right.content, MAX_CROSS_MSG_HALF_WINDOW);
    if (tail.text.length === 0 || headText.length === 0) {
      continue;
    }

    const boundaryVariants: ReadonlyArray<{ readonly joined: string; readonly sepLen: number }> = [
      { joined: `${tail.text} ${headText}`, sepLen: 1 },
      { joined: `${tail.text}${headText}`, sepLen: 0 },
    ];

    for (const variant of boundaryVariants) {
      const joinedInspection = inspectText(variant.joined);
      const rightStartInJoined = tail.text.length + variant.sepLen;

      for (const finding of joinedInspection.findings) {
        if (finding.start >= tail.text.length || finding.end <= rightStartInJoined) {
          continue;
        }

        const leftStart = tail.start + finding.start;
        const leftEnd = tail.start + Math.min(finding.end, tail.text.length);
        const rightStart = Math.max(0, finding.start - rightStartInJoined);
        const rightEnd = finding.end - rightStartInJoined;

        if (leftEnd > leftStart) {
          candidatesByMessage[i]?.push({
            ...finding,
            start: leftStart,
            end: leftEnd,
          });
        }
        if (rightEnd > rightStart) {
          candidatesByMessage[i + 1]?.push({
            ...finding,
            start: rightStart,
            end: rightEnd,
          });
        }
        if (joinedInspection.obfuscationDetected) {
          obfuscatedByMessage[i] = true;
          obfuscatedByMessage[i + 1] = true;
        }
      }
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
