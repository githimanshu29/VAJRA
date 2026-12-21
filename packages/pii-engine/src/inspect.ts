import type { ChatMessage, PiiInspectionResult } from '@vajra/shared-types';
import { PII_ENGINE_VERSION, runDetectorsOnView } from './detectors.js';
import {
  buildInspectionViews,
  hasEvasionInSpan,
  hasSuspiciousZeroWidthOrBidi,
} from './normalization.js';
import { resolveOverlaps } from './overlap.js';

/**
 * Inspects text without mutating the original string.
 * Returns privacy-safe findings with UTF-16 [start, end) offsets into `text`.
 *
 * `obfuscationDetected` is true ONLY for genuine evasion signals:
 * - suspicious zero-width / bidi controls (outside legitimate emoji/Indic joiners), OR
 * - evasion code points (zero-width, fullwidth ASCII, homoglyphs, Devanagari digits)
 *   inside any detected finding span.
 * Benign typographic Unicode (ligatures, composed accents, dashes, NBSP) does not trigger it.
 */
export function inspectText(text: string): PiiInspectionResult {
  const { originalLength, views } = buildInspectionViews(text);
  const candidates = views.flatMap((view) => runDetectorsOnView(view));
  const findings = resolveOverlaps(candidates);
  const obfuscationDetected =
    hasSuspiciousZeroWidthOrBidi(text) ||
    findings.some((finding) => hasEvasionInSpan(text, finding.start, finding.end));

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

export function inspectChatMessages(messages: readonly ChatMessage[]): MessageInspectionResult[] {
  return messages.map((message, messageIndex) => ({
    messageIndex,
    role: message.role,
    result: inspectText(message.content),
  }));
}
