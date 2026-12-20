import type { ChatMessage, PiiInspectionResult } from '@vajra/shared-types';
import { PII_ENGINE_VERSION, runDetectorsOnView } from './detectors.js';
import { buildInspectionViews } from './normalization.js';
import { resolveOverlaps } from './overlap.js';

/**
 * Inspects text without mutating the original string.
 * Returns privacy-safe findings with UTF-16 [start, end) offsets into `text`.
 */
export function inspectText(text: string): PiiInspectionResult {
  const { originalLength, views, obfuscationDetected } = buildInspectionViews(text);
  const candidates = views.flatMap((view) => runDetectorsOnView(view));
  const findings = resolveOverlaps(candidates);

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
