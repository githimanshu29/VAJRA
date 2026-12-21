import crypto from 'node:crypto';
import type {
  ChatMessage,
  PiiEntityType,
  PiiFinding,
  PiiSensitivity,
  PiiValidationStatus,
} from '@vajra/shared-types';

export type RedactionMode = 'mask' | 'tokenize';

export class InvalidRedactionPlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidRedactionPlanError';
  }
}

export interface RedactionEntry {
  readonly entityType: PiiEntityType;
  readonly start: number;
  readonly end: number;
  readonly mode: RedactionMode;
  readonly replacement: string;
  readonly validationStatus: PiiValidationStatus;
  readonly sensitivity: PiiSensitivity;
}

export interface ExtractedTokenValue {
  readonly token: string;
  readonly entityType: PiiEntityType;
  readonly originalValue: string;
}

export interface RedactionResult {
  readonly redactedText: string;
  /** Safe metadata — never contains raw PII values. */
  readonly records: readonly RedactionEntry[];
  /** Populated ONLY in `tokenize` mode for immediate encryption and storage. */
  readonly extractedTokens: readonly ExtractedTokenValue[];
}

export function formatMaskPlaceholder(entityType: PiiEntityType): string {
  return `[REDACTED_${entityType}]`;
}

export function generateOpaqueToken(entityType: PiiEntityType): string {
  const randomId = crypto.randomBytes(8).toString('hex');
  return `<<VAJRA_TOK_${entityType}_${randomId}>>`;
}

function validateAndSortFindings(
  textLength: number,
  findings: readonly PiiFinding[],
): PiiFinding[] {
  const sorted = [...findings].sort((a, b) =>
    a.start !== b.start ? a.start - b.start : a.end - b.end,
  );
  let prevEnd = 0;

  for (const finding of sorted) {
    if (
      !Number.isInteger(finding.start) ||
      !Number.isInteger(finding.end) ||
      finding.start < 0 ||
      finding.end <= finding.start ||
      finding.end > textLength
    ) {
      throw new InvalidRedactionPlanError(
        `Finding span [${String(finding.start)}, ${String(finding.end)}) out of bounds for text length ${String(textLength)}.`,
      );
    }
    if (finding.start < prevEnd) {
      throw new InvalidRedactionPlanError('Redaction findings must be pairwise non-overlapping.');
    }
    prevEnd = finding.end;
  }

  return sorted;
}

/**
 * Replaces ONLY the selected original UTF-16 spans [start, end) without mutating
 * the input string or touching any character outside those spans.
 */
export function redactText(
  originalText: string,
  findings: readonly PiiFinding[],
  mode: RedactionMode,
): RedactionResult {
  const sorted = validateAndSortFindings(originalText.length, findings);
  if (sorted.length === 0) {
    return {
      redactedText: originalText,
      records: [],
      extractedTokens: [],
    };
  }

  const parts: string[] = [];
  const records: RedactionEntry[] = [];
  const extractedTokens: ExtractedTokenValue[] = [];
  let cursor = 0;

  for (const finding of sorted) {
    if (finding.start > cursor) {
      parts.push(originalText.slice(cursor, finding.start));
    }

    const replacement =
      mode === 'tokenize'
        ? generateOpaqueToken(finding.entityType)
        : formatMaskPlaceholder(finding.entityType);

    parts.push(replacement);
    records.push({
      entityType: finding.entityType,
      start: finding.start,
      end: finding.end,
      mode,
      replacement,
      validationStatus: finding.validationStatus,
      sensitivity: finding.sensitivity,
    });

    if (mode === 'tokenize') {
      extractedTokens.push({
        token: replacement,
        entityType: finding.entityType,
        originalValue: originalText.slice(finding.start, finding.end),
      });
    }

    cursor = finding.end;
  }

  if (cursor < originalText.length) {
    parts.push(originalText.slice(cursor));
  }

  return {
    redactedText: parts.join(''),
    records,
    extractedTokens,
  };
}

export interface RedactedMessageResult {
  readonly message: ChatMessage;
  readonly records: readonly RedactionEntry[];
  readonly extractedTokens: readonly ExtractedTokenValue[];
}

export function redactChatMessages(
  messages: readonly ChatMessage[],
  findingsByMessage: readonly (readonly PiiFinding[])[],
  mode: RedactionMode,
): RedactedMessageResult[] {
  if (messages.length !== findingsByMessage.length) {
    throw new InvalidRedactionPlanError(
      'messages and findingsByMessage must have identical lengths.',
    );
  }
  return messages.map((message, idx) => {
    const findings = findingsByMessage[idx] ?? [];
    const result = redactText(message.content, findings, mode);
    return {
      message: { role: message.role, content: result.redactedText },
      records: result.records,
      extractedTokens: result.extractedTokens,
    };
  });
}
