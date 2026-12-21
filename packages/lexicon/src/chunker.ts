export interface PolicyChunkDraft {
  readonly chunkIndex: number;
  readonly parentChunkIndex: number | null;
  readonly sectionPath: string;
  readonly content: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly tokenCount: number;
}

export interface ChunkPolicyOptions {
  readonly sourceType: 'markdown' | 'plain_text';
  readonly maxChildChars?: number | undefined;
  readonly childOverlapChars?: number | undefined;
}

export const DEFAULT_MAX_CHILD_CHARS = 500;
export const DEFAULT_CHILD_OVERLAP_CHARS = 60;

interface SectionBlock {
  readonly sectionPath: string;
  readonly startOffset: number;
  readonly endOffset: number;
}

export function estimateTokenCount(text: string): number {
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.ceil(words * 1.3));
}

function trimSpan(text: string, start: number, end: number): { start: number; end: number } | null {
  let s = start;
  let e = end;
  while (s < e && /\s/.test(text[s] ?? '')) {
    s += 1;
  }
  while (e > s && /\s/.test(text[e - 1] ?? '')) {
    e -= 1;
  }
  return e > s ? { start: s, end: e } : null;
}

function parseMarkdownSections(normalizedText: string): SectionBlock[] {
  const lines = normalizedText.split('\n');
  const headingStack: string[] = [];
  const sections: SectionBlock[] = [];

  let cursor = 0;
  let sectionStart = 0;
  let currentPath = '';

  const flushSection = (endOffset: number): void => {
    const trimmed = trimSpan(normalizedText, sectionStart, endOffset);
    if (trimmed !== null) {
      sections.push({
        sectionPath: currentPath,
        startOffset: trimmed.start,
        endOffset: trimmed.end,
      });
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const lineStart = cursor;
    const lineEnd = lineStart + line.length;
    const headingMatch = /^(#{1,6})\s+(.+?)\s*$/.exec(line);

    if (headingMatch !== null) {
      flushSection(lineStart);
      const level = headingMatch[1]?.length ?? 1;
      const headingTitle = headingMatch[2] ?? '';
      headingStack.length = Math.max(0, level - 1);
      headingStack[level - 1] = headingTitle;
      currentPath = headingStack.filter(Boolean).join(' > ');
      sectionStart = lineStart;
    }

    cursor = lineEnd + 1;
  }

  flushSection(normalizedText.length);
  return sections;
}

function splitLongSpan(
  normalizedText: string,
  sectionStart: number,
  sectionEnd: number,
  maxChildChars: number,
  overlapChars: number,
): Array<{ start: number; end: number }> {
  const windows: Array<{ start: number; end: number }> = [];
  const safeOverlap = Math.min(overlapChars, Math.floor(maxChildChars / 3));
  let start = sectionStart;

  while (start < sectionEnd) {
    const hardEnd = Math.min(sectionEnd, start + maxChildChars);
    let end = hardEnd;

    if (hardEnd < sectionEnd) {
      // Prefer breaking on paragraph boundary, then sentence/whitespace boundary.
      const slice = normalizedText.slice(start, hardEnd);
      const paraIdx = slice.lastIndexOf('\n\n');
      const spaceIdx = slice.lastIndexOf(' ');
      if (paraIdx >= Math.floor(maxChildChars * 0.4)) {
        end = start + paraIdx;
      } else if (spaceIdx >= Math.floor(maxChildChars * 0.5)) {
        end = start + spaceIdx;
      }
    }

    const trimmed = trimSpan(normalizedText, start, end);
    if (trimmed !== null) {
      windows.push(trimmed);
    }

    if (end >= sectionEnd) {
      break;
    }
    const nextStart = Math.max(start + 1, end - safeOverlap);
    start = nextStart;
  }

  return windows;
}

/**
 * Deterministic parent-child chunker preserving exact UTF-16 [startOffset, endOffset)
 * slices into `normalizedText` (`normalizedText.slice(c.startOffset, c.endOffset) === c.content`).
 */
export function chunkPolicyDocument(
  normalizedText: string,
  options: ChunkPolicyOptions,
): PolicyChunkDraft[] {
  const maxChildChars = options.maxChildChars ?? DEFAULT_MAX_CHILD_CHARS;
  const childOverlapChars = options.childOverlapChars ?? DEFAULT_CHILD_OVERLAP_CHARS;
  if (maxChildChars < 50) {
    throw new Error('maxChildChars must be at least 50.');
  }
  if (childOverlapChars < 0) {
    throw new Error('childOverlapChars must be non-negative.');
  }

  const sections: SectionBlock[] =
    options.sourceType === 'markdown'
      ? parseMarkdownSections(normalizedText)
      : (() => {
          const whole = trimSpan(normalizedText, 0, normalizedText.length);
          return whole === null
            ? []
            : [{ sectionPath: '', startOffset: whole.start, endOffset: whole.end }];
        })();

  const chunks: PolicyChunkDraft[] = [];

  for (const section of sections) {
    const parentContent = normalizedText.slice(section.startOffset, section.endOffset);
    const parentIndex = chunks.length;
    chunks.push({
      chunkIndex: parentIndex,
      parentChunkIndex: null,
      sectionPath: section.sectionPath,
      content: parentContent,
      startOffset: section.startOffset,
      endOffset: section.endOffset,
      tokenCount: estimateTokenCount(parentContent),
    });

    if (parentContent.length > maxChildChars) {
      const childSpans = splitLongSpan(
        normalizedText,
        section.startOffset,
        section.endOffset,
        maxChildChars,
        childOverlapChars,
      );
      for (const span of childSpans) {
        const content = normalizedText.slice(span.start, span.end);
        chunks.push({
          chunkIndex: chunks.length,
          parentChunkIndex: parentIndex,
          sectionPath: section.sectionPath,
          content,
          startOffset: span.start,
          endOffset: span.end,
          tokenCount: estimateTokenCount(content),
        });
      }
    }
  }

  return chunks;
}
