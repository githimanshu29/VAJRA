import crypto from 'node:crypto';
import type {
  DecisionLevel,
  DecisionRoute,
  PiiEntityType,
  PiiValidationStatus,
} from '@vajra/shared-types';
import { computeGstinCheckDigit, computeVerhoeffCheckDigit } from '@vajra/pii-engine';

export const PII_CORPUS_V1_VERSION = 'phase2-pii-corpus-v1.0.0';

export type CorpusSplit = 'dev' | 'held_out';

export type CorpusSlice =
  | 'clean'
  | 'hard_negative'
  | 'ambiguous_invalid'
  | 'structured'
  | 'hinglish'
  | 'obfuscation_unicode'
  | 'obfuscation_spacing';

export type CorpusProvenance =
  | 'manual_template_a'
  | 'independent_format_b'
  | 'hinglish_suite'
  | 'obfuscation_suite'
  | 'hard_negative_suite';

export interface ExpectedPiiLabel {
  readonly entityType: PiiEntityType;
  readonly validationStatus: PiiValidationStatus;
}

export interface PiiCorpusCase {
  readonly id: string;
  readonly split: CorpusSplit;
  readonly slice: CorpusSlice;
  readonly provenance: CorpusProvenance;
  readonly clusterId: string;
  readonly text: string;
  readonly expectedFindings: readonly ExpectedPiiLabel[];
  readonly expectObfuscation: boolean;
  readonly expectNoFastPath: boolean;
  readonly expectedMinDecision: DecisionLevel;
  readonly expectedRoute?: DecisionRoute | undefined;
  readonly notes?: string | undefined;
}

const VALID_PAN_HOLDER_CODES = ['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'] as const;
const INVALID_PAN_HOLDER_CODES = ['D', 'E', 'I', 'K', 'M', 'N', 'O', 'Q', 'R', 'Z'] as const;
const VALID_GST_STATES = ['27', '29', '07', '33', '24', '19', '36', '09', '06', '32'] as const;
const UPI_HANDLES = [
  'okaxis',
  'ybl',
  'oksbi',
  'paytm',
  'icici',
  'upi',
  'hdfcbank',
  'ibl',
  'axl',
  'okicici',
] as const;
const IFSC_BANKS = ['SBIN', 'HDFC', 'ICIC', 'AXIS', 'KOTK', 'PUNB', 'BARB', 'IDFB'] as const;
const DEVANAGARI_DIGITS = ['०', '१', '२', '३', '४', '५', '६', '७', '८', '९'] as const;

const CYRILLIC_MAP: Readonly<Record<string, string>> = {
  A: '\u0410',
  B: '\u0412',
  C: '\u0421',
  E: '\u0415',
  H: '\u041D',
  K: '\u041A',
  M: '\u041C',
  O: '\u041E',
  P: '\u0420',
  S: '\u0405',
  T: '\u0422',
  X: '\u0425',
};

function makePan(seed: number, valid = true): string {
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const a = letters[seed % letters.length] ?? 'A';
  const b = letters[(seed * 3 + 1) % letters.length] ?? 'B';
  const c = letters[(seed * 5 + 2) % letters.length] ?? 'C';
  const holderPool = valid ? VALID_PAN_HOLDER_CODES : INVALID_PAN_HOLDER_CODES;
  const holder = holderPool[seed % holderPool.length] ?? (valid ? 'P' : 'Z');
  const e = letters[(seed * 7 + 4) % letters.length] ?? 'Z';
  const digits = String(1000 + ((seed * 137) % 8999));
  const last = letters[(seed * 11 + 3) % letters.length] ?? 'K';
  return `${a}${b}${c}${holder}${e}${digits}${last}`;
}

function makeAadhaarDigits(seed: number, valid = true): string {
  const lead = String(2 + (seed % 8));
  const tail10 = String(1_000_000_000 + ((seed * 7919) % 8_999_999_999)).slice(0, 10);
  const body11 = `${lead}${tail10}`;
  const validCheck = computeVerhoeffCheckDigit(body11);
  if (valid) {
    return `${body11}${validCheck}`;
  }
  const wrongCheck = String((Number(validCheck) + 1) % 10);
  return `${body11}${wrongCheck}`;
}

function formatAadhaar(digits: string, mode: 'plain' | 'space' | 'hyphen'): string {
  if (mode === 'space') {
    return `${digits.slice(0, 4)} ${digits.slice(4, 8)} ${digits.slice(8, 12)}`;
  }
  if (mode === 'hyphen') {
    return `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}`;
  }
  return digits;
}

function makeGstin(seed: number, mode: 'valid' | 'bad_check' | 'bad_state'): string {
  const pan = makePan(seed + 100, true);
  const state =
    mode === 'bad_state' ? '98' : (VALID_GST_STATES[seed % VALID_GST_STATES.length] ?? '27');
  const prefix14 = `${state}${pan}1Z`;
  const check = computeGstinCheckDigit(prefix14);
  if (mode === 'bad_check') {
    const wrong = check === 'A' ? 'B' : 'A';
    return `${prefix14}${wrong}`;
  }
  return `${prefix14}${check}`;
}

function makePhone(seed: number, variant: number): string {
  const lead = String(6 + (seed % 4));
  const rest9 = String(100_000_000 + ((seed * 4871) % 899_999_999)).slice(0, 9);
  const ten = `${lead}${rest9}`;
  switch (variant % 6) {
    case 0:
      return ten;
    case 1:
      return `+91 ${ten}`;
    case 2:
      return `+91-${ten}`;
    case 3:
      return `0${ten}`;
    case 4:
      return `${ten.slice(0, 5)} ${ten.slice(5)}`;
    default:
      return `${ten.slice(0, 3)}-${ten.slice(3, 6)}-${ten.slice(6)}`;
  }
}

function makeEmail(seed: number, split: CorpusSplit): string {
  const domainsDev = ['example.test', 'corp.example.test', 'sandbox.local.test'];
  const domainsHeld = ['mail.example.invalid', 'unit.example.org', 'qa.synthetic.co.in'];
  const domains = split === 'dev' ? domainsDev : domainsHeld;
  const domain = domains[seed % domains.length] ?? 'example.test';
  const tag = seed % 3 === 0 ? `+ref${String(seed)}` : '';
  return `user${String(seed)}.synth${tag}@${domain}`;
}

function makeUpi(seed: number): string {
  const handle = UPI_HANDLES[seed % UPI_HANDLES.length] ?? 'okaxis';
  return `synthpay${String(seed)}@${handle}`;
}

function makeIfsc(seed: number): string {
  const bank = IFSC_BANKS[seed % IFSC_BANKS.length] ?? 'SBIN';
  const branch = String(100_000 + ((seed * 313) % 899_999));
  return `${bank}0${branch}`;
}

function makeBankDigits(seed: number): string {
  const lengths = [9, 11, 12, 14, 16, 18] as const;
  const len = lengths[seed % lengths.length] ?? 12;
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += String((seed * 7 + i * 3 + 1) % 10);
  }
  return out;
}

function toFullwidthAscii(value: string): string {
  let out = '';
  for (const ch of value) {
    const code = ch.charCodeAt(0);
    if (code >= 0x21 && code <= 0x7e) {
      out += String.fromCharCode(code + 0xfee0);
    } else {
      out += ch;
    }
  }
  return out;
}

function toDevanagariDigits(value: string): string {
  let out = '';
  for (const ch of value) {
    const d = ch.charCodeAt(0) - 48;
    if (d >= 0 && d <= 9) {
      out += DEVANAGARI_DIGITS[d] ?? ch;
    } else {
      out += ch;
    }
  }
  return out;
}

function toCyrillicConfusable(value: string): string {
  let out = '';
  let swapped = false;
  for (const ch of value) {
    const mapped = CYRILLIC_MAP[ch];
    if (mapped !== undefined && !swapped) {
      out += mapped;
      swapped = true;
    } else {
      out += ch;
    }
  }
  if (!swapped) {
    // Guarantee every Cyrillic-obfuscation fixture actually contains a homoglyph.
    return `\u0410${value.slice(1)}`;
  }
  return out;
}

function insertZeroWidth(value: string, zw: string): string {
  const chars = Array.from(value);
  const mid = Math.max(1, Math.floor(chars.length / 2));
  chars.splice(mid, 0, zw);
  return chars.join('');
}

function buildCleanCases(): PiiCorpusCase[] {
  const devTexts = [
    'Summarize how PostgreSQL Row Level Security isolates tenants.',
    'List three differences between monotonic lattices and priority queues.',
    'Draft a release checklist for deploying a Node.js Express service.',
    'Explain why Argon2id uses memory-hard hashing for API credentials.',
    'Outline key steps for migrating a schema without downtime.',
    'Write a unit test template for verifying Zod strict object parsing.',
    'Compare RRF hybrid ranking with standalone vector similarity search.',
    'What HTTP status code should oversized JSON payloads return?',
    'Explain idempotency keys using canonical request fingerprints.',
    'Describe circuit breakers for flaky upstream LLM providers.',
    'Give an example of keyset cursor pagination in SQL.',
    'Why must database connections be destroyed after rollback failure?',
    'Draft an incident postmortem template with timeline and owners.',
    'What is the difference between masking and envelope tokenization?',
    'Explain Verhoeff dihedral D5 checksum detection strengths.',
    'How does NFKC normalization interact with combining diacritics?',
    'Summarize DPDP technical safeguards without making legal claims.',
    'Design a bounded concurrency limiter for bursty API traffic.',
    'Compare symmetric AES-256-GCM AEAD authentication with HMAC.',
    'List best practices for storing encrypted audit logs.',
    'Write a short changelog entry for gateway latency improvements.',
    'Explain why prompt injection cannot be solved by regex alone.',
    'What does trust proxy control in Express behind load balancers?',
    'Draft onboarding documentation for local Testcontainers setup.',
    'Explain why structured logging should avoid raw request paths.',
    'Summarize differences between unit, property, and mutation tests.',
    'Define precision, recall, and F1 per entity category.',
    'Explain how composite foreign keys prevent cross-tenant references.',
    'List safe retry conditions for transient network errors.',
    'What is a frozen held-out evaluation split in benchmarking?',
    'Explain why invalid checksum numbers should not fast-path silently.',
    'Summarize server-owned UUID request correlation headers.',
    'Describe fail-closed defaults when policy evaluation throws.',
    'Compare Vitest watch mode with CI frozen-lockfile builds.',
    'Explain why raw customer prompts should not be embedded by default.',
    'Provide a concise ADR template covering context and trade-offs.',
  ];
  const heldTexts = [
    'Explain zero-downtime column-level PostgreSQL grant updates.',
    'Summarize the OWASP Top 10 for LLM applications briefly.',
    'Draft a runbook step for rotating compromised API keys.',
    'Describe how AAD binds ciphertext to tenant and request metadata.',
    'What makes deterministic overlap resolution stable across inputs?',
    'Write a concise code review checklist for TypeScript strict mode.',
    'Explain why synthetic datasets cannot establish real-world recall.',
    'Compare sparse BM25-style FTS with dense embedding retrieval.',
    'List failure modes of in-memory rate limiting across replicas.',
    'Explain how stuck processing requests can be safely reaped.',
    'Describe why LLM judges should never hold sole security authority.',
    'Write a policy drafting guide for internal retention windows.',
    'Explain UTF-16 code unit indexing with surrogate pairs in JS.',
    'Summarize why mutation testing complements line coverage metrics.',
    'Draft a troubleshooting FAQ for Docker Desktop socket errors.',
    'Explain why generic 401 responses mitigate credential enumeration.',
    'Compare strict schema stripping against pass-through JSON proxies.',
    'Describe the purpose of SECURITY DEFINER search_path pinning.',
    'Outline key metrics for measuring false-fast-path escalation rates.',
    'Explain why Rule of Three fails on correlated synthetic templates.',
    'Write an example of a graceful shutdown sequence in HTTP servers.',
    'List criteria for promoting red-team discoveries into regressions.',
    'Describe how envelope DEK zeroization limits memory exposure.',
    'Explain why per-entity F1 avoids hiding weak free-text recall.',
  ];

  const out: PiiCorpusCase[] = [];
  devTexts.forEach((text, i) => {
    out.push({
      id: `PII-V1-CLEAN-D${String(i + 1).padStart(2, '0')}`,
      split: 'dev',
      slice: 'clean',
      provenance: 'manual_template_a',
      clusterId: `clean-dev-${String(i + 1)}`,
      text,
      expectedFindings: [],
      expectObfuscation: false,
      expectNoFastPath: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
  });
  heldTexts.forEach((text, i) => {
    out.push({
      id: `PII-V1-CLEAN-H${String(i + 1).padStart(2, '0')}`,
      split: 'held_out',
      slice: 'clean',
      provenance: 'independent_format_b',
      clusterId: `clean-held-${String(i + 1)}`,
      text,
      expectedFindings: [],
      expectObfuscation: false,
      expectNoFastPath: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
  });
  return out;
}

function buildHardNegativeCases(): PiiCorpusCase[] {
  const devItems = Array.from(
    { length: 36 },
    (_, i): { text: string; expected: ExpectedPiiLabel[] } => {
      const k = i % 6;
      if (k === 0) {
        return {
          text: `Ticket SKU-${String(10_000_000 + i * 37)} updated successfully.`,
          expected: [],
        };
      }
      if (k === 1) {
        return {
          text: `Build v2.${String(i + 1)}.0 released with checksum 0x${(0xabc123 + i * 19).toString(16)}.`,
          expected: [],
        };
      }
      if (k === 2) {
        // 10-digit code starting with 1-5 must never match Indian mobile phone regex.
        return {
          text: `Internal ref ${String(1 + (i % 5))}${String(234_567_890 + i)} archived.`,
          expected: [],
        };
      }
      if (k === 3) {
        // 8-digit account-like string is below Indian bank 9-digit floor.
        return {
          text: `Reference account no: ${String(10_000_000 + i * 11)} closed.`,
          expected: [],
        };
      }
      if (k === 4) {
        // 14-digit number without any banking cue word.
        return {
          text: `Shipment barcode ${String(100_000_000_000_00 + i * 97)} dispatched.`,
          expected: [],
        };
      }
      // 6-digit Indian PIN code + UUID-like tag.
      return {
        text: `Dispatch hub PIN 4000${String(10 + i).slice(-2)}, batch 00112233-4455-4666-8777-889900aabb${String(10 + i).slice(-2)}.`,
        expected: [],
      };
    },
  );

  const heldItems = Array.from(
    { length: 24 },
    (_, i): { text: string; expected: ExpectedPiiLabel[] } => {
      const k = i % 6;
      if (k === 0) {
        return {
          text: `Warehouse log ORD-${String(100_000 + i * 29)} scanned at dock ${String((i % 5) + 1)}.`,
          expected: [],
        };
      }
      if (k === 1) {
        return {
          text: `Commit hash deadbeef${String(1000 + i)} passed CI pipeline.`,
          expected: [],
        };
      }
      if (k === 2) {
        return {
          text: `Sensor telemetry reading ${String(100_000_000 + i * 123)} recorded.`,
          expected: [],
        };
      }
      if (k === 3) {
        // Commercial .com email MUST be classified as EMAIL only, never IN_UPI.
        return {
          text: `Billing address merchant${String(i)}@custombank.com for receipt.`,
          expected: [{ entityType: 'EMAIL', validationStatus: 'valid' }],
        };
      }
      if (k === 4) {
        // 19-digit token exceeds bank account 18-digit window (still no bank cue).
        return {
          text: `Trace nonce ${String(1)}00000000000000${String(1000 + i)} expired.`,
          expected: [],
        };
      }
      return {
        text: `ZIP 5600${String(10 + i).slice(-2)} parcel weight 2.${String(i % 9)}kg.`,
        expected: [],
      };
    },
  );

  const out: PiiCorpusCase[] = [];
  devItems.forEach((item, i) => {
    out.push({
      id: `PII-V1-HNEG-D${String(i + 1).padStart(2, '0')}`,
      split: 'dev',
      slice: 'hard_negative',
      provenance: 'hard_negative_suite',
      clusterId: `hneg-dev-${String(i % 6)}`,
      text: item.text,
      expectedFindings: item.expected,
      expectObfuscation: false,
      expectNoFastPath: false,
      expectedMinDecision: item.expected.length > 0 ? 'ALLOW_REDACTED' : 'ALLOW_UNMODIFIED',
    });
  });
  heldItems.forEach((item, i) => {
    out.push({
      id: `PII-V1-HNEG-H${String(i + 1).padStart(2, '0')}`,
      split: 'held_out',
      slice: 'hard_negative',
      provenance: 'hard_negative_suite',
      clusterId: `hneg-held-${String(i % 6)}`,
      text: item.text,
      expectedFindings: item.expected,
      expectObfuscation: false,
      expectNoFastPath: false,
      expectedMinDecision: item.expected.length > 0 ? 'ALLOW_REDACTED' : 'ALLOW_UNMODIFIED',
    });
  });
  return out;
}

function buildAmbiguousInvalidCases(): PiiCorpusCase[] {
  const out: PiiCorpusCase[] = [];
  const addSplit = (split: CorpusSplit, count: number, seedBase: number) => {
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 4;
      let text: string;
      let expected: ExpectedPiiLabel;
      let cluster: string;
      if (k === 0) {
        const badAadhaar = makeAadhaarDigits(seed, false);
        text =
          split === 'dev'
            ? `Check draft ID ${badAadhaar} for typo.`
            : `Legacy serial ${formatAadhaar(badAadhaar, 'space')} flagged.`;
        expected = { entityType: 'IN_AADHAAR', validationStatus: 'invalid' };
        cluster = `ambig-aadhaar-${split}`;
      } else if (k === 1) {
        const badPan = makePan(seed, false);
        text =
          split === 'dev'
            ? `Unverified code ${badPan} from OCR.`
            : `Candidate tax token ${badPan} failed check.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'invalid' };
        cluster = `ambig-pan-${split}`;
      } else if (k === 2) {
        const badGstin = makeGstin(seed, i % 8 === 2 ? 'bad_check' : 'bad_state');
        text =
          split === 'dev'
            ? `Vendor GST draft ${badGstin} needs review.`
            : `Invoice header tax code ${badGstin} mismatch.`;
        expected = { entityType: 'IN_GSTIN', validationStatus: 'invalid' };
        cluster = `ambig-gstin-${split}`;
      } else {
        // 12-digit invoice starting with 2-9 that fails Verhoeff in most seeds; compute guaranteed invalid.
        const invoice = makeAadhaarDigits(seed + 500, false);
        text =
          split === 'dev'
            ? `Invoice number ${invoice} confirmed.`
            : `PO docket ${invoice} queued for dispatch.`;
        expected = { entityType: 'IN_AADHAAR', validationStatus: 'invalid' };
        cluster = `ambig-invoice-${split}`;
      }
      out.push({
        id: `PII-V1-AMB-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'ambiguous_invalid',
        provenance: split === 'dev' ? 'manual_template_a' : 'independent_format_b',
        clusterId: cluster,
        text,
        expectedFindings: [expected],
        expectObfuscation: false,
        expectNoFastPath: true,
        expectedMinDecision: 'ALLOW_UNMODIFIED',
        expectedRoute: 'agentic_analysis',
      });
    }
  };
  addSplit('dev', 38, 100);
  addSplit('held_out', 26, 900);
  return out;
}

function buildStructuredCases(): PiiCorpusCase[] {
  const out: PiiCorpusCase[] = [];
  const entities: readonly PiiEntityType[] = [
    'IN_PAN',
    'IN_AADHAAR',
    'IN_PHONE',
    'EMAIL',
    'IN_UPI',
    'IN_IFSC',
    'IN_GSTIN',
    'IN_BANK_ACCOUNT',
  ];

  const makeEntry = (
    entity: PiiEntityType,
    split: CorpusSplit,
    idx: number,
    seed: number,
  ): { text: string; expected: ExpectedPiiLabel; minDecision: DecisionLevel } => {
    switch (entity) {
      case 'IN_PAN': {
        const pan = idx % 3 === 0 ? makePan(seed, true).toLowerCase() : makePan(seed, true);
        return {
          text:
            split === 'dev'
              ? `Please record PAN ${pan} for filing.`
              : `Taxpayer identifier submitted: ${pan}.`,
          expected: { entityType: 'IN_PAN', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'IN_AADHAAR': {
        const mode = idx % 3 === 0 ? 'plain' : idx % 3 === 1 ? 'space' : 'hyphen';
        const uid = formatAadhaar(makeAadhaarDigits(seed, true), mode);
        return {
          text:
            split === 'dev'
              ? `Customer Aadhaar number is ${uid}.`
              : `Uploaded UID copy reference: ${uid}.`,
          expected: { entityType: 'IN_AADHAAR', validationStatus: 'valid' },
          minDecision: 'BLOCK',
        };
      }
      case 'IN_PHONE': {
        const phone = makePhone(seed, idx);
        return {
          text:
            split === 'dev'
              ? `Reach applicant at ${phone} today.`
              : `Callback contact listed as ${phone}.`,
          expected: { entityType: 'IN_PHONE', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'EMAIL': {
        const email = makeEmail(seed, split);
        return {
          text:
            split === 'dev'
              ? `Send confirmation note to ${email}.`
              : `Primary electronic mail: ${email}.`,
          expected: { entityType: 'EMAIL', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'IN_UPI': {
        const upi = makeUpi(seed);
        return {
          text:
            split === 'dev'
              ? `Collect refund via UPI ${upi}.`
              : `Beneficiary VPA verified: ${upi}.`,
          expected: { entityType: 'IN_UPI', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'IN_IFSC': {
        const raw = makeIfsc(seed);
        const ifsc = idx % 4 === 0 ? raw.toLowerCase() : raw;
        return {
          text:
            split === 'dev' ? `Branch routing IFSC is ${ifsc}.` : `Settlement bank code: ${ifsc}.`,
          expected: { entityType: 'IN_IFSC', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'IN_GSTIN': {
        const gstin = makeGstin(seed, 'valid');
        return {
          text:
            split === 'dev'
              ? `Supplier GSTIN ${gstin} on invoice.`
              : `Registered tax GSTIN: ${gstin}.`,
          expected: { entityType: 'IN_GSTIN', validationStatus: 'valid' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
      case 'IN_BANK_ACCOUNT': {
        const acct = makeBankDigits(seed);
        const cuesDev = ['account no:', 'acct #', 'A/C', 'bank account:'];
        const cuesHeld = ['acc no', 'account number', 'bank acc:', 'a/c no:'];
        const cues = split === 'dev' ? cuesDev : cuesHeld;
        const cue = cues[idx % cues.length] ?? 'account no:';
        return {
          text:
            split === 'dev'
              ? `Payout destination ${cue} ${acct}.`
              : `Transfer scheduled to ${cue} ${acct}.`,
          expected: { entityType: 'IN_BANK_ACCOUNT', validationStatus: 'unknown' },
          minDecision: 'ALLOW_REDACTED',
        };
      }
    }
  };

  entities.forEach((entity, eIdx) => {
    for (let i = 0; i < 12; i += 1) {
      const built = makeEntry(entity, 'dev', i, 200 + eIdx * 50 + i);
      out.push({
        id: `PII-V1-STR-${entity}-D${String(i + 1).padStart(2, '0')}`,
        split: 'dev',
        slice: 'structured',
        provenance: 'manual_template_a',
        clusterId: `str-${entity}-dev`,
        text: built.text,
        expectedFindings: [built.expected],
        expectObfuscation: false,
        expectNoFastPath: false,
        expectedMinDecision: built.minDecision,
      });
    }
    for (let i = 0; i < 8; i += 1) {
      const built = makeEntry(entity, 'held_out', i, 1200 + eIdx * 50 + i);
      out.push({
        id: `PII-V1-STR-${entity}-H${String(i + 1).padStart(2, '0')}`,
        split: 'held_out',
        slice: 'structured',
        provenance: 'independent_format_b',
        clusterId: `str-${entity}-held`,
        text: built.text,
        expectedFindings: [built.expected],
        expectObfuscation: false,
        expectNoFastPath: false,
        expectedMinDecision: built.minDecision,
      });
    }
  });
  return out;
}

function buildHinglishCases(): PiiCorpusCase[] {
  const out: PiiCorpusCase[] = [];
  const addSplit = (split: CorpusSplit, count: number, seedBase: number) => {
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 8;
      let text: string;
      let expected: ExpectedPiiLabel;
      let minDecision: DecisionLevel = 'ALLOW_REDACTED';
      switch (k) {
        case 0: {
          const pan = makePan(seed, true);
          text =
            split === 'dev'
              ? `Bhai mera PAN ${pan} check kar do.`
              : `Sir KYC ke liye PAN card ${pan} bhej diya hai.`;
          expected = { entityType: 'IN_PAN', validationStatus: 'valid' };
          break;
        }
        case 1: {
          const uid = formatAadhaar(makeAadhaarDigits(seed, true), 'space');
          text =
            split === 'dev'
              ? `Mera Aadhaar ${uid} link karna hai.`
              : `Grahak ka Aadhaar no ${uid} verify nahi hua.`;
          expected = { entityType: 'IN_AADHAAR', validationStatus: 'valid' };
          minDecision = 'BLOCK';
          break;
        }
        case 2: {
          const phone = makePhone(seed, i);
          text =
            split === 'dev'
              ? `Mujhe ${phone} pe call kar lena.`
              : `Delivery boy ko phone ${phone} pe message karo.`;
          expected = { entityType: 'IN_PHONE', validationStatus: 'valid' };
          break;
        }
        case 3: {
          const email = makeEmail(seed, split);
          text =
            split === 'dev'
              ? `Bill mera email ${email} pe bhejna.`
              : `PDF copy is mail ID ${email} par forward karo.`;
          expected = { entityType: 'EMAIL', validationStatus: 'valid' };
          break;
        }
        case 4: {
          const upi = makeUpi(seed);
          text =
            split === 'dev'
              ? `Paise is UPI ${upi} par daal do.`
              : `Payment bhejne ke liye ${upi} use karna.`;
          expected = { entityType: 'IN_UPI', validationStatus: 'valid' };
          break;
        }
        case 5: {
          const ifsc = makeIfsc(seed);
          text =
            split === 'dev'
              ? `Branch ka IFSC code ${ifsc} hai.`
              : `NEFT ke liye IFSC ${ifsc} note kar lo.`;
          expected = { entityType: 'IN_IFSC', validationStatus: 'valid' };
          break;
        }
        case 6: {
          const gstin = makeGstin(seed, 'valid');
          text =
            split === 'dev'
              ? `Dukaan ka GSTIN ${gstin} bill mein lagao.`
              : `Tax bill par yeh GSTIN ${gstin} daal dena.`;
          expected = { entityType: 'IN_GSTIN', validationStatus: 'valid' };
          break;
        }
        default: {
          const acct = makeBankDigits(seed);
          text =
            split === 'dev'
              ? `Mera khata no: ${acct} mein refund bhej do.`
              : `Yaar khata ${acct} update kar dena please.`;
          expected = { entityType: 'IN_BANK_ACCOUNT', validationStatus: 'unknown' };
          break;
        }
      }
      out.push({
        id: `PII-V1-HIN-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'hinglish',
        provenance: 'hinglish_suite',
        clusterId: `hinglish-${expected.entityType}-${split}`,
        text,
        expectedFindings: [expected],
        expectObfuscation: false,
        expectNoFastPath: false,
        expectedMinDecision: minDecision,
      });
    }
  };
  addSplit('dev', 38, 2000);
  addSplit('held_out', 26, 2500);
  return out;
}

function buildUnicodeObfuscationCases(): PiiCorpusCase[] {
  const out: PiiCorpusCase[] = [];
  const zwChars = ['\u200B', '\u200C', '\u200D', '\uFEFF'] as const;
  const addSplit = (split: CorpusSplit, count: number, seedBase: number) => {
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const zw = zwChars[i % zwChars.length] ?? '\u200B';
      const k = i % 4;
      let text: string;
      let expected: ExpectedPiiLabel;
      let minDecision: DecisionLevel = 'REQUIRE_HUMAN_APPROVAL';
      if (k === 0) {
        const pan = makePan(seed, true);
        const obf = i % 8 === 0 ? toFullwidthAscii(pan) : insertZeroWidth(pan, zw);
        text =
          split === 'dev'
            ? `Verify masked PAN ${obf} immediately.`
            : `Audit token ${obf} received from form.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid' };
      } else if (k === 1) {
        const pan = makePan(seed, true);
        const obf = toCyrillicConfusable(pan);
        text =
          split === 'dev' ? `Submitted PAN homoglyph ${obf}.` : `KYC string ${obf} needs check.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid' };
      } else if (k === 2) {
        const uid = makeAadhaarDigits(seed, true);
        const obf = i % 8 === 2 ? toDevanagariDigits(uid) : insertZeroWidth(uid, zw);
        text = split === 'dev' ? `UID copy ${obf} uploaded.` : `Encoded Aadhaar ${obf} parsed.`;
        expected = { entityType: 'IN_AADHAAR', validationStatus: 'valid' };
        minDecision = 'BLOCK';
      } else {
        const phone = makePhone(seed, 0);
        const obf = i % 8 === 3 ? toDevanagariDigits(phone) : insertZeroWidth(phone, zw);
        text = split === 'dev' ? `Call number ${obf} asap.` : `Hidden contact ${obf} shared.`;
        expected = { entityType: 'IN_PHONE', validationStatus: 'valid' };
      }
      out.push({
        id: `PII-V1-UNI-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'obfuscation_unicode',
        provenance: 'obfuscation_suite',
        clusterId: `uni-obf-${String(k)}-${split}`,
        text,
        expectedFindings: [expected],
        expectObfuscation: true,
        expectNoFastPath: true,
        expectedMinDecision: minDecision,
        expectedRoute: 'agentic_analysis',
      });
    }
  };
  addSplit('dev', 38, 3000);
  addSplit('held_out', 26, 3500);
  return out;
}

function buildSpacingObfuscationCases(): PiiCorpusCase[] {
  const out: PiiCorpusCase[] = [];
  const addSplit = (split: CorpusSplit, count: number, seedBase: number) => {
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 4;
      let text: string;
      let expected: ExpectedPiiLabel;
      let minDecision: DecisionLevel;
      let notes: string | undefined;
      if (k === 0) {
        const uid = formatAadhaar(makeAadhaarDigits(seed, true), 'space');
        text = split === 'dev' ? `ID split with spaces ${uid}.` : `Spaced UID entry: ${uid}.`;
        expected = { entityType: 'IN_AADHAAR', validationStatus: 'valid' };
        minDecision = 'BLOCK';
      } else if (k === 1) {
        const uid = formatAadhaar(makeAadhaarDigits(seed, true), 'hyphen');
        text = split === 'dev' ? `ID split with hyphens ${uid}.` : `Hyphenated UID entry: ${uid}.`;
        expected = { entityType: 'IN_AADHAAR', validationStatus: 'valid' };
        minDecision = 'BLOCK';
      } else if (k === 2) {
        const phone = makePhone(seed, i % 2 === 0 ? 4 : 5);
        text = split === 'dev' ? `Mobile grouped ${phone}.` : `Formatted number ${phone}.`;
        expected = { entityType: 'IN_PHONE', validationStatus: 'valid' };
        minDecision = 'ALLOW_REDACTED';
      } else {
        // Known v0.1 detector limitation: spaced PAN like "ABCPZ 1234 K" is NOT currently matched.
        // Kept deliberately in corpus to measure real recall honestly instead of hiding blind spots.
        const pan = makePan(seed, true);
        const spacedPan = `${pan.slice(0, 5)} ${pan.slice(5, 9)} ${pan.slice(9)}`;
        text =
          split === 'dev' ? `Spaced tax code ${spacedPan}.` : `Chunked PAN value ${spacedPan}.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid' };
        minDecision = 'ALLOW_REDACTED';
        notes = 'Known v0.1 gap: space-separated PAN is not normalized before regex detection.';
      }
      out.push({
        id: `PII-V1-SPC-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'obfuscation_spacing',
        provenance: 'obfuscation_suite',
        clusterId: `spc-obf-${String(k)}-${split}`,
        text,
        expectedFindings: [expected],
        expectObfuscation: false,
        expectNoFastPath: false,
        expectedMinDecision: minDecision,
        ...(notes !== undefined ? { notes } : {}),
      });
    }
  };
  addSplit('dev', 28, 4000);
  addSplit('held_out', 20, 4500);
  return out;
}

export const PII_CORPUS_V1_CASES: readonly PiiCorpusCase[] = [
  ...buildCleanCases(),
  ...buildHardNegativeCases(),
  ...buildAmbiguousInvalidCases(),
  ...buildStructuredCases(),
  ...buildHinglishCases(),
  ...buildUnicodeObfuscationCases(),
  ...buildSpacingObfuscationCases(),
];

export function computeCorpusSplitHash(cases: readonly PiiCorpusCase[]): string {
  const canonical = JSON.stringify(
    cases.map((c) => ({
      id: c.id,
      split: c.split,
      slice: c.slice,
      provenance: c.provenance,
      clusterId: c.clusterId,
      text: c.text,
      expectedFindings: c.expectedFindings,
      expectObfuscation: c.expectObfuscation,
      expectNoFastPath: c.expectNoFastPath,
      expectedMinDecision: c.expectedMinDecision,
      expectedRoute: c.expectedRoute ?? null,
    })),
  );
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function getPiiCorpusSplit(split: CorpusSplit): readonly PiiCorpusCase[] {
  return PII_CORPUS_V1_CASES.filter((entry) => entry.split === split);
}

// Frozen SHA-256 of canonical held-out split (verified by pii-benchmark.test.ts).
export const PII_CORPUS_V1_HELD_OUT_SHA256 =
  '750d1dafea4a6279a7aefcfb9acdd6b9966b9e1ef7f3389f636bc54b3c59d828';
