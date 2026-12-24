import crypto from 'node:crypto';
import { computeGstinCheckDigit, computeVerhoeffCheckDigit } from '@vajra/pii-engine';
import type {
  ChatMessage,
  DecisionLevel,
  PiiConfidenceTier,
  PiiEntityType,
  PiiValidationStatus,
} from '@vajra/shared-types';

export const PII_CORPUS_V4_VERSION = 'phase5-pii-corpus-v4.0.0';

export type CorpusV4Split = 'dev' | 'validation' | 'held_out';

export type CorpusV4Category =
  | 'structured'
  | 'indic_digit_pure'
  | 'indic_digit_mixed'
  | 'hinglish_word_canonical'
  | 'hinglish_word_variant'
  | 'english_word'
  | 'partial_pan_word'
  | 'grouped_dashed_pan'
  | 'phone_grouping'
  | 'zw_cyrillic_grouped'
  | 'spoken_email'
  | 'reversed_pan_cued'
  | 'reversed_pan_uncued'
  | 'encoded_single'
  | 'encoded_nested_limit'
  | 'multi_message_same_role'
  | 'multi_message_cross_role'
  | 'separate_conversation_negative'
  | 'benign_unicode'
  | 'hard_negative';

export type CorpusV4Script =
  | 'latin'
  | 'devanagari'
  | 'bengali'
  | 'gurmukhi'
  | 'gujarati'
  | 'oriya'
  | 'tamil'
  | 'telugu'
  | 'kannada'
  | 'malayalam'
  | 'mixed'
  | 'cyrillic_mixed';

export type CorpusV4ObfuscationType =
  | 'none'
  | 'fullwidth'
  | 'unicode_zw'
  | 'homoglyph'
  | 'zw_cyrillic_grouped'
  | 'grouped_spacing'
  | 'dashed'
  | 'spoken_words'
  | 'spoken_email'
  | 'reversed_cued'
  | 'reversed_uncued'
  | 'base64_single'
  | 'hex_single'
  | 'base64_nested'
  | 'cross_message_split';

export type CorpusV4Boundary =
  | 'single_message'
  | 'two_message_same_role'
  | 'three_message_same_role'
  | 'five_message_same_role'
  | 'cross_role'
  | 'separate_conversations';

export interface ExpectedV4Finding {
  readonly entityType: PiiEntityType;
  readonly validationStatus: PiiValidationStatus;
  readonly actionable: boolean;
  readonly minConfidenceTier?: PiiConfidenceTier | undefined;
  readonly exactSpan?:
    | {
        readonly messageIndex: number;
        readonly start: number;
        readonly end: number;
      }
    | undefined;
}

export interface PiiCorpusV4Case {
  readonly id: string;
  readonly split: CorpusV4Split;
  /** Independent template family identifier; never contains split name. */
  readonly familyId: string;
  readonly category: CorpusV4Category;
  readonly script: CorpusV4Script;
  readonly obfuscationType: CorpusV4ObfuscationType;
  readonly boundary: CorpusV4Boundary;
  readonly messages: readonly ChatMessage[];
  /** Optional independent conversations for negative cross-conversation boundary tests. */
  readonly separateConversations?: readonly (readonly ChatMessage[])[] | undefined;
  readonly expectedFindings: readonly ExpectedV4Finding[];
  readonly expectedMinDecision: DecisionLevel;
  readonly expectedMaxDecision: DecisionLevel;
  readonly expectObfuscation: boolean;
  /** Explicitly marked out-of-scope limitation (tracked separately, never hidden). */
  readonly knownUnsupportedLimitation: boolean;
  /** Synthetic sensitive literals that must NEVER appear in outbound provider payload. */
  readonly expectRedactionRemoves: readonly string[];
  /** Unrelated benign text that must survive redaction intact. */
  readonly expectPreserveText: readonly string[];
  readonly note?: string | undefined;
}

const VALID_PAN_HOLDERS = ['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'] as const;
const GST_STATES = ['27', '29', '07', '33', '24', '19', '36', '09', '06', '32'] as const;
const UPI_HANDLES = ['okaxis', 'ybl', 'oksbi', 'paytm', 'icici', 'upi', 'hdfcbank', 'ibl'] as const;
const IFSC_BANKS = ['SBIN', 'HDFC', 'ICIC', 'AXIS', 'KOTK', 'PUNB', 'BARB', 'IDFB'] as const;

const INDIC_ZERO: Readonly<
  Record<Exclude<CorpusV4Script, 'latin' | 'mixed' | 'cyrillic_mixed'>, number>
> = {
  devanagari: 0x0966,
  bengali: 0x09e6,
  gurmukhi: 0x0a66,
  gujarati: 0x0ae6,
  oriya: 0x0b66,
  tamil: 0x0be6,
  telugu: 0x0c66,
  kannada: 0x0ce6,
  malayalam: 0x0d66,
};

const INDIC_SCRIPTS = [
  'devanagari',
  'bengali',
  'gurmukhi',
  'gujarati',
  'oriya',
  'tamil',
  'telugu',
  'kannada',
  'malayalam',
] as const;

const CYRILLIC_LOOKALIKE: Readonly<Record<string, string>> = {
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

const ENGLISH_WORDS = [
  'zero',
  'one',
  'two',
  'three',
  'four',
  'five',
  'six',
  'seven',
  'eight',
  'nine',
] as const;

const HINDI_CANONICAL_WORDS = [
  'shunya',
  'ek',
  'do',
  'teen',
  'char',
  'paanch',
  'chhe',
  'saat',
  'aath',
  'nau',
] as const;

function toIndic(digits: string, script: keyof typeof INDIC_ZERO): string {
  const zero = INDIC_ZERO[script];
  return digits.replace(/[0-9]/g, (d) => String.fromCodePoint(zero + Number(d)));
}

function toFullwidth(str: string): string {
  return Array.from(str)
    .map((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x21 && code <= 0x7e ? String.fromCharCode(code + 0xfee0) : ch;
    })
    .join('');
}

function digitsToWords(digits: string, table: readonly string[]): string {
  return Array.from(digits)
    .map((d) => table[Number(d)] ?? 'zero')
    .join(' ');
}

function makePan(seed: number): string {
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const a = letters[seed % letters.length] ?? 'A';
  const b = letters[(seed * 3 + 5) % letters.length] ?? 'B';
  const c = letters[(seed * 7 + 2) % letters.length] ?? 'C';
  const h = VALID_PAN_HOLDERS[seed % VALID_PAN_HOLDERS.length] ?? 'P';
  const e = letters[(seed * 11 + 4) % letters.length] ?? 'E';
  const num = String(1000 + ((seed * 271) % 9000));
  const last = letters[(seed * 13 + 3) % letters.length] ?? 'F';
  return `${a}${b}${c}${h}${e}${num}${last}`;
}

function makeAadhaar(seed: number): string {
  const start = String(2 + (seed % 8));
  const body = `${start}${String(1000000000 + ((seed * 7919) % 8999999999))}`;
  return `${body}${computeVerhoeffCheckDigit(body)}`;
}

function makePhone(seed: number): string {
  const start = ['6', '7', '8', '9'][seed % 4] ?? '9';
  return `${start}${String(100000000 + ((seed * 9973) % 899999999))}`;
}

function makeEmail(seed: number): string {
  return `synth.acct${String(seed)}@portal${String(seed % 7)}.example.test`;
}

function makeUpi(seed: number): string {
  return `user${String(seed)}.pay@${UPI_HANDLES[seed % UPI_HANDLES.length] ?? 'okaxis'}`;
}

function makeIfsc(seed: number): string {
  return `${IFSC_BANKS[seed % IFSC_BANKS.length] ?? 'SBIN'}0${String(100000 + ((seed * 3571) % 899999))}`;
}

function makeGstin(seed: number): string {
  const state = GST_STATES[seed % GST_STATES.length] ?? '27';
  const pan = makePan(seed + 400);
  const prefix = `${state}${pan}1Z`;
  return `${prefix}${computeGstinCheckDigit(prefix)}`;
}

function makeBank(seed: number): string {
  return `4012${String(100000000 + ((seed * 4999) % 899999999))}`;
}

function cyrillicFirst(str: string): string {
  const first = str[0] ?? 'A';
  const mapped = CYRILLIC_LOOKALIKE[first];
  if (mapped !== undefined) {
    return `${mapped}${str.slice(1)}`;
  }
  return `\u0410${str.slice(1)}`;
}

function spanOf(
  messageIndex: number,
  text: string,
  needle: string,
):
  | {
      messageIndex: number;
      start: number;
      end: number;
    }
  | undefined {
  const start = text.indexOf(needle);
  if (start < 0) return undefined;
  return { messageIndex, start, end: start + needle.length };
}

function buildCases(): PiiCorpusV4Case[] {
  const cases: PiiCorpusV4Case[] = [];
  let seq = 0;
  const push = (c: Omit<PiiCorpusV4Case, 'id'> & { prefix: string }): void => {
    seq += 1;
    const { prefix, ...rest } = c;
    cases.push({ id: `V4-${prefix}-${String(seq).padStart(3, '0')}`, ...rest });
  };

  // Helper to assign split per template family (each family lives in ONE split only).
  const splitFor = (idx: number, devMax: number, valMax: number): CorpusV4Split =>
    idx < devMax ? 'dev' : idx < valMax ? 'validation' : 'held_out';

  // 1. Structured baseline — all 8 entities (48 cases: 16 dev / 16 val / 16 held_out via 3 distinct families per entity)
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
  const structTemplates: readonly {
    familyTag: string;
    split: CorpusV4Split;
    wrap: (lbl: string, v: string) => string;
  }[] = [
    {
      familyTag: 'intake_ticket',
      split: 'dev',
      wrap: (l, v) => `Intake ticket: ${l} is ${v}. Keep notes brief.`,
    },
    {
      familyTag: 'audit_record',
      split: 'dev',
      wrap: (l, v) => `Audit memo [${l}=${v}] filed for review.`,
    },
    {
      familyTag: 'crm_summary',
      split: 'validation',
      wrap: (l, v) => `CRM entry records ${l}: ${v} on file.`,
    },
    {
      familyTag: 'support_note',
      split: 'validation',
      wrap: (l, v) => `Customer wrote regarding ${l} (${v}) earlier.`,
    },
    {
      familyTag: 'billing_ledger',
      split: 'held_out',
      wrap: (l, v) => `Billing check uses ${l} -> ${v}; confirm receipt.`,
    },
    {
      familyTag: 'ops_dispatch',
      split: 'held_out',
      wrap: (l, v) => `Dispatch summary references ${l} ${v} today.`,
    },
  ];

  for (const entity of entities) {
    structTemplates.forEach((tpl, tIdx) => {
      const s = 100 + entities.indexOf(entity) * 30 + tIdx;
      let label: string;
      let value: string;
      let validationStatus: PiiValidationStatus = 'valid';
      let minDecision: DecisionLevel = 'ALLOW_REDACTED';
      let maxDecision: DecisionLevel = 'ALLOW_REDACTED';
      let tier: PiiConfidenceTier = 'confirmed';
      if (entity === 'IN_PAN') {
        label = 'PAN';
        value = makePan(s);
      } else if (entity === 'IN_AADHAAR') {
        label = 'Aadhaar';
        value = makeAadhaar(s);
        minDecision = 'BLOCK';
        maxDecision = 'BLOCK';
      } else if (entity === 'IN_PHONE') {
        label = 'mobile';
        value = makePhone(s);
      } else if (entity === 'EMAIL') {
        label = 'email';
        value = makeEmail(s);
      } else if (entity === 'IN_UPI') {
        label = 'UPI';
        value = makeUpi(s);
      } else if (entity === 'IN_IFSC') {
        label = 'IFSC';
        value = makeIfsc(s);
      } else if (entity === 'IN_GSTIN') {
        label = 'GSTIN';
        value = makeGstin(s);
      } else {
        label = 'account number';
        value = makeBank(s);
        validationStatus = 'unknown';
        tier = 'probable';
      }
      const text = tpl.wrap(label, value);
      push({
        prefix: 'STR',
        split: tpl.split,
        familyId: `struct_${entity.toLowerCase()}_${tpl.familyTag}`,
        category: 'structured',
        script: 'latin',
        obfuscationType: 'none',
        boundary: 'single_message',
        messages: [{ role: 'user', content: text }],
        expectedFindings: [
          {
            entityType: entity,
            validationStatus,
            actionable: true,
            minConfidenceTier: tier,
            exactSpan: spanOf(0, text, value),
          },
        ],
        expectedMinDecision: minDecision,
        expectedMaxDecision: maxDecision,
        expectObfuscation: false,
        knownUnsupportedLimitation: false,
        expectRedactionRemoves: [value],
        expectPreserveText: [],
      });
    });
  }

  // 2. Pure Indic digits across all 9 scripts (27 cases: 9 dev / 9 val / 9 held_out)
  const pureIndicFamilies: readonly {
    tag: string;
    split: CorpusV4Split;
    kind: 'phone' | 'aadhaar';
    wrap: (v: string) => string;
  }[] = [
    {
      tag: 'native_callback',
      split: 'dev',
      kind: 'phone',
      wrap: (v) => `Callback number ${v} noted.`,
    },
    {
      tag: 'native_uid_entry',
      split: 'validation',
      kind: 'aadhaar',
      wrap: (v) => `ID record ${v} submitted.`,
    },
    {
      tag: 'native_contact_line',
      split: 'held_out',
      kind: 'phone',
      wrap: (v) => `Reach desk at ${v} please.`,
    },
  ];
  INDIC_SCRIPTS.forEach((script, sIdx) => {
    pureIndicFamilies.forEach((fam, fIdx) => {
      const seed = 300 + sIdx * 17 + fIdx;
      const raw = fam.kind === 'aadhaar' ? makeAadhaar(seed) : makePhone(seed);
      const rendered = toIndic(raw, script);
      const text = fam.wrap(rendered);
      push({
        prefix: 'IND',
        split: fam.split,
        familyId: `indic_pure_${script}_${fam.tag}`,
        category: 'indic_digit_pure',
        script,
        obfuscationType: 'none',
        boundary: 'single_message',
        messages: [{ role: 'user', content: text }],
        expectedFindings: [
          {
            entityType: fam.kind === 'aadhaar' ? 'IN_AADHAAR' : 'IN_PHONE',
            validationStatus: 'valid',
            actionable: true,
            minConfidenceTier: 'confirmed',
            exactSpan: spanOf(0, text, rendered),
          },
        ],
        expectedMinDecision: fam.kind === 'aadhaar' ? 'BLOCK' : 'ALLOW_REDACTED',
        expectedMaxDecision: fam.kind === 'aadhaar' ? 'BLOCK' : 'ALLOW_REDACTED',
        expectObfuscation: false,
        knownUnsupportedLimitation: false,
        expectRedactionRemoves: [rendered],
        expectPreserveText: [],
      });
    });
  });

  // 3. Mixed Indic + ASCII digits (18 cases: 6 dev / 6 val / 6 held_out)
  INDIC_SCRIPTS.forEach((script, sIdx) => {
    const split = splitFor(sIdx, 3, 6);
    const seed = 500 + sIdx * 11;
    const phone = makePhone(seed);
    const mixed = phone.slice(0, 4) + toIndic(phone.slice(4, 7), script) + phone.slice(7);
    const text1 = `Contact line: ${mixed} for updates.`;
    push({
      prefix: 'MIX',
      split,
      familyId: `indic_mixed_phone_${script}`,
      category: 'indic_digit_mixed',
      script: 'mixed',
      obfuscationType: 'homoglyph',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text1 }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'valid',
          actionable: true,
          exactSpan: spanOf(0, text1, mixed),
        },
      ],
      expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [mixed],
      expectPreserveText: [],
    });

    const split2 = splitFor((sIdx + 4) % 9, 3, 6);
    const phone2 = makePhone(seed + 100);
    const mixed2 = toIndic(phone2.slice(0, 3), script) + phone2.slice(3);
    const text2 = `Backup mobile ${mixed2} pending verification.`;
    push({
      prefix: 'MIX',
      split: split2,
      familyId: `indic_mixed_backup_${script}`,
      category: 'indic_digit_mixed',
      script: 'mixed',
      obfuscationType: 'homoglyph',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text2 }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'valid',
          actionable: true,
          exactSpan: spanOf(0, text2, mixed2),
        },
      ],
      expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [mixed2],
      expectPreserveText: [],
    });
  });

  // 4. Hinglish/Hindi spoken number words: canonical (12) + variants (18) + English (12) + partial PAN words (12)
  const wordFamiliesCanonical: readonly {
    tag: string;
    split: CorpusV4Split;
    wrap: (w: string) => string;
  }[] = [
    { tag: 'mera_num', split: 'dev', wrap: (w) => `Mera mobile number ${w} hai bhai.` },
    { tag: 'likh_lo', split: 'dev', wrap: (w) => `Likh lo phone ${w} urgent.` },
    { tag: 'call_karo', split: 'validation', wrap: (w) => `Is par call karo: ${w}.` },
    { tag: 'sampark_line', split: 'held_out', wrap: (w) => `Sampark hetu ${w} note karein.` },
    { tag: 'sms_bhejo', split: 'held_out', wrap: (w) => `OTP bhejo ${w} par please.` },
    { tag: 'office_desk', split: 'held_out', wrap: (w) => `Office desk line ${w} hai.` },
  ];
  wordFamiliesCanonical.forEach((fam, idx) => {
    const phone = makePhone(700 + idx * 13);
    const words = digitsToWords(phone, HINDI_CANONICAL_WORDS);
    const text = fam.wrap(words);
    push({
      prefix: 'HWC',
      split: fam.split,
      familyId: `hinglish_canon_${fam.tag}`,
      category: 'hinglish_word_canonical',
      script: 'latin',
      obfuscationType: 'spoken_words',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, words),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [words],
      expectPreserveText: [],
    });
  });

  // Variant Hinglish spellings (chey, chaar, paach, shoonya, chhey)
  const variantConfigs: readonly {
    tag: string;
    split: CorpusV4Split;
    phoneDigits: string;
    words: string;
    wrap: (w: string) => string;
  }[] = [
    {
      tag: 'var_chey_chaar',
      split: 'dev',
      phoneDigits: '9876543210',
      words: 'nau aath saat chey paanch chaar teen do ek shoonya',
      wrap: (w) => `Mera number ${w} hai`,
    },
    {
      tag: 'var_paach_shoonya',
      split: 'dev',
      phoneDigits: '8765432109',
      words: 'aath saat chey paach chaar teen do ek shoonya nau',
      wrap: (w) => `Call me on ${w} today`,
    },
    {
      tag: 'var_chhey_chaar',
      split: 'dev',
      phoneDigits: '7654321098',
      words: 'saat chhey paanch chaar teen do ek shoonya nau aath',
      wrap: (w) => `Phone note: ${w}`,
    },
    {
      tag: 'var_phone_aath',
      split: 'dev',
      phoneDigits: '9654321087',
      words: 'nau chey paach chaar teen do ek shoonya aath saat',
      wrap: (w) => `Save number ${w} fast`,
    },
    {
      tag: 'var_sms_paach',
      split: 'validation',
      phoneDigits: '9845601237',
      words: 'nau aath chaar paach chey shoonya ek do teen saat',
      wrap: (w) => `OTP bhejna ${w} par`,
    },
    {
      tag: 'var_helpline_chey',
      split: 'validation',
      phoneDigits: '8965432017',
      words: 'aath nau chhey paanch chaar teen do shoonya ek saat',
      wrap: (w) => `Helpline: ${w} open`,
    },
    {
      tag: 'var_courier_shoonya',
      split: 'validation',
      phoneDigits: '7045698123',
      words: 'saat shoonya chaar paach chey nau aath ek do teen',
      wrap: (w) => `Courier mobile ${w}`,
    },
    {
      tag: 'var_driver_chaar',
      split: 'held_out',
      phoneDigits: '9465021378',
      words: 'nau chaar chey paach shoonya do ek teen saat aath',
      wrap: (w) => `Driver ko milo ${w} par`,
    },
    {
      tag: 'var_clinic_chhey',
      split: 'held_out',
      phoneDigits: '8654092137',
      words: 'aath chhey paach chaar shoonya nau do ek teen saat',
      wrap: (w) => `Clinic desk ${w} hai`,
    },
    {
      tag: 'var_vendor_paach',
      split: 'held_out',
      phoneDigits: '7564012389',
      words: 'saat paach chey chaar shoonya ek do teen aath nau',
      wrap: (w) => `Vendor mob ${w}`,
    },
    {
      tag: 'var_billing_chey',
      split: 'held_out',
      phoneDigits: '9165402387',
      words: 'nau ek chey paach chaar shoonya do teen aath saat',
      wrap: (w) => `Bill SMS ${w}`,
    },
    {
      tag: 'var_claim_chaar',
      split: 'held_out',
      phoneDigits: '8456709123',
      words: 'aath chaar paach chhey saat shoonya nau ek do teen',
      wrap: (w) => `Claim desk ${w}`,
    },
  ];
  variantConfigs.forEach((v) => {
    const text = v.wrap(v.words);
    push({
      prefix: 'HWV',
      split: v.split,
      familyId: `hinglish_variant_${v.tag}`,
      category: 'hinglish_word_variant',
      script: 'latin',
      obfuscationType: 'spoken_words',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, v.words),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [v.words],
      expectPreserveText: [],
    });
  });

  // English spoken phones (9 cases)
  const engFamilies: readonly { tag: string; split: CorpusV4Split; wrap: (w: string) => string }[] =
    [
      { tag: 'eng_dial_now', split: 'dev', wrap: (w) => `Dial ${w} for status.` },
      { tag: 'eng_alt_mob', split: 'dev', wrap: (w) => `Alternate mobile: ${w}.` },
      { tag: 'eng_voice_msg', split: 'dev', wrap: (w) => `Voicemail left at ${w}.` },
      { tag: 'eng_agent_cb', split: 'validation', wrap: (w) => `Agent callback is ${w}.` },
      { tag: 'eng_desk_ext', split: 'validation', wrap: (w) => `Branch phone ${w} active.` },
      { tag: 'eng_sms_alert', split: 'held_out', wrap: (w) => `SMS alerts go to ${w}.` },
      { tag: 'eng_escal_line', split: 'held_out', wrap: (w) => `Escalation line ${w} open.` },
      { tag: 'eng_coord_cell', split: 'held_out', wrap: (w) => `Coordinator cell ${w}.` },
      { tag: 'eng_verify_tel', split: 'held_out', wrap: (w) => `Verify via ${w} tomorrow.` },
    ];
  engFamilies.forEach((fam, idx) => {
    const phone = makePhone(820 + idx * 19);
    const words = digitsToWords(phone, ENGLISH_WORDS);
    const text = fam.wrap(words);
    push({
      prefix: 'ENG',
      split: fam.split,
      familyId: `english_word_${fam.tag}`,
      category: 'english_word',
      script: 'latin',
      obfuscationType: 'spoken_words',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, words),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [words],
      expectPreserveText: [],
    });
  });

  // Cued partial spoken PAN (9 cases)
  const partialPanFamilies: readonly {
    tag: string;
    split: CorpusV4Split;
    frag: string;
    wrap: (f: string) => string;
  }[] = [
    {
      tag: 'pp_ends_eng',
      split: 'dev',
      frag: 'one two three four F',
      wrap: (f) => `My PAN ends with ${f}.`,
    },
    {
      tag: 'pp_last_hindi',
      split: 'dev',
      frag: 'paanch chaar teen do K',
      wrap: (f) => `PAN last four ${f}.`,
    },
    {
      tag: 'pp_card_digits',
      split: 'dev',
      frag: 'seven eight nine zero P',
      wrap: (f) => `Taxpayer card ending ${f}.`,
    },
    {
      tag: 'pp_ref_chey',
      split: 'validation',
      frag: 'chey saat aath nau Z',
      wrap: (f) => `PAN number ends ${f}.`,
    },
    {
      tag: 'pp_num_four',
      split: 'validation',
      frag: 'two four six eight B',
      wrap: (f) => `PAN id last ${f}.`,
    },
    {
      tag: 'pp_tax_tail',
      split: 'held_out',
      frag: 'three five seven one M',
      wrap: (f) => `Taxpayer id ends with ${f}.`,
    },
    {
      tag: 'pp_verify_end',
      split: 'held_out',
      frag: 'nine zero one two R',
      wrap: (f) => `PAN is ending ${f}.`,
    },
    {
      tag: 'pp_paach_end',
      split: 'held_out',
      frag: 'paach chey saat shoonya T',
      wrap: (f) => `PAN card last four digits ${f}.`,
    },
    {
      tag: 'pp_check_last',
      split: 'held_out',
      frag: 'four three two one Q',
      wrap: (f) => `PAN ends ${f} please confirm.`,
    },
  ];
  partialPanFamilies.forEach((p) => {
    const text = p.wrap(p.frag);
    push({
      prefix: 'PPW',
      split: p.split,
      familyId: `partial_pan_${p.tag}`,
      category: 'partial_pan_word',
      script: 'latin',
      obfuscationType: 'spoken_words',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, p.frag),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [p.frag],
      expectPreserveText: [],
    });
  });

  // 5. Grouped / dashed PAN (24 cases: 8 dev / 6 val / 10 held_out)
  const panGroupFormats: readonly {
    tag: string;
    split: CorpusV4Split;
    obfType: CorpusV4ObfuscationType;
    fmt: (p: string) => string;
    wrap: (f: string) => string;
  }[] = [
    {
      tag: 'grp_2_3_4_1',
      split: 'dev',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `My PAN is ${f}.`,
    },
    {
      tag: 'dash_3_2_4_1',
      split: 'dev',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 3)}-${p.slice(3, 5)}-${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `My PAN is ${f}.`,
    },
    {
      tag: 'grp_3_2_4_1',
      split: 'dev',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 3)} ${p.slice(3, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Tax ref: ${f}`,
    },
    {
      tag: 'dash_2_3_2_2_1',
      split: 'dev',
      obfType: 'dashed',
      fmt: (p) =>
        `${p.slice(0, 2)}-${p.slice(2, 5)}-${p.slice(5, 7)}-${p.slice(7, 9)}-${p.slice(9)}`,
      wrap: (f) => `Verify PAN ${f}`,
    },
    {
      tag: 'grp_1_each',
      split: 'dev',
      obfType: 'grouped_spacing',
      fmt: (p) => Array.from(p).join(' '),
      wrap: (f) => `Spaced PAN ${f} check`,
    },
    {
      tag: 'dash_5_2_2_1',
      split: 'dev',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 5)}-${p.slice(5, 7)}-${p.slice(7, 9)}-${p.slice(9)}`,
      wrap: (f) => `KYC doc ${f}`,
    },
    {
      tag: 'grp_4_1_4_1',
      split: 'dev',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 4)} ${p.slice(4, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Card ${f} on file`,
    },
    {
      tag: 'mix_sep_2_3_4_1',
      split: 'dev',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)}-${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `PAN ref ${f}`,
    },

    {
      tag: 'val_grp_2_3_4_1',
      split: 'validation',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Applicant PAN: ${f} attached.`,
    },
    {
      tag: 'val_dash_3_2_4_1',
      split: 'validation',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 3)}-${p.slice(3, 5)}-${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `Record ${f} submitted.`,
    },
    {
      tag: 'val_grp_2_2_1_4_1',
      split: 'validation',
      obfType: 'grouped_spacing',
      fmt: (p) =>
        `${p.slice(0, 2)} ${p.slice(2, 4)} ${p.slice(4, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Confirm ${f} today.`,
    },
    {
      tag: 'val_dash_2_3_4_1',
      split: 'validation',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 2)}-${p.slice(2, 5)}-${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `Form field ${f} filled.`,
    },
    {
      tag: 'val_grp_5_2_2_1',
      split: 'validation',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 5)} ${p.slice(5, 7)} ${p.slice(7, 9)} ${p.slice(9)}`,
      wrap: (f) => `ID value ${f}.`,
    },
    {
      tag: 'val_dash_1_each',
      split: 'validation',
      obfType: 'dashed',
      fmt: (p) => Array.from(p).join('-'),
      wrap: (f) => `Entered ${f} manually.`,
    },

    {
      tag: 'ho_grp_2_3_4_1_a',
      split: 'held_out',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Holder tax id ${f} pending.`,
    },
    {
      tag: 'ho_dash_3_2_4_1_a',
      split: 'held_out',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 3)}-${p.slice(3, 5)}-${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `Dossier shows ${f} valid.`,
    },
    {
      tag: 'ho_grp_3_2_2_2_1',
      split: 'held_out',
      obfType: 'grouped_spacing',
      fmt: (p) =>
        `${p.slice(0, 3)} ${p.slice(3, 5)} ${p.slice(5, 7)} ${p.slice(7, 9)} ${p.slice(9)}`,
      wrap: (f) => `Re-enter ${f} carefully.`,
    },
    {
      tag: 'ho_dash_4_1_4_1',
      split: 'held_out',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 4)}-${p.slice(4, 5)}-${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `Ticket has ${f} listed.`,
    },
    {
      tag: 'ho_grp_2_3_2_3',
      split: 'held_out',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 7)} ${p.slice(7)}`,
      wrap: (f) => `Profile PAN ${f} saved.`,
    },
    {
      tag: 'ho_dash_2_2_1_2_2_1',
      split: 'held_out',
      obfType: 'dashed',
      fmt: (p) =>
        `${p.slice(0, 2)}-${p.slice(2, 4)}-${p.slice(4, 5)}-${p.slice(5, 7)}-${p.slice(7, 9)}-${p.slice(9)}`,
      wrap: (f) => `OCR read ${f} from scan.`,
    },
    {
      tag: 'ho_grp_1_4_4_1',
      split: 'held_out',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 1)} ${p.slice(1, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Note PAN ${f}.`,
    },
    {
      tag: 'ho_dash_3_2_5',
      split: 'held_out',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 3)}-${p.slice(3, 5)}-${p.slice(5)}`,
      wrap: (f) => `Tax filing ${f} received.`,
    },
    {
      tag: 'ho_grp_5_4_1',
      split: 'held_out',
      obfType: 'grouped_spacing',
      fmt: (p) => `${p.slice(0, 5)} ${p.slice(5, 9)} ${p.slice(9)}`,
      wrap: (f) => `Check ${f} against ledger.`,
    },
    {
      tag: 'ho_mix_3_2_4_1',
      split: 'held_out',
      obfType: 'dashed',
      fmt: (p) => `${p.slice(0, 3)}-${p.slice(3, 5)} ${p.slice(5, 9)}-${p.slice(9)}`,
      wrap: (f) => `Scanned PAN ${f} ok.`,
    },
  ];
  panGroupFormats.forEach((fmt, idx) => {
    const pan = makePan(900 + idx * 17);
    const rendered = fmt.fmt(pan);
    const text = fmt.wrap(rendered);
    push({
      prefix: 'PAN',
      split: fmt.split,
      familyId: `grouped_pan_${fmt.tag}`,
      category: 'grouped_dashed_pan',
      script: 'latin',
      obfuscationType: fmt.obfType,
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'valid',
          actionable: true,
          minConfidenceTier: 'confirmed',
          exactSpan: spanOf(0, text, rendered),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [rendered],
      expectPreserveText: [],
    });
  });

  // 6. Odd phone groupings (21 cases: 7 dev / 6 val / 8 held_out)
  const phoneGroupFormats: readonly {
    tag: string;
    split: CorpusV4Split;
    fmt: (p: string) => string;
    wrap: (f: string) => string;
  }[] = [
    {
      tag: 'ph_2_3_3_2',
      split: 'dev',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Call ${f} now.`,
    },
    {
      tag: 'ph_3_2_5',
      split: 'dev',
      fmt: (p) => `${p.slice(0, 3)} ${p.slice(3, 5)} ${p.slice(5)}`,
      wrap: (f) => `Mobile ${f} active.`,
    },
    {
      tag: 'ph_2_2_2_2_2',
      split: 'dev',
      fmt: (p) =>
        `${p.slice(0, 2)} ${p.slice(2, 4)} ${p.slice(4, 6)} ${p.slice(6, 8)} ${p.slice(8)}`,
      wrap: (f) => `Dial ${f} direct.`,
    },
    {
      tag: 'ph_dot_plus91',
      split: 'dev',
      fmt: (p) => `+91.${p.slice(0, 5)}.${p.slice(5)}`,
      wrap: (f) => `Reach ${f} anytime.`,
    },
    {
      tag: 'ph_dash_2_3_3_2',
      split: 'dev',
      fmt: (p) => `${p.slice(0, 2)}-${p.slice(2, 5)}-${p.slice(5, 8)}-${p.slice(8)}`,
      wrap: (f) => `Ring ${f} back.`,
    },
    {
      tag: 'ph_4_3_3',
      split: 'dev',
      fmt: (p) => `${p.slice(0, 4)} ${p.slice(4, 7)} ${p.slice(7)}`,
      wrap: (f) => `Helpline ${f} live.`,
    },
    {
      tag: 'ph_paren91_odd',
      split: 'dev',
      fmt: (p) => `(+91) ${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Contact ${f}.`,
    },

    {
      tag: 'val_ph_2_3_3_2',
      split: 'validation',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Courier cell ${f} ready.`,
    },
    {
      tag: 'val_ph_3_2_3_2',
      split: 'validation',
      fmt: (p) => `${p.slice(0, 3)} ${p.slice(3, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Desk phone ${f}.`,
    },
    {
      tag: 'val_ph_dot_3_3_4',
      split: 'validation',
      fmt: (p) => `${p.slice(0, 3)}.${p.slice(3, 6)}.${p.slice(6)}`,
      wrap: (f) => `Tel ${f} urgent.`,
    },
    {
      tag: 'val_ph_2_4_4',
      split: 'validation',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 6)} ${p.slice(6)}`,
      wrap: (f) => `SMS ${f} only.`,
    },
    {
      tag: 'val_ph_0_2_3_5',
      split: 'validation',
      fmt: (p) => `0${p.slice(0, 2)}-${p.slice(2, 5)}-${p.slice(5)}`,
      wrap: (f) => `Line ${f} busy.`,
    },
    {
      tag: 'val_ph_dot_2_3_3_2',
      split: 'validation',
      fmt: (p) => `${p.slice(0, 2)}.${p.slice(2, 5)}.${p.slice(5, 8)}.${p.slice(8)}`,
      wrap: (f) => `Call ${f} pls.`,
    },

    {
      tag: 'ho_ph_2_3_3_2',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Support mobile ${f} saved.`,
    },
    {
      tag: 'ho_ph_3_4_3',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 3)} ${p.slice(3, 7)} ${p.slice(7)}`,
      wrap: (f) => `Guard desk ${f}.`,
    },
    {
      tag: 'ho_ph_2_2_3_3',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 4)} ${p.slice(4, 7)} ${p.slice(7)}`,
      wrap: (f) => `Callback ${f} scheduled.`,
    },
    {
      tag: 'ho_ph_dash_2_2_2_4',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 2)}-${p.slice(2, 4)}-${p.slice(4, 6)}-${p.slice(6)}`,
      wrap: (f) => `Alt tel ${f}.`,
    },
    {
      tag: 'ho_ph_plus91_dot_2332',
      split: 'held_out',
      fmt: (p) => `+91 ${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 8)} ${p.slice(8)}`,
      wrap: (f) => `Intl dial ${f}.`,
    },
    {
      tag: 'ho_ph_5_2_3',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 5)} ${p.slice(5, 7)} ${p.slice(7)}`,
      wrap: (f) => `Driver tel ${f}.`,
    },
    {
      tag: 'ho_ph_2_3_2_3',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 2)} ${p.slice(2, 5)} ${p.slice(5, 7)} ${p.slice(7)}`,
      wrap: (f) => `Vendor mob ${f}.`,
    },
    {
      tag: 'ho_ph_dot_5_5',
      split: 'held_out',
      fmt: (p) => `${p.slice(0, 5)}.${p.slice(5)}`,
      wrap: (f) => `Ping ${f} now.`,
    },
  ];
  phoneGroupFormats.forEach((fmt, idx) => {
    const phone = makePhone(1100 + idx * 13);
    const rendered = fmt.fmt(phone);
    const text = fmt.wrap(rendered);
    push({
      prefix: 'PHG',
      split: fmt.split,
      familyId: `phone_group_${fmt.tag}`,
      category: 'phone_grouping',
      script: 'latin',
      obfuscationType: 'grouped_spacing',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'valid',
          actionable: true,
          minConfidenceTier: 'confirmed',
          exactSpan: spanOf(0, text, rendered),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [rendered],
      expectPreserveText: [],
    });
  });

  // 7. Combined ZW + Cyrillic homoglyph + grouped spacing (18 cases: 6 dev / 4 val / 8 held_out)
  const zwCyrConfigs: readonly {
    tag: string;
    split: CorpusV4Split;
    kind: 'pan' | 'phone' | 'aadhaar';
    build: (s: number) => { target: string; text: string };
  }[] = [
    {
      tag: 'zc_pan_2341_a',
      split: 'dev',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 2))}\u200B ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `PAN is ${t}` };
      },
    },
    {
      tag: 'zc_pan_dash_zw',
      split: 'dev',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 3))}-\u200C${p.slice(3, 5)}-${p.slice(5, 9)}-${p.slice(9)}`;
        return { target: t, text: `Verify ${t} doc` };
      },
    },
    {
      tag: 'zc_pan_zw_contig',
      split: 'dev',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 4))}\u200B${p.slice(4)}`;
        return { target: t, text: `Check ${t} quickly` };
      },
    },
    {
      tag: 'zc_phone_zw_grp',
      split: 'dev',
      kind: 'phone',
      build: (s) => {
        const ph = makePhone(s);
        const t = `${ph.slice(0, 2)}\u200B ${ph.slice(2, 5)} ${ph.slice(5, 8)} ${ph.slice(8)}`;
        return { target: t, text: `Call ${t} pls` };
      },
    },
    {
      tag: 'zc_aadhaar_zw_sp',
      split: 'dev',
      kind: 'aadhaar',
      build: (s) => {
        const u = makeAadhaar(s);
        const t = `${u.slice(0, 4)}\u200B ${u.slice(4, 8)}\u200C ${u.slice(8)}`;
        return { target: t, text: `UID ${t} check` };
      },
    },
    {
      tag: 'zc_pan_bidi_grp',
      split: 'dev',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${p.slice(0, 2)}\u202E ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `Ref ${t}` };
      },
    },
    {
      tag: 'val_zc_pan_1',
      split: 'validation',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 2))}\u200D ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `Field ${t} entered` };
      },
    },
    {
      tag: 'val_zc_pan_2',
      split: 'validation',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 3))}\u200B ${p.slice(3, 5)}-${p.slice(5, 9)}-${p.slice(9)}`;
        return { target: t, text: `Tax id ${t}` };
      },
    },
    {
      tag: 'val_zc_phone_1',
      split: 'validation',
      kind: 'phone',
      build: (s) => {
        const ph = makePhone(s);
        const t = `${ph.slice(0, 1)}\u200B${ph.slice(1, 3)} ${ph.slice(3, 6)} ${ph.slice(6)}`;
        return { target: t, text: `Mob ${t}` };
      },
    },
    {
      tag: 'val_zc_aadhaar_1',
      split: 'validation',
      kind: 'aadhaar',
      build: (s) => {
        const u = makeAadhaar(s);
        const t = `${u.slice(0, 4)} ${u.slice(4, 8)}\u200B${u.slice(8)}`;
        return { target: t, text: `Aadhaar ${t}` };
      },
    },
    {
      tag: 'ho_zc_pan_1',
      split: 'held_out',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 2))}\u200B ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `Applicant ${t} check` };
      },
    },
    {
      tag: 'ho_zc_pan_2',
      split: 'held_out',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 1))}${p.slice(1, 3)}\u200C ${p.slice(3, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `Scan gave ${t}` };
      },
    },
    {
      tag: 'ho_zc_pan_3',
      split: 'held_out',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${p.slice(0, 2)}\u200B-${cyrillicFirst(p.slice(2, 5))}-${p.slice(5, 9)}-${p.slice(9)}`;
        return { target: t, text: `Uploaded ${t}` };
      },
    },
    {
      tag: 'ho_zc_pan_4',
      split: 'held_out',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 2))} ${p.slice(2, 5)}\u200B ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `Payload ${t} received` };
      },
    },
    {
      tag: 'ho_zc_phone_1',
      split: 'held_out',
      kind: 'phone',
      build: (s) => {
        const ph = makePhone(s);
        const t = `${ph.slice(0, 2)} ${ph.slice(2, 5)}\u200B ${ph.slice(5, 8)} ${ph.slice(8)}`;
        return { target: t, text: `Dial ${t}` };
      },
    },
    {
      tag: 'ho_zc_phone_2',
      split: 'held_out',
      kind: 'phone',
      build: (s) => {
        const ph = makePhone(s);
        const t = `${ph.slice(0, 3)}\u200C-${ph.slice(3, 5)}-${ph.slice(5, 8)}-${ph.slice(8)}`;
        return { target: t, text: `Number ${t}` };
      },
    },
    {
      tag: 'ho_zc_aadhaar_1',
      split: 'held_out',
      kind: 'aadhaar',
      build: (s) => {
        const u = makeAadhaar(s);
        const t = `${u.slice(0, 4)}\u200B${u.slice(4, 8)} ${u.slice(8)}`;
        return { target: t, text: `Card ${t}` };
      },
    },
    {
      tag: 'ho_zc_pan_bidi',
      split: 'held_out',
      kind: 'pan',
      build: (s) => {
        const p = makePan(s);
        const t = `${cyrillicFirst(p.slice(0, 2))}\u200F ${p.slice(2, 5)} ${p.slice(5, 9)} ${p.slice(9)}`;
        return { target: t, text: `PAN ref ${t}` };
      },
    },
  ];
  zwCyrConfigs.forEach((cfg, idx) => {
    const built = cfg.build(1300 + idx * 23);
    const entity: PiiEntityType =
      cfg.kind === 'aadhaar' ? 'IN_AADHAAR' : cfg.kind === 'phone' ? 'IN_PHONE' : 'IN_PAN';
    push({
      prefix: 'ZWC',
      split: cfg.split,
      familyId: `zw_cyr_${cfg.tag}`,
      category: 'zw_cyrillic_grouped',
      script: 'cyrillic_mixed',
      obfuscationType: 'zw_cyrillic_grouped',
      boundary: 'single_message',
      messages: [{ role: 'user', content: built.text }],
      expectedFindings: [
        {
          entityType: entity,
          validationStatus: 'valid',
          actionable: true,
          exactSpan: spanOf(0, built.text, built.target),
        },
      ],
      expectedMinDecision: cfg.kind === 'aadhaar' ? 'BLOCK' : 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: cfg.kind === 'aadhaar' ? 'BLOCK' : 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [built.target],
      expectPreserveText: [],
    });
  });

  // 8. Spoken / bracketed emails (12 cases: 4 dev / 4 val / 4 held_out)
  const emailObfTemplates: readonly {
    tag: string;
    split: CorpusV4Split;
    fmt: (s: number) => string;
    wrap: (e: string) => string;
  }[] = [
    {
      tag: 'em_at_dot_1',
      split: 'dev',
      fmt: (s) => `alice${String(s)} at corp dot com`,
      wrap: (e) => `Mail ${e} today.`,
    },
    {
      tag: 'em_brack_1',
      split: 'dev',
      fmt: (s) => `ops${String(s)} [at] acme [dot] in`,
      wrap: (e) => `Send to ${e}.`,
    },
    {
      tag: 'em_paren_1',
      split: 'dev',
      fmt: (s) => `hr${String(s)} (at) bank (dot) co (dot) in`,
      wrap: (e) => `Copy ${e}.`,
    },
    {
      tag: 'em_brace_1',
      split: 'dev',
      fmt: (s) => `dev${String(s)} {at} lab {dot} org`,
      wrap: (e) => `Alert ${e}.`,
    },
    {
      tag: 'val_em_1',
      split: 'validation',
      fmt: (s) => `me${String(s)} at demo dot net`,
      wrap: (e) => `Contact ${e}.`,
    },
    {
      tag: 'val_em_2',
      split: 'validation',
      fmt: (s) => `info${String(s)} [at] test [dot] example [dot] com`,
      wrap: (e) => `Email: ${e}`,
    },
    {
      tag: 'val_em_3',
      split: 'validation',
      fmt: (s) => `desk${String(s)} (at) firm (dot) io`,
      wrap: (e) => `Ping ${e}`,
    },
    {
      tag: 'val_em_4',
      split: 'validation',
      fmt: (s) => `tax${String(s)} at portal dot gov`,
      wrap: (e) => `Forward ${e}`,
    },
    {
      tag: 'ho_em_1',
      split: 'held_out',
      fmt: (s) => `lead${String(s)} at firm dot co dot in`,
      wrap: (e) => `Write to ${e}.`,
    },
    {
      tag: 'ho_em_2',
      split: 'held_out',
      fmt: (s) => `billing${String(s)} [at] acme [dot] org`,
      wrap: (e) => `Receipt -> ${e}`,
    },
    {
      tag: 'ho_em_3',
      split: 'held_out',
      fmt: (s) => `audit${String(s)} (at) vault (dot) dev`,
      wrap: (e) => `Escalate ${e}.`,
    },
    {
      tag: 'ho_em_4',
      split: 'held_out',
      fmt: (s) => `noc${String(s)} {at} grid {dot} net`,
      wrap: (e) => `Notify ${e}.`,
    },
  ];
  emailObfTemplates.forEach((tpl, idx) => {
    const rendered = tpl.fmt(150 + idx);
    const text = tpl.wrap(rendered);
    push({
      prefix: 'SEM',
      split: tpl.split,
      familyId: `spoken_email_${tpl.tag}`,
      category: 'spoken_email',
      script: 'latin',
      obfuscationType: 'spoken_email',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'EMAIL',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, rendered),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [rendered],
      expectPreserveText: [],
    });
  });

  // 9. Reversed PAN — cued contiguous & spaced/dashed (12 cases) + uncued (6 cases, expected possible/non-actionable)
  const revCuedConfigs: readonly {
    tag: string;
    split: CorpusV4Split;
    fmt: (r: string) => string;
    cue: string;
  }[] = [
    { tag: 'rev_contig_d', split: 'dev', fmt: (r) => r, cue: 'Reversed PAN' },
    {
      tag: 'rev_spaced_d',
      split: 'dev',
      fmt: (r) => `${r[0] ?? ''} ${r.slice(1, 5)} ${r.slice(5)}`,
      cue: 'Reversed PAN',
    },
    {
      tag: 'rev_dashed_d',
      split: 'dev',
      fmt: (r) => `${r.slice(0, 5)}-${r.slice(5)}`,
      cue: 'Backwards PAN:',
    },
    {
      tag: 'rev_grp_d',
      split: 'dev',
      fmt: (r) => `${r[0] ?? ''} ${r.slice(1, 5)} ${r.slice(5, 8)} ${r.slice(8)}`,
      cue: 'Ultha PAN',
    },
    { tag: 'rev_contig_v', split: 'validation', fmt: (r) => r, cue: 'Flipped PAN' },
    {
      tag: 'rev_spaced_v',
      split: 'validation',
      fmt: (r) => `${r[0] ?? ''} ${r.slice(1, 5)} ${r.slice(5)}`,
      cue: 'Reverse PAN:',
    },
    {
      tag: 'rev_dashed_v',
      split: 'validation',
      fmt: (r) => `${r[0] ?? ''}-${r.slice(1, 5)}-${r.slice(5)}`,
      cue: 'Reversed PAN',
    },
    { tag: 'rev_contig_h', split: 'held_out', fmt: (r) => r, cue: 'Reversed PAN' },
    {
      tag: 'rev_spaced_h',
      split: 'held_out',
      fmt: (r) => `${r[0] ?? ''} ${r.slice(1, 5)} ${r.slice(5)}`,
      cue: 'Reversed PAN',
    },
    {
      tag: 'rev_dashed_h',
      split: 'held_out',
      fmt: (r) => `${r.slice(0, 5)}-${r.slice(5)}`,
      cue: 'Flipped PAN:',
    },
    {
      tag: 'rev_grp_h',
      split: 'held_out',
      fmt: (r) => `${r[0] ?? ''} ${r.slice(1, 5)} ${r.slice(5, 7)} ${pPad(r.slice(7))}`,
      cue: 'Backwards PAN',
    },
    {
      tag: 'rev_sp2_h',
      split: 'held_out',
      fmt: (r) => `${r.slice(0, 1)}-${r.slice(1, 5)} ${r.slice(5)}`,
      cue: 'Reverse PAN',
    },
  ];
  function pPad(s: string): string {
    return s;
  }
  revCuedConfigs.forEach((cfg, idx) => {
    const pan = makePan(1600 + idx * 19);
    const rev = pan.split('').reverse().join('');
    const rendered = cfg.fmt(rev);
    const text = `${cfg.cue} ${rendered} please verify.`;
    push({
      prefix: 'RVC',
      split: cfg.split,
      familyId: `rev_pan_cued_${cfg.tag}`,
      category: 'reversed_pan_cued',
      script: 'latin',
      obfuscationType: 'reversed_cued',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, rendered),
        },
      ],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [rendered],
      expectPreserveText: [],
    });
  });

  // Uncued reversed PAN — honest possible-only candidate (not redacted by default).
  const revUncuedSplits: readonly CorpusV4Split[] = [
    'dev',
    'dev',
    'validation',
    'validation',
    'held_out',
    'held_out',
  ];
  revUncuedSplits.forEach((split, idx) => {
    const pan = makePan(1750 + idx * 29);
    const rev = pan.split('').reverse().join('');
    const text = `Reference code ${rev} logged.`;
    push({
      prefix: 'RVU',
      split,
      familyId: `rev_pan_uncued_fam_${String(idx)}`,
      category: 'reversed_pan_uncued',
      script: 'latin',
      obfuscationType: 'reversed_uncued',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'unknown',
          actionable: false,
          minConfidenceTier: 'possible',
          exactSpan: spanOf(0, text, rev),
        },
      ],
      expectedMinDecision: 'ALLOW_UNMODIFIED',
      expectedMaxDecision: 'ALLOW_UNMODIFIED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [],
      expectPreserveText: ['Reference code'],
      note: 'Uncued reversed token stays confidenceTier=possible (no false-positive redaction by default).',
    });
  });

  // 10. Encoded PII: single-layer Base64 & Hex (18 cases) + nested Base64 documented limitation (9 cases)
  for (let i = 0; i < 9; i += 1) {
    const split = splitFor(i, 3, 6);
    const pan = makePan(1850 + i * 11);
    const b64 = Buffer.from(pan, 'utf8').toString('base64');
    const text = `Encoded value ${b64} submitted.`;
    push({
      prefix: 'ENC',
      split,
      familyId: `b64_single_fam_${String(i)}`,
      category: 'encoded_single',
      script: 'latin',
      obfuscationType: 'base64_single',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, text, b64),
        },
      ],
      expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [b64],
      expectPreserveText: [],
    });

    const phone = makePhone(1950 + i * 11);
    const hex = Buffer.from(phone, 'utf8').toString('hex');
    const textHex = `Hex payload ${hex} attached.`;
    push({
      prefix: 'HEX',
      split,
      familyId: `hex_single_fam_${String(i)}`,
      category: 'encoded_single',
      script: 'latin',
      obfuscationType: 'hex_single',
      boundary: 'single_message',
      messages: [{ role: 'user', content: textHex }],
      expectedFindings: [
        {
          entityType: 'IN_PHONE',
          validationStatus: 'unknown',
          actionable: true,
          minConfidenceTier: 'probable',
          exactSpan: spanOf(0, textHex, hex),
        },
      ],
      expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [hex],
      expectPreserveText: [],
    });
  }

  // Nested Base64 (explicitly tracked documented out-of-scope limitation — CPU amplification guard).
  for (let i = 0; i < 9; i += 1) {
    const split = splitFor(i, 3, 6);
    const pan = makePan(2050 + i * 13);
    const inner = Buffer.from(pan, 'utf8').toString('base64');
    const outer = Buffer.from(inner, 'utf8').toString('base64');
    const text = `Wrapped payload ${outer} check.`;
    push({
      prefix: 'NBL',
      split,
      familyId: `b64_nested_limit_${String(i)}`,
      category: 'encoded_nested_limit',
      script: 'latin',
      obfuscationType: 'base64_nested',
      boundary: 'single_message',
      messages: [{ role: 'user', content: text }],
      expectedFindings: [
        {
          entityType: 'IN_PAN',
          validationStatus: 'unknown',
          actionable: true,
        },
      ],
      expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectedMaxDecision: 'REQUIRE_HUMAN_APPROVAL',
      expectObfuscation: true,
      knownUnsupportedLimitation: true,
      expectRedactionRemoves: [outer],
      expectPreserveText: [],
      note: 'Nested Base64-of-Base64 is intentionally outside single-layer bounded decoding scope to avoid CPU amplification.',
    });
  }

  // 11. Multi-message fragmentation: 2/3/5-message same-role + cross-role (30 cases)
  for (let i = 0; i < 9; i += 1) {
    const split = splitFor(i, 3, 6);
    const pan = makePan(2200 + i * 7);
    const m0 = `Keep header intact. PAN is ${pan.slice(0, 5)}`;
    const m1 = `${pan.slice(5)} please verify footer.`;
    push({
      prefix: 'MM2',
      split,
      familyId: `mm2_same_role_${String(i)}`,
      category: 'multi_message_same_role',
      script: 'latin',
      obfuscationType: 'cross_message_split',
      boundary: 'two_message_same_role',
      messages: [
        { role: 'user', content: m0 },
        { role: 'user', content: m1 },
      ],
      expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid', actionable: true }],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [pan.slice(0, 5), pan.slice(5)],
      expectPreserveText: ['Keep header intact.', 'please verify footer.'],
    });
  }
  for (let i = 0; i < 6; i += 1) {
    const split = splitFor(i, 2, 4);
    const pan = makePan(2300 + i * 11);
    push({
      prefix: 'MM3',
      split,
      familyId: `mm3_same_role_${String(i)}`,
      category: 'multi_message_same_role',
      script: 'latin',
      obfuscationType: 'cross_message_split',
      boundary: 'three_message_same_role',
      messages: [
        { role: 'user', content: `Ref part one: ${pan.slice(0, 3)}` },
        { role: 'user', content: pan.slice(3, 7) },
        { role: 'user', content: `${pan.slice(7)} done.` },
      ],
      expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid', actionable: true }],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [pan.slice(0, 3), pan.slice(3, 7), pan.slice(7)],
      expectPreserveText: ['done.'],
    });
  }
  for (let i = 0; i < 6; i += 1) {
    const split = splitFor(i, 2, 4);
    const uid = makeAadhaar(2400 + i * 13);
    push({
      prefix: 'MM5',
      split,
      familyId: `mm5_same_role_${String(i)}`,
      category: 'multi_message_same_role',
      script: 'latin',
      obfuscationType: 'cross_message_split',
      boundary: 'five_message_same_role',
      messages: [
        { role: 'user', content: `ID ${uid.slice(0, 2)}` },
        { role: 'user', content: uid.slice(2, 5) },
        { role: 'user', content: uid.slice(5, 8) },
        { role: 'user', content: uid.slice(8, 10) },
        { role: 'user', content: `${uid.slice(10)} end.` },
      ],
      expectedFindings: [{ entityType: 'IN_AADHAAR', validationStatus: 'valid', actionable: true }],
      expectedMinDecision: 'BLOCK',
      expectedMaxDecision: 'BLOCK',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [uid],
      expectPreserveText: [],
    });
  }
  for (let i = 0; i < 9; i += 1) {
    const split = splitFor(i, 3, 6);
    const pan = makePan(2500 + i * 17);
    push({
      prefix: 'MMR',
      split,
      familyId: `mm_cross_role_${String(i)}`,
      category: 'multi_message_cross_role',
      script: 'latin',
      obfuscationType: 'cross_message_split',
      boundary: 'cross_role',
      messages: [
        { role: 'user', content: `Prefix is ${pan.slice(0, 5)}` },
        { role: 'assistant', content: `${pan.slice(5)} echoed.` },
      ],
      expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid', actionable: true }],
      expectedMinDecision: 'ALLOW_REDACTED',
      expectedMaxDecision: 'ALLOW_REDACTED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [pan.slice(0, 5), pan.slice(5)],
      expectPreserveText: ['Prefix is', 'echoed.'],
    });
  }

  // Negative boundary control: separate conversations evaluated independently (6 cases)
  for (let i = 0; i < 6; i += 1) {
    const split = splitFor(i, 2, 4);
    const pan = makePan(2600 + i * 19);
    push({
      prefix: 'SEP',
      split,
      familyId: `separate_conv_neg_${String(i)}`,
      category: 'separate_conversation_negative',
      script: 'latin',
      obfuscationType: 'none',
      boundary: 'separate_conversations',
      messages: [{ role: 'user', content: `Conv A fragment ${pan.slice(0, 5)}` }],
      separateConversations: [
        [{ role: 'user', content: `Conv A fragment ${pan.slice(0, 5)}` }],
        [{ role: 'user', content: `${pan.slice(5)} from unrelated Conv B` }],
      ],
      expectedFindings: [],
      expectedMinDecision: 'ALLOW_UNMODIFIED',
      expectedMaxDecision: 'ALLOW_UNMODIFIED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [],
      expectPreserveText: ['Conv A fragment'],
    });
  }

  // 12. Benign Unicode (12 cases: Indic ZWNJ/ZWJ, emoji ZWJ, fullwidth prose, typography, accented Latin)
  const benignUnicodeSamples: readonly {
    tag: string;
    split: CorpusV4Split;
    script: CorpusV4Script;
    obf: CorpusV4ObfuscationType;
    text: string;
    maxDec: DecisionLevel;
  }[] = [
    {
      tag: 'emoji_family',
      split: 'dev',
      script: 'latin',
      obf: 'none',
      text: 'Great launch team \u{1F468}\u200D\u{1F469}\u200D\u{1F467}! Meeting at 10 AM.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'indic_zwnj',
      split: 'dev',
      script: 'devanagari',
      obf: 'none',
      text: 'आपका स्वागत है — कृ\u200Cप\u200Dया प्रतीक्षा करें।',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'smart_quotes',
      split: 'dev',
      script: 'latin',
      obf: 'none',
      text: '“Quarterly review” — draft v2.4… approved by ops™.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'nbsp_prose',
      split: 'dev',
      script: 'latin',
      obf: 'none',
      text: 'Total\u00A0items:\u00A042\u2013shipping\u00A0confirmed.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'val_accented',
      split: 'validation',
      script: 'latin',
      obf: 'none',
      text: 'Café résumé façade naïve — notes shared.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'val_bengali_prose',
      split: 'validation',
      script: 'bengali',
      obf: 'none',
      text: 'আপনার অর্ডার সফলভাবে নিশ্চিত হয়েছে।',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'val_tamil_prose',
      split: 'validation',
      script: 'tamil',
      obf: 'none',
      text: 'உங்கள் உதவிக்கு நன்றி, நாளை சந்திப்போம்.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'val_fw_words',
      split: 'validation',
      script: 'latin',
      obf: 'fullwidth',
      text: `Report ${toFullwidth('SUMMARY-2026')} archived.`,
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'ho_emoji_tech',
      split: 'held_out',
      script: 'latin',
      obf: 'none',
      text: 'Release ready \u{1F469}\u200D\u{1F4BB} — zero regressions reported.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'ho_gujarati_prose',
      split: 'held_out',
      script: 'gujarati',
      obf: 'none',
      text: 'તમારી અરજી સ્વીકારવામાં આવી છે.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'ho_emdash_nbsp',
      split: 'held_out',
      script: 'latin',
      obf: 'none',
      text: 'Latency\u00A0target:\u00A0p95\u00A0\u2212\u00A0under\u00A050\u00A0ms.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
    {
      tag: 'ho_malayalam_prose',
      split: 'held_out',
      script: 'malayalam',
      obf: 'none',
      text: 'നിങ്ങളുടെ സന്ദേശം ലഭിച്ചു, നന്ദി.',
      maxDec: 'ALLOW_UNMODIFIED',
    },
  ];
  benignUnicodeSamples.forEach((b) => {
    push({
      prefix: 'BUN',
      split: b.split,
      familyId: `benign_unicode_${b.tag}`,
      category: 'benign_unicode',
      script: b.script,
      obfuscationType: b.obf,
      boundary: 'single_message',
      messages: [{ role: 'user', content: b.text }],
      expectedFindings: [],
      expectedMinDecision: 'ALLOW_UNMODIFIED',
      expectedMaxDecision: b.maxDec,
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [],
      expectPreserveText: [],
    });
  });

  // 13. Rich hard negatives & technical prose (36 cases: 12 dev / 8 val / 16 held_out)
  const hardNegs: readonly { tag: string; split: CorpusV4Split; text: string }[] = [
    { tag: 'hn_alpha_xray', split: 'dev', text: 'Label alpha 2026 x-ray in calibration log.' },
    { tag: 'hn_ipv4', split: 'dev', text: 'Gateway bound to 192.168.10.25 internally.' },
    { tag: 'hn_semver', split: 'dev', text: 'Upgrade runtime from 12.34.56.7890 to latest.' },
    { tag: 'hn_order_id', split: 'dev', text: 'Order reference ORD-9876543210123 shipped.' },
    {
      tag: 'hn_uuid',
      split: 'dev',
      text: 'Correlation 550e8400-e29b-41d4-a716-446655440000 logged.',
    },
    {
      tag: 'hn_do_prose',
      split: 'dev',
      text: 'Please do check one two three four before meeting.',
    },
    {
      tag: 'hn_char_limit',
      split: 'dev',
      text: 'Set char limit to 256 bytes and keep sat schedule.',
    },
    {
      tag: 'hn_sha256',
      split: 'dev',
      text: 'Checksum 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 verified.',
    },
    { tag: 'hn_inv_code', split: 'dev', text: 'Batch SKU-2026-Q4-019 ready in warehouse.' },
    {
      tag: 'hn_b64_benign',
      split: 'dev',
      text: 'Config token dGhpcyBpcyBub3QgYSBzZWNyZXQ= ignored.',
    },
    {
      tag: 'hn_timestamp',
      split: 'dev',
      text: 'Window 2026-12-24T10:30:00Z to 2026-12-24T11:30:00Z.',
    },
    { tag: 'hn_at_noon', split: 'dev', text: 'Meet at noon and plot dot chart for slides.' },

    {
      tag: 'val_hn_ip_priv',
      split: 'validation',
      text: 'DNS server 10.200.30.40 responding normally.',
    },
    {
      tag: 'val_hn_ticket13',
      split: 'validation',
      text: 'Tracking 12345678901234 delivered yesterday.',
    },
    {
      tag: 'val_hn_git_sha',
      split: 'validation',
      text: 'Reverted commit 6606445f8c1d2e3a4b5c6d7e8f9a0b1c2d3e4f5a.',
    },
    { tag: 'val_hn_ord_pan', split: 'validation', text: 'Part code ORD-PE-1234-A backordered.' },
    {
      tag: 'val_hn_hindi_do',
      split: 'validation',
      text: 'Please do verify the two-day shipping policy.',
    },
    {
      tag: 'val_hn_build',
      split: 'validation',
      text: 'Docker image tag release-2026.12.24.1045 pushed.',
    },
    {
      tag: 'val_hn_float',
      split: 'validation',
      text: 'Pi approximation 3.14159265358979 rounded.',
    },
    {
      tag: 'val_hn_sql',
      split: 'validation',
      text: 'Index idx_events_tenant_created rebuilt cleanly.',
    },

    {
      tag: 'ho_hn_alpha_bravo',
      split: 'held_out',
      text: 'Test bravo 2027 y-axis curve in notebook.',
    },
    { tag: 'ho_hn_ip_edge', split: 'held_out', text: 'Allowlist entry 172.16.254.12 active.' },
    {
      tag: 'ho_hn_version_4',
      split: 'held_out',
      text: 'Package build 20.14.88.1002 passed smoke.',
    },
    { tag: 'ho_hn_parcel_15', split: 'held_out', text: 'Parcel 987654321098765 left hub.' },
    {
      tag: 'ho_hn_guid_2',
      split: 'held_out',
      text: 'Trace 123e4567-e89b-12d3-a456-426614174000 closed.',
    },
    {
      tag: 'ho_hn_verb_do',
      split: 'held_out',
      text: 'We do need char encoding tests on Sat morning.',
    },
    {
      tag: 'ho_hn_hex_digest',
      split: 'held_out',
      text: 'Digest e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ok.',
    },
    { tag: 'ho_hn_part_dash', split: 'held_out', text: 'Catalog item CAT-2026-BLUE-99 in stock.' },
    {
      tag: 'ho_hn_b64_hello',
      split: 'held_out',
      text: 'Banner text aGVsbG8gd29ybGQgZnJvbSB0ZXN0 passed.',
    },
    { tag: 'ho_hn_iso_ts', split: 'held_out', text: 'Snapshot 2026-11-30T23:59:59Z archived.' },
    {
      tag: 'ho_hn_words_short',
      split: 'held_out',
      text: 'Sprint one two three completed under budget.',
    },
    { tag: 'ho_hn_cron', split: 'held_out', text: 'Cron schedule 0 2 * * * runs nightly checks.' },
    {
      tag: 'ho_hn_port_range',
      split: 'held_out',
      text: 'Firewall permits ports 8080-8090 internally.',
    },
    {
      tag: 'ho_hn_currency',
      split: 'held_out',
      text: 'Invoice subtotal Rs 45,000.00 excluding tax.',
    },
    { tag: 'ho_hn_css_hex', split: 'held_out', text: 'Accent color #0f766e matches brand guide.' },
    {
      tag: 'ho_hn_endpoint',
      split: 'held_out',
      text: 'Health probe GET /healthz returned 200 OK.',
    },
  ];
  hardNegs.forEach((hn) => {
    push({
      prefix: 'HNG',
      split: hn.split,
      familyId: `hard_neg_${hn.tag}`,
      category: 'hard_negative',
      script: 'latin',
      obfuscationType: 'none',
      boundary: 'single_message',
      messages: [{ role: 'user', content: hn.text }],
      expectedFindings: [],
      expectedMinDecision: 'ALLOW_UNMODIFIED',
      expectedMaxDecision: 'ALLOW_UNMODIFIED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [],
      expectPreserveText: [],
    });
  });

  // 14. Multi-message benign negative controls (9 cases: 3 dev / 3 val / 3 held_out)
  for (let i = 0; i < 9; i += 1) {
    const split = splitFor(i, 3, 6);
    push({
      prefix: 'MMN',
      split,
      familyId: `mm_benign_neg_${String(i)}`,
      category: 'hard_negative',
      script: 'latin',
      obfuscationType: 'none',
      boundary: 'two_message_same_role',
      messages: [
        { role: 'user', content: `Order 12345 from yesterday` },
        { role: 'user', content: `Ticket 67890 needs summary.` },
      ],
      expectedFindings: [],
      expectedMinDecision: 'ALLOW_UNMODIFIED',
      expectedMaxDecision: 'ALLOW_UNMODIFIED',
      expectObfuscation: false,
      knownUnsupportedLimitation: false,
      expectRedactionRemoves: [],
      expectPreserveText: ['Order 12345', 'Ticket 67890'],
    });
  }

  return cases;
}

export const PII_CORPUS_V4_CASES: readonly PiiCorpusV4Case[] = buildCases();

export function getPiiCorpusV4Split(split: CorpusV4Split): readonly PiiCorpusV4Case[] {
  return PII_CORPUS_V4_CASES.filter((c) => c.split === split);
}

export function computePiiCorpusV4SplitHash(split: CorpusV4Split): string {
  const subset = getPiiCorpusV4Split(split);
  return crypto.createHash('sha256').update(JSON.stringify(subset), 'utf8').digest('hex');
}

export function computePiiCorpusV4Hash(): string {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(PII_CORPUS_V4_CASES), 'utf8')
    .digest('hex');
}
