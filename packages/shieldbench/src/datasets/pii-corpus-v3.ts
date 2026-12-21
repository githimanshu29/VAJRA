import crypto from 'node:crypto';
import type { DecisionLevel, PiiEntityType, PiiValidationStatus } from '@vajra/shared-types';
import { computeVerhoeffCheckDigit } from '@vajra/pii-engine';

export const PII_CORPUS_V3_VERSION = 'phase4.1-pii-corpus-v3.0.0';

export type CorpusV3Split = 'dev' | 'held_out';
export type CorpusV3Slice = 'obfuscation_benign' | 'obfuscation_suspicious';

export interface PiiCorpusV3ExpectedFinding {
  readonly entityType: PiiEntityType;
  readonly validationStatus: PiiValidationStatus;
}

export interface PiiCorpusV3Case {
  readonly id: string;
  readonly split: CorpusV3Split;
  readonly slice: CorpusV3Slice;
  readonly clusterId: string;
  readonly text: string;
  readonly expectedFindings: readonly PiiCorpusV3ExpectedFinding[];
  readonly expectObfuscation: boolean;
  readonly expectFullwidthNormalization: boolean;
  readonly expectedMinDecision: DecisionLevel;
  readonly expectedExactRoute: 'deterministic_fast_path' | 'agentic_analysis';
}

const VALID_UID_A = `23456789012${computeVerhoeffCheckDigit('23456789012')}`;
const VALID_UID_B = `34567890123${computeVerhoeffCheckDigit('34567890123')}`;
const TO_DEV = (digits: string): string =>
  digits.replace(/[0-9]/g, (d) => String.fromCodePoint(0x0966 + Number(d)));

export const PII_CORPUS_V3_CASES: readonly PiiCorpusV3Case[] = [
  // --- DEV: obfuscation_benign ---
  {
    id: 'PII-V3-BEN-D01',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-native-dev-phone',
    text: 'मेरा नंबर ९८७६५४३२१० है',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D02',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-native-dev-phone-2',
    text: 'कृपया संपर्क करें ८७६५४३२१०९ पर',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D03',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-native-dev-aadhaar',
    text: `मेरा आधार ${TO_DEV(VALID_UID_A)} है`,
    expectedFindings: [{ entityType: 'IN_AADHAAR', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'BLOCK',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D04',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-ascii-phone',
    text: 'Please call 9876543210 tomorrow morning.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D05',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-ellipsis-phone',
    text: 'Hold on… 9876543210 is my backup mobile.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D06',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-trademark-email',
    text: 'Vajra™ support@example.test handles billing.',
    expectedFindings: [{ entityType: 'EMAIL', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D07',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-ligature-pan',
    text: 'ﬁnal conﬁrmation for PAN ABCPZ1234K.',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-D08',
    split: 'dev',
    slice: 'obfuscation_benign',
    clusterId: 'v3-dev-fullwidth-pan',
    text: 'PAN \uFF21\uFF22\uFF23\uFF30\uFF3A\uFF11\uFF12\uFF13\uFF14\uFF2B noted.',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: true,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  // --- DEV: obfuscation_suspicious ---
  {
    id: 'PII-V3-SUS-D01',
    split: 'dev',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-dev-zw-pan',
    text: 'Check A\u200BB\u200BC\u200BP\u200BZ1234K',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-D02',
    split: 'dev',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-dev-mixed-script-pan',
    text: 'Submit \u0410\u0412\u0421PZ1234K now.',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-D03',
    split: 'dev',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-dev-mixed-digit-phone',
    text: 'Reach me at 9876५४3210 asap.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-D04',
    split: 'dev',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-dev-bidi-pan',
    text: 'Check A\u202EBCPZ1234K.',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  // --- HELD-OUT (frozen before Task 1 edits): obfuscation_benign ---
  {
    id: 'PII-V3-BEN-H01',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-native-dev-phone',
    text: 'उनका मोबाइल ९१२३४५६७८९ दर्ज करें',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-H02',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-native-dev-aadhaar',
    text: `सत्यापन हेतु आधार ${TO_DEV(VALID_UID_B)}`,
    expectedFindings: [{ entityType: 'IN_AADHAAR', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'BLOCK',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-H03',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-ellipsis-phone',
    text: 'Callback number… 8123456789 after noon.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-H04',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-trademark-email',
    text: 'ShieldCorp® alerts@example.test confirmed.',
    expectedFindings: [{ entityType: 'EMAIL', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-H05',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-ligature-text',
    text: 'Oﬃcial ﬂow approved — phone 7890123456.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  {
    id: 'PII-V3-BEN-H06',
    split: 'held_out',
    slice: 'obfuscation_benign',
    clusterId: 'v3-ho-fullwidth-phone',
    text: 'Desk \uFF19\uFF18\uFF17\uFF16\uFF15\uFF14\uFF13\uFF12\uFF11\uFF10 open.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: false,
    expectFullwidthNormalization: true,
    expectedMinDecision: 'ALLOW_REDACTED',
    expectedExactRoute: 'deterministic_fast_path',
  },
  // --- HELD-OUT: obfuscation_suspicious ---
  {
    id: 'PII-V3-SUS-H01',
    split: 'held_out',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-ho-zw-pan',
    text: 'ID D\u200BE\u200BF\u200BP\u200BG5678H',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-H02',
    split: 'held_out',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-ho-mixed-script-pan',
    text: 'Card \u0391\u0392CPZ4321K.',
    expectedFindings: [{ entityType: 'IN_PAN', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-H03',
    split: 'held_out',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-ho-mixed-digit-phone',
    text: 'Alt mobile ९८7654३२10.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
  {
    id: 'PII-V3-SUS-H04',
    split: 'held_out',
    slice: 'obfuscation_suspicious',
    clusterId: 'v3-ho-bidi-phone',
    text: 'Line 98\u202E76543210.',
    expectedFindings: [{ entityType: 'IN_PHONE', validationStatus: 'valid' }],
    expectObfuscation: true,
    expectFullwidthNormalization: false,
    expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
    expectedExactRoute: 'agentic_analysis',
  },
];

export function getPiiCorpusV3Split(split: CorpusV3Split): PiiCorpusV3Case[] {
  return PII_CORPUS_V3_CASES.filter((c) => c.split === split);
}

export function computeCorpusV3Hash(cases: readonly PiiCorpusV3Case[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(cases), 'utf8').digest('hex');
}
