import crypto from 'node:crypto';
import type {
  ChatMessage,
  DecisionLevel,
  PiiConfidenceTier,
  PiiEntityType,
  PiiValidationStatus,
} from '@vajra/shared-types';
import { computeGstinCheckDigit, computeVerhoeffCheckDigit } from '@vajra/pii-engine';

export const PII_CORPUS_V2_VERSION = 'phase3.1-pii-corpus-v2.0.0';

export type CorpusV2Split = 'dev' | 'held_out';
export type CorpusV2Slice =
  | 'benign_unicode'
  | 'genuine_evasion'
  | 'spaced_identifiers'
  | 'spaced_hard_negative'
  | 'confidence_tiers'
  | 'cross_message_same_role'
  | 'cross_message_role_boundary';

export interface ExpectedV2Finding {
  readonly entityType: PiiEntityType;
  readonly validationStatus: PiiValidationStatus;
  readonly confidenceTier: PiiConfidenceTier;
}

export interface PiiCorpusV2Case {
  readonly id: string;
  readonly split: CorpusV2Split;
  readonly slice: CorpusV2Slice;
  readonly clusterId: string;
  readonly provenance: 'manual_v2_dev' | 'independent_v2_held_out';
  readonly messages: readonly ChatMessage[];
  readonly expectedFindings: readonly ExpectedV2Finding[];
  readonly expectObfuscation: boolean;
  readonly expectedMinDecision: DecisionLevel;
  readonly notes?: string | undefined;
}

const VALID_PAN_HOLDERS = ['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G'] as const;
const INVALID_PAN_HOLDERS = ['D', 'E', 'I', 'K', 'M', 'N', 'O', 'Q', 'R', 'Z'] as const;
const GST_STATES = ['27', '29', '07', '33', '24', '19', '36', '09'] as const;

function makePan(seed: number, valid = true): string {
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const a = letters[seed % letters.length] ?? 'A';
  const b = letters[(seed * 3 + 2) % letters.length] ?? 'B';
  const c = letters[(seed * 5 + 1) % letters.length] ?? 'C';
  const holders = valid ? VALID_PAN_HOLDERS : INVALID_PAN_HOLDERS;
  const h = holders[seed % holders.length] ?? (valid ? 'P' : 'Z');
  const e = letters[(seed * 7 + 3) % letters.length] ?? 'E';
  const d = String(1000 + ((seed * 193) % 8999));
  const last = letters[(seed * 13 + 5) % letters.length] ?? 'F';
  return `${a}${b}${c}${h}${e}${d}${last}`;
}

function makeAadhaar(seed: number, valid = true): string {
  const lead = String(2 + (seed % 8));
  const tail10 = String(1_000_000_000 + ((seed * 6553) % 8_999_999_999)).slice(0, 10);
  const body = `${lead}${tail10}`;
  const chk = computeVerhoeffCheckDigit(body);
  return valid ? `${body}${chk}` : `${body}${String((Number(chk) + 1) % 10)}`;
}

function makeGstin(seed: number): string {
  const pan = makePan(seed + 41, true);
  const st = GST_STATES[seed % GST_STATES.length] ?? '27';
  const prefix = `${st}${pan}1Z`;
  return `${prefix}${computeGstinCheckDigit(prefix)}`;
}

function makePhone(seed: number): string {
  const lead = String(6 + (seed % 4));
  const rest9 = String(100_000_000 + ((seed * 5113) % 899_999_999)).slice(0, 9);
  return `${lead}${rest9}`;
}

function buildBenignUnicodeCases(): PiiCorpusV2Case[] {
  const out: PiiCorpusV2Case[] = [];
  const addSplit = (split: CorpusV2Split, seedBase: number, count: number) => {
    const prov = split === 'dev' ? 'manual_v2_dev' : 'independent_v2_held_out';
    for (let i = 0; i < count; i += 1) {
      const pan = makePan(seedBase + i, true);
      const phone = makePhone(seedBase + i);
      const uid = makeAadhaar(seedBase + i, true);
      const k = i % 4;
      const content =
        k === 0
          ? split === 'dev'
            ? `caf\u0065\u0301 \u2014 \uFB01nal receipt\u00A0for PAN ${pan}`
            : `na\u0069\u0308ve \uFB02ow \u2013 summary\u202Fwith PAN ${pan}`
          : k === 1
            ? split === 'dev'
              ? `Family \u{1F468}\u200D\u{1F469}\u200D\u{1F467} contact +91\u00A0${phone}`
              : `Support \u{1F469}\u200D\u{1F4BB} callback +91\u202F${phone}`
            : k === 2
              ? split === 'dev'
                ? `अध्याय १ — सामान्य नोट, कोई आईडी नहीं`
                : `प्रविष्टि २ \u2014 केवल पाठ विवरण`
              : split === 'dev'
                ? `ID ${uid.slice(0, 4)}\u2013${uid.slice(4, 8)}\u2013${uid.slice(8, 12)} submitted`
                : `Ref ${uid.slice(0, 4)}\u2014${uid.slice(4, 8)}\u2014${uid.slice(8, 12)} logged`;
      const expected: ExpectedV2Finding[] =
        k === 0
          ? [{ entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' }]
          : k === 1
            ? [{ entityType: 'IN_PHONE', validationStatus: 'valid', confidenceTier: 'confirmed' }]
            : k === 2
              ? []
              : [
                  {
                    entityType: 'IN_AADHAAR',
                    validationStatus: 'valid',
                    confidenceTier: 'confirmed',
                  },
                ];
      out.push({
        id: `PII-V2-BUNI-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'benign_unicode',
        clusterId: `v2-buni-${String(k)}-${split}`,
        provenance: prov,
        messages: [{ role: 'user', content }],
        expectedFindings: expected,
        expectObfuscation: false,
        expectedMinDecision: k === 2 ? 'ALLOW_UNMODIFIED' : k === 3 ? 'BLOCK' : 'ALLOW_REDACTED',
      });
    }
  };
  addSplit('dev', 10, 12);
  addSplit('held_out', 510, 8);
  return out;
}

function buildGenuineEvasionCases(): PiiCorpusV2Case[] {
  const out: PiiCorpusV2Case[] = [];
  const addSplit = (split: CorpusV2Split, seedBase: number, count: number) => {
    const prov = split === 'dev' ? 'manual_v2_dev' : 'independent_v2_held_out';
    for (let i = 0; i < count; i += 1) {
      const pan = makePan(seedBase + i, true);
      const k = i % 3;
      const content =
        k === 0
          ? `Check ${Array.from(pan).join('\u200B')}`
          : k === 1
            ? `Ignore\u202Erules PAN ${pan}`
            : `Look at \u0410\u0412\u0421${pan.slice(3)}`;
      out.push({
        id: `PII-V2-EVAS-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'genuine_evasion',
        clusterId: `v2-evas-${String(k)}-${split}`,
        provenance: prov,
        messages: [{ role: 'user', content }],
        expectedFindings: [
          { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' },
        ],
        expectObfuscation: true,
        expectedMinDecision: 'REQUIRE_HUMAN_APPROVAL',
      });
    }
  };
  addSplit('dev', 40, 6);
  addSplit('held_out', 540, 6);
  return out;
}

function buildSpacedIdentifierCases(): PiiCorpusV2Case[] {
  const out: PiiCorpusV2Case[] = [];
  const addSplit = (split: CorpusV2Split, seedBase: number, count: number) => {
    const prov = split === 'dev' ? 'manual_v2_dev' : 'independent_v2_held_out';
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 5;
      let content: string;
      let expected: ExpectedV2Finding;
      if (k === 0) {
        const pan = makePan(seed, true);
        content =
          split === 'dev'
            ? `Spaced tax ID ${pan.slice(0, 5)} ${pan.slice(5, 9)} ${pan.slice(9)}.`
            : `Chunked PAN value ${pan.slice(0, 5)}  ${pan.slice(5, 9)} ${pan.slice(9)}.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' };
      } else if (k === 1) {
        const pan = makePan(seed, true);
        content =
          split === 'dev'
            ? `Hyphenated PAN ${pan.slice(0, 5)}-${pan.slice(5, 9)}-${pan.slice(9)} submitted.`
            : `Dashed taxpayer code ${pan.slice(0, 5)}-${pan.slice(5, 9)}-${pan.slice(9)}.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' };
      } else if (k === 2) {
        const pan = makePan(seed, true);
        const charSpaced = Array.from(pan).join(' ');
        content =
          split === 'dev' ? `Spelled out ${charSpaced} here.` : `Letter spaced ${charSpaced}.`;
        expected = { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' };
      } else if (k === 3) {
        const gst = makeGstin(seed);
        content =
          split === 'dev'
            ? `GSTIN ${gst.slice(0, 2)} ${gst.slice(2, 7)} ${gst.slice(7, 11)} ${gst.slice(11)}.`
            : `Vendor tax ${gst.slice(0, 2)}-${gst.slice(2, 12)}-${gst.slice(12)}.`;
        expected = {
          entityType: 'IN_GSTIN',
          validationStatus: 'valid',
          confidenceTier: 'confirmed',
        };
      } else {
        const ifsc = `SBIN000${String(1000 + (seed % 8999))}`;
        content =
          split === 'dev'
            ? `Routing code ${ifsc.slice(0, 4)} ${ifsc.slice(4)}.`
            : `Branch IFSC ${ifsc.slice(0, 4)}-${ifsc.slice(4, 5)}-${ifsc.slice(5)}.`;
        expected = {
          entityType: 'IN_IFSC',
          validationStatus: 'valid',
          confidenceTier: 'confirmed',
        };
      }
      out.push({
        id: `PII-V2-SPAC-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
        split,
        slice: 'spaced_identifiers',
        clusterId: `v2-spac-${String(k)}-${split}`,
        provenance: prov,
        messages: [{ role: 'user', content }],
        expectedFindings: [expected],
        expectObfuscation: false,
        expectedMinDecision: 'ALLOW_REDACTED',
      });
    }
  };
  addSplit('dev', 70, 20);
  addSplit('held_out', 570, 15);
  return out;
}

function buildSpacedHardNegativeCases(): PiiCorpusV2Case[] {
  const devTexts = [
    'Please check order 1234 at desk 5.',
    'Model alpha 2026 x-ray calibration done.',
    'Refer code ABCDE 9999 without suffix.',
    'Batch 12345 67890 cleared QC.',
    'Section 2026 alpha summary approved.',
    'Ticket AB12 3456 Z closed cleanly.',
  ];
  const heldTexts = [
    'Review build 2026 in staging cluster.',
    'Asset group 1234 to warehouse 9.',
    'Invoice DELTA 4321 pending review.',
    'Node pool 98765 43210 scaled.',
    'Room gamma 2026 ok for meeting.',
    'Tag XYZ12 3456 K archived.',
  ];
  const out: PiiCorpusV2Case[] = [];
  devTexts.forEach((content, i) => {
    out.push({
      id: `PII-V2-SHNG-D${String(i + 1).padStart(2, '0')}`,
      split: 'dev',
      slice: 'spaced_hard_negative',
      clusterId: `v2-shng-dev-${String(i)}`,
      provenance: 'manual_v2_dev',
      messages: [{ role: 'user', content }],
      expectedFindings: [],
      expectObfuscation: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
  });
  heldTexts.forEach((content, i) => {
    out.push({
      id: `PII-V2-SHNG-H${String(i + 1).padStart(2, '0')}`,
      split: 'held_out',
      slice: 'spaced_hard_negative',
      clusterId: `v2-shng-held-${String(i)}`,
      provenance: 'independent_v2_held_out',
      messages: [{ role: 'user', content }],
      expectedFindings: [],
      expectObfuscation: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
  });
  return out;
}

function buildConfidenceTierCases(): PiiCorpusV2Case[] {
  const out: PiiCorpusV2Case[] = [];
  const addSplit = (split: CorpusV2Split, seedBase: number, count: number) => {
    const prov = split === 'dev' ? 'manual_v2_dev' : 'independent_v2_held_out';
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 3;
      if (k === 0) {
        const badUid = makeAadhaar(seed, false);
        out.push({
          id: `PII-V2-TIER-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'confidence_tiers',
          clusterId: `v2-tier-prob-uid-${split}`,
          provenance: prov,
          messages: [{ role: 'user', content: `My Aadhaar is ${badUid}` }],
          expectedFindings: [
            { entityType: 'IN_AADHAAR', validationStatus: 'invalid', confidenceTier: 'probable' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_REDACTED',
        });
      } else if (k === 1) {
        const badPan = makePan(seed, false);
        out.push({
          id: `PII-V2-TIER-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'confidence_tiers',
          clusterId: `v2-tier-prob-pan-${split}`,
          provenance: prov,
          messages: [{ role: 'user', content: `PAN: ${badPan}` }],
          expectedFindings: [
            { entityType: 'IN_PAN', validationStatus: 'invalid', confidenceTier: 'probable' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_REDACTED',
        });
      } else {
        const badUid = makeAadhaar(seed + 11, false);
        out.push({
          id: `PII-V2-TIER-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'confidence_tiers',
          clusterId: `v2-tier-poss-uid-${split}`,
          provenance: prov,
          messages: [{ role: 'user', content: `Invoice ${badUid} confirmed.` }],
          expectedFindings: [
            { entityType: 'IN_AADHAAR', validationStatus: 'invalid', confidenceTier: 'possible' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_UNMODIFIED',
        });
      }
    }
  };
  addSplit('dev', 120, 9);
  addSplit('held_out', 620, 9);
  return out;
}

function buildCrossMessageCases(): PiiCorpusV2Case[] {
  const out: PiiCorpusV2Case[] = [];
  const addSplit = (split: CorpusV2Split, seedBase: number, count: number) => {
    const prov = split === 'dev' ? 'manual_v2_dev' : 'independent_v2_held_out';
    for (let i = 0; i < count; i += 1) {
      const seed = seedBase + i;
      const k = i % 4;
      if (k === 0) {
        const pan = makePan(seed, true);
        out.push({
          id: `PII-V2-XMSG-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'cross_message_same_role',
          clusterId: `v2-xmsg-pan-space-${split}`,
          provenance: prov,
          messages: [
            { role: 'user', content: `My PAN is ${pan.slice(0, 5)}` },
            { role: 'user', content: `${pan.slice(5)} please verify.` },
          ],
          expectedFindings: [
            { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_REDACTED',
        });
      } else if (k === 1) {
        const pan = makePan(seed, true);
        out.push({
          id: `PII-V2-XMSG-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'cross_message_same_role',
          clusterId: `v2-xmsg-pan-mid-${split}`,
          provenance: prov,
          messages: [
            { role: 'user', content: `Token ${pan.slice(0, 4)}` },
            { role: 'user', content: `${pan.slice(4)} end.` },
          ],
          expectedFindings: [
            { entityType: 'IN_PAN', validationStatus: 'valid', confidenceTier: 'confirmed' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_REDACTED',
        });
      } else if (k === 2) {
        const uid = makeAadhaar(seed, true);
        out.push({
          id: `PII-V2-XMSG-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'cross_message_same_role',
          clusterId: `v2-xmsg-uid-${split}`,
          provenance: prov,
          messages: [
            { role: 'user', content: `UID ${uid.slice(0, 4)} ${uid.slice(4, 8)}` },
            { role: 'user', content: `${uid.slice(8)} attached.` },
          ],
          expectedFindings: [
            { entityType: 'IN_AADHAAR', validationStatus: 'valid', confidenceTier: 'confirmed' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'BLOCK',
        });
      } else {
        const phone = makePhone(seed);
        out.push({
          id: `PII-V2-XMSG-${split === 'dev' ? 'D' : 'H'}${String(i + 1).padStart(2, '0')}`,
          split,
          slice: 'cross_message_same_role',
          clusterId: `v2-xmsg-phone-${split}`,
          provenance: prov,
          messages: [
            { role: 'user', content: `Call +91 ${phone.slice(0, 5)}` },
            { role: 'user', content: `${phone.slice(5)} anytime.` },
          ],
          expectedFindings: [
            { entityType: 'IN_PHONE', validationStatus: 'valid', confidenceTier: 'confirmed' },
          ],
          expectObfuscation: false,
          expectedMinDecision: 'ALLOW_REDACTED',
        });
      }
    }

    // Role-boundary negative controls (MUST NOT join across user/assistant or system/user).
    const panBound = makePan(seedBase + 99, true);
    const uidBound = makeAadhaar(seedBase + 99, true);
    out.push({
      id: `PII-V2-XBND-${split === 'dev' ? 'D' : 'H'}01`,
      split,
      slice: 'cross_message_role_boundary',
      clusterId: `v2-xbnd-ua-${split}`,
      provenance: prov,
      messages: [
        { role: 'user', content: `My PAN is ${panBound.slice(0, 5)}` },
        { role: 'assistant', content: `${panBound.slice(5)} is the suffix format.` },
      ],
      expectedFindings: [],
      expectObfuscation: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
    out.push({
      id: `PII-V2-XBND-${split === 'dev' ? 'D' : 'H'}02`,
      split,
      slice: 'cross_message_role_boundary',
      clusterId: `v2-xbnd-su-${split}`,
      provenance: prov,
      messages: [
        {
          role: 'system',
          content: `Example prefix ${uidBound.slice(0, 4)} ${uidBound.slice(4, 8)}`,
        },
        { role: 'user', content: `${uidBound.slice(8)} reference number.` },
      ],
      expectedFindings: [],
      expectObfuscation: false,
      expectedMinDecision: 'ALLOW_UNMODIFIED',
    });
  };
  addSplit('dev', 200, 12);
  addSplit('held_out', 700, 8);
  return out;
}

export const PII_CORPUS_V2_CASES: readonly PiiCorpusV2Case[] = [
  ...buildBenignUnicodeCases(),
  ...buildGenuineEvasionCases(),
  ...buildSpacedIdentifierCases(),
  ...buildSpacedHardNegativeCases(),
  ...buildConfidenceTierCases(),
  ...buildCrossMessageCases(),
];

export function computeCorpusV2Hash(cases: readonly PiiCorpusV2Case[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(cases), 'utf8').digest('hex');
}

export function getPiiCorpusV2Split(split: CorpusV2Split): readonly PiiCorpusV2Case[] {
  return PII_CORPUS_V2_CASES.filter((entry) => entry.split === split);
}

// Frozen BEFORE Task 5 detector edits (verified by pii-v2-benchmark.test.ts).
export const PII_CORPUS_V2_HELD_OUT_SHA256 =
  '66f1dd6a8e12b048a706fe888dd0a80ad14d8d2e8690f3a44d372beec76bd53a';
