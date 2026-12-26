// Fails if the browser bundle disagrees with the server packages on any corpus message.
// Compares single messages only (the story page takes one message; it does not do cross-message checks).
// Run: npx tsx scripts/engine-parity.mjs
import { inspectText } from '../packages/pii-engine/dist/inspect.js';
import { redactText } from '../packages/vault/dist/redactor.js';
import { isActionablePiiFinding } from '../packages/warden/dist/index.js';
import { phase2PolicyEngine } from '../packages/warden/dist/deterministic-policy.js';
import { PII_CORPUS_V1_CASES } from '../packages/shieldbench/src/datasets/pii-corpus-v1.ts';
import { PII_CORPUS_V2_CASES } from '../packages/shieldbench/src/datasets/pii-corpus-v2.ts';
import { PII_CORPUS_V3_CASES } from '../packages/shieldbench/src/datasets/pii-corpus-v3.ts';
import { PII_CORPUS_V4_CASES } from '../packages/shieldbench/src/datasets/pii-corpus-v4.ts';
import { runInspection } from '../apps/web/src/generated/engine.js';

const cases = [
  ...PII_CORPUS_V1_CASES,
  ...PII_CORPUS_V2_CASES,
  ...PII_CORPUS_V3_CASES,
  ...PII_CORPUS_V4_CASES,
].flatMap((c) =>
  c.messages ? c.messages.map((m, i) => ({ id: `${c.id}#${i}`, text: m.content })) : [c],
);
// Compare the full public result, including the release text. Never print message content on failures.
const key = ({ decision, ruleIds, findings, masked, obfuscated, engineVersion }) =>
  JSON.stringify([
    decision,
    ruleIds,
    masked,
    obfuscated,
    engineVersion,
    findings.map((f) => [
      f.entityType,
      f.start,
      f.end,
      f.confidenceTier,
      f.validationStatus,
      f.sensitivity,
    ]),
  ]);
let compared = 0,
  bad = 0;
for (const c of cases) {
  const text = c.text ?? c.input ?? c.content;
  if (typeof text !== 'string') continue;
  const ins = inspectText(text);
  const d = phase2PolicyEngine.evaluateWithInspection(
    {
      model: 'auto',
      messages: [{ role: 'user', content: text }],
      metadata: { purpose: 'kyc_support' },
    },
    [ins],
  );
  const web = runInspection(text);
  compared++;
  const server = {
    decision: d.decision,
    ruleIds: d.ruleIds,
    masked: redactText(text, ins.findings.filter(isActionablePiiFinding), 'mask').redactedText,
    obfuscated: ins.obfuscationDetected,
    findings: ins.findings,
    engineVersion: ins.engineVersion,
  };
  if (key(server) !== key(web)) {
    bad++;
    console.log('MISMATCH', c.id);
  }
}
console.log(`compared ${compared}/${cases.length}, mismatches ${bad}`);
process.exit(bad || compared !== cases.length ? 1 : 0);
