// Bundles the REAL pii-engine + Warden + redactor for the browser.
// Prereq: npm i -D esbuild buffer && npx tsc -b packages/shared-types packages/pii-engine packages/warden packages/vault
// Run:    node scripts/build-browser-engine.mjs
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import * as esbuild from 'esbuild';

const root = path.resolve(import.meta.dirname, '..');
const out = path.join(root, 'apps/web/src/generated');
mkdirSync(out, { recursive: true });

// Only deep files are imported: the package indexes pull in worker_threads and AES code.
const entry = `
import { inspectText } from './packages/pii-engine/dist/inspect.js';
import { phase2PolicyEngine } from './packages/warden/dist/deterministic-policy.js';
import { redactText } from './packages/vault/dist/redactor.js';
export function runInspection(text, purpose = 'kyc_support') {
  const inspection = inspectText(text);
  const request = { model: 'auto', messages: [{ role: 'user', content: text }], metadata: { purpose } };
  const d = phase2PolicyEngine.evaluateWithInspection(request, [inspection]);
  const actionable = inspection.findings.filter(
    (f) => f.confidenceTier === 'confirmed' || f.confidenceTier === 'probable');
  return { decision: d.decision, ruleIds: [...d.ruleIds], findings: inspection.findings,
    obfuscated: inspection.obfuscationDetected, masked: redactText(text, actionable, 'mask').redactedText,
    engineVersion: inspection.engineVersion };
}`;

const shim = {
  name: 'node-crypto-shim',
  setup(b) {
    b.onResolve({ filter: /^node:crypto$/ }, () => ({ path: 'crypto', namespace: 'shim' }));
    b.onLoad({ filter: /.*/, namespace: 'shim' }, () => ({
      contents: `export default {
        randomUUID: () => globalThis.crypto.randomUUID(),
        randomBytes: (n) => { const a = globalThis.crypto.getRandomValues(new Uint8Array(n));
          return { toString: () => Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('') }; },
      };`,
    }));
  },
};

writeFileSync(path.join(out, 'buffer-inject.js'), "export { Buffer } from 'buffer';\n");
await esbuild.build({
  stdin: { contents: entry, resolveDir: root, loader: 'js' },
  bundle: true,
  minify: true,
  format: 'esm',
  platform: 'browser',
  outfile: path.join(out, 'engine.js'),
  inject: [path.join(out, 'buffer-inject.js')],
  plugins: [shim],
});
writeFileSync(
  path.join(out, 'engine.d.ts'),
  `import type { DecisionLevel, PiiFinding } from '@vajra/shared-types';
export interface Inspection { decision: DecisionLevel; ruleIds: string[]; findings: PiiFinding[];
  obfuscated: boolean; masked: string; engineVersion: string }
export function runInspection(text: string, purpose?: string): Inspection;
`,
);
console.log('wrote', path.join(out, 'engine.js'));
