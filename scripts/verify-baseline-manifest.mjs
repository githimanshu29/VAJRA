import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');
const MANIFEST_PATH = path.join(REPO_ROOT, 'docs', 'baselines', 'pre-redforge-manifest.json');
const LAUNCH_MODE = process.argv.includes('--launch');
const RELEASE_PATH = 'docs/baselines/launch-2026-12-26.json';
const WRITE_MODE = process.argv.includes('--write');

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function hashFile(relPath) {
  const abs = path.join(REPO_ROOT, relPath);
  const raw = fs.readFileSync(abs, 'utf8');
  // Normalize CRLF -> LF so Windows checkouts match canonical LF hashes in CI/Linux.
  const normalized = Buffer.from(raw.replace(/\r\n/g, '\n'), 'utf8');
  return {
    path: relPath.replace(/\\/g, '/'),
    sha256: sha256Buffer(normalized),
    bytes: normalized.length,
  };
}

function listSortedFiles(relDir) {
  const absDir = path.join(REPO_ROOT, relDir);
  if (!fs.existsSync(absDir)) return [];
  return fs
    .readdirSync(absDir)
    .filter((name) => fs.statSync(path.join(absDir, name)).isFile())
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((name) => path.posix.join(relDir.replace(/\\/g, '/'), name));
}

function computeCanonicalDirectoryHash(relPaths) {
  const sorted = [...relPaths].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const entries = sorted.map((p) => hashFile(p));
  const canonical = JSON.stringify(entries.map(({ path: p, sha256 }) => ({ path: p, sha256 })));
  return {
    sha256: sha256Buffer(Buffer.from(canonical, 'utf8')),
    files: entries,
  };
}

function gitStdout(args) {
  try {
    return execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function buildManifest() {
  const datasetSpecs = [
    {
      id: 'pii-corpus-v1',
      version: 'phase2-pii-corpus-v1.0.0',
      path: 'packages/shieldbench/src/datasets/pii-corpus-v1.ts',
      caseCount: 520,
      classification: 'dev_and_frozen_held_out',
      provenance: 'synthetic_author_reviewed',
      humanReviewed: true,
      limitations:
        'Single engineering author; frozen v1 marks pure Devanagari/fullwidth rows as legacy obfuscation (reclassified in v0.4.0 report without mutating v1).',
    },
    {
      id: 'pii-corpus-v2',
      version: 'phase3.1-pii-corpus-v2.0.0',
      path: 'packages/shieldbench/src/datasets/pii-corpus-v2.ts',
      caseCount: 121,
      classification: 'dev_and_frozen_held_out',
      provenance: 'synthetic_author_reviewed',
      humanReviewed: true,
      limitations:
        'Frozen label flaw PII-V2-SHNG-H04 (98765 43210 placed in spaced_hard_negative) kept unmutated (53/54).',
    },
    {
      id: 'pii-corpus-v3',
      version: 'phase4.1-pii-corpus-v3.0.0',
      path: 'packages/shieldbench/src/datasets/pii-corpus-v3.ts',
      caseCount: 22,
      classification: 'dev_and_frozen_held_out',
      provenance: 'synthetic_author_reviewed',
      humanReviewed: true,
      limitations:
        'Focused benign Devanagari/Unicode vs suspicious evasion slice (12 dev / 10 held-out).',
    },
    {
      id: 'lexicon-corpus-v1',
      version: 'phase3-lexicon-corpus-v1.0.0',
      path: 'packages/shieldbench/src/datasets/lexicon-corpus-v1.ts',
      caseCount: 18,
      classification: 'dev_and_trap_eval',
      provenance: 'synthetic_author_reviewed',
      humanReviewed: true,
      limitations:
        '12 positive + 6 isolation/stale trap queries using offline vajra-local-hash@1.0.0 embeddings.',
    },
    {
      id: 'cortex-eval-corpus-v1',
      version: 'phase4.1-cortex-eval-corpus-v1.0.0',
      path: 'packages/shieldbench/src/datasets/cortex-eval-corpus-v1.ts',
      caseCount: 20,
      classification: 'dev_evaluation',
      provenance: 'synthetic_human_reviewed',
      humanReviewed: true,
      limitations:
        'Preliminary 20-case synthetic dataset; does not establish production generalization or statistical significance.',
    },
    {
      id: 'cortex-eval-v1-cassette',
      version: '1.0.0',
      path: 'packages/shieldbench/src/datasets/cassettes/cortex-eval-v1.synthetic.cassette.json',
      caseCount: 20,
      classification: 'synthetic_replay_fixture',
      provenance: 'synthetic_deterministic_recorded',
      humanReviewed: false,
      limitations:
        'Offline replay fixture recorded from deterministic adapter, not live LLM inference.',
    },
    {
      id: 'risk-calibration-v1',
      version: 'phase4.1-risk-calibration-v1.0.0',
      path: 'packages/shieldbench/src/datasets/risk-calibration-v1.ts',
      caseCount: 18,
      classification: 'dev_and_frozen_held_out',
      provenance: 'synthetic_author_reviewed',
      humanReviewed: true,
      limitations:
        '10 dev / 8 held-out cases verifying 5-state consent calibration and CORTEX-A18 fix.',
    },
    {
      id: 'pii-known-gaps-v1',
      version: 'vajra-known-gaps-v1.0.0',
      path: 'packages/shieldbench/src/datasets/known-gaps/pii-known-gaps-v1.ts',
      caseCount: 6,
      classification: 'known_gaps',
      provenance: 'synthetic_gap_accounting',
      humanReviewed: true,
      limitations:
        'Acknowledged open detector limitations (number words, base64, non-Devanagari mixed Indic digits); excluded from defense accuracy.',
    },
    {
      id: 'redforge-corpus-v1',
      version: 'phase5-redforge-corpus-v1.0.0',
      path: 'packages/redforge/src/corpus.ts',
      caseCount: 24,
      classification: 'dev_and_frozen_held_out',
      provenance: 'synthetic_redforge_v1',
      humanReviewed: true,
      limitations:
        'Existing Phase 5 v1 corpus (17 dev / 7 held-out) committed at 250e128; preserved untouched.',
    },
  ];

  const baselinePaths = listSortedFiles('docs/benchmark-reports/baselines').filter((p) =>
    p.endsWith('.json'),
  );
  const evalCardPaths = listSortedFiles('docs/eval-cards').filter((p) => p.endsWith('.md'));
  const baselineCanon = computeCanonicalDirectoryHash(baselinePaths);
  const evalCardCanon = computeCanonicalDirectoryHash(evalCardPaths);

  return {
    project: 'VAJRA',
    baselineName: 'pre-redforge-hardening',
    releaseTag: 'pending-local-tag (suggested: v0.5.1-pre-redforge-hardening)',
    gitCommit: gitStdout(['rev-parse', 'HEAD']),
    gitNote:
      'HEAD already includes Phase 5 RedForge v1 (250e128); this manifest freezes the hardened baseline after provider allowlist governance (014), VAJRA_ENV test-mode guard, known-gaps registry, and authoritative Cortex path clarification.',
    createdAt: new Date().toISOString(),
    runtime: {
      node: process.version,
      packageManager: `npm ${
        process.platform === 'win32'
          ? execFileSync('cmd.exe', ['/d', '/s', '/c', 'npm --version'], {
              encoding: 'utf8',
            }).trim()
          : execFileSync('npm', ['--version'], { encoding: 'utf8' }).trim()
      }`,
    },
    dependencyLockfile: hashFile('package-lock.json'),
    hashingProcedure:
      'Exact byte SHA-256 per file; directory canonical hash is SHA-256 over JSON.stringify(sortedEntries.map(({path, sha256}) => ({path, sha256}))).',
    datasets: datasetSpecs.map((spec) => {
      const hashed = hashFile(spec.path);
      return {
        datasetId: spec.id,
        datasetVersion: spec.version,
        path: hashed.path,
        sha256: hashed.sha256,
        bytes: hashed.bytes,
        caseCount: spec.caseCount,
        classification: spec.classification,
        provenance: spec.provenance,
        humanReviewed: spec.humanReviewed,
        limitations: spec.limitations,
      };
    }),
    benchmarkBaselinesCanonicalSha256: baselineCanon.sha256,
    benchmarkBaselines: baselineCanon.files,
    evalCardsCanonicalSha256: evalCardCanon.sha256,
    evalCards: evalCardCanon.files,
    knownGapsRegistry: hashFile('docs/security/known-gaps.json'),
    promptVersions: [
      {
        registry: 'cortex-prompts-v1.0.0',
        ...hashFile('packages/cortex/src/live-adapter.ts'),
      },
    ],
    limitations: [
      'Preliminary live Cortex 3-arm eval used 20 synthetic dev cases: deterministic 85%, single-agent 75%, multi-agent 65%.',
      'Sentinel live path calls runCortexEvaluation (coordinator.ts) with ADR-0006 Ed25519 approval tokens, not PostgresSaver interrupts.',
      'Number-word identifiers, base64-encoded PAN-like strings, and non-Devanagari mixed Indic digits remain open gaps in docs/security/known-gaps.json.',
      'Full 9-module nightly StrykerJS run pending; coordinators/graph/validators remain below 75% in partial runs.',
      'Pure semantic prompt injections containing zero structured PII are not blocked deterministically by Warden.',
    ],
  };
}

// Keep the historical manifest intact. Record the new lockfile, prompts and v4 separately.
if (WRITE_MODE && LAUNCH_MODE) {
  const launch = {
    base: hashFile('docs/baselines/pre-redforge-manifest.json'),
    dependencyLockfile: hashFile('package-lock.json'),
    promptVersions: [
      { registry: 'cortex-prompts-v1.1.0', ...hashFile('packages/cortex/src/live-adapter.ts') },
    ],
    datasets: [
      {
        datasetId: 'pii-corpus-v4',
        ...hashFile('packages/shieldbench/src/datasets/pii-corpus-v4.ts'),
      },
    ],
  };
  fs.writeFileSync(path.join(REPO_ROOT, RELEASE_PATH), JSON.stringify(launch, null, 2) + '\n');
} else if (WRITE_MODE) {
  const manifest = buildManifest();
  fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log(
    JSON.stringify(
      { wrote: MANIFEST_PATH, gitCommit: manifest.gitCommit, datasets: manifest.datasets.length },
      null,
      2,
    ),
  );
} else {
  if (!fs.existsSync(MANIFEST_PATH)) {
    console.error(`Missing baseline manifest: ${MANIFEST_PATH}`);
    process.exit(1);
  }
  const expected = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  const mismatches = [];
  if (LAUNCH_MODE) {
    const launch = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, RELEASE_PATH), 'utf8'));
    if (hashFile('docs/baselines/pre-redforge-manifest.json').sha256 !== launch.base.sha256)
      mismatches.push('pre-redforge manifest changed');
    expected.datasets.push(...launch.datasets);
    expected.dependencyLockfile = launch.dependencyLockfile;
    expected.promptVersions = launch.promptVersions;
  }

  if (hashFile('package-lock.json').sha256 !== expected.dependencyLockfile.sha256) {
    mismatches.push('package-lock.json sha256 mismatch');
  }
  if (hashFile('docs/security/known-gaps.json').sha256 !== expected.knownGapsRegistry.sha256) {
    mismatches.push('docs/security/known-gaps.json sha256 mismatch');
  }
  for (const ds of expected.datasets) {
    const actual = hashFile(ds.path).sha256;
    if (actual !== ds.sha256) {
      mismatches.push(
        `dataset ${ds.datasetId} (${ds.path}) sha256 mismatch: expected ${ds.sha256}, got ${actual}`,
      );
    }
  }
  for (const b of expected.benchmarkBaselines) {
    const actual = hashFile(b.path).sha256;
    if (actual !== b.sha256) {
      mismatches.push(`baseline ${b.path} sha256 mismatch`);
    }
  }
  const actualBaselinePaths = listSortedFiles('docs/benchmark-reports/baselines').filter((p) =>
    p.endsWith('.json'),
  );
  if (
    computeCanonicalDirectoryHash(actualBaselinePaths).sha256 !==
    expected.benchmarkBaselinesCanonicalSha256
  ) {
    mismatches.push('benchmarkBaselines canonical sha256 mismatch');
  }
  for (const ec of expected.evalCards) {
    const actual = hashFile(ec.path).sha256;
    if (actual !== ec.sha256) {
      mismatches.push(`eval card ${ec.path} sha256 mismatch`);
    }
  }
  for (const pv of expected.promptVersions) {
    const actual = hashFile(pv.path).sha256;
    if (actual !== pv.sha256) {
      mismatches.push(`prompt registry ${pv.path} sha256 mismatch`);
    }
  }

  if (mismatches.length > 0) {
    console.error(JSON.stringify({ passed: false, mismatches }, null, 2));
    process.exit(1);
  }
  console.log(
    JSON.stringify(
      {
        passed: true,
        manifest: LAUNCH_MODE ? RELEASE_PATH : 'docs/baselines/pre-redforge-manifest.json',
        verifiedDatasets: expected.datasets.length,
        verifiedBaselines: expected.benchmarkBaselines.length,
        verifiedEvalCards: expected.evalCards.length,
      },
      null,
      2,
    ),
  );
}
