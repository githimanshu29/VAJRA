// Run against the local Next app. All console responses below are synthetic.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
const base = 'http://127.0.0.1:3001';
const id = '11111111-1111-4111-8111-111111111111';
const date = '2026-01-02T12:30:00.000Z';
const decision = 'REQUIRE_HUMAN_APPROVAL';
const hash = 'a'.repeat(64);
const fixtures = {
  '/api/auth/me': { user: { email: 'operator@example.test', tenantId: id, role: 'admin', id } },
  '/api/vajra/health': { ready: true, envLabel: 'Fixture' },
  ['/api/vajra/approvals/' + id]: {
    requestId: id,
    decisionId: id,
    status: 'pending_approval',
    model: 'auto',
    purpose: 'kyc_support',
    dataPrincipalRef: null,
    baseDecision: decision,
    finalDecision: decision,
    policyVersion: 'demo',
    reasonCode: 'human_review',
    ruleIds: ['DEMO-RULE'],
    createdAt: date,
  },
  '/api/vajra/ledger/events': {
    items: [
      {
        id,
        tenantId: id,
        seqNum: 1,
        occurredAt: date,
        requestId: id,
        correlationId: id,
        traceId: null,
        eventType: 'request.held',
        outcome: decision,
        actorType: 'system',
        actorId: null,
        policyVersion: null,
        detectorVersion: null,
        routerVersion: null,
        agentVersion: null,
        prevHash: '0'.repeat(64),
        eventHash: hash,
        signingKeyId: null,
        metadata: {},
      },
    ],
    nextAfterSeq: null,
    limit: 25,
  },
  '/api/vajra/metrics': { metrics: { requestsTotal: 1 } },
  '/api/vajra/ledger/verify': {
    status: 'intact',
    intact: true,
    tamperModel: 'tamper_evident',
    verifiedEventCount: 1,
    verifiedAnchorCount: 0,
    lastEventHash: hash,
    externalAnchorsChecked: false,
    signaturesChecked: false,
    firstViolation: null,
    verifiedAt: date,
  },
  '/api/vajra/audit-events': { items: [], limit: 25, nextCursor: null },
  '/api/vajra/providers': {
    defaultProvider: 'auto',
    policyVersion: 'demo',
    providers: [
      {
        id: 'groq',
        configured: true,
        status: 'available',
        cooldownUntil: null,
        model: 'example-model',
      },
    ],
  },
  ['/api/vajra/deletions/' + id]: {
    id,
    tenantId: id,
    applicationId: id,
    correlationId: id,
    traceId: null,
    idempotencyKey: id,
    dataPrincipalRef: 'dp_v1_' + hash,
    reasonCode: 'data_principal_erasure',
    status: 'failed',
    attempts: 1,
    maxAttempts: 3,
    stepResults: {},
    providerDeletionClaimed: false,
    lastErrorCode: 'worker_unavailable',
    createdAt: date,
    updatedAt: date,
    completedAt: null,
  },
};
mkdirSync('ui-shots', { recursive: true });
const browser = await chromium.launch({ args: ['--enable-unsafe-swiftshader'] });
try {
  const page = await browser.newPage({ viewport: { width: 1366, height: 768 } });
  page.setDefaultTimeout(25000);
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text().slice(0, 180));
  });
  let demo = true;
  await page.route('**/api/**', (route) => {
    const key = new URL(route.request().url()).pathname;
    if (demo || route.request().method() !== 'GET' || !fixtures[key]) {
      errors.push('Unexpected API request ' + key);
      return route.abort();
    }
    return route.fulfill({ json: fixtures[key] });
  });
  const click = (name) => page.getByRole('button', { name, exact: true }).click();
  const visible = (text) => page.getByText(text, { exact: true }).first().waitFor();
  const sizes = [
    [320, 680],
    [390, 844],
    [720, 900],
    [768, 1024],
    [981, 800],
    [1366, 768],
    [1920, 1080],
  ];
  async function inspect(route) {
    for (const [width, height] of sizes) {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => document.fonts.ready);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.equal(overflow, 0, route + ' overflow at ' + width);
      if (route === 'story' && width === 390)
        assert.ok((await page.locator('.receipt p').boundingBox()).y < height);
      if ([390, 1366].includes(width)) {
        await page.evaluate(
          () =>
            new Promise((resolve) =>
              requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))),
            ),
        );
        await page.screenshot({ path: 'ui-shots/press-' + route + '-' + width + '.png' });
      }
    }
    console.log(route, 'passed', sizes.length, 'widths');
  }
  await page.goto(base + '/story');
  await page.locator('.press.ready').waitFor();
  await visible('Masked');
  await inspect('story');
  const evidence = await page.request.get(base + '/evidence.json');
  assert.ok(evidence.ok());
  const { live, gateway, afterLocalRiskCheck } = await evidence.json();
  assert.equal(afterLocalRiskCheck.calibration.heldOut.completeReviews, 8);
  assert.equal(afterLocalRiskCheck.local.arms.productionRouted.successfulExactMatches, 20);
  assert.equal(afterLocalRiskCheck.replay.arms.productionRouted.underRestricted, 0);
  const group = live.report.arms.multiAgent;
  assert.equal(group.successfulExactMatches, 2);
  assert.equal(group.failureCount, 18);
  assert.equal(
    gateway.after.splits.reduce((n, s) => n + s.gateway.egressLeakCount, 0),
    0,
  );
  const bars = page.locator('#agents .bar');
  assert.equal(await bars.count(), 3);
  assert.match(await bars.last().innerText(), /2\/20 matched without failure/);
  await click('Tokens');
  assert.equal(await bars.first().locator('b').innerText(), '0');
  await click('p95 latency');
  await click('Matched');
  await page.setViewportSize({ width: 390, height: 844 });
  await click('Change two digits');
  await visible('Review required');
  await click('Try an Aadhaar number');
  await visible('Blocked');
  await click('Try a name');
  await visible('Unchanged');
  await click('Edit message');
  await page.locator('textarea').fill('Call 9876543210.');
  await click('Check message');
  await visible('Masked');
  assert.ok(!(await page.locator('.receipt').innerText()).includes('9876543210'));
  await click('Edit entry 2');
  await page.getByText(/First mismatch at entry 2/).waitFor();
  await click('Restore entries');
  await visible('All six sample hashes match.');
  for (let i = 0; i < 6; i++) await click('Next step');
  await click('Reset example');
  await page.goto(base + '/login');
  await inspect('login');
  demo = false;
  for (const [route, title] of Object.entries({
    desk: 'Request desk',
    approvals: 'Approvals',
    ledger: 'Ledger',
    deletions: 'Erasure',
    providers: 'Providers',
    benchmarks: 'Benchmarks',
  })) {
    await page.goto(base + '/' + route + (route === 'approvals' ? '?requestId=' + id : ''));
    await page.getByRole('heading', { level: 1, name: title }).waitFor();
    if (route === 'approvals') {
      await click('Reject request');
      await click('Cancel');
    }
    if (route === 'ledger') {
      await click('Inspect');
      await click('Verify ledger');
      await visible('intact');
    }
    if (route === 'deletions') {
      await page.getByPlaceholder('Job UUID').fill(id);
      await click('Find job');
      await visible('Retry failed steps');
    }
    if (route === 'providers') await visible('example-model');
    await inspect(route);
  }
  fixtures['/api/auth/me'].user.role = 'viewer';
  await page.goto(base + '/desk');
  await visible('Only admins can send requests.');
  assert.ok(await page.getByRole('button', { name: 'Send live request' }).isDisabled());
  assert.deepEqual(errors, []);
  console.log('All demo and fixture checks passed.');
} finally {
  await browser.close();
}
