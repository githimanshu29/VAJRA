# Verify the running experience

From the workspace root, build first. Use separate terminals for the server and checks. Use the installed Playwright Chromium browser. If a clean environment lacks it, install Chromium for the existing Playwright version first.

```powershell
npm run build:web
npm run start -w @vajra/web -- --hostname 127.0.0.1
```

```powershell
npm run typecheck -w @vajra/web
node_modules\.bin\eslint.cmd apps/web/src apps/web/next.config.ts
node_modules\.bin\tsx.cmd scripts/engine-parity.mjs
node scripts/press-check.mjs
$env:UI_BASE='http://127.0.0.1:3001'
node scripts/ui-check.mjs /story /login
```

For the last check leave UI_EMAIL and UI_PASSWORD unset. They trigger sign-in in the generic screenshot script. Run the press check with no live credentials. It intercepts API routes and rejects unexpected mutations. Server responses for operator pages are synthetic. This validates the interface without testing provider delivery, database writes, real sign-in, access control or deletion.

## Evidence to inspect

1. Look at `ui-shots/press-story-390.png` and `ui-shots/press-story-1366.png`. At 390 × 844 a visitor should see the entire opening verdict, reason and next action without scrolling. At 320px allow natural vertical scrolling. No clipped controls, tiny labels, hidden overflow, cut-off glyphs or page-level sideways scroll.
2. Check the story at 320, 390, 720, 768, 981, 1366 and 1920px. Inspect the editor with long text. Verify the browser checks the new draft only when asked. Check that blocked and held results have no provider output. Navigate to each section by keyboard. Try 200% zoom.
3. Disable WebGL, enable reduced motion and reload. The machine should remain visible and the real result should update. With WebGL available, check that animation ends at rest. After loading the sample page, changing the prompt must make no API calls and must never put the prompt into the URL.
4. Compare rules and agents using the same metric. Zero tokens should give zero width. Edit entry two in the simulated ledger. The first mismatch should be two. Restore and check all six match again. Finish the erasure walkthrough. External deletion remains unconfirmed.
5. Check the six operator captures with synthetic data. Inspect full UUIDs, hashes, expired grants, disabled writes, error messages, unknown health, empty policy and failed jobs. Verify that canceling a confirmation returns without a mutation. Check stale results after editing inputs and retry states after errors.
6. For authorized integration testing, use a disposable tenant. Record environment and role with each result. Keep raw prompts, identifiers, grants, cookies, tokens and secrets out of screenshots and reports.

## Finish

Report the widths and routes measured, the weakest visual issue found and fixed, the browser engine parity count and what was simulated. A clean screenshot or a green check cannot establish compliance or completeness of detection.
