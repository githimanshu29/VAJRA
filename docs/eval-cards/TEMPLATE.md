# Eval Card Template (`EC-XXXX`)

- **Eval Card ID:** `EC-XXXX`
- **Status:** `Draft | Pending Verification | Verified | Superseded`
- **Phase / Release:** `vX.Y.Z`
- **Split Designation:** `Development | Frozen Held-out`
- **Owner:** `<team/role>`

## Behavior / Requirement Tested

Describe the exact behavior or security invariant under test.

## Threat or User Outcome

Reference the relevant threat ID(s) in `docs/threat-model/STRIDE.md`.

## Dataset Version & Slice

- Dataset version:
- Synthetic / provenance notes:
- Slices covered:

## Expected Behavior / Gold Labels

State exact pass/fail criteria and boundary assertions (e.g., outbound call count, captured payload, schema invariants).

## Metric Definitions

Define formulas clearly (numerator / denominator). Note sample size `N` and whether independence holds.

## Baseline and Target

- Baseline: _(TBD until first verified run — never fabricate)_
- Target:

## Failure Examples

List representative failure modes or regression cases once observed.

## Version Metadata

- Policy / Warden version:
- Detector version:
- Router version:
- Model / prompt version:

## Cost and Latency Budget

- Latency budget:
- Cost budget:

## Latest Verified Run

- Date:
- Command:
- Actual result: _(Paste real output; never fabricate)_
- Limitations:
