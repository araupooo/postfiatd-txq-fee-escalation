# Postfiatd TxQ Fee-Escalation and Load-Management Pack

Source-referenced assessment of postfiatd transaction-queue
admission, fee escalation, fee voting, load tracking, ordering,
replacement, and `terQUEUED` handling, pinned to postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`, with a script-extracted inventory and a deterministic
model of the extracted rules.

**Measured totals.** 30 pinned input files, 54 function anchors,
13 shipped config profiles. Harness: 190 deterministic cases,
0 failures, covering escalation boundaries, queue-full eviction,
sequence gaps, fee rounding, higher-fee replacement, ordering,
drain/retry/penalty logic, load tracking, and fee voting. Every
case prints a full SHA-256 over case-id + case-name + inputs +
result; all 190 digests are distinct, asserted in the harness.

**Headline.** Shipped config comments document escalation defaults
(500 / 5 / 50) that do not match the code (128,000 / 32 / 256),
and `zero_basefee_transaction_feelevel` is documented but never
read. Queue-admission replacement requires strictly more than +25%
(exactly +25% is rejected; direct apply bypasses the check), escalation is a flat-then-quadratic cliff, and the
series-fee helper dereferences a possibly-disengaged optional on
its overflow path. See `txq-report.md`.

## Contents

- `txq-report.md` — assessment, claims C1-C20, model vs
  measurement, open questions.
- `txq-inventory.md` — generated inventory (Setup defaults, load
  constants, vote targets, result texts, config-comment defaults,
  test inventory, anchors).
- `claim-evidence-index.md` — every claim mapped to a runnable
  check or pinned source permalink.
- `PERMALINKS.md` — pinned source permalinks and pack-file templates.
- `fresh-clone-repro.md` — clean-checkout reproduction.
- `scripts/extract_inventory.py` — inventory extractor (stdlib only).
- `scripts/txq_harness.py` — TxQ/escalation/load/vote model + cases.
- `scripts/run_all.sh` — suite driver with digest verification and
  tamper negative tests.
- `scripts/outputs/` — unedited logs, `inventories.json`, `SHA256SUMS`.
- `.github/workflows/ci.yml` — assess + pages jobs.

## Reproduce

```sh
cd scripts
sh run_all.sh --verify-digests
```

Expected: exit 0, final line `run_all: ALL HARNESSES PASSED`.
Committed deterministic outputs are verified against `SHA256SUMS`
before any regeneration; the pinned postfiatd commit is cloned
shallow by SHA (or taken from `$POSTFIATD_SOURCE`), the inventory
is regenerated from the pinned git objects and must diff empty
against the committed file, and tampered outputs are proven to
fail verification.

## Boundary

The harness models rules extracted from the pinned source; it does
not run postfiatd and measures no live network, ledger, or fee
market. See `txq-report.md`, "Model vs measurement".
