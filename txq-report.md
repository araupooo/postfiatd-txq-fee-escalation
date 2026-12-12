# Postfiatd TxQ Fee-Escalation and Load-Management Assessment

Pinned source: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Inventory: `txq-inventory.md` (30 pinned input files, 54 anchors,
generated from pinned git objects; regeneration diff must be empty).
Model: `scripts/txq_harness.py`, 190 deterministic cases, 0 failures,
each printing a full SHA-256 over case-id + name + inputs + result,
all distinct (asserted). Claims C1–C20 below map to evidence in
`claim-evidence-index.md`.

## Headline findings

1. **Shipped config comments describe a different queue than the
   code builds.** All 13 profiles document
   `minimum_escalation_multiplier` Default: 500,
   `minimum_txn_in_ledger` Default: 5, and
   `target_txn_in_ledger` Default: 50. The code defaults are
   `baseLevel * 500` = 128,000, 32, and 256. The documented 500 is
   the multiplier *relative to baseLevel*, not the fee-level value
   `setup_TxQ` actually reads — an operator copying "500" into
   config would cut the escalation floor by 256x. (C2)
2. **`zero_basefee_transaction_feelevel` is documented but unread.**
   Every profile documents it (Default: 256000); `setup_TxQ` never
   reads it. Zero-base-fee transactions instead get their fee level
   from the default-base-fee shift in `getFeeLevelPaid`. (C3)
3. **Replacement needs strictly more than +25%, not at least.**
   The header example says a 512-level queued transaction needs
   "at least 640" to replace; the code requires
   `feeLevelPaid > increase(old, 25)`, so exactly 640 is rejected
   with `telCAN_NOT_QUEUE_FEE` and 641 is the first accepted level.
   This scopes to replacement through queue admission: a
   same-SeqProxy transaction that pays the open-ledger required
   level is direct-applied first and removes the queued entry
   without the bump check. Floor rounding in `increase` never
   admits a sub-25% bump: `new > floor(1.25 * old)` implies
   `new > 1.25 * old` (255 -> 319, about +25.1%). (C10)
4. **Escalation is a cliff, then quadratic.** The open-ledger fee
   level is flat `baseLevel` (256) up to and *including*
   `txnsExpected`, then jumps to the escalation multiplier
   (floor 128,000 = 500x reference) scaled by
   `(current/target)^2`, where current is the count already in
   the open ledger. At target 32, the 33rd transaction (32 already
   in) still requires 256; the 34th (33 already in) requires
   136,125. There is no gradual ramp. (C6)
5. **`escalatedSeriesFeeLevel` dereferences a possibly-disengaged
   optional.** If the sum-of-squares guard passes but the final
   `mulDiv` overflows, the function returns
   `{false, *totalFeeLevel}` — dereferencing `std::nullopt` is
   undefined behaviour, on a path whose caller
   (`tryClearAccountQueueUpThruTx`) explicitly handles the
   `false` flag as "cannot verify, reject". The flag is right;
   constructing the pair is not. (C8)

## Admission: direct apply, queue, or reject (C1, C9, C11–C13)

`TxQ::apply` (TxQ.cpp:730) first preflights, then tries direct
apply: only a sequence matching the account root (or any ticket)
paying at least the required (escalated) fee level goes straight
into the open ledger, removing any queued entry it replaces.
Everything else is queue-or-reject, in this order: account must
exist (`terNO_ACCOUNT`); a ticket must already be in the ledger
(`tefNO_TICKET` if its value is below the account sequence,
`terPRE_TICKET` if above — ticket-creating transactions still in
the queue do not count); blockers (e.g. SetRegularKey) may only be
alone in an account queue or replace its lone entry
(`telCAN_NOT_QUEUE_BLOCKS`), and a queued blocker blocks everything
else (`telCAN_NOT_QUEUE_BLOCKED`); a same-SeqProxy replacement must
beat the +25% rule; sequence shape is checked (past =
`tefPAST_SEQ`, future gap on an empty account queue =
`terPRE_SEQ`, non-gap-filling sequence behind queued entries =
`telCAN_NOT_QUEUE`); `canBeHeld` gates (PreviousTxnID/AccountTxnID/
tapFAIL_HARD never held; `LastLedgerSequence` must be at least
`minimumLastLedgerBuffer` = 2 ledgers ahead; per-account cap 10
with a first-gap-fill exception that tickets can never use);
in-flight fee/reserve balance gate (`telCAN_NOT_QUEUE_BALANCE`
when queued fees reach the balance, or reach the reserve when the
reserve exceeds 10x base fee); preclaim must be likely to claim a
fee; finally the global queue-full rule (below). Success returns
`{terQUEUED, false}` — "Held until escalated fee drops."

A sequence-based transaction that overpays can also *rescue* its
account queue: if it pays more than the required level while
escalation is active and the head entry has never failed, the
whole series up to it is applied all-or-nothing in a sandbox when
the summed fee levels cover `escalatedSeriesFeeLevel`
(`telINSUF_FEE_P` otherwise, falling back to normal queuing).

## Fee escalation mechanics (C4–C8)

Fee levels are unitless multiples of a reference transaction:
`baseLevel` = 256, `feeLevelPaid = floor(fee * 256 / baseFee)`
via overflow-checked `mulDiv` (floor rounding throughout; overflow
caps at uint64 max). A zero base fee shifts both sides by the
default base fee (or 1), so a zero-fee transaction on a zero-fee
ledger still measures level 256.

`FeeMetrics::update` runs on each closed ledger. The escalation
multiplier becomes the median fee level of that ledger —
`(upper + lower + 1) / 2`, rounding *up* — floored at 128,000;
an empty ledger resets it to the floor. `txnsExpected` adapts:
on a time leap (slow consensus) it is clamped to 50% of the
smaller of previous expectation and ledger size, floored at the
minimum (32; 1000 standalone), and the recent-counts buffer is
cleared. Otherwise, when the ledger exceeded expectation *or* the
256 target, size+20% enters a 20-entry circular buffer; the new
expectation is the buffer maximum if that is at least the current
expectation (grow fast), else 10% of the way from expectation
down toward the maximum (shrink slowly), capped by the optional
`maximumTxnInLedger`. Note the trigger is `size > expected ||
size > target`: a ledger exactly at a 300 expectation still grows
it to 360 because 300 > 256.

`scaleFeeLevel` is the cliff described above. The series variant
sums the quadratic over the series via sum-of-first-squares, with
a hard overflow guard at 2^21 transactions — and the
disengaged-optional dereference noted in finding 5.

## Ordering, replacement, queue-full (C10, C14, C15)

The queue is a fee-ordered multiset: fee level descending, ties by
`(txID xor parentHash)` ascending, rebuilt against each new
parent hash in `accept` so equal-fee order reshuffles per ledger
but identically across validators. Inside an account, entries sort
by SeqProxy with *all sequences before all tickets*, regardless of
value. `nextQueuableSeq` walks `followingSeq` links (so
ticket-creation jumps are honoured) to find the first gap.

Global capacity is `max(txnsExpected * ledgersInQueue (20),
queueSizeMin (2000))`, recomputed on closed ledgers *except*
during time leaps, when the old cap is kept. Before the first
closed ledger there is no cap at all (`maxSize_` unset). When
full, a candidate can evict: the cheapest entry belonging to
another account defines the end account, whose *average* fee level
(floor algorithm) must be strictly beaten; the evicted entry is
that account's *last SeqProxy* entry, not its cheapest. A queue
filled entirely by the candidate's own account rejects with
`telCAN_NOT_QUEUE_FULL` (only reachable with non-default config).
Replacements skip the full check entirely. `getMetrics` reports
`minProcessingFeeLevel` as cheapest-queued + 1 when full (wrapping
to 0 at uint64 max), else 256; `medFeeLevel` is the escalation
multiplier, not a live median.

## Draining, retries, penalties, terQUEUED (C16, C17)

`accept` walks fee order, skipping sequence transactions that are
not first for their account, and *breaks* at the first candidate
below the required level — cheaper later entries are never tried
that ledger. Applied entries leave; tef/tem failures and
retry-exhausted entries leave (10 retries allowed); other failures
stay with a decremented counter. Two penalties persist per
account: `retryPenalty` (a transaction exhausted retries; later
failures are cut to 1 remaining retry) and `dropPenalty` (a
transaction failed or expired; when the queue is at least 95%
full — floor arithmetic, so 9/10 already counts — and the account
still has more than one queued entry, a failing ticket is dropped,
or the account's last entry is dropped for a failing sequence
transaction; a lone remaining entry is not dropped by this
branch). `processClosedLedger` expires
entries with `LastLedgerSequence <= closed seq`, setting
`dropPenalty`.

`terQUEUED` is a success-shaped hold, not an error: OpenLedger
treats it as success, and NetworkOPs marks the transaction HELD,
kept, queued, added to held transactions (so an eviction can be
re-submitted), and relayed with the deferred flag set.

## Load tracking (C18)

`LoadFeeTrack` is a separate, local mechanism: local/remote/cluster
load factors around normal 256, capped at 256,000,000.
`raiseLocalFee` ignores the first consecutive raise request
(`raiseCount < 2`), then snaps local up to remote if lower and
adds a quarter; `lowerLocalFee` resets the counter and subtracts
a quarter, floored at 256. LoadManager raises on job-queue
overload, lowers otherwise. `scaleFeeLoad` multiplies a fee by
`max(local, remote) / 256` (floor; overflow throws), with an
unlimited-privilege carve-out: privileged callers pay the remote
factor while local is above remote but below 4x remote — at
exactly 4x the privilege ends.

## Fee voting (C19)

Validators vote base fee / reserves toward `FeeSetup` targets
(10 drops reference fee, 10 XRP account reserve, 2 XRP owner
reserve by default) on flag ledgers. `VotableValue` seeds its own
target vote, counts missing/invalid votes as votes for the current
value, ignores trusted votes outside the inclusive
[current, target] interval, and picks the most-voted in-range
value; ties go to the *smallest* value (ascending map, strict
`>`), which biases tied votes toward no-change when current <
target and toward the target when current > target. A fee-change
pseudo-transaction is injected only if some value actually moves.
`doValidation` only advertises fields that differ from current.

## Configuration surface (C2, C20)

`setup_TxQ` reads 12 `[transaction_queue]` keys (inventory lists
them); `maximum_txn_in_ledger` below either minimum throws at
startup; the consensus percentages are clamped (normal 0–1000,
slow 0–100) rather than validated. `FeeMetrics` construction
further clamps target up to the minimum and maximum up to the
target, so some configured combinations silently collapse. The
section is marked EXPERIMENTAL / not for production in every
profile; where an operator leaves the section absent, the code
defaults above are the fallback behaviour.

## Model vs measurement

The harness is a deterministic *model* of rules extracted from the
pinned source: admission gates, escalation arithmetic, ordering,
eviction, drain/retry/penalty logic, load tracking, and vote
counting are re-implemented in Python and checked at boundaries
(escalation cliff, queue-full, sequence gaps, fee rounding,
higher-fee replacement, terQUEUED lifecycle states). It does not
run postfiatd, build the C++ test suites (inventoried only:
TxQ_test 5,070 lines / 33 test functions, FeeVote_test 805,
LoadFeeTrack_test 92), or measure any live ledger, fee market,
consensus timing, or validator behaviour. Preflight/preclaim
internals, signature checks, and transactor fee calculation
(`calculateBaseFee` per transaction type) are treated as inputs,
not modelled. The disengaged-optional dereference (C8) is flagged
from source reading; whether it is reachable with real ledger
sizes and what a given build does there is not measured.

## Implemented vs assumed

Implemented in the model: the rules cited in C1–C20 at the
arithmetic/state level, including penalty state and successor
revisiting in the drain walk. Assumed (from source structure, not
exercised): that `view.txCount()` counts what `scaleFeeLevel`
expects during `accept`; that parent-hash tie-breaking produces
the claimed cross-validator similarity; that held-transaction
re-submission after eviction succeeds. Open questions: intended
semantics of the documented-but-unread zero-basefee key; whether
the strict-greater replacement rule or the header's "at least"
wording is the intended contract; whether config-comment defaults
(500/5/50) are stale or describe a planned retune.
