#!/usr/bin/env python3
"""Deterministic model of postfiatd TxQ admission, fee escalation,
fee voting, and load tracking.

Rules are extracted from the pinned source (see txq-inventory.md for
anchors); this harness does not run postfiatd and measures no live
network, ledger, or fee market. Every case prints a full SHA-256 over
case-id + case-name + inputs + result; all digests must be distinct
(asserted).
SPDX-License-Identifier: MIT
"""
import hashlib
import json
import sys

U64MAX = 2**64 - 1
BASE = 256
MIN_MULT = BASE * 500  # 128000
CASES = []
DIGESTS = set()


def case(cid, name, inputs, result, expected):
    payload = json.dumps([cid, name, inputs, result],
                         sort_keys=True, default=str)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    assert digest not in DIGESTS, f"duplicate digest {cid}"
    DIGESTS.add(digest)
    ok = result == expected
    CASES.append((cid, ok))
    print(f"{cid} {name} inputs={json.dumps(inputs, sort_keys=True, default=str)} "
          f"result={json.dumps(result, sort_keys=True, default=str)} "
          f"sha256={digest} {'PASS' if ok else 'FAIL expected=' + repr(expected)}")
    return ok


# ---------------- models extracted from pinned source ----------------

def muldiv(value, mul, div):
    # mulDiv.cpp: floor(value*mul/div) via uint128; None if > u64max.
    # div == 0 is UB in C++ (boost division); callers never pass 0
    # except scaleFeeLevel with target 0 (see case notes).
    if div == 0:
        return "div0-ub"
    r = (value * mul) // div
    return r if r <= U64MAX else None


def fee_level_paid(base_fee, fee_paid, default_base=10):
    # getFeeLevelPaid: zero base fee is shifted by the default base
    # fee (or 1 if that is also 0) on both sides.
    mod = 0 if base_fee > 0 else (default_base if default_base != 0 else 1)
    eff_base, eff_paid = base_fee + mod, fee_paid + mod
    if eff_paid <= 0 or eff_base <= 0:
        return 0
    r = muldiv(eff_paid, BASE, eff_base)
    return U64MAX if r is None else r


def scale_fee_level(current, target, multiplier):
    # FeeMetrics::scaleFeeLevel: flat baseLevel up to and including
    # target; quadratic beyond it.
    if current > target:
        r = muldiv(multiplier, current * current, target * target)
        return U64MAX if r is None else r
    return BASE


def sum_first_squares(x):
    if x >= (1 << 21):
        return (False, U64MAX)
    return (True, x * (x + 1) * (2 * x + 1) // 6)


def escalated_series(current, extra, series, target, multiplier):
    # FeeMetrics::escalatedSeriesFeeLevel. Returns (ok, total).
    cur = current + extra
    last = cur + series - 1
    ok_last, sum_last = sum_first_squares(last)
    _, sum_cur = sum_first_squares(cur - 1)
    if not ok_last:
        return (False, sum_last)
    total = muldiv(multiplier, sum_last - sum_cur, target * target)
    if total is None:
        # C++ returns {has_value=false, *totalFeeLevel}: dereferencing
        # a disengaged optional is UB. Modelled as a flagged state,
        # never as a usable fee level.
        return (False, "deref-disengaged-optional-ub")
    return (True, total)


def median_multiplier(fee_levels, minimum=MIN_MULT):
    # FeeMetrics::update escalation multiplier.
    if not fee_levels:
        return minimum
    s = sorted(fee_levels)
    n = len(s)
    med = (s[n // 2] + s[(n - 1) // 2] + 1) // 2
    return max(med, minimum)


def update_expected(expected, size, time_leap, recent, minimum=32,
                    target=256, maximum=None, inc_pct=20, dec_pct=50,
                    buffer_cap=20):
    # FeeMetrics::update txnsExpected_ branch. Returns
    # (new_expected, new_recent_buffer).
    recent = list(recent)
    if time_leap:
        cut = 100 - dec_pct
        _u = muldiv(expected, cut, 100)
        upper = max(U64MAX if _u is None else _u, minimum)
        val = muldiv(size, cut, 100)
        val = U64MAX if val is None else val
        return (min(max(val, minimum), upper), [])
    if size > expected or size > target:
        pushed = muldiv(size, 100 + inc_pct, 100)
        recent.append(U64MAX if pushed is None else pushed)
        recent = recent[-buffer_cap:]
        top = max(recent)
        nxt = top if top >= expected else (expected * 9 + top) // 10
        return (min(nxt, maximum if maximum is not None else nxt), recent)
    return (expected, recent)


def increase(level, pct):
    r = muldiv(level, 100 + pct, 100)
    return U64MAX if r is None else r


def replacement_ok(old_level, new_level, pct=25):
    # TxQ::apply: strictly greater than increase(old, pct).
    return new_level > increase(old_level, pct)


def is_full(size, max_size, pct=100):
    if max_size is None:
        return False
    return size >= (max_size * pct // 100)


def can_be_held(prev_txn_id=False, acct_txn_id=False, fail_hard=False,
                last_valid=None, ledger_seq=100, buffer=2,
                account_in_queue=True, replacing=False, acct_count=0,
                max_per_account=10, tx_is_ticket=False,
                tx_seq=None, next_queuable=None, has_next_seq=False):
    if prev_txn_id or acct_txn_id or fail_hard:
        return "telCAN_NOT_QUEUE"
    if last_valid is not None and last_valid < ledger_seq + buffer:
        return "telCAN_NOT_QUEUE"
    if not account_in_queue or replacing:
        return "tesSUCCESS"
    if acct_count < max_per_account:
        return "tesSUCCESS"
    if tx_is_ticket:
        return "telCAN_NOT_QUEUE_FULL"
    if tx_seq != next_queuable:
        return "telCAN_NOT_QUEUE_FULL"
    return "tesSUCCESS" if has_next_seq else "telCAN_NOT_QUEUE_FULL"


def order_key(fee_level, tx_id, parent_hash):
    # OrderCandidates: fee desc, then (txID xor parentHash) asc.
    return (-fee_level, tx_id ^ parent_hash)


def seq_proxy_key(is_ticket, value):
    # SeqProxy: all sequences sort before all tickets.
    return (1 if is_ticket else 0, value)


def next_queuable(acct_seq, queued):
    # queued: list of (seq, following_seq) sorted; tickets ignored by
    # the seq walk once a non-seq / mismatch is hit (modelled for
    # sequence entries only, as in nextQueuableSeqImpl).
    entries = sorted(queued)
    entries = [e for e in entries if e[0] >= acct_seq]
    if not entries or entries[0][0] != acct_seq:
        return acct_seq
    attempt = entries[0][1]
    for seq, following in entries[1:]:
        if attempt < seq:
            break
        attempt = following
    return attempt


def admission_seq(acct_seq, tx_seq, acct_count):
    if acct_count == 0:
        if acct_seq > tx_seq:
            return "tefPAST_SEQ"
        if acct_seq < tx_seq:
            return "terPRE_SEQ"
        return "ok"
    if acct_seq > tx_seq:
        return "tefPAST_SEQ"
    return "multi-txn-checks"


def blocker_admission(is_blocker, acct_count, tx_seq, first_seq,
                      queued_blocker=False):
    if is_blocker:
        if acct_count > 1:
            return "telCAN_NOT_QUEUE_BLOCKS"
        if acct_count == 1 and tx_seq != first_seq:
            return "telCAN_NOT_QUEUE_BLOCKS"
    if queued_blocker and acct_count == 1 and first_seq != tx_seq:
        return "telCAN_NOT_QUEUE_BLOCKED"
    return "ok"


def ticket_admission(ticket_in_ledger, ticket_value, acct_seq):
    if ticket_in_ledger:
        return "ok"
    return "tefNO_TICKET" if ticket_value < acct_seq else "terPRE_TICKET"


def balance_ok(total_fee, balance, reserve, base):
    # Returns False when telCAN_NOT_QUEUE_BALANCE fires.
    return not (total_fee >= balance or
                (reserve > 10 * base and total_fee >= reserve))


def queue_full_eviction(candidate_fee, queue):
    # queue: list of (account, seq, fee) in byFee order (fee desc).
    # Candidate account is "cand". Mirrors TxQ::apply full-queue path:
    # scan from cheapest, skipping candidate's own account; effective
    # fee is the end account's average (floor algorithm) unless the
    # cheapest entry alone already beats the candidate or the end
    # account has one tx; evict the end account's LAST SeqProxy entry.
    end = None
    for entry in reversed(queue):
        if entry[0] != "cand":
            end = entry
            break
    if end is None:
        return "telCAN_NOT_QUEUE_FULL:same-account"
    end_acct = [e for e in queue if e[0] == end[0]]
    if end[2] > candidate_fee or len(end_acct) == 1:
        effective = end[2]
    else:
        n = len(end_acct)
        hi = sum(e[2] // n for e in end_acct)
        lo = sum(e[2] % n for e in end_acct)
        effective = hi + lo // n
    if candidate_fee > effective:
        drop = max(end_acct, key=lambda e: e[1])
        return f"evict:{drop[0]}:{drop[1]}:eff={effective}"
    return f"telCAN_NOT_QUEUE_FULL:eff={effective}"


def accept_sim(entries, required_levels, max_size=None,
               retry_penalty=(), drop_penalty=()):
    # TxQ::accept state model. entries in byFee order:
    # (label, account, seq, is_ticket, fee, result, retries) with
    # result in applied/tef/tem/retry. Non-first sequence entries
    # are skipped; first candidate below required BREAKS the walk;
    # removal revisits the account successor when it precedes the
    # fee-next entry (eraseAndAdvance); retry/drop penalties and
    # the 95%-full drop branch follow TxQ.cpp:1492-1559.
    queue = [dict(label=e[0], acct=e[1], seq=e[2], ticket=e[3],
                  fee=e[4], result=e[5], retries=e[6]) for e in entries]
    retry_pen, drop_pen = set(retry_penalty), set(drop_penalty)
    out, step, idx = [], 0, 0
    while idx < len(queue):
        cand = queue[idx]
        acct_entries = sorted((e for e in queue if e["acct"] == cand["acct"]),
                              key=lambda e: (e["ticket"], e["seq"]))
        if not cand["ticket"] and cand["seq"] > acct_entries[0]["seq"] \
                and not acct_entries[0]["ticket"]:
            out.append(f"{cand['label']}:skip-not-first")
            idx += 1
            continue
        req = required_levels[min(step, len(required_levels) - 1)]
        if cand["fee"] < req:
            out.append(f"{cand['label']}:break-below-required")
            break
        step += 1
        if cand["result"] == "applied" or cand["result"] in ("tef", "tem") \
                or cand["retries"] <= 0:
            if cand["result"] == "applied":
                out.append(f"{cand['label']}:applied")
            elif cand["retries"] <= 0:
                retry_pen.add(cand["acct"])
                out.append(f"{cand['label']}:dropped-retry-penalty")
            else:
                drop_pen.add(cand["acct"])
                out.append(f"{cand['label']}:dropped-{cand['result']}-drop-penalty")
            succ = [e for e in acct_entries
                    if (e["ticket"], e["seq"]) > (cand["ticket"], cand["seq"])]
            queue.remove(cand)
            if succ and succ[0] in queue:
                succ_idx = queue.index(succ[0])
                # eraseAndAdvance: successor next only if it precedes
                # the fee-next entry (here: sits before idx position)
                idx = succ_idx if succ_idx < idx else idx
            continue
        # retry failure: stays in queue
        if cand["acct"] in retry_pen and cand["retries"] > 2:
            cand["retries"] = 1
        else:
            cand["retries"] -= 1
        out.append(f"{cand['label']}:left-retries={cand['retries']}")
        if cand["acct"] in drop_pen and len(acct_entries) > 1 \
                and is_full(len(queue), max_size, 95):
            if cand["ticket"]:
                succ = [e for e in acct_entries
                        if (e["ticket"], e["seq"]) > (cand["ticket"], cand["seq"])]
                queue.remove(cand)
                out.append(f"{cand['label']}:dropped-near-full-ticket")
                if succ and succ[0] in queue:
                    succ_idx = queue.index(succ[0])
                    idx = succ_idx if succ_idx < idx else idx
                continue
            tail = acct_entries[-1]
            if tail is not cand:
                tail_idx = queue.index(tail)
                queue.remove(tail)
                out.append(f"{tail['label']}:dropped-near-full-tail")
                if tail_idx < idx:
                    idx -= 1
        idx += 1
    out.append("queue=" + ",".join(e["label"] for e in queue))
    out.append("retryPenalty=" + ",".join(sorted(retry_pen)))
    out.append("dropPenalty=" + ",".join(sorted(drop_pen)))
    return out


def process_closed(max_size, expected, ledgers_in_queue, queue_size_min,
                   time_leap, queued, ledger_seq):
    # queued: list of (label, last_valid or None)
    new_max = max_size if time_leap else max(expected * ledgers_in_queue,
                                             queue_size_min)
    kept = [q[0] for q in queued
            if not (q[1] is not None and q[1] <= ledger_seq)]
    expired = [q[0] for q in queued if q[1] is not None and q[1] <= ledger_seq]
    return (new_max, kept, expired)


def metrics(queue_fees, max_size, tx_in_ledger, expected, multiplier):
    full = is_full(len(queue_fees), max_size)
    # byFee_.rbegin() is the cheapest; +1 wraps at u64max in C++.
    min_proc = ((min(queue_fees) + 1) % 2**64) if full else BASE
    return {"txCount": len(queue_fees), "txQMaxSize": max_size,
            "txInLedger": tx_in_ledger, "txPerLedger": expected,
            "referenceFeeLevel": BASE, "minProcessingFeeLevel": min_proc,
            "medFeeLevel": multiplier,
            "openLedgerFeeLevel": scale_fee_level(tx_in_ledger, expected,
                                                  multiplier)}


def to_drops(level, base_fee):
    r = muldiv(level, base_fee, BASE)
    return 10**17 if r is None else r  # cMaxNativeN cap modelled


def to_fee_level(drops, base_fee):
    r = muldiv(drops, BASE, base_fee)
    return U64MAX if r is None else r


def rpc_open_fee(open_level, base_fee, reference=BASE):
    # TxQ::doRPC drops.open_ledger_fee with +1 round-up correction.
    eff_base = 1 if (base_fee == 0 and open_level != reference) else base_fee
    fee = to_drops(open_level, eff_base)
    if eff_base and to_fee_level(fee, eff_base) < open_level:
        fee += 1
    return fee


class LoadFee:
    def __init__(self, local=256, remote=256, cluster=256, raise_count=0):
        self.local, self.remote, self.cluster = local, remote, cluster
        self.raise_count = raise_count

    def raise_local(self):
        self.raise_count += 1
        if self.raise_count < 2:
            return False
        orig = self.local
        if self.local < self.remote:
            self.local = self.remote
        self.local += self.local // 4
        self.local = min(self.local, 256 * 1000000)
        return orig != self.local

    def lower_local(self):
        orig = self.local
        self.raise_count = 0
        self.local -= self.local // 4
        self.local = max(self.local, 256)
        return orig != self.local

    def load_factor(self):
        return max(self.cluster, self.local, self.remote)

    def scaling(self):
        return (max(self.local, self.remote), max(self.remote, self.cluster))


def scale_fee_load(fee, local, remote, cluster, unlimited=False):
    if fee == 0:
        return 0
    fee_factor = max(local, remote)
    rem = max(remote, cluster)
    if unlimited and fee_factor > rem and fee_factor < 4 * rem:
        fee_factor = rem
    r = muldiv(fee, fee_factor, 256)
    if r is None:
        return "throw:overflow_error"
    return r


def votable(current, target, votes):
    # VotableValue: own target vote seeded; votes list entries are
    # values or None (noVote -> current). Most-voted value inside
    # [min(current,target), max(...)] wins; map order ascending and
    # strict > means the smallest value wins a tie.
    counts = {target: 1}
    for v in votes:
        key = current if v is None else v
        counts[key] = counts.get(key, 0) + 1
    our, weight = current, 0
    for key in sorted(counts):
        if min(target, current) <= key <= max(target, current) \
                and counts[key] > weight:
            our, weight = key, counts[key]
    return (our, our != current)


def fee_metrics_ctor(minimum, target, maximum, standalone=False,
                      minimum_sa=1000):
    min_count = minimum_sa if standalone else minimum
    tgt = min_count if target < min_count else target
    mx = None if maximum is None else (tgt if maximum < tgt else maximum)
    return (min_count, tgt, mx)


def setup_clamps(normal_pct, slow_pct, maximum=None, minimum=32,
                 minimum_sa=1000):
    if maximum is not None and maximum < minimum:
        return "throw:min-exceeds-max"
    if maximum is not None and maximum < minimum_sa:
        return "throw:min-sa-exceeds-max"
    return (min(max(normal_pct, 0), 1000), min(max(slow_pct, 0), 100))


def main():
    n = [0]

    def C(name, inputs, result, expected):
        n[0] += 1
        case(f"T{n[0]:03d}", name, inputs, result, expected)

    # --- mulDiv / fee rounding ---
    C("muldiv-floor", [10, 256, 3], muldiv(10, 256, 3), 853)
    C("muldiv-exact", [256, 10, 256], muldiv(256, 10, 256), 10)
    C("muldiv-zero-value", [0, 999, 7], muldiv(0, 999, 7), 0)
    C("muldiv-overflow-none", [U64MAX, 2, 1], muldiv(U64MAX, 2, 1), None)
    C("muldiv-max-ok", [U64MAX, 1, 1], muldiv(U64MAX, 1, 1), U64MAX)
    C("muldiv-just-over", [U64MAX, 3, 2], muldiv(U64MAX, 3, 2), None)
    C("fee-level-reference", [10, 10], fee_level_paid(10, 10), 256)
    C("fee-level-double", [10, 20], fee_level_paid(10, 20), 512)
    C("fee-level-floor-rounding", [3, 10], fee_level_paid(3, 10), 853)
    C("fee-level-below-base", [10, 9], fee_level_paid(10, 9), 230)
    C("fee-level-zero-fee", [10, 0], fee_level_paid(10, 0), 0)
    C("fee-level-zero-base-default-shift", [0, 0, 10],
      fee_level_paid(0, 0, 10), 256)
    C("fee-level-zero-base-paid", [0, 10, 10], fee_level_paid(0, 10, 10), 512)
    C("fee-level-zero-base-zero-default", [0, 0, 0],
      fee_level_paid(0, 0, 0), 256)
    C("fee-level-huge-overflow-cap", [1, U64MAX],
      fee_level_paid(1, U64MAX), U64MAX)
    C("to-drops-reference", [256, 10], to_drops(256, 10), 10)
    C("to-drops-floor", [257, 10], to_drops(257, 10), 10)
    C("to-drops-floor2", [281, 10], to_drops(281, 10), 10)
    C("to-drops-next", [282, 10], to_drops(282, 10), 11)
    C("to-fee-level-floor", [11, 10], to_fee_level(11, 10), 281)
    C("rpc-open-fee-roundup", [257, 10], rpc_open_fee(257, 10), 11)
    C("rpc-open-fee-exact", [256, 10], rpc_open_fee(256, 10), 10)
    C("rpc-open-fee-zero-base-escalated", [128000, 0],
      rpc_open_fee(128000, 0), 500)
    C("rpc-open-fee-zero-base-flat", [256, 0], rpc_open_fee(256, 0), 0)

    # --- escalation boundaries (scaleFeeLevel) ---
    for cur, exp in [(0, 256), (31, 256), (32, 256), (33, 136125),
                     (64, 512000), (256, 8192000)]:
        C(f"scale-target32-cur{cur}", [cur, 32, MIN_MULT],
          scale_fee_level(cur, 32, MIN_MULT), exp)
    C("scale-at-target256", [256, 256, MIN_MULT],
      scale_fee_level(256, 256, MIN_MULT), 256)
    C("scale-just-over-target256", [257, 256, MIN_MULT],
      scale_fee_level(257, 256, MIN_MULT), 129001)
    C("scale-double-target", [512, 256, MIN_MULT],
      scale_fee_level(512, 256, MIN_MULT), 512000)
    C("scale-median-mult", [100, 50, 512], scale_fee_level(100, 50, 512), 2048)
    C("scale-floor-rounding", [33, 32, 1000], scale_fee_level(33, 32, 1000),
      1063)
    C("scale-overflow-cap", [10**9, 1, U64MAX],
      scale_fee_level(10**9, 1, U64MAX), U64MAX)
    C("scale-standalone-target", [1000, 1000, MIN_MULT],
      scale_fee_level(1000, 1000, MIN_MULT), 256)
    C("scale-standalone-over", [1001, 1000, MIN_MULT],
      scale_fee_level(1001, 1000, MIN_MULT), 128256)

    # --- series escalation ---
    C("series-single", [33, 0, 1, 32, MIN_MULT],
      escalated_series(33, 0, 1, 32, MIN_MULT), (True, 136125))
    C("series-three", [33, 0, 3, 32, MIN_MULT],
      escalated_series(33, 0, 3, 32, MIN_MULT),
      (True, (33**2 + 34**2 + 35**2) * MIN_MULT // 1024))
    C("series-extra-count", [30, 5, 2, 32, MIN_MULT],
      escalated_series(30, 5, 2, 32, MIN_MULT),
      (True, (35**2 + 36**2) * MIN_MULT // 1024))
    C("series-sum-squares-1", [1], sum_first_squares(1), (True, 1))
    C("series-sum-squares-2", [2], sum_first_squares(2), (True, 5))
    C("series-sum-squares-boundary-ok", [0x1FFFFF],
      sum_first_squares(0x1FFFFF), (True, 0x2AAAA8AAAAB00000))
    C("series-sum-squares-overflow", [0x200000],
      sum_first_squares(0x200000), (False, U64MAX))
    C("series-huge-overflow", [2**21, 0, 1, 32, MIN_MULT],
      escalated_series(2**21, 0, 1, 32, MIN_MULT), (False, U64MAX))
    C("series-muldiv-overflow-ub-flag", [100, 0, 10, 1, U64MAX],
      escalated_series(100, 0, 10, 1, U64MAX),
      (False, "deref-disengaged-optional-ub"))

    # --- median multiplier ---
    C("median-empty-minimum", [[], MIN_MULT], median_multiplier([]), MIN_MULT)
    C("median-single-below-min", [[256]], median_multiplier([256]), MIN_MULT)
    C("median-single-above-min", [[200000]], median_multiplier([200000]),
      200000)
    C("median-odd", [[300000, 100000, 200000]],
      median_multiplier([300000, 100000, 200000]), 200000)
    C("median-even-rounds-up", [[200001, 200000]],
      median_multiplier([200001, 200000]), 200001)
    C("median-even-exact", [[200002, 200000]],
      median_multiplier([200002, 200000]), 200001)
    C("median-all-cheap-floored", [[256] * 100],
      median_multiplier([256] * 100), MIN_MULT)

    # --- expected-size update ---
    C("update-no-change-small", [32, 10, False, []],
      update_expected(32, 10, False, []), (32, []))
    C("update-at-expected-over-target-grows", [300, 300, False, []],
      update_expected(300, 300, False, []), (360, [360]))
    C("update-grow-fast", [32, 100, False, []],
      update_expected(32, 100, False, []), (120, [120]))
    C("update-grow-over-target-only", [500, 300, False, []],
      update_expected(500, 300, False, []), (486, [360]))
    C("update-shrink-slowly", [1000, 300, False, [360]],
      update_expected(1000, 300, False, [360]), (936, [360, 360]))
    C("update-no-trigger-keeps-recent", [100, 90, False, [500]],
      update_expected(100, 90, False, [500]), (100, [500]))
    C("update-recent-buffer-remembered", [600, 300, False, [720]],
      update_expected(600, 300, False, [720]), (720, [720, 360]))
    C("update-maximum-cap", [32, 10000, False, [], 500],
      update_expected(32, 10000, False, [], maximum=500), (500, [12000]))
    C("update-timeleap-halve", [1000, 1000, True, [1200]],
      update_expected(1000, 1000, True, [1200]), (500, []))
    C("update-timeleap-minimum-floor", [40, 6, True, []],
      update_expected(40, 6, True, []), (32, []))
    C("update-timeleap-upper-clamp", [100, 10000, True, []],
      update_expected(100, 10000, True, []), (50, []))
    C("update-timeleap-clears-recent", [500, 500, True, [600, 700]],
      update_expected(500, 500, True, [600, 700]), (250, []))
    C("update-buffer-cap-20", [32, 100, False, list(range(20))],
      update_expected(32, 100, False, list(range(20))),
      (120, list(range(1, 20)) + [120]))

    # --- replacement ---
    C("replace-doc-example-equal-fails", [512, 640],
      replacement_ok(512, 640), False)
    C("replace-doc-example-plus-one", [512, 641],
      replacement_ok(512, 641), True)
    C("replace-same-fee-fails", [256, 256], replacement_ok(256, 256), False)
    C("replace-floor-rounding", [257, 321], replacement_ok(257, 321), False)
    C("replace-floor-rounding-plus", [257, 322],
      replacement_ok(257, 322), True)
    C("replace-zero-pct-equal-fails", [256, 256, 0],
      replacement_ok(256, 256, 0), False)
    C("replace-zero-pct-plus-one", [256, 257, 0],
      replacement_ok(256, 257, 0), True)
    C("replace-huge-overflow-cap", [U64MAX, U64MAX],
      replacement_ok(U64MAX, U64MAX), False)
    C("increase-25pct", [512, 25], increase(512, 25), 640)
    C("increase-floor", [255, 25], increase(255, 25), 318)

    # --- canBeHeld ---
    C("held-ok-new-account", [], can_be_held(account_in_queue=False),
      "tesSUCCESS")
    C("held-prev-txn-id", [], can_be_held(prev_txn_id=True,
      account_in_queue=False), "telCAN_NOT_QUEUE")
    C("held-acct-txn-id", [], can_be_held(acct_txn_id=True,
      account_in_queue=False), "telCAN_NOT_QUEUE")
    C("held-fail-hard", [], can_be_held(fail_hard=True,
      account_in_queue=False), "telCAN_NOT_QUEUE")
    C("held-lastvalid-too-soon", [101, 100],
      can_be_held(last_valid=101, ledger_seq=100, account_in_queue=False),
      "telCAN_NOT_QUEUE")
    C("held-lastvalid-exact-buffer", [102, 100],
      can_be_held(last_valid=102, ledger_seq=100, account_in_queue=False),
      "tesSUCCESS")
    C("held-lastvalid-none", [None],
      can_be_held(last_valid=None, account_in_queue=False), "tesSUCCESS")
    C("held-under-account-cap", [9], can_be_held(acct_count=9), "tesSUCCESS")
    C("held-at-cap-ticket", [10],
      can_be_held(acct_count=10, tx_is_ticket=True), "telCAN_NOT_QUEUE_FULL")
    C("held-at-cap-wrong-seq", [10],
      can_be_held(acct_count=10, tx_seq=55, next_queuable=50),
      "telCAN_NOT_QUEUE_FULL")
    C("held-at-cap-gap-fill", [10],
      can_be_held(acct_count=10, tx_seq=50, next_queuable=50,
                  has_next_seq=True), "tesSUCCESS")
    C("held-at-cap-topoff-not-gap", [10],
      can_be_held(acct_count=10, tx_seq=50, next_queuable=50,
                  has_next_seq=False), "telCAN_NOT_QUEUE_FULL")
    C("held-replacement-bypasses-cap", [10],
      can_be_held(acct_count=10, replacing=True), "tesSUCCESS")

    # --- isFull / queue-full ---
    C("full-no-maxsize", [10**6, None], is_full(10**6, None), False)
    C("full-exact", [2000, 2000], is_full(2000, 2000), True)
    C("full-one-under", [1999, 2000], is_full(1999, 2000), False)
    C("full-95pct", [1900, 2000, 95], is_full(1900, 2000, 95), True)
    C("full-95pct-under", [1899, 2000, 95], is_full(1899, 2000, 95), False)
    C("full-95pct-floor-small", [9, 10, 95], is_full(9, 10, 95), True)
    C("evict-cheaper-end-account", [1000],
      queue_full_eviction(1000, [("a", 1, 900), ("b", 1, 300)]),
      "evict:b:1:eff=300")
    C("evict-equal-fee-fails", [300],
      queue_full_eviction(300, [("a", 1, 900), ("b", 1, 300)]),
      "telCAN_NOT_QUEUE_FULL:eff=300")
    C("evict-average-protects", [500],
      queue_full_eviction(500, [("b", 1, 900), ("b", 2, 300)]),
      "telCAN_NOT_QUEUE_FULL:eff=600")
    C("evict-average-beaten-drops-last-seq", [601],
      queue_full_eviction(601, [("b", 1, 900), ("b", 2, 300)]),
      "evict:b:2:eff=600")
    C("evict-same-account-only", [9999],
      queue_full_eviction(9999, [("cand", 1, 300), ("cand", 2, 200)]),
      "telCAN_NOT_QUEUE_FULL:same-account")
    C("evict-skips-own-cheapest", [500],
      queue_full_eviction(500, [("b", 1, 400), ("cand", 1, 100)]),
      "evict:b:1:eff=400")
    C("evict-average-floor", [334],
      queue_full_eviction(334, [("b", 1, 500), ("b", 2, 500),
                                ("b", 3, 1)]),
      "evict:b:3:eff=333")

    # --- ordering ---
    txs = [("low", 256, 7), ("high", 512, 9), ("mid", 256, 3)]
    C("order-fee-desc-xor-asc", [txs, 0],
      [t[0] for t in sorted(txs, key=lambda t: order_key(t[1], t[2], 0))],
      ["high", "mid", "low"])
    C("order-parent-hash-reshuffles-ties", [txs, 4],
      [t[0] for t in sorted(txs, key=lambda t: order_key(t[1], t[2], 4))],
      ["high", "low", "mid"])
    C("order-seq-before-ticket", [[(True, 1), (False, 999)]],
      sorted([(True, 1), (False, 999)], key=lambda e: seq_proxy_key(*e)),
      [(False, 999), (True, 1)])
    C("order-tickets-by-value", [[(True, 9), (True, 2)]],
      sorted([(True, 9), (True, 2)], key=lambda e: seq_proxy_key(*e)),
      [(True, 2), (True, 9)])

    # --- sequence gaps / next queuable ---
    C("nextq-empty-queue", [50, []], next_queuable(50, []), 50)
    C("nextq-contiguous", [50, [(50, 51), (51, 52)]],
      next_queuable(50, [(50, 51), (51, 52)]), 52)
    C("nextq-gap", [50, [(50, 51), (53, 54)]],
      next_queuable(50, [(50, 51), (53, 54)]), 51)
    C("nextq-front-gap", [50, [(52, 53)]],
      next_queuable(50, [(52, 53)]), 50)
    C("nextq-ticket-create-jump", [50, [(50, 61), (61, 62)]],
      next_queuable(50, [(50, 61), (61, 62)]), 62)
    C("nextq-slipped-into-ledger", [52, [(50, 51), (52, 53)]],
      next_queuable(52, [(50, 51), (52, 53)]), 53)
    C("admission-empty-exact", [50, 50, 0], admission_seq(50, 50, 0), "ok")
    C("admission-empty-past", [50, 49, 0], admission_seq(50, 49, 0),
      "tefPAST_SEQ")
    C("admission-empty-future-gap", [50, 51, 0], admission_seq(50, 51, 0),
      "terPRE_SEQ")
    C("admission-queued-past", [50, 49, 3], admission_seq(50, 49, 3),
      "tefPAST_SEQ")
    C("ticket-in-ledger", [True, 60, 50], ticket_admission(True, 60, 50),
      "ok")
    C("ticket-missing-past", [False, 49, 50],
      ticket_admission(False, 49, 50), "tefNO_TICKET")
    C("ticket-missing-future", [False, 60, 50],
      ticket_admission(False, 60, 50), "terPRE_TICKET")
    C("blocker-alone-ok", [True, 0, 50, None],
      blocker_admission(True, 0, 50, None), "ok")
    C("blocker-replaces-lone", [True, 1, 50, 50],
      blocker_admission(True, 1, 50, 50), "ok")
    C("blocker-with-others", [True, 2, 50, 50],
      blocker_admission(True, 2, 50, 50), "telCAN_NOT_QUEUE_BLOCKS")
    C("blocker-not-replacing-lone", [True, 1, 51, 50],
      blocker_admission(True, 1, 51, 50), "telCAN_NOT_QUEUE_BLOCKS")
    C("queued-blocker-blocks", [False, 1, 51, 50, True],
      blocker_admission(False, 1, 51, 50, queued_blocker=True),
      "telCAN_NOT_QUEUE_BLOCKED")
    C("queued-blocker-replace-ok", [False, 1, 50, 50, True],
      blocker_admission(False, 1, 50, 50, queued_blocker=True), "ok")

    # --- balance / reserve gate ---
    C("balance-fees-under", [100, 1000, 200, 10],
      balance_ok(100, 1000, 200, 10), True)
    C("balance-fees-equal-balance", [1000, 1000, 200, 10],
      balance_ok(1000, 1000, 200, 10), False)
    C("balance-fees-equal-reserve", [200, 1000, 200, 10],
      balance_ok(200, 1000, 200, 10), False)
    C("balance-reserve-ignored-small", [200, 1000, 100, 10],
      balance_ok(200, 1000, 100, 10), True)
    C("balance-reserve-boundary-10x", [101, 1000, 101, 10],
      balance_ok(101, 1000, 101, 10), False)

    # --- accept walk / terQUEUED lifecycle ---
    C("accept-all-apply", [],
      accept_sim([("a", "A", 1, False, 512, "applied", 10),
                  ("b", "B", 1, False, 256, "applied", 10)], [256, 256]),
      ["a:applied", "b:applied", "queue=", "retryPenalty=", "dropPenalty="])
    C("accept-breaks-below-required", [],
      accept_sim([("a", "A", 1, False, 512, "applied", 10),
                  ("b", "B", 1, False, 256, "applied", 10),
                  ("c", "C", 1, False, 9999, "applied", 10)], [256, 1000]),
      ["a:applied", "b:break-below-required", "queue=b,c",
       "retryPenalty=", "dropPenalty="])
    C("accept-successor-revisited", [],
      accept_sim([("a2", "A", 2, False, 9999, "applied", 10),
                  ("a1", "A", 1, False, 256, "applied", 10)], [256, 256]),
      ["a2:skip-not-first", "a1:applied", "a2:applied", "queue=",
       "retryPenalty=", "dropPenalty="])
    C("accept-retry-left-in-queue", [],
      accept_sim([("a", "A", 1, False, 512, "retry", 10)], [256]),
      ["a:left-retries=9", "queue=a", "retryPenalty=", "dropPenalty="])
    C("accept-retries-exhausted-drop", [],
      accept_sim([("a", "A", 1, False, 512, "retry", 0)], [256]),
      ["a:dropped-retry-penalty", "queue=", "retryPenalty=A",
       "dropPenalty="])
    C("accept-tef-drop-penalty", [],
      accept_sim([("a", "A", 1, False, 512, "tef", 10)], [256]),
      ["a:dropped-tef-drop-penalty", "queue=", "retryPenalty=",
       "dropPenalty=A"])
    C("accept-retry-penalty-cuts-to-one", [],
      accept_sim([("a", "A", 1, False, 512, "retry", 10)], [256],
                 retry_penalty=("A",)),
      ["a:left-retries=1", "queue=a", "retryPenalty=A", "dropPenalty="])
    C("accept-drop-penalty-near-full-tail", [],
      accept_sim([("a1", "A", 1, False, 512, "retry", 10),
                  ("a2", "A", 2, False, 256, "applied", 10)], [256],
                 max_size=2, drop_penalty=("A",)),
      ["a1:left-retries=9", "a2:dropped-near-full-tail", "queue=a1",
       "retryPenalty=", "dropPenalty=A"])
    C("accept-drop-penalty-near-full-ticket", [],
      accept_sim([("t1", "A", 5, True, 512, "retry", 10),
                  ("a1", "A", 1, False, 256, "applied", 10)], [256],
                 max_size=2, drop_penalty=("A",)),
      ["t1:left-retries=9", "t1:dropped-near-full-ticket", "a1:applied", "queue=",
       "retryPenalty=", "dropPenalty=A"])
    C("accept-drop-penalty-lone-not-dropped", [],
      accept_sim([("a1", "A", 1, False, 512, "retry", 10)], [256],
                 max_size=1, drop_penalty=("A",)),
      ["a1:left-retries=9", "queue=a1", "retryPenalty=", "dropPenalty=A"])
    C("accept-exact-required-applies", [],
      accept_sim([("a", "A", 1, False, 256, "applied", 10)], [256]),
      ["a:applied", "queue=", "retryPenalty=", "dropPenalty="])
    C("update-timeleap-zero-cut", [32, 10000, True, [], 99],
      update_expected(32, 10000, True, [], dec_pct=99), (32, []))
    C("accept-tail-drop-does-not-skip-next", [],
      accept_sim([("a2", "A", 2, False, 1000, "applied", 10),
                  ("a1", "A", 1, False, 900, "retry", 10),
                  ("b1", "B", 1, False, 800, "applied", 10)], [256],
                 max_size=3, drop_penalty=("A",)),
      ["a2:skip-not-first", "a1:left-retries=9",
       "a2:dropped-near-full-tail", "b1:applied", "queue=a1",
       "retryPenalty=", "dropPenalty=A"])
    C("accept-exhausted-tef-retry-penalty", [],
      accept_sim([("a", "A", 1, False, 512, "tef", 0)], [256]),
      ["a:dropped-retry-penalty", "queue=", "retryPenalty=A",
       "dropPenalty="])
    C("accept-ticket-drop-revisits-successor", [],
      accept_sim([("t2", "A", 12, True, 600, "retry", 10),
                  ("t0", "A", 10, True, 500, "tef", 10),
                  ("t1", "A", 11, True, 400, "retry", 10)], [256],
                 max_size=3),
      ["t2:left-retries=9", "t0:dropped-tef-drop-penalty",
       "t1:left-retries=9", "t1:dropped-near-full-ticket",
       "t2:left-retries=8", "queue=t2", "retryPenalty=",
       "dropPenalty=A"])
    C("closed-ledger-maxsize", [],
      process_closed(None, 256, 20, 2000, False,
                     [("a", 99), ("b", 100), ("c", None)], 100),
      (5120, ["c"], ["a", "b"]))
    C("closed-ledger-maxsize-floor", [],
      process_closed(None, 32, 20, 2000, False, [], 100), (2000, [], []))
    C("closed-ledger-timeleap-keeps-maxsize", [],
      process_closed(5120, 32, 20, 2000, True, [("a", 101)], 100),
      (5120, ["a"], []))
    C("closed-ledger-expiry-boundary", [],
      process_closed(2000, 32, 20, 2000, False, [("a", 100), ("b", 101)],
                     100),
      (2000, ["b"], ["a"]))

    # --- metrics ---
    C("metrics-not-full", [],
      metrics([300, 400], 2000, 10, 32, MIN_MULT)["minProcessingFeeLevel"],
      256)
    C("metrics-full-cheapest-plus-one", [],
      metrics([300, 400], 2, 10, 32, MIN_MULT)["minProcessingFeeLevel"], 301)
    C("metrics-med-is-multiplier", [],
      metrics([300], 2000, 10, 32, 999)["medFeeLevel"], 999)
    C("metrics-open-escalated", [],
      metrics([300], 2000, 64, 32, MIN_MULT)["openLedgerFeeLevel"], 512000)
    C("metrics-full-wrap", [],
      metrics([U64MAX], 1, 0, 32, MIN_MULT)["minProcessingFeeLevel"], 0)

    # --- LoadFeeTrack ---
    lf = LoadFee()
    C("load-raise-first-noop", [], lf.raise_local(), False)
    C("load-raise-second-applies", [], (lf.raise_local(), lf.local),
      (True, 320))
    C("load-raise-again", [], (lf.raise_local(), lf.local), (True, 400))
    lf2 = LoadFee(local=256, remote=1024)
    lf2.raise_local()
    C("load-raise-snaps-to-remote-first", [], (lf2.raise_local(), lf2.local),
      (True, 1280))
    lf3 = LoadFee(local=400, raise_count=5)
    C("load-lower-quarter", [], (lf3.lower_local(), lf3.local,
      lf3.raise_count), (True, 300, 0))
    lf4 = LoadFee(local=300)
    C("load-lower-floors-at-normal", [], (lf4.lower_local(), lf4.local),
      (True, 256))
    lf5 = LoadFee(local=256)
    C("load-lower-at-normal-noop", [], lf5.lower_local(), False)
    lf6 = LoadFee(local=256 * 1000000, raise_count=9)
    C("load-raise-capped", [], (lf6.raise_local(), lf6.local),
      (False, 256 * 1000000))
    C("load-factor-max-of-three", [],
      LoadFee(300, 500, 400).load_factor(), 500)
    C("load-scaling-factors", [], LoadFee(300, 500, 400).scaling(),
      (500, 500))
    C("scale-fee-load-normal", [10, 256, 256, 256],
      scale_fee_load(10, 256, 256, 256), 10)
    C("scale-fee-load-double", [10, 512, 256, 256],
      scale_fee_load(10, 512, 256, 256), 20)
    C("scale-fee-load-floor", [10, 300, 256, 256],
      scale_fee_load(10, 300, 256, 256), 11)
    C("scale-fee-load-zero-fee", [0, 99999, 256, 256],
      scale_fee_load(0, 99999, 256, 256), 0)
    C("scale-fee-load-unlimited-privilege", [10, 512, 256, 256, True],
      scale_fee_load(10, 512, 256, 256, unlimited=True), 10)
    C("scale-fee-load-unlimited-4x-boundary", [10, 1024, 256, 256, True],
      scale_fee_load(10, 1024, 256, 256, unlimited=True), 40)
    C("scale-fee-load-overflow-throws", [U64MAX, 512, 256, 256],
      scale_fee_load(U64MAX, 512, 256, 256), "throw:overflow_error")

    # --- FeeVote ---
    C("vote-own-target-only", [10, 20, []], votable(10, 20, []), (20, True))
    C("vote-no-votes-count-current", [10, 20, [None, None]],
      votable(10, 20, [None, None]), (10, False))
    C("vote-out-of-range-ignored", [10, 20, [100, 100, 100]],
      votable(10, 20, [100, 100, 100]), (20, True))
    C("vote-between-wins", [10, 20, [15, 15]], votable(10, 20, [15, 15]),
      (15, True))
    C("vote-tie-smallest-wins", [10, 20, [15]], votable(10, 20, [15]),
      (15, True))
    C("vote-tie-with-current", [10, 20, [None]], votable(10, 20, [None]),
      (10, False))
    C("vote-downward-range", [20, 10, [15, 15]], votable(20, 10, [15, 15]),
      (15, True))
    C("vote-target-equals-current", [10, 10, [10, None]],
      votable(10, 10, [10, None]), (10, False))
    C("vote-below-range-ignored-down", [20, 10, [5, 5, 5]],
      votable(20, 10, [5, 5, 5]), (10, True))

    # --- setup / ctor clamps ---
    C("ctor-defaults", [32, 256, None], fee_metrics_ctor(32, 256, None),
      (32, 256, None))
    C("ctor-target-raised-to-minimum", [32, 10, None],
      fee_metrics_ctor(32, 10, None), (32, 32, None))
    C("ctor-maximum-raised-to-target", [32, 256, 100],
      fee_metrics_ctor(32, 256, 100), (32, 256, 256))
    C("ctor-standalone-minimum", [32, 256, None, True],
      fee_metrics_ctor(32, 256, None, standalone=True), (1000, 1000, None))
    C("setup-clamps-normal", [5000, 50], setup_clamps(5000, 50), (1000, 50))
    C("setup-clamps-slow", [20, 500], setup_clamps(20, 500), (20, 100))
    C("setup-max-lt-min-throws", [20, 50, 10], setup_clamps(20, 50, 10),
      "throw:min-exceeds-max")
    C("setup-max-lt-min-sa-throws", [20, 50, 500],
      setup_clamps(20, 50, 500), "throw:min-sa-exceeds-max")
    C("setup-max-ok", [20, 50, 1000], setup_clamps(20, 50, 1000), (20, 50))

    failed = [cid for cid, ok in CASES if not ok]
    print(f"txq_harness: {len(CASES)} cases, {len(failed)} failures, "
          f"{len(DIGESTS)} distinct sha256 digests")
    if failed:
        print(f"txq_harness: FAILING {failed}")
        return 1
    print("txq_harness: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
