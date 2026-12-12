#!/usr/bin/env python3
"""Extract TxQ fee-escalation / load-management inventory from pinned postfiatd.

Reads only the pinned input files (extracted from git objects by
run_all.sh, or a clean checkout at the pinned commit) and emits
txq-inventory.md + scripts/outputs/inventories.json. Core constants
are asserted against the values measured at the pinned commit;
anchors and config-comment defaults are extracted and pinned by the
committed-output diff in run_all.sh, so source drift fails loudly.
SPDX-License-Identifier: MIT
"""
import argparse
import json
import re
import sys
from pathlib import Path

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
CFGS = ["postfiatd-example.cfg", "postfiatd-mainnet-full.cfg",
        "postfiatd-mainnet-medium.cfg", "postfiatd-mainnet-light.cfg",
        "postfiatd-testnet-full.cfg", "postfiatd-testnet-medium.cfg",
        "postfiatd-testnet-light.cfg", "postfiatd-devnet-full.cfg",
        "postfiatd-devnet-medium.cfg", "postfiatd-devnet-light.cfg",
        "postfiatd-ai-devnet-full.cfg", "postfiatd-ai-devnet-medium.cfg",
        "postfiatd-ai-devnet-light.cfg"]
INPUT_FILES = [
    "src/xrpld/app/misc/TxQ.h",
    "src/xrpld/app/misc/detail/TxQ.cpp",
    "src/xrpld/app/misc/LoadFeeTrack.h",
    "src/xrpld/app/misc/detail/LoadFeeTrack.cpp",
    "src/xrpld/app/misc/FeeVote.h",
    "src/xrpld/app/misc/FeeVoteImpl.cpp",
    "src/xrpld/app/misc/NetworkOPs.cpp",
    "src/xrpld/app/ledger/detail/OpenLedger.cpp",
    "src/xrpld/app/main/LoadManager.cpp",
    "src/xrpld/core/Config.h",
    "src/libxrpl/protocol/TER.cpp",
    "src/libxrpl/basics/mulDiv.cpp",
    "include/xrpl/basics/mulDiv.h",
    "include/xrpl/protocol/SeqProxy.h",
    "src/test/app/TxQ_test.cpp",
    "src/test/app/LoadFeeTrack_test.cpp",
    "src/test/app/FeeVote_test.cpp",
] + [f"cfg/{c}" for c in CFGS]

ANCHORS = [
    ("TxQ class + fee-escalation overview", "src/xrpld/app/misc/TxQ.h", r"^class TxQ$"),
    ("TxQ::baseLevel", "src/xrpld/app/misc/TxQ.h", r"baseLevel\{256\}"),
    ("TxQ::Setup", "src/xrpld/app/misc/TxQ.h", r"struct Setup"),
    ("TxQ::Metrics", "src/xrpld/app/misc/TxQ.h", r"struct Metrics"),
    ("TxQ::apply decl (terQUEUED)", "src/xrpld/app/misc/TxQ.h", r"terQUEUED, false"),
    ("FeeMetrics class", "src/xrpld/app/misc/TxQ.h", r"class FeeMetrics"),
    ("FeeMetrics ctor clamps", "src/xrpld/app/misc/TxQ.h", r"FeeMetrics\(Setup const& setup"),
    ("scaleFeeLevel decl", "src/xrpld/app/misc/TxQ.h", r"scaleFeeLevel\(Snapshot"),
    ("escalatedSeriesFeeLevel decl", "src/xrpld/app/misc/TxQ.h", r"escalatedSeriesFeeLevel\("),
    ("MaybeTx retriesAllowed", "src/xrpld/app/misc/TxQ.h", r"retriesAllowed = 10"),
    ("OrderCandidates", "src/xrpld/app/misc/TxQ.h", r"class OrderCandidates"),
    ("TxQAccount penalties", "src/xrpld/app/misc/TxQ.h", r"bool retryPenalty"),
    ("toDrops", "src/xrpld/app/misc/TxQ.h", r"^toDrops\("),
    ("toFeeLevel", "src/xrpld/app/misc/TxQ.h", r"^toFeeLevel\("),
    ("getFeeLevelPaid", "src/xrpld/app/misc/detail/TxQ.cpp", r"^getFeeLevelPaid\("),
    ("increase (replacement percent)", "src/xrpld/app/misc/detail/TxQ.cpp", r"^increase\(FeeLevel64"),
    ("FeeMetrics::update", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::FeeMetrics::update\("),
    ("FeeMetrics::scaleFeeLevel", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::FeeMetrics::scaleFeeLevel\("),
    ("sumOfFirstSquares", "src/xrpld/app/misc/detail/TxQ.cpp", r"^sumOfFirstSquares\("),
    ("escalatedSeriesFeeLevel impl", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::FeeMetrics::escalatedSeriesFeeLevel\("),
    ("TxQ::isFull", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::isFull\(\) const"),
    ("TxQ::canBeHeld", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::canBeHeld\("),
    ("tryClearAccountQueueUpThruTx", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::tryClearAccountQueueUpThruTx\("),
    ("admission overview comment", "src/xrpld/app/misc/detail/TxQ.cpp", r"Overview of considerations"),
    ("TxQ::apply", "src/xrpld/app/misc/detail/TxQ.cpp", r"^TxQ::apply\("),
    ("replacement strict-greater check", "src/xrpld/app/misc/detail/TxQ.cpp", r"feeLevelPaid > requiredRetryLevel"),
    ("queue-full eviction", "src/xrpld/app/misc/detail/TxQ.cpp", r"if \(!replacedTxIter && isFull\(\)\)"),
    ("terQUEUED return", "src/xrpld/app/misc/detail/TxQ.cpp", r"return \{terQUEUED, false\}"),
    ("processClosedLedger", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::processClosedLedger\("),
    ("TxQ::accept", "src/xrpld/app/misc/detail/TxQ.cpp", r"^TxQ::accept\("),
    ("nextQueuableSeqImpl", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::nextQueuableSeqImpl\("),
    ("tryDirectApply", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::tryDirectApply\("),
    ("getMetrics", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::getMetrics\("),
    ("getTxRequiredFeeAndSeq", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::getTxRequiredFeeAndSeq\("),
    ("doRPC fee levels", "src/xrpld/app/misc/detail/TxQ.cpp", r"TxQ::doRPC\("),
    ("setup_TxQ", "src/xrpld/app/misc/detail/TxQ.cpp", r"^setup_TxQ\("),
    ("LoadFeeTrack class", "src/xrpld/app/misc/LoadFeeTrack.h", r"class LoadFeeTrack"),
    ("lftNormalFee", "src/xrpld/app/misc/LoadFeeTrack.h", r"lftNormalFee ="),
    ("raiseLocalFee", "src/xrpld/app/misc/detail/LoadFeeTrack.cpp", r"LoadFeeTrack::raiseLocalFee\(\)"),
    ("lowerLocalFee", "src/xrpld/app/misc/detail/LoadFeeTrack.cpp", r"LoadFeeTrack::lowerLocalFee\(\)"),
    ("scaleFeeLoad", "src/xrpld/app/misc/detail/LoadFeeTrack.cpp", r"^scaleFeeLoad\("),
    ("FeeVote interface", "src/xrpld/app/misc/FeeVote.h", r"class FeeVote"),
    ("VotableValue", "src/xrpld/app/misc/FeeVoteImpl.cpp", r"class VotableValue"),
    ("VotableValue::getVotes", "src/xrpld/app/misc/FeeVoteImpl.cpp", r"VotableValue::getVotes\(\) const"),
    ("FeeVoteImpl::doValidation", "src/xrpld/app/misc/FeeVoteImpl.cpp", r"FeeVoteImpl::doValidation\("),
    ("FeeVoteImpl::doVoting", "src/xrpld/app/misc/FeeVoteImpl.cpp", r"FeeVoteImpl::doVoting\("),
    ("FeeSetup defaults", "src/xrpld/core/Config.h", r"struct FeeSetup"),
    ("terQUEUED text", "src/libxrpl/protocol/TER.cpp", r"terQUEUED,"),
    ("telCAN_NOT_QUEUE_FULL text", "src/libxrpl/protocol/TER.cpp", r"telCAN_NOT_QUEUE_FULL,"),
    ("mulDiv impl", "src/libxrpl/basics/mulDiv.cpp", r"^mulDiv\(std::uint64_t"),
    ("SeqProxy ordering note", "include/xrpl/protocol/SeqProxy.h", r"all_ Sequence"),
    ("terQUEUED held handling", "src/xrpld/app/misc/NetworkOPs.cpp", r"e\.result == terQUEUED"),
    ("OpenLedger terQUEUED success", "src/xrpld/app/ledger/detail/OpenLedger.cpp", r"result\.ter == terQUEUED"),
    ("LoadManager raise/lower", "src/xrpld/app/main/LoadManager.cpp", r"raiseLocalFee\(\)"),
]


def fail(msg):
    print(f"extract_inventory: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    src, out = Path(args.source), Path(args.out)
    texts = {}
    for rel in INPUT_FILES:
        p = src / rel
        if not p.is_file():
            fail(f"missing pinned input {rel}")
        texts[rel] = p.read_text(errors="replace")

    txqh = texts["src/xrpld/app/misc/TxQ.h"]
    txqcpp = texts["src/xrpld/app/misc/detail/TxQ.cpp"]

    def setup_default(name, pattern):
        m = re.search(pattern, txqh)
        if not m:
            fail(f"Setup default not found: {name}")
        return m.group(1)

    setup = {
        "baseLevel": int(setup_default("baseLevel", r"baseLevel\{(\d+)\}")),
        "ledgersInQueue": int(setup_default("ledgersInQueue", r"ledgersInQueue = (\d+)")),
        "queueSizeMin": int(setup_default("queueSizeMin", r"queueSizeMin = (\d+)")),
        "retrySequencePercent": int(setup_default("retrySequencePercent", r"retrySequencePercent = (\d+)")),
        "minimumEscalationMultiplier_expr": setup_default(
            "minimumEscalationMultiplier", r"minimumEscalationMultiplier = ([^;]+);").strip(),
        "minimumTxnInLedger": int(setup_default("minimumTxnInLedger", r"minimumTxnInLedger = (\d+)")),
        "minimumTxnInLedgerSA": int(setup_default("minimumTxnInLedgerSA", r"minimumTxnInLedgerSA = (\d+)")),
        "targetTxnInLedger": int(setup_default("targetTxnInLedger", r"targetTxnInLedger = (\d+)")),
        "normalConsensusIncreasePercent": int(setup_default(
            "normalConsensusIncreasePercent", r"normalConsensusIncreasePercent = (\d+)")),
        "slowConsensusDecreasePercent": int(setup_default(
            "slowConsensusDecreasePercent", r"slowConsensusDecreasePercent = (\d+)")),
        "maximumTxnPerAccount": int(setup_default("maximumTxnPerAccount", r"maximumTxnPerAccount = (\d+)")),
        "minimumLastLedgerBuffer": int(setup_default("minimumLastLedgerBuffer", r"minimumLastLedgerBuffer = (\d+)")),
        "retriesAllowed": int(setup_default("retriesAllowed", r"retriesAllowed = (\d+)")),
    }
    setup["minimumEscalationMultiplier"] = setup["baseLevel"] * 500
    expected = {"baseLevel": 256, "ledgersInQueue": 20, "queueSizeMin": 2000,
                "retrySequencePercent": 25, "minimumTxnInLedger": 32,
                "minimumTxnInLedgerSA": 1000, "targetTxnInLedger": 256,
                "normalConsensusIncreasePercent": 20,
                "slowConsensusDecreasePercent": 50, "maximumTxnPerAccount": 10,
                "minimumLastLedgerBuffer": 2, "retriesAllowed": 10,
                "minimumEscalationMultiplier": 128000}
    for k, v in expected.items():
        if setup[k] != v:
            fail(f"Setup {k}={setup[k]} != pinned {v}")
    if setup["minimumEscalationMultiplier_expr"] != "baseLevel * 500":
        fail("minimumEscalationMultiplier expression drifted")

    lft = texts["src/xrpld/app/misc/LoadFeeTrack.h"]
    load = {}
    for name in ("lftNormalFee", "lftFeeIncFraction", "lftFeeDecFraction"):
        m = re.search(name + r" =\s*\n?\s*(\d+)", lft)
        if not m:
            fail(f"{name} not found")
        load[name] = int(m.group(1))
    if load != {"lftNormalFee": 256, "lftFeeIncFraction": 4, "lftFeeDecFraction": 4}:
        fail(f"LoadFeeTrack constants drifted: {load}")
    if "lftFeeMax = lftNormalFee * 1000000" not in lft:
        fail("lftFeeMax expression drifted")
    load["lftFeeMax"] = 256 * 1000000

    cfgh = texts["src/xrpld/core/Config.h"]
    fee_setup = {
        "reference_fee_drops": int(re.search(r"reference_fee\{(\d+)\}", cfgh).group(1)),
        "account_reserve_expr": re.search(r"account_reserve\{([^}]+)\}", cfgh).group(1),
        "owner_reserve_expr": re.search(r"owner_reserve\{([^}]+)\}", cfgh).group(1),
    }
    if fee_setup["reference_fee_drops"] != 10:
        fail("FeeSetup reference_fee drifted")

    ter = texts["src/libxrpl/protocol/TER.cpp"]
    ter_texts = {}
    for name in ("telCAN_NOT_QUEUE", "telCAN_NOT_QUEUE_BALANCE",
                 "telCAN_NOT_QUEUE_BLOCKS", "telCAN_NOT_QUEUE_BLOCKED",
                 "telCAN_NOT_QUEUE_FEE", "telCAN_NOT_QUEUE_FULL", "terQUEUED"):
        m = re.search(r"MAKE_ERROR\(" + name + r",\s*\"([^\"]+)\"\)", ter)
        if not m:
            fail(f"TER text missing {name}")
        ter_texts[name] = m.group(1)

    # Config-comment documented defaults (example profile; all 13 agree).
    example = texts["cfg/postfiatd-example.cfg"]
    documented = {}
    for key in ("ledgers_in_queue", "minimum_queue_size",
                "retry_sequence_percent", "minimum_escalation_multiplier",
                "minimum_txn_in_ledger", "minimum_txn_in_ledger_standalone",
                "target_txn_in_ledger", "maximum_txn_per_account",
                "minimum_last_ledger_buffer", "zero_basefee_transaction_feelevel"):
        m = re.search(r"#\s+" + key + r" = <number>(.*?)Default: ([^.]+)\.",
                      example, re.S)
        documented[key] = m.group(2).strip() if m else None
    profiles_with_section = sum(
        1 for c in CFGS if "[transaction_queue]" in texts[f"cfg/{c}"])
    # Stale-comment assertions measured at the pin.
    stale = {
        "minimum_escalation_multiplier": documented["minimum_escalation_multiplier"] == "500",
        "minimum_txn_in_ledger": documented["minimum_txn_in_ledger"] == "5",
        "target_txn_in_ledger": documented["target_txn_in_ledger"] == "50",
        "zero_basefee_documented": documented["zero_basefee_transaction_feelevel"] == "256000",
        "zero_basefee_unread_by_setup": "zero_basefee" not in txqcpp,
    }
    if not all(stale.values()):
        fail(f"stale-comment state drifted: {stale} documented={documented}")

    # setup_TxQ config keys + clamps.
    setup_keys = sorted(set(re.findall(r'"([a-z_]+)",\s*section', txqcpp)))
    clamps = {
        "normal_clamp_0_1000": "clamp(setup.normalConsensusIncreasePercent, 0u, 1000u)" in txqcpp,
        "slow_clamp_0_100": "clamp(setup.slowConsensusDecreasePercent, 0u, 100u)" in txqcpp,
        "max_lt_min_throws": txqcpp.count("exceeds") >= 2,
    }
    if not all(clamps.values()):
        fail(f"setup_TxQ clamps drifted: {clamps}")

    anchors = []
    for label, rel, pattern in ANCHORS:
        lines = texts[rel].splitlines()
        hit = next((i + 1 for i, ln in enumerate(lines)
                    if re.search(pattern, ln)), None)
        if hit is None:
            fail(f"anchor not found: {label} in {rel}")
        anchors.append({"label": label, "file": rel, "line": hit})

    tests = {}
    for rel in ("src/test/app/TxQ_test.cpp", "src/test/app/LoadFeeTrack_test.cpp",
                "src/test/app/FeeVote_test.cpp"):
        t = texts[rel]
        tests[rel] = {"lines": len(t.splitlines()),
                      "beast_expect": t.count("BEAST_EXPECT"),
                      "test_fns": sorted(set(re.findall(r"\b(test[A-Z]\w+)\(\)\s*\{", t)))}
    if len(tests["src/test/app/TxQ_test.cpp"]["test_fns"]) < 30:
        fail("TxQ test function inventory shrank")

    inv = {"pin": PIN, "input_files": INPUT_FILES, "setup": setup,
           "load_fee_track": load, "fee_setup": fee_setup,
           "ter_texts": ter_texts, "documented_defaults": documented,
           "profiles_with_transaction_queue_section": profiles_with_section,
           "stale_comment_checks": stale, "setup_config_keys": setup_keys,
           "setup_clamps": clamps, "anchors": anchors, "tests": tests}

    md = [f"# TxQ Fee-Escalation and Load-Management Inventory\n",
          f"Generated by `scripts/extract_inventory.py` from pinned "
          f"postfiatd `{PIN}` ({len(INPUT_FILES)} input files). "
          f"Regeneration in CI must diff empty.\n",
          "## TxQ::Setup defaults (code)\n"]
    for k in sorted(setup):
        md.append(f"- `{k}` = {setup[k]}")
    md += ["\n## LoadFeeTrack constants\n"]
    for k in sorted(load):
        md.append(f"- `{k}` = {load[k]}")
    md += ["\n## FeeSetup vote targets (code defaults)\n",
           f"- reference_fee = {fee_setup['reference_fee_drops']} drops",
           f"- account_reserve = {fee_setup['account_reserve_expr']}",
           f"- owner_reserve = {fee_setup['owner_reserve_expr']}",
           "\n## Queue result texts (TER.cpp)\n"]
    for k in sorted(ter_texts):
        md.append(f"- `{k}`: \"{ter_texts[k]}\"")
    md += [f"\n## Config-comment documented defaults\n",
           f"All {profiles_with_section} shipped profiles carry a commented "
           f"`[transaction_queue]` section. Documented defaults in the "
           f"example profile:\n"]
    for k in sorted(documented):
        md.append(f"- `{k}`: Default: {documented[k]}")
    md += ["\nStale-comment checks (all true at the pin): "
           + ", ".join(f"{k}={v}" for k, v in sorted(stale.items())) + ".",
           "\n## setup_TxQ config keys\n",
           ", ".join(f"`{k}`" for k in setup_keys) + ".",
           "\n## Upstream test inventory (not run by this pack)\n"]
    for rel in sorted(tests):
        t = tests[rel]
        md.append(f"- `{rel}`: {t['lines']} lines, {t['beast_expect']} "
                  f"BEAST_EXPECT, {len(t['test_fns'])} test functions"
                  + (": " + ", ".join(t["test_fns"]) if t["test_fns"] else ""))
    md += ["\n## Function anchors\n", "| anchor | file:line |", "|---|---|"]
    for a in anchors:
        md.append(f"| {a['label']} | `{a['file']}:{a['line']}` |")
    md += ["\n## Pinned input files\n"]
    for rel in INPUT_FILES:
        md.append(f"- `{rel}`")
    md.append("")

    out.mkdir(parents=True, exist_ok=True)
    (out / "txq-inventory.md").write_text("\n".join(md))
    outputs = out / "scripts" / "outputs"
    outputs.mkdir(parents=True, exist_ok=True)
    (outputs / "inventories.json").write_text(
        json.dumps(inv, indent=2, sort_keys=True) + "\n")
    print(f"extract_inventory: pin {PIN}")
    print(f"extract_inventory: {len(INPUT_FILES)} input files, "
          f"{len(anchors)} anchors, {profiles_with_section} config profiles")
    print("extract_inventory: ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
