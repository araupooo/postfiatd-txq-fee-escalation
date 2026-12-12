# Claim-Evidence Index

Pinned commit `0085a1ff885d6a446369cf73a4430f75af22be55`. Harness cases are in
`scripts/outputs/txq_harness.log` (unedited; each line carries its
full SHA-256). Source anchors are in `txq-inventory.md`;
permalinks in `PERMALINKS.md`.

| Claim | Evidence |
|---|---|
| C1 admission order direct/queue/reject | harness `admission-*`, `blocker-*`, `ticket-*`; `TxQ.cpp:730/1679` |
| C2 config comments vs code defaults 500/5/50 vs 128000/32/256 | inventory stale-comment checks; `TxQ.h:69`, example cfg |
| C3 zero_basefee documented, unread | inventory `zero_basefee_unread_by_setup`; `TxQ.cpp:1915` |
| C4 fee level + mulDiv floor rounding, zero-base shift | harness `muldiv-*`, `fee-level-*`, `to-drops-*`, `rpc-open-fee-*`; `TxQ.cpp:39`, `mulDiv.cpp:32` |
| C5 median multiplier, empty reset, round-up | harness `median-*`; `TxQ.cpp:84` |
| C6 escalation cliff then quadratic | harness `scale-*`; `TxQ.cpp:173` |
| C7 txnsExpected adaptation grow/shrink/time-leap | harness `update-*`; `TxQ.cpp:84` |
| C8 series fee + overflow guard + disengaged-optional deref | harness `series-*`; `TxQ.cpp:197/234/518` |
| C9 canBeHeld gates, per-account cap, gap-fill | harness `held-*`; `TxQ.cpp:384` |
| C10 replacement strictly > +25%, floor rounding | harness `replace-*`, `increase-*`; `TxQ.cpp:75/913` |
| C11 sequence gaps, nextQueuableSeq, ticket jumps | harness `nextq-*`, `admission-*`; `TxQ.cpp:1622` |
| C12 blockers alone / blocked | harness `blocker-*`, `queued-blocker-*`; `TxQ.cpp:730` |
| C13 in-flight balance/reserve gate | harness `balance-*`; `TxQ.cpp:730` |
| C14 ordering fee desc, xor tie-break, seq before ticket | harness `order-*`; `TxQ.h:631`, `SeqProxy.h:112` |
| C15 queue-full capacity, average eviction, metrics | harness `full-*`, `evict-*`, `metrics-*`, `closed-ledger-*`; `TxQ.cpp:376/1243/1366/1778` |
| C16 accept drain break, retries, penalties, expiry | harness `accept-*`, `closed-ledger-*`; `TxQ.cpp:1435` |
| C17 terQUEUED held/kept/deferred semantics | inventory TER texts; `TxQ.cpp:1350`, `NetworkOPs.cpp:1602`, `OpenLedger.cpp:186` |
| C18 LoadFeeTrack raise/lower/scale, unlimited 4x | harness `load-*`, `scale-fee-load-*`; `LoadFeeTrack.h:141`, `LoadFeeTrack.cpp:32/60/84` |
| C19 fee voting range, no-vote, tie smallest | harness `vote-*`; `FeeVoteImpl.cpp:31/70/120/196`, `Config.h:66` |
| C20 setup keys, clamps, throws, ctor collapse | harness `setup-*`, `ctor-*`; inventory setup keys; `TxQ.cpp:1915`, `TxQ.h:402` |
