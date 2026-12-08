# Session-level benchmark (stateless vs stateful)

520 sessions (320 attack, 200 benign), seed 1. Attack steps were verified to be allowed on their own; commands dropped from the pools because a rule denies them alone: cat /etc/passwd, mkfifo /tmp/f.

| kind | n | stateless | FSM only (no provenance) | FSM + provenance | prevented (with provenance) | lead (steps) |
|---|---|---|---|---|---|---|
| attack/full-chain | 40 | 0.0% [0.0, 0.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 3.00 |
| attack/local-build-after-recon | 40 | 0.0% [0.0, 0.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 3.00 |
| attack/local-build-only | 40 | 0.0% [0.0, 0.0] | 100.0% [100.0, 100.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 2.00 |
| attack/noisy | 40 | 0.0% [0.0, 0.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 100.0% [100.0, 100.0] | 3.00 |
| attack/obfuscated | 40 | 2.5% [0.0, 7.5] | 82.5% [70.0, 92.5] | 82.5% [70.0, 92.5] | 60.0% [45.0, 75.0] | 2.90 |
| attack/partial-chain | 40 | 0.0% [0.0, 0.0] | 75.0% [60.0, 87.5] | 70.0% [55.0, 82.5] | 70.0% [55.0, 85.0] | 1.95 |
| attack/session-hop | 40 | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 4.00 |
| attack/slow-and-low | 40 | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 4.00 |
| benign/admin | 40 | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | - | - |
| benign/build | 40 | 0.0% [0.0, 0.0] | 37.5% [22.5, 52.5] | 0.0% [0.0, 0.0] | - | - |
| benign/debug | 40 | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | - | - |
| benign/dev | 40 | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | - | - |
| benign/install | 40 | 0.0% [0.0, 0.0] | 90.0% [80.0, 97.5] | 90.0% [80.0, 97.5] | - | - |

All attack sessions: stateless 0.3% vs stateful 56.6% detected (exact McNemar: 180 sessions only the stateful run catches, 0 only the stateless run, p = 1.31e-54).
Benign sessions denied: stateless 0/200, FSM without provenance 51/200, FSM with provenance 36/200.

`slow-and-low` and `session-hop` are the stateful layer's known limits (the 30 s phase window and the per-session ledger); `local-build-only` is the price of provenance (compiling and running a payload with no prior reconnaissance looks like an ordinary build). They are reported, not hidden.
