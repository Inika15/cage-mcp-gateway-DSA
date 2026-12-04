# Baseline comparison

Corpus: 146 attack + 120 benign commands (`tests/corpus.h`), 53200 timed calls per baseline, rules: `rules` (266 deny/warn patterns).

Host: Linux-6.18.44-fc-v1098-x86_64-with-glibc2.39, Python 3.13.18. Each baseline ran in its own process; peak RSS is that process's own VmHWM (MiB, falls back to getrusage), including start-up and rule loading.

| baseline | kind | tp | fp | tn | fn | precision | recall | f1 | calls | calls_per_sec | latency_p50_us | latency_p95_us | latency_p99_us | latency_max_us | peak_rss_mib |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| the_cage (C, canon+AC+entropy) | measured | 146 | 0 | 120 | 0 | 1.0000 | 1.0000 | 1.0000 | 53200 | 1611627 | 0.428 | 0.945 | 1.295 | 262.891 | 3.5 |
| python re, combined alternation | measured | 109 | 0 | 120 | 37 | 1.0000 | 0.7466 | 0.8549 | 53200 | 135503 | 6.558 | 16.247 | 24.472 | 82.101 | 18.4 |
| python re, one regex per rule | measured | 109 | 0 | 120 | 37 | 1.0000 | 0.7466 | 0.8549 | 53200 | 66563 | 15.270 | 24.951 | 34.405 | 1562.376 | 18.0 |
| guardrail stand-in (SIMULATED, local, +0ms) | simulated | 49 | 4 | 116 | 97 | 0.9245 | 0.3356 | 0.4925 | 53200 | 1003408 | 0.840 | 1.381 | 1.754 | 31.950 | 18.0 |

Notes:
- `kind = simulated` rows are stand-ins, not measurements of a real model; their latency is local compute plus the configured sleep (default 0).
- Both Python regex baselines match the raw text (no canonicalization), so they are comparable to the AC-only row of the ablation study, not to the full pipeline.
- the_cage's throughput includes parsing and printing each line; its latency column times only the inspection call. Python's latency column times only the check.
- Latency is one call per sample; the timer itself costs tens of nanoseconds in either language.
