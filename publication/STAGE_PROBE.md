# C configuration probe on the development pool

This is a paired command-level probe of four CLI configurations, not a full causal ablation of every pipeline stage. It changes capability-class flags and strict dynamic handling. It does not isolate canonicalization, entropy, FSM, provenance or quarantine. The `--inspect-batch-json` API classifies command text; it does not run dataset commands or session sequences.

Run from the repository root: `wsl python3 publication/run_stage_probe.py --out publication/results/stage_probe_dev.jsonl`. The runner accepts only records marked `dev`, and writes each case ID, command SHA-256, source, label, family and all four decisions. The current source manifest SHA-256 is `ec01d95dbae77bb8cc4d5fe927cf63d4de83a1237f3dcee80252b44c236726ad`. The run contained 12,781 records. The reserved final cohort was not accessed.

| Configuration | NL2Bash denied / 10,492 | GTFOBins denied / 1,137 | Atomic denied / 1,152 |
|---|---:|---:|---:|
| Default | 71 | 456 | 316 |
| Capability classes disabled | 59 | 329 | 162 |
| All capability classes | 111 | 458 | 349 |
| Strict dynamic | 2,153 | 479 | 529 |

Compared with capability classes disabled, default adds 127 GTFOBins and 154 Atomic denials while adding 12 NL2Bash denials. That is an association under this configuration change, not 281 independently confirmed attacks stopped: GTFOBins and Atomic labels contain setup commands and context-dependent actions. Enabling all classes adds little GTFOBins coverage (2) but 40 more NL2Bash denials. Strict dynamic has the largest benign denial cost. All three sources were used during development, so none of these numbers establishes out-of-sample superiority.

Next, verify exact case coverage for the C output and run the same paired configurations on independently labelled cases. A session-level ablation needs independent trajectories, because this stateless CLI probe cannot measure FSM and provenance. Use a controlled shell oracle to test canonicalization separately. Keep this table as a development diagnostic.
