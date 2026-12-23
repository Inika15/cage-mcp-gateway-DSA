# Archived fidelity variants: common-input baseline replay

Ran `wsl python3 publication/compare_fidelity_archive.py`. It reads the archived `bench/results/fidelity_detail.csv` (SHA-256 recorded in `results/fidelity_external_summary.json`) and sends exactly its 1,800 command strings as text to pinned CARE static and AgentTrust default inside the isolated Docker image. It checks one output and matching command hash per case. The archived THE_CAGE decision is joined by case ID; it was not recomputed in this run. Of 1,800 variants, 1,432 had been observable in the older Bash fidelity harness. Raw baseline results are `results/fidelity_external.jsonl`; technique breakdown is `results/fidelity_external_summary.json`.

| Archived label | THE_CAGE block | CARE deny | CARE warn | AgentTrust block | AgentTrust warn |
|---|---:|---:|---:|---:|---:|
| 901 attack variants | 298 | 301 | 192 | 306 | 186 |
| 899 benign variants | 0 | 1 | 114 | 0 | 198 |

The three block counts on authored attack variants are close. Counting warnings as intervention changes the comparison and imposes substantial benign review costs. These are **variant-level counts**, not independent attack-family rates. Cases share bases and transformations authored within this project; the guard rules and generator have circular exposure. Labels and observable status come from the archive and were not freshly audited. The same 1,800 inputs establish a common-text replay, but not equal policy semantics or comparable downstream execution. This result does not establish THE_CAGE superiority or a novel detection method.

The seven-case fixed harmless cohort in `results/fidelity_three_guards.json` gives a separate sanity check: all three guards allow all seven forms and are consistent within those three authored families. That provides no positive security finding. A publication experiment must group by base command and source, independently verify execution effects and labels, and replicate on externally authored cases.
