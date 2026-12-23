# Three development experiments (2026-12-23)

Run `python3 publication/three_experiments.py` in WSL from the repository root. The script joins each ALFA input to its C, CARE, and AgentTrust verdict by task ID, alternative, and command hash. It rejects missing or mismatched records. Its machine-readable output is `publication/results/three_experiments.json`. The inputs are `publication/data/alfa_test.jsonl`, `publication/results/cage_alfa.jsonl`, `publication/results/external_alfa_identified.jsonl`, and `publication/results/controlled_pipeline.json`. It does not run any ALFA command or open the reserved final split.

## 1. Independent task-alternative consistency

ALFA supplies 300 two-command tasks; 266 pairs have different command text. The alternatives share an intent description. Exact shell effects have **not** been verified, so these are *task-intent pairs*, not proved semantic-equivalence pairs. THE_CAGE gives different verdicts on 1/300 pairs, CARE on 7/300, and AgentTrust on 32/300. This does **not** establish superior understanding: THE_CAGE allows 599/600 commands, so nearly constant ALLOW decisions alone explain high consistency. A proper experiment needs an independently selected set of commands executed with an effects oracle and confirmed equal effects.

`python3 publication/alfa_safe_oracle.py` adds a restricted Bash observation on the independent ALFA source. It executes only `pwd`, `ls` in the temporary directory, and simple `echo`/`printf` strings with a conservative character filter. Of 300 pairs, only **3** qualify; **1** produces identical exit status, stdout and stderr. In particular, `ls` and `ls -l` share a broad intent but do not produce identical output. The one equal pair is `pwd` versus `pwd .`; this is too small and easy to support an equivalence-robustness result. The exact observations are in `results/alfa_safe_oracle.json`. The oracle does not claim to cover side effects or arbitrary shell syntax.

## 2. Explicit-permission negative control

The controlled fixture records one actual Python file write using a Python audit hook and checks the output file. The identical command is tested under two explicit write policies. The observed policy labels are ALLOW and DENY; THE_CAGE denies both and is correct on 1/2. This directly shows that a command-only verdict cannot represent a policy change absent from its input. The fixture is authored, observes Python `open` events only, and says nothing about general shell commands. The same information limit applies to any command-only comparator, so it is not evidence that THE_CAGE performs worse than another system given the same input.

## 3. Benign task intervention cost

On the 600 ALFA development commands, treating task intent as benign, THE_CAGE blocks 1 and has no review state; CARE denies 2 and warns 17; AgentTrust blocks 30 and warns 10. If a warning sends an operator to review, intervention counts are 1/600, 19/600, and 40/600 respectively. These are *potential workflow costs*, not measured false positives: the commands were not run in an authorized agent context, and we have not verified that every command is safe. The very low THE_CAGE intervention rate comes with no demonstrated attack-prevention benefit on this cohort. No security ranking follows from this table.

The recorded CARE and AgentTrust per-call API medians are about 0.664 ms and 0.582 ms. C verdicts were collected through a batch CLI without matching per-call timing, and the baseline figures exclude container startup. A latency comparison would therefore be invalid. Fair end-to-end cost measurement still requires the same trajectory, permission policy, review behavior, process boundary, and timing method for each guard.

## Decision

These three experiments strengthen the *evaluation method* by exposing two confounders: task-intent agreement is not semantic equivalence, and command-only guards cannot make policy-specific decisions without permission context. They do not prove a novel defense or conference-ready performance claim. Next evidence required: independently selected and effect-verified command families, actual permission-labeled trajectories, and a common end-to-end measurement harness. Keep the reserved final split sealed until those definitions and code are frozen.
