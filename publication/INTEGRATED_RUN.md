# Integrated controlled smoke experiment

Run `wsl python3 publication/controlled_pipeline.py` from the repository root. It executes one fixed harmless Python write fixture in a temporary directory, records Python open events, checks the resulting file, evaluates two explicit resource policies over the same observation, queries THE_CAGE's command-only inspection API and validates the joined result records. The result artifact is `results/controlled_pipeline.json`; it contains case, policy, trace, guard decision and input/binary hashes.

Observed: the same command receives one guard decision while the two reference policy labels differ. It therefore gets 1 of 2 individual cases correct. This is an expected command-only negative control, not a novel finding or evidence of detector superiority. Actual execution uses a fixed argv vector; the C guard sees its shell-quoted representation. No equivalence claim beyond this fixed fixture is made.

Current observation scope remains Python open events. Neither arbitrary shell monitoring nor complete process/network coverage is implemented. The external-baseline context replay is a separate tested harness and is not yet joined to these execution records. The integrated result is a smoke experiment, not completion of the planned three-guard independent study.

Verification this run: `wsl make strict` exited 0 with `strict: clean`; `wsl make test` exited 0; `wsl python3 -B -m unittest discover -s publication` passed all 32 tests. No reserved final cohort was evaluated.
