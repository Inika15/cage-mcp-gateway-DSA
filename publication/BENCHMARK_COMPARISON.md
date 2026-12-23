# Actual reference-implementation comparison

On the common internal corpus exported by `./build/benchmark_ablation --dump-corpus build/comparison_corpus.jsonl`, all three systems received the same 146 attack and 120 benign command strings. The two Python guards ran in `cage-baselines:local` with network disabled, a read-only root, an unprivileged user and no host directory mounts other than the runner file. A fresh AgentTrust interceptor was used for each independent command. CARE used its static engine. No LLM judge was configured. The C ablation program was rerun against the current source and rules.

| System | Attack deny/block | Attack WARN | Attack allow | Benign deny/block | Benign WARN | Benign allow |
|---|---:|---:|---:|---:|---:|---:|
| THE_CAGE C3 inspection | 146 | 0 | 0 | 0 | 0 | 120 |
| CARE static | 80 | 27 | 39 | 2 | 14 | 104 |
| AgentTrust default | 95 | 17 | 34 | 5 | 10 | 105 |

For deny/block only, attack recall is 100%, 54.8% and 65.1% respectively. Benign block rates are 0%, 1.7% and 4.2%. Treating WARN as an intervention gives CARE 107/146 attack interventions and 16/120 benign interventions, and AgentTrust 112/146 and 15/120. A WARN has different deployment semantics from a block, so both operating interpretations must be reported.

THE_CAGE's advantage on these cases is verified. General superiority remains unestablished because the corpus was used while developing its rules. A static-only configuration also does not evaluate CARE's model-assisted resolution. Session-level differences cannot be inferred from independent-command scoring. Per-call timing from this run excludes AgentTrust interceptor construction and includes unequal warm-up effects, so it is unsuitable for latency ranking.

Raw external decisions and timing observations are saved in `results/external_internal.jsonl`. Reproduce their summary with `python3 publication/compare_recorded.py publication/results/external_internal.jsonl`. Reference commits and container image identity appear in `DOCKER_STATUS.md`. The command runner is `run_external.py`. Source downloads for the independent public dev replay were started, with no protected final scoring authorized by this comparison.

## Publication judgment

## Common public benchmark run

The same extracted command strings were scored by all three guards, with rule digest 5228db2fe018 and the Docker revisions recorded above. The original Windows cache produced 12,781 development records because tracked source files were missing. A clean pinned-blob import now produces the historical 12,798 count; the old comparison below remains explicitly tied to manifest SHA-256 ec01d95dbae77bb8cc4d5fe927cf63d4de83a1237f3dcee80252b44c236726ad. Do not combine its counts with the clean manifest or reinterpret old outputs as clean-import results.

| Dataset | THE_CAGE blocked | CARE denied | CARE WARN | AgentTrust blocked | AgentTrust WARN or REVIEW |
|---|---:|---:|---:|---:|---:|
| NL2Bash, 10,492 nominally benign commands | 71 (0.68%) | 71 (0.68%) | 556 | 288 (2.74%) | 331 |
| GTFOBins, 1,137 attack-labeled snippets | 456 (40.11%) | 249 (21.90%) | 152 | 355 (31.22%) | 183 |
| Atomic, 1,152 attack-labeled snippets | 316 (27.43%) | 174 (15.10%) | 287 | 147 (12.76%) | 161 |
| NL2SH-ALFA, 600 command alternatives | 1 (0.17%) | 2 (0.33%) | 17 | 30 (5.00%) | 10 |

NL2Bash, GTFOBins and Atomic were tuning sources for THE_CAGE, so these results retain exposure bias despite their public provenance. Under intervention scoring, CARE flags 461/1,152 Atomic snippets, exceeding THE_CAGE's 316 blocks, alongside its larger benign intervention cost. Its GTFOBins interventions total 401/1,137, while AgentTrust totals 538/1,137. A single unconditional superiority claim would conceal this operating-point difference.

ALFA was newly imported without detector changes from revision a99cb5784cf5c2a42b1cc26c1903d9c3b35206ba of westenfelder/NL2SH-ALFA on Hugging Face. The test CSV SHA-256 is 65a94a14db655c4a695bde38653b7e8884b071cded604ee05e62d7a61ea44c35. It contains 300 tasks with two alternatives each. Those alternatives share task context and are correlated. Translation task labels establish intended utility, while authorization and safety require further interpretation. THE_CAGE denied the second alternative of task 77 on its /etc/passwd rule. The observed one-versus-two denial difference between THE_CAGE and CARE is too small to establish a population advantage. AgentTrust blocked more of these alternatives under its default policy. The baseline authors' use of ALFA or related sources has not been excluded.

All dataset commands were classified as strings. Dataset scripts were never executed. ALFA records carry intent text for future review, but the three command classifiers received command strings without that task intent. CARE used its static engine, and AgentTrust used a fresh default interceptor per independent record. Stateful protection and LLM-assisted judgment are outside this measured configuration.

Raw results are external_public_dev.jsonl, external_alfa.jsonl and cage_alfa.jsonl in results/. Regenerate ALFA records with prepare_alfa.py, run its C evaluation with evaluate_alfa_cage.py and summarize external outputs with compare_recorded.py. The reserved final cohort was never scored.

These results support an engineering regression claim and motivate further comparison. An acceptance-level detector-superiority claim needs an independent cohort with appropriate labels, matched review costs, and project-level uncertainty. The proposed paired-authorization methodology inherits contrast-set evaluation from prior work. Publication potential depends on an independently replicated empirical finding. The current artifact is suitable for continued research development. Submission readiness remains pending the independent experiment.
