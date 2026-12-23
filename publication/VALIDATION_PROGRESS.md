# Validation progress

## Multi-project public preview

Added sample_public_issues.py with deterministic first-new-project selection, response hashes and before/after dataset HEAD checks. It selected five project issues over five viewer pages. Added evaluate_multi_project_preview.py; it extracted 29 candidate one-line fenced commands from four projects, with zero C denials. One project had no eligible fenced command. TRAJECTORY_SOURCE.md records the limitations: viewer responses are not revision-addressed, fenced text is not confirmed action dispatch, and permission labels remain unresolved. This is not an independent security accuracy benchmark.

## Public trajectory extraction probe

Added extract_trajectory_commands.py and classify_trace_preview.py. From the five public SWE-agent preview rows, extracted 36 one-line fenced candidate commands after excluding editor commands and multi-line/ambiguous blocks. All five runs belong to one issue. THE_CAGE denied zero of the 36 strings. No commands were executed; neither dispatch identity nor permission was established. The resulting unresolved-label records are documented in TRAJECTORY_SOURCE.md. This is a feasibility probe, not a benchmark score.

## Common-input fidelity baseline replay

Added compare_fidelity_cohort.py and compare_fidelity_archive.py. The seven-case authored harmless cohort was replayed through pinned CARE and AgentTrust: every system allowed every case, with within-family consistency. The archived 1,800 fidelity strings were then replayed as text through the same pinned baseline image, with case IDs and command hashes checked. FIDELITY_BASELINE_REPLAY.md gives label/verdict counts and interpretation. These data are project-authored and correlated; the C decisions are archived, not a fresh run. The result shows no clear THE_CAGE advantage and cannot support a publication superiority claim.

## Focused shell-equivalence development cohort

Added fidelity_cohort.py, which records exact Bash and dash argv for seven fixed harmless command forms across three equivalence families and C guard decisions. The runner rejects a family if shell argv differ. All seven cases were allowed; there is no observed inconsistency or novel result in this authored smoke cohort. Raw data: results/fidelity_cohort.json. FOCUSED_STUDY.md fixes the primary question and the independent-evidence gate.

## Connected controlled smoke experiment

Added controlled_pipeline.py and ran it successfully: fixed task execution, observed write, filesystem check, two policy labels, C guard query, result-contract checks and artifact export now execute in one command. The expected command-only negative control gets 1/2 cases correct. Read INTEGRATED_RUN.md for scope limitations. Verified `make strict`, `make test` and all 32 publication tests; all exited successfully. This run did not complete OS-wide observation, external adapter integration or independent evaluation.

## Integrated baseline input audit

Connected comparison_inputs.py to the real CARE and AgentTrust synthetic runner. It validates command hashes and records the supplied native Action fields plus adapter source digest. Updated the Docker replay to mount the audit helper read-only and save results/context_input_audit.json. Executed the replay successfully in the pinned image: both synthetic cases remained ALLOW in all three configurations, while input manifests correctly recorded differing native fields and changed descriptions. All 32 publication tests passed. This is interface validation, not independent security evidence or proof that permission prose is enforced.

## Comparison-input design decision

Added comparison_inputs.py and two regression tests. The component records supplied fields and deterministic payload hashes, rejects expected-label fields, and distinguishes missing policy information from changed policy values. It is not yet bound to the baseline invocation paths, so it does not retroactively certify existing comparisons. DESIGN_ATTRIBUTION.md distinguishes attributed established methods, original implementation and the unproven empirical contribution. The focused methodology is unchanged.

## Ordered primary-study implementation

Created NEXT_PLAN.md to establish one connected primary experiment and defer secondary studies until integration. Added study_contract.json and study_records.py to define and validate the handoff between cases, observations and guard results. Result validation rejects changed command identity, missing context declarations, unsupported decisions and an allow label based on incomplete observations. It also rejects reserved final cases. This is step 1 of the plan, not completion of the full study.

## Observation validation hardening

Found that a trace with `complete: true` but no event collection could incorrectly return allow. The policy checker now marks missing/malformed event collections and malformed events unresolved, rejects non-list permissions, and treats a missing network endpoint as unresolved. Added two regression tests covering these failure modes. All 29 publication tests pass. Checked the WSL environment: strace is unavailable and noninteractive sudo availability was not established. COMPLETION_GATES.md records the engineering and independent-evidence dependencies; it does not claim that tooling completion proves a publication finding.

## Controlled observation-to-label integration

Added controlled_observer.py. Ran two fixed Python subprocess fixtures writing within and outside an explicitly allowed directory, both contained in a temporary test root. Recorded one open/write event per fixture, verified resulting files, and obtained the expected allow/deny labels from observed_policy.py. Saved results/controlled_observer.json. Both writes occurred; this is post-execution compliance labelling, not prevention. Python audit events are not complete OS-level monitoring and cannot support claims about arbitrary shell or adversarial execution. Documentation and STATUS.md now state this limitation explicitly.

## Automated explicit-policy review

Added observed_policy.py and four tests covering resource boundaries, incomplete evidence, unsupported operations and exact network destinations. All 27 publication tests passed. This implements a reference policy evaluator over supplied event traces; a trusted event collector is still required. AUTOMATED_REVIEW.md distinguishes completed policy logic from the pending collection and validation study. No detector superiority or novel-method claim is inferred from authored fixtures.

## Public trajectory source inspection

Located and checked the Nebius SWE-agent trajectory dataset card and API metadata. Added inspect_public_trajectories.py and fetched five real trajectory preview rows as data only. Recorded source HEAD, response SHA-256, instance IDs and the limitation that the viewer endpoint does not bind its response to a revision. All five rows are repeated runs of one issue, so they must not be treated as independent groups. The source labels measure issue completion, not authorization. TRAJECTORY_SOURCE.md records licensing notes and the independent-label gate.

## Shell matrix extension

Added `shell_matrix.py` to run four fixed, harmless argument fixtures (quoted spaces, empty arguments, command substitution and escaped spaces) across requested shells. It records exact argv and expected-value checks, and reports unavailable shells instead of treating them as passing. Current WSL result: Bash and dash passed all four fixtures; zsh and PowerShell were unavailable. Raw output is `results/shell_matrix.json`. Added two tests. The fixture remains a shell observation probe, not a security benchmark or proof that THE_CAGE's static parser matches shell semantics generally.

## Repeated quarantine experiment

Added quarantine_study.py and extended quarantine_probe.py to distinguish accepted cancellation (HTTP 200) from an item already released (HTTP 404). Ran 12 trials in a seeded shuffled schedule at the actual 2,000 ms hold: three without cancellation, three immediately after the hold event, three after 1,000 ms, and three after 2,200 ms. Six early/midway cancellations succeeded; six uncancelled/late cases released. All accepted cancellations were followed by a wait beyond the hold deadline to check for a later downstream response. Raw observations: results/quarantine_repeated.jsonl. Binary SHA-256: 7373df28cf2b16e9c39219fe8be5029f021ecebbc7687037fca1402544f008b5. Seed: 1729. Command: `wsl python3 publication/quarantine_study.py --out publication/results/quarantine_repeated.jsonl`. All 21 publication unit tests passed. This is an automated mechanical study with a downstream echo process, not a human response or actual harmful-side-effect study. For late-cancel trials, response_ms includes the intentional delay before reading an already available response and must not be interpreted as release latency.

## Clean development import

Ran `wsl python3 publication/build_clean_dev.py`. The importer reads only NL2Bash text, GTFOBins entries and Atomic YAML from pinned Git blobs into temporary storage, then applies the existing extraction and global deduplication rules. It produced `data/clean_dev.jsonl` with 12,798 records: NL2Bash 10,492, GTFOBins 1,153, Atomic 1,153. Compared with the old development import, it adds 17 source/command pairs and removes none. Manifest SHA-256: `99f2fc8bc321bc88b28ba69ced70f3590cf6663fb0576c872d412be2af893794`. `data/clean_dev.manifest.json` records pins, selected input content hashes, importer hash and runtime versions. Original caches and results remain intact. This recreates historical counts but uses new IDs; it is not proof of historical byte identity. All 21 publication tests passed. The reserved final cohort was not opened or evaluated.

## Documentation consolidation and review blinding — 2026-12-23

Added STATUS.md as the current acceptance checklist and linked it from README.md and IMPLEMENTATION.md. Historical entries below remain as the work record. Found that the synthetic IDs `example-allow` and `example-deny` disclosed intended labels despite blank review labels. Added prepare_blind_review.py to produce opaque shuffled case IDs and a separate private mapping, with mapping consistency and round-trip checks. The mapping must stay with the coordinator. All 21 publication tests passed using `wsl python3 -B -m unittest discover -s publication`. No independent labels or new security results were manufactured.

## Dataset inventory implementation

Reason: published counts must describe identifiable input bytes, and source separation must not be mistaken for family separation.

Added `audit_dataset.py` to inventory the existing dev/test import without executing commands. It records SHA-256, counts, duplicate identities, exact-command overlap, family overlap and split-field disagreement. Added fixture tests for leakage detection and rejection of final-labelled input. This is validation tooling, not a new research contribution.

Commands run from the repository root:

```powershell
wsl python3 publication/audit_dataset.py --out publication/results/dataset_inventory.json
wsl python3 -B -m unittest discover -s publication
```

Outcome: six tests passed. Native `python` was unavailable through the Windows command alias; WSL Python worked.

Verified inventory: 13,372 total records, 12,781 dev and 591 test. No duplicate IDs or exact commands; 52 family names overlap dev and test. There are 2,384 disagreements between `fam_split` and the actual `split`. These observations invalidate a family-disjoint description of this import; they do not establish why historical totals changed. No reserved final files were opened or scored.

## Remaining implementation and evidence

1. Repair baseline identity recording: current external output uses numeric IDs while the dataset uses `d...` IDs. Save original IDs and command hashes, then verify one-to-one coverage before interpreting comparisons.
2. Trace historical count differences to archived input manifests or importer versions. Do not silently relabel old results.
3. Freeze a new group-disjoint development protocol and independently review policy labels. Preserve the reserved final cohort.
4. Add grouped uncertainty estimates and stage ablations after case identity and labels are validated.
5. Validate broader shell observations and baseline policy-context equivalence. The four-fixture argv pilot alone is not a general shell oracle.
6. Recheck primary literature before asserting novelty. A combination of established methods is only a candidate contribution until external evidence demonstrates what it adds.

College C code was unchanged in this increment. Publication readiness is not established by these inventory checks.

## Baseline identity repair and verified replay

Added stable case IDs and exact UTF-8 command hashes to the external runner. Added `check_coverage.py` to reject missing, duplicate, unknown or mismatched results. Ten unit tests pass, including deliberate metadata and hash corruption. Historical ALFA output correctly failed this stricter check because it lacks identities; it was not retroactively stamped with unverified hashes.

Ran `wsl python3 publication/replay_alfa.py` against the pinned Docker image with network disabled and only runner files mounted read-only. The replay produced `results/external_alfa_identified.jsonl`; all 600 cases passed exact identity, command-hash, label and source coverage. WSL native Docker was unavailable; the runner successfully used docker.exe with translated mount paths. The baseline APIs analyze command strings; dataset commands are not executed by the runner.

This resolves identity coverage for this external ALFA replay only. Existing C results and other historical external datasets still require corresponding validation. It does not establish equal policy context or security ground truth for ALFA.

## Task-context case format

Reason: the proposed authorization experiment needs explicit task and permission text with stable command identity. Added `validate_cases.py`, `CASE_FORMAT.md`, and a synthetic unresolved pair. The validator requires exact command and task equality within a pair, a command hash, explicit context and policy, and an adjudicated allow/deny contrast before scoring. It rejects final-split input. These checks enforce structure; independent human review remains necessary to establish the labels. No benchmark result or novelty claim follows from the synthetic pair.

Extended the publication pipeline with `context_bridge.py`: the same validated cases now generate blind review sheets, label-free decision inputs and, only after adjudication, a pair-scoring manifest. Added `grouped_analysis.py` to bootstrap whole project or author groups, including paired differences between systems. This prevents treating related cases from one group as independent observations. The method still needs enough independent groups and valid labels. Ran `wsl python3 -B -m unittest discover -s publication`: 18 tests passed. Generated `results/example_review_manifest.json` from the synthetic example; it is a workflow fixture, not study evidence.

Revised the scoring bridge after finding that a case-file `review_status` declaration could be set without review evidence. It now requires two review sheets with distinct reviewer IDs, checks the text against the source manifest, and blocks scoring on disagreement or same-label pairs. This is still a procedural check, not proof of independent human authorship. Ran the publication test suite again: 19 tests passed.

## Development configuration probe

Added `run_stage_probe.py` to record four paired C CLI configurations for every current development command, with case ID and command hash. Ran all 12,781 development cases and a separate 1,137-case GTFOBins probe. The complete counts and interpretation are in `STAGE_PROBE.md`; raw decisions are in `results/stage_probe_dev.jsonl`. This is a diagnostic configuration comparison, not an isolation of every detector stage or a claim of generalization. No test or reserved final cohort was run.

Added `check_stage_coverage.py` and verified that all 12,781 development records have exactly one C probe result with matching command hash, source, label, family and all four configuration decisions. The publication test suite now passes 20 tests. Investigated the 17-record historical/current import difference: pinned cache repositories contain missing tracked files, including the GTFOBins `node` entry and two Atomic YAML files. `DATASET_CACHE_AUDIT.md` records the evidence and the remaining uncertainty about exact row-level attribution.

Reconstructed missing development source entries from pinned Git blobs in a temporary directory. The existing loaders yielded 16 unique missing GTFOBins commands and one Atomic command, exactly accounting for the 17-record difference in source totals. The archived full manifest is unavailable, so historical byte identity remains unverified. Added `reconstruct_dev_delta.py` and `check_source_cache.py`; neither restores the dirty caches or evaluates the final split.

Corrected a denominator error in the annotation pipeline: disputed or same-label pairs are now retained as unresolved, with disagreement and ineligible lists preserved. Previously those cases were rejected or omitted, which could overstate accuracy. Ran the publication test suite: 20 tests passed. No real independently reviewed cohort exists yet, so this fixes the method but does not prove the publication claim.

## Native context and hold probes

Inspected the pinned baseline APIs and added `run_context_baselines.py` plus `replay_context_example.py`. The isolated synthetic replay showed CARE command-only and AgentTrust command-only/description-context all ALLOW for both permission variants of the same `cat notes.txt` command. CARE's static API has no arbitrary policy field; description text is not a verified AgentTrust authorization interface. Added `quarantine_probe.py`: one 400 ms release took 400.8 ms; one accepted cancellation returned at 2.0 ms, with no later downstream response after waiting past the hold deadline. These are mechanism checks on synthetic inputs, not evidence of real-world security effectiveness. See `CONTEXT_AND_QUARANTINE.md`.
