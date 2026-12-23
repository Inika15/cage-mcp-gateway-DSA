# Ordered implementation plan

## Objective

Build one reproducible pipeline that compares guard decisions with explicit permissions and observed effects on controlled tasks. This is a candidate evaluation method, not an established novelty claim. The initial study supports conclusions only about its declared operations and environment. Preserve the college C backend and the reserved final cohort.

## Primary experiment

See NOVELTY_DECISIONS.md for prior-work overlap and rejection criteria. Distinguish syntax consistency from authorization sensitivity; both must be measured under explicit observation coverage. No novelty claim follows merely from combining existing tools.

Use the same harmless task under two explicit resource policies. Independently observe its effects, derive policy-compliance labels from those effects, and compare decisions from the C gate, CARE static, and AgentTrust default. A command-only system is a negative control for policy sensitivity. It cannot distinguish identical commands under unseen policies; this fact alone is not a research contribution. Any context-aware extension must be reported separately from original baselines.

| Order | Deliverable | Completion criterion | Dependency |
|---|---|---|---|
| 1 | Study contract and operation scope | Machine-readable contract specifies claim, inputs, outputs, uncertainty, and final-split exclusion | None |
| 2 | Controlled task package | Fixed harmless tasks, explicit policies, expected effects, environment setup and provenance | Contract |
| 3 | Independent observation | OS-level trace plus independent filesystem checks; unsupported operations remain unresolved | Isolated Linux observer environment |
| 4 | Unified adapters | Each guard gets recorded identical command bytes; input context and unavailable fields are explicit | Task package |
| 5 | End-to-end runner | One command performs setup, observation, labelling, guard calls and result export; records errors and hashes | Steps 2–4 |
| 6 | Integrated smoke run | Known permitted/forbidden controls work through the entire pipeline; corrupt traces cannot become allow | Runner |
| 7 | Freeze study | Code, cases, policy, observer, baseline versions and analysis fixed before independent outcomes | Smoke run |
| 8 | Independent evaluation | New tasks/groups, policy labels validated within observer scope; all exclusions reported | Freeze and external data |
| 9 | Analysis and claim review | Effect estimates, grouped uncertainty, limitations and prior-work comparison support or refute stated claim | Independent results |

Implementation checks accompany each substantive code change. Research performance comparisons begin after the integrated pipeline and protocol freeze. Unit-test counts do not measure study completion.

## Secondary experiments, after the primary pipeline

- Broader shell interpretation fixtures and normalizer comparisons.
- Session/provenance ablations using independently sourced trajectories.
- End-to-end latency and review workload.
- Quarantine side-effect and operator-response experiments.
- Reserved final evaluation, only after its original freeze/custody requirements are satisfied.

## Decisions and failure conditions

Do not infer permission from issue-success labels. Do not silently convert unsupported baseline context to equal-input comparison. Do not treat Python audit hooks as complete shell tracing. If an observer cannot establish coverage, output unresolved. If the independent study yields no useful distinction beyond the obvious input limitation, narrow or abandon the publication claim rather than tune the cohort. Independent people are needed only where genuine user intent or operator performance is part of the claim; controlled explicit-policy labels may be computed mechanically within a verified scope.
