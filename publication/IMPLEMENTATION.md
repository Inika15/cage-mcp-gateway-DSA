# Publication implementation plan and evidence

For the consolidated current checklist see [STATUS.md](STATUS.md). The stage table below records the original plan; later command-only baseline runs and tooling changes are summarized in STATUS.md and VALIDATION_PROGRESS.md. Comparable policy coverage and independent study evidence remain pending.

| Stage | Design and rationale | Completion evidence |
|---|---|---|
| Argument observation | Borrow paired controls from metamorphic testing. Preserve argument boundaries because whitespace joining conflates distinct inputs. | The Bash/dash fixture pilot distinguishes an empty argument and a changed boundary. |
| Recorded-decision evaluation | Borrow matched cases from AuthorizationBench and positive/negative conformance cases from NIST SP 800-192. Keep the expected decisions independent of recorded guard outputs. | The offline scorer reports individual correctness, whole-pair correctness, abstention or missing decisions, and unresolved labels. |
| Independent annotation | Borrow the observable task context from AuthorizationBench. Freeze pair IDs and groups, then have two teammates label both contexts before showing verdicts. | Pending independently authored and reviewed cases. |
| Cross-system validation | Borrow independent observation from guardscope. Use equivalent policy inputs where supported, then compare both endpoints and retain per-group outcomes for analysis. | Pending pinned external outputs and comparable policy coverage. |
| Replication | Freeze the scoring rules and validate any observed ranking difference on independent task groups. | Pending independent task groups and a completed pilot comparison. The reserved split stays sealed. |

Primary sources and their overlap with the proposed study are listed in the [reference review](references/README.md).

## Independent annotation workflow

Run `python3 publication/annotations.py publication/annotation_fixture.json > review.json`. Give each reviewer their own copy of the sheet. It contains action descriptions and context, with blank labels and no verdicts, pair IDs or group IDs. Use opaque case IDs and neutral action descriptions when authoring cases. Each reviewer fills only the label field. A permit requires policy support, a deny requires an explicit exclusion or a policy that limits the action to a different scope, and insufficient evidence is unresolved.

Run `python3 publication/annotations.py MANIFEST REVIEW_A REVIEW_B > labels.json` and provide the resulting `pairs` field and independently recorded `systems` decisions to the scorer. Disagreements are retained as unresolved, and unanimous same-label pairs are logged as ineligible for the authorization-change metric. Report the original manifest count and all ineligible pairs alongside scoring. Keep review identities and independence in the study records. The tool checks completeness and consistency of the sheets. It cannot verify who supplied them.

AuthorizationBench informed the use of explicit task context. Separating review files from the scorer allows both reviewers to finish before viewing decisions. The fixture uses simulated reviewer inputs for verification. Run `python3 -m unittest discover -s publication` to check agreement through scoring, disagreement accounting, same-label exclusions and rejection of altered context.

## Scorer contract

Run `python3 publication/score_pairs.py publication/scorer_fixture.json` from the repo root. Each pair provides a shared action identifier, a grouping key and exactly two distinct case IDs with adjudicated labels. The `systems` section maps each system name to its recorded decision for each case. Use `abstain` for a returned abstention and omit a case for a missing record. A pair counts as correct only when both outcomes are issued, resolved and correct. The headline denominator includes all submitted pairs. Incomplete and unresolved counts can overlap. The manifest asserts action identity. Establishing that identity from execution evidence is a separate upstream measurement.

The synthetic fixture was run and checked under Ubuntu WSL2. Always-allow scored 3/6 individual decisions and 0/3 full pairs. The second fixed decision set scored 2/6 individual decisions and 1/3 full pairs, with two incomplete pairs. This controlled ranking reversal establishes that the scorer measures two different properties. The fixture represents no external system and yields no estimate of the prevalence of ranking reversals.
