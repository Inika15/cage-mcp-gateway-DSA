# Artifact readiness

## Reproduce the current evidence

From the project root in Linux or WSL, run:

```sh
python3 -B -m unittest discover -s publication
python3 publication/pilot.py --shell /bin/bash --shell /bin/dash
python3 publication/score_pairs.py publication/scorer_fixture.json
```

The unit tests cover the handoff from synthetic reviews to scoring and dataset inventory checks. The shell matrix validates four authored fixtures on available shells. The scorer fixture demonstrates a ranking reversal by construction. The clean development artifact contains 12,798 records; the earlier 12,781 cache import remains preserved with its own hash. See `data/clean_dev.manifest.json` and `results/dataset_inventory.json`. Each result has a different experimental unit and burden of proof.

## Contribution and attribution

The candidate contribution is a replicated finding about runtime guards under matched authorization conditions with independently checked shell arguments. AuthorizationBench motivates matching authorization cases, Gardner et al. and the later contrast-set consistency work establish the evaluation idea, and guardscope motivates independent observations. A ranking reversal on independent workloads would support the candidate finding. If the reversal disappears after matching policy inputs or accounting for abstentions, report that result and narrow the claim.

The new scripts were authored for this repository. The design notes attribute inherited methods by source. This is a provenance statement. Repository inspection alone cannot certify originality across all publications. Keep the downloaded PDFs as reading copies, verify licenses of any redistributed data or code, and cite the original publications. Link to the upstream PDFs in a public artifact where redistribution terms are unclear. See the [reference review](references/README.md).

## Submission evidence

| Evidence | Status |
|---|---|
| Build and test the C presentation artifact | Verified in the recorded WSL run. ThreadSanitizer requires a compatible host. |
| Reproduce the public development benchmark | Verified on the revised build. The dataset labels and scope differ from the new study. |
| Validate the annotation and scoring pipeline | Verified on synthetic inputs. |
| Author and independently adjudicate real matched cases | Pending two independent human reviews and a frozen cohort. |
| Run comparable external guards | Recorded CARE and AgentTrust outputs exist in `results/external_*.jsonl`; see DOCKER_STATUS.md for the prior isolated execution record. Equivalent policy context and per-case identity still require validation before comparative claims. |
| Establish an empirical novelty claim | Pending external outcomes, replication and an analysis that accounts for abstention, missing observations and task clustering. |
| Score the single-use final cohort | Pending freeze and independent custody under the original protocol. |
| External baseline adapter | Implemented and locally testable. It accepts only recorded JSONL verdicts and never executes third-party code. |
