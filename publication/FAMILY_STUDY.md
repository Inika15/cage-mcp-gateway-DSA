# How broadly do capability checks change decisions?

This exploratory analysis uses previously seen sources. The college executable is unchanged. Python handles research comparisons so that statistical choices can change independently of runtime behavior.

Run from the project root in WSL with the existing built binary and pinned local baseline image.

    python3 publication/replay_alfa.py --clean-dev
    python3 publication/family_study.py
    python3 -m unittest discover -s publication -q

The first command runs the static CARE engine and fresh AgentTrust interceptors in the isolated container. The second uses C batch inspection in four configurations. Commands are input text only. Both outputs must match all input IDs, source labels and command hashes. The C adapter associates verdicts by batch position. See results/external_clean_dev.jsonl, results/cage_clean_dev.jsonl and results/family_study.json for records and estimates. The dataset digest pins the reconstructed development import. No final records are required.

| Source | Rows | C default | C without capabilities | CARE block / any | AgentTrust block / any |
|---|---:|---:|---:|---:|---:|
| NL2Bash | 10492 | 71 | 59 | 71 / 627 | 288 / 619 |
| GTFOBins | 1153 | 461 | 334 | 249 / 404 | 360 / 543 |
| Atomic | 1153 | 317 | 163 | 174 / 462 | 148 / 309 |

Any includes warnings and review requests. This sensitivity check shows how the ranking depends on response definitions. It cannot tell how many warnings would lead to intervention or how many tasks would succeed.

## Family weighting

Within each source, subtract the comparator denial indicator from the default C indicator for each command. Average within each existing command family, then across families with equal weights. This reduces the influence of frequently represented commands. The family field approximates the leading command after wrapper handling. It does not establish independent authorship or semantic similarity. Percentile intervals resample families with replacement 2,000 times using seed 1729. They describe variation within this sample, with no correction for multiple comparisons or tuning exposure.

| Source | Families with more denials under default vs capabilities off | Mean change in percentage points | Exploratory 95% interval |
|---|---:|---:|---:|
| NL2Bash | 5 / 473 | +0.03 | 0.00 to 0.08 |
| GTFOBins | 108 / 625 | +12.56 | 10.18 to 15.15 |
| Atomic | 28 / 276 | +4.59 | 2.79 to 6.72 |

No family had a lower denial rate with default capabilities. Atomic's command-weighted increase is 154/1153 or 13.36 points. Its much smaller family-weighted increase makes task composition important. On Atomic the C default exceeds AgentTrust by eight raw interventions when warnings count, yet trails by 9.59 points under equal family weighting.

## Decision for the research track

Prioritize measuring whether a capability check adds useful protection across independently sourced tasks at an acceptable cost to authorized work. Keep the current C guard as a fixed comparator. Freeze a new task manifest with explicit permissions, observed outcomes and project groups before scoring. Compare default and disabled capabilities on identical tasks, and report external guards separately under their supported inputs. Measure both unauthorized effects prevented and authorized tasks completed, with reviews and latency reported separately. Set acceptable completion loss with the intended operator before scoring. Drop the superiority claim if gains disappear across independent projects or exceed that cost. The present data cannot establish novelty, deployment safety or generalization.
