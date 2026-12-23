# Pilot results

| Check | Observed result | Interpretation |
|---|---|---|
| C validation on Ubuntu WSL2 | `make strict test cli-test` exited 0 on the revised source. | Existing parser, queue, CLI, dashboard and replay tests passed. This run does not bound unexplored thread schedules. |
| C sanitizers | `make asan` completed all ten C suites with ASan and UBSan. `make tsan` stopped with “unexpected memory mapping” (TSan runtime exit 66). | ThreadSanitizer validation remains pending on a compatible Linux host. |
| Bash and dash pilot | Both reproduced all four expected argument vectors. In each shell exact comparison distinguishes both negative controls. Whitespace-joined comparison treats both as equivalent. | Argument boundaries matter even for harmless inputs. This measures a scoring defect on controlled cases, with no population-wide rate. |
| Authorization metric control | Always-allow gets 1/2 individual decisions and 0/1 whole pairs. The fixed reference gets 2/2 and 1/1. | The metric exposes one-sided correctness. It has yet to be applied to independently labeled cases and external guards. |
| Public development benchmark replay on the revised build | Rule digest `5228db2fe018`. Default denied 71/10,492 NL2Bash, 461/1,153 GTFOBins and 317/1,153 Atomic cases. Strict mode denied 2,153/10,492, 484/1,153 and 530/1,153 respectively. Both rows match the original dev report. | Existing classification results survived the dispatcher change. Dataset labels do not establish task authorization. |

The public-data replay used `python3 -I bench/datasets.py fetch`, `python3 -I bench/datasets.py build` and `python3 -I bench/eval_datasets.py --split dev --out /tmp/cage-publication-dev` in the temporary Linux build directory. The importer made 13,389 records. Only the 12,798 development records were scored. Its report found overlap between the source-defined dev and test command families.

See the [original audit](../AUDIT.md) for the historical RedCode, CI and session results. The new pilot contains only four hand-authored inputs. It supports the observation mechanism and a hypothesis for future validation. It provides no estimate of a detector's recall or task utility.
