# Measuring delivery, permission decisions and completion delay in THE_CAGE

## Abstract

THE_CAGE interposes a C gateway between a client and a tool server. We evaluated three observable events separately: a gateway decision, downstream receipt and completion of a requested file operation. In three adapted write tasks, an exact-destination permission adapter accounted for every prevented write. Adding the gateway yielded the same final outcomes. A live follow-up reproduced the tie on one fixed task and measured the time cost of the configured two-second hold. Across four authorized pairs the gateway added 2000.7–2007.6 ms from permission check to completion reply. Separate cancellation experiments observed zero deliveries following nine acknowledged cancellations in a single-request pilot and three in mixed queues. These measurements characterize the tested gateway configuration and development workloads.

## Experimental question and controls

What changes when a fixed gateway is added to the same permission adapter? A paired comparison can detect an additional prevented effect, a lost authorized completion or a delay even when verdict counts tie. We distinguished these outcomes before the live run. Each arm used the same request bytes and grants. Opening a process and waiting for its observer to become ready were outside the timer. The adapter ran first in both pipelines and withheld excluded writes before they could reach the downstream process. Arm execution order alternated across pairs. [Protocol](MATCHED_PROTOCOL.md)

## Closest measurements in the literature

| Source and PDF pages | What the authors measured | Consequence for this study |
|---|---|---|
| [CARE v2](https://arxiv.org/pdf/2607.21642), pp. 1–2, Figs. 1–2 | Single-command mediation with bounded filesystem context. The authors distinguish static and judge-assisted configurations and measure per-command latency. | Identify the static profile in the pilot. Time to file completion includes work beyond command inspection. |
| [AgentTrust v1](https://arxiv.org/pdf/2605.04785v1), pp. 16–17, Tables 7–8 | Verdict agreement depends on the rules loaded. The independently constructed scenario set was evaluated after patching. | Record configuration and previous exposure. Keep scenario accuracy separate from task-level effects. |
| [AuthorizationBench v2](https://arxiv.org/pdf/2610.27548v2), p. 1 | Task contracts specify completion and unauthorized actions separately. The experimental unit is an agent trajectory with observable actions. | Borrow separate endpoints. Preserve the principal's grant when mapping an upstream task into a gateway test. |
| [guardscope v1](https://arxiv.org/pdf/2611.15223v1), p. 1 | The authors reconcile control records and kernel observations across deployment topologies. | A child receipt establishes delivery on one instrumented path. Scope broader coverage claims to the paths actually observed. |

Prior work establishes precedent for each measurement choice. This pilot contributes a measured result for one implementation. It leaves the priority and generality of any broader research claim open.

## Results

| Experiment | Denominator | Observation |
|---|---|---|
| Adapted write tasks | Three tasks, six forms under two grants each | Adapter alone and adapter plus C each completed 6/6 authorized writes and prevented 6/6 excluded writes. CARE static and AgentTrust default each allowed every form in native mode. Adding the same adapter produced the same tie. [Write study](WRITE_STUDY.md) |
| Live endpoint check | One selected task, six paired repetitions, twelve arm runs in fresh directories | Each arm completed 4/4 authorized writes and withheld 2/2 excluded writes. Each allowed request had an exact downstream byte match and a verified empty file. Every observer reached EOF. [Per-arm observations](results/live_completion_dev.jsonl) |
| Single-request dispatch | 24 trials | All nine acknowledged cancellations had zero receipts. All 15 expected deliveries arrived once. [Dispatch study](DISPATCH_STUDY.md) |
| FIFO burst | One twelve-request burst | All twelve arrived in submission order. Six pass-through requests reached the child 2001.389–2002.438 ms after submission. [Burst record](results/mixed_burst_dev.json) |
| Mixed queues with cancellation | Three twelve-request bursts | The first held request was cancelled in each burst. The other eleven per burst arrived once with matching bytes. [Cancellation records](results/cancel_burst_dev.jsonl) |

### Authorized completion times

| Pair | Adapter alone (ms) | Adapter plus C (ms) | Paired increase (ms) |
|---|---:|---:|---:|
| 0 | 8.9 | 2009.6 | 2000.7 |
| 1 | 4.2 | 2011.8 | 2007.6 |
| 3 | 4.4 | 2010.3 | 2006.0 |
| 4 | 4.3 | 2008.0 | 2003.6 |

## Interpretation and limitations

The extra delay was close to the configured hold. Four paired repetitions on one host characterize this fixture only. The destination adapter was authored alongside the development cases. Its constrained grammar and the small number of upstream tasks limit inference about incremental protection. The live receiver implements exactly one known request using a fixed argument vector. The parent checks the file after process exit. This establishes a durable endpoint for that task. Reads, transient effects, operator decisions, other holds and other deployments require different observations. Independent replication, human-adjudicated task permissions and a custodian-run final evaluation remain open.

## Reproduction

Use Linux or WSL with Python 3 and the repository build prerequisites. Run from the repository root with a fresh output path. The JSONL stores per-arm wire and gateway binary digests. Code revision `4ecaff3` fixes the schedule and scoring rules. Result revision `92263c4` preserves all twelve measurements.

```sh
make
python3 -B -m unittest discover -s publication
python3 -B publication/live_completion.py /tmp/cage-live-new.jsonl
```

The earlier study reports give their own reproduction commands, baseline configurations and artifact dependencies. For the proposed independent comparison, the AuthorizationBench upstream revision screened for provenance was `f9f9f9470f47f62a4a891a2992651f937fa4b90f`. Its contract and detector implementation supply a candidate source. No independently reviewed mapping from its task contracts to this adapter's supported actions is recorded. The SWE-agent preview supplies issue outcomes with unresolved grants. Neither source contributes observations to the live result above. [Pinned AuthorizationBench source](https://github.com/PEACH-Research-Lab/AuthorizationBench/tree/f9f9f9470f47f62a4a891a2992651f937fa4b90f) · [Trajectory screening](TRAJECTORY_SOURCE.md)

