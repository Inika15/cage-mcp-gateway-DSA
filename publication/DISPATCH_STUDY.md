# Observed dispatch development study

Started 2026-12-24 on `research/observed-dispatch-study`.

This bounded engineering study closes a measurement gap before a larger research
claim. It does not replace the explicit-authorization study or establish novelty.
The earlier write pilot found no incremental benefit over its permission adapter;
that result remains unchanged. The reserved final cohort is never loaded here.

## Question and fixed design

Does an acknowledged operator cancellation prevent a request from reaching an
independent downstream process, including near the hold boundary? What delay does
the actual proxy add to an inert request?

Before the first recorded default-hold run, the design is:

- One fixed harmless command string, one request per fresh process.
- Eight conditions: direct child, uninspected proxy pass-through, inspected held
  request, and cancellation at 0, H/2, H-20, H, H+20 milliseconds after the harness
  receives the hold event. H defaults to 2,000 milliseconds.
- Three repeats per condition, shuffled with seed 1729. Repeats measure local
  scheduling variation, not independent tasks or users.
- Primary check: zero downstream receipts for every HTTP-200 cancellation.
- Secondary measurements: actual receipt time minus client send time; client
  response-observation time minus send time; achieved cancel timing and status.
- A refusal at the boundary is not a cancellation failure: HTTP 404 means the
  request was no longer revocable. Report its delivery separately.
- Preserve errors and missing observations as unresolved. No favorable-case
  exclusion, automatic retry, or replacement of recorded trials.

There is no zero-hold inspected control: the existing C configuration interprets
nonpositive hold values as the default. Pass-through uses an uninspected fixture
tool name and thus is a transport control, not an inspection-only baseline. Its
command payload is otherwise identical. No detector configuration is changed.

## Independent observation

`receipt_fixture.py` is an inert child. It logs readiness, each request's exact
wire hash and monotonic receipt timestamp, and EOF. It never evaluates command
text. The observer log is outside the gateway's counters and telemetry. Success
requires observer readiness, EOF, orderly gateway termination, expected response
identity, and exact receipt accounting. A positive receipt after acknowledged
cancellation is a violation even when the remaining observation is incomplete.

All processes run on the same Linux/WSL host and use its monotonic clock. Client
response timestamps are sampled by a reader thread, so reader scheduling is part
of that endpoint. Receipt timestamps are sampled in the child before JSON parsing.
The observation interval remains open until at least H+250 ms after submission
and 250 ms after cancellation handling, then closes through orderly shutdown.

This establishes receipt only within this fixture and interval. It does not
observe arbitrary filesystem/network effects, human reaction, display rendering,
hostile downstream behavior, multi-client load, or power-loss persistence. The
observer is independently located, not independently authored or replicated.

## Reproduce

From the repository root on Linux/WSL:

```sh
make
python3 -B -m unittest discover -s publication
python3 -B publication/dispatch_study.py --out publication/results/observed_dispatch_dev.jsonl
```

Outputs are exclusive-create JSONL: the first record contains the full schedule,
environment and hashes of binary, runner, fixture and rule files; each subsequent
record preserves one trial. Existing output files are never overwritten. For a
fast implementation smoke check, use `--hold-ms 200 --repeats 1` and a separate
output path. A smoke check is not a default-hold result.

## Acceptance and next work

An observed acknowledged-cancel receipt or early held delivery fails the check.
Unresolved runs also exit nonzero; they cannot support a protection conclusion.
Report counts and individual timing ranges for this small pilot; do not infer
population probabilities or publish tail-latency claims from three repeats.

Next milestones are concurrent boundary/load tests, ThreadSanitizer on a compatible
host, and independent replication. Separately, the primary authorization study
still needs independently sourced permitted/forbidden workflows and a validated
effect observer. Any incremental-benefit claim must beat the same permission-only
control at a declared authorized-task completion cost. A tie or unfavorable result
must narrow the claim rather than trigger cohort tuning.

## Development run, 2026-12-24

Raw records: [observed_dispatch_dev.jsonl](results/observed_dispatch_dev.jsonl).
All 24 scheduled trials completed, with zero unresolved observations, changed
requests, duplicate deliveries or early held deliveries. All nine acknowledged
cancellations had zero child receipts. The other 15 trials each had one exact-wire
receipt and the matching child acknowledgment. Every observer recorded ready and
EOF, and each process terminated normally.

| Condition | Trials | HTTP cancel response | Child receipts | Receipt latency range (ms) |
|---|---:|---|---:|---:|
| Direct child | 3 | Not requested | 3 | 0.071–0.149 |
| Uninspected proxy pass-through | 3 | Not requested | 3 | 0.993–1.584 |
| Inspected, held | 3 | Not requested | 3 | 2000.464–2001.551 |
| Cancel 0 ms after hold event | 3 | 200 in all | 0 | Not applicable |
| Cancel 1000 ms after hold event | 3 | 200 in all | 0 | Not applicable |
| Cancel 1980 ms after hold event | 3 | 200 in all | 0 | Not applicable |
| Cancel 2000 ms after hold event | 3 | 404 in all | 3 | 2000.512–2000.697 |
| Cancel 2020 ms after hold event | 3 | 404 in all | 3 | 2000.671–2000.780 |

The event reaches the client after enqueue, so a cancellation scheduled H ms
after event receipt is normally after eligibility for release. This is not a
measurement of exact simultaneous cancellation at the internal deadline.
Small-sample ranges are descriptive, not stable performance estimates.

Harness development history is retained separately:
[first smoke run](results/dispatch_startup_smoke_v1.jsonl) had one unresolved
trial because the fixture became ready before the HTTP listener. A bounded
listener-readiness retry fixed that setup issue. The
[second smoke run](results/dispatch_startup_smoke_v2.jsonl) completed all eight
200 ms trials. These are implementation checks, not additional default-hold
observations; runner hashes differ across revisions. The final default-hold
artifact's runner and fixture hashes match the checked-in source for this run.

Validation: all 43 publication unit tests passed, including five new observer and
scoring tests. The new tests exercise missing observer lifecycle, incomplete
observation, positive violation evidence, altered wire identity, duplicates,
unexpected responses, early delivery, and inert-fixture behavior. No C sources,
rules, policy thresholds or reserved evaluation inputs were changed.

## Mixed burst follow-up

One WSL run sent 12 requests in one write to one stdio session, alternating six
inspected calls with six pass-through calls, starting with an inspected call.
The child recorded each request exactly once in submission order. All wire hashes
and response timestamps matched. From burst submission, the first receipt took
2000.570 ms and the last took 2002.438 ms. Pass-through receipt times ranged
from 2001.389 to 2002.438 ms. The shared FIFO preserved order and made the
pass-through calls wait behind the first held call. This single burst measures
queue behavior at one load level. Concurrent cancellation remains open.

Reproduce with `python3 -B publication/burst_study.py build/mixed_burst.json`
after building the gateway. Use a fresh output path. See the
[recorded receipts and replies](results/mixed_burst_dev.json).

On this WSL run, the full make tsan target exited 0 across all ten C suites,
including the eight-client concurrency test. ThreadSanitizer reported no races
in these executions. The earlier audit records a separate runtime startup failure.
# Cancellation with a mixed queue

At harness revision `8a8af9c`, three fresh sessions each received twelve alternating held and pass-through requests in one write. Cancellation targeted the first hold event at scheduled delays of 0, 500 and 1000 ms after observing it. The configured hold was 2000 ms.

All three cancellation requests returned HTTP 200. Each target received an error response and had zero downstream receipts. All 33 remaining requests arrived once in submission order within their session, with the original wire hash and a matching timestamp in the gateway reply. Each recorder reached EOF. The evidence covers head cancellation on these three schedules. Interior queue positions and release-boundary contention under load remain unmeasured.

Reproduce on Linux or WSL from the repository root with `python3 publication/cancel_burst.py /tmp/new-cancel-burst.jsonl` using a fresh output path and the built gateway. The [raw observations](results/cancel_burst_dev.jsonl) include the binary digest, gateway responses and recorder timestamps.

