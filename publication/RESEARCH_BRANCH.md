# Research branch milestones

Branch: `research/observed-dispatch-study`; base: `582b497`; started 2026-12-24.

## Intended outcome

Produce a reproducible, independently checked result about the protection and
workflow cost of this execution gateway. Publication strength depends on the
result and a verified prior-work comparison; it cannot be promised by adding
features. Keep the existing C guard fixed while establishing measurements.

## Questions and failure conditions

1. Does acknowledged cancellation prevent downstream delivery at the hold
   boundary? Measure actual receipt, not just a gateway release counter. A single
   confirmed delivery after acknowledgment refutes the tested guarantee. Passing
   finite trials establishes evidence only for those conditions.
2. At matched explicit permissions, does adding C to a permission-only control
   prevent additional prohibited effects at an acceptable authorized-task cost?
   The existing three-task write pilot ties the control. Preserve that negative
   evidence; do not choose new cases solely because C will succeed on them.
3. Do any useful differences survive independently sourced projects and changes
   in shell syntax whose effects have actually been checked? Source labels and
   string similarity are insufficient evidence of authorization or equivalence.

## Execution order

| Milestone | Concrete deliverable | Acceptance condition |
|---|---|---|
| M1: repair delivery measurement | Inert child receipt recorder, fixed schedule, exact wire identity, raw timestamps, conservative outcome checks | Passing fixture/scorer tests; all errors retained; default-hold pilot reported |
| M2: concurrent engineering validation | Boundary/load regression and supported-host TSan evidence | Acknowledged cancels never forwarded in tested schedules; unresolved host limitations disclosed |
| M3: freeze primary study inputs | Independent workflow sources, explicit policy grants, task groups, permitted completion endpoints, baseline context map | Manifest and analysis plan fixed before guard outcomes; unresolved permissions excluded with counts, never guessed |
| M4: validate observed effects | OS-level recorder within a declared scope plus independent filesystem checks | Missing/transient/unresolved effects cannot become clean observations; trusted fixture negative controls pass |
| M5: matched controlled comparison | Permission-only and permission-plus-C, capabilities on/off, external guards under supported inputs | Same cases and policy information; report completion, prohibited effects, review and latency separately |
| M6: replication and claim decision | New independent groups, grouped uncertainty, source/binary hashes, prior-work verification | Retain a claim only if the result replicates and improves on the control at the predeclared cost |

M1 can proceed without the external workflow/observer dependencies in M3/M4.
It is engineering evidence, not a substitute for them. Do not tune signatures,
thresholds or workloads after seeing an independent cohort's outcomes. The
reserved final cohort remains sealed under its existing custody protocol.

## Reporting rules

- Distinguish current verification from archived benchmark numbers.
- Preserve failures, retries caused by harness repairs, and negative results.
- No human-operator claims from automated cancellation timing.
- No semantic-safety claims from an inert receipt recorder.
- No novelty claim until relevant primary sources and the actual contribution
  have been compared; existing novelty notes are a starting point.
- Freeze any operator-approved completion-loss threshold before comparative
  scoring. This branch does not invent that preference on the operator's behalf.
