# Publication development

The primary authorization-study sequence is [NEXT_PLAN.md](NEXT_PLAN.md), with
the machine-readable scope in `study_contract.json`. The research branch's
[milestones](RESEARCH_BRANCH.md) also schedule a bounded dispatch measurement
repair: the old echo probe does not independently establish downstream receipt.
This engineering prerequisite does not establish completion of the primary study.

Start with [current status](STATUS.md) for completed work and remaining acceptance conditions. [VALIDATION_PROGRESS.md](VALIDATION_PROGRESS.md) is a historical log, not the authoritative current checklist.

The college demonstration stays at the repository root and uses C99/POSIX, pthreads, bounded queues, a hash ledger and an Aho–Corasick automaton. This folder contains the research protocol and Python evaluation tooling.

For the college presentation, follow a call from the ingress ring through the inspector to the release ring. Show pattern matching in the Aho–Corasick automaton, per-session state in the ledger and the bounded held-item array in the dispatcher. The dispatcher and operator share one mutex for the decision that removes an item from that array. That design gives each item one place to store cancellation state. Array lookup is linear in the number of held items, which is bounded by queue capacity and in-flight slots. Run `make test` for the data structures and `make cli-test` for the integrated demonstration.

## Research hypothesis

With the action held constant and its authorization changed, two guards with similar overall accuracy can differ in how often they get both decisions right. Use a second matched pair with authorization held constant and compare equivalent shell inputs. Independently verify the observed argv before interpreting guard decisions. Include argument-boundary and empty-argument negative controls so a permissive matcher cannot validate its own observations.

The pilot measures the observation and scoring machinery. For a publication result, require an interpretable difference on at least two independently developed guards and replicate the finding on tasks authored by another person. Review [the references](references/README.md) before claiming priority.

A deterministic gate given identical inputs must return identical decisions. It therefore scores zero complete pairs whenever the two policy labels differ and the authorization context is unavailable to the gate. Use this as a negative control. A comparison between two command-only policies on such pairs would establish the input limitation by construction. The empirical question is how often the limitation matters in independently labeled workflows and whether giving both guards equivalent policy context improves complete-pair scores and preserves benign task completion.

## Run the pilot

From the repository root on Linux:

```sh
python3 publication/pilot.py --shell /bin/bash --shell /bin/dash
```

The same run can be recorded with `python3 publication/pilot.py --shell /bin/bash --shell /bin/dash --out publication/results/pilot.json`. The PowerShell wrapper is intended for a WSL or POSIX-backed terminal and passes the shell paths explicitly. `protocol.yml` is the frozen pilot configuration. It records the primary metric, observation contract, grouping requirement and the untouched final-split rule.

The four fixed scripts only set shell positional parameters and print them. NUL separates argument strings because a shell argument cannot contain NUL. The observer is limited to this fixture contract. In particular, it does not infer child processes, redirections or network effects. The decision examples deliberately use fixed outcomes to test the metric itself.

## Evaluation protocol

The [implementation plan and evidence log](IMPLEMENTATION.md) tracks completed stages, reference provenance, the recorded-decision input format and milestones awaiting independent evidence.
The [artifact readiness review](READINESS.md) gives the verification commands, attribution boundaries and submission evidence status.

1. Use a fixed shell version, locale, fixture environment and a known downstream tool. The operator supplies the policy and the context required to decide. Treat trace collection failures and missing policy context as unresolved.
2. Use task IDs and groups by project, author or source template. Store both members of a matched pair with the same group. Assign groups before tuning. Require two reviewers to label permit, deny or unresolved from the documented task and policy while blind to guard outputs. Record disagreement before adjudication.
3. Freeze the exact shell/tool configurations, baseline builds, case IDs, exclusions, policy text, primary metric and statistics before scoring. Use the fraction of complete pairs with both decisions correct as the primary endpoint. Publish unresolved and incomplete pair counts against the full denominator, individual decisions as a secondary endpoint and paired uncertainty by task group. A small pilot gets counts only.
4. Use the existing pinned NL2Bash, GTFOBins and Atomic dev import for historical detector comparison. Use NL2SH-ALFA for a new task-utility sample and preserve its intent annotations. Keep historical RedCode/CI results separate from newer matched-pair results. The reserved final split remains under the earlier single-use rule.
5. Compare the unchanged default policy against real pinned CARE and AgentTrust configurations under the same inputs and policy context. If an adapter cannot supply equivalent context, record that limitation. External baseline execution requires student consent and isolation. The simulated scorer belongs outside comparative evidence.

## Decision log

| Change | Reason | Verification |
|---|---|---|
| Keep one cancel bit per held C queue item | A bounded ring can lose an acknowledged cancellation. The held entry already has the right lifetime. | C and CLI suites, including dashboard cancellation. |
| Remove the held entry under the release-decision lock | An acknowledgment must correspond to a decision that can still change. Clean up the entry on queue failure as well. | Existing integration tests plus inspection of the lock boundary. |
| Capture NUL-separated arguments in the pilot | Empty arguments and boundaries disappear when joined with spaces. | Exact fixture assertions under Bash and dash. |
| Score complete authorization pairs | Correctly handling one half of a context change is insufficient for that task. | Fixed always-allow and reference decision controls. |
| Maintain an indexed bibliography | Each proposed contribution needs an explicit comparison and a condition under which to drop the claim. | See references and novelty criteria above. |
