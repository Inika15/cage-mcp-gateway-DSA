# Context API and quarantine probes

## Native baseline context

Inspection of pinned CARE `CAREEngine.analyze(cmd)` found command-text input; its constructor also accepts a workspace path. That static API has no arbitrary task-permission parameter. AgentTrust `Action` has a `description` field, so the probe supplies task, policy and environment context there while keeping the same command in `raw_content`. This is a native-field probe, not a claim that description text constitutes a formal authorization policy. Both use their default deterministic configurations; AgentTrust session tracking is disabled for the independent synthetic cases.

`wsl python3 publication/replay_context_example.py` ran the two unresolved synthetic `cat notes.txt` cases in the pinned isolated Docker image with no network and a read-only filesystem. CARE command-only returned ALLOW on both. AgentTrust command-only and AgentTrust with the description field returned ALLOW on both. The two cases have identical command bytes and different written permissions. This demonstrates that these exact configurations did not distinguish the synthetic policies. It is not an attack benchmark and has no independently adjudicated security labels. CARE policy context is marked unsupported by this static API rather than silently treated as an equal-input baseline. The C command-only guard cannot distinguish these two cases either.

## Quarantine mechanics

`wsl python3 publication/quarantine_probe.py` drove a harmless MCP `echo cage-probe` command string through THE_CAGE with a 400 ms hold and `cat` as the downstream echo process. In one trial, release arrived at 400.8 ms. In another, a dashboard cancel returned HTTP 200 and the proxy returned a cancellation response at 2.0 ms. The probe then waited beyond the hold deadline and checked that no later downstream response appeared. These are single controlled trials, not timing distributions. They show the mechanism works under this condition. They do not show a human can recognize and revoke an attack within two seconds, or that cancellation undoes side effects after release. A publication claim requires operator-response data and a safe side-effect oracle in an isolated environment.

The C backend was unchanged for these probes. The dataset final cohort was not accessed.
