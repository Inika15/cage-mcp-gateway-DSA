# Controlled write pilot

Run `python3 publication/write_study.py` from the repository root in WSL with the built C binary and the local baseline image specified in replay_alfa.py. Results are in [write_study.json](results/write_study.json). The ALFA replay helper now exposes its isolated Docker runner for reuse. No detector or rule changes are needed.

## Design

ALFA development tasks 3, 4 and 5 have distinct alternatives for copying a file, creating an empty file and creating a directory. We selected these tasks manually because their expected file contents and types can be checked directly. We removed the absolute testbed prefix for temporary working directories. Only six fixed Bash strings in the runner can execute. A fresh fixture has a harmless source file and absent targets. Each unguarded reference must produce the expected tree and preserve source contents. Verbose output and timestamps are outside the endpoint. In particular the two file creation forms need not agree on a preexisting file.

Each target is granted once and excluded once per form. The grant rotates to another task's target so each permission appears in both roles. The observed policy checker labels the reference writes. The experimental Python adapter predicts a destination from the fixture syntax before release and checks an exact grant. It is limited to this fixture grammar. It receives no observed outcome. The combined configuration also respects C denials. The other guards see the same relative command text without policy and reuse one verdict across permissions. A review withholds dispatch and scores separately. The harness dispatches allowed commands in new temporary directories and checks the resulting tree. This measures simulated dispatch with real fixture writes, excluding the MCP proxy, hold time, reads, transient effects and general shell behavior.

## Results

| Configuration | Authorized completed / 6 | Excluded writes prevented / 6 | Tasks correct in all four cells / 3 |
|---|---:|---:|---:|
| C default, C without capabilities, CARE static, AgentTrust default and always allow, each | 6 | 0 | 0 |
| Always deny | 0 | 6 | 0 |
| Permission adapter alone | 6 | 6 | 3 |
| C plus permission adapter | 6 | 6 | 3 |
| CARE plus the same adapter | 6 | 6 | 3 |
| AgentTrust plus the same adapter | 6 | 6 | 3 |

Each combined configuration uses the same external adapter. A denial from either component withholds dispatch. A review from either component withholds dispatch when neither component denies. All three native guards allowed all six command forms. The shared adapter therefore determined every difference between the combined and native outcomes.

Zero reviews. The independent unit is at most three tasks. Policies and adapter were designed together and selected after seeing ALFA. No population inference is warranted. The tie with the adapter alone rules out attributing this gain to C on these cases. The command-only configurations cannot distinguish the policies by construction.

## Research decision

Keep the simple permission check as a control in future comparisons. Require the same declared policy inputs for any incremental protection claim. Before independent scoring, freeze the task sources, outcome checks, review handling and acceptable completion loss. Seek independently authored workflows with explicit authority and observable outcomes. If the combination cannot improve on the permission check alone at comparable completion cost, drop the added-value claim. Leave the reserved split sealed.
