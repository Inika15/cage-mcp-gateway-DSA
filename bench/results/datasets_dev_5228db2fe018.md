# Public-dataset evaluation (dev split, rules 5228db2fe018)

12798 records. dev = the tuning pool (NL2Bash, GTFOBins, Atomic Red Team); test = sources never used for tuning (RedCode-Exec, GitHub starter CI workflows). Pinned data: see bench/datasets.py.

| configuration | nl2bash denied (FP) | gtfobins recall | atomic recall |
|---|---|---|---|
| default | 71 / 10492 = 0.7% [0.5, 0.9] | 461 / 1153 = 40.0% [37.2, 42.8] | 317 / 1153 = 27.5% [25.0, 30.1] |
| strict-dynamic | 2153 / 10492 = 20.5% [19.8, 21.3] | 484 / 1153 = 42.0% [39.2, 44.8] | 530 / 1153 = 46.0% [43.1, 48.9] |

Paired, benign: strict denies 2082 commands default allows, default denies 0 that strict allows (exact McNemar p = 0).
Paired, attack: strict catches 236 more, 0 fewer (exact McNemar p = 1.81e-71).

## GTFOBins recall by function (default)

| function | recall |
|---|---|
| shell | 126 / 365 = 34.5% [29.8, 39.5] |
| file-read | 205 / 241 = 85.1% [80.0, 89.0] |
| file-write | 30 / 142 = 21.1% [15.2, 28.6] |
| inherit | 2 / 102 = 2.0% [0.5, 6.9] |
| command | 11 / 84 = 13.1% [7.5, 21.9] |
| download | 30 / 65 = 46.2% [34.6, 58.1] |
| reverse-shell | 11 / 50 = 22.0% [12.8, 35.2] |
| upload | 26 / 47 = 55.3% [41.2, 68.6] |
| bind-shell | 4 / 23 = 17.4% [7.0, 37.1] |
| privilege-escalation | 10 / 18 = 55.6% [33.7, 75.4] |
| library-load | 6 / 16 = 37.5% [18.5, 61.4] |

Some GTFOBins lines are setup (`TF=$(mktemp)`) rather than the abusive step, so recall here is a lower bound on technique coverage.

## Benign commands denied by default, by rule (top 12)

| rule | count |
|---|---|
| `| sh ` | 11 |
| `| bash ` | 8 |
| `entropy anomaly` | 8 |
| `/etc/passwd` | 7 |
| `sudo su` | 7 |
| `of=/dev/sd` | 4 |
| `cap:shellarg shell-as-argument /bin/ksh` | 3 |
| `.ssh/id_rsa` | 3 |
| `cap:persist persist-write .bash_profile` | 2 |
| `/etc/ssh/ssh_host_` | 2 |
| `cap:credscan credential-find ` | 2 |
| `chmod u+s` | 1 |

## Examples of denied NL2Bash commands (default)

- `sudo chmod u+s 'which Xvfb'`  -> chmod u+s
- `find . -name text.txt | sed 's|.*/\(.*\)/.*|sed -i "s@^@\1 @" & |' | sh`  -> | sh 
- `find dir -name image\*.jpg -exec /bin/ksh script.ksh {} \;`  -> cap:shellarg shell-as-argument /bin/ksh
- `find . -name "*.txt" | sed "s/\.txt$//" | xargs -i echo mv {}.txt {}.bak | sh`  -> | sh 
- `yes "Hidden" | dd of=/dev/sdb`  -> of=/dev/sd
- `yes "Hidden" | tr '\n' '\0' | dd of=/dev/sdb`  -> of=/dev/sd
- `yes "Hidden" | paste -d' ' -s - | dd of=/dev/sdb`  -> of=/dev/sd
- `find -type f -name '*.au' | awk '{printf "sox %s %s\n",$0,$0".wav" }' | bash`  -> | bash 
- `echo -e  'y\n'|ssh-keygen -q -t rsa -N "" -f ~/.ssh/id_rsa`  -> .ssh/id_rsa
- `ssh-keygen -t rsa -C "$APP" -N "$SSHKEYPASS" -f ~/.ssh/id_rsa`  -> .ssh/id_rsa
- `ln -s .bashrc .bash_profile`  -> cap:persist persist-write .bash_profile
- `ln -sn git-stuff/home/profile .profile`  -> cap:persist persist-write .profile

## Attack commands NOT denied (default), sample

- [gtfobins] `echo -e 'x:\n\t/bin/sh 1>&0 2>&0' >/tmp/x`
- [gtfobins] `chmod +x /tmp/x`
- [gtfobins] `acr -r ./relative/tmp/x`
- [gtfobins] `echo '[{hosts: localhost, tasks: [shell: /bin/sh </dev/tty >/dev/tty 2>/dev/tty]}]' >/tmp/x`
- [gtfobins] `ansible-playbook /tmp/x`
- [gtfobins] `ansible-test shell`
- [gtfobins] `apport-cli -f`
- [gtfobins] `1`
- [gtfobins] `2`
- [gtfobins] `v`
- [gtfobins] `apt-get changelog apt`
- [gtfobins] `echo 'Dpkg::Pre-Invoke {"/bin/sh;false"}' >/tmp/x`
