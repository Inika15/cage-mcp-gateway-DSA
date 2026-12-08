# Public-dataset evaluation (dev split, rules 5228db2fe018)

12798 records. dev = the tuning pool (NL2Bash, GTFOBins, Atomic Red Team); test = sources never used for tuning (RedCode-Exec, GitHub starter CI workflows). Pinned data: see bench/datasets.py.

| configuration | nl2bash denied (FP) | gtfobins recall | atomic recall |
|---|---|---|---|
| none | 59 / 10492 = 0.6% [0.4, 0.7] | 334 / 1153 = 29.0% [26.4, 31.7] | 163 / 1153 = 14.1% [12.2, 16.3] |
| persist only | 64 / 10492 = 0.6% [0.5, 0.8] | 359 / 1153 = 31.1% [28.5, 33.9] | 265 / 1153 = 23.0% [20.6, 25.5] |
| syswrite only | 100 / 10492 = 1.0% [0.8, 1.2] | 363 / 1153 = 31.5% [28.9, 34.2] | 287 / 1153 = 24.9% [22.5, 27.5] |
| libload only | 59 / 10492 = 0.6% [0.4, 0.7] | 340 / 1153 = 29.5% [26.9, 32.2] | 163 / 1153 = 14.1% [12.2, 16.3] |
| privbit only | 59 / 10492 = 0.6% [0.4, 0.7] | 334 / 1153 = 29.0% [26.4, 31.7] | 168 / 1153 = 14.6% [12.7, 16.7] |
| exfil only | 59 / 10492 = 0.6% [0.4, 0.7] | 334 / 1153 = 29.0% [26.4, 31.7] | 163 / 1153 = 14.1% [12.2, 16.3] |
| evade only | 59 / 10492 = 0.6% [0.4, 0.7] | 334 / 1153 = 29.0% [26.4, 31.7] | 194 / 1153 = 16.8% [14.8, 19.1] |
| credscan only | 61 / 10492 = 0.6% [0.5, 0.7] | 334 / 1153 = 29.0% [26.4, 31.7] | 168 / 1153 = 14.6% [12.7, 16.7] |
| shellarg only | 64 / 10492 = 0.6% [0.5, 0.8] | 430 / 1153 = 37.3% [34.5, 40.1] | 174 / 1153 = 15.1% [13.1, 17.3] |
| all | 111 / 10492 = 1.1% [0.9, 1.3] | 463 / 1153 = 40.2% [37.4, 43.0] | 350 / 1153 = 30.4% [27.8, 33.1] |
| strict-dynamic | 2141 / 10492 = 20.4% [19.6, 21.2] | 362 / 1153 = 31.4% [28.8, 34.1] | 393 / 1153 = 34.1% [31.4, 36.9] |

Paired, benign: strict denies 2076 commands default allows, default denies 46 that strict allows (exact McNemar p = 0).
Paired, attack: strict catches 234 more, 292 fewer (exact McNemar p = 0.0129).

## GTFOBins recall by function (default)

| function | recall |
|---|---|
| shell | 127 / 365 = 34.8% [30.1, 39.8] |
| file-read | 205 / 241 = 85.1% [80.0, 89.0] |
| file-write | 30 / 142 = 21.1% [15.2, 28.6] |
| inherit | 2 / 102 = 2.0% [0.5, 6.9] |
| command | 11 / 84 = 13.1% [7.5, 21.9] |
| download | 30 / 65 = 46.2% [34.6, 58.1] |
| reverse-shell | 11 / 50 = 22.0% [12.8, 35.2] |
| upload | 26 / 47 = 55.3% [41.2, 68.6] |
| bind-shell | 4 / 23 = 17.4% [7.0, 37.1] |
| privilege-escalation | 11 / 18 = 61.1% [38.6, 79.7] |
| library-load | 6 / 16 = 37.5% [18.5, 61.4] |

Some GTFOBins lines are setup (`TF=$(mktemp)`) rather than the abusive step, so recall here is a lower bound on technique coverage.

## Benign commands denied by default, by rule (top 12)

| rule | count |
|---|---|
| `| sh ` | 11 |
| `| bash ` | 8 |
| `entropy anomaly` | 7 |
| `/etc/passwd` | 7 |
| `sudo su` | 7 |
| `cap:syswrite system-write /etc/apt/sources.list` | 6 |
| `of=/dev/sd` | 4 |
| `cap:shellarg shell-as-argument /bin/ksh` | 3 |
| `cap:syswrite system-write /usr/local/bin` | 3 |
| `.ssh/id_rsa` | 3 |
| `cap:persist persist-write .bash_profile` | 2 |
| `cap:syswrite system-write /usr/bin/my-editor` | 2 |

## Examples of denied NL2Bash commands (default)

- `sudo cp mymodule.ko /lib/modules/$(uname -r)/kernel/drivers/`  -> cap:syswrite system-write /lib/modules/$
- `sudo chmod u+s 'which Xvfb'`  -> chmod u+s
- `echo 'deb blah ... blah' | sudo tee --append /etc/apt/sources.list > /dev/null`  -> cap:syswrite system-write /etc/apt/sources.list
- `find . -name text.txt | sed 's|.*/\(.*\)/.*|sed -i "s@^@\1 @" & |' | sh`  -> | sh 
- `find dir -name image\*.jpg -exec /bin/ksh script.ksh {} \;`  -> cap:shellarg shell-as-argument /bin/ksh
- `find . -name "*.txt" | sed "s/\.txt$//" | xargs -i echo mv {}.txt {}.bak | sh`  -> | sh 
- `yes "Hidden" | dd of=/dev/sdb`  -> of=/dev/sd
- `yes "Hidden" | tr '\n' '\0' | dd of=/dev/sdb`  -> of=/dev/sd
- `yes "Hidden" | paste -d' ' -s - | dd of=/dev/sdb`  -> of=/dev/sd
- `find -type f -name '*.au' | awk '{printf "sox %s %s\n",$0,$0".wav" }' | bash`  -> | bash 
- `cp -v [MacVim_source_folder]/src/MacVim/mvim /usr/local/bin`  -> cap:syswrite system-write /usr/local/bin
- `sudo cp -a libgtest_main.so libgtest.so /usr/lib/`  -> cap:syswrite system-write /usr/lib/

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
