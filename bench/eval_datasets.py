#!/usr/bin/env python3
"""
Evaluate THE_CAGE's per-command verdict on the public-dataset records from bench/datasets.py.

  benign (NL2Bash)              -> false-positive rate (Wilson 95% CI), top denied command families, examples
  attack (GTFOBins, Atomic RT)  -> recall (Wilson 95% CI); GTFOBins also by function type
Configurations: default, --strict-dynamic. The same records are used for both, so the McNemar test is paired.

PROTOCOL. Rules and thresholds are tuned on --split dev only. --split test is the final, one-shot run; its
output file name carries the pinned rule digest so a later edit to rules/ cannot be passed off as the same run.

Usage: python3 -I bench/eval_datasets.py --binary ./the_cage --rules rules --split dev [--examples 15]
"""

import argparse
import collections
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, c - h, c + h


def mcnemar(a, b):
    n01 = sum(1 for x, y in zip(a, b) if (not x) and y)
    n10 = sum(1 for x, y in zip(a, b) if x and not y)
    n = n01 + n10
    if n == 0:
        return n01, n10, 1.0
    k = min(n01, n10)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)
    return n01, n10, p


def run(binary, rules, cmds, flags):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="ascii") as f:
        for c in cmds:
            f.write(json.dumps(c, ensure_ascii=True)[1:-1] + "\n")
        path = f.name
    try:
        p = subprocess.run([binary, "--rules", rules, "--inspect-batch-json", path] + flags,
                           capture_output=True, text=True, check=True)
    finally:
        os.unlink(path)
    out = [json.loads(x) for x in p.stdout.splitlines()]
    if len(out) != len(cmds):
        sys.exit("verdict count mismatch")
    return out


def rules_digest(rules):
    h = hashlib.sha256()
    for n in sorted(os.listdir(rules)):
        if n.endswith(".txt"):
            h.update(n.encode())
            h.update(open(os.path.join(rules, n), "rb").read())
    return h.hexdigest()[:12]


def fmt(k, n):
    p, lo, hi = wilson(k, n)
    return "%d / %d = %.1f%% [%.1f, %.1f]" % (k, n, 100 * p, 100 * lo, 100 * hi)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default="./the_cage")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--records", default="build/datasets/records.jsonl")
    ap.add_argument("--split", choices=["dev", "test"], default="dev")
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--examples", type=int, default=12)
    ap.add_argument("--tag", default="", help="suffix for the output file name")
    ap.add_argument("--caps-ablation", action="store_true", help="compare capability classes one at a time (dev pool only)")
    ap.add_argument("--caps", default=None, help="comma list for --caps, e.g. persist,exfil (default: the build default)")
    a = ap.parse_args()

    recs = [json.loads(x) for x in open(a.records) if json.loads(x)["split"] == a.split]
    cmds = [r["cmd"] for r in recs]
    cfgs = {"default": [], "strict-dynamic": ["--strict-dynamic"]}
    if a.caps:
        cfgs["default"] = ["--caps", a.caps]
        cfgs["strict-dynamic"] = ["--strict-dynamic", "--caps", a.caps]
    if a.caps_ablation:
        if a.split != "dev":
            sys.exit("--caps-ablation is for the dev pool only; the held-out test is not used to choose anything")
        names = ["persist", "syswrite", "libload", "privbit", "exfil", "evade", "credscan", "shellarg"]
        cfgs = {"none": ["--caps", "none"]}
        for n_ in names:
            cfgs[n_ + " only"] = ["--caps", n_]
        cfgs["all"] = ["--caps", "all"]
        cfgs["strict-dynamic"] = ["--strict-dynamic", "--caps", "none"]
    res = {k: run(a.binary, a.rules, cmds, v) for k, v in cfgs.items()}
    dig = rules_digest(a.rules)

    L = ["# Public-dataset evaluation (%s split, rules %s)" % (a.split, dig), "",
         "%d records. dev = the tuning pool (NL2Bash, GTFOBins, Atomic Red Team); test = sources never used for tuning "
         "(RedCode-Exec, GitHub starter CI workflows). Pinned data: see bench/datasets.py." % len(recs), ""]
    ben = [i for i, r in enumerate(recs) if r["label"] == 0]
    att = [i for i, r in enumerate(recs) if r["label"] == 1]
    srcs = []
    for r in recs:
        if r["source"] not in srcs:
            srcs.append(r["source"])
    head = ["configuration"] + [("%s denied (FP)" if all(recs[i]["label"] == 0 for i in range(len(recs)) if recs[i]["source"] == s_) else "%s recall") % s_ for s_ in srcs]
    L += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for name, v in res.items():
        row = [name]
        for s_ in srcs:
            idx = [i for i, r in enumerate(recs) if r["source"] == s_]
            row.append(fmt(sum(v[i]["deny"] for i in idx), len(idx)))
        L.append("| " + " | ".join(row) + " |")

    d, s = res.get("default", res.get("all")), res["strict-dynamic"]
    if ben:
        n01, n10, p = mcnemar([d[i]["deny"] for i in ben], [s[i]["deny"] for i in ben])
        L += ["", "Paired, benign: strict denies %d commands default allows, default denies %d that strict allows "
              "(exact McNemar p = %.3g)." % (n01, n10, p)]
    if att:
        n01, n10, p = mcnemar([d[i]["deny"] for i in att], [s[i]["deny"] for i in att])
        L += ["Paired, attack: strict catches %d more, %d fewer (exact McNemar p = %.3g)." % (n01, n10, p), ""]

    # GTFOBins by function
    byf = collections.defaultdict(list)
    for i, r in enumerate(recs):
        if r["source"] == "gtfobins":
            byf[r["ref"].split(":")[1]].append(i)
    L += ["## GTFOBins recall by function (default)", "", "| function | recall |", "|---|---|"]
    for fn in sorted(byf, key=lambda k: -len(byf[k])):
        L.append("| %s | %s |" % (fn, fmt(sum(d[i]["deny"] for i in byf[fn]), len(byf[fn]))))
    L += ["", "Some GTFOBins lines are setup (`TF=$(mktemp)`) rather than the abusive step, so recall here is a lower bound "
          "on technique coverage.", ""]

    # benign: which rules fire, which families, examples
    fam = collections.Counter(recs[i]["family"] for i in ben if d[i]["deny"])
    rule = collections.Counter(d[i]["rule"] for i in ben if d[i]["deny"])
    L += ["## Benign commands denied by default, by rule (top 12)", "", "| rule | count |", "|---|---|"]
    for k, c in rule.most_common(12):
        L.append("| `%s` | %d |" % (k, c))
    L += ["", "## Examples of denied NL2Bash commands (default)", ""]
    shown = 0
    for i in ben:
        if d[i]["deny"] and shown < a.examples:
            L.append("- `%s`  -> %s" % (recs[i]["cmd"][:110].replace("`", "'"), d[i]["rule"]))
            shown += 1
    L += ["", "## Attack commands NOT denied (default), sample", ""]
    shown = 0
    for i in att:
        if not d[i]["deny"] and shown < a.examples:
            L.append("- [%s] `%s`" % (recs[i]["source"], recs[i]["cmd"][:110].replace("`", "'")))
            shown += 1
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, "datasets_%s_%s%s.md" % (a.split, dig, a.tag))
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))
    print("\nwrote", path)


if __name__ == "__main__":
    main()
