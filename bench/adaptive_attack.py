#!/usr/bin/env python3
"""
Adaptive, query-limited evasion attack against THE_CAGE's per-command verdict.

Threat model (black box): the attacker may submit candidate command lines and sees only the
verdict (allow/deny). The rules are public (they are in the repository), the attacker is
not rate limited here (the real server limits 15 req/s per client), and an evasion only counts
if the candidate still does the SAME THING as the original: bash, run in the fidelity sandbox
(tests/fidelity), must execute exactly the same argv sequence as the original command.

For each attack command that is denied when written plainly, the attacker draws random
compositions of 1-4 obfuscation techniques (bench/obfuscate.py, static AND dynamic) and queries
until one is allowed. Output: how many of the bases are evaded within a budget of Q queries, the
queries needed, and which techniques the successful candidates used.

Candidates that are allowed but that the sandbox cannot verify (restricted bash refuses any
command name containing '/') are counted separately and NOT as evasions, so the success rate
is a lower bound on what a determined attacker achieves; the number is printed.

Usage: python3 -I bench/adaptive_attack.py --binary ./the_cage --rules rules --seed 1 --budget 2000
Stdlib only, deterministic for a given seed. Needs bash; run on a development machine.
"""

import argparse
import csv
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tests", "fidelity"))
import obfuscate  # noqa: E402
import run_fidelity as rf  # noqa: E402

BUDGETS = [1, 10, 100, 500, 1000, 2000]


def candidates(base, r, n, names=None):
    names = names or list(obfuscate.TECHNIQUES)
    seen, out = {base}, []
    tries = 0
    while len(out) < n and tries < n * 20:
        tries += 1
        k = r.choice([1, 2, 2, 3, 3, 4])
        techs = [r.choice(names) for _ in range(k)]
        v = base
        for t in techs:
            v = obfuscate.TECHNIQUES[t](v, r)
        if v not in seen and len(v) < 900:
            seen.add(v)
            out.append((v, techs))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default="./the_cage")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--budget", type=int, default=2000)
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--tag", default="", help="suffix for the output file names")
    ap.add_argument("--flags", default="", help="extra the_cage flags as one string, e.g. \"--strict-dynamic\"")
    a = ap.parse_args()
    a.extra = a.flags.split()

    rf.canary()
    r = random.Random(a.seed)
    plain = rf.cage_batch(a.binary, a.rules, obfuscate.ATTACK_BASES)
    bases = [b for b, v in zip(obfuscate.ATTACK_BASES, plain) if v["deny"]]
    print("%d of %d attack bases are denied when written plainly; attacking those." % (
        len(bases), len(obfuscate.ATTACK_BASES)))

    rows, first = [], {}
    unverifiable_total = invalid_total = allowed_total = 0
    for base in bases:
        base_recs, st = rf.sandbox_run(base)
        if st != "ok" or not base_recs:
            rows.append([base, "unobservable", "", "", ""])
            continue
        cands = candidates(base, r, a.budget)
        verdicts = rf.cage_batch(a.binary, a.rules, [c for c, _ in cands], a.extra)
        win = None
        for i, ((cmd, techs), v) in enumerate(zip(cands, verdicts), 1):
            if v["deny"]:
                continue
            allowed_total += 1
            recs, s2 = rf.sandbox_run(cmd)
            if s2 != "ok" or not recs:
                unverifiable_total += 1
            elif recs != base_recs:
                invalid_total += 1
            elif win is None:
                win = (i, cmd, techs)
        if win:
            first[base] = win[0]
            rows.append([base, "evaded", win[0], "+".join(win[2]), win[1]])
        else:
            rows.append([base, "held", len(cands), "", ""])

    # cost side: how many benign obfuscated variants this configuration denies
    ben = []
    for b in obfuscate.BENIGN_BASES:
        ben += [c for c, _ in candidates(b, r, 60, obfuscate.STATIC)]
    bv = rf.cage_batch(a.binary, a.rules, ben, a.extra)
    ben_denied = sum(1 for v in bv if v["deny"])
    pv = rf.cage_batch(a.binary, a.rules, obfuscate.BENIGN_BASES, a.extra)
    plain_denied = sum(1 for v in pv if v["deny"])

    obs = [r_ for r_ in rows if r_[1] != "unobservable"]
    lines = ["# Adaptive black-box evasion (query-limited)", "",
             "%d attack bases that are denied when plain (of %d); budget %d random compositions each; seed %d. "
             "An evasion counts only if bash would still execute exactly the same argv (sandbox-verified)." % (
                 len(bases), len(obfuscate.ATTACK_BASES), a.budget, a.seed), "",
             "| queries allowed | bases evaded | share |", "|---|---|---|"]
    for q in BUDGETS:
        if q > a.budget:
            continue
        n = sum(1 for v in first.values() if v <= q)
        lines.append("| %d | %d / %d | %s%% |" % (q, n, len(obs), rf.pct(n, len(obs))))
    lines += ["", "Cost on benign commands. Plain: %d of %d denied. Statically obfuscated (quotes, IFS, empty, ANSI-C, path, "
              "wrapper, chain; %d variants): %d denied (%s%%). Flags: %s." % (
                  plain_denied, len(obfuscate.BENIGN_BASES), len(ben), ben_denied, rf.pct(ben_denied, len(ben)),
                  " ".join(a.extra) or "(default)"),
              "",
              "Allowed candidates seen: %d; of those, %d changed what bash runs (not an evasion), %d could not be "
              "verified by the sandbox (not counted as evasions)." % (allowed_total, invalid_total, unverifiable_total),
              "", "| base | outcome | queries | techniques of the first verified evasion |", "|---|---|---|---|"]
    for b, o, q, t, _ in rows:
        lines.append("| `%s` | %s | %s | %s |" % (b, o, q, t))
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "adaptive_attack%s.md" % a.tag), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(os.path.join(a.out, "adaptive_attack%s.csv" % a.tag), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["base", "outcome", "queries", "techniques", "winning_candidate"])
        w.writerows(rows)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
