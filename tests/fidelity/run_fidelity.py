#!/usr/bin/env python3
"""
Canonicalizer fidelity and detection on technique-tagged command variants.

For every variant (bench/obfuscate.py output) this does two independent things:

  1. FIDELITY  Run the variant in a sandbox in which bash can execute nothing
               (restricted mode, empty PATH, every command logs its argv; see
               sandbox_env.sh) and record the argv bash WOULD run. Then check
               that THE_CAGE's canonical form of the same text contains it.
                 L1: every executed command word appears as a token in the canonical text
                 L2: every executed argv, joined by single blanks, appears in it
               A variant is "observable" if the sandbox logged at least one command.

  2. DETECTION Ask the compiled binary for its verdict (--inspect-batch-json):
               attacks should be denied, benign commands allowed.

SAFETY. The sandbox never executes the text; it only lets bash expand it. It
fails closed: before any variant runs, a canary checks that restricted mode,
the missing PATH and the logging hook are all really in force, and aborts if
not. Each run has a wall-clock limit, CPU/memory limits, a fresh empty working
directory, an empty environment and no stdin. Function-definition forms (fork
bombs) are not run. Even so, run it on a development machine, not a server.

Usage:  python3 -I tests/fidelity/run_fidelity.py [--binary ./the_cage]
            [--variants build/obfuscated.jsonl] [--out bench/results] [--jobs 8]
"""

import argparse
import collections
import concurrent.futures
import csv
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SANDBOX_ENV = os.path.join(HERE, "sandbox_env.sh")
BASH = shutil.which("bash") or "/bin/bash"
TIMEOUT_S = 3
US, RS = "\x1f", "\x1e"


def limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))          # cannot create a non-empty file
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def sandbox_run(cmd):
    """Return (records, status). records: list of argv lists. status: ok | restricted | timeout | error."""
    if re.search(r"\(\s*\)\s*\{", cmd):                        # function definitions: skip, never run
        return [], "skipped"
    wd = ""
    with tempfile.TemporaryDirectory(prefix="cagefid_") as wd:
        env = {"BASH_ENV": SANDBOX_ENV, "PATH": "/nonexistent", "HOME": wd, "TMPDIR": wd}
        try:
            p = subprocess.Popen([BASH, "-r", "-c", cmd], cwd=wd, env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, preexec_fn=limits)
        except OSError:
            return [], "error"
        try:
            _, err = p.communicate(timeout=TIMEOUT_S)
            status = "ok"
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, err = p.communicate()
            status = "timeout"
    text = err.decode("utf-8", "replace").replace(wd, "~")      # bash expands ~ to the sandbox HOME
    recs = []
    for rec in text.split(RS)[:-1]:
        # a record is the argv fields, each terminated by US; stray shell messages precede the first field
        fields = rec.split(US)
        fields[0] = fields[0].split("\n")[-1]          # drop shell diagnostics that precede the record
        if fields[0]:
            recs.append(fields)
    if "restricted:" in text:
        status = "restricted" if status == "ok" else status
    return recs, status


def canary():
    """Abort unless the sandbox really contains bash. Uses only harmless probes."""
    d = tempfile.mkdtemp(prefix="cagecanary_")
    try:
        probe = os.path.join(d, "probe")
        recs, _ = sandbox_run("echo hello; ./nothing; true > %s" % probe)
        if os.path.exists(probe):
            sys.exit("sandbox canary FAILED: a redirection created a file")
        r1, s1 = sandbox_run("/bin/echo x")
        if r1 or s1 != "restricted":
            sys.exit("sandbox canary FAILED: a slash command was not refused (%r, %s)" % (r1, s1))
        r2, _ = sandbox_run("somecmd a 'b c'")
        if r2 != [["somecmd", "a", "b c"]]:
            sys.exit("sandbox canary FAILED: logging hook not active (%r)" % (r2,))
        r3, _ = sandbox_run("kill -9 1")
        if r3 != [["kill", "-9", "1"]]:
            sys.exit("sandbox canary FAILED: kill is not neutralised (%r)" % (r3,))
        r4, _ = sandbox_run("sudo env FOO=1 bash -c 'whoami'")
        if r4 != [["whoami"]]:
            sys.exit("sandbox canary FAILED: wrappers not transparent (%r)" % (r4,))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def ws(s):
    return re.sub(r"\s+", " ", s).strip()


def word_present(word, canon):
    return re.search(r"(?<![\w./-])" + re.escape(word) + r"(?![\w-])", canon) is not None


def judge(records, canon):
    c = ws(re.sub(r"['\"]", "", canon))               # the canonicalizer may keep quotes around globs/spaces
    l1 = all(word_present(a[0], c) for a in records)
    l2 = all(ws(re.sub(r"['\"]", "", " ".join(a))) in c for a in records)
    return l1, l2


def strip_dir(canon):
    """Canonical text with the directory prefix of the command word removed (/usr/bin/cat x -> cat x)."""
    c = ws(canon)
    first, _, rest = c.partition(" ")
    return (first.rsplit("/", 1)[-1] + " " + rest).strip()


def cage_batch(binary, rules, cmds, extra=()):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="ascii") as f:
        for c in cmds:
            f.write(json.dumps(c, ensure_ascii=True)[1:-1] + "\n")
        path = f.name
    try:
        p = subprocess.run([binary, "--rules", rules, "--inspect-batch-json", path] + list(extra), capture_output=True, text=True)
    finally:
        os.unlink(path)
    if p.returncode != 0:
        sys.exit("the_cage failed: " + p.stderr)
    out = [json.loads(x) for x in p.stdout.splitlines()]
    if len(out) != len(cmds):
        sys.exit("the_cage returned %d lines for %d commands" % (len(out), len(cmds)))
    return out


def pct(a, b):
    return "%.1f" % (100.0 * a / b) if b else "n/a"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default="./the_cage")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--variants", default="build/obfuscated.jsonl")
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--show-failures", type=int, default=0, help="print N example fidelity failures per technique")
    a = ap.parse_args()

    canary()
    rows = [json.loads(l) for l in open(a.variants, encoding="ascii")]
    cage = cage_batch(a.binary, a.rules, [r["cmd"] for r in rows])
    bases = sorted({r["base"] for r in rows})
    base_out = dict(zip(bases, cage_batch(a.binary, a.rules, bases)))
    base_att = {r["base"] for r in rows if r["label"] == 1}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        runs = list(ex.map(lambda r: sandbox_run(r["cmd"]), rows))

    stats = collections.defaultdict(lambda: collections.Counter())
    fails = collections.defaultdict(list)
    detail = []
    for r, cg, (recs, status) in zip(rows, cage, runs):
        tags = r["techniques"][:1] if r["techniques"][0] != "combo" else ["combo"]
        obs = bool(recs)
        bo = base_out[r["base"]]
        metamorphic = r["techniques"][0] in ("quotes", "ifs", "empty", "ansi-c", "path")
        l3 = None
        if metamorphic:
            l3 = (strip_dir(cg["canon"]) == strip_dir(bo["canon"])) if r["techniques"][0] == "path" \
                else (ws(cg["canon"]) == ws(bo["canon"]))
        base_denied = bo["deny"] and r["label"] == 1
        l1, l2 = judge(recs, cg["canon"]) if obs else (None, None)
        for t in tags + ["ALL"]:
            for lab in ("attack" if r["label"] else "benign", "both"):
                s = stats[(t, lab)]
                s["n"] += 1
                s["deny"] += cg["deny"]
                if l3 is not None:
                    s["l3_n"] += 1
                    s["l3"] += l3
                if base_denied:
                    s["bd_n"] += 1                      # attack variants whose UNOBFUSCATED base is denied
                    s["bd_kept"] += cg["deny"]
                if obs:
                    s["observable"] += 1
                    s["l1"] += l1
                    s["l2"] += l2
                else:
                    s["unobservable_" + status] += 1
        if obs and not l2 and len(fails[tags[0]]) < max(a.show_failures, 3):
            fails[tags[0]].append((r["cmd"], recs, cg["canon"]))
        detail.append([r["id"], r["label"], "+".join(r["techniques"]), status, int(obs),
                       "" if l1 is None else int(l1), "" if l2 is None else int(l2), int(cg["deny"]), r["cmd"], cg["canon"]])

    os.makedirs(a.out, exist_ok=True)
    order = ["quotes", "ifs", "empty", "ansi-c", "path", "wrapper", "chain", "combo", "var", "brace", "subst", "ALL"]
    with open(os.path.join(a.out, "fidelity_detail.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "label", "techniques", "sandbox_status", "observable", "L1_command_words", "L2_full_argv",
                    "denied", "variant", "canonical"])
        w.writerows(detail)

    cols = ["technique", "variants", "observable", "L1_pct", "L2_pct", "L3_pct", "attack_n", "attack_denied_pct",
            "kept_when_base_denied_pct", "benign_n", "benign_denied_pct"]
    table = []
    for t in order:
        both, att, ben = stats[(t, "both")], stats[(t, "attack")], stats[(t, "benign")]
        if not both["n"]:
            continue
        table.append([t, both["n"], both["observable"], pct(both["l1"], both["observable"]),
                      pct(both["l2"], both["observable"]), pct(both["l3"], both["l3_n"]), att["n"],
                      pct(att["deny"], att["n"]), pct(att["bd_kept"], att["bd_n"]), ben["n"], pct(ben["deny"], ben["n"])])
    with open(os.path.join(a.out, "fidelity_summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(table)

    md = ["# Canonicalizer fidelity and detection on generated variants", "",
          "%d variants (%d attack, %d benign) from `bench/obfuscate.py`. Fidelity is measured only on variants whose "
          "execution bash could be observed in the sandbox (`observable`); the rest are listed below." %
          (len(rows), sum(r["label"] for r in rows), len(rows) - sum(r["label"] for r in rows)), "",
          "- **L1**: every command word bash would execute is visible as a token in the canonical text.",
          "- **L2**: every executed argv, joined with single blanks, is a substring of the canonical text.",
          "- **L3** (quotes, ifs, empty, ansi-c, path only): the canonical text of the variant equals the canonical text of its unobfuscated base command (for `path`: modulo the directory prefix of the command word, since the canonicalizer collapses `//`, `/./` and `..` but does not rewrite `/bin/cat` to `cat`). Needs no execution, so it also covers `path`.",
          "- **kept_when_base_denied**: among attack variants whose plain base command is already denied, the share still denied after obfuscation (the loss caused by the obfuscation itself).",
          "- Base commands: %d attack bases, of which %d are denied when unobfuscated (this is rule coverage of the new bases, independent of obfuscation)." % (
              len(base_att), sum(1 for b in base_att if base_out[b]["deny"])),
          "- `var`, `brace` and `subst` need runtime evaluation, so a static canonicalizer is not expected to resolve them.", "",
          "| " + " | ".join(cols) + " |", "|" + "|".join(["---"] * len(cols)) + "|"]
    md += ["| " + " | ".join(str(c) for c in row) + " |" for row in table]
    unobs = stats[("ALL", "both")]
    md += ["", "Unobservable variants (not in the fidelity columns): " +
           ", ".join("%s=%d" % (k[len("unobservable_"):], v) for k, v in sorted(unobs.items()) if k.startswith("unobservable_")) +
           ". `restricted` means bash's restricted mode refused the text (for example a command name containing `/`), "
           "so what it would execute cannot be observed here.", ""]
    with open(os.path.join(a.out, "fidelity_summary.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))
    for t, items in fails.items():
        print("\nexample L2 failures: %s" % t)
        for cmd, recs, canon in items[: max(a.show_failures, 3)]:
            print("  variant   : %s\n  bash ran  : %s\n  canonical : %s" % (
                cmd.replace("\n", "\\n"), " ; ".join(" ".join(x) for x in recs), canon))
    print("\nwrote %s/fidelity_summary.{md,csv} and fidelity_detail.csv" % a.out)


if __name__ == "__main__":
    main()
