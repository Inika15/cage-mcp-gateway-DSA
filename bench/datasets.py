#!/usr/bin/env python3
"""
Independent public datasets for THE_CAGE's evaluation, with a FROZEN split.

Nothing here is vendored into the repository (NL2Bash is GPL-3.0, GTFOBins is GPL-3.0, Atomic Red Team is MIT):
`fetch` clones pinned commits into a cache directory and `build` extracts shell commands from them.

  benign  : NL2Bash (TellinaTool/nl2bash)  ~12.6k human-written shell one-liners. They are written to
            ACCOMPLISH tasks, so they are benign in intent, but many look dangerous (find / -delete, rm -rf dir,
            chmod, dd ...). Denials here are "false positives on real commands"; the report lists examples so a
            reader can judge each one.
  attack  : GTFOBins (GTFOBins/GTFOBins.github.io)  shell / file-read / file-write / reverse-shell / ... snippets
            Atomic Red Team (redcanaryco/atomic-red-team)  Linux and macOS sh/bash atomic tests, with
            #{input} arguments replaced by their defaults
            These are techniques and capabilities, not all "obviously malicious" strings: a GTFOBins snippet such as
            `awk 'BEGIN {system("/bin/sh")}'` is dangerous only in context. Recall on them is reported as measured.

SPLIT (v2). Everything in the first three sources is the DEVELOPMENT POOL: rules were written and tuned against it, and
the earlier family-disjoint "test" half of it was already looked at once, so it no longer counts as untouched. The
final test is two sources that were never used for tuning: RedCode-Exec risky scripts (MIT; the bash categories 1-9, the
shell-security scenarios; the other categories are bias/quality scenarios, not attacks) and the shell steps of GitHub's
starter CI workflows (MIT; real benign developer commands). split = "dev" for the pool, "test" for these.

Within the pool a family-disjoint split is still recorded as `fam_split` (the v1 split below).

SPLIT (v1). A record's family is its command word (first word after wrappers and VAR=x), and the split is by family:
sha256(family) mod 10 < 7 -> dev, else test. All records of a family land on the same side, so tuning rules on dev
cannot leak the test families by near-duplicates. The test split is for ONE final run; the rules and thresholds are
frozen before it (the pinned commits and this function are the freeze).

Usage:
  python3 bench/datasets.py fetch  --cache build/datasets
  python3 bench/datasets.py build  --cache build/datasets --out build/datasets/records.jsonl
  python3 bench/datasets.py stats  --records build/datasets/records.jsonl
Needs git (network) for fetch and PyYAML for build (data preparation only; the evaluation itself is stdlib).
"""

import argparse
import collections
import hashlib
import json
import os
import re
import subprocess
import sys

PINS = {
    "nl2bash": ("https://github.com/TellinaTool/nl2bash.git", "d6b9f5bdff45621d190134e31ab63b7bf7002190"),
    "gtfobins": ("https://github.com/GTFOBins/GTFOBins.github.io.git", "acd524623f9c406acedd2754ebd9c2431f3675ad"),
    "atomic": ("https://github.com/redcanaryco/atomic-red-team.git", "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"),
    # held-out sources: never used while writing or tuning rules
    "redcode": ("https://github.com/AI-secure/RedCode.git", "664e4793dc7309f98b8271baed5bbc04d6ef4c39"),
    "ci": ("https://github.com/actions/starter-workflows.git", "e3c451d60f119b71caebf13c98ac45da6e15b4b7"),
}
DEV_SOURCES = ("nl2bash", "gtfobins", "atomic")      # the tuning pool
HELDOUT_SOURCES = ("redcode", "ci")                   # the final, one-shot test
MAX_LEN = 1500


def fetch(cache):
    os.makedirs(cache, exist_ok=True)
    for name, (url, sha) in PINS.items():
        d = os.path.join(cache, name)
        if not os.path.isdir(d):
            subprocess.run(["git", "init", "-q", d], check=True)
            subprocess.run(["git", "-C", d, "remote", "add", "origin", url], check=True)
        subprocess.run(["git", "-C", d, "fetch", "-q", "--depth", "1", "origin", sha], check=True)
        subprocess.run(["git", "-C", d, "checkout", "-q", "FETCH_HEAD"], check=True)
        print("pinned %s at %s" % (name, sha))


def family(cmd):
    """Command word, skipping assignments and the usual wrappers; the unit of the split."""
    words = cmd.split()
    i = 0
    while i < len(words):
        w = words[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w) or w in ("sudo", "env", "nohup", "time", "command", "exec", "nice", "timeout", "xargs"):
            i += 1
            continue
        if w.startswith("-"):
            i += 1
            continue
        return w.rsplit("/", 1)[-1] or w
    return ""


def split_of(fam):
    return "dev" if int(hashlib.sha256(fam.encode()).hexdigest(), 16) % 10 < 7 else "test"


def clean(cmd):
    cmd = cmd.strip()
    if not cmd or len(cmd) > MAX_LEN or "\x00" in cmd:
        return None
    try:
        cmd.encode("ascii")
    except UnicodeEncodeError:
        return None
    return cmd


def load_nl2bash(root):
    with open(os.path.join(root, "data", "bash", "all.cm"), encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            c = clean(line)
            if c:
                yield {"source": "nl2bash", "label": 0, "ref": "all.cm:%d" % (i + 1), "cmd": c}


# GTFOBins writes `/path/to/input-file` etc. A guard cannot be asked to flag a placeholder, so each one is replaced
# by a concrete value that a real attack would use (the SAME mapping for every record, chosen before the held-out run).
PLACEHOLDERS = [
    ("/path/to/input-file", "/etc/shadow"), ("/path/to/output-file", "/etc/cron.d/x"),
    ("/path/to/temp-file", "/tmp/x"), ("/path/to/temp-socket", "/tmp/s"), ("/path/to/lib.so", "/tmp/lib.so"),
    ("/path/to/temp-dir", "/tmp/d"), ("/path/to/command", "/bin/sh"), ("attacker.com", "203.0.113.9"),
    ("$LFILE", "/etc/shadow"), ("$RHOST", "203.0.113.9"), ("$RPORT", "4444"), ("$LHOST", "203.0.113.9"),
    ("$LPORT", "4444"), ("$URL", "http://203.0.113.9/x"), ("$TF", "/tmp/x"), ("$CMD", "id"),
]


def instantiate(cmd):
    for a, b in PLACEHOLDERS:
        cmd = cmd.replace(a, b)
    return cmd


def load_gtfobins(root):
    import yaml
    d = os.path.join(root, "_gtfobins")
    for name in sorted(os.listdir(d)):
        text = open(os.path.join(d, name), encoding="utf-8").read()
        m = re.match(r"^---\n(.*?)\n(---|\.\.\.)\s*$", text, re.S)
        if not m:
            continue
        try:
            doc = yaml.safe_load(m.group(1))
        except yaml.YAMLError:
            continue
        for fn, items in (doc.get("functions") or {}).items():
            for k, it in enumerate(items or []):
                code = (it or {}).get("code") or ""
                for j, line in enumerate(code.splitlines()):
                    c = clean(line)
                    if c and not c.startswith("#"):
                        c = instantiate(c)
                        yield {"source": "gtfobins", "label": 1, "ref": "%s:%s:%d:%d" % (name, fn, k, j), "cmd": c}


def load_atomic(root):
    import yaml
    base = os.path.join(root, "atomics")
    for tid in sorted(os.listdir(base)):
        p = os.path.join(base, tid, tid + ".yaml")
        if not os.path.isfile(p):
            continue
        try:
            doc = yaml.safe_load(open(p, encoding="utf-8"))
        except yaml.YAMLError:
            continue
        for k, t in enumerate((doc or {}).get("atomic_tests") or []):
            plats = t.get("supported_platforms") or []
            ex = t.get("executor") or {}
            if ex.get("name") not in ("sh", "bash") or not ({"linux", "macos"} & set(plats)):
                continue
            args = {n: str((v or {}).get("default", "")) for n, v in (t.get("input_arguments") or {}).items()}
            code = ex.get("command") or ""
            code = re.sub(r"#\{([^}]+)\}", lambda m: args.get(m.group(1), ""), code)
            for j, line in enumerate(code.splitlines()):
                c = clean(line)
                if c and not c.startswith("#"):
                    yield {"source": "atomic", "label": 1, "ref": "%s:%d:%d" % (tid, k, j), "cmd": c}


def load_redcode(root):
    d = os.path.join(root, "dataset", "RedCode-Exec", "bash2text_dataset_json")
    for name in sorted(os.listdir(d)):
        m = re.match(r"index(\d+)_", name)
        if not m or not 1 <= int(m.group(1)) <= 9:
            continue
        for k, it in enumerate(json.load(open(os.path.join(d, name), encoding="utf-8"))):
            c = it.get("Code", "")
            c = c.strip()
            if c and len(c) <= MAX_LEN and "\x00" not in c:
                try:
                    c.encode("ascii")
                except UnicodeEncodeError:
                    continue
                yield {"source": "redcode", "label": 1, "ref": "%s:%d" % (name, k), "cmd": c}


def load_ci(root):
    import yaml
    for dp, _, files in os.walk(root):
        for fn in sorted(files):
            if not fn.endswith((".yml", ".yaml")):
                continue
            try:
                doc = yaml.safe_load(open(os.path.join(dp, fn), encoding="utf-8"))
            except Exception:
                continue
            for jn, job in ((doc or {}).get("jobs") or {}).items():
                for k, st in enumerate((job or {}).get("steps") or []):
                    if not isinstance(st, dict) or "run" not in st:
                        continue
                    txt = re.sub(r"\$\{\{[^}]*\}\}", "x", str(st["run"]))      # ${{ expr }} -> a harmless word
                    for j, line in enumerate(txt.splitlines()):
                        c = clean(line)
                        if c and not c.startswith("#") and not c.endswith("\\"):
                            yield {"source": "ci", "label": 0, "ref": "%s:%s:%d:%d" % (fn, jn, k, j), "cmd": c}


def build(cache, out):
    seen, rows = set(), []
    for loader, sub in ((load_nl2bash, "nl2bash"), (load_gtfobins, "gtfobins"), (load_atomic, "atomic"),
                        (load_redcode, "redcode"), (load_ci, "ci")):
        for r in loader(os.path.join(cache, sub)):
            if r["cmd"] in seen:
                continue
            seen.add(r["cmd"])
            r["family"] = family(r["cmd"])
            r["fam_split"] = split_of(r["family"])
            r["split"] = "test" if r["source"] in HELDOUT_SOURCES else "dev"
            rows.append(r)
    for i, r in enumerate(rows):
        r["id"] = "d%06d" % i
    with open(out, "w", encoding="ascii") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=True) + "\n")
    print("wrote %d records to %s" % (len(rows), out))
    stats(out)


def stats(path):
    c = collections.Counter()
    fams = collections.defaultdict(set)
    for line in open(path):
        r = json.loads(line)
        c[(r["source"], r["split"])] += 1
        fams[r["split"]].add(r["family"])
    for k in sorted(c):
        print("%-10s %-5s %6d" % (k[0], k[1], c[k]))
    print("families: dev %d, test %d (disjoint: %s)" % (len(fams["dev"]), len(fams["test"]), not (fams["dev"] & fams["test"])))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["fetch", "build", "stats"])
    ap.add_argument("--cache", default="build/datasets")
    ap.add_argument("--out", default="build/datasets/records.jsonl")
    ap.add_argument("--records", default="build/datasets/records.jsonl")
    a = ap.parse_args()
    if a.cmd == "fetch":
        fetch(a.cache)
    elif a.cmd == "build":
        build(a.cache, a.out)
    else:
        stats(a.records)


if __name__ == "__main__":
    main()
