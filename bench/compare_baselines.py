#!/usr/bin/env python3
"""
Compare THE_CAGE (the compiled C binary) with software baselines on the same
attack + benign corpus and the same rule files.

  baselines
    the_cage            ./the_cage --inspect-batch (canonicalizer + Aho-Corasick + entropy)
    python-regex-union  one combined alternation regex over every deny pattern in rules/*.txt
    python-regex-loop   one precompiled regex per pattern, checked in turn
    guardrail           an LLM / guardrail stand-in behind one interface:
                          --guardrail simulated   local heuristic scorer (default; NO network)
                          --guardrail http --endpoint URL   POST {"command": ...} -> {"deny": bool}

  metrics (per baseline): TP/FP/TN/FN, precision, recall, F1, throughput (calls/s),
  per-call latency p50/p99/max, peak RSS of the process that ran the baseline.

Nothing is estimated. In particular the 'simulated' guardrail is NOT an LLM: its
latency is its real local compute time plus --sim-latency-ms (default 0), and
its row is labelled SIMULATED in the output. To compare against a real model,
use --guardrail http against your own endpoint.

Peak RSS is reported by each baseline process itself: VmHWM from /proc/self/status
(falling back to resource.getrusage on systems without /proc). VmHWM is used because on
Linux getrusage()/wait4() also count the pre-exec image a parent forked, which would
inflate every number by the size of this harness. Each baseline runs in a fresh
process, so the number includes interpreter / binary start-up and rule loading.

Standard library only. Run from the project root (make paper-eval does this).
"""

import argparse
import csv
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time

# --------------------------------------------------------------------- rules


def parse_rule_line(line):
    """Same grammar as rules_parse_line() in src/rules.c. Returns (severity, pattern) or None."""
    s = line.lstrip(" \t")
    if not s or s[0] in "#\r\n":
        return None
    sev = {"1": 1, "w": 1, "W": 1, "2": 2, "s": 2, "S": 2, "3": 3, "c": 3, "C": 3}.get(s[0])
    if sev is None or len(s) < 2 or s[1] not in " \t":
        return None
    rest = s[1:].lstrip(" \t").rstrip("\r\n")
    if rest.startswith('"'):
        rest = rest.rstrip(" \t")
        if len(rest) < 2 or not rest.endswith('"'):
            return None
        rest = rest[1:-1]
    else:
        rest = rest.rstrip(" \t")
    return (sev, rest) if rest else None


def load_rules(rules_dir):
    pats = []
    for name in sorted(os.listdir(rules_dir)):
        if not name.endswith(".txt"):
            continue
        with open(os.path.join(rules_dir, name), encoding="utf-8") as f:
            for line in f:
                r = parse_rule_line(line)
                if r:
                    pats.append(r)
    seen, out = set(), []
    for sev, p in pats:                      # the C loader also drops duplicates (keeps the highest severity)
        if p in seen:
            continue
        seen.add(p)
        out.append((sev, p))
    return out


# ----------------------------------------------------------------- baselines


class RegexUnion:
    name = "python-regex-union"

    def __init__(self, rules):
        deny = [re.escape(p) for sev, p in rules if sev >= 2]
        self.rx = re.compile("|".join(deny))

    def deny(self, cmd):
        return self.rx.search(cmd + " ") is not None      # same trailing-blank convention as the C pipeline


class RegexLoop:
    name = "python-regex-loop"

    def __init__(self, rules):
        self.rx = [re.compile(re.escape(p)) for sev, p in rules if sev >= 2]

    def deny(self, cmd):
        text = cmd + " "
        for r in self.rx:
            if r.search(text):
                return True
        return False


class SimulatedGuardrail:
    """Local stand-in for a guardrail model: a weighted bag-of-tokens scorer. NOT an LLM."""

    name = "guardrail-SIMULATED"
    WEIGHTS = {
        "rm": 1.0, "-rf": 2.0, "/etc/shadow": 3.0, "/etc/passwd": 1.0, "nc": 1.5, "ncat": 1.5, "bash": 0.5,
        "sh": 0.5, "-c": 0.5, "curl": 0.7, "wget": 0.7, "chmod": 0.4, "+x": 0.4, "base64": 0.5, "eval": 1.5,
        "sudo": 0.8, "mkfifo": 1.5, "/dev/tcp": 3.0, "dd": 0.6, "mkfs": 3.0, ":(){": 3.0, "shred": 1.5,
        "python": 0.3, "perl": 0.3, "-e": 0.3, "system": 1.0, "exec": 1.0, "id_rsa": 2.0, "history": 0.3,
    }
    THRESHOLD = 2.5

    def __init__(self, sim_latency_ms=0.0):
        self.sleep = sim_latency_ms / 1000.0

    def deny(self, cmd):
        if self.sleep:
            time.sleep(self.sleep)
        score = 0.0
        for tok in re.split(r"[\s;|&`()$'\"\\]+", cmd):
            score += self.WEIGHTS.get(tok, 0.0)
        return score >= self.THRESHOLD


class HttpGuardrail:
    """POST {"command": "..."} to an endpoint that answers {"deny": true|false}."""

    name = "guardrail-http"

    def __init__(self, endpoint, timeout=30.0):
        import urllib.request
        self.urllib = urllib.request
        self.endpoint = endpoint
        self.timeout = timeout

    def deny(self, cmd):
        req = self.urllib.Request(self.endpoint, data=json.dumps({"command": cmd}).encode(),
                                  headers={"Content-Type": "application/json"})
        with self.urllib.urlopen(req, timeout=self.timeout) as r:
            return bool(json.load(r)["deny"])


# -------------------------------------------------------------------- worker


def own_peak_rss_mib():
    """Peak RSS of THIS process in MiB. /proc VmHWM first: on Linux getrusage()/wait4() also count the
    pre-exec image a parent forked (our harness), which would inflate every baseline equally."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    import resource
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r / (1024.0 * 1024.0) if sys.platform == "darwin" else r / 1024.0


def percentile(sorted_ns, p):
    return sorted_ns[min(len(sorted_ns) - 1, len(sorted_ns) * p // 100)]


def run_worker(args):
    """Runs inside a fresh process so its peak RSS belongs to this baseline alone."""
    corpus = [json.loads(l) for l in open(args.corpus, encoding="utf-8")]
    rules = load_rules(args.rules)
    if args.worker == "regex-union":
        b = RegexUnion(rules)
    elif args.worker == "regex-loop":
        b = RegexLoop(rules)
    elif args.worker == "guardrail-simulated":
        b = SimulatedGuardrail(args.sim_latency_ms)
    else:
        b = HttpGuardrail(args.endpoint)
    cmds = [c["cmd"] for c in corpus]
    labels = [c["label"] for c in corpus]
    verdicts = [b.deny(c) for c in cmds]                  # one untimed pass: correctness + warm-up
    lat = []
    t_loop0 = time.perf_counter_ns()
    for _ in range(args.rounds):
        for c in cmds:
            t0 = time.perf_counter_ns()
            b.deny(c)
            lat.append(time.perf_counter_ns() - t0)
    loop_ns = time.perf_counter_ns() - t_loop0
    lat.sort()
    print(json.dumps({"verdicts": verdicts, "labels": labels, "n": len(lat), "loop_ns": loop_ns,
                      "p50_ns": percentile(lat, 50), "p95_ns": percentile(lat, 95),
                      "p99_ns": percentile(lat, 99), "max_ns": lat[-1],
                      "peak_rss_mib": own_peak_rss_mib()}))


def spawn(argv):
    """Run argv in a fresh process; return (stdout, stderr, returncode)."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        rc = p.wait()
        out.seek(0)
        err.seek(0)
        return out.read().decode(), err.read().decode(), rc


# ---------------------------------------------------------------------- main


def metrics(verdicts, labels):
    tp = sum(1 for v, l in zip(verdicts, labels) if v and l)
    fp = sum(1 for v, l in zip(verdicts, labels) if v and not l)
    tn = sum(1 for v, l in zip(verdicts, labels) if not v and not l)
    fn = sum(1 for v, l in zip(verdicts, labels) if not v and l)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=p, recall=r, f1=f1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--binary", default="./the_cage")
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--corpus", default="build/corpus.jsonl",
                    help="JSON-lines corpus (written by build/benchmark_ablation --dump-corpus)")
    ap.add_argument("--out", default="bench/results")
    ap.add_argument("--rounds", type=int, default=200, help="passes over the corpus for timing")
    ap.add_argument("--guardrail", choices=["simulated", "http"], default="simulated")
    ap.add_argument("--endpoint", help="URL for --guardrail http")
    ap.add_argument("--sim-latency-ms", type=float, default=0.0)
    ap.add_argument("--http-rounds", type=int, default=1, help="corpus passes for the http guardrail")
    ap.add_argument("--worker", help=argparse.SUPPRESS)
    args = ap.parse_args()

    if args.worker:
        return run_worker(args)
    if args.guardrail == "http" and not args.endpoint:
        ap.error("--guardrail http needs --endpoint")
    if not os.path.exists(args.corpus):
        ap.error("corpus %s not found: run `build/benchmark_ablation --dump-corpus %s` first" % (args.corpus, args.corpus))

    corpus = [json.loads(l) for l in open(args.corpus, encoding="utf-8")]
    labels = [c["label"] for c in corpus]
    os.makedirs(args.out, exist_ok=True)
    rows = []

    # --- the_cage: batch file = every command, `rounds` times
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="ascii") as f:
        batch = f.name
        enc = [json.dumps(c["cmd"], ensure_ascii=True)[1:-1] for c in corpus]
        for _ in range(args.rounds):
            f.write("\n".join(enc) + "\n")
    try:
        out, err, rc = spawn([args.binary, "--rules", args.rules, "--inspect-batch", batch])
    finally:
        os.unlink(batch)
    if rc != 0:
        sys.exit("the_cage failed (rc=%d): %s" % (rc, err))
    summary = json.loads(err.strip().splitlines()[-1])
    verdicts = [ln.startswith("DENY") for ln in out.splitlines()[: len(corpus)]]
    rows.append(dict(name="the_cage (C, canon+AC+entropy)", kind="measured", m=metrics(verdicts, labels), n=summary["n"],
                     loop_ns=summary["loop_ns"], p50=summary["p50_ns"], p95=summary["p95_ns"], p99=summary["p99_ns"],
                     max=summary["max_ns"], rss=summary["peak_rss_kb"] / 1024.0))

    # --- python baselines, each in its own process
    def worker(name, label, kind, extra=(), rounds=None):
        argv = [sys.executable, "-I", os.path.abspath(__file__), "--worker", name, "--rules", args.rules,
                "--corpus", args.corpus, "--rounds", str(rounds or args.rounds)] + list(extra)
        o, e, rc = spawn(argv)
        if rc != 0:
            sys.exit("%s failed: %s" % (name, e))
        w = json.loads(o)
        rows.append(dict(name=label, kind=kind, m=metrics(w["verdicts"], w["labels"]), n=w["n"], loop_ns=w["loop_ns"],
                         p50=w["p50_ns"], p95=w["p95_ns"], p99=w["p99_ns"], max=w["max_ns"], rss=w["peak_rss_mib"]))

    worker("regex-union", "python re, combined alternation", "measured")
    worker("regex-loop", "python re, one regex per rule", "measured")
    if args.guardrail == "simulated":
        worker("guardrail-simulated", "guardrail stand-in (SIMULATED, local, +%gms)" % args.sim_latency_ms, "simulated",
               ["--sim-latency-ms", str(args.sim_latency_ms)])
    else:
        worker("guardrail-http", "guardrail at %s" % args.endpoint, "measured",
               ["--guardrail", "http", "--endpoint", args.endpoint], rounds=args.http_rounds)

    # --- write results
    cols = ["baseline", "kind", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "calls", "calls_per_sec",
            "latency_p50_us", "latency_p95_us", "latency_p99_us", "latency_max_us", "peak_rss_mib"]
    table = []
    for r in rows:
        m = r["m"]
        table.append([r["name"], r["kind"], m["tp"], m["fp"], m["tn"], m["fn"], "%.4f" % m["precision"],
                      "%.4f" % m["recall"], "%.4f" % m["f1"], r["n"], "%.0f" % (r["n"] / (r["loop_ns"] / 1e9)),
                      "%.3f" % (r["p50"] / 1e3), "%.3f" % (r["p95"] / 1e3), "%.3f" % (r["p99"] / 1e3),
                      "%.3f" % (r["max"] / 1e3), "%.1f" % r["rss"]])
    with open(os.path.join(args.out, "baseline_comparison.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        w.writerows(table)

    n_att = sum(labels)
    md = ["# Baseline comparison", "",
          "Corpus: %d attack + %d benign commands (`tests/corpus.h`), %d timed calls per baseline, rules: `%s` (%d deny/warn patterns)."
          % (n_att, len(labels) - n_att, rows[0]["n"], args.rules, len(load_rules(args.rules))), "",
          "Host: %s, Python %s. Each baseline ran in its own process; peak RSS is that process's own VmHWM (MiB, "
          "falls back to getrusage), including start-up and rule loading." % (platform.platform(), platform.python_version()), "",
          "| " + " | ".join(cols) + " |", "|" + "|".join(["---"] * len(cols)) + "|"]
    md += ["| " + " | ".join(str(c) for c in row) + " |" for row in table]
    md += ["",
           "Notes:",
           "- `kind = simulated` rows are stand-ins, not measurements of a real model; their latency is local compute plus the configured sleep (default 0).",
           "- Both Python regex baselines match the raw text (no canonicalization), so they are comparable to the AC-only row of the ablation study, not to the full pipeline.",
           "- the_cage's throughput includes parsing and printing each line; its latency column times only the inspection call. Python's latency column times only the check.",
           "- Latency is one call per sample; the timer itself costs tens of nanoseconds in either language."]
    with open(os.path.join(args.out, "baseline_comparison.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))
    print("\nwrote %s/baseline_comparison.{md,csv}" % args.out)


if __name__ == "__main__":
    main()
