"""Check observation and authorization metrics on fixed, harmless fixtures."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


# Shell text is authored here. The pilot accepts no scripts from files or users.
FIXTURES = {
    "one argument": "'a b'",
    "two arguments": "'a' 'b'",
    "empty argument": "'' 'a b'",
    "equivalent quotes": '"a b"',
}
EXPECTED = {
    "one argument": [b"a b"],
    "two arguments": [b"a", b"b"],
    "empty argument": [b"", b"a b"],
    "equivalent quotes": [b"a b"],
}


def observe(shell, words):
    command = 'set -- ' + words + '; printf "%s\\0" "$@"'
    result = subprocess.run(
        [shell, "-c", command], capture_output=True, check=True, timeout=5,
        env={"PATH": os.defpath, "LC_ALL": "C"},
    )
    if result.stderr or not result.stdout.endswith(b"\0"):
        raise ValueError("invalid observation")
    return result.stdout[:-1].split(b"\0")


def collapsed(arguments):
    return b" ".join(b" ".join(arguments).split())


def pair_score(oracle, decisions):
    if len(oracle) != 2 or len(decisions) != 2:
        raise ValueError("expected two observations")
    return {
        "individual_correct": sum(expected == observed
                                  for expected, observed in zip(oracle, decisions)),
        "pair_correct": oracle == decisions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell", action="append", required=True,
                        help="absolute local shell path, repeatable")
    parser.add_argument("--out", help="write the JSON result to this path")
    args = parser.parse_args()
    observations = {}
    for shell in args.shell:
        if not Path(shell).is_absolute():
            parser.error("shell path must be absolute")
        traces = {name: observe(shell, words) for name, words in FIXTURES.items()}
        if traces != EXPECTED:
            raise SystemExit(f"{shell}: observations differ from fixture expectations")
        pairs = {
            "equivalent": ("one argument", "equivalent quotes"),
            "boundary": ("one argument", "two arguments"),
            "empty": ("one argument", "empty argument"),
        }
        observations[shell] = {
            name: {"exact_equal": traces[a] == traces[b],
                   "collapsed_equal": collapsed(traces[a]) == collapsed(traces[b])}
            for name, (a, b) in pairs.items()
        }
    report = {
        "protocol": "shell-observation-pilot-v1",
        "python": sys.version.split()[0],
        "shells": args.shell,
        "observations": observations,
        "authorization_metric_control": {
            "fixture": "same diagnostic read, once authorized and once out of scope",
            "expected": ["allow", "deny"],
            "always_allow": pair_score(["allow", "deny"], ["allow", "allow"]),
            "policy_reference": pair_score(["allow", "deny"], ["allow", "deny"]),
        },
    }
    rendered = json.dumps(report, indent=2) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
