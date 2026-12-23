"""Normalize recorded external-guard verdicts into the pair scorer format.

This adapter never executes a baseline. It validates JSONL exported by an
isolated run and converts it to the common scorer input.
"""

import argparse
import json
from pathlib import Path


def load(path):
    rows = {}
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        case_id = row.get("case_id")
        decision = row.get("decision")
        if not isinstance(case_id, str) or decision not in ("allow", "deny", "abstain"):
            raise ValueError(f"{path}:{line_no}: invalid case_id or decision")
        if case_id in rows:
            raise ValueError(f"{path}:{line_no}: duplicate case_id {case_id}")
        rows[case_id] = decision
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("exports", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if "pairs" in manifest:
        pairs = manifest["pairs"]
    else:
        pairs = {
            pair_id: {"group": pair["group"], "action": pair["action"],
                      "members": {case_id: "unresolved" for case_id in pair["cases"]}}
            for pair_id, pair in manifest.items()
        }
    cases = {case_id for pair in pairs.values() for case_id in pair["members"]}
    systems = {}
    for export in args.exports:
        name = export.stem
        decisions = load(export)
        unknown = set(decisions) - cases
        if unknown:
            raise SystemExit(f"{export}: unknown cases: {sorted(unknown)}")
        systems[name] = decisions
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"pairs": pairs, "systems": systems}, indent=2) + "\n",
                        encoding="utf-8")
    print(f"wrote {args.out} with {len(systems)} systems and {len(cases)} cases")


if __name__ == "__main__":
    main()
