"""Prepare a blind review sheet or reconcile two completed review sheets."""

import argparse
import json
from pathlib import Path


def prepare(manifest):
    cases = {}
    for pair_id, pair in manifest.items():
        if len(pair["cases"]) != 2 or not pair["group"] or not pair["action"]:
            raise ValueError(f"invalid pair: {pair_id}")
        for case_id, context in pair["cases"].items():
            if case_id in cases or not isinstance(context, str) or not context.strip():
                raise ValueError(f"duplicate case or missing context: {case_id}")
            cases[case_id] = {"action": pair["action"], "context": context, "label": ""}
    if not cases:
        raise ValueError("manifest is empty")
    return dict(sorted(cases.items()))


def reconcile(manifest, first, second):
    expected = prepare(manifest)
    for sheet in (first, second):
        if sheet.keys() != expected.keys():
            raise ValueError("review case IDs differ from the manifest")
        for case_id, row in sheet.items():
            if {**row, "label": ""} != expected[case_id]:
                raise ValueError(f"review changed case text: {case_id}")
            if row.get("label") not in ("allow", "deny", "unresolved"):
                raise ValueError(f"missing or invalid label: {case_id}")

    disagreements = sorted(case for case in expected
                           if first[case]["label"] != second[case]["label"])
    pairs = {}
    ineligible = {}
    for pair_id, pair in manifest.items():
        labels = {case: first[case]["label"] if case not in disagreements else "unresolved"
                  for case in pair["cases"]}
        if set(labels.values()) in ({"allow"}, {"deny"}):
            ineligible[pair_id] = labels
            labels = {case: "unresolved" for case in labels}
        pairs[pair_id] = {"action": pair["action"], "group": pair["group"], "members": labels}
    return {"pairs": pairs, "disagreements": disagreements, "ineligible_pairs": ineligible}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("reviews", type=Path, nargs="*")
    args = parser.parse_args()
    if len(args.reviews) not in (0, 2):
        parser.error("supply either zero or two review files")
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        sheets = [json.loads(path.read_text(encoding="utf-8")) for path in args.reviews]
        output = reconcile(manifest, *sheets) if sheets else prepare(manifest)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
