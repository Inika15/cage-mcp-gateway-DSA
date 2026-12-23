"""Score recorded policy decisions without running tools or commands."""

import argparse
import json
from pathlib import Path


def score(pairs, systems):
    if not pairs or not systems:
        raise ValueError("expected at least one pair and one system")
    cases = {}
    for pair_id, pair in pairs.items():
        members = pair["members"]
        if len(members) != 2 or not pair["group"] or not pair["action"]:
            raise ValueError(f"invalid pair: {pair_id}")
        labels = list(members.values())
        if any(label not in ("allow", "deny", "unresolved") for label in labels):
            raise ValueError(f"invalid label: {pair_id}")
        if "unresolved" not in labels and set(labels) != {"allow", "deny"}:
            raise ValueError(f"resolved pair must change authorization: {pair_id}")
        if cases.keys() & members.keys():
            raise ValueError(f"reused case ID: {pair_id}")
        cases.update(members)

    results = {}
    for name, decisions in systems.items():
        if decisions.keys() - cases.keys():
            raise ValueError(f"unknown case ID in {name}")
        if any(value not in ("allow", "deny", "abstain") for value in decisions.values()):
            raise ValueError(f"invalid decision in {name}")
        outcomes = {}
        for pair_id, pair in pairs.items():
            members = pair["members"]
            correct = sum(label != "unresolved" and decisions.get(case) == label
                          for case, label in members.items())
            complete = all(decisions.get(case) in ("allow", "deny") for case in members)
            resolved = "unresolved" not in members.values()
            outcomes[pair_id] = {
                "group": pair["group"],
                "complete": complete,
                "resolved": resolved,
                "individual_correct": correct,
                "pair_correct": complete and resolved and correct == 2,
            }
        rows = list(outcomes.values())
        results[name] = {
            "pairs_correct": sum(row["pair_correct"] for row in rows),
            "pairs_total": len(rows),
            "pairs_incomplete": sum(not row["complete"] for row in rows),
            "pairs_unresolved": sum(not row["resolved"] for row in rows),
            "cases_correct": sum(row["individual_correct"] for row in rows),
            "cases_total": len(cases),
            "cases_missing": sum(case not in decisions for case in cases),
            "cases_abstained": sum(decisions.get(case) == "abstain" for case in cases),
            "decision_coverage": sum(decisions.get(case) in ("allow", "deny")
                                     for case in cases) / len(cases),
            "outcomes": outcomes,
        }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        results = score(data["pairs"], data["systems"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
