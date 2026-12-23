"""Prepare opaque, shuffled review IDs; keep the private map from reviewers."""
import argparse
import json
import random
from pathlib import Path
from annotations import prepare
from context_bridge import review_manifest


def prepare_blind(rows, seed):
    original = prepare(review_manifest(rows))
    ids = sorted(original)
    random.Random(seed).shuffle(ids)
    mapping = {f'case-{i:06d}': source_id for i, source_id in enumerate(ids, 1)}
    sheet = {opaque: original[source_id] for opaque, source_id in mapping.items()}
    return sheet, mapping


def restore(sheet, mapping):
    if set(sheet) != set(mapping) or len(set(mapping.values())) != len(mapping):
        raise ValueError('Review IDs or private mapping are inconsistent')
    return {mapping[case]: row for case, row in sheet.items()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', type=Path)
    parser.add_argument('--seed', type=int, required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.cases.read_text(encoding='utf-8').splitlines() if line.strip()]
    sheet, mapping = prepare_blind(rows, args.seed)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in [('review.json', sheet), ('PRIVATE_id_map.json', mapping)]:
        with (args.out_dir / name).open('x', encoding='utf-8') as stream:
            json.dump(content, stream, indent=2)
            stream.write('\n')
