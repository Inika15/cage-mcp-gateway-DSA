"""Require exact case identity and metadata coverage before comparing verdicts."""
import argparse
import json
from pathlib import Path
from case_identity import identity


def check(inputs, outputs):
    expected = {}
    for row in inputs:
        if row.get('split', 'dev') != 'dev':
            raise ValueError('Coverage input must contain development cases only')
        key = identity(row)
        if key['case_id'] in expected:
            raise ValueError('Duplicate input identity')
        expected[key['case_id']] = {**key, 'source': row.get('source', 'internal'), 'label': row['label']}
    seen = set()
    for row in outputs:
        case_id = row.get('case_id')
        if case_id in seen or case_id not in expected:
            raise ValueError('Duplicate, unknown or missing output identity')
        if any(row.get(k) != v for k, v in expected[case_id].items()):
            raise ValueError('Command hash or metadata mismatch: ' + case_id)
        seen.add(case_id)
    if seen != set(expected):
        raise ValueError(f'Missing {len(set(expected) - seen)} results')
    return {'cases': len(expected), 'identity_coverage': 'exact'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('outputs', type=Path)
    args = parser.parse_args()
    def read(path):
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
    print(json.dumps(check(read(args.inputs), read(args.outputs))))
