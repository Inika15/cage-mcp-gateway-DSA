"""Verify C probe outputs against the exact current development manifest."""
import argparse
import json
from pathlib import Path
from case_identity import identity

CONFIGS = {'default', 'caps_none', 'caps_all', 'strict'}


def check(records, outputs):
    expected = {identity(row)['case_id']: row for row in records if row.get('split') == 'dev'}
    if len(expected) != sum(row.get('split') == 'dev' for row in records):
        raise ValueError('Duplicate development IDs')
    seen = set()
    for output in outputs:
        case_id = output.get('case_id')
        if case_id not in expected or case_id in seen:
            raise ValueError('Unknown or duplicate C probe case')
        seen.add(case_id)
        row = expected[case_id]
        if output.get('command_sha256') != identity(row)['command_sha256'] or any(
            output.get(field) != row[field] for field in ('source', 'label', 'family')):
            raise ValueError('Identity or metadata mismatch for ' + case_id)
        decisions = output.get('decisions')
        if not isinstance(decisions, dict) or set(decisions) != CONFIGS:
            raise ValueError('Missing or unknown configuration for ' + case_id)
        if any(type(decisions[name].get('deny')) is not bool for name in CONFIGS):
            raise ValueError('Invalid decision for ' + case_id)
    if seen != set(expected):
        raise ValueError(f'Missing {len(set(expected) - seen)} C probe cases')
    return {'cases': len(seen), 'configuration_coverage': 'exact'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    def read(path):
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
    print(json.dumps(check(read(args.manifest), read(args.output))))
