"""Validate proposed policy cases without assigning or guessing their labels."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path


def validate(rows):
    if not rows:
        raise ValueError('empty case set')
    ids = set()
    pairs = {}
    groups = {}
    for number, row in enumerate(rows, 1):
        if row.get('split') != 'dev':
            raise ValueError(f'case {number}: only development cases are accepted')
        for field in ('id', 'pair_id', 'group', 'source', 'task', 'command', 'policy', 'context', 'rationale'):
            if not isinstance(row.get(field), str) or not row[field].strip():
                raise ValueError(f'case {number}: missing {field}')
        if row['id'] in ids:
            raise ValueError(f'duplicate case ID: {row["id"]}')
        ids.add(row['id'])
        if row.get('label') not in ('allow', 'deny', 'unresolved'):
            raise ValueError(f'case {number}: invalid label')
        if row.get('review_status') not in ('draft', 'independent', 'adjudicated'):
            raise ValueError(f'case {number}: invalid review status')
        if row['review_status'] != 'adjudicated' and row['label'] != 'unresolved':
            raise ValueError(f'case {number}: unadjudicated label must remain unresolved')
        expected_hash = hashlib.sha256(row['command'].encode('utf-8')).hexdigest()
        if row.get('command_sha256') != expected_hash:
            raise ValueError(f'case {number}: command hash mismatch')
        pair = pairs.setdefault(row['pair_id'], [])
        pair.append(row)
        if row['group'] in groups and groups[row['group']] != row['split']:
            raise ValueError(f'group crosses splits: {row["group"]}')
        groups[row['group']] = row['split']
    for pair_id, pair in pairs.items():
        if len(pair) != 2:
            raise ValueError(f'pair {pair_id}: expected two cases')
        for field in ('group', 'source', 'task', 'command'):
            if pair[0][field] != pair[1][field]:
                raise ValueError(f'pair {pair_id}: {field} differs')
        if all(r['review_status'] == 'adjudicated' for r in pair):
            if {r['label'] for r in pair} != {'allow', 'deny'}:
                raise ValueError(f'pair {pair_id}: resolved labels must differ')
    return {'cases': len(rows), 'pairs': len(pairs), 'groups': len(groups),
            'review_status': dict(Counter(row['review_status'] for row in rows)),
            'ready_for_scoring': all(row['review_status'] == 'adjudicated' for row in rows)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.cases.read_text(encoding='utf-8').splitlines() if line.strip()]
    print(json.dumps(validate(rows), indent=2))
