"""Read-only provenance audit of the existing dev/test import; never score cases."""
import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path


def audit(path):
    raw = Path(path).read_bytes()
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if any(row.get('split') not in ('dev', 'test') for row in rows):
        raise ValueError('Only existing dev/test imports are supported; no final cohort.')
    ids = Counter(row['id'] for row in rows)
    families = defaultdict(set)
    commands = defaultdict(set)
    for row in rows:
        families[row['split']].add(row['family'])
        commands[row['split']].add(row['cmd'])
    return {
        'input': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
        'total': len(rows),
        'source_split_counts': dict(sorted(Counter(
            row['source'] + '/' + row['split'] for row in rows).items())),
        'split_counts': dict(Counter(row['split'] for row in rows)),
        'duplicate_id_count': sum(n - 1 for n in ids.values()),
        'duplicate_command_count': len(rows) - len({r['cmd'] for r in rows}),
        'dev_test_shared_family_count': len(families['dev'] & families['test']),
        'dev_test_shared_exact_command_count': len(commands['dev'] & commands['test']),
        'family_split_disagreements': sum(r.get('fam_split') != r['split'] for r in rows),
        'scope': 'Inventory only. No command execution or final-split evaluation.',
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    # Fixed input prevents accidentally selecting the reserved cohort.
    result = audit(Path('build/datasets/records.jsonl'))
    Path(args.out).write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))
