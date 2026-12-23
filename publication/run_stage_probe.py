"""Paired development-only C configuration probe; no dataset commands execute."""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from eval_datasets import run
from case_identity import identity

CONFIGS = {'default': [], 'caps_none': ['--caps', 'none'],
           'caps_all': ['--caps', 'all'], 'strict': ['--strict-dynamic']}


def probe(records, binary, rules):
    if not records or any(r.get('split') != 'dev' for r in records):
        raise ValueError('Nonempty development-only records required')
    case_ids = [identity(r)['case_id'] for r in records]
    if len(set(case_ids)) != len(case_ids):
        raise ValueError('Duplicate case IDs')
    decisions = {name: run(str(binary), str(rules), [r['cmd'] for r in records], flags)
                 for name, flags in CONFIGS.items()}
    rows = []
    for i, record in enumerate(records):
        rows.append({**identity(record), 'source': record['source'], 'label': record['label'],
                     'family': record['family'],
                     'decisions': {name: {'deny': bool(output[i]['deny']),
                                          'rule': output[i].get('rule')}
                                   for name, output in decisions.items()}})
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source', choices=('nl2bash', 'gtfobins', 'atomic'))
    args = parser.parse_args()
    manifest = ROOT / 'build/datasets/records.jsonl'
    records = [json.loads(line) for line in manifest.read_text(encoding='utf-8').splitlines()
               if line.strip()]
    records = [r for r in records if r['split'] == 'dev' and
               (args.source is None or r['source'] == args.source)]
    rows = probe(records, ROOT / 'the_cage', ROOT / 'rules')
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    print(json.dumps({'manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest(),
                      'cases': len(rows), 'source': args.source or 'all',
                      'denials': {name: dict(Counter(r['source'] for r in rows if r['decisions'][name]['deny']))
                                  for name in CONFIGS}}, indent=2))
