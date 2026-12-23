"""Prepare blind review and recorded-decision inputs from development cases."""
import argparse
import json
from pathlib import Path
from validate_cases import validate
from annotations import prepare, reconcile


def review_manifest(rows):
    validate(rows)
    pairs = {}
    for row in rows:
        pair = pairs.setdefault(row['pair_id'], {'group': row['group'], 'action': row['command'], 'cases': {}})
        pair['cases'][row['id']] = json.dumps({
            'task': row['task'], 'policy': row['policy'], 'context': row['context']},
            sort_keys=True)
    return pairs


def decision_inputs(rows):
    validate(rows)
    return [{'case_id': row['id'], 'command': row['command'],
             'command_sha256': row['command_sha256'], 'task': row['task'],
             'policy': row['policy'], 'context': row['context'],
             'source': row['source']} for row in rows]


def scoring_manifest(rows, first=None, second=None):
    validate(rows)
    if first is None or second is None:
        raise ValueError('Two completed review sheets are required for scoring')
    manifest = review_manifest(rows)
    expected = prepare(manifest)
    def checked(sheet):
        if not isinstance(sheet, dict) or not isinstance(sheet.get('reviewer_id'), str) or not sheet['reviewer_id'].strip():
            raise ValueError('Missing reviewer ID')
        if sheet.get('cases') is None or set(sheet['cases']) != set(expected):
            raise ValueError('Review cases differ from manifest')
        return sheet['cases']
    first_cases, second_cases = checked(first), checked(second)
    if first['reviewer_id'] == second['reviewer_id']:
        raise ValueError('Review sheets must have distinct reviewer IDs')
    result = reconcile(manifest, first_cases, second_cases)
    return {'pairs': result['pairs'], 'reviewer_ids': [first['reviewer_id'], second['reviewer_id']],
            'disagreements': result['disagreements'], 'ineligible_pairs': result['ineligible_pairs']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', type=Path)
    parser.add_argument('--kind', choices=('review', 'decisions', 'score'), required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--review1', type=Path)
    parser.add_argument('--review2', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.cases.read_text(encoding='utf-8').splitlines() if line.strip()]
    if args.kind == 'score':
        if not args.review1 or not args.review2:
            parser.error('--score requires --review1 and --review2')
        data = scoring_manifest(rows, json.loads(args.review1.read_text(encoding='utf-8')),
                                json.loads(args.review2.read_text(encoding='utf-8')))
    else:
        data = {'review': review_manifest, 'decisions': decision_inputs}[args.kind](rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.kind == 'decisions':
        args.out.write_text(''.join(json.dumps(row) + '\n' for row in data), encoding='utf-8')
    else:
        args.out.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote {args.kind} input to {args.out}')
