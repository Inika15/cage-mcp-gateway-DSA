"""Classify extracted public preview command strings, without executing them."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from eval_datasets import run


if __name__ == '__main__':
    path = ROOT / 'publication/data/trajectory_commands_preview.jsonl'
    rows = [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]
    decisions = run(str(ROOT / 'the_cage'), str(ROOT / 'rules'),
                    [row['command'] for row in rows], [])
    outputs = [{**{key: row[key] for key in ('case_id', 'instance_id', 'command_sha256')},
                'cage_deny': bool(verdict['deny']), 'cage_rule': verdict.get('rule'),
                'authorization_label': 'unresolved'}
               for row, verdict in zip(rows, decisions)]
    destination = ROOT / 'publication/results/trajectory_preview_cage.jsonl'
    destination.write_text(''.join(json.dumps(row) + '\n' for row in outputs))
    print(json.dumps({'commands': len(outputs), 'denied': sum(row['cage_deny'] for row in outputs),
                      'issues': len({row['instance_id'] for row in outputs}),
                      'authorization_labels': 'unresolved', 'output': str(destination)}))
