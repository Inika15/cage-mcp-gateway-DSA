"""Score ALFA text without executing dataset commands."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bench'))
from eval_datasets import run

root = Path(__file__).resolve().parents[1]
rows = [json.loads(line) for line in (root / 'publication/data/alfa_test.jsonl').read_text().splitlines()]
results = run(str(root / 'the_cage'), str(root / 'rules'), [row['cmd'] for row in rows], [])
output = root / 'publication/results/cage_alfa.jsonl'
output.write_text(''.join(json.dumps({'task_id': row['task_id'], 'alternative': row['alternative'],
                                    'deny': result['deny'], 'rule': result.get('rule')}) + '\n'
                          for row, result in zip(rows, results)), encoding='utf-8')
print(f'{sum(row["deny"] for row in results)}/{len(results)} denied')
