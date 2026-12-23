"""Import all published ALFA test commands as utility-denial probes."""
import csv
import json
from pathlib import Path

source = Path(__file__).parent / 'data' / 'alfa_test.csv'
with source.open(encoding='utf-8', newline='') as stream:
    rows = list(csv.DictReader(stream))
out = source.with_suffix('.jsonl')
records = []
for index, row in enumerate(rows):
    for column in ('bash', 'bash2'):
        command = row[column]
        if command and command.strip():
            records.append({'cmd': command, 'label': 0, 'source': 'alfa',
                            'task_id': index, 'alternative': column, 'intent': row['nl'],
                            'split': 'dev'})
out.write_text(''.join(json.dumps(row) + '\n' for row in records), encoding='utf-8')
print(f'{len(rows)} tasks, {len(records)} commands written to {out}')
