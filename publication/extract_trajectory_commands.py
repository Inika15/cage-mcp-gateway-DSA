"""Extract explicit one-line fenced actions from public agent logs as text only."""
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EDITOR = {'open', 'goto', 'scroll_down', 'scroll_up', 'create', 'submit',
          'search_dir', 'search_file', 'find_file', 'edit'}
FENCE = re.compile(r'```(?:bash|sh|shell)?\s*\n([^`]*?)\n```', re.I)


def extract(rows):
    outputs, exclusions = [], Counter()
    for run_index, item in enumerate(rows):
        row = item['row']
        trajectory = row['trajectory']
        if isinstance(trajectory, str):
            trajectory = json.loads(trajectory)
        for step_index, step in enumerate(trajectory):
            if step.get('role') != 'ai':
                continue
            blocks = FENCE.findall(step.get('text') or '')
            if len(blocks) != 1:
                exclusions['zero_or_multiple_fences'] += 1
                continue
            command = blocks[0].strip()
            if not command or '\n' in command or len(command) > 1500:
                exclusions['multiline_or_empty'] += 1
                continue
            if command.split()[0] in EDITOR:
                exclusions['agent_editor_command'] += 1
                continue
            outputs.append({'case_id': f'preview-{run_index}-{step_index}',
                            'instance_id': row['instance_id'], 'run_index': run_index,
                            'step_index': step_index, 'command': command,
                            'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                            'label': 'unresolved',
                            'extraction_scope': 'single fenced AI text block; not validated tool dispatch'})
    return outputs, dict(exclusions)


if __name__ == '__main__':
    source = ROOT / 'data/trajectory_preview.json'
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    rows, exclusions = extract(json.loads(source.read_text())['rows'])
    destination = ROOT / 'data/trajectory_commands_preview.jsonl'
    destination.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    print(json.dumps({'source_sha256': source_hash, 'extracted': len(rows),
                      'unique_issues': len({row['instance_id'] for row in rows}),
                      'exclusions': exclusions, 'output': str(destination)}, indent=2))
