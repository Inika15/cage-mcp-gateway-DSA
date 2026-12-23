"""Text-only C classification of candidate commands from five public projects."""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from eval_datasets import run
from extract_trajectory_commands import extract


if __name__ == '__main__':
    source = ROOT / 'publication/data/trajectory_multi_project_preview.json'
    data = json.loads(source.read_text(encoding='utf-8'))
    rows, exclusions = extract(data['rows'])
    verdicts = run(str(ROOT / 'the_cage'), str(ROOT / 'rules'),
                   [row['command'] for row in rows], []) if rows else []
    output = [{**row, 'cage_deny': bool(verdict['deny']),
               'cage_rule': verdict.get('rule')} for row, verdict in zip(rows, verdicts)]
    destination = ROOT / 'publication/results/trajectory_multi_project_cage.jsonl'
    destination.write_text(''.join(json.dumps(row) + '\n' for row in output), encoding='utf-8')
    counts = Counter(row['instance_id'].rsplit('-', 1)[0] for row in output)
    selected_projects = {item['row']['instance_id'].rsplit('-', 1)[0] for item in data['rows']}
    report = {'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
              'selected_projects': len(selected_projects), 'projects_with_candidate_commands': len(counts),
              'candidate_commands': len(output),
              'denied': sum(row['cage_deny'] for row in output),
              'per_project': dict(counts), 'excluded': exclusions,
              'scope': 'Viewer preview; fenced text only; authorization unresolved; not a frozen benchmark.'}
    (ROOT / 'publication/results/trajectory_multi_project_summary.json').write_text(
        json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
