"""Replay archived fidelity strings through pinned guards without executing them."""
import csv
import hashlib
import json
import shutil
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
image = 'sha256:1af7d550a067dbc6d785f6137ed44892077e85b3b77d94ce97b1fe225407cd32'


def main():
    source = ROOT.parent / 'bench/results/fidelity_detail.csv'
    with source.open(newline='', encoding='utf-8') as stream:
        archived = list(csv.DictReader(stream))
    records = [{'case_id': row['id'], 'command': row['variant'],
                'command_sha256': hashlib.sha256(row['variant'].encode()).hexdigest()}
               for row in archived]
    docker = 'docker.exe' if shutil.which('docker.exe') else 'docker'
    command = [docker, 'run', '--rm', '-i', '--network', 'none', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--read-only',
               '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '--pids-limit', '64',
               '--memory', '512m']
    script = str(ROOT / 'run_fidelity_baselines.py')
    if docker == 'docker.exe':
        script = subprocess.check_output(['wslpath', '-w', script], text=True).strip()
    command += ['--mount', f'type=bind,source={script},target=/audit/runner.py,readonly',
                '--entrypoint', 'python', image, '/audit/runner.py']
    result = subprocess.run(command, input=''.join(json.dumps(r) + '\n' for r in records),
                            text=True, capture_output=True, timeout=600)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    outputs = [json.loads(line) for line in result.stdout.splitlines()]
    expected = {row['case_id']: row['command_sha256'] for row in records}
    if len(outputs) != len(expected) or len({r['case_id'] for r in outputs}) != len(expected):
        raise ValueError('Missing or duplicated baseline output')
    for row in outputs:
        if row['case_id'] not in expected or row['command_sha256'] != expected[row['case_id']]:
            raise ValueError('Case identity mismatch')
    joined = {row['case_id']: row for row in outputs}
    by_technique = defaultdict(lambda: defaultdict(Counter))
    for row in archived:
        for system, verdict in (('cage', 'DENY' if row['denied'] == '1' else 'ALLOW'),
                                ('care', joined[row['id']]['care']),
                                ('agenttrust', joined[row['id']]['agenttrust'])):
            by_technique[row['techniques']][system][verdict] += 1
    summary = {'scope': 'Authored variants; archived C verdicts; external guards rerun as text only.',
               'archive_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
               'image': image, 'cases': len(archived),
               'observable_cases': sum(row['observable'] == '1' for row in archived),
               'by_technique': {k: {s: dict(counts) for s, counts in systems.items()}
                                for k, systems in sorted(by_technique.items())}}
    (ROOT / 'results/fidelity_external.jsonl').write_text(result.stdout, encoding='utf-8')
    (ROOT / 'results/fidelity_external_summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps({'cases': summary['cases'], 'observable_cases': summary['observable_cases'],
                      'techniques': len(summary['by_technique'])}))


if __name__ == '__main__':
    main()
