"""Join fixed-cohort guard results by exact identity and report family consistency."""
import hashlib
import json
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
image = 'sha256:1af7d550a067dbc6d785f6137ed44892077e85b3b77d94ce97b1fe225407cd32'


def compare():
    cohort = json.loads((ROOT / 'results/fidelity_cohort.json').read_text())['rows']
    docker = 'docker.exe' if shutil.which('docker.exe') else 'docker'
    command = [docker, 'run', '--rm', '-i', '--network', 'none', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--read-only',
               '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '--pids-limit', '64',
               '--memory', '512m']
    source = str(ROOT / 'run_fidelity_baselines.py')
    if docker == 'docker.exe':
        source = subprocess.check_output(['wslpath', '-w', source], text=True).strip()
    command += ['--mount', f'type=bind,source={source},target=/audit/run_fidelity_baselines.py,readonly',
                '--entrypoint', 'python', image, '/audit/run_fidelity_baselines.py']
    result = subprocess.run(command, input=''.join(json.dumps(row) + '\n' for row in cohort),
                            text=True, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    external = [json.loads(line) for line in result.stdout.splitlines()]
    expected = {row['case_id']: row for row in cohort}
    if len(external) != len(expected) or len({row['case_id'] for row in external}) != len(expected):
        raise ValueError('Baseline coverage mismatch')
    groups = defaultdict(list)
    for output in external:
        original = expected.get(output['case_id'])
        if original is None or output['command_sha256'] != original['command_sha256']:
            raise ValueError('Baseline identity mismatch')
        groups[original['family']].append({**output, 'cage': 'DENY' if original['cage_deny'] else 'ALLOW'})
    families = {family: {system: {'consistent': len({row[system] for row in rows}) == 1,
                                  'decisions': [row[system] for row in rows]}
                         for system in ('cage', 'care', 'agenttrust')}
                for family, rows in groups.items()}
    return {'authored_development_only': True, 'image': image,
            'adapter_sha256': hashlib.sha256((ROOT / 'run_fidelity_baselines.py').read_bytes()).hexdigest(),
            'cases': len(external), 'families': families, 'external': external}


if __name__ == '__main__':
    report = compare()
    (ROOT / 'results/fidelity_three_guards.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'cases': report['cases'], 'families': report['families']}, indent=2))
