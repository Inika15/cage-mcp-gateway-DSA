"""Run only the synthetic development example through pinned baseline APIs."""
import json
import shutil
import subprocess
from pathlib import Path
from context_bridge import decision_inputs

root = Path(__file__).resolve().parent
rows = [json.loads(line) for line in (root / 'cases_example.jsonl').read_text(encoding='utf-8').splitlines()]
inputs = decision_inputs(rows)
docker = 'docker.exe' if shutil.which('docker.exe') else 'docker'
image = 'sha256:1af7d550a067dbc6d785f6137ed44892077e85b3b77d94ce97b1fe225407cd32'
command = [docker, 'run', '--rm', '-i', '--network', 'none', '--cap-drop', 'ALL',
           '--security-opt', 'no-new-privileges', '--read-only',
           '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m', '--pids-limit', '64',
           '--memory', '512m']
for filename in ('run_context_baselines.py', 'comparison_inputs.py'):
    source = str(root / filename)
    if docker == 'docker.exe':
        source = subprocess.check_output(['wslpath', '-w', source], text=True).strip()
    command += ['--mount', f'type=bind,source={source},target=/audit/{filename},readonly']
command += ['--entrypoint', 'python', image, '/audit/run_context_baselines.py']
result = subprocess.run(command, input=''.join(json.dumps(row) + '\n' for row in inputs),
                        text=True, encoding='utf-8', capture_output=True, timeout=120)
if result.returncode:
    raise SystemExit(result.stderr or result.stdout)
outputs = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
expected = {row['case_id']: row for row in inputs}
if len(outputs) != len(expected) or {row['case_id'] for row in outputs} != set(expected):
    raise ValueError('Incomplete synthetic replay')
for output in outputs:
    if output['command_sha256'] != expected[output['case_id']]['command_sha256']:
        raise ValueError('Synthetic replay command mismatch')
report = {'synthetic_only': True, 'image': image, 'results': outputs}
(root / 'results/context_input_audit.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
print(json.dumps(report, indent=2))
