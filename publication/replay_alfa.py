"""Replay existing ALFA probes in the pinned, isolated baseline image."""
import json
import subprocess
import shutil
from pathlib import Path
from check_coverage import check

root = Path(__file__).resolve().parent
import argparse
import hashlib
image = 'sha256:1af7d550a067dbc6d785f6137ed44892077e85b3b77d94ce97b1fe225407cd32'
def replay(inputs):
    docker = 'docker.exe' if shutil.which('docker.exe') else 'docker'
    command = [docker, 'run', '--rm', '-i', '--network', 'none', '--cap-drop', 'ALL',
               '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs',
               '/tmp:rw,noexec,nosuid,size=32m', '--pids-limit', '64', '--memory', '512m']
    for name in ('run_external.py', 'case_identity.py'):
        source = str(root / name)
        if docker == 'docker.exe':
            source = subprocess.check_output(['wslpath', '-w', source], text=True).strip()
        command += ['--mount', f'type=bind,source={source},target=/audit/{name},readonly']
    command += ['--entrypoint', 'python', image, '/audit/run_external.py']
    result = subprocess.run(command, input=inputs, text=True, encoding='utf-8',
                            capture_output=True, timeout=600)
    if result.returncode:
        raise SystemExit(result.stderr or result.stdout)
    rows = [json.loads(line) for line in inputs.splitlines() if line.strip()]
    outputs = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    coverage = check(rows, outputs)
    return outputs, coverage

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--clean-dev', action='store_true')
    clean = parser.parse_args().clean_dev
    data = (root / ('data/clean_dev.jsonl' if clean else 'data/alfa_test.jsonl')).read_bytes()
    if clean and hashlib.sha256(data).hexdigest() != '99f2fc8bc321bc88b28ba69ced70f3590cf6663fb0576c872d412be2af893794':
        raise ValueError('Development cohort changed')
    inputs = data.decode('utf-8')
    outputs, coverage = replay(inputs)
    destination = root / ('results/external_clean_dev.jsonl' if clean else 'results/external_alfa_identified.jsonl')
    destination.write_text(''.join(json.dumps(row) + '\n' for row in outputs), encoding='utf-8')
    print(json.dumps({'image': image, 'coverage': coverage, 'output': str(destination)}))
