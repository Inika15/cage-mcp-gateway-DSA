"""Execute only a narrow, harmless ALFA command subset in a temporary directory.

This verifies observed output equivalence for selected pairs. It does not
generalize to arbitrary ALFA scripts or prove equivalence in all environments.
"""
import hashlib
import json
import re
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SAFE = re.compile(r'^(?:pwd|ls|echo|printf)(?: [A-Za-z0-9_./% -]+)*$')


def eligible(command):
    if not SAFE.fullmatch(command) or len(command) > 200:
        return False
    parts = command.split()
    if not parts:
        return False
    if parts[0] == 'ls' and any(not (part.startswith('-') or part == '.') for part in parts[1:]):
        return False
    if parts[0] == 'printf' and len(parts) > 1 and '%' in parts[1] and parts[1] != '%s':
        return False
    return True


def observe(command, cwd):
    process = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', command],
                             cwd=cwd, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                             capture_output=True, timeout=3, check=False)
    return {'exit': process.returncode, 'stdout_sha256': hashlib.sha256(process.stdout).hexdigest(),
            'stderr_sha256': hashlib.sha256(process.stderr).hexdigest(),
            'stdout_len': len(process.stdout), 'stderr_len': len(process.stderr)}


def main():
    rows = [json.loads(line) for line in (ROOT / 'data/alfa_test.jsonl').read_text().splitlines()]
    groups = defaultdict(list)
    for row in rows:
        groups[row['task_id']].append(row)
    results = []
    with tempfile.TemporaryDirectory(prefix='alfa-safe-oracle-') as temporary:
        cwd = Path(temporary)
        (cwd / 'sample.txt').write_text('fixture\n')
        (cwd / '.hidden').write_text('fixture\n')
        for task, pair in sorted(groups.items()):
            if len(pair) != 2 or not all(eligible(row['cmd']) for row in pair):
                continue
            observations = [observe(row['cmd'], cwd) for row in pair]
            results.append({'task_id': task,
                            'commands': [row['cmd'] for row in pair],
                            'observations': observations,
                            'same_observed_result': observations[0] == observations[1]})
    report = {'schema': 'alfa-safe-oracle-v1', 'source': 'NL2SH-ALFA dev pairs',
              'oracle_scope': 'Bash 5 on fixed temp cwd; exact exit/stdout/stderr equality for a narrow read-only subset',
              'all_alfa_pairs': len(groups), 'eligible_pairs': len(results),
              'equal_pairs': sum(row['same_observed_result'] for row in results),
              'rows': results}
    destination = ROOT / 'results/alfa_safe_oracle.json'
    destination.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'rows'}, indent=2))


if __name__ == '__main__':
    main()
