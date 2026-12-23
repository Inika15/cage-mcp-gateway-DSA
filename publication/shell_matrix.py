"""Run the fixed argv observation fixtures across available shells."""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

FIXTURES = {
    'quoted_space': ("'a b'", [b'a b']),
    'empty_argument': ("'' 'a b'", [b'', b'a b']),
    'substitution': ('$(printf x) y', [b'x', b'y']),
    'escaped_space': (r'a\ b', [b'a b']),
}


def observe(shell, text):
    command = 'set -- ' + text + '; printf "%s\\0" "$@"'
    result = subprocess.run([shell, '-c', command], capture_output=True, check=True,
                            timeout=5, env={'PATH': os.defpath, 'LC_ALL': 'C'})
    if result.stderr or not result.stdout.endswith(b'\0'):
        raise ValueError('invalid observation')
    return result.stdout[:-1].split(b'\0')


def run(shells):
    report = {'python': sys.version.split()[0], 'shells': {}, 'unsupported': {}}
    for shell in shells:
        path = shutil.which(shell) or (shell if Path(shell).exists() else None)
        if not path:
            report['unsupported'][shell] = 'not installed'
            continue
        try:
            report['shells'][path] = {
                name: {'argv': [arg.decode('utf-8') for arg in observe(path, source)],
                       'matches_expected': observe(path, source) == expected}
                for name, (source, expected) in FIXTURES.items()}
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            report['unsupported'][path] = type(error).__name__ + ': ' + str(error)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shell', action='append', default=['bash', 'dash', 'zsh', 'pwsh'])
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    output = json.dumps(run(args.shell), indent=2) + '\n'
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(output, encoding='utf-8')
    print(output, end='')
