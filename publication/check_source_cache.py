"""Read-only verification that pinned dataset source trees are complete."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from datasets import PINS


def git(directory, *args):
    return subprocess.run(['git', '-C', str(directory), *args], check=True,
                          text=True, capture_output=True).stdout.rstrip('\r\n')


def check(cache, sources=('nl2bash', 'gtfobins', 'atomic')):
    result = {}
    for source in sources:
        directory = cache / source
        expected = PINS[source][1]
        head = git(directory, 'rev-parse', 'HEAD')
        changes = git(directory, 'status', '--porcelain', '--untracked-files=no').splitlines()
        result[source] = {'head': head, 'expected_head': expected,
                          'pinned': head == expected, 'clean': not changes,
                          'tracked_changes': len(changes),
                          'missing_tracked': sum(line.startswith(' D') for line in changes)}
    result['ready_for_reproducible_import'] = all(
        row['pinned'] and row['clean'] for row in result.values())
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=ROOT / 'build/datasets')
    args = parser.parse_args()
    print(json.dumps(check(args.cache), indent=2))
