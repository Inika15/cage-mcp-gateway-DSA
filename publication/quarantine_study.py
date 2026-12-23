"""Repeated controlled quarantine study; no command payload is executed."""
import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path
from quarantine_probe import trial


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 20:
        parser.error('repeats must be 1..20')
    schedule = [(cancel, delay) for _ in range(args.repeats)
                for cancel, delay in [(False, 0), (True, 0), (True, 1000), (True, 2200)]]
    random.Random(1729).shuffle(schedule)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as stream:
        for i, (cancel, delay) in enumerate(schedule):
            result = trial('./the_cage', 2000, cancel, delay)
            result['trial'] = i
            stream.write(json.dumps(result) + '\n')
            stream.flush()
            print(f'{i + 1}/{len(schedule)}: {result["result"]}', flush=True)
    print(json.dumps({'binary_sha256': hashlib.sha256(Path('the_cage').read_bytes()).hexdigest(),
                      'schedule_seed': 1729, 'trials': len(schedule), 'output': str(args.out)}))
