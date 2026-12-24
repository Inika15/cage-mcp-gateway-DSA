"""Run three fixed development schedules with one head cancellation per burst."""
import json
import sys
from pathlib import Path

from dispatch_study import ROOT, digest, trial


if __name__ == '__main__':
    binary = ROOT / 'the_cage'
    passed = True
    with Path(sys.argv[1]).open('x') as out:
        for delay in (0, 500, 1000):
            row = trial(binary, 2000, 'cancel', delay, burst=True)
            row['binary_sha256'] = digest(binary)
            out.write(json.dumps(row) + '\n')
            out.flush()
            print(delay, row['outcome'])
            passed &= row['outcome'] == 'burst_verified'
    sys.exit(int(not passed))
