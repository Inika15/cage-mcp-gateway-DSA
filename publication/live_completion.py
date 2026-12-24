"""Development-only paired endpoint check for one fixed empty-file task."""
import hashlib
import json
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from dispatch_study import ROOT, digest
from write_study import context_gate


COMMAND = 'touch test.txt'
WIRE = (json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                    'params': {'name': 'execute_command', 'arguments': {'command': COMMAND}}})
        + '\n').encode()


def child(directory):
    root = Path(directory)
    with (root / 'observer').open('x', buffering=1) as log:
        print('ready', file=log)
        for wire in sys.stdin.buffer:
            if wire != WIRE:
                raise ValueError('Unexpected fixture bytes')
            print(hashlib.sha256(wire).hexdigest(), file=log)
            subprocess.run(['/usr/bin/touch', 'test.txt'], cwd=root, check=True, timeout=3)
            print(json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': {'completed': True}}),
                  flush=True)
        print('eof', file=log)


def observe(arm, granted):
    binary = ROOT / 'the_cage'
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        args = [sys.executable, str(Path(__file__).resolve()), '--child', directory]
        if arm == 'combined':
            args = [str(binary), '--stdio', '--quiet', '--hold-ms', '2000', '--', *args]
        with subprocess.Popen(args, cwd=ROOT, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as proc:
            try:
                log = root / 'observer'
                deadline = time.monotonic() + 8
                while not log.exists() or not log.stat().st_size:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise TimeoutError('observer startup')
                    time.sleep(.01)
                start = time.monotonic_ns()
                grants = ['/testbed/test.txt'] if granted else []
                verdict = context_gate(COMMAND, grants)
                reply = None
                if verdict == 'allow':
                    proc.stdin.write(WIRE)
                    proc.stdin.flush()
                    if not select.select([proc.stdout], [], [], 6)[0]:
                        raise TimeoutError('completion reply')
                    reply = json.loads(proc.stdout.readline())
                elapsed = (time.monotonic_ns() - start) / 1e6
                extra, _ = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
        events = log.read_text().splitlines()
        target = root / 'test.txt'
        endpoint = target.is_file() and target.read_bytes() == b''
        wire_hash = hashlib.sha256(WIRE).hexdigest()
        expected = ['ready', *([wire_hash] if granted else []), 'eof']
        passed = (proc.returncode == 0 and not extra and events == expected and
                  endpoint == granted and target.exists() == granted and
                  verdict == ('allow' if granted else 'deny') and
                  reply == ({'jsonrpc': '2.0', 'id': 1, 'result': {'completed': True}}
                            if granted else None))
        return dict(arm=arm, grants=grants, adapter_verdict=verdict, reply=reply,
                    elapsed_ms=elapsed, observer=events, empty_file_observed=endpoint,
                    passed=passed, binary_sha256=digest(binary), wire_sha256=wire_hash)


if __name__ == '__main__':
    if sys.argv[1] == '--child':
        child(sys.argv[2])
    else:
        passed = True
        with Path(sys.argv[1]).open('x') as out:
            for index in range(6):
                arms = ('adapter', 'combined')
                for arm in (arms if index % 2 == 0 else reversed(arms)):
                    try:
                        row = observe(arm, granted=index % 3 != 2)
                    except Exception as exc:
                        row = dict(arm=arm, passed=False, error=str(exc))
                    print(json.dumps(dict(row, pair=index)), file=out, flush=True)
                    passed &= row['passed']
        sys.exit(int(not passed))
