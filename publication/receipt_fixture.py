"""Fixed inert downstream fixture: record receipt, acknowledge; never execute input."""
import hashlib
import json
import sys
import time


def serve(path):
    # A ready record distinguishes an empty observation from an absent observer.
    with open(path, 'x', encoding='utf-8', buffering=1) as log:
        log.write(json.dumps({'type': 'ready', 'time_ns': time.monotonic_ns()}) + '\n')
        for raw in sys.stdin.buffer:
            received = time.monotonic_ns()
            message = json.loads(raw)
            record = {'type': 'receipt', 'id': message['id'], 'time_ns': received,
                      'wire_sha256': hashlib.sha256(raw).hexdigest()}
            log.write(json.dumps(record) + '\n')
            print(json.dumps({'jsonrpc': '2.0', 'id': message['id'],
                              'result': {'receipt_ns': received}}), flush=True)
        log.write(json.dumps({'type': 'eof', 'time_ns': time.monotonic_ns()}) + '\n')


if __name__ == '__main__':
    serve(sys.argv[1])
