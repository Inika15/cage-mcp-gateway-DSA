"""Development-only delivery study against an inert, independently logging child.

No dataset commands are loaded or executed. Linux/WSL monotonic clocks are shared
across these local processes. Results concern delivery, not downstream safety.
"""
import argparse
import hashlib
import http.client
import json
import platform
import random
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from quarantine_probe import free_port

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = Path(__file__).with_name('receipt_fixture.py')


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def assess(row):
    """Do not turn missing observation into successful prevention."""
    log = row['observer_records']
    receipts = [r for r in log if r['type'] == 'receipt']
    if not any(r['type'] == 'ready' for r in log):
        return 'unresolved'
    if row['cancel_status'] == 200 and receipts:
        return 'acknowledged_cancel_delivered'
    if row.get('error'):
        return 'unresolved'
    if not row['observation_complete'] or not any(r['type'] == 'eof' for r in log):
        return 'unresolved'
    if row['cancel_status'] not in (None, 200, 404):
        return 'unresolved'
    responses = row['responses']
    if len(responses) != 1 or responses[0]['message'].get('id') != 1:
        return 'unresolved'
    answer = responses[0]['message']
    if row['cancel_status'] == 200:
        return 'cancelled_without_receipt' if 'error' in answer else 'unresolved'
    if len(receipts) != 1 or receipts[0]['id'] != 1 or 'error' in answer:
        return 'unexpected_delivery_or_response'
    if receipts[0]['wire_sha256'] != row['wire_sha256']:
        return 'changed_request'
    if answer.get('result', {}).get('receipt_ns') != receipts[0]['time_ns']:
        return 'unresolved'
    if row['condition'] in ('held', 'cancel') and (
            receipts[0]['time_ns'] - row['sent_ns'] < row['hold_ms'] * 1_000_000):
        return 'early_delivery'
    return 'delivered'


def assess_burst(row):
    receipts = [r for r in row['observer_records'] if r['type'] == 'receipt']
    if row['cancel_status'] == 200 and any(r['id'] == 1 for r in receipts):
        return 'acknowledged_cancel_delivered'
    if (row['error'] or not row['observation_complete'] or row['cancel_status'] != 200
            or not row['observer_records'] or row['observer_records'][0]['type'] != 'ready'
            or row['observer_records'][-1]['type'] != 'eof'):
        return 'unresolved'
    expected = list(range(2, len(row['request_hashes']) + 1))
    replies = [r['message'] for r in row['responses']]
    if sorted(r['id'] for r in replies) != [1, *expected]:
        return 'unexpected_responses'
    answers = {r['id']: r for r in replies}
    if 'error' not in answers[1] or [r['id'] for r in receipts] != expected:
        return 'unexpected_delivery_or_response'
    for receipt in receipts:
        i = receipt['id']
        if (receipt['wire_sha256'] != row['request_hashes'][i - 1]
                or answers[i].get('result', {}).get('receipt_ns') != receipt['time_ns']):
            return 'unmatched_receipt'
    return 'burst_verified'


def trial(binary, hold_ms, condition, delay_ms=None, burst=False):
    row = {'condition': condition, 'hold_ms': hold_ms, 'cancel_delay_ms': delay_ms,
           'cancel_status': None, 'responses': [], 'observer_records': [],
           'observation_complete': False, 'error': None}
    process = stream = reader = worker = None
    with tempfile.TemporaryDirectory(prefix='cage-dispatch-') as temporary:
        log = Path(temporary) / 'receipts.jsonl'
        token, port = secrets.token_hex(24), free_port()
        child = [sys.executable, '-I', '-B', str(FIXTURE), str(log)]
        command = child if condition == 'direct' else [
            str(binary), '--stdio', '--quiet', '--hold-ms', str(hold_ms),
            '--ui', str(port), '--ui-token', token, '--', *child]
        message = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
            'name': 'fixture_passthrough' if condition == 'passthrough' else 'execute_command',
            'arguments': {'command': 'echo cage-observed-dispatch'}}}
        wire = (json.dumps(message) + '\n').encode()
        row['wire_sha256'] = hashlib.sha256(wire).hexdigest()
        if burst:
            wires = [wire]
            for i in range(2, 13):
                message['id'] = i
                message['params']['name'] = 'execute_command' if i % 2 else 'fixture_passthrough'
                wires.append((json.dumps(message) + '\n').encode())
            row['request_hashes'] = [hashlib.sha256(w).hexdigest() for w in wires]
            wire = b''.join(wires)
        with tempfile.TemporaryFile() as errors:
            try:
                process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, stderr=errors)

                def collect():
                    try:
                        for raw in process.stdout:
                            at = time.monotonic_ns()
                            row['responses'].append({'at_ns': at, 'message': json.loads(raw)})
                    except Exception as exc:
                        row['reader_error'] = str(exc)

                worker = threading.Thread(target=collect, daemon=True)
                worker.start()
                deadline = time.monotonic() + 5
                while not log.exists() or not log.stat().st_size:
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('Downstream recorder did not become ready')
                    time.sleep(.01)
                if condition != 'direct':
                    while True:
                        try:
                            stream = socket.create_connection(('127.0.0.1', port), timeout=5)
                            break
                        except ConnectionRefusedError:
                            if time.monotonic() > deadline:
                                raise
                            time.sleep(.01)
                    stream.sendall(('GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                                    f'Authorization: Bearer {token}\r\n\r\n').encode())
                    reader = stream.makefile('rb')
                    status = reader.readline()
                    if b' 200 ' not in status:
                        raise RuntimeError('Event stream rejected')
                    while reader.readline().strip():
                        pass
                row['sent_ns'] = time.monotonic_ns()
                process.stdin.write(wire)
                process.stdin.flush()
                if condition in ('held', 'cancel'):
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        raw = reader.readline()
                        if not raw:
                            raise RuntimeError('Event stream closed')
                        if raw.startswith(b'data: '):
                            event = json.loads(raw[6:])
                            if event.get('type') == 'hold':
                                row['hold_seen_ns'] = time.monotonic_ns()
                                row['hold_event'] = event
                                break
                    if 'hold_seen_ns' not in row:
                        raise RuntimeError('No hold observation')
                if condition == 'cancel':
                    time.sleep(delay_ms / 1000)
                    row['cancel_sent_ns'] = time.monotonic_ns()
                    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    try:
                        connection.request('POST', f'/api/cancel/{row["hold_event"]["id"]}',
                                           headers={'Authorization': 'Bearer ' + token, 'X-Cage': '1'})
                        response = connection.getresponse()
                        row['cancel_status'] = response.status
                        response.read()
                        row['cancel_answer_ns'] = time.monotonic_ns()
                    finally:
                        connection.close()
                # Keep the proxy alive past its hold even after an early error reply.
                end = max(row['sent_ns'] / 1e9 + hold_ms / 1000 + .25,
                          time.monotonic() + .25)
                time.sleep(max(0, end - time.monotonic()))
                deadline = time.monotonic() + 3
                while len(row['responses']) < (12 if burst else 1) and time.monotonic() < deadline:
                    time.sleep(.01)
                row['observation_end_ns'] = time.monotonic_ns()
            except Exception as exc:
                row['error'] = f'{type(exc).__name__}: {exc}'
            finally:
                if reader:
                    reader.close()
                if stream:
                    stream.close()
                if process:
                    try:
                        process.stdin.close()
                    except BrokenPipeError:
                        row['error'] = row['error'] or 'Child input closed unexpectedly'
                    try:
                        row['exit_code'] = process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                        row['error'] = row['error'] or 'Shutdown timeout'
                    if worker:
                        worker.join(timeout=2)
                    row['observation_complete'] = (row.get('exit_code') == 0 and
                                                  not worker.is_alive() and
                                                  not row.get('reader_error') and
                                                  'observation_end_ns' in row)
                    process.stdout.close()
                errors.seek(0)
                row['stderr'] = errors.read().decode(errors='replace')[-4000:]
        try:
            row['observer_records'] = records(log)
        except (ValueError, OSError) as exc:
            row['error'] = f'Observer log unreadable: {exc}'
        row['outcome'] = assess_burst(row) if burst else assess(row)
        receipts = [r for r in row['observer_records'] if r['type'] == 'receipt']
        if receipts and 'sent_ns' in row:
            row['receipt_latency_ms'] = (receipts[0]['time_ns'] - row['sent_ns']) / 1e6
        if row['responses'] and 'sent_ns' in row:
            row['response_latency_ms'] = (row['responses'][0]['at_ns'] - row['sent_ns']) / 1e6
        return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'the_cage')
    parser.add_argument('--hold-ms', type=int, default=2000)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if not 100 <= args.hold_ms <= 5000 or not 1 <= args.repeats <= 20:
        parser.error('hold must be 100..5000 ms; repeats must be 1..20')
    binary = args.binary.resolve()
    cells = [('direct', None), ('passthrough', None), ('held', None)] + [
        ('cancel', delay) for delay in (0, args.hold_ms // 2, args.hold_ms - 20,
                                      args.hold_ms, args.hold_ms + 20)]
    schedule = cells * args.repeats
    random.Random(1729).shuffle(schedule)
    metadata = {'schema': 'observed-dispatch-development-v1', 'seed': 1729,
                'platform': platform.platform(), 'python': sys.version,
                'binary_sha256': digest(binary), 'fixture_sha256': digest(FIXTURE),
                'runner_sha256': digest(__file__), 'hold_ms': args.hold_ms,
                'rules_sha256': {p.name: digest(p) for p in sorted((ROOT / 'rules').glob('*.txt'))},
                'reserved_final_split_opened': False, 'schedule': schedule,
                'scope': 'Inert child receipt; no shell execution or human response measured.'}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    failed = False
    with args.out.open('x', encoding='utf-8') as output:
        output.write(json.dumps({'metadata': metadata}) + '\n')
        output.flush()
        for index, (condition, delay) in enumerate(schedule):
            row = trial(binary, args.hold_ms, condition, delay)
            row['trial'] = index
            output.write(json.dumps(row) + '\n')
            output.flush()
            print(f'{index + 1}/{len(schedule)} {condition} {delay}: {row["outcome"]}', flush=True)
            failed |= row['outcome'] not in ('delivered', 'cancelled_without_receipt')
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
