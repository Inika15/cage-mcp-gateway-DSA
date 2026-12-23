"""Controlled hold/cancel timing probe using a harmless MCP command string."""
import argparse
import http.client
import json
import os
import select
import socket
import subprocess
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def line(fd, timeout):
    ready, _, _ = select.select([fd], [], [], timeout)
    if not ready:
        raise TimeoutError('No proxy response')
    return json.loads(os.read(fd, 65536).split(b'\n', 1)[0])


def trial(binary, hold_ms, cancel, cancel_delay_ms=0):
    port = free_port()
    token = 'quarantine-probe-local-only'
    process = subprocess.Popen([binary, '--stdio', '--quiet', '--hold-ms', str(hold_ms),
                                '--ui', str(port), '--ui-token', token, '--', 'cat'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stream = None
    try:
        for _ in range(50):
            try:
                stream = socket.create_connection(('127.0.0.1', port), timeout=.2)
                break
            except OSError:
                time.sleep(.02)
        if stream is None:
            raise RuntimeError('Dashboard did not start')
        stream.settimeout(3)
        stream.sendall(('GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                        f'Authorization: Bearer {token}\r\n\r\n').encode())
        reader = stream.makefile('rb')
        while reader.readline().strip():
            pass
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                   'params': {'name': 'execute_command', 'arguments': {'command': 'echo cage-probe'}}}
        start = time.monotonic()
        process.stdin.write((json.dumps(request) + '\n').encode())
        process.stdin.flush()
        event = None
        while time.monotonic() - start < 3:
            raw = reader.readline()
            if raw.startswith(b'data: '):
                value = json.loads(raw[6:])
                if value.get('type') == 'hold':
                    event = value
                    break
        if event is None:
            raise RuntimeError('No hold event')
        cancel_status = None
        if cancel:
            time.sleep(cancel_delay_ms / 1000)
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
            connection.request('POST', f'/api/cancel/{event["id"]}', headers={
                'Authorization': 'Bearer ' + token, 'X-Cage': '1'})
            response = connection.getresponse()
            cancel_status = response.status
            response.read()
            connection.close()
        answer = line(process.stdout.fileno(), 3)
        elapsed_ms = (time.monotonic() - start) * 1000
        accepted = cancel_status == 200
        if cancel and cancel_status not in (200, 404):
            raise RuntimeError('Unexpected cancel HTTP status')
        if answer.get('id') != 1 or (accepted and 'error' not in answer) or (
            not accepted and 'error' in answer):
            raise RuntimeError('Unexpected proxy outcome')
        if accepted:
            ready, _, _ = select.select([process.stdout.fileno()], [], [], hold_ms / 1000 + .1)
            if ready and os.read(process.stdout.fileno(), 65536):
                raise RuntimeError('Unexpected downstream response after cancellation')
        return {'hold_ms': hold_ms, 'cancel_requested': cancel,
                'cancel_delay_after_hold_event_ms': cancel_delay_ms,
                'cancel_http_status': cancel_status, 'result': 'cancelled' if accepted else 'released',
                'response_ms': round(elapsed_ms, 1), 'item_id': event['id']}
    finally:
        if stream:
            stream.close()
        if process.stdin:
            process.stdin.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='./the_cage')
    parser.add_argument('--hold-ms', type=int, default=400)
    args = parser.parse_args()
    if not 100 <= args.hold_ms <= 5000:
        parser.error('hold must be 100..5000 ms')
    print(json.dumps({'controlled_demo_only': True,
                      'trials': [trial(args.binary, args.hold_ms, False),
                                 trial(args.binary, args.hold_ms, True)]}, indent=2))
