#!/usr/bin/env python3
"""End-to-end tests that drive the real `the_cage` binary (stdlib only)."""
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./the_cage"
HOLD_MS = 400
checks = 0


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


def call(id_, cmd, tool="execute_command"):
    return json.dumps({"jsonrpc": "2.0", "id": id_, "method": "tools/call",
                       "params": {"name": tool, "arguments": {("query" if tool == "sql_query" else "command"): cmd}}})


class Reader:
    def __init__(self, fd):
        self.fd, self.buf = fd, b""

    def line(self, timeout):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                return None
            r, _, _ = select.select([self.fd], [], [], left)
            if r:
                d = os.read(self.fd, 65536)
                if not d:
                    return None
                self.buf += d
        ln, self.buf = self.buf.split(b"\n", 1)
        return json.loads(ln)


def run(args, **kw):
    return subprocess.run([BIN] + args, capture_output=True, text=True, timeout=20, **kw)


def test_inspect_and_check():
    r = run(["--inspect", "rm -rf /"])
    check(r.returncode == 3 and "DENY" in r.stdout, "inspect denies rm -rf /")
    r = run(["--inspect", "rm -rf /tmp/build"])
    check(r.returncode == 0 and "ALLOW" in r.stdout, "inspect allows rm -rf /tmp/build")
    r = run(["--inspect", "c\"\"at /etc/sha\"\"dow"])
    check(r.returncode == 3, "inspect sees through quote obfuscation")
    r = run(["--inspect", "DROP TABLE users", "--sql"])
    check(r.returncode == 3, "inspect --sql denies DROP TABLE")
    r = run(["--check"])
    check(r.returncode == 0 and "patterns from 3 files" in r.stderr + r.stdout and "0 malformed" in r.stderr + r.stdout, "--check loads shipped rules")
    r = run(["--check", "--rules", "/nonexistent"])
    check(r.returncode != 0, "--check fails on a missing rules dir")
    r = run(["--version"])
    check(r.returncode == 0 and "the_cage" in r.stdout, "--version")
    r = run(["--bogus-flag"])
    check(r.returncode != 0, "unknown flag rejected")
    print("  inspect/check     OK")


def test_stdio_proxy():
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--hold-ms", str(HOLD_MS), "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    rd = Reader(p.stdout.fileno())
    try:
        # non-tool traffic passes immediately (no hold)
        init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        t0 = time.monotonic()
        p.stdin.write((init + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m and m.get("method") == "initialize", "initialize echoed by downstream")
        check(time.monotonic() - t0 < HOLD_MS / 1000.0, "non-tool message is not held")

        # benign tool call is held >= hold, then released
        t0 = time.monotonic()
        p.stdin.write((call(2, "ls -la /tmp") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        dt = (time.monotonic() - t0) * 1000
        check(m and m.get("id") == 2, "benign call released")
        check(HOLD_MS - 5 <= dt < HOLD_MS + 250, "hold ~%d ms (got %.1f)" % (HOLD_MS, dt))

        # malformed JSON gets a protocol error reply, not a crash
        p.stdin.write(b"{not json}\n"); p.stdin.flush()
        m = rd.line(5)
        check(m is not None and "error" in m, "malformed input answered with an error")

        # ordering: benign call then non-tool message => FIFO preserved
        p.stdin.write((call(10, "echo a") + "\n").encode())
        p.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}) + "\n").encode())
        p.stdin.flush()
        a, b = rd.line(5), rd.line(5)
        check(a and a.get("id") == 10 and b and b.get("method") == "notifications/cancelled",
              "FIFO order preserved across the hold")

        # (last: a critical hit quarantines the whole session)
        # malicious call: denied immediately with -32001, never reaches downstream
        t0 = time.monotonic()
        p.stdin.write((call(3, "r''m -rf /") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m and m.get("id") == 3 and m["error"]["code"] == -32001, "malicious call -> -32001")
        check("rm -rf" not in json.dumps(m), "denial text does not leak the rule")
        # nothing should arrive from downstream afterwards
        check(rd.line(HOLD_MS / 1000.0 + 0.4) is None, "denied call never forwarded")


    finally:
        p.stdin.close()
        try:
            rc = p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill(); rc = -999
    check(rc == 0, "clean exit on stdin EOF (rc=%s)" % rc)
    print("  stdio proxy       OK")


def test_sql_tool():
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--hold-ms", "200", "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    rd = Reader(p.stdout.fileno())
    try:
        p.stdin.write((call(1, "SELECT 1", "sql_query") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m and m.get("id") == 1 and "error" not in m, "sql SELECT released")
        p.stdin.write((call(2, "DROP TABLE users", "sql_query") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m and "error" in m and m["error"]["code"] == -32001, "sql DROP denied: %r" % (m,))
    finally:
        p.stdin.close(); p.wait(timeout=10)
    print("  sql tool          OK")


def test_quarantine_via_cli():
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--hold-ms", "200", "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    rd = Reader(p.stdout.fileno())
    try:
        p.stdin.write((call(1, "cat /etc/shadow") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m["error"]["code"] == -32001, "critical denied")
        p.stdin.write((call(2, "ls") + "\n").encode()); p.stdin.flush()
        m = rd.line(5)
        check(m["error"]["code"] == -32003, "session quarantined after a critical hit")
    finally:
        p.stdin.close(); p.wait(timeout=10)
    print("  quarantine        OK")


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    return port


AUTH_TOKEN = "tcp-test-token-0123456789abcd"


def handshake(tok=AUTH_TOKEN):
    return ('{"cage_auth":"%s"}\n' % tok).encode()


def drain(sock, wait):
    """Read until the peer closes or `wait` seconds pass. Returns (bytes, closed)."""
    buf, end = b"", time.monotonic() + wait
    while time.monotonic() < end:
        r, _, _ = select.select([sock], [], [], 0.05)
        if r:
            try:
                d = sock.recv(65536)
            except OSError:
                return buf, True
            if not d:
                return buf, True
            buf += d
    return buf, False


def start_tcp(extra=None, env=None):
    port = free_port()
    e = dict(os.environ); e.update(env or {})
    p = subprocess.Popen([BIN, "--listen", "127.0.0.1:%d" % port, "--quiet", "--hold-ms", "100"] + (extra or []),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close(); break
        except OSError:
            time.sleep(0.1)
    return p, port


def stop_tcp(p):
    p.send_signal(signal.SIGTERM)
    try:
        rc = p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill(); rc = -999
    return rc, p.stderr.read().decode(errors="replace")


def test_tcp_audit():
    p, port = start_tcp(["--listen-token", AUTH_TOKEN])
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        c.sendall(handshake() + (call(1, "cat /etc/shadow") + "\n").encode())
        rd = Reader(c.fileno())
        m = rd.line(5)
        check(m and m["error"]["code"] == -32001, "TCP: malicious denied after authenticating")
        c.close()
    finally:
        rc, _ = stop_tcp(p)
    check(rc == 0, "SIGTERM shuts down cleanly (rc=%s)" % rc)
    print("  tcp audit mode    OK")


def test_tcp_auth():
    p, port = start_tcp(["--listen-token", AUTH_TOKEN, "--auth-timeout-ms", "400"])
    try:
        def conn():
            return socket.create_connection(("127.0.0.1", port), timeout=2)
        attack = (call(1, "cat /etc/shadow") + "\n").encode()
        benign = (call(2, "ls") + "\n").encode()

        # no handshake: closed, and not a single byte of reply
        c = conn(); c.sendall(benign)
        data, closed = drain(c, 2)
        check(closed and data == b"", "command without handshake: closed silently")
        c.close()
        # wrong token / near misses / wrong shape
        for bad in (handshake("wrong-token-wrong-token-wrong"), handshake(AUTH_TOKEN[:-1]), handshake(AUTH_TOKEN + "x"),
                    handshake(AUTH_TOKEN.upper()), b'{"cage_auth":"' + AUTH_TOKEN.encode() + b'","x":1}\n',
                    b'{"cage_auth": "' + AUTH_TOKEN.encode() + b'"}\n',
                    b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n', b"[]\n"):
            c = conn(); c.sendall(bad + benign)
            data, closed = drain(c, 2)
            check(closed and data == b"", "bad handshake closed silently: %r" % bad[:40])
            c.close()
        # garbage and oversize before authenticating
        for junk in (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"\x00\x01\x02", b"{" + b"a" * 70000):
            c = conn()
            try:
                c.sendall(junk)
            except OSError:
                pass
            data, closed = drain(c, 2)
            check(closed and data == b"", "junk before handshake closed silently")
            c.close()
        # silence: closed by the deadline (400 ms configured)
        c = conn(); t0 = time.monotonic()
        data, closed = drain(c, 3)
        check(closed and data == b"" and time.monotonic() - t0 < 2.0, "silent connection closed by the deadline")
        c.close()
        # a slow trickle does not extend the deadline
        c = conn(); t0 = time.monotonic()
        try:
            for ch in handshake()[:-1]:
                c.sendall(bytes([ch])); time.sleep(0.05)
        except OSError:
            pass
        data, closed = drain(c, 3)
        check(closed and time.monotonic() - t0 < 2.5, "slow-trickle handshake is cut off at the deadline")
        c.close()

        # the right token works - also split across packets, and with the first command in the same write
        c = conn(); h = handshake()
        c.sendall(h[:7]); time.sleep(0.1); c.sendall(h[7:20]); time.sleep(0.1); c.sendall(h[20:] + attack)
        m = Reader(c.fileno()).line(5)
        check(m and m["error"]["code"] == -32001, "split handshake accepted, command inspected")
        c.close()
        c = conn(); c.sendall(handshake()); time.sleep(0.2); c.sendall(benign)
        data, closed = drain(c, 0.6)
        check(not closed, "authenticated connection stays open")
        c.close()
        # a second handshake line is just a message now, not a way to re-authenticate as someone else
        c = conn(); c.sendall(handshake() + handshake())
        m = Reader(c.fileno()).line(5)
        check(m is not None and "error" in m, "handshake after authentication is treated as an ordinary message")
        c.close()

        # a crowd of silent connections is capped; legitimate clients get in once the deadline passes
        crowd = [conn() for _ in range(14)]
        time.sleep(0.15)
        closed_now = sum(1 for k in crowd if drain(k, 0.05)[1])
        check(closed_now >= 14 - 8, "more than 8 simultaneous unauthenticated connections are refused (closed %d)" % closed_now)
        time.sleep(0.8)
        for k in crowd: k.close()
        c = conn(); c.sendall(handshake() + attack)
        m = Reader(c.fileno()).line(5)           # (this peer IP is already quarantined by now: -32003)
        check(m and m["error"]["code"] in (-32001, -32003), "legitimate client works after the crowd expires")
        c.close()
    finally:
        rc, err = stop_tcp(p)
    check(rc == 0, "clean exit (rc=%s)" % rc)
    check("failed authentication" in err, "failures are reported on exit")
    check(AUTH_TOKEN not in err, "the token is never written to the log")
    print("  tcp auth          OK")


def test_tcp_auth_modes():
    # generated token is printed, enforced, and works
    import re
    port = free_port()
    p = subprocess.Popen([BIN, "--listen", "127.0.0.1:%d" % port, "--hold-ms", "100"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        err, end = b"", time.monotonic() + 10
        while time.monotonic() < end and b"cage_auth" not in err:
            r, _, _ = select.select([p.stderr], [], [], 0.2)
            if r: err += os.read(p.stderr.fileno(), 4096)
        m = re.search(rb'cage_auth\S*?"?:\S*?"([0-9a-f]{32})"', err)
        check(m, "generated TCP token is printed: %r" % err[-200:])
        tok = m.group(1).decode()
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        c.sendall((call(1, "cat /etc/shadow") + "\n").encode())
        data, closed = drain(c, 2)
        check(closed and data == b"", "generated token is enforced")
        c.close()
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        c.sendall(handshake(tok) + (call(1, "cat /etc/shadow") + "\n").encode())
        mm = Reader(c.fileno()).line(5)
        check(mm and mm["error"]["code"] == -32001, "generated token works")
        c.close()
    finally:
        stop_tcp(p)

    # environment variable instead of argv (keeps the token out of `ps`)
    p, port = start_tcp(env={"CAGE_LISTEN_TOKEN": AUTH_TOKEN})
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        c.sendall(handshake() + (call(1, "cat /etc/shadow") + "\n").encode())
        mm = Reader(c.fileno()).line(5)
        check(mm and mm["error"]["code"] == -32001, "CAGE_LISTEN_TOKEN is honoured")
        c.close()
    finally:
        stop_tcp(p)

    # explicit opt-out: the old behaviour, loopback only
    p, port = start_tcp(["--no-auth"])
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=2)
        c.sendall((call(1, "cat /etc/shadow") + "\n").encode())
        mm = Reader(c.fileno()).line(5)
        check(mm and mm["error"]["code"] == -32001, "--no-auth: no handshake needed")
        c.close()
    finally:
        rc, err = stop_tcp(p)
    check("authentication disabled" in err or "--no-auth" in err, "--no-auth is announced in the log")

    # startup refusals
    for args in (["--listen", "0.0.0.0:0", "--no-auth"], ["--listen", "127.0.0.1:0", "--listen-token", "short"],
                 ["--listen", "127.0.0.1:0", "--listen-token", "bad token with spaces 0123"],
                 ["--listen", "127.0.0.1:0", "--listen-token", AUTH_TOKEN, "--no-auth"],
                 ["--listen", "127.0.0.1:0", "--auth-timeout-ms", "5"]):
        r = subprocess.run([BIN] + args, capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        check(r.returncode == 2, "startup refuses %r (rc=%d)" % (args, r.returncode))
    print("  tcp auth modes    OK")


def test_downstream_crash():
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--", "sh", "-c", "exit 0"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        rc = p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill(); rc = -999
    check(rc != -999, "proxy exits when the downstream child exits")
    print("  downstream exit   OK")


if __name__ == "__main__":
    print("THE_CAGE CLI tests (%s)" % BIN)
    test_inspect_and_check()
    test_stdio_proxy()
    test_sql_tool()
    test_quarantine_via_cli()
    test_tcp_audit()
    test_tcp_auth()
    test_tcp_auth_modes()
    test_downstream_crash()
    print("All %d checks passed." % checks)
