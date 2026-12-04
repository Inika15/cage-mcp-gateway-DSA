#!/usr/bin/env python3
"""Tests for the dashboard backend (HTTP + SSE) against the real binary. Stdlib only."""
import http.client, json, os, select, socket, subprocess, sys, time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./the_cage"
checks = 0
TOKEN = "unit-test-token-0123456789abcdef"


def check(c, m):
    global checks
    checks += 1
    if not c:
        print("FAIL:", m); sys.exit(1)


def call(i, cmd):
    return (json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {
        "name": "execute_command", "arguments": {"command": cmd}}}) + "\n").encode()


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def req(port, method, path, headers=None, host=None, auth=True):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host} if host else {}
    if auth:
        h["Authorization"] = "Bearer " + TOKEN
    h.update(headers or {})
    c.putrequest(method, path, skip_host=bool(host))
    for k, v in h.items(): c.putheader(k, v)
    c.endheaders()
    r = c.getresponse(); body = r.read(); c.close()
    return r, body


def sse(port, seconds, want=None):
    """Read the SSE stream; return parsed (event, data) list."""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " + TOKEN.encode() + b"\r\n\r\n")
    buf, end, out = b"", time.monotonic() + seconds, []
    while time.monotonic() < end:
        r, _, _ = select.select([s], [], [], 0.1)
        if r:
            d = s.recv(65536)
            if not d: break
            buf += d
            if want and want(buf): break
    s.close()
    head, _, rest = buf.partition(b"\r\n\r\n")
    for blk in rest.decode().split("\n\n"):
        ev, data = "message", None
        for ln in blk.split("\n"):
            if ln.startswith("event: "): ev = ln[7:]
            if ln.startswith("data: "): data = json.loads(ln[6:])
        if data is not None: out.append((ev, data))
    return head.decode(), out


def main():
    port = free_port()
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--ui", str(port), "--ui-token", TOKEN, "--hold-ms", "1500", "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try: socket.create_connection(("127.0.0.1", port), timeout=1).close(); break
            except OSError: time.sleep(0.1)

        # ---- authentication ------------------------------------------------------
        for path in ("/", "/index.html", "/style.css", "/app.js", "/api/stats", "/events"):
            r, b = req(port, "GET", path, auth=False)
            check(r.status == 401 and b"authentication required" in b, "no credentials -> 401 for " + path)
        r, _ = req(port, "POST", "/api/cancel/1", {"X-Cage": "1"}, auth=False)
        check(r.status == 401, "cancel needs authentication too")
        for bad in ("Bearer wrong", "Bearer " + TOKEN[:-1], "Bearer " + TOKEN + "x", "Bearer", "Basic " + TOKEN, TOKEN):
            r, _ = req(port, "GET", "/api/stats", {"Authorization": bad}, auth=False)
            check(r.status == 401, "bad Authorization header refused: %r" % bad)
        r, _ = req(port, "GET", "/api/stats", {"Cookie": "cage_ui=nope"}, auth=False)
        check(r.status == 401, "wrong cookie refused")
        r, _ = req(port, "GET", "/api/stats", {"Cookie": "other=1; cage_ui=" + TOKEN + "x"}, auth=False)
        check(r.status == 401, "cookie with extra characters refused")
        r, _ = req(port, "GET", "/?token=wrong", auth=False)
        check(r.status == 401 and r.getheader("Set-Cookie") is None, "wrong login token sets no cookie")
        r, _ = req(port, "GET", "/?token=" + TOKEN + "x", auth=False)
        check(r.status == 401, "login token must match exactly")
        r, b = req(port, "GET", "/api/stats", {"Authorization": "Bearer " + TOKEN}, auth=False)
        check(r.status == 200, "bearer token accepted")
        r, _ = req(port, "GET", "/?token=" + TOKEN, auth=False)
        sc = r.getheader("Set-Cookie") or ""
        check(r.status == 302 and r.getheader("Location") == "/", "login link redirects to /")
        check(("cage_ui=" + TOKEN) in sc and "HttpOnly" in sc and "SameSite=Strict" in sc, "login cookie attributes: " + sc)
        ck = sc.split(";")[0]
        r, b = req(port, "GET", "/", {"Cookie": ck}, auth=False)
        check(r.status == 200 and b"<title>" in b, "cookie grants access to the page")
        r, _ = req(port, "GET", "/api/stats", {"Cookie": "a=b; " + ck + "; c=d"}, auth=False)
        check(r.status == 200, "cookie found among others")
        r, _ = req(port, "GET", "/api/stats", {"Authorization": "Bearer " + TOKEN}, host="evil.example", auth=False)
        check(r.status == 403, "valid token does not bypass the Host check")
        s = socket.create_connection(("127.0.0.1", port), timeout=5)    # unauthenticated event stream
        s.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        data = s.recv(4096); s.close()
        check(b" 401 " in data.split(b"\r\n")[0] and b"text/event-stream" not in data, "event stream refused without credentials")

        # static files: exactly three, with hardening headers
        for path, ct in (("/", "text/html"), ("/index.html", "text/html"), ("/style.css", "text/css"),
                         ("/app.js", "text/javascript")):
            r, b = req(port, "GET", path)
            check(r.status == 200 and r.getheader("Content-Type").startswith(ct) and len(b) > 100, "serve " + path)
        r, _ = req(port, "GET", "/")
        check("default-src 'self'" in r.getheader("Content-Security-Policy"), "CSP set")
        check(r.getheader("X-Content-Type-Options") == "nosniff", "nosniff set")
        for bad in ("/../../etc/passwd", "/%2e%2e/etc/passwd", "/src/main.c", "/ui/index.html", "/index.html/../x"):
            r, b = req(port, "GET", bad)
            check(r.status == 404 and b"root:" not in b, "no traversal / listing: " + bad)

        # DNS-rebinding guard and method handling
        r, _ = req(port, "GET", "/api/stats", host="evil.example")
        check(r.status == 403, "foreign Host refused")
        r, _ = req(port, "GET", "/api/stats", host="localhost:%d" % port)
        check(r.status == 200, "localhost Host accepted")
        r, _ = req(port, "GET", "/api/stats", host="127.0.0.1.evil.example")
        check(r.status == 403, "lookalike Host refused")
        r, _ = req(port, "DELETE", "/")
        check(r.status == 405, "unsupported method")
        r, b = req(port, "GET", "/api/stats")
        st = json.loads(b)
        check(st["held"] == 0 and st["release_early"] == 0, "stats json")

        # cancel needs the custom header, a numeric id, and an existing hold
        r, _ = req(port, "POST", "/api/cancel/1")
        check(r.status == 403, "cancel without X-Cage refused")
        r, _ = req(port, "POST", "/api/cancel/abc", {"X-Cage": "1"})
        check(r.status == 400, "cancel with bad id")
        r, _ = req(port, "POST", "/api/cancel/999999", {"X-Cage": "1"})
        check(r.status == 404, "cancel unknown id")
        r, _ = req(port, "GET", "/api/cancel/1")
        check(r.status != 200, "cancel is not reachable by GET")

        # malformed / hostile requests do not kill the server
        for junk in (b"\x00\x01\x02\r\n\r\n", b"GET\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"A" * 6000):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(junk)
            try: s.recv(4096)
            except OSError: pass
            s.close()
        r, _ = req(port, "GET", "/api/stats")
        check(r.status == 200, "server survives junk requests")

        # slow-loris: a half request is dropped after the deadline, not held forever
        s = socket.create_connection(("127.0.0.1", port), timeout=8)
        s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        t0 = time.monotonic()
        try: gone = s.recv(10) == b""
        except OSError: gone = True
        check(gone and time.monotonic() - t0 < 6, "slow request closed")
        s.close()

        # a flood of idle connections cannot starve the dashboard
        socks = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(40)]
        time.sleep(0.2)
        for s in socks: s.close()
        r, _ = req(port, "GET", "/api/stats")
        check(r.status == 200, "recovers after connection flood")

        # live events: a held command, then revoke it through the API
        p.stdin.write(call(1, "ls -la /tmp")); p.stdin.flush()
        time.sleep(0.2)
        head, evs = sse(port, 0.5)
        check("text/event-stream" in head, "SSE content type")
        kinds = [e for e in evs if e[0] == "hello"]
        check(kinds and kinds[0][1]["hold_ms"] == 1500 and "now" in kinds[0][1], "hello event")
        holds = [d for e, d in evs if e == "message" and d["type"] == "hold"]
        check(holds and holds[0]["cmd"] == "ls -la /tmp", "recent hold replayed to a new viewer")
        check(holds[0]["t"] <= kinds[0][1]["now"], "event time stamps share the hello clock")
        r, b = req(port, "POST", "/api/cancel/%d" % holds[0]["id"], {"X-Cage": "1"})
        check(r.status == 200 and json.loads(b)["ok"], "revoke held command")
        # the client gets an error reply, and the command never reaches the downstream
        fd = p.stdout.fileno(); buf = b""
        end = time.monotonic() + 2.5
        while time.monotonic() < end and b"\n" not in buf:
            r_, _, _ = select.select([fd], [], [], 0.1)
            if r_: buf += os.read(fd, 65536)
        m = json.loads(buf.split(b"\n")[0])
        check(m.get("id") == 1 and "error" in m, "revoked call answered with an error")
        time.sleep(1.8)
        check(b"ls -la" not in buf, "revoked command never forwarded")
        _, evs = sse(port, 0.4)
        drops = [d for e, d in evs if e == "message" and d["type"] == "drop" and d["id"] == holds[0]["id"]]
        check(drops, "drop event published for the revoked command")
        r, b = req(port, "GET", "/api/stats")
        check(json.loads(b)["dropped_cancelled"] == 1, "stats count the revocation")

        # hostile content is escaped, never injected into the JSON
        p.stdin.write(call(2, 'echo "q\\" \x01 é </script>')); p.stdin.flush()
        time.sleep(0.3)
        _, evs = sse(port, 0.4)
        check(any(e == "message" and d["type"] == "hold" and d["id"] != holds[0]["id"] for e, d in evs),
              "special characters survive as valid JSON")

        # a stalled viewer must not hold up the pipeline
        stalled = socket.create_connection(("127.0.0.1", port), timeout=5)
        stalled.sendall(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " + TOKEN.encode() + b"\r\n\r\n")
        for i in range(3, 9):
            p.stdin.write(call(i, "echo %d" % i)); p.stdin.flush()
        time.sleep(0.2)
        r, _ = req(port, "GET", "/api/stats")
        check(r.status == 200, "dashboard responsive with a non-reading viewer attached")
        stalled.close()
    finally:
        try: p.stdin.close()
        except OSError: pass
        try: rc = p.wait(timeout=15)
        except subprocess.TimeoutExpired: p.kill(); rc = -999
    if rc != 0: print(p.stderr.read().decode(errors="replace")[-6000:])
    check(rc == 0, "clean shutdown with dashboard running (rc=%s)" % rc)


def test_generated_token():
    import re
    port = free_port()
    p = subprocess.Popen([BIN, "--stdio", "--ui", str(port), "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        err, end = b"", time.monotonic() + 10
        while time.monotonic() < end and b"token=" not in err:
            r, _, _ = select.select([p.stderr], [], [], 0.2)
            if r: err += os.read(p.stderr.fileno(), 4096)
        m = re.search(rb"/\?token=([0-9a-f]{32})", err)
        check(m, "a generated token is printed at startup")
        tok = m.group(1).decode()
        r, _ = req(port, "GET", "/api/stats", auth=False)
        check(r.status == 401, "generated token is enforced")
        r, _ = req(port, "GET", "/api/stats", {"Authorization": "Bearer " + tok}, auth=False)
        check(r.status == 200, "generated token works")
    finally:
        p.stdin.close(); p.wait(timeout=15)
    # the dashboard can be switched off explicitly, and bad tokens are refused at startup
    port = free_port()
    p = subprocess.Popen([BIN, "--stdio", "--quiet", "--ui", str(port), "--no-auth", "--", "cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try: socket.create_connection(("127.0.0.1", port), timeout=1).close(); break
            except OSError: time.sleep(0.1)
        r, _ = req(port, "GET", "/api/stats", auth=False)
        check(r.status == 200, "--no-auth disables the check")
    finally:
        p.stdin.close(); p.wait(timeout=15)
    for bad in (["--ui-token", "short"], ["--ui-token", "has space in it 0123456789"], ["--ui-token", "x" * 129],
                ["--ui-token", TOKEN, "--no-auth"]):
        r = subprocess.run([BIN, "--stdio", "--ui", "0"] + bad + ["--", "cat"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        check(r.returncode == 2, "startup refuses %r" % bad)
    print("  auth options      OK")


if __name__ == "__main__":
    print("THE_CAGE dashboard backend tests (%s)" % BIN)
    main()
    test_generated_token()
    print("All %d checks passed." % checks)
