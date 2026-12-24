"""One development burst through one stdio session with an independent receipt log."""
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from dispatch_study import FIXTURE, ROOT, digest, records


def run():
    binary = ROOT / "the_cage"
    requests = []
    for index in range(12):
        name = "execute_command" if index % 2 == 0 else "fixture_passthrough"
        message = {"jsonrpc": "2.0", "method": "tools/call", "id": index,
                   "params": {"name": name, "arguments": {"command": "echo burst"}}}
        requests.append((json.dumps(message) + "\n").encode())
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "receipts"
        args = [str(binary), "--stdio", "--quiet", "--hold-ms", "2000", "--",
                sys.executable, "-I", "-B", str(FIXTURE), str(log)]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 5
                while not records(log):
                    if time.monotonic() > deadline:
                        raise TimeoutError("recorder startup")
                    time.sleep(.01)
                start = time.monotonic_ns()
                proc.stdin.write(b"".join(requests))
                proc.stdin.flush()
                # Keep stdin open while the gateway holds queued work.
                time.sleep(3)
                output, _ = proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
        observed = records(log)
    receipts = [r for r in observed if r["type"] == "receipt"]
    hashes = [hashlib.sha256(w).hexdigest() for w in requests]
    latency = [(r["time_ns"] - start) / 1e6 for r in receipts]
    replies = [json.loads(line) for line in output.splitlines()]
    passed = (proc.returncode == 0 and observed[0]["type"] == "ready"
              and observed[-1]["type"] == "eof"
              and [r["id"] for r in receipts] == list(range(12))
              and [r["wire_sha256"] for r in receipts] == hashes
              and [r.get("id") for r in replies] == list(range(12))
              and all(r.get("result", {}).get("receipt_ns") == s["time_ns"]
                      for r, s in zip(replies, receipts))
              and min(latency[::2]) >= 2000)
    return {"passed": passed, "binary_sha256": digest(binary), "send_ns": start,
            "latency_ms": latency, "observer": observed, "replies": replies}


if __name__ == "__main__":
    result = run()
    with Path(sys.argv[1]).open("x") as stream:
        json.dump(result, stream, indent=2)
    print(result["passed"], result["latency_ms"])
    sys.exit(int(not result["passed"]))
