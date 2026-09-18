#!/usr/bin/env python3
"""Prove rate-limit buckets follow the configured client-IP detection."""
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
from pathlib import Path

SERVER = Path(__file__).resolve().parent / "build/server"
LOGIN = {"type": "m.login.password",
         "identifier": {"type": "m.id.user", "user": "nobody"},
         "password": "wrong"}


def attempt(port, xff=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/_matrix/client/r0/login",
        data=json.dumps(LOGIN).encode(),
        headers={"Content-Type": "application/json"},
        method="POST")
    if xff is not None:
        req.add_header("X-Forwarded-For", xff)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def start(directory, port, extra, burst="3"):
    env = dict(os.environ, CONDUIT_RATE_LIMIT_TEST=burst)
    return subprocess.Popen(
        [str(SERVER), "--port", str(port), "--data-dir", directory, *extra],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


def ready(process, port):
    for _ in range(100):
        assert process.poll() is None, process.returncode
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{port}/_matrix/client/versions", timeout=1)
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("startup timeout")


def run(extra, label):
    with tempfile.TemporaryDirectory(prefix="47216ee-behav-",
                                     dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        proc = start(directory, port, extra)
        try:
            ready(proc, port)
            return port, proc
        except BaseException:
            proc.terminate()
            proc.wait()
            raise


# Case 1 (default header mode): same socket IP, no header -> shared bucket.
port, proc = run([], "default")
try:
    codes = [attempt(port) for _ in range(4)]
    assert codes[:3] == [403, 403, 403], codes
    assert codes[3] == 429, codes
    print("PASS shared bucket without header hits 429")
finally:
    proc.terminate()
    proc.wait()

# Case 2 (default header mode): distinct XFF -> distinct buckets, no 429.
port, proc = run([], "default")
try:
    codes = [attempt(port, f"10.9.0.{i}") for i in range(1, 6)]
    assert codes == [403] * 5, codes
    print("PASS distinct X-Forwarded-For values bypass shared limit")
finally:
    proc.terminate()
    proc.wait()

# Case 3 (socket mode): distinct XFF ignored -> shared bucket again.
port, proc = run(["--ip-detection", "socket"], "socket")
try:
    codes = [attempt(port, f"10.9.0.{i}") for i in range(1, 5)]
    assert codes[:3] == [403, 403, 403], codes
    assert codes[3] == 429, codes
    print("PASS socket mode ignores X-Forwarded-For (429 again)")
finally:
    proc.terminate()
    proc.wait()

print("ALL BEHAVIOR CHECKS PASSED")
