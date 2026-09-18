#!/usr/bin/env python3
"""Prove the 109892b4 settings + 9fccbb01 HMAC TURN auth (isolated servers)."""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"
PATH = "/_matrix/client/r0/voip/turnServer"
SECRET = "s3cr3t-turn-key"


def get(port, token=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{PATH}", method="GET")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except Exception:
            return e.code, {}


def register(port, username):
    data = json.dumps({"username": username, "password": "pw",
                       "device_id": "DEV"}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/_matrix/client/r0/register", data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5)
        raise AssertionError("expected 401 challenge")
    except urllib.error.HTTPError as e:
        assert e.code == 401, e.code
        challenge = json.loads(e.read().decode())
    body = json.dumps({"username": username, "password": "pw",
                       "device_id": "DEV",
                       "auth": {"type": "m.login.dummy",
                                "session": challenge["session"]}}).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/_matrix/client/r0/register", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200, r.status
        loaded = json.load(r)
        return loaded["access_token"], loaded["user_id"]


def run_case(extra, check, label):
    with tempfile.TemporaryDirectory(prefix="218-",
                                     dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        proc = subprocess.Popen(
            [str(SERVER), "--port", str(port), "--data-dir", directory,
             *extra],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                assert proc.poll() is None, (extra, proc.returncode)
                try:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/_matrix/client/versions",
                        timeout=1)
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError(f"startup timeout {extra}")
            status, _ = get(port)
            assert status == 401, ("no token", status)
            token, user_id = register(port, "turnuser")
            status, body = get(port, token)
            assert status == 200, (status, body)
            check(body, user_id)
            print(f"PASS {label}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def check_default(body, _user):
    assert body == {"username": "", "password": "", "uris": [],
                    "ttl": 86400}, body


def check_configured(body, _user):
    assert body == {"username": "alice", "password": "s3cret",
                    "uris": ["turn:example.org:3478",
                             "turns:example.org:5349"],
                    "ttl": 300}, body


def check_hmac(body, user_id):
    assert body["uris"] == ["turn:example.org:3478"], body
    assert body["ttl"] == 600, body
    expiry_str, sep, name = body["username"].partition(":")
    assert sep == ":" and name == user_id, body
    expiry = int(expiry_str)
    now = int(time.time())
    assert now + 600 - 30 <= expiry <= now + 600 + 30, (expiry, now)
    expected = base64.b64encode(
        hmac.new(SECRET.encode(), body["username"].encode(),
                 hashlib.sha1).digest()).decode()
    assert body["password"] == expected, body


run_case([], check_default, "default empty TURN config")
run_case(["--turn-username", "alice", "--turn-password", "s3cret",
          "--turn-uris", "turn:example.org:3478,turns:example.org:5349",
          "--turn-ttl", "300"], check_configured, "configured TURN served")
run_case(["--turn-secret", SECRET, "--turn-ttl", "600",
          "--turn-uris", "turn:example.org:3478"],
         check_hmac, "HMAC credentials match independent computation")

result = subprocess.run([str(SERVER), "--turn-ttl", "bogus"],
                        capture_output=True, text=True, timeout=10)
assert result.returncode == 1, result
assert "--turn-ttl" in result.stderr
print("PASS invalid --turn-ttl exits 1")
print("ALL TURN CHECKS PASSED")
