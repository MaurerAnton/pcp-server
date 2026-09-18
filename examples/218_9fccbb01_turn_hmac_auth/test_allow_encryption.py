#!/usr/bin/env python3
"""Prove the 636db8cf encryption gates with isolated servers."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"


def request(port, method, path, body=None, token=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
        method=method)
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
    status, body = request(port, "POST", "/_matrix/client/r0/register",
                           {"username": username, "password": "pw",
                            "device_id": "DEV"})
    assert status == 401, (status, body)
    session = body.get("session", "")
    assert session, body
    status, body = request(
        port, "POST", "/_matrix/client/r0/register",
        {"username": username, "password": "pw", "device_id": "DEV",
         "auth": {"type": "m.login.dummy", "session": session}})
    assert status == 200, (status, body)
    return body["access_token"]


def start(directory, port, extra):
    return subprocess.Popen(
        [str(SERVER), "--port", str(port), "--data-dir", directory, *extra],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_case(extra, expect_allowed, label):
    with tempfile.TemporaryDirectory(prefix="210-",
                                     dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        proc = start(directory, port, extra)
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
            token = register(port, "creator")
            status, body = request(
                port, "POST", "/_matrix/client/r0/createRoom", {}, token)
            assert status == 200, (status, body)
            room = body["room_id"]

            # Control: plain messages are never gated.
            status, _ = request(
                port, "PUT", f"/_matrix/client/r0/rooms/{room}/send/"
                "m.room.message/t1",
                {"msgtype": "m.text", "body": "hi"}, token)
            assert status == 200, ("control message", status)

            # Gate 1: m.room.encrypted message events.
            status, body = request(
                port, "PUT", f"/_matrix/client/r0/rooms/{room}/send/"
                "m.room.encrypted/t9", {"ciphertext": "x"}, token)
            # Gate 2: m.room.encryption state events.
            status2, body2 = request(
                port, "PUT", f"/_matrix/client/r0/rooms/{room}/state/"
                "m.room.encryption",
                {"algorithm": "m.megolm.v1.aes-sha2"}, token)
            if expect_allowed:
                assert status == 200, (label, status, body)
                assert status2 == 200, (label, status2, body2)
            else:
                assert status == 403, (label, status, body)
                assert body.get("errcode") == "M_FORBIDDEN", body
                assert "disabled" in body.get("error", ""), body
                assert status2 == 403, (label, status2, body2)
                assert body2.get("errcode") == "M_FORBIDDEN", body2
                assert "disabled" in body2.get("error", ""), body2
            print(f"PASS {label}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


for args in [["--allow-encryption"], ["--allow-encryption", "maybe"]]:
    result = subprocess.run([str(SERVER), *args], capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 1, (args, result)
    assert "--allow-encryption" in result.stderr
    print(f"PASS invalid args {args!r}")

run_case([], True, "default allows encryption")
run_case(["--allow-encryption", "true"], True, "explicit true allows")
run_case(["--allow-encryption", "false"], False, "explicit false forbids")
run_case(["--no-allow-encryption"], False, "no-flag forbids")
print("ALL ENCRYPTION CHECKS PASSED")
