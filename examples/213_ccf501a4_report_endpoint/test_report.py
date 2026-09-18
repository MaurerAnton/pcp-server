#!/usr/bin/env python3
"""Prove the ccf501a4 /report endpoint with an isolated server."""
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


with tempfile.TemporaryDirectory(prefix="213-", dir="/tmp/opencode") as directory:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(
        [str(SERVER), "--port", str(port), "--data-dir", directory],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            assert proc.poll() is None, proc.returncode
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/_matrix/client/versions",
                    timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("startup timeout")

        token = register(port, "reporter")
        status, body = request(port, "POST",
                               "/_matrix/client/r0/createRoom", {}, token)
        assert status == 200, (status, body)
        room = body["room_id"]
        status, body = request(
            port, "PUT",
            f"/_matrix/client/r0/rooms/{room}/send/m.room.message/m1",
            {"msgtype": "m.text", "body": "reported!"}, token)
        assert status == 200, (status, body)
        event = body["event_id"]

        base = f"/_matrix/client/r0/rooms/{room}/report"

        # No token -> 401.
        status, _ = request(port, "POST", f"{base}/{event}",
                            {"score": -50, "reason": "spam"})
        assert status == 401, status
        print("PASS unauthenticated report rejected")

        # Unknown event -> 400 M_INVALID_PARAM.
        status, body = request(port, "POST", f"{base}/$nope",
                               {"score": -50, "reason": "spam"}, token)
        assert status == 400, (status, body)
        assert body.get("errcode") == "M_INVALID_PARAM", body
        assert "Invalid Event ID" in body.get("error", ""), body
        print("PASS unknown event rejected")

        # Overlong reason (>160 chars) -> 400.
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -50, "reason": "x" * 161}, token)
        assert status == 400, (status, body)
        assert "160 characters or fewer" in body.get("error", ""), body
        print("PASS overlong reason rejected")

        # 161 multibyte chars also rejected (chars, not bytes)...
        status, _ = request(port, "POST", f"{base}/{event}",
                            {"score": -50, "reason": "é" * 161}, token)
        assert status == 400, status
        # ...while 100 multibyte chars (200 bytes) are accepted.
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -50, "reason": "é" * 100}, token)
        assert status == 200, (status, body)
        print("PASS reason limit counts chars, not bytes")

        # Valid report -> 200 {} (no #admins room here: warn-and-drop path).
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -50, "reason": "spam"}, token)
        assert status == 200, (status, body)
        assert body == {}, body
        print("PASS valid report returns empty JSON")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL REPORT CHECKS PASSED")
