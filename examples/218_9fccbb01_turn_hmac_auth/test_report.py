#!/usr/bin/env python3
"""Prove the 50f931a2 /report validation with an isolated server."""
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


with tempfile.TemporaryDirectory(prefix="215-", dir="/tmp/opencode") as directory:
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

        # Unknown event -> 400 M_INVALID_PARAM.
        status, body = request(port, "POST", f"{base}/$nope",
                               {"score": -50, "reason": "spam"}, token)
        assert status == 400 and "Invalid Event ID" in body.get("error", ""), (status, body)
        print("PASS unknown event rejected")

        # Repaired score range: boundaries accepted, outside rejected.
        for score in (0, -1, -50, -100):
            status, _ = request(port, "POST", f"{base}/{event}",
                                {"score": score, "reason": "spam"}, token)
            assert status == 200, (score, status)
        for score in (1, 50, -101, -1000):
            status, body = request(port, "POST", f"{base}/{event}",
                                   {"score": score, "reason": "spam"}, token)
            assert status == 400, (score, status)
            assert "Invalid score, must be within 0 to -100" in body.get("error", ""), body
        print("PASS score range enforced")

        # New 250-char limit with the updated message.
        status, _ = request(port, "POST", f"{base}/{event}",
                            {"score": -50, "reason": "z" * 250}, token)
        assert status == 200, status
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -50, "reason": "z" * 251}, token)
        assert status == 400, (status, body)
        assert "250 characters or fewer" in body.get("error", ""), body
        print("PASS 250-char limit enforced")

        # Admin delivery with final markup: matrix.to links, escaped reason.
        admin = register(port, "boss")
        status, body = request(port, "POST",
                               "/_matrix/client/r0/createRoom",
                               {"room_alias_name": "admins"}, admin)
        assert status == 200, (status, body)
        admin_room = body["room_id"]
        evil = "<i>x</i>"
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -10, "reason": evil}, admin)
        assert status == 200 and body == {}, (status, body)
        status, body = request(
            port, "GET", "/_matrix/client/r0/sync", None, admin)
        assert status == 200, status
        notices = [ev for ev in body["rooms"]["join"][admin_room]
                   ["timeline"]["events"]
                   if ev.get("type") == "m.room.message" and
                   "Report received from" in ev.get("content", {}).get("body", "")]
        assert notices, "admin notice delivered"
        content = notices[-1]["content"]
        assert "\n\nEvent ID: " in content["body"], repr(content["body"])
        assert "\r\n" not in content["body"], repr(content["body"])
        formatted = content.get("formatted_body", "")
        assert "https://matrix.to/#/" in formatted, formatted
        assert "🔗" in formatted, formatted
        assert "&lt;i&gt;x&lt;/i&gt;" in formatted, formatted
        assert "</br>" not in formatted, formatted
        print("PASS admin notice uses final markup")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL REPORT CHECKS PASSED")
