#!/usr/bin/env python3
"""Prove the 1541b93f /report rendering with an isolated server."""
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


with tempfile.TemporaryDirectory(prefix="214-", dir="/tmp/opencode") as directory:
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

        # New 1000-char limit: 500 accepted, 1001 rejected.
        status, _ = request(port, "POST", f"{base}/{event}",
                            {"score": -50, "reason": "y" * 500}, token)
        assert status == 200, status
        status, body = request(port, "POST", f"{base}/{event}",
                               {"score": -50, "reason": "y" * 1001}, token)
        assert status == 400, (status, body)
        assert "1000 characters or fewer" in body.get("error", ""), body
        print("PASS 1000-char limit enforced")

        # Multibyte: 500 chars (1000 bytes) accepted.
        status, _ = request(port, "POST", f"{base}/{event}",
                            {"score": -50, "reason": "é" * 500}, token)
        assert status == 200, status
        print("PASS limit counts chars, not bytes")

        # Admin delivery: the admin-room creator reports; they are joined
        # to #admins so the notice lands (the invite body shape this base
        # parses is out of scope for this step).
        admin = register(port, "boss")
        status, body = request(port, "POST",
                               "/_matrix/client/r0/createRoom",
                               {"room_alias_name": "admins"}, admin)
        assert status == 200, (status, body)
        admin_room = body["room_id"]
        evil = "<b>naughty</b> & \"stuff\""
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
        assert "Report received from" in content["body"], content
        assert content.get("format") == "org.matrix.custom.html", content
        formatted = content.get("formatted_body", "")
        assert "&lt;b&gt;naughty&lt;/b&gt;" in formatted, formatted
        assert "&amp;" in formatted and "&quot;" in formatted, formatted
        assert "<b>naughty</b>" not in formatted, formatted
        assert "<b>naughty</b>" in content["body"], content
        print("PASS admin notice delivered with escaped HTML")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL REPORT CHECKS PASSED")
