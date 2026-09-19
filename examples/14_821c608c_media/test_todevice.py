#!/usr/bin/env python3
"""Prove step-14 to-device messaging (b02c5689) with an isolated server."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"


def api(port, method, path, body=None, token=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"}, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def register(port, username, device):
    status, body = api(port, "POST", "/_matrix/client/r0/register",
                       {"username": username, "password": "pw",
                        "device_id": device})
    assert status == 200, (status, body)
    return body["access_token"], body["user_id"]


def login(port, username, device):
    status, body = api(port, "POST", "/_matrix/client/r0/login",
                       {"type": "m.login.password",
                        "identifier": {"type": "m.id.user",
                                      "user": username},
                        "password": "pw", "device_id": device})
    assert status == 200, (status, body)
    return body["access_token"]


def sync_events(port, token):
    status, body = api(port, "GET", "/_matrix/client/r0/sync", None, token)
    assert status == 200, (status, body)
    return body.get("to_device", {}).get("events", [])


with tempfile.TemporaryDirectory(prefix="14-todev-",
                                 dir="/tmp/opencode") as directory:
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

        stok, sender = register(port, "sender", "SENDERDEV")
        rtok, recipient = register(port, "recipient", "RDEV1")

        # Unauthenticated send rejected.
        status, _ = api(port, "PUT",
                        "/_matrix/client/r0/sendToDevice/m.test/t1",
                        {"messages": {}}, None)
        assert status == 401, status
        print("PASS unauthenticated send rejected")

        # Malformed bodies rejected.
        status, _ = api(port, "PUT",
                        "/_matrix/client/r0/sendToDevice/m.test/t1",
                        {"nope": 1}, stok)
        assert status == 400, status
        print("PASS malformed body rejected")

        # Unknown users/devices silently skipped, still 200.
        status, body = api(
            port, "PUT", "/_matrix/client/r0/sendToDevice/m.test/t1",
            {"messages": {"@ghost:localhost": {"D": {"a": 1}}}}, stok)
        assert status == 200 and body == {}, (status, body)
        print("PASS unknown recipients skipped")

        # Direct device send -> delivered once, then consumed.
        status, body = api(
            port, "PUT", "/_matrix/client/r0/sendToDevice/m.secret/t2",
            {"messages": {recipient: {"RDEV1": {"secret": "s3"}}}},
            stok)
        assert status == 200 and body == {}, (status, body)
        evs = sync_events(port, rtok)
        assert len(evs) == 1, evs
        assert evs[0]["type"] == "m.secret", evs
        assert evs[0]["sender"] == sender, evs
        assert evs[0]["content"] == {"secret": "s3"}, evs
        assert sync_events(port, rtok) == [], "consumed on first sync"
        print("PASS direct send delivered once with type/sender/content")

        # Star fan-out across the recipient's two devices.
        rtok2 = login(port, "recipient", "RDEV2")
        status, _ = api(
            port, "PUT", "/_matrix/client/r0/sendToDevice/m.note/t3",
            {"messages": {recipient: {"*": {"n": 7}}}}, stok)
        assert status == 200, status
        for t in (rtok, rtok2):
            evs = sync_events(port, t)
            assert len(evs) == 1 and evs[0]["content"] == {"n": 7}, evs
        print("PASS star fans out to every known device")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL TODEVICE CHECKS PASSED")
