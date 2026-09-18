#!/usr/bin/env python3
"""Prove the ee8e72f7 server ACL gates with an isolated server."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"
EVIL = "X-Matrix origin=evil.example,key=\"ed25519:abc\",sig=\"xyz\""
GOOD = "X-Matrix origin=good.example,key=\"ed25519:abc\",sig=\"xyz\""


def request(port, method, path, body=None, token=None, origin=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
        method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if origin is not None:
        # A second Authorization header would overwrite; federation callers
        # use X-Matrix while client callers use Bearer, never both.
        req.add_header("Authorization", origin)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode() or "{}"
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, {"_raw": raw}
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


with tempfile.TemporaryDirectory(prefix="269-", dir="/tmp/opencode") as directory:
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

        token = register(port, "creator")
        status, body = request(port, "POST",
                               "/_matrix/client/r0/createRoom", {}, token)
        assert status == 200, (status, body)
        room = body["room_id"]

        # Baseline message so the room has timeline content.
        status, body = request(
            port, "PUT",
            f"/_matrix/client/r0/rooms/{room}/send/m.room.message/m1",
            {"msgtype": "m.text", "body": "hello"}, token)
        assert status == 200, (status, body)

        # No ACL yet: attributed federation reads allowed.
        status, body = request(
            port, "GET", f"/_matrix/federation/v1/backfill/{room}",
            None, None, EVIL)
        assert status == 200, (status, body)
        print("PASS no ACL means allowed")

        # Install an ACL banning evil.example.
        status, body = request(
            port, "PUT",
            f"/_matrix/client/r0/rooms/{room}/state/m.room.server_acl",
            {"allow": ["*"], "deny": ["evil.example"]}, token)
        assert status == 200, (status, body)

        # Banned origin is denied on every gated route with the exact error.
        status, body = request(
            port, "GET", f"/_matrix/federation/v1/backfill/{room}",
            None, None, EVIL)
        assert status == 403, (status, body)
        assert body.get("errcode") == "M_FORBIDDEN", body
        assert body.get("error") == "Server was denied by ACL", body
        for path in (f"/_matrix/federation/v1/state_ids/{room}/$x",
                     f"/_matrix/federation/v1/make_join/{room}/@u:good.example",
                     f"/_matrix/federation/v1/send_join/{room}/@u:good.example"):
            status, body = request(port, "GET", path, None, None, EVIL)
            assert status == 403, (path, status, body)
            assert body.get("error") == "Server was denied by ACL", body
        print("PASS banned origin denied on room routes")

        # Unattributed and allowed origins still pass.
        for origin in (None, GOOD):
            status, _ = request(
                port, "GET", f"/_matrix/federation/v1/backfill/{room}",
                None, None, origin)
            assert status == 200, (origin, status)
        print("PASS unattributed and allowed origins pass")

        # /send: banned-origin PDUs are skipped, allowed ones appended.
        # The sender is the joined creator in both cases so only the origin
        # (the gated attribute) varies.
        creator_id = "@creator:localhost"
        def txn(origin, txnid, text):
            return {"origin": origin, "pdus": [{
                "type": "m.room.message", "room_id": room,
                "sender": creator_id,
                "content": {"msgtype": "m.text", "body": text}}],
                "txn_id": txnid}
        status, _ = request(port, "POST",
                            "/_matrix/federation/v1/send/t1",
                            txn("evil.example", "t1", "evil-words"),
                            None, EVIL)
        assert status == 200, status
        status, _ = request(port, "POST",
                            "/_matrix/federation/v1/send/t2",
                            txn("good.example", "t2", "good-words"),
                            None, GOOD)
        assert status == 200, status
        status, body = request(port, "GET", "/_matrix/client/r0/sync",
                               None, token)
        assert status == 200, status
        bodies = [ev.get("content", {}).get("body", "")
                  for ev in body["rooms"]["join"][room]["timeline"]["events"]]
        assert "good-words" in bodies, bodies
        assert "evil-words" not in bodies, bodies
        print("PASS banned-origin PDUs skipped, allowed appended")

        # make_join on an unknown room keeps the renamed 404 message.
        status, body = request(
            port, "GET", "/_matrix/federation/v1/make_join/"
            "!unknown:localhost/@u:good.example", None, None, GOOD)
        assert status == 404, (status, body)
        assert body.get("error") == "Room is unknown to this server.", body
        print("PASS unknown-room message renamed")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL ACL CHECKS PASSED")
