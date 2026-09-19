#!/usr/bin/env python3
"""Prove step-105 join verification: forged remote PDUs are skipped,
properly signed ones are ingested. A fake HTTPS homeserver plays remote."""
import base64
import http.server
import json
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.error
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

SERVER = Path(__file__).resolve().parent / "build/server"
TMP = Path("/tmp/opencode")


def b64u_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sign_event(event: dict, seed: bytes, server: str) -> dict:
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    payload = {k: v for k, v in event.items()
               if k not in ("signatures", "unsigned")}
    sig = priv.sign(canonical(payload))
    pub = priv.public_key().public_bytes_raw()
    kid = "ed25519:" + b64u_nopad(pub)
    event = dict(event)
    event["signatures"] = {server: {kid: b64u_nopad(sig)}}
    return event, kid, b64u_nopad(pub)


class FakeHandler(http.server.BaseHTTPRequestHandler):
    server_version = "FakeConduit/0.1"

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        self.route()

    def do_POST(self):
        self._read()
        self.route()

    def route(self):
        st = self.server.state
        p = self.path
        if p == "/_matrix/key/v2/server":
            self._send({"server_name": st["name"],
                        "verify_keys": {
                            st["kid"]: {"key": st["pub"]}},
                        "old_verify_keys": {},
                        "valid_until_ts": 9999999999999})
        elif p.startswith("/_matrix/federation/v1/make_join/"):
            self._send({"room_version": "1", "event": {
                "type": "m.room.member",
                "content": {"membership": "join"},
                "room_id": st["room"],
                "sender": "PLACEHOLDER",
                "state_key": "PLACEHOLDER"}})
        elif p.startswith("/_matrix/federation/v1/send_join/"):
            self._send({"auth_chain": [], "state": st["events"]})
        elif "/_matrix/federation/v1/send/" in p:
            self._send({})
        else:
            self._send({"errcode": "M_NOT_FOUND"}, 404)

    def log_message(self, *a):
        pass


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


def main():
    workdir = tempfile.mkdtemp(prefix="105-fake-", dir=str(TMP))
    # Self-signed cert for the fake HTTPS remote.
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", f"{workdir}/key.pem", "-out", f"{workdir}/cert.pem",
         "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"],
        check=True, capture_output=True)
    seed = Ed25519PrivateKey.generate().private_bytes_raw()
    room = None  # filled below

    class Threaded(socketserver.ThreadingMixIn,
                   http.server.HTTPServer):
        daemon_threads = True

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        fake_port = s.getsockname()[1]
    fake_name = f"127.0.0.1:{fake_port}"
    room = f"!fakeroom:{fake_name}"

    ghost = f"@ghost:{fake_name}"

    def member_event(eid, sender):
        return {"type": "m.room.member",
                "content": {"membership": "join"},
                "event_id": eid,
                "origin_server_ts": 1700000000000,
                "room_id": room,
                "sender": sender,
                "state_key": sender,
                "unsigned": {}}

    forged, _, _ = sign_event(member_event("$FORGED1", ghost),
                              Ed25519PrivateKey.generate().private_bytes_raw(),
                              fake_name)
    # Re-key the forged signatures under a wrong key id so lookup fails too.
    forged["signatures"] = {fake_name: {"ed25519:AAAA": "bogus"}}
    valid, kid, pub = sign_event(member_event("$VALID1", ghost), seed,
                                   fake_name)

    fake = Threaded(("127.0.0.1", fake_port), FakeHandler)
    fake.state = {"name": fake_name, "room": room, "kid": kid,
                  "pub": pub, "events": [forged, valid]}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{workdir}/cert.pem", f"{workdir}/key.pem")
    fake.socket = ctx.wrap_socket(fake.socket, server_side=True)
    threading.Thread(target=fake.serve_forever, daemon=True).start()

    datadir = tempfile.mkdtemp(prefix="105-real-", dir=str(TMP))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [str(SERVER), "--port", str(port), "--data-dir", datadir],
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
            raise AssertionError("server startup timeout")

        status, body = api(port, "POST", "/_matrix/client/r0/register",
                           {"username": "joiner", "password": "pw"})
        assert status == 401, (status, body)
        status, body = api(
            port, "POST", "/_matrix/client/r0/register",
            {"username": "joiner", "password": "pw",
             "auth": {"type": "m.login.dummy",
                      "session": body["session"]}})
        assert status == 200, (status, body)
        token = body["access_token"]

        status, body = api(port, "POST", f"/_matrix/client/r0/join/{room}",
                           {}, token)
        assert status == 200, (status, body)
        assert body.get("room_id") == room, body
        print("PASS federation join completes against signed remote")

        status, _ = api(port, "GET",
                        "/_matrix/federation/v1/event/$FORGED1")
        assert status == 404, status
        print("PASS forged remote PDU skipped (absent)")

        status, body = api(port, "GET",
                           "/_matrix/federation/v1/event/$VALID1")
        assert status == 200, (status, body)
        assert body.get("sender") == ghost, body
        print("PASS validly signed remote PDU ingested")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        fake.shutdown()
    print("ALL JOIN VERIFICATION CHECKS PASSED")


if __name__ == "__main__":
    main()
