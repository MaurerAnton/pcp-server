#!/usr/bin/env python3
"""Prove the 8472eff2 filename download route with an isolated server."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"
PAYLOAD = b"fake-bytes-for-filename-test"


def raw(port, method, path, body=None, token=None, ctype="application/octet-stream"):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=body, headers={"Content-Type": ctype}, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def api(port, method, path, body=None, token=None):
    status, raw_body, _ = raw(port, method, path,
                              json.dumps(body).encode() if body is not None else None,
                              token, "application/json")
    try:
        return status, json.loads(raw_body.decode() or "{}")
    except Exception:
        return status, {}


def register(port, username):
    status, body = api(port, "POST", "/_matrix/client/r0/register",
                       {"username": username, "password": "pw",
                        "device_id": "DEV"})
    assert status == 401, (status, body)
    status, body = api(
        port, "POST", "/_matrix/client/r0/register",
        {"username": username, "password": "pw", "device_id": "DEV",
         "auth": {"type": "m.login.dummy",
                  "session": body["session"]}})
    assert status == 200, (status, body)
    return body["access_token"]


with tempfile.TemporaryDirectory(prefix="274-", dir="/tmp/opencode") as directory:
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

        token = register(port, "uploader")
        status, body, _ = raw(
            port, "POST", "/_matrix/media/r0/upload?filename=orig.txt",
            PAYLOAD, token, "text/plain")
        assert status == 200, (status, body)
        mxc = json.loads(body.decode())["content_uri"]
        assert mxc.startswith("mxc://localhost/"), mxc
        media_id = mxc.split("/", 3)[3]

        # Plain download still works.
        status, data, _ = raw(
            port, "GET",
            f"/_matrix/media/r0/download/localhost/{media_id}", None, token)
        assert status == 200 and data == PAYLOAD, (status, data)

        # Filename download: same bytes, inline disposition with the name.
        status, data, headers = raw(
            port, "GET",
            f"/_matrix/media/r0/download/localhost/{media_id}/custom.txt")
        assert status == 200 and data == PAYLOAD, (status, data)
        ctype = {k.lower(): v for k, v in headers.items()}
        assert ctype.get("content-disposition") == "inline; filename=custom.txt", headers
        assert ctype.get("content-type", "").startswith("text/plain"), headers
        print("PASS filename download serves bytes with inline disposition")

        # Unknown media -> 404 exact shape.
        status, data, _ = raw(
            port, "GET",
            "/_matrix/media/r0/download/localhost/nonexistent/nope.txt")
        assert status == 404, status
        assert json.loads(data.decode())["errcode"] == "M_NOT_FOUND", data
        print("PASS unknown media 404s")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
print("ALL FILENAME CHECKS PASSED")
