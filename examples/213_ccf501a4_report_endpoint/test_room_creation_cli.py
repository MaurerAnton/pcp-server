#!/usr/bin/env python3
"""Exercise --allow-room-creation startup parsing and the 6bc8fb2 gate."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error

SERVER = Path(__file__).resolve().parent / "build/server"


def post(port, path, body, token=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            return e.code, {}


def register_user(port, username):
    status, body = post(port, "/_matrix/client/r0/register",
                        {"username": username, "password": "pw",
                         "device_id": "DEV"})
    assert status == 401, (status, body)
    session = body.get("session", "")
    assert session, body
    status, body = post(port, "/_matrix/client/r0/register",
                        {"username": username, "password": "pw",
                         "device_id": "DEV",
                         "auth": {"type": "m.login.dummy",
                                  "session": session}})
    assert status == 200, (status, body)
    return body["access_token"]


def start_server(directory, port, extra_args):
    command = [str(SERVER), "--port", str(port), "--data-dir", directory,
               *extra_args]
    return subprocess.Popen(command, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def wait_ready(process, port):
    for _ in range(100):
        assert process.poll() is None, process.returncode
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/_matrix/client/versions",
                timeout=1,
            ):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("startup timeout")


def run_case(extra_args, expect_status, label):
    with tempfile.TemporaryDirectory(prefix="209-room-",
                                     dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        process = start_server(directory, port, extra_args)
        try:
            wait_ready(process, port)
            token = register_user(port, "creator")
            status, body = post(port, "/_matrix/client/r0/createRoom",
                                {"name": "gated"}, token)
            assert status == expect_status, (label, status, body)
            if expect_status == 403:
                assert body.get("errcode") == "M_FORBIDDEN", body
                assert "disabled" in body.get("error", ""), body
            else:
                assert body.get("room_id", "").startswith("!"), body
            print(f"PASS {label}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


for args in [["--allow-room-creation"], ["--allow-room-creation", "maybe"]]:
    result = subprocess.run([str(SERVER), *args], capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 1, (args, result)
    assert "--allow-room-creation" in result.stderr
    print(f"PASS invalid args {args!r}")

run_case([], 200, "default allows room creation")
run_case(["--allow-room-creation", "true"], 200, "explicit true allows")
run_case(["--allow-room-creation", "false"], 403, "explicit false forbids")
run_case(["--no-allow-room-creation"], 403, "no-flag forbids")
print("ALL CLI CHECKS PASSED")
