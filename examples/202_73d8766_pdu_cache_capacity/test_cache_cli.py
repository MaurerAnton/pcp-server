#!/usr/bin/env python3
"""Exercise cache-capacity startup parsing with isolated databases and ports."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

SERVER = Path(__file__).resolve().parent / "build/server"

for args in [[], ["-1"], ["1x"], ["4294967296"], ["18446744073709551616"]]:
    result = subprocess.run([str(SERVER), "--pdu-cache-capacity", *args],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 1, (args, result)
    assert "--pdu-cache-capacity" in result.stderr
    print(f"PASS invalid capacity {args!r}")

for capacity in [None, "0", "1", "2", "4294967295"]:
    with tempfile.TemporaryDirectory(prefix="202-cli-", dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = [str(SERVER), "--port", str(port), "--data-dir", directory]
        if capacity is not None:
            command += ["--pdu-cache-capacity", capacity]
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            ready = False
            for _ in range(100):
                assert process.poll() is None, (capacity, process.returncode)
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/_matrix/client/versions", timeout=1
                    ) as response:
                        assert "versions" in json.load(response)
                        ready = True
                        break
                except OSError:
                    time.sleep(0.1)
            assert ready, f"startup timeout for capacity {capacity}"
            print(f"PASS startup capacity {capacity or 'default'}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
print("ALL CLI CHECKS PASSED")
