#!/usr/bin/env python3
"""Exercise --ignored-signing-key parsing with isolated databases and ports."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

SERVER = Path(__file__).resolve().parent / "build/server"
EXTRA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef=="

for args in [["--ignored-signing-key"], ["--ignored-signing-key", ""],
             ["--ignored-signing-key", "not a key!"],
             ["--ignored-signing-key", "A" * 129]]:
    result = subprocess.run([str(SERVER), *args], capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 1, (args, result)
    assert "--ignored-signing-key" in result.stderr
    print(f"PASS invalid args {args!r}")

for extra in [[], ["--ignored-signing-key", EXTRA],
              ["--no-ignored-signing-keys"]]:
    with tempfile.TemporaryDirectory(prefix="d058dab-", dir="/tmp/opencode") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        command = [str(SERVER), "--port", str(port), "--data-dir", directory,
                   *extra]
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            ready = False
            for _ in range(100):
                assert process.poll() is None, (extra, process.returncode)
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/_matrix/client/versions", timeout=1
                    ) as response:
                        assert "versions" in json.load(response)
                        ready = True
                        break
                except OSError:
                    time.sleep(0.1)
            assert ready, f"startup timeout for {extra}"
            print(f"PASS startup {extra or ['default']}")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
print("ALL CLI CHECKS PASSED")
