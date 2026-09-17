#!/usr/bin/env python3
"""Black-box regression checks for Conduit 51245d3 startup failures.

Usage: python3 test_startup.py ./build/server
No third-party dependencies; every server is a directly owned child process.
"""
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


SERVER = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build/server").resolve()


def expect_failure(args, message):
    result = subprocess.run([str(SERVER), *args], capture_output=True,
                            text=True, timeout=15)
    assert result.returncode == 1, (args, result.returncode, result.stderr)
    assert message in result.stderr, (args, result.stderr)
    assert "terminate called" not in result.stderr, result.stderr
    print("[PASS]", args, "exit 1 with diagnostic")


def main():
    assert SERVER.is_file(), f"Build the server first: {SERVER}"
    with tempfile.TemporaryDirectory(prefix="step204-", dir="/tmp/opencode") as tmp:
        root = pathlib.Path(tmp)
        untouched = root / "invalid-config-must-not-create-db"
        for args in (["--port", "not-a-port"], ["--port", "18099junk"],
                     ["--port", "0"], ["--port", "65536"],
                     ["--data-dir", ""], ["--unknown"]):
            expect_failure(["--data-dir", str(untouched), *args],
                           "It looks like your config is invalid.")
        for option in ("--port", "--data-dir"):
            expect_failure([option], "Missing value for " + option)
        assert not untouched.exists(), "Invalid config must not initialize the DB"

        blocker = root / "regular-file"
        blocker.write_text("not a directory")
        for path in (blocker, blocker / "child"):
            expect_failure(["--data-dir", str(path)],
                           "Database folder couldn't be created")
        assert blocker.read_text() == "not a directory"

        # Use a fresh ephemeral port rather than the shared example harness port.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        db = root / "new" / "nested" / "database"
        with (root / "server.log").open("w+") as log:
            process = subprocess.Popen(
                [str(SERVER), "--port", str(port), "--data-dir", str(db)],
                stdout=log, stderr=log)
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        log.seek(0)
                        raise AssertionError(log.read())
                    try:
                        with opener.open(f"http://127.0.0.1:{port}/_matrix/client/versions",
                                         timeout=0.5) as response:
                            assert response.status == 200
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise AssertionError("Server did not become ready")
                assert db.is_dir()
                print("[PASS] missing nested database directory created; server ready")
                # An existing database locked by our child exercises engine-open
                # failure, independently of directory-creation failure.
                expect_failure(["--port", str(port), "--data-dir", str(db)],
                               "The database couldn't be loaded or created.")
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    print("ALL STARTUP TESTS PASSED")


if __name__ == "__main__":
    main()
