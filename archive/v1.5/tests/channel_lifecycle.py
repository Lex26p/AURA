#!/usr/bin/env python3
"""Verify AF_UNIX broker lifetime and a new endpoint for the same saved session."""
import argparse
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile


def run(binary, *args, code=0):
    result = subprocess.run([binary, *args], capture_output=True, timeout=12)
    if result.returncode != code:
        raise AssertionError(f"unexpected CLI status {result.returncode}, expected {code}")
    return result.stdout.decode("utf-8")


def start(binary, project):
    server = subprocess.Popen([binary, project, "ai-serve", "lifecycle"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(server.stdout, selectors.EVENT_READ)
            if not selector.select(10):
                raise TimeoutError("broker start timed out")
        hello = server.stdout.readline().decode("ascii").rstrip("\n")
        if not re.fullmatch(r"endpoint=ad14-[0-9a-f]{64}", hello):
            raise AssertionError("broker did not return an endpoint")
        return server, hello.removeprefix("endpoint=")
    except BaseException:
        stop(server)
        raise


def stop(server):
    if server.poll() is None:
        server.kill()  # SIGKILL deliberately skips application cleanup
    server.wait(timeout=10)
    server.stdout.close()
    server.stderr.close()


def main(binary, template):
    with tempfile.TemporaryDirectory(prefix="aura15-socket-") as temp:
        project = Path(temp) / "project"
        run(binary, project, "init-empty", template)
        run(binary, project, "session", "lifecycle", "test-client", "Exercise the local session channel")
        first, old_endpoint = start(binary, project)
        try:
            status = run(binary, "--ai", old_endpoint, "STATUS")
            if not status.startswith("status=DRAFT"):
                raise AssertionError("unexpected initial session state")
            if not run(binary, "--ai", old_endpoint, "GET").startswith("goal="):
                raise AssertionError("session context unavailable")
        finally:
            stop(first)
        if first.returncode != -9:
            raise AssertionError("first broker did not terminate by SIGKILL")
        print("PASS existing endpoint serves project context; broker terminated by SIGKILL")
        run(binary, "--ai", old_endpoint, "STATUS", code=1)
        print("PASS old endpoint closed when the broker process died")
        new, new_endpoint = start(binary, project)
        try:
            if new_endpoint == old_endpoint:
                raise AssertionError("restarted broker reused its capability")
            run(binary, "--ai", old_endpoint, "STATUS", code=1)
            if run(binary, "--ai", new_endpoint, "STATUS") != status:
                raise AssertionError("persisted development state differs")
            print("PASS same session reopens with a new endpoint; old endpoint stays closed")
        finally:
            stop(new)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("template", type=Path)
    args = parser.parse_args()
    os.environ.pop("AURA_CRASH", None)
    main(args.binary.resolve(), args.template.resolve())
