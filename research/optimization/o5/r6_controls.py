"""Check the public R6 shutdown/ownership contract on the ordinary measured object."""
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from r6 import CC_FLAGS, HERE, LINK_FLAGS, REPORT, ROOT, sha


def main():
    pins = json.loads(REPORT.read_bytes())["build"]
    runtime = ROOT / "runtime"
    client = HERE / "r6_queue_contract.c"
    expected = ("ready shutdown InvalidGroup; empty shutdown OK; FIFO wrap; 4 DONE, 3 callbacks; "
                "provider bytes 8/4/0; second take AlreadyTaken; second free StaleResource")
    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    env.update(AURA_TASKS="4", AURA_WORKERS="1", LC_ALL="C")
    with TemporaryDirectory(prefix="aura-o5-r6-control-") as tmp:
        unit = Path(tmp)/"runtime.o"
        image = Path(tmp)/"control"
        subprocess.run(["cc", *CC_FLAGS, "-I", runtime, "-c", runtime/"concurrency.c", "-o", unit], check=True)
        runtime_hash = sha(unit.read_bytes())
        assert runtime_hash == pins["runtimeObjects"]["plain"]
        subprocess.run(["cc", *CC_FLAGS, "-I", runtime, client, unit, *LINK_FLAGS, "-o", image], check=True)
        for _ in range(2):
            proc = subprocess.run([image], env=env, check=True, timeout=15, capture_output=True, text=True)
            assert proc.stdout.splitlines() == [expected] and not proc.stderr
        receipt = {"runtimeObject":runtime_hash, "testSource":sha(client.read_bytes()), "elf":sha(image.read_bytes()),
                   "output":expected, "exit":proc.returncode, "workers":1, "taskSlots":4, "repetitions":2}
    (REPORT.parent/"o5-r6-controls.json").write_text(json.dumps(receipt, sort_keys=True)+"\n")
    print(expected)


if __name__ == "__main__":
    main()
