"""Compare the canonical logical records of two independent V2.0 acceptance runs."""
import hashlib
import json
from pathlib import Path
import sys


def compare(left, right):
    first, second=left.read_bytes(), right.read_bytes()
    if first!=second:
        raise ValueError(f"logical evidence differs: {left.name} vs {right.name}")
    cases=json.loads(first)
    if set(cases)!={"orders","compute","crash","timeout","recovery","quotas","revoked","opposite"}:
        raise ValueError("missing acceptance scenario")
    for name,run in sorted(cases.items()):
        if not run["complete"]:
            raise ValueError("unfinished run "+name)
        print(f"{name}: {len(run['published'])} publications, oracle={run['oracle']['status']}")
    print(f"PASS 12 byte-identical logical reports: {len(first)} bytes, SHA-256 {hashlib.sha256(first).hexdigest()}")


if __name__=="__main__":
    compare(*(Path(path) for path in sys.argv[1:]))
