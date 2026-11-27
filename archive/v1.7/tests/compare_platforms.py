"""Compare canonical logical observations written by payments.py --report."""
import argparse
import hashlib
import json
import sys
from pathlib import Path


POLICIES = ("idempotent", "manual")
COUNTERS = ("charges", "queries", "debits", "receipts")


def describe(path, data):
    model = json.loads(data.decode("utf-8"))
    canonical = (json.dumps(model, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                            allow_nan=False) + "\n").encode("utf-8")
    if data != canonical:
        raise ValueError(f"{path}: expected canonical UTF-8 JSON with a single final LF")
    if not isinstance(model, dict) or set(model) != set(POLICIES):
        raise ValueError(f"{path}: missing or unexpected policy")
    print(f"{path}: bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
    for policy in POLICIES:
        run = model[policy]
        fields = {"journal": list, "ops": list, "state": dict, "provider": dict, "replay": str}
        if not isinstance(run, dict) or not all(isinstance(run.get(k), t) and run[k]
                                                for k, t in fields.items()):
            raise ValueError(f"{path}: incomplete {policy} observations")
        provider = run["provider"]
        if any(type(provider.get(k)) is not int or provider[k] < 0 for k in COUNTERS):
            raise ValueError(f"{path}: invalid {policy} provider counters")
        counters = " ".join(f"{k}={provider[k]}" for k in COUNTERS)
        print(f"  {policy}: journal={len(run['journal'])} operations={len(run['ops'])} "
              f"orders={len(run['state'])} provider[{counters}]")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("first", type=Path, help="logical JSON report from the first platform")
    cli.add_argument("second", type=Path, help="logical JSON report from the second platform")
    args = cli.parse_args()
    try:
        first, second = args.first.read_bytes(), args.second.read_bytes()
        describe(args.first, first)
        describe(args.second, second)
    except (OSError, ValueError, RecursionError) as err:
        print(f"Invalid report: {err}", file=sys.stderr)
        return 2
    if first != second:
        offset = next((i for i, pair in enumerate(zip(first, second)) if pair[0] != pair[1]),
                      min(len(first), len(second)))
        print(f"FAIL 11: reports differ at byte offset {offset}", file=sys.stderr)
        return 1
    print("PASS 11: canonical logical observations are byte-identical")
    return 0


if __name__ == "__main__":
    sys.exit(main())
