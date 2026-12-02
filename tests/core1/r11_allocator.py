"""Run one native Core1 program against an independent interval-based page ledger."""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import resource
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "examples/physical-memory/profiles.json"
EVIDENCE = ROOT / "evidence/core1/r11-allocator.json"
REPLY = struct.Struct("<12Q")


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def complement(start, end, intervals):
    cursor = start
    gaps = []
    for lo, hi in sorted(intervals):
        assert cursor <= lo < hi <= end, (cursor, lo, hi, end)
        if cursor < lo:
            gaps.append((cursor, lo))
        cursor = hi
    if cursor < end:
        gaps.append((cursor, end))
    return gaps


def aligned_units(lo, hi, size):
    return max(0, hi // size - (lo + size - 1) // size)


class Ledger:
    """Track only occupied intervals; derive maximal free runs as their complement."""

    def __init__(self, profile):
        self.unit = profile["pageBytes"]
        self.first = profile["baseBytes"] // self.unit
        self.end = self.first + profile["pages"]
        free = [(self.first + offset, self.first + offset + count)
                for offset, count, kind in profile["mapOffsetPagesCountKind"] if kind == 0]
        self.system = complement(self.first, self.end, free)
        self.reserved = {}
        self.grants = {}
        self.issued = set()

    def free_runs(self):
        occupied = self.system + [(p, p + n) for p, (n, _) in self.reserved.items()]
        occupied += [(p, p + n) for p, (n, _, _) in self.grants.items()]
        return complement(self.first, self.end, occupied)

    def verify(self, reply, order):
        runs = self.free_runs()
        free = sum(hi - lo for lo, hi in runs)
        busy = sum(n for n, _, _ in self.grants.values())
        reserved = sum(hi - lo for lo, hi in self.system) + sum(n for n, _ in self.reserved.values())
        total = self.end - self.first
        assert total == free + busy + reserved
        largest = max((hi - lo for lo, hi in runs), default=0)
        # A maximal aligned unit of order k is a complete unit which has no complete parent.
        size = 1 << order
        count = sum(aligned_units(lo, hi, size) - 2 * aligned_units(lo, hi, size * 2)
                    for lo, hi in runs)
        expected = (total, free, busy, reserved, len(self.grants), largest, free * self.unit, count)
        assert tuple(reply[4:]) == expected, (order, expected, reply)

    def observe(self, action, reply):
        op, a, b, c, d = action.words
        status, address, identity, order = reply[:4]
        assert status == action.status, (action, reply)
        runs = self.free_runs()
        if status == 1 and op == 1:
            assert not any(aligned_units(lo, hi, a) for lo, hi in runs), (a, runs)
        if status == 0 and op in (1, 2):
            pages, owner = (a, b) if op == 1 else (b, c)
            assert address % (pages * self.unit) == 0
            start = address // self.unit
            assert op == 1 or address == a
            assert any(lo <= start and start + pages <= hi for lo, hi in runs)
            assert identity and identity not in self.issued
            assert 1 << order == pages
            self.issued.add(identity)
            self.grants[start] = (pages, owner, identity)
        elif status == 0 and op == 3:
            assert self.grants.pop(a // self.unit) == (b, c, d)
        elif status == 0 and op == 4:
            start = a // self.unit
            assert any(lo <= start and start + b <= hi for lo, hi in runs)
            self.reserved[start] = (b, c)
        elif status == 0 and op == 5:
            assert self.reserved.pop(a // self.unit) == (b, c)
        if not (status == 0 and op in (1, 2)):
            assert (address, identity, order) == (0, 0, 0)
        self.verify(reply, a if op == 6 else 0)


@dataclass
class Action:
    words: tuple
    status: int = 0
    case: str = ""


class Script:
    """Prepare fixed wire requests; expected observations are computed after executing the ELF."""

    def __init__(self, profile):
        self.profile = profile
        self.actions = []
        self.next_id = 1

    def add(self, op, *args, status=0, case=""):
        self.actions.append(Action(tuple([op, *args, *([0] * (4 - len(args)))]), status, case))
        if status == 0 and op in (1, 2):
            self.next_id += 1
            return self.next_id - 1

    def addr(self, offset):
        return self.profile["baseBytes"] + offset * self.profile["pageBytes"]

    def take(self, offset, pages, owner):
        return self.add(2, self.addr(offset), pages, owner)

    def give(self, offset, pages, owner, identity):
        self.add(3, self.addr(offset), pages, owner, identity)

    def orders(self, highest):
        for order in range(highest + 1):
            self.add(6, order)
        self.add(7)


def profile_a(p):
    t = Script(p)
    t.orders(7)
    ident = t.take(0, 4, 17)
    assert ident == 1
    t.add(1, 128, 9, status=1, case="no-suitable-block")
    t.add(1, 0, 9, status=2, case="zero-count")
    t.add(1, 1 << 62, 9, status=3, case="size-overflow")
    t.add(2, t.addr(128), 1, 9, status=4, case="outside-window")
    t.add(2, t.addr(0), 2, 9, status=5, case="already-allocated")
    t.add(3, t.addr(8), 1, 9, 787, status=6, case="unknown-allocation")
    t.add(3, t.addr(0), 2, 17, ident, status=8, case="size-mismatch")
    t.add(3, t.addr(0), 4, 28, ident, status=16, case="wrong-owner")
    t.add(4, t.addr(6), 7, 42)
    t.add(4, t.addr(9), 2, 43, status=9, case="reservation-overlap")
    t.add(2, t.addr(8), 1, 99, status=10, case="user-reserved")
    t.add(2, t.addr(16), 1, 99, status=10, case="system-reserved")
    t.add(5, t.addr(64), 16, 0, status=10, case="system-reservation-is-permanent")
    t.add(5, t.addr(6), 7, 42)
    for code, label in ((11, "corrupt-free-block"), (12, "corrupt-allocation-record"), (15, "invalid-merge")):
        t.add(8, code, status=code, case=label)
        t.add(7)
    t.give(0, 4, 17, ident)
    t.add(3, t.addr(0), 4, 17, ident, status=7, case="double-free")
    new = t.take(0, 4, 17)
    t.add(3, t.addr(0), 4, 17, ident, status=19, case="stale-receipt")
    t.give(0, 4, 17, new)
    t.add(1, 3, 5, status=17, case="unsupported-order")
    t.orders(7)
    return t


def profile_b(p):
    t = Script(p)
    acquired = []
    for owner in range(1, 97):
        width = 1 << (owner % 6)
        island, index = divmod(owner - 1, 24)
        offset = (0, 245760, 491520, 737280)[island] + index * 64
        acquired.append((offset, width, owner, t.take(offset, width, owner)))
    t.orders(15)
    for grant in acquired[::2] + acquired[1::2]:
        t.give(*grant)
    t.orders(15)
    return t


def profile_c(p):
    t = Script(p)
    stride = 1 << 14
    acquired = []
    for i in range(1, p["pages"] // stride, 2):
        acquired.append((i * stride, stride, 100 + i, t.take(i * stride, stride, 100 + i)))
    t.orders(23)
    t.add(1, stride * 2, 818, status=1, case="external-fragmentation")
    for grant in acquired[1::2] + acquired[::2]:
        t.give(*grant)
    t.orders(23)
    return t


def packet(p, actions):
    unit, base, pages, budget = (p[k] for k in ("pageBytes", "baseBytes", "pages", "metadataBudget"))
    rows = p["mapOffsetPagesCountKind"]
    words = [unit, base, pages, budget, len(rows), len(actions)]
    for offset, count, kind in rows:
        words.extend((base + unit * offset, count, kind))
    for action in actions:
        words.extend(action.words)
    return struct.pack(f"<{len(words)}Q", *words)


def run(elf, frame, memory_limit=None):
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
    child = subprocess.run([elf], input=frame, capture_output=True, timeout=120,
                           preexec_fn=limit if memory_limit else None)
    assert child.returncode == 0 and not child.stderr, (child.returncode, child.stderr)
    return list(REPLY.iter_unpack(child.stdout)), sha(frame), sha(child.stdout)


def verify(elf, scenario):
    p = scenario.profile
    output, input_hash, output_hash = run(elf, packet(p, scenario.actions))
    assert len(output) == len(scenario.actions) + 1
    oracle = Ledger(p)
    oracle.verify(output[0], 0)
    assert output[0][:4] == (0, 0, 0, 0)
    errors = {}
    observed_grants = []
    fragment = {}
    for step, (action, reply) in enumerate(zip(scenario.actions, output[1:]), 1):
        try:
            oracle.observe(action, reply)
        except AssertionError as error:
            raise AssertionError((step, action, reply, error.args)) from error
        if action.case:
            errors[action.case] = reply[0]
        if reply[0] == 0 and action.words[0] in (1, 2):
            observed_grants.append(reply[1:4])
        if action.case == "external-fragmentation":
            fragment = {"freePages": reply[5], "largestFreeRun": reply[9],
                        "requestPages": action.words[1], "freeRuns": len(oracle.free_runs())}
    assert not oracle.grants and not oracle.reserved
    assert output[-1][4:11] == output[0][4:11]
    return {"commands": len(scenario.actions), "checkedReplies": len(output), "allocated": len(observed_grants),
            "automaticGrants": sum(action.words[0] == 1 and action.status == 0 for action in scenario.actions),
            "firstGrant": observed_grants[0] if observed_grants else None, "pages": p["pages"],
            "windowBytes": p["pages"] * p["pageBytes"], "baseBytes": p["baseBytes"],
            "initialFreePages": output[0][5], "finalFreePages": output[-1][5],
            "inputHash": input_hash, "outputHash": output_hash, "errors": errors,
            **({"fragmentation": fragment} if fragment else {})}


def add_automatic_round(elf, scenario):
    """Observe the allocator's choice of address before composing releases for those exact grants."""
    first = len(scenario.actions)
    requests = [(1 << (i % 9), 300 + i) for i in range(40)]
    for pages, owner in requests:
        scenario.add(1, pages, owner)
    replies, _, _ = run(elf, packet(scenario.profile, scenario.actions))
    grants = replies[first + 1:]
    assert len(grants) == len(requests) and all(reply[0] == 0 for reply in grants)
    scenario.orders(15)
    for i, (pages, owner) in reversed(list(enumerate(requests))):
        address, identity = grants[i][1:3]
        scenario.add(3, address, pages, owner, identity)
    scenario.orders(15)


def quotas(elf):
    low = dict(pageBytes=4096, baseBytes=0, pages=8, metadataBudget=2,
               mapOffsetPagesCountKind=[[0, 8, 0]])
    t = Script(low)
    t.add(1, 1, 5, status=13, case="metadata-allocation")
    t.add(7)
    grant = t.add(1, 4, 5)
    t.give(0, 4, 5, grant)
    t.orders(3)
    q = verify(elf, t)
    two = {**low, "pages": 2, "mapOffsetPagesCountKind": [[0, 2, 0]]}
    t = Script(two)
    grant = t.add(1, 1, 5)
    t.give(0, 1, 5, grant)
    t.orders(1)
    exact = verify(elf, t)
    partial = {**low, "metadataBudget": 1, "mapOffsetPagesCountKind": [[0, 4, 0], [4, 4, 1]]}
    partial_reply, h, out = run(elf, packet(partial, []))
    assert partial_reply == [(14,) + (0,) * 11], partial_reply
    wanted_entries = 1 << 26
    memory_limit = 24 * 1024 * 1024
    wire = struct.pack("<6Q", 4096, 0, 8, 64, wanted_entries, 0)
    limited, _, _ = run(elf, wire, memory_limit)
    assert limited == [(13,) + (0,) * 11], limited
    return {"retainedState": q, "twoSlotCoalescence": exact,
            "partialInitialization": {"code": 14, "inputHash": h, "outputHash": out},
            "platformMetadataRefusal": {"rlimitAS": memory_limit, "requestedInputEntries": wanted_entries, "code": 13}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "build/core1/r11/frame-allocator")
    parser.add_argument("--report", type=Path, default=EVIDENCE)
    args = parser.parse_args()
    elf = args.elf.resolve(strict=True)
    profiles = json.loads(FIXTURE.read_bytes())
    observed = {}
    for name, script in (("A", profile_a), ("B", profile_b), ("C", profile_c)):
        scenario = script(profiles[name])
        if name == "B":
            add_automatic_round(elf, scenario)
        observed[name] = verify(elf, scenario)
    q = quotas(elf)
    negatives = {**observed["A"]["errors"], **observed["C"]["errors"],
                 **q["retainedState"]["errors"], "partial-initialization": 14}
    assert set(range(1, 16)) <= set(negatives.values())
    result = {"status": "Accepted", "target": "Linux x86-64", "elf": sha(elf.read_bytes()),
              "fixtures": sha(FIXTURE.read_bytes()), "oracle": sha(Path(__file__).read_bytes()),
              "profiles": observed, "negatives": negatives, "quota": q}
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("Accepted", {name: data["checkedReplies"] for name, data in observed.items()}, result["elf"])


if __name__ == "__main__":
    main()
