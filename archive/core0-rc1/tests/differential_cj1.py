"""W8.3 finite, three-way CJ1 token campaign. Each exchange starts a new pinned ELF."""
import argparse
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
import gzip
import hashlib
import itertools
import json
import multiprocessing
from pathlib import Path
import random
import tempfile
import time

import cj1
import migration_contract as wire
from native_cj1 import numeric_oracle

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/migration/cj1-uint-token-v1.json"
OLD_TRIALS = ROOT / "evidence/bootstrap/w8.2/tests.json"
GENERATOR = "AURA.CJ1.DifferentialCases/1"
SEED = 0xA0832026
LIMIT = 2**32 - 1
BOUNDARIES = (0, 1, 9, 10, 99, 100, 255, 256, 999, 1000, 65535, 65536,
              999999999, 1000000000, 2147483647, 2147483648, LIMIT)
CLASSES = ("u32", "near-boundary", "zeros-in-number", "repeated-digit", "ten-valid", "short",
           "overflow-add", "overflow-multiply", "long-nines", "leading-zeros", "mixed-ascii",
           "whitespace", "unicode-text", "raw-high-byte", "empty", "long-digits")
_worker = None


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf8")


@dataclass(frozen=True)
class Case:
    test_id: str
    category: str
    seed: int | None
    data: str | bytes
    expected: str | int | None = None
    golden: tuple | None = None


def fixtures():
    frozen = json.loads(FIXTURE.read_bytes())
    values = dict(frozen["cases"])
    golden = {row["token"]: (row["request"], row["response"]) for row in frozen["wire"]}
    entries = {}
    def add(category, value):
        entries.setdefault(value, category)

    for token in [*values, *golden]:
        add("W8.1", token)
    for old in json.loads(OLD_TRIALS.read_bytes())["numeric"]:
        if "token" in old:
            add("W8.2", old["token"])
        else:
            n, payload = wire.unpack_request(bytes.fromhex(old["request"]))
            add("W8.2-raw", payload[:n])
    for center in (*BOUNDARIES, 4294967300, 5000000000, 9999999999, 10000000000):
        for delta in (-1, 0, 1):
            if center + delta >= 0:
                add("boundary", str(center + delta))
    for token in ("00", "01", "0001", "0"*10, "0"*64, "0"*512, "04294967295",
                  "0"*16 + str(LIMIT), "1"+"0"*9, "9"*9, "9"*10, "9"*11, "9"*512):
        add("length-and-zero", token)
    for c in ("x", " ", "\t", "\n", "+", "-", ".", ",", ":", "\0", "/", ";", "\x7f", "ÿ", "٠", "９", "💡"):
        for token in (c+"17", "1"+c+"7", "17"+c):
            add("invalid-position", token)
    for octet in (0, 9, 10, 31, 32, 46, 47, 48, 57, 58, 59, 127, 128, 254, 255):
        for token in (bytes([octet]), b"1"+bytes([octet])+b"7"):
            add("raw-byte-boundary", token)
    for data in ("９".encode(), "١".encode(), b"1\xc3\xbf7", b"\xff7", b"17\xff"):
        add("raw-utf8-or-high", data)
    return [Case(f"f{i:04}", category, None, value, values.get(value), golden.get(value))
            for i, (value, category) in enumerate(entries.items())]


def generated(index, base_seed):
    seed = base_seed + index
    rng = random.Random(seed)
    category = CLASSES[index % len(CLASSES)]
    if category == "u32":
        value = str(rng.getrandbits(32))
    elif category == "near-boundary":
        value = str(max(0, min(LIMIT, rng.choice(BOUNDARIES) + rng.randrange(-32, 33))))
    elif category == "zeros-in-number":
        value = str(rng.randrange(1, 10)) + "0" * rng.randrange(1, 8) + str(rng.randrange(10))
    elif category == "repeated-digit":
        value = str(rng.randrange(1, 10)) * rng.randrange(1, 10)
    elif category == "ten-valid":
        value = str(rng.randrange(10**9, LIMIT+1))
    elif category == "short":
        value = str(rng.randrange(10000))
    elif category == "overflow-add":
        value = str(rng.randrange(LIMIT+1, 4294967300))
    elif category == "overflow-multiply":
        value = str(rng.randrange(4294967300, 10**10))
    elif category == "long-nines":
        value = "9" * rng.randrange(11, 97)
    elif category == "leading-zeros":
        value = "0" * rng.randrange(1, 11) + str(rng.randrange(10**8))
    elif category in ("mixed-ascii", "whitespace", "unicode-text", "raw-high-byte"):
        digits = str(rng.randrange(10**9))
        pos = rng.randrange(len(digits)+1)
        if category == "raw-high-byte":
            value = digits[:pos].encode() + bytes([rng.randrange(128, 256)]) + digits[pos:].encode()
        else:
            alphabet = {"mixed-ascii":"ABCxyz+-./,:\x00\x7f", "whitespace":" \t\r\n", "unicode-text":"９٢é💡"}
            value = digits[:pos] + rng.choice(alphabet[category]) + digits[pos:]
    elif category == "empty":
        value = ""
    else:
        value = "".join(rng.choices("0123456789", k=rng.randrange(11, 65)))
    return Case(f"g{index:07}", category, seed, value)


def check_one(case, exchange, validation_id):
    raw = isinstance(case.data, bytes)
    data = case.data if raw else case.data.encode("utf8")
    # One byte per codepoint for raw cases. ASCII has the same interpretation and
    # every high byte is lexically invalid on both input surfaces.
    token = data.decode("latin1") if raw else case.data
    frame = (b"A8RQ\x01\x01" + bytes((len(data), 0)) + data.ljust(10, b"\0")
             if raw else wire.request(token))
    wanted = numeric_oracle(token)
    oracle_cause = None
    if wanted == wire.ERROR:
        oracle_cause = "Lexical"
        if (0 < len(token) <= 10 and token.isascii() and token.isdecimal()
                and not token.startswith("0")):
            # Exact nine-digit prefix versus floor(U32_MAX/10); no checked arithmetic
            # or trace from the tested program is used to predict the failing operation.
            prefix = Decimal(token[:-1])
            oracle_cause = "MultiplyOverflow" if prefix > LIMIT // 10 else "AddOverflow"
    try:
        python = cj1.integer(token)
        python_diagnostic = None
    except Exception as exc:
        python = str(exc)
        python_diagnostic = type(exc).__name__
    actual = exchange(frame)
    reference = wire.response(wanted).hex()
    semantic = actual["value"] if actual["status"] == "Ok" else actual["status"]
    differences = []
    if wanted != python or python_diagnostic != ("ValueError" if wanted == wire.ERROR else None):
        differences.append("python-oracle")
    if semantic != wanted or actual["value"] != (None if wanted == wire.ERROR else wanted):
        differences.append("aura-oracle")
    if actual["responseHex"] != reference:
        differences.append("wire-bytes")
    if (actual["exitCode"], actual["signal"], actual["stderrHex"], actual["reason"]) != (0, None, "", None):
        differences.append("process")
    if case.expected is not None and case.expected != wanted:
        differences.append("approved-semantic-vector")
    if case.golden is not None and case.golden != (frame.hex(), actual["responseHex"]):
        differences.append("approved-wire-vector")
    return {"id": case.test_id, "class": case.category, "seed": case.seed,
            "kind": "raw" if raw else "text", "inputHex": data.hex(), "requestHex": frame.hex(),
            "python": python, "pythonException": python_diagnostic, "oracle": wanted,
            "oracleCause": oracle_cause,
            "oracleWire": reference, "aura": semantic, "auraValue": actual["value"],
            "wire": actual["responseHex"], "exit": actual["exitCode"], "signal": actual["signal"],
            "stderr": actual["stderrHex"], "diagnostic": actual["reason"], "differences": differences,
            "match": not differences, "buildValidationID": validation_id}


def check_pinned(case):
    return check_one(case, _worker.exchange, _worker.identity["ValidationID"])


def minimize(case, first, evaluate):
    """Delta-debug deletions, then verify 1-minimality for this discrepancy signature."""
    data = case.data
    signature = first["differences"]
    def candidate(value):
        # Vector expectations refer only to the original token.
        if value == case.data:
            return case
        return Case(case.test_id, case.category, case.seed, value)
    def reproduces(value):
        return evaluate(candidate(value))["differences"] == signature

    if not reproduces(data):
        return {"original": first, "originalRepeat": evaluate(case), "reproducible": False}
    granularity = 2
    while data:
        width = max(1, (len(data) + granularity - 1) // granularity)
        for start in range(0, len(data), width):
            reduced = data[:start] + data[start+width:]
            if reproduces(reduced):
                data = reduced
                granularity = max(2, granularity-1)
                break
        else:
            if width == 1:
                break
            granularity *= 2
    final = evaluate(candidate(data))
    command = "python3 -B tests/differential_cj1.py"
    original_replay = f"{command} --replay {case.test_id}"
    if case.test_id.startswith("g"):
        original_replay += f" --seed {case.seed - int(case.test_id[1:])}"
    return {"original": first, "minimal": final, "reproducible": final["differences"] == signature,
            "minimality": "deleting any one remaining byte/codepoint loses this discrepancy signature",
            "replayOriginal": original_replay, "replayMinimal": original_replay if data == case.data else
            f"{command} --kind {final['kind']} --token-hex '{final['inputHex']}'"}


def minimizer_control(worker):
    # Mutate an observation only after executing the genuine selected worker.
    # These self-test observations are kept apart from release counterexamples.
    case = Case("minimizer-control", "synthetic-observation-fault", None, "1x7")
    def injected(frame):
        observation = worker.exchange(frame)
        if b"x" in frame[8:]:
            observation = dict(observation, responseHex=wire.response(7).hex())
        return observation
    def evaluate(item):
        return check_one(item, injected, worker.identity["ValidationID"])
    proof = minimize(case, evaluate(case), evaluate)
    if not proof["reproducible"] or proof["minimal"]["inputHex"] != "78":
        raise ValueError("minimizer failed its injected-observation control")
    for key in ("replayOriginal", "replayMinimal"):
        proof[key] = "python3 -B tests/differential_cj1.py --minimizer-control"
    return proof


def run(args, worker):
    global _worker
    _worker = worker
    fixed = fixtures()
    counters, outcomes, reasons = Counter(), Counter(), Counter()
    failures = []
    started = time.monotonic()
    generated_count = 0
    unique = set()
    args.output.mkdir(parents=True, exist_ok=True)
    # Publish the summary after all corresponding streams and negative controls.
    with tempfile.TemporaryDirectory(dir=args.output) as work:
        scratch = Path(work)
        archive = scratch / "observations.jsonl.gz"
        cases = itertools.chain(fixed, (generated(i, args.seed) for i in range(args.count)))
        # A bounded pool of independent *client* processes inherits the same sealed ELF fd.
        # A worker still receives just one request, closes its pipes and exits.
        with multiprocessing.get_context("fork").Pool(args.jobs) as pool, archive.open("wb") as raw:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=5, mtime=0) as stream:
                for row in pool.imap(check_pinned, cases, chunksize=32):
                    stream.write((json.dumps(row, separators=(",", ":")) + "\n").encode("ascii"))
                    counters[row["class"]] += 1
                    outcomes["Ok" if isinstance(row["oracle"], int) else "IntegerRange"] += 1
                    if row["oracleCause"]:
                        reasons[row["oracleCause"]] += 1
                    unique.add((row["kind"], row["inputHex"]))
                    if row["id"].startswith("g"):
                        generated_count += 1
                        if generated_count % 25000 == 0:
                            print(f"{generated_count} generated inputs compared", flush=True)
                    if not row["match"]:
                        index = int(row["id"][1:])
                        case = generated(index, args.seed) if row["id"][0] == "g" else fixed[index]
                        failures.append(minimize(case, row, check_pinned))
                        break
        control = minimizer_control(worker)
        save_json(scratch/"counterexamples.json", {"counterexamples": failures, "minimizerControl": control})
        metadata = {
            "status": "Rejected" if failures else "Accepted", "generator": GENERATOR, "seed": args.seed,
            "generatedRequested": args.count, "generatedCompleted": generated_count,
            "fixedCompleted": sum(counters.values()) - generated_count,
            "total": sum(counters.values()), "distinctInputsByKindAndBytes": len(unique),
            "countsByInputClass": dict(counters), "countsByOracleResult": dict(outcomes),
            "countsByOracleCause": dict(reasons),
            "mismatches": len(failures), "oneRequestPerELFProcess": True,
            "jobs": args.jobs, "elapsedSeconds": round(time.monotonic()-started, 3),
            "caseSeed": "base seed + zero-based generated input index", "component": worker.identity,
            "inputEncoding": {"text":"UTF-8 bytes of the exact string; request uses A8RQ v1 sentinel as specified",
                              "raw":"literal payload in frame; Python and Decimal receive Latin-1 one-byte projection"},
            "internalReasons": "not exported by component wire or Python callback; evaluated independently in scoped branch trace",
            "sources": {str(path.relative_to(ROOT)):digest(path.read_bytes())
                        for path in (Path(__file__).resolve(), ROOT/"tests/native_cj1.py", ROOT/"tests/cj1.py",
                                     ROOT/"tests/migration_contract.py", FIXTURE, OLD_TRIALS)},
            "files": {name:digest((scratch/name).read_bytes())
                      for name in ("observations.jsonl.gz", "counterexamples.json")},
        }
        if not failures and (generated_count != args.count or sum(counters.values()) != args.count + len(fixed)):
            raise ValueError("incomplete comparative stream")
        save_json(scratch/"campaign.json", metadata)
        for name in (*metadata["files"], "campaign.json"):
            (scratch/name).replace(args.output/name)
    print(json.dumps({key:metadata[key] for key in ("status","total","generatedCompleted","mismatches","elapsedSeconds")}))
    return bool(failures)


def main():
    from cj1_validation_identity import verified_worker
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT/"evidence/bootstrap/w8.3")
    parser.add_argument("--count", type=int, default=100000)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--jobs", type=int, default=4)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--replay", help="fixture or generated test ID, e.g. g0000000")
    mode.add_argument("--token-hex", help="UTF-8 encoded string or exact raw payload")
    mode.add_argument("--minimizer-control", action="store_true")
    parser.add_argument("--kind", choices=("text", "raw"), default="text")
    args = parser.parse_args()
    if not 1 <= args.count <= 1000000 or not 1 <= args.jobs <= 16:
        parser.error("count must be in [1, 1000000] and jobs in [1, 16]")
    with verified_worker() as worker:
        if args.minimizer_control:
            print(json.dumps(minimizer_control(worker), indent=2))
            return 0
        if args.token_hex is not None:
            data = bytes.fromhex(args.token_hex)
            if args.kind == "raw" and len(data) > 10:
                parser.error("raw frame holds at most 10 bytes")
            case = Case("replay", "replay", None, data.decode("utf8") if args.kind == "text" else data)
        elif args.replay is not None:
            if args.replay.startswith("f"):
                case = next(c for c in fixtures() if c.test_id == args.replay)
            else:
                index = int(args.replay.removeprefix("g"))
                if not 0 <= index < 1000000 or f"g{index:07}" != args.replay:
                    parser.error("invalid generated ID")
                case = generated(index, args.seed)
        else:
            return run(args, worker)
        row = check_one(case, worker.exchange, worker.identity["ValidationID"])
        print(json.dumps(row, indent=2))
        return not row["match"]


if __name__ == "__main__":
    raise SystemExit(main())
