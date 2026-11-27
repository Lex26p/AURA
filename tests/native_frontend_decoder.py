"""Finite W8.5 decoder trials against the real Core0 object and qualified UIntToken wire v1."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from w1.wire import cj1
from native.cj1 import host
from native.frontend.cj1_source import (COUNT, END, FAULT, KIND, NONCANON, PENDING, START, STOP,
                                        TEXT, TEXTLEN, TEXTSTART, VALUE)
from native.frontend.source import WORDS


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def project_node(mem, i):
    """Read the already-decoded native tape. There is no JSON parser in this projection."""
    kind = mem[KIND+i]
    if kind in (3, 4):
        start, size = mem[TEXTSTART+i], mem[TEXTLEN+i]
        return bytes(mem[TEXT+start:TEXT+start+size]).decode("utf8")
    if kind == 5:
        return mem[VALUE+i]
    if kind in (6, 7, 8):
        return {6: True, 7: False, 8: None}[kind]
    if kind not in (1, 2):
        raise AssertionError(("invalid tape tag", i, kind))
    value = {} if kind == 1 else []
    index = i+1
    while index < mem[END+i]:
        if kind == 1:
            assert mem[KIND+index] == 3
            key = project_node(mem, index)
            index += 1
            assert key not in value
            value[key] = project_node(mem, index)
        else:
            value.append(project_node(mem, index))
        after = mem[END+index]
        assert index < after <= mem[END+i]
        index = after
    return value


def document(decode, raw):
    mem = (ctypes.c_uint32 * WORDS)()
    mem[:min(16384,len(raw))] = raw[:16384]
    calls = 0
    while True:
        status = decode(mem, len(raw))
        if status != 256:
            break
        calls += 1
        row = mem[PENDING]
        start, stop = mem[START+row], mem[STOP+row]
        assert row < mem[COUNT] and mem[KIND+row] == 5 and start < stop <= len(raw)
        observation = host.invoke(raw[start:stop].decode("ascii"))
        if observation["status"] == "IntegerRange":
            status = 6
            mem[FAULT] = start
            break
        if observation["status"] != "Ok":
            raise RuntimeError(observation)
        mem[VALUE+row] = observation["value"]
    return status, mem, calls


def cases():
    # expected status and lexical noncanonical flag (when accepted)
    for name, raw, canonical in (
        ("empty-map", b"{}", True), ("null", b"null", True), ("single", b"4294967295", True),
        ("nested", b'{"a":[true,{"b":false},null],"b":0}', True),
        ("decoded-escapes", br'["\b\f\n\r\t\u0001\u001f\"\\"]', True),
        ("canonical-unicode", '["é","😀","\u2028"]'.encode(), True),
        ("escaped-pair", br'["\ud83d\ude00","\u00E9","\/"]', False),
        ("escaped-key", br'{"\u0061":8}', False),
        ("short-spellings", br'["\u000a","\u000B"]', False),
        ("whitespace", b' \r\n {"b":0,"a":1} \t', False),
        ("boundary-scalars", '["\u007f\u0080\u07ff\u0800\ud7ff\ue000\U0010ffff"]'.encode(), True),
        ("shared-key-prefix", b'{"ab":0,"abc":1,"ac":2}', True),
        ("separate-key-scopes", b'{"a":{"a":"x"},"az":[{"a":"z"}]}', True),
        ("array-depth-64", b"["*64+b"]"*64, True),
        ("full-F-modules", (ROOT/"w5/examples/F-modules.cj1").read_bytes(), True),
    ):
        yield name,raw,0,canonical
    for name, raw, status in (
        ("empty",b"",1),("trailing-comma",b"[1,]",1),("trailing-root",b"true0",1),
        ("missing-colon",b'{"a" 1}',1),("invalid-escape",br'"\v"',1),
        ("surrogate",br'"\ud800"',1),("unpaired-low",br'"\udfff"',1),
        ("control-byte",b'"a\x01b"',1),("bom",b"\xef\xbb\xbf{}",1),
        ("utf8-short",b'"\xc2"',2),("utf8-overlong",b'"\xe0\x80\xaf"',2),
        ("utf8-surrogate",b'"\xed\xa0\x80"',2),("utf8-outside",b'"\xf4\x90\x80\x80"',2),
        ("duplicate",b'{"a":1,"a":2}',3),("normalized-duplicate",br'{"\u0061":0,"a":3}',3),
        ("duplicate-with-bad-value",b'{"a":1,"a":!}',1),
        ("invalid-key",b'{"_":1}',7),("integer-overflow",b"4294967296",6),
        ("signed",b"-2",6),("float",b"0.1",6),("exponent",b"1e-3",6),
        ("noninteger-nan",b"NaN",6),("noninteger-infinity",b"Infinity",6),
        ("noninteger-negative-infinity",b"-Infinity",6),("incomplete-infinity",b"Inf",1),
        ("integer-before-later-fault",b"[4294967296,]",6),
        ("depth-limit",b"["*65+b"]"*65,4),("bytes-limit",b" "*16385,4),
        ("tape-limit",b"["+b",".join([b"true"]*2048)+b"]",4),
    ):
        yield name,raw,status,None


def run(folder):
    identity = json.loads((folder/"component.json").read_bytes())
    elf = folder/"frontend.so"
    assert sha(elf.read_bytes()) == identity["image"]
    dll = ctypes.CDLL(str(elf.resolve()))
    decode = getattr(dll, identity["symbols"]["decode"])
    decode.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
    decode.restype = ctypes.c_uint32
    results = []
    for name, raw, expected, canonical in cases():
        status, mem, calls = document(decode,raw)
        assert status == expected, (name, status, expected, mem[FAULT])
        row = {"case":name,"inputHash":sha(raw),"bytes":len(raw),"nativeStatus":status,"uintTokenCalls":calls}
        if status == 0:
            value = project_node(mem,0)
            assert cj1.wire(value) == cj1.wire(cj1.decode(raw)), name
            assert (mem[NONCANON] == 0) == canonical, (name, "lexical canonical form")
            assert mem[END] == mem[COUNT]
            row.update(tapeNodes=mem[COUNT],valueHash=sha(cj1.wire(value)),lexicalCanonical=canonical)
        else:
            row["byteOffset"] = mem[FAULT]
        results.append(row)
    return {"status":"Accepted","revision":identity["revision"],"componentHash":identity["image"],
            "scope":"CJ1 grammar and tape, qualified UIntToken wire v1, bounded native Linux ABI",
            "cases":results}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("component",type=Path)
    ap.add_argument("--output",type=Path)
    args = ap.parse_args()
    result = run(args.component)
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print(result["status"],len(result["cases"]),"native CJ1 cases")
