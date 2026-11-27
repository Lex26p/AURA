"""Host reference and frozen Python callback checks for the planned W8.2 boundary."""
import json
from pathlib import Path

import cj1

ROOT = Path(__file__).resolve().parents[1]
ERROR = "IntegerRange"


def request(token):
    if not token.isascii() or len(token) > 10:
        return b"A8RQ\x01\x01\x0b\x00" + bytes(10)
    payload = token.encode("ascii")
    return b"A8RQ\x01\x01" + bytes((len(payload), 0)) + payload.ljust(10, b"\x00")


def unpack_request(raw):
    if len(raw) != 18 or raw[:6] != b"A8RQ\x01\x01" or raw[7] != 0 or raw[6] > 11:
        raise ValueError("ProtocolError")
    n = raw[6]
    used = 0 if n == 11 else n
    if any(raw[8 + used:]):
        raise ValueError("ProtocolError")
    return n, raw[8:]


def response(value):
    if value == ERROR:
        return b"A8RS\x01\x01\x01\x00" + bytes(4)
    return b"A8RS\x01\x01\x00\x00" + value.to_bytes(4, "little")


def unpack_response(raw):
    if len(raw) != 12 or raw[:6] != b"A8RS\x01\x01" or raw[6] > 1 or raw[7]:
        raise ValueError("ProtocolError")
    payload = int.from_bytes(raw[8:], "little")
    if raw[6] and payload:
        raise ValueError("ProtocolError")
    return ERROR if raw[6] else payload


def check():
    cases = json.loads((ROOT / "fixtures/migration/cj1-uint-token-v1.json").read_bytes())
    for token, wanted in cases["cases"]:
        try:
            got = cj1.integer(token)
        except ValueError as exc:
            got = str(exc)
        if got != wanted or unpack_response(response(got)) != wanted:
            raise ValueError(("PythonContract", token, wanted, got))
        n, data = unpack_request(request(token))
        if n == 11:
            if wanted != ERROR:
                raise ValueError(("WrongSentinel", token))
        elif data[:n].decode("ascii") != token:
            raise ValueError(("WireInput", token))
    for case in cases["wire"]:
        if request(case["token"]).hex() != case["request"]:
            raise ValueError(("RequestBytes", case["token"]))
        wanted = dict(cases["cases"]).get(case["token"], ERROR)
        if response(wanted).hex() != case["response"]:
            raise ValueError(("ResponseBytes", case["token"]))
    req, rep = request("0"), response(0)
    high_byte = req[:8] + b"\xff" + bytes(9)
    if unpack_request(high_byte) != (1, b"\xff" + bytes(9)):
        raise ValueError("Non-ASCII payload is a well-formed frame")
    try:
        cj1.integer(chr(255))
    except ValueError as exc:
        if str(exc) != ERROR:
            raise
    else:
        raise ValueError("Non-ASCII byte accepted as a decimal digit")
    invalid = [(unpack_request, raw) for raw in (req[:-1], req+b"x", b"B"+req[1:], req[:4]+b"\x02"+req[5:],
               req[:5]+b"\x00"+req[6:], req[:6]+b"\x0c"+req[7:], req[:7]+b"\x01"+req[8:],
               req[:-1]+b"\x01", req[:6]+b"\x0b"+req[7:])]
    invalid.extend((unpack_response,raw) for raw in (rep[:-1],rep+b"x",b"B"+rep[1:],rep[:4]+b"\x02"+rep[5:],
                   rep[:5]+b"\x00"+rep[6:],rep[:6]+b"\x02"+rep[7:],rep[:7]+b"\x01"+rep[8:],response(ERROR)[:-1]+b"\x01"))
    for decode, raw in invalid:
        try:
            decode(raw)
        except ValueError as exc:
            if str(exc) == "ProtocolError":
                continue
            raise
        raise ValueError("Invalid frame accepted")
    return {"callbackCases":len(cases["cases"]), "wirePairs":len(cases["wire"]),
            "malformedFrames":len(invalid), "rawNonAsciiFrame": "valid frame / IntegerRange"}


if __name__ == "__main__":
    print(json.dumps(check()))
