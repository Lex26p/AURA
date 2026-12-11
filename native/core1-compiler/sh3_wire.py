"""Single bounded DefinitionIndex/1 transaction over an owner-admitted Linux descriptor."""
import os
import re
import selectors
import struct
import subprocess
from time import monotonic

from frontend import Diagnostic
from publication import digest


INTERFACE = "AURA.SH3.DefinitionIndex/1"
MAX_ENTRIES = 4096
U64_MAX = (1 << 64) - 1
REQUEST, RESPONSE, END_REQUEST, END_RESPONSE, INSERT = range(1397248817, 1397248822)
NAME = struct.Struct("<Q48s")
KINDS = ("type", "function")
PHASES = ("ok", "shape", "content")
OUTCOMES = ("Accepted", "Shape", "Content", "DuplicateDefinition")
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}")
CHUNK = 65536


def fail(code, detail):
    raise Diagnostic(code, detail, "sh3-wire", None)


def size_bytes(header_words, *tables):
    """Check unsigned word counts, addition and the final byte conversion before allocating."""
    words = header_words
    for count, width in tables:
        if type(count) is not int or count < 0 or count > (U64_MAX - words) // width:
            fail("SH3WireOverflow", "record count")
        words += count * width
    if words > U64_MAX // 8:
        fail("SH3WireOverflow", "byte count")
    return words * 8


def word_bytes(*data):
    return struct.pack("<" + "Q" * len(data), *data)


def name_bytes(key, *, empty=False):
    if empty and key in ("", None):
        return NAME.pack(0, b"")
    if not isinstance(key, str) or not IDENTIFIER.fullmatch(key):
        fail("SH3WireFrame", "identifier")
    encoded = key.encode("ascii")
    return NAME.pack(len(encoded), encoded)


def encode_request(module, occupied, declarations, *, capacity=MAX_ENTRIES):
    contexts = (occupied["types"], occupied["functions"])
    context_count = sum(map(len, contexts))
    count = len(declarations)
    size = size_bytes(13, (context_count, 8), (count, 9))
    if type(capacity) is not int or not 0 <= capacity <= MAX_ENTRIES or count + context_count > capacity:
        fail("SH3WireBudget", "entry capacity")
    data = bytearray(word_bytes(REQUEST, 1, capacity, context_count, count))
    data.extend(name_bytes(module))
    for kind, names in enumerate(contexts):
        for key in names:
            data.extend(word_bytes(kind))
            data.extend(name_bytes(key))
    for ordinal, declaration in enumerate(declarations):
        kind, phase = declaration["kind"], declaration["phase"]
        ref = declaration.get("ref", ordinal)
        if kind not in KINDS or phase not in PHASES or type(ref) is not int or ref != ordinal:
            fail("SH3WireFrame", "source declaration")
        data.extend(word_bytes(KINDS.index(kind), PHASES.index(phase)))
        data.extend(name_bytes(declaration["key"], empty=phase == "shape"))
    data.extend(word_bytes(END_REQUEST))
    if len(data) != size:
        fail("SH3WireFrame", "request size")
    return bytes(data)


def encode_response(module, result):
    """Canonical representation for binding a stored, independently verified result to its reply."""
    rows = result["declarations"]
    if len(rows) > MAX_ENTRIES:
        fail("SH3WireBudget", "reply capacity")
    frame = bytearray(word_bytes(RESPONSE, 1))
    frame.extend(name_bytes(module))
    for ordinal,row in enumerate(rows):
        if (type(row["ordinal"]) is not int or row["ordinal"] != ordinal or
                type(row["ref"]) is not int or row["ref"] != ordinal):
            fail("SH3WireReference", "source ordinal")
        if row["kind"] not in KINDS or row["qualified"] != module + "." + row["key"]:
            fail("SH3WireReference", "result origin")
        frame.extend(word_bytes(INSERT, KINDS.index(row["kind"]), row["ordinal"], row["ref"]))
        frame.extend(name_bytes(row["key"]))
    status, at = result["status"], result["at"]
    if status not in OUTCOMES:
        fail("SH3WireFrame", "terminal status")
    if status == "Accepted":
        if at is not None:
            fail("SH3WireReference", "accepted fault reference")
        at = U64_MAX
    elif type(at) is not int or at != len(rows) or at >= MAX_ENTRIES:
        fail("SH3WireReference", "failure prefix")
    frame.extend(word_bytes(END_RESPONSE, OUTCOMES.index(status), at))
    return bytes(frame)


def decode_response(frame, module, declarations):
    maximum = size_bytes(12, (len(declarations), 11))
    if len(frame) > maximum or len(frame) < 96 or (len(frame) - 96) % 88:
        fail("SH3WireFrame", "reply length")
    if struct.unpack_from("<2Q", frame) != (RESPONSE, 1):
        fail("SH3WireFrame", "reply version")
    if frame[16:72] != name_bytes(module):
        fail("SH3WireReference", "module identity")
    rows = []
    for offset in range(72, len(frame) - 24, 88):
        marker, kind, ordinal, ref = struct.unpack_from("<4Q", frame, offset)
        if marker != INSERT:
            fail("SH3WireFrame", "record marker")
        if ordinal != len(rows):
            fail("SH3WireOrder", "insertion ordinal")
        if ref != ordinal or ref >= len(declarations):
            fail("SH3WireReference", "source ordinal")
        source = declarations[ref]
        if kind >= len(KINDS) or KINDS[kind] != source["kind"] or source["phase"] != "ok":
            fail("SH3WireReference", "declaration kind or phase")
        length, key_bytes = NAME.unpack_from(frame, offset + 32)
        if length == 0 or length > 48 or any(key_bytes[length:]):
            fail("SH3WireFrame", "name length or padding")
        try:
            key = key_bytes[:length].decode("ascii")
        except UnicodeDecodeError:
            fail("SH3WireFrame", "name encoding")
        if key != source["key"]:
            fail("SH3WireReference", "declaration key")
        rows.append({"kind":KINDS[kind],"key":key,"qualified":module+"."+key,"ordinal":ordinal,"ref":ref})
    marker, status, at = struct.unpack_from("<3Q", frame, len(frame) - 24)
    if marker != END_RESPONSE or status >= len(OUTCOMES):
        fail("SH3WireFrame", "terminal status")
    if status == 0:
        if at != U64_MAX or len(rows) != len(declarations):
            fail("SH3WireReference", "incomplete accepted index")
    else:
        if at != len(rows) or at >= len(declarations):
            fail("SH3WireReference", "failure prefix")
        phase = declarations[at]["phase"]
        if ((status == 1 and phase != "shape") or (status == 2 and phase != "content")
                or (status == 3 and phase == "shape")):
            fail("SH3WireReference", "failure phase")
    return {"status":OUTCOMES[status],"at":None if status == 0 else at,"declarations":rows}


def pump(process, request, maximum, deadline):
    sent = 0
    reply = bytearray()
    with selectors.DefaultSelector() as selector:
        for stream, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ),
                              (process.stderr, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream,event)
        while selector.get_map():
            remaining = deadline - monotonic()
            if remaining <= 0:
                fail("SH3WireTimeout", "index transaction")
            for key, _ in selector.select(remaining):
                stream = key.fileobj
                try:
                    if stream is process.stdin:
                        try:
                            sent += os.write(key.fd, request[sent:sent+CHUNK])
                        except BrokenPipeError:
                            pass
                        else:
                            if sent < len(request):
                                continue
                    else:
                        chunk = os.read(key.fd,min(CHUNK,maximum-len(reply)+1))
                        if chunk:
                            if stream is process.stderr:
                                fail("SH3WireFrame", "unexpected stderr")
                            if len(chunk) > maximum-len(reply):
                                fail("SH3WireBudget", "reply exceeds source-derived limit")
                            reply.extend(chunk)
                            continue
                except BlockingIOError:
                    continue
                selector.unregister(stream)
                stream.close()
    try:
        status = process.wait(timeout=max(0,deadline-monotonic()))
    except subprocess.TimeoutExpired:
        fail("SH3WireTimeout", "index exit")
    if status in (64,65):
        fail("SH3WireFrame", status)
    if status == 66:
        fail("SH3WireBudget", status)
    if status == 67:
        fail("SH3IndexMemory", status)
    if status:
        fail("SH3WireExit", status)
    if sent != len(request):
        fail("SH3WireFrame", "incomplete request")
    return bytes(reply)


def exchange(fd, module, occupied, declarations, *, on_started=None, timeout=15, capacity=MAX_ENTRIES):
    request = encode_request(module, occupied, declarations, capacity=capacity)
    maximum = size_bytes(12, (len(declarations), 11))
    try:
        with subprocess.Popen([f"/proc/self/fd/{fd}"],pass_fds=(fd,),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,env={},cwd="/",bufsize=0) as process:
            try:
                if on_started is not None:
                    on_started()
                frame = pump(process,request,maximum,monotonic()+timeout)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
    except OSError as exc:
        fail("SH3WireIO", exc.errno)
    result = decode_response(frame,module,declarations)
    return {**result,"interface":INTERFACE,"inputHash":digest(request),"outputHash":digest(frame)}
