"""AURA.SH2.ModuleProbe/1, one bounded Linux pipe exchange with an admitted image."""
import json
import os
import selectors
import struct
import subprocess
from time import monotonic

from frontend import Diagnostic
from publication import digest


INTERFACE = "AURA.SH2.ModuleProbe/1"
MAX_RAW = MAX_METADATA = 1 << 20
U64_MAX = (1 << 64) - 1
REQUEST = 1397248562
REPLY = REQUEST + 1
END_REQUEST = REQUEST + 2
END_REPLY = REQUEST + 3
MAX_REPLY = 40 + MAX_RAW + MAX_METADATA
CHUNK = 65536


def fail(code, detail):
    raise Diagnostic(code, detail, "sh2-wire", None)


def packed_bytes(length):
    if type(length) is not int or not 0 <= length <= U64_MAX:
        fail("SH2WireSizeOverflow", "unsigned 64-bit length")
    words, tail = divmod(length, 8)
    words += bool(tail)
    if words > U64_MAX // 8:
        fail("SH2WireSizeOverflow", "word count times eight")
    return words * 8


def reply_size(raw_length, metadata_length, limit=MAX_REPLY):
    size = 40  # four header words and the required end marker
    for length in (raw_length, metadata_length):
        rounded = packed_bytes(length)
        if rounded > U64_MAX - size:
            fail("SH2WireSizeOverflow", "reply header and padded fields")
        size += rounded
    if size > limit:
        fail("SH2WireBudget", "reply length")
    return size


def metadata_bytes(document, profile, observation, limit):
    value = {"document": document, "profile": profile, "observation": observation}
    # iterencode may allocate an entire escaped string before yielding it.
    # Meter its exact ensure_ascii representation before invoking the encoder.
    remaining = limit

    def consume(count):
        nonlocal remaining
        if count > remaining:
            fail("SH2WireBudget", "encoded metadata length")
        remaining -= count

    def inspect(node, depth):
        if depth > 64:
            fail("SH2WireBudget", "metadata depth")
        if type(node) is str:
            consume(2 + len(node))  # quotes plus at least one byte per character
            for char in node:
                code = ord(char)
                if char in '"\\\b\f\n\r\t':
                    consume(1)
                elif code < 32 or code >= 127:
                    consume(5 if code <= 0xffff else 11)
        elif type(node) in (list, tuple, dict):
            consume(2 + max(0, len(node) - 1))  # delimiters and commas
            if type(node) is dict:
                consume(len(node))  # colon after each key
                for key, child in node.items():
                    if type(key) is not str:
                        fail("SH2WireMetadata", "non-string object key")
                    inspect(key, depth + 1)
                    inspect(child, depth + 1)
            else:
                for child in node:
                    inspect(child, depth + 1)
        elif type(node) is int:
            if node.bit_length() > 64:
                fail("SH2WireMetadata", "integer outside metadata range")
            consume(len(str(node)))
        elif node is None or type(node) is bool:
            consume(5 if node is False else 4)
        else:
            fail("SH2WireMetadata", "unsupported metadata value")

    inspect(value, 0)
    encoder = json.JSONEncoder(ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    encoded = bytearray()
    for fragment in encoder.iterencode(value):
        if len(fragment) > limit - len(encoded):
            fail("SH2WireBudget", "encoded metadata length")
        encoded.extend(fragment.encode("ascii"))
    if len(encoded) != limit - remaining:
        fail("SH2WireMetadata", "metadata size disagrees with encoder")
    return bytes(encoded)


def prepare(raw, document, profile, observation, raw_limit, metadata_limit, reply_limit):
    if type(raw) is not bytes:
        fail("SH2WireSnapshot", "immutable bytes required")
    if not (0 <= raw_limit <= MAX_RAW and 0 <= metadata_limit <= MAX_METADATA and 0 <= reply_limit <= MAX_REPLY):
        fail("SH2WireBudget", "limits outside interface")
    if len(raw) > raw_limit:
        fail("SH2WireBudget", "document length")
    meta = metadata_bytes(document, profile, observation, metadata_limit)
    reply_size(len(raw), len(meta), reply_limit)
    payload = (raw, bytes((-len(raw)) % 8), meta, bytes((-len(meta)) % 8))
    inp = b"".join((struct.pack("<6Q", REQUEST, 1, raw_limit, metadata_limit, len(raw), len(meta)),
                    *payload, struct.pack("<Q", END_REQUEST)))
    output = b"".join((struct.pack("<4Q", REPLY, 1, len(raw), len(meta)), *payload, struct.pack("<Q", END_REPLY)))
    receipt = {"interface": INTERFACE, "document": document, "rawBytes": len(raw), "rawHash": digest(raw),
               "metadataBytes": len(meta), "metadataHash": digest(meta), "observation": observation}
    return inp, output, receipt


def expected_receipt(raw, *, document, profile, observation):
    """Reconstruct the successful observation without executing the component."""
    return prepare(raw, document, profile, observation, MAX_RAW, MAX_METADATA, MAX_REPLY)[2]


def pump(process, request, expected, deadline):
    sent = received = 0
    with selectors.DefaultSelector() as selector:
        for stream, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ),
                              (process.stderr, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event)
        while selector.get_map():
            remaining = deadline - monotonic()
            if remaining <= 0:
                fail("SH2WireTimeout", "module probe")
            for key, _ in selector.select(remaining):
                stream = key.fileobj
                try:
                    if stream is process.stdin:
                        try:
                            sent += os.write(key.fd, request[sent:sent + CHUNK])
                        except BrokenPipeError:
                            pass  # The exit code records an early native refusal.
                        else:
                            if sent < len(request):
                                continue
                    else:
                        block = os.read(key.fd, CHUNK)
                        if block:
                            if stream is process.stderr:
                                fail("SH2WireUnexpectedStderr", "module probe")
                            if len(block) > len(expected) - received:
                                fail("SH2WireReplyLength", "extra bytes")
                            if block != expected[received:received + len(block)]:
                                fail("SH2WireMismatch", "response differs at or after byte " + str(received))
                            received += len(block)
                            continue
                except BlockingIOError:
                    continue
                selector.unregister(stream)
                stream.close()
    try:
        status = process.wait(timeout=max(0, deadline - monotonic()))
    except subprocess.TimeoutExpired:
        fail("SH2WireTimeout", "module probe exit")
    if status != 0:
        fail("SH2WireExit", status)
    if sent != len(request) or received != len(expected):
        fail("SH2WireReplyLength", "incomplete exchange")


def exchange(executable_fd, raw, *, document, profile, observation, timeout=15, raw_limit=MAX_RAW,
             metadata_limit=MAX_METADATA, reply_limit=MAX_REPLY, on_started=None):
    request, expected, receipt = prepare(raw, document, profile, observation, raw_limit, metadata_limit, reply_limit)
    try:
        # fd ownership stays with admission. No project, workspace or source path
        # is inherited by the process as an open descriptor or environment entry.
        with subprocess.Popen([f"/proc/self/fd/{executable_fd}"], pass_fds=(executable_fd,), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={}, cwd="/", bufsize=0) as process:
            try:
                if on_started is not None:
                    on_started()
                pump(process, request, expected, monotonic() + timeout)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
    except OSError as exc:
        fail("SH2WireIO", exc.errno)
    return receipt
