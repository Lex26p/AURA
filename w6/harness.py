"""Linux Core0 observations. Call after static admission; child gets two output descriptors."""
import ctypes
import fcntl
import math
import os
import platform
import resource
import signal
import socket
import tempfile
import time

from .common import Issue


class Filter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filters", ctypes.POINTER(Filter))]


def confined_exec(fd):
    # struct seccomp_data offsets: nr=0, arch=4, args[0]=16, args[4]=48.
    # Pin the empty pathname as well as the descriptor. The read-only, zeroed
    # bootstrap mapping disappears at exec. Validated fixed ELF segments are
    # below it and the loaded process has no mmap syscall.
    sentinel = 1 << 35
    load, eq, ret = 0x20, 0x15, 0x06
    kill, allow = 0x80000000, 0x7fff0000
    rules = [(load,0,0,4), (eq,1,0,0xc000003e), (ret,0,0,kill), (load,0,0,0),
             (eq,0,4,1), (load,0,0,16), (eq,1,0,1), (eq,0,15,2), (ret,0,0,allow),
             (eq,0,1,60), (ret,0,0,allow), (eq,0,1,231), (ret,0,0,allow),
             (eq,0,9,322), (load,0,0,16), (eq,0,7,fd), (load,0,0,48),
             (eq,0,5,0x1000), (load,0,0,24), (eq,0,3,sentinel & 0xffffffff),
             (load,0,0,28), (eq,0,1,sentinel >> 32), (ret,0,0,allow), (ret,0,0,kill)]
    # None of the Python/libc preparation below runs after seccomp is installed.
    array = (Filter * len(rules))(*(Filter(*r) for r in rules))
    prog = Program(len(array), array)
    libc = ctypes.CDLL(None, use_errno=True)
    args = (ctypes.c_char_p * 2)(b"aura", None)
    env = (ctypes.c_char_p * 1)(None)
    execute = libc.execveat
    terminate = libc._exit
    write = libc.write
    marker = b"AURA.W6:bootstrap-failure"
    libc.mmap.restype=ctypes.c_void_p
    path=libc.mmap(ctypes.c_void_p(sentinel),4096,1,0x100022,-1,0)
    if path!=sentinel or libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(prog), 0, 0):
        write(2, marker, len(marker))
        terminate(254)
    execute(fd, ctypes.c_void_p(sentinel), args, env, 0x1000)
    write(2, marker, len(marker))
    terminate(254)


def run(image, *, timeout=5, max_output=2097152, mode="normal"):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise Issue("TargetUnavailable", platform.platform(), "Unknown")
    if mode not in ("normal", "packets", "closed", "short", "broken-default", "broken-ignore"):
        raise Issue("HarnessMode", mode, "Unknown")
    if not (0 < timeout <= 60 and 0 < max_output <= 8 * 1024 * 1024):
        raise Issue("HarnessBudget", [timeout, max_output], "Unknown")
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="aura-w6-") as folder, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        filename = os.path.join(folder, "observed")
        with open(filename, "xb") as f:
            f.write(image)
        os.chmod(filename, 0o500)
        fd = os.open(filename, os.O_RDONLY | os.O_CLOEXEC)
        reader = writer = None
        packets = []
        pid = None
        try:
            if mode == "packets":
                left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                reader, writer = left.detach(), right.detach()
                os.set_blocking(reader, False)
            elif mode in ("short", "broken-default", "broken-ignore"):
                reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
                fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096)
                if mode != "short":
                    os.close(reader)
                    reader = None
            pid = os.fork()
            if pid == 0:
                try:
                    os.setsid()
                    os.chdir(folder)
                    os.dup2(err.fileno(), 2)
                    if mode == "closed":
                        os.close(1)
                    else:
                        os.dup2(writer if writer is not None else out.fileno(), 1)
                    os.close(0)
                    os.closerange(3, fd)
                    os.closerange(fd + 1, 1048576)
                    signal.signal(signal.SIGPIPE, signal.SIG_IGN if mode == "broken-ignore" else signal.SIG_DFL)
                    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
                    for key, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, max(1, math.ceil(timeout))),
                                       (resource.RLIMIT_AS, 256 << 20), (resource.RLIMIT_STACK, 8 << 20),
                                       (resource.RLIMIT_FSIZE, max_output + 1), (resource.RLIMIT_NOFILE, 16),
                                       (resource.RLIMIT_NPROC, 0)):
                        resource.setrlimit(key, (limit, limit))
                    confined_exec(fd)
                except BaseException:
                    os.write(2,b"AURA.W6:bootstrap-failure")
                    os._exit(254)
            if writer is not None:
                os.close(writer)
                writer = None
            packet_bytes = 0
            def drain():
                nonlocal packet_bytes
                while mode == "packets":
                    try:
                        data = os.read(reader, min(max_output + 1, 262144))
                    except BlockingIOError:
                        break
                    if not data:
                        break
                    packet_bytes += len(data)
                    if packet_bytes > max_output or len(packets) >= 32768:
                        raise Issue("ResourceLimit", "packet output", "Unknown")
                    packets.append(data)
            while True:
                drain()
                waited, status, usage = os.wait4(pid, os.WNOHANG)
                if waited:
                    pid = None
                    break
                if time.monotonic() - started >= timeout:
                    raise Issue("ResourceLimit", "wall timeout", "Unknown")
                time.sleep(0.002)
            drain()
            out.seek(0)
            err.seek(0)
            stdout = out.read(max_output + 1)
            if mode == "packets":
                stdout = b"".join(packets)
            if mode == "short":
                stdout = os.read(reader, 8192)
            stderr = err.read(max_output + 1)
            rc = os.waitstatus_to_exitcode(status)
            if len(stdout) + len(stderr) > max_output or rc in (-signal.SIGXCPU, -signal.SIGXFSZ):
                raise Issue("ResourceLimit", "CPU/output", "Unknown")
            if rc == -signal.SIGSYS:
                raise Issue("UnexpectedSyscall", "Linux seccomp")
            if rc == 254 and stderr == b"AURA.W6:bootstrap-failure":
                raise Issue("HarnessBootstrap","failed to confine or start ELF","Unknown")
            return dict(exitCode=rc if rc >= 0 else None, signal=-rc if rc < 0 else None,
                        stdout=stdout, stderr=stderr, packets=packets, peakKiB=usage.ru_maxrss,
                        elapsedMs=round((time.monotonic() - started)*1000, 3))
        finally:
            if pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
            for opened in (fd, writer, reader):
                if opened is not None:
                    os.close(opened)

