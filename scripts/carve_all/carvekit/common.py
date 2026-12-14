"""Helpers every part of carvekit uses: logging, running tools, hashing, formats."""

import calendar
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

PIPE = subprocess.PIPE
DEVNULL = subprocess.DEVNULL
STDOUT = subprocess.STDOUT
ENC, ERRS = "utf-8", "surrogateescape"   # file names are bytes; keep any that are not UTF-8
BUF = 1 << 20


def dec(b):
    return b.decode(ENC, ERRS)


def enc(s):
    return s.encode(ENC, ERRS)


def ts():
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())


def hms():
    return time.strftime("%H:%M:%S", time.gmtime())


def stamp():
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


class Fatal(Exception):
    """Ends the run with an ERROR line and exit status rc."""

    def __init__(self, msg, rc=1):
        super().__init__(msg)
        self.rc = rc


def die(msg, rc=1):
    raise Fatal(msg, rc)


class Log:
    """The console and carve.log: INFO and DEBUG to stdout, WARN and ERROR to stderr, all to the log."""

    def __init__(self):
        self.file = None
        self.verbose = False

    def raw(self, text, err=False):
        stream = sys.stderr if err else sys.stdout
        try:
            stream.write(text)
            stream.flush()
        except (BrokenPipeError, ValueError):
            pass
        if self.file:
            self.file.write(text)
            self.file.flush()

    def echo(self, text=""):
        self.raw(text + "\n")

    def info(self, msg):
        self.raw(f"{hms()} INFO  {msg}\n")

    def warn(self, msg):
        self.raw(f"{hms()} WARN  {msg}\n", err=True)

    def error(self, msg):
        self.raw(f"{hms()} ERROR {msg}\n", err=True)

    def debug(self, msg):
        if self.verbose:
            self.raw(f"{hms()} DEBUG {msg}\n")

    def open(self, path):
        self.file = open(path, "a", encoding=ENC, errors=ERRS)

    def close(self):
        if self.file:
            self.file.close()
            self.file = None


LOG = Log()

# -v: every command any process of the run starts, with its exit status, in debug/trace.log.
_trace = {"path": None, "fh": None}


def set_trace(path):
    _trace["path"], _trace["fh"] = path, None


def trace(msg):
    if not _trace["path"]:
        return
    if _trace["fh"] is None:
        _trace["fh"] = open(_trace["path"], "a", encoding=ENC, errors=ERRS, buffering=1)
    _trace["fh"].write(f"{time.time():.6f} [{os.getpid()}] {msg}\n")


def close_trace():
    if _trace["fh"]:
        _trace["fh"].close()
    _trace["path"], _trace["fh"] = None, None


def run(cmd, *, stdin=None, stdout=None, stderr=None, input=None, cwd=None, env=None):
    """Runs a tool and returns its CompletedProcess; never raises. A tool that cannot start exits 127."""
    cmd = [str(c) for c in cmd]
    if input is None and stdin is None:
        stdin = DEVNULL
    t0 = time.monotonic()
    trace("+ " + shlex.join(cmd))
    try:
        p = subprocess.run(cmd, stdin=stdin, stdout=stdout, stderr=stderr, input=input, cwd=cwd, env=env)
    except OSError as e:
        p = subprocess.CompletedProcess(cmd, 127, b"" if stdout == PIPE else None,
                                        enc(f"{cmd[0]}: {e}\n") if stderr == PIPE else None)
    trace(f"  exit {p.returncode} after {time.monotonic() - t0:.3f} s")
    if p.returncode:
        LOG.debug(f"command failed with status {p.returncode}: {shlex.join(cmd)}")
    return p


def popen(cmd, **kw):
    """subprocess.Popen, traced like run()."""
    cmd = [str(c) for c in cmd]
    kw.setdefault("stdin", DEVNULL)
    trace("+ " + shlex.join(cmd))
    return subprocess.Popen(cmd, **kw)


def output(cmd, merge=False, env=None):
    """A tool's standard output as text (with its error output if merge), whatever its exit status."""
    p = run(cmd, stdout=PIPE, stderr=STDOUT if merge else DEVNULL, env=env)
    return dec(p.stdout or b"")


def have(tool):
    return shutil.which(tool) is not None


def vnum(cmd):
    """The first version number in a tool's output, e.g. 4.12.1."""
    m = re.search(r"[0-9]+\.[0-9]+(?:\.[0-9]+)*", output(cmd, merge=True))
    return m.group() if m else "unknown"


def tool_version(pattern, cmd):
    """The first line of a tool's version output that matches pattern."""
    for line in output(cmd, merge=True).splitlines():
        if re.search(pattern, line, re.I):
            return line
    return "unknown"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(BUF)
            if not b:
                return h.hexdigest()
            h.update(b)


def hash_file(path, algos):
    """{algorithm: hex digest} of a file, every algorithm in one read."""
    hs = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as f:
        while True:
            b = f.read(BUF)
            if not b:
                return {a: h.hexdigest() for a, h in hs.items()}
            for h in hs.values():
                h.update(b)


HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
HASH_BY_LENGTH = {32: "md5", 40: "sha1", 64: "sha256"}


def size(path):
    return os.stat(path).st_size


def free_bytes(path):
    s = os.statvfs(path)
    return s.f_bavail * s.f_frsize


def human(b):
    """Bytes as bytes, KiB, MiB, GiB or TiB."""
    units = ["bytes", "KiB", "MiB", "GiB", "TiB"]
    v, i = float(b), 0
    while v >= 1024 and i < 4:
        v /= 1024
        i += 1
    return f"{int(v)} {units[i]}" if i == 0 else f"{v:.1f} {units[i]}"


def sum_line(h, path):
    """A sha256sum line, with sha256sum's escaping of backslashes, newlines and carriage returns."""
    if any(c in path for c in "\\\n\r"):
        return "\\" + h + "  " + path.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return f"{h}  {path}"


def parse_sum_line(line):
    """(hash, path) from a sha256sum line, escapes undone."""
    esc = line.startswith("\\")
    if esc:
        line = line[1:]
    h, path = line[:64], line[66:]
    if esc:
        path = re.sub(r"\\(.)", lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), path)
    return h, path


def join_list(items):
    return ", ".join(items)


_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z$")


def iso_parts(v):
    """(seconds since 1970, nanoseconds) of an ISO 8601 UTC time as metadata.tsv holds it, or None."""
    m = _ISO.match(v or "")
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    sec = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return sec, int((m.group(7) or "").ljust(9, "0")[:9])


def iso_ns(v):
    p = iso_parts(v)
    return None if p is None else p[0] * 1_000_000_000 + p[1]


def read_tsv(path):
    """Rows of a TSV file with a header line, as dicts."""
    with open(path, encoding=ENC, errors=ERRS, newline="\n") as f:
        head = f.readline().rstrip("\n").split("\t")
        rows = []
        for line in f:
            vals = line.rstrip("\n").split("\t")
            vals += [""] * (len(head) - len(vals))
            rows.append(dict(zip(head, vals)))
        return rows


def write_text(path, text):
    with open(path, "w", encoding=ENC, errors=ERRS) as f:
        f.write(text)
