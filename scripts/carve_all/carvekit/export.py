"""Export mode (-E): every file of a volume, by name, hashed as it leaves the image and once written."""

import errno
import fnmatch
import hashlib
import multiprocessing
import os
import re
import shutil
import signal
import tempfile

from . import wof
from .common import (BUF, DEVNULL, ENC, ERRS, LOG, PIPE, STDOUT, dec, enc, have, iso_ns, popen,
                     read_tsv, run, set_trace, sha256_file, size, sum_line, free_bytes, write_text)

EXPORT_CHUNK = 200                 # worklist entries per worker job
HOLE_MIN = 64 * 1024 * 1024        # sparsify written files from this size
TXT = {"encoding": ENC, "errors": ERRS, "newline": "\n"}

META_COLS = ["status", "export_path", "address", "state", "type", "size_metadata", "size_written",
             "sha256_image", "sha256_export", "times_applied", "si_created", "si_modified", "si_mft_modified",
             "si_accessed", "fn_created", "fn_modified", "fn_mft_modified", "fn_accessed", "fs_path", "flags",
             "security_id", "hardlink_of", "units_reused"]
TIME_COLS = META_COLS[10:18]
# Statuses of a file whose data was written: another name of it can be linked to that copy.
EXPORTED = {"verified", "size-mismatch", "read-error", "decompressed", "decompress-error", "placeholder",
            "overwritten", "partly-overwritten", "encrypted-efs"}


# ---------------------------------------------------------------- istat

_SEC_END = re.compile(r"^(Attributes|Sectors|Direct Blocks):")
_UNNAMED_DATA = re.compile(r"^Type: \$DATA \(128-[0-9]+\) +Name: N/A ")
_SIZE_LINE = re.compile(r"^Size: [0-9]+$")
_TIME_KEYS = {"Created": "b", "File Modified": "m", "Written": "m", "MFT Modified": "c", "Accessed": "a"}


def _iso(v):
    v = re.sub(r" \(UTC\)$", "", v)
    if v == "" or v.startswith("0000-00-00"):
        return ""
    return v.replace(" ", "T", 1) + "Z"


def parse_istat(text, tid):
    """From istat output: the size of attribute tid (or of the unnamed $DATA, or FAT's Size:), the
    $STANDARD_INFORMATION and first $FILE_NAME times (FAT: the directory entry times) as ISO 8601 UTC
    at istat's full precision, the flags (FAT: File Attributes) and the NTFS security ID."""
    sec, nfn, flags, secid, size_, t = "", 0, "", "", "", {}
    for line in text.split("\n"):
        if line.startswith("$STANDARD_INFORMATION Attribute Values:"):
            sec = "si"
            continue
        if line.startswith("$FILE_NAME Attribute Values:"):
            sec = "fn" if nfn == 0 else ""
            nfn += 1
            continue
        if line.startswith("Directory Entry Times:"):
            sec = "si"
            continue
        if _SEC_END.match(line):
            sec = ""
        if sec == "si" and line.startswith("Flags: ") and flags == "":
            flags = line[7:]
        if sec == "si" and line.startswith("Security ID: "):
            w = line.split()
            secid = w[2] if len(w) > 2 else ""
        if line.startswith("File Attributes: "):
            flags = line[17:]
        if sec and ":\t" in line:
            label, value = line.split(":\t", 1)
            if label in _TIME_KEYS:
                t[sec + _TIME_KEYS[label]] = _iso(value)
        if line.startswith("Type: ") and size_ == "":
            m = re.search(r"size: [0-9]+", line)
            if m and ((f"({tid})" in line) if tid else _UNNAMED_DATA.match(line)):
                size_ = m.group()[6:]
        if size_ == "" and _SIZE_LINE.match(line):
            size_ = line[6:]
    times = [t.get(k, "") for k in ("sib", "sim", "sic", "sia", "fnb", "fnm", "fnc", "fna")]
    return size_, times, flags, secid


# ---------------------------------------------------------------- worklist

_SUFFIX = re.compile(rb".\.[^.]+$", re.S)


class Namer:
    """Export paths: names longer than the output filesystem allows (in bytes) are shortened, the
    same way every time, and listed. NTFS names of 255 UTF-16 units can take 765 bytes as UTF-8."""

    def __init__(self, maxlen):
        self.max = maxlen
        self.alias = {}
        self.log = []      # (fs_path, export_path) of each shortened name

    def fit(self, name, tag):
        """name with ~tag before its extension, cut to the limit without splitting a UTF-8 character."""
        ext, base = b"", name
        m = _SUFFIX.search(name)
        if m and len(m.group()) - 1 <= 16:
            ext, base = name[m.start() + 1:], name[:m.start() + 1]
        room = max(self.max - len(ext) - len(tag) - 1, 0)
        if len(base) > room:
            base = base[:room]
            while base and 0x80 <= base[-1] < 0xC0:
                base = base[:-1]
            if base and base[-1] >= 0xC0:
                base = base[:-1]
        return base + b"~" + tag + ext

    def short(self, path):
        if len(path) <= self.max:
            return path
        key, out = b"", []
        for i, p in enumerate(path.split(b"/")):
            key = p if i == 0 else key + b"/" + p
            if len(p) > self.max:
                if key not in self.alias:
                    self.alias[key] = self.fit(p, b"L%d" % (len(self.alias) + 1))
                    self.log.append((key, b"/".join(out + [self.alias[key]])))
                p = self.alias[key]
            out.append(p)
        return b"/".join(out)


def build_worklist(fls_lines, namer):
    """From fls -r -p lines (bytes): the entries to export, as (kind, state, address, fs path,
    destination, WofCompressedData address), and the other names of files already listed
    (NTFS hard links), as (link, state, address, fs path, destination, first name's destination, WOF)."""
    parsed, wofs = [], {}
    for raw in fls_lines:
        if b"\t" not in raw:
            continue
        head, path = raw.split(b"\t", 1)
        h = head.split()
        if not h:
            continue
        addr = h[-1][:-1] if h[-1].endswith(b":") else h[-1]
        state = "deleted" if len(h) > 1 and h[1] == b"*" else "allocated"
        parsed.append((h, state, addr, path))
        # A WOF-compressed file keeps its data in this stream, listed after the file itself.
        if path.endswith(b":WofCompressedData") and not addr.endswith(b"(realloc)"):
            wofs[(state, addr.split(b"-", 1)[0])] = addr

    work, links, seen, first = [], [], set(), {}
    for h, state, addr, path in parsed:
        mtype = h[0][2:3]
        w = wofs.get((state, addr.split(b"-", 1)[0]), b"")
        if w == addr:
            w = b""
        if addr.endswith(b"(realloc)"):
            work.append(("reused", state, addr[:-9], path, b"", b""))
            continue
        if path == b"$BadClus:$Bad":
            work.append(("sparse", state, addr, path, b"", b""))
            continue
        # $OrphanFiles is a virtual folder (type V) that holds only deleted files. Names are shortened
        # by path, not by tree, so an allocated folder gets the same name under both trees.
        tree = b"02_deleted" if state == "deleted" or mtype == b"V" else b"01_allocated"
        dest = tree + b"/" + namer.short(path)
        if mtype in (b"d", b"V"):
            work.append(("dir", state, addr, path, dest, b""))
            continue
        if mtype not in (b"r", b"v"):
            work.append(("other", state, addr, path, b"", b""))
            continue
        if dest in seen:   # a second entry with the same path: its address goes before the extension
            d, name = dest.rsplit(b"/", 1)
            m = _SUFFIX.search(name)
            dup = (name[:m.start() + 1] + b"~" + addr + name[m.start() + 1:]) if m else name + b"~" + addr
            if len(dup) > namer.max:
                dup = namer.fit(name, addr)
            dest = d + b"/" + dup
        seen.add(dest)
        if (state, addr) in first:
            links.append(("link", state, addr, path, dest, first[(state, addr)], w))
            continue
        first[(state, addr)] = dest
        work.append(("file", state, addr, path, dest, w))

    def s(t):
        return tuple(x if isinstance(x, str) else dec(x) for x in t)
    return [s(e) for e in work], [s(e) for e in links]


# ---------------------------------------------------------------- workers

def _tsk(cfg, tool, args):
    return [tool, "-b", str(cfg["sector"]), "-o", str(cfg["offset"]), cfg["image"]] + list(args)


def _init_worker(trace_path):
    signal.signal(signal.SIGINT, signal.SIG_IGN)   # the main process handles an interrupt
    set_trace(trace_path)


def reparse_point(cfg, entry):
    """The first 24 bytes of MFT entry's $REPARSE_POINT attribute, as hex."""
    p = run(_tsk(cfg, "icat", [f"{entry}-192"]), stdout=PIPE, stderr=DEVNULL)
    return (p.stdout or b"")[:24].hex()


def wof_algorithm(cfg, entry):
    """The WOF compression of an MFT entry, from its reparse point; "auto" if unreadable."""
    rp = reparse_point(cfg, entry)
    # Tag 0x80000017 (WOF), provider 2 (a compressed file), then the algorithm.
    if rp[0:8] == "17000080" and rp[24:32] == "02000000":
        return {"00000000": "xpress4k", "01000000": "lzx", "02000000": "xpress8k",
                "03000000": "xpress16k"}.get(rp[40:48], "auto")
    return "auto"


def placeholder_kind(cfg, entry):
    """For a sparse reparse point file without a WOF stream: why its content is not in the volume."""
    rp = reparse_point(cfg, entry)
    if fnmatch.fnmatchcase(rp, "1a?00090*"):
        return "a cloud file (OneDrive or another sync client) whose content was not downloaded"
    if fnmatch.fnmatchcase(rp, "17000080" + "?" * 16 + "01000000*"):
        return "a WIMBoot file whose content is in an external WIM file"
    if fnmatch.fnmatchcase(rp, "17000080" + "?" * 16 + "02000000*"):
        return "a WOF-compressed file whose WofCompressedData stream is missing"
    return ""


_BITMAP = {}
_RUN = re.compile(r"^\s*Starting address: (\d+|X), length: (\d+)\s*(Sparse)?")


def allocation_bitmap(r, path):
    """Writes the volume's allocated data units (clusters on NTFS, sectors on FAT and exFAT) as a bit array,
    from blkls -l -a; returns sleuthkit's name for the unit, or None if blkls failed."""
    p = popen(r.disk.cmd("blkls", r.offset, ["-l", "-a"]), stdout=PIPE, stderr=DEVNULL)
    bm, unit = bytearray(), "unit"
    for line in p.stdout:
        a, _, rest = line.rstrip(b"\n").partition(b"|")
        if not a.isdigit():
            if a == b"blkls":
                unit = dec(rest.rsplit(b"|", 1)[-1]).lower() or unit
            continue
        n = int(a)
        if n >> 3 >= len(bm):
            bm.extend(bytes(max((n >> 3) + 1 - len(bm), 1 << 20)))
        bm[n >> 3] |= 1 << (n & 7)
    p.stdout.close()
    if p.wait():
        return None
    with open(path, "wb") as f:
        f.write(bm)
    return unit


def data_runs(cfg, addr):
    """(first unit, count) of each run of the attribute at addr (entry-type-id), or of the file's data on
    filesystems without attributes (FAT, exFAT, ext); sparse runs left out."""
    entry, _, tid = addr.partition("-")
    p = run(["istat", "-r", "-b", str(cfg["sector"]), "-o", str(cfg["offset"]), cfg["image"], entry],
            stdout=PIPE, stderr=DEVNULL)
    runs, take = [], not tid
    for line in dec(p.stdout or b"").split("\n"):
        if line.startswith("Type: "):
            take = bool(tid) and f"({tid})" in line
            continue
        m = _RUN.match(line)
        if m and take and m.group(1) != "X" and not m.group(3):
            runs.append((int(m.group(1)), int(m.group(2))))
    return runs


def units_reused(cfg, addr):
    """(units now allocated, units) of the data of a deleted file's attribute."""
    path = cfg["alloc"]
    if path not in _BITMAP:
        with open(path, "rb") as f:
            _BITMAP[path] = f.read()
    bm = _BITMAP[path]
    used = total = 0
    for start, count in data_runs(cfg, addr):
        total += count
        for u in range(start, start + count):
            if u >> 3 < len(bm) and bm[u >> 3] >> (u & 7) & 1:
                used += 1
    return used, total


class _Tee:
    """Writes the copy and hashes the data it is given; a write error stops the writing, not the hashing."""

    def __init__(self, path):
        self.h = hashlib.sha256()
        self.err = None
        try:
            self.f = open(path, "wb")
        except OSError as e:
            self.f, self.err = None, e

    def write(self, b):
        self.h.update(b)
        if self.f:
            try:
                self.f.write(b)
            except OSError as e:
                self.err = e
                self._close()

    def _close(self):
        try:
            self.f.close()
        except OSError as e:
            self.err = self.err or e
        self.f = None

    def close(self):
        if self.f:
            self._close()
        return self.h.hexdigest()


def _errtext(fh):
    fh.seek(0)
    return dec(fh.read()).replace("\n", " ")


def _export_file(cfg, addr, fspath, dest, wof_addr, esize, times8, flags, errline):
    """Writes one file's copy; returns status, sha256 as read, sha256 as written, size written, times set."""
    f = os.path.join(cfg["outbase"], dest)
    d = os.path.dirname(f)
    if not os.path.isdir(d):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError as e:
            errline(f"mkdir: {d}: {e.strerror}")
    rc_i = rc_d = 0
    why = ""
    tee = _Tee(f)
    with tempfile.TemporaryFile() as e1:
        if wof_addr:
            # WOF-compressed: the data is decompressed from the WofCompressedData stream and hashed
            # as it leaves the decompressor.
            algo = wof_algorithm(cfg, addr.split("-", 1)[0])
            p = run(_tsk(cfg, "icat", [wof_addr]), stdout=PIPE, stderr=e1)
            rc_i = p.returncode
            try:
                data, problem = wof.decompress(p.stdout or b"", algo, int(esize))
            except Exception as e:   # a decoder bug must not stop the export
                data, problem = bytes(int(esize)), f"decoder failed: {e!r}; written as zeros"
            if problem:
                rc_d = 3
                errline(f"WOF {algo}: {problem} ")
            for i in range(0, len(data), BUF):
                tee.write(data[i:i + BUF])
        else:
            p = popen(_tsk(cfg, "icat", [addr]), stdout=PIPE, stderr=e1)
            while True:
                b = p.stdout.read(BUF)
                if not b:
                    break
                tee.write(b)
            p.stdout.close()
            rc_i = p.wait()
            # Only a file's own data can be a placeholder. Its named streams (file:stream; Windows names
            # cannot hold ':') share its reparse point and flags, but hold their own data, such as the
            # :WofCompressedData stream of a WOF-compressed file.
            if "Reparse Point" in flags and "Sparse" in flags and ":" not in fspath.rsplit("/", 1)[-1]:
                why = placeholder_kind(cfg, addr.split("-", 1)[0])
        src = tee.close()
        emsg = _errtext(e1)
    if emsg:
        errline(emsg)
    if tee.err:
        errline(f"write: {f}: {tee.err.strerror or tee.err}")

    wsize = dst = ""
    if os.path.isfile(f):
        wsize = str(os.path.getsize(f))
        # Large runs of zeros (sparse files such as $UsnJrnl:$J) become holes; the content is unchanged.
        if cfg["dig_holes"] and int(wsize) >= HOLE_MIN:
            run(["fallocate", "--dig-holes", "--", f], stdout=DEVNULL, stderr=DEVNULL)
        try:
            dst = sha256_file(f)
        except OSError:
            dst = ""
    if tee.err or not dst:
        status = "write-error"
    elif src != dst:
        status = "FAILED"
    elif wof_addr and (rc_i or rc_d):
        status = "decompress-error"
    elif rc_i:
        status = "read-error"
    elif esize != wsize:
        status = "size-mismatch"
    elif wof_addr:
        status = "decompressed"
    elif why:
        status = "placeholder"
        errline(f"placeholder: {why}; the copy holds zeros where the content is missing")
    else:
        status = "verified"

    times = "none"
    si_m, si_a = times8[1], times8[3]
    if os.path.isfile(f) and si_m:
        try:
            m = iso_ns(si_m)
            if m is None:
                raise ValueError(f"invalid time {si_m!r}")
            os.utime(f, ns=(os.stat(f).st_atime_ns, m))
            times = "mtime"
            if si_a:
                a = iso_ns(si_a)
                if a is None:
                    raise ValueError(f"invalid time {si_a!r}")
                os.utime(f, ns=(a, m))
                times = "mtime,atime"
        except (OSError, ValueError) as e:
            errline(f"times: {e}")
    return status, src, dst, wsize, times


def export_entries(cfg, idx, entries):
    """Exports worklist entries; writes chunk.<idx>.rows (metadata.tsv rows), .istat and .err."""
    base = os.path.join(cfg["work"], f"chunk.{idx:06d}")
    env = dict(os.environ, TZ="UTC")
    with open(base + ".rows", "w", **TXT) as rows, open(base + ".istat", "w", **TXT) as ist, \
            open(base + ".err", "w", **TXT) as err:
        for kind, state, addr, fspath, dest, wof_addr in entries:
            def errline(msg, addr=addr, fspath=fspath):
                err.write(f"{addr}\t{fspath}\t{msg}\n")
            status = src = dst = wsize = esize = times = flags = secid = ""
            times8 = [""] * 8
            if kind in ("file", "dir"):
                p = run(_tsk(cfg, "istat", [addr]), stdout=PIPE, stderr=STDOUT, env=env)
                st = dec(p.stdout or b"").rstrip("\n")
                ist.write(f"==== {addr}\t{fspath}\n{st}\n\n")
                tid = addr.split("-", 1)[1] if "-" in addr else ""
                esize, times8, flags, secid = parse_istat(st, tid)
            # No data attribute in its metadata, e.g. NTFS's reserved MFT entries 16-23 under $OrphanFiles.
            if kind == "file" and esize == "":
                kind, dest = "nodata", ""
            if kind == "file":
                status, src, dst, wsize, times = _export_file(cfg, addr, fspath, dest, wof_addr, esize, times8,
                                                              flags, errline)
            elif kind == "dir":
                status = "folder"
            elif kind == "nodata":
                status = "not exported: no data attribute in its metadata"
            elif kind == "reused":
                status = "not exported: MFT entry reused by another file"
            elif kind == "sparse":
                status = "not exported: sparse, as large as the volume"
            else:
                status = "not exported: not a regular file"
            # A deleted file's clusters may have gone to another file since: its copy then holds that data.
            reused = ""
            if kind == "file" and state == "deleted" and status in EXPORTED and cfg.get("alloc"):
                used, total = units_reused(cfg, wof_addr or addr)
                if total:
                    reused = f"{used}/{total}"
                    if used == total:
                        status = "overwritten"
                    elif used:
                        status = "partly-overwritten"
            # NTFS's Encrypted flag (EFS): the copy is the ciphertext, exactly as on the disk.
            if status == "verified" and "Encrypted" in flags.split(", "):
                status = "encrypted-efs"
            row = [status, dest, addr, state, kind, esize, wsize, src, dst, times] + times8 + \
                [fspath, flags, secid, "", reused]
            rows.write("\t".join(row) + "\n")
    return idx


# ---------------------------------------------------------------- export mode

def export_files(r):
    sectors = r.disk.partition_sectors(r.offset)
    vol_bytes = sectors * r.sector if sectors else size(r.image) - r.offset * r.sector
    avail = free_bytes(r.outbase)
    if avail < vol_bytes:
        LOG.warn(f"Only {avail} bytes are free for a {vol_bytes}-byte volume. The export fails if its files do not fit.")

    for d in (r.fsdir, r.out_alloc, r.out_del):
        os.makedirs(d, exist_ok=True)
    p = run(r.disk.cmd("fsstat", r.offset), stdout=PIPE, stderr=STDOUT)
    with open(os.path.join(r.fsdir, "fsstat.txt"), "wb") as f:
        f.write(p.stdout or b"")
    if p.returncode:
        LOG.warn(f"fsstat exited non-zero; see {r.fsdir}/fsstat.txt.")

    LOG.info("Listing every file and folder with fls.")
    with open(r.bodyfile, "wb") as f:
        p = run(r.disk.cmd("fls", r.offset, ["-r", "-m", "/"]), stdout=f)
    if p.returncode:
        LOG.warn("fls exited non-zero; bodyfile.txt may be incomplete.")
    with open(r.bodyfile, "rb") as f:
        body = f.read().split(b"\n")[:-1] if os.path.getsize(r.bodyfile) else []
    r.body_entries = len(body)
    r.body_deleted = sum(1 for line in body if b" (deleted" in line)
    LOG.info(f"bodyfile.txt has {r.body_entries} entries, {r.body_deleted} of them deleted.")

    r.timeline_note = "not built (mactime not installed)"
    if r.have_mactime:
        LOG.info("Building the timeline with mactime.")
        with open(os.path.join(r.fsdir, "timeline.csv"), "wb") as f:
            p = run(["mactime", "-b", r.bodyfile, "-d", "-y"], stdout=f, stderr=PIPE, env=dict(os.environ, TZ="UTC"))
        # Newer perls warn about old syntax in sleuthkit's mactime; the warning is harmless.
        msgs = [m for m in dec(p.stderr or b"").splitlines() if not m.startswith("Old package separator")]
        if msgs:
            LOG.raw("\n".join(msgs) + "\n", err=True)
        if p.returncode:
            LOG.warn("mactime exited non-zero; timeline.csv may be incomplete.")
            r.timeline_note = "03_filesystem/timeline.csv (UTC; mactime failed, may be incomplete)"
        else:
            r.timeline_note = "03_filesystem/timeline.csv (UTC)"

    LOG.info("Listing the entries to export with fls.")
    fls_txt = os.path.join(r.fsdir, "fls.txt")
    with open(fls_txt, "wb") as f:
        p = run(r.disk.cmd("fls", r.offset, ["-r", "-p"]), stdout=f)
    if p.returncode:
        LOG.warn("fls exited non-zero; fls.txt may be incomplete.")
    os.makedirs(r.export_work, exist_ok=True)
    # Longest file name the output filesystem takes, in bytes: 255 on ext4, XFS and btrfs, 143 in an
    # eCryptfs-encrypted home folder.
    try:
        r.name_max = os.pathconf(r.outbase, "PC_NAME_MAX")
    except (OSError, ValueError):
        r.name_max = 255
    if not r.name_max or r.name_max < 64:
        r.name_max = 255
    namer = Namer(r.name_max)
    with open(fls_txt, "rb") as f:
        work, links = build_worklist(f.read().split(b"\n"), namer)
    r.n_short = len(namer.log)
    if r.n_short:
        write_text(r.shortened, "fs_path\texport_path\n" + "".join(f"{dec(a)}\t{dec(b)}\n" for a, b in namer.log))
        LOG.warn(f"{r.n_short} names are longer than the {r.name_max} bytes the output filesystem allows; "
                 f"they are exported shortened, as listed in {r.shortened}.")

    cfg = {"image": r.image, "sector": r.sector, "offset": r.offset, "outbase": r.outbase, "work": r.export_work,
           "dig_holes": have("fallocate"), "alloc": None}
    # Which data units are allocated now, to tell which deleted files' data has been reused since.
    r.reuse_note = "no deleted files"
    if any(e[0] == "file" and e[1] == "deleted" for e in work):
        LOG.info("Reading which data units of the volume are allocated (blkls), to check deleted files' data.")
        path = os.path.join(r.export_work, "allocated.bitmap")
        r.alloc_unit = allocation_bitmap(r, path)
        if r.alloc_unit:
            cfg["alloc"] = path
            r.reuse_note = f"checked: each deleted file's {r.alloc_unit}s against those allocated now (blkls)"
        else:
            r.reuse_note = "not checked: blkls failed"
            LOG.warn("blkls could not list the allocated data units; deleted files are not checked for reused data.")
    r.dig_holes = cfg["dig_holes"]
    nchunks = run_export_workers(r, cfg, work)
    link_rows, link_errs, fallback = link_hardlinks(r, cfg, links, nchunks)
    rows = assemble_export(r, nchunks, fallback, link_rows, link_errs)
    # Every folder of the volume exists in the export, even with nothing exported into it.
    for row in rows:
        if row["type"] == "dir" and row["export_path"]:
            os.makedirs(os.path.join(r.outbase, row["export_path"]), exist_ok=True)
    apply_xattrs(r, rows)
    make_read_only(r.out_alloc, r.out_del)   # changes only the change time, not the times set
    apply_folder_times(r, rows)
    shutil.rmtree(r.export_work, ignore_errors=True)
    LOG.info(f"Exported {r.alloc_count} allocated and {r.del_count} deleted files: {r.n_verified} verified, "
             f"{r.n_size} size mismatches, {r.n_readerr} read errors, {r.n_writeerr} write errors, {r.n_failed} failed.")
    if r.n_decomp + r.n_decerr:
        LOG.info(f"WOF-compressed files: {r.n_decomp} decompressed, {r.n_decerr} with errors.")
    if r.n_decerr:
        LOG.warn(f"{r.n_decerr} WOF-compressed files could not be fully decompressed; the missing parts are zeros. "
                 "See export_errors.tsv.")
    if r.n_placeholder:
        LOG.warn(f"{r.n_placeholder} file(s) are placeholders whose content is not in this volume (cloud or "
                 "WIMBoot files); see export_errors.tsv.")
    if r.n_writeerr:
        LOG.warn(f"{r.n_writeerr} files could not be written to the output folder; see the write-error rows in "
                 "metadata.tsv and export_errors.tsv.")
    if r.n_failed:
        LOG.warn(f"{r.n_failed} exported files do not match the image data; see the FAILED rows in metadata.tsv.")


def run_export_workers(r, cfg, work):
    """Exports the worklist in chunks of EXPORT_CHUNK entries, in -j worker processes; returns the chunk count."""
    chunks = [work[i:i + EXPORT_CHUNK] for i in range(0, len(work), EXPORT_CHUNK)]
    n = len(chunks)
    LOG.info(f"Exporting {len(work)} entries with icat and istat, {r.threads} workers, {n} chunks of up to "
             f"{EXPORT_CHUNK}.")
    if not n:
        return 0
    trace_path = os.path.join(r.debug_dir, "trace.log") if r.verbose else None
    step = max(1, n // 20)
    done = 0
    pool = multiprocessing.get_context("spawn").Pool(min(r.threads, n), _init_worker, (trace_path,))
    try:
        for idx, err in pool.imap_unordered(_run_chunk, ((cfg, i, c) for i, c in enumerate(chunks))):
            if err:
                LOG.warn(f"An export worker failed on chunk {idx:06d} ({err}); check metadata.tsv for missing rows.")
            done += 1
            if done % step == 0 or done == n:
                LOG.info(f"exported {done} of {n} chunks (about {done * 100 // n}%)")
        pool.close()
    except BaseException:
        # Interrupted: stop the workers now; the run is incomplete anyway, and INCOMPLETE stays.
        pool.terminate()
        raise
    finally:
        pool.join()
    return n


def _run_chunk(args):
    """A worker's job: one chunk; returns (chunk, error or None), so one failed chunk does not stop the rest."""
    cfg, idx, entries = args
    try:
        export_entries(cfg, idx, entries)
        return idx, None
    except Exception as e:
        return idx, repr(e)


def _chunk_rows(work, idx):
    with open(os.path.join(work, f"chunk.{idx:06d}.rows"), **TXT) as f:
        return [line.rstrip("\n").split("\t") for line in f]


def link_hardlinks(r, cfg, links, nchunks):
    """Other names of files already exported become hard links to that copy, as on the volume; a name
    whose copy was not written is exported on its own (chunk 999999)."""
    r.n_linked = 0
    if not links:
        return [], [], False
    LOG.info(f"Linking {len(links)} more names of files already exported (NTFS hard links), so their data is "
             "stored once.")
    exported = {}
    for i in range(nchunks):
        try:
            for row in _chunk_rows(r.export_work, i):
                if len(row) > 4 and row[4] == "file" and row[0] in EXPORTED:
                    exported[row[1]] = row
        except OSError:
            pass
    link_rows, errs, fallback = [], [], []
    for _, state, addr, fspath, dest, target, w in links:
        row = exported.get(target)
        if row:
            try:
                os.makedirs(os.path.dirname(os.path.join(r.outbase, dest)), exist_ok=True)
                os.link(os.path.join(r.outbase, target), os.path.join(r.outbase, dest))
            except OSError as e:
                errs.append(f"{addr}\t{fspath}\tln: {dest}: {e.strerror}")
                row = None
        if row:
            row = (row + [""] * len(META_COLS))[:len(META_COLS)]
            row[0], row[1], row[18], row[21] = "linked", dest, fspath, target
            link_rows.append(row)
            r.n_linked += 1
        else:
            fallback.append(("file", state, addr, fspath, dest, w))
    if fallback:
        LOG.warn(f"{len(fallback)} names could not be linked to an exported copy; exporting them separately.")
        export_entries(cfg, 999999, fallback)
    return link_rows, errs, bool(fallback)


def assemble_export(r, nchunks, fallback, link_rows, link_errs):
    """Joins the chunk outputs in worklist order into metadata.tsv, istat.txt and export_errors.tsv,
    writes files.sha256, and counts the results. Returns the metadata.tsv rows."""
    idxs = list(range(nchunks)) + ([999999] if fallback else [])
    with open(r.meta, "w", **TXT) as m, open(os.path.join(r.fsdir, "istat.txt"), "w", **TXT) as ist, \
            open(r.export_errors, "w", **TXT) as er:
        m.write("\t".join(META_COLS) + "\n")
        for i in idxs:
            base = os.path.join(r.export_work, f"chunk.{i:06d}")
            if not os.path.isfile(base + ".rows"):
                LOG.warn(f"No results for chunk.{i:06d}; its entries are missing from metadata.tsv.")
                continue
            for ext, out in ((".rows", m), (".istat", ist), (".err", er)):
                if os.path.isfile(base + ext):
                    with open(base + ext, **TXT) as f:
                        shutil.copyfileobj(f, out)
        for row in link_rows:
            m.write("\t".join(row) + "\n")
        for line in link_errs:
            er.write(line + "\n")
    if os.path.getsize(r.export_errors) == 0:
        os.remove(r.export_errors)

    rows = read_tsv(r.meta)
    # sha256sum -c format, paths relative to the output directory.
    with open(r.file_hashes, "w", **TXT) as f:
        for row in rows:
            if row["type"] == "file" and row["sha256_export"]:
                f.write(sum_line(row["sha256_export"], row["export_path"]) + "\n")

    c = {"alloc_count": 0, "alloc_bytes": 0, "del_count": 0, "del_bytes": 0, "n_files": 0, "n_mtime": 0,
         "n_dirs": 0, "n_reused": 0, "n_skipped": 0, "linked_bytes": 0}
    st = {}
    for row in rows:
        t = row["type"]
        if t == "file":
            c["n_files"] += 1
            w = int(row["size_written"] or 0)
            if row["state"] == "allocated":
                c["alloc_count"] += 1
                c["alloc_bytes"] += w
            else:
                c["del_count"] += 1
                c["del_bytes"] += w
            st[row["status"]] = st.get(row["status"], 0) + 1
            if row["status"] == "linked":
                c["linked_bytes"] += w
            if "mtime" in row["times_applied"]:
                c["n_mtime"] += 1
        elif t == "dir":
            c["n_dirs"] += 1
        elif t == "reused":
            c["n_reused"] += 1
        else:
            c["n_skipped"] += 1
    for k, v in c.items():
        setattr(r, k, v)
    r.n_verified, r.n_size = st.get("verified", 0), st.get("size-mismatch", 0)
    r.n_readerr, r.n_failed = st.get("read-error", 0), st.get("FAILED", 0)
    r.n_writeerr, r.n_linked = st.get("write-error", 0), st.get("linked", 0)
    r.n_decomp, r.n_decerr = st.get("decompressed", 0), st.get("decompress-error", 0)
    r.n_placeholder = st.get("placeholder", 0)
    r.n_overwritten, r.n_partly = st.get("overwritten", 0), st.get("partly-overwritten", 0)
    r.n_efs = st.get("encrypted-efs", 0)
    return rows


def make_read_only(*trees):
    for tree in trees:
        for d, _, files in os.walk(tree):
            for name in files:
                p = os.path.join(d, name)
                st = os.lstat(p)
                if st.st_mode & 0o222 and not os.path.islink(p):
                    os.chmod(p, st.st_mode & ~0o222)


def apply_folder_times(r, rows):
    """Folders' modified and accessed times, set after every file is written into them."""
    r.n_dirtimes = 0
    LOG.info("Setting folder timestamps.")
    for row in rows:
        if row["type"] != "dir" or not row["si_modified"]:
            continue
        m = iso_ns(row["si_modified"])
        a = iso_ns(row["si_accessed"]) if row["si_accessed"] else None
        dest = row["export_path"]
        cands = [dest]
        # An allocated folder can also exist under 02_deleted/, holding deleted files.
        if row["state"] == "allocated" and dest.startswith("01_allocated/"):
            cands.append("02_deleted/" + dest[len("01_allocated/"):])
        done = 0
        for c in cands:
            p = os.path.join(r.outbase, c)
            if m is not None and os.path.isdir(p):
                try:
                    os.utime(p, ns=(a if a is not None else os.stat(p).st_atime_ns, m))
                    done = 1
                except OSError:
                    pass
        r.n_dirtimes += done


# ---------------------------------------------------------------- extended attributes

class _NoXattr(Exception):
    pass


MAXV = 2048   # keeps every file's attributes within ext4's 4 KiB limit


def _zone_info(path):
    """ZoneId, HostUrl and ReferrerUrl from a Zone.Identifier stream's copy, read without changing its accessed time."""
    fd = None
    for flags in (os.O_RDONLY | getattr(os, "O_NOATIME", 0), os.O_RDONLY):
        try:
            fd = os.open(path, flags)
            break
        except OSError:
            continue
    if fd is None:
        return None
    try:
        buf = os.read(fd, 65536)
    finally:
        os.close(fd)
    if buf.startswith(b"\xff\xfe"):   # UTF-16LE to ASCII
        buf = buf[2:].replace(b"\0", b"")
    z = {}
    for line in re.split(rb"\r?\n", buf):
        m = re.match(rb"^(ZoneId|HostUrl|ReferrerUrl)=(.*?)\r?$", line)
        if m:
            z[dec(m.group(1))] = dec(m.group(2))
    return z or None


def _set_xattrs(r, rows, errs):
    """Every exported file and folder gets, as user.* extended attributes, the metadata Linux has no field
    for: all timestamps, the original path, state, flags and hash, and where a download came from (its
    Zone.Identifier stream). The user.xdg.* names follow the freedesktop.org convention."""
    out = r.outbase
    zone = {}
    for row in rows:
        m = re.match(r"^(.*):Zone\.Identifier$", row["export_path"], re.S) if row["type"] == "file" else None
        if m:
            z = _zone_info(os.path.join(out, row["export_path"]))
            if z:
                zone[m.group(1)] = z
    # NTFS hard links: the other names a copy is stored under. A linked name shares the copy's inode.
    others = {}
    for row in rows:
        if row["hardlink_of"]:
            others.setdefault(row["hardlink_of"], []).append("\\" + row["fs_path"].replace("/", "\\"))

    def setx(path, name, value):
        if not value:
            return True
        v = enc(value)
        if len(v) > MAXV:
            v = v[:MAXV] + b" [truncated]"
        try:
            os.setxattr(path, name, v)
            return True
        except OSError as e:
            if e.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                raise _NoXattr("the output filesystem does not support user extended attributes")
            errs.append(f"{path}\t{name}\t{e.strerror}")
            return False

    files = dirs = failed = zones = 0
    for row in rows:
        typ, rel, state = row["type"], row["export_path"], row["state"]
        if typ not in ("file", "dir") or not rel:
            continue
        if row["hardlink_of"]:
            files += 1
            continue
        winpath = "\\" + row["fs_path"].replace("/", "\\")
        x = {
            "user.forensic.source_path": winpath,
            "user.forensic.state": state,
            "user.forensic.address": row["address"],
            "user.forensic.flags": row["flags"],
            "user.forensic.security_id": row["security_id"],
            "user.forensic.image": r.image,
            "user.forensic.image_sha256": r.pre_sha,
            "user.forensic.volume_offset": str(r.offset),
        }
        for k in TIME_COLS:
            x[f"user.forensic.{k}"] = row[k]
        if typ == "file":
            x["user.forensic.sha256"] = row["sha256_export"]
            x["user.forensic.verification"] = row["status"]
        x["user.xdg.comment"] = "%s %s %s (%s); created %s, modified %s, MFT modified %s (UTC)" % (
            state[:1].upper() + state[1:], "folder" if typ == "dir" else "file", winpath, row["address"],
            *(row[k] or "unknown" for k in ("si_created", "si_modified", "si_mft_modified")))
        if state == "deleted":
            x["user.xdg.tags"] = "deleted"
        if rel in others:
            x["user.forensic.other_names"] = "\n".join(others[rel])
        z = zone.get(rel)
        if z:
            x["user.xdg.origin.url"] = z.get("HostUrl", "")
            x["user.xdg.referrer.url"] = z.get("ReferrerUrl", "")
            x["user.forensic.zone_id"] = z.get("ZoneId", "")
            zones += 1
        targets = [os.path.join(out, rel)]
        if typ == "dir" and state == "allocated" and rel.startswith("01_allocated/"):
            targets.append(os.path.join(out, "02_deleted", rel[len("01_allocated/"):]))
        ok = True
        for p in targets:
            if os.path.exists(p):
                for name in sorted(x):
                    if not setx(p, name, x[name]):
                        ok = False
        if not ok:
            failed += 1
        elif typ == "dir":
            dirs += 1
        else:
            files += 1
    return files, dirs, failed, zones


def apply_xattrs(r, rows):
    """Before the copies are made read-only: user.* attributes need write access."""
    errfile = os.path.join(r.fsdir, "xattr_errors.tsv")
    r.n_xfiles = r.n_xdirs = r.n_xfailed = r.n_zones = 0
    LOG.info("Writing metadata to extended attributes.")
    errs = []
    try:
        r.n_xfiles, r.n_xdirs, r.n_xfailed, r.n_zones = _set_xattrs(r, rows, errs)
    except _NoXattr as e:
        LOG.warn(f"Extended attributes not written: {e}. The metadata is only in metadata.tsv.")
        r.xattr_note = f"not set: {e}"
        return
    r.xattr_note = f"set on {r.n_xfiles} files and {r.n_xdirs} folders ({r.n_zones} with a download source)"
    if errs:
        write_text(errfile, "".join(e + "\n" for e in errs))
    if r.n_xfailed:
        r.xattr_note += f"; failed on {r.n_xfailed}, see 03_filesystem/xattr_errors.tsv"
        LOG.warn(f"Extended attributes could not be set on {r.n_xfailed} entries; see {errfile}.")
