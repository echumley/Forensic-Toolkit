"""Volume mode (free space of a filesystem) and region mode (raw sectors): extraction and the carvers."""

import glob
import os
import re

from .common import BUF, DEVNULL, LOG, PIPE, STDOUT, dec, die, free_bytes, human, run, size, write_text

CHUNK = int(os.environ.get("CHUNK_BYTES", 256 * 1024 * 1024))   # entropy map chunk size in bytes
PHOTOREC_UNIT = 512                                             # PhotoRec's f<N> names count 512-byte units

SCALPEL_CONF = r"""# ext  case  max_size  header  [footer]     (\s = space, \xNN = hex byte)
# KeePass databases (2.x .kdbx, 1.x .kdb); no footer, databases are small
kdbx  y  10000000  \x03\xd9\xa2\x9a\x67\xfb\x4b\xb5
kdb   y  10000000  \x03\xd9\xa2\x9a\x65\xfb\x4b\xb5

# Private keys (text, with real footers)
sshkey  y  20000   -----BEGIN\sOPENSSH\sPRIVATE\sKEY-----   -----END\sOPENSSH\sPRIVATE\sKEY-----
rsakey  y  20000   -----BEGIN\sRSA\sPRIVATE\sKEY-----       -----END\sRSA\sPRIVATE\sKEY-----
pkcs8   y  20000   -----BEGIN\sPRIVATE\sKEY-----            -----END\sPRIVATE\sKEY-----
encpk   y  20000   -----BEGIN\sENCRYPTED\sPRIVATE\sKEY----- -----END\sENCRYPTED\sPRIVATE\sKEY-----
pgpkey  y  200000  -----BEGIN\sPGP\sPRIVATE\sKEY\sBLOCK----- -----END\sPGP\sPRIVATE\sKEY\sBLOCK-----

# BitLocker volume boot sector ("-FVE-FS-"); an indicator only, 8 KiB is carved
bitlocker  y  8192  \xeb\x58\x90-FVE-FS-
"""


def tool_out(r, name):
    """Where a tool's console output goes: debug/<name>.out with -v, else nowhere."""
    return os.path.join(r.debug_dir, f"{name}.out") if r.verbose else os.devnull


# ---------------------------------------------------------------- extraction

def extract_unallocated(r):
    r.target = os.path.join(r.work, "unalloc.blkls")
    r.slack_sha = "not extracted"
    LOG.info(f"Extracting unallocated clusters with blkls ({human(free_bytes(r.outbase))} free).")
    with open(r.target, "wb") as f:
        p = run(r.disk.cmd("blkls", r.offset), stdout=f)
    if p.returncode:
        die(f"blkls exited with status {p.returncode}.")
    if r.do_slack:
        from .common import sha256_file
        r.slack = os.path.join(r.work, "slack.blkls")
        LOG.info("Extracting file slack with blkls -s.")
        with open(r.slack, "wb") as f:
            p = run(r.disk.cmd("blkls", r.offset, ["-s"]), stdout=f)
        if p.returncode:
            die(f"blkls -s exited with status {p.returncode}.")
        r.slack_sha = sha256_file(r.slack)
        LOG.info(f"slack.blkls is {size(r.slack)} bytes, SHA-256 {r.slack_sha}.")
    # foremost checks the start of every data unit: a cluster on NTFS, a sector on FAT and exFAT.
    r.fm_flags = ["-q", "-b", str(r.unit)]


def extract_region(r):
    r.target = os.path.join(r.work, f"region_{r.r_start}_{r.r_count}.raw")
    avail = free_bytes(r.outbase)
    if avail <= r.r_len:
        die(f"Not enough free space: the region needs {r.r_len} bytes, {avail} are available.")
    LOG.info(f"Extracting the region ({r.r_len} bytes from byte {r.r_base}).")
    left = r.r_len
    with open(r.image, "rb") as src, open(r.target, "wb") as dst:
        src.seek(r.r_base)
        while left:
            b = src.read(min(8 * BUF, left))
            if not b:
                break
            dst.write(b)
            left -= len(b)
    got = size(r.target)
    if got != r.r_len:
        die(f"Extracted {got} bytes, expected {r.r_len}.")
    r.fm_flags = ["-q", "-b", str(r.sector)]   # no filesystem, so check every sector boundary


# ---------------------------------------------------------------- region profile

def entropy_map(r):
    if not r.have_ent:
        r.ent_summary = "    not run (ent not installed)"
        return
    LOG.info(f"Building the entropy map in {CHUNK // 1024 // 1024} MiB chunks.")
    rows = []
    n = (r.r_len + CHUNK - 1) // CHUNK
    with open(r.target, "rb") as f:
        for i in range(n):
            off = i * CHUNK
            data = f.read(min(CHUNK, r.r_len - off))
            out = dec(run(["ent", "-t"], input=data, stdout=PIPE, stderr=DEVNULL).stdout or b"").splitlines()
            e = out[1].split(",")[2] if len(out) > 1 and len(out[1].split(",")) > 2 else ""
            try:
                ev = float(e)
            except ValueError:
                ev = float("nan")
            # Low entropy is not the same as empty: under 0.01 bits per byte can still hide tens of KiB
            # of data in a large chunk. Only a chunk whose bytes are all one value holds nothing to carve.
            if ev < 0.01:
                if data and data.count(data[:1]) == len(data):
                    cls = "zero" if data[0] == 0 else f"fill 0x{data[0]:02x}"
                else:
                    cls = "sparse"
            elif ev > 7.99:
                cls = "high-entropy"
            else:
                cls = "data"
            s1 = r.r_start + off // r.sector
            s2 = r.r_start + (off + len(data)) // r.sector - 1
            rows.append((i, s1, s2, len(data), e, cls))
            LOG.echo(f"    chunk {i:3d}  sectors {s1}-{s2}  entropy {e}  {cls}")
    write_text(r.entmap, "chunk\timg_sector_start\timg_sector_end\tbytes\tentropy\tclass\n"
               + "".join("\t".join(str(x) for x in row) + "\n" for row in rows))

    # Consecutive chunks of the same class, one line each.
    lines, cur = [], None
    for _, s1, s2, _, _, cls in rows:
        if cur is None or cls != cur[0]:
            if cur:
                lines.append(cur)
            cur = [cls, s1, s2, 0]
        cur[2] = s2
        cur[3] += 1
    if cur:
        lines.append(cur)
    r.ent_summary = "\n".join(f"    {c:<13} sectors {a}-{b} ({k} chunks)" for c, a, b, k in lines)
    LOG.echo(r.ent_summary)

    # No data at all: every chunk is zeros or one repeated fill byte.
    if rows and all(c == "zero" or c.startswith("fill ") for *_, c in rows):
        fills = []
        for *_, c in rows:
            v = "0x00" if c == "zero" else c[5:]
            if v not in fills:
                fills.append(v)
        if len(fills) > 1:
            r.nodata = f"the region holds no data: each chunk is one repeated byte ({', '.join(fills)})"
        else:
            r.nodata = f"the region holds no data: every byte is {fills[0]}"
        if r.force:
            LOG.warn(f"{r.nodata[0].upper()}{r.nodata[1:]}. Carving anyway because of -F.")
        else:
            LOG.info(f"{r.nodata[0].upper()}{r.nodata[1:]}, so carving is skipped. Use -F to carve anyway.")
            r.skip_carving = True


def boot_sector_type(r, blk):
    """What the 0x55AA sector at region sector blk is, from its ID fields."""
    with open(r.target, "rb") as f:
        f.seek(blk * r.sector)
        raw = "".join(chr(c) if 32 <= c < 127 else "." for c in f.read(90))
    if raw[3:11] == "NTFS    ":
        return "NTFS"
    if raw[3:11] == "EXFAT   ":
        return "exFAT"
    if raw[3:11] == "-FVE-FS-":
        return "BitLocker"
    if raw[82:87] == "FAT32":
        return "FAT32"
    if raw[54:57] == "FAT":
        return "FAT12/16"
    return "other"


def scan_55aa(path, sector):
    """Region sectors whose bytes 510-511 are 55 AA, the end of every boot sector and partition table."""
    hits, base, blk = [], 0, max(64 * BUF // sector, 1) * sector
    with open(path, "rb") as f:
        while True:
            buf = f.read(blk)
            if not buf:
                return hits
            i = buf.find(b"\x55\xaa")
            while i >= 0:
                if i % sector == 510:
                    hits.append((base + i) // sector)
                i = buf.find(b"\x55\xaa", i + 1)
            base += len(buf)


def find_boot_sectors(r):
    if r.skip_carving:
        return
    LOG.info("Searching for leftover boot sectors.")
    os.makedirs(r.bootdir, exist_ok=True)
    lines = ["region_sector\timage_sector\ttype\n"]
    for blk in scan_55aa(r.target, r.sector):
        lines.append(f"{blk}\t{r.r_start + blk}\t{boot_sector_type(r, blk)}\n")
    write_text(r.bootsect, "".join(lines))


# ---------------------------------------------------------------- carvers

def carver_failed(r, name, outdir, own_log):
    r.carve_failed.add(outdir)
    if os.path.isfile(own_log) and os.path.getsize(own_log):
        LOG.warn(f"{name} exited non-zero; see {own_log}.")
    else:
        LOG.warn(f"{name} exited non-zero without writing {os.path.basename(own_log)}; its error output is above in {r.log}.")


def _carve(r, name, cmd, cwd=None):
    """Runs a carver with its console output in debug/<name>.out (-v) and its errors in the log."""
    with open(tool_out(r, name), "wb") as out:
        p = run(cmd, stdout=out, stderr=PIPE, cwd=cwd)
    if p.stderr:
        LOG.raw(dec(p.stderr), err=True)
    return p.returncode


def run_carvers(r):
    if r.skip_carving:
        return
    LOG.info(f"foremost: all built-in types ({' '.join(r.fm_flags)}).")
    if _carve(r, "foremost", ["foremost", "-t", "all"] + r.fm_flags + ["-i", r.target, "-o", r.out_fm]):
        carver_failed(r, "foremost", r.out_fm, os.path.join(r.out_fm, "audit.txt"))
    if r.mode == "volume" and r.do_slack:
        LOG.info("foremost: all built-in types on file slack, without quick mode.")
        if _carve(r, "foremost_slack", ["foremost", "-t", "all", "-i", r.slack, "-o", r.out_fm_slack]):
            carver_failed(r, "foremost (slack)", r.out_fm_slack, os.path.join(r.out_fm_slack, "audit.txt"))

    LOG.info("PhotoRec: all known formats.")
    os.makedirs(r.out_pr, exist_ok=True)
    if _carve(r, "photorec", ["photorec", "/log", "/d", os.path.join(r.out_pr, "recup"), "/cmd", r.target,
                              "partition_none,options,paranoid,fileopt,everything,enable,wholespace,search"],
              cwd=r.out_pr):
        carver_failed(r, "PhotoRec", r.out_pr, os.path.join(r.out_pr, "photorec.log"))

    if not r.do_scalpel:
        LOG.warn(f"scalpel: {r.scalpel_note}. Private key and BitLocker signatures were not searched (PhotoRec "
                 "still finds KeePass databases).")
    else:
        conf = os.path.join(r.outbase, "scalpel_custom.conf")
        write_text(conf, SCALPEL_CONF)
        LOG.info(f"scalpel: custom signatures from {conf}.")
        if _carve(r, "scalpel", ["scalpel", "-c", conf, "-o", r.out_sc, r.target]):
            carver_failed(r, "scalpel", r.out_sc, os.path.join(r.out_sc, "audit.txt"))


def _offset(field):
    """The image offset a bulk_extractor feature line starts with: 123 of 123-GZIP-45."""
    m = re.match(r"\s*([0-9]+)", field)
    return int(m.group(1)) if m else 0


def run_bulk_extractor(r):
    r.be_note = "not run"
    if r.mode == "region" and r.be_existing:
        LOG.info(f"bulk_extractor: filtering the existing run to bytes {r.r_base}-{r.r_base + r.r_len - 1}.")
        os.makedirs(r.out_be, exist_ok=True)
        lo, hi = r.r_base, r.r_base + r.r_len
        for f in sorted(glob.glob(os.path.join(r.be_existing, "*.txt"))):
            if not os.path.isfile(f):
                continue
            with open(f, "rb") as src, open(os.path.join(r.out_be, os.path.basename(f)), "wb") as dst:
                for line in src:
                    if line.startswith(b"#") or lo <= _offset(dec(line.split(b"\t", 1)[0])) < hi:
                        dst.write(line)
        r.be_note = f"filtered from {r.be_existing}; offsets are image offsets"
        return
    if not r.do_be:
        return
    if r.mode == "region":
        if r.skip_carving:
            return
        LOG.info(f"bulk_extractor: scanning the region with {r.threads} threads.")
        target, r.be_note = r.target, f"run on the region; add {r.r_base} to its offsets for image offsets"
    else:
        LOG.info(f"bulk_extractor: scanning the whole image with {r.threads} threads.")
        target, r.be_note = r.image, "run on the whole image; offsets are image offsets"
    with open(tool_out(r, "bulk_extractor"), "wb") as out:
        p = run(["bulk_extractor", "-o", r.out_be, "-j", str(r.threads), target], stdout=out, stderr=STDOUT)
    if p.returncode:
        LOG.warn("bulk_extractor exited non-zero.")
