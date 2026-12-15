"""One step (volume, region or export mode): from the image hash to the manifest and report."""

import filecmp
import hashlib
import os
import re
import shutil
import time

from . import carving, export, extimage, report
from .common import (ENC, ERRS, HASH_NAMES, LOG, die, enc, parse_sum_line, run, sha256_file, size, sum_line, ts, write_text)

CARVE_FS = ("ntfs", "fat12", "fat16", "fat32", "exfat")


def timed(r, name, fn, *a):
    """Runs fn; with -v, logs how long it took and adds it to debug/timings.tsv."""
    t0 = time.monotonic()
    res = fn(*a)
    if r.verbose:
        secs = int(time.monotonic() - t0)
        with open(os.path.join(r.debug_dir, "timings.tsv"), "a") as f:
            f.write(f"{name}\t{secs}\n")
        LOG.debug(f"{name} took {secs} s.")
    return res


# ---------------------------------------------------------------- evidence hashing

def hash_media(r, algos):
    """{algorithm: hex digest} of the disk's data (not of an E01 or other container), in one read."""
    hs = {a: hashlib.new(a) for a in algos}
    try:
        for b in r.media.chunks():
            for h in hs.values():
                h.update(b)
    except OSError as e:
        die(f"Could not read the image to hash it: {e}")
    return {a: h.hexdigest() for a, h in hs.items()}


def hash_image_before(r):
    if r.parent_sha:
        if not re.fullmatch(r"[0-9a-f]{64}", r.parent_sha):
            die("CARVE_ALL_PARENT_SHA is not a SHA-256.")
        r.pre_sha = r.parent_sha
        r.expect_result = "checked by the -A run that started this step"
        LOG.info(f"Image SHA-256 {r.pre_sha}, taken by the -A run, which hashes the image before its first step "
                 "and after its last.")
        return
    LOG.info("Hashing the image before the run.")
    algo = r.expected_algo if r.expected else "sha256"
    hashes = hash_media(r, {"sha256", algo} | set(r.media.stored))
    r.pre_sha = hashes["sha256"]
    LOG.info(f"SHA-256 {r.pre_sha}")
    # An E01 stores the hash of the data it was made from: checking it is what ewfverify does.
    for a, stored in sorted(r.media.stored.items()):
        if hashes[a] != stored:
            die(f"The image's data does not match the {HASH_NAMES[a]} stored in it ({stored}; the data's is "
                f"{hashes[a]}): the image is damaged or has been altered.", 2)
    if r.media.stored:
        r.stored_result = "; ".join(f"{HASH_NAMES[a]} {v}: match" for a, v in sorted(r.media.stored.items()))
        LOG.info(f"Matches the hash stored in the image ({r.stored_result}).")
    r.expect_result = "not provided"
    if r.expected:
        name = HASH_NAMES[algo]
        if algo != "sha256":
            LOG.info(f"{name} {hashes[algo]}")
        if hashes[algo] != r.expected:
            die(f"Image {name} does not match the expected value {r.expected}.", 2)
        r.expect_result = "match" if algo == "sha256" else f"{name} {r.expected}: match"
        LOG.info(f"Matches the expected {name}.")


def hash_image_after(r):
    if r.parent_sha:
        r.integrity_ok = True
        r.integrity = (f"checked by the -A run after its last step; see "
                       f"../../{r.parent_run or 'carve_all_run_*'}/REPORT.txt")
        return
    LOG.info("Hashing the image after the run.")
    r.post_sha = hash_media(r, {"sha256"})["sha256"]
    if r.pre_sha == r.post_sha:
        r.integrity_ok = True
        r.integrity = f"verified, image unchanged ({r.post_sha})"
        LOG.info(f"Integrity {r.integrity}")
    else:
        r.integrity_ok = False
        r.integrity = f"FAILED, image changed during the run (before {r.pre_sha}, after {r.post_sha})"
        LOG.warn(f"Integrity {r.integrity}")


# ---------------------------------------------------------------- the volume

def find_volume(r):
    if r.offset is None:
        LOG.info("Looking for the largest NTFS volume.")
        best = 0
        for p in r.disk.mmls(alloc_only=True):
            if p.length > best and r.disk.fstype(p.start) == "ntfs":
                r.offset, best = p.start, p.length
        if r.offset is None:
            if r.disk.fstype(0) == "ntfs":
                r.offset = 0
            else:
                die("No NTFS volume found. Give the partition start with -p, or check -b.")

    stat_out = r.disk.fsstat(r.offset)
    r.fstype = r.disk.fstype(r.offset)
    # Volume mode maps carved offsets back to the image through sleuthkit's data units, which it knows
    # for NTFS (clusters) and FAT and exFAT (sectors). Export mode only needs sleuthkit to read the filesystem.
    if not r.fstype or (r.mode == "volume" and r.fstype not in CARVE_FS):
        count = r.disk.partition_sectors(r.offset)
        hint = f"-r {r.offset}:{count or '<sector count>'}"
        if not r.fstype:
            die(f"No filesystem found at sector {r.offset}. Check -p and -b, or carve it as raw space with {hint}.")
        die(f"The volume at sector {r.offset} is {r.fstype}. Volume mode supports NTFS, FAT and exFAT; export its "
            f"files with -E, or carve it with {hint}.")
    m = re.search(r"^(?:Cluster|Block) Size: *(\d+)", stat_out, re.M)
    r.cluster = int(m.group(1)) if m else 4096
    m = re.search(r"^Sector Size: *(\d+)", stat_out, re.M)
    fs_sector = int(m.group(1)) if m else None
    if fs_sector and fs_sector != r.sector:
        LOG.info(f"The volume uses {fs_sector}-byte sectors; partition offsets in this run are in {r.sector}-byte "
                 "units (-b).")
    # Size of the data units istat lists: sleuthkit addresses FAT and exFAT by sector, others by cluster or block.
    r.unit = (fs_sector or r.sector) if r.fstype.startswith("fat") or r.fstype == "exfat" else r.cluster
    LOG.info(f"Volume at sector {r.offset}, {r.fstype}, {r.cluster}-byte clusters.")


# ---------------------------------------------------------------- manifest and duplicates

_PRUNE = {"00_extracted", "01_allocated", "02_deleted", ".export_work", "debug"}
_SKIP = {"export.img", "carve.log", "REPORT.txt", "duplicates.txt", "INCOMPLETE"}
_CARVED = re.compile(r"^\./0[1-3]")
_NOT_CARVED = re.compile(r"(audit\.txt|\.log|/report\.xml)$")


def output_files(root, prune=(), skip=()):
    """Regular files under root as ./relative paths in byte order, without the top-level prune folders
    and skip files."""
    out = []
    for d, dirs, files in os.walk(root):
        top = d == root
        if top:
            dirs[:] = [x for x in dirs if x not in prune]
        for f in files:
            if top and (f in skip or f.startswith("manifest.sha256")):
                continue
            full = os.path.join(d, f)
            if os.path.isfile(full) and not os.path.islink(full):
                out.append("./" + os.path.relpath(full, root))
    return sorted(out, key=enc)


def write_manifest(r):
    LOG.info("Hashing all output files.")
    # The script's own files are excluded by top-level path only, so exported files that share their
    # names are still hashed. Exported files are not read again: that would take a third pass over them
    # and reset the accessed times just set. Their verified hashes are reused.
    lines = [sum_line(sha256_file(os.path.join(r.outbase, p)), p)
             for p in output_files(r.outbase, _PRUNE, _SKIP)]
    if r.mode == "export" and os.path.isdir(r.out_alloc):
        with open(r.file_hashes, encoding=ENC, errors=ERRS) as f:
            for line in f:
                h, p = parse_sum_line(line.rstrip("\n"))
                lines.append(sum_line(h, "./" + p))
    if r.img_sha:
        lines.append(sum_line(r.img_sha, "./export.img"))
    write_text(r.manifest, "".join(x + "\n" for x in lines))
    # Relative name, so the check still works after the output folder is moved.
    write_text(r.manifest + ".sha256", sum_line(sha256_file(r.manifest), "manifest.sha256") + "\n")

    if r.mode == "export":   # exported files are not carves; identical system files would swamp the list
        return
    groups = {}
    for line in lines:
        h, p = parse_sum_line(line)
        if _CARVED.match(p) and not _NOT_CARVED.search(p):
            groups.setdefault(h, []).append(p)
    dups = {h: ps for h, ps in groups.items() if len(ps) > 1}
    write_text(r.dupes, "".join(f"{h}  ({len(ps)} copies)" + "".join(f"\n    {p}" for p in ps) + "\n\n"
                                for h, ps in sorted(dups.items())))
    r.dup_groups = len(dups)


def carved_files(role, base, manifest):
    """(role, sha256, path) of the carved files a step's manifest.sha256 lists."""
    out = []
    with open(manifest, encoding=ENC, errors=ERRS) as f:
        for line in f:
            h, p = parse_sum_line(line.rstrip("\n"))
            if _CARVED.match(p) and not _NOT_CARVED.search(p):
                out.append((role, h, os.path.join(base, p[2:])))
    return out


def link_identical(entries):
    """The first file with a given hash is kept. Each later carved file (C) with that hash, once its
    content is confirmed byte for byte, becomes a hard link to it, so the data is stored once under every
    name. Kept files (K) are never replaced. Returns (files linked, bytes saved)."""
    first, n, saved = {}, 0, 0
    for role, h, p in entries:
        if not os.path.isfile(p):
            continue
        if h not in first:
            first[h] = p
            continue
        if role != "C":
            continue
        keep = first[h]
        a, b = os.stat(keep), os.stat(p)
        if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) or not filecmp.cmp(keep, p, shallow=False):
            continue
        tmp = f"{p}.link.{os.getpid()}"
        try:
            os.link(keep, tmp)
            os.replace(tmp, p)
            n += 1
            saved += size(keep)
        except OSError:
            if os.path.lexists(tmp):
                os.remove(tmp)
    return n, saved


def dedupe_carved(r):
    r.n_dedup, r.dedup_bytes = link_identical(carved_files("C", r.outbase, r.manifest))
    if r.n_dedup:
        LOG.info(f"Stored {r.n_dedup} identical carved files once, as hard links ({r.dedup_bytes} bytes not stored twice).")


def remove_extracted(r):
    r.extract_note = "kept in 00_extracted/"
    if r.mode == "export" or not r.do_delete:
        return
    if not r.integrity_ok:
        LOG.warn("Keeping 00_extracted/ (-D ignored) because the image hash changed during the run.")
        r.extract_note = "kept in 00_extracted/; -D was ignored because the image hash changed"
        return
    if r.work != os.path.join(r.outbase, "00_extracted"):
        die(f"Refusing to delete an unexpected path: {r.work}")
    LOG.info("Deleting 00_extracted/ (-D). Its hashes and rebuild commands are in the report.")
    try:
        shutil.rmtree(r.work)
        r.extract_note = "deleted (-D); rebuild with the commands below and compare the hashes above"
    except OSError:
        LOG.warn(f"Could not fully delete {r.work}.")
        r.extract_note = "deletion with -D failed; check 00_extracted/"


# ---------------------------------------------------------------- one step

def run_single(r):
    timed(r, "hash_image_before", hash_image_before, r)
    r.skip_carving = False
    if r.mode == "volume":
        timed(r, "find_volume", find_volume, r)
        timed(r, "extract_unallocated", carving.extract_unallocated, r)
    elif r.mode == "region":
        timed(r, "extract_region", carving.extract_region, r)
        timed(r, "entropy_map", carving.entropy_map, r)
        timed(r, "find_boot_sectors", carving.find_boot_sectors, r)
    else:
        timed(r, "find_volume", find_volume, r)
        timed(r, "export_files", export.export_files, r)
        if r.do_image:
            timed(r, "export_image", extimage.export_image, r)

    if r.mode != "export":
        # The carvers read this copy; it must not change under them.
        os.chmod(r.target, 0o444)
        r.target_size, r.target_sha = size(r.target), sha256_file(r.target)
        LOG.info(f"Carving {os.path.basename(r.target)}: {r.target_size} bytes, SHA-256 {r.target_sha}.")
        timed(r, "run_carvers", carving.run_carvers, r)
        timed(r, "run_bulk_extractor", carving.run_bulk_extractor, r)
    timed(r, "hash_image_after", hash_image_after, r)
    extimage.remove_exported_folders(r)
    timed(r, "write_manifest", write_manifest, r)
    if r.mode != "export":
        timed(r, "dedupe_carved", dedupe_carved, r)
    remove_extracted(r)
    report.write_report(r)

    if os.environ.get("SUDO_USER"):
        run(["chown", "-R", os.environ["SUDO_USER"] + ":", r.outbase])
    os.remove(os.path.join(r.outbase, "INCOMPLETE"))

    if not r.integrity_ok:
        die("The image hash changed during the run. Treat the outputs as unreliable.", 2)
    if r.mountpoint:
        LOG.info(f"export.img is mounted read-only at {r.mountpoint}. Unmount: udisksctl unmount -b {r.loopdev} && "
                 f"udisksctl loop-delete -b {r.loopdev}")
    if r.n_failed or r.n_writeerr:
        die(f"{r.n_writeerr} exported files could not be written and {r.n_failed} do not match the image data. "
            f"See the write-error and FAILED rows in {r.meta}.", 1)
    LOG.info(f"Finished {ts()}. Report: {r.report}")
    return 0
