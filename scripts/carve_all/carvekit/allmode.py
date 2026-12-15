"""All mode (-A): every partition and unallocated range of the disk, one step each, and a report on the whole."""

import glob
import os
import re
import signal
import sys
import tarfile
import time

from . import VERSION
from .common import (ENC, ERRS, LOG, PIPE, STDOUT, close_trace, dec, die, enc, human, parse_sum_line, popen, read_tsv, run, sha256_file, sum_line, ts, write_text)
from .report import examiner
from .step import CARVE_FS, carved_files, hash_image_after, hash_image_before, link_identical, output_files, timed

BOOT_FS = ("NTFS", "exFAT", "FAT32", "FAT12/16")   # boot sectors of filesystems sleuthkit can read; not BitLocker


# ---------------------------------------------------------------- the plan

def plan_all(r):
    """Reads the partition table: free space to carve (carve_vols), raw ranges to carve (regions) and
    filesystems to export (exports), each (start, sectors, description)."""
    r.carve_vols, r.regions, r.exports, r.known_fs, r.layout, r.found_fs = [], [], [], [], [], []
    r.image_sectors = r.media.size // r.sector
    r.beyond = []   # (what, first sector, last sector) the partition table places past the image's end
    rows = [(p.slot, p.start, p.length, p.desc) for p in r.disk.mmls() if p.length > 0]
    if not rows:   # no partition table: the image is one volume, or raw space
        rows = [("whole", 0, r.image_sectors, "whole image, no partition table")]
    for slot, start, length, desc in rows:
        # A partition table can describe more disk than the image holds: a truncated or partial
        # acquisition, or a table copied from a larger disk. Only what the image holds is planned.
        if start + length > r.image_sectors:
            what = desc or ("unallocated space" if slot == "-------" else f"partition {slot}")
            r.beyond.append((what, max(start, r.image_sectors), start + length - 1))
            if start >= r.image_sectors:
                continue
            length = r.image_sectors - start
        if slot == "Meta":
            r.layout.append(("meta", start, length, desc, ""))
            continue
        fstype = r.disk.fstype(start)
        if slot == "-------":   # space outside every partition
            r.layout.append(("unalloc", start, length, desc or "Unallocated", fstype))
            # Carved whole as raw space; a filesystem starting here is only exported, since the region
            # step already carves all of its clusters.
            r.regions.append((start, length, "unallocated space"))
            if fstype:
                flen = r.disk.fs_sectors(start) or length
                r.exports.append((start, flen, f"{fstype} filesystem left in unallocated space"))
                r.known_fs.append((start, flen))
                r.found_fs.append((start, flen, fstype, str(start), "it starts where the unallocated range starts"))
            continue
        r.layout.append(("part", start, length, desc or f"partition {slot}", fstype))
        if fstype in CARVE_FS:
            r.carve_vols.append((start, length, f"{fstype}, {desc or 'volume'}"))
            r.exports.append((start, length, f"{fstype}, {desc or 'volume'}"))
        elif fstype:
            r.exports.append((start, length, f"{fstype}, {desc or 'volume'}"))
        else:
            r.regions.append((start, length, f"{desc or 'partition'}, no filesystem"))
    # The largest volume first: its step runs bulk_extractor on the whole image.
    r.carve_vols.sort(key=lambda v: -v[1])
    if r.beyond:
        LOG.warn(f"The partition table describes sectors past the end of the image, which has {r.image_sectors} sectors: "
                 + "; ".join(f"{w} {a}-{b}" for w, a, b in r.beyond)
                 + ". The image may be truncated or incomplete; only the sectors it holds are processed.")


def covered(r, sec):
    """True if a sector lies in a filesystem already planned for export, or is its backup boot sector
    (the sector just past the filesystem's own range, on NTFS)."""
    return any(fstart <= sec <= fstart + flen for fstart, flen in r.known_fs)


def run_step(r, name, what, opts):
    """Runs one step as its own run of this script, in ALL_ROOT/name, its output relayed to this log."""
    r.step_names.append(name)
    r.step_what.append(what)
    LOG.echo()
    LOG.info(f"Step {len(r.step_names)} of {r.step_total}, {name}: {what}.")
    env = dict(os.environ, CARVE_ALL_PARENT_SHA=r.pre_sha, CARVE_ALL_PARENT_RUN=r.run_name)
    cmd = [sys.executable, r.self_path, "-i", r.image, "-o", os.path.join(r.all_root, name), "-b", str(r.sector),
           "-j", str(r.threads)] + opts
    p = popen(cmd, stdout=PIPE, stderr=STDOUT, env=env)
    try:
        for line in p.stdout:
            LOG.raw(dec(line))
        rc = p.wait()
    except KeyboardInterrupt:
        # Ctrl-C reaches the step too; a SIGTERM sent to this process alone does not.
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
        for line in p.stdout:
            LOG.raw(dec(line))
        p.wait()
        die(f"Interrupted during step {name}.", 130)
    r.step_rc.append(rc)
    if rc == 130:
        die(f"Interrupted during step {name}.", 130)
    if rc:
        LOG.warn(f"Step {name} exited with status {rc}; carrying on with the next step. See "
                 f"{r.all_root}/{name}/carve.log.")


def run_all(r):
    r.run_start = time.monotonic()
    r.step_names, r.step_what, r.step_rc = [], [], []
    plan_all(r)
    r.step_total = len(r.carve_vols) + len(r.regions) + len(r.exports)
    if not r.step_total:
        die("mmls and fsstat found nothing to carve or export in this image. Check -b.")
    LOG.info(f"Plan: free space of {len(r.carve_vols)} volume(s) to carve, {len(r.regions)} range(s) to carve as "
             f"raw space, {len(r.exports)} filesystem(s) to export.")

    common = ["-v"] if r.verbose else []
    # No second copies: each carving step deletes the data it extracted from the image once it succeeds
    # (its report keeps the command and hash to rebuild it), and with -I each export keeps only export.img
    # once the image is verified. A missing scalpel is reported by each step.
    carve = (["-C"] if r.no_scalpel_asked else []) + ["-D"]
    exportf = ["-I", "-D"] if r.do_image else []

    # Exports first, so the files are there to work on while the carving runs. Filesystems the region
    # steps find are exported after those steps.
    planned = len(r.exports)
    ne = nc = 0
    for start, _, desc in r.exports[:planned]:
        ne += 1
        run_step(r, f"extracted/{ne:02d}_files_{start}", f"export the files of the {desc} at sector {start}",
                 ["-E", "-p", str(start)] + exportf + common)
    for i, (start, _, desc) in enumerate(r.carve_vols):
        nc += 1
        flags = carve + (["-S"] if r.do_slack else [])
        # bulk_extractor scans the whole image, so only the first volume step runs it.
        if not r.do_be or i > 0:
            flags.append("-B")
        run_step(r, f"carved/{nc:02d}_unalloc_{start}", f"carve the free space of {desc} at sector {start}",
                 ["-p", str(start)] + flags + common)
        be = os.path.join(r.all_root, r.step_names[-1], "04_bulk_extractor")
        if not r.be_dir and os.path.isdir(be):
            r.be_dir = be
    for start, length, desc in r.regions:
        nc += 1
        flags = list(carve)
        if r.be_dir:
            flags += ["-X", r.be_dir]
        elif not r.do_be:
            flags.append("-B")
        run_step(r, f"carved/{nc:02d}_region_{start}", f"carve sectors {start}-{start + length - 1} ({desc}) as raw space",
                 ["-r", f"{start}:{length}"] + flags + common)

    discover_filesystems(r)
    for start, _, desc in r.exports[planned:]:
        ne += 1
        run_step(r, f"extracted/{ne:02d}_files_{start}", f"export the files of the {desc} at sector {start}",
                 ["-E", "-p", str(start)] + exportf + common)


def discover_filesystems(r):
    """Filesystems at boot sectors the region steps found, not yet planned: their files are exported too."""
    found = 0
    for tsv in sorted(glob.glob(os.path.join(r.all_root, "carved", "*_region_*", "05_boot_sectors", "boot_sectors.tsv"))):
        for row in read_tsv(tsv):
            if row["type"] not in BOOT_FS:
                continue
            isec = int(row["image_sector"])
            if covered(r, isec):
                continue
            fstype = r.disk.fstype(isec)
            if not fstype:   # a stray or damaged boot sector
                continue
            flen = r.disk.fs_sectors(isec) or 1
            r.exports.append((isec, flen, f"{fstype} filesystem found by its boot sector in unallocated space"))
            r.known_fs.append((isec, flen))
            r.found_fs.append((isec, flen, fstype, os.path.basename(os.path.dirname(os.path.dirname(tsv))),
                               "the region step found its boot sector"))
            found += 1
    if found:
        r.step_total += found
        LOG.info(f"The region steps found {found} more filesystem(s) in unallocated space; their files are exported too.")


# ---------------------------------------------------------------- the whole-disk report

def step_results(d):
    """The main results of one step, from its REPORT.txt."""
    rep = os.path.join(d, "REPORT.txt")
    if not os.path.isfile(rep):
        return ["no REPORT.txt: the step did not finish; see its carve.log"]
    out, carved, sec, more = [], [], "", False
    with open(rep, encoding=ENC, errors=ERRS) as f:
        for line in f.read().split("\n"):
            if re.match(r"^[A-Za-z][^:]*:$", line):
                sec = line[:-1]
                continue
            if line.startswith("    total: "):
                carved.append(f"{sec} {line.split()[1]}")
                continue
            if re.match(r"^    (failed|not run|exited)", line):
                carved.append(f"{sec} {line[4:]}")
                continue
            if line.startswith("Exported files"):
                out.append(line)
                more = True
                continue
            if more and re.match(r"^  +[0-9]+ deleted", line):
                out.append("                    " + line.lstrip(" "))
                more = False
                continue
            more = False
            if re.match(r"^(Verification  |Shortened names|WOF compressed|Placeholders |Deleted, reused |EFS encrypted )", line):
                out.append(line)
            elif line.startswith("Duplicate groups") and len(line.split()) > 3 and line.split()[3] != "0":
                out.append(line)
            elif re.match(r"^(Stored once|Hard links|Tools used) ", line):
                out.append(line)
            elif re.match(r"^Exported folders .*ignored", line):
                out.append(line)
            elif re.match(r"^    (NTFS|exFAT|FAT32|FAT12/16|BitLocker) +region sector", line):
                out.append("Boot sector: " + line[4:])
            elif "holds no data" in line:
                out.append(line)
    if carved:
        out.append("Carved: " + ", ".join(carved))
    return out


def fs_desc(r, start, fstype):
    """NTFS, label "Data" for the filesystem at a sector."""
    label = r.disk.fs_label(start)
    return fstype.upper() + (f', label "{label}"' if label else "")


def fs_or_none(r, start, fstype):
    return fs_desc(r, start, fstype) if fstype else "no filesystem sleuthkit can read"


def find_step(r, kind, sector):
    """Index of the step of a kind (unalloc, region, files) at a sector, if any."""
    for i, name in enumerate(r.step_names):
        n = os.path.basename(name).split("_", 1)[-1]
        k, _, s = n.rpartition("_")
        if k == kind and s == str(sector):
            return i
    return None


def step_ref(r, i, pad):
    state = f"FAILED, exit {r.step_rc[i]}" if r.step_rc[i] else "ok"
    p = " " * pad
    return [f"{p}{r.step_names[i]} [{state}]"] + [f"{p}    {x}" for x in step_results(os.path.join(r.all_root, r.step_names[i]))]


def region_hits(r, k):
    """What each boot sector the region step k found is, and what was done with it."""
    tsv = os.path.join(r.all_root, r.step_names[k], "05_boot_sectors", "boot_sectors.tsv")
    if not os.path.isfile(tsv):
        return []
    L, other = [], 0
    for row in read_tsv(tsv):
        isec, typ = int(row["image_sector"]), row["type"]
        if typ in BOOT_FS:
            for fstart, flen, ftype, *_ in r.found_fs:
                if isec == fstart:
                    L.append(f"      Sector {isec}: {fs_desc(r, isec, ftype)} filesystem, {human(flen * r.sector)}. "
                             "Its files were exported:")
                    j = find_step(r, "files", isec)
                    if j is not None:
                        L += step_ref(r, j, 8)
                    L.append("        Not carved again: the region carve above already covers its space.")
                    break
                if fstart < isec <= fstart + flen:
                    L.append(f"      Sector {isec}: {typ} boot sector inside the filesystem at sector {fstart} (its "
                             "backup copy); nothing more to do.")
                    break
            else:
                L += [f"      Sector {isec}: {typ} boot sector, but no filesystem sleuthkit can read behind it (damaged or",
                      "        partly overwritten). Its space was carved as raw data with the rest of the region."]
        elif typ == "BitLocker":
            L += [f"      Sector {isec}: BitLocker volume header. The volume cannot be read without its recovery key,",
                  "        so it was only carved as raw data, which finds nothing in encrypted space."]
        else:
            other += 1
    if other:
        L.append(f"      {other} other sector(s) end in 0x55AA: MBR copies or chance matches, not filesystems.")
    return L


def meta_inside(r, start, length):
    """The partition table structures within a range."""
    items = []
    for kind, s, n, desc, _ in r.layout:
        if kind == "meta" and start <= s < start + length:
            items.append(f"{desc} ({s}{'-' + str(s + n - 1) if n > 1 else ''})")
    return [f"    Holds the partition table structures: {', '.join(items)}."] if items else []


def report_layout(r):
    L = ["Disk layout: what each part of the disk is, what was done with it, and why",
         f"  (sectors of {r.sector} bytes, as listed by mmls; step folders are under {r.all_root})"]
    for kind, start, length, desc, fstype in r.layout:
        end = start + length - 1
        if kind == "meta":
            # Listed under the range that holds it; on its own only if no range does.
            if any(rs <= start < rs + rl for rs, rl, _ in r.regions):
                continue
            L += ["", f"  Sectors {start}-{end}: {desc} (partition table structure)"]
            continue
        L.append("")
        cut = [b for w, a, b in r.beyond if a == end + 1]
        if cut:
            L.append(f"  (The partition table gives this range up to sector {cut[0]}; the image ends at sector {end}.)")
        if kind == "part":
            L.append(f"  Sectors {start}-{end} ({human(length * r.sector)}): {desc}, {fs_or_none(r, start, fstype)}")
        else:
            L.append(f"  Sectors {start}-{end} ({human(length * r.sector)}): unallocated, outside every partition")
        L += meta_inside(r, start, length)
        k, k2 = find_step(r, "unalloc", start), find_step(r, "files", start)
        if kind == "part" and k is not None and k2 is not None:
            L += ["    Done: both. Files exported by name, and free space carved.",
                  f"    Why: sleuthkit reads its {fstype.upper()} filesystem, so its files are exported with their names,",
                  "      folders and metadata, deleted ones included; its free space is carved for the remains of",
                  "      deleted files whose metadata is gone.",
                  "    Exported:"] + step_ref(r, k2, 6) + ["    Carved:"] + step_ref(r, k, 6)
        elif kind == "part" and k2 is not None:
            L += ["    Done: files exported by name.",
                  f"    Why: sleuthkit reads its {fstype.upper()} filesystem, so its files are exported; free-space carving",
                  "      covers NTFS, FAT and exFAT only.",
                  "    Exported:"] + step_ref(r, k2, 6)
        else:
            k = find_step(r, "region", start)
            L.append("    Done: carved as raw space, and searched for boot sectors.")
            if kind == "part":
                L += ["    Why: sleuthkit finds no filesystem in it (it may be empty, encrypted or damaged), so the",
                      "      whole partition is carved as raw data."]
            else:
                L += ["    Why: no partition covers it, and deleted partitions and old data can remain in such space,",
                      "      so it is carved as raw data and searched for leftover filesystems."]
            if k is not None:
                L += ["    Carved:"] + step_ref(r, k, 6)
                if os.path.isfile(os.path.join(r.all_root, r.step_names[k], "05_boot_sectors", "boot_sectors.tsv")):
                    L.append("    Found inside:")
                    L += region_hits(r, k) or ["      No boot sectors (no sector ends in 0x55AA)."]
    return L


def report_findings(r):
    parts = [x for x in r.layout if x[0] == "part"]
    un = [x for x in r.layout if x[0] == "unalloc"]
    L = ["Summary of findings", "",
         f"  Partitions        : {len(parts)} in the partition table, and {len(un)} unallocated range(s) outside them "
         f"({human(sum(x[2] for x in un) * r.sector)})"]
    for _, start, length, desc, fstype in parts:
        L.append(f"                      - {desc} at sector {start}, {human(length * r.sector)}: {fs_or_none(r, start, fstype)}")
    if r.beyond:
        L.append(f"  Past the image    : the partition table describes sectors the image does not hold (it has "
                 f"{r.image_sectors}); the image may be truncated or incomplete:")
        for w, a, b in r.beyond:
            L.append(f"                      - {w}: sectors {a}-{b}")
    if r.found_fs:
        L.append(f"  Hidden filesystems: {len(r.found_fs)} found in unallocated space, outside the partition table:")
        for fstart, flen, ftype, _, why in r.found_fs:
            L.append(f"                      - {fs_desc(r, fstart, ftype)} at sector {fstart}, {human(flen * r.sector)} ({why})")
    else:
        L.append("  Hidden filesystems: none found in unallocated space")

    metas = sorted(glob.glob(os.path.join(r.all_root, "extracted", "*", "03_filesystem", "metadata.tsv")))
    if metas:
        a = ab = d = db = 0
        st = {}
        for m in metas:
            for row in read_tsv(m):
                if row["type"] != "file":
                    continue
                w = int(row["size_written"] or 0)
                if row["state"] == "deleted":
                    d, db = d + 1, db + w
                else:
                    a, ab = a + 1, ab + w
                st[row["status"]] = st.get(row["status"], 0) + 1
        g = st.get
        L += [f"  Files exported    : {a} allocated ({human(ab)}) and {d} deleted ({human(db)}), from {len(metas)} filesystem(s)",
              f"                      {g('verified', 0)} verified, {g('linked', 0)} stored once as hard links (other names of one file),",
              f"                      {g('size-mismatch', 0)} size mismatches, {g('read-error', 0)} read errors, "
              f"{g('write-error', 0)} write errors, {g('FAILED', 0)} FAILED"]
        if g("decompressed", 0) + g("decompress-error", 0):
            L.append(f"                      WOF-compressed: {g('decompressed', 0)} decompressed, "
                     f"{g('decompress-error', 0)} with decompress errors")
        if g("overwritten", 0) + g("partly-overwritten", 0):
            L.append(f"                      {g('overwritten', 0)} deleted files overwritten and {g('partly-overwritten', 0)} "
                     "partly overwritten: their copies hold later data")
        if g("encrypted-efs", 0):
            L.append(f"                      {g('encrypted-efs')} EFS-encrypted: their copies are the ciphertext")
        if g("placeholder", 0):
            L.append(f"                      {g('placeholder')} placeholders: content not in the volume "
                     "(never-downloaded cloud files, WIMBoot)")
    else:
        L.append("  Files exported    : none")

    mans = sorted(glob.glob(os.path.join(r.all_root, "carved", "*", "manifest.sha256")))
    if mans:
        carved = [c for m in mans for c in carved_files("C", os.path.dirname(m), m)]
        types = {}
        for _, _, p in carved:
            name = os.path.basename(p)
            m = re.search(r"\.([^.]+)$", name)
            e = m.group(1) if m else "(none)"
            types[e] = types.get(e, 0) + 1
        L.append(f"  Files carved      : {len(carved)}, with {len({h for _, h, _ in carved})} distinct contents "
                 "(the rest are the same file found again)")
        if carved:
            top = sorted(types.items(), key=lambda kv: (-kv[1], kv[0]))
            line = ", ".join(f"{e} {n}" for e, n in top[:12])
            if len(top) > 12:
                line += f", and {len(top) - 12} more types"
            L.append(f"                      by type: {line}")
    else:
        L.append("  Files carved      : none")
    if r.be_dir:
        L.append(f"  bulk_extractor    : features found in the whole image ({r.be_dir}):")
        for f in ("email", "url", "domain", "ip", "telephone", "ccn", "gps", "exif"):
            p = os.path.join(r.be_dir, f + ".txt")
            if os.path.isfile(p) and os.path.getsize(p):
                with open(p, "rb") as fh:
                    L.append(f"                      {f:<10} {sum(1 for x in fh if not x.startswith(b'#'))}")
    else:
        L.append("  bulk_extractor    : not run (skipped with -B, or not installed)")
    L += [f"  Also exported     : {r.n_also_exported} carved file(s) are identical to an exported file "
          "(carved_also_exported.tsv)",
          f"  Stored once       : {r.n_dedup} carved file(s) are hard links to an identical carve of another step,",
          f"                      so {human(r.dedup_bytes)} is not stored twice; the data each carving step copied out of",
          "                      the image to carve it was deleted once the step succeeded"]
    if r.all_failed:
        L.append(f"  Failed steps      : {r.all_failed} of {len(r.step_names)}; see the disk layout below and their carve.log")
    return L


METHOD = """\
How it was found

  Partitions  mmls read the partition table; fsstat identified the filesystem at the start of each
              partition and of each range outside them.
  Exported    fls listed every file and folder, deleted ones included; istat read each one's
              metadata and timestamps; icat read its data, which was hashed as it left the image and
              again once written. Several names of one file (NTFS hard links) were read once.
  Carved      Volume steps: blkls copied out the filesystem's unallocated clusters (and file slack
              with -S); foremost, PhotoRec and scalpel searched them for file signatures. Region
              steps: the range was copied out; ent profiled its entropy, so a range of only zeros or
              one fill byte was not carved; each sector was checked for a boot sector; then the same
              carvers ran. bulk_extractor scanned the whole image once for emails, URLs and similar.
  Found       A boot sector found in a range was followed up with fsstat; a filesystem it could read
              was exported by name.
  Stored once Identical carved files (same SHA-256, confirmed byte for byte) were replaced by hard links
              to one copy. Carved files are never linked to exported files, which carry their own
              times and extended attributes; carved_also_exported.tsv lists the matches instead."""


def write_all_report(r):
    r.all_failed = sum(1 for rc in r.step_rc if rc)
    dur = int(time.monotonic() - r.run_start)
    v = r.v
    L = ["Forensic report, whole disk (carve_all_win.py -A)", "",
         f"Date (UTC)        : {ts()}, run took {dur // 3600} h {dur % 3600 // 60} min",
         f"Script            : carve_all_win.py {VERSION}",
         f"Examiner          : {examiner()}",
         f"Image             : {r.image}",
         f"Image format      : {r.media.describe()}, {r.media.size} bytes of data ({human(r.media.size)})",
         f"Sector size       : {r.sector} bytes",
         f"Image SHA-256     : {r.pre_sha}",
         f"Expected hash     : {r.expect_result}",
         f"Integrity         : {r.integrity}",
         *([f"Stored hash       : {r.stored_result}"] if r.stored_result else []),
         "                    (hashed before the first step and after the last; the steps rely on these)",
         f"Carved output     : {r.all_root}/carved/",
         f"Extracted files   : {r.all_root}/extracted/",
         f"Tool versions     : sleuthkit {v['tsk']}, foremost {v['fm'] or 'not installed'}, PhotoRec {v['pr'] or 'not installed'},",
         f"                    scalpel {v['sc'] or 'not installed'}, bulk_extractor {v['be'] or 'not installed'}, Python {v['py']}",
         "                    (each step's REPORT.txt lists the tools it used and what each did)", ""]
    L += report_findings(r) + [""] + report_layout(r) + ["", METHOD, "", "Steps in the order they ran"]
    for i, name in enumerate(r.step_names):
        state = f"FAILED, exit {r.step_rc[i]}" if r.step_rc[i] else "ok"
        L.append(f"  {name:<28} {'[' + state + ']':<14} {r.step_what[i]}")
    L += ["  Each step folder has its own REPORT.txt (with how to map each file back to the image),",
          "  carve.log and manifest.sha256.", "", "Partition table as read (mmls):"]
    L += ["    " + x for x in r.disk.mmls_text().rstrip("\n").split("\n")]
    L += ["", "Checking the output",
          f"  {r.run_name}.sha256, next to carved/ and extracted/, lists the SHA-256 of every file this run",
          "  wrote: carved/, extracted/ (each name of a hard-linked file included) and this folder, its log",
          f"  and debug trace too, as it is written once they are closed. From {r.all_root}:",
          f"    sha256sum -c {r.run_name}.sha256.sha256 && sha256sum -c --quiet {r.run_name}.sha256",
          "  Each step folder's own manifest.sha256 checks that step alone.",
          "  review_bundle.tar.gz holds every step's reports, logs, metadata and debug/, without the",
          "  recovered files. It still holds case data (names, paths, URLs)."]
    text = "\n".join(L) + "\n"
    write_text(r.report, text)
    LOG.raw(text)


# ---------------------------------------------------------------- bundle, dedupe, root manifest

_BUNDLE_NAMES = {"REPORT.txt", "carve.log", "duplicates.txt", "entropy_map.tsv", "audit.txt", "photorec.log",
                 "INCOMPLETE", "scalpel_custom.conf"}


def _bundled(rel):
    name = os.path.basename(rel)
    if name == "review_bundle.tar.gz":
        return False
    return (name in _BUNDLE_NAMES or name.startswith("manifest.sha256") or "/debug/" in rel
            or "/05_boot_sectors/" in rel
            or re.search(r"/03_filesystem/(metadata\.tsv|fsstat\.txt|shortened_names\.tsv|[^/]*errors[^/]*)$", rel))


def make_bundle(r):
    """review_bundle.tar.gz: the reports, logs and metadata of every step, without the recovered files.
    The exported trees are pruned, so a recovered file called REPORT.txt is never included."""
    picked = []
    for top in (r.run_name, "carved", "extracted"):
        for d, dirs, files in os.walk(os.path.join(r.all_root, top)):
            rel_d = os.path.relpath(d, r.all_root)
            if re.match(r"^extracted/[^/]+$", rel_d):
                dirs[:] = [x for x in dirs if x not in ("01_allocated", "02_deleted")]
            for f in files:
                rel = os.path.join(rel_d, f)
                if _bundled(rel) and os.path.isfile(os.path.join(r.all_root, rel)):
                    picked.append(rel)
    try:
        with tarfile.open(os.path.join(r.outbase, "review_bundle.tar.gz"), "w:gz") as tf:
            for rel in sorted(picked, key=enc):
                tf.add(os.path.join(r.all_root, rel), arcname=rel, recursive=False)
    except (OSError, tarfile.TarError) as e:
        LOG.warn(f"Could not build review_bundle.tar.gz: {e}")


def dedupe_all(r):
    """Across steps: carved files identical to a carve of another step become hard links to it. Carved files
    are never linked to exported ones, which carry their own times and extended attributes; a carved file
    identical to an exported file is listed in carved_also_exported.tsv instead."""
    entries = []
    for m in sorted(glob.glob(os.path.join(r.all_root, "carved", "*", "manifest.sha256"))):
        entries += carved_files("C", os.path.dirname(m), m)
    r.n_dedup, r.dedup_bytes = link_identical(entries)
    if r.n_dedup:
        LOG.info(f"Stored {r.n_dedup} carved files once across steps, as hard links to an identical carved file "
                 f"({r.dedup_bytes} bytes not stored twice).")

    exported = {}
    for d in sorted(glob.glob(os.path.join(r.all_root, "extracted", "*", ""))):
        fh = os.path.join(d, "files.sha256")
        if os.path.isfile(fh):
            with open(fh, encoding=ENC, errors=ERRS) as f:
                for line in f:
                    h, p = parse_sum_line(line.rstrip("\n"))
                    exported.setdefault(h, os.path.relpath(os.path.join(d, p), r.all_root))
    pairs = [(os.path.relpath(p, r.all_root), exported[h]) for _, h, p in entries if h in exported]
    r.n_also_exported = len(pairs)
    if pairs:
        write_text(os.path.join(r.outbase, "carved_also_exported.tsv"),
                   "carved_file\tidentical_exported_file\n" + "".join(f"{c}\t{e}\n" for c, e in pairs))
        LOG.info(f"{len(pairs)} carved files are identical to an exported file; listed in carved_also_exported.tsv.")


def write_root_manifest(r):
    """ALL_ROOT/<run>.sha256: every file this run wrote, paths relative to ALL_ROOT. The hashes the steps
    already took (the exported files' as they were written) are reused; everything else is hashed now."""
    entries = {}
    for m in glob.glob(os.path.join(r.all_root, "carved", "*", "manifest.sha256")) + \
            glob.glob(os.path.join(r.all_root, "extracted", "*", "manifest.sha256")):
        pre = os.path.relpath(os.path.dirname(m), r.all_root)
        with open(m, encoding=ENC, errors=ERRS) as f:
            for line in f:
                h, p = parse_sum_line(line.rstrip("\n"))
                entries[os.path.join(pre, p[2:] if p.startswith("./") else p)] = h
    for top in ("carved", "extracted", r.run_name):
        for p in output_files(os.path.join(r.all_root, top)):
            rel = os.path.join(top, p[2:])
            if rel not in entries:
                entries[rel] = sha256_file(os.path.join(r.all_root, rel))
    write_text(r.root_manifest, "".join(sum_line(entries[p], p) + "\n" for p in sorted(entries, key=enc)))
    write_text(r.root_manifest + ".sha256",
               sum_line(sha256_file(r.root_manifest), os.path.basename(r.root_manifest)) + "\n")


def main_all(r):
    timed(r, "hash_image_before", hash_image_before, r)
    timed(r, "run_all", run_all, r)
    LOG.echo()
    timed(r, "hash_image_after", hash_image_after, r)
    timed(r, "dedupe_all", dedupe_all, r)
    r.root_manifest = os.path.join(r.all_root, r.run_name + ".sha256")
    write_all_report(r)
    os.remove(os.path.join(r.outbase, "INCOMPLETE"))
    make_bundle(r)
    rc = 0
    if not r.integrity_ok:
        rc = 2
        LOG.warn("The image hash changed during the run. Treat the outputs as unreliable.")
    elif r.all_failed:
        rc = 1
        LOG.warn(f"{r.all_failed} of {len(r.step_names)} steps failed; see REPORT.txt and their carve.log.")
    name = os.path.basename(r.root_manifest)
    LOG.info(f"Finished {ts()}. Report: {r.report}")
    LOG.info(f"Writing {name}, the hash of every file this run wrote; check from {r.all_root} with:")
    LOG.info(f"  sha256sum -c {name}.sha256 && sha256sum -c --quiet {name}")
    # Nothing more goes into the log or the trace, so they can be hashed too.
    LOG.close()
    close_trace()
    write_root_manifest(r)
    if os.environ.get("SUDO_USER"):
        run(["chown", "-R", os.environ["SUDO_USER"] + ":", r.outbase, os.path.join(r.all_root, "carved"),
             os.path.join(r.all_root, "extracted"), r.root_manifest, r.root_manifest + ".sha256"])
    with open(r.root_manifest, "rb") as f:
        LOG.info(f"{r.root_manifest} lists {sum(1 for _ in f)} files.")
    return rc
