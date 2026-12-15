"""REPORT.txt of one step (every mode but -A)."""

import os
import pwd
import socket

from . import VERSION
from .carving import CHUNK, PHOTOREC_UNIT
from .common import LOG, read_tsv, ts, write_text


def examiner():
    user = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    return f"{user}@{socket.gethostname()}"


def ext_summary(paths, top=0):
    """Counts of file paths by extension, most common first; at most top lines (0 = all)."""
    counts = {}
    for p in paths:
        i = p.rfind(".")
        if i >= 0 and "/" not in p[i + 1:]:   # files without an extension are not counted
            counts[p[i + 1:]] = counts.get(p[i + 1:], 0) + 1
    items = sorted(counts.items(), key=lambda kv: (kv[1], kv[0]), reverse=True)
    lines = [f"    {e:<12} {n:7d}" for e, n in (items[:top] if top else items)]
    if top and len(items) > top:
        lines.append(f"    ({len(items) - top} more extensions)")
    return lines


def carved_paths(d):
    """Carved files in a carver's folder, without its own audit.txt, logs and PhotoRec's report.xml."""
    out = []
    for root, _, files in os.walk(d):
        for f in files:
            if f == "audit.txt" or f.endswith(".log") or f == "report.xml":
                continue
            out.append(os.path.join(root, f))
    return out


def count_types(r, d):
    if not os.path.isdir(d):
        return ["    failed, no output (its error is in carve.log)" if d in r.carve_failed else "    not run"]
    lines = []
    if d in r.carve_failed:
        lines.append("    exited non-zero, results may be incomplete (see carve.log)")
    paths = carved_paths(d)
    return lines + ext_summary(paths) + [f"    total: {len(paths)}"]


def report_mapping(r):
    s, o, img = r.sector, r.offset, r.image
    if r.mode == "export":
        return [
            "Mapping an exported file back to the image",
            "  1. Its metadata address: the address column of its row in 03_filesystem/metadata.tsv",
            "     (export_path is the path in this directory, fs_path the path in the volume).",
            f"  2. Its data units: istat -b {s} -o {o} \"{img}\" <address>",
            f"  3. Image byte offset = {o} * {s} + unit * {r.unit}",
            f"  4. Export it again: icat -b {s} -o {o} \"{img}\" <address> | sha256sum",
            "     gives the hash in files.sha256 and in the row's sha256_image column.",
            "     A decompressed (WOF) file's data is in its :WofCompressedData stream: the",
            "     stream's own row has its address, and icat of that address gives the",
            "     compressed data, which this script decompressed to the copy.",
        ]
    lines = ["Mapping a carved file back to the image"]
    if r.mode == "volume":
        kind = "cluster" if r.unit == r.cluster else "sector"
        lines += [
            "  The carvers ran on unalloc.blkls, so their offsets are positions in that file.",
            "  1. Offset in unalloc.blkls: the audit.txt offset (foremost, scalpel),",
            f"     or N * {PHOTOREC_UNIT} for a PhotoRec file named f<N>.",
            f"  2. blkls unit = offset / {r.unit} (rounded down; sleuthkit's data unit on {r.fstype} is",
            f"     {r.unit} bytes, a {kind})",
            f"  3. Volume unit: blkcalc -b {s} -o {o} -u <blkls unit> \"{img}\"",
            f"  4. Image byte offset = {o} * {s} + <volume unit> * {r.unit} + offset % {r.unit}",
            f"  5. Which file entry points at it: ifind -b {s} -o {o} -d <volume unit> \"{img}\"",
            "     \"Inode not found\" means none does; a number is usually a deleted file's entry",
            "     (check with istat), as the unit is unallocated.",
        ]
    else:
        lines += [
            "  The region is one contiguous range, so add its start offset:",
            f"  - foremost or scalpel audit.txt offset: image byte = offset + {r.r_base}",
            f"  - PhotoRec file f<N>:                   image byte = N * {PHOTOREC_UNIT} + {r.r_base}",
            "  - Boot sectors: boot_sectors.tsv lists both region and image sectors.",
            f"    To inspect one: fsstat -b {s} -o <image sector> \"{img}\"",
            f"    and fls -b {s} -r -o <image sector> \"{img}\".",
            "    An NTFS hit can also be a volume's backup boot sector, which is its last sector.",
        ]
    return lines


def report_export(r):
    L = [
        f"Exported files    : {r.alloc_count} allocated in 01_allocated/ ({r.alloc_bytes} bytes)",
        f"                    {r.del_count} deleted in 02_deleted/ ({r.del_bytes} bytes)",
        "                    including NTFS system files ($MFT, $LogFile, ...) and alternate data streams",
        f"Verification      : {r.n_verified} verified, {r.n_size} size mismatches, {r.n_readerr} read errors, "
        f"{r.n_writeerr} write errors, {r.n_failed} FAILED",
    ]
    if r.n_decomp + r.n_decerr:
        L.append(f"WOF compressed    : {r.n_decomp} decompressed, {r.n_decerr} decompress errors")
    L.append(f"Deleted, reused   : {r.n_overwritten} overwritten, {r.n_partly} partly overwritten "
             f"({r.reuse_note})")
    if r.n_efs:
        L.append(f"EFS encrypted     : {r.n_efs} file(s) with NTFS's Encrypted flag: the copies are the ciphertext, "
                 "which needs the user's EFS key to read")
    if r.n_placeholder:
        L.append(f"Placeholders      : {r.n_placeholder} file(s) whose content is not in this volume (cloud or WIMBoot); "
                 "see export_errors.tsv")
    if r.n_linked:
        L.append(f"Hard links        : {r.n_linked} other names of exported files (NTFS hard links), linked to that copy "
                 f"({r.linked_bytes} bytes not stored twice)")
    L += [
        "File hashes       : files.sha256 (check with: sha256sum -c files.sha256)",
        f"Timestamps set    : {r.n_mtime} of {r.n_files} files, {r.n_dirtimes} of {r.n_dirs} folders",
        f"Not exported      : {r.n_reused} deleted names whose MFT entry was reused, {r.n_skipped} other entries",
        "Metadata          : 03_filesystem/metadata.tsv, istat.txt and fls.txt",
        f"Extended attrs    : {r.xattr_note}",
    ]
    if os.path.isfile(r.export_errors):
        L.append("Read/write errors : 03_filesystem/export_errors.tsv")
    if r.n_short:
        L.append(f"Shortened names   : {r.n_short} longer than the output filesystem's {r.name_max}-byte limit "
                 "(03_filesystem/shortened_names.tsv)")
    L += [f"Bodyfile          : 03_filesystem/bodyfile.txt ({r.body_entries} entries, {r.body_deleted} deleted)",
          f"Timeline          : {r.timeline_note}"]
    if r.do_image:
        L += ["", f"Export image      : {r.image_note}"]
        if r.img_sha:
            L += [f"Image timestamps  : set on {r.n_stamped} entries; {r.n_unstamped} not found, {r.n_clamped} clamped "
                  f"to ext4's range, {r.n_dberr} debugfs errors",
                  "                    crtime = created, mtime = modified, atime = accessed, ctime = MFT modified",
                  f"Mount             : {r.mount_note}"]
            if r.mountpoint:
                L += [f"Image check       : {r.n_vchecked} entries; {r.n_vhash} hash, {r.n_vtime} time, {r.n_vmissing} "
                      f"missing, {r.n_vnoattr} extended attribute problems",
                      f"Unmount with      : udisksctl unmount -b {r.loopdev} && udisksctl loop-delete -b {r.loopdev}"]
            L.append(f"Exported folders  : {r.staging_note}")
    rows = read_tsv(r.meta)
    L += ["", "Allocated files by extension (top 20):"]
    L += ext_summary([x["export_path"] for x in rows if x["type"] == "file" and x["state"] == "allocated"], 20)
    L.append("Deleted files by extension (top 20):")
    L += ext_summary([x["export_path"] for x in rows if x["type"] == "file" and x["state"] == "deleted"], 20)
    L += [
        "",
        "Verification",
        "  Each file was hashed as icat read it from the image and again after it was",
        "  written, and its size was compared with the size in its metadata.",
        "  - verified       both hashes and the sizes match",
        "  - size-mismatch  the hashes match, but the image gave a different number of",
        "                   bytes than the metadata states (seen with deleted files)",
        "  - read-error     icat reported an error (export_errors.tsv); the copy holds",
        "                   what could be read",
        "  - write-error    the copy could not be written (full disk, or a name the output",
        "                   filesystem refused); details in export_errors.tsv",
        "  - FAILED         the copy was written but differs from the image data",
        "  - linked         another name of a file already exported (an NTFS hard link):",
        "                   a hard link to that copy, named in its hardlink_of column",
        "  - decompressed   a file Windows compressed with WOF (CompactOS, compact /exe):",
        "                   its own data stream is empty, so its data was read from its",
        "                   :WofCompressedData stream and decompressed (XPRESS or LZX, as",
        "                   its reparse point states); sha256_image is the hash of the",
        "                   decompressed data, taken as it left the decompressor",
        "  - decompress-error  a WOF file whose stream could not all be read or",
        "                   decompressed (usual for deleted ones); the parts that could",
        "                   not are zeros, details in export_errors.tsv",
        "  - overwritten    a deleted file whose every data unit (cluster, or sector on",
        "                   FAT and exFAT) is now allocated to something else: the copy",
        "                   holds that later data, not the deleted file's; units_reused",
        "                   in metadata.tsv gives the count, such as 8/8",
        "  - partly-overwritten  a deleted file some of whose data units are allocated",
        "                   again: those parts of the copy hold later data",
        "                   A deleted file not marked either can still hold later data: a",
        "                   unit freed again after its reuse looks the same as one never",
        "                   reused. Its hash shows only what the image holds now.",
        "  - encrypted-efs  a file with NTFS's Encrypted flag (EFS): the copy matches the",
        "                   image, but holds the ciphertext; reading it needs the user's",
        "                   EFS certificate and private key",
        "  - placeholder    the file's content is not in this volume: a cloud file",
        "                   (OneDrive) that was never downloaded, or a WIMBoot file; the",
        "                   copy holds zeros where the content is missing",
        "",
        "Metadata",
        "  - metadata.tsv has a row for every file, stream and folder, and for every entry",
        "    not exported, with its timestamps from istat in UTC at full precision:",
        "    $STANDARD_INFORMATION (si_*) and the first $FILE_NAME (fn_*). istat.txt holds",
        "    the complete istat output for each: flags, owner and security IDs, attributes.",
        "  - The NTFS system files ($MFT, $LogFile, $Secure:$SDS, $Extend/$UsnJrnl:$J, ...)",
        "    are exported byte for byte and verified like any other file. They are the",
        "    complete record of the volume's metadata.",
        "  - The copies carry their original modified and accessed times for convenience.",
        "    Linux cannot set creation or change times, and reading a copy can reset its",
        "    accessed time. Use metadata.tsv as the record, not the copies' timestamps.",
        "  - The copies are read-only.",
        "  - Each copy and folder also carries its metadata as extended attributes:",
        "    user.forensic.* (all timestamps, original path, state, flags, hash, source",
        "    image) and user.xdg.* (a summary comment, a \"deleted\" tag, and the download",
        "    URL and referrer from Zone.Identifier). Show them with: getfattr -d -m user. <file>",
        "    Copying keeps them only with cp -a, rsync -X or tar --xattrs, onto ext4, XFS or btrfs.",
        "  - Alternate data streams are exported next to their file as <file>:<stream>.",
        "    Windows does not allow ':' in file names; move them to Windows in an archive.",
        "  - A deleted file's content is read from clusters the filesystem had freed.",
        "    They may have been reused since, so the content can belong to a later file.",
        "  - A deleted file keeps its folder path while sleuthkit can still trace its",
        "    parent folder; otherwise it is under 02_deleted/$OrphanFiles/.",
        "  - When two entries have the same path, such as two deleted copies, the second",
        "    is exported with ~<address> before its extension.",
        f"  - A name longer than the output filesystem allows ({r.name_max} bytes here) is cut",
        "    short and ends in ~L<n> before its extension; fs_path keeps the original.",
    ]
    return L


def report_carving(r):
    L = ["foremost:"] + count_types(r, r.out_fm)
    if r.mode == "volume" and r.do_slack:
        L += ["foremost (slack):"] + count_types(r, r.out_fm_slack)
    L += ["PhotoRec:"] + count_types(r, r.out_pr)
    if r.do_scalpel:
        L += ["scalpel (custom):"] + count_types(r, r.out_sc)
    else:
        L.append(f"scalpel (custom)  : {r.scalpel_note}")
    L.append(f"bulk_extractor    : {r.be_note}")
    feats = []
    if os.path.isdir(r.out_be):
        for f in sorted(os.listdir(r.out_be)):
            p = os.path.join(r.out_be, f)
            if not f.endswith(".txt") or not os.path.isfile(p):
                continue
            with open(p, "rb") as fh:
                n = sum(1 for line in fh if not line.startswith(b"#"))
            feats.append((f, n))
    if feats and r.skip_carving:
        n = sum(x[1] for x in feats)
        if n:
            L += [f"    Note: {n} feature line(s) give offsets inside this region, but it holds no data.",
                  "    bulk_extractor placed them here wrongly (typically items nested in other",
                  "    data); do not rely on these offsets."]
    for f, n in feats:
        if "histogram" in f or "report" in f or not n:
            continue
        L.append(f"    {f:<28} {n:9d}")
    L += ["", f"Duplicate groups  : {r.dup_groups} (same content carved more than once, listed in duplicates.txt)"]
    if r.n_dedup:
        L.append(f"Stored once       : {r.n_dedup} carved files are hard links to an identical copy "
                 f"({r.dedup_bytes} bytes not stored twice)")
    return L


def report_tools(r):
    """Which tools did what in this step, with their versions."""
    v = r.v
    carvers = not (r.mode == "region" and r.skip_carving)
    used = [] if r.mode == "region" else [f"sleuthkit {v['tsk']}"]
    if r.mode != "export" and carvers:
        used += [f"foremost {v['fm']}", f"PhotoRec {v['pr']}"]
        if r.do_scalpel:
            used.append(f"scalpel {v['sc']}")
    if r.mode == "region" and r.have_ent:
        used.append("ent")
    if r.be_note.startswith("run"):
        used.append(f"bulk_extractor {v['be']}")
    if r.mode == "export" and r.img_sha:
        used.append(f"e2fsprogs {v['e2fs']}")
    used.append(f"Python {v['py']}")
    L = [f"Tools used        : {', '.join(used)}"]

    def line(name, *what):
        what = [w for w in what if w]
        for i, w in enumerate(what):
            L.append(f"  {name if i == 0 else '':<24} {w}")

    tsk = f"sleuthkit {v['tsk']}"
    if r.mode == "volume":
        kind = "clusters" if r.unit == r.cluster else "sectors"
        line(tsk, "mmls and fsstat: found the volume, its filesystem and data unit size",
             f"blkls: copied out its unallocated {kind} into unalloc.blkls",
             "blkls -s: copied out its file slack into slack.blkls" if r.do_slack else "")
    elif r.mode == "region":
        line("carve_all_win.py", "copied the region out of the image, and searched each of its sectors for 0x55AA at "
             "byte 510 (boot sectors)")
        if r.have_ent:
            line("ent", f"entropy of each {CHUNK // 1024 // 1024} MiB chunk; chunks of one repeated byte were told apart")
        else:
            line("ent", "not installed, so no entropy map")
    else:
        line(tsk, "fsstat: filesystem details (fsstat.txt)",
             "fls: every file and folder, deleted ones included (fls.txt, bodyfile.txt)",
             "istat: each entry's metadata and timestamps (istat.txt, metadata.tsv)",
             "icat: each file's data, read straight from the image",
             "mactime: the timeline (timeline.csv)" if r.have_mactime else "mactime: not installed, no timeline")
    if r.mode != "export":
        if not carvers:
            line("carvers", "foremost, PhotoRec and scalpel not run: the region holds no data")
        else:
            fm_note = " (exited non-zero; see carve.log)" if r.out_fm in r.carve_failed else ""
            unit = r.fm_flags[2] if len(r.fm_flags) > 2 else r.sector
            line(f"foremost {v['fm']}", f"built-in file types, checked at the start of each {unit}-byte unit{fm_note}",
                 "the same on slack.blkls, at every byte offset" if r.mode == "volume" and r.do_slack else "")
            pr_note = " (exited non-zero; see carve.log)" if r.out_pr in r.carve_failed else ""
            line(f"PhotoRec {v['pr']}", f"all known formats, paranoid mode, the whole of the data{pr_note}")
            if r.do_scalpel:
                line(f"scalpel {v['sc']}", "custom signatures: KeePass databases, private keys, BitLocker headers "
                     "(scalpel_custom.conf)")
            else:
                line("scalpel", f"not run: {r.scalpel_note}")
        if r.be_note.startswith("run"):
            line(f"bulk_extractor {v['be']}", f"{r.be_note}: emails, URLs, domains and other features")
        elif r.be_note.startswith("filtered"):
            line("bulk_extractor", f"not run again: an earlier run's output, {r.be_note}")
        else:
            line("bulk_extractor", "not run (skipped with -B, or not installed)")
        line(f"Python {v['py']}", "hashlib: the image, the data the carvers read, and every output file",
             "filecmp and os.link: identical carved files confirmed byte for byte, stored once as hard links"
             if r.n_dedup else "")
    else:
        line(f"Python {v['py']}", "hashlib: each file as icat read it and again once written, and the image",
             "os.utime: each copy's original modified and accessed times; chmod: copies made read-only",
             "os.setxattr: each copy's metadata as user.* extended attributes",
             "os.link: other names of a file (NTFS hard links) linked to its one copy" if r.n_linked else "",
             "decompressed the WOF-compressed files (XPRESS or LZX) with the decoder in carvekit/wof.py"
             if r.n_decomp + r.n_decerr else "")
        if r.dig_holes:
            line(f"util-linux {v['util']}", "fallocate --dig-holes: in copies of 64 MiB or more, long runs of zeros "
                 "stored sparse")
        if r.img_sha:
            line(f"e2fsprogs {v['e2fs']}", "mke2fs -d: built export.img; debugfs: wrote the original times into it; "
                 "e2fsck: checked it")
            if r.mountpoint:
                line("udisksctl", "attached and mounted export.img read-only; it was verified through the mount")
            else:
                note = r.mount_note[len("not mounted: "):] if r.mount_note.startswith("not mounted: ") else r.mount_note
                line("udisksctl", f"not used, so export.img was not mounted or verified through a mount: {note}")
    return L


def rebuild_commands(r):
    """Commands that recreate 00_extracted/ byte for byte from the image."""
    if r.mode == "volume":
        cmds = [f"blkls -b {r.sector} -o {r.offset} \"{r.image}\" > unalloc.blkls"]
        if r.do_slack:
            cmds.append(f"blkls -s -b {r.sector} -o {r.offset} \"{r.image}\" > slack.blkls")
        return cmds
    return [r.media.copy_cmd(r.r_base, r.r_len, os.path.basename(r.target))]


def write_report(r):
    L = ["Forensic export report" if r.mode == "export" else "Forensic carving report", "",
         f"Date (UTC)        : {ts()}",
         f"Script            : carve_all_win.py {VERSION}",
         f"Mode              : {r.mode}",
         f"Examiner          : {examiner()}",
         f"Image             : {r.image}",
         f"Image format      : {r.media.describe()}, {r.media.size} bytes of data",
         f"Sector size       : {r.sector} bytes",
         f"Image SHA-256     : {r.pre_sha}",
         f"Expected hash     : {r.expect_result}",
         f"Integrity         : {r.integrity}"]
    if r.stored_result:
        L.append(f"Stored hash       : {r.stored_result}")
    if r.mode != "region":
        L.append(f"Volume            : sector {r.offset}, {r.fstype}, {r.cluster}-byte clusters")
    if r.mode == "volume":
        L += [f"unalloc.blkls     : {r.target_size} bytes, SHA-256 {r.target_sha}",
              f"slack.blkls       : {r.slack_sha}"]
    elif r.mode == "region":
        L += [f"Region            : sectors {r.r_start}-{r.r_start + r.r_count - 1} ({r.r_count} sectors)",
              f"                    image bytes {r.r_base}-{r.r_base + r.r_len - 1} ({r.r_len} bytes)",
              f"Region file       : {os.path.basename(r.target)}, SHA-256 {r.target_sha}",
              "", "Entropy map (consecutive chunks of one class; details in entropy_map.tsv):", r.ent_summary]
        if os.path.isfile(r.bootsect):
            rows = read_tsv(r.bootsect)
            L += ["", "Boot sectors (0x55AA at byte 510; all hits in 05_boot_sectors/boot_sectors.tsv):"]
            found = [x for x in rows if x["type"] != "other"]
            for x in found:
                L.append(f"    {x['type']:<10} region sector {x['region_sector']}, image sector {x['image_sector']}")
            if not found:
                L.append("    no NTFS, exFAT, FAT or BitLocker boot sectors")
            L.append(f"    {len(rows) - len(found)} other 0x55AA sector(s): MBRs or chance matches")
        if r.skip_carving:
            L += ["", f"{r.nodata[0].upper()}{r.nodata[1:]}, so carving was skipped."]
    L.append("")
    L += report_export(r) if r.mode == "export" else report_carving(r)
    L.append("")
    L += report_tools(r)
    L += ["", "Output manifest   : manifest.sha256 (hashed in manifest.sha256.sha256)"]
    if r.verbose:
        L += ["Debug output      : debug/ (-v): trace.log, environment.txt, timings.tsv and tool output;",
              "                    not in manifest.sha256, since the trace is written until the run ends"]
    if r.mode != "export":
        L.append(f"Extracted data    : {r.extract_note}")
        L += ["    " + c for c in rebuild_commands(r)]
    L.append("")
    L += report_mapping(r)
    text = "\n".join(L) + "\n"
    write_text(r.report, text)
    LOG.raw(text)
