"""Command line, checks and setup; then one step (step.run_single) or the whole disk (allmode.main_all)."""

import argparse
import os
import platform
import re
import shutil
import signal
import sys

from . import VERSION, allmode, step
from .common import (HASH_BY_LENGTH, ERRS, LOG, PIPE, STDOUT, Fatal, dec, die, have, run, set_trace, stamp, tool_version, ts, vnum, write_text)
from .tsk import Disk, Media

USAGE = """\
NAME
  carve_all_win.py - multi-tool file carving and export of a Windows (NTFS) disk image

SYNOPSIS
  carve_all_win.py -i IMAGE -A [-o OUTDIR] [-e HASH] [-b SECTOR_SIZE]
                   [-j THREADS] [-S] [-B] [-C] [-I] [-D] [-v]
  carve_all_win.py -i IMAGE [-o OUTDIR] [-e HASH] [-b SECTOR_SIZE]
                   [-p OFFSET | -r START:COUNT [-X BE_DIR] [-F]]
                   [-j THREADS] [-S] [-B] [-C] [-D] [-v]
  carve_all_win.py -i IMAGE -E [-p OFFSET] [-o OUTDIR] [-e HASH]
                   [-b SECTOR_SIZE] [-j THREADS] [-I] [-D] [-v]
  carve_all_win.py -h | -V

DESCRIPTION
  All mode (-A) does the whole disk in one run. It reads the partition
  table with mmls and runs one step per target, each in its own folder,
  carving steps under OUTDIR/carved/ and file exports under
  OUTDIR/extracted/:
  every NTFS, FAT and exFAT volume's free space is carved (volume mode)
  and its files exported (export mode); every other filesystem sleuthkit
  can read is exported; every partition without a filesystem and every
  unallocated range is carved (region mode). A filesystem left in an
  unallocated range, at its start or at a boot sector the region step
  finds, is exported too, but not carved again. The exports run first, so
  the files are there to work on while the carving runs.
  The image is hashed once before the first step and once after the last;
  bulk_extractor runs once, on the whole image, and the region steps
  reuse its output. Nothing is stored twice: carving steps delete the data
  they extracted once they succeed, -I keeps only export.img once it is
  verified, and identical carved files across steps become hard links.
  A failed step does not stop the others. The run's own
  folder, OUTDIR/carve_all_run_<UTC timestamp>/, holds REPORT.txt, which
  sums up every step, the log, and review_bundle.tar.gz with the reports,
  logs and metadata of all the steps, without the recovered files.

  Volume mode (default) carves the unallocated space of an NTFS, FAT or
  exFAT volume. The largest NTFS partition is used unless -p is given.
  Unallocated clusters are extracted with blkls and carved with foremost,
  PhotoRec and scalpel; bulk_extractor runs on the whole image.

  Region mode (-r) carves a sector range that belongs to no filesystem, such
  as an "Unallocated" row in mmls output. The range is copied out, profiled
  by entropy in 256 MiB chunks, searched for leftover boot sectors (NTFS,
  exFAT, FAT, BitLocker), then carved. A region that holds no data (every
  byte 0x00, or one repeated fill byte) is not carved unless -F is given.
  With -X, an earlier whole-image bulk_extractor run is filtered to the
  region instead of scanning again.

  Export mode (-E) does not carve. It exports every file of a volume with
  icat, keeping names and folders: allocated files go to 01_allocated/, and
  deleted files whose metadata still points at their data go to 02_deleted/.
  NTFS system files ($MFT, $LogFile, ...) and alternate data streams are
  included. Each file is hashed as it is read from the image and again
  after it is written, and its size is checked against its metadata; the
  results go to files.sha256 and 03_filesystem/metadata.tsv. metadata.tsv
  also records every file's and folder's timestamps from istat at full
  precision, and istat.txt keeps the full istat output. The copies get their
  original modified and accessed times and are made read-only. fls writes a
  bodyfile, and mactime turns it into a timeline. WOF-compressed files
  (CompactOS), which sleuthkit reads as zeros, are decompressed. The largest
  NTFS volume is used unless -p is given. With -p, any filesystem sleuthkit
  can read is accepted, such as the FAT32 EFI partition.

  In every mode the image is hashed before and after the run, every output
  file is hashed into manifest.sha256, and REPORT.txt explains how to map
  output files back to image offsets. The carving modes also list duplicate
  carves. A file named INCOMPLETE stays in the output directory if the run
  does not finish.

  With -v, debug/ in the output directory holds what is needed to
  troubleshoot a run: trace.log (every command, timestamped),
  environment.txt, timings.tsv and each carver's console output. It is
  not part of manifest.sha256, since the trace runs to the last line.

  In the carving modes, the data the carvers read (unallocated clusters,
  slack or the region) is kept in 00_extracted/ unless -D is given. It is a
  copy of part of the image, and REPORT.txt has the commands to rebuild it
  and its hash to check.

  Run as a normal user, not root: root cannot read an affuse mount made by
  another user unless it was mounted with -o allow_root.

OPTIONS
  -i IMAGE        evidence image; required. A raw (dd) image, the first file of
                  a split raw image (.001) or of an E01 (EnCase) image, or an AFF,
                  VMDK or VHD image: anything sleuthkit reads. Hashes are of the
                  disk's data, not of the files holding it, and an E01's stored
                  MD5 or SHA-1 is checked against the data before the run
  -o OUTDIR       output directory, which must be empty or absent
                  (default: ./carve_<image>_<UTC timestamp>, or
                  ./export_<image>_<UTC timestamp> with -E). With -A, the
                  folder to put carved/, extracted/ and the run folder in;
                  it may hold other things, but carved/ and extracted/
                  must be empty or absent
  -e HASH         expected hash of the image, checked before the run: SHA-256,
                  or the MD5 or SHA-1 of an acquisition log
  -b SECTOR_SIZE  bytes per sector: 512 (default) or 4096 for 4Kn disks
  -p OFFSET       volume and export modes: start sector of the volume.
                  Volume mode takes NTFS, FAT and exFAT (carve others
                  with -r); export mode takes any filesystem sleuthkit
                  can read
  -A              all mode: carve and export every partition and
                  unallocated range of the disk (see DESCRIPTION). -S, -B,
                  -C and -I are passed to the steps they apply to
  -E              export mode: export the volume's files instead of carving
  -I              export mode: pack the export into export.img (ext4) with
                  each file's original created, modified, accessed and MFT
                  modified times, verify it, and mount it read-only with
                  udisksctl
  -r START:COUNT  region mode: sector range to carve, as listed by mmls
  -X BE_DIR       region mode: filter this bulk_extractor output instead of
                  running bulk_extractor again
  -F              region mode: carve even if the region holds no data
  -j THREADS      bulk_extractor threads, or export workers with -E
                  (default: all CPUs)
  -S              volume mode: also extract and carve file slack (foremost)
  -B              skip bulk_extractor
  -C              skip scalpel (always skipped on non-x86_64 machines)
  -D              delete 00_extracted/ at the end, if the run succeeded
                  and the image hash still matches. With -E -I: delete
                  01_allocated/ and 02_deleted/ once export.img is verified
                  and the image hash still matches. -A always does both
  -v              verbose: also write debug/ in the output directory, with
                  a timestamped trace of every command the run starts,
                  the machine, tool and filesystem details, the time each
                  step took and the carvers' console output
  -h              show this help
  -V              show the version

EXIT STATUS
  0    success
  1    usage error, missing tool or failed step, or (export mode) an
       exported file that could not be written or does not match the
       image data
  2    image hash mismatch (against -e, against the hash stored in an E01, or
       changed during the run)
  130  interrupted

EXAMPLES
  Everything: carve and export every partition and unallocated range,
  with file slack, export images and debug output:
    carve_all_win.py -i evidence.raw -o case_out -A -S -I -v -e <sha256>

  Carve the unallocated space of the largest NTFS volume:
    carve_all_win.py -i evidence.raw -o carving -e <sha256>

  Carve the space after the last partition, reusing the bulk_extractor
  output of the previous run:
    carve_all_win.py -i evidence.raw -o carving_tail -r <start>:<count> \\
        -X carving/04_bulk_extractor -e <sha256>

  Export the allocated and deleted files of the volume at sector 1050624:
    carve_all_win.py -i evidence.raw -o files_c -E -p 1050624 -e <sha256>

REQUIREMENTS
  Python 3.10 or later, sleuthkit (built with libewf for E01 images, as
  Debian's and Ubuntu's are), foremost, testdisk (photorec)
  Export mode needs only Python and sleuthkit; -I adds e2fsprogs, and
  udisksctl (udisks2) to mount the image.
  Optional: scalpel, bulk-extractor, ent (entropy map), mactime
  (sleuthkit's timeline), fallocate (util-linux; stores long runs of zeros
  in big exported files sparse).
  scalpel runs only on x86_64: the Debian/Ubuntu ARM64 build exits without
  carving anything, even with its stock configuration.
"""


class Run:
    """Everything one run knows: options, paths, results. Defaults keep the reports safe to write."""

    def __init__(self):
        self.self_path = ""
        self.image = self.outbase = self.expected = self.region = self.be_existing = ""
        self.expected_algo = "sha256"
        self.offset = None
        try:
            self.threads = len(os.sched_getaffinity(0))
        except AttributeError:
            self.threads = os.cpu_count() or 4
        self.sector = 512
        self.do_slack = self.do_delete = self.do_export = self.do_image = self.force = False
        self.do_be = self.do_scalpel = True
        self.verbose = self.do_all = self.no_scalpel_asked = False
        self.parent_sha = os.environ.get("CARVE_ALL_PARENT_SHA", "")
        self.parent_run = os.environ.get("CARVE_ALL_PARENT_RUN", "")
        self.args = []
        self.mode = "volume"
        self.have_ent = self.have_mactime = False
        self.arch = platform.machine()
        self.scalpel_note = self.nodata = ""
        self.skipped = []
        self.media = None
        self.stored_result = ""
        self.beyond = []
        self.image_sectors = 0
        self.output_warnings = []
        self.carve_failed = set()
        self.v = {}
        self.debug_dir = ""
        self.pre_sha = self.post_sha = self.expect_result = self.integrity = ""
        self.integrity_ok = False
        self.fstype, self.cluster, self.unit = "", 4096, 512
        self.target = self.slack = self.target_sha = ""
        self.target_size = 0
        self.slack_sha = "not extracted"
        self.fm_flags = []
        self.skip_carving = False
        self.ent_summary = ""
        self.be_note = "not run"
        self.be_dir = ""
        self.dup_groups = self.n_dedup = self.dedup_bytes = 0
        self.extract_note = ""
        # export mode
        self.img_sha = self.image_note = self.mount_note = self.loopdev = self.mountpoint = self.staging_note = ""
        self.img_verified = False
        self.dig_holes = False
        self.name_max, self.n_short = 255, 0
        self.body_entries = self.body_deleted = 0
        self.timeline_note = self.xattr_note = ""
        self.reuse_note, self.alloc_unit = "not checked", ""
        for k in ("alloc_count", "alloc_bytes", "del_count", "del_bytes", "n_files", "n_verified", "n_size",
                  "n_readerr", "n_failed", "n_writeerr", "n_linked", "linked_bytes", "n_mtime", "n_dirs", "n_reused",
                  "n_skipped", "n_decomp", "n_decerr", "n_placeholder", "n_overwritten", "n_partly", "n_efs", "n_dirtimes", "n_stamped", "n_unstamped",
                  "n_clamped", "n_dberr", "n_vchecked", "n_vtime", "n_vmissing", "n_vnoattr", "n_vhash", "all_failed", "n_also_exported"):
            setattr(self, k, 0)


def usage(rc):
    (sys.stdout if rc == 0 else sys.stderr).write(USAGE)
    raise SystemExit(rc)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        LOG.warn(message[:1].upper() + message[1:] + ".")
        usage(1)


def parse_args(r, argv):
    p = _Parser(add_help=False, usage=argparse.SUPPRESS)
    for o in "iopeXjb":
        p.add_argument(f"-{o}")
    p.add_argument("-r")
    for o in "ASBCDEFIvhV":
        p.add_argument(f"-{o}", action="store_true")
    a = p.parse_args(argv)
    if a.h:
        usage(0)
    if a.V:
        print(f"carve_all_win.py {VERSION}")
        raise SystemExit(0)
    r.args = list(argv)
    r.image, r.outbase, r.expected = a.i or "", a.o or "", (a.e or "").lower()
    r.region, r.be_existing = a.r or "", a.X or ""
    r.raw_offset, r.raw_threads, r.raw_sector = a.p, a.j, a.b
    r.do_all, r.do_slack, r.do_export, r.force, r.do_image, r.verbose = a.A, a.S, a.E, a.F, a.I, a.v
    r.do_delete = a.D
    if a.B:
        r.do_be = False
    if a.C:
        r.do_scalpel, r.no_scalpel_asked = False, True


def validate(r):
    if not r.image:
        usage(1)
    if not os.access(r.image, os.R_OK):
        die(f"Cannot read image: {r.image} (for an affuse mount, run without sudo).")
    if os.geteuid() == 0:
        LOG.warn("Running as root. This fails on affuse mounts made by a normal user without allow_root.")
    if r.raw_sector is not None:
        if r.raw_sector not in ("512", "1024", "2048", "4096"):
            die("-b must be 512, 1024, 2048 or 4096.")
        r.sector = int(r.raw_sector)
    if r.raw_threads is not None:
        if not re.fullmatch(r"[1-9][0-9]*", r.raw_threads):
            die("-j must be a positive number.")
        r.threads = int(r.raw_threads)
    if r.raw_offset is not None:
        if not re.fullmatch(r"[0-9]+", r.raw_offset):
            die("-p must be a sector number.")
        r.offset = int(r.raw_offset)
    if r.expected and not (re.fullmatch(r"[0-9a-f]+", r.expected) and len(r.expected) in HASH_BY_LENGTH):
        die("-e must be a SHA-256 (64 hex digits), SHA-1 (40) or MD5 (32).")
    r.expected_algo = HASH_BY_LENGTH.get(len(r.expected), "sha256")
    if have("img_stat"):
        try:
            r.media = Media(os.path.realpath(r.image), r.sector)
        except ValueError as e:
            die(f"{e}. Give the first file of a split or E01 image, and check -b.")

    r.mode = "export" if r.do_export else "volume"
    if r.do_all:
        if r.do_export or r.offset is not None or r.region:
            die("-A works out the targets itself; do not combine it with -E, -p or -r.")
        r.mode = "all"
        r.parent_sha = ""   # an -A run always hashes the image itself
    if r.region:
        if r.mode != "volume":
            die("Use either -E (export mode) or -r (region mode), not both.")
        r.mode = "region"
        if r.offset is not None:
            die("Use either -p (volume mode) or -r (region mode), not both.")
        m = re.fullmatch(r"([0-9]+):([0-9]+)", r.region)
        if not m:
            die("-r must be START:COUNT in sectors.")
        r.r_start, r.r_count = int(m.group(1)), int(m.group(2))
        if r.r_count <= 0:
            die("-r sector count must be greater than 0.")
        r.r_base, r.r_len = r.r_start * r.sector, r.r_count * r.sector
        if r.r_base + r.r_len > r.media.size:
            die("Region runs past the end of the image.")
        if r.be_existing and not os.path.isdir(r.be_existing):
            die(f"-X directory not found: {r.be_existing}")
    else:
        if r.be_existing:
            die("-X only applies to region mode (-r).")
        if r.force:
            die("-F only applies to region mode (-r).")
    if r.mode not in ("export", "all") and r.do_image:
        die("-I only applies to export mode (-E) and -A.")
    if r.mode == "export" and (r.do_slack or not r.do_be or r.no_scalpel_asked):
        die("-S, -B and -C only apply to the carving modes, not to export mode (-E).")
    if r.mode == "export" and r.do_delete and not r.do_image:
        die("In export mode, -D needs -I: without the image, the exported folders are the only copy.")


def check_requirements(r):
    if not have("img_stat") or r.media is None:
        die("Missing required tools: img_stat, img_cat (sleuthkit). Package names are in parentheses.")
    need = {
        "volume": ["foremost", "photorec", "mmls", "fsstat", "blkls", "blkcalc"],
        "region": ["foremost", "photorec"],
        "export": ["mmls", "fsstat", "fls", "icat", "istat"],
        "all": ["foremost", "photorec", "mmls", "fsstat", "blkls", "blkcalc", "fls", "icat", "istat"],
    }[r.mode]
    if r.do_image:
        need += ["mke2fs", "debugfs", "e2fsck"]
    pkg = {"foremost": "foremost", "photorec": "testdisk", "mke2fs": "e2fsprogs", "debugfs": "e2fsprogs",
           "e2fsck": "e2fsprogs"}
    missing = [f"{t} ({pkg.get(t, 'sleuthkit')})" for t in need if not have(t)]
    if missing:
        die(f"Missing required tools: {', '.join(missing)}. Package names are in parentheses.")

    if r.mode == "export":
        if have("mactime"):
            r.have_mactime = True
        else:
            r.skipped.append("mactime (timeline)")
        if r.do_image and not have("udisksctl"):
            r.skipped.append("udisksctl (mounting the image)")
        return
    if not r.do_scalpel:
        r.scalpel_note = "skipped with -C"
    elif r.arch != "x86_64":
        r.scalpel_note, r.do_scalpel = f"skipped on {r.arch}; scalpel only works on x86_64", False
    elif not have("scalpel"):
        r.skipped.append("scalpel")
        r.scalpel_note, r.do_scalpel = "skipped, not installed", False
    if r.do_be and not r.be_existing and not have("bulk_extractor"):
        r.skipped.append("bulk_extractor")
        r.do_be = False
    if r.mode == "region":
        if have("ent"):
            r.have_ent = True
        else:
            r.skipped.append("ent (entropy map)")


def tool_versions(r):
    def opt(tool, cmd):
        return vnum(cmd) if have(tool) else ""
    r.v = {"tsk": vnum(["mmls", "-V"]), "py": platform.python_version(),
           "fm": opt("foremost", ["foremost", "-V"]), "pr": opt("photorec", ["photorec", "/version"]),
           "sc": opt("scalpel", ["scalpel", "-V"]), "be": opt("bulk_extractor", ["bulk_extractor", "-V"]),
           "e2fs": opt("mke2fs", ["mke2fs", "-V"]), "util": opt("fallocate", ["fallocate", "--version"])}


def prepare_output(r):
    r.image = os.path.realpath(r.image)
    r.disk = Disk(r.image, r.sector)
    r.img_name = os.path.basename(r.image)
    base = r.img_name.rsplit(".", 1)[0] if "." in r.img_name else r.img_name
    if r.mode == "all":
        # -o is the parent folder, which may hold other work: carved/, extracted/ and this run's own folder
        # go inside it.
        root = r.outbase or f"./all_{base}_{stamp()}"
        for d in ("carved", "extracted"):
            p = os.path.join(root, d)
            if os.path.isdir(p) and os.listdir(p):
                die(f"{p} already holds output. Move it away, or give -A another -o.")
        for d in ("carved", "extracted"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        r.all_root = os.path.realpath(root)
        r.run_name = f"carve_all_run_{stamp()}"
        r.outbase = os.path.join(r.all_root, r.run_name)
    prefix = "export" if r.mode == "export" else "carve"
    r.outbase = r.outbase or f"./{prefix}_{base}_{stamp()}"
    if os.path.exists(r.outbase) and (not os.path.isdir(r.outbase) or os.listdir(r.outbase)):
        die(f"Output directory exists and is not empty: {r.outbase}")
    os.makedirs(r.outbase, exist_ok=True)
    r.outbase = os.path.realpath(r.outbase)
    if r.mode in ("export", "all"):
        fatal, minor = probe_output(r.outbase)
        if fatal:
            die(f"The output filesystem at {r.outbase} cannot hold an export: {'; '.join(fatal)}. Use an ext4, "
                "XFS or btrfs folder for -o.")
        r.output_warnings = minor
    if r.be_existing:
        r.be_existing = os.path.realpath(r.be_existing)

    o = r.outbase
    j = os.path.join
    r.work = j(o, "00_extracted")
    r.out_fm, r.out_fm_slack, r.out_pr = j(o, "01_foremost"), j(o, "01b_foremost_slack"), j(o, "02_photorec")
    r.out_sc, r.out_be = j(o, "03_scalpel"), j(o, "04_bulk_extractor")
    r.bootdir = j(o, "05_boot_sectors")
    r.bootsect = j(r.bootdir, "boot_sectors.tsv")
    r.log, r.report, r.manifest = j(o, "carve.log"), j(o, "REPORT.txt"), j(o, "manifest.sha256")
    r.dupes, r.entmap = j(o, "duplicates.txt"), j(o, "entropy_map.tsv")
    r.out_alloc, r.out_del, r.fsdir = j(o, "01_allocated"), j(o, "02_deleted"), j(o, "03_filesystem")
    r.bodyfile, r.meta = j(r.fsdir, "bodyfile.txt"), j(r.fsdir, "metadata.tsv")
    r.export_errors, r.shortened = j(r.fsdir, "export_errors.tsv"), j(r.fsdir, "shortened_names.tsv")
    r.file_hashes, r.export_work, r.img = j(o, "files.sha256"), j(o, ".export_work"), j(o, "export.img")
    if r.mode in ("volume", "region"):
        os.makedirs(r.work, exist_ok=True)
    write_text(j(o, "INCOMPLETE"), f"Started {ts()}. Remove only after the run completes.\n")
    LOG.open(r.log)
    if r.verbose:
        r.debug_dir = j(o, "debug")
        os.makedirs(r.debug_dir, exist_ok=True)
        write_text(j(r.debug_dir, "timings.tsv"), "step\tseconds\n")
        set_trace(j(r.debug_dir, "trace.log"))
        LOG.verbose = True


def probe_output(folder):
    """What the output filesystem cannot do that an export needs: ([fatal problems], [lesser ones])."""
    probe = os.path.join(folder, ".fs_probe")
    os.makedirs(probe)
    fatal, minor = [], []
    try:
        with open(os.path.join(probe, "case"), "w") as f:
            f.write("lower")
        with open(os.path.join(probe, "CASE"), "w") as f:
            f.write("upper")
        with open(os.path.join(probe, "case")) as f:
            if f.read() != "lower":
                fatal.append("it ignores case in names, so files whose names differ only in case (which NTFS "
                             "can hold) would overwrite each other")
        try:
            open(os.path.join(probe, "file:stream"), "w").close()
        except OSError:
            fatal.append("it does not allow ':' in names, which alternate data streams are exported with")
        try:
            os.setxattr(os.path.join(probe, "case"), "user.forensic.probe", b"1")
        except (OSError, AttributeError):   # AttributeError: no os.setxattr on this platform
            minor.append("no user extended attributes: the metadata will only be in metadata.tsv")
        try:
            os.link(os.path.join(probe, "case"), os.path.join(probe, "link"))
        except OSError:
            minor.append("no hard links: other names of a file (NTFS hard links) will be separate copies")
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    return fatal, minor


def write_environment(r):
    """-v: the machine, tools and filesystems, for troubleshooting a run."""
    out = []

    def section(title, cmd=None, text=None):
        out.append(f"\n== {title}\n")
        if cmd is not None:
            p = run(cmd, stdout=PIPE, stderr=STDOUT)
            out.append(dec(p.stdout or b""))
            if p.returncode:
                out.append(f"(exit status {p.returncode})\n")
        else:
            out.append(text + "\n")

    section("command line", text=" ".join([r.self_path] + r.args))
    section("script", text=f"carve_all_win.py {VERSION} ({os.path.dirname(os.path.abspath(__file__))})")
    section("date", ["date", "-u"])
    section("kernel", ["uname", "-a"])
    section("os-release", ["cat", "/etc/os-release"])
    section("user", ["id"])
    section("python", text=f"{sys.executable} {sys.version}")
    section("packages", ["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "sleuthkit", "foremost", "testdisk",
                         "scalpel", "bulk-extractor", "ent", "e2fsprogs", "udisks2", "util-linux", "python3"])
    tools = ["mmls", "fsstat", "fls", "icat", "istat", "ifind", "blkls", "blkcalc", "mactime", "foremost", "photorec",
             "scalpel", "bulk_extractor", "ent", "mke2fs", "debugfs", "e2fsck", "udisksctl", "fallocate"]
    section("tools", text="\n".join(f"{t:<15} {shutil.which(t) or 'not installed'}" for t in tools))
    section("foremost.conf", ["ls", "-l", "/etc/foremost.conf", "/usr/local/etc/foremost.conf"])
    section("CPUs", text=str(r.threads))
    section("memory", ["free", "-h"])
    section("limits", ["sh", "-c", "ulimit -a"])
    section("locale", ["locale"])
    section("environment", text="\n".join(f"{k}={v}" for k, v in sorted(os.environ.items())
                                          if re.match(r"^(LANG|LC_|TZ|PATH|TMPDIR|CHUNK_BYTES)", k)))
    section("image", ["ls", "-l", r.image])
    section("image filesystem", ["findmnt", "-T", r.image])
    section("output filesystem", ["findmnt", "-T", r.outbase])
    section("output space", ["df", "-h", r.outbase])
    section("output NAME_MAX", ["getconf", "NAME_MAX", r.outbase])
    section("mmls", r.disk.cmd("mmls"))
    write_text(os.path.join(r.debug_dir, "environment.txt"), "".join(out))


def print_header(r):
    LOG.echo({"export": f"Forensic export started {ts()}",
              "all": f"Forensic carving and export of the whole disk started {ts()}"}.get(
                  r.mode, f"Forensic carving started {ts()}"))
    from .report import examiner
    LOG.echo(f"  Version  : carve_all_win.py {VERSION}")
    LOG.echo(f"  Mode     : {r.mode}")
    LOG.echo(f"  Examiner : {examiner()}")
    LOG.echo(f"  Image    : {r.image} ({r.media.describe()}, {r.media.size} bytes of data)")
    LOG.echo(f"  Sector   : {r.sector} bytes")
    LOG.echo(f"  Machine  : {r.arch}")
    LOG.echo(f"  Output   : {r.outbase}")
    if r.mode == "region":
        LOG.echo(f"  Region   : sectors {r.r_start}-{r.r_start + r.r_count - 1}, bytes {r.r_base}-{r.r_base + r.r_len - 1}")
    LOG.echo("  Tools    :")
    LOG.echo(f"    sleuthkit      {tool_version('.', ['mmls', '-V'])}")
    LOG.echo(f"    python         {platform.python_version()}")
    if r.mode != "export":
        LOG.echo(f"    foremost       {tool_version('.', ['foremost', '-V'])}")
        LOG.echo(f"    photorec       {tool_version('photorec', ['photorec', '/version'])}")
        LOG.echo(f"    scalpel        {tool_version('version', ['scalpel', '-V']) if r.do_scalpel else r.scalpel_note}")
        if r.do_be and not r.be_existing:
            LOG.echo(f"    bulk_extractor {tool_version('.', ['bulk_extractor', '-V'])}")
    if r.skipped:
        LOG.warn(f"Optional tools not installed, skipping: {', '.join(r.skipped)}.")
    for w in r.output_warnings:
        LOG.warn(f"Output filesystem: {w}.")


def _on_term(signum, frame):
    raise KeyboardInterrupt


def main(argv, self_path):
    for s in (sys.stdout, sys.stderr):
        s.reconfigure(errors=ERRS)
    r = Run()
    r.self_path = self_path
    try:
        parse_args(r, argv)
        validate(r)
        check_requirements(r)
        tool_versions(r)
        prepare_output(r)
        signal.signal(signal.SIGTERM, _on_term)
        print_header(r)
        if r.verbose:
            write_environment(r)
            LOG.info(f"Verbose: trace, environment, timings and tool output go to {r.debug_dir}.")
        if r.mode == "all":
            return allmode.main_all(r)
        return step.run_single(r)
    except Fatal as e:
        LOG.error(str(e))
        return e.rc
    except KeyboardInterrupt:
        LOG.warn(f"Interrupted. Output in {r.outbase or 'the output directory'} is incomplete.")
        return 130
