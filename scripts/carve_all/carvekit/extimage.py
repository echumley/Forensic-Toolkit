"""-I: the export packed into export.img (ext4) with every file's original times, verified through a mount."""

import os
import re
import shutil
import time

from .common import (DEVNULL, LOG, PIPE, STDOUT, dec, free_bytes, have, iso_parts, read_tsv, run, sha256_file,
                     size, write_text, parse_sum_line)

# ext4 holds 1901-12-13 to 2446-05-10: signed 32-bit seconds plus two epoch bits next to the nanoseconds.
_MIN, _MAX = -2 ** 31, 2 ** 34 - 2 ** 31 - 1


class Clamp:
    n = 0


def ext4_time(iso, clamp=None):
    """(seconds, *_extra) of an ISO 8601 UTC time in ext4's encoding, or None. Times outside ext4's range
    are clamped and counted in clamp.n."""
    p = iso_parts(iso)
    if p is None:
        return None
    sec, ns = p
    if sec < _MIN or sec > _MAX:
        sec, ns = (_MIN if sec < _MIN else _MAX), 0
        if clamp is not None:
            clamp.n += 1
    lo = sec & 0xFFFFFFFF
    if lo >= 2 ** 31:
        lo -= 2 ** 32
    return sec, (ns << 2) | (((sec - lo) // 2 ** 32) & 3)


def targets(row):
    """Paths in the image that carry a metadata.tsv row's metadata."""
    if row["type"] not in ("file", "dir") or not row["export_path"]:
        return []
    p = [row["export_path"]]
    if row["type"] == "dir" and row["state"] == "allocated" and row["export_path"].startswith("01_allocated/"):
        p.append("02_deleted/" + row["export_path"][len("01_allocated/"):])
    return p


def wanted(row):
    """Field -> ISO time. FAT has no change time, so ctime falls back to modified."""
    return {"crtime": row["si_created"], "mtime": row["si_modified"], "atime": row["si_accessed"],
            "ctime": row["si_mft_modified"] or row["si_modified"]}


def _debugfs_errors(text):
    """debugfs's messages, without the version line every run prints."""
    return [line for line in text.splitlines() if line and not re.match(r"^debugfs \d", line)]


def stamp_times(img, rows, cmds):
    """Maps every path in the image to its inode with one debugfs run per folder depth (folders are
    addressed by inode, so no name is ever quoted), then sets each exported file's and folder's crtime,
    mtime, atime and ctime in one debugfs run. Returns (stamped, not found, clamped, errors)."""
    ino, errors = {}, []
    level = [(2, "")]
    while level:
        write_text(cmds, "".join(f"ls -p <{i}>\n" for i, _ in level))
        rel = dict(level)
        nxt, cur = [], None
        p = run(["debugfs", "-f", cmds, img], stdout=PIPE, stderr=PIPE)
        errors += _debugfs_errors(dec(p.stderr or b""))
        for line in dec(p.stdout or b"").split("\n"):
            m = re.match(r"^debugfs: ls -p <(\d+)>$", line)
            if m:
                cur = int(m.group(1))
                continue
            m = re.match(r"^/(\d+)/(\d+)/\d+/\d+/(.*)/\d*/$", line)
            if cur is None or not m:
                continue
            i, mode, name = int(m.group(1)), m.group(2), m.group(3)
            if name in (".", "..") or (cur == 2 and name == "lost+found"):
                continue
            path = name if rel[cur] == "" else f"{rel[cur]}/{name}"
            ino[path] = i
            if mode.startswith("04"):
                nxt.append((i, path))
        level = nxt

    clamp = Clamp()
    stamped = missing = 0
    lines = []
    for row in rows:
        ps = targets(row)
        if not ps:
            continue
        want = wanted(row)
        found = False
        for i in (ino[p] for p in ps if p in ino):
            found = True
            for field in ("crtime", "mtime", "atime", "ctime"):
                t = ext4_time(want[field], clamp)
                if t:
                    lines.append(f"set_inode_field <{i}> {field} @{t[0]}\nset_inode_field <{i}> {field}_extra {t[1]}\n")
        if found:
            stamped += 1
        else:
            missing += 1
            errors.append(f"not in image\t{ps[0]}")
    write_text(cmds, "".join(lines))
    p = run(["debugfs", "-w", "-f", cmds, img], stdout=DEVNULL, stderr=PIPE)
    dberr = _debugfs_errors(dec(p.stderr or b""))
    errors += dberr
    os.remove(cmds)
    return stamped, missing, clamp.n, len(dberr), errors


def image_label(r):
    """ext4 labels hold 16 bytes; the label names the mount point."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(r.outbase))[:16]


def _du(paths):
    total = 0
    for p in paths:
        if os.path.isfile(p):
            total += os.lstat(p).st_size
            continue
        for d, _, files in os.walk(p):
            total += os.lstat(d).st_size
            total += sum(os.lstat(os.path.join(d, f)).st_size for f in files)
    return total


def export_image(r):
    errs = os.path.join(r.fsdir, "image_errors.txt")
    stage = os.path.join(r.outbase, ".image_root")
    r.image_note, r.img_sha, r.mount_note = "", "", "not mounted"
    r.loopdev = r.mountpoint = ""
    r.img_verified = False
    r.staging_note = "kept in 01_allocated/ and 02_deleted/ (use -D to remove them once the image is verified)"
    rows = read_tsv(r.meta)

    # Size: file data in 4 KiB blocks, plus per entry one block for folder or extended attributes and a
    # 1 KiB inode, plus the metadata files, plus 10%.
    files = sum(1 for x in rows if x["type"] == "file" and x["export_path"])
    data = sum((int(x["size_written"] or 0) + 4095) // 4096 * 4096 for x in rows if x["type"] == "file" and x["export_path"])
    dirs = sum(1 for x in rows if x["type"] == "dir")
    extra = _du([r.fsdir, r.file_hashes])
    entries = files + 2 * dirs + 1000
    inodes = entries + entries // 10
    need = (data + extra + entries * 8192 + inodes * 1024) * 11 // 10 + 64 * 1024 * 1024
    avail = free_bytes(r.outbase)
    if avail < need:
        LOG.warn(f"Not enough free space for the image ({need} bytes needed, {avail} free); keeping the exported folders only.")
        r.image_note = f"not built: {need} bytes needed, {avail} free"
        return

    LOG.info(f"Building export.img (ext4, up to {need} bytes) from the exported files.")
    os.makedirs(stage)
    for d in (r.out_alloc, r.out_del):
        shutil.move(d, stage)
    shutil.copytree(r.fsdir, os.path.join(stage, "03_filesystem"), symlinks=True)
    shutil.copy2(r.file_hashes, stage)
    p = run(["mke2fs", "-q", "-t", "ext4", "-b", "4096", "-I", "1024", "-O", "^has_journal", "-m", "0", "-N", str(inodes),
             "-L", image_label(r), "-E", f"root_owner={os.getuid()}:{os.getgid()}", "-d", stage, r.img,
             f"{need // 1024}k"], stdout=DEVNULL, stderr=PIPE)
    for d in ("01_allocated", "02_deleted"):
        shutil.move(os.path.join(stage, d), r.outbase)
    shutil.rmtree(stage, ignore_errors=True)
    if p.returncode:
        msg = dec(p.stderr or b"")
        write_text(errs, msg)
        last = (msg.strip().splitlines() or ["no message"])[-1]
        LOG.warn(f"mke2fs failed: {last}. Keeping the exported folders only.")
        r.image_note = "not built: mke2fs failed, see 03_filesystem/image_errors.txt"
        if os.path.exists(r.img):
            os.remove(r.img)
        return

    LOG.info("Setting the original timestamps in the image with debugfs.")
    r.n_stamped, r.n_unstamped, r.n_clamped, r.n_dberr, errors = stamp_times(r.img, rows, r.export_work + ".cmds")
    if errors:
        write_text(errs, "".join(e + "\n" for e in errors))
    # e2fsck's report is kept only when it finds errors.
    p = run(["e2fsck", "-fn", r.img], stdout=PIPE, stderr=STDOUT)
    if p.returncode:
        with open(errs, "a", encoding="utf-8", errors="surrogateescape") as f:
            f.write(dec(p.stdout or b""))
        LOG.warn("e2fsck reports errors in export.img; it was removed. See 03_filesystem/image_errors.txt.")
        r.image_note = "not built: e2fsck found errors after stamping, see 03_filesystem/image_errors.txt"
        os.remove(r.img)
        return
    r.img_sha = sha256_file(r.img)
    r.image_note = f"export.img, {size(r.img)} bytes, SHA-256 {r.img_sha}; e2fsck clean"
    LOG.info(f"export.img: SHA-256 {r.img_sha}. Times set on {r.n_stamped} entries ({r.n_unstamped} not found, "
             f"{r.n_clamped} clamped, {r.n_dberr} debugfs errors).")
    if r.n_unstamped or r.n_dberr:
        LOG.warn(f"Some times could not be set in the image; see {errs}.")
    if mount_image(r):
        verify_image(r, rows)


def mount_image(r):
    """Read-only loop device and mount through udisks; sets r.loopdev and r.mountpoint."""
    if not have("udisksctl"):
        r.mount_note = "not mounted: udisksctl is not installed"
        LOG.warn("udisksctl not found; export.img was not mounted. See the README to mount it.")
        return False
    p = run(["udisksctl", "loop-setup", "-r", "-f", r.img], stdout=PIPE, stderr=STDOUT)
    out = dec(p.stdout or b"").strip()
    m = re.search(r"/dev/loop[0-9]+", out)
    if p.returncode or not m:
        r.mount_note = f"not mounted: udisksctl loop-setup failed: {out}"
        LOG.warn(f"Could not attach export.img with udisksctl: {out}")
        return False
    r.loopdev = m.group()

    def mounted():
        return dec(run(["findmnt", "-n", "-o", "TARGET", "-S", r.loopdev], stdout=PIPE).stdout or b"").strip()

    # A desktop may mount the new device itself, with its default options: give it a moment, then
    # remount with ours.
    for _ in range(3):
        if mounted():
            run(["udisksctl", "unmount", "-b", r.loopdev], stdout=DEVNULL, stderr=DEVNULL)
            break
        time.sleep(1)
    p = run(["udisksctl", "mount", "-b", r.loopdev, "-o", "ro,noexec,nosuid,nodev"], stdout=PIPE, stderr=STDOUT)
    if p.returncode:
        LOG.warn(f"udisksctl refused the mount options ({dec(p.stdout or b'').strip()}); mounting with its defaults.")
        p = run(["udisksctl", "mount", "-b", r.loopdev], stdout=PIPE, stderr=STDOUT)
        if p.returncode:
            out = dec(p.stdout or b"").strip()
            r.mount_note = f"not mounted: {out} (loop device {r.loopdev} released)"
            LOG.warn(f"Could not mount export.img: {out}")
            run(["udisksctl", "loop-delete", "-b", r.loopdev], stdout=DEVNULL, stderr=DEVNULL)
            r.loopdev = ""
            return False
    r.mountpoint = mounted().splitlines()[0] if mounted() else ""
    opts = dec(run(["findmnt", "-n", "-o", "OPTIONS", "-S", r.loopdev], stdout=PIPE).stdout or b"").strip()
    r.mount_note = f"mounted read-only at {r.mountpoint} from {r.loopdev} ({opts.splitlines()[0] if opts else ''})"
    LOG.info(f"export.img is {r.mount_note}.")
    return bool(r.mountpoint)


def _stat_times(mnt):
    """export path -> [crtime, mtime, atime, ctime] as stat prints them (%.9W %.9Y %.9X %.9Z)."""
    paths = []
    for top in ("01_allocated", "02_deleted"):
        for d, dirs, files in os.walk(os.path.join(mnt, top)):
            for n in dirs + files:
                paths.append(os.path.relpath(os.path.join(d, n), mnt))
    got = {}
    for i in range(0, len(paths), 1000):
        p = run(["stat", "--printf", r"%n\t%.9W\t%.9Y\t%.9X\t%.9Z\n", "--"] + paths[i:i + 1000], stdout=PIPE,
                stderr=DEVNULL, cwd=mnt)
        for line in dec(p.stdout or b"").split("\n"):
            f = line.split("\t")
            if len(f) == 5:
                got[f[0]] = f[1:]
    return got


def _ns(v):
    m = re.match(r"^(-?)(\d+)(?:\.(\d+))?$", v or "")
    if not m:
        return None
    n = int(m.group(2)) * 1_000_000_000 + int((m.group(3) or "").ljust(9, "0")[:9])
    return -n if m.group(1) else n


def verify_image(r, rows):
    """Through the read-only mount: every file's hash, every entry's four times, and its extended attributes."""
    errs = os.path.join(r.fsdir, "image_verify_errors.txt")
    mnt = r.mountpoint
    r.img_verified = False
    LOG.info("Verifying the mounted image: timestamps, extended attributes, file hashes.")
    out = []
    # Times first: reading the files could change accessed times if the mount fell back to read-write.
    got = _stat_times(mnt)
    checked = bad_time = missing = noattr = 0
    col = {"crtime": 0, "mtime": 1, "atime": 2, "ctime": 3}
    for row in rows:
        for p in targets(row):
            if p not in got and p != row["export_path"]:
                continue
            checked += 1
            t = got.get(p)
            if t is None:
                missing += 1
                out.append(f"missing\t{p}")
                continue
            want = wanted(row)
            for f in sorted(col):
                e = ext4_time(want[f])
                if not e:
                    continue
                exp = e[0] * 1_000_000_000 + (e[1] >> 2)
                if _ns(t[col[f]]) != exp:
                    bad_time += 1
                    out.append(f"time\t{p}\t{f}\texpected {e[0]}.{e[1] >> 2:09d}\tgot {t[col[f]]}")
            try:
                os.getxattr(os.path.join(mnt, p), "user.forensic.source_path")
            except OSError:
                noattr += 1
                out.append(f"no xattrs\t{p}")
    bad_hash = 0
    with open(os.path.join(mnt, "files.sha256"), encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            h, p = parse_sum_line(line.rstrip("\n"))
            try:
                ok = sha256_file(os.path.join(mnt, p)) == h
            except OSError:
                ok = False
            if not ok:
                bad_hash += 1
                out.append(f"{p}: FAILED")
    r.n_vchecked, r.n_vtime, r.n_vmissing, r.n_vnoattr, r.n_vhash = checked, bad_time, missing, noattr, bad_hash
    if not (bad_hash or bad_time or missing or noattr):
        r.img_verified = True
        LOG.info(f"Image verified: {checked} entries, all hashes, times and extended attributes match.")
        return
    write_text(errs, "".join(x + "\n" for x in out))
    LOG.warn(f"Image verification found problems: {bad_hash} hash, {bad_time} time, {missing} missing, "
             f"{noattr} without extended attributes. See {errs}.")


def remove_exported_folders(r):
    """-E -I -D: after the final evidence hash, before the manifest."""
    if r.mode != "export" or not (r.do_image and r.do_delete) or not r.img_sha:
        return
    if not r.img_verified:
        LOG.warn("Keeping 01_allocated/ and 02_deleted/ (-D ignored) because export.img was not verified through a mount.")
        r.staging_note = "kept in 01_allocated/ and 02_deleted/; -D was ignored because the image was not verified through a mount"
    elif not r.integrity_ok:
        LOG.warn("Keeping 01_allocated/ and 02_deleted/ (-D ignored) because the evidence image hash changed during the run.")
        r.staging_note = "kept in 01_allocated/ and 02_deleted/; -D was ignored because the evidence image hash changed"
    else:
        LOG.info("Deleting 01_allocated/ and 02_deleted/ (-D); the verified export.img holds them.")
        try:
            for d in (r.out_alloc, r.out_del):
                _rmtree_ro(d)
            r.staging_note = "deleted (-D); the verified image holds them"
        except OSError:
            LOG.warn("Could not fully delete the exported folders.")
            r.staging_note = "deletion with -D failed; check 01_allocated/ and 02_deleted/"


def _rmtree_ro(path):
    """rm -rf: read-only files can be removed from writable folders."""
    shutil.rmtree(path)
