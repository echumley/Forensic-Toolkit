#!/usr/bin/env python3
"""Builds a small GPT disk image whose every test case has a known answer, without root.

    make_test_disk.py OUTDIR

Writes OUTDIR/disk.img (96 MiB) and OUTDIR/expected.json, which says what each case is and where it
is. Needs sfdisk, mkntfs and ntfscp (ntfs-3g), mkfs.fat and mcopy (dosfstools, mtools), and sleuthkit,
which is used to find the structures the script then edits.

The NTFS cases are made by editing the volume directly, since a file cannot be deleted from an
NTFS image without mounting it: an MFT record's in-use flag is cleared to delete its file, its data
run is pointed at another file's clusters to stand for clusters reused since the deletion, and
$Bitmap is updated to match. The record's update sequence (fixups) is kept valid.

Layout (512-byte sectors):
  2048-34815     p1 "DATA": NTFS, 4 KiB clusters
                   keep.txt              allocated, resident
                   live.bin              allocated, 16 clusters; the clusters the victims below now point into
                   victim_intact.bin     deleted, 8 clusters, all still free: intact
                   victim_overwritten.bin  deleted, its 8 clusters are all inside live.bin: overwritten
                   victim_partial.bin    deleted, 4 of its 8 clusters are inside live.bin: partly overwritten
                   resident_deleted.txt  deleted, data in the MFT record: no clusters to reuse
                   efs.txt               allocated, with the Encrypted (EFS) flag set
  34816-67583    p2 "SLACK": FAT16 filesystem of 12 MiB in a 16 MiB partition; the 4 MiB after the
                   filesystem (volume slack) holds a marker PDF
  67584-...      unallocated; an 8 MiB NTFS volume "LOST" at sector 100000 whose first sector (the
                   boot sector) is zeroed, so only its backup boot sector, its last sector, is left
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

SECTOR = 512
DISK_SECTORS = 96 * 2048
P1, P1_LEN = 2048, 32768
P2, P2_LEN = 34816, 32768
FAT_KIB = 12 * 1024
LOST, LOST_LEN = 100000, 16384
BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


def blob(seed, n):
    """n deterministic bytes that do not compress or repeat."""
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    return bytes(out[:n])


def sh(*cmd, **kw):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if p.returncode:
        raise SystemExit(f"{cmd[0]} failed ({p.returncode}): {p.stderr.strip() or p.stdout.strip()}")
    return p.stdout


# ---------------------------------------------------------------- NTFS editing

class Ntfs:
    """An NTFS volume image, edited in place."""

    def __init__(self, path):
        self.path = path
        st = sh("fsstat", path)
        self.cs = int(re.search(r"Cluster Size: (\d+)", st).group(1))
        self.mft = int(re.search(r"First Cluster of MFT: (\d+)", st).group(1))
        self.rec = int(re.search(r"Size of MFT Entries: (\d+)", st).group(1))

    def inode(self, name):
        return int(sh("ifind", "-n", name, self.path).split()[0].split("-")[0])

    def clusters(self, inode, attr="\\$DATA", name="N/A"):
        """The clusters of an entry's non-resident attribute, from istat."""
        out, take = [], False
        for line in sh("istat", self.path, inode).splitlines():
            if line.startswith("Type: "):
                take = re.match(rf"^Type: {attr} \(\d+-\d+\) +Name: {re.escape(name)} +Non-Resident", line) is not None
                continue
            if take:
                if not re.match(r"^[\d ]+$", line.strip() or "x"):
                    take = False
                    continue
                out += [int(x) for x in line.split()]
        return out

    def _read(self, pos, size):
        """A multi-sector structure (MFT record, INDX block) with its fixups undone."""
        with open(self.path, "rb") as f:
            f.seek(pos)
            r = bytearray(f.read(size))
        usa, n = struct.unpack_from("<HH", r, 4)
        for i in range(1, n):   # the real last two bytes of each sector
            r[i * SECTOR - 2:i * SECTOR] = r[usa + 2 * i:usa + 2 * i + 2]
        return r

    def _write(self, pos, r):
        usa, n = struct.unpack_from("<HH", r, 4)
        usn = r[usa:usa + 2]
        for i in range(1, n):   # the fixups again, with the same update sequence number
            r[usa + 2 * i:usa + 2 * i + 2] = r[i * SECTOR - 2:i * SECTOR]
            r[i * SECTOR - 2:i * SECTOR] = usn
        with open(self.path, "r+b") as f:
            f.seek(pos)
            f.write(r)

    def read_rec(self, inode):
        return self._read(self.mft * self.cs + inode * self.rec, self.rec)

    def write_rec(self, inode, r):
        self._write(self.mft * self.cs + inode * self.rec, r)

    def unlink(self, inode, parent=5):
        """Removes a file's entry from its folder's $I30 index blocks, as Windows does on deletion: the
        entries after it move up, and the removed entry is left in the block's slack after the in-use
        part, where sleuthkit finds deleted names."""
        for c in self.clusters(parent, "\\$INDEX_ALLOCATION", "$I30"):
            pos = c * self.cs
            b = self._read(pos, self.cs)
            if b[:4] != b"INDX":
                continue
            first, used = struct.unpack_from("<II", b, 0x18)
            off, end = 0x18 + first, 0x18 + used
            while off < end:
                ref, ln, _, flags = struct.unpack_from("<QHHH", b, off)
                if flags & 2:   # the last entry, with no file
                    break
                if ref & 0xFFFFFFFFFFFF == inode:
                    entry = bytes(b[off:off + ln])
                    b[off:end - ln] = b[off + ln:end]
                    b[end - ln:end] = entry
                    struct.pack_into("<I", b, 0x1C, used - ln)
                    self._write(pos, b)
                    return
                off += ln
        raise SystemExit(f"entry {inode} not found in the index of folder {parent}")

    @staticmethod
    def attrs(r):
        """(offset, type) of each attribute in a record."""
        off = struct.unpack_from("<H", r, 0x14)[0]
        while True:
            t, ln = struct.unpack_from("<II", r, off)
            if t == 0xFFFFFFFF or ln == 0:
                return
            yield off, t
            off += ln

    def delete(self, inode):
        r = self.read_rec(inode)
        r[0x16] &= ~1 & 0xFF   # MFT_RECORD_IN_USE
        self.write_rec(inode, r)

    def set_si_flag(self, inode, flag):
        r = self.read_rec(inode)
        for off, t in self.attrs(r):
            if t == 0x10:
                c = off + struct.unpack_from("<H", r, off + 0x14)[0]
                struct.pack_into("<I", r, c + 0x20, struct.unpack_from("<I", r, c + 0x20)[0] | flag)
        self.write_rec(inode, r)

    def move_data(self, inode, lcn, count):
        """Rewrites the entry's $DATA run list as one run of count clusters at lcn."""
        r = self.read_rec(inode)
        for off, t in self.attrs(r):
            if t != 0x80 or not r[off + 8]:
                continue
            alen = struct.unpack_from("<I", r, off + 4)[0]
            rl = off + struct.unpack_from("<H", r, off + 0x20)[0]

            def enc(v):
                n = 1
                while not -(1 << (8 * n - 1)) <= v < (1 << (8 * n - 1)):
                    n += 1
                return v.to_bytes(n, "little", signed=True)
            lb, ob = enc(count), enc(lcn)
            runs = bytes([len(ob) << 4 | len(lb)]) + lb + ob + b"\0"
            if len(runs) > off + alen - rl:
                raise SystemExit("no room for the new run list")
            r[rl:off + alen] = runs + bytes(off + alen - rl - len(runs))
            self.write_rec(inode, r)
            return
        raise SystemExit(f"entry {inode} has no non-resident $DATA")

    def set_bits(self, clusters, value):
        """Marks clusters allocated (1) or free (0) in $Bitmap."""
        bm = self.clusters(6)
        with open(self.path, "r+b") as f:
            for c in clusters:
                byte = c // 8
                pos = bm[byte // self.cs] * self.cs + byte % self.cs
                f.seek(pos)
                b = f.read(1)[0]
                b = (b | (1 << (c % 8))) if value else (b & ~(1 << (c % 8)) & 0xFF)
                f.seek(pos)
                f.write(bytes([b]))


def make_ntfs(path, size, label, files, hidden):
    with open(path, "wb") as f:
        f.truncate(size)
    sh("mkntfs", "-F", "-Q", "-q", "-L", label, "-c", "4096", "-s", "512", "-p", hidden, "-H", "255", "-S", "63", path)
    for name, data in files:
        src = path + ".src"
        with open(src, "wb") as f:
            f.write(data)
        sh("ntfscp", "-f", path, src, "/" + name)
        os.remove(src)


def put(disk, sector, src_path=None, data=None):
    with open(disk, "r+b") as f:
        f.seek(sector * SECTOR)
        if src_path:
            with open(src_path, "rb") as s:
                shutil.copyfileobj(s, f)
        else:
            f.write(data)


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    out = os.path.abspath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    disk, tmp = os.path.join(out, "disk.img"), os.path.join(out, "tmp")
    os.makedirs(tmp, exist_ok=True)
    with open(disk, "wb") as f:
        f.truncate(DISK_SECTORS * SECTOR)
    sh("sfdisk", "--quiet", disk, input=f"label: gpt\nunit: sectors\n"
       f"start={P1}, size={P1_LEN}, type={BASIC_DATA}, name=\"DATA\"\n"
       f"start={P2}, size={P2_LEN}, type={BASIC_DATA}, name=\"SLACK\"\n")
    exp = {"sector": SECTOR, "cases": {}}

    # p1: NTFS with deleted files whose clusters are intact, overwritten, or partly overwritten.
    files = [("keep.txt", b"keep me\n"), ("resident_deleted.txt", b"small deleted file, data in its MFT record\n"),
             ("efs.txt", b"stands for an EFS-encrypted file: only its flag is set\n"),
             ("victim_intact.bin", blob("intact", 32768)), ("victim_overwritten.bin", blob("overwritten", 32768)),
             ("victim_partial.bin", blob("partial", 32768)), ("live.bin", blob("live", 65536))]
    vol = os.path.join(tmp, "p1.ntfs")
    make_ntfs(vol, P1_LEN * SECTOR, "DATA", files, P1)
    n = Ntfs(vol)
    ino = {name: n.inode(name) for name, _ in files}
    live = n.clusters(ino["live.bin"])
    if len(live) != 16 or live != list(range(live[0], live[0] + 16)):
        raise SystemExit(f"live.bin is not 16 contiguous clusters: {live}")
    free_after = live[-1] + 1
    if any(c in range(free_after, free_after + 4) for name in ino for c in n.clusters(ino[name]) if name != "live.bin"):
        raise SystemExit("the clusters after live.bin are not free")
    for name in ("victim_intact.bin", "victim_overwritten.bin", "victim_partial.bin"):
        n.set_bits(n.clusters(ino[name]), 0)    # its own clusters freed, as Windows does on deletion
    n.move_data(ino["victim_overwritten.bin"], live[0], 8)        # all 8 now belong to live.bin
    n.move_data(ino["victim_partial.bin"], live[-1] - 3, 8)       # 4 in live.bin, 4 free after it
    for name in ("victim_intact.bin", "victim_overwritten.bin", "victim_partial.bin", "resident_deleted.txt"):
        n.unlink(ino[name])
        n.delete(ino[name])
    n.set_si_flag(ino["efs.txt"], 0x4000)       # FILE_ATTRIBUTE_ENCRYPTED
    put(disk, P1, vol)
    for name, state, reused, total in [("victim_intact.bin", "deleted", 0, 8),
                                       ("victim_overwritten.bin", "deleted", 8, 8),
                                       ("victim_partial.bin", "deleted", 4, 8),
                                       ("resident_deleted.txt", "deleted", 0, 0),
                                       ("live.bin", "allocated", 0, 16), ("keep.txt", "allocated", 0, 0)]:
        exp["cases"][name] = {"volume": P1, "inode": ino[name], "state": state, "clusters": total,
                              "clusters_reused": reused}
    exp["cases"]["efs.txt"] = {"volume": P1, "inode": ino["efs.txt"], "state": "allocated", "efs": True}
    exp["cases"]["live.bin"]["sha256"] = hashlib.sha256(blob("live", 65536)).hexdigest()
    exp["cases"]["victim_intact.bin"]["sha256"] = hashlib.sha256(blob("intact", 32768)).hexdigest()

    # p2: FAT16 smaller than its partition; a marker file in the volume slack after it.
    fat = os.path.join(tmp, "p2.fat")
    sh("mkfs.fat", "-C", "-F", "16", "-n", "SLACK", "-h", str(P2), fat, str(FAT_KIB))
    src = os.path.join(tmp, "in_fat.txt")
    with open(src, "wb") as f:
        f.write(b"a file inside the FAT volume\n")
    sh("mcopy", "-i", fat, src, "::/in_fat.txt")
    put(disk, P2, fat)
    marker = (b"%PDF-1.4\n% volume slack marker\n1 0 obj << /Type /Catalog >> endobj\n"
              + blob("slack", 8192).hex().encode() + b"\ntrailer << /Root 1 0 R >>\n%%EOF\n")
    slack_sector = P2 + FAT_KIB * 2 + 8
    put(disk, slack_sector, data=marker)
    exp["cases"]["volume_slack"] = {"partition": P2, "partition_sectors": P2_LEN, "fs_sectors": FAT_KIB * 2,
                                    "marker_sector": slack_sector, "marker_bytes": len(marker),
                                    "marker_sha256": hashlib.sha256(marker).hexdigest()}

    # Unallocated: an NTFS volume with only its backup boot sector left.
    lost = os.path.join(tmp, "lost.ntfs")
    lost_txt = b"found through the backup boot sector\n" * 40
    make_ntfs(lost, LOST_LEN * SECTOR, "LOST", [("lost.txt", lost_txt)], LOST)
    put(disk, LOST, lost)
    put(disk, LOST, data=bytes(SECTOR))
    exp["cases"]["backup_boot_sector"] = {"volume": LOST, "sectors": LOST_LEN, "backup_sector": LOST + LOST_LEN - 1,
                                          "file": "lost.txt", "sha256": hashlib.sha256(lost_txt).hexdigest()}

    shutil.rmtree(tmp)
    with open(os.path.join(out, "expected.json"), "w") as f:
        json.dump(exp, f, indent=2)
    print(f"{disk}: {DISK_SECTORS * SECTOR} bytes, SHA-256 {hashlib.sha256(open(disk, 'rb').read()).hexdigest()}")


if __name__ == "__main__":
    main()
