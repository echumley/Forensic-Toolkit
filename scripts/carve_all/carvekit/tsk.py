"""The Sleuth Kit, run as commands: partition tables and filesystems."""

import os
import re
from collections import namedtuple

from .common import DEVNULL, PIPE, output, popen

Part = namedtuple("Part", "slot start end length desc")
_MMLS_ROW = re.compile(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*(.*)$")


class Media:
    """The disk's data, whatever holds it: a raw image file, split raw segments (.001, .002, ...), E01
    (EnCase, with its segments), AFF, VMDK or VHD. sleuthkit reads them all; img_cat gives the data
    itself, so hashes are of the disk, not of its container. A single raw file is read directly."""

    def __init__(self, image, sector):
        self.image, self.sector = image, sector
        info = output(["img_stat", "-b", str(sector), image])
        self.format = output(["img_stat", "-t", image]).strip() or "unknown"
        m = re.search(r"^Size (?:of data )?in bytes:\s*(\d+)", info, re.M)
        if not m:
            raise ValueError(f"sleuthkit cannot read {image} as a disk image")
        self.size = int(m.group(1))
        self.stored = {}   # hashes stored in the image, such as an E01's MD5
        for algo, name in (("md5", "MD5"), ("sha1", "SHA1")):
            m = re.search(rf"^{name} hash of data:\s*([0-9a-fA-F]+)", info, re.M)
            if m:
                self.stored[algo] = m.group(1).lower()

        self.direct = self.format == "raw" and os.path.getsize(image) == self.size

    def describe(self):
        return "raw image file" if self.direct else {
            "raw": "split raw image (segments read as one)", "ewf": "Expert Witness (E01) image",
        }.get(self.format, f"{self.format} image")

    def chunks(self, start=0, length=None, bufsize=8 << 20):
        """The disk's bytes [start, start + length), in pieces; start and length in whole sectors unless
        the image is read directly."""
        if length is None:
            length = self.size - start
        if self.direct:
            with open(self.image, "rb") as f:
                f.seek(start)
                while length > 0:
                    b = f.read(min(bufsize, length))
                    if not b:
                        return
                    length -= len(b)
                    yield b
            return
        if start % self.sector or length % self.sector:
            raise ValueError("reads of a container image must be whole sectors")
        cmd = ["img_cat", "-b", str(self.sector)]
        if start:
            cmd += ["-s", str(start // self.sector)]
        if length:
            cmd += ["-e", str((start + length) // self.sector - 1)]
        p = popen(cmd + [self.image], stdout=PIPE, stderr=DEVNULL)
        try:
            while True:
                b = p.stdout.read(bufsize)
                if not b:
                    break
                yield b
        finally:
            p.stdout.close()
            rc = p.wait()
        if rc:
            raise OSError(f"img_cat exited with status {rc}")

    def copy_cmd(self, start, length, dest):
        """A command that writes the disk's bytes [start, start + length) to dest, for reports."""
        if self.direct:
            return (f"dd if=\"{self.image}\" of={dest} bs=1M iflag=skip_bytes,count_bytes skip={start} "
                    f"count={length}")
        s = start // self.sector
        return (f"img_cat -b {self.sector}{f' -s {s}' if s else ''} -e {(start + length) // self.sector - 1} "
                f"\"{self.image}\" > {dest}")


class Disk:
    """An image and its sector size, as every sleuthkit command takes them."""

    def __init__(self, image, sector):
        self.image = image
        self.sector = sector

    def cmd(self, tool, offset=None, opts=(), args=()):
        c = [tool, "-b", str(self.sector)]
        if offset is not None:
            c += ["-o", str(offset)]
        return c + list(opts) + [self.image] + [str(a) for a in args]

    def mmls(self, alloc_only=False):
        """The partition table's rows with a start and a length: Meta, ------- (unallocated) and partitions."""
        rows = []
        for line in output(self.cmd("mmls", opts=["-a"] if alloc_only else [])).splitlines():
            m = _MMLS_ROW.match(line)
            if m:
                slot, start, end, length, desc = m.groups()
                rows.append(Part(slot, int(start), int(end), int(length), " ".join(desc.split())))
        return rows

    def mmls_text(self):
        return output(self.cmd("mmls"), merge=True)

    def fstype(self, offset):
        """sleuthkit's name for the filesystem at a sector (ntfs, fat32, ext4, ...), or ""."""
        return output(self.cmd("fsstat", offset, ["-t"])).strip()

    def fsstat(self, offset):
        return output(self.cmd("fsstat", offset))

    def partition_sectors(self, start):
        """Length in sectors of the partition starting at a sector, if there is one."""
        for p in self.mmls():
            if p.slot != "Meta" and p.start == start and p.length > 0:
                return p.length
        return None

    def fs_sectors(self, start):
        """Length in sectors of the filesystem starting at a sector, from fsstat."""
        m = re.search(r"Total (?:Sector )?Range: [0-9]+ - ([0-9]+)", self.fsstat(start))
        return int(m.group(1)) + 1 if m else None

    def fs_label(self, start):
        """A filesystem's volume label, if it has one."""
        for line in self.fsstat(start).splitlines():
            if re.match(r"^Volume (Name|Label \(Boot Sector\)):", line):
                v = line.split(":", 1)[1].strip(" ")
                if v and v != "NO NAME":
                    return v
        return ""
