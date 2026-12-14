"""The Sleuth Kit, run as commands: partition tables and filesystems."""

import re
from collections import namedtuple

from .common import output

Part = namedtuple("Part", "slot start end length desc")
_MMLS_ROW = re.compile(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*(.*)$")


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
