#!/usr/bin/env python3
USAGE = """Checks carvekit's WOF decoder against wimlib's, on the WOF-compressed files of a real export.

    check_wof_with_wimlib.py EXPORT_DIR [LIBWIM]

EXPORT_DIR is an export-mode output folder (with 03_filesystem/metadata.tsv and REPORT.txt). For each
file it marked decompressed or decompress-error, this reads the file's :WofCompressedData stream from
the image again with icat, decompresses each chunk with wimlib (libwim, through ctypes; a chunk
wimlib cannot decompress becomes zeros, as in carvekit), and compares the SHA-256 of the result with
the file's sha256_export, which carvekit took as the data left its own decoder. wimlib is an
independent implementation of the same XPRESS Huffman and LZX formats.

Prints a summary and every mismatch; exits 1 if any file differs.

wimlib reads input past the end of a chunk as zero bits, where carvekit rejects the chunk, so on a
deleted file whose stream's clusters now hold other data wimlib can "decompress" what is not a WOF
stream at all. On a Windows 11 C: volume all 5,267 intact streams matched, and the two that did not
were such deleted files: wimlib's output was a browser cache record and a Windows executable header.
"""

import csv
import ctypes
import ctypes.util
import hashlib
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from carvekit import export, wof   # noqa: E402

WIMLIB_TYPE = {"xpress4k": 1, "xpress8k": 1, "xpress16k": 1, "lzx": 2}   # WIMLIB_COMPRESSION_TYPE_XPRESS, _LZX


class Wimlib:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        self.lib.wimlib_decompress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                                               ctypes.c_void_p]
        self.dec = {}

    def decompressor(self, algo):
        if algo not in self.dec:
            d = ctypes.c_void_p()
            rc = self.lib.wimlib_create_decompressor(WIMLIB_TYPE[algo], ctypes.c_size_t(wof.CHUNK[algo]), ctypes.byref(d))
            if rc:
                raise SystemExit(f"wimlib_create_decompressor({algo}) failed: {rc}")
            self.dec[algo] = d
        return self.dec[algo]

    def chunk(self, data, ulen, algo):
        if len(data) == ulen:   # stored uncompressed
            return data, True
        out = ctypes.create_string_buffer(ulen)
        ok = self.lib.wimlib_decompress(data, len(data), out, ulen, self.decompressor(algo)) == 0
        return (out.raw if ok else bytes(ulen)), ok


def report_value(report, key):
    m = re.search(rf"^{key} *: (.*)$", report, re.M)
    return m.group(1).strip() if m else ""


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(USAGE)
    out = sys.argv[1]
    lib = sys.argv[2] if len(sys.argv) == 3 else ctypes.util.find_library("wim")
    if not lib:
        raise SystemExit("libwim not found; give its path")
    w = Wimlib(lib)
    report = open(os.path.join(out, "REPORT.txt")).read()
    image = report_value(report, "Image")
    sector = int(report_value(report, "Sector size").split()[0])
    offset = int(re.match(r"sector (\d+)", report_value(report, "Volume")).group(1))
    cfg = {"image": image, "sector": sector, "offset": offset}

    rows = list(csv.DictReader(open(os.path.join(out, "03_filesystem", "metadata.tsv"), newline=""),
                               delimiter="\t", quoting=csv.QUOTE_NONE))
    streams = {(x["state"], x["fs_path"][:-len(":WofCompressedData")]): x["address"]
               for x in rows if x["fs_path"].endswith(":WofCompressedData")}
    same = differ = chunks_both_bad = chunks_only_ours = 0
    algos = {}
    for x in rows:
        if x["status"] not in ("decompressed", "decompress-error") or x["type"] != "file":
            continue
        stream = streams.get((x["state"], x["fs_path"]))
        algo = export.wof_algorithm(cfg, x["address"].split("-")[0])
        data = subprocess.run(["icat", "-b", str(sector), "-o", str(offset), image, stream],
                              capture_output=True).stdout
        if algo == "auto":
            algo = wof.guess(data, int(x["size_metadata"])) or "xpress4k"
        size = int(x["size_metadata"])
        h = hashlib.sha256()
        bad_wimlib = 0
        try:
            ch = wof.chunks(data, size, wof.CHUNK[algo])
        except wof.Bad:
            ch = None
        if ch is None:
            h.update(bytes(size))
        else:
            for i, (a, b) in enumerate(ch):
                ulen = min(wof.CHUNK[algo], size - i * wof.CHUNK[algo])
                piece = data[a:b] if 0 <= a <= b <= len(data) else b""
                d, ok = w.chunk(piece, ulen, algo) if piece else (bytes(ulen), False)
                bad_wimlib += not ok
                h.update(d)
        algos[algo] = algos.get(algo, 0) + 1
        if h.hexdigest() == x["sha256_export"]:
            same += 1
            if x["status"] == "decompress-error":
                chunks_both_bad += 1
        else:
            differ += 1
            print(f"DIFFER {x['status']} {algo} {x['address']} {x['fs_path']}: wimlib failed {bad_wimlib} chunk(s)")
            if x["status"] == "decompress-error" and bad_wimlib == 0:
                chunks_only_ours += 1
    print(f"{same + differ} WOF files ({', '.join(f'{k} {v}' for k, v in sorted(algos.items()))}): "
          f"{same} identical to wimlib's output, {differ} different")
    print(f"decompress-error files whose bad chunks wimlib also rejects: {chunks_both_bad}; "
          f"that wimlib decompresses fully: {chunks_only_ours}")
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
