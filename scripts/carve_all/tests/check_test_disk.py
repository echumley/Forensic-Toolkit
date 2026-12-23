#!/usr/bin/env python3
USAGE = """Runs carve_all_win.py on the disk make_test_disk.py built, and checks each case against expected.json.

    check_test_disk.py TESTDIR

TESTDIR holds disk.img and expected.json; the runs go to TESTDIR/runs/. Prints one line per check
and exits 1 if any fails.
"""

import csv
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
SCRIPT = os.path.join(HERE, "..", "carve_all_win.py")
failed = 0


def check(name, ok, detail=""):
    global failed
    print(f"{'ok  ' if ok else 'FAIL'}  {name}{'' if ok else '  ' + detail}")
    failed += not ok


def carve_all(args, out, expect=0):
    # Runs carve_all_win.py into out; shows its output only if it exits other than expected.
    if os.path.exists(out):
        shutil.rmtree(out)
    p = subprocess.run([sys.executable, SCRIPT] + args + ["-o", out], capture_output=True, text=True)
    if p.returncode != expect:
        print(p.stdout[-3000:], p.stderr[-3000:])
    return p.returncode


def metadata(out):
    with open(os.path.join(out, "03_filesystem", "metadata.tsv"), newline="") as f:
        return {row["fs_path"]: row for row in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)}


def main():
    if len(sys.argv) != 2:
        raise SystemExit(USAGE)
    tdir = os.path.abspath(sys.argv[1])
    img = os.path.join(tdir, "disk.img")
    exp = json.load(open(os.path.join(tdir, "expected.json")))
    runs = os.path.join(tdir, "runs")
    os.makedirs(runs, exist_ok=True)

    # Deleted files whose data units were reused (item 1).
    out = os.path.join(runs, "export_p1")
    check("export of the NTFS volume exits 0", carve_all(["-i", img, "-E", "-p", "2048"], out) == 0)
    meta = metadata(out)
    want = {"victim_intact.bin": "verified", "victim_overwritten.bin": "overwritten",
            "victim_partial.bin": "partly-overwritten", "resident_deleted.txt": "verified",
            "live.bin": "verified", "keep.txt": "verified"}
    for name, status in want.items():
        row, case = meta.get(name), exp["cases"][name]
        check(f"{name}: status {status}", row is not None and row["status"] == status,
              f"got {row and row['status']}")
        reused = f"{case['clusters_reused']}/{case['clusters']}" if case["clusters"] and case["state"] == "deleted" else ""
        check(f"{name}: units_reused {reused or '(empty)'}", row is not None and row["units_reused"] == reused,
              f"got {row and row['units_reused']!r}")
        if "sha256" in case:
            check(f"{name}: content", row is not None and row["sha256_export"] == case["sha256"])
    # EFS-encrypted files (item 3).
    check("efs.txt: status encrypted-efs", meta.get("efs.txt", {}).get("status") == "encrypted-efs",
          f"got {meta.get('efs.txt', {}).get('status')}")
    report = open(os.path.join(out, "REPORT.txt")).read()
    check("report counts the EFS-encrypted file", "EFS encrypted     : 1 file(s)" in report)
    check("report counts the reused deleted files", "Deleted, reused   : 1 overwritten, 1 partly overwritten (checked" in report)

    # -e with the MD5 or SHA-1 of an acquisition log (item 4).
    data = open(img, "rb").read()
    for algo in ("md5", "sha1", "sha256"):
        good = hashlib.new(algo, data).hexdigest()
        out = os.path.join(runs, f"hash_{algo}")
        check(f"-e {algo}: the image's own hash is accepted", carve_all(["-i", img, "-r", "0:2048", "-B", "-C", "-e", good], out) == 0)
        bad = ("0" if good[0] != "0" else "1") + good[1:]
        check(f"-e {algo}: a wrong hash exits 2",
              carve_all(["-i", img, "-r", "0:2048", "-B", "-C", "-e", bad], out + "_wrong", expect=2) == 2)

    # A partition table that describes more than the image holds (item 13): the disk cut off at
    # 30 MiB, partway through the FAT partition.
    cut = os.path.join(runs, "truncated.img")
    with open(img, "rb") as src, open(cut, "wb") as dst:
        dst.write(src.read(30 * 1024 * 1024))
    out = os.path.join(runs, "all_truncated")
    check("-A on a truncated image exits 0", carve_all(["-i", cut, "-A", "-B", "-C"], out) == 0)
    report = open(glob.glob(os.path.join(out, "carve_all_run_*", "REPORT.txt"))[0]).read()
    check("its report names what lies past the end", "Past the image    :" in report and "SLACK: sectors 61440-67583" in report,
          "no 'Past the image' line for SLACK 61440-67583")
    os.remove(cut)

    print(f"\n{'all checks passed' if not failed else f'{failed} check(s) failed'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
