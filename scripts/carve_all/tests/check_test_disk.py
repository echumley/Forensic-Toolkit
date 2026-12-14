#!/usr/bin/env python3
"""Runs carve_all_win.py on the disk make_test_disk.py built, and checks each case against expected.json.

    check_test_disk.py TESTDIR

TESTDIR holds disk.img and expected.json; the runs go to TESTDIR/runs/. Prints one line per check
and exits 1 if any fails.
"""

import csv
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


def carve_all(args, out):
    if os.path.exists(out):
        shutil.rmtree(out)
    p = subprocess.run([sys.executable, SCRIPT] + args + ["-o", out], capture_output=True, text=True)
    if p.returncode:
        print(p.stdout[-3000:], p.stderr[-3000:])
    return p.returncode


def metadata(out):
    with open(os.path.join(out, "03_filesystem", "metadata.tsv"), newline="") as f:
        return {row["fs_path"]: row for row in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)}


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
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
    check("report counts the reused deleted files", "Deleted, reused   : 1 overwritten, 1 partly overwritten" in report)

    print(f"\n{'all checks passed' if not failed else f'{failed} check(s) failed'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
