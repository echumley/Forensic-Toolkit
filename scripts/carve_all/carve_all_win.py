#!/usr/bin/env python3
# Multi-tool file carving and export of a Windows (NTFS) disk image. Run with -h for the manual.
#
# The work is done by the carvekit package next to this file.
#
# All supporting functions can be found at 
# https://github.com/echumley/Forensic-Toolkit/tree/main/scripts/carve_all/carvekit.

import os
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("carve_all_win.py needs Python 3.10 or later.\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)

from carvekit.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.path.realpath(__file__)))
