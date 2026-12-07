# carve_all

Runs several file carvers over a raw disk image in one pass. It hashes the evidence before and after, and writes a report that explains how to trace each carved file back to its location in the image.

| Script | Target | Status |
|---|---|---|
| `carve_all_win.sh` | Windows disks (NTFS) | Ready |
| `carve_all_linux.sh` | Linux disks (ext4, XFS, Btrfs, ZFS) | In progress |
| `carve_all_macos.sh` | macOS disks (APFS, HFS+) | In progress |

## How it works

`carve_all_win.sh` has two modes.

**Volume mode** (default, or `-p <start sector>`) carves the free space inside an NTFS volume:

1. Finds the largest NTFS partition, or uses the one given with `-p`. Other filesystems are refused; carve those with region mode.
2. Extracts the volume's unallocated clusters with `blkls`, plus file slack with `-S`.
3. Carves the extracted data with foremost, PhotoRec and scalpel.
4. Runs bulk_extractor on the whole image.

**Region mode** (`-r <start>:<count>`) carves a sector range that has no filesystem, such as an "Unallocated" row in `mmls` output:

1. Copies that range out with `dd`.
2. Builds an entropy map in 256 MiB chunks, marking each chunk as zero, fill (one repeated byte, such as `0x01`), sparse (mostly one value but with some data), data or high-entropy. If the range holds no data at all (only zero or fill chunks), carving is skipped (`-F` overrides). Low entropy alone does not count as empty, because a large chunk can hold tens of KiB of data and still score under 0.01 bits per byte.
3. Looks for leftover boot sectors, which can reveal deleted or hidden partitions.
4. Carves the range with foremost, PhotoRec and scalpel.
5. Runs bulk_extractor on the range, or with `-X` filters an earlier whole-image bulk_extractor run down to it.

**Both modes** then:

- hash the image again and compare it with the starting hash (and with `-e`, if given)
- hash every output file into `manifest.sha256`
- list files carved more than once in `duplicates.txt`
- write `REPORT.txt`

## What it looks for

| Tool | Finds |
|---|---|
| foremost | Its built-in types: images, documents, archives, executables, media |
| PhotoRec | Several hundred file formats, including KeePass databases |
| scalpel | Custom signatures: KeePass databases (`.kdbx`, `.kdb`), OpenSSH, RSA, PKCS#8 and PGP private keys, and BitLocker volume headers |
| bulk_extractor | Email addresses, URLs, domains, GPS and EXIF data, and NTFS MFT, index and `$LogFile` records |
| sigfind | Boot sectors (NTFS, exFAT, FAT, BitLocker), each listed with its image sector |

## Usage

```bash
# Free space in the largest NTFS volume, including file slack
./carve_all_win.sh -i evidence.raw -o out/c_unalloc -e <sha256> -S

# Free space in a particular NTFS volume, skipping bulk_extractor
./carve_all_win.sh -i evidence.raw -o out/vol2_unalloc -p <start sector> -B -e <sha256>

# Disk space outside any partition (start and count from mmls), reusing
# the bulk_extractor output from the first run
./carve_all_win.sh -i evidence.raw -o out/gap -r <start>:<count> \
    -X out/c_unalloc/04_bulk_extractor -e <sha256>
```

Run `mmls <image>` first to find partition starts and unallocated ranges, and `fsstat -o <start> <image>` to check what filesystem a partition holds.

| Option | Meaning |
|---|---|
| `-i IMAGE` | Evidence image: raw/dd, or an affuse `.raw` view (required) |
| `-o OUTDIR` | Output directory. It must be empty or not exist yet. Default: `./carve_<image>_<UTC timestamp>` |
| `-e SHA256` | Expected SHA-256 of the image |
| `-p OFFSET` | Volume mode: start sector of an NTFS volume |
| `-r START:COUNT` | Region mode: sector range to carve |
| `-X BE_DIR` | Region mode: filter this bulk_extractor output instead of running it again |
| `-F` | Region mode: carve the range even if it holds no data |
| `-b SECTOR_SIZE` | Bytes per sector (default 512; use 4096 for 4Kn disks) |
| `-j THREADS` | bulk_extractor threads (default: all CPUs) |
| `-S` | Volume mode: also carve file slack |
| `-B` | Skip bulk_extractor |
| `-C` | Skip scalpel |
| `-D` | Delete `00_extracted/` at the end, but only if the run succeeded and the image hash still matches |
| `-h` / `-V` | Show help or the version |

Exit status: `0` success, `1` error, `2` the image's hash did not match, `130` interrupted.

## Output

```
OUTDIR/
├── REPORT.txt            summary, hashes, and steps for mapping files back to the image
├── carve.log             full run log, including tool versions
├── manifest.sha256       hash of every output file (its own hash is in manifest.sha256.sha256)
├── duplicates.txt        identical files carved more than once
├── entropy_map.tsv       region mode
├── 00_extracted/         the data the carvers read (removed with -D)
├── 01_foremost/
├── 01b_foremost_slack/   volume mode with -S
├── 02_photorec/
├── 03_scalpel/
├── 04_bulk_extractor/
└── 05_sigfind/           region mode: boot_sectors.tsv
```

A file named `INCOMPLETE` stays in the output directory if a run fails or is interrupted.

To check the output later, run these from inside the output directory. The paths in both files are relative, so this still works after the directory is moved or copied.

```bash
sha256sum -c manifest.sha256.sha256 && sha256sum -c manifest.sha256
```

In region mode, if the region holds no data but bulk_extractor (or the `-X` filter) still reports features with offsets inside it, `REPORT.txt` warns that those offsets are wrong. bulk_extractor sometimes places items nested in other data at the wrong offset, so do not rely on them.

`00_extracted/` is not carved output. It holds the free clusters, slack or region the carvers read, which is a copy of part of the image. `REPORT.txt` records its SHA-256 and the exact `blkls` or `dd` command to rebuild it, so it can be deleted with `-D` (or by hand) and recreated later if needed. It is not included in `manifest.sha256`.

## Requirements

Debian or Ubuntu. Install with `sudo apt install <package>`.

- Required: `sleuthkit`, `foremost`, `testdisk` (for PhotoRec), `coreutils`
- Optional: `scalpel`, `bulk-extractor`, `ent` (for the entropy map)

## Notes

- **Run as your normal user, not with sudo.** Root cannot read an affuse mount made by a normal user unless it was mounted with `-o allow_root`.
- **scalpel runs only on x86_64.** The Debian/Ubuntu ARM64 build exits without carving anything, so on ARM the script skips it and says so in the log and report. PhotoRec still finds KeePass databases there.
- **Make sure there is enough disk space.** Volume mode copies all of the volume's free space into `00_extracted/`, so `OUTDIR` needs room for it.
- **Carved files have no names or timestamps.** If a region turns out to hold a filesystem, list its files with `fls -r -p -o <start> <image>` and recover them with `tsk_recover` before or alongside carving.
