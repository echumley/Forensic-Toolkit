# carve_all Scripts

Runs several file carvers over a raw disk image in one pass, or exports a volume's files by name with sleuthkit. It hashes the evidence before and after, and writes a report that explains how to trace each output file back to its location in the image.

| Script | Target | Status |
|---|---|---|
| `carve_all_win.py` | Windows disks (NTFS) | Ready |
| `carve_all_win.sh` | Windows disks (NTFS) | Superseded by `carve_all_win.py`; kept for comparison until the Python version has replaced it in casework |
| `carve_all_linux.sh` | Linux disks (ext4, XFS, Btrfs, ZFS) | In progress |
| `carve_all_macos.sh` | macOS disks (APFS, HFS+) | In progress |

## How it works

`carve_all_win.py` has two carving modes and an export mode, and an all mode (`-A`) that runs them over the whole disk in one command.

**All mode** (`-A`) is the one to use for a whole disk. It reads the partition table with `mmls` and runs one step for each target, each in its own numbered folder: carving steps under `OUTDIR/carved/`, file exports under `OUTDIR/extracted/`.

| Target | Step |
|---|---|
| Each NTFS, FAT or exFAT volume, such as C:, recovery and the EFI partition | carve its free space (volume mode), then export its files (export mode) |
| Each other filesystem sleuthkit can read | export its files |
| Each partition without a filesystem (such as the Microsoft reserved partition) and each unallocated range | carve it as raw space (region mode) |
| A filesystem left in an unallocated range, such as a deleted partition: one that starts where the range starts, or one at a boot sector the region step finds inside it | also export its files (not carved again: the region step already carved all of its space) |

The steps run in this order, so the files are there to work on while the carving runs: first the exports of every filesystem in the partition table (and of one that starts an unallocated range), then the free-space carving of each volume, largest first, then the ranges carved as raw space, and last the exports of any filesystems those found. Each step's output can be used as soon as that step finishes.

The image is hashed once before the first step and once after the last, rather than twice per step. bulk_extractor runs once, on the whole image, in the first volume step, and the region steps filter its output. A boot sector found inside a range is only used if `fsstat` can read a filesystem there and it is not part of one already planned (an NTFS volume's backup boot sector, in its last sector, is not counted again). `-S`, `-B`, `-C`, `-I` and `-v` are passed to the steps they apply to.

Nothing is stored twice:
- Each carving step deletes `00_extracted/`, its copy of the space it carved, once it succeeds. Its `REPORT.txt` keeps the command and hash to rebuild it from the image.
- With `-I`, each export step keeps only `export.img` once the image is verified through a read-only mount (`-I -D`). If it cannot be mounted, as over SSH, both are kept and the report says so.
- Files carved again by another step are stored once, as hard links (see [Stored once](#stored-once)). Carved files identical to an exported file are not linked to it, but listed in the run folder's `carved_also_exported.tsv`. A step that fails does not stop the others; the run then exits with status 1. The run's own folder, `OUTDIR/carve_all_run_<UTC timestamp>/`, holds the log, `review_bundle.tar.gz` with every step's reports, logs and metadata (without the recovered files), and the root `REPORT.txt`, which covers the whole disk:

- **Summary of findings:** the partitions and their filesystems and labels; hidden filesystems found in unallocated space; files exported (allocated and deleted, with verification counts); files carved (how many, how many distinct, by type); bulk_extractor's feature counts; and what was stored once.
- **Disk layout:** every part of the disk in order, including the partition table structures and the unallocated gaps, each with its size, filesystem and label, what was done with it (files exported, free space carved, both, or carved as raw space), why, and the results of the steps that did it. Under each range carved as raw space, every boot sector found in it is listed with what it turned out to be: a filesystem whose files were exported, a backup boot sector, BitLocker, or a boot sector with nothing readable behind it.
- **How it was found:** the method and tools behind each kind of step, with the tool versions in the report's header, and each step's tools under that step.
- The steps in the order they ran, the partition table as `mmls` read it, and how to check the output against the manifests.

Everything an `-A` run writes is listed, with its SHA-256, in `carve_all_run_<UTC timestamp>.sha256` next to `carved/` and `extracted/`: every carved and exported file (each name of a hard-linked file included), every step's reports and logs, and the run folder with its log and debug trace, which are closed before the list is written. The exported and carved files' hashes are the ones the steps took (an exported file's as it was written), so nothing large is read again. Check the whole run from `OUTDIR`:

```bash
cd OUTDIR
sha256sum -c carve_all_run_<UTC timestamp>.sha256.sha256 && sha256sum -c --quiet carve_all_run_<UTC timestamp>.sha256
```

With `-A`, `-o` names the folder that gets `carved/`, `extracted/` and the run folder. It may already hold other work, such as a case's `exports/` folder; only `carved/` and `extracted/` must be empty or absent, so a second run into the same place is refused rather than mixed in.

**Volume mode** (default, or `-p <start sector>`) carves the free space inside an NTFS, FAT or exFAT volume:

1. Finds the largest NTFS partition, or uses the one given with `-p`, which may also be FAT12/16/32 or exFAT. Other filesystems are refused; export those with export mode or carve them with region mode.
2. Extracts the volume's unallocated clusters with `blkls`, plus file slack with `-S`.
3. Carves the extracted data with foremost, PhotoRec and scalpel.
4. Runs bulk_extractor on the whole image.

**Region mode** (`-r <start>:<count>`) carves a sector range that has no filesystem, such as an "Unallocated" row in `mmls` output:

1. Copies that range out of the image.
2. Builds an entropy map in 256 MiB chunks, marking each chunk as zero, fill (one repeated byte, such as `0x01`), sparse (mostly one value but with some data), data or high-entropy. If the range holds no data at all (only zero or fill chunks), carving is skipped (`-F` overrides). Low entropy alone does not count as empty, because a large chunk can hold tens of KiB of data and still score under 0.01 bits per byte.
3. Looks for leftover boot sectors (0x55AA at byte 510 of a sector), which can reveal deleted or hidden partitions.
4. Carves the range with foremost, PhotoRec and scalpel.
5. Runs bulk_extractor on the range, or with `-X` filters an earlier whole-image bulk_extractor run down to it.

**Export mode** (`-E`, optionally with `-p <start sector>`) does not carve. It exports the files of one volume with their names and folders, verifies each one against the image, and records all of its metadata:

1. Finds the largest NTFS partition, or uses the one given with `-p`. With `-p`, any filesystem sleuthkit can read is accepted, such as the FAT32 EFI partition.
2. Lists every file and folder, deleted ones included, with `fls`. Writes a bodyfile and builds a UTC timeline from it with `mactime`.
3. Exports every file with `icat`, using `-j` parallel workers. Allocated files go to `01_allocated/` and deleted files to `02_deleted/`. This includes NTFS alternate data streams (as `<file>:<stream>`) and the NTFS system files (`$MFT`, `$LogFile`, `$Secure:$SDS`, `$Extend/$UsnJrnl:$J` and so on). Only deleted files whose metadata still points at their data are exported. Each deleted file's clusters are checked against the volume's allocation (`blkls`): if some or all of them belong to something else now, the file is marked `partly-overwritten` or `overwritten`, and `units_reused` in `metadata.tsv` says how many. On a Windows 11 test disk that was 6,158 of the 7,191 deleted files exported. A cluster freed again after it was reused looks the same as one never reused, so a deleted file not marked can still hold later data.
4. **Verifies each file:** hashes it as it is read from the image and again after it is written, and checks its size against its metadata. The hashes go to `files.sha256`. A file that could not be written, or does not match the image, makes the run exit with status 1.
   - **WOF-compressed files** (see [WOF-compressed files](#wof-compressed-files)) are decompressed from their `:WofCompressedData` stream, and hashed as they leave the decompressor and again once written.
   - **Placeholders** are files whose content is not in the volume at all: OneDrive files that were never downloaded, and WIMBoot files. They are exported as the disk holds them, zeros where content is missing, and marked `placeholder`.
5. **Records the metadata:** runs `istat` on every file and folder. `03_filesystem/metadata.tsv` gets one row each, with the hashes, sizes and every timestamp in UTC at full precision: the four `$STANDARD_INFORMATION` times and the four from the first `$FILE_NAME`. `istat.txt` keeps the complete output, including flags, owner and security IDs and the attribute list.
6. Gives each copy, and each folder, its original modified and accessed times.
7. **Attaches the rest of the metadata to each copy and folder** as extended attributes (see below), then makes the copies read-only.
8. With `-I`, packs everything into a verified ext4 image whose copies carry all four original times natively, and mounts it read-only (see [Export image](#export-image--i)).

Not exported, but listed in `metadata.tsv` with the reason:
- `$BadClus:$Bad`, which is sparse and as large as the volume
- deleted names whose MFT entry another file has since reused
- entries with no data attribute, such as NTFS's reserved MFT entries 16-23

**Every mode** then:

- hashes the evidence image again and compares it with the starting hash (and with `-e`, if given)
- hashes every output file into `manifest.sha256`
- lists files carved more than once in `duplicates.txt`, and stores each of them once (carving modes only; see [Stored once](#stored-once))
- writes `REPORT.txt`, including a "Tools used" section: each tool and its version, and what it did in this run (or why it did not run)
- with `-v`, writes `debug/`: a timestamped trace of every command, the machine and tool details, and the time each step took (see [Verbose mode](#verbose-mode--v))

### Metadata on the copies

On a mounted Linux filesystem a program can set only a file's modified and accessed times; the kernel sets the change and creation times itself (`-I` gets around this by writing them into the image before it is mounted). Everything else is written to each copy and folder as `user.*` extended attributes, which ext4, XFS and btrfs store with the file:

| Attribute | Value |
|---|---|
| `user.forensic.si_created`, `si_modified`, `si_mft_modified`, `si_accessed` | the four `$STANDARD_INFORMATION` times (ISO 8601 UTC, full precision) |
| `user.forensic.fn_created`, `fn_modified`, `fn_mft_modified`, `fn_accessed` | the four `$FILE_NAME` times |
| `user.forensic.source_path` | original path in the volume, such as `\Users\alice\photo.jpg` |
| `user.forensic.state`, `address` | allocated or deleted, and the MFT address |
| `user.forensic.flags`, `security_id` | NTFS attributes (Hidden, System, Archive...) and security ID |
| `user.forensic.sha256`, `verification` | the verified hash and result (files only) |
| `user.forensic.image`, `image_sha256`, `volume_offset` | where the file came from |
| `user.xdg.origin.url`, `user.xdg.referrer.url`, `user.forensic.zone_id` | download source, from the file's `Zone.Identifier` stream |
| `user.xdg.comment` | one-line summary: state, original path, created and modified times |
| `user.xdg.tags` | `deleted` for deleted files |

The `user.xdg.*` names follow the freedesktop.org convention used by Linux browsers for downloads. View everything with `getfattr -d -m user. <file>` (package `attr`). Extended attributes survive copying only with `cp -a`, `rsync -X` or `tar --xattrs`, and only onto filesystems that support them. Zip files, FAT and exFAT drop them, but `metadata.tsv` always has the same data.

### Export image (`-I`)

With `-I`, the export is packed into `export.img`, an ext4 filesystem image, so the copies carry their original times natively:

| ext4 field (`stat`) | Shown as | Original NTFS time |
|---|---|---|
| `crtime` | Birth, "Created" in file managers | Created |
| `mtime` | Modify | Modified |
| `atime` | Access | Accessed |
| `ctime` | Change | MFT Modified (FAT has none, so Modified) |

The `$FILE_NAME` times have no field left in ext4 and stay in the extended attributes and `metadata.tsv`. ext4 stores dates from 1901 to 2446; times outside that range are clamped on the copy and counted in `REPORT.txt`, with the true value kept in `metadata.tsv`.

How it is built:

1. `mke2fs -d` creates the image with the exported files, folders (empty ones included), extended attributes, `03_filesystem/` and `files.sha256` inside. No root is needed.
2. `debugfs` writes each file's and folder's four times into the unmounted image, addressing every entry by inode number. Linux does not let a program set Birth or Change on a mounted filesystem, but the image is not mounted yet.
3. `e2fsck` checks the image, and its SHA-256 goes into `REPORT.txt` and `manifest.sha256`.
4. `udisksctl` attaches the image to a read-only loop device and mounts it with `ro,noexec,nosuid,nodev`, normally at `/media/<you>/<label>`, where it shows up as a drive in the file manager. The script then checks every file's hash against `files.sha256`, and every time and extended attribute against `metadata.tsv`, through the mount.
5. `01_allocated/` and `02_deleted/` are kept next to the image. With `-D`, they are deleted at the end of the run, but only if the image was verified through the mount and the evidence image's hash still matches; otherwise `-D` is ignored and `REPORT.txt` says why. `-D` needs `-I` in export mode, since without the image the folders are the only copy.

The script leaves the image mounted when it finishes. Because the loop device is read-only, viewing or hashing files changes nothing, not even accessed times, and the image's SHA-256 stays valid. The image is a single file, so it keeps its times and extended attributes when copied to any drive, including exFAT, NTFS or a network share.

#### Mounting, unmounting and troubleshooting

The commands below use `udisksctl`, which works without sudo in a desktop session. Replace `loopN` with the device the script reported, which is also in `REPORT.txt`.

```bash
# Unmount and release the loop device
udisksctl unmount -b /dev/loopN && udisksctl loop-delete -b /dev/loopN

# Mount it again later, read-only
udisksctl loop-setup -r -f export.img                 # prints the /dev/loopN it used
udisksctl mount -b /dev/loopN -o ro,noexec,nosuid,nodev

# Find where it is mounted, or which loop device holds it
losetup -j export.img
findmnt -S /dev/loopN

# Check the image before or after use
sha256sum export.img                                   # compare with REPORT.txt
e2fsck -fn export.img                                  # only while it is not mounted
cd /media/$USER/<label> && sha256sum -c files.sha256   # every file, through the mount

# See all four times and the extended attributes of a file
stat <file>
getfattr -d -m user. <file>                            # package attr
```

| Problem | What to do |
|---|---|
| `target is busy` when unmounting | A file manager window, open file or terminal is using the drive. Find it with `fuser -vm /media/$USER/<label>` and close it. If it must go now, `udisksctl unmount --force -b /dev/loopN` detaches it at once; this is safe because the image is read-only. |
| `Not authorized` from udisksctl | udisks only allows this in a local desktop session. Over SSH, mount with sudo: `sudo mount -o ro,loop,noexec,nosuid,nodev export.img /mnt/case` and `sudo umount /mnt/case`. |
| The desktop mounted it without `noexec` | Unmount it and mount it again with the `udisksctl mount ... -o` line above. |
| `/dev/loopN` already exists after a crash or reboot | `losetup -j export.img` lists loop devices still holding the image; release each with `udisksctl loop-delete -b /dev/loopN`. |
| "Created" is missing in the file manager | The file manager or mount method does not read birth times. Check with `stat <file>`, or read `user.forensic.si_created`. |
| `-D` did not delete the exported folders | The image could not be mounted or did not verify, or the evidence hash changed. `REPORT.txt` gives the reason, and `03_filesystem/image_errors.txt` or `image_verify_errors.txt` the details. |

### Which timestamps to trust

The record is `metadata.tsv`, `istat.txt` and the exported, hash-verified `$MFT` and other NTFS system files. They hold every time at full precision, including the four `$FILE_NAME` times that no Linux file can carry. The copies' own timestamps are a convenience for browsing:

- Without `-I`, the copies have the original modified and accessed times, but their change and creation times are the time of the export, and reading a copy on a normal read-write filesystem can reset its accessed time.
- With `-I`, the copies in the mounted image show all four `$STANDARD_INFORMATION` times, and the read-only mount keeps them from changing.

## What it looks for

| Tool | Finds |
|---|---|
| foremost | Its built-in types: images, documents, archives, executables, media |
| PhotoRec | Several hundred file formats, including KeePass databases |
| scalpel | Custom signatures: KeePass databases (`.kdbx`, `.kdb`), OpenSSH, RSA, PKCS#8 and PGP private keys, and BitLocker volume headers |
| bulk_extractor | Email addresses, URLs, domains, GPS and EXIF data, and NTFS MFT, index and `$LogFile` records |
| carve_all_win.py itself | Boot sectors (NTFS, exFAT, FAT, BitLocker), each listed with its image sector |

The code is in `carvekit/`, next to `carve_all_win.py`: `export.py` (export mode), `carving.py` (volume and region modes), `extimage.py` (`-I`), `allmode.py` (`-A`), `report.py`, `wof.py` (the WOF decoder), `tsk.py` (sleuthkit), `step.py` and `cli.py`. Keep the folder next to the script when copying it.

## Usage

```bash
# Everything: carve and export every partition and unallocated range, with file slack,
# export images and debug output
./carve_all_win.py -i evidence.raw -o case/exports -A -S -I -v -e <sha256>

# Free space in the largest NTFS volume, including file slack
./carve_all_win.py -i evidence.raw -o out/c_unalloc -e <sha256> -S

# Free space in a particular NTFS volume, skipping bulk_extractor
./carve_all_win.py -i evidence.raw -o out/vol2_unalloc -p <start sector> -B -e <sha256>

# Disk space outside any partition (start and count from mmls), reusing
# the bulk_extractor output from the first run
./carve_all_win.py -i evidence.raw -o out/gap -r <start>:<count> \
    -X out/c_unalloc/04_bulk_extractor -e <sha256>

# Allocated and deleted files of a volume, verified, with their metadata and a timeline
./carve_all_win.py -i evidence.raw -o out/c_files -E -p <start sector> -j 8 -e <sha256>

# The same, packed into a verified ext4 image with the original times, mounted read-only;
# -D deletes the exported folders once the image is verified
./carve_all_win.py -i evidence.raw -o out/c_files -E -I -D -p <start sector> -e <sha256>
```

Run `mmls <image>` first to find partition starts and unallocated ranges, and `fsstat -o <start> <image>` to check what filesystem a partition holds.

| Option | Meaning |
|---|---|
| `-i IMAGE` | Evidence image (required): a raw (dd) image, the first file of a split raw image (`.001`) or of an E01 (EnCase) image, or an AFF, VMDK or VHD image; anything sleuthkit reads. No need to join segments or mount the image first |
| `-o OUTDIR` | Output directory. It must be empty or not exist yet. Default: `./carve_<image>_<UTC timestamp>`, or `./export_<image>_<UTC timestamp>` with `-E`. With `-A`: the folder for `carved/`, `extracted/` and the run folder, which may hold other things |
| `-e HASH` | Expected hash of the image: its SHA-256, or the MD5 or SHA-1 an acquisition log gives (the length tells which). The image is still read once |
| `-p OFFSET` | Volume and export modes: start sector of the volume. Volume mode accepts NTFS, FAT and exFAT |
| `-A` | All mode: carve and export every partition and unallocated range (see [How it works](#how-it-works)) |
| `-E` | Export mode: export the volume's files instead of carving them |
| `-I` | Export mode and `-A`: pack each export into `export.img` with the original times, verify it, and mount it read-only |
| `-r START:COUNT` | Region mode: sector range to carve |
| `-X BE_DIR` | Region mode: filter this bulk_extractor output instead of running it again |
| `-F` | Region mode: carve the range even if it holds no data |
| `-b SECTOR_SIZE` | Bytes per sector (default 512; use 4096 for 4Kn disks) |
| `-j THREADS` | bulk_extractor threads, or export workers with `-E` (default: all CPUs) |
| `-S` | Volume mode: also carve file slack |
| `-B` | Skip bulk_extractor |
| `-C` | Skip scalpel |
| `-D` | Delete `00_extracted/` at the end, but only if the run succeeded and the image hash still matches. With `-E -I`: delete `01_allocated/` and `02_deleted/` once `export.img` is verified and the image hash still matches. `-A` always does both |
| `-v` | Verbose: also write `debug/` with a trace of every command, the environment, step timings and the carvers' console output |
| `-h` / `-V` | Show help or the version |

### Verbose mode (`-v`)

`-v` changes nothing in the results. It adds a `debug/` folder to the output directory with what is needed to work out what happened in a run:

| File | Contents |
|---|---|
| `trace.log` | Every command the run started, export workers included, with its arguments, a microsecond timestamp, the process it ran in, its exit status and how long it took |
| `environment.txt` | Command line, script version, OS, kernel, Python version, package versions, where each tool was found, CPUs, memory, limits, locale, the filesystems holding the image and the output (with free space and the longest file name allowed), and `mmls` of the image |
| `timings.tsv` | Seconds spent in each step |
| `foremost.out`, `photorec.out`, `scalpel.out`, `bulk_extractor.out` | Each tool's console output, which is otherwise discarded |

`carve.log` also gets a `DEBUG` line for each step's duration, and one for any command that fails, with its exit status. `debug/` is not in `manifest.sha256`, because the trace keeps growing until the run ends. The trace stays small in the carving modes. In export mode it has a few lines per file (`istat` and `icat`), so expect about 100 MB for a full Windows volume.

An `-A` run builds `review_bundle.tar.gz` itself. For single runs, this builds the same bundle (reports, logs, metadata and `debug/`, without the recovered files) from one or more output directories:

```bash
cd <parent of the output directories>
find <outdir> [<outdir> ...] \( -path '*/01_allocated' -o -path '*/02_deleted' \) -prune -o -type f \( -path '*/debug/*' -o -name REPORT.txt -o -name carve.log \
    -o -name 'manifest.sha256*' -o -name duplicates.txt -o -name entropy_map.tsv -o -name audit.txt \
    -o -name photorec.log -o -path '*/05_boot_sectors/*' -o -name INCOMPLETE -o -name scalpel_custom.conf \
    -o -path '*/03_filesystem/metadata.tsv' -o -path '*/03_filesystem/fsstat.txt' \
    -o -path '*/03_filesystem/*errors*' -o -path '*/03_filesystem/shortened_names.tsv' \) -print0 \
  | tar --null -T - -czf review_bundle.tar.gz
```

The bundle still holds case data: file names, paths, user names and URLs from `metadata.tsv`, `fls.txt` and the timeline. Share it accordingly.

Exit status: `0` success, `1` error (or, in export mode, an exported file that could not be written or does not match the image data), `2` the image's hash did not match (`-e`, or the hash stored in an E01, or it changed during the run), `130` interrupted.

### Image formats

sleuthkit reads the image, so any format it supports works as `-i`: raw, split raw, E01 (with its `.E02`... segments, found from the first), AFF, VMDK and VHD. Where the script reads the image itself, to hash it and to copy a region out, it reads the disk's data through sleuthkit's `img_cat`, so every hash is of the disk, the same as for a raw image of it, and not of the container: an E01 and a raw image of the same disk give the same SHA-256 and the same results. An E01 stores the MD5 (and sometimes the SHA-1) of the data it was made from; the script checks it in the same read as its own hash, as `ewfverify` would, and stops with exit status 2 if it does not match. `REPORT.txt` gives the image format and the stored hash's result, and the rebuild command for a region uses `img_cat` when the image is not a single raw file.

## Output

All mode (`-A`), for a disk laid out like a typical Windows 11 install:

```
OUTDIR/                        may also hold other work; only these are written
├── carve_all_run_<UTC timestamp>.sha256          SHA-256 of every file below, paths relative to OUTDIR
├── carve_all_run_<UTC timestamp>.sha256.sha256   its own hash
├── carve_all_run_<UTC timestamp>/
│   ├── REPORT.txt             root report: findings, each part of the disk and what was done with it and why, hashes
│   ├── carve.log              full log of every step
│   ├── review_bundle.tar.gz   every step's reports, logs, metadata and debug/, without the recovered files
│   └── debug/                 with -v
├── carved/                    volumes largest first
│   ├── 01_unalloc_<start>/    free space of C: (volume mode; runs bulk_extractor)
│   ├── 02_unalloc_<start>/    free space of the recovery volume
│   ├── 03_unalloc_<start>/    free space of the EFI partition (FAT32)
│   ├── 04_region_0/           space before the first partition (region mode)
│   ├── 05_region_<start>/     Microsoft reserved partition
│   └── 06_region_<start>/     unallocated space after the last partition
└── extracted/
    ├── 01_files_<start>/      EFI partition files (export mode)
    ├── 02_files_<start>/      C: files
    ├── 03_files_<start>/      recovery volume files
    └── 04_files_<start>/      files of each filesystem left in unallocated space, if any
```

Each step folder is laid out as below for its mode.

Carving modes:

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
├── 05_boot_sectors/     region mode: boot_sectors.tsv
└── debug/                with -v: trace.log, environment.txt, timings.tsv, tool output
```

Export mode:

```
OUTDIR/
├── REPORT.txt            summary, verification counts, and steps for mapping files back to the image
├── carve.log             full run log
├── files.sha256          SHA-256 of every exported file (sha256sum -c files.sha256)
├── manifest.sha256       hash of every output file (its own hash is in manifest.sha256.sha256)
├── 01_allocated/         allocated files and streams, in their original folders (read-only)
├── 02_deleted/           recoverable deleted files; those whose folder is gone are under $OrphanFiles/
├── export.img            with -I: ext4 image of 01_allocated/, 02_deleted/, 03_filesystem/ and files.sha256;
│                         with -D, 01_allocated/ and 02_deleted/ are deleted once the image is verified
├── debug/                with -v: trace.log, environment.txt, timings.tsv
└── 03_filesystem/
    ├── metadata.tsv      one row per file, stream and folder: status, hashes, sizes, all timestamps, flags, security ID,
    │                     and for deleted files units_reused (data units allocated again since, such as 4/8)
    ├── istat.txt         full istat output for every file and folder
    ├── fls.txt           every entry with its metadata address
    ├── export_errors.tsv icat read errors and write errors, if any
    ├── shortened_names.tsv  names too long for the output filesystem, with the shortened path used, if any
    ├── xattr_errors.tsv  extended attributes that could not be set, if any
    ├── image_errors.txt  with -I: problems building or stamping the image, if any
    ├── image_verify_errors.txt  with -I: mismatches found when checking the mounted image, if any
    ├── fsstat.txt
    ├── bodyfile.txt      fls bodyfile
    └── timeline.csv      mactime timeline (UTC)
```

In `metadata.tsv`, `status` is one of:
- `verified`: both hashes and the sizes match
- `size-mismatch`: the hashes match, but the image gave a different number of bytes than the metadata states (seen with deleted files)
- `read-error`: icat reported an error (in `export_errors.tsv`), and the copy holds what could be read
- `write-error`: the copy could not be written (full disk, or a name the output filesystem refused); details in `export_errors.tsv`
- `FAILED`: the copy was written but differs from the image data
- `linked`: another name of a file already exported (an NTFS hard link, the same MFT entry under several names); it is a hard link to that copy, named in the `hardlink_of` column
- `decompressed`: a WOF-compressed file, decompressed from its `:WofCompressedData` stream; `sha256_image` is the hash of the decompressed data as it left the decompressor, and the copy matches it
- `decompress-error`: a WOF-compressed file whose stream could not all be read or decompressed, usually a deleted file whose clusters were reused; the parts that could not are zeros, details in `export_errors.tsv`
- `overwritten`: a deleted file whose every data unit (cluster on NTFS, sector on FAT and exFAT) is allocated again, to a file or structure that came later; the copy holds that later data, not the deleted file's. `units_reused` gives the count, such as `8/8`
- `partly-overwritten`: a deleted file some of whose data units are allocated again; those parts of the copy hold later data, and `units_reused` says how many, such as `4/8`
- `encrypted-efs`: a file with NTFS's Encrypted flag (EFS); the copy matches the image but holds the ciphertext, which needs the user's EFS certificate and private key to read
- `placeholder`: the file's content is not in this volume (a OneDrive file that was never downloaded, a WIMBoot file, or a WOF-compressed file whose `:WofCompressedData` stream is gone); the copy holds zeros where content is missing, and `export_errors.tsv` says which kind it is
- `folder`, or `not exported: <reason>`

### WOF-compressed files

Windows can compress files with the Windows Overlay Filter (WOF): CompactOS, `compact /exe`, and Microsoft Store and Edge installs. Such a file's own data stream is empty and sparse; its data is in an alternate data stream, `:WofCompressedData`, compressed in chunks with XPRESS (4, 8 or 16 KiB chunks) or LZX (32 KiB), as its reparse point states. sleuthkit does not decompress it, so `icat` gives zeros of the file's size. On one Windows 11 test disk that was over 6,000 files and 5 GB, many of them in the user's AppData.

Export mode finds these files (a file with a `:WofCompressedData` stream), reads the algorithm from the reparse point, and decompresses the stream with the decoder in `carvekit/wof.py`, in the export workers. Each chunk is decompressed on its own; one that cannot be (for a deleted file, its clusters were often reused) becomes zeros, and the file is marked `decompress-error`. The `:WofCompressedData` stream is also exported next to the file, as found on disk. The decoder was checked against wimlib's output for every algorithm, and against the Authenticode signatures and PE checksums of the decompressed Windows binaries. On a 24 MiB NTFS test image whose files Windows 11 compressed with each of the four algorithms (XPRESS 4K, 8K and 16K, and LZX, from the BayHarbor project's test corpus), every one of the 80 files exports with the SHA-256 Windows itself read from it. `tests/check_wof_with_wimlib.py` checks an export's WOF files against wimlib's own decompressor, an independent implementation: on a Windows 11 C: volume, all 5,267 intact streams decompressed to the same bytes. The only two that did not were deleted files whose clusters held other data by then, which wimlib decoded into garbage and this decoder rejected.

### Stored once

Windows keeps many files under several names, such as the same DLL in `Windows\WinSxS` and `Windows\System32` (NTFS hard links: one MFT entry, several names). Export mode reads such a file from the image once, and makes its other names hard links to that copy, as on the original disk. On a typical Windows 11 C: volume that is about 40,000 names and 10 GB not written twice. Every name still has its own row in `metadata.tsv`, and the copy's `user.forensic.other_names` attribute lists them all. `export.img` keeps the hard links.

Files that foremost, PhotoRec and scalpel carve more than once are stored once too: after carving, each file whose SHA-256 matches an earlier one, and whose bytes are confirmed identical, is replaced by a hard link to it. Every carver's name and `audit.txt` entry stay, and `duplicates.txt` lists the groups. With `-A` this also runs across steps. A carved file is never linked to an exported file, since the link would give it the exported file's times and extended attributes, such as its original path; carved files identical to an exported file, such as a deleted file found both ways, are listed in `carved_also_exported.tsv` in the run folder instead. Hard links need the whole output on one filesystem; where they cannot be made, the copies are kept.

When two entries have the same path, such as two deleted copies of a file, the second is exported with `~<address>` before its extension.

A name longer than the output filesystem allows is cut short and ends in `~L<n>` before its extension. The limit is 255 bytes on ext4, XFS and btrfs, but only 143 bytes in an eCryptfs-encrypted home folder, and NTFS names in other alphabets can pass 255 bytes in UTF-8. Long Windows names such as `WinSxS\Backup` files and `Recent\*.lnk` shortcuts hit the 143-byte limit. `shortened_names.tsv` lists each original path with the path it was exported to, and the `fs_path` column of `metadata.tsv` keeps the original.

A file named `INCOMPLETE` stays in the output directory if a run fails or is interrupted.

To check the output later, run these from inside the output directory. The paths in both files are relative, so this still works after the directory is moved or copied.

```bash
sha256sum -c manifest.sha256.sha256 && sha256sum -c manifest.sha256
```

In region mode, if the region holds no data but bulk_extractor (or the `-X` filter) still reports features with offsets inside it, `REPORT.txt` warns that those offsets are wrong. bulk_extractor sometimes places items nested in other data at the wrong offset, so do not rely on them.

`00_extracted/` is not carved output. It holds the free clusters, slack or region the carvers read, which is a copy of part of the image. `REPORT.txt` records its SHA-256 and the exact `blkls` or `dd` command to rebuild it, so it can be deleted with `-D` (or by hand) and recreated later if needed. It is not included in `manifest.sha256`.

## Tests

`tests/make_test_disk.py OUTDIR` builds a 96 MiB disk image whose test cases have known answers, without root: deleted NTFS files whose clusters are intact, reused or half reused, an EFS-flagged file, a FAT volume with data in its volume slack, and an NTFS volume left with only its backup boot sector. `tests/check_test_disk.py OUTDIR` runs `carve_all_win.py` on it and checks each case. The generator needs `sfdisk`, `mkntfs` and `ntfscp` (`ntfs-3g`), `mkfs.fat` and `mcopy` (`dosfstools`, `mtools`), and sleuthkit.

## Requirements

Debian or Ubuntu, with Python 3.10 or later (Ubuntu 22.04 and Debian 12 have it). Only Python's standard library is used. Install the tools with `sudo apt install <package>`.

- Carving modes: `sleuthkit`, `foremost`, `testdisk` (for PhotoRec). Optional: `scalpel`, `bulk-extractor`, `ent` (for the entropy map).
- Export mode: `sleuthkit`. Optional: `util-linux` (for `fallocate`, to store large zero-filled files sparse).
- Export image (`-I`): also `e2fsprogs`, installed on every Debian and Ubuntu system, and `udisks2` to mount the image, which desktop installs include.
- To view extended attributes: `attr` (for `getfattr`).

## Notes

- **Run as your normal user, not with sudo.** Root cannot read an affuse mount made by a normal user unless it was mounted with `-o allow_root`.
- **scalpel runs only on x86_64.** The Debian/Ubuntu ARM64 build exits without carving anything, so on ARM the script skips it and says so in the log and report. PhotoRec still finds KeePass databases there.
- **Make sure there is enough disk space.** Volume mode copies all of the volume's free space into `00_extracted/` while it carves (`-D` or `-A` remove it afterwards), and export mode copies every file on the volume, so `OUTDIR` needs room for them. Export mode warns if there is less free space than the size of the volume. Large exported files with long runs of zeros, such as `$UsnJrnl:$J`, are stored sparse. With `-I`, the image needs about as much space again as the export, until `-D` removes the exported folders; the script checks before building it and keeps the folders only if there is not enough room.
- **Export mode starts one `icat` and one `istat` per file**, in `-j` worker processes. Raise `-j` on machines with more cores.
- **Long file names are shortened to fit the output filesystem.** NTFS allows 255 characters, which can be more than the 255 bytes Linux allows, and an eCryptfs-encrypted home folder allows only 143 bytes. Such names end in `~L<n>` and are listed in `03_filesystem/shortened_names.tsv`. Put the output on a plain ext4, XFS or btrfs disk to keep them whole where possible.
- **A partition table can describe more than the image holds**, if the image is truncated or incomplete. `-A` then warns, processes only the sectors the image holds, and lists what lies past its end in the report's summary and disk layout.
- **The output must be on a Linux filesystem such as ext4, XFS or btrfs.** Export mode (and `-A`) checks the output folder first, and refuses a filesystem that ignores case in names (NTFS can hold names that differ only in case, which would overwrite each other) or that does not allow `:` in names (needed for alternate data streams), such as exFAT, NTFS or a macOS volume. It warns, and carries on, if the filesystem has no extended attributes or hard links.
- **Alternate data streams are exported as `<file>:<stream>`.** Windows does not allow `:` in file names, so move exports to Windows inside an archive, or as the `-I` image.
- **Carved files have no names or timestamps.** If a region turns out to hold a filesystem, export its files with export mode (`-E -p <start>`) before or alongside carving.
