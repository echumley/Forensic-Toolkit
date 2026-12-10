#!/usr/bin/env bash
#
# NAME
#   carve_all_win.sh - multi-tool file carving of a Windows (NTFS) disk image
#
# SYNOPSIS
#   carve_all_win.sh -i IMAGE -A [-o OUTDIR] [-e SHA256] [-b SECTOR_SIZE]
#                    [-j THREADS] [-S] [-B] [-C] [-I] [-D] [-v]
#   carve_all_win.sh -i IMAGE [-o OUTDIR] [-e SHA256] [-b SECTOR_SIZE]
#                    [-p OFFSET | -r START:COUNT [-X BE_DIR] [-F]]
#                    [-j THREADS] [-S] [-B] [-C] [-D] [-v]
#   carve_all_win.sh -i IMAGE -E [-p OFFSET] [-o OUTDIR] [-e SHA256]
#                    [-b SECTOR_SIZE] [-j THREADS] [-I] [-D] [-v]
#   carve_all_win.sh -h | -V
#
# DESCRIPTION
#   All mode (-A) does the whole disk in one run. It reads the partition
#   table with mmls and runs one step per target, each in its own folder,
#   carving steps under OUTDIR/carved/ and file exports under
#   OUTDIR/extracted/:
#   every NTFS, FAT and exFAT volume's free space is carved (volume mode)
#   and its files exported (export mode); every other filesystem sleuthkit
#   can read is exported; every partition without a filesystem and every
#   unallocated range is carved (region mode). A filesystem left in an
#   unallocated range, at its start or at a boot sector the region step
#   finds, is exported too, but not carved again. The exports run first, so
#   the files are there to work on while the carving runs.
#   The image is hashed once before the first step and once after the last;
#   bulk_extractor runs once, on the whole image, and the region steps
#   reuse its output. Nothing is stored twice: carving steps delete the data
#   they extracted once they succeed, -I keeps only export.img once it is
#   verified, and identical carved files across steps become hard links.
#   A failed step does not stop the others. The run's own
#   folder, OUTDIR/carve_all_run_<UTC timestamp>/, holds REPORT.txt, which
#   sums up every step, the log, and review_bundle.tar.gz with the reports,
#   logs and metadata of all the steps, without the recovered files.
#
#   Volume mode (default) carves the unallocated space of an NTFS, FAT or
#   exFAT volume. The largest NTFS partition is used unless -p is given.
#   Unallocated clusters are extracted with blkls and carved with foremost,
#   PhotoRec and scalpel; bulk_extractor runs on the whole image.
#
#   Region mode (-r) carves a sector range that belongs to no filesystem, such
#   as an "Unallocated" row in mmls output. The range is extracted with dd,
#   profiled by entropy in 256 MiB chunks, searched for leftover boot sectors
#   (NTFS, exFAT, FAT, BitLocker), then carved. A region that holds no data
#   (every byte 0x00, or one repeated fill byte) is not carved unless -F is
#   given. With -X, an earlier whole-image bulk_extractor run is filtered to
#   the region instead of scanning again.
#
#   Export mode (-E) does not carve. It exports every file of a volume with
#   icat, keeping names and folders: allocated files go to 01_allocated/, and
#   deleted files whose metadata still points at their data go to 02_deleted/.
#   NTFS system files ($MFT, $LogFile, ...) and alternate data streams are
#   included. Each file is hashed as it is read from the image and again
#   after it is written, and its size is checked against its metadata; the
#   results go to files.sha256 and 03_filesystem/metadata.tsv. metadata.tsv
#   also records every file's and folder's timestamps from istat at full
#   precision, and istat.txt keeps the full istat output. The copies get their
#   original modified and accessed times and are made read-only. fls writes a
#   bodyfile, and mactime turns it into a timeline. The largest NTFS volume is
#   used unless -p is given. With -p, any filesystem sleuthkit can read is
#   accepted, such as the FAT32 EFI partition.
#
#   In every mode the image is hashed before and after the run, every output
#   file is hashed into manifest.sha256, and REPORT.txt explains how to map
#   output files back to image offsets. The carving modes also list duplicate
#   carves. A file named INCOMPLETE stays in the output directory if the run
#   does not finish.
#
#   With -v, debug/ in the output directory holds what is needed to
#   troubleshoot a run: trace.log (every command, timestamped),
#   environment.txt, timings.tsv and each carver's console output. It is
#   not part of manifest.sha256, since the trace runs to the last line.
#
#   In the carving modes, the data the carvers read (unallocated clusters,
#   slack or the region) is kept in 00_extracted/ unless -D is given. It is a
#   copy of part of the image, and REPORT.txt has the commands to rebuild it
#   and its hash to check.
#
#   Run as a normal user, not root: root cannot read an affuse mount made by
#   another user unless it was mounted with -o allow_root.
#
# OPTIONS
#   -i IMAGE        evidence image (raw/dd, or an affuse .raw view); required
#   -o OUTDIR       output directory, which must be empty or absent
#                   (default: ./carve_<image>_<UTC timestamp>, or
#                   ./export_<image>_<UTC timestamp> with -E). With -A, the
#                   folder to put carved/, extracted/ and the run folder in;
#                   it may hold other things, but carved/ and extracted/
#                   must be empty or absent
#   -e SHA256       expected SHA-256 of the image, checked before the run
#   -b SECTOR_SIZE  bytes per sector: 512 (default) or 4096 for 4Kn disks
#   -p OFFSET       volume and export modes: start sector of the volume.
#                   Volume mode takes NTFS, FAT and exFAT (carve others
#                   with -r); export mode takes any filesystem sleuthkit
#                   can read
#   -A              all mode: carve and export every partition and
#                   unallocated range of the disk (see DESCRIPTION). -S, -B,
#                   -C and -I are passed to the steps they apply to
#   -E              export mode: export the volume's files instead of carving
#   -I              export mode: pack the export into export.img (ext4) with
#                   each file's original created, modified, accessed and MFT
#                   modified times, verify it, and mount it read-only with
#                   udisksctl
#   -r START:COUNT  region mode: sector range to carve, as listed by mmls
#   -X BE_DIR       region mode: filter this bulk_extractor output instead of
#                   running bulk_extractor again
#   -F              region mode: carve even if the region holds no data
#   -j THREADS      bulk_extractor threads, or export workers with -E
#                   (default: all CPUs)
#   -S              volume mode: also extract and carve file slack (foremost)
#   -B              skip bulk_extractor
#   -C              skip scalpel (always skipped on non-x86_64 machines)
#   -D              delete 00_extracted/ at the end, if the run succeeded
#                   and the image hash still matches. With -E -I: delete
#                   01_allocated/ and 02_deleted/ once export.img is verified
#                   and the image hash still matches. -A always does both
#   -v              verbose: also write debug/ in the output directory, with
#                   a timestamped trace of every command the script runs,
#                   the machine, tool and filesystem details, the time each
#                   step took and the carvers' console output
#   -h              show this help
#   -V              show the version
#
# EXIT STATUS
#   0    success
#   1    usage error, missing tool or failed step, or (export mode) an
#        exported file that could not be written or does not match the
#        image data
#   2    image hash mismatch (against -e, or changed during the run)
#   130  interrupted
#
# EXAMPLES
#   Everything: carve and export every partition and unallocated range,
#   with file slack, export images and debug output:
#     carve_all_win.sh -i evidence.raw -o case_out -A -S -I -v -e <sha256>
#
#   Carve the unallocated space of the largest NTFS volume:
#     carve_all_win.sh -i evidence.raw -o carving -e <sha256>
#
#   Carve the space after the last partition, reusing the bulk_extractor
#   output of the previous run:
#     carve_all_win.sh -i evidence.raw -o carving_tail -r <start>:<count> \
#         -X carving/04_bulk_extractor -e <sha256>
#
#   Export the allocated and deleted files of the volume at sector 1050624:
#     carve_all_win.sh -i evidence.raw -o files_c -E -p 1050624 -e <sha256>
#
# REQUIREMENTS
#   sleuthkit, foremost, testdisk (photorec), coreutils
#   Export mode needs only sleuthkit and coreutils; -I adds e2fsprogs and
#   perl, and udisksctl (udisks2) to mount the image.
#   Optional: scalpel, bulk-extractor, ent (entropy map); python3 (export
#   mode: decompresses WOF-compressed files, which sleuthkit reads as zeros)
#   scalpel runs only on x86_64: the Debian/Ubuntu ARM64 build exits without
#   carving anything, even with its stock configuration.

set -euo pipefail

readonly VERSION="1.3.0"
readonly CHUNK="${CHUNK_BYTES:-$((256 * 1024 * 1024))}"   # entropy map chunk size in bytes
readonly PHOTOREC_UNIT=512                                 # PhotoRec's f<N> names count 512-byte units
readonly EXPORT_CHUNK=200                                  # export mode: worklist entries per worker job
readonly HOLE_MIN=$((64 * 1024 * 1024))                    # export mode: sparsify written files from this size

IMAGE="" OUTBASE="" OFFSET="" EXPECTED="" REGION="" BE_EXISTING=""
THREADS="$(nproc 2>/dev/null || echo 4)"
SECTOR=512
DO_SLACK=0 DO_BE=1 DO_SCALPEL=1 FORCE=0 DO_DELETE=0 DO_EXPORT=0 DO_IMAGE=0
VERBOSE=0 DEBUG_DIR="" DO_ALL=0 NO_SCALPEL_ASKED=0
SELF="$(readlink -f "${BASH_SOURCE[0]}")"
# Set by an -A run for the steps it starts: the image hash it took, so the
# steps do not hash the 64 GiB image again. Not for use by hand.
PARENT_SHA="${CARVE_ALL_PARENT_SHA:-}"
ARGS=()            # the command line, for debug/environment.txt
HAVE_ENT=0 HAVE_SIGFIND=0 HAVE_MACTIME=0 HAVE_PY=0
NODATA=""         # set when a region holds no data, for the log and report
ARCH="$(uname -m)"
SCALPEL_NOTE=""    # why scalpel did not run, for the log and report
SKIPPED=()         # optional tools that are not installed
declare -A CARVE_FAILED=()   # output directories of carvers that exited non-zero

# ---------------------------------------------------------------- helpers

usage() {   # print the comment block at the top of this file
  local rc="${1:-1}"
  awk 'NR == 1 { next } !/^#/ { exit } { sub(/^# ?/, ""); print }' "$0" >&$(( rc ? 2 : 1 ))
  exit "$rc"
}

ts()   { date -u '+%F %T UTC'; }
info() { printf '%s INFO  %s\n' "$(date -u +%T)" "$*"; }
warn() { printf '%s WARN  %s\n' "$(date -u +%T)" "$*" >&2; }
die()  { printf '%s ERROR %s\n' "$(date -u +%T)" "$1" >&2; exit "${2:-1}"; }
have() { command -v "$1" >/dev/null 2>&1; }
sha()  { sha256sum "$1" | awk '{ print $1 }'; }
size() { stat -c %s "$1"; }
join_list() { local IFS=","; printf '%s' "$*" | sed 's/,/, /g'; }

tool_version() {   # first line of a tool's version output that matches $1
  local pattern="$1" out
  shift
  out="$("$@" 2>&1 || true)"
  grep -m1 -i -- "$pattern" <<< "$out" || echo unknown
}

vnum() {   # the first version number in a tool's output, e.g. 4.12.1
  local out v
  out="$("$@" 2>&1 || true)"
  v="$(grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)*' <<< "$out" | head -1 || true)"
  printf '%s' "${v:-unknown}"
}

tool_versions() {   # the versions of the tools this run can use, for the reports
  V_TSK="$(vnum mmls -V)" V_CORE="$(vnum sha256sum --version)"
  V_FM="" V_PR="" V_SC="" V_BE="" V_PERL="" V_E2FS="" V_UTIL="" V_DIFF="" V_PY=""
  if have foremost; then V_FM="$(vnum foremost -V)"; fi
  if have photorec; then V_PR="$(vnum photorec /version)"; fi
  if have scalpel; then V_SC="$(vnum scalpel -V)"; fi
  if have bulk_extractor; then V_BE="$(vnum bulk_extractor -V)"; fi
  if have perl; then V_PERL="$(vnum perl -e 'print "$^V\n"')"; fi
  if have mke2fs; then V_E2FS="$(vnum mke2fs -V)"; fi
  if have fallocate; then V_UTIL="$(vnum fallocate --version)"; fi
  if have cmp; then V_DIFF="$(vnum cmp --version)"; fi
  if have python3; then V_PY="$(vnum python3 --version)"; fi
}

debug() {   # with -v, a DEBUG line in the log
  if (( VERBOSE )); then printf '%s DEBUG %s\n' "$(date -u +%T)" "$*"; fi
}

tool_out() {   # where a tool's console output goes: debug/<name>.out with -v, else nowhere
  if (( VERBOSE )); then printf '%s/%s.out' "$DEBUG_DIR" "$1"; else printf '/dev/null'; fi
}

timed() {   # runs "$@"; with -v, logs how long it took and adds it to debug/timings.tsv
  local start=$SECONDS
  "$@"
  if (( VERBOSE )); then
    printf '%s\t%d\n' "$1" $(( SECONDS - start )) >> "$DEBUG_DIR/timings.tsv"
    debug "$1 took $(( SECONDS - start )) s."
  fi
}

on_signal() {
  warn "Interrupted. Output in ${OUTBASE:-the output directory} is incomplete."
  exit 130
}

# ---------------------------------------------------------------- setup

parse_args() {
  local opt
  while getopts ":i:o:p:e:r:X:j:b:ASBCDEFIvhV" opt; do
    case "$opt" in
      i) IMAGE="$OPTARG" ;;
      o) OUTBASE="$OPTARG" ;;
      p) OFFSET="$OPTARG" ;;
      e) EXPECTED="${OPTARG,,}" ;;
      r) REGION="$OPTARG" ;;
      X) BE_EXISTING="$OPTARG" ;;
      j) THREADS="$OPTARG" ;;
      b) SECTOR="$OPTARG" ;;
      A) DO_ALL=1 ;;
      S) DO_SLACK=1 ;;
      B) DO_BE=0 ;;
      C) DO_SCALPEL=0; NO_SCALPEL_ASKED=1 ;;
      D) DO_DELETE=1 ;;
      E) DO_EXPORT=1 ;;
      F) FORCE=1 ;;
      I) DO_IMAGE=1 ;;
      v) VERBOSE=1 ;;
      h) usage 0 ;;
      V) echo "carve_all_win.sh $VERSION"; exit 0 ;;
      :) warn "Option -$OPTARG needs a value."; usage 1 ;;
      *) warn "Unknown option -$OPTARG."; usage 1 ;;
    esac
  done
}

validate_args() {
  [[ -n "$IMAGE" ]] || usage 1
  [[ -r "$IMAGE" ]] || die "Cannot read image: $IMAGE (for an affuse mount, run without sudo)."
  if [[ $EUID -eq 0 ]]; then
    warn "Running as root. This fails on affuse mounts made by a normal user without allow_root."
  fi
  [[ "$SECTOR" =~ ^(512|1024|2048|4096)$ ]] || die "-b must be 512, 1024, 2048 or 4096."
  [[ "$THREADS" =~ ^[1-9][0-9]*$ ]] || die "-j must be a positive number."
  [[ -z "$OFFSET" || "$OFFSET" =~ ^[0-9]+$ ]] || die "-p must be a sector number."
  [[ -z "$EXPECTED" || "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || die "-e must be a 64-character SHA-256."

  MODE="volume"
  if (( DO_EXPORT )); then MODE="export"; fi
  if (( DO_ALL )); then
    if (( DO_EXPORT )) || [[ -n "$OFFSET$REGION" ]]; then
      die "-A works out the targets itself; do not combine it with -E, -p or -r."
    fi
    MODE="all"
    PARENT_SHA=""   # an -A run always hashes the image itself
  fi
  if [[ -n "$REGION" ]]; then
    [[ "$MODE" == "volume" ]] || die "Use either -E (export mode) or -r (region mode), not both."
    MODE="region"
    [[ -z "$OFFSET" ]] || die "Use either -p (volume mode) or -r (region mode), not both."
    [[ "$REGION" =~ ^([0-9]+):([0-9]+)$ ]] || die "-r must be START:COUNT in sectors."
    R_START=$((10#${BASH_REMATCH[1]}))
    R_COUNT=$((10#${BASH_REMATCH[2]}))
    (( R_COUNT > 0 )) || die "-r sector count must be greater than 0."
    R_BASE=$(( R_START * SECTOR ))
    R_LEN=$(( R_COUNT * SECTOR ))
    (( R_BASE + R_LEN <= $(size "$IMAGE") )) || die "Region runs past the end of the image."
    if [[ -n "$BE_EXISTING" && ! -d "$BE_EXISTING" ]]; then
      die "-X directory not found: $BE_EXISTING"
    fi
  else
    [[ -z "$BE_EXISTING" ]] || die "-X only applies to region mode (-r)."
    (( ! FORCE )) || die "-F only applies to region mode (-r)."
  fi
  if [[ "$MODE" != "export" && "$MODE" != "all" ]] && (( DO_IMAGE )); then die "-I only applies to export mode (-E) and -A."; fi
  if [[ "$MODE" == "export" ]] && (( DO_SLACK || ! DO_BE || ! DO_SCALPEL )); then
    die "-S, -B and -C only apply to the carving modes, not to export mode (-E)."
  fi
  if [[ "$MODE" == "export" ]] && (( DO_DELETE && ! DO_IMAGE )); then
    die "In export mode, -D needs -I: without the image, the exported folders are the only copy."
  fi
}

check_requirements() {
  local need=() missing=() t pkg

  case "$MODE" in
    volume) need=(foremost photorec mmls fsstat blkls blkcalc) ;;
    region) need=(foremost photorec dd) ;;
    export) need=(mmls fsstat fls icat istat) ;;
    all)    need=(foremost photorec mmls fsstat blkls blkcalc dd fls icat istat) ;;
  esac
  if (( DO_IMAGE )); then need+=(mke2fs debugfs e2fsck perl); fi
  for t in sha256sum "${need[@]}"; do
    case "$t" in
      foremost)     pkg="foremost" ;;
      photorec)     pkg="testdisk" ;;
      sha256sum|dd) pkg="coreutils" ;;
      mke2fs|debugfs|e2fsck) pkg="e2fsprogs" ;;
      perl)         pkg="perl" ;;
      *)            pkg="sleuthkit" ;;
    esac
    have "$t" || missing+=("$t ($pkg)")
  done
  if (( ${#missing[@]} )); then
    die "Missing required tools: $(join_list "${missing[@]}"). Package names are in parentheses."
  fi

  if [[ "$MODE" == "export" ]]; then
    if have mactime; then HAVE_MACTIME=1; else SKIPPED+=("mactime (timeline)"); fi
    if have python3; then HAVE_PY=1; else SKIPPED+=("python3 (decompressing WOF-compressed files)"); fi
    if (( DO_IMAGE )) && ! have udisksctl; then SKIPPED+=("udisksctl (mounting the image)"); fi
    return 0
  fi

  if (( ! DO_SCALPEL )); then
    SCALPEL_NOTE="skipped with -C"
  elif [[ "$ARCH" != "x86_64" ]]; then
    SCALPEL_NOTE="skipped on $ARCH; scalpel only works on x86_64"
    DO_SCALPEL=0
  elif ! have scalpel; then
    SKIPPED+=("scalpel"); SCALPEL_NOTE="skipped, not installed"
    DO_SCALPEL=0
  fi
  if (( DO_BE )) && [[ -z "$BE_EXISTING" ]] && ! have bulk_extractor; then
    SKIPPED+=("bulk_extractor"); DO_BE=0
  fi
  if [[ "$MODE" == "region" ]]; then
    if have ent; then HAVE_ENT=1; else SKIPPED+=("ent (entropy map)"); fi
    if have sigfind; then HAVE_SIGFIND=1; else SKIPPED+=("sigfind (boot sector search)"); fi
  fi
}

prepare_output() {
  IMAGE="$(readlink -f "$IMAGE")"
  IMG_NAME="$(basename "$IMAGE")"
  local prefix="carve" d
  if [[ "$MODE" == "export" ]]; then prefix="export"; fi
  if [[ "$MODE" == "all" ]]; then
    # -o is the parent folder, which may hold other work: carved/, extracted/
    # and this run's own folder go inside it.
    ALL_ROOT="${OUTBASE:-./all_${IMG_NAME%.*}_$(date -u +%Y%m%dT%H%M%SZ)}"
    for d in carved extracted; do
      if [[ -e "$ALL_ROOT/$d" && -n "$(ls -A "$ALL_ROOT/$d" 2>/dev/null)" ]]; then
        die "$ALL_ROOT/$d already holds output. Move it away, or give -A another -o."
      fi
    done
    mkdir -p "$ALL_ROOT/carved" "$ALL_ROOT/extracted"
    ALL_ROOT="$(readlink -f "$ALL_ROOT")"
    RUN_NAME="carve_all_run_$(date -u +%Y%m%dT%H%M%SZ)"
    OUTBASE="$ALL_ROOT/$RUN_NAME"
  fi
  OUTBASE="${OUTBASE:-./${prefix}_${IMG_NAME%.*}_$(date -u +%Y%m%dT%H%M%SZ)}"
  if [[ -e "$OUTBASE" && -n "$(ls -A "$OUTBASE" 2>/dev/null)" ]]; then
    die "Output directory exists and is not empty: $OUTBASE"
  fi
  mkdir -p "$OUTBASE"
  OUTBASE="$(readlink -f "$OUTBASE")"
  if [[ -n "$BE_EXISTING" ]]; then BE_EXISTING="$(readlink -f "$BE_EXISTING")"; fi

  WORK="$OUTBASE/00_extracted"
  OUT_FM="$OUTBASE/01_foremost"
  OUT_FM_SLACK="$OUTBASE/01b_foremost_slack"
  OUT_PR="$OUTBASE/02_photorec"
  OUT_SC="$OUTBASE/03_scalpel"
  OUT_BE="$OUTBASE/04_bulk_extractor"
  SIGDIR="$OUTBASE/05_sigfind"
  LOG="$OUTBASE/carve.log"
  REPORT="$OUTBASE/REPORT.txt"
  MANIFEST="$OUTBASE/manifest.sha256"
  DUPES="$OUTBASE/duplicates.txt"
  ENTMAP="$OUTBASE/entropy_map.tsv"
  BOOTSECT="$SIGDIR/boot_sectors.tsv"
  OUT_ALLOC="$OUTBASE/01_allocated"
  OUT_DEL="$OUTBASE/02_deleted"
  FSDIR="$OUTBASE/03_filesystem"
  BODYFILE="$FSDIR/bodyfile.txt"
  META="$FSDIR/metadata.tsv"
  EXPORT_ERRORS="$FSDIR/export_errors.tsv"
  SHORTENED="$FSDIR/shortened_names.tsv"
  FILE_HASHES="$OUTBASE/files.sha256"
  EXPORT_WORK="$OUTBASE/.export_work"
  IMG="$OUTBASE/export.img"
  if [[ "$MODE" == "volume" || "$MODE" == "region" ]]; then mkdir -p "$WORK"; fi
  echo "Started $(ts). Remove only after the run completes." > "$OUTBASE/INCOMPLETE"

  # tee ignores INT/TERM so an interrupted run still gets its last lines logged.
  exec {ORIG_OUT}>&1 {ORIG_ERR}>&2
  exec > >(trap '' INT TERM; exec tee -a "$LOG") 2>&1
  TEE_PID=$!
  if (( VERBOSE )); then start_debug; fi
}

start_debug() {   # -v: trace every command into debug/trace.log, and log failing commands
  DEBUG_DIR="$OUTBASE/debug"
  mkdir -p "$DEBUG_DIR"
  printf 'step\tseconds\n' > "$DEBUG_DIR/timings.tsv"
  exec {TRACE_FD}>> "$DEBUG_DIR/trace.log"
  BASH_XTRACEFD=$TRACE_FD
  # EPOCHREALTIME (bash 5) timestamps each traced command without starting a process.
  # shellcheck disable=SC2016   # expanded when each line is traced
  PS4='+ ${EPOCHREALTIME:-$SECONDS} ${FUNCNAME[0]:-main}:${LINENO}: '
  set -E   # functions and subshells inherit the ERR trap
  # shellcheck disable=SC2016   # expanded when the trap runs
  trap 'DEBUG_RC=$?; printf "%s DEBUG command failed with status %s at line %s: %s\n" "$(date -u +%T)" "$DEBUG_RC" "$LINENO" "$BASH_COMMAND" >&2' ERR
  set -x
}

env_section() {   # a titled section of debug/environment.txt; never fails
  printf '\n== %s\n' "$1"
  shift
  "$@" 2>&1 || printf '(exit status %s)\n' "$?"
}

write_environment() {   # -v: the machine, tools and filesystems, for troubleshooting a run
  local t
  {
    env_section "command line" printf '%q ' "$0" "${ARGS[@]}"
    echo
    env_section "script" sha256sum "$0"
    env_section "date" date -u
    env_section "kernel" uname -a
    env_section "os-release" cat /etc/os-release
    env_section "user" id
    env_section "bash" printf '%s\n' "$BASH_VERSION"
    env_section "awk" readlink -f "$(command -v awk)"
    env_section "awk version" bash -c 'awk -W version 2>&1 | head -1'
    env_section "perl" perl -e 'print "$^V\n"'
    env_section "python3" python3 --version
    # shellcheck disable=SC2016   # dpkg-query's own format fields
    env_section "packages" dpkg-query -W -f '${Package} ${Version}\n' sleuthkit foremost testdisk scalpel \
      bulk-extractor ent e2fsprogs udisks2 coreutils util-linux gawk mawk perl python3
    printf '\n== tools\n'
    for t in mmls fsstat fls icat istat ifind blkls blkcalc sigfind mactime foremost photorec scalpel \
             bulk_extractor ent mke2fs debugfs e2fsck udisksctl fallocate getfattr python3; do
      printf '%-15s %s\n' "$t" "$(command -v "$t" || echo 'not installed')"
    done
    env_section "foremost.conf" ls -l /etc/foremost.conf /usr/local/etc/foremost.conf
    env_section "CPUs" nproc
    env_section "memory" free -h
    env_section "limits" bash -c 'ulimit -a'
    env_section "locale" locale
    env_section "environment" bash -c 'env | grep -E "^(LANG|LC_|TZ|PATH|TMPDIR|CHUNK_BYTES)=" | sort'
    env_section "image" ls -l "$IMAGE"
    env_section "image filesystem" findmnt -T "$IMAGE"
    env_section "output filesystem" findmnt -T "$OUTBASE"
    env_section "output space" df -h "$OUTBASE"
    env_section "output NAME_MAX" getconf NAME_MAX "$OUTBASE"
    env_section "mmls" mmls -b "$SECTOR" "$IMAGE"
  } > "$DEBUG_DIR/environment.txt"
}

print_header() {
  case "$MODE" in
    export) echo "Forensic export started $(ts)" ;;
    all)    echo "Forensic carving and export of the whole disk started $(ts)" ;;
    *)      echo "Forensic carving started $(ts)" ;;
  esac
  echo "  Version  : carve_all_win.sh $VERSION"
  echo "  Mode     : $MODE"
  echo "  Examiner : ${SUDO_USER:-$(id -un)}@$(hostname)"
  echo "  Image    : $IMAGE ($(size "$IMAGE") bytes)"
  echo "  Sector   : $SECTOR bytes"
  echo "  Machine  : $ARCH"
  echo "  Output   : $OUTBASE"
  if [[ "$MODE" == "region" ]]; then
    echo "  Region   : sectors $R_START-$((R_START + R_COUNT - 1)), bytes $R_BASE-$((R_BASE + R_LEN - 1))"
  fi
  echo "  Tools    :"
  if have mmls; then echo "    sleuthkit      $(tool_version . mmls -V)"; fi
  if [[ "$MODE" != "export" ]]; then
    echo "    foremost       $(tool_version . foremost -V)"
    echo "    photorec       $(tool_version photorec photorec /version)"
    if (( DO_SCALPEL )); then
      echo "    scalpel        $(tool_version version scalpel -V)"
    else
      echo "    scalpel        $SCALPEL_NOTE"
    fi
    if (( DO_BE )) && [[ -z "$BE_EXISTING" ]]; then
      echo "    bulk_extractor $(tool_version . bulk_extractor -V)"
    fi
  fi
  if (( ${#SKIPPED[@]} )); then
    warn "Optional tools not installed, skipping: $(join_list "${SKIPPED[@]}")."
  fi
}

# ---------------------------------------------------------------- evidence hashing

hash_image_before() {
  if [[ -n "$PARENT_SHA" ]]; then
    [[ "$PARENT_SHA" =~ ^[0-9a-f]{64}$ ]] || die "CARVE_ALL_PARENT_SHA is not a SHA-256."
    PRE_SHA="$PARENT_SHA"
    EXPECT_RESULT="checked by the -A run that started this step"
    info "Image SHA-256 $PRE_SHA, taken by the -A run, which hashes the image before its first step and after its last."
    return 0
  fi
  info "Hashing the image before the run."
  PRE_SHA=$(sha "$IMAGE")
  info "SHA-256 $PRE_SHA"
  EXPECT_RESULT="not provided"
  if [[ -n "$EXPECTED" ]]; then
    [[ "$PRE_SHA" == "$EXPECTED" ]] || die "Image SHA-256 does not match the expected value $EXPECTED." 2
    EXPECT_RESULT="match"
    info "Matches the expected SHA-256."
  fi
}

hash_image_after() {
  if [[ -n "$PARENT_SHA" ]]; then
    INTEGRITY_OK=1
    INTEGRITY="checked by the -A run after its last step; see ../../${CARVE_ALL_PARENT_RUN:-carve_all_run_*}/REPORT.txt"
    return 0
  fi
  info "Hashing the image after the run."
  POST_SHA=$(sha "$IMAGE")
  if [[ "$PRE_SHA" == "$POST_SHA" ]]; then
    INTEGRITY_OK=1
    INTEGRITY="verified, image unchanged ($POST_SHA)"
    info "Integrity $INTEGRITY"
  else
    INTEGRITY_OK=0
    INTEGRITY="FAILED, image changed during the run (before $PRE_SHA, after $POST_SHA)"
    warn "Integrity $INTEGRITY"
  fi
}

# ---------------------------------------------------------------- volume mode

find_volume() {
  local start len s l best_len=0
  if [[ -z "$OFFSET" ]]; then
    info "Looking for the largest NTFS volume."
    while read -r start len; do
      s=$((10#$start)); l=$((10#$len))
      if [[ "$(fsstat -b "$SECTOR" -o "$s" -t "$IMAGE" 2>/dev/null || true)" == "ntfs" ]] && (( l > best_len )); then
        OFFSET=$s; best_len=$l
      fi
    done < <(mmls -b "$SECTOR" -a "$IMAGE" 2>/dev/null \
               | awk '$3 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ { print $3, $5 }' || true)

    if [[ -z "$OFFSET" ]]; then
      if [[ "$(fsstat -b "$SECTOR" -t "$IMAGE" 2>/dev/null || true)" == "ntfs" ]]; then
        OFFSET=0
      else
        die "No NTFS volume found. Give the partition start with -p, or check -b."
      fi
    fi
  fi

  local stat_out fs_sector
  stat_out="$(fsstat -b "$SECTOR" -o "$OFFSET" "$IMAGE" 2>/dev/null || true)"
  FSTYPE="$(fsstat -b "$SECTOR" -o "$OFFSET" -t "$IMAGE" 2>/dev/null || true)"
  # Volume mode maps carved offsets back to the image through sleuthkit's data
  # units, which it knows for NTFS (clusters) and FAT and exFAT (sectors).
  # Export mode only needs sleuthkit to read the filesystem.
  if [[ -z "$FSTYPE" ]] || [[ "$MODE" == "volume" && ! "$FSTYPE" =~ ^(ntfs|fat12|fat16|fat32|exfat)$ ]]; then
    local count region_hint
    count="$(partition_sectors "$OFFSET")"
    region_hint="-r $OFFSET:${count:-<sector count>}"
    if [[ -z "$FSTYPE" ]]; then
      die "No filesystem found at sector $OFFSET. Check -p and -b, or carve it as raw space with $region_hint."
    fi
    die "The volume at sector $OFFSET is $FSTYPE. Volume mode supports NTFS, FAT and exFAT; export its files with -E, or carve it with $region_hint."
  fi
  CLUSTER="$(awk -F': *' '/^(Cluster|Block) Size/ { print $2; exit }' <<< "$stat_out")"
  CLUSTER="${CLUSTER:-4096}"
  fs_sector="$(awk -F': *' '/^Sector Size/ { print $2; exit }' <<< "$stat_out")"
  if [[ -n "$fs_sector" && "$fs_sector" != "$SECTOR" ]]; then
    info "The volume uses $fs_sector-byte sectors; partition offsets in this run are in $SECTOR-byte units (-b)."
  fi
  # Size of the data units istat lists: sleuthkit addresses FAT and exFAT by
  # sector, and other filesystems by cluster or block.
  case "$FSTYPE" in
    fat*|exfat) UNIT="${fs_sector:-$SECTOR}" ;;
    *)          UNIT="$CLUSTER" ;;
  esac
  info "Volume at sector $OFFSET, $FSTYPE, $CLUSTER-byte clusters."
}

partition_sectors() {   # length in sectors of the mmls partition starting at sector $1, if any
  mmls -b "$SECTOR" "$IMAGE" 2>/dev/null \
    | awk -v s="$1" '$2 != "Meta" && $3 ~ /^[0-9]+$/ && $3 + 0 == s && $5 + 0 > 0 { print $5 + 0; exit }' || true
}

extract_unallocated() {
  TARGET="$WORK/unalloc.blkls"
  SLACK_SHA="not extracted"
  info "Extracting unallocated clusters with blkls ($(df -h --output=avail "$OUTBASE" | tail -1 | tr -d ' ') free)."
  blkls -b "$SECTOR" -o "$OFFSET" "$IMAGE" > "$TARGET"
  if (( DO_SLACK )); then
    SLACK="$WORK/slack.blkls"
    info "Extracting file slack with blkls -s."
    blkls -s -b "$SECTOR" -o "$OFFSET" "$IMAGE" > "$SLACK"
    SLACK_SHA=$(sha "$SLACK")
    info "slack.blkls is $(size "$SLACK") bytes, SHA-256 $SLACK_SHA."
  fi
  # foremost checks the start of every data unit: a cluster on NTFS, a sector on FAT and exFAT.
  FM_FLAGS=(-q -b "$UNIT")
}

# ---------------------------------------------------------------- export mode

export_files() {
  local sectors vol_bytes avail
  sectors="$(partition_sectors "$OFFSET")"
  if [[ -n "$sectors" ]]; then
    vol_bytes=$(( sectors * SECTOR ))
  else
    vol_bytes=$(( $(size "$IMAGE") - OFFSET * SECTOR ))
  fi
  avail=$(df --output=avail -B1 "$OUTBASE" | tail -1 | tr -d ' ')
  if (( avail < vol_bytes )); then
    warn "Only $avail bytes are free for a $vol_bytes-byte volume. The export fails if its files do not fit."
  fi

  mkdir -p "$FSDIR" "$OUT_ALLOC" "$OUT_DEL"
  fsstat -b "$SECTOR" -o "$OFFSET" "$IMAGE" > "$FSDIR/fsstat.txt" 2>&1 \
    || warn "fsstat exited non-zero; see $FSDIR/fsstat.txt."

  info "Listing every file and folder with fls."
  fls -b "$SECTOR" -o "$OFFSET" -r -m / "$IMAGE" > "$BODYFILE" \
    || warn "fls exited non-zero; bodyfile.txt may be incomplete."
  BODY_ENTRIES=$(wc -l < "$BODYFILE")
  BODY_DELETED=$(grep -c ' (deleted' "$BODYFILE" || true)
  info "bodyfile.txt has $BODY_ENTRIES entries, $BODY_DELETED of them deleted."

  TIMELINE_NOTE="not built (mactime not installed)"
  if (( HAVE_MACTIME )); then
    info "Building the timeline with mactime."
    # Newer perls warn about old syntax in sleuthkit's mactime; the warning is harmless.
    if TZ=UTC mactime -b "$BODYFILE" -d -y > "$FSDIR/timeline.csv" 2> >(grep -v '^Old package separator' >&2 || true); then
      TIMELINE_NOTE="03_filesystem/timeline.csv (UTC)"
    else
      warn "mactime exited non-zero; timeline.csv may be incomplete."
      TIMELINE_NOTE="03_filesystem/timeline.csv (UTC; mactime failed, may be incomplete)"
    fi
  fi

  info "Listing the entries to export with fls."
  fls -b "$SECTOR" -o "$OFFSET" -r -p "$IMAGE" > "$FSDIR/fls.txt" \
    || warn "fls exited non-zero; fls.txt may be incomplete."
  mkdir -p "$EXPORT_WORK"
  # Longest file name the output filesystem takes, in bytes: 255 on ext4, XFS
  # and btrfs, 143 in an eCryptfs-encrypted home folder.
  NAME_MAX=$(getconf NAME_MAX "$OUTBASE" 2>/dev/null || true)
  if [[ ! "$NAME_MAX" =~ ^[0-9]+$ ]] || (( NAME_MAX < 64 )); then NAME_MAX=255; fi
  printf 'fs_path\texport_path\n' > "$SHORTENED"
  : > "$EXPORT_WORK/links.tsv"
  build_worklist "$FSDIR/fls.txt" > "$EXPORT_WORK/worklist.tsv"
  N_SHORT=$(( $(wc -l < "$SHORTENED") - 1 ))
  if (( N_SHORT )); then
    warn "$N_SHORT names are longer than the $NAME_MAX bytes the output filesystem allows; they are exported shortened, as listed in $SHORTENED."
  else
    rm -f -- "$SHORTENED"
  fi

  run_export_workers
  link_hardlinks
  assemble_export
  # Every folder of the volume exists in the export, even with nothing exported into it.
  awk -F'\t' 'NR > 1 && $5 == "dir" && $2 != "" { print $2 }' "$META" \
    | ( cd "$OUTBASE" && xargs -r -d '\n' mkdir -p -- )
  apply_xattrs
  # Read-only copies; chmod changes only the change time, not the times set below.
  find "$OUT_ALLOC" "$OUT_DEL" -type f -exec chmod a-w {} +
  apply_folder_times
  rm -rf -- "$EXPORT_WORK"
  info "Exported $ALLOC_COUNT allocated and $DEL_COUNT deleted files: $N_VERIFIED verified, $N_SIZE size mismatches, $N_READERR read errors, $N_WRITEERR write errors, $N_FAILED failed."
  if (( N_DECOMP + N_DECERR + N_NODECOMP )); then
    info "WOF-compressed files: $N_DECOMP decompressed, $N_DECERR with errors, $N_NODECOMP not decompressed."
  fi
  if (( N_DECERR )); then warn "$N_DECERR WOF-compressed files could not be fully decompressed; the missing parts are zeros. See export_errors.tsv."; fi
  if (( N_NODECOMP )); then warn "python3 is not installed: $N_NODECOMP WOF-compressed files hold zeros. Their data is in the :WofCompressedData file next to each."; fi
  if (( N_PLACEHOLDER )); then warn "$N_PLACEHOLDER file(s) are placeholders whose content is not in this volume (cloud or WIMBoot files); see export_errors.tsv."; fi
  if (( N_WRITEERR )); then warn "$N_WRITEERR files could not be written to the output folder; see the write-error rows in metadata.tsv and export_errors.tsv."; fi
  if (( N_FAILED )); then warn "$N_FAILED exported files do not match the image data; see the FAILED rows in metadata.tsv."; fi
}

build_worklist() {   # fls -r -p output file $1; prints kind, state, address, filesystem path, destination, WOF stream
  # Bytes, not characters (LC_ALL=C): NAME_MAX counts bytes, and an NTFS name of
  # 255 UTF-16 units can take up to 765 bytes as UTF-8. Names longer than the
  # output filesystem allows are shortened and listed in $SHORTENED.
  # The file is read twice: first for the WofCompressedData streams, as fls
  # lists a file's streams after the file itself.
  LC_ALL=C awk -F'\t' -v OFS='\t' -v max="$NAME_MAX" -v shortlog="$SHORTENED" -v linklog="$EXPORT_WORK/links.tsv" '
    BEGIN { CONT = "[\200-\277]$"; LEAD = "[\300-\377]$"; nshort = 0 }
    # A file Windows compressed with WOF (Windows Overlay Filter) keeps its data
    # in this stream, and its own data stream is empty: remember the stream of
    # each MFT entry, so the file is exported decompressed from it.
    FNR == NR {
      if ($2 ~ /:WofCompressedData$/) {
        n = split($1, h, " "); a = h[n]; sub(/:$/, "", a)
        if (a !~ /\(realloc\)$/) { e = a; sub(/-.*/, "", e); wof[(h[2] == "*") ? "deleted" : "allocated", e] = a }
      }
      next
    }
    function fit(name, tag,   ext, base, room) {   # name with ~tag before its extension, cut to max bytes
      ext = ""; base = name
      if (match(name, /.\.[^.]+$/) && RLENGTH - 1 <= 16) { ext = substr(name, RSTART + 1); base = substr(name, 1, RSTART) }
      room = max - length(ext) - length(tag) - 1
      if (length(base) > room) {
        base = substr(base, 1, room)
        # Do not end inside a UTF-8 character: drop trailing continuation bytes and their lead byte.
        while (base ~ CONT) base = substr(base, 1, length(base) - 1)
        if (base ~ LEAD) base = substr(base, 1, length(base) - 1)
      }
      return base "~" tag ext
    }
    function short(path,   n, p, i, key, out) {   # path with each over-long name shortened, the same way every time
      if (length(path) <= max) return path
      n = split(path, p, "/")
      key = ""; out = ""
      for (i = 1; i <= n; i++) {
        key = (i == 1) ? p[i] : key "/" p[i]
        if (length(p[i]) > max) {
          if (!(key in alias)) {
            nshort++
            alias[key] = fit(p[i], "L" nshort)
            print key, (out == "" ? "" : out "/") alias[key] >> shortlog
          }
          p[i] = alias[key]
        }
        out = (i == 1) ? p[i] : out "/" p[i]
      }
      return out
    }
    {
      path = $2
      n = split($1, h, " ")
      addr = h[n]; sub(/:$/, "", addr)
      state = (h[2] == "*") ? "deleted" : "allocated"
      mtype = substr(h[1], 3, 1)
      e = addr; sub(/-.*/, "", e)
      w = ((state, e) in wof && wof[state, e] != addr) ? wof[state, e] : ""
      if (sub(/\(realloc\)$/, "", addr)) { print "reused", state, addr, path, ""; next }
      if (path == "$BadClus:$Bad")      { print "sparse", state, addr, path, ""; next }
      # $OrphanFiles is a virtual folder (type V) that holds only deleted files.
      tree = (state == "deleted" || mtype == "V") ? "02_deleted" : "01_allocated"
      # Shortened by path, not by tree, so an allocated folder gets the same
      # name under 01_allocated/ and 02_deleted/.
      dest = tree "/" short(path)
      if (mtype == "d" || mtype == "V") { print "dir", state, addr, path, dest; next }
      if (mtype != "r" && mtype != "v") { print "other", state, addr, path, ""; next }
      if (dest in seen) {   # a second entry with the same path: put its address before the extension
        dir = dest; sub(/[^\/]*$/, "", dir)
        name = substr(dest, length(dir) + 1)
        if (match(name, /.\.[^.]+$/)) dup = substr(name, 1, RSTART) "~" addr substr(name, RSTART + 1)
        else dup = name "~" addr
        if (length(dup) > max) dup = fit(name, addr)
        dest = dir dup
      }
      seen[dest] = 1
      # Another name of an MFT entry already listed (an NTFS hard link): the data
      # is read once, and this name becomes a hard link to that copy.
      if ((state, addr) in first) { print "link", state, addr, path, dest, first[state, addr], w >> linklog; next }
      first[state, addr] = dest
      print "file", state, addr, path, dest, w
    }' "$1" "$1"
}

# Turns istat output into "size|si_b|si_m|si_c|si_a|fn_b|fn_m|fn_c|fn_a|flags|secid":
# the size of the attribute in -v tid (or of the unnamed $DATA, or FAT's Size:),
# the $STANDARD_INFORMATION and first $FILE_NAME times (FAT: the directory
# entry times) as ISO 8601 UTC with istat's full precision, the file's flags
# (FAT: File Attributes) and its NTFS security ID.
read -r -d '' ISTAT_AWK <<'EOF' || true
function iso(v) {
  sub(/ \(UTC\)$/, "", v)
  if (v == "" || v ~ /^0000-00-00/) return ""
  sub(/ /, "T", v)
  return v "Z"
}
/^\$STANDARD_INFORMATION Attribute Values:/ { sec = "si"; next }
/^\$FILE_NAME Attribute Values:/            { sec = (fn++ ? "" : "fn"); next }
/^Directory Entry Times:/                   { sec = "si"; next }
/^(Attributes|Sectors|Direct Blocks):/      { sec = "" }
sec == "si" && /^Flags: / && flags == ""    { flags = substr($0, 8) }
sec == "si" && /^Security ID: /             { secid = $3 }
/^File Attributes: /                        { flags = substr($0, 18) }
sec != "" && index($0, ":\t") {
  label = substr($0, 1, index($0, ":\t") - 1)
  value = iso(substr($0, index($0, ":\t") + 2))
  if (label == "Created") t[sec "b"] = value
  else if (label == "File Modified" || label == "Written") t[sec "m"] = value
  else if (label == "MFT Modified") t[sec "c"] = value
  else if (label == "Accessed") t[sec "a"] = value
}
/^Type: / && size == "" && match($0, /size: [0-9]+/) {
  if (tid != "") want = index($0, "(" tid ")")
  else want = ($0 ~ /^Type: \$DATA \(128-[0-9]+\) +Name: N\/A /)
  if (want) size = substr($0, RSTART + 6, RLENGTH - 6)
}
/^Size: [0-9]+$/ && size == "" { size = substr($0, 7) }
END { printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", size, t["sib"], t["sim"], t["sic"], t["sia"], t["fnb"], t["fnm"], t["fnc"], t["fna"], flags, secid }
EOF
readonly ISTAT_AWK

# Writes onto every exported file and folder, as user.* extended attributes,
# the metadata Linux has no native field for: all timestamps, the original
# path, state, flags and hash, and where a download came from (its
# Zone.Identifier stream). The user.xdg.* names follow the freedesktop.org
# convention that file managers and browsers use. Arguments: metadata.tsv,
# output directory, image, image SHA-256, volume offset. Prints
# "<files> <folders> <failed> <with download source>"; errors go to stderr.
read -r -d '' XATTR_PL <<'EOF' || true
use strict; use warnings; use Fcntl; use POSIX ();
my ($meta, $out, $image, $image_sha, $offset) = @ARGV;
my $nr = eval { require "syscall.ph"; SYS_setxattr() };
$nr //= { x86_64 => 188, aarch64 => 5 }->{ (POSIX::uname())[4] };
defined $nr or die "no setxattr system call number for this machine\n";
my $noatime = eval { Fcntl::O_NOATIME() } || 0;
my $MAXV = 2048;   # keeps every file's attributes within ext4's 4 KiB limit

open(my $m, "<", $meta) or die "$meta: $!\n";
chomp(my $hdr = <$m>);
my @h = split /\t/, $hdr, -1;
my %c; @c{@h} = 0 .. $#h;
my @rows;
while (my $l = <$m>) { chomp $l; push @rows, [ split /\t/, $l, -1 ]; }
close $m;

# Download source: the Zone.Identifier stream exported next to its file.
my %zone;
for my $r (@rows) {
  next unless $r->[$c{type}] eq "file" && $r->[$c{export_path}] =~ /^(.*):Zone\.Identifier$/;
  my ($main, $p) = ($1, "$out/$r->[$c{export_path}]");
  my $fh;
  sysopen($fh, $p, O_RDONLY | $noatime) or sysopen($fh, $p, O_RDONLY) or next;
  sysread($fh, my $buf, 65536); close $fh;
  $buf =~ s/\0//g if defined $buf && $buf =~ s/^\xff\xfe//;   # UTF-16LE to ASCII
  my %z;
  for (split /\r?\n/, $buf // "") { $z{$1} = $2 if /^(ZoneId|HostUrl|ReferrerUrl)=(.*?)\r?$/ }
  $zone{$main} = \%z if %z;
}

# NTFS hard links: the other names a copy is stored under. A linked name shares
# the copy's inode, so it carries the same attributes.
my %others;
for my $r (@rows) {
  my $t = $r->[$c{hardlink_of}] // "";
  push @{ $others{$t} }, "\\" . ($r->[$c{fs_path}] =~ tr{/}{\\}r) if $t ne "";
}

my ($files, $dirs, $failed, $zones) = (0, 0, 0, 0);
sub setx {
  my ($path, $name, $value) = @_;
  return 1 if !defined $value || $value eq "";
  $value = substr($value, 0, $MAXV) . " [truncated]" if length $value > $MAXV;
  return 1 if syscall($nr, $path, $name, $value, length $value, 0) == 0;
  die "the output filesystem does not support user extended attributes\n" if $!{ENOTSUP} || $!{EOPNOTSUPP};
  print STDERR "$path\t$name\t$!\n";
  return 0;
}

for my $r (@rows) {
  my ($type, $rel, $state) = ($r->[$c{type}], $r->[$c{export_path}], $r->[$c{state}]);
  next unless ($type eq "file" || $type eq "dir") && $rel ne "";
  if (($r->[$c{hardlink_of}] // "") ne "") { $files++; next }
  my $winpath = "\\" . ($r->[$c{fs_path}] =~ tr{/}{\\}r);
  my %x = (
    "user.forensic.source_path"   => $winpath,
    "user.forensic.state"         => $state,
    "user.forensic.address"       => $r->[$c{address}],
    "user.forensic.flags"         => $r->[$c{flags}],
    "user.forensic.security_id"   => $r->[$c{security_id}],
    "user.forensic.image"         => $image,
    "user.forensic.image_sha256"  => $image_sha,
    "user.forensic.volume_offset" => $offset,
  );
  $x{"user.forensic.$_"} = $r->[$c{$_}] for qw(si_created si_modified si_mft_modified si_accessed
                                               fn_created fn_modified fn_mft_modified fn_accessed);
  if ($type eq "file") {
    $x{"user.forensic.sha256"} = $r->[$c{sha256_export}];
    $x{"user.forensic.verification"} = $r->[$c{status}];
  }
  $x{"user.xdg.comment"} = sprintf "%s %s %s (%s); created %s, modified %s, MFT modified %s (UTC)",
    ucfirst $state, ($type eq "dir" ? "folder" : "file"), $winpath, $r->[$c{address}],
    map { $r->[$c{$_}] || "unknown" } qw(si_created si_modified si_mft_modified);
  $x{"user.xdg.tags"} = "deleted" if $state eq "deleted";
  $x{"user.forensic.other_names"} = join("\n", @{ $others{$rel} }) if $others{$rel};
  if (my $z = $zone{$rel}) {
    $x{"user.xdg.origin.url"}   = $z->{HostUrl};
    $x{"user.xdg.referrer.url"} = $z->{ReferrerUrl};
    $x{"user.forensic.zone_id"} = $z->{ZoneId};
    $zones++;
  }
  # An allocated folder can also exist under 02_deleted/, holding deleted files.
  my @targets = ("$out/$rel");
  push @targets, "$out/02_deleted/$1" if $type eq "dir" && $state eq "allocated" && $rel =~ m{^01_allocated/(.*)};
  my $ok = 1;
  for my $p (grep { -e } @targets) {
    for my $n (sort keys %x) { $ok = 0 unless setx($p, $n, $x{$n}) }
  }
  if (!$ok) { $failed++ } elsif ($type eq "dir") { $dirs++ } else { $files++ }
}
print "$files $dirs $failed $zones\n";
EOF
readonly XATTR_PL

read -r -d '' WOF_PY <<'EOF' || true
# Decompresses a WOF (Windows Overlay Filter) compressed file: the content of
# its :WofCompressedData stream on stdin, the file's data on stdout.
# Arguments: algorithm (xpress4k, xpress8k, xpress16k, lzx, or auto) and the
# file's size in bytes. Chunks that cannot be decompressed are written as
# zeros; the exit status is then 3, with the reason on stderr.
import sys

CHUNK = {"xpress4k": 4096, "xpress8k": 8192, "xpress16k": 16384, "lzx": 32768}


class Bad(Exception):
    pass


def huff_table(lens, nsyms):
    """Canonical Huffman decode table, codes read MSB first: entry = sym << 5 | len, -1 = no code."""
    maxlen = max(lens[:nsyms]) if nsyms else 0
    if maxlen == 0:
        return None, 0
    size = 1 << maxlen
    table = [-1] * size
    pos = 0
    for ln in range(1, maxlen + 1):
        n = 1 << (maxlen - ln)
        for sym in range(nsyms):
            if lens[sym] == ln:
                if pos + n > size:
                    raise Bad("over-subscribed Huffman code")
                table[pos:pos + n] = [sym << 5 | ln] * n
                pos += n
    return table, maxlen


def copy_match(out, olen, off, mlen):
    start = olen - off
    if off >= mlen:
        out += out[start:start + mlen]
    else:
        seg = bytes(out[start:])
        out += (seg * (mlen // off + 1))[:mlen]


def xpress(src, ulen):
    """MS-XCA LZ77+Huffman ("XPRESS Huffman"), one chunk of at most 64 KiB."""
    n = len(src)
    if n < 260:
        raise Bad("chunk shorter than its Huffman table")
    lens = bytearray(512)
    for i in range(256):
        b = src[i]
        lens[2 * i] = b & 15
        lens[2 * i + 1] = b >> 4
    table, maxlen = huff_table(lens, 512)
    if table is None:
        raise Bad("empty Huffman code")
    shift = 32 - maxlen
    s = bytes(src) + bytes(8)
    out = bytearray()
    olen = 0
    nb = (s[256] | s[257] << 8) << 16 | s[258] | s[259] << 8
    pos = 260
    extra = 16
    while olen < ulen:
        e = table[nb >> shift]
        if e < 0:
            raise Bad("invalid Huffman code")
        ln = e & 31
        sym = e >> 5
        nb = (nb << ln) & 0xFFFFFFFF
        extra -= ln
        if extra < 0:
            nb |= (s[pos] | s[pos + 1] << 8) << -extra
            extra += 16
            pos += 2
        if sym < 256:
            out.append(sym)
            olen += 1
            continue
        sym -= 256
        mlen = sym & 15
        obits = sym >> 4
        if mlen == 15:
            mlen = s[pos]
            pos += 1
            if mlen == 255:
                mlen = s[pos] | s[pos + 1] << 8
                pos += 2
                if mlen < 15:
                    raise Bad("invalid match length")
                mlen -= 15
            mlen += 15
        mlen += 3
        off = (nb >> (32 - obits) if obits else 0) + (1 << obits)
        nb = (nb << obits) & 0xFFFFFFFF
        extra -= obits
        if extra < 0:
            nb |= (s[pos] | s[pos + 1] << 8) << -extra
            extra += 16
            pos += 2
        if off > olen:
            raise Bad("match before the start of the chunk")
        if olen + mlen > ulen:
            raise Bad("match past the end of the chunk")
        copy_match(out, olen, off, mlen)
        olen += mlen
        if pos > n + 4:
            raise Bad("ran past the end of the chunk")
    if pos > n + 4:
        raise Bad("ran past the end of the chunk")
    return out


# LZX as WIM and WOF use it (wimlib's lzx_decompress.c): 32 KiB window, each
# chunk on its own, E8 call translation with a 12000000-byte file size.
LZX_SLOTS = 30
LZX_MAIN = 256 + LZX_SLOTS * 8
LZX_LEN = 249
LZX_EXTRA = [0, 0, 0, 0] + [min((s - 2) >> 1, 17) for s in range(4, 50)]
LZX_BASE = []
_b = 0
for _s in range(50):
    LZX_BASE.append(_b)
    _b += 1 << LZX_EXTRA[_s]


class Bits:
    """wimlib's input_bitstream: 16-bit little-endian words, read MSB first, filled one word at a time."""

    def __init__(self, data):
        self.d = data
        self.p = 0
        self.buf = 0
        self.left = 0

    def ensure(self, n):
        while self.left < n:
            d, p = self.d, self.p
            if p + 1 < len(d):
                self.buf = (self.buf << 16) | d[p] | d[p + 1] << 8
                self.p = p + 2
                self.left += 16
            else:   # past the end: zeros, as wimlib does
                self.buf <<= 32 - self.left
                self.left = 32
                self.p = len(d) + 2

    def read(self, n):
        if n == 0:
            return 0
        self.ensure(n)
        self.left -= n
        v = self.buf >> self.left
        self.buf &= (1 << self.left) - 1
        return v

    def sym(self, tab, ensure):
        table, maxlen = tab
        if table is None:
            raise Bad("symbol from an empty Huffman code")
        self.ensure(ensure)
        if self.left >= maxlen:
            idx = self.buf >> (self.left - maxlen)
        else:
            idx = self.buf << (maxlen - self.left)
        e = table[idx]
        if e < 0:
            raise Bad("invalid Huffman code")
        ln = e & 31
        if ln > self.left:
            raise Bad("ran past the end of the chunk")
        self.left -= ln
        self.buf &= (1 << self.left) - 1
        return e >> 5

    def align(self):   # wimlib: bitstream_ensure_bits(is, 1); bitstream_align(is)
        self.ensure(1)
        self.buf = 0
        self.left = 0

    def raw(self, n):
        d, p = self.d, self.p
        if p + n > len(d):
            raise Bad("ran past the end of the chunk")
        self.p = p + n
        return d[p:p + n]


def lzx_lens(bits, lens, start, end):
    pre = [bits.read(4) for _ in range(20)]
    tab = huff_table(pre, 20)
    i = start
    while i < end:
        presym = bits.sym(tab, 15)
        if presym < 17:
            lens[i] = (lens[i] - presym) % 17
            i += 1
            continue
        if presym == 17:
            run, ln = 4 + bits.read(4), 0
        elif presym == 18:
            run, ln = 20 + bits.read(5), 0
        elif presym == 19:
            run = 4 + bits.read(1)
            ln = (lens[i] - bits.sym(tab, 15)) % 17
        else:
            raise Bad("invalid pretree symbol")
        for _ in range(min(run, end - i)):
            lens[i] = ln
            i += 1


def lzx(src, ulen):
    bits = Bits(bytes(src))
    main_lens = [0] * LZX_MAIN
    len_lens = [0] * LZX_LEN
    recent = [1, 1, 1]
    out = bytearray()
    olen = 0
    while olen < ulen:
        btype = bits.read(3)
        bsize = 32768 if bits.read(1) else bits.read(16)
        if bsize == 0 or bsize > ulen - olen:
            raise Bad("invalid block size")
        if btype == 3:   # uncompressed
            bits.align()
            r = bits.raw(12)
            recent = [int.from_bytes(r[k:k + 4], "little") for k in (0, 4, 8)]
            if 0 in recent:
                raise Bad("invalid recent offset")
            out += bits.raw(bsize)
            olen += bsize
            if bsize & 1:
                bits.p += 1
            continue
        if btype not in (1, 2):
            raise Bad("invalid block type")
        aligned = None
        if btype == 2:
            aligned = huff_table([bits.read(3) for _ in range(8)], 8)
        lzx_lens(bits, main_lens, 0, 256)
        lzx_lens(bits, main_lens, 256, LZX_MAIN)
        lzx_lens(bits, len_lens, 0, LZX_LEN)
        main = huff_table(main_lens, LZX_MAIN)
        lent = huff_table(len_lens, LZX_LEN)
        end = olen + bsize
        while olen < end:
            sym = bits.sym(main, 16)
            if sym < 256:
                out.append(sym)
                olen += 1
                continue
            sym -= 256
            mlen = sym & 7
            slot = sym >> 3
            if mlen == 7:
                mlen += bits.sym(lent, 16)
            mlen += 2
            if slot < 3:
                off = recent[slot]
                recent[slot] = recent[0]
                recent[0] = off
            else:
                nx = LZX_EXTRA[slot]
                off = LZX_BASE[slot]
                if aligned is not None and nx >= 3:
                    off += bits.read(nx - 3) << 3
                    off += bits.sym(aligned, 7)
                else:
                    off += bits.read(nx)
                off -= 2
                recent[2] = recent[1]
                recent[1] = recent[0]
                recent[0] = off
            if off > olen:
                raise Bad("match before the start of the chunk")
            if mlen > end - olen:
                raise Bad("match past the end of the block")
            copy_match(out, olen, off, mlen)
            olen += mlen
    # Undo the E8 (x86 CALL) translation.
    i, last = 0, ulen - 10
    while i < last:
        i = out.find(0xE8, i, last)
        if i < 0:
            break
        a = int.from_bytes(out[i + 1:i + 5], "little", signed=True)
        if 0 <= a < 12000000:
            out[i + 1:i + 5] = ((a - i) & 0xFFFFFFFF).to_bytes(4, "little")
        elif a < 0 and a >= -i:
            out[i + 1:i + 5] = ((a + 12000000) & 0xFFFFFFFF).to_bytes(4, "little")
        i += 5
    return out


def chunks(data, size, cs):
    """(start, end) of each chunk in the stream, after its chunk offset table."""
    n = (size + cs - 1) // cs
    esz = 8 if size > 0xFFFFFFFF else 4
    tbl = (n - 1) * esz if n else 0
    if len(data) < tbl:
        raise Bad("stream shorter than its chunk table")
    offs = [0]
    for i in range(n - 1):
        offs.append(int.from_bytes(data[i * esz:(i + 1) * esz], "little"))
    offs.append(len(data) - tbl)
    return [(tbl + offs[i], tbl + offs[i + 1]) for i in range(n)]


def chunk(data, a, b, ulen, algo):
    if b < a or b > len(data):
        raise Bad("chunk table entry out of range")
    c = data[a:b]
    if len(c) == ulen:   # stored uncompressed
        return c
    if len(c) > ulen:
        raise Bad("chunk larger than its data")
    d = lzx(c, ulen) if algo == "lzx" else xpress(c, ulen)
    if len(d) != ulen:
        raise Bad("wrong decompressed size")
    return d


def guess(data, size):
    """The algorithm whose chunk table is consistent and first chunk decompresses."""
    for algo in ("xpress4k", "xpress8k", "xpress16k", "lzx"):
        cs = CHUNK[algo]
        try:
            ch = chunks(data, size, cs)
            if any(b < a for a, b in ch):
                continue
            if ch:
                chunk(data, ch[0][0], ch[0][1], min(cs, size), algo)
            return algo
        except Bad:
            continue
    return None


def main():
    algo, size = sys.argv[1], int(sys.argv[2])
    data = sys.stdin.buffer.read()
    out = sys.stdout.buffer
    if algo == "auto":
        algo = guess(data, size)
        if algo is None:
            out.write(bytes(size))
            sys.stderr.write("no WOF algorithm fits the stream; written as zeros\n")
            return 3
    cs = CHUNK[algo]
    try:
        ch = chunks(data, size, cs)
    except Bad as e:
        out.write(bytes(size))
        sys.stderr.write("%s (%s); written as zeros\n" % (e, algo))
        return 3
    bad, first = 0, ""
    for i, (a, b) in enumerate(ch):
        ulen = min(cs, size - i * cs)
        try:
            d = chunk(data, a, b, ulen, algo)
        except (Bad, IndexError) as e:
            bad += 1
            if not first:
                first = "chunk %d: %s" % (i, e)
            d = bytes(ulen)
        out.write(d)
    if bad:
        sys.stderr.write("%d of %d chunks could not be decompressed (%s), written as zeros; first %s\n"
                         % (bad, len(ch), algo, first))
        return 3
    return 0


sys.exit(main())
EOF
readonly WOF_PY

apply_xattrs() {   # before the copies are made read-only: user.* attributes need write access
  local errs="$FSDIR/xattr_errors.tsv" result
  XATTR_NOTE="not set"
  N_XFILES=0 N_XDIRS=0 N_XFAILED=0 N_ZONES=0
  if ! have perl; then
    warn "perl not found: extended attributes not written. The metadata is only in metadata.tsv."
    XATTR_NOTE="not set (perl not installed)"
    return 0
  fi
  info "Writing metadata to extended attributes."
  if result=$(perl -e "$XATTR_PL" "$META" "$OUTBASE" "$IMAGE" "$PRE_SHA" "$OFFSET" 2> "$errs"); then
    read -r N_XFILES N_XDIRS N_XFAILED N_ZONES <<< "$result"
    XATTR_NOTE="set on $N_XFILES files and $N_XDIRS folders ($N_ZONES with a download source)"
    if (( N_XFAILED )); then
      XATTR_NOTE+="; failed on $N_XFAILED, see 03_filesystem/xattr_errors.tsv"
      warn "Extended attributes could not be set on $N_XFAILED entries; see $errs."
    fi
  else
    warn "Extended attributes not written: $(tail -1 "$errs"). The metadata is only in metadata.tsv."
    XATTR_NOTE="not set: $(tail -1 "$errs")"
  fi
  if [[ ! -s "$errs" ]]; then rm -f -- "$errs"; fi
}

reparse_point() {   # the first 24 bytes of MFT entry $1's $REPARSE_POINT attribute, as hex
  icat -b "$SECTOR" -o "$OFFSET" "$IMAGE" "$1-192" 2>/dev/null | od -An -tx1 -N24 -v | tr -d ' \n'
}

wof_algorithm() {   # the WOF compression of MFT entry $1, from its reparse point; "auto" if unreadable
  local rp
  rp=$(reparse_point "$1")
  # Tag 0x80000017 (WOF), provider 2 (a compressed file), then the algorithm.
  if [[ "${rp:0:8}" == 17000080 && "${rp:24:8}" == 02000000 ]]; then
    case "${rp:40:8}" in
      00000000) echo xpress4k; return ;;
      01000000) echo lzx; return ;;
      02000000) echo xpress8k; return ;;
      03000000) echo xpress16k; return ;;
    esac
  fi
  echo auto
}

placeholder_kind() {   # for a sparse reparse point file without a WOF stream: why its content is not in the volume, if it is not
  local rp
  rp=$(reparse_point "$1")
  case "$rp" in
    1a?00090*) echo "a cloud file (OneDrive or another sync client) whose content was not downloaded" ;;
    17000080????????????????01000000*) echo "a WIMBoot file whose content is in an external WIM file" ;;
    17000080????????????????02000000*) echo "a WOF-compressed file whose WofCompressedData stream is missing" ;;
  esac
}

export_chunk() {   # exports the entries of worklist chunk $1; runs in its own bash under xargs
  set -uo pipefail
  local chunk="$1" kind state addr fspath dest wof f st out tid rc_i rc_d rc_t rc_s algo why
  local status src dst wsize esize times si_b si_m si_c si_a fn_b fn_m fn_c fn_a flags secid
  local rows="$chunk.rows" ist="$chunk.istat" err="$chunk.err" e1="$chunk.e1" e2="$chunk.e2"
  : > "$rows"; : > "$ist"; : > "$err"
  while IFS=$'\t' read -r kind state addr fspath dest wof; do
    status="" src="" dst="" wsize="" esize="" times="" rc_d=0 why=""
    si_b="" si_m="" si_c="" si_a="" fn_b="" fn_m="" fn_c="" fn_a="" flags="" secid=""
    if [[ "$kind" == "file" || "$kind" == "dir" ]]; then
      st=$(TZ=UTC istat -b "$SECTOR" -o "$OFFSET" "$IMAGE" "$addr" 2>&1)
      printf '==== %s\t%s\n%s\n\n' "$addr" "$fspath" "$st" >> "$ist"
      tid=""
      if [[ "$addr" == *-* ]]; then tid="${addr#*-}"; fi
      IFS='|' read -r esize si_b si_m si_c si_a fn_b fn_m fn_c fn_a flags secid \
        < <(awk -v tid="$tid" "$ISTAT_AWK" <<< "$st")
    fi
    # No data attribute in its metadata, e.g. NTFS's reserved MFT entries 16-23 under $OrphanFiles.
    if [[ "$kind" == "file" && -z "$esize" ]]; then kind="nodata" dest=""; fi
    case "$kind" in
      file)
        f="$OUTBASE/$dest"
        [[ -d "${f%/*}" ]] || mkdir -p -- "${f%/*}" 2>> "$err"
        # Hash the data as it leaves the image, then hash the written copy.
        if [[ -n "$wof" ]] && (( HAVE_PY )); then
          # WOF-compressed: the data is decompressed from the WofCompressedData
          # stream and hashed as it leaves the decompressor.
          algo=$(wof_algorithm "${addr%%-*}")
          out=$(icat -b "$SECTOR" -o "$OFFSET" "$IMAGE" "$wof" 2> "$e1" | python3 -I -c "$WOF_PY" "$algo" "$esize" 2> "$e2" \
                | tee -- "$f" 2>> "$err" | sha256sum
                echo "${PIPESTATUS[*]}")
          src="${out%% *}"
          read -r rc_i rc_d rc_t rc_s <<< "${out##*$'\n'}"
          if [[ -s "$e2" ]]; then printf '%s\t%s\t%s\n' "$addr" "$fspath" "WOF $algo: $(tr '\n' ' ' < "$e2")" >> "$err"; fi
        else
          out=$(icat -b "$SECTOR" -o "$OFFSET" "$IMAGE" "$addr" 2> "$e1" | tee -- "$f" 2>> "$err" | sha256sum
                echo "${PIPESTATUS[*]}")
          src="${out%% *}"
          read -r rc_i rc_t rc_s <<< "${out##*$'\n'}"
          if [[ -z "$wof" && "$flags" == *Reparse\ Point* && "$flags" == *Sparse* ]]; then why=$(placeholder_kind "${addr%%-*}"); fi
        fi
        if [[ -s "$e1" ]]; then printf '%s\t%s\t%s\n' "$addr" "$fspath" "$(tr '\n' ' ' < "$e1")" >> "$err"; fi
        if [[ -f "$f" ]]; then
          wsize=$(stat -c %s -- "$f")
          # Large runs of zeros (sparse files such as $UsnJrnl:$J) become holes; the content is unchanged.
          if (( DIG_HOLES && wsize >= HOLE_MIN )); then fallocate --dig-holes -- "$f" 2>/dev/null || true; fi
          dst=$(sha256sum < "$f"); dst="${dst%% *}"
        fi
        if (( rc_t )) || [[ -z "$dst" ]]; then status="write-error"
        elif (( rc_s )) || [[ "$src" != "$dst" ]]; then status="FAILED"
        elif [[ -n "$wof" ]] && (( ! HAVE_PY )); then status="not-decompressed"
        elif [[ -n "$wof" ]] && (( rc_i || rc_d )); then status="decompress-error"
        elif (( rc_i )); then status="read-error"
        elif [[ "$esize" != "$wsize" ]]; then status="size-mismatch"
        elif [[ -n "$wof" ]]; then status="decompressed"
        elif [[ -n "$why" ]]; then
          status="placeholder"
          printf '%s\t%s\t%s\n' "$addr" "$fspath" "placeholder: $why; the copy holds zeros where the content is missing" >> "$err"
        else status="verified"
        fi
        times="none"
        if [[ -f "$f" && -n "$si_m" ]] && touch -c -m -d "$si_m" -- "$f" 2>> "$err"; then
          times="mtime"
          if [[ -n "$si_a" ]] && touch -c -a -d "$si_a" -- "$f" 2>> "$err"; then times="mtime,atime"; fi
        fi ;;
      dir)    status="folder" ;;
      nodata) status="not exported: no data attribute in its metadata" ;;
      reused) status="not exported: MFT entry reused by another file" ;;
      sparse) status="not exported: sparse, as large as the volume" ;;
      *)      status="not exported: not a regular file" ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n' \
      "$status" "$dest" "$addr" "$state" "$kind" "$esize" "$wsize" "$src" "$dst" "$times" \
      "$si_b" "$si_m" "$si_c" "$si_a" "$fn_b" "$fn_m" "$fn_c" "$fn_a" "$fspath" "$flags" "$secid" >> "$rows"
  done < "$chunk"
  rm -f -- "$e1" "$e2"
  # Chunks are handed out in order, so every twentieth one is about 5% more done.
  if (( 10#${chunk##*.} % EXPORT_STEP == 0 || 10#${chunk##*.} == 10#$EXPORT_CHUNKS )); then
    printf '%s INFO  exported chunk %s of %s (about %d%%)\n' "$(date -u +%T)" "${chunk##*.}" "$EXPORT_CHUNKS" \
      $(( (10#${chunk##*.} + 1) * 100 / (10#$EXPORT_CHUNKS + 1) ))
  fi
}

run_export_workers() {
  local entries
  entries=$(wc -l < "$EXPORT_WORK/worklist.tsv")
  ( cd "$EXPORT_WORK" && split -l "$EXPORT_CHUNK" -d -a 6 worklist.tsv chunk. )
  EXPORT_CHUNKS=$(printf '%06d' $(( (entries + EXPORT_CHUNK - 1) / EXPORT_CHUNK - 1 )))
  EXPORT_STEP=$(( (10#$EXPORT_CHUNKS + 20) / 20 ))
  info "Exporting $entries entries with icat and istat, $THREADS workers, chunks 000000-$EXPORT_CHUNKS."
  DIG_HOLES=0
  if have fallocate; then DIG_HOLES=1; fi
  export IMAGE SECTOR OFFSET OUTBASE ISTAT_AWK DIG_HOLES HOLE_MIN EXPORT_CHUNKS EXPORT_STEP WOF_PY HAVE_PY
  export -f export_chunk reparse_point wof_algorithm placeholder_kind
  # shellcheck disable=SC2016   # $1 is expanded by the worker's bash
  find "$EXPORT_WORK" -name 'chunk.??????' -print0 | sort -z \
    | xargs -0 -r -n 1 -P "$THREADS" bash -c 'export_chunk "$1"' _ \
    || warn "An export worker exited non-zero; check metadata.tsv for missing rows."
}

link_hardlinks() {   # the other names of files already exported: hard links to that copy, as on the volume
  local links="$EXPORT_WORK/links.tsv" fallback="$EXPORT_WORK/chunk.999999" kind state addr fspath dest target wof row
  N_LINKED=0
  : > "$EXPORT_WORK/links.rows"
  [[ -s "$links" ]] || return 0
  info "Linking $(wc -l < "$links") more names of files already exported (NTFS hard links), so their data is stored once."
  # For each link, the exported copy's row if it was written; otherwise the link is exported on its own.
  while IFS=$'\t' read -r kind state addr fspath dest target wof row; do
    if [[ "$wof" == - ]]; then wof=""; fi
    if [[ "$kind" == "ok" ]] && mkdir -p -- "$(dirname -- "$OUTBASE/$dest")" \
         && ln -- "$OUTBASE/$target" "$OUTBASE/$dest" 2>> "$EXPORT_WORK/links.err"; then
      printf '%s\n' "$row" >> "$EXPORT_WORK/links.rows"
      N_LINKED=$(( N_LINKED + 1 ))
    else
      printf 'file\t%s\t%s\t%s\t%s\t%s\n' "$state" "$addr" "$fspath" "$dest" "$wof" >> "$fallback"
    fi
  done < <(cat "$EXPORT_WORK"/chunk.??????.rows > "$EXPORT_WORK/exported.rows"
           awk -F'\t' -v OFS='\t' '
      FILENAME == ARGV[1] { if ($5 == "file" && $1 ~ /^(verified|size-mismatch|read-error|decompressed|decompress-error|not-decompressed|placeholder)$/) row[$2] = $0; next }
      {
        w = ($7 == "") ? "-" : $7   # read with a tab IFS joins empty fields: never leave one empty
        if (!($6 in row)) { print "fallback", $2, $3, $4, $5, $6, w, ""; next }
        n = split(row[$6], r, "\t")
        r[1] = "linked"; r[2] = $5; r[19] = $4; r[22] = $6
        line = r[1]; for (i = 2; i <= 22; i++) line = line "\t" r[i]
        print "ok", $2, $3, $4, $5, $6, w, line
      }' "$EXPORT_WORK/exported.rows" "$links")
  if [[ -s "$fallback" ]]; then
    warn "$(wc -l < "$fallback") names could not be linked to an exported copy; exporting them separately."
    EXPORT_CHUNKS=999999 bash -c 'export_chunk "$1"' _ "$fallback"
  fi
  if [[ ! -s "$EXPORT_WORK/links.err" ]]; then rm -f -- "$EXPORT_WORK/links.err"; fi
}

assemble_export() {   # joins the chunk outputs in worklist order and counts the results
  local c
  printf '%s\n' "status	export_path	address	state	type	size_metadata	size_written	sha256_image	sha256_export	times_applied	si_created	si_modified	si_mft_modified	si_accessed	fn_created	fn_modified	fn_mft_modified	fn_accessed	fs_path	flags	security_id	hardlink_of" > "$META"
  : > "$FSDIR/istat.txt"; : > "$EXPORT_ERRORS"
  for c in "$EXPORT_WORK"/chunk.??????; do
    [[ -f "$c.rows" ]] || { warn "No results for ${c##*/}; its entries are missing from metadata.tsv."; continue; }
    cat -- "$c.rows" >> "$META"
    cat -- "$c.istat" >> "$FSDIR/istat.txt"
    cat -- "$c.err" >> "$EXPORT_ERRORS"
  done
  cat -- "$EXPORT_WORK/links.rows" >> "$META"
  if [[ -f "$EXPORT_WORK/links.err" ]]; then cat -- "$EXPORT_WORK/links.err" >> "$EXPORT_ERRORS"; fi
  if [[ ! -s "$EXPORT_ERRORS" ]]; then rm -f -- "$EXPORT_ERRORS"; fi

  # sha256sum -c format, paths relative to the output directory.
  awk -F'\t' 'NR > 1 && $5 == "file" && $9 != "" { print $9 "  " $2 }' "$META" > "$FILE_HASHES"

  read -r ALLOC_COUNT ALLOC_BYTES DEL_COUNT DEL_BYTES N_FILES N_VERIFIED N_SIZE N_READERR N_FAILED \
          N_WRITEERR N_LINKED LINKED_BYTES N_MTIME N_DIRS N_REUSED N_SKIPPED \
          N_DECOMP N_DECERR N_NODECOMP N_PLACEHOLDER < <(awk -F'\t' '
    NR == 1 { next }
    $5 == "file" {
      files++
      if ($4 == "allocated") { ac++; ab += $7 } else { dc++; db += $7 }
      if ($1 == "verified") v++; else if ($1 == "size-mismatch") s++
      else if ($1 == "read-error") r++; else if ($1 == "FAILED") f++
      else if ($1 == "write-error") w++
      else if ($1 == "linked") { l++; lb += $7 }
      else if ($1 == "decompressed") dc2++; else if ($1 == "decompress-error") de++
      else if ($1 == "not-decompressed") nd++; else if ($1 == "placeholder") ph++
      if ($10 ~ /mtime/) m++
      next
    }
    $5 == "dir"    { dirs++; next }
    $5 == "reused" { reused++; next }
    { skipped++ }
    END { printf "%d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", ac, ab, dc, db, files, v, s, r, f, w, l, lb, m, dirs, reused, skipped, dc2, de, nd, ph }' "$META")
}

apply_folder_times() {   # after every file is written, since writing into a folder changes its times
  local dest state m a d set
  N_DIRTIMES=0
  info "Setting folder timestamps."
  while IFS=$'\037' read -r dest state m a; do
    set=0
    # An allocated folder can also exist under 02_deleted/, holding deleted files.
    for d in "$OUTBASE/$dest" "$OUTBASE/02_deleted/${dest#01_allocated/}"; do
      if [[ -d "$d" ]] && touch -c -m -d "$m" -- "$d"; then
        set=1
        if [[ -n "$a" ]]; then touch -c -a -d "$a" -- "$d" || true; fi
      fi
      [[ "$state" == "allocated" && "$dest" == 01_allocated/* ]] || break
    done
    N_DIRTIMES=$(( N_DIRTIMES + set ))
  done < <(awk -F'\t' -v OFS='\037' 'NR > 1 && $5 == "dir" && $12 != "" { print $2, $4, $12, $14 }' "$META")
}

# ---------------------------------------------------------------- export image (-I)

# Converts an ISO 8601 UTC time from metadata.tsv into ext4's encoding:
# (seconds, *_extra). ext4 holds 1901-12-13 to 2446-05-10, as signed 32-bit
# seconds plus two epoch bits stored next to the nanoseconds in *_extra.
# Times outside that range are clamped and counted in $clamped.
read -r -d '' TIME_PL <<'EOF' || true
use strict; use warnings; use Time::Local qw(timegm);
my ($MIN, $MAX) = (-2**31, 2**34 - 2**31 - 1);
our $clamped = 0;
sub enc {
  my ($y, $mo, $d, $h, $mi, $s, $f) = ($_[0] // "") =~ /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z$/ or return;
  my $sec = eval { timegm($s, $mi, $h, $d, $mo - 1, $y) } // ($y < 1970 ? $MIN - 1 : $MAX + 1);
  my $ns = substr(($f // "") . "000000000", 0, 9) + 0;
  if ($sec < $MIN || $sec > $MAX) { $sec = $sec < $MIN ? $MIN : $MAX; $ns = 0; $clamped++ }
  my $lo = $sec & 0xffffffff;
  $lo -= 2**32 if $lo >= 2**31;
  return ($sec, ($ns << 2) | ((($sec - $lo) / 2**32) & 3));
}
sub rows {   # metadata.tsv rows as hashes
  my $meta = shift;
  open(my $m, "<", $meta) or die "$meta: $!\n";
  chomp(my $hdr = <$m>);
  my @h = split /\t/, $hdr, -1;
  my @rows;
  while (my $l = <$m>) { chomp $l; my %r; @r{@h} = split /\t/, $l, -1; push @rows, \%r }
  return @rows;
}
sub targets {   # paths in the image that carry this row's metadata
  my $r = shift;
  return () unless ($r->{type} eq "file" || $r->{type} eq "dir") && $r->{export_path} ne "";
  my @p = ($r->{export_path});
  push @p, "02_deleted/$1" if $r->{type} eq "dir" && $r->{state} eq "allocated" && $r->{export_path} =~ m{^01_allocated/(.*)};
  return @p;
}
sub want {   # field => ISO time; FAT has no change time, so ctime falls back to modified
  my $r = shift;
  return (crtime => $r->{si_created}, mtime => $r->{si_modified}, atime => $r->{si_accessed},
          ctime => $r->{si_mft_modified} || $r->{si_modified});
}
EOF
readonly TIME_PL

# Maps every path in the image to its inode number with one debugfs run per
# folder depth (folders are addressed by inode, so no name is ever quoted),
# then sets each exported file's and folder's crtime, mtime, atime and ctime
# in one debugfs run. Arguments: image, metadata.tsv, scratch file. Prints
# "<entries stamped> <not found in the image> <times clamped> <debugfs errors>".
read -r -d '' STAMP_PL <<'EOF' || true
my ($img, $meta, $cmds) = @ARGV;
my %ino;
my @level = ([2, ""]);
while (@level) {
  open(my $c, ">", $cmds) or die "$cmds: $!\n";
  print $c "ls -p <$_->[0]>\n" for @level;
  close $c;
  my %rel = map { $_->[0] => $_->[1] } @level;
  my ($cur, @next);
  open(my $d, "-|", "debugfs", "-f", $cmds, $img) or die "debugfs: $!\n";
  while (my $l = <$d>) {
    chomp $l;
    if ($l =~ /^debugfs: ls -p <(\d+)>$/) { $cur = $1; next }
    next unless defined $cur && $l =~ m{^/(\d+)/(\d+)/\d+/\d+/(.*)/\d*/$};
    my ($i, $mode, $name) = ($1, $2, $3);
    next if $name eq "." || $name eq ".." || ($cur == 2 && $name eq "lost+found");
    my $path = $rel{$cur} eq "" ? $name : "$rel{$cur}/$name";
    $ino{$path} = $i;
    push @next, [$i, $path] if $mode =~ /^04/;
  }
  close $d;
  @level = @next;
}

my ($stamped, $missing) = (0, 0);
open(my $c, ">", $cmds) or die "$cmds: $!\n";
for my $r (rows($meta)) {
  my @p = targets($r) or next;
  my %t = want($r);
  my $found = 0;
  for my $i (grep { defined } map { $ino{$_} } @p) {
    $found = 1;
    for my $field (qw(crtime mtime atime ctime)) {
      my ($sec, $extra) = enc($t{$field}) or next;
      print $c "set_inode_field <$i> $field \@$sec\nset_inode_field <$i> ${field}_extra $extra\n";
    }
  }
  if ($found) { $stamped++ } else { $missing++; print STDERR "not in image\t$p[0]\n" }
}
close $c;

my $pid = open(my $e, "-|") // die "fork: $!\n";
if (!$pid) {
  open(STDERR, ">&", \*STDOUT); open(STDOUT, ">", "/dev/null");
  exec("debugfs", "-w", "-f", $cmds, $img) or die "debugfs: $!\n";
}
my @err = grep { !/^debugfs \d/ } <$e>;
close $e;
print STDERR @err;
print "$stamped $missing $main::clamped ", scalar(@err), "\n";
EOF
readonly STAMP_PL

# Compares the times the mounted image reports for every exported file and
# folder with metadata.tsv, and checks each carries its extended attributes.
# Arguments: mount point, metadata.tsv. Prints
# "<checked> <time mismatches> <missing> <without extended attributes>";
# details go to stderr.
read -r -d '' VERIFY_PL <<'EOF' || true
require "syscall.ph";
my ($mnt, $meta) = @ARGV;
my %got;
$ENV{VMNT} = $mnt;
open(my $s, "-|", 'cd "$VMNT" && find 01_allocated 02_deleted -mindepth 1 -print0 2>/dev/null '
                 . '| xargs -0 -r stat --printf "%n\t%.9W\t%.9Y\t%.9X\t%.9Z\n"') or die "stat: $!\n";
while (my $l = <$s>) { chomp $l; my ($n, @t) = split /\t/, $l; $got{$n} = \@t }
close $s;
sub ns {   # "-86399.876543300" or "1796754454.540646200" -> nanoseconds
  my ($sign, $i, $f) = ($_[0] // "") =~ /^(-?)(\d+)(?:\.(\d+))?$/ or return;
  my $v = $i * 1_000_000_000 + substr(($f // "") . "000000000", 0, 9);
  return $sign ? -$v : $v;
}
my ($checked, $bad, $missing, $noattr) = (0, 0, 0, 0);
my %col = (crtime => 0, mtime => 1, atime => 2, ctime => 3);
my $name = "user.forensic.source_path";
for my $r (rows($meta)) {
  for my $p (targets($r)) {
    next unless $got{$p} || $p eq $r->{export_path};
    $checked++;
    my $t = $got{$p} or do { $missing++; print STDERR "missing\t$p\n"; next };
    my %w = want($r);
    for my $f (sort keys %col) {
      my ($sec, $extra) = enc($w{$f}) or next;
      my $exp = $sec * 1_000_000_000 + ($extra >> 2);
      my $have = ns($t->[$col{$f}]);
      next if defined $have && $have == $exp;
      $bad++; print STDERR "time\t$p\t$f\texpected $sec.", sprintf("%09d", $extra >> 2), "\tgot $t->[$col{$f}]\n";
    }
    my $path = "$mnt/$p"; my $buf = "\0" x 4096;
    if (syscall(&SYS_getxattr, $path, $name, $buf, 4096) < 0) { $noattr++; print STDERR "no xattrs\t$p\n" }
  }
}
print "$checked $bad $missing $noattr\n";
EOF
readonly VERIFY_PL

image_label() {   # ext4 labels hold 16 bytes; the label names the mount point
  printf '%s' "$(basename "$OUTBASE")" | tr -c 'A-Za-z0-9_.-' '_' | cut -c1-16
}

export_image() {
  local files dirs data extra entries inodes bytes avail stage="$OUTBASE/.image_root" result fsck_out errs="$FSDIR/image_errors.txt"
  IMAGE_NOTE="" IMG_SHA="" MOUNT_NOTE="not mounted" LOOPDEV="" MOUNTPOINT="" IMG_VERIFIED=0
  STAGING_NOTE="kept in 01_allocated/ and 02_deleted/ (use -D to remove them once the image is verified)"

  # Size: file data in 4 KiB blocks, plus per entry one block for folder or
  # extended attributes and a 1 KiB inode, plus the metadata files, plus 10%.
  read -r files dirs data < <(awk -F'\t' '
      NR > 1 && $5 == "file" && $2 != "" { f++; d += int(($7 + 4095) / 4096) * 4096 }
      NR > 1 && $5 == "dir" { g++ }
      END { printf "%d %d %d\n", f, g, d }' "$META")
  extra=$(du -sb "$FSDIR" "$FILE_HASHES" | awk '{ s += $1 } END { print s }')
  entries=$(( files + 2 * dirs + 1000 ))
  inodes=$(( entries + entries / 10 ))
  bytes=$(( (data + extra + entries * 8192 + inodes * 1024) * 11 / 10 + 64 * 1024 * 1024 ))
  avail=$(df --output=avail -B1 "$OUTBASE" | tail -1 | tr -d ' ')
  if (( avail < bytes )); then
    warn "Not enough free space for the image ($bytes bytes needed, $avail free); keeping the exported folders only."
    IMAGE_NOTE="not built: $bytes bytes needed, $avail free"
    return 0
  fi

  info "Building export.img (ext4, up to $bytes bytes) from the exported files."
  mkdir -p "$stage"
  mv -- "$OUT_ALLOC" "$OUT_DEL" "$stage/"
  cp -a -- "$FSDIR" "$FILE_HASHES" "$stage/"
  if ! mke2fs -q -t ext4 -b 4096 -I 1024 -O ^has_journal -m 0 -N "$inodes" -L "$(image_label)" \
         -E "root_owner=$(id -u):$(id -g)" -d "$stage" "$IMG" "$(( bytes / 1024 ))k" 2> "$errs"; then
    warn "mke2fs failed: $(tail -1 "$errs"). Keeping the exported folders only."
    IMAGE_NOTE="not built: mke2fs failed, see 03_filesystem/image_errors.txt"
    mv -- "$stage/01_allocated" "$stage/02_deleted" "$OUTBASE/"; rm -rf -- "$stage" "$IMG"
    return 0
  fi
  mv -- "$stage/01_allocated" "$stage/02_deleted" "$OUTBASE/"
  rm -rf -- "$stage"

  info "Setting the original timestamps in the image with debugfs."
  result=$(perl -e "$TIME_PL$STAMP_PL" "$IMG" "$META" "$EXPORT_WORK.cmds" 2> "$EXPORT_WORK.stamp_err")
  # Every debugfs run prints its version line; keep only real messages.
  grep -v '^debugfs [0-9]' "$EXPORT_WORK.stamp_err" >> "$errs" || true
  rm -f -- "$EXPORT_WORK.cmds" "$EXPORT_WORK.stamp_err"
  read -r N_STAMPED N_UNSTAMPED N_CLAMPED N_DBERR <<< "${result:-0 0 0 1}"
  # e2fsck's report is kept only when it finds errors.
  if ! fsck_out=$(e2fsck -fn "$IMG" 2>&1); then
    printf '%s\n' "$fsck_out" >> "$errs"
    warn "e2fsck reports errors in export.img; it was removed. See 03_filesystem/image_errors.txt."
    IMAGE_NOTE="not built: e2fsck found errors after stamping, see 03_filesystem/image_errors.txt"
    rm -f -- "$IMG"
    return 0
  fi
  if [[ ! -s "$errs" ]]; then rm -f -- "$errs"; fi
  IMG_SHA=$(sha "$IMG")
  IMAGE_NOTE="export.img, $(size "$IMG") bytes, SHA-256 $IMG_SHA; e2fsck clean"
  info "export.img: SHA-256 $IMG_SHA. Times set on $N_STAMPED entries ($N_UNSTAMPED not found, $N_CLAMPED clamped, $N_DBERR debugfs errors)."
  if (( N_UNSTAMPED || N_DBERR )); then warn "Some times could not be set in the image; see $errs."; fi

  if mount_image; then verify_image; fi
}

remove_exported_folders() {   # -E -I -D: after the final evidence hash, before the manifest
  if [[ "$MODE" != "export" ]] || (( ! DO_IMAGE || ! DO_DELETE )) || [[ -z "${IMG_SHA:-}" ]]; then return 0; fi
  if (( ! IMG_VERIFIED )); then
    warn "Keeping 01_allocated/ and 02_deleted/ (-D ignored) because export.img was not verified through a mount."
    STAGING_NOTE="kept in 01_allocated/ and 02_deleted/; -D was ignored because the image was not verified through a mount"
  elif (( ! INTEGRITY_OK )); then
    warn "Keeping 01_allocated/ and 02_deleted/ (-D ignored) because the evidence image hash changed during the run."
    STAGING_NOTE="kept in 01_allocated/ and 02_deleted/; -D was ignored because the evidence image hash changed"
  else
    info "Deleting 01_allocated/ and 02_deleted/ (-D); the verified export.img holds them."
    if rm -rf -- "$OUT_ALLOC" "$OUT_DEL"; then
      STAGING_NOTE="deleted (-D); the verified image holds them"
    else
      warn "Could not fully delete the exported folders."
      STAGING_NOTE="deletion with -D failed; check 01_allocated/ and 02_deleted/"
    fi
  fi
}

mount_image() {   # read-only loop device and mount through udisks; sets LOOPDEV and MOUNTPOINT
  local out i
  if ! have udisksctl; then
    MOUNT_NOTE="not mounted: udisksctl is not installed"
    warn "udisksctl not found; export.img was not mounted. See the README to mount it."
    return 1
  fi
  if ! out=$(udisksctl loop-setup -r -f "$IMG" 2>&1); then
    MOUNT_NOTE="not mounted: udisksctl loop-setup failed: $out"
    warn "Could not attach export.img with udisksctl: $out"
    return 1
  fi
  LOOPDEV=$(grep -o '/dev/loop[0-9]*' <<< "$out" | head -1)
  # A desktop may mount the new device itself, with its default options:
  # give it a moment, then remount with ours.
  for i in 1 2 3; do
    if findmnt -n -S "$LOOPDEV" > /dev/null; then udisksctl unmount -b "$LOOPDEV" > /dev/null 2>&1 || true; break; fi
    sleep 1
  done
  if ! out=$(udisksctl mount -b "$LOOPDEV" -o ro,noexec,nosuid,nodev 2>&1); then
    warn "udisksctl refused the mount options ($out); mounting with its defaults."
    if ! out=$(udisksctl mount -b "$LOOPDEV" 2>&1); then
      MOUNT_NOTE="not mounted: $out (loop device $LOOPDEV released)"
      warn "Could not mount export.img: $out"
      udisksctl loop-delete -b "$LOOPDEV" > /dev/null 2>&1 || true
      LOOPDEV=""
      return 1
    fi
  fi
  MOUNTPOINT=$(findmnt -n -o TARGET -S "$LOOPDEV" | head -1)
  MOUNT_NOTE="mounted read-only at $MOUNTPOINT from $LOOPDEV ($(findmnt -n -o OPTIONS -S "$LOOPDEV" | head -1))"
  info "export.img is $MOUNT_NOTE."
}

verify_image() {   # needs MOUNTPOINT; sets IMG_VERIFIED
  local errs="$FSDIR/image_verify_errors.txt" result bad
  IMG_VERIFIED=0
  info "Verifying the mounted image: file hashes, timestamps, extended attributes."
  if ( cd "$MOUNTPOINT" && sha256sum -c --quiet files.sha256 ) > "$errs" 2>&1; then bad=0; else bad=$(grep -c 'FAILED' "$errs" || true); bad=${bad:-1}; fi
  result=$(perl -e "$TIME_PL$VERIFY_PL" "$MOUNTPOINT" "$META" 2>> "$errs")
  read -r N_VCHECKED N_VTIME N_VMISSING N_VNOATTR <<< "${result:-0 1 0 0}"
  N_VHASH=$bad
  if (( N_VHASH == 0 && N_VTIME == 0 && N_VMISSING == 0 && N_VNOATTR == 0 )); then
    IMG_VERIFIED=1
    rm -f -- "$errs"
    info "Image verified: $N_VCHECKED entries, all hashes, times and extended attributes match."
  else
    warn "Image verification found problems: $N_VHASH hash, $N_VTIME time, $N_VMISSING missing, $N_VNOATTR without extended attributes. See $errs."
  fi
}

# ---------------------------------------------------------------- region mode

extract_region() {
  local avail got
  TARGET="$WORK/region_${R_START}_${R_COUNT}.raw"
  avail=$(df --output=avail -B1 "$OUTBASE" | tail -1 | tr -d ' ')
  (( avail > R_LEN )) || die "Not enough free space: the region needs $R_LEN bytes, $avail are available."
  info "Extracting the region with dd ($R_LEN bytes from byte $R_BASE)."
  dd if="$IMAGE" of="$TARGET" bs=1M iflag=skip_bytes,count_bytes skip="$R_BASE" count="$R_LEN" status=progress
  got=$(size "$TARGET")
  (( got == R_LEN )) || die "Extracted $got bytes, expected $R_LEN."
  FM_FLAGS=(-q -b "$SECTOR")   # no filesystem, so check every sector boundary
}

read_chunk() {   # bytes [$1, $1 + $2) of the carving target
  dd if="$TARGET" bs=1M iflag=skip_bytes,count_bytes skip="$1" count="$2" status=none
}

fill_byte() {   # prints 0xNN if every byte in [$1, $1 + $2) is that one value
  local first
  first=$(read_chunk "$1" 1 | od -An -tu1 | tr -d ' \n')
  [[ -n "$first" ]] || return 0
  if cmp -s -n "$2" <(read_chunk "$1" "$2") \
       <(head -c "$2" /dev/zero | tr '\0' "\\$(printf '%03o' "$first")"); then
    printf '0x%02x' "$first"
  fi
}

entropy_map() {
  local n i off len e class fill s1 s2 fills
  if (( ! HAVE_ENT )); then
    ENT_SUMMARY="    not run (ent not installed)"
    return 0
  fi

  info "Building the entropy map in $(( CHUNK / 1024 / 1024 )) MiB chunks."
  printf 'chunk\timg_sector_start\timg_sector_end\tbytes\tentropy\tclass\n' > "$ENTMAP"
  n=$(( (R_LEN + CHUNK - 1) / CHUNK ))
  for (( i = 0; i < n; i++ )); do
    off=$(( i * CHUNK )); len=$CHUNK
    if (( off + len > R_LEN )); then len=$(( R_LEN - off )); fi
    e=$(read_chunk "$off" "$len" | ent -t | awk -F, 'NR == 2 { print $3 }')
    # Low entropy is not the same as empty: under 0.01 bits per byte can still
    # hide tens of KiB of data in a large chunk. Only a chunk whose bytes are
    # all one value holds nothing to carve; anything else low is "sparse".
    if awk -v e="$e" 'BEGIN { exit !(e < 0.01) }'; then
      fill=$(fill_byte "$off" "$len")
      case "$fill" in
        0x00) class="zero" ;;
        "")   class="sparse" ;;
        *)    class="fill $fill" ;;
      esac
    elif awk -v e="$e" 'BEGIN { exit !(e > 7.99) }'; then
      class="high-entropy"
    else
      class="data"
    fi
    s1=$(( R_START + off / SECTOR ))
    s2=$(( R_START + (off + len) / SECTOR - 1 ))
    printf '%d\t%d\t%d\t%d\t%s\t%s\n' "$i" "$s1" "$s2" "$len" "$e" "$class" >> "$ENTMAP"
    printf '    chunk %3d  sectors %d-%d  entropy %s  %s\n' "$i" "$s1" "$s2" "$e" "$class"
  done

  # Collapse consecutive chunks of the same class into one line each.
  ENT_SUMMARY=$(awk -F'\t' '
      NR > 1 {
        if ($6 != c) {
          if (c != "") printf "    %-13s sectors %d-%d (%d chunks)\n", c, s, e, n
          c = $6; s = $2; n = 0
        }
        e = $3; n++
      }
      END { if (c != "") printf "    %-13s sectors %d-%d (%d chunks)\n", c, s, e, n }' "$ENTMAP")
  echo "$ENT_SUMMARY"

  # No data at all: every chunk is zeros or one repeated fill byte.
  if ! awk -F'\t' 'NR > 1 && $6 != "zero" && $6 !~ /^fill / { found = 1 } END { exit !found }' "$ENTMAP"; then
    fills=$(awk -F'\t' 'NR > 1 { v = ($6 == "zero") ? "0x00" : substr($6, 6); if (!(v in seen)) { seen[v]; out = out (out ? ", " : "") v } } END { print out }' "$ENTMAP")
    if [[ "$fills" == *,* ]]; then
      NODATA="the region holds no data: each chunk is one repeated byte ($fills)"
    else
      NODATA="the region holds no data: every byte is $fills"
    fi
    if (( FORCE )); then
      warn "${NODATA^}. Carving anyway because of -F."
    else
      info "${NODATA^}, so carving is skipped. Use -F to carve anyway."
      SKIP_CARVING=1
    fi
  fi
}

boot_sector_type() {   # classify the 0x55AA sector at region sector $1 by its ID fields
  local raw
  raw=$(dd if="$TARGET" bs=90 count=1 iflag=skip_bytes skip=$(( $1 * SECTOR )) status=none \
          | LC_ALL=C tr -c '[:print:]' '.')
  case "${raw:3:8}" in
    "NTFS    ") echo "NTFS"; return ;;
    "EXFAT   ") echo "exFAT"; return ;;
    "-FVE-FS-") echo "BitLocker"; return ;;
  esac
  if [[ "${raw:82:5}" == "FAT32" ]]; then echo "FAT32"
  elif [[ "${raw:54:3}" == "FAT" ]]; then echo "FAT12/16"
  else echo "other"
  fi
}

find_boot_sectors() {
  local blk type
  if (( ! HAVE_SIGFIND || SKIP_CARVING )); then return 0; fi
  info "Searching for leftover boot sectors."
  mkdir -p "$SIGDIR"
  # sleuthkit's ntfs and fat templates are the same test (0x55AA at byte 510),
  # so search once and identify each hit from the sector's own ID fields.
  sigfind -b "$SECTOR" -t ntfs "$TARGET" > "$SIGDIR/sigfind_55aa.txt" 2>&1 || true
  printf 'region_sector\timage_sector\ttype\n' > "$BOOTSECT"
  while read -r blk; do
    type=$(boot_sector_type "$blk")
    printf '%d\t%d\t%s\n' "$blk" $(( R_START + blk )) "$type" >> "$BOOTSECT"
  done < <(awk '/^Block: [0-9]+/ { print $2 }' "$SIGDIR/sigfind_55aa.txt")
}

# ---------------------------------------------------------------- carving

write_scalpel_conf() {
  cat > "$1" <<'EOF'
# ext  case  max_size  header  [footer]     (\s = space, \xNN = hex byte)
# KeePass databases (2.x .kdbx, 1.x .kdb); no footer, databases are small
kdbx  y  10000000  \x03\xd9\xa2\x9a\x67\xfb\x4b\xb5
kdb   y  10000000  \x03\xd9\xa2\x9a\x65\xfb\x4b\xb5

# Private keys (text, with real footers)
sshkey  y  20000   -----BEGIN\sOPENSSH\sPRIVATE\sKEY-----   -----END\sOPENSSH\sPRIVATE\sKEY-----
rsakey  y  20000   -----BEGIN\sRSA\sPRIVATE\sKEY-----       -----END\sRSA\sPRIVATE\sKEY-----
pkcs8   y  20000   -----BEGIN\sPRIVATE\sKEY-----            -----END\sPRIVATE\sKEY-----
encpk   y  20000   -----BEGIN\sENCRYPTED\sPRIVATE\sKEY----- -----END\sENCRYPTED\sPRIVATE\sKEY-----
pgpkey  y  200000  -----BEGIN\sPGP\sPRIVATE\sKEY\sBLOCK----- -----END\sPGP\sPRIVATE\sKEY\sBLOCK-----

# BitLocker volume boot sector ("-FVE-FS-"); an indicator only, 8 KiB is carved
bitlocker  y  8192  \xeb\x58\x90-FVE-FS-
EOF
}

carver_failed() {   # tool name, its output directory, its own log or audit file
  CARVE_FAILED["$2"]=1
  if [[ -s "$3" ]]; then
    warn "$1 exited non-zero; see $3."
  else
    warn "$1 exited non-zero without writing $(basename "$3"); its error output is above in $LOG."
  fi
}

run_carvers() {
  if (( SKIP_CARVING )); then return 0; fi

  info "foremost: all built-in types (${FM_FLAGS[*]})."
  foremost -t all "${FM_FLAGS[@]}" -i "$TARGET" -o "$OUT_FM" > "$(tool_out foremost)" \
    || carver_failed foremost "$OUT_FM" "$OUT_FM/audit.txt"
  if [[ "$MODE" == "volume" ]] && (( DO_SLACK )); then
    info "foremost: all built-in types on file slack, without quick mode."
    foremost -t all -i "$SLACK" -o "$OUT_FM_SLACK" > "$(tool_out foremost_slack)" \
      || carver_failed "foremost (slack)" "$OUT_FM_SLACK" "$OUT_FM_SLACK/audit.txt"
  fi

  info "PhotoRec: all known formats."
  mkdir -p "$OUT_PR"
  ( cd "$OUT_PR" && photorec /log /d "$OUT_PR/recup" /cmd "$TARGET" \
      partition_none,options,paranoid,fileopt,everything,enable,wholespace,search > "$(tool_out photorec)" ) \
    || carver_failed PhotoRec "$OUT_PR" "$OUT_PR/photorec.log"

  if (( ! DO_SCALPEL )); then
    warn "scalpel: $SCALPEL_NOTE. Private key and BitLocker signatures were not searched (PhotoRec still finds KeePass databases)."
  else
    local conf="$OUTBASE/scalpel_custom.conf"
    write_scalpel_conf "$conf"
    info "scalpel: custom signatures from $conf."
    scalpel -c "$conf" -o "$OUT_SC" "$TARGET" > "$(tool_out scalpel)" \
      || carver_failed scalpel "$OUT_SC" "$OUT_SC/audit.txt"
  fi
}

run_bulk_extractor() {
  local f
  BE_NOTE="not run"
  if [[ "$MODE" == "region" && -n "$BE_EXISTING" ]]; then
    info "bulk_extractor: filtering the existing run to bytes $R_BASE-$((R_BASE + R_LEN - 1))."
    mkdir -p "$OUT_BE"
    for f in "$BE_EXISTING"/*.txt; do
      [[ -f "$f" ]] || continue
      awk -F'\t' -v lo="$R_BASE" -v hi="$((R_BASE + R_LEN))" \
        '/^#/ { print; next } { o = $1 + 0; if (o >= lo && o < hi) print }' "$f" > "$OUT_BE/$(basename "$f")"
    done
    BE_NOTE="filtered from $BE_EXISTING; offsets are image offsets"
  elif (( ! DO_BE )); then
    return 0
  elif [[ "$MODE" == "region" ]]; then
    if (( SKIP_CARVING )); then return 0; fi
    info "bulk_extractor: scanning the region with $THREADS threads."
    bulk_extractor -o "$OUT_BE" -j "$THREADS" "$TARGET" > "$(tool_out bulk_extractor)" || warn "bulk_extractor exited non-zero."
    BE_NOTE="run on the region; add $R_BASE to its offsets for image offsets"
  else
    info "bulk_extractor: scanning the whole image with $THREADS threads."
    bulk_extractor -o "$OUT_BE" -j "$THREADS" "$IMAGE" > "$(tool_out bulk_extractor)" || warn "bulk_extractor exited non-zero."
    BE_NOTE="run on the whole image; offsets are image offsets"
  fi
}

# ---------------------------------------------------------------- manifest and report

write_manifest() {
  info "Hashing all output files."
  # The script's own files are excluded by top-level path only, so exported
  # files that happen to share their names are still hashed.
  # Exported files are not read again: that would take a third pass over them
  # and reset the accessed times just set. Their verified hashes are reused.
  ( cd "$OUTBASE" && find . \( -path ./00_extracted -o -path ./01_allocated -o -path ./02_deleted \
        -o -path ./.export_work -o -path ./debug \) -prune -o -type f ! -path ./export.img \
      ! -path './manifest.sha256*' ! -path './carve.log' ! -path './REPORT.txt' \
      ! -path './duplicates.txt' ! -path './INCOMPLETE' -print0 \
      | sort -z | xargs -0 -r sha256sum ) > "$MANIFEST"
  if [[ "$MODE" == "export" && -d "$OUT_ALLOC" ]]; then
    sed 's|^\([0-9a-f]*  \)|\1./|' "$FILE_HASHES" >> "$MANIFEST"
  fi
  if [[ -n "${IMG_SHA:-}" ]]; then echo "$IMG_SHA  ./export.img" >> "$MANIFEST"; fi
  # Relative name, so the check still works after the output folder is moved.
  ( cd "$OUTBASE" && sha256sum manifest.sha256 ) > "$MANIFEST.sha256"

  # Exported files are not carves; identical system files would swamp the list.
  if [[ "$MODE" == "export" ]]; then return 0; fi

  # Group carved files (01-03 directories) that have the same hash.
  awk '
    {
      hash = $1
      path = $0
      sub(/^[0-9a-f]+ [ *]/, "", path)   # strip "<hash>  " to leave the path
    }
    path ~ /^\.\/0[1-3]/ && path !~ /(audit\.txt|\.log|\/report\.xml)$/ {
      n[hash]++
      list[hash] = list[hash] "\n    " path
    }
    END { for (h in n) if (n[h] > 1) print h "  (" n[h] " copies)" list[h] "\n" }' \
    "$MANIFEST" > "$DUPES"
  DUP_GROUPS=$(grep -c 'copies)' "$DUPES" || true)
}

link_identical() {   # "<K|C><TAB><sha256><TAB><path>" lines on stdin; prints "<files linked> <bytes saved>"
  # The first file with a given hash is kept. Each later carved file (C) with
  # that hash, once cmp confirms the content, becomes a hard link to it, so
  # the data is stored once under every name. Exported files (K) are never
  # replaced: they carry their own times and extended attributes.
  local role h p keep tmp n=0 bytes=0
  local -A first=()
  while IFS=$'\t' read -r role h p; do
    if [[ ! -f "$p" ]]; then continue; fi
    if [[ -z "${first[$h]:-}" ]]; then first[$h]="$p"; continue; fi
    if [[ "$role" != "C" ]]; then continue; fi
    keep="${first[$h]}"
    if [[ "$(stat -c %d:%i -- "$keep")" == "$(stat -c %d:%i -- "$p")" ]]; then continue; fi
    if ! cmp -s -- "$keep" "$p"; then continue; fi
    tmp="$p.link.$$"
    if ln -- "$keep" "$tmp" 2>/dev/null && mv -f -- "$tmp" "$p"; then
      n=$(( n + 1 )); bytes=$(( bytes + $(size "$keep") ))
    else
      rm -f -- "$tmp"
    fi
  done
  echo "$n $bytes"
}

carved_files() {   # role, step folder, its manifest.sha256: the carved files in it, as link_identical input
  awk -v role="$1" -v base="$2" '
    { h = $1; p = $0; sub(/^[0-9a-f]+ [ *]/, "", p) }
    p ~ /^\.\/0[1-3]/ && p !~ /(audit\.txt|\.log|\/report\.xml)$/ { print role "\t" h "\t" base "/" substr(p, 3) }' "$3"
}

dedupe_carved() {   # identical carved files in this run: one copy, the others hard links to it
  read -r N_DEDUP DEDUP_BYTES < <(carved_files C "$OUTBASE" "$MANIFEST" | link_identical)
  if (( N_DEDUP )); then
    info "Stored $N_DEDUP identical carved files once, as hard links ($DEDUP_BYTES bytes not stored twice)."
  fi
}

ext_summary() {   # file paths on stdin; counts them by extension, at most $1 lines (0 = all)
  sed -n 's/.*\.\([^./]*\)$/\1/p' | sort | uniq -c | sort -rn \
    | awk -v max="${1:-0}" '
        max && NR > max { more++; next }
        { printf "    %-12s %7d\n", $2, $1 }
        END { if (more) printf "    (%d more extensions)\n", more }'
}

count_types() {   # summarise the carved files in directory $1 by extension
  # Skips the carvers' own files (audit.txt, logs, PhotoRec's report.xml), not carved XML.
  if [[ ! -d "$1" ]]; then
    if [[ -n "${CARVE_FAILED[$1]:-}" ]]; then echo "    failed, no output (its error is in carve.log)"; else echo "    not run"; fi
    return 0
  fi
  if [[ -n "${CARVE_FAILED[$1]:-}" ]]; then echo "    exited non-zero, results may be incomplete (see carve.log)"; fi
  find "$1" -type f ! -name 'audit.txt' ! -name '*.log' ! -name 'report.xml' | ext_summary
  echo "    total: $(find "$1" -type f ! -name 'audit.txt' ! -name '*.log' ! -name 'report.xml' | wc -l)"
}

report_mapping() {
  if [[ "$MODE" == "export" ]]; then
    echo "Mapping an exported file back to the image"
    echo "  1. Its metadata address: the address column of its row in 03_filesystem/metadata.tsv"
    echo "     (export_path is the path in this directory, fs_path the path in the volume)."
    echo "  2. Its data units: istat -b $SECTOR -o $OFFSET \"$IMAGE\" <address>"
    echo "  3. Image byte offset = $OFFSET * $SECTOR + unit * $UNIT"
    echo "  4. Export it again: icat -b $SECTOR -o $OFFSET \"$IMAGE\" <address> | sha256sum"
    echo "     gives the hash in files.sha256 and in the row's sha256_image column."
    echo "     A decompressed (WOF) file's data is in its :WofCompressedData stream: the"
    echo "     stream's own row has its address, and icat of that address gives the"
    echo "     compressed data, which this script decompressed to the copy."
    return 0
  fi
  echo "Mapping a carved file back to the image"
  if [[ "$MODE" == "volume" ]]; then
    echo "  The carvers ran on unalloc.blkls, so their offsets are positions in that file."
    echo "  1. Offset in unalloc.blkls: the audit.txt offset (foremost, scalpel),"
    echo "     or N * $PHOTOREC_UNIT for a PhotoRec file named f<N>."
    echo "  2. blkls unit = offset / $UNIT (rounded down; sleuthkit's data unit on $FSTYPE is"
    echo "     $UNIT bytes, a $( [[ "$UNIT" == "$CLUSTER" ]] && echo cluster || echo sector ))"
    echo "  3. Volume unit: blkcalc -b $SECTOR -o $OFFSET -u <blkls unit> \"$IMAGE\""
    echo "  4. Image byte offset = $OFFSET * $SECTOR + <volume unit> * $UNIT + offset % $UNIT"
    echo "  5. Which file entry points at it: ifind -b $SECTOR -o $OFFSET -d <volume unit> \"$IMAGE\""
    echo "     \"Inode not found\" means none does; a number is usually a deleted file's entry"
    echo "     (check with istat), as the unit is unallocated."
  else
    echo "  The region is one contiguous range, so add its start offset:"
    echo "  - foremost or scalpel audit.txt offset: image byte = offset + $R_BASE"
    echo "  - PhotoRec file f<N>:                   image byte = N * $PHOTOREC_UNIT + $R_BASE"
    echo "  - Boot sectors: boot_sectors.tsv lists both region and image sectors."
    echo "    To inspect one: fsstat -b $SECTOR -o <image sector> \"$IMAGE\""
    echo "    and fls -b $SECTOR -r -o <image sector> \"$IMAGE\"."
    echo "    An NTFS hit can also be a volume's backup boot sector, which is its last sector."
  fi
}

report_export() {
  echo "Exported files    : $ALLOC_COUNT allocated in 01_allocated/ ($ALLOC_BYTES bytes)"
  echo "                    $DEL_COUNT deleted in 02_deleted/ ($DEL_BYTES bytes)"
  echo "                    including NTFS system files (\$MFT, \$LogFile, ...) and alternate data streams"
  echo "Verification      : $N_VERIFIED verified, $N_SIZE size mismatches, $N_READERR read errors, $N_WRITEERR write errors, $N_FAILED FAILED"
  if (( N_DECOMP + N_DECERR + N_NODECOMP )); then
    echo "WOF compressed    : $N_DECOMP decompressed, $N_DECERR decompress errors, $N_NODECOMP not decompressed (python3 missing)"
  fi
  if (( N_PLACEHOLDER )); then
    echo "Placeholders      : $N_PLACEHOLDER file(s) whose content is not in this volume (cloud or WIMBoot); see export_errors.tsv"
  fi
  if (( N_LINKED )); then
    echo "Hard links        : $N_LINKED other names of exported files (NTFS hard links), linked to that copy ($LINKED_BYTES bytes not stored twice)"
  fi
  echo "File hashes       : files.sha256 (check with: sha256sum -c files.sha256)"
  echo "Timestamps set    : $N_MTIME of $N_FILES files, $N_DIRTIMES of $N_DIRS folders"
  echo "Not exported      : $N_REUSED deleted names whose MFT entry was reused, $N_SKIPPED other entries"
  echo "Metadata          : 03_filesystem/metadata.tsv, istat.txt and fls.txt"
  echo "Extended attrs    : $XATTR_NOTE"
  if [[ -f "$EXPORT_ERRORS" ]]; then
    echo "Read/write errors : 03_filesystem/export_errors.tsv"
  fi
  if (( N_SHORT )); then
    echo "Shortened names   : $N_SHORT longer than the output filesystem's $NAME_MAX-byte limit (03_filesystem/shortened_names.tsv)"
  fi
  echo "Bodyfile          : 03_filesystem/bodyfile.txt ($BODY_ENTRIES entries, $BODY_DELETED deleted)"
  echo "Timeline          : $TIMELINE_NOTE"
  if (( DO_IMAGE )); then
    echo
    echo "Export image      : $IMAGE_NOTE"
    if [[ -n "$IMG_SHA" ]]; then
      echo "Image timestamps  : set on $N_STAMPED entries; $N_UNSTAMPED not found, $N_CLAMPED clamped to ext4's range, $N_DBERR debugfs errors"
      echo "                    crtime = created, mtime = modified, atime = accessed, ctime = MFT modified"
      echo "Mount             : $MOUNT_NOTE"
      if [[ -n "$MOUNTPOINT" ]]; then
        echo "Image check       : $N_VCHECKED entries; $N_VHASH hash, $N_VTIME time, $N_VMISSING missing, $N_VNOATTR extended attribute problems"
        echo "Unmount with      : udisksctl unmount -b $LOOPDEV && udisksctl loop-delete -b $LOOPDEV"
      fi
      echo "Exported folders  : $STAGING_NOTE"
    fi
  fi
  echo
  echo "Allocated files by extension (top 20):"
  awk -F'\t' 'NR > 1 && $5 == "file" && $4 == "allocated" { print $2 }' "$META" | ext_summary 20
  echo "Deleted files by extension (top 20):"
  awk -F'\t' 'NR > 1 && $5 == "file" && $4 == "deleted" { print $2 }' "$META" | ext_summary 20
  echo
  echo "Verification"
  echo "  Each file was hashed as icat read it from the image and again after it was"
  echo "  written, and its size was compared with the size in its metadata."
  echo "  - verified       both hashes and the sizes match"
  echo "  - size-mismatch  the hashes match, but the image gave a different number of"
  echo "                   bytes than the metadata states (seen with deleted files)"
  echo "  - read-error     icat reported an error (export_errors.tsv); the copy holds"
  echo "                   what could be read"
  echo "  - write-error    the copy could not be written (full disk, or a name the output"
  echo "                   filesystem refused); details in export_errors.tsv"
  echo "  - FAILED         the copy was written but differs from the image data"
  echo "  - linked         another name of a file already exported (an NTFS hard link):"
  echo "                   a hard link to that copy, named in its hardlink_of column"
  echo "  - decompressed   a file Windows compressed with WOF (CompactOS, compact /exe):"
  echo "                   its own data stream is empty, so its data was read from its"
  echo "                   :WofCompressedData stream and decompressed (XPRESS or LZX, as"
  echo "                   its reparse point states); sha256_image is the hash of the"
  echo "                   decompressed data, taken as it left the decompressor"
  echo "  - decompress-error  a WOF file whose stream could not all be read or"
  echo "                   decompressed (usual for deleted ones); the parts that could"
  echo "                   not are zeros, details in export_errors.tsv"
  echo "  - not-decompressed  a WOF file exported without python3: the copy holds zeros;"
  echo "                   its data is in the :WofCompressedData file next to it"
  echo "  - placeholder    the file's content is not in this volume: a cloud file"
  echo "                   (OneDrive) that was never downloaded, or a WIMBoot file; the"
  echo "                   copy holds zeros where the content is missing"
  echo
  echo "Metadata"
  echo "  - metadata.tsv has a row for every file, stream and folder, and for every entry"
  echo "    not exported, with its timestamps from istat in UTC at full precision:"
  echo "    \$STANDARD_INFORMATION (si_*) and the first \$FILE_NAME (fn_*). istat.txt holds"
  echo "    the complete istat output for each: flags, owner and security IDs, attributes."
  echo "  - The NTFS system files (\$MFT, \$LogFile, \$Secure:\$SDS, \$Extend/\$UsnJrnl:\$J, ...)"
  echo "    are exported byte for byte and verified like any other file. They are the"
  echo "    complete record of the volume's metadata."
  echo "  - The copies carry their original modified and accessed times for convenience."
  echo "    Linux cannot set creation or change times, and reading a copy can reset its"
  echo "    accessed time. Use metadata.tsv as the record, not the copies' timestamps."
  echo "  - The copies are read-only."
  echo "  - Each copy and folder also carries its metadata as extended attributes:"
  echo "    user.forensic.* (all timestamps, original path, state, flags, hash, source"
  echo "    image) and user.xdg.* (a summary comment, a \"deleted\" tag, and the download"
  echo "    URL and referrer from Zone.Identifier). Show them with: getfattr -d -m user. <file>"
  echo "    Copying keeps them only with cp -a, rsync -X or tar --xattrs, onto ext4, XFS or btrfs."
  echo "  - Alternate data streams are exported next to their file as <file>:<stream>."
  echo "    Windows does not allow ':' in file names; move them to Windows in an archive."
  echo "  - A deleted file's content is read from clusters the filesystem had freed."
  echo "    They may have been reused since, so the content can belong to a later file."
  echo "  - A deleted file keeps its folder path while sleuthkit can still trace its"
  echo "    parent folder; otherwise it is under 02_deleted/\$OrphanFiles/."
  echo "  - When two entries have the same path, such as two deleted copies, the second"
  echo "    is exported with ~<address> before its extension."
  echo "  - A name longer than the output filesystem allows ($NAME_MAX bytes here) is cut"
  echo "    short and ends in ~L<n> before its extension; fs_path keeps the original."
}

tool_line() {   # one row of the "Tools used" section: name and version, then what it did
  printf '  %-24s %s\n' "$1" "$2"
  shift 2
  local more
  for more in "$@"; do printf '  %-24s %s\n' "" "$more"; done
}

report_tools() {   # which tools did what in this step, with their versions
  local -a used=("sleuthkit $V_TSK")
  local carvers=1 fm_note=""
  if [[ "$MODE" == "region" ]] && (( SKIP_CARVING )); then carvers=0; fi
  if [[ "$MODE" != "export" ]] && (( carvers )); then
    used+=("foremost $V_FM" "PhotoRec $V_PR")
    if (( DO_SCALPEL )); then used+=("scalpel $V_SC"); fi
  fi
  if [[ "$MODE" == "region" ]] && (( HAVE_ENT )); then used+=("ent"); fi
  if [[ "${BE_NOTE:-}" == run* ]]; then used+=("bulk_extractor $V_BE"); fi
  if [[ "$MODE" == "export" ]] && have perl; then used+=("perl $V_PERL"); fi
  if [[ "$MODE" == "export" ]] && (( ${N_DECOMP:-0} + ${N_DECERR:-0} )); then used+=("python3 $V_PY"); fi
  if [[ "$MODE" == "export" && -n "${IMG_SHA:-}" ]]; then used+=("e2fsprogs $V_E2FS"); fi
  used+=("coreutils $V_CORE")
  echo "Tools used        : $(join_list "${used[@]}")"
  case "$MODE" in
    volume)
      tool_line "sleuthkit $V_TSK" "mmls and fsstat: found the volume, its filesystem and data unit size" \
        "blkls: copied out its unallocated $( [[ "$UNIT" == "$CLUSTER" ]] && echo clusters || echo sectors ) into unalloc.blkls" \
        "$(if (( DO_SLACK )); then echo "blkls -s: copied out its file slack into slack.blkls"; fi)" ;;
    region)
      tool_line "sleuthkit $V_TSK" "$(if (( HAVE_SIGFIND )); then echo "sigfind: searched the region for boot sectors (0x55AA at byte 510)"; else echo "sigfind: not installed, no boot sector search"; fi)"
      if (( HAVE_ENT )); then
        tool_line "ent" "entropy of each $(( CHUNK / 1024 / 1024 )) MiB chunk; od and cmp told all-zero and fill chunks apart"
      else
        tool_line "ent" "not installed, so no entropy map"
      fi ;;
    export)
      tool_line "sleuthkit $V_TSK" "fsstat: filesystem details (fsstat.txt)" \
        "fls: every file and folder, deleted ones included (fls.txt, bodyfile.txt)" \
        "istat: each entry's metadata and timestamps (istat.txt, metadata.tsv)" \
        "icat: each file's data, read straight from the image" \
        "$(if (( HAVE_MACTIME )); then echo "mactime: the timeline (timeline.csv)"; else echo "mactime: not installed, no timeline"; fi)" ;;
  esac
  if [[ "$MODE" != "export" ]]; then
    if (( ! carvers )); then
      tool_line "carvers" "foremost, PhotoRec and scalpel not run: the region holds no data"
    else
      if [[ -n "${CARVE_FAILED[$OUT_FM]:-}" ]]; then fm_note=" (exited non-zero; see carve.log)"; fi
      tool_line "foremost $V_FM" "built-in file types, checked at the start of each ${FM_FLAGS[2]:-$SECTOR}-byte unit$fm_note" \
        "$(if [[ "$MODE" == "volume" ]] && (( DO_SLACK )); then echo "the same on slack.blkls, at every byte offset"; fi)"
      tool_line "PhotoRec $V_PR" "all known formats, paranoid mode, the whole of the data$( [[ -n "${CARVE_FAILED[$OUT_PR]:-}" ]] && echo ' (exited non-zero; see carve.log)')"
      if (( DO_SCALPEL )); then
        tool_line "scalpel $V_SC" "custom signatures: KeePass databases, private keys, BitLocker headers (scalpel_custom.conf)"
      else
        tool_line "scalpel" "not run: $SCALPEL_NOTE"
      fi
    fi
    case "${BE_NOTE:-not run}" in
      run*)      tool_line "bulk_extractor $V_BE" "$BE_NOTE: emails, URLs, domains and other features" ;;
      filtered*) tool_line "bulk_extractor" "not run again: an earlier run's output, $BE_NOTE (filtered with awk)" ;;
      *)         tool_line "bulk_extractor" "not run (skipped with -B, or not installed)" ;;
    esac
  fi
  if [[ "$MODE" == "export" ]]; then
    tool_line "coreutils $V_CORE" "sha256sum: each file as icat read it and again once written, and the image" \
      "touch: each copy's original modified and accessed times; chmod: copies made read-only"
    if (( ${DIG_HOLES:-0} )); then tool_line "util-linux $V_UTIL" "fallocate --dig-holes: in copies of 64 MiB or more, long runs of zeros stored sparse"; fi
    if (( ${N_LINKED:-0} )); then tool_line "ln (coreutils)" "other names of a file (NTFS hard links) linked to its one copy"; fi
    if have perl; then tool_line "perl $V_PERL" "setxattr: each copy's metadata as user.* extended attributes"; fi
    if (( ${N_DECOMP:-0} + ${N_DECERR:-0} )); then
      tool_line "python3 $V_PY" "decompressed the WOF-compressed files (XPRESS or LZX) with the decoder built into this script"
    fi
    if [[ -n "${IMG_SHA:-}" ]]; then
      tool_line "e2fsprogs $V_E2FS" "mke2fs -d: built export.img; debugfs: wrote the original times into it; e2fsck: checked it"
      if [[ -n "${MOUNTPOINT:-}" ]]; then
        tool_line "udisksctl" "attached and mounted export.img read-only; it was verified through the mount"
      else
        tool_line "udisksctl" "not used, so export.img was not mounted or verified through a mount: ${MOUNT_NOTE#not mounted: }"
      fi
    fi
  else
    tool_line "coreutils $V_CORE" "sha256sum: the image, the data the carvers read, and every output file$( [[ "$MODE" == "region" ]] && echo '; dd: copied the region out')"
    if (( ${N_DEDUP:-0} )); then tool_line "diffutils $V_DIFF, ln" "cmp: identical carved files confirmed byte for byte; ln: stored once as hard links"; fi
  fi
}

write_report() {
  local title="Forensic carving report"
  if [[ "$MODE" == "export" ]]; then title="Forensic export report"; fi
  {
    echo "$title"
    echo
    echo "Date (UTC)        : $(ts)"
    echo "Script            : carve_all_win.sh $VERSION"
    echo "Mode              : $MODE"
    echo "Examiner          : ${SUDO_USER:-$(id -un)}@$(hostname)"
    echo "Image             : $IMAGE"
    echo "Sector size       : $SECTOR bytes"
    echo "Image SHA-256     : $PRE_SHA"
    echo "Expected SHA-256  : $EXPECT_RESULT"
    echo "Integrity         : $INTEGRITY"
    if [[ "$MODE" != "region" ]]; then
      echo "Volume            : sector $OFFSET, $FSTYPE, $CLUSTER-byte clusters"
    fi
    if [[ "$MODE" == "volume" ]]; then
      echo "unalloc.blkls     : $TARGET_SIZE bytes, SHA-256 $TARGET_SHA"
      echo "slack.blkls       : $SLACK_SHA"
    elif [[ "$MODE" == "region" ]]; then
      echo "Region            : sectors $R_START-$((R_START + R_COUNT - 1)) ($R_COUNT sectors)"
      echo "                    image bytes $R_BASE-$((R_BASE + R_LEN - 1)) ($R_LEN bytes)"
      echo "Region file       : $(basename "$TARGET"), SHA-256 $TARGET_SHA"
      echo
      echo "Entropy map (consecutive chunks of one class; details in entropy_map.tsv):"
      echo "$ENT_SUMMARY"
      if [[ -f "$BOOTSECT" ]]; then
        echo
        echo "Boot sectors (0x55AA at byte 510; all hits in 05_sigfind/boot_sectors.tsv):"
        awk -F'\t' '
          NR > 1 && $3 != "other" { printf "    %-10s region sector %d, image sector %d\n", $3, $1, $2; found++ }
          NR > 1 && $3 == "other" { other++ }
          END {
            if (!found) print "    no NTFS, exFAT, FAT or BitLocker boot sectors"
            printf "    %d other 0x55AA sector(s): MBRs or chance matches\n", other
          }' "$BOOTSECT"
      fi
      if (( SKIP_CARVING )); then
        echo
        echo "${NODATA^}, so carving was skipped."
      fi
    fi
    echo
    if [[ "$MODE" == "export" ]]; then
      report_export
    else
      report_carving
    fi
    echo
    report_tools | grep -v '^ *$'
    echo
    echo "Output manifest   : manifest.sha256 (hashed in manifest.sha256.sha256)"
    if (( VERBOSE )); then
      echo "Debug output      : debug/ (-v): trace.log, environment.txt, timings.tsv and tool output;"
      echo "                    not in manifest.sha256, since the trace is written until the run ends"
    fi
    if [[ "$MODE" != "export" ]]; then
      echo "Extracted data    : $EXTRACT_NOTE"
      rebuild_commands | sed 's/^/    /'
    fi
    echo
    report_mapping
  } | tee "$REPORT"
}

report_carving() {
  local f n
  echo "foremost:"; count_types "$OUT_FM"
  if [[ "$MODE" == "volume" ]] && (( DO_SLACK )); then
    echo "foremost (slack):"; count_types "$OUT_FM_SLACK"
  fi
  echo "PhotoRec:"; count_types "$OUT_PR"
  if (( DO_SCALPEL )); then
    echo "scalpel (custom):"; count_types "$OUT_SC"
  else
    echo "scalpel (custom)  : $SCALPEL_NOTE"
  fi
  echo "bulk_extractor    : $BE_NOTE"
  if [[ -d "$OUT_BE" ]] && (( SKIP_CARVING )); then
    n=$(cat "$OUT_BE"/*.txt 2>/dev/null | grep -vc '^#' || true)
    if (( n > 0 )); then
      echo "    Note: $n feature line(s) give offsets inside this region, but it holds no data."
      echo "    bulk_extractor placed them here wrongly (typically items nested in other"
      echo "    data); do not rely on these offsets."
    fi
  fi
  if [[ -d "$OUT_BE" ]]; then
    for f in "$OUT_BE"/*.txt; do
      [[ -s "$f" ]] || continue
      case "$f" in *histogram*|*report*) continue ;; esac
      n=$(grep -vc '^#' "$f" || true)
      if (( n > 0 )); then printf '    %-28s %9d\n' "$(basename "$f")" "$n"; fi
    done
  fi
  echo
  echo "Duplicate groups  : $DUP_GROUPS (same content carved more than once, listed in duplicates.txt)"
  if (( ${N_DEDUP:-0} )); then
    echo "Stored once       : $N_DEDUP carved files are hard links to an identical copy ($DEDUP_BYTES bytes not stored twice)"
  fi
}

rebuild_commands() {   # commands that recreate 00_extracted/ byte for byte from the image
  if [[ "$MODE" == "volume" ]]; then
    echo "blkls -b $SECTOR -o $OFFSET \"$IMAGE\" > unalloc.blkls"
    if (( DO_SLACK )); then
      echo "blkls -s -b $SECTOR -o $OFFSET \"$IMAGE\" > slack.blkls"
    fi
  else
    echo "dd if=\"$IMAGE\" of=$(basename "$TARGET") bs=1M iflag=skip_bytes,count_bytes skip=$R_BASE count=$R_LEN"
  fi
}

remove_extracted() {
  EXTRACT_NOTE="kept in 00_extracted/"
  if [[ "$MODE" == "export" ]] || (( ! DO_DELETE )); then return 0; fi
  if (( ! INTEGRITY_OK )); then
    warn "Keeping 00_extracted/ (-D ignored) because the image hash changed during the run."
    EXTRACT_NOTE="kept in 00_extracted/; -D was ignored because the image hash changed"
    return 0
  fi
  [[ "$WORK" == "$OUTBASE/00_extracted" ]] || die "Refusing to delete an unexpected path: $WORK"
  info "Deleting 00_extracted/ (-D). Its hashes and rebuild commands are in the report."
  if rm -rf -- "$WORK"; then
    EXTRACT_NOTE="deleted (-D); rebuild with the commands below and compare the hashes above"
  else
    warn "Could not fully delete $WORK."
    EXTRACT_NOTE="deletion with -D failed; check 00_extracted/"
  fi
}

# ---------------------------------------------------------------- all mode (-A)

fs_sectors() {   # length in sectors of the filesystem starting at sector $1, from fsstat
  fsstat -b "$SECTOR" -o "$1" "$IMAGE" 2>/dev/null \
    | awk 'match($0, /Total (Sector )?Range: [0-9]+ - [0-9]+/) { n = split(substr($0, RSTART, RLENGTH), w, " "); print w[n] + 1; exit }' \
    || true
}

covered() {   # true if sector $1 lies in a filesystem already planned for export, or is its backup boot sector
  local fs fstart flen
  for fs in "${KNOWN_FS[@]}"; do
    IFS='|' read -r fstart flen <<< "$fs"
    # The NTFS backup boot sector sits in the sector just past the filesystem's own range.
    if (( $1 >= fstart && $1 <= fstart + flen )); then return 0; fi
  done
  return 1
}

plan_all() {   # reads the partition table; fills CARVE_VOLS, REGIONS and EXPORTS with "start|sectors|description"
  local slot start len desc fstype total row flen
  CARVE_VOLS=() REGIONS=() EXPORTS=() KNOWN_FS=() LAYOUT=() FOUND_FS=()
  local -a rows=()
  mapfile -t rows < <(mmls -b "$SECTOR" "$IMAGE" 2>/dev/null \
    | awk '$3 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ && $5 + 0 > 0 {
             d = ""; for (i = 6; i <= NF; i++) d = d (d == "" ? "" : " ") $i
             printf "%s\t%d\t%d\t%s\n", $2, $3, $5, d }' || true)
  if (( ${#rows[@]} == 0 )); then   # no partition table: the image is one volume, or raw space
    total=$(( $(size "$IMAGE") / SECTOR ))
    rows=("whole"$'\t'"0"$'\t'"$total"$'\t'"whole image, no partition table")
  fi
  for row in "${rows[@]}"; do
    IFS=$'\t' read -r slot start len desc <<< "$row"
    if [[ "$slot" == "Meta" ]]; then LAYOUT+=("meta|$start|$len|$desc|"); continue; fi
    fstype="$(fsstat -b "$SECTOR" -o "$start" -t "$IMAGE" 2>/dev/null || true)"
    if [[ "$slot" == "-------" ]]; then LAYOUT+=("unalloc|$start|$len|${desc:-Unallocated}|$fstype")
    else LAYOUT+=("part|$start|$len|${desc:-partition $slot}|$fstype"); fi
    if [[ "$slot" == "-------" ]]; then   # space outside every partition
      # Carved whole as raw space; a filesystem starting here is only exported,
      # since the region step already carves all of its clusters.
      REGIONS+=("$start|$len|unallocated space")
      if [[ -n "$fstype" ]]; then
        flen="$(fs_sectors "$start")"
        EXPORTS+=("$start|${flen:-$len}|$fstype filesystem left in unallocated space")
        KNOWN_FS+=("$start|${flen:-$len}")
        FOUND_FS+=("$start|${flen:-$len}|$fstype|$start|it starts where the unallocated range starts")
      fi
    elif [[ "$fstype" =~ ^(ntfs|fat12|fat16|fat32|exfat)$ ]]; then
      CARVE_VOLS+=("$start|$len|$fstype, ${desc:-volume}")
      EXPORTS+=("$start|$len|$fstype, ${desc:-volume}")
    elif [[ -n "$fstype" ]]; then
      EXPORTS+=("$start|$len|$fstype, ${desc:-volume}")
    else
      REGIONS+=("$start|$len|${desc:-partition}, no filesystem")
    fi
  done
  # The largest volume first: its step runs bulk_extractor on the whole image.
  if (( ${#CARVE_VOLS[@]} > 1 )); then
    mapfile -t CARVE_VOLS < <(printf '%s\n' "${CARVE_VOLS[@]}" | sort -t'|' -k2,2nr)
  fi
}

run_step() {   # step folder under ALL_ROOT (carved/NN_... or extracted/NN_...), description, then the step's own options
  local name="$1" what="$2" rc
  shift 2
  STEP_NAMES+=("$name"); STEP_WHAT+=("$what")
  echo
  info "Step $(( ${#STEP_NAMES[@]} )) of $STEP_TOTAL, $name: $what."
  if CARVE_ALL_PARENT_SHA="$PRE_SHA" CARVE_ALL_PARENT_RUN="$RUN_NAME" \
       bash "$SELF" -i "$IMAGE" -o "$ALL_ROOT/$name" -b "$SECTOR" -j "$THREADS" "$@"; then
    rc=0
  else
    rc=$?
  fi
  STEP_RC+=("$rc")
  if (( rc == 130 )); then die "Interrupted during step $name." 130; fi
  if (( rc )); then warn "Step $name exited with status $rc; carrying on with the next step. See $ALL_ROOT/$name/carve.log."; fi
}

run_all() {
  RUN_START=$SECONDS
  local entry start len desc be_dir="" n=0 nc=0 ne=0 planned
  local -a common=() carve=() exportf=()
  STEP_NAMES=() STEP_WHAT=() STEP_RC=()
  plan_all
  STEP_TOTAL=$(( ${#CARVE_VOLS[@]} + ${#REGIONS[@]} + ${#EXPORTS[@]} ))
  (( STEP_TOTAL )) || die "mmls and fsstat found nothing to carve or export in this image. Check -b."
  info "Plan: free space of ${#CARVE_VOLS[@]} volume(s) to carve, ${#REGIONS[@]} range(s) to carve as raw space, ${#EXPORTS[@]} filesystem(s) to export."

  if (( VERBOSE )); then common+=(-v); fi
  if (( NO_SCALPEL_ASKED )); then carve+=(-C); fi   # a missing scalpel is reported by each step
  # No second copies: each carving step deletes the data it extracted from the
  # image once it succeeds (its report keeps the command and hash to rebuild it),
  # and with -I each export keeps only export.img once the image is verified.
  carve+=(-D)
  if (( DO_IMAGE )); then exportf+=(-I -D); fi

  # Exports first, so the files are there to work on while the carving runs.
  # Filesystems the region steps find are exported after those steps.
  planned=${#EXPORTS[@]}
  for entry in "${EXPORTS[@]}"; do
    IFS='|' read -r start len desc <<< "$entry"
    ne=$(( ne + 1 ))
    run_step "extracted/$(printf '%02d' "$ne")_files_$start" "export the files of the $desc at sector $start" \
      -E -p "$start" "${exportf[@]}" "${common[@]}"
  done

  for entry in "${CARVE_VOLS[@]}"; do
    IFS='|' read -r start len desc <<< "$entry"
    n=$(( n + 1 )); nc=$(( nc + 1 ))
    local vflags=("${carve[@]}")
    if (( DO_SLACK )); then vflags+=(-S); fi
    # bulk_extractor scans the whole image, so only the first volume step runs it.
    if (( ! DO_BE || n > 1 )); then vflags+=(-B); fi
    run_step "carved/$(printf '%02d' "$nc")_unalloc_$start" "carve the free space of $desc at sector $start" \
      -p "$start" "${vflags[@]}" "${common[@]}"
    if [[ -z "$be_dir" && -d "$ALL_ROOT/${STEP_NAMES[-1]}/04_bulk_extractor" ]]; then
      be_dir="$ALL_ROOT/${STEP_NAMES[-1]}/04_bulk_extractor"
      BE_DIR="$be_dir"
    fi
  done

  for entry in "${REGIONS[@]}"; do
    IFS='|' read -r start len desc <<< "$entry"
    nc=$(( nc + 1 ))
    local rflags=("${carve[@]}")
    if [[ -n "$be_dir" ]]; then rflags+=(-X "$be_dir"); elif (( ! DO_BE )); then rflags+=(-B); fi
    run_step "carved/$(printf '%02d' "$nc")_region_$start" "carve sectors $start-$(( start + len - 1 )) ($desc) as raw space" \
      -r "$start:$len" "${rflags[@]}" "${common[@]}"
  done

  discover_filesystems

  for entry in "${EXPORTS[@]:planned}"; do
    IFS='|' read -r start len desc <<< "$entry"
    ne=$(( ne + 1 ))
    run_step "extracted/$(printf '%02d' "$ne")_files_$start" "export the files of the $desc at sector $start" \
      -E -p "$start" "${exportf[@]}" "${common[@]}"
  done
}

discover_filesystems() {   # filesystems at boot sectors the region steps found, not yet planned
  local f isec type fstype flen found=0
  for f in "$ALL_ROOT"/carved/*_region_*/05_sigfind/boot_sectors.tsv; do
    [[ -f "$f" ]] || continue
    while IFS=$'\t' read -r _ isec type; do
      case "$type" in NTFS|exFAT|FAT32|FAT12/16) ;; *) continue ;; esac   # BitLocker cannot be read
      if covered "$isec"; then continue; fi
      fstype="$(fsstat -b "$SECTOR" -o "$isec" -t "$IMAGE" 2>/dev/null || true)"
      [[ -n "$fstype" ]] || continue   # a stray or damaged boot sector
      flen="$(fs_sectors "$isec")"
      EXPORTS+=("$isec|${flen:-1}|$fstype filesystem found by its boot sector in unallocated space")
      KNOWN_FS+=("$isec|${flen:-1}")
      FOUND_FS+=("$isec|${flen:-1}|$fstype|$(basename "$(dirname "$(dirname "$f")")")|the region step found its boot sector")
      found=$(( found + 1 ))
    done < <(tail -n +2 "$f")
  done
  if (( found )); then
    STEP_TOTAL=$(( STEP_TOTAL + found ))
    info "The region steps found $found more filesystem(s) in unallocated space; their files are exported too."
  fi
}

step_results() {   # the main results of one step, from its REPORT.txt
  local r="$1/REPORT.txt"
  if [[ ! -f "$r" ]]; then echo "no REPORT.txt: the step did not finish; see its carve.log"; return 0; fi
  awk '
    /^[A-Za-z][^:]*:$/                  { sec = substr($0, 1, length($0) - 1); next }
    /^    total: /                      { carved = carved (carved == "" ? "" : ", ") sec " " $2; next }
    /^    (failed|not run|exited)/      { carved = carved (carved == "" ? "" : ", ") sec " " substr($0, 5); next }
    /^Exported files/                   { print; more = 1; next }
    more && /^  +[0-9]+ deleted/        { sub(/^ +/, ""); print "                    " $0; more = 0; next }
                                        { more = 0 }
    /^Verification  / || /^Shortened names/ || /^WOF compressed/ || /^Placeholders / { print; next }
    /^Duplicate groups/ && $4 != "0"    { print; next }
    /^(Stored once|Hard links) /        { print; next }
    /^Tools used /                      { print; next }
    /^Exported folders .*ignored/       { print; next }
    /^    (NTFS|exFAT|FAT32|FAT12\/16|BitLocker) +region sector/ { print "Boot sector: " substr($0, 5); next }
    /holds no data/                     { print; next }
    END { if (carved != "") print "Carved: " carved }' "$r"
}

human() {   # bytes as KiB, MiB, GiB or TiB
  awk -v b="$1" 'BEGIN { split("bytes KiB MiB GiB TiB", u, " "); i = 1
    while (b >= 1024 && i < 5) { b /= 1024; i++ }
    printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'
}

fs_label() {   # a filesystem's volume label, if it has one
  fsstat -b "$SECTOR" -o "$1" "$IMAGE" 2>/dev/null \
    | awk -F': *' '/^Volume (Name|Label \(Boot Sector\)):/ { gsub(/ +$/, "", $2); if ($2 != "" && $2 != "NO NAME") { print $2; exit } }' || true
}

fs_desc() {   # "NTFS, label "Data"" for the filesystem at sector $1 of type $2
  local label
  label="$(fs_label "$1")"
  printf '%s%s' "${2^^}" "${label:+, label \"$label\"}"
}

fs_or_none() {   # fs_desc, or a note that sleuthkit found no filesystem
  if [[ -n "$2" ]]; then fs_desc "$1" "$2"; else printf 'no filesystem sleuthkit can read'; fi
}

find_step() {   # index of the step of kind $1 (unalloc, region, files) at sector $2, if any
  local i n
  for i in "${!STEP_NAMES[@]}"; do
    n="${STEP_NAMES[$i]##*/}"; n="${n#*_}"
    if [[ "${n%_*}" == "$1" && "${n##*_}" == "$2" ]]; then echo "$i"; return 0; fi
  done
}

step_ref() {   # "carved/02_unalloc_2048 [ok]" and the step's results, indented by $2 spaces
  local i="$1" pad state
  pad="$(printf '%*s' "$2" '')"
  if (( STEP_RC[i] )); then state="FAILED, exit ${STEP_RC[$i]}"; else state="ok"; fi
  printf '%s%s [%s]\n' "$pad" "${STEP_NAMES[$i]}" "$state"
  step_results "$ALL_ROOT/${STEP_NAMES[$i]}" | sed "s/^/$pad    /"
}

region_hits() {   # what each boot sector found in the region step $1 is, and what was done with it
  local tsv="$ALL_ROOT/${STEP_NAMES[$1]}/05_sigfind/boot_sectors.tsv" isec type fs fstart flen ftype other=0 k
  [[ -f "$tsv" ]] || return 0
  while IFS=$'\t' read -r _ isec type; do
    case "$type" in
      NTFS|exFAT|FAT32|FAT12/16)
        for fs in "${FOUND_FS[@]}"; do
          IFS='|' read -r fstart flen ftype _ <<< "$fs"
          if (( isec == fstart )); then
            printf '      Sector %s: %s filesystem, %s. Its files were exported:\n' "$isec" "$(fs_desc "$isec" "$ftype")" "$(human $(( flen * SECTOR )))"
            k="$(find_step files "$isec")"; if [[ -n "$k" ]]; then step_ref "$k" 8; fi
            printf '        Not carved again: the region carve above already covers its space.\n'
            continue 2
          elif (( isec > fstart && isec <= fstart + flen )); then
            printf '      Sector %s: %s boot sector inside the filesystem at sector %s (its backup copy); nothing more to do.\n' "$isec" "$type" "$fstart"
            continue 2
          fi
        done
        printf '      Sector %s: %s boot sector, but no filesystem sleuthkit can read behind it (damaged or\n' "$isec" "$type"
        printf '        partly overwritten). Its space was carved as raw data with the rest of the region.\n' ;;
      BitLocker)
        printf '      Sector %s: BitLocker volume header. The volume cannot be read without its recovery key,\n' "$isec"
        printf '        so it was only carved as raw data, which finds nothing in encrypted space.\n' ;;
      *) other=$(( other + 1 )) ;;
    esac
  done < <(tail -n +2 "$tsv")
  if (( other )); then printf '      %s other sector(s) end in 0x55AA: MBR copies or chance matches, not filesystems.\n' "$other"; fi
}

meta_inside() {   # the partition table structures within sectors $1 .. $1 + $2 - 1
  local row kind start len desc list="" span
  for row in "${LAYOUT[@]}"; do
    IFS='|' read -r kind start len desc _ <<< "$row"
    if [[ "$kind" == "meta" ]] && (( start >= $1 && start < $1 + $2 )); then
      span="$start"
      if (( len > 1 )); then span+="-$(( start + len - 1 ))"; fi
      list+="${list:+, }$desc ($span)"
    fi
  done
  if [[ -n "$list" ]]; then printf '    Holds the partition table structures: %s.\n' "$list"; fi
}

report_layout() {   # every part of the disk in order: what it is, what was done with it, and why
  local row kind start len desc fstype end k k2 r rstart rlen hits
  echo "Disk layout: what each part of the disk is, what was done with it, and why"
  echo "  (sectors of $SECTOR bytes, as listed by mmls; step folders are under $ALL_ROOT)"
  for row in "${LAYOUT[@]}"; do
    IFS='|' read -r kind start len desc fstype <<< "$row"
    end=$(( start + len - 1 ))
    case "$kind" in
      meta)
        # Listed under the range that holds it; on its own only if no range does.
        for r in "${REGIONS[@]}"; do
          IFS='|' read -r rstart rlen _ <<< "$r"
          if (( start >= rstart && start < rstart + rlen )); then continue 2; fi
        done
        printf '\n  Sectors %s-%s: %s (partition table structure)\n' "$start" "$end" "$desc" ;;
      part|unalloc)
        echo
        if [[ "$kind" == "part" ]]; then
          printf '  Sectors %s-%s (%s): %s, %s\n' "$start" "$end" "$(human $(( len * SECTOR )))" "$desc" \
            "$(fs_or_none "$start" "$fstype")"
        else
          printf '  Sectors %s-%s (%s): unallocated, outside every partition\n' "$start" "$end" "$(human $(( len * SECTOR )))"
        fi
        meta_inside "$start" "$len"
        k="$(find_step unalloc "$start")"; k2="$(find_step files "$start")"
        if [[ "$kind" == "part" && -n "$k" && -n "$k2" ]]; then
          echo "    Done: both. Files exported by name, and free space carved."
          echo "    Why: sleuthkit reads its ${fstype^^} filesystem, so its files are exported with their names,"
          echo "      folders and metadata, deleted ones included; its free space is carved for the remains of"
          echo "      deleted files whose metadata is gone."
          echo "    Exported:"; step_ref "$k2" 6
          echo "    Carved:"; step_ref "$k" 6
        elif [[ "$kind" == "part" && -n "$k2" ]]; then
          echo "    Done: files exported by name."
          echo "    Why: sleuthkit reads its ${fstype^^} filesystem, so its files are exported; free-space carving"
          echo "      covers NTFS, FAT and exFAT only."
          echo "    Exported:"; step_ref "$k2" 6
        else
          k="$(find_step region "$start")"
          echo "    Done: carved as raw space, and searched for boot sectors."
          if [[ "$kind" == "part" ]]; then
            echo "    Why: sleuthkit finds no filesystem in it (it may be empty, encrypted or damaged), so the"
            echo "      whole partition is carved as raw data."
          else
            echo "    Why: no partition covers it, and deleted partitions and old data can remain in such space,"
            echo "      so it is carved as raw data and searched for leftover filesystems."
          fi
          if [[ -n "$k" ]]; then
            echo "    Carved:"; step_ref "$k" 6
            if [[ -f "$ALL_ROOT/${STEP_NAMES[$k]}/05_sigfind/boot_sectors.tsv" ]]; then
              echo "    Found inside:"
              hits="$(region_hits "$k")"
              if [[ -n "$hits" ]]; then printf '%s\n' "$hits"; else echo "      No boot sectors (no sector ends in 0x55AA)."; fi
            fi
          fi
        fi ;;
    esac
  done
}

report_findings() {   # totals across every step
  local parts=0 un=0 unbytes=0 row kind start len desc fstype fs fstart flen ftype why f
  for row in "${LAYOUT[@]}"; do
    IFS='|' read -r kind start len desc fstype <<< "$row"
    case "$kind" in part) parts=$(( parts + 1 )) ;; unalloc) un=$(( un + 1 )); unbytes=$(( unbytes + len * SECTOR )) ;; esac
  done
  echo "Summary of findings"
  echo
  echo "  Partitions        : $parts in the partition table, and $un unallocated range(s) outside them ($(human "$unbytes"))"
  for row in "${LAYOUT[@]}"; do
    IFS='|' read -r kind start len desc fstype <<< "$row"
    [[ "$kind" == "part" ]] || continue
    printf '                      - %s at sector %s, %s: %s\n' "$desc" "$start" "$(human $(( len * SECTOR )))" \
      "$(fs_or_none "$start" "$fstype")"
  done
  if (( ${#FOUND_FS[@]} )); then
    echo "  Hidden filesystems: ${#FOUND_FS[@]} found in unallocated space, outside the partition table:"
    for fs in "${FOUND_FS[@]}"; do
      IFS='|' read -r fstart flen ftype _ why <<< "$fs"
      printf '                      - %s at sector %s, %s (%s)\n' "$(fs_desc "$fstart" "$ftype")" "$fstart" "$(human $(( flen * SECTOR )))" "$why"
    done
  else
    echo "  Hidden filesystems: none found in unallocated space"
  fi
  # Exported files, from every export step's metadata.tsv.
  local -a metas=()
  for f in "$ALL_ROOT"/extracted/*/03_filesystem/metadata.tsv; do
    if [[ -f "$f" ]]; then metas+=("$f"); fi
  done
  if (( ${#metas[@]} )); then
    awk -F'\t' -v n="${#metas[@]}" '
      FNR == 1 || $5 != "file" { next }
      { if ($4 == "deleted") { d++; db += $7 } else { a++; ab += $7 }; st[$1]++ }
      function h(b,  i, u) { split("bytes KiB MiB GiB TiB", u, " "); i = 1; while (b >= 1024 && i < 5) { b /= 1024; i++ }; return sprintf(i == 1 ? "%d %s" : "%.1f %s", b, u[i]) }
      END {
        printf "  Files exported    : %d allocated (%s) and %d deleted (%s), from %d filesystem(s)\n", a, h(ab), d, h(db), n
        printf "                      %d verified, %d stored once as hard links (other names of one file),\n", st["verified"], st["linked"]
        printf "                      %d size mismatches, %d read errors, %d write errors, %d FAILED\n", st["size-mismatch"], st["read-error"], st["write-error"], st["FAILED"]
        if (st["decompressed"] + st["decompress-error"] + st["not-decompressed"])
          printf "                      WOF-compressed: %d decompressed, %d with decompress errors, %d not decompressed\n", st["decompressed"], st["decompress-error"], st["not-decompressed"]
        if (st["placeholder"])
          printf "                      %d placeholders: content not in the volume (never-downloaded cloud files, WIMBoot)\n", st["placeholder"]
      }' "${metas[@]}"
  else
    echo "  Files exported    : none"
  fi
  # Carved files, from every carving step's manifest.
  local -a mans=()
  for f in "$ALL_ROOT"/carved/*/manifest.sha256; do
    if [[ -f "$f" ]]; then mans+=("$f"); fi
  done
  if (( ${#mans[@]} )); then
    for f in "${mans[@]}"; do carved_files C "$(dirname "$f")" "$f"; done \
      | awk -F'\t' '
          { n++; u[$2] = 1; p = $3; sub(/.*\//, "", p); e = (p ~ /\.[^.]+$/) ? p : ""; sub(/.*\./, "", e); if (e == "") e = "(none)"; t[e]++ }
          END {
            for (h in u) nu++
            printf "  Files carved      : %d, with %d distinct contents (the rest are the same file found again)\n", n, nu
            m = 0; for (e in t) { k[++m] = e }
            for (i = 1; i <= m; i++) for (j = i + 1; j <= m; j++) if (t[k[j]] > t[k[i]]) { x = k[i]; k[i] = k[j]; k[j] = x }
            line = ""; for (i = 1; i <= m && i <= 12; i++) line = line (i > 1 ? ", " : "") k[i] " " t[k[i]]
            if (m > 12) line = line ", and " (m - 12) " more types"
            if (n) printf "                      by type: %s\n", line
          }'
  else
    echo "  Files carved      : none"
  fi
  if [[ -n "${BE_DIR:-}" ]]; then
    echo "  bulk_extractor    : features found in the whole image ($BE_DIR):"
    for f in email url domain ip telephone ccn gps exif; do
      if [[ -s "$BE_DIR/$f.txt" ]]; then
        printf '                      %-10s %s\n' "$f" "$(grep -vc '^#' "$BE_DIR/$f.txt" || true)"
      fi
    done
  else
    echo "  bulk_extractor    : not run (skipped with -B, or not installed)"
  fi
  echo "  Stored once       : ${N_DEDUP:-0} carved file(s) are hard links to an identical file of another step,"
  echo "                      so $(human "${DEDUP_BYTES:-0}") is not stored twice; the data each carving step copied out of"
  echo "                      the image to carve it was deleted once the step succeeded"
  if (( ALL_FAILED )); then
    echo "  Failed steps      : $ALL_FAILED of ${#STEP_NAMES[@]}; see the disk layout below and their carve.log"
  fi
}

report_method() {
  cat <<'EOF'
How it was found

  Partitions  mmls read the partition table; fsstat identified the filesystem at the start of each
              partition and of each range outside them.
  Exported    fls listed every file and folder, deleted ones included; istat read each one's
              metadata and timestamps; icat read its data, which was hashed as it left the image and
              again once written. Several names of one file (NTFS hard links) were read once.
  Carved      Volume steps: blkls copied out the filesystem's unallocated clusters (and file slack
              with -S); foremost, PhotoRec and scalpel searched them for file signatures. Region
              steps: dd copied out the range; ent profiled its entropy, so a range of only zeros or
              one fill byte was not carved; sigfind searched it for boot sectors; then the same
              carvers ran. bulk_extractor scanned the whole image once for emails, URLs and similar.
  Found       A boot sector found in a range was followed up with fsstat; a filesystem it could read
              was exported by name.
  Stored once Identical carved files (same SHA-256, confirmed with cmp) were replaced by hard links to
              one copy, preferring an exported file. Exported files are never replaced.
EOF
}

write_all_report() {
  local i rc state dur
  ALL_FAILED=0
  for rc in "${STEP_RC[@]}"; do
    if (( rc )); then ALL_FAILED=$(( ALL_FAILED + 1 )); fi
  done
  dur=$(( SECONDS - ${RUN_START:-0} ))
  {
    echo "Forensic report, whole disk (carve_all_win.sh -A)"
    echo
    echo "Date (UTC)        : $(ts), run took $(( dur / 3600 )) h $(( dur % 3600 / 60 )) min"
    echo "Script            : carve_all_win.sh $VERSION"
    echo "Examiner          : ${SUDO_USER:-$(id -un)}@$(hostname)"
    echo "Image             : $IMAGE ($(human "$(size "$IMAGE")"))"
    echo "Sector size       : $SECTOR bytes"
    echo "Image SHA-256     : $PRE_SHA"
    echo "Expected SHA-256  : $EXPECT_RESULT"
    echo "Integrity         : $INTEGRITY"
    echo "                    (hashed before the first step and after the last; the steps rely on these)"
    echo "Carved output     : $ALL_ROOT/carved/"
    echo "Extracted files   : $ALL_ROOT/extracted/"
    echo "Tool versions     : sleuthkit $V_TSK, foremost ${V_FM:-not installed}, PhotoRec ${V_PR:-not installed},"
    echo "                    scalpel ${V_SC:-not installed}, bulk_extractor ${V_BE:-not installed}, coreutils $V_CORE,"
    echo "                    python3 ${V_PY:-not installed}"
    echo "                    (each step's REPORT.txt lists the tools it used and what each did)"
    echo
    report_findings
    echo
    report_layout
    echo
    report_method
    echo
    echo "Steps in the order they ran"
    for i in "${!STEP_NAMES[@]}"; do
      rc="${STEP_RC[$i]}"
      if (( rc )); then state="FAILED, exit $rc"; else state="ok"; fi
      printf '  %-28s %-14s %s\n' "${STEP_NAMES[$i]}" "[$state]" "${STEP_WHAT[$i]}"
    done
    echo "  Each step folder has its own REPORT.txt (with how to map each file back to the image),"
    echo "  carve.log and manifest.sha256."
    echo
    echo "Partition table as read (mmls):"
    mmls -b "$SECTOR" "$IMAGE" 2>&1 | sed 's/^/    /' || true
    echo
    echo "Checking the output"
    echo "  $RUN_NAME.sha256, next to carved/ and extracted/, lists the SHA-256 of every file this run"
    echo "  wrote: carved/, extracted/ (each name of a hard-linked file included) and this folder, its log"
    echo "  and debug trace too, as it is written once they are closed. From $ALL_ROOT:"
    echo "    sha256sum -c $RUN_NAME.sha256.sha256 && sha256sum -c --quiet $RUN_NAME.sha256"
    echo "  Each step folder's own manifest.sha256 checks that step alone."
    echo "  review_bundle.tar.gz holds every step's reports, logs, metadata and debug/, without the"
    echo "  recovered files. It still holds case data (names, paths, URLs)."
  } | tee "$REPORT"
}

make_bundle() {   # reports, logs and metadata of every step, without the recovered files
  # The exported files are left out by pruning their trees, so that a recovered
  # file called REPORT.txt, or one in a folder called debug, is never included.
  ( cd "$ALL_ROOT" && find "$RUN_NAME" carved extracted \( -path 'extracted/*/01_allocated' -o -path 'extracted/*/02_deleted' \) -prune \
        -o -type f \( -path '*/debug/*' -o -name REPORT.txt -o -name carve.log \
        -o -name 'manifest.sha256*' -o -name duplicates.txt -o -name entropy_map.tsv -o -name audit.txt \
        -o -name photorec.log -o -path '*/05_sigfind/*' -o -name INCOMPLETE -o -name scalpel_custom.conf \
        -o -path '*/03_filesystem/metadata.tsv' -o -path '*/03_filesystem/fsstat.txt' \
        -o -path '*/03_filesystem/*errors*' -o -path '*/03_filesystem/shortened_names.tsv' \) \
        ! -name review_bundle.tar.gz -print0 \
      | sort -z | tar --null -T - -czf "$RUN_NAME/review_bundle.tar.gz" ) \
    || warn "Could not build review_bundle.tar.gz."
}

dedupe_input() {   # link_identical input for -A: every exported file (kept), then every carved file
  local d
  for d in "$ALL_ROOT"/extracted/*/; do
    if [[ -f "$d/files.sha256" ]]; then
      awk -v base="${d%/}" '{ h = $1; p = $0; sub(/^[0-9a-f]+ [ *]/, "", p); print "K\t" h "\t" base "/" p }' "$d/files.sha256"
    fi
  done
  for d in "$ALL_ROOT"/carved/*/; do
    if [[ -f "$d/manifest.sha256" ]]; then carved_files C "${d%/}" "$d/manifest.sha256"; fi
  done
}

dedupe_all() {   # across steps: carved files identical to an exported file or to a carve of another step
  read -r N_DEDUP DEDUP_BYTES < <(dedupe_input | link_identical)
  if (( N_DEDUP )); then
    info "Stored $N_DEDUP carved files once across steps, as hard links to an identical exported or carved file ($DEDUP_BYTES bytes not stored twice)."
  fi
}

finish_logging() {   # -A: stop writing carve.log and the trace, so they can be hashed
  local i
  if (( VERBOSE )); then set +x; exec {TRACE_FD}>&-; fi
  exec 1>&"$ORIG_OUT" 2>&"$ORIG_ERR"
  # tee ends once nothing writes to it any more; give it a moment to write its last lines.
  for i in $(seq 1 100); do
    kill -0 "$TEE_PID" 2>/dev/null || break
    sleep 0.1
  done
}

write_root_manifest() {   # OUTDIR/<run>.sha256: every file this run wrote, paths relative to OUTDIR
  local m d tmp="$ROOT_MANIFEST.tmp" extra="$ROOT_MANIFEST.extra"
  # The hashes the steps already took (the exported files' as they were written),
  # rebased onto OUTDIR; sha256sum escapes odd names with a leading backslash.
  for m in "$ALL_ROOT"/carved/*/manifest.sha256 "$ALL_ROOT"/extracted/*/manifest.sha256; do
    if [[ ! -f "$m" ]]; then continue; fi
    d="$(dirname "$m")"
    awk -v pre="${d#"$ALL_ROOT"/}/" '{
        esc = (substr($0, 1, 1) == "\\") ? "\\" : ""
        h = $1; if (esc != "") h = substr(h, 2)
        p = $0; sub(/^\\?[0-9a-f]+ [ *]/, "", p); sub(/^\.\//, "", p)
        print esc h "  " pre p }' "$m"
  done > "$tmp"
  # Then everything the step manifests leave out: each step's REPORT.txt, carve.log,
  # manifests and debug/, and this run's own folder, all small and final by now.
  ( cd "$ALL_ROOT" && LC_ALL=C comm -23 <(find carved extracted "$RUN_NAME" -type f | LC_ALL=C sort) \
        <(sed 's/^\\\{0,1\}[0-9a-f]\{64\}  //' "$tmp" | LC_ALL=C sort -u) \
      | tr '\n' '\0' | xargs -0 -r sha256sum ) > "$extra"
  LC_ALL=C sort -k2 "$tmp" "$extra" > "$ROOT_MANIFEST"
  rm -f -- "$tmp" "$extra"
  ( cd "$ALL_ROOT" && sha256sum "$(basename "$ROOT_MANIFEST")" ) > "$ROOT_MANIFEST.sha256"
}

main_all() {
  timed hash_image_before
  timed run_all
  echo
  timed hash_image_after
  timed dedupe_all
  ROOT_MANIFEST="$ALL_ROOT/$RUN_NAME.sha256"
  write_all_report
  rm -f "$OUTBASE/INCOMPLETE"
  make_bundle
  local rc=0
  if (( ! INTEGRITY_OK )); then
    rc=2; warn "The image hash changed during the run. Treat the outputs as unreliable."
  elif (( ALL_FAILED )); then
    rc=1; warn "$ALL_FAILED of ${#STEP_NAMES[@]} steps failed; see REPORT.txt and their carve.log."
  fi
  info "Finished $(ts). Report: $REPORT"
  info "Writing $(basename "$ROOT_MANIFEST"), the hash of every file this run wrote; check from $ALL_ROOT with:"
  info "  sha256sum -c $(basename "$ROOT_MANIFEST").sha256 && sha256sum -c --quiet $(basename "$ROOT_MANIFEST")"
  # Nothing more goes into the log or the trace, so they can be hashed too.
  finish_logging
  write_root_manifest
  if [[ -n "${SUDO_USER:-}" ]]; then
    chown -R "$SUDO_USER": "$OUTBASE" "$ALL_ROOT/carved" "$ALL_ROOT/extracted" "$ROOT_MANIFEST" "$ROOT_MANIFEST.sha256"
  fi
  printf '%s INFO  %s lists %s files.\n' "$(date -u +%T)" "$ROOT_MANIFEST" "$(wc -l < "$ROOT_MANIFEST")"
  exit "$rc"
}

# ---------------------------------------------------------------- main

main() {
  ARGS=("$@")
  parse_args "$@"
  validate_args
  check_requirements
  tool_versions
  prepare_output
  trap on_signal INT TERM

  print_header
  if (( VERBOSE )); then
    write_environment
    info "Verbose: trace, environment, timings and tool output go to $DEBUG_DIR."
  fi
  if [[ "$MODE" == "all" ]]; then main_all; fi   # main_all exits
  timed hash_image_before

  SKIP_CARVING=0
  case "$MODE" in
    volume)
      timed find_volume
      timed extract_unallocated ;;
    region)
      timed extract_region
      timed entropy_map
      timed find_boot_sectors ;;
    export)
      timed find_volume
      timed export_files
      if (( DO_IMAGE )); then timed export_image; fi ;;
  esac

  if [[ "$MODE" != "export" ]]; then
    TARGET_SIZE=$(size "$TARGET")
    TARGET_SHA=$(sha "$TARGET")
    info "Carving $(basename "$TARGET"): $TARGET_SIZE bytes, SHA-256 $TARGET_SHA."
    timed run_carvers
    timed run_bulk_extractor
  fi
  timed hash_image_after
  remove_exported_folders
  timed write_manifest
  if [[ "$MODE" != "export" ]]; then timed dedupe_carved; fi
  remove_extracted
  write_report

  if [[ -n "${SUDO_USER:-}" ]]; then chown -R "$SUDO_USER": "$OUTBASE"; fi
  rm -f "$OUTBASE/INCOMPLETE"

  (( INTEGRITY_OK )) || die "The image hash changed during the run. Treat the outputs as unreliable." 2
  if [[ -n "${MOUNTPOINT:-}" ]]; then
    info "export.img is mounted read-only at $MOUNTPOINT. Unmount: udisksctl unmount -b $LOOPDEV && udisksctl loop-delete -b $LOOPDEV"
  fi
  if (( ${N_FAILED:-0} || ${N_WRITEERR:-0} )); then
    die "${N_WRITEERR:-0} exported files could not be written and ${N_FAILED:-0} do not match the image data. See the write-error and FAILED rows in $META." 1
  fi
  info "Finished $(ts). Report: $REPORT"
}

main "$@"
