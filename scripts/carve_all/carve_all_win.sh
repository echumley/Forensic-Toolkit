#!/usr/bin/env bash
#
# NAME
#   carve_all_win.sh - multi-tool file carving of a Windows (NTFS) disk image
#
# SYNOPSIS
#   carve_all_win.sh -i IMAGE [-o OUTDIR] [-e SHA256] [-b SECTOR_SIZE]
#                    [-p OFFSET | -r START:COUNT [-X BE_DIR] [-F]]
#                    [-j THREADS] [-S] [-B] [-C] [-D]
#   carve_all_win.sh -h | -V
#
# DESCRIPTION
#   Volume mode (default) carves the unallocated space of an NTFS volume. The
#   largest NTFS partition is used unless -p is given. Unallocated clusters are
#   extracted with blkls and carved with foremost, PhotoRec and scalpel;
#   bulk_extractor runs on the whole image.
#
#   Region mode (-r) carves a sector range that belongs to no filesystem, such
#   as an "Unallocated" row in mmls output. The range is extracted with dd,
#   profiled by entropy in 256 MiB chunks, searched for leftover boot sectors
#   (NTFS, exFAT, FAT, BitLocker), then carved. A region that holds no data
#   (every byte 0x00, or one repeated fill byte) is not carved unless -F is
#   given. With -X, an earlier whole-image bulk_extractor run is filtered to
#   the region instead of scanning again.
#
#   In both modes the image is hashed before and after carving, every output
#   file is hashed into manifest.sha256, duplicate carves are listed, and
#   REPORT.txt explains how to map carved files back to image offsets. A file
#   named INCOMPLETE stays in the output directory if the run does not finish.
#
#   The data the carvers read (unallocated clusters, slack or the region) is
#   kept in 00_extracted/ unless -D is given. It is a copy of part of the
#   image, and REPORT.txt has the commands to rebuild it and its hash to check.
#
#   Run as a normal user, not root: root cannot read an affuse mount made by
#   another user unless it was mounted with -o allow_root.
#
# OPTIONS
#   -i IMAGE        evidence image (raw/dd, or an affuse .raw view); required
#   -o OUTDIR       output directory, which must be empty or absent
#                   (default: ./carve_<image>_<UTC timestamp>)
#   -e SHA256       expected SHA-256 of the image, checked before carving
#   -b SECTOR_SIZE  bytes per sector: 512 (default) or 4096 for 4Kn disks
#   -p OFFSET       volume mode: start sector of an NTFS volume; other
#                   filesystems are refused (carve them with -r)
#   -r START:COUNT  region mode: sector range to carve, as listed by mmls
#   -X BE_DIR       region mode: filter this bulk_extractor output instead of
#                   running bulk_extractor again
#   -F              region mode: carve even if the region holds no data
#   -j THREADS      bulk_extractor threads (default: all CPUs)
#   -S              volume mode: also extract and carve file slack (foremost)
#   -B              skip bulk_extractor
#   -C              skip scalpel (always skipped on non-x86_64 machines)
#   -D              delete 00_extracted/ at the end, if the run succeeded
#                   and the image hash still matches
#   -h              show this help
#   -V              show the version
#
# EXIT STATUS
#   0    success
#   1    usage error, missing tool or failed step
#   2    image hash mismatch (against -e, or changed during the run)
#   130  interrupted
#
# EXAMPLES
#   Carve the unallocated space of the largest NTFS volume:
#     carve_all_win.sh -i evidence.raw -o carving -e <sha256>
#
#   Carve the space after the last partition, reusing the bulk_extractor
#   output of the previous run:
#     carve_all_win.sh -i evidence.raw -o carving_tail -r <start>:<count> \
#         -X carving/04_bulk_extractor -e <sha256>
#
# REQUIREMENTS
#   sleuthkit, foremost, testdisk (photorec), coreutils
#   Optional: scalpel, bulk-extractor, ent (entropy map)
#   scalpel runs only on x86_64: the Debian/Ubuntu ARM64 build exits without
#   carving anything, even with its stock configuration.

set -euo pipefail

readonly VERSION="1.0.0"
readonly CHUNK="${CHUNK_BYTES:-$((256 * 1024 * 1024))}"   # entropy map chunk size in bytes
readonly PHOTOREC_UNIT=512                                 # PhotoRec's f<N> names count 512-byte units

IMAGE="" OUTBASE="" OFFSET="" EXPECTED="" REGION="" BE_EXISTING=""
THREADS="$(nproc 2>/dev/null || echo 4)"
SECTOR=512
DO_SLACK=0 DO_BE=1 DO_SCALPEL=1 FORCE=0 DO_DELETE=0
HAVE_ENT=0 HAVE_SIGFIND=0
NODATA=""         # set when a region holds no data, for the log and report
ARCH="$(uname -m)"
SCALPEL_NOTE=""    # why scalpel did not run, for the log and report
SKIPPED=()         # optional tools that are not installed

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

on_signal() {
  warn "Interrupted. Output in ${OUTBASE:-the output directory} is incomplete."
  exit 130
}

# ---------------------------------------------------------------- setup

parse_args() {
  local opt
  while getopts ":i:o:p:e:r:X:j:b:SBCDFhV" opt; do
    case "$opt" in
      i) IMAGE="$OPTARG" ;;
      o) OUTBASE="$OPTARG" ;;
      p) OFFSET="$OPTARG" ;;
      e) EXPECTED="${OPTARG,,}" ;;
      r) REGION="$OPTARG" ;;
      X) BE_EXISTING="$OPTARG" ;;
      j) THREADS="$OPTARG" ;;
      b) SECTOR="$OPTARG" ;;
      S) DO_SLACK=1 ;;
      B) DO_BE=0 ;;
      C) DO_SCALPEL=0 ;;
      D) DO_DELETE=1 ;;
      F) FORCE=1 ;;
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
  if [[ -n "$REGION" ]]; then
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
}

check_requirements() {
  local missing=() t

  have sha256sum || missing+=("sha256sum (coreutils)")
  have foremost  || missing+=("foremost (foremost)")
  have photorec  || missing+=("photorec (testdisk)")
  if [[ "$MODE" == "volume" ]]; then
    for t in mmls fsstat blkls blkcalc; do
      have "$t" || missing+=("$t (sleuthkit)")
    done
  else
    have dd || missing+=("dd (coreutils)")
  fi
  if (( ${#missing[@]} )); then
    die "Missing required tools: $(join_list "${missing[@]}"). Package names are in parentheses."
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
  OUTBASE="${OUTBASE:-./carve_${IMG_NAME%.*}_$(date -u +%Y%m%dT%H%M%SZ)}"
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
  mkdir -p "$WORK"
  echo "Started $(ts). Remove only after the run completes." > "$OUTBASE/INCOMPLETE"

  # tee ignores INT/TERM so an interrupted run still gets its last lines logged.
  exec > >(trap '' INT TERM; exec tee -a "$LOG") 2>&1
}

print_header() {
  echo "Forensic carving started $(ts)"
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
  if (( ${#SKIPPED[@]} )); then
    warn "Optional tools not installed, skipping: $(join_list "${SKIPPED[@]}")."
  fi
}

# ---------------------------------------------------------------- evidence hashing

hash_image_before() {
  info "Hashing the image before carving."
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
  info "Hashing the image after carving."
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
  # The report's cluster mapping (blkcalc, ifind) assumes NTFS cluster addressing;
  # sleuthkit numbers FAT and other filesystems differently, so refuse them here.
  if [[ "$FSTYPE" != "ntfs" ]]; then
    local count region_hint
    count="$(mmls -b "$SECTOR" "$IMAGE" 2>/dev/null \
               | awk -v s="$OFFSET" '$2 != "Meta" && $3 ~ /^[0-9]+$/ && $3 + 0 == s && $5 + 0 > 0 { print $5 + 0; exit }' || true)"
    region_hint="-r $OFFSET:${count:-<sector count>}"
    if [[ -z "$FSTYPE" ]]; then
      die "No filesystem found at sector $OFFSET. Check -p and -b, or carve it as raw space with $region_hint."
    fi
    die "The volume at sector $OFFSET is $FSTYPE, not NTFS. Volume mode only supports NTFS; carve it with $region_hint instead."
  fi
  CLUSTER="$(awk -F': *' '/^(Cluster|Block) Size/ { print $2; exit }' <<< "$stat_out")"
  CLUSTER="${CLUSTER:-4096}"
  fs_sector="$(awk -F': *' '/^Sector Size/ { print $2; exit }' <<< "$stat_out")"
  if [[ -n "$fs_sector" && "$fs_sector" != "$SECTOR" ]]; then
    info "The volume uses $fs_sector-byte sectors; partition offsets in this run are in $SECTOR-byte units (-b)."
  fi
  info "Volume at sector $OFFSET, $FSTYPE, $CLUSTER-byte clusters."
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
  FM_FLAGS=(-q -b "$CLUSTER")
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

run_carvers() {
  if (( SKIP_CARVING )); then return 0; fi

  info "foremost: all built-in types (${FM_FLAGS[*]})."
  foremost -t all "${FM_FLAGS[@]}" -i "$TARGET" -o "$OUT_FM" >/dev/null \
    || warn "foremost exited non-zero; see $OUT_FM/audit.txt."
  if [[ "$MODE" == "volume" ]] && (( DO_SLACK )); then
    info "foremost: all built-in types on file slack, without quick mode."
    foremost -t all -i "$SLACK" -o "$OUT_FM_SLACK" >/dev/null \
      || warn "foremost exited non-zero on slack; see $OUT_FM_SLACK/audit.txt."
  fi

  info "PhotoRec: all known formats."
  mkdir -p "$OUT_PR"
  ( cd "$OUT_PR" && photorec /log /d "$OUT_PR/recup" /cmd "$TARGET" \
      partition_none,options,paranoid,fileopt,everything,enable,wholespace,search >/dev/null ) \
    || warn "PhotoRec exited non-zero; see $OUT_PR/photorec.log."

  if (( ! DO_SCALPEL )); then
    warn "scalpel: $SCALPEL_NOTE. Private key and BitLocker signatures were not searched (PhotoRec still finds KeePass databases)."
  else
    local conf="$OUTBASE/scalpel_custom.conf"
    write_scalpel_conf "$conf"
    info "scalpel: custom signatures from $conf."
    scalpel -c "$conf" -o "$OUT_SC" "$TARGET" >/dev/null \
      || warn "scalpel exited non-zero; see $OUT_SC/audit.txt."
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
    bulk_extractor -o "$OUT_BE" -j "$THREADS" "$TARGET" >/dev/null || warn "bulk_extractor exited non-zero."
    BE_NOTE="run on the region; add $R_BASE to its offsets for image offsets"
  else
    info "bulk_extractor: scanning the whole image with $THREADS threads."
    bulk_extractor -o "$OUT_BE" -j "$THREADS" "$IMAGE" >/dev/null || warn "bulk_extractor exited non-zero."
    BE_NOTE="run on the whole image; offsets are image offsets"
  fi
}

# ---------------------------------------------------------------- manifest and report

write_manifest() {
  info "Hashing all output files."
  ( cd "$OUTBASE" && find . -type f ! -path './00_extracted/*' \
      ! -name 'manifest.sha256*' ! -name 'carve.log' ! -name 'REPORT.txt' \
      ! -name 'duplicates.txt' ! -name 'INCOMPLETE' -print0 \
      | sort -z | xargs -0 -r sha256sum ) > "$MANIFEST"
  # Relative name, so the check still works after the output folder is moved.
  ( cd "$OUTBASE" && sha256sum manifest.sha256 ) > "$MANIFEST.sha256"

  # Group carved files (01-03 directories) that have the same hash.
  awk '
    {
      hash = $1
      path = $0
      sub(/^[0-9a-f]+ [ *]/, "", path)   # strip "<hash>  " to leave the path
    }
    path ~ /^\.\/0[1-3]/ && path !~ /(audit\.txt|\.log)$/ {
      n[hash]++
      list[hash] = list[hash] "\n    " path
    }
    END { for (h in n) if (n[h] > 1) print h "  (" n[h] " copies)" list[h] "\n" }' \
    "$MANIFEST" > "$DUPES"
  DUP_GROUPS=$(grep -c 'copies)' "$DUPES" || true)
}

count_types() {   # summarise the carved files in directory $1 by extension
  if [[ ! -d "$1" ]]; then
    echo "    not run"
    return 0
  fi
  find "$1" -type f ! -name 'audit.txt' ! -name '*.log' ! -name '*.xml' \
    | sed -n 's/.*\.\([^./]*\)$/\1/p' | sort | uniq -c | sort -rn \
    | awk '{ printf "    %-12s %7d\n", $2, $1 }'
  echo "    total: $(find "$1" -type f ! -name 'audit.txt' ! -name '*.log' ! -name '*.xml' | wc -l)"
}

report_mapping() {
  echo "Mapping a carved file back to the image"
  if [[ "$MODE" == "volume" ]]; then
    echo "  The carvers ran on unalloc.blkls, so their offsets are positions in that file."
    echo "  1. Offset in unalloc.blkls: the audit.txt offset (foremost, scalpel),"
    echo "     or N * $PHOTOREC_UNIT for a PhotoRec file named f<N>."
    echo "  2. blkls block = offset / $CLUSTER"
    echo "  3. Volume cluster: blkcalc -b $SECTOR -o $OFFSET -u <blkls block> \"$IMAGE\""
    echo "  4. Image byte offset = $OFFSET * $SECTOR + cluster * $CLUSTER"
    echo "  5. Confirm it is unallocated: ifind -b $SECTOR -o $OFFSET -d <cluster> \"$IMAGE\""
    echo "     (no inode means unallocated)"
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

write_report() {
  local f n
  {
    echo "Forensic carving report"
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
    if [[ "$MODE" == "volume" ]]; then
      echo "Volume            : sector $OFFSET, $FSTYPE, $CLUSTER-byte clusters"
      echo "unalloc.blkls     : $TARGET_SIZE bytes, SHA-256 $TARGET_SHA"
      echo "slack.blkls       : $SLACK_SHA"
    else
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
    echo "Output manifest   : manifest.sha256 (hashed in manifest.sha256.sha256)"
    echo "Extracted data    : $EXTRACT_NOTE"
    rebuild_commands | sed 's/^/    /'
    echo
    report_mapping
  } | tee "$REPORT"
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
  if (( ! DO_DELETE )); then return 0; fi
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

# ---------------------------------------------------------------- main

main() {
  parse_args "$@"
  validate_args
  check_requirements
  prepare_output
  trap on_signal INT TERM

  print_header
  hash_image_before

  SKIP_CARVING=0
  if [[ "$MODE" == "volume" ]]; then
    find_volume
    extract_unallocated
  else
    extract_region
    entropy_map
    find_boot_sectors
  fi

  TARGET_SIZE=$(size "$TARGET")
  TARGET_SHA=$(sha "$TARGET")
  info "Carving $(basename "$TARGET"): $TARGET_SIZE bytes, SHA-256 $TARGET_SHA."

  run_carvers
  run_bulk_extractor
  hash_image_after
  write_manifest
  remove_extracted
  write_report

  if [[ -n "${SUDO_USER:-}" ]]; then chown -R "$SUDO_USER": "$OUTBASE"; fi
  rm -f "$OUTBASE/INCOMPLETE"

  (( INTEGRITY_OK )) || die "The image hash changed during the run. Treat the outputs as unreliable." 2
  info "Finished $(ts). Report: $REPORT"
}

main "$@"
