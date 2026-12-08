#!/usr/bin/env bash
# win_hashset.sh — build a known-good hash set from one edition of a Windows install image
#
# usage: ./win_hashset.sh <iso> [index]
#   <iso>    Windows ISO (install.wim or install.esd inside)
#   [index]  edition inside the image (see list printed by the script); asks if omitted
#
# The edition is mounted read-only with wimmount (FUSE) and hashed in place:
# nothing is extracted to disk, so filesystem name-length limits (e.g. an
# encrypted home folder) and free space don't matter.
# Output goes next to this script in ./hashsets/<set name>/, wherever you run it from.

set -euo pipefail

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[[ $# -ge 1 ]] || usage

ISO="$(realpath "$1")"; shift
IDX=""
for a in "$@"; do
    case "$a" in
        ''|*[!0-9]*) echo "[!] Unknown argument: $a"; usage ;;
        *) IDX="$a" ;;
    esac
done

[[ -f "$ISO" ]] || { echo "[!] ISO not found: $ISO"; exit 1; }

# dependencies (checked, not auto-installed)
missing=()
for c in wiminfo wimmount wimunmount hashdeep; do command -v "$c" >/dev/null || missing+=("$c"); done
if (( ${#missing[@]} )); then
    echo "[!] Missing: ${missing[*]}  →  sudo apt install wimtools hashdeep fuse3"; exit 1
fi
[[ -e /dev/fuse ]] || { echo "[!] /dev/fuse not found  →  sudo apt install fuse3 && sudo modprobe fuse"; exit 1; }

BASE="$(cd "$(dirname "$(realpath "$0")")" && pwd)/hashsets"
ISOMNT="$(mktemp -d /tmp/winiso.XXXXXX)"
WIMMNT="$(mktemp -d /tmp/winimg.XXXXXX)"

cleanup() {
    mountpoint -q "$WIMMNT" && wimunmount "$WIMMNT" >/dev/null 2>&1 || true
    # the wimmount daemon can hold install.wim open for a moment after unmounting
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        mountpoint -q "$ISOMNT" || break
        sudo umount "$ISOMNT" 2>/dev/null && break
        sleep 1
    done
    mountpoint -q "$ISOMNT" && echo "[!] Could not unmount $ISOMNT — run: sudo umount $ISOMNT"
    rmdir "$WIMMNT" "$ISOMNT" 2>/dev/null || true
}
trap cleanup EXIT

# 1. mount ISO and locate the install image
sudo mount -o loop,ro "$ISO" "$ISOMNT"
IMG=$(ls "$ISOMNT"/sources/install.wim "$ISOMNT"/sources/install.esd 2>/dev/null | head -1 || true)
[[ -n "$IMG" ]] || { echo "[!] No sources/install.wim or install.esd in this ISO"; exit 1; }
echo "[*] Image: ${IMG#$ISOMNT/}"
echo
wiminfo "$IMG" | grep -E '^(Index|Edition ID|Build|Service Pack Build)'
echo

# 2. pick the edition
if [[ -z "$IDX" ]]; then read -rp "Index to hash: " IDX; fi
INFO=$(wiminfo "$IMG" "$IDX") || { echo "[!] Index $IDX not found in image"; exit 1; }

BUILD=$(awk -F': *' '/^Build:/{print $2}' <<<"$INFO")
REV=$(awk -F': *' '/^Service Pack Build:/{print $2}' <<<"$INFO")
EDITION=$(awk -F': *' '/^Edition ID:/{print $2}' <<<"$INFO")
ARCH=$(awk -F': *' '/^Architecture:/{print $2}' <<<"$INFO")
case "$ARCH" in x86_64|amd64|"") ARCH=x64 ;; esac

case "$BUILD" in
    22631) VER="Win11_23H2" ;;  22621) VER="Win11_22H2" ;;  26100) VER="Win11_24H2" ;;
    26200) VER="Win11_25H2" ;;  22000) VER="Win11_21H2" ;;  19045) VER="Win10_22H2" ;;
    19044) VER="Win10_21H2" ;;  *)     VER="Windows" ;;
esac
TAG="${VER}_${BUILD}.${REV}_${EDITION}_${ARCH}"
OUT="$BASE/$TAG"
mkdir -p "$OUT"
echo "[*] Set name: $TAG"

[[ "$REV" =~ ^[0-9]+$ && "$REV" -gt 1 ]] || echo "[!] Revision is '$REV' — updates may not be integrated in this image."

# 3. mount the edition read-only (no extraction)
echo "[*] Mounting index $IDX read-only → $WIMMNT"
wimmount "$IMG" "$IDX" "$WIMMNT"

# 4. hash everything with relative paths
echo "[*] Hashing (MD5, SHA-1, SHA-256)… this takes a while"
( cd "$WIMMNT" && hashdeep -r -l -c md5,sha1,sha256 . ) > "$OUT/${TAG}_hashdeep.txt"

# 5. derived lists: drop header and zero-byte files, de-duplicate
grep -v '^[%#]' "$OUT/${TAG}_hashdeep.txt" | awk -F, '$1>0' > "$OUT/${TAG}_rows.csv"
cut -d, -f4 "$OUT/${TAG}_rows.csv" | sort -u > "$OUT/${TAG}_sha256.txt"
cut -d, -f3 "$OUT/${TAG}_rows.csv" | sort -u > "$OUT/${TAG}_sha1.txt"
cut -d, -f2 "$OUT/${TAG}_rows.csv" | sort -u > "$OUT/${TAG}_md5.txt"

# 6. provenance record
{
    echo "set:        $TAG"
    echo "created:    $(date -u +%FT%TZ)"
    echo "source_iso: $(basename "$ISO")"
    echo "iso_sha256: $(sha256sum "$ISO" | cut -d' ' -f1)"
    echo "image:      ${IMG#$ISOMNT/}  index $IDX"
    echo "files:      $(wc -l < "$OUT/${TAG}_rows.csv") (non-empty)"
    echo "unique:     sha256 $(wc -l < "$OUT/${TAG}_sha256.txt"), sha1 $(wc -l < "$OUT/${TAG}_sha1.txt"), md5 $(wc -l < "$OUT/${TAG}_md5.txt")"
    echo "tools:      $(wiminfo --version 2>/dev/null | head -1); hashdeep $(hashdeep -V 2>/dev/null)"
} > "$OUT/${TAG}_provenance.txt"

echo
cat "$OUT/${TAG}_provenance.txt"
echo
echo "[*] Done → $OUT"
echo "    Import ${TAG}_sha256.txt into TRACE as known-good."