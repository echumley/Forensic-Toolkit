# Generate Hashsets

Builds a known-good hash set from a Windows install ISO. Import it into Autopsy (or another tool that supports hash sets) to mark stock Windows files as known so that you can filter them out of an examination.

## Getting an ISO from UUP dump

Microsoft's public ISOs only exist for some builds. [UUP dump](https://uupdump.net) builds an ISO for almost any build from files on Microsoft's update servers, so you can match the build on the evidence.

1. Find the build on the evidence, for example `22631.3155`. On a disk image, the `CurrentBuild` and `UBR` values in `SOFTWARE\Microsoft\Windows NT\CurrentVersion` give the two parts.
2. On uupdump.net, pick the version (for example, 23H2), then the build. The [UUP dump FAQ](https://git.uupdump.net/uup-dump/misc/src/branch/master/FAQ.md) recommends feature updates over cumulative update entries.
3. Choose the language, then the edition. Enterprise, Education and Pro Education are built from **Pro**, so select Pro. To get them as separate images, choose the download method that adds the extra editions.
4. Choose **Download and convert to ISO** and download the zip package.
5. Install what the converter needs and run the Linux script in the extracted package:

   ```bash
   sudo apt install aria2 cabextract wimtools chntpw genisoimage
   unzip <package>.zip -d uup && cd uup
   bash uup_download_linux.sh
   ```

   It downloads the files from Microsoft and writes the ISO into the same folder, with a name like `22631.3155.240209-2255.23H2_NI_RELEASE_SVC_PROD1_CLIENTMULTI_X64FRE_EN-US.ISO`.

**The Linux converter does not install updates:** The [converter README](https://git.uupdump.net/uup-dump/converter) says it never adds cumulative updates to the image, so you may get the base build of the UUP set rather than the build you picked. For the full build, convert on Windows (`uup_download_windows.cmd`) with **Include updates** checked. Either way, the hashset script reads the build and revision from the image itself and puts them in the set name, so check that name against the evidence.

## win11_hashset.sh

```bash
bash win11_hashset.sh <iso> [index]
```

- `<iso>`: a Windows 10 or 11 ISO with `sources/install.wim` or `sources/install.esd` inside.
- `[index]`: the edition to hash (for example, Pro or Home). If you leave it out, the script lists the editions in the image and asks for one.

Example:

```bash
bash win11_hashset.sh ~/isos/Win11_24H2_English_x64.iso 6
```

The script mounts the ISO, then mounts the chosen edition read-only and hashes every file in place. Nothing is extracted, so it needs little free disk space. Hashing a full edition takes a while.

It asks for your password because mounting the ISO needs `sudo`.

## Output

Files are written to `hashsets/<set name>/` next to the script, wherever you run it from. The set name comes from the image, for example `Win11_24H2_26100.1742_Professional_x64`.

| File | Contents |
|---|---|
| `<set>_sha256.txt` | Unique SHA-256 hashes, one per line. **Import this one.** |
| `<set>_sha1.txt` | Unique SHA-1 hashes |
| `<set>_md5.txt` | Unique MD5 hashes |
| `<set>_hashdeep.txt` | Full hashdeep output: size, MD5, SHA-1, SHA-256 and path of every file |
| `<set>_rows.csv` | The same rows without the header and without empty files |
| `<set>_provenance.txt` | Source ISO and its SHA-256, edition index, file counts, tool versions and date |

Zero-byte files are left out of the hash lists, since every empty file has the same hash.

## Requirements

Linux (Debian or Ubuntu):

```bash
sudo apt install wimtools hashdeep fuse3
```

## Notes

- **Use an ISO with updates built in:** The script warns if the image's revision number is 1 or lower, which means no updates are built in. Files changed by later updates will then not match the hash set. See the UUP dump section above for how to get an updated image.
- **Make one set per build and edition:** File hashes change between Windows builds, so a set only matches systems on the same build.
- If the script stops partway, it unmounts everything on exit. If the ISO is still mounted, it prints the `sudo umount` command to run.
