# atlas-ntfs

[![crates.io](https://img.shields.io/crates/v/atlas-ntfs.svg)](https://crates.io/crates/atlas-ntfs) [![docs](https://img.shields.io/badge/docs-disk--atlas.julianloy.com-blue)](https://disk-atlas.julianloy.com/docs) [![CI](https://github.com/05Narwhal/atlas-ntfs/actions/workflows/ci.yml/badge.svg)](https://github.com/05Narwhal/atlas-ntfs/actions/workflows/ci.yml) ![License](https://img.shields.io/crates/l/atlas-ntfs.svg)

**An NTFS reader and writer.**

`atlas-ntfs` mounts an NTFS volume from any `BlockSource` and implements `atlas_fs_core::fs::FileSystem`, so folders, names, file content, alternate data streams and allocation come through the same trait as every other `atlas-*` reader. `write::mount_writable` mounts it for writing, after checks that refuse a volume only Windows should touch.

## Features

- **MFT** records with fixups, attribute lists and extension records, resident and non-resident attributes (run lists with holes).
- Folders as **`$I30` indexes** (the root node and `INDX` blocks), the `$UpCase` table, and DOS (8.3) names hidden from listings.
- **LZNT1 compressed** files.
- **Alternate data streams** as extended attributes, named as on Windows (for example `Zone.Identifier`).
- **Symbolic links and junctions** reported as stored targets and never followed; other reparse points leave the file as it is.
- Hard links are several index entries naming one record, so they are one node.
- **Writing**: files, folders, rename and move, remove, hard links, symbolic links and junctions, alternate data streams, attributes, dates and permissions; a checker that reads a volume back.
- A **`$LogFile` Windows did not close is replayed in memory** (LFS 2.0, as Windows 10 and 11 log): redo, then undo of what was never finished. Nothing is written; `Ntfs::log_status` says what happened.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_ntfs::mount(source)?;
println!("{}", volume.info().name);

let mut stream = volume.read_dir(volume.root())?;
let mut batch = DirBatch::new();
while stream.next_batch(&mut batch, 256)? == DirProgress::More {}
for entry in batch.iter() {
    println!("{}", entry.name);
}
```

## How it works

`mount` parses the boot sector (`boot`), finds the `$MFT` record (`record`) and builds the stream of the MFT's own data (`runs`); every other record is then read from that stream. Node ids are MFT record numbers and the root is record 5. A listing hides the first 16 records (the metadata files).

Sizes and dates in a listing come from the folder's index entry, like Windows' own listings, and can lag the file; `metadata` reads the file's own record.

## Limits

The writer adds no `$LogFile` records and refuses a volume whose log is not clean or that is hibernated. A version 1.1 log, or one holding an operation this crate does not know, is not replayed (the volume is then read as it is). EFS-encrypted files are listed and marked (`EntryFlags::ENCRYPTED`). With a key provider set (`Ntfs::set_key_provider`; the `pfx` feature has one that opens a `.pfx` file, a provider can also use a certificate store without ever handing out the private key) AES-256 files, and their alternate streams, are decrypted as they are read, nothing cached or stored; without one `open` says no certificate has been chosen. The writer never changes an encrypted file or makes anything in an encrypted folder. Cargo features: `efs` (the cipher), `pfx` (`.pfx` provider; `p12-keystore`, `rsa` 0.10).

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is validated before use. Damage is returned as an error, never a panic, an unchecked index or an unbounded loop.
- **Lints enforce it.** Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are on for the library code.
- **Writing is explicit.** `mount` never writes; only `write::engine::mount_writable` does, after its checks.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` run the parsers, the writer and the log replay on arbitrary bytes.

## Install

```toml
[dependencies]
atlas-ntfs = "26.2.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

Minimum supported Rust version: 1.88 (edition 2024).

## Documentation

Guides and reference live at [disk-atlas.julianloy.com/docs](https://disk-atlas.julianloy.com/docs).

## Licence

MPL-2.0 (see [LICENSE](LICENSE)). Releases before 26.1.1-a were published under MIT OR Apache-2.0 and stay under it.

<!-- atlas-family -->
## The atlas family

`atlas-ntfs` is one of the `atlas-*` crates: safe-Rust readers, and for many formats writers, for disks and disk images, built for [Disk Atlas](https://github.com/05Narwhal/DiskAtlas), a fast cross-platform file explorer that reads disks the host OS cannot. Most share the traits in [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core).

| Crate | What it does |
|---|---|
| [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core) | Core traits and types for reading filesystems and disk images: BlockSource, FileSystem, DirStream and one error type |
| [`atlas-affs`](https://github.com/05Narwhal/atlas-affs) | Read and write Amiga OFS and FFS volumes (ADF floppies and HDF hard disk images): hash-table folders, extension blocks, bitmaps, international mode and long names |
| [`atlas-apfs`](https://github.com/05Narwhal/atlas-apfs) | Read and write APFS containers: checkpoints, object maps, volumes, snapshots, sealed volumes, extended attributes and decmpfs compression |
| [`atlas-archive`](https://github.com/05Narwhal/atlas-archive) | Read-only parsers for cpio, ar, CAB, LHA and StuffIt archives, with their decompressors, in safe Rust |
| [`atlas-bitlocker`](https://github.com/05Narwhal/atlas-bitlocker) | Read and write BitLocker encrypted volumes: FVE metadata, password and recovery-password unlock, AES-XTS and AES-CBC sector decryption |
| [`atlas-btrfs`](https://github.com/05Narwhal/atlas-btrfs) | Read and write Btrfs volumes: copy-on-write transactions, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd read and written, four checksum kinds |
| [`atlas-casefold`](https://github.com/05Narwhal/atlas-casefold) | The case-insensitive name fold of Linux casefold folders (ext4 and F2FS, Unicode 12.1): canonical decomposition, full case folding, default ignorables removed |
| [`atlas-corestorage`](https://github.com/05Narwhal/atlas-corestorage) | Read and write Apple Core Storage volumes: FileVault 2 and Mac OS Extended (Journaled, Encrypted) unlock by passphrase or recovery key, the logical-to-physical map, and a decrypting block source for the HFS+ volume inside |
| [`atlas-cramfs`](https://github.com/05Narwhal/atlas-cramfs) | Read cramfs images (both byte orders, any block size, explicit holes, the padded boot-sector form) and rebuild one with changes |
| [`atlas-dc42`](https://github.com/05Narwhal/atlas-dc42) | Read DiskCopy 4.2 floppy disk images |
| [`atlas-dmg`](https://github.com/05Narwhal/atlas-dmg) | Read and write Apple disk images (UDIF .dmg): zlib, bzip2, LZFSE, LZMA and ADC chunks, plus a bounded property list parser |
| [`atlas-dsstore`](https://github.com/05Narwhal/atlas-dsstore) | Read and write the macOS Finder .DS_Store file: its buddy allocator and B-tree, every record kept, and the Trash put-back records |
| [`atlas-erofs`](https://github.com/05Narwhal/atlas-erofs) | Read EROFS images (Android and container read-only filesystem): uncompressed, chunked, LZ4, LZMA, DEFLATE and Zstandard compressed files, xattrs |
| [`atlas-exfat`](https://github.com/05Narwhal/atlas-exfat) | Read and write exFAT volumes: boot sector, allocation bitmap, entry sets, contiguous and chained files |
| [`atlas-ext`](https://github.com/05Narwhal/atlas-ext) | Read and write ext2, ext3 and ext4 volumes: extents and block maps, htree and casefold folders, inline data, extended attributes, metadata checksums and journal replay |
| [`atlas-f2fs`](https://github.com/05Narwhal/atlas-f2fs) | Read and write F2FS volumes straight on the volume (checkpoints, roll-forward recovery, POSIX ACLs, compressed clusters) without a driver or a mount |
| [`atlas-fat`](https://github.com/05Narwhal/atlas-fat) | Read and write FAT12, FAT16 and FAT32 volumes: boot sector, cluster chains, 8.3 and long names |
| [`atlas-hfs`](https://github.com/05Narwhal/atlas-hfs) | Read and write classic HFS (Mac OS Standard) volumes: master directory block, catalog and extents B-trees, forks, Mac text encodings |
| [`atlas-hfsplus`](https://github.com/05Narwhal/atlas-hfsplus) | Read and write HFS+ and HFSX volumes: catalog and extents B-trees, hard links, decmpfs compression, extended attributes and journal replay |
| [`atlas-hop`](https://github.com/05Narwhal/atlas-hop) | Hop: encrypted, resumable peer-to-peer file transfer over QUIC. Pinned mutual TLS, chunk hashes, a resume journal, hardened manifest and name parsing |
| [`atlas-iso9660`](https://github.com/05Narwhal/atlas-iso9660) | Read ISO 9660 (ECMA-119) discs with Joliet and Rock Ridge extensions |
| [`atlas-ldm`](https://github.com/05Narwhal/atlas-ldm) | Windows Dynamic Disks (LDM): read the database, build simple, spanned, striped, mirrored and RAID-5 volumes, write through to the first three |
| [`atlas-littlefs`](https://github.com/05Narwhal/atlas-littlefs) | Read and write littlefs 2.0 and 2.1 images: metadata pairs with their commit logs, CTZ skip-lists, inline files and user attributes |
| [`atlas-luks`](https://github.com/05Narwhal/atlas-luks) | Read and write LUKS1 and LUKS2 encrypted volumes: keyslot unlock with PBKDF2 or Argon2, AES-XTS and AES-CBC sector decryption and encryption |
| [`atlas-lvm`](https://github.com/05Narwhal/atlas-lvm) | Read LVM2 physical volumes and volume groups: labels, metadata areas, the text metadata, linear, striped and mirrored logical volumes; write through linear and striped ones |
| [`atlas-ntfs`](https://github.com/05Narwhal/atlas-ntfs) | Read and write NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points |
| [`atlas-optical`](https://github.com/05Narwhal/atlas-optical) | Talk to CD, DVD and Blu-ray drives with MMC commands over SCSI pass-through (Windows, Linux): drive and media discovery, reading, sequential and random writing, closing; with an emulated drive for tests |
| [`atlas-partition`](https://github.com/05Narwhal/atlas-partition) | Read GPT, MBR and Apple Partition Map partition tables, with damage reported instead of hidden |
| [`atlas-picker`](https://github.com/05Narwhal/atlas-picker) | Show Disk Atlas as your app's open, save and folder dialog on Windows, macOS and Linux, with the system dialog as the fallback |
| [`atlas-qcow2`](https://github.com/05Narwhal/atlas-qcow2) | Read and write QEMU qcow2 disk images (versions 2 and 3): backing files, compressed and zero clusters, internal snapshots, allocate-on-write with crash-safe ordering |
| [`atlas-raid`](https://github.com/05Narwhal/atlas-raid) | Read and write Linux MD RAID (mdadm) arrays: superblocks 0.90 and 1.x, RAID 0, 1, 4, 5, 6 and 10 read, degraded too, RAID 0, 1 and 10 written through |
| [`atlas-simg`](https://github.com/05Narwhal/atlas-simg) | Read Android sparse images (simg) as a plain BlockSource: raw, fill and don't-care chunks |
| [`atlas-spaces`](https://github.com/05Narwhal/atlas-spaces) | Windows Storage Spaces: read the pool database and the simple, mirrored, single and dual parity, tiered and thin spaces on its member disks |
| [`atlas-sparsebundle`](https://github.com/05Narwhal/atlas-sparsebundle) | Read and write Apple sparse bundle and sparse image disk images |
| [`atlas-squashfs`](https://github.com/05Narwhal/atlas-squashfs) | Read SquashFS 4 images (gzip, lzma, lzo, xz, lz4, zstd; fragments, xattrs, export table) and rebuild one with changes |
| [`atlas-udf`](https://github.com/05Narwhal/atlas-udf) | Read and write UDF (ECMA-167, OSTA UDF 1.02 to 2.60) discs and images: in-place writing, write-once appending, formatting blank discs |
| [`atlas-vdi`](https://github.com/05Narwhal/atlas-vdi) | Read VirtualBox VDI virtual disks: dynamic and fixed images |
| [`atlas-veracrypt`](https://github.com/05Narwhal/atlas-veracrypt) | Read and write VeraCrypt and TrueCrypt volumes: header unlock (password, PIM, keyfiles), every PRF, cipher and cascade in XTS mode, hidden volumes, and a decrypting block device for the file system inside |
| [`atlas-vhd`](https://github.com/05Narwhal/atlas-vhd) | Read Microsoft VHD and VHDX virtual disks (fixed, dynamic and differencing) and write fixed VHDs |
| [`atlas-vmdk`](https://github.com/05Narwhal/atlas-vmdk) | Read VMware VMDK virtual disks: monolithic sparse, stream-optimized and descriptor-based images |
| [`atlas-wim`](https://github.com/05Narwhal/atlas-wim) | Read Windows Imaging (WIM) files: images, file trees and the XPRESS and LZX decompressors, in safe Rust |
| [`atlas-xfs`](https://github.com/05Narwhal/atlas-xfs) | Read XFS volumes, versions 4 and 5, and write version 5 through its own log: no driver, no mount |
| [`atlas-zfs`](https://github.com/05Narwhal/atlas-zfs) | Find ZFS pools: the vdev labels, the uberblock ring and the vdev tree, with each pool's layout and the devices that are missing. Datasets are not read |

Made by Julian A. Loy · [julianloy.com](https://julianloy.com) · [Documentation](https://disk-atlas.julianloy.com/docs)
## Capabilities

<!-- capabilities:ntfs -->
**NTFS** (filesystem)

| Feature | Read | Write |
|---|---|---|
| Browse | real images (`release:NTFS`): Windows-made base volumes | - |
| Read data | real images (`release:NTFS`) | - |
| Compression | generated images (`test:a_compressed_file_reads_through_a_mounted_volume`): LZNT1 | - |
| Alternate data streams | generated images (`test:streams_are_written_replaced_and_removed`): read as extended attributes | generated images (`test:streams_are_written_replaced_and_removed`): named streams of files and folders are created, replaced and removed (up to 128 an item), with crash cuts for both; Windows chkdsk was clean after a copy that wrote one, and has not judged a removal |
| Symbolic links | generated images (`test:links_to_paths_are_read_back_and_indexed`): reported as stored, never followed | - |
| Hard links | generated images (`test:a_link_is_one_file_under_two_names`) | - |
| ACLs | real images (`test:every_node_of_a_windows_made_volume_reads_back_a_valid_descriptor`): owner, group and every entry of the DACL and SACL are parsed (`security::Descriptor`); every item of a Windows-made volume with ACL folders reads back a valid descriptor, and `$Secure` is checked link by link; Properties shows them | real images (`release:NTFS`): a new item takes the parent's inheritable entries; `set_security` for one item and below a folder; Windows chkdsk clean with no event 55 on the images where the engine wrote `$Secure`; a copy inside the volume keeps owner and explicit entries and re-inherits (done by Disk Atlas); reading the descriptors back with `icacls` was a hand check (checked by hand) |
| Encryption | real images (`test:windows_made_efs_files_decrypt_to_the_recorded_hashes`): EFS (AES-256) files are listed and marked (`EntryFlags::ENCRYPTED`) and read, with their alternate streams, through a `KeyProvider` (a `.pfx` file with feature `pfx`; a provider can also be written over a certificate store, and Disk Atlas has a Windows one that has not been run yet): every file of a Windows-made volume decrypts to the SHA-256 Windows recorded before encrypting; ECC keys and files made with DESX or 3DES are not read; the entry of a recovery agent is tried and has not been tested on a real one; a copy leaves encrypted files out | not supported (`test:nothing_is_written_into_an_encrypted_folder_and_an_encrypted_file_is_not_overwritten`): EFS is never written: an encrypted file's content and streams are not changed, nothing is made in an encrypted folder; renaming and removing them is allowed |
| Journal | partial (`test:finished_changes_are_redone_and_unfinished_ones_taken_back`): an unclean $LogFile is replayed in memory: six crash images Windows 11 made (writers paused during the copy, 2 MiB logs only) match its own recovery file for file; a version 1.1 log (Windows 11 cannot make one, so none was measured) or an operation not measured is not replayed and Ntfs::log_status says so | not supported: the writer adds no $LogFile records: it refuses an unclean log or hibernation and marks the volume dirty while it writes |
| Create | - | real devices (`release:NTFS`): on Windows, proven on a real device |
| Rename and move | - | real devices (`release:NTFS`): on Windows, proven on a real device |
| Remove | - | real devices (`release:NTFS`): on Windows, proven on a real device |
| Overwrite | - | real devices (`release:NTFS`): on Windows, proven on a real device |
| Check | - | real images (`release:NTFS`): Windows chkdsk after its own replay; ntfsfix -n |
| Crash safety | - | partial (`release:NTFS`): cuts on Windows-made bases, judged by chkdsk: 25 through file operations (clean on 9, the other 16 clean after chkdsk /f /x: the $MFTMirr lags the $MFT), 44 through splits and merges of a folder index and 16 through a growth of the $MFT (all clean, after chkdsk /f at most, which reconnects new files the cut left out of their folder and frees what the cut leaked; no name that was there before is lost); on a volume too full for a second copy of the index blocks a removal updates them in place and is not crash safe |
| Verify after write | - | implemented (`test:a_copy_that_reads_back_wrong_stops_and_names_the_file`): every file copied in is read back after the commit and compared with the source (done by Disk Atlas, not by this crate); a difference stops the job and names the file; on by default except NTFS on Windows |
| Repair inside a write | - | generated images (`test:the_first_write_mends_the_space_maps_and_keeps_the_old_bytes`): clusters and MFT records marked used that nothing holds are freed, and ones in use that are marked free are marked used (`$Bitmap`, `$MFT:$BITMAP`), as chkdsk /f does, with a repair journal that keeps the old bytes first; nothing is repaired when anything else is wrong, and a volume whose space in use is marked free and cannot be repaired is then refused; `$MFTMirr` is not repaired (the mount refuses a mirror that disagrees), nor are system files' clusters marked free; judged by chkdsk on copies of two Windows-made volumes with the faults put in: repaired ones are clean; a cut during the repair leaves the faults it had, which chkdsk /f mends, and a later cut leaves what the same new file leaves without a repair (leaked clusters, unused security descriptors, an orphaned file), which chkdsk /f also mends; clusters BitLocker owns are never freed, and no repair under BitLocker has been judged by chkdsk |

Names: up to 255 UTF-16 units, UTF-16, case-insensitive through $UpCase; refused: NUL, slash, backslash, colon, and the Windows device names.
<!-- /capabilities:ntfs -->
