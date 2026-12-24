# Changelog

## Unreleased

- Fixed: a crash while a folder's index split or merged could leave the index damaged and names of files that were already there gone. An update that changes the tree below its root now writes the changed blocks where the old tree does not reach, flushes them, and switches to them with the folder's record. On a full volume, where there is no room for a second copy, a removal still updates in place.
- Fixed: a folder record with little room left for its index root could be given an impossible root size, and the write failed with "index root room".
- Fixed: past its reserved zone `$MFT` grew 64 records at a time into whatever was free, so about 2,300 runs filled all eight extension records and the writer stopped with "MFT full" on a mostly empty volume. The zone now follows the end of `$MFT`, a growth is in proportion to its size, and the zone set at mount is an eighth of the volume.
- API: `write::mft::GrowParams` has a field `add` (the records a growth adds) and `write::index::Changes` a field `aside`.
- `VolumeInfo::journal` says what the mount made of `$LogFile` (clean, replayed with its change counts, or not replayed and why).
- `FileSystem::capabilities`, `volume_uuid` (the 64-bit serial), `link_count` (names that are not DOS names) and `health`: the mount runs the write mount's checks of the volume's state and keeps what they say, a volume read through a replay included.

- Fixed: growing a fragmented `$MFT` whose attribute list no longer fits record 0 did not write the list, so the volume did not mount again; the old list's clusters are now freed too. Seen creating 500,000 files in one batch; `chkdsk` accepts the fixed volume (340,000 files).
- Repair inside a write: with `WriteOptions::repair`, the first write of a mount frees clusters and MFT records that nothing holds and marks the ones in use that are marked free (`$Bitmap`, `$MFT:$BITMAP`), after the journal has kept the old bytes. Nothing is repaired on a volume with anything else wrong, and one whose space in use is marked free and cannot be repaired is refused. Clusters BitLocker owns are never freed. Measured against `chkdsk /f` on copies of Windows-made volumes.
- A listing no longer shows an index entry whose record `$MFT:$BITMAP` calls free, as Windows does not (Y5 N5d).
- `FileSystem::file_attributes` (read-only, hidden, system, archive, compressed) and `FileSystem::holes` (the sparse ranges of a file; none for a compressed one), so that a copy of the volume's items can carry them (Y5 N5b).
- EFS: module `efs` parses a file's `$EFS` stream (`parse`, `EfsInfo`), `KeyProvider` is where a private key is kept (the crate never sees it), and with feature `efs` AES-256 files and their alternate streams are decrypted as they are read (`Ntfs::set_key_provider`, `efs_info`, `efs_access`). Feature `pfx` adds `efs_pfx::PfxKeys`, a provider over a `.pfx` file. Measured on volumes Windows made: every file decrypts to the hash Windows recorded. Fuzz target `efs_parse`. The write mount keeps the provider across its re-mounts.

- `mount` replays a `$LogFile` that Windows did not close (LFS 2.0), in memory: nothing is written. `Ntfs::log_status` says whether the log was clean, replayed, or could not be replayed and why. New modules `lfs` (reading the log) and `replay`.
- `Ntfs::check_writable` refuses a volume read through a replay.

## 26.1.1-a

- Licence: MPL-2.0. The releases up to 26.0.x were published under MIT OR Apache-2.0 and keep that licence; the version moves to 26.1.1-a so the new licence is on crates.io.
- Read side: `volinfo` ($VOLUME_INFORMATION version and flags, `Ntfs::volume_state`), `node::Ctx::attributes` (every attribute of a file with its stream or value).
- `write::logfile` (is the $LogFile clean?) and `write::volume::preflight` / `Ntfs::check_writable` (the read-only checks that come before any write). Nothing writes yet.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

- Initial release, extracted from Disk Atlas: NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points.
