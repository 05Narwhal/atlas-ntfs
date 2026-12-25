## Opening a volume

[`mount`] opens the NTFS volume in a source and returns an [`Ntfs`]. It only reads.

The source is the volume itself: a partition of a disk, or an image that holds only the volume. To find the partition in a whole disk image, read its partition table with `atlas-partition` first. A BitLocker volume has to be unlocked first; `atlas-bitlocker` gives the decrypted view, and that view is what you pass here.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_ntfs::mount(source)?;
let info = volume.info();
println!("{}: {:?} bytes, {:?} free", info.name, info.total_bytes, info.free_bytes);
println!("log: {:?}", volume.log_status());
# Ok(())
# }
```

### What opening does

- Checks the boot sector and takes the geometry from it ([`boot`]).
- Reads record 0, the `$MFT` itself. If it is damaged, the copy in `$MFTMirr` is used.
- Loads the volume's own `$UpCase` table, which decides how names compare.
- Looks at `$LogFile`. A volume Windows did not shut down cleanly is read through a replay of the log held in memory (see *Unclean volumes and the log*).

`mount` fails only when the boot sector is not a valid NTFS boot sector, or neither copy of record 0 is usable. Damage found later is an error from the call that meets it.

### Node ids and limits

A node id is the file's MFT record number. The root folder is record 5. Free space is counted at open only when the cluster bitmap is at most 1 MiB (about 8 million clusters, 32 GiB at the usual 4 KiB); above that `free_bytes` is `None`.

The crate's limits are public constants, such as [`MAX_RECORD`], [`MAX_CLUSTER_BYTES`] and [`MAX_DIR_ENTRIES`].

## Reading files and folders

[`Ntfs`] implements [`FileSystem`](atlas_fs_core::fs::FileSystem). Folders are read in batches. A file's content is a [`BlockSource`](atlas_fs_core::io::block::BlockSource) you read at any offset.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeKind, Stream};
use atlas_fs_core::io::block::BlockSource;

fn print_root(fs: &dyn FileSystem) -> Result<()> {
    let mut listing = fs.read_dir(fs.root())?;
    let mut batch = DirBatch::new();
    loop {
        batch.clear();
        let progress = listing.next_batch(&mut batch, 256)?;
        for entry in batch.iter() {
            println!("{} {:?}", entry.name, entry.size);
            if entry.kind == NodeKind::File {
                let content = fs.open(entry.node, Stream::Data)?;
                let mut head = vec![0; content.len().min(16) as usize];
                content.read_at(0, &mut head)?;
            }
        }
        if progress == DirProgress::Done {
            return Ok(());
        }
    }
}
```

| Question | Call |
|---|---|
| Find one name in a folder (case-insensitive) | `lookup` |
| Size, dates, kind, flags, link target | `metadata` |
| Alternate data streams | `xattrs`, `read_xattr` |
| Security descriptor | `security` |
| DOS attributes (read-only, hidden, system, archive, compressed) | `file_attributes` |
| Holes of a sparse file | `holes` |
| Where a file's clusters are | `extents` |
| How many names a file has | `link_count` |
| A map of used space | `allocation_map` |
| Name, size, free space, serial number | `info`, `volume_uuid` |
| Whether a write mount would accept the volume | `health` |

### What a listing shows

- The volume's own metadata files (records 0 to 15) are hidden.
- DOS (8.3) names are hidden when the file also has a long name. `lookup` still finds them.
- Hidden and system files are listed and carry `EntryFlags::HIDDEN`. Encrypted files carry `EntryFlags::ENCRYPTED`.
- An index entry whose record the MFT marks free is left out, as Windows leaves it out.
- Sizes and dates come from the folder's index entry, as in Windows' own listings, and can lag the file. `metadata` reads the file's own record.

### Compressed and sparse files

LZNT1-compressed files read as their plain content, one compression unit at a time ([`compressed`], [`lznt1`]). Sparse files read with zeros in their holes, and `holes` lists the ranges so a copy can keep them.

## Streams, links and reparse points

### Alternate data streams

The named `$DATA` streams of a file or folder are its extended attributes, named as on Windows (`Zone.Identifier`). Stream names compare like file names.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{FileSystem, NodeId};

fn print_streams(fs: &dyn FileSystem, node: NodeId) -> Result<()> {
    for stream in fs.xattrs(node)? {
        if let Some(bytes) = fs.read_xattr(node, &stream.name, 64 * 1024)? {
            println!("{}: {} bytes", stream.name, bytes.len());
        }
    }
    Ok(())
}
```

`read_xattr` refuses a stream larger than the limit you pass.

### Symbolic links and junctions

Both are reported as `NodeKind::Symlink`. `metadata` gives the stored target in `link_target`, and `open` gives the same text as the content. A link to a folder carries `EntryFlags::LINKS_TO_DIRECTORY`. Links are **never followed**: the target is a path on the machine that made it.

### Other reparse points

Cloud placeholders, deduplication, WOF compression and the like leave the file as it is. Content kept outside the file's own data stream is not read.

### Hard links

A file with several names is one record, so it is one node under each name. `link_count` says how many names it has, not counting DOS names.

## Security descriptors

`security` returns a file's self-relative security descriptor, as stored on the volume. Modern volumes keep descriptors in `$Secure`; the reader follows the security id through `$SII` to `$SDS` and checks each link. Older descriptors kept in the file's own record are read too. [`security::Descriptor`] parses them.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{FileSystem, NodeId};
use atlas_ntfs::security::Descriptor;

fn print_permissions(fs: &dyn FileSystem, node: NodeId) -> Result<()> {
    let Some(raw) = fs.security(node)? else {
        return Ok(());
    };
    let descriptor = Descriptor::parse(&raw)?;
    if let Some(owner) = &descriptor.owner {
        println!("owner {owner}");
    }
    if let Some(acl) = descriptor.dacl.acl() {
        for ace in &acl.aces {
            println!("type {} mask {:#x} {:?}", ace.ty, ace.mask, ace.sid);
        }
    }
    Ok(())
}
```

### Tools for permissions

| Module | What it does |
|---|---|
| [`security`] | Parse and build SIDs, ACEs, ACLs and descriptors; names of well-known SIDs; the access-right constants |
| [`security::edit`] | Permission rows as a person reads them; change rights, owner and inheritance |
| [`security::inherit`] | What a new child inherits from a parent |
| [`security::below`] | Pass a folder's permissions on to everything below it |

### Changing permissions

On a writable volume, a new item takes its parent's inheritable entries. `set_security` replaces the descriptor of **one item**. To pass a folder's permissions down, call [`security::below::apply_below`]:

```rust,no_run
use std::ops::ControlFlow;

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NodeId};
use atlas_ntfs::security::below::{Below, apply_below};

fn push_down<V: FileSystem + FileSystemWrite>(volume: &V, folder: NodeId) -> Result<()> {
    let Some(descriptor) = volume.security(folder)? else {
        return Ok(());
    };
    let report = apply_below(volume, volume, folder, &descriptor, Below::Propagate, &mut |_| {
        ControlFlow::Continue(())
    })?;
    println!("{} changed, {} skipped", report.changed, report.skipped);
    Ok(())
}
```

`Below::Propagate` keeps each item's own entries and takes the inherited ones again. `Below::Replace` drops the items' own entries. Items are written in groups, so a cancel or a crash leaves some items changed and the rest as they were.

Descriptors are written and checked with Windows `chkdsk` on test images. Reading them back with Windows' own tools has been checked by hand only.

## Encrypted files (EFS)

An EFS-encrypted file is listed with `EntryFlags::ENCRYPTED`. Its `$EFS` record names the certificates that can open it. [`Ntfs::efs_info`] reads that record; no key is needed.

```rust,no_run
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::NodeId;
use atlas_ntfs::Ntfs;

fn who_can_open(volume: &Ntfs, node: NodeId) -> Result<()> {
    if let Some(info) = volume.efs_info(node)? {
        for entry in info.entries() {
            println!("{}", entry.name);
        }
    }
    Ok(())
}
```

### Reading the content

Decryption needs the Cargo feature `efs` and a key: an [`efs::KeyProvider`] you set with [`Ntfs::set_key_provider`]. The provider unwraps each file key with a private key it keeps to itself. The crate never sees the private key.

With the feature `pfx`, `efs_pfx::PfxKeys` is a provider that opens a `.pfx` file, the format `cipher /x` and the certificate manager export.

```rust,no_run
# #[cfg(feature = "pfx")]
# fn demo(volume: &atlas_ntfs::Ntfs) -> Result<(), Box<dyn std::error::Error>> {
use std::sync::Arc;

use atlas_ntfs::efs_pfx::PfxKeys;

let file = std::fs::read("certificate.pfx")?;
let keys = PfxKeys::from_pkcs12(&file, "password of the file")?;
volume.set_key_provider(Some(Arc::new(keys)));
# Ok(())
# }
# fn main() {}
```

After that, `open` and `read_xattr` give the plain content. [`Ntfs::efs_access`] says whether a key is held before you try. [`efs::is_key_error`] tells a missing key from other failures.

### Limits

- Only AES-256 files are read, which is what Windows has written since Windows XP SP1. Files made with DESX or 3DES, and ECC keys, are not.
- Decrypted bytes go only into your buffer; nothing is cached or stored, and keys are overwritten when dropped.
- EFS is **never written**. The content and streams of an encrypted file cannot be changed, and nothing can be made in an encrypted folder. Renaming and removing are allowed.

## Unclean volumes and the log

Windows logs changes in `$LogFile`. A volume it did not close, after a crash or a pulled cable, can hold half-written structures. [`mount`] replays such a log **in memory**: redo, then undo of what never finished. Nothing is written to the source.

[`Ntfs::log_status`] says what happened:

| Value | Meaning |
|---|---|
| [`LogStatus::Clean`] | There was nothing to replay. |
| [`LogStatus::Replayed`] | What you read is the volume as Windows would find it after its own recovery. |
| [`LogStatus::NotReplayed`] | You read the volume as it is on disk. Recent changes may be missing or half there. |

The replay handles version 2.0 logs, as Windows 10 and 11 write them. It was measured against Windows on six crash images with 2 MiB logs. A version 1.1 log, or one holding an operation the crate does not know, is not replayed. [`lfs`] reads the log itself and [`replay`] applies it, if you want to look at them directly.

A hibernated volume, or one shut down with Fast Startup, is read as it is on disk. It is refused for writing.

## Writing

[`write::mount_writable`] takes a [`BlockTarget`](atlas_fs_core::io::block::BlockTarget). The mount writes nothing; it first runs every check and refuses with a reason. The writer implements [`FileSystem`](atlas_fs_core::fs::FileSystem) and [`FileSystemWrite`](atlas_fs_core::fs::FileSystemWrite), and can be used from any thread.

```rust,no_run
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::file::FileTarget;
use atlas_ntfs::write::{WriteOptions, mount_writable};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("volume.img"))?);
let volume = mount_writable(target, WriteOptions::default())?;

let times = NewTimes::default();
let folder = volume.create_dir(volume.root(), "Reports", &times)?;
let text = b"Hello from atlas-ntfs\n";
volume.create_file(folder, "hello.txt", &mut &text[..], text.len() as u64, &times, &mut |_| {
    ControlFlow::Continue(())
})?;
volume.close()?;
# Ok(())
# }
```

### Operations

| Operation | Call | Notes |
|---|---|---|
| New folder, new file | `create_dir`, `create_file` | 8.3 names are made when the volume already uses them |
| New file with holes, attributes or compression | `create_file_with` | compression needs clusters of 4 KiB or less |
| Replace a file's content | `overwrite` | a compressed file stays compressed |
| Rename and move | `rename` | |
| Remove | `remove` | a folder must be empty |
| Hard links | `link`, `remove_name`, `rename_name` | up to 1,024 names; not for folders |
| Symbolic link or junction | `create_link` | |
| Alternate data streams | `write_xattr`, `remove_xattr` | up to 128 streams an item |
| Dates | `set_times` | |
| Read-only, hidden, system, archive, compressed | `set_attributes` | |
| Permissions of one item | `set_security` | |
| Would this name be accepted? | `check_name` | |
| What is allowed on this item? | `write_support` | gives the reason when not |

### When changes reach the disk

Each call is one transaction, committed before it returns. File data is written first, then the space maps, then index blocks and records, then the frees, with a flush between the steps.

The first write sets the volume's dirty flag and `close` clears it. **Always call `close`.**

For many small files, `batch` commits once per 1,024 operations instead of once each. Reads do not see staged changes until the commit.

If a write fails after the first metadata has reached the disk, the writer refuses every later call and leaves the volume marked dirty, so Windows checks it.

### What else the writer keeps up

- The change journal (`$UsnJrnl`) when the volume has an active one.
- The quota database is marked out of date when quota tracking is on.
- `$MFT` grows when the free records run low.
- The `$MFTMirr` copy.

### What is refused

The whole volume is not written when:

- it is marked dirty, has a pending `chkdsk`, resize or upgrade, or is not NTFS 3.1;
- its `$LogFile` is not clean, or Windows is hibernated or used Fast Startup;
- the MFT and its mirror, or the boot sector and its backup, disagree;
- its record size is not 1 or 4 KiB, or its index block size is not 4 KiB;
- a system file is missing or damaged, or the image is shorter than the volume.

[`Ntfs::check_writable`] answers this from a read-only mount. Single items are refused too: system files and `System Volume Information`, case-sensitive folders, the content of encrypted files, and most changes to reparse points that are not links.

The writer adds no `$LogFile` records, so it does not have NTFS's own crash recovery.

### BitLocker

For the decrypted view of a BitLocker volume, set `under_bitlocker` in [`write::WriteOptions`] to the ranges BitLocker owns. They must be marked used, or the volume is refused.

### Crash safety

Cuts in the middle of writes were tested on images Windows made and judged by `chkdsk`. No name that was there before was lost. Some cuts need `chkdsk /f` to reconnect new files or free leaked space. On a volume too full for a second copy of the index blocks, a removal updates them in place and is **not** crash safe.

### Recycle Bin records

[`recycle`] reads and builds the `$I` files and names Windows uses in `$RECYCLE.BIN`. It only handles bytes and text; you move the files with the calls above.

## Checking and repair

[`check::check`] reads a volume and reports what is wrong with it. It never writes. It reads the disk as it is: an unclean log is not replayed first.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let report = atlas_ntfs::check::check(source);
for problem in &report.problems {
    println!("{:?}: {}", problem.kind, problem.text);
}
println!("clean: {}, crash safe: {}", report.is_clean(), report.is_crash_safe());
# Ok(())
# }
```

It looks at every MFT record, the owner of every cluster against `$Bitmap`, records against `$MFT:$BITMAP`, link counts, folder indexes, the shape of compressed and sparse attributes, `$Secure`, the `$MFTMirr` copy, the backup boot sector and the dirty flag. A report keeps at most 100 problems.

Each [`check::Problem`] has a [`check::Kind`]: `Corrupt` is damage no crash may leave; `Leak` and `Orphan` are what a crash may leave and `chkdsk` repairs. For the decrypted view of a BitLocker volume use [`check::check_under_bitlocker`].

This is the crate's own checker. It is not `chkdsk`.

### Repair inside a write

There is no separate repair command. A writable mount can mend the two space maps (`$Bitmap` and `$MFT:$BITMAP`) as part of its first write, if you give it a [`RepairJournal`](atlas_fs_core::repair::RepairJournal) with [`write::WriteOptions::with_repair`]. The journal keeps the old bytes first.

- Space marked used that nothing holds is freed, and space in use that is marked free is marked used.
- Nothing is repaired when anything else is wrong.
- A volume whose space in use is marked free and cannot be mended is refused.
- `$MFTMirr` is not repaired.

## Safety and limits

- **No `unsafe`.** The crate forbids it.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is checked before use. Damage is an error, never a panic, and no walk is unbounded.
- **Writing is explicit.** `mount` never writes; only [`write::mount_writable`] does, after its checks.
- **Verified on real media.** Windows-made volumes are used for reading. Creating, renaming, removing and overwriting have been proven on a real device, on Windows. Compression, streams, links and repair are tested on generated or copied images.
- **Fuzzed.** The parsers, the writer and the log replay have `cargo-fuzz` targets in `fuzz/`.

[`CAPABILITIES`] is the same information as data: each feature, read and write, and how it is known. Keep a backup of anything that matters.
