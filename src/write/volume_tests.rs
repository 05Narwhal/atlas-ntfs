// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One test per refusal of [`super::volume::preflight`], and hostile bytes.

use std::sync::Arc;

use super::fixture::{CLUSTER, Fixture, clean_log};
use super::logfile::tests::page;
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, HealthFlag, JournalState, VolumeUuid, WriteVerdict};
use atlas_fs_core::io::block::MemSource;

/// The reason the fixture is refused with, or `None` when it passes.
fn verdict(f: &Fixture) -> Option<String> {
    let fs = crate::mount(Arc::new(MemSource::new(f.build()))).expect("mounts");
    let got = match fs.check_writable() {
        Ok(()) => None,
        Err(Error::ReadOnly { reason }) => Some(reason.into_owned()),
        Err(other) => panic!("not a refusal: {other}"),
    };
    // health() says what the write mount does. It does not read all of `$MFT`, so the one
    // fault only that finds is reported as writable.
    let health = fs.health();
    match (&got, health.write) {
        (None, WriteVerdict::Allowed) => assert!(f.nonres_mft_bitmap && health.flags.is_empty()),
        // The preflight passes a resident `$MFT:$BITMAP`; the writer's opening refuses it.
        (None, WriteVerdict::Refused(HealthFlag::ReadOnlyFeature)) => {
            assert!(!f.nonres_mft_bitmap, "{health:?}");
        }
        (Some(_), WriteVerdict::Refused(flag)) => assert!(health.flags.contains(&flag)),
        (Some(_), WriteVerdict::Unknown) => assert!(f.backup_fill.is_some(), "{got:?}"),
        (Some(_), WriteVerdict::Allowed) => assert!(!f.clear_records.is_empty(), "{got:?}"),
        other => panic!("health disagrees with the write mount: {other:?} {health:?}"),
    }
    got
}

fn refused(f: &Fixture, needle: &str) {
    let got = verdict(f).unwrap_or_else(|| panic!("accepted, expected a refusal: {needle}"));
    assert!(
        got.contains(needle),
        "refused with {got:?}, expected {needle:?}"
    );
}

#[test]
fn a_good_volume_passes() {
    assert_eq!(verdict(&Fixture::default()), None);
    let fs = Fixture::default().mount();
    let state = fs.volume_state().unwrap();
    assert_eq!((state.major, state.minor, state.flags), (3, 1, 0));
}

#[test]
fn the_reset_log_and_the_other_hiberfil_states_pass() {
    let f = Fixture {
        log: vec![0xFF; 16 * CLUSTER],
        hiberfil: Some([0; 4]),
        ..Fixture::default()
    };
    assert_eq!(verdict(&f), None);
    // Windows wipes the header on resume, and other tags are not hibernation.
    let f = Fixture {
        hiberfil: Some(*b"wake"),
        ..Fixture::default()
    };
    assert_eq!(verdict(&f), None);
}

#[test]
fn other_ntfs_versions_are_refused() {
    for (major, minor) in [(1, 2), (3, 0), (3, 2), (4, 0)] {
        let f = Fixture {
            major,
            minor,
            ..Fixture::default()
        };
        refused(&f, &format!("({major}.{minor}) is read-only"));
    }
}

#[test]
fn each_volume_flag_is_refused() {
    for flag in [0x0001u16, 0x0002, 0x0004, 0x0010, 0x4000] {
        let f = Fixture {
            flags: flag,
            ..Fixture::default()
        };
        assert!(verdict(&f).is_some(), "flag {flag:#x} was accepted");
    }
    refused(
        &Fixture {
            flags: 0x0001,
            ..Fixture::default()
        },
        "needing a check",
    );
    // The harmless flags (mounted on NT4, repair object id, modified by
    // chkdsk) are not refusals.
    for flag in [0x0008u16, 0x0020, 0x8000] {
        let f = Fixture {
            flags: flag,
            ..Fixture::default()
        };
        assert_eq!(verdict(&f), None, "flag {flag:#x} was refused");
    }
}

#[test]
fn an_unclean_log_is_refused() {
    // A client still has the log open.
    let mut log = page(b"RSTR", 2, 0, 0);
    log.extend_from_slice(&page(b"RSTR", 1, 0, 0));
    log.resize(16 * CLUSTER, 0xFF);
    refused(
        &Fixture {
            log,
            ..Fixture::default()
        },
        "did not shut this volume down cleanly",
    );
    // Damaged: all zero; a log that is reset except for its last byte.
    refused(
        &Fixture {
            log: vec![0; 16 * CLUSTER],
            ..Fixture::default()
        },
        "did not shut this volume down cleanly",
    );
    let mut almost = vec![0xFF; 16 * CLUSTER];
    almost[16 * CLUSTER - 1] = 0;
    refused(
        &Fixture {
            log: almost,
            ..Fixture::default()
        },
        "did not shut this volume down cleanly",
    );
}

#[test]
fn hibernation_and_fast_startup_are_refused_in_any_case() {
    for tag in [*b"hibr", *b"HIBR", *b"HiBr"] {
        refused(
            &Fixture {
                hiberfil: Some(tag),
                ..Fixture::default()
            },
            "hibernated or used Fast Startup",
        );
    }
}

#[test]
fn a_mirror_that_differs_is_refused() {
    refused(
        &Fixture {
            mirror_differs: true,
            ..Fixture::default()
        },
        "MFT and its mirror disagree",
    );
}

#[test]
fn a_missing_or_different_backup_boot_sector_is_refused() {
    refused(
        &Fixture {
            backup_blank: true,
            ..Fixture::default()
        },
        "boot sector and its backup",
    );
    refused(
        &Fixture {
            no_backup: true,
            ..Fixture::default()
        },
        "shorter than the volume",
    );
}

#[test]
#[allow(clippy::single_range_in_vec_init)]
fn the_backup_sector_bitlocker_leaves_passes_only_under_bitlocker() {
    // Measured on Windows-encrypted volumes: the last sector is all 0x57.
    let f = Fixture {
        backup_fill: Some(0x57),
        ..Fixture::default()
    };
    // A plain volume with that last sector stays read-only (Julian, e1130070942521).
    refused(&f, "boot sector and its backup");
    // The caller that knows it is under BitLocker gets it accepted, together
    // with the reserved-space check (the fixture's system clusters stand in).
    let fs = f.mount();
    let c = CLUSTER as u64;
    fs.check_writable_under_bitlocker(&[0..c]).unwrap();
    fs.check_writable_under_bitlocker(&[]).unwrap();
    let size = super::fixture::CLUSTERS as u64 * c;
    assert!(fs.check_writable_under_bitlocker(&[0..size]).is_err());
    // Any other fill, and one byte off the fill, is a damaged backup in both.
    for fill in [0x00u8, 0x56, 0x58, 0xFF] {
        let g = Fixture {
            backup_fill: Some(fill),
            ..Fixture::default()
        };
        refused(&g, "boot sector and its backup");
        assert!(matches!(
            g.mount().check_writable_under_bitlocker(&[]),
            Err(Error::ReadOnly { .. })
        ));
    }
    let mut img = f.build();
    let last = img.len() - 1;
    img[last] = 0;
    let fs = crate::mount(Arc::new(MemSource::new(img))).expect("mounts");
    assert!(matches!(
        fs.check_writable_under_bitlocker(&[]),
        Err(Error::ReadOnly { .. })
    ));
    // A good backup passes both ways.
    let good = Fixture::default().mount();
    good.check_writable().unwrap();
    good.check_writable_under_bitlocker(&[0..c]).unwrap();
}

#[test]
#[allow(clippy::single_range_in_vec_init)]
fn bitlockers_reserved_space_must_be_marked_used() {
    let f = Fixture::default();
    let fs = f.mount();
    let c = CLUSTER as u64;
    // The system files of the fixture sit in the first clusters.
    fs.check_reserved_in_use(&[0..c]).unwrap();
    fs.check_reserved_in_use(&[]).unwrap();
    fs.check_reserved_in_use(&[5..5]).unwrap();
    // Past the volume, and a range that includes a free cluster.
    let size = super::fixture::CLUSTERS as u64 * c;
    assert!(fs.check_reserved_in_use(&[size - c..size + 1]).is_err());
    assert!(fs.check_reserved_in_use(&[size..size + 10]).is_err());
    assert!(fs.check_reserved_in_use(&[0..size]).is_err());
    // A used cluster whose bit is cleared fails, and the neighbours pass.
    let g = Fixture {
        clear_clusters: vec![2],
        ..Fixture::default()
    }
    .mount();
    g.check_reserved_in_use(&[0..2 * c]).unwrap();
    assert!(g.check_reserved_in_use(&[2 * c..3 * c]).is_err());
    assert!(g.check_reserved_in_use(&[2 * c + 7..2 * c + 8]).is_err());
    assert!(g.check_reserved_in_use(&[c..3 * c]).is_err());
}

#[test]
fn a_damaged_case_table_is_refused() {
    refused(
        &Fixture {
            upcase_table: false,
            ..Fixture::default()
        },
        "case table is damaged",
    );
}

#[test]
fn a_bitmap_that_frees_a_system_file_cluster_is_refused() {
    // One cluster of each system file the check covers: $MFT, $MFTMirr,
    // $LogFile, $Bitmap, $Boot, $UpCase, $Secure:$SDS and $Extend's $R.
    for lcn in [4usize, 20, 32, 36, 0, 41, 100, 184, 185] {
        refused(
            &Fixture {
                clear_clusters: vec![lcn],
                ..Fixture::default()
            },
            "free-space map is damaged",
        );
    }
}

#[test]
fn an_mft_bitmap_that_frees_a_record_in_use_is_refused() {
    for rec in [5usize, 11, 24] {
        refused(
            &Fixture {
                clear_records: vec![rec],
                ..Fixture::default()
            },
            "free-space map is damaged",
        );
    }
    refused(
        &Fixture {
            hiberfil: Some([0; 4]),
            clear_records: vec![25],
            ..Fixture::default()
        },
        "free-space map is damaged",
    );
}

#[test]
fn unusual_layouts_are_refused() {
    // The geometry says records of 512 or 2048 bytes, or index blocks of
    // 1024, 2048 or 8192 bytes: the volume mounts for reading but is not
    // written.
    for (record, block) in [
        (512u32, 4096u32),
        (2048, 4096),
        (1024, 1024),
        (1024, 2048),
        (1024, 8192),
    ] {
        let mut fs = Fixture::default().mount();
        fs.geo.record_size = record;
        fs.geo.index_block_size = block;
        match fs.check_writable() {
            Err(Error::ReadOnly { reason }) => assert!(reason.contains("Unusual volume layout")),
            other => panic!("({record}, {block}): {other:?}"),
        }
    }
    // The shapes the writer handles pass the layout check.
    for record in [1024u32, 4096] {
        let mut fs = Fixture::default().mount();
        fs.geo.record_size = record;
        // (The later checks may refuse a record size this volume does not
        // really have; only the layout refusal is ruled out here.)
        if let Err(Error::ReadOnly { reason }) = fs.check_writable() {
            assert!(!reason.contains("Unusual volume layout"));
        }
    }
}

#[test]
fn a_case_table_of_the_wrong_size_is_refused() {
    refused(
        &Fixture {
            upcase_size: 4096,
            ..Fixture::default()
        },
        "case table is damaged",
    );
}

#[test]
fn missing_system_files_are_refused() {
    refused(
        &Fixture {
            secure: false,
            ..Fixture::default()
        },
        "missing system files",
    );
    refused(
        &Fixture {
            extend_reparse: false,
            ..Fixture::default()
        },
        "missing system files",
    );
}

#[test]
fn the_fixtures_own_log_is_the_clean_form() {
    assert_eq!(clean_log().len(), 16 * CLUSTER);
    assert_eq!(verdict(&Fixture::default()), None);
}

#[test]
fn hostile_bytes_in_the_checked_structures_never_panic() {
    // Flip bytes of the records the checks read, of the boot sector, the log
    // and the bitmap, one at a time: the preflight answers (a pass, a
    // refusal or an error), never panics or hangs.
    let base = Fixture::default().build();
    let at = |n: usize| 4 * CLUSTER + n * CLUSTER;
    let mut spots: Vec<usize> = (0..512).collect();
    for n in 0..12usize {
        spots.extend((0..0x100).map(|i| at(n) + i));
    }
    spots.extend((0..64).map(|i| 40 * CLUSTER + i));
    spots.extend((0..64).map(|i| 40 * CLUSTER + 4096 + i));
    spots.extend((0..16).map(|i| 36 * CLUSTER + i));
    for i in spots {
        let mut img = base.clone();
        img[i] ^= 0xA5;
        if let Ok(fs) = crate::mount(Arc::new(MemSource::new(img))) {
            let _ = fs.check_writable();
        }
    }
}

#[test]
fn attributes_joins_the_extents_an_attribute_list_names() {
    use crate::node::RawBody;
    use crate::test_volume as tv;
    use atlas_fs_core::io::block::BlockSource;
    let fs = crate::mount(Arc::new(MemSource::new(tv::standard().image))).unwrap();
    let attrs = fs.ctx().attributes(tv::R_FRAG).unwrap();
    let data = attrs
        .iter()
        .find(|a| a.ty == crate::attr::DATA && a.name.is_empty())
        .expect("frag.bin has data");
    let RawBody::NonResident(file) = &data.body else {
        panic!("frag.bin is non-resident");
    };
    // Two extents in two records, joined into one stream of 4000 bytes.
    assert_eq!(file.len(), 4000);
    assert_eq!(file.runs().runs().len(), 2);
    // An unused record and a record number past the MFT are refusals, not panics.
    assert!(fs.ctx().attributes(12).is_err());
    assert!(fs.ctx().attributes(1 << 40).is_err());
}

#[test]
fn volume_information_values_that_are_too_short_are_errors() {
    use crate::volinfo::VolumeState;
    for len in 0..12 {
        assert!(VolumeState::parse(&vec![0u8; len]).is_err(), "{len}");
    }
    let mut v = vec![0u8; 16];
    v[8] = 3;
    v[9] = 1;
    v[10] = 0x01;
    let s = VolumeState::parse(&v).unwrap();
    assert!(s.has(crate::volinfo::FLAG_DIRTY));
    assert!(!s.has(crate::volinfo::FLAG_CHKDSK_UNDERWAY));
}

/// Real images made by `mkntfs` (ntfs-3g 2022.10) with 4 KiB and 1 KiB
/// clusters: `Y3_N0_IMAGES` is a list of paths separated by `;`.
/// Run with `--ignored` after making them (`tools/y3` notes in the design's
/// "Changes during build").
#[test]
#[ignore = "needs images made by mkntfs: set Y3_N0_IMAGES"]
fn mkntfs_images_pass_the_preflight() {
    use atlas_fs_core::io::file::FileSource;
    let paths = std::env::var("Y3_N0_IMAGES").expect("Y3_N0_IMAGES");
    for path in paths.split(';') {
        let source = Arc::new(FileSource::open(std::path::Path::new(path)).unwrap());
        let fs = crate::mount(source).unwrap();
        let state = fs.volume_state().unwrap();
        assert_eq!((state.major, state.minor, state.flags), (3, 1, 0), "{path}");
        fs.check_writable()
            .unwrap_or_else(|e| panic!("{path}: {e}"));
    }
}

/// Windows-encrypted volumes, decrypted to files (`Y3_F4_IMAGES`, a list
/// separated by `;`; made by atlas-bitlocker's `real_header_fields_and_decrypted_dump`):
/// the under-BitLocker preflight accepts their backup boot sector (all `0x57`; the plain one refuses it) and `$Bitmap`
/// marks BitLocker's reserved space (measured: three 64 KiB metadata blocks
/// and the 8 KiB header copy) as used.
#[test]
#[ignore = "needs decrypted Windows BitLocker volumes: set Y3_F4_IMAGES"]
#[allow(clippy::single_range_in_vec_init)]
fn windows_bitlocker_volumes_pass_the_preflight_and_account_for_their_space() {
    use atlas_fs_core::io::file::FileSource;
    let Ok(list) = std::env::var("Y3_F4_IMAGES") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let fs = crate::mount(Arc::new(
            FileSource::open(std::path::Path::new(path)).unwrap(),
        ))
        .unwrap();
        assert!(fs.check_writable().is_err(), "{path}: plain preflight");
        let reserved = [
            35_586_048..35_651_584,
            50_966_528..51_032_064,
            66_347_008..66_412_544,
            35_651_584..35_659_776,
        ];
        fs.check_writable_under_bitlocker(&reserved)
            .unwrap_or_else(|e| panic!("{path}: under BitLocker: {e}"));
        // And a range of free space (the end of the volume) is refused.
        let end = fs.geo.volume_bytes;
        assert!(fs.check_reserved_in_use(&[end - 65_536..end]).is_err());
    }
}

#[test]
fn a_mirror_with_another_update_sequence_number_passes() {
    // Same content, different USN: what two writes at different times leave.
    assert_eq!(
        verdict(&Fixture {
            mirror_usn_differs: true,
            ..Fixture::default()
        }),
        None
    );
}

/// Measurements on Windows-made volumes (N1, design §5.2): the form of the
/// records the `$MFT` bitmap calls free. Reads the VHD files only. Run with
/// `Y3_N1_VHDS=<base-4k.vhd;base-64k.vhd> cargo test --lib measure_windows -- --ignored --nocapture`.
#[test]
#[ignore = "needs Windows-made VHDs: set Y3_N1_VHDS"]
#[allow(clippy::print_stdout)]
fn measure_windows_unused_records() {
    use atlas_fs_core::io::block::{BlockSource, MemSource};
    let Ok(list) = std::env::var("Y3_N1_VHDS") else {
        return;
    };
    for path in list.split(';').filter(|p| !p.is_empty()) {
        let file = std::fs::read(path).expect("the VHD reads");
        // A fixed VHD is the raw disk plus a 512-byte footer; find the NTFS
        // boot sector (OEM id at offset 3) on a sector boundary.
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))
            .expect("an NTFS boot sector");
        let fs = crate::mount(Arc::new(MemSource::new(file[at..].to_vec()))).expect("mounts");
        let size = u64::from(fs.geo.record_size);
        let records = fs.mft.len() / size;
        let attrs = fs.ctx().attributes(0).unwrap();
        let bm = attrs
            .iter()
            .find(|a| a.ty == crate::attr::BITMAP && a.name.is_empty())
            .expect("$MFT:$BITMAP");
        let resident = matches!(bm.body, crate::node::RawBody::Resident(_));
        let src = super::volume::source_of(&bm.body);
        let mut bits = vec![0u8; src.len() as usize];
        src.read_at(0, &mut bits).unwrap();
        let bit = |n: u64| {
            bits.get((n / 8) as usize)
                .is_some_and(|b| b & (1 << (n % 8)) != 0)
        };
        let mut zero = 0u64;
        let mut file_hdr = 0u64;
        let mut seqs = std::collections::BTreeSet::new();
        let mut flags = std::collections::BTreeSet::new();
        let mut buf = vec![0u8; size as usize];
        for n in 0..records {
            fs.mft.read_at(n * size, &mut buf).unwrap();
            if bit(n) {
                continue;
            }
            if buf.starts_with(b"FILE") {
                file_hdr += 1;
                seqs.insert(u16::from_le_bytes([buf[0x10], buf[0x11]]));
                flags.insert(u16::from_le_bytes([buf[0x16], buf[0x17]]));
            } else if buf.iter().all(|&b| b == 0) {
                zero += 1;
            }
        }
        let b16: String = (16..24).map(|n| if bit(n) { '1' } else { '0' }).collect();
        let b24: String = (24..40).map(|n| if bit(n) { '1' } else { '0' }).collect();
        println!(
            "{path}: cluster {} record {} records {records} bitmap bytes {} resident {resident}; free records: {zero} all zero, {file_hdr} with FILE (seq {seqs:?}, flags {flags:?}); bits 16..24 = {b16}, 24..40 = {b24}",
            fs.geo.cluster_size,
            size,
            bits.len()
        );
        // A record the bitmap calls free at 16..24, if any, in full.
        for n in 16..24u64 {
            fs.mft.read_at(n * size, &mut buf).unwrap();
            if n == 16 {
                println!(
                    "  record 16 head {:02x?} tail {:02x?}",
                    &buf[..0x48],
                    &buf[0x1F0..0x200]
                );
            }
            println!(
                "  record {n}: bit {} first 8 {:02x?} nonzero bytes {}",
                bit(n),
                &buf[..8],
                buf.iter().filter(|&&b| b != 0).count()
            );
        }
    }
}

/// A fixture the whole write mount takes, not only the preflight.
fn writable() -> Fixture {
    Fixture {
        nonres_mft_bitmap: true,
        ..Fixture::default()
    }
}

#[test]
fn health_names_the_state_and_the_write_mount_does_what_it_says() {
    let clean_log = || Fixture::default().log;
    let cases = [
        (writable(), None),
        (
            Fixture {
                flags: 0x0001,
                ..writable()
            },
            Some(HealthFlag::Dirty),
        ),
        (
            Fixture {
                hiberfil: Some(*b"hibr"),
                ..writable()
            },
            Some(HealthFlag::Hibernated),
        ),
        (
            Fixture {
                log: vec![0; clean_log().len()],
                ..writable()
            },
            Some(HealthFlag::UnreplayedJournal),
        ),
        (
            Fixture {
                minor: 2,
                ..writable()
            },
            Some(HealthFlag::ReadOnlyFeature),
        ),
        (
            Fixture {
                mirror_differs: true,
                ..writable()
            },
            Some(HealthFlag::ErrorsRecorded),
        ),
    ];
    for (f, flag) in cases {
        let image = Arc::new(atlas_fs_core::io::block::MemTarget::new(f.build()));
        let reader = crate::mount(image.clone()).unwrap();
        // A log that is not clean is said in the volume's information too.
        let unclean = matches!(
            reader.info().journal,
            Some(JournalState::NotReplayed { .. })
        );
        assert_eq!(unclean, flag == Some(HealthFlag::UnreplayedJournal));
        let health = reader.health();
        let mounted = crate::write::engine::mount_writable(image, Default::default());
        match flag {
            None => {
                assert_eq!(health.write, WriteVerdict::Allowed);
                assert_eq!(mounted.unwrap().health().write, WriteVerdict::Allowed);
            }
            Some(flag) => {
                assert_eq!(health.write, WriteVerdict::Refused(flag), "{health:?}");
                assert!(
                    matches!(mounted.map(|_| ()), Err(Error::ReadOnly { .. })),
                    "{flag:?}"
                );
            }
        }
    }
}

#[test]
fn a_volume_has_its_serial_and_its_capabilities() {
    let fs = Fixture::default().mount();
    let Some(VolumeUuid::Serial64(serial)) = fs.volume_uuid() else {
        panic!("no serial");
    };
    assert_eq!(serial, fs.geo.serial);
    assert!(fs.capabilities().is_some());
}
