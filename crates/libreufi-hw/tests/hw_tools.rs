use libreufi_hw::{
    inspect_firmware_blob, lookup_by_slug, lookup_by_systemid, parse_ubnt_eeprom,
    rekey_ipq53xx_uboot, rekey_ipq53xx_uboot_filtered, BootSlot, BootselRecord, ALL_MODELS,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn model_registry_invariants() {
    let mut slugs = HashSet::new();
    let mut sysids = HashSet::new();
    for m in ALL_MODELS {
        assert!(slugs.insert(m.slug), "duplicate model slug {}", m.slug);
        for &id in m.systemids {
            assert!(
                sysids.insert(id),
                "duplicate systemid 0x{id:04x} in {}",
                m.slug
            );
            assert_eq!(lookup_by_systemid(id).map(|x| x.slug), Some(m.slug));
        }
        assert_eq!(lookup_by_slug(m.slug).map(|x| x.slug), Some(m.slug));
    }
    assert_eq!(lookup_by_slug("u6-lr").map(|m| m.slug), Some("u6-lr-v2"));
    assert_eq!(lookup_by_slug("uap6mp").map(|m| m.slug), Some("u6-pro"));
    assert_eq!(
        lookup_by_systemid(0xa650).map(|m| (m.slug, m.shortname)),
        Some(("u6-pro", "UAP6MP"))
    );
    assert_eq!(lookup_by_slug("u7mp").map(|m| m.slug), Some("uap-ac-mesh-pro"));
    assert_eq!(
        lookup_by_slug("unifiac-mesh-pro").map(|m| m.slug),
        Some("uap-ac-mesh-pro")
    );
    assert_eq!(
        lookup_by_systemid(0xe567).map(|m| (m.slug, m.shortname, m.rust_target)),
        Some(("uap-ac-mesh-pro", "U7MP", "mips-unknown-linux-musl"))
    );
    assert_eq!(lookup_by_systemid(0xa642).map(|m| m.slug), Some("u6-plus"));
    assert_eq!(
        lookup_by_systemid(0xa620).map(|m| m.slug),
        Some("u6-lr-v2")
    );
    assert_eq!(lookup_by_systemid(0xa612).map(|m| m.slug), Some("u6-lite"));
    assert_eq!(
        lookup_by_slug("u7-pro-xg").map(|m| m.shortname),
        Some("U7PROXG")
    );
}

#[test]
fn inspect_synthetic_ustar_and_fwx0() {
    // Minimal POSIX USTAR archive containing "sysupgrade-test/root" (4 bytes) + FWx0 trailer.
    let mut tar = vec![0u8; 2048];
    let name = b"sysupgrade-test/root";
    tar[..name.len()].copy_from_slice(name);
    tar[124..135].copy_from_slice(b"00000000004");
    tar[257..262].copy_from_slice(b"ustar");
    tar[512..516].copy_from_slice(b"hsqs");
    let tar_meta = b"\0\0\0\0{\"board\":\"ubnt_unifi-6-pro\"}\n";
    tar.extend_from_slice(tar_meta);
    let tar_crc = !crc32fast::hash(&tar);
    tar.extend_from_slice(b"FWx0");
    tar.extend_from_slice(&tar_crc.to_be_bytes());
    tar.extend_from_slice(&[1, 0, 0, 0]);
    tar.extend_from_slice(&((tar_meta.len() + 16) as u32).to_be_bytes());
    let rep = inspect_firmware_blob(&tar).unwrap();
    assert_eq!(rep.format, "openwrt-sysupgrade-tar");
    assert_eq!(rep.tar_members.len(), 1);
    assert_eq!(rep.tar_members[0].name, "sysupgrade-test/root");
    assert_eq!(rep.tar_members[0].size, 4);
    let tar_fwx = rep.fwx0.unwrap();
    assert!(tar_fwx.crc_valid);
    assert_eq!(tar_fwx.squashfs_offset, None);
    assert_eq!(
        tar_fwx.metadata_json.as_deref(),
        Some("{\"board\":\"ubnt_unifi-6-pro\"}")
    );

    // Minimal OpenWrt FIT + 64 KiB-aligned hsqs + FWx0 metadata trailer.
    let mut img = vec![0u8; 0x10000 + 4096];
    // Valid minimal FDT header with FDT_END token at offset 40.
    img[0..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
    img[4..8].copy_from_slice(&44u32.to_be_bytes());
    img[8..12].copy_from_slice(&40u32.to_be_bytes());
    img[12..16].copy_from_slice(&44u32.to_be_bytes());
    img[32..36].copy_from_slice(&0u32.to_be_bytes());
    img[36..40].copy_from_slice(&4u32.to_be_bytes());
    img[40..44].copy_from_slice(&9u32.to_be_bytes());
    img[0x10000..0x10004].copy_from_slice(b"hsqs");
    img[0x10000 + 40..0x10000 + 48].copy_from_slice(&512u64.to_le_bytes());

    let meta = b"\0\0\0\0\0\0\0\0{\"board\":\"test\"}\n";
    img.extend_from_slice(meta);
    let crc = !crc32fast::hash(&img);
    img.extend_from_slice(b"FWx0");
    img.extend_from_slice(&crc.to_be_bytes());
    img.extend_from_slice(&[1, 0, 0, 0]);
    img.extend_from_slice(&((meta.len() + 16) as u32).to_be_bytes());

    let rep2 = inspect_firmware_blob(&img).unwrap();
    assert_eq!(rep2.format, "openwrt-fit-squashfs-fwx0");
    let fwx = rep2.fwx0.unwrap();
    assert!(fwx.crc_valid);
    assert_eq!(fwx.squashfs_offset, Some(0x10000));
    assert_eq!(fwx.squashfs_bytes_used, Some(512));
    assert_eq!(fwx.metadata_json.as_deref(), Some("{\"board\":\"test\"}"));

    // Minimal legacy uImage + 64 KiB-aligned hsqs + FWx0 metadata trailer (ath79).
    let payload = b"lzma-kernel-bytes";
    let mut uimg = vec![0u8; 0x10000 + 4096];
    uimg[0..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
    uimg[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    uimg[24..28].copy_from_slice(&crc32fast::hash(payload).to_be_bytes());
    let uname = b"MIPS OpenWrt Linux-test";
    uimg[32..32 + uname.len()].copy_from_slice(uname);
    let hcrc = crc32fast::hash(&uimg[0..64]);
    uimg[4..8].copy_from_slice(&hcrc.to_be_bytes());
    uimg[64..64 + payload.len()].copy_from_slice(payload);
    uimg[0x10000..0x10004].copy_from_slice(b"hsqs");
    uimg[0x10000 + 40..0x10000 + 48].copy_from_slice(&256u64.to_le_bytes());

    let umeta = b"\0\0\0\0{\"board\":\"ubnt_unifiac-mesh-pro\"}\n";
    uimg.extend_from_slice(umeta);
    let ucrc = !crc32fast::hash(&uimg);
    uimg.extend_from_slice(b"FWx0");
    uimg.extend_from_slice(&ucrc.to_be_bytes());
    uimg.extend_from_slice(&[1, 0, 0, 0]);
    uimg.extend_from_slice(&((umeta.len() + 16) as u32).to_be_bytes());

    let rep_u = inspect_firmware_blob(&uimg).unwrap();
    assert_eq!(rep_u.format, "openwrt-uimage-squashfs-fwx0");
    assert_eq!(rep_u.version_string.as_deref(), Some("MIPS OpenWrt Linux-test"));
    assert!(rep_u.fwx0.unwrap().crc_valid);

    let mut bad_u = uimg[..64 + payload.len()].to_vec();
    bad_u[64] ^= 0xff;
    assert!(inspect_firmware_blob(&bad_u).is_err());

    if let Ok(fw_path) = std::env::var("LIBREUFI_TEST_STOCK_FW") {
        let data = std::fs::read(fw_path).unwrap();
        let rep3 = inspect_firmware_blob(&data).unwrap();
        assert_eq!(rep3.format, "ubnt-fw-container");
        assert_eq!(rep3.uboot_unsigned_mbn_v6, Some(true));
        let fit = rep3.fit.unwrap();
        assert!(fit
            .fdt_models
            .iter()
            .any(|m| m.node == "fdt-a6a9" && m.matched_slug.as_deref() == Some("u7-pro-xg")));
    }
}

#[test]
fn eeprom_and_bootsel_roundtrip() {
    let mut eep = vec![0u8; 0x100];
    eep[0..6].copy_from_slice(&[0x02, 0x4c, 0x55, 0x00, 0x00, 0x10]);
    eep[6..12].copy_from_slice(&[0x02, 0x4c, 0x55, 0x00, 0x00, 0x11]);
    eep[12..14].copy_from_slice(&0xa6a9u16.to_be_bytes());
    let id = parse_ubnt_eeprom(&eep).unwrap();
    assert_eq!(id.shortname, "U7PROXG");
    assert_eq!(id.model, "u7-pro-xg");
    assert_eq!(id.base_mac, "02:4c:55:00:00:10");

    let mut bs = BootselRecord {
        active: BootSlot::Kernel0,
        confirmed: true,
        boot_attempts: 0,
    };
    assert_eq!(
        bs.encode_stock_8(),
        [0x00, 0x00, 0x00, 0x00, 0x2b, 0xe8, 0x4d, 0xa3]
    );
    bs.flip_trial();
    let enc = bs.encode();
    assert_eq!(
        &enc[0..8],
        &[0xff, 0xff, 0xff, 0xff, 0x2b, 0xe8, 0x4d, 0xa3]
    );
    let dec = BootselRecord::decode(&enc).unwrap();
    assert_eq!(dec.active, BootSlot::Kernel1);
    assert!(!dec.confirmed);
    assert_eq!(dec.boot_attempts, 0);

    // Raw 8-byte stock records (including stock ubntbootid=1 word 0x00000001) and 1024-byte blank-padded dumps decode as confirmed.
    let stock0 = BootselRecord::decode(&[0x00, 0x00, 0x00, 0x00, 0x2b, 0xe8, 0x4d, 0xa3]).unwrap();
    assert_eq!(stock0.active, BootSlot::Kernel0);
    assert!(stock0.confirmed);
    let stock1 = BootselRecord::decode(&[0x01, 0x00, 0x00, 0x00, 0x2b, 0xe8, 0x4d, 0xa3]).unwrap();
    assert_eq!(stock1.active, BootSlot::Kernel1);
    assert!(stock1.confirmed);
    let mut dump0 = vec![0u8; 1024];
    dump0[0..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x2b, 0xe8, 0x4d, 0xa3]);
    assert_eq!(BootselRecord::decode(&dump0).unwrap().active, BootSlot::Kernel0);
    let mut dump1 = vec![0xffu8; 1024];
    dump1[0..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x2b, 0xe8, 0x4d, 0xa3]);
    assert_eq!(BootselRecord::decode(&dump1).unwrap().active, BootSlot::Kernel1);

    for idx in [0usize, 4, 8] {
        let mut bad = enc;
        bad[idx] ^= 1;
        assert!(BootselRecord::decode(&bad).is_err(), "expected error at byte {idx}");
    }
}

#[test]
fn real_u7_uboot_rekey_if_present() {
    let uboot_path = std::env::var("LIBREUFI_TEST_U7_UBOOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("../../firmware/extracted/u-boot.stock.elf"));

    if uboot_path.exists() {
        let tmp = std::env::temp_dir().join(format!("libreufi-rsa-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let priv_pem = tmp.join("priv.pem");
        let pub_pem = tmp.join("pub.pem");
        let gen = Command::new("openssl")
            .args(["genrsa", "-out"])
            .arg(&priv_pem)
            .arg("2048")
            .status();
        if gen.map(|s| s.success()).unwrap_or(false) {
            assert!(Command::new("openssl")
                .args(["rsa", "-in"])
                .arg(&priv_pem)
                .args(["-pubout", "-out"])
                .arg(&pub_pem)
                .status()
                .unwrap()
                .success());
            let uboot = std::fs::read(uboot_path).unwrap();
            let pubkey = std::fs::read(&pub_pem).unwrap();
            let (rekeyed, report) = rekey_ipq53xx_uboot(&uboot, &pubkey).unwrap();
            assert_eq!(report.fdts_patched, 16);
            assert!(report.key_nodes_patched >= 16);
            // Verify MBN-v6 hashes in PH[1] match recomputed PH[0] and PH[2] digests.
            let e_phoff = u32::from_le_bytes(rekeyed[28..32].try_into().unwrap()) as usize;
            let e_phentsize = u16::from_le_bytes(rekeyed[42..44].try_into().unwrap()) as usize;
            let ph = |i: usize| {
                let p = e_phoff + i * e_phentsize;
                (
                    u32::from_le_bytes(rekeyed[p + 4..p + 8].try_into().unwrap()) as usize,
                    u32::from_le_bytes(rekeyed[p + 16..p + 20].try_into().unwrap()) as usize,
                )
            };
            let (ph0_o, ph0_s) = ph(0);
            let (ph1_o, _) = ph(1);
            let (ph2_o, ph2_s) = ph(2);
            let h0: [u8; 32] = Sha256::digest(&rekeyed[ph0_o..ph0_o + ph0_s]).into();
            let h2: [u8; 32] = Sha256::digest(&rekeyed[ph2_o..ph2_o + ph2_s]).into();
            assert_eq!(&rekeyed[ph1_o + 48..ph1_o + 80], &h0);
            assert_eq!(&rekeyed[ph1_o + 112..ph1_o + 144], &h2);

            // Filtered dual-boot re-key replaces unused key-udb_ipq53xx + key-uap_ipq53xx_512m
            // (2 keys per DTB, compressing under orig_gzip_len via LZ77) and keeps
            // key-uap_ipq53xx byte-for-byte untouched for stock UniFi FIT verification.
            let (dual, dual_rep) = rekey_ipq53xx_uboot_filtered(
                &uboot,
                &pubkey,
                Some("key-udb_ipq53xx,key-uap_ipq53xx_512m"),
            )
            .unwrap();
            assert_eq!(dual_rep.fdts_patched, 16);
            assert_eq!(dual_rep.key_nodes_patched, 32);
            assert!(dual_rep.new_gzip_len <= dual_rep.orig_gzip_len);
            assert_ne!(dual, rekeyed);
            assert_ne!(dual, uboot);
            let dh0: [u8; 32] = Sha256::digest(&dual[ph0_o..ph0_o + ph0_s]).into();
            let dh2: [u8; 32] = Sha256::digest(&dual[ph2_o..ph2_o + ph2_s]).into();
            assert_eq!(&dual[ph1_o + 48..ph1_o + 80], &dh0);
            assert_eq!(&dual[ph1_o + 112..ph1_o + 144], &dh2);
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
