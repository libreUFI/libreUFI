use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportTier {
    Tier1HardwareVerified,
    Tier1BuildVerified,
    Tier2Candidate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildTrack {
    OpenwrtSysupgrade,
    VendorFitDeunified,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardwareModelProfile {
    pub slug: &'static str,
    pub aliases: &'static [&'static str],
    pub display_name: &'static str,
    pub role: &'static str,
    pub systemids: &'static [u16],
    pub shortname: &'static str,
    pub soc: &'static str,
    pub arch: &'static str,
    pub rust_target: &'static str,
    pub build_track: BuildTrack,
    pub board_or_fdt: &'static str,
    pub max_slot_bytes: u64,
    pub tier: SupportTier,
    pub what_we_need: &'static str,
}

pub static ALL_MODELS: &[HardwareModelProfile] = &[
    HardwareModelProfile {
        slug: "u6-plus",
        aliases: &["uapl6"],
        display_name: "UniFi U6+",
        role: "ap",
        systemids: &[0xa642],
        shortname: "UAPL6",
        soc: "MT7981",
        arch: "filogic",
        rust_target: "aarch64-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,unifi-6-plus",
        max_slot_bytes: 32_374_784,
        tier: SupportTier::Tier1BuildVerified,
        what_we_need: "Guarded sysupgrade trial flash, OpenSSH 10.6p2 boot check, and Wi-Fi throughput test",
    },
    HardwareModelProfile {
        slug: "u6-lr-v2",
        aliases: &["u6-lr", "ualr6v2"],
        display_name: "UniFi U6-LR v2",
        role: "ap",
        systemids: &[0xa620],
        shortname: "UALR6v2",
        soc: "MT7622+MT7915",
        arch: "mt7622",
        rust_target: "aarch64-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,unifi-6-lr-v2",
        max_slot_bytes: 32_374_784,
        tier: SupportTier::Tier1BuildVerified,
        what_we_need: "Guarded FIT+SquashFS+FWx0 sysupgrade trial flash and Wi-Fi verification on hardware",
    },
    HardwareModelProfile {
        slug: "u6-pro",
        aliases: &["uap6mp"],
        display_name: "UniFi U6-Pro",
        role: "ap",
        systemids: &[0xa650],
        shortname: "UAP6MP",
        soc: "IPQ5018+QCN9074",
        arch: "qualcommax",
        rust_target: "aarch64-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,unifi-6-pro",
        max_slot_bytes: 67_108_864,
        tier: SupportTier::Tier1HardwareVerified,
        what_we_need: "Hardware-verified on IPQ5018+QCN9074 eMMC Slot 1 (Wi-Fi 6, controller hybrid provisioning, wireless mesh failover)",
    },
    HardwareModelProfile {
        slug: "uap-ac-mesh-pro",
        aliases: &["u7mp", "unifiac-mesh-pro"],
        display_name: "UniFi AC Mesh Pro",
        role: "ap",
        systemids: &[0xe567],
        shortname: "U7MP",
        soc: "QCA9563+QCA9880+QCA8337N",
        arch: "ath79",
        rust_target: "mips-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,unifiac-mesh-pro",
        max_slot_bytes: 15_204_352,
        tier: SupportTier::Tier1HardwareVerified,
        what_we_need: "Hardware-verified on QCA9563+QCA9880+QCA8337N SPI-NOR (Wi-Fi 5 DFS, swconfig dual-port bridge, controller hybrid provisioning)",
    },
    HardwareModelProfile {
        slug: "u7-pro-xg",
        aliases: &["uapa6a9", "u7proxg"],
        display_name: "UniFi U7-Pro-XG",
        role: "ap",
        systemids: &[0xa6a9],
        shortname: "U7PROXG",
        soc: "IPQ5332+QCN9224",
        arch: "ipq53xx",
        rust_target: "arm-unknown-linux-musleabihf",
        build_track: BuildTrack::VendorFitDeunified,
        board_or_fdt: "fdt-a6a9",
        max_slot_bytes: 134_217_728,
        tier: SupportTier::Tier1HardwareVerified,
        what_we_need: "Hardware-verified on IPQ5332+QCN9224 eMMC dual-boot (Wi-Fi 7 2.4/5/6 GHz, dual-key U-Boot, controller hybrid provisioning, 4addr wireless mesh and stock interop)",
    },
    HardwareModelProfile {
        slug: "u7-pro",
        aliases: &[],
        display_name: "UniFi U7-Pro",
        role: "ap",
        systemids: &[0xa682, 0xa681],
        shortname: "U7PRO",
        soc: "IPQ5332+QCN9224",
        arch: "ipq53xx",
        rust_target: "arm-unknown-linux-musleabihf",
        build_track: BuildTrack::VendorFitDeunified,
        board_or_fdt: "fdt-a682",
        max_slot_bytes: 134_217_728,
        tier: SupportTier::Tier2Candidate,
        what_we_need: "Verify fdt-a682 DTS, 2.5GbE PHY link, and 6 GHz bdwlan board ID on hardware",
    },
    HardwareModelProfile {
        slug: "u7-pro-xgs",
        aliases: &["uapa6ae", "u7proxgs", "u7proxgb"],
        display_name: "UniFi U7-Pro-XGS",
        role: "ap",
        systemids: &[0xa6ae],
        shortname: "U7PROXGS",
        soc: "IPQ5332+QCN9224",
        arch: "ipq53xx",
        rust_target: "arm-unknown-linux-musleabihf",
        build_track: BuildTrack::VendorFitDeunified,
        board_or_fdt: "fdt-a6ae",
        max_slot_bytes: 134_217_728,
        tier: SupportTier::Tier1HardwareVerified,
        what_we_need: "Hardware-verified on IPQ5332+QCN9224 eMMC dual-boot (Wi-Fi 7 2.4/5/6 GHz, 10GbE uplink, dual-key U-Boot, controller hybrid provisioning, wireless mesh root and stock interop)",
    },
    HardwareModelProfile {
        slug: "u7-pro-wall",
        aliases: &[],
        display_name: "UniFi U7-Pro-Wall",
        role: "ap",
        systemids: &[0xa6b0],
        shortname: "U7PROWALL",
        soc: "IPQ5332+QCN9224",
        arch: "ipq53xx",
        rust_target: "arm-unknown-linux-musleabihf",
        build_track: BuildTrack::VendorFitDeunified,
        board_or_fdt: "fdt-a6b0",
        max_slot_bytes: 134_217_728,
        tier: SupportTier::Tier2Candidate,
        what_we_need: "Extract fdt-a6b0 DTS and verify LED/button GPIOs",
    },
    HardwareModelProfile {
        slug: "u6-lite",
        aliases: &["ual6"],
        display_name: "UniFi U6-Lite",
        role: "ap",
        systemids: &[0xa612],
        shortname: "UAL6",
        soc: "MT7621+MT7603+MT7915",
        arch: "mt7621",
        rust_target: "mipsel-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,unifi-6-lite",
        max_slot_bytes: 32_374_784,
        tier: SupportTier::Tier2Candidate,
        what_we_need: "Add Rust Tier-3 -Z build-std cross derivation for mipsel libreufid",
    },
    HardwareModelProfile {
        slug: "usw-lite-8-poe",
        aliases: &[],
        display_name: "UniFi USW-Lite-8-PoE",
        role: "switch",
        systemids: &[0xe6a1],
        shortname: "USL8LP",
        soc: "RTL8380M",
        arch: "realtek",
        rust_target: "mips-unknown-linux-musl",
        build_track: BuildTrack::OpenwrtSysupgrade,
        board_or_fdt: "ubnt,usw-lite-8-poe",
        max_slot_bytes: 32_374_784,
        tier: SupportTier::Tier2Candidate,
        what_we_need: "First switch bring-up: Realtek DSA port map + PoE controller UCI renderer",
    },
    HardwareModelProfile {
        slug: "uxg-max",
        aliases: &[],
        display_name: "UniFi UXG-Max",
        role: "gateway",
        systemids: &[0xea15],
        shortname: "UXGMAX",
        soc: "IPQ5322",
        arch: "ipq53xx",
        rust_target: "aarch64-unknown-linux-musl",
        build_track: BuildTrack::VendorFitDeunified,
        board_or_fdt: "fdt-ea15",
        max_slot_bytes: 134_217_728,
        tier: SupportTier::Tier2Candidate,
        what_we_need: "First gateway bring-up: 2.5GbE WAN/LAN port mapping + nftables/DHCP apply backend",
    },
];

pub fn lookup_by_slug(slug: &str) -> Option<&'static HardwareModelProfile> {
    ALL_MODELS
        .iter()
        .find(|m| m.slug == slug || m.aliases.contains(&slug))
}

pub fn lookup_by_systemid(systemid: u16) -> Option<&'static HardwareModelProfile> {
    ALL_MODELS.iter().find(|m| m.systemids.contains(&systemid))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareChunk {
    pub tag: String,
    pub name: String,
    pub offset: usize,
    pub data_size: usize,
    pub part_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TarMember {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdtModelMatch {
    pub node: String,
    pub systemid_hex: String,
    pub matched_slug: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FitInfo {
    pub total_size: u32,
    pub images: Vec<String>,
    pub configurations: Vec<String>,
    pub kernel_arch: Option<String>,
    pub fdt_models: Vec<FdtModelMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fwx0Info {
    pub squashfs_offset: Option<usize>,
    pub squashfs_bytes_used: Option<u64>,
    pub trailer_type: u8,
    pub trailer_size: u32,
    pub crc_valid: bool,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareInspection {
    pub format: String,
    pub size_bytes: usize,
    pub sha256: String,
    pub version_string: Option<String>,
    pub chunks: Vec<FirmwareChunk>,
    pub tar_members: Vec<TarMember>,
    pub uboot_unsigned_mbn_v6: Option<bool>,
    pub fit: Option<FitInfo>,
    pub fwx0: Option<Fwx0Info>,
}

const FDT_MAGIC: [u8; 4] = [0xd0, 0x0d, 0xfe, 0xed];
const UIMAGE_MAGIC: [u8; 4] = [0x27, 0x05, 0x19, 0x56];
const FWX0_MAGIC: u32 = 0x4657_7830;

fn parse_cstr(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn read_be_u32(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_le_u16(slice: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_le_u32(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_le_u64(slice: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn parse_fit_info(blob: &[u8]) -> Option<FitInfo> {
    if blob.len() < 40 || blob[..4] != FDT_MAGIC {
        return None;
    }
    let total_size = read_be_u32(blob, 4)?;
    let off_struct = read_be_u32(blob, 8)? as usize;
    let off_strings = read_be_u32(blob, 12)? as usize;
    let size_strings = read_be_u32(blob, 32)? as usize;
    let size_struct = read_be_u32(blob, 36)? as usize;

    let strings = blob.get(off_strings..off_strings.checked_add(size_strings)?)?;
    let mut pos = off_struct;
    let end = off_struct.checked_add(size_struct)?.min(blob.len());

    let mut path: Vec<String> = Vec::new();
    let mut images: Vec<String> = Vec::new();
    let mut configurations: Vec<String> = Vec::new();
    let mut kernel_arch: Option<String> = None;
    let mut fdt_models: Vec<FdtModelMatch> = Vec::new();

    while pos + 4 <= end {
        let token = read_be_u32(blob, pos)?;
        pos += 4;
        match token {
            1 => {
                // FDT_BEGIN_NODE
                let nul_rel = blob[pos..end].iter().position(|&b| b == 0)?;
                let name = String::from_utf8_lossy(&blob[pos..pos + nul_rel]).to_string();
                pos = (pos + nul_rel + 4) & !3;
                path.push(name);
                if path.len() == 3 && path[1] == "images" {
                    let img_name = &path[2];
                    images.push(img_name.clone());
                    if let Some(hex_id) = img_name.strip_prefix("fdt-") {
                        if let Ok(sysid) = u16::from_str_radix(hex_id, 16) {
                            let matched_slug = lookup_by_systemid(sysid).map(|m| m.slug.to_string());
                            fdt_models.push(FdtModelMatch {
                                node: img_name.clone(),
                                systemid_hex: format!("0x{sysid:04x}"),
                                matched_slug,
                            });
                        }
                    }
                } else if path.len() == 3 && path[1] == "configurations" {
                    let cfg_name = &path[2];
                    configurations.push(cfg_name.clone());
                    if let Some(hex_id) = cfg_name
                        .strip_prefix("config@")
                        .or_else(|| cfg_name.strip_prefix("config-"))
                    {
                        if let Ok(sysid) = u16::from_str_radix(hex_id, 16) {
                            let sysid_hex = format!("0x{sysid:04x}");
                            if !fdt_models.iter().any(|m| m.systemid_hex == sysid_hex) {
                                let matched_slug =
                                    lookup_by_systemid(sysid).map(|m| m.slug.to_string());
                                fdt_models.push(FdtModelMatch {
                                    node: cfg_name.clone(),
                                    systemid_hex: sysid_hex,
                                    matched_slug,
                                });
                            }
                        }
                    }
                }
            }
            2 => {
                // FDT_END_NODE
                path.pop();
            }
            3 => {
                // FDT_PROP
                if pos + 8 > end {
                    break;
                }
                let prop_len = read_be_u32(blob, pos)? as usize;
                let name_off = read_be_u32(blob, pos + 4)? as usize;
                pos += 8;
                let val = blob.get(pos..pos.checked_add(prop_len)?)?;
                pos = (pos + prop_len + 3) & !3;
                if let Some(name_slice) = strings.get(name_off..) {
                    let prop_name = parse_cstr(name_slice);
                    if path.len() == 3
                        && path[1] == "images"
                        && (path[2] == "kernel"
                            || path[2].starts_with("kernel@")
                            || path[2].starts_with("kernel-"))
                        && prop_name == "arch"
                    {
                        kernel_arch = Some(parse_cstr(val));
                    }
                }
            }
            4 => {
                // FDT_NOP
            }
            9 => break, // FDT_END
            _ => break,
        }
    }

    Some(FitInfo {
        total_size,
        images,
        configurations,
        kernel_arch,
        fdt_models,
    })
}

fn check_mbn_v6_unsigned(elf: &[u8]) -> Option<bool> {
    if elf.len() < 52 || &elf[..4] != b"\x7fELF" || elf[4] != 1 {
        return None;
    }
    let e_phoff = read_le_u32(elf, 28)? as usize;
    let e_phentsize = read_le_u16(elf, 42)? as usize;
    let e_phnum = read_le_u16(elf, 44)? as usize;
    if e_phnum < 2 || e_phentsize < 32 {
        return None;
    }
    let ph1_entry = e_phoff.checked_add(e_phentsize)?;
    let ph1_off = read_le_u32(elf, ph1_entry + 4)? as usize;
    let sig_size = read_le_u32(elf, ph1_off.checked_add(28)?)?;
    Some(sig_size == 0)
}

fn is_printable_part_name(slice: &[u8]) -> bool {
    if slice.is_empty() || slice[0] == 0 {
        return false;
    }
    let mut seen_nul = false;
    for &b in slice {
        if b == 0 {
            seen_nul = true;
        } else if seen_nul || !(32..127).contains(&b) {
            return false;
        }
    }
    true
}

fn find_first_ubnt_chunk(data: &[u8]) -> Option<usize> {
    let limit = data.len().saturating_sub(64).min(4096);
    for off in 4..limit {
        let tag = &data[off..off + 4];
        if tag != b"PART" && tag != b"EMMC" {
            continue;
        }
        if !is_printable_part_name(&data[off + 4..off + 36]) {
            continue;
        }
        if let Some(dsz) = read_be_u32(data, off + 48) {
            let dsz = dsz as usize;
            if dsz > 0 && off.saturating_add(56).saturating_add(dsz) <= data.len() {
                return Some(off);
            }
        }
    }
    None
}

fn parse_tar_members(data: &[u8]) -> Vec<TarMember> {
    let mut members = Vec::new();
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = parse_cstr(&hdr[..100]);
        let size_str = parse_cstr(&hdr[124..136]);
        let size = u64::from_str_radix(size_str.trim(), 8).unwrap_or(0);
        if !name.is_empty() {
            members.push(TarMember { name, size });
        }
        let padded = (size as usize).div_ceil(512).saturating_mul(512);
        match off.checked_add(512).and_then(|v| v.checked_add(padded)) {
            Some(next) if next <= data.len() => off = next,
            _ => break,
        }
    }
    members
}

fn parse_fwx0_trailer(data: &[u8], scan_hsqs: bool) -> Option<Fwx0Info> {
    if data.len() < 16 || &data[data.len() - 16..data.len() - 12] != b"FWx0" {
        return None;
    }
    let tr_off = data.len() - 16;
    let magic = read_be_u32(data, tr_off).unwrap_or(0);
    let stored_crc = read_be_u32(data, tr_off + 4).unwrap_or(0);
    let trailer_type = data[tr_off + 8];
    let trailer_size = read_be_u32(data, tr_off + 12).unwrap_or(0);
    let crc_valid = magic == FWX0_MAGIC && (!crc32fast::hash(&data[..tr_off])) == stored_crc;

    let mut squashfs_offset = None;
    let mut squashfs_bytes_used = None;
    if scan_hsqs {
        let mut off = 0x10000usize;
        while off + 48 <= tr_off {
            if &data[off..off + 4] == b"hsqs" {
                squashfs_offset = Some(off);
                squashfs_bytes_used = read_le_u64(data, off + 40);
                break;
            }
            off += 0x10000;
        }
    }

    let metadata_json = if trailer_size as usize > 16 && (trailer_size as usize) <= data.len() {
        let meta_start = data.len() - trailer_size as usize;
        let raw = &data[meta_start..tr_off];
        let trimmed = raw
            .iter()
            .position(|&b| b != 0)
            .map(|i| &raw[i..])
            .unwrap_or(&[]);
        let s = String::from_utf8_lossy(trimmed).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    } else {
        None
    };

    Some(Fwx0Info {
        squashfs_offset,
        squashfs_bytes_used,
        trailer_type,
        trailer_size,
        crc_valid,
        metadata_json,
    })
}

pub fn inspect_firmware_blob(data: &[u8]) -> Result<FirmwareInspection, String> {
    if data.len() < 16 {
        return Err(format!("firmware image too short: {} bytes", data.len()));
    }
    let sha256 = hex::encode(Sha256::digest(data));
    let size_bytes = data.len();

    // 1. Ubiquiti container (UBNT / OPEN header with PART/EMMC chunks).
    if data.starts_with(b"UBNT") || data.starts_with(b"OPEN") {
        let ver_end = 260.min(data.len());
        let version_string = {
            let s = parse_cstr(&data[4..ver_end]);
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        };
        let mut chunks = Vec::new();
        let mut uboot_unsigned_mbn_v6 = None;
        let mut fit = None;

        if let Some(mut off) = find_first_ubnt_chunk(data) {
            while off + 56 <= data.len() {
                let tag = &data[off..off + 4];
                if tag == b"END." || tag == b"ENDS" {
                    break;
                }
                if tag != b"PART" && tag != b"EMMC" {
                    break;
                }
                let name = parse_cstr(&data[off + 4..off + 36]);
                let data_size = read_be_u32(data, off + 48).unwrap_or(0) as usize;
                let part_size = read_be_u32(data, off + 52).unwrap_or(0) as usize;
                let payload_start = off + 56;
                let payload_end = payload_start.saturating_add(data_size).min(data.len());
                let payload = &data[payload_start..payload_end];

                chunks.push(FirmwareChunk {
                    tag: String::from_utf8_lossy(tag).to_string(),
                    name: name.clone(),
                    offset: off,
                    data_size,
                    part_size,
                });

                if name == "u-boot" && payload.starts_with(b"\x7fELF") {
                    uboot_unsigned_mbn_v6 = check_mbn_v6_unsigned(payload);
                }
                if fit.is_none() && payload.starts_with(&FDT_MAGIC) {
                    fit = parse_fit_info(payload);
                }

                match payload_end.checked_add(8) {
                    Some(next) if next > off => off = next,
                    _ => break,
                }
            }
        }

        return Ok(FirmwareInspection {
            format: "ubnt-fw-container".to_string(),
            size_bytes,
            sha256,
            version_string,
            chunks,
            tar_members: Vec::new(),
            uboot_unsigned_mbn_v6,
            fit,
            fwx0: None,
        });
    }

    // 2. OpenWrt sysupgrade POSIX USTAR archive (optionally carrying an FWx0 metadata trailer).
    if data.len() >= 512 && &data[257..262] == b"ustar" {
        let tar_members = parse_tar_members(data);
        let fwx0 = parse_fwx0_trailer(data, false);
        return Ok(FirmwareInspection {
            format: "openwrt-sysupgrade-tar".to_string(),
            size_bytes,
            sha256,
            version_string: None,
            chunks: Vec::new(),
            tar_members,
            uboot_unsigned_mbn_v6: None,
            fit: None,
            fwx0,
        });
    }

    // 3. OpenWrt FIT + SquashFS + FWx0 metadata trailer.
    if data.starts_with(&FDT_MAGIC) {
        if let Some(fwx0) = parse_fwx0_trailer(data, true) {
            let fit = parse_fit_info(data);
            return Ok(FirmwareInspection {
                format: "openwrt-fit-squashfs-fwx0".to_string(),
                size_bytes,
                sha256,
                version_string: None,
                chunks: Vec::new(),
                tar_members: Vec::new(),
                uboot_unsigned_mbn_v6: None,
                fit,
                fwx0: Some(fwx0),
            });
        }
    }

    // 4. Standalone U-Boot FIT image.
    if data.starts_with(&FDT_MAGIC) {
        let fit = parse_fit_info(data);
        return Ok(FirmwareInspection {
            format: "standalone-u-boot-fit".to_string(),
            size_bytes,
            sha256,
            version_string: None,
            chunks: Vec::new(),
            tar_members: Vec::new(),
            uboot_unsigned_mbn_v6: None,
            fit,
            fwx0: None,
        });
    }

    // 5. Legacy U-Boot uImage (optionally followed by SquashFS + FWx0 trailer, e.g. ath79).
    if data.starts_with(&UIMAGE_MAGIC) {
        if data.len() < 64 {
            return Err(format!("uImage header too short: {} bytes", data.len()));
        }
        let stored_hcrc = read_be_u32(data, 4).unwrap_or(0);
        let ih_size = read_be_u32(data, 12).unwrap_or(0) as usize;
        let stored_dcrc = read_be_u32(data, 24).unwrap_or(0);
        let uimage_name = parse_cstr(&data[32..64]);

        let mut hdr = [0u8; 64];
        hdr.copy_from_slice(&data[..64]);
        hdr[4..8].fill(0);
        let calc_hcrc = crc32fast::hash(&hdr);
        if calc_hcrc != stored_hcrc {
            return Err(format!(
                "uImage header CRC32 mismatch: stored={stored_hcrc:#010x}, computed={calc_hcrc:#010x}"
            ));
        }

        let payload_end = 64usize
            .checked_add(ih_size)
            .ok_or_else(|| "uImage payload size overflow".to_string())?;
        if payload_end > data.len() {
            return Err(format!(
                "uImage payload exceeds image bounds ({payload_end} > {})",
                data.len()
            ));
        }
        let calc_dcrc = crc32fast::hash(&data[64..payload_end]);
        if calc_dcrc != stored_dcrc {
            return Err(format!(
                "uImage data CRC32 mismatch: stored={stored_dcrc:#010x}, computed={calc_dcrc:#010x}"
            ));
        }

        let version_string = if uimage_name.is_empty() {
            None
        } else {
            Some(uimage_name)
        };
        if let Some(fwx0) = parse_fwx0_trailer(data, true) {
            return Ok(FirmwareInspection {
                format: "openwrt-uimage-squashfs-fwx0".to_string(),
                size_bytes,
                sha256,
                version_string,
                chunks: Vec::new(),
                tar_members: Vec::new(),
                uboot_unsigned_mbn_v6: None,
                fit: None,
                fwx0: Some(fwx0),
            });
        }
        return Ok(FirmwareInspection {
            format: "standalone-u-boot-uimage".to_string(),
            size_bytes,
            sha256,
            version_string,
            chunks: Vec::new(),
            tar_members: Vec::new(),
            uboot_unsigned_mbn_v6: None,
            fit: None,
            fwx0: None,
        });
    }

    Err("unrecognized firmware format (expected UBNT/OPEN container, USTAR sysupgrade tar, FIT+SquashFS+FWx0, standalone FIT, or uImage)".to_string())
}
