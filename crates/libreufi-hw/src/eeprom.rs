use libreufi_schema::format_mac;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EepromError {
    #[error("EEPROM image too short: {0} bytes")]
    TooShort(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub systemid: u16,
    pub shortname: &'static str,
    pub model: &'static str,
    pub arch: &'static str,
    pub soc: &'static str,
    pub role: &'static str,
}

pub fn lookup_model(systemid: u16) -> Option<ModelInfo> {
    let m = crate::models::lookup_by_systemid(systemid)?;
    let model = if m.slug == "u6-lr-v2" {
        "u6-lr"
    } else {
        m.slug
    };
    Some(ModelInfo {
        systemid,
        shortname: m.shortname,
        model,
        arch: m.arch,
        soc: m.soc,
        role: m.role,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardIdentity {
    pub systemid: u16,
    pub model: String,
    pub shortname: String,
    pub base_mac: String,
    pub radio_mac: String,
    pub ubnt_tlv_valid: bool,
}

/// Clean-room parser for Ubiquiti 64 KiB `EEPROM` / `Factory` partition (replaces `ubnthal.ko`).
pub fn parse_ubnt_eeprom(data: &[u8]) -> Result<BoardIdentity, EepromError> {
    if data.len() < 16 {
        return Err(EepromError::TooShort(data.len()));
    }
    let mut base_mac = [0u8; 6];
    base_mac.copy_from_slice(&data[0..6]);
    let mut radio_mac = [0u8; 6];
    radio_mac.copy_from_slice(&data[6..12]);
    let systemid_be = u16::from_be_bytes([data[12], data[13]]);
    let systemid_le = u16::from_le_bytes([data[12], data[13]]);
    let systemid = if lookup_model(systemid_be).is_some() {
        systemid_be
    } else if lookup_model(systemid_le).is_some() {
        systemid_le
    } else {
        systemid_be
    };

    // Optional signed/CRC32 UBNT TLV block at offset 0x8000 (verified from ubnthal.ko:ipq53xx_scan_eeprom).
    let mut ubnt_tlv_valid = false;
    if data.len() >= 0x800c && &data[0x8000..0x8004] == b"UBNT" {
        let tlv_len = u32::from_be_bytes([
            data[0x8008],
            data[0x8009],
            data[0x800a],
            data[0x800b],
        ]) as usize;
        let stored_crc = u32::from_be_bytes([
            data[0x8004],
            data[0x8005],
            data[0x8006],
            data[0x8007],
        ]);
        let end = (0x800c + (tlv_len & 0xffff)).min(data.len());
        let computed = crc32fast::hash(&data[0x800c..end]);
        ubnt_tlv_valid = stored_crc == computed;
    }

    let (model, shortname) = if let Some(info) = lookup_model(systemid) {
        (info.model.to_string(), info.shortname.to_string())
    } else {
        (format!("ubnt-{systemid:04x}"), format!("U{systemid:04X}"))
    };

    Ok(BoardIdentity {
        systemid,
        model,
        shortname,
        base_mac: format_mac(&base_mac),
        radio_mac: format_mac(&radio_mac),
        ubnt_tlv_valid,
    })
}
