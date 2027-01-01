use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Ubiquiti bootsel partition magic verified in IPQ50xx/IPQ53xx U-Boot and `ubnt_app`.
pub const BOOTSEL_MAGIC: u32 = 0xa34d_e82b;
/// Hardware slot word selecting `0:HLOS` / `kernel0` (little-endian at offset 0).
pub const BOOTSEL_SLOT0_WORD: u32 = 0x0000_0000;
/// Stock Ubiquiti hardware slot word selecting `0:HLOS_1` (`ubntbootid=1`, little-endian).
pub const BOOTSEL_STOCK_SLOT1_WORD: u32 = 0x0000_0001;
/// OpenWrt/libreUFI hardware slot word selecting `0:HLOS_1` / `kernel1` (little-endian at offset 0).
pub const BOOTSEL_SLOT1_WORD: u32 = 0xffff_ffff;
/// Marker identifying extended libreUFI trial metadata in bytes `10..12`.
pub const LIBREUFI_BOOTSEL_TAG: [u8; 2] = *b"LU";

#[derive(Debug, Error)]
pub enum SlotError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bootsel partition too short: {0} bytes")]
    TooShort(usize),
    #[error("invalid bootsel slot word: {0:#010x} (expected 0x00000000, 0x00000001, or 0xffffffff)")]
    BadSlotWord(u32),
    #[error("bootsel magic mismatch: got {0:#010x}, expected {BOOTSEL_MAGIC:#010x}")]
    BadMagic(u32),
    #[error("bootsel CRC32 mismatch: stored={stored:#010x}, computed={computed:#010x}")]
    BadCrc { stored: u32, computed: u32 },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BootSlot {
    Kernel0,
    Kernel1,
}

impl BootSlot {
    pub fn index(&self) -> u8 {
        match self {
            BootSlot::Kernel0 => 0,
            BootSlot::Kernel1 => 1,
        }
    }

    pub fn other(&self) -> BootSlot {
        match self {
            BootSlot::Kernel0 => BootSlot::Kernel1,
            BootSlot::Kernel1 => BootSlot::Kernel0,
        }
    }

    pub fn from_index(idx: u8) -> BootSlot {
        if idx == 0 {
            BootSlot::Kernel0
        } else {
            BootSlot::Kernel1
        }
    }

    pub fn slot_word(&self) -> u32 {
        match self {
            BootSlot::Kernel0 => BOOTSEL_SLOT0_WORD,
            BootSlot::Kernel1 => BOOTSEL_SLOT1_WORD,
        }
    }

    pub fn from_slot_word(word: u32) -> Result<Self, SlotError> {
        match word {
            BOOTSEL_SLOT0_WORD => Ok(BootSlot::Kernel0),
            BOOTSEL_STOCK_SLOT1_WORD | BOOTSEL_SLOT1_WORD => Ok(BootSlot::Kernel1),
            other => Err(SlotError::BadSlotWord(other)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootselRecord {
    pub active: BootSlot,
    pub confirmed: bool,
    pub boot_attempts: u8,
}

impl BootselRecord {
    pub fn decode(raw: &[u8]) -> Result<Self, SlotError> {
        if raw.len() < 8 {
            return Err(SlotError::TooShort(raw.len()));
        }
        let slot_word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let active = BootSlot::from_slot_word(slot_word)?;
        let magic = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if magic != BOOTSEL_MAGIC {
            return Err(SlotError::BadMagic(magic));
        }

        // Accept raw 8-byte stock `bs` records and blank-padded dumps (`0x00` or `0xff`).
        if raw.len() == 8
            || (raw.len() >= 16
                && raw[10..12] != LIBREUFI_BOOTSEL_TAG
                && (raw[8..16].iter().all(|&b| b == 0) || raw[8..16].iter().all(|&b| b == 0xff)))
        {
            return Ok(Self {
                active,
                confirmed: true,
                boot_attempts: 0,
            });
        }

        if raw.len() < 16 {
            return Err(SlotError::TooShort(raw.len()));
        }

        let computed = crc32fast::hash(&raw[0..12]);
        let stored = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if raw[10..12] != LIBREUFI_BOOTSEL_TAG || stored != computed {
            return Err(SlotError::BadCrc { stored, computed });
        }

        Ok(Self {
            active,
            confirmed: raw[8] != 0,
            boot_attempts: raw[9],
        })
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.active.slot_word().to_le_bytes());
        out[4..8].copy_from_slice(&BOOTSEL_MAGIC.to_le_bytes());
        out[8] = u8::from(self.confirmed);
        out[9] = self.boot_attempts;
        out[10..12].copy_from_slice(&LIBREUFI_BOOTSEL_TAG);
        let crc = crc32fast::hash(&out[0..12]);
        out[12..16].copy_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn encode_stock_8(&self) -> [u8; 8] {
        let full = self.encode();
        let mut out = [0u8; 8];
        out.copy_from_slice(&full[0..8]);
        out
    }

    pub fn read_file(path: &Path) -> Result<Self, SlotError> {
        let bytes = fs::read(path)?;
        Self::decode(&bytes)
    }

    pub fn write_file(&self, path: &Path) -> Result<(), SlotError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, self.encode())?;
        Ok(())
    }

    pub fn mark_good(&mut self) {
        self.confirmed = true;
        self.boot_attempts = 0;
    }

    pub fn flip_trial(&mut self) {
        self.active = self.active.other();
        self.confirmed = false;
        self.boot_attempts = 0;
    }
}
