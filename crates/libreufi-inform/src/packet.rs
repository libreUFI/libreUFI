use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use aes_gcm::aead::{consts::U16, Aead, KeyInit, Payload};
use aes_gcm::{AesGcm, Nonce};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::{Digest, Md5};
use std::io::{Read, Write};
use thiserror::Error;

/// Exact 4-byte wire magic verified in U6/U7 `mcad` (`htonl(0x544e4255)` -> `b"TNBU"`).
pub const MAGIC_TNBU: [u8; 4] = *b"TNBU";
pub const HEADER_LEN: usize = 40;
pub const FLAG_ENCRYPTED: u16 = 0x0001;
pub const FLAG_ZLIB: u16 = 0x0002;
pub const FLAG_SNAPPY: u16 = 0x0004;
pub const FLAG_GCM: u16 = 0x0008;

/// UniFi AES-128-GCM uses a 16-byte nonce (`EVP_CTRL_GCM_SET_IVLEN = 16` at U7 `mcad` `0x5cffc`).
type Aes128GcmU16 = AesGcm<Aes128, U16>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

#[derive(Debug, Error)]
pub enum InformPacketError {
    #[error("packet too short: {0} bytes (minimum {HEADER_LEN})")]
    TooShort(usize),
    #[error("invalid TNBU magic: {0:?}")]
    BadMagic([u8; 4]),
    #[error("payload length mismatch: header={expected}, actual={actual}")]
    LengthMismatch { expected: usize, actual: usize },
    #[error("unsupported unencrypted packet")]
    UnencryptedNotSupported,
    #[error("AES-128-GCM authentication/decryption failed")]
    GcmFailed,
    #[error("AES-128-CBC decryption failed")]
    CbcFailed,
    #[error("zlib compression/decompression failed: {0}")]
    Zlib(#[from] std::io::Error),
    #[error("snappy compression/decompression failed: {0}")]
    Snappy(#[from] snap::Error),
}

#[derive(Debug, Clone)]
pub struct InformPacket {
    pub version: u32,
    pub mac: [u8; 6],
    pub flags: u16,
    pub iv: [u8; 16],
    pub payload_version: u32,
    pub payload: Vec<u8>,
}

/// Default pre-adoption key: MD5("ubnt") = ba86f2bbe107c7c57eb5f2690775c712.
pub fn default_adopt_key() -> [u8; 16] {
    let mut h = Md5::new();
    h.update(b"ubnt");
    h.finalize().into()
}

pub fn encode_packet(
    mac: [u8; 6],
    key: &[u8; 16],
    plaintext: &[u8],
    use_gcm: bool,
    use_snappy: bool,
    compress: bool,
) -> Result<Vec<u8>, InformPacketError> {
    let mut flags = FLAG_ENCRYPTED;
    let body = if compress {
        if use_snappy {
            flags |= FLAG_ZLIB | FLAG_SNAPPY;
            snap::raw::Encoder::new().compress_vec(plaintext)?
        } else {
            flags |= FLAG_ZLIB;
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(plaintext)?;
            enc.finish()?
        }
    } else {
        plaintext.to_vec()
    };

    if use_gcm {
        flags |= FLAG_GCM;
    }

    let mut iv = [0u8; 16];
    let _ = getrandom::getrandom(&mut iv);

    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_TNBU);
    header[4..8].copy_from_slice(&0u32.to_be_bytes());
    header[8..14].copy_from_slice(&mac);
    header[14..16].copy_from_slice(&flags.to_be_bytes());
    header[16..32].copy_from_slice(&iv);
    header[32..36].copy_from_slice(&1u32.to_be_bytes());

    let encrypted = if use_gcm {
        let ct_len = body.len() + 16;
        header[36..40].copy_from_slice(&(ct_len as u32).to_be_bytes());
        let cipher = Aes128GcmU16::new(key.into());
        let nonce = Nonce::<U16>::from_slice(&iv);
        cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &body,
                    aad: &header,
                },
            )
            .map_err(|_| InformPacketError::GcmFailed)?
    } else {
        let padded_len = ((body.len() / 16) + 1) * 16;
        let mut buf = vec![0u8; padded_len];
        buf[..body.len()].copy_from_slice(&body);
        let ct = Aes128CbcEnc::new(key.into(), (&iv).into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, body.len())
            .map_err(|_| InformPacketError::CbcFailed)?;
        header[36..40].copy_from_slice(&(ct.len() as u32).to_be_bytes());
        ct.to_vec()
    };

    let mut out = Vec::with_capacity(HEADER_LEN + encrypted.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

pub fn decode_packet(raw: &[u8], key: &[u8; 16]) -> Result<InformPacket, InformPacketError> {
    if raw.len() < HEADER_LEN {
        return Err(InformPacketError::TooShort(raw.len()));
    }
    let header = &raw[..HEADER_LEN];
    let magic: [u8; 4] = header[0..4].try_into().unwrap();
    if magic != MAGIC_TNBU {
        return Err(InformPacketError::BadMagic(magic));
    }
    let version = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let mac: [u8; 6] = header[8..14].try_into().unwrap();
    let flags = u16::from_be_bytes(header[14..16].try_into().unwrap());
    let iv: [u8; 16] = header[16..32].try_into().unwrap();
    let payload_version = u32::from_be_bytes(header[32..36].try_into().unwrap());
    let payload_len = u32::from_be_bytes(header[36..40].try_into().unwrap()) as usize;

    let actual = raw.len() - HEADER_LEN;
    if actual != payload_len {
        return Err(InformPacketError::LengthMismatch {
            expected: payload_len,
            actual,
        });
    }
    if flags & FLAG_ENCRYPTED == 0 {
        return Err(InformPacketError::UnencryptedNotSupported);
    }

    let ct = &raw[HEADER_LEN..];
    let decrypted = if flags & FLAG_GCM != 0 {
        let cipher = Aes128GcmU16::new(key.into());
        let nonce = Nonce::<U16>::from_slice(&iv);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: header,
                },
            )
            .map_err(|_| InformPacketError::GcmFailed)?
    } else {
        let mut buf = ct.to_vec();
        let pt = Aes128CbcDec::new(key.into(), (&iv).into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| InformPacketError::CbcFailed)?;
        pt.to_vec()
    };

    let payload = if flags & FLAG_SNAPPY != 0 {
        snap::raw::Decoder::new().decompress_vec(&decrypted)?
    } else if flags & FLAG_ZLIB != 0 {
        let mut dec = ZlibDecoder::new(decrypted.as_slice());
        let mut out = Vec::new();
        dec.read_to_end(&mut out)?;
        out
    } else {
        decrypted
    };

    Ok(InformPacket {
        version,
        mac,
        flags,
        iv,
        payload_version,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tnbu_roundtrip_gcm_zlib_snappy_cbc() {
        let mac = [0x02, 0x4c, 0x55, 0x00, 0x00, 0x01];
        let key = default_adopt_key();
        let msg = br#"{"_type":"noop","interval":10,"msg":"hello-libreufi"}"#;

        for (gcm, snappy, comp) in [
            (true, false, true),
            (true, true, true),
            (true, false, false),
            (false, false, true),
        ] {
            let enc = encode_packet(mac, &key, msg, gcm, snappy, comp).unwrap();
            assert_eq!(&enc[0..4], b"TNBU");
            let dec = decode_packet(&enc, &key).unwrap();
            assert_eq!(dec.mac, mac);
            assert_eq!(dec.payload, msg);
        }

        // Tampered header AAD must fail GCM authentication.
        let mut enc = encode_packet(mac, &key, msg, true, false, true).unwrap();
        enc[5] ^= 0xff;
        assert!(matches!(
            decode_packet(&enc, &key),
            Err(InformPacketError::GcmFailed)
        ));
    }
}
