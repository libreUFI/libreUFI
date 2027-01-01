use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use flate2::write::GzEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use num_bigint::BigUint;
use num_traits::One;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum U7ToolError {
    #[error("invalid ELF32 image: {0}")]
    InvalidElf(String),
    #[error("refusing to modify signed MBN image (sig_size={sig_size}, cert_size={cert_size})")]
    SignedBootloader { sig_size: u32, cert_size: u32 },
    #[error("unsupported MBN hash header version {0} (expected 6)")]
    UnsupportedMbnVersion(u32),
    #[error("invalid RSA-2048 public key: {0}")]
    InvalidRsaKey(String),
    #[error("gzip blob not found or failed: {0}")]
    Gzip(String),
    #[error("recompressed multi-DTB ({new_len} B) exceeds original slot ({orig_len} B)")]
    GzipTooLarge { new_len: usize, orig_len: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyReport {
    pub fdts_patched: usize,
    pub key_nodes_patched: usize,
    pub orig_gzip_len: usize,
    pub new_gzip_len: usize,
    pub ph0_sha256: String,
    pub ph2_sha256: String,
}

fn parse_gzip_stream(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return None;
    }
    let flg = input[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > input.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        let nul = input.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x10 != 0 {
        let nul = input.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x02 != 0 {
        pos += 2;
    }
    if pos >= input.len() {
        return None;
    }
    let mut decomp = Decompress::new(false);
    let mut out = Vec::with_capacity(64 * 1024);
    let mut chunk = vec![0u8; 32 * 1024];
    loop {
        let in_start = decomp.total_in() as usize;
        if pos + in_start >= input.len() {
            return None;
        }
        let before_out = decomp.total_out() as usize;
        let status = decomp
            .decompress(&input[pos + in_start..], &mut chunk, FlushDecompress::None)
            .ok()?;
        let produced = decomp.total_out() as usize - before_out;
        out.extend_from_slice(&chunk[..produced]);
        if status == Status::StreamEnd {
            let total_gzip_len = pos + decomp.total_in() as usize + 8;
            if total_gzip_len > input.len() {
                return None;
            }
            return Some((out, total_gzip_len));
        }
        if produced == 0 && decomp.total_in() as usize == in_start {
            return None;
        }
    }
}

fn der_next<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), U7ToolError> {
    if *pos + 2 > data.len() {
        return Err(U7ToolError::InvalidRsaKey("truncated DER".into()));
    }
    let tag = data[*pos];
    *pos += 1;
    let first = data[*pos];
    *pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *pos + count > data.len() {
            return Err(U7ToolError::InvalidRsaKey("bad DER length".into()));
        }
        let mut l = 0usize;
        for _ in 0..count {
            l = (l << 8) | data[*pos] as usize;
            *pos += 1;
        }
        l
    };
    if *pos + len > data.len() {
        return Err(U7ToolError::InvalidRsaKey("DER value out of bounds".into()));
    }
    let val = &data[*pos..*pos + len];
    *pos += len;
    Ok((tag, val))
}

fn parse_rsa2048_pubkey(input: &[u8]) -> Result<(Vec<u8>, u64), U7ToolError> {
    let der = if let Ok(text) = std::str::from_utf8(input) {
        if text.contains("BEGIN ") {
            let b64: String = text
                .lines()
                .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
                .map(|l| l.trim())
                .collect();
            B64.decode(b64)
                .map_err(|e| U7ToolError::InvalidRsaKey(format!("base64 error: {e}")))?
        } else {
            return Err(U7ToolError::InvalidRsaKey("unrecognized text key format".into()));
        }
    } else {
        input.to_vec()
    };

    let mut pos = 0;
    let (tag, outer) = der_next(&der, &mut pos)?;
    if tag != 0x30 {
        return Err(U7ToolError::InvalidRsaKey("expected outer SEQUENCE".into()));
    }
    let mut opos = 0;
    let (t1, v1) = der_next(outer, &mut opos)?;
    let (n_bytes, e_bytes) = if t1 == 0x30 {
        // SPKI (SubjectPublicKeyInfo): skip AlgorithmIdentifier, read BIT STRING -> inner SEQUENCE.
        let (t2, v2) = der_next(outer, &mut opos)?;
        if t2 != 0x03 || v2.is_empty() {
            return Err(U7ToolError::InvalidRsaKey("expected BIT STRING in SPKI".into()));
        }
        let mut ipos = 0;
        let (it, inner) = der_next(&v2[1..], &mut ipos)?;
        if it != 0x30 {
            return Err(U7ToolError::InvalidRsaKey("expected inner PKCS#1 SEQUENCE".into()));
        }
        let mut ppos = 0;
        let (nt, nv) = der_next(inner, &mut ppos)?;
        let (et, ev) = der_next(inner, &mut ppos)?;
        if nt != 0x02 || et != 0x02 {
            return Err(U7ToolError::InvalidRsaKey("expected INTEGER modulus/exponent".into()));
        }
        (nv, ev)
    } else if t1 == 0x02 {
        // Direct PKCS#1 RSAPublicKey.
        let (et, ev) = der_next(outer, &mut opos)?;
        if et != 0x02 {
            return Err(U7ToolError::InvalidRsaKey("expected INTEGER exponent".into()));
        }
        (v1, ev)
    } else {
        return Err(U7ToolError::InvalidRsaKey("unexpected ASN.1 structure".into()));
    };

    let n_trimmed = n_bytes.strip_prefix(&[0]).unwrap_or(n_bytes);
    if n_trimmed.len() != 256 {
        return Err(U7ToolError::InvalidRsaKey(format!(
            "expected 2048-bit (256-byte) modulus, got {} bytes",
            n_trimmed.len()
        )));
    }
    let e_trimmed = e_bytes.strip_prefix(&[0]).unwrap_or(e_bytes);
    let mut exp = 0u64;
    for &b in e_trimmed {
        exp = (exp << 8) | b as u64;
    }
    if exp < 3 || exp % 2 == 0 {
        return Err(U7ToolError::InvalidRsaKey(format!("invalid exponent {exp}")));
    }
    Ok((n_trimmed.to_vec(), exp))
}

fn compute_uboot_rsa_params(modulus: &[u8], exponent: u64) -> ([u8; 256], [u8; 8], [u8; 4], [u8; 256]) {
    let n = BigUint::from_bytes_be(modulus);
    // r^2 = (2^2048)^2 mod n = 2^4096 mod n.
    let one: BigUint = BigUint::one();
    let r2: BigUint = (one << 4096) % &n;
    let r2_raw = r2.to_bytes_be();
    let mut r2_buf = [0u8; 256];
    let start = 256usize.saturating_sub(r2_raw.len());
    r2_buf[start..].copy_from_slice(&r2_raw[r2_raw.len().saturating_sub(256)..]);

    let mut mod_buf = [0u8; 256];
    mod_buf.copy_from_slice(modulus);

    // n0_inv = -n^(-1) mod 2^32 using Newton's method.
    let n0 = u32::from_be_bytes([modulus[252], modulus[253], modulus[254], modulus[255]]);
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let n0_inv = 0u32.wrapping_sub(inv).to_be_bytes();
    let exp_buf = exponent.to_be_bytes();
    (mod_buf, exp_buf, n0_inv, r2_buf)
}

fn patch_fdt_signature_keys_in_place(
    blob: &mut [u8],
    modulus: &[u8; 256],
    exp: &[u8; 8],
    n0_inv: &[u8; 4],
    r2: &[u8; 256],
    key_node_filter: Option<&str>,
) -> usize {
    if blob.len() < 40 || u32::from_be_bytes(blob[0..4].try_into().unwrap()) != 0xd00d_feed {
        return 0;
    }
    let total = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
    let off_struct = u32::from_be_bytes(blob[8..12].try_into().unwrap()) as usize;
    let off_strings = u32::from_be_bytes(blob[12..16].try_into().unwrap()) as usize;
    let size_str = u32::from_be_bytes(blob[32..36].try_into().unwrap()) as usize;
    let size_struct = u32::from_be_bytes(blob[36..40].try_into().unwrap()) as usize;
    if total > blob.len() || off_struct + size_struct > blob.len() || off_strings + size_str > blob.len() {
        return 0;
    }

    let strings = blob[off_strings..off_strings + size_str].to_vec();
    let get_str = |off: usize| -> String {
        if off >= strings.len() {
            return String::new();
        }
        let end = strings[off..].iter().position(|&b| b == 0).unwrap_or(strings.len() - off);
        String::from_utf8_lossy(&strings[off..off + end]).to_string()
    };

    let mut path: Vec<String> = Vec::new();
    let mut pos = off_struct;
    let end = off_struct + size_struct;
    let mut patched_nodes = std::collections::BTreeSet::new();

    while pos + 4 <= end {
        let token = u32::from_be_bytes(blob[pos..pos + 4].try_into().unwrap());
        pos += 4;
        match token {
            1 => {
                // FDT_BEGIN_NODE
                let nul = blob[pos..end].iter().position(|&b| b == 0).unwrap_or(0);
                let name = String::from_utf8_lossy(&blob[pos..pos + nul]).to_string();
                pos = (pos + nul + 1 + 3) & !3;
                path.push(name);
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
                let plen = u32::from_be_bytes(blob[pos..pos + 4].try_into().unwrap()) as usize;
                let nameoff = u32::from_be_bytes(blob[pos + 4..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                let val_end = pos + plen;
                if val_end > end {
                    break;
                }
                let cur_path = path.join("/");
                let filter_match = match key_node_filter {
                    Some(spec) => spec.split(',').any(|raw| {
                        let t = raw.trim();
                        if t.is_empty() {
                            return false;
                        }
                        let target_name = t.strip_prefix("/signature/").unwrap_or(t);
                        cur_path == format!("/signature/{target_name}")
                    }),
                    None => cur_path.starts_with("/signature/key-"),
                };
                if filter_match {
                    let pname = get_str(nameoff);
                    let mut touched = false;
                    match (pname.as_str(), plen) {
                        ("rsa,modulus", 256) => {
                            blob[pos..val_end].copy_from_slice(modulus);
                            touched = true;
                        }
                        ("rsa,r-squared", 256) => {
                            blob[pos..val_end].copy_from_slice(r2);
                            touched = true;
                        }
                        ("rsa,exponent", 8) => {
                            blob[pos..val_end].copy_from_slice(exp);
                            touched = true;
                        }
                        ("rsa,n0-inverse", 4) => {
                            blob[pos..val_end].copy_from_slice(n0_inv);
                            touched = true;
                        }
                        _ => {}
                    }
                    if touched {
                        patched_nodes.insert(cur_path);
                    }
                }
                pos = (val_end + 3) & !3;
            }
            4 => {} // FDT_NOP
            9 => break, // FDT_END
            _ => break,
        }
    }
    patched_nodes.len()
}

/// Re-key an unsigned IPQ53xx U-Boot ELF (`sig_size == 0`, `cert_chain_size == 0`) with a custom RSA-2048 key
/// and update the MBN-v6 segment SHA-256 digests in `PH[1]`.
pub fn rekey_ipq53xx_uboot(uboot_elf: &[u8], pubkey_pem_or_der: &[u8]) -> Result<(Vec<u8>, RekeyReport), U7ToolError> {
    rekey_ipq53xx_uboot_filtered(uboot_elf, pubkey_pem_or_der, None)
}

/// Re-key selected `/signature/<node>` key node(s) in an unsigned IPQ53xx U-Boot ELF
/// (leaving other keys, such as `key-uap_ipq53xx` for stock dual-boot, untouched).
pub fn rekey_ipq53xx_uboot_filtered(
    uboot_elf: &[u8],
    pubkey_pem_or_der: &[u8],
    key_node_filter: Option<&str>,
) -> Result<(Vec<u8>, RekeyReport), U7ToolError> {
    if uboot_elf.len() < 52 || &uboot_elf[0..4] != b"\x7fELF" || uboot_elf[4] != 1 {
        return Err(U7ToolError::InvalidElf("expected ELF32 little-endian".into()));
    }
    let e_phoff = u32::from_le_bytes(uboot_elf[28..32].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(uboot_elf[42..44].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(uboot_elf[44..46].try_into().unwrap()) as usize;
    if e_phnum < 3 || e_phoff + e_phnum * e_phentsize > uboot_elf.len() {
        return Err(U7ToolError::InvalidElf("expected at least 3 program headers".into()));
    }

    let ph = |idx: usize| -> (usize, usize) {
        let p = e_phoff + idx * e_phentsize;
        let off = u32::from_le_bytes(uboot_elf[p + 4..p + 8].try_into().unwrap()) as usize;
        let filesz = u32::from_le_bytes(uboot_elf[p + 16..p + 20].try_into().unwrap()) as usize;
        (off, filesz)
    };
    let (ph0_off, ph0_sz) = ph(0);
    let (ph1_off, ph1_sz) = ph(1);
    let (ph2_off, ph2_sz) = ph(2);
    if ph1_sz < 144 {
        return Err(U7ToolError::InvalidElf("PH[1] MBN hash segment too small".into()));
    }
    let mbn_ver = u32::from_le_bytes(uboot_elf[ph1_off + 4..ph1_off + 8].try_into().unwrap());
    if mbn_ver != 6 {
        return Err(U7ToolError::UnsupportedMbnVersion(mbn_ver));
    }
    let sig_size = u32::from_le_bytes(uboot_elf[ph1_off + 24..ph1_off + 28].try_into().unwrap());
    let cert_size = u32::from_le_bytes(uboot_elf[ph1_off + 32..ph1_off + 36].try_into().unwrap());
    if sig_size != 0 || cert_size != 0 {
        return Err(U7ToolError::SignedBootloader {
            sig_size,
            cert_size,
        });
    }

    let (modulus, exponent) = parse_rsa2048_pubkey(pubkey_pem_or_der)?;
    let (mod_buf, exp_buf, n0_inv, r2_buf) = compute_uboot_rsa_params(&modulus, exponent);

    let mut out = uboot_elf.to_vec();
    // Locate gzipped multi-DTB stream inside PH[2].
    let ph2 = &out[ph2_off..ph2_off + ph2_sz];
    let mut gz_pos = None;
    let mut decomp = Vec::new();
    let mut orig_gz_len = 0usize;
    let mut cursor = 0usize;
    while let Some(rel) = ph2[cursor..].windows(3).position(|w| w == [0x1f, 0x8b, 0x08]) {
        let abs = cursor + rel;
        cursor = abs + 3;
        if let Some((tmp, total_in)) = parse_gzip_stream(&ph2[abs..]) {
            if tmp.windows(4).any(|w| w == b"\xd0\x0d\xfe\xed") {
                gz_pos = Some(ph2_off + abs);
                orig_gz_len = total_in;
                decomp = tmp;
                break;
            }
        }
    }
    let Some(gz_start) = gz_pos else {
        return Err(U7ToolError::Gzip("no embedded multi-DTB gzip stream found in PH[2]".into()));
    };

    let mut fdts_patched = 0usize;
    let mut key_nodes_patched = 0usize;
    let mut scan = 0usize;
    while let Some(rel) = decomp[scan..].windows(4).position(|w| w == b"\xd0\x0d\xfe\xed") {
        let off = scan + rel;
        scan = off + 4;
        if off + 8 > decomp.len() {
            break;
        }
        let fdt_sz = u32::from_be_bytes(decomp[off + 4..off + 8].try_into().unwrap()) as usize;
        if fdt_sz < 64 || off + fdt_sz > decomp.len() {
            continue;
        }
        let patched = patch_fdt_signature_keys_in_place(
            &mut decomp[off..off + fdt_sz],
            &mod_buf,
            &exp_buf,
            &n0_inv,
            &r2_buf,
            key_node_filter,
        );
        if patched > 0 {
            fdts_patched += 1;
            key_nodes_patched += patched;
        }
    }
    if fdts_patched == 0 {
        return Err(U7ToolError::Gzip("no /signature/key-* nodes patched in multi-DTB".into()));
    }

    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&decomp)
        .map_err(|e| U7ToolError::Gzip(e.to_string()))?;
    let new_gz = enc
        .finish()
        .map_err(|e| U7ToolError::Gzip(e.to_string()))?;
    if new_gz.len() > orig_gz_len {
        return Err(U7ToolError::GzipTooLarge {
            new_len: new_gz.len(),
            orig_len: orig_gz_len,
        });
    }

    out[gz_start..gz_start + new_gz.len()].copy_from_slice(&new_gz);
    for b in &mut out[gz_start + new_gz.len()..gz_start + orig_gz_len] {
        *b = 0;
    }

    // Recompute MBN-v6 SHA-256 digests for PH[0] (at +48) and PH[2] (at +112).
    let ph0_hash: [u8; 32] = Sha256::digest(&out[ph0_off..ph0_off + ph0_sz]).into();
    let ph2_hash: [u8; 32] = Sha256::digest(&out[ph2_off..ph2_off + ph2_sz]).into();
    out[ph1_off + 48..ph1_off + 80].copy_from_slice(&ph0_hash);
    out[ph1_off + 112..ph1_off + 144].copy_from_slice(&ph2_hash);

    Ok((
        out,
        RekeyReport {
            fdts_patched,
            key_nodes_patched,
            orig_gzip_len: orig_gz_len,
            new_gzip_len: new_gz.len(),
            ph0_sha256: hex::encode(ph0_hash),
            ph2_sha256: hex::encode(ph2_hash),
        },
    ))
}
