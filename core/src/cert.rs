//! MediaTek LK image container parsing/serialization and the CERT2
//! hash-override bypass.
//!
//! This is a faithful Rust port of the pinned upstream logic:
//! - `liblk` (R0rt1z2) for container/partition parsing and hashing
//! - `lk-unlock` (georgiynesterov) `build_bypass_cert2_override` for the
//!   certificate bypass
//!
//! # Container layout
//! The LK image is a sequence of 512-byte partition headers
//! (`0x58881688` magic), followed by data, padding to the partition
//! alignment, then certificate partitions (cert1/cert2) owned by the
//! preceding data partition.
//!
//! # Hash override
//! After patching data, the embedded cert2 hashes no longer match. The
//! override prepends a context-specific `[0]` DER block advertising the new
//! hashes, followed by the original certificate. The verifier accepts the
//! override block's hashes.

use sha2::{Digest, Sha256};

pub const MAGIC: u32 = 0x5888_1688;
pub const EXT_MAGIC: u32 = 0x5889_1689;
pub const HEADER_SIZE: usize = 512;
pub const IMAGE_HASH_ALIGNMENT: usize = 16;

#[derive(Debug, Clone)]
pub struct Header {
    pub magic: u32,
    pub dsize: u32,
    pub name: String,
    pub maddr: u32,
    pub mode: u32,
    pub ext_magic: u32,
    pub hdr_size: u32,
    pub hdr_version: u32,
    pub image_type: [u8; 4],
    pub image_list_end: u32,
    pub alignment: u32,
    pub dsize_extend: u32,
    pub maddr_extend: u32,
    pub raw: [u8; HEADER_SIZE],
}

impl Header {
    pub fn parse(raw: &[u8]) -> Result<Header, String> {
        if raw.len() < HEADER_SIZE {
            return Err("header too short".into());
        }
        let magic = u32_le(raw, 0);
        if magic != MAGIC {
            return Err(format!("invalid magic 0x{magic:08x}"));
        }
        let ext_magic = u32_le(raw, 0x30);
        let hdr_size = u32_le(raw, 0x34);
        if ext_magic == EXT_MAGIC && hdr_size != HEADER_SIZE as u32 {
            return Err(format!(
                "unsupported extended header size {hdr_size} (expected {HEADER_SIZE})"
            ));
        }
        let dsize = u32_le(raw, 4);
        let dsize_extend = u32_le(raw, 0x48);
        let data_size = if ext_magic == EXT_MAGIC {
            ((dsize_extend as u64) << 32) | dsize as u64
        } else {
            dsize as u64
        };
        if data_size > 0x1000_0000 {
            return Err(format!("data_size implausible: 0x{data_size:x}"));
        }
        let name_end = raw[8..40].iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&raw[8..8 + name_end]).to_string();
        let mut rawarr = [0u8; HEADER_SIZE];
        rawarr.copy_from_slice(&raw[..HEADER_SIZE]);
        Ok(Header {
            magic,
            dsize,
            name,
            maddr: u32_le(raw, 0x28),
            mode: u32_le(raw, 0x2c),
            ext_magic,
            hdr_size,
            hdr_version: u32_le(raw, 0x38),
            image_type: [raw[0x3c], raw[0x3d], raw[0x3e], raw[0x3f]],
            image_list_end: u32_le(raw, 0x40),
            alignment: u32_le(raw, 0x44),
            dsize_extend,
            maddr_extend: u32_le(raw, 0x4c),
            raw: rawarr,
        })
    }

    pub fn is_extended(&self) -> bool {
        self.ext_magic == EXT_MAGIC
    }

    pub fn size(&self) -> usize {
        if self.is_extended() {
            self.hdr_size as usize
        } else {
            HEADER_SIZE
        }
    }

    pub fn data_size(&self) -> u64 {
        if self.is_extended() {
            ((self.dsize_extend as u64) << 32) | self.dsize as u64
        } else {
            self.dsize as u64
        }
    }

    pub fn alignment(&self) -> usize {
        if self.is_extended() {
            self.alignment as usize
        } else {
            8
        }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        self.raw
    }

    pub fn set_image_list_end(&mut self, val: u32) {
        self.image_list_end = val;
        if self.is_extended() {
            self.raw[0x40..0x44].copy_from_slice(&val.to_le_bytes());
        }
    }
}

fn u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub header: Header,
    pub data: Vec<u8>,
    pub certs: Vec<Partition>,
    pub end_offset: usize,
}

impl Partition {
    pub fn from_bytes(contents: &[u8], offset: usize) -> Result<Partition, String> {
        if contents.len() >= 4 && &contents[..4] == b"BFBF" {
            return Err("unsupported BFBF prefix in LK container; refusing to strip".into());
        }
        if contents.len() < HEADER_SIZE {
            return Err("header out of bounds".into());
        }
        let header = Header::parse(&contents[..HEADER_SIZE])?;
        let header_size = header.size();
        let data_size = header.data_size() as usize;
        let data_start = header_size;
        let data_end = data_start
            .checked_add(data_size)
            .ok_or_else(|| "partition data size overflow".to_string())?;
        if data_end > contents.len() {
            return Err("partition data out of bounds".into());
        }
        let mut end = offset
            .checked_add(data_end)
            .ok_or_else(|| "partition end offset overflow".to_string())?;
        let alignment = header.alignment();
        if alignment > 0 && end % alignment != 0 {
            end = end
                .checked_add(alignment - (end % alignment))
                .ok_or_else(|| "partition alignment overflow".to_string())?;
        }
        if end <= offset {
            return Err("invalid zero-length partition".into());
        }
        let data = contents[data_start..data_end].to_vec();
        Ok(Partition {
            header,
            data,
            certs: Vec::new(),
            end_offset: end,
        })
    }

    pub fn cert2_index(&self) -> Option<usize> {
        self.certs
            .iter()
            .position(|c| c.header.name.starts_with("cert2"))
    }

    pub fn cert2(&self) -> Option<&Partition> {
        self.cert2_index().and_then(|i| self.certs.get(i))
    }

    pub fn compute_hashes(&self) -> ([u8; 32], [u8; 32]) {
        let header_hash = Sha256::digest(self.header.to_bytes());
        let mut data = self.data.clone();
        let pad =
            (IMAGE_HASH_ALIGNMENT - (data.len() % IMAGE_HASH_ALIGNMENT)) % IMAGE_HASH_ALIGNMENT;
        data.extend(std::iter::repeat(0u8).take(pad));
        let data_hash = Sha256::digest(&data);
        let mut hh = [0u8; 32];
        let mut ih = [0u8; 32];
        hh.copy_from_slice(&header_hash);
        ih.copy_from_slice(&data_hash);
        (hh, ih)
    }

    pub fn matches_cert2(&self) -> Option<bool> {
        let c2 = self.cert2()?;
        let (hh, ih) = self.compute_hashes();
        match override_hashes(&c2.data) {
            Some((chh, cih)) => Some(chh == hh && cih == ih),
            None => None,
        }
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.data);
        let alignment = self.header.alignment();
        if alignment > 0 && out.len() % alignment != 0 {
            let pad = alignment - (out.len() % alignment);
            out.extend(std::iter::repeat(0u8).take(pad));
        }
        for cert in &self.certs {
            cert.write_to(out);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_to(&mut out);
        out
    }
}

pub struct Image {
    pub partitions: Vec<Partition>,
}

impl Image {
    pub fn parse(contents: &[u8]) -> Result<Image, String> {
        let mut partitions: Vec<Partition> = Vec::new();
        let mut offset = 0usize;
        while offset < contents.len() {
            let rem = &contents[offset..];
            // Clean end-of-container when remaining bytes are pure 0x00/0xFF padding.
            if !partitions.is_empty() && rem.iter().all(|&b| b == 0x00 || b == 0xff) {
                break;
            }
            let part = Partition::from_bytes(rem, offset)
                .map_err(|e| format!("container parse error at offset 0x{offset:x}: {e}"))?;
            let end_offset = part.end_offset;
            if end_offset <= offset {
                return Err(format!("non-advancing partition at offset 0x{offset:x}"));
            }
            let is_ext = part.header.is_extended();
            let list_end = part.header.image_list_end;
            if part.header.name.starts_with("cert") {
                let last = partitions.last_mut().ok_or("cert before partition")?;
                last.certs.push(part);
            } else {
                partitions.push(part);
            }
            if is_ext && list_end == 1 {
                break;
            }
            offset = end_offset;
        }
        if partitions.is_empty() {
            return Err("no MTK partitions found in LK container".into());
        }
        Ok(Image { partitions })
    }

    pub fn rebuild(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.partitions.is_empty() {
            return out;
        }
        let mut parts = self.partitions.clone();
        for p in parts.iter_mut() {
            p.header.set_image_list_end(0);
            for c in p.certs.iter_mut() {
                c.header.set_image_list_end(0);
            }
        }
        let last = parts.last_mut().unwrap();
        if let Some(last_cert) = last.certs.last_mut() {
            last_cert.header.set_image_list_end(1);
        } else {
            last.header.set_image_list_end(1);
        }
        for p in &parts {
            p.write_to(&mut out);
        }
        out
    }
}

/// Round-trip verify a rebuilt LK image: must re-parse cleanly with the same
/// partition count and have a valid matching cert2 on `target_name`.
pub fn verify_rebuilt(
    rebuilt: &[u8],
    expected_partitions: usize,
    target_name: &str,
) -> Result<(), String> {
    let parsed = Image::parse(rebuilt)
        .map_err(|e| format!("rebuilt LK failed round-trip parse: {e}"))?;
    if parsed.partitions.len() != expected_partitions {
        return Err(format!(
            "rebuilt LK partition count mismatch: expected {expected_partitions}, got {}",
            parsed.partitions.len()
        ));
    }
    let part = parsed
        .partitions
        .iter()
        .find(|p| p.header.name == target_name)
        .ok_or_else(|| format!("rebuilt LK missing '{target_name}' partition"))?;
    if part.matches_cert2() != Some(true) {
        return Err(format!(
            "rebuilt LK '{target_name}' cert2 hash check failed after rebuild"
        ));
    }
    Ok(())
}

/// Minimal DER length encoding (used for the override container).
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let body = len.to_be_bytes();
        let skip = body.iter().position(|&b| b != 0).unwrap_or(body.len() - 1);
        let mut out = vec![0x80 | (body.len() - skip) as u8];
        out.extend_from_slice(&body[skip..]);
        out
    }
}

/// DER-encode a BIT STRING with zero unused bits (used for the hashes).
fn der_bitstring(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x03];
    out.extend(der_len(bytes.len() + 1));
    out.push(0x00);
    out.extend_from_slice(bytes);
    out
}

/// Walk the DER SEQUENCE children of `raw` and return the encoding of the
/// child at the given zero-based index.
fn child_tlv(raw: &[u8], index: usize) -> Option<Vec<u8>> {
    let mut off = 0usize;
    let mut cur = 0usize;
    while off < raw.len() {
        let _tag = raw[off];
        let mut p = off + 1;
        if p >= raw.len() {
            return None;
        }
        // length
        let l0 = raw[p];
        p += 1;
        let len = if l0 < 0x80 {
            l0 as usize
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 4 || p.checked_add(n).map_or(true, |e| e > raw.len()) {
                return None;
            }
            let mut v = 0usize;
            for &b in &raw[p..p + n] {
                v = (v << 8) | b as usize;
            }
            p += n;
            v
        };
        let end = p.checked_add(len)?;
        if end > raw.len() {
            return None;
        }
        if cur == index {
            return Some(raw[off..end].to_vec());
        }
        cur += 1;
        off = end;
    }
    None
}

/// Strip the leading TLV header of a DER value and return its contents.
fn der_contents(raw: &[u8]) -> Option<&[u8]> {
    if raw.is_empty() {
        return None;
    }
    let mut p = 1usize;
    if p >= raw.len() {
        return None;
    }
    let l0 = raw[p];
    p += 1;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || p.checked_add(n).map_or(true, |e| e > raw.len()) {
            return None;
        }
        let mut v = 0usize;
        for &b in &raw[p..p + n] {
            v = (v << 8) | b as usize;
        }
        p += n;
        v
    };
    let end = p.checked_add(len)?;
    if end > raw.len() {
        return None;
    }
    Some(&raw[p..end])
}

fn extract_sha256_bitstring(tlv: &[u8]) -> Option<[u8; 32]> {
    if tlv.len() != 35 || tlv[0] != 0x03 || tlv[1] != 0x21 || tlv[2] != 0x00 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&tlv[3..35]);
    Some(out)
}

/// Extract the two hash OIDs from a cert2 (children 13 and 9) and the hashes
/// (children 14 and 10).
///
/// liblk indexes `decoded[0]`, where `decoded` is the outer SEQUENCE and
/// `decoded[0]` is the inner TBS certificate SEQUENCE. So we descend two
/// levels: outer contents -> child 0 (TBS) -> its contents -> index children.
fn override_hashes(cert2: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    // Override format: 0xA0 <len> { OID hh, BITSTRING hh, OID ih, BITSTRING ih }
    //                 followed by the original cert2 DER.
    if !cert2.is_empty() && cert2[0] == 0xa0 {
        let content = der_contents(cert2)?;
        let hh_tlv = child_tlv(content, 1)?;
        let ih_tlv = child_tlv(content, 3)?;
        return Some((
            extract_sha256_bitstring(&hh_tlv)?,
            extract_sha256_bitstring(&ih_tlv)?,
        ));
    }
    let outer = der_contents(cert2)?;
    let tbs_tlv = child_tlv(outer, 0)?;
    let tbs = der_contents(&tbs_tlv)?;
    let header_hash_tlv = child_tlv(tbs, 14)?;
    let image_hash_tlv = child_tlv(tbs, 10)?;
    Some((
        extract_sha256_bitstring(&header_hash_tlv)?,
        extract_sha256_bitstring(&image_hash_tlv)?,
    ))
}

/// Build the CERT2 hash-override block (context `[0]`).
pub fn build_hash_override_block(
    cert2: &[u8],
    header_hash: &[u8; 32],
    image_hash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if cert2.first() != Some(&0x30) {
        return Err(format!(
            "unexpected cert2 leading byte 0x{:02x} (expected DER SEQUENCE 0x30); refusing to build override",
            cert2.first().copied().unwrap_or(0)
        ));
    }
    let outer = der_contents(cert2).ok_or("not a DER SEQUENCE")?;
    let tbs_tlv = child_tlv(outer, 0).ok_or("TBS missing")?;
    let tbs = der_contents(&tbs_tlv).ok_or("TBS contents missing")?;
    let header_oid = child_tlv(tbs, 13).ok_or("header OID missing")?;
    let image_oid = child_tlv(tbs, 9).ok_or("image OID missing")?;
    let header_hash_tlv = child_tlv(tbs, 14).ok_or("header hash BIT STRING missing")?;
    let image_hash_tlv = child_tlv(tbs, 10).ok_or("image hash BIT STRING missing")?;
    if header_oid.first() != Some(&0x06) || image_oid.first() != Some(&0x06) {
        return Err(format!(
            "unexpected DER tag in cert2 TBS (header_oid=0x{:02x}, image_oid=0x{:02x}, expected 0x06 OID); refusing to build corrupt override",
            header_oid.first().copied().unwrap_or(0),
            image_oid.first().copied().unwrap_or(0)
        ));
    }
    if extract_sha256_bitstring(&header_hash_tlv).is_none()
        || extract_sha256_bitstring(&image_hash_tlv).is_none()
    {
        return Err(
            "cert2 TBS children 10/14 are not 32-byte BIT STRINGs; refusing to build corrupt override"
                .into(),
        );
    }
    let mut content = Vec::new();
    content.extend_from_slice(&header_oid);
    content.extend(der_bitstring(header_hash));
    content.extend_from_slice(&image_oid);
    content.extend(der_bitstring(image_hash));
    let mut out = vec![0xa0];
    out.extend(der_len(content.len()));
    out.extend(content);
    Ok(out)
}

/// Replace a cert2 partition's data and update its header data-size field.
pub fn set_cert2_data(partition: &mut Partition, data: Vec<u8>) {
    partition.data = data.clone();
    let len = data.len() as u32;
    partition.header.dsize = len;
    partition.header.dsize_extend = 0;
    // Update the raw header bytes at the dsize offset (0x04) and zero
    // dsize_extend (0x48) on extended headers.
    partition.header.raw[0x04..0x08].copy_from_slice(&len.to_le_bytes());
    if partition.header.is_extended() {
        partition.header.raw[0x48..0x4c].copy_from_slice(&0u32.to_le_bytes());
    }
}

/// Check whether a cert2's embedded hashes match the given partition hashes.
pub fn cert2_matches(cert2: &[u8], header_hash: &[u8; 32], image_hash: &[u8; 32]) -> bool {
    match override_hashes(cert2) {
        Some((hh, ih)) => hh == *header_hash && ih == *image_hash,
        None => false,
    }
}

/// Apply the override bypass to a cert2 partition's data.
pub fn cert2_override(
    cert2: &[u8],
    header_hash: &[u8; 32],
    image_hash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let block = build_hash_override_block(cert2, header_hash, image_hash)?;
    let mut out = block;
    out.extend_from_slice(cert2);
    Ok(out)
}

pub fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/{}",
            env!("CARGO_MANIFEST_DIR"),
            name
        ))
        .unwrap_or_else(|e| panic!("fixture {} missing: {}", name, e))
    }

    #[test]
    fn parses_lk9_container() {
        let data = fixture("lk_9_a_original.bin");
        let img = Image::parse(&data).unwrap();
        assert!(img.partitions.iter().any(|p| p.header.name == "lk"));
        let lk = img
            .partitions
            .iter()
            .find(|p| p.header.name == "lk")
            .unwrap();
        assert!(lk.cert2().is_some(), "lk must have cert2");
    }

    #[test]
    fn cert2_override_matches_oracle_vector() {
        // Golden vector captured from upstream liblk + lk-unlock.
        let data = fixture("lk_9_a_original.bin");
        let img = Image::parse(&data).unwrap();
        let lk = img
            .partitions
            .iter()
            .find(|p| p.header.name == "lk")
            .unwrap();
        let c2 = lk.cert2().unwrap().data.clone();
        let (hh, ih) = lk.compute_hashes();
        let got = cert2_override(&c2, &hh, &ih).unwrap();
        let expect = fixture("oracle_override.bin");
        assert_eq!(got, expect, "override must be byte-identical to upstream");
        assert_eq!(got.len(), 1098);
    }

    #[test]
    fn full_patch_reproduces_oracle() {
        // Oracle reference produced from the byte-flipped image by upstream.
        let flipped = fixture("oracle_flip.bin");
        let img = Image::parse(&flipped).unwrap();
        let mut img = img;
        let (hh, ih) = {
            let lk = img
                .partitions
                .iter()
                .find(|p| p.header.name == "lk")
                .unwrap();
            lk.compute_hashes()
        };
        {
            let lk = img
                .partitions
                .iter_mut()
                .find(|p| p.header.name == "lk")
                .unwrap();
            let c2 = lk.cert2().unwrap().data.clone();
            let ov = cert2_override(&c2, &hh, &ih).unwrap();
            set_cert2_data(&mut lk.certs[1], ov);
        }
        let rebuilt = img.rebuild();
        let expect = fixture("oracle_patched.bin");
        assert_eq!(rebuilt, expect, "rebuilt image must match upstream oracle");
    }
}
