//! MediaTek LK container parsing, firmware fingerprinting, and the fb-unlock
//! patch.
//!
//! # Container layout (verified against MagicOS 7.1 and MagicOS 9 images)
//! ```text
//! 0x000  u32 LE magic 0x58881688  (MTK blob marker)
//! 0x004  u32 LE blob payload length (code + header2 padding)
//! 0x008  8-byte ASCII id ("lk\0")
//! 0x010  header2 padding (mostly 0xff)
//! 0x030  u32 LE magic 0x58891689  (header2 marker), version 0x200, flags
//! 0x200  raw Thumb-2 code begins (load base = 0x48200000)
//! ```
//! The patch offset recorded in `lk-unlock-patch.json` is a *file* offset, so
//! payload offset = file offset - 0x200.
//!
//! # Known unlock patches (fb unlockstate)
//! Both patches force the cached Honor user-unlocked FB field (+0x104) to 1 by
//! replacing the 4-byte init that stored 0 with one that stores 1:
//! - MagicOS 7.1: file offset 0x403c4  `ff f7 b2 ff` -> `01 20 00 bf`
//! - MagicOS 9:   file offset 0x4acc0  `05 46 40 b3` -> `01 25 00 bf`

use crate::model::{FpVariant, LkHeader, LkIdentity, PatchRecipe};
use sha2::{Digest, Sha256};

pub const MTK_BLOB_MAGIC: u32 = 0x5888_1688;
pub const MTK_HEADER2_MAGIC: u32 = 0x5889_1689;
pub const PAYLOAD_OFFSET: usize = 0x200;
pub const SITE_LEN: usize = 4;

const SIG_71: &[u8] = &[
    0xff, 0xf7, 0xb2, 0xff, 0x05, 0x46, 0x80, 0xb1, 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_9: &[u8] = &[
    0xff, 0xf7, 0xae, 0xff, 0x05, 0x46, 0x40, 0xb3, 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_71_PATCHED: &[u8] = &[
    0x01, 0x20, 0x00, 0xbf, 0x05, 0x46, 0x80, 0xb1, 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_9_PATCHED: &[u8] = &[
    0xff, 0xf7, 0xae, 0xff, 0x01, 0x25, 0x00, 0xbf, 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_10_JDY: &[u8] = &[
    0xff, 0xf7, 0xae, 0xff, 0x05, 0x46, 0x40, 0xb3, 0x00, 0x26, 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_10_JDY_PATCHED: &[u8] = &[
    0xff, 0xf7, 0xae, 0xff, 0x01, 0x25, 0x00, 0xbf, 0x00, 0x26, 0xc4, 0xf8, 0x04, 0x51,
];
/// Honor 600 Lite (LNA-NX1 / HNLNA-M1, MT6858, AArch64 LK):
///   0x14390: bl #0x15930 ; mov x19, x0 ; bl #0x14084 ; cbnz w0, #0x141b4
const SIG_10_LNA: &[u8] = &[
    0xe8, 0x05, 0x00, 0x94, 0xf3, 0x03, 0x00, 0xaa, 0xbb, 0xff, 0xff, 0x97, 0xc0, 0x00, 0x00, 0x35,
];
const SIG_10_LNA_PATCHED: &[u8] = &[
    0xe8, 0x05, 0x00, 0x94, 0xf3, 0x03, 0x00, 0xaa, 0x20, 0x00, 0x80, 0x52, 0xc0, 0x00, 0x00, 0x35,
];
// Honor 400 Lite (ABR-NX1 / HNABR-M, MT6855, MagicOS 11, AArch64 LK):
//   0x134a0: cd 05 00 94  bl  #5940          ; get lockstate struct -> x0
//   0x134a4: f3 03 00 aa  mov x19, x0
//   0x134a8: ba ff ff 97  bl  #-280          ; read fb unlockstate -> w0  (patch -> 20 00 80 52: mov w0, #1)
//   0x134ac: c0 00 00 35  cbnz w0, +0x18     ; jumps to str w0, [x19, #0x104]
const SIG_11_ABR: &[u8] = &[
    0xcd, 0x05, 0x00, 0x94, 0xf3, 0x03, 0x00, 0xaa, 0xba, 0xff, 0xff, 0x97, 0xc0, 0x00, 0x00, 0x35,
];
const SIG_11_ABR_PATCHED: &[u8] = &[
    0xcd, 0x05, 0x00, 0x94, 0xf3, 0x03, 0x00, 0xaa, 0x20, 0x00, 0x80, 0x52, 0xc0, 0x00, 0x00, 0x35,
];

/// LDY-AN00 (Magic8 Pro Air, MT6993) stock container pin, from the
/// upstream honor-ldy-an00-lk-unlock recipe.
pub const LDY_STOCK_SHA256: &str =
    "4a2758f3da93142b08059f140c02fd8c4540ff98890081d3e4475f28c9f28f67";
pub const LDY_STOCK_SIZE: usize = 7_976_720;
pub const LDY_PATCHED_SHA256: &str =
    "a2d1c3a7f0afcc87c19fff5daceed5e92b3f15b9a3306f088045f211c654dfc6";
pub const LDY_PATCHED_SIZE: usize = 7_976_800;
pub const LDY_ANCHOR_OFFSET: usize = 0x156a4;
/// The stock anchor instruction at `0x156a4` is `bl` (`b8 ff ff 97`).
pub const LDY_ANCHOR: [u8; 4] = [0xb8, 0xff, 0xff, 0x97];

/// The eight AArch64 instruction patches from the upstream recipe.
/// (raw file offset, replacement bytes)
pub const LDY_PATCHES: [(usize, &[u8]); 8] = [
    (0x156a4, &[0x20, 0x00, 0x80, 0x52]), // mov w0, #1
    (0x156d8, &[0x7f, 0x0e, 0x01, 0xb9]), // str w31, [x19, #0x10c]? (recipe)
    (0x15910, &[0x14, 0x00, 0x00, 0x14]), // b (skip)
    (0x1259d0, &[0x1f, 0x81, 0x0d, 0xb9]),
    (0xf0d04, &[0x81, 0x00, 0x80, 0x52]),
    (0x138e7c, &[0xe2, 0x03, 0x08, 0xaa]),
    (0x17d10, &[0x0d, 0x00, 0x00, 0x14]),
    (0x24d44, &[0x03, 0x00, 0x80, 0x52]),
];
/// Known patch recipes, keyed by variant.
/// Known single-site patch recipes. LDY-AN00 is not represented here: it uses
/// a multi-site + cert-bypass path handled by `patch_ldy`.
pub fn recipe(variant: FpVariant) -> PatchRecipe {
    match variant {
        FpVariant::Magicos71 => PatchRecipe {
            variant,
            site_offset: 0x403c4,
            expected_before: [0xff, 0xf7, 0xb2, 0xff],
            replace_with: [0x01, 0x20, 0x00, 0xbf],
            signature: SIG_71,
            sig_site_rel: 0,
        },
        FpVariant::Magicos9 => PatchRecipe {
            variant,
            site_offset: 0x4acc0,
            expected_before: [0x05, 0x46, 0x40, 0xb3],
            replace_with: [0x01, 0x25, 0x00, 0xbf],
            signature: SIG_9,
            sig_site_rel: 4,
        },
        FpVariant::Magicos10Ldy => PatchRecipe {
            variant,
            site_offset: 0,
            expected_before: [0; 4],
            replace_with: [0; 4],
            signature: &[],
            sig_site_rel: 0,
        },
        FpVariant::Magicos10Jdy => PatchRecipe {
            variant,
            site_offset: 0x4cd90,
            expected_before: [0x05, 0x46, 0x40, 0xb3],
            replace_with: [0x01, 0x25, 0x00, 0xbf],
            signature: SIG_10_JDY,
            sig_site_rel: 4,
        },
        FpVariant::Magicos10Lna => PatchRecipe {
            variant,
            site_offset: 0x14398,
            expected_before: [0xbb, 0xff, 0xff, 0x97],
            replace_with: [0x20, 0x00, 0x80, 0x52],
            signature: SIG_10_LNA,
            sig_site_rel: 8,
        },
        FpVariant::Magicos11Abr => PatchRecipe {
            variant,
            site_offset: 0x134a8,
            expected_before: [0xba, 0xff, 0xff, 0x97],
            replace_with: [0x20, 0x00, 0x80, 0x52],
            signature: SIG_11_ABR,
            sig_site_rel: 8,
        },
    }
}

pub fn all_recipes() -> [PatchRecipe; 5] {
    [
        recipe(FpVariant::Magicos71),
        recipe(FpVariant::Magicos9),
        recipe(FpVariant::Magicos10Jdy),
        recipe(FpVariant::Magicos10Lna),
        recipe(FpVariant::Magicos11Abr),
    ]
}

pub fn u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Parse the MTK blob header of an LK image. Performs magic/identity/size
/// sanity checks; does not trust any single field alone.
pub fn parse_header(data: &[u8]) -> Result<LkHeader, String> {
    if data.len() < PAYLOAD_OFFSET + 64 {
        return Err(format!(
            "image too small for an LK container ({} bytes)",
            data.len()
        ));
    }
    if u32_le(data, 0) != MTK_BLOB_MAGIC {
        return Err(format!(
            "not an MTK blob: magic 0x{:08x} (expected 0x{:08x})",
            u32_le(data, 0),
            MTK_BLOB_MAGIC
        ));
    }
    let blob_len = u32_le(data, 4);
    if blob_len == 0
        || PAYLOAD_OFFSET
            .checked_add(blob_len as usize)
            .map_or(true, |end| end > data.len())
    {
        return Err(format!(
            "suspicious blob length 0x{:x} for image of {} bytes",
            blob_len,
            data.len()
        ));
    }
    let id = String::from_utf8_lossy(&data[8..16])
        .trim_end_matches('\0')
        .to_string();
    if !id.eq_ignore_ascii_case("lk") {
        return Err(format!("blob id is {:?}, not \"lk\"", id));
    }
    if u32_le(data, 0x30) != MTK_HEADER2_MAGIC {
        return Err(format!(
            "header2 marker missing at 0x30: 0x{:08x}",
            u32_le(data, 0x30)
        ));
    }
    Ok(LkHeader {
        blob_len,
        id,
        header2_magic: u32_le(data, 0x30),
        payload_offset: PAYLOAD_OFFSET,
        image_len: data.len(),
    })
}

fn variant_align(variant: FpVariant) -> usize {
    match variant {
        FpVariant::Magicos10Lna | FpVariant::Magicos11Abr | FpVariant::Magicos10Ldy => 4,
        FpVariant::Magicos71 | FpVariant::Magicos9 | FpVariant::Magicos10Jdy => 2,
    }
}

/// Locate a signature in the `lk` code payload (bounded by `blob_len`,
/// respecting instruction alignment, and rejecting duplicate/ambiguous matches),
/// returning the file offset of the patch site inside it.
fn find_site(data: &[u8], sig: &[u8], sig_site_rel: usize, align: usize) -> Option<usize> {
    if sig.is_empty() || data.len() < PAYLOAD_OFFSET + sig.len() {
        return None;
    }
    let payload_end = if u32_le(data, 0) == MTK_BLOB_MAGIC {
        let blob_len = u32_le(data, 4) as usize;
        if blob_len == 0 {
            return None;
        }
        PAYLOAD_OFFSET.saturating_add(blob_len).min(data.len())
    } else {
        data.len()
    };
    if payload_end < PAYLOAD_OFFSET + sig.len() {
        return None;
    }
    let step = align.max(1);
    let end = payload_end - sig.len();
    let mut found: Option<usize> = None;
    let mut i = PAYLOAD_OFFSET;
    while i <= end {
        if &data[i..i + sig.len()] == sig {
            if found.is_some() {
                // Ambiguous: more than one match in the payload.
                return None;
            }
            found = Some(i + sig_site_rel);
        }
        i += step;
    }
    found
}

/// Locate the patch site offset for a known variant without copying or hashing
/// the image.
pub fn find_site_for(data: &[u8], variant: FpVariant) -> Option<usize> {
    if variant == FpVariant::Magicos10Ldy {
        return Some(LDY_ANCHOR_OFFSET);
    }
    let r = recipe(variant);
    find_site(data, r.signature, r.sig_site_rel, variant_align(variant))
}

/// Identify an LK image's firmware family and patch state.
pub fn identify(data: &[u8]) -> LkIdentity {
    for r in all_recipes() {
        let align = variant_align(r.variant);
        if let Some(site) = find_site(data, r.signature, r.sig_site_rel, align) {
            let at_site = &data[site..site + SITE_LEN];
            if at_site == r.expected_before {
                return LkIdentity::Original(r.variant);
            }
            if at_site == r.replace_with {
                return LkIdentity::Patched(r.variant);
            }
        }
        // Some builds ship already-patched (or the patched sig differs in a
        // byte that is not the first four; check separately).
        let patched_sig = match r.variant {
            FpVariant::Magicos71 => SIG_71_PATCHED,
            FpVariant::Magicos9 => SIG_9_PATCHED,
            FpVariant::Magicos10Jdy => SIG_10_JDY_PATCHED,
            FpVariant::Magicos10Lna => SIG_10_LNA_PATCHED,
            FpVariant::Magicos11Abr => SIG_11_ABR_PATCHED,
            FpVariant::Magicos10Ldy => continue,
        };
        if let Some(site) = find_site(data, patched_sig, r.sig_site_rel, align) {
            if &data[site..site + SITE_LEN] == r.replace_with {
                return LkIdentity::Patched(r.variant);
            }
        }
    }
    // LDY-AN00 special case: identified by stock size (allowing trailing
    // 0x00/0xFF partition padding on live 4 KiB-aligned dumps) + anchor bytes.
    let is_pad = |tail: &[u8]| tail.iter().all(|&b| b == 0x00 || b == 0xff);
    if data.len() >= LDY_STOCK_SIZE
        && is_pad(&data[LDY_STOCK_SIZE..])
        && data.get(LDY_ANCHOR_OFFSET..LDY_ANCHOR_OFFSET + 4) == Some(&LDY_ANCHOR[..])
    {
        return LkIdentity::Original(FpVariant::Magicos10Ldy);
    }
    if data.len() >= LDY_PATCHED_SIZE && is_pad(&data[LDY_PATCHED_SIZE..]) {
        let h = sha256(&data[..LDY_PATCHED_SIZE]);
        if h == LDY_PATCHED_SHA256 {
            return LkIdentity::Patched(FpVariant::Magicos10Ldy);
        }
    }
    LkIdentity::Unknown
}

/// Candidate unlock-init site hint for unknown builds. The fb store pattern
/// `str r5, [r4, #4]` (`c4 f8 04 51`) is a reliable anchor in the unlock
/// init on MTK LK images. We report every occurrence with its surrounding
/// bytes so a contributor can derive a new fingerprint.
pub fn hint_fingerprint(data: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if data.len() < PAYLOAD_OFFSET + 4 {
        return out;
    }
    let start = PAYLOAD_OFFSET;
    let mut i = start;
    while i + 4 <= data.len() {
        if &data[i..i + 4] == &[0xc4, 0xf8, 0x04, 0x51] {
            out.push(i);
            i += 4;
        } else {
            i += 1;
        }
    }
    out
}

/// Outcome of a patch operation.
#[derive(Debug, Clone)]
pub struct PatchOutcome {
    pub variant: FpVariant,
    pub site_offset: usize,
    pub before: [u8; 4],
    pub after: [u8; 4],
    pub already_patched: bool,
    /// The modified image (identical to input when `already_patched`).
    pub data: Vec<u8>,
    pub sha256_after: String,
}

pub fn sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Patch an LK image for the given variant.
///
/// Safety: the site bytes are verified against `expected_before`; any
/// mismatch aborts with an error (the image is not what the recipe expects).
pub fn patch(data: &[u8], variant: FpVariant) -> Result<PatchOutcome, String> {
    if variant == FpVariant::Magicos10Ldy {
        return patch_ldy(data);
    }
    // Parse first so we never patch a non-LK file.
    parse_header(data)?;
    let r = recipe(variant);

    let identity = identify(data);
    match identity {
        LkIdentity::Patched(v) if v == variant => {
            return Ok(PatchOutcome {
                variant,
                site_offset: r.site_offset,
                before: r.expected_before,
                after: r.replace_with,
                already_patched: true,
                data: data.to_vec(),
                sha256_after: sha256(data),
            });
        }
        LkIdentity::Original(v) if v == variant => {}
        _ => {
            return Err(format!(
                "refusing to patch: image is not an unpatched {} build (identified as {:?})",
                variant.label(),
                identity
            ));
        }
    }

    // Double-check with the anchored search, not just the recipe constant, so
    // that a build with the same site offset but different code fails safely.
    let site = find_site(data, r.signature, r.sig_site_rel, variant_align(variant))
        .ok_or_else(|| "patch site signature not found in image".to_string())?;
    if &data[site..site + SITE_LEN] != r.expected_before {
        return Err(format!(
            "patch site @0x{:x} does not match expected original {:?} (got {:?}) - \
             wrong build, refusing",
            site,
            r.expected_before,
            &data[site..site + SITE_LEN]
        ));
    }

    let mut out = data.to_vec();
    out[site..site + SITE_LEN].copy_from_slice(&r.replace_with);
    let sha256_after = sha256(&out);
    Ok(PatchOutcome {
        variant,
        site_offset: site,
        before: r.expected_before,
        after: r.replace_with,
        already_patched: false,
        data: out,
        sha256_after,
    })
}

/// Patch an LK image after auto-identifying its firmware. Unknown builds are
/// rejected.
pub fn patch_auto(data: &[u8]) -> Result<PatchOutcome, String> {
    match identify(data) {
        LkIdentity::Original(v) => patch(data, v),
        LkIdentity::Patched(v) => patch(data, v),
        LkIdentity::Unknown => Err(
            "unsupported firmware build: no known LK patch signature found in this image. \
             To support it, add a fingerprint to lk.rs (all_recipes) with its site bytes \
             and a golden test; the tool refuses to guess."
                .to_string(),
        ),
    }
}

/// Patch an LDY-AN00 image: apply the eight instruction patches, then run the
/// CERT2 hash-override bypass on every partition whose cert2 no longer
/// matches. Verifies the resulting image against the pinned output hash.
pub fn patch_ldy(data: &[u8]) -> Result<PatchOutcome, String> {
    if data.len() < LDY_STOCK_SIZE
        || !data[LDY_STOCK_SIZE..]
            .iter()
            .all(|&b| b == 0x00 || b == 0xff)
    {
        return Err(format!(
            "LDY stock image must be {LDY_STOCK_SIZE} bytes (plus optional 0x00/0xFF padding), got {}",
            data.len()
        ));
    }
    let stock = &data[..LDY_STOCK_SIZE];
    let h = sha256(stock);
    if h != LDY_STOCK_SHA256 {
        return Err(format!(
            "LDY stock SHA-256 mismatch: got {h}, expected {LDY_STOCK_SHA256}"
        ));
    }
    if stock.get(LDY_ANCHOR_OFFSET..LDY_ANCHOR_OFFSET + 4) != Some(&LDY_ANCHOR[..]) {
        return Err("LDY anchor instruction missing at 0x156a4".into());
    }

    let mut out = stock.to_vec();
    let mut sites = Vec::new();
    for &(off, repl) in &LDY_PATCHES {
        if off + repl.len() > out.len() {
            return Err(format!("LDY patch at 0x{off:x} out of range"));
        }
        sites.push((off, out[off..off + repl.len()].to_vec(), repl.to_vec()));
        out[off..off + repl.len()].copy_from_slice(repl);
    }

    // CERT2 hash-override bypass.
    let mut image =
        crate::cert::Image::parse(&out).map_err(|e| format!("LDY container parse failed: {e}"))?;
    let mut signed = Vec::new();
    for part in image.partitions.iter_mut() {
        let Some(c2_idx) = part.cert2_index() else {
            continue;
        };
        let cert2 = part.certs[c2_idx].clone();
        let (hh, ih) = part.compute_hashes();
        if !crate::cert::cert2_matches(&cert2.data, &hh, &ih) {
            let ov = crate::cert::cert2_override(&cert2.data, &hh, &ih)?;
            crate::cert::set_cert2_data(&mut part.certs[c2_idx], ov);
            signed.push(part.header.name.clone());
        }
    }
    if !signed.is_empty() {
        out = image.rebuild();
    }

    if out.len() != LDY_PATCHED_SIZE {
        return Err(format!(
            "LDY patched image must be {LDY_PATCHED_SIZE} bytes (got {})",
            out.len()
        ));
    }
    let out_hash = sha256(&out);
    if out_hash != LDY_PATCHED_SHA256 {
        return Err(format!(
            "LDY patched SHA-256 mismatch: got {out_hash}, expected {LDY_PATCHED_SHA256}"
        ));
    }

    let (first_off, first_before, first_after) = sites.remove(0);
    let mut before4 = [0u8; 4];
    let mut after4 = [0u8; 4];
    before4.copy_from_slice(&first_before[..4]);
    after4.copy_from_slice(&first_after[..4]);
    Ok(PatchOutcome {
        variant: FpVariant::Magicos10Ldy,
        site_offset: first_off,
        before: before4,
        after: after4,
        already_patched: false,
        data: out,
        sha256_after: out_hash,
    })
}

/// Re-sign a patched LK image by recomputing the `"lk"` partition's CERT2
/// hashes (the override method verified against upstream liblk/lk-unlock and
/// pwnage24). Required when seccfg is locked (the preloader verifies LK against
/// cert2). Round-trip verifies the rebuilt container before returning.
pub fn re_sign_cert2(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut image =
        crate::cert::Image::parse(data).map_err(|e| format!("LK container parse failed: {e}"))?;
    let expected_parts = image.partitions.len();
    let lk_part = image
        .partitions
        .iter_mut()
        .find(|p| p.header.name == "lk")
        .ok_or_else(|| "LK container has no 'lk' sub-partition".to_string())?;
    let c2_idx = lk_part
        .cert2_index()
        .ok_or_else(|| "'lk' sub-partition has no cert2; refusing to leave LK unsigned".to_string())?;
    let cert2 = lk_part.certs[c2_idx].clone();
    let (hh, ih) = lk_part.compute_hashes();
    if crate::cert::cert2_matches(&cert2.data, &hh, &ih) {
        return Ok(data.to_vec());
    }
    let ov = crate::cert::cert2_override(&cert2.data, &hh, &ih)?;
    crate::cert::set_cert2_data(&mut lk_part.certs[c2_idx], ov);
    let rebuilt = image.rebuild();
    crate::cert::verify_rebuilt(&rebuilt, expected_parts, "lk")?;
    Ok(rebuilt)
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
    fn parses_71_header() {
        let data = fixture("lk_71_a_original.bin");
        let h = parse_header(&data).unwrap();
        assert_eq!(h.id, "lk");
        assert_eq!(h.blob_len, 0x2048a4);
        assert_eq!(h.payload_offset, 0x200);
    }

    #[test]
    fn parses_9_header() {
        let data = fixture("lk_9_a_original.bin");
        let h = parse_header(&data).unwrap();
        assert_eq!(h.id, "lk");
        assert_eq!(h.blob_len, 0x2501c0);
    }

    #[test]
    fn rejects_non_lk() {
        let garbage = vec![0u8; 8192];
        assert!(parse_header(&garbage).is_err());
    }

    #[test]
    fn identifies_71_original_and_patched() {
        let orig = fixture("lk_71_a_original.bin");
        let patched = fixture("lk_71_a_patched.bin");
        assert_eq!(identify(&orig), LkIdentity::Original(FpVariant::Magicos71));
        assert_eq!(
            identify(&patched),
            LkIdentity::Patched(FpVariant::Magicos71)
        );
    }

    #[test]
    fn identifies_9_original_and_patched() {
        let orig = fixture("lk_9_a_original.bin");
        let patched = fixture("lk_9_a_patched.bin");
        assert_eq!(identify(&orig), LkIdentity::Original(FpVariant::Magicos9));
        assert_eq!(identify(&patched), LkIdentity::Patched(FpVariant::Magicos9));
    }

    #[test]
    fn patch_71_matches_known_patched_image() {
        let orig = fixture("lk_71_a_original.bin");
        let known = fixture("lk_71_a_patched.bin");
        let out = patch(&orig, FpVariant::Magicos71).unwrap();
        assert!(!out.already_patched);
        assert_eq!(out.site_offset, 0x403c4);
        assert_eq!(out.after, [0x01, 0x20, 0x00, 0xbf]);
        assert_eq!(
            out.data, known,
            "patched image must be byte-identical to the proven lk-patched.bin"
        );
        assert_eq!(
            out.sha256_after,
            "b40207b4d7a0ca1ce0c553cb9e8bf747020007ea303497308ec3ead1f5b24d2d"
        );
    }

    #[test]
    fn patch_9_matches_known_patched_image() {
        let orig = fixture("lk_9_a_original.bin");
        let known = fixture("lk_9_a_patched.bin");
        let out = patch(&orig, FpVariant::Magicos9).unwrap();
        assert!(!out.already_patched);
        assert_eq!(out.site_offset, 0x4acc0);
        assert_eq!(out.after, [0x01, 0x25, 0x00, 0xbf]);
        assert_eq!(out.data, known);
        assert_eq!(
            out.sha256_after,
            "ec2867329c58f1d8dade8d3eb89c9a86688e27d0e2b4a1e75a95b53b6c1f0ef5"
        );
    }

    #[test]
    fn double_patch_is_idempotent() {
        let orig = fixture("lk_71_a_original.bin");
        let once = patch(&orig, FpVariant::Magicos71).unwrap();
        let twice = patch(&once.data, FpVariant::Magicos71).unwrap();
        assert!(twice.already_patched);
        assert_eq!(twice.data, once.data);
    }

    #[test]
    fn refuses_wrong_variant_patch() {
        let orig71 = fixture("lk_71_a_original.bin");
        // Patching a 7.1 image with the 9 recipe must fail.
        assert!(patch(&orig71, FpVariant::Magicos9).is_err());
    }

    #[test]
    fn auto_patch_unknown_rejected() {
        let garbage = vec![0x11u8; 100_000];
        assert!(patch_auto(&garbage).is_err());
    }

    #[test]
    fn ldy_recipe_constants_sane() {
        assert!(LDY_STOCK_SIZE < LDY_PATCHED_SIZE);
        assert!(LDY_ANCHOR_OFFSET + 4 <= LDY_STOCK_SIZE);
        for &(off, repl) in &LDY_PATCHES {
            assert!(
                off + repl.len() <= LDY_STOCK_SIZE,
                "patch @0x{off:x} out of range"
            );
            assert_eq!(repl.len(), 4, "LDY patch @0x{off:x} must be 4 bytes");
        }
        assert_eq!(LDY_PATCHES.len(), 8);
        assert_eq!(LDY_PATCHES[0].0, LDY_ANCHOR_OFFSET);
    }

    #[test]
    fn identifies_ldy_stock_by_size_and_anchor() {
        let mut data = vec![0u8; LDY_STOCK_SIZE];
        data[LDY_ANCHOR_OFFSET..LDY_ANCHOR_OFFSET + 4].copy_from_slice(&LDY_ANCHOR);
        assert_eq!(
            identify(&data),
            LkIdentity::Original(FpVariant::Magicos10Ldy)
        );
    }

    #[test]
    fn rejects_wrong_size_ldy() {
        let data = vec![0u8; LDY_STOCK_SIZE - 1];
        assert_eq!(identify(&data), LkIdentity::Unknown);
    }

    #[test]
    fn re_sign_cert2_matches_pwnage24_oracle() {
        let patched = fixture("lk_9_a_patched.bin");
        let signed = re_sign_cert2(&patched).unwrap();
        let img = crate::cert::Image::parse(&signed).unwrap();
        let lk_part = img
            .partitions
            .iter()
            .find(|p| p.header.name == "lk")
            .unwrap();
        let (hh, ih) = lk_part.compute_hashes();
        assert!(
            crate::cert::cert2_matches(&lk_part.cert2().unwrap().data, &hh, &ih),
            "re-signed cert2 must match patched image hashes"
        );
        assert_ne!(signed, patched, "re-sign must change the image");
    }

    #[test]
    fn identifies_and_patches_jdy_x6b() {
        // Minimal valid MTK LK container carrying the Honor X6b (JDY-LX2,
        // MagicOS 10 / MT6768) unlock-init signature at 0x4cd8c (site 0x4cd90).
        let mut data = vec![0u8; 0x50000];
        data[0..4].copy_from_slice(&MTK_BLOB_MAGIC.to_le_bytes());
        data[4..8].copy_from_slice(&(0x4fe00u32).to_le_bytes());
        data[8..10].copy_from_slice(b"lk");
        data[0x30..0x34].copy_from_slice(&MTK_HEADER2_MAGIC.to_le_bytes());
        data[0x4cd8c..0x4cd8c + SIG_10_JDY.len()].copy_from_slice(SIG_10_JDY);

        assert_eq!(identify(&data), LkIdentity::Original(FpVariant::Magicos10Jdy));
        let out = patch_auto(&data).unwrap();
        assert_eq!(out.variant, FpVariant::Magicos10Jdy);
        assert_eq!(out.site_offset, 0x4cd90);
        assert_eq!(out.before, [0x05, 0x46, 0x40, 0xb3]);
        assert_eq!(out.after, [0x01, 0x25, 0x00, 0xbf]);
        assert!(!out.already_patched);
        assert_eq!(
            identify(&out.data),
            LkIdentity::Patched(FpVariant::Magicos10Jdy)
        );

        let twice = patch_auto(&out.data).unwrap();
        assert!(twice.already_patched);
        assert_eq!(twice.data, out.data);
    }

    #[test]
    fn identifies_and_patches_nla_lx2p() {
        // Honor X5c Plus (NLA-LX2P, MagicOS 9.0.0.294) shares SIG_10_JDY at
        // 0x4c870 (patch site 0x4c874).
        let mut data = vec![0u8; 0x50000];
        data[0..4].copy_from_slice(&MTK_BLOB_MAGIC.to_le_bytes());
        data[4..8].copy_from_slice(&(0x4fe00u32).to_le_bytes());
        data[8..10].copy_from_slice(b"lk");
        data[0x30..0x34].copy_from_slice(&MTK_HEADER2_MAGIC.to_le_bytes());
        data[0x4c870..0x4c870 + SIG_10_JDY.len()].copy_from_slice(SIG_10_JDY);

        assert_eq!(identify(&data), LkIdentity::Original(FpVariant::Magicos10Jdy));
        assert_eq!(find_site_for(&data, FpVariant::Magicos10Jdy), Some(0x4c874));
        let out = patch_auto(&data).unwrap();
        assert_eq!(out.variant, FpVariant::Magicos10Jdy);
        assert_eq!(out.site_offset, 0x4c874);
        assert_eq!(out.before, [0x05, 0x46, 0x40, 0xb3]);
        assert_eq!(out.after, [0x01, 0x25, 0x00, 0xbf]);
        assert!(!out.already_patched);
        assert_eq!(
            identify(&out.data),
            LkIdentity::Patched(FpVariant::Magicos10Jdy)
        );
    }

    #[test]
    fn identifies_and_patches_lna_600_lite() {
        // Honor 600 Lite (LNA-NX1 / HNLNA-M1, MT6858, AArch64 LK) carries
        // SIG_10_LNA at 0x14390 (patch site 0x14398).
        let mut data = vec![0u8; 0x20000];
        data[0..4].copy_from_slice(&MTK_BLOB_MAGIC.to_le_bytes());
        data[4..8].copy_from_slice(&(0x1fe00u32).to_le_bytes());
        data[8..10].copy_from_slice(b"lk");
        data[0x30..0x34].copy_from_slice(&MTK_HEADER2_MAGIC.to_le_bytes());
        data[0x14390..0x14390 + SIG_10_LNA.len()].copy_from_slice(SIG_10_LNA);

        assert_eq!(identify(&data), LkIdentity::Original(FpVariant::Magicos10Lna));
        assert_eq!(find_site_for(&data, FpVariant::Magicos10Lna), Some(0x14398));
        let out = patch_auto(&data).unwrap();
        assert_eq!(out.variant, FpVariant::Magicos10Lna);
        assert_eq!(out.site_offset, 0x14398);
        assert_eq!(out.before, [0xbb, 0xff, 0xff, 0x97]);
        assert_eq!(out.after, [0x20, 0x00, 0x80, 0x52]);
        assert!(!out.already_patched);
        assert_eq!(
            identify(&out.data),
            LkIdentity::Patched(FpVariant::Magicos10Lna)
        );
    }

    #[test]
    fn identifies_and_patches_abr_400_lite() {
        // Honor 400 Lite (ABR-NX1 / HNABR-M, MT6855, MagicOS 11, AArch64 LK)
        // signature at 0x134a0 (patch site 0x134a8).
        let mut data = vec![0u8; 0x20000];
        data[0..4].copy_from_slice(&MTK_BLOB_MAGIC.to_le_bytes());
        data[4..8].copy_from_slice(&(0x1fe00u32).to_le_bytes());
        data[8..10].copy_from_slice(b"lk");
        data[0x30..0x34].copy_from_slice(&MTK_HEADER2_MAGIC.to_le_bytes());
        data[0x134a0..0x134a0 + SIG_11_ABR.len()].copy_from_slice(SIG_11_ABR);

        assert_eq!(identify(&data), LkIdentity::Original(FpVariant::Magicos11Abr));
        assert_eq!(find_site_for(&data, FpVariant::Magicos11Abr), Some(0x134a8));
        let out = patch_auto(&data).unwrap();
        assert_eq!(out.variant, FpVariant::Magicos11Abr);
        assert_eq!(out.site_offset, 0x134a8);
        assert_eq!(out.before, [0xba, 0xff, 0xff, 0x97]);
        assert_eq!(out.after, [0x20, 0x00, 0x80, 0x52]);
        assert!(!out.already_patched);
        assert_eq!(
            identify(&out.data),
            LkIdentity::Patched(FpVariant::Magicos11Abr)
        );
    }
}
