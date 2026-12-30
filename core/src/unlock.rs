//! Unlock orchestration: analyze, back up, patch, write, and verify.
//!
//! The unlock is LK-only: both LK slots are patched (fb unlockstate), written,
//! and verified by readback. Every write is preceded by saving the original to
//! `outdir` and followed by a readback hash check.

use crate::device::RootSession;
use crate::lk::{self, PatchOutcome};
use crate::model::LkIdentity;
use crate::partition;
use serde::Serialize;
use std::path::Path;

pub const LK_A_NAME: &str = "lk_a";
pub const LK_B_NAME: &str = "lk_b";
/// Maximum LK partition size in MiB (LDY-AN00 is ~7.6 MiB).
pub const LK_MAX_MB: u64 = 16;

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    Stage { stage: String, message: String },
    Log { level: String, message: String },
}

pub type ProgressFn = dyn Fn(ProgressEvent) + Send + Sync;

#[derive(Debug, Serialize)]
pub struct UnlockPlan {
    pub lk_a: LkPlan,
    pub lk_b: LkPlan,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub proceed: bool,
    pub why_not: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LkPlan {
    pub present: bool,
    pub identity: String,
    pub variant: Option<String>,
    pub site_offset: Option<String>,
    pub needs_patch: bool,
    pub already_patched: bool,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct UnlockReport {
    pub plan: UnlockPlan,
    pub backups: Vec<String>,
    pub writes: Vec<String>,
    pub readback_ok: bool,
    pub notes: Vec<String>,
    /// Populated when UFS hardware write-protect blocked the active LK slot,
    /// the inactive slot was patched + verified, and the active slot was
    /// safely switched via AIDL `IBootControl` for a 3-command Fastboot finish.
    pub fastboot_steps: Vec<String>,
}

fn lk_plan(data: &[u8]) -> LkPlan {
    let sha = lk::sha256(data);
    match lk::identify(data) {
        LkIdentity::Original(v) => {
            let site_offset = lk::find_site_for(data, v).unwrap_or_else(|| lk::recipe(v).site_offset);
            LkPlan {
                present: true,
                identity: "original".into(),
                variant: Some(v.label().into()),
                site_offset: Some(format!("0x{:x}", site_offset)),
                needs_patch: true,
                already_patched: false,
                sha256: sha,
            }
        }
        LkIdentity::Patched(v) => LkPlan {
            present: true,
            identity: "patched".into(),
            variant: Some(v.label().into()),
            site_offset: None,
            needs_patch: false,
            already_patched: true,
            sha256: sha,
        },
        LkIdentity::Unknown => LkPlan {
            present: true,
            identity: "unknown".into(),
            variant: None,
            site_offset: None,
            needs_patch: false,
            already_patched: false,
            sha256: sha,
        },
    }
}

fn read_opt(
    session: &RootSession,
    name: &str,
    max_mb: u64,
) -> Result<Option<(String, Vec<u8>)>, String> {
    match partition::resolve_by_name(session, name) {
        Ok(path) => {
            let data = partition::read_partition(session, &path, max_mb)?;
            Ok(Some((path, data)))
        }
        Err(_) => Ok(None),
    }
}

fn build_plan(lk_a_data: &[u8], lk_b_data: &[u8]) -> UnlockPlan {
    let lk_a_plan = lk_plan(lk_a_data);
    let lk_b_plan = lk_plan(lk_b_data);

    let mut steps = Vec::new();
    let warnings = Vec::new();
    let mut why_not = Vec::new();

    for (name, plan) in [("lk_a", &lk_a_plan), ("lk_b", &lk_b_plan)] {
        match plan.identity.as_str() {
            "original" => {
                steps.push(format!(
                    "patch {name} at {} (fb unlockstate) + re-sign cert2",
                    plan.variant.clone().unwrap_or_default()
                ));
            }
            "patched" => {
                steps.push(format!("{name} already patched, no write needed"));
            }
            _ => why_not.push(format!("{name} is an unknown build; cannot patch safely")),
        }
    }

    if lk_a_plan.identity == "unknown" || lk_b_plan.identity == "unknown" {
        why_not.push(
            "LK firmware build not recognized (no known patch signature). Add a fingerprint for \
             this build before unlocking."
                .to_string(),
        );
    }
    if !lk_a_plan.present || !lk_b_plan.present {
        why_not.push("LK slots missing".into());
    }

    let proceed = why_not.is_empty();
    UnlockPlan {
        lk_a: lk_a_plan,
        lk_b: lk_b_plan,
        steps,
        warnings,
        proceed,
        why_not,
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn check_v_cert_enhance(session: &RootSession, lk_a: &[u8], lk_b: &[u8]) -> Option<String> {
    const MARKER: &[u8] = b"v-cert-enhance";
    if bytes_contain(lk_a, MARKER) {
        return Some("lk_a (bl2_ext)".to_string());
    }
    if bytes_contain(lk_b, MARKER) {
        return Some("lk_b (bl2_ext)".to_string());
    }
    partition::preloader_has_v_cert_enhance(session)
}

/// Read-only analysis. Never writes. Returns a plan describing exactly what an
/// unlock would do.
pub fn plan(
    session: &RootSession,
    _outdir: &Path,
    progress: &ProgressFn,
) -> Result<UnlockPlan, String> {
    progress(ProgressEvent::Stage {
        stage: "analyze".into(),
        message: "Reading LK slots & checking preloader (read-only)".into(),
    });

    let (lk_a, lk_b) = match (
        read_opt(session, LK_A_NAME, LK_MAX_MB)?,
        read_opt(session, LK_B_NAME, LK_MAX_MB)?,
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            return Err(
                "could not locate both lk_a and lk_b partitions; cannot plan unlock".to_string(),
            );
        }
    };
    let mut p = build_plan(&lk_a.1, &lk_b.1);
    if let Some(where_found) = check_v_cert_enhance(session, &lk_a.1, &lk_b.1) {
        p.proceed = false;
        p.why_not.push(format!(
            "Detected MediaTek 'v-cert-enhance' patched secure_lib in {where_found}; \
             this preloader rejects the cert2 override and will brick if LK is patched."
        ));
    }
    Ok(p)
}

fn save(outdir: &Path, name: &str, data: &[u8]) -> Result<String, String> {
    std::fs::create_dir_all(outdir).map_err(|e| format!("cannot create outdir: {e}"))?;
    let path = outdir.join(name);
    std::fs::write(&path, data).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path.display().to_string())
}

/// Execute the unlock. Reads both LK slots once, validates the plan, backs up
/// both originals, then patches, writes, and verifies each slot by readback.
pub fn execute(
    session: &RootSession,
    outdir: &Path,
    progress: &ProgressFn,
) -> Result<UnlockReport, String> {
    progress(ProgressEvent::Stage {
        stage: "analyze".into(),
        message: "Reading LK slots & checking preloader for safety".into(),
    });
    let (lk_a, lk_b) = match (
        read_opt(session, LK_A_NAME, LK_MAX_MB)?,
        read_opt(session, LK_B_NAME, LK_MAX_MB)?,
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            return Err(
                "could not locate both lk_a and lk_b partitions; cannot execute unlock".to_string(),
            );
        }
    };
    let mut p = build_plan(&lk_a.1, &lk_b.1);
    if let Some(where_found) = check_v_cert_enhance(session, &lk_a.1, &lk_b.1) {
        p.proceed = false;
        p.why_not.push(format!(
            "Detected MediaTek 'v-cert-enhance' patched secure_lib in {where_found}; \
             this preloader rejects the cert2 override and will brick if LK is patched."
        ));
    }
    if !p.proceed {
        return Err(format!(
            "unlock plan cannot proceed: {}",
            p.why_not.join("; ")
        ));
    }

    let mut backups = Vec::new();
    let mut writes = Vec::new();
    let mut notes = Vec::new();
    let mut fastboot_steps = Vec::new();

    // Detect active A/B slot (`_a` -> 0, `_b` -> 1) explicitly instead of
    // silently assuming `_a`, and write the INACTIVE slot first.
    let active_suffix = {
        let s = session
            .adb
            .getprop("ro.boot.slot_suffix")
            .unwrap_or_default()
            .trim()
            .to_string();
        if s == "_a" || s == "_b" {
            s
        } else {
            let s2 = session
                .adb
                .getprop("ro.boot.slot")
                .unwrap_or_default()
                .trim()
                .to_string();
            match s2.as_str() {
                "a" | "_a" => "_a".to_string(),
                "b" | "_b" => "_b".to_string(),
                _ => {
                    // Last-resort probe via AIDL IBootControl::getCurrentSlot (2).
                    let aidl = session
                        .exec("service call android.hardware.boot.IBootControl/default 2")
                        .ok()
                        .and_then(|o| crate::device::parse_parcel_u32(&o));
                    match aidl {
                        Some(0) => "_a".to_string(),
                        Some(1) => "_b".to_string(),
                        _ => {
                            return Err(
                                "cannot determine active A/B slot (ro.boot.slot_suffix is empty/unknown); refusing to write"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        }
    };
    let (slots, active_name, active_idx, inactive_idx) = if active_suffix == "_b" {
        ([("lk_a", lk_a), ("lk_b", lk_b)], "lk_b", 1u32, 0u32)
    } else {
        ([("lk_b", lk_b), ("lk_a", lk_a)], "lk_a", 0u32, 1u32)
    };
    let active_letter = if active_idx == 1 { "b" } else { "a" };

    // Phase 1: Backup, patch, re-sign, round-trip verify, and size-check BOTH
    // slots in memory BEFORE writing a single byte to either partition.
    struct PreparedSlot {
        name: &'static str,
        path: String,
        orig_sha: String,
        write_data: Option<Vec<u8>>, // None if already patched
        sha256_after: String,
    }

    let mut prepared: Vec<PreparedSlot> = Vec::with_capacity(2);
    for (name, (path, data)) in slots {
        let orig_sha = lk::sha256(&data);
        let orig_path = outdir.join(format!("{name}-original.bin"));
        if orig_path.exists() {
            let existing_same = std::fs::read(&orig_path)
                .map(|b| lk::sha256(&b) == orig_sha)
                .unwrap_or(false);
            if existing_same {
                backups.push(orig_path.display().to_string());
            } else {
                // Keep the older backup untouched and also save a timestamped
                // backup for this device/build so no stock image is ever lost.
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                backups.push(save(outdir, &format!("{name}-original-{ts}.bin"), &data)?);
            }
        } else {
            backups.push(save(outdir, &format!("{name}-original.bin"), &data)?);
        }

        let variant = match lk::identify(&data) {
            LkIdentity::Original(v) => v,
            LkIdentity::Patched(_) => {
                prepared.push(PreparedSlot {
                    name,
                    path,
                    orig_sha: orig_sha.clone(),
                    write_data: None,
                    sha256_after: orig_sha,
                });
                continue;
            }
            LkIdentity::Unknown => {
                return Err(format!("{name} not patchable: unknown build"));
            }
        };

        let PatchOutcome { data: patched, .. } = lk::patch(&data, variant)?;

        // Re-sign cert2 and round-trip verify the rebuilt container.
        // LDY-AN00 already re-signs cert2 inside `lk::patch`; for all other
        // variants, refuse to write if cert2 was not re-signed.
        let signed = lk::re_sign_cert2(&patched)?;
        let mut write_data = if signed != patched {
            notes.push(format!("{name} cert2 re-signed & round-trip verified"));
            signed
        } else if variant == crate::model::FpVariant::Magicos10Ldy {
            patched
        } else {
            return Err(format!(
                "refusing to write {name}: cert2 was not re-signed (cert2 partition missing or unrecognized)"
            ));
        };

        if write_data.len() > data.len() {
            return Err(format!(
                "{name} patched image ({} bytes) exceeds partition size ({} bytes); refusing to write",
                write_data.len(),
                data.len()
            ));
        }
        if write_data.len() < data.len() {
            write_data.resize(data.len(), 0);
        }
        let sha256_after = lk::sha256(&write_data);
        prepared.push(PreparedSlot {
            name,
            path,
            orig_sha,
            write_data: Some(write_data),
            sha256_after,
        });
    }

    // Phase 2: Write inactive slot first, then active slot.
    let mut inactive_written = false;
    for slot in prepared {
        let name = slot.name;
        let path = slot.path;
        let orig_sha = slot.orig_sha;
        let Some(write_data) = slot.write_data else {
            if name != active_name {
                inactive_written = true;
            }
            continue;
        };
        let sha256_after = slot.sha256_after;

        progress(ProgressEvent::Stage {
            stage: format!("write-{name}"),
            message: format!("Writing {name} (verified pre-flash)"),
        });

        let write_res = partition::write_bytes(session, &path, &write_data);
        let wp_blocked = match &write_res {
            Err(e) => {
                let low = e.to_ascii_lowercase();
                low.contains("remote i/o error")
                    || low.contains("read-only")
                    || low.contains("write error")
                    || low.contains("i/o error")
            }
            Ok(_) => false,
        };

        if wp_blocked && name == active_name && inactive_written {
            // Confirm active slot is still intact/stock before switching slots.
            let active_now = partition::readback_sha256(session, &path, write_data.len())
                .unwrap_or_default();
            if active_now != orig_sha {
                return Err(format!(
                    "{name} write failed with I/O error and readback no longer matches stock ({active_now} != {orig_sha}); refusing automatic slot switch"
                ));
            }
            let saved_patched = save(outdir, &format!("{name}-patched-signed.img"), &write_data)?;
            notes.push(format!(
                "{name} is hardware write-protected (UFS WP, confirmed intact); saved patched image to {saved_patched}"
            ));
            match crate::device::switch_slot_aidl_safe(session, active_idx, inactive_idx) {
                Ok(_) => {
                    notes.push(format!(
                        "Verified AIDL IBootControl and switched active slot to _{} for Fastboot finish",
                        if inactive_idx == 1 { "b" } else { "a" }
                    ));
                    fastboot_steps.push("adb reboot bootloader".to_string());
                    fastboot_steps.push(format!("fastboot flash {name} \"{saved_patched}\""));
                    fastboot_steps.push(format!("fastboot set_active {active_letter}"));
                    fastboot_steps.push("fastboot reboot".to_string());
                    break;
                }
                Err(e) => {
                    return Err(format!(
                        "{name} is UFS hardware write-protected and safe AIDL slot switch could not run ({e}). \
                         Inactive slot is already patched and verified; patched {name} saved at {saved_patched}"
                    ));
                }
            }
        }
        write_res?;

        progress(ProgressEvent::Stage {
            stage: format!("verify-{name}"),
            message: format!("Verifying {name} readback"),
        });
        let actual_sha = partition::readback_sha256(session, &path, write_data.len())?;
        if actual_sha != sha256_after {
            if actual_sha == orig_sha && name == active_name && inactive_written {
                let saved_patched =
                    save(outdir, &format!("{name}-patched-signed.img"), &write_data)?;
                notes.push(format!(
                    "{name} remained stock after write (UFS WP); saved patched image to {saved_patched}"
                ));
                match crate::device::switch_slot_aidl_safe(session, active_idx, inactive_idx) {
                    Ok(_) => {
                        notes.push(format!(
                            "Verified AIDL IBootControl and switched active slot to _{} for Fastboot finish",
                            if inactive_idx == 1 { "b" } else { "a" }
                        ));
                        fastboot_steps.push("adb reboot bootloader".to_string());
                        fastboot_steps.push(format!("fastboot flash {name} \"{saved_patched}\""));
                        fastboot_steps.push(format!("fastboot set_active {active_letter}"));
                        fastboot_steps.push("fastboot reboot".to_string());
                        break;
                    }
                    Err(e) => {
                        return Err(format!(
                            "{name} remained stock after write (UFS write-protect) and safe AIDL slot switch could not run ({e}). \
                             Patched {name} saved at {saved_patched}"
                        ));
                    }
                }
            }
            return Err(format!(
                "{name} readback mismatch after write (expected {sha256_after}, got {actual_sha}), restore backups"
            ));
        }
        writes.push(name.into());
        if name != active_name {
            inactive_written = true;
        }
        notes.push(format!(
            "{name} write verified by readback ({sha256_after})"
        ));
    }

    Ok(UnlockReport {
        plan: p,
        backups,
        writes,
        readback_ok: true,
        notes,
        fastboot_steps,
    })
}
