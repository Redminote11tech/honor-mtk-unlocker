//! Unlock orchestration: analyze, back up, patch, write, and verify.
//!
//! The unlock is LK-only: both LK slots are patched (fb unlockstate), written,
//! and verified by readback. Every write is preceded by saving the original to
//! `outdir` and followed by a readback hash check.

use crate::device::RootSession;
use crate::lk::{self, PatchOutcome};
use crate::model::FpVariant;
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
}

fn lk_plan(data: &[u8]) -> LkPlan {
    let sha = lk::sha256(data);
    match lk::identify(data) {
        LkIdentity::Original(v) => {
            let r = lk::recipe(v);
            LkPlan {
                present: true,
                identity: "original".into(),
                variant: Some(v.label().into()),
                site_offset: Some(format!("0x{:x}", r.site_offset)),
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

/// Read-only analysis. Never writes. Returns a plan describing exactly what an
/// unlock would do.
pub fn plan(
    session: &RootSession,
    _outdir: &Path,
    progress: &ProgressFn,
) -> Result<UnlockPlan, String> {
    progress(ProgressEvent::Stage {
        stage: "analyze".into(),
        message: "Reading LK slots (read-only)".into(),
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
    Ok(build_plan(&lk_a.1, &lk_b.1))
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
        message: "Reading LK slots for backup and verification".into(),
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
    let p = build_plan(&lk_a.1, &lk_b.1);
    if !p.proceed {
        return Err(format!(
            "unlock plan cannot proceed: {}",
            p.why_not.join("; ")
        ));
    }

    let mut backups = Vec::new();
    let mut writes = Vec::new();
    let mut notes = Vec::new();

    for (name, (path, data)) in [("lk_a", lk_a), ("lk_b", lk_b)] {
        backups.push(save(outdir, &format!("{name}-original.bin"), &data)?);

        let lk_plan = lk_plan(&data);
        if lk_plan.already_patched {
            continue;
        }
        if lk_plan.identity != "original" {
            return Err(format!("{name} not patchable: {}", lk_plan.identity));
        }
        let variant = match lk_plan.variant.as_deref() {
            Some(v) if v.starts_with("MagicOS 7.1") => FpVariant::Magicos71,
            Some(v) if v.starts_with("MagicOS 9") => FpVariant::Magicos9,
            Some(v) if v.starts_with("MagicOS 10") => FpVariant::Magicos10Ldy,
            _ => return Err(format!("{name}: unsupported variant")),
        };

        progress(ProgressEvent::Stage {
            stage: format!("write-{name}"),
            message: format!("Patching and writing {name} (fb unlockstate)"),
        });

        let PatchOutcome {
            data: patched,
            sha256_after: _patch_sha,
            ..
        } = lk::patch(&data, variant)?;

        // Re-sign cert2 so the patched LK passes preloader verification when
        // seccfg is locked (the cert2 hashes covered the stock bytes).
        let signed = lk::re_sign_cert2(&patched)?;
        let mut write_data = if signed != patched {
            notes.push(format!("{name} cert2 re-signed"));
            signed
        } else {
            patched
        };
        // Pad back to the original partition size so the readback of the full
        // partition matches what we wrote.
        if write_data.len() < data.len() {
            write_data.resize(data.len(), 0);
        }
        let sha256_after = lk::sha256(&write_data);

        partition::write_bytes(session, &path, &write_data)?;
        writes.push(name.into());

        progress(ProgressEvent::Stage {
            stage: format!("verify-{name}"),
            message: format!("Verifying {name} readback"),
        });
        let readback_blocks =
            (write_data.len() as u64 + partition::BLOCK_SIZE - 1) / partition::BLOCK_SIZE;
        let ok = partition::verify_readback(session, &path, &sha256_after, readback_blocks)?;
        if !ok {
            return Err(format!(
                "{name} readback mismatch after write, restore backups"
            ));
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
    })
}
