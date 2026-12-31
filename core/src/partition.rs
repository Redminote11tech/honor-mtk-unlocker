//! On-device partition discovery, reads, writes, and readback verification.
//! All block I/O happens through the root command channel (`dd` + base64).

use crate::device::RootSession;
use crate::model::PartitionInfo;
use base64::Engine;

pub const BLOCK_SIZE: u64 = 4096;

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Discover block partitions. Prefers `/dev/block/by-name/`; falls back to a
/// scan of `/dev/block/` for known bootloader/security names.
pub fn discover(session: &RootSession) -> Result<Vec<PartitionInfo>, String> {
    let byname_dir =
        std::env::var("HONOR_BYNAME_DIR").unwrap_or_else(|_| "/dev/block/by-name".to_string());
    let q_dir = sh_quote(&byname_dir);
    let byname = session.exec(&format!(
        "for f in {q_dir}/*; do b=$(basename \"$f\"); t=$(readlink -f \"$f\"); \
         [ -e \"$t\" ] && echo \"$b $t\"; done; true"
    ))?;

    let mut out = Vec::new();
    for line in byname.lines() {
        let mut it = line.split_whitespace();
        if let (Some(name), Some(path)) = (it.next(), it.next()) {
            out.push(PartitionInfo {
                name: name.to_string(),
                block_path: path.to_string(),
                recognized: is_recognized(name),
            });
        }
        if out.len() >= 512 {
            break;
        }
    }
    if out.is_empty() {
        // Fallback: scan block devices for names of interest.
        let scan = session.exec(
            "find /dev/block -maxdepth 2 \\( -name 'lk*' -o -name 'boot*' \
             -o -name 'recovery*' \\) -type b 2>/dev/null",
        )?;
        for line in scan.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let name = line.rsplit('/').next().unwrap_or("").to_string();
            out.push(PartitionInfo {
                name: name.clone(),
                block_path: line.to_string(),
                recognized: is_recognized(&name),
            });
        }
    }
    Ok(out)
}

fn is_recognized(name: &str) -> bool {
    name.starts_with("lk") || name.starts_with("boot") || name.starts_with("recovery")
}

pub fn resolve_by_name(session: &RootSession, name: &str) -> Result<String, String> {
    let parts = discover(session)?;
    parts
        .into_iter()
        .find(|p| p.name == name)
        .map(|p| p.block_path)
        .ok_or_else(|| format!("partition '{name}' not found on device"))
}

/// Return `(label, block_path)` for every readable preloader partition on the
/// device: checks `/dev/block/by-name/{preloader_a,preloader_b,preloader}`
/// first, then falls back to raw eMMC/UFS boot LUNs (`mmcblk0boot0/1`,
/// `sda`/`sdb`) ONLY if their first 4 KiB contains an MTK preloader header
/// (`EMMC_BOOT`, `UFS_BOOT`, or `MMM`).
pub fn preloader_candidates(session: &RootSession) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for name in ["preloader_a", "preloader_b", "preloader"] {
        if let Ok(p) = resolve_by_name(session, name) {
            if seen.insert(p.clone()) {
                out.push((name.to_string(), p));
            }
        }
    }
    for (label, raw_path) in [
        ("mmcblk0boot0", "/dev/block/mmcblk0boot0"),
        ("mmcblk0boot1", "/dev/block/mmcblk0boot1"),
        ("sda", "/dev/block/sda"),
        ("sdb", "/dev/block/sdb"),
    ] {
        if seen.contains(raw_path) {
            continue;
        }
        let q = sh_quote(raw_path);
        let cmd = format!(
            "[ -b {q} ] && dd if={q} bs=4096 count=1 2>/dev/null | grep -a -qE 'EMMC_BOOT|UFS_BOOT|MMM' && echo MTK_PL; true"
        );
        if let Ok(res) = session.exec(&cmd) {
            if res.contains("MTK_PL") {
                seen.insert(raw_path.to_string());
                out.push((label.to_string(), raw_path.to_string()));
            }
        }
    }
    out
}

/// Resolve the preloader partition. Names vary between builds (by-name or
/// raw eMMC/UFS boot LUNs).
pub fn resolve_preloader(session: &RootSession) -> Result<String, String> {
    preloader_candidates(session)
        .into_iter()
        .next()
        .map(|(_, path)| path)
        .ok_or_else(|| {
            "preloader partition not found (looked for preloader_a/_b/preloader and eMMC/UFS boot LUNs)".to_string()
        })
}

/// Fast on-device scan of all preloader partitions (by-name and eMMC/UFS boot
/// LUNs) for MediaTek's `v-cert-enhance` hardened `secure_lib` marker, which
/// patches the `cert2` DER hash-override and causes a bootloop if LK is
/// modified. Returns `Some(label)` if detected, `None` otherwise.
pub fn preloader_has_v_cert_enhance(session: &RootSession) -> Option<String> {
    for (label, path) in preloader_candidates(session) {
        let q_path = sh_quote(&path);
        let cmd = format!(
            "grep -a -o 'v-cert-enhance' {q_path} 2>/dev/null | head -n 1; true"
        );
        if let Ok(out) = session.exec(&cmd) {
            if out.contains("v-cert-enhance") {
                return Some(label);
            }
        }
    }
    None
}

/// Chunk size for channel reads (`dd | base64`). Only the short `dd` command
/// (~80 bytes) goes on the command line; stdout has no Windows cmdline limit.
pub const CHUNK_BYTES: u64 = 48 * 1024;
/// Read `blocks` 4096-byte blocks from a block device through the root
/// channel, in bounded chunks.
pub fn read_blocks(session: &RootSession, path: &str, blocks: u64) -> Result<Vec<u8>, String> {
    let total = blocks * BLOCK_SIZE;
    let q_path = sh_quote(path);
    let mut out = Vec::with_capacity(total as usize);
    let mut done: u64 = 0;
    while done < total {
        let take = (total - done).min(CHUNK_BYTES);
        let skip_blocks = done / BLOCK_SIZE;
        let take_blocks = (take + BLOCK_SIZE - 1) / BLOCK_SIZE;
        let cmd = format!(
            "dd if={q_path} bs={BLOCK_SIZE} skip={skip_blocks} count={take_blocks} \
             2>/dev/null | base64"
        );
        let b64 = session.exec(&cmd)?;
        let b64 = b64.split_whitespace().collect::<Vec<_>>().join("");
        if b64.is_empty() {
            if done == 0 {
                return Err(format!("read of {path} returned zero bytes"));
            }
            break; // end of file (short partition)
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .map_err(|e| format!("base64 decode of partition read failed: {e}"))?;
        if bytes.is_empty() {
            break;
        }
        out.extend_from_slice(&bytes);
        done += bytes.len() as u64;
        if (bytes.len() as u64) < take {
            break;
        }
    }
    Ok(out)
}

/// Read exactly `expected_len` bytes from a block device, returning `Err` if
/// the read is truncated.
pub fn read_exact_bytes(
    session: &RootSession,
    path: &str,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    let blocks = (expected_len as u64 + BLOCK_SIZE - 1) / BLOCK_SIZE;
    let mut data = read_blocks(session, path, blocks)?;
    if data.len() < expected_len {
        return Err(format!(
            "short read on {path}: expected {expected_len} bytes, got {}",
            data.len()
        ));
    }
    data.truncate(expected_len);
    Ok(data)
}

/// Determine partition size in bytes. Tries blockdev, stat, then wc -c.
fn partition_size(session: &RootSession, path: &str) -> u64 {
    let q_path = sh_quote(path);
    for probe in [
        format!("blockdev --getsize64 {q_path} 2>/dev/null"),
        format!("stat -c%s {q_path} 2>/dev/null"),
        format!("wc -c < {q_path} 2>/dev/null"),
    ] {
        if let Ok(s) = session.exec(&probe) {
            if let Ok(n) = s.trim().parse::<u64>() {
                if n > 0 {
                    return n;
                }
            }
        }
    }
    0
}

/// Read a whole partition to its full size (capped for safety; refuses to
/// silently truncate if the partition exceeds `max_mb`).
pub fn read_partition(session: &RootSession, path: &str, max_mb: u64) -> Result<Vec<u8>, String> {
    let total = partition_size(session, path);
    let cap = max_mb * 1024 * 1024;
    if total == 0 {
        return Err(format!(
            "cannot determine size of {path}; refusing blind read"
        ));
    }
    if total > cap {
        return Err(format!(
            "partition {path} is {} bytes, exceeding safety cap of {max_mb} MiB; refusing to truncate",
            total
        ));
    }
    read_exact_bytes(session, path, total as usize)
}

fn remote_stage_path(ts: u128) -> String {
    let cmd = crate::device::cmd_file();
    if let Some((dir, _)) = cmd.rsplit_once('/') {
        format!("{dir}/.honor_stage_{ts}.bin")
    } else {
        format!("/data/local/tmp/.honor_stage_{ts}.bin")
    }
}

/// Write bytes to a block device through the root channel.
///
/// Stages the payload via `adb push` to a unique temporary file, verifies the
/// staged file's exact size and SHA-256 on-device BEFORE flashing, then writes
/// it in a single `dd ... conv=notrunc,fsync` pass + `sync`.
pub fn write_bytes(session: &RootSession, path: &str, data: &[u8]) -> Result<(), String> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let local_tmp = std::env::temp_dir().join(format!("honor-stage-{ts}.bin"));
    std::fs::write(&local_tmp, data)
        .map_err(|e| format!("cannot write local staging file: {e}"))?;

    let expected_sha = crate::lk::sha256(data);
    let remote_stage = remote_stage_path(ts);
    let q_stage = sh_quote(&remote_stage);
    let q_path = sh_quote(path);

    let push_res = session.adb.push(&local_tmp, &remote_stage);
    let _ = std::fs::remove_file(&local_tmp);
    push_res?;

    // Verify staged file integrity on device BEFORE touching the block device.
    let verify_cmd = format!("sha256sum {q_stage} 2>/dev/null || wc -c < {q_stage}");
    let verify_out = session.exec(&verify_cmd);
    let staged_ok = match &verify_out {
        Ok(out) => {
            let trimmed = out.trim();
            if let Some(first) = trimmed.split_whitespace().next() {
                if first.len() == 64 && first.chars().all(|c| c.is_ascii_hexdigit()) {
                    first.eq_ignore_ascii_case(&expected_sha)
                } else {
                    first.parse::<usize>().ok() == Some(data.len())
                }
            } else {
                false
            }
        }
        Err(_) => false,
    };
    if !staged_ok {
        let _ = session.adb.shell(&format!("rm -f {q_stage}"));
        return Err(format!(
            "staged file {remote_stage} failed pre-flash integrity check (expected {expected_sha}, got {:?})",
            verify_out
        ));
    }

    let cmd = format!(
        "blockdev --setrw {q_path} 2>/dev/null || true; \
         dd if={q_stage} of={q_path} bs={BLOCK_SIZE} conv=notrunc,fsync 2>&1 && sync && rm -f {q_stage} && echo WROTE_OK"
    );
    let res = session.exec(&cmd);
    if res.is_err() {
        let _ = session.adb.shell(&format!("rm -f {q_stage}"));
    }
    let out = res?;
    if !out.contains("WROTE_OK") {
        let _ = session.adb.shell(&format!("rm -f {q_stage}"));
        return Err(format!("write to {path} did not confirm (out: {out})"));
    }
    Ok(())
}

/// Read back `expected_len` bytes of a written partition and return its SHA-256
/// hex digest.
pub fn readback_sha256(
    session: &RootSession,
    path: &str,
    expected_len: usize,
) -> Result<String, String> {
    let data = read_exact_bytes(session, path, expected_len)?;
    Ok(crate::lk::sha256(&data))
}

/// Read back and compare SHA-256 of a written partition.
pub fn verify_readback(
    session: &RootSession,
    path: &str,
    expected_sha: &str,
    expected_len: usize,
) -> Result<bool, String> {
    let sha = readback_sha256(session, path, expected_len)?;
    Ok(sha == expected_sha)
}
