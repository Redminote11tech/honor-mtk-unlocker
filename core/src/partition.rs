//! On-device partition discovery, reads, writes, and readback verification.
//! All block I/O happens through the root command channel (`dd` + base64).

use crate::device::RootSession;
use crate::model::PartitionInfo;
use base64::Engine;

pub const BLOCK_SIZE: u64 = 4096;

/// Discover block partitions. Prefers `/dev/block/by-name/`; falls back to a
/// scan of `/dev/block/` for known bootloader/security names.
pub fn discover(session: &RootSession) -> Result<Vec<PartitionInfo>, String> {
    let byname_dir =
        std::env::var("HONOR_BYNAME_DIR").unwrap_or_else(|_| "/dev/block/by-name".to_string());
    let byname = session.exec(&format!(
        "for f in {byname_dir}/*; do b=$(basename $f); t=$(readlink -f $f); \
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

/// Resolve the preloader partition. Names vary between builds.
pub fn resolve_preloader(session: &RootSession) -> Result<String, String> {
    for name in ["preloader_a", "preloader_b", "preloader"] {
        if let Ok(p) = resolve_by_name(session, name) {
            return Ok(p);
        }
    }
    Err("preloader partition not found (looked for preloader_a/_b/preloader)".to_string())
}

/// Chunk size for channel reads (`dd | base64`). Only the short `dd` command
/// (~80 bytes) goes on the command line; stdout has no Windows cmdline limit.
pub const CHUNK_BYTES: u64 = 48 * 1024;
/// Read `blocks` 4096-byte blocks from a block device through the root
/// channel, in bounded chunks.
pub fn read_blocks(session: &RootSession, path: &str, blocks: u64) -> Result<Vec<u8>, String> {
    let total = blocks * BLOCK_SIZE;
    let mut out = Vec::with_capacity(total as usize);
    let mut done: u64 = 0;
    while done < total {
        let take = (total - done).min(CHUNK_BYTES);
        let skip_blocks = done / BLOCK_SIZE;
        let take_blocks = (take + BLOCK_SIZE - 1) / BLOCK_SIZE;
        let cmd = format!(
            "dd if={path} bs={BLOCK_SIZE} skip={skip_blocks} count={take_blocks} \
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

/// Determine partition size in bytes. Tries blockdev, stat, then wc -c.
fn partition_size(session: &RootSession, path: &str) -> u64 {
    for probe in [
        format!("blockdev --getsize64 {path} 2>/dev/null"),
        format!("stat -c%s {path} 2>/dev/null"),
        format!("wc -c < {path} 2>/dev/null"),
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

/// Read a whole partition to its full size (capped for safety).
pub fn read_partition(session: &RootSession, path: &str, max_mb: u64) -> Result<Vec<u8>, String> {
    let total = partition_size(session, path);
    let cap = max_mb * 1024 * 1024;
    let blocks = if total == 0 {
        (cap / BLOCK_SIZE).max(1)
    } else {
        (total.min(cap) + BLOCK_SIZE - 1) / BLOCK_SIZE
    };
    read_blocks(session, path, blocks)
}

fn remote_stage_path() -> String {
    let cmd = crate::device::cmd_file();
    if let Some((dir, _)) = cmd.rsplit_once('/') {
        format!("{dir}/.honor_stage.bin")
    } else {
        "/data/local/tmp/.honor_stage.bin".to_string()
    }
}

/// Write bytes to a block device through the root channel.
///
/// Stages the payload via `adb push` to `/data/local/tmp/.honor_stage.bin` and
/// writes it in a single `dd ... conv=notrunc` pass + `sync`. This avoids
/// Windows's 32,767-character `CreateProcessW` command-line limit (`os error
/// 206`) and is far faster and safer than hundreds of chunked shell calls.
pub fn write_bytes(session: &RootSession, path: &str, data: &[u8]) -> Result<(), String> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let local_tmp = std::env::temp_dir().join(format!("honor-stage-{ts}.bin"));
    std::fs::write(&local_tmp, data)
        .map_err(|e| format!("cannot write local staging file: {e}"))?;

    let remote_stage = remote_stage_path();
    let push_res = session.adb.push(&local_tmp, &remote_stage);
    let _ = std::fs::remove_file(&local_tmp);
    push_res?;

    let cmd = format!(
        "blockdev --setrw {path} 2>/dev/null || true; \
         dd if={remote_stage} of={path} bs={BLOCK_SIZE} conv=notrunc,fsync 2>&1 && sync && rm -f {remote_stage} && echo WROTE_OK"
    );
    let res = session.exec(&cmd);
    if res.is_err() {
        let _ = session.adb.shell(&format!("rm -f {remote_stage}"));
    }
    let out = res?;
    if !out.contains("WROTE_OK") {
        let _ = session.adb.shell(&format!("rm -f {remote_stage}"));
        return Err(format!("write to {path} did not confirm (out: {out})"));
    }
    Ok(())
}

/// Read back a written partition and return its SHA-256 hex digest.
pub fn readback_sha256(
    session: &RootSession,
    path: &str,
    blocks: u64,
) -> Result<String, String> {
    let data = read_blocks(session, path, blocks)?;
    Ok(crate::lk::sha256(&data))
}

/// Read back and compare SHA-256 of a written partition.
pub fn verify_readback(
    session: &RootSession,
    path: &str,
    expected_sha: &str,
    blocks: u64,
) -> Result<bool, String> {
    let sha = readback_sha256(session, path, blocks)?;
    Ok(sha == expected_sha)
}
