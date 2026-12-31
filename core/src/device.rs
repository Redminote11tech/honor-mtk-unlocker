//! Device identification and the DFRoot temproot session (the Rust mirror of
//! `shareable-root/root.sh`).
//!
//! The DFRoot exploit cannot be triggered from a shell: the user must tap
//! "LAUNCH ROOT" in the app. Everything else on the host side is automated:
//! clearing the `persist.log.tag` gate, installing the APK, launching the app,
//! then waiting for the uid-0 command channel at
//! `/data/local/tmp/cmd` <-> `/data/local/tmp/out`.

use crate::adb::Adb;
use crate::model::DeviceInfo;
use std::thread;
use std::time::Duration;

pub const DFROOT_PKG: &str = "df.root";
pub const CMD_FILE: &str = "/data/local/tmp/cmd";
pub const OUT_FILE: &str = "/data/local/tmp/out";
pub const MAX_READY_WAIT_S: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootChannel {
    /// `adb shell` already executes as uid 0 (e.g. `adb root` / userdebug).
    DirectAdb,
    /// Existing root via `su` (Magisk, KernelSU, APatch).
    Su,
    /// Temporary root via DFRoot `/data/local/tmp/cmd` <-> `/data/local/tmp/out`.
    DfRoot,
}

#[derive(Debug, Clone)]
pub struct RootSession {
    pub adb: Adb,
    pub serial: String,
    pub channel: RootChannel,
}

/// Overridable for hermetic tests (HONOR_CMD_FILE / HONOR_OUT_FILE).
pub fn cmd_file() -> String {
    std::env::var("HONOR_CMD_FILE").unwrap_or_else(|_| CMD_FILE.to_string())
}

pub fn out_file() -> String {
    std::env::var("HONOR_OUT_FILE").unwrap_or_else(|_| OUT_FILE.to_string())
}

/// Model check. Supported devices:
/// - Honor 90 Lite: CRT-NX1 / CRT-N31 / HNCRT-M2 (CRT-N prefix)
/// - Magic8 Pro Air: LDY-AN00 / HNLDY-M
/// - Honor X5c Plus: NLA-LX2P / HNNLA-M
/// - Honor X6c: NIC-LX2 / NIC-L52 / HNNIC-M1
/// - Honor 600 Lite: LNA-NX1 / HNLNA-M1
/// - Honor 400 Lite: ABR-NX1 / ABR-N31 / HNABR-M
pub fn is_honor90_lite(model: &str) -> bool {
    let m = model.to_ascii_uppercase();
    m.starts_with("CRT-N")
        || m.starts_with("HNCRT-M")
        || m.contains("90 LITE")
        || m.starts_with("LDY-AN00")
        || m.starts_with("HNLDY-M")
        || m.starts_with("NLA-LX2P")
        || m.starts_with("HNNLA-M")
        || m.contains("X5C PLUS")
        || m.starts_with("NIC-L")
        || m.starts_with("HNNIC-M")
        || m.contains("X6C")
        || m.starts_with("LNA-N")
        || m.starts_with("HNLNA-M")
        || m.contains("600 LITE")
        || m.starts_with("ABR-N")
        || m.starts_with("HNABR-M")
        || m.contains("400 LITE")
}

/// True when the SoC is MediaTek: platform starts with mt, or the SoC model
/// contains MT. Snapdragon and others fail this.
pub fn is_mtk_platform(platform: &str, soc_model: &str) -> bool {
    platform.to_ascii_lowercase().starts_with("mt")
        || soc_model.to_ascii_uppercase().contains("MT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtk_detected() {
        assert!(is_mtk_platform("mt6833", ""));
        assert!(is_mtk_platform("", "MT6833"));
        assert!(is_mtk_platform("mt6765", "MT6765"));
    }

    #[test]
    fn snapdragon_rejected() {
        assert!(!is_mtk_platform("sm7125", ""));
        assert!(!is_mtk_platform("", "SM7125"));
        assert!(!is_mtk_platform("qcom", ""));
        assert!(!is_mtk_platform("", ""));
    }

    #[test]
    fn supported_models_recognized() {
        assert!(is_honor90_lite("CRT-NX1"));
        assert!(is_honor90_lite("LDY-AN00"));
        assert!(!is_honor90_lite("JDY-LX2"));
        assert!(!is_honor90_lite("JDY-L52"));
        assert!(!is_honor90_lite("HNJDY-M1"));
        assert!(!is_honor90_lite("Honor X6b"));
        assert!(is_honor90_lite("NLA-LX2P"));
        assert!(is_honor90_lite("HNNLA-M"));
        assert!(is_honor90_lite("Honor X5c Plus"));
        assert!(is_honor90_lite("NIC-LX2"));
        assert!(is_honor90_lite("NIC-L52"));
        assert!(is_honor90_lite("HNNIC-M1"));
        assert!(is_honor90_lite("Honor X6c"));
        assert!(is_honor90_lite("LNA-NX1"));
        assert!(is_honor90_lite("HNLNA-M1"));
        assert!(is_honor90_lite("Honor 600 Lite"));
        assert!(is_honor90_lite("ABR-NX1"));
        assert!(is_honor90_lite("HNABR-M"));
        assert!(is_honor90_lite("Honor 400 Lite"));
    }

    #[test]
    fn parses_aidl_parcel_u32() {
        assert_eq!(
            parse_parcel_u32("Result: Parcel( 00000000 00000000   '........')"),
            Some(0)
        );
        assert_eq!(
            parse_parcel_u32("Result: Parcel( 00000000 00000001   '........')"),
            Some(1)
        );
        assert_eq!(
            parse_parcel_u32("Result: Parcel( 00000000 00000002   '........')"),
            Some(2)
        );
        assert_eq!(
            parse_parcel_u32("Result: Parcel( ffffffff 00000001   '........')"),
            None
        );
    }
}

pub fn collect_device_info(adb: &Adb, serial: &str) -> Result<DeviceInfo, String> {
    let model = adb.getprop("ro.product.model")?;
    let prop = |k: &str| adb.getprop(k).unwrap_or_default();
    let product = prop("ro.product.device");
    let sdk = prop("ro.build.version.sdk");
    let abi = prop("ro.product.cpu.abi");
    let slot = prop("ro.boot.slot_suffix");
    let platform = prop("ro.board.platform");
    let soc_model = prop("ro.soc.model");
    let is_mtk = is_mtk_platform(&platform, &soc_model);
    let supported = is_honor90_lite(&model) || is_honor90_lite(&product);
    Ok(DeviceInfo {
        serial: serial.to_string(),
        model,
        product,
        sdk,
        abi,
        slot: slot.trim_start_matches('_').to_string(),
        flash_locked: Some(prop("ro.boot.flash.locked")),
        verified_boot_state: Some(prop("ro.boot.verifiedbootstate")),
        supported,
        bootloader_unlocked: None,
        root_present: false,
        platform,
        soc_model,
        is_mtk,
    })
}

/// Best-effort auto tap of the DFRoot "Launch root" button using
/// uiautomator, so the flow can run unattended when a UI is present.
/// Returns false (never errors) when the button cannot be found.
pub fn auto_tap_launch_root(adb: &Adb) -> bool {
    thread::sleep(Duration::from_millis(2500));
    let xml = match adb.shell(
        "uiautomator dump /data/local/tmp/ui.xml >/dev/null 2>&1; \
         cat /data/local/tmp/ui.xml",
    ) {
        Ok(s) => s,
        Err(_) => return false,
    };
    for node in xml.split("<node ") {
        let lower = node.to_lowercase();
        if lower.contains("text=") && lower.contains("launch") && lower.contains("root") {
            if let Some((x, y)) = extract_tap_point(node) {
                return adb.shell(&format!("input tap {x} {y}")).is_ok();
            }
        }
    }
    false
}

fn extract_tap_point(node: &str) -> Option<(i32, i32)> {
    let b = node.find("bounds=\"")?;
    let rest = &node[b + 8..];
    let end = rest.find('"')?;
    let spec = &rest[..end];
    let nums: Vec<i32> = spec
        .split(|c: char| !c.is_ascii_digit() && c != '-')
        .filter_map(|s| s.parse().ok())
        .collect();
    if nums.len() >= 4 {
        Some(((nums[0] + nums[2]) / 2, (nums[1] + nums[3]) / 2))
    } else {
        None
    }
}
/// Prepare the DFRoot channel: clear the gate, install the APK if missing,
/// launch the app. Does not wait for root.
pub fn prepare_dfroot(adb: &Adb, serial: &str, apk_path: &str) -> Result<RootSession, String> {
    let s = RootSession {
        adb: adb.clone(),
        serial: serial.to_string(),
        channel: RootChannel::DfRoot,
    };

    // 1. clear the DFRoot gate; it refuses when persist.log.tag starts with 'S'.
    s.adb
        .setprop("persist.log.tag", "V")
        .map_err(|e| format!("could not set persist.log.tag (DFRoot gate): {e}"))?;
    let tag = s.adb.getprop("persist.log.tag")?;
    if tag.trim().to_ascii_uppercase().starts_with('S') {
        return Err(format!(
            "persist.log.tag={tag}: DFRoot will refuse; set it to a non-S value"
        ));
    }

    // 2. install DFRoot if missing.
    if !s.adb.is_package_installed(DFROOT_PKG)? {
        s.adb.install_apk(apk_path)?;
    }

    // 3. clear stale cmd/out files BEFORE launching DFRoot so we never race
    // with the exploit daemon starting up.
    s.adb
        .shell(&format!("rm -f {} {}", out_file(), cmd_file()))?;

    // 4. launch the app and attempt to auto-tap "Launch root". If the tap
    // misses (delayed UI, different layout), the manual prompt remains.
    let launcher = s.adb.resolve_launcher(DFROOT_PKG)?;
    s.adb.start_launcher(&launcher)?;
    auto_tap_launch_root(&s.adb);
    Ok(s)
}

/// Wait until the DFRoot channel answers with uid=0(root).
pub fn wait_for_root(session: &RootSession, deadline_secs: u64) -> Result<(), String> {
    let probe = format!("root_ready_{}", rand_suffix());
    let cmdline = format!("id; echo {probe}");
    let b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        cmdline.as_bytes(),
    );
    session
        .adb
        .shell(&format!("echo {b64} | base64 -d > {}", cmd_file()))?;

    let mut last_out = String::new();
    for _ in 0..deadline_secs {
        let ls = session
            .adb
            .shell(&format!("ls {} 2>/dev/null", out_file()))
            .unwrap_or_default();
        if ls.trim() == out_file() {
            let out = session
                .adb
                .shell(&format!("cat {}", out_file()))
                .unwrap_or_default();
            last_out = out.clone();
            if out.contains("uid=0(root)") && out.contains(&probe) {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(format!(
        "root channel never reached uid=0. Did you tap 'LAUNCH ROOT' in DFRoot? \
         last reply: {}",
        last_out.trim()
    ))
}

impl RootSession {
    /// Detect if the device already has root via `adb root` (`uid=0` shell) or
    /// `su` (Magisk, KernelSU, APatch), so we can skip DFRoot completely.
    pub fn detect_existing(adb: Adb, serial: String) -> Option<RootSession> {
        if adb
            .shell("id")
            .map(|o| o.contains("uid=0(root)"))
            .unwrap_or(false)
        {
            return Some(RootSession {
                adb,
                serial,
                channel: RootChannel::DirectAdb,
            });
        }
        if adb
            .shell("su -c id 2>/dev/null")
            .map(|o| o.contains("uid=0(root)"))
            .unwrap_or(false)
        {
            return Some(RootSession {
                adb,
                serial,
                channel: RootChannel::Su,
            });
        }
        None
    }

    /// Bring up a root channel. Uses existing `adb root` / `su` if present;
    /// otherwise falls back to DFRoot and waits until `uid=0(root)` is confirmed.
    pub fn bring_up(adb: Adb, serial: String, apk_path: &str) -> Result<RootSession, String> {
        if let Some(existing) = Self::detect_existing(adb.clone(), serial.clone()) {
            return Ok(existing);
        }
        let s = prepare_dfroot(&adb, &serial, apk_path)?;
        wait_for_root(&s, MAX_READY_WAIT_S)?;
        Ok(s)
    }

    /// Run a single command through the active root channel and return its stdout.
    pub fn exec(&self, cmd: &str) -> Result<String, String> {
        match self.channel {
            RootChannel::DirectAdb => {
                let b64 = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    cmd.as_bytes(),
                );
                let out = self
                    .adb
                    .shell(&format!("echo {b64} | base64 -d | sh 2>&1"))?;
                Ok(out.replace("\r\n", "\n").trim_end().to_string())
            }
            RootChannel::Su => {
                let b64 = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    cmd.as_bytes(),
                );
                let out = self
                    .adb
                    .shell(&format!("su -c 'echo {b64} | base64 -d | sh' 2>&1"))?;
                Ok(out.replace("\r\n", "\n").trim_end().to_string())
            }
            RootChannel::DfRoot => {
                self.adb.shell(&format!("rm -f {}", out_file()))?;
                let sentinel = format!("__HONOR_EOF_{}__", rand_suffix());
                let wrapped = format!("{cmd}\necho {sentinel}");
                let b64 = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    wrapped.as_bytes(),
                );
                let cmd_path = cmd_file();
                self.adb.shell(&format!(
                    "echo {b64} | base64 -d > {cmd_path}.tmp && mv -f {cmd_path}.tmp {cmd_path}"
                ))?;
                for _ in 0..120 {
                    let ls = self
                        .adb
                        .shell(&format!("ls {} 2>/dev/null", out_file()))
                        .unwrap_or_default();
                    if ls.trim() == out_file() {
                        let out = self.adb.shell(&format!("cat {}", out_file()))?;
                        let normalized = out.replace("\r\n", "\n");
                        if let Some(pos) = normalized.rfind(&sentinel) {
                            return Ok(normalized[..pos].trim_end().to_string());
                        }
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                Err("timed out waiting for root channel output".to_string())
            }
        }
    }

    pub fn is_root(&self) -> bool {
        self.exec("id")
            .map(|o| o.contains("uid=0(root)"))
            .unwrap_or(false)
    }
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    (n % 1_000_000) * 1000 + (c % 1000)
}

/// Extract 32-bit hex words from a `service call` Parcel response, skipping
/// multi-line address prefixes such as `0x00000000:`.
fn parcel_hex_words(out: &str) -> Option<Vec<u32>> {
    let start = out.find("Parcel(")? + 7;
    let body = &out[start..];
    let mut words = Vec::new();
    for tok in body.split_whitespace() {
        if tok.starts_with("0x") && tok.ends_with(':') {
            continue;
        }
        if tok.len() == 8 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Ok(v) = u32::from_str_radix(tok, 16) {
                words.push(v);
                continue;
            }
        }
        // Stop at the ASCII preview column (e.g. `'........'`) if we already
        // collected words on a single-line Parcel; otherwise skip ASCII preview
        // tokens on multi-line dumps.
        if tok.starts_with('\'') {
            continue;
        }
        if tok.ends_with(')') {
            break;
        }
    }
    if words.is_empty() {
        None
    } else {
        Some(words)
    }
}

/// Parse word 0 (AIDL status/exception code) from a `service call` Parcel
/// response. Returns `Some(0)` when the call succeeded.
pub fn parse_parcel_status(out: &str) -> Option<u32> {
    parcel_hex_words(out).map(|w| w[0])
}

/// Parse a `service call` Parcel response returning a single int32/uint32.
/// Word 0 is the AIDL status/exception code (must be `00000000`); word 1 is
/// the return value.
pub fn parse_parcel_u32(out: &str) -> Option<u32> {
    let hex_words = parcel_hex_words(out)?;
    if hex_words.len() >= 2 && hex_words[0] == 0 {
        Some(hex_words[1])
    } else {
        None
    }
}

/// Safely switch active A/B slot via standard AOSP AIDL `IBootControl`
/// (`android.hardware.boot.IBootControl/default`).
///
/// Runs 5 read-only probes first (`getActiveBootSlot`, `getCurrentSlot`,
/// `getNumberSlots == 2`, `getSuffix(target)`, `isSlotBootable(target) == 1`).
/// If ANY probe fails, does NOT switch slots and returns `Err`.
pub fn switch_slot_aidl_safe(
    session: &RootSession,
    current_slot: u32,
    target_slot: u32,
) -> Result<(), String> {
    const SVC: &str = "android.hardware.boot.IBootControl/default";
    let call = |args: &str| session.exec(&format!("service call {SVC} {args}"));

    let active = parse_parcel_u32(&call("1")?)
        .ok_or_else(|| "AIDL IBootControl probe 1 (getActiveBootSlot) failed".to_string())?;
    if active != current_slot {
        return Err(format!(
            "AIDL getActiveBootSlot returned {active}, expected {current_slot}"
        ));
    }

    let current = parse_parcel_u32(&call("2")?)
        .ok_or_else(|| "AIDL IBootControl probe 2 (getCurrentSlot) failed".to_string())?;
    if current != current_slot {
        return Err(format!(
            "AIDL getCurrentSlot returned {current}, expected {current_slot}"
        ));
    }

    let num_slots = parse_parcel_u32(&call("3")?)
        .ok_or_else(|| "AIDL IBootControl probe 3 (getNumberSlots) failed".to_string())?;
    if num_slots != 2 {
        return Err(format!("AIDL getNumberSlots returned {num_slots}, expected 2"));
    }

    let suffix_out = call(&format!("5 i32 {target_slot}"))?;
    let expected_utf16 = if target_slot == 1 {
        "0062005f" // "_b" in UTF-16LE
    } else {
        "0061005f" // "_a" in UTF-16LE
    };
    if parse_parcel_status(&suffix_out) != Some(0)
        || !suffix_out.to_ascii_lowercase().contains(expected_utf16)
    {
        return Err(format!(
            "AIDL getSuffix({target_slot}) did not match expected suffix (got: {suffix_out})"
        ));
    }

    let bootable = parse_parcel_u32(&call(&format!("6 i32 {target_slot}"))?)
        .ok_or_else(|| "AIDL IBootControl probe 6 (isSlotBootable) failed".to_string())?;
    if bootable != 1 {
        return Err(format!(
            "inactive slot {target_slot} is not marked bootable (isSlotBootable={bootable}); refusing to switch slots"
        ));
    }

    // All 5 read-only probes passed -> safe to call setActiveBootSlot (9).
    let set_out = call(&format!("9 i32 {target_slot}"))?;
    if parse_parcel_status(&set_out) != Some(0) {
        return Err(format!("AIDL setActiveBootSlot({target_slot}) failed: {set_out}"));
    }

    // Confirm active slot actually changed.
    let new_active = parse_parcel_u32(&call("1")?)
        .ok_or_else(|| "AIDL post-switch getActiveBootSlot failed".to_string())?;
    if new_active != target_slot {
        return Err(format!(
            "AIDL setActiveBootSlot({target_slot}) did not take effect (still {new_active})"
        ));
    }
    Ok(())
}
