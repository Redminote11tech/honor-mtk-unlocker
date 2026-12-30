//! Thin wrapper around the platform `adb` binary.
//!
//! The binary is resolved from the `ADB` environment variable first, then the
//! `PATH`. Everything is process-spawned, so the host never needs anything but
//! a stock adb from platform-tools.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct Adb {
    pub bin: PathBuf,
}

fn adb_filename() -> &'static str {
    if cfg!(windows) {
        "adb.exe"
    } else {
        "adb"
    }
}

/// Writable per-user fallback directory for downloaded platform-tools.
fn user_tools_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|p| PathBuf::from(p).join("honor-mtk-unlocker"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .map(|p| p.join("honor-mtk-unlocker"))
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(".honor_write_test");
    if std::fs::write(&probe, b"ok").is_ok() {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

pub fn default_adb_bin() -> PathBuf {
    if let Ok(v) = std::env::var("ADB") {
        let trimmed = v.trim().trim_matches('"');
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let name = adb_filename();
    // Look for adb next to our own executable first (bundled install).
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(name);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    // Look in the per-user writable tools dir (fallback when exe dir is read-only).
    if let Some(dir) = user_tools_dir() {
        let candidate = dir.join(name);
        if candidate.exists() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

/// Download Google's official platform-tools and extract `adb` (plus required
/// Windows DLLs) next to our own executable, or into the per-user data
/// directory if the executable directory is read-only. Uses the official
/// Google URL; adb remains Google's binary under the Android SDK license.
pub fn fetch_platform_tools() -> Result<PathBuf, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let dest_dir = match exe_dir {
        Some(ref d) if dir_is_writable(d) => d.clone(),
        _ => {
            let fallback = user_tools_dir()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            std::fs::create_dir_all(&fallback)
                .map_err(|e| format!("cannot create {}: {e}", fallback.display()))?;
            fallback
        }
    };

    let zip_name = if cfg!(windows) {
        "platform-tools-latest-windows.zip"
    } else if cfg!(target_os = "macos") {
        "platform-tools-latest-darwin.zip"
    } else {
        "platform-tools-latest-linux.zip"
    };
    let url = format!("https://dl.google.com/android/repository/{zip_name}");
    let resp = ureq::get(&url)
        .call()
        .map_err(|e| format!("failed to download {url}: {e}"))?;
    let mut body = Vec::new();
    use std::io::Read;
    resp.into_reader()
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;

    let reader = std::io::Cursor::new(body);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| format!("failed to open platform-tools zip: {e}"))?;

    let wanted: &[(&str, &str)] = if cfg!(windows) {
        &[
            ("platform-tools/adb.exe", "adb.exe"),
            ("platform-tools/AdbWinApi.dll", "AdbWinApi.dll"),
            ("platform-tools/AdbWinUsbApi.dll", "AdbWinUsbApi.dll"),
        ]
    } else {
        &[("platform-tools/adb", "adb")]
    };

    let mut extracted = 0usize;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).map_err(|e| e.to_string())?;
        let normalized = file.name().replace('\\', "/");
        if let Some(&(_, out_name)) = wanted.iter().find(|&&(src, _)| src == normalized) {
            let target = dest_dir.join(out_name);
            let mut out = std::fs::File::create(&target)
                .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
            std::io::copy(&mut file, &mut out).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
            extracted += 1;
            if extracted == wanted.len() {
                break;
            }
        }
    }
    if extracted < wanted.len() {
        return Err(format!(
            "incomplete platform-tools extraction from {zip_name} ({extracted}/{} files found)",
            wanted.len()
        ));
    }
    Ok(dest_dir)
}

fn summarize_args(args: &[&str]) -> String {
    let parts: Vec<String> = args
        .iter()
        .map(|a| {
            if a.len() > 160 {
                let prefix: String = a.chars().take(120).collect();
                format!("{prefix}…({} bytes)", a.len())
            } else {
                (*a).to_string()
            }
        })
        .collect();
    parts.join(" ")
}

impl Adb {
    pub fn new(bin: PathBuf) -> Self {
        Adb { bin }
    }

    pub fn default() -> Self {
        Adb::new(default_adb_bin())
    }

    fn command(&self) -> Command {
        #[allow(unused_mut)]
        let mut cmd = Command::new(&self.bin);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    /// On Windows, if `adb.exe` auto-starts the daemon during a piped command
    /// (`Command::output()`), the daemon can inherit stdout/stderr handles and
    /// cause the call to hang. Starting the server explicitly with null stdio
    /// prevents pipe inheritance.
    #[cfg(windows)]
    fn ensure_server_started(&self) {
        let _ = self
            .command()
            .arg("start-server")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(not(windows))]
    fn ensure_server_started(&self) {
        let _ = Stdio::null();
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        #[cfg(debug_assertions)]
        if let Some(a1) = args.get(1) {
            if a1.len() > 90_000 {
                eprintln!("[adb-size] cmd len {}", a1.len());
            }
        }
        let out = self
            .command()
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {}", self.bin.display(), e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = match (stderr.is_empty(), stdout.is_empty()) {
                (false, false) => format!("{stderr} | {stdout}"),
                (false, true) => stderr,
                (true, false) => stdout,
                (true, true) => "(no output)".to_string(),
            };
            return Err(format!(
                "adb `{}` failed ({}): {}",
                summarize_args(args),
                out.status,
                detail
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    /// Debug helper (examples only).
    pub fn run_devices_debug(&self) -> Result<String, String> {
        self.run(&["devices"])
    }

    fn run_bytes(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let out = self
            .command()
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {}", self.bin.display(), e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "adb `{}` failed ({}): {}",
                summarize_args(args),
                out.status,
                stderr
            ));
        }
        Ok(out.stdout)
    }

    /// Serial of the single connected device, if exactly one is present.
    pub fn single_device(&self) -> Result<String, String> {
        self.ensure_server_started();
        let out = self.run(&["devices"])?;
        let mut serials = Vec::new();
        let mut unauthorized = Vec::new();
        let mut offline = Vec::new();
        let mut in_list = false;
        for line in out.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("List of devices attached") {
                in_list = true;
                continue;
            }
            if !in_list || trimmed.is_empty() {
                continue;
            }
            let mut it = trimmed.split_whitespace();
            if let (Some(s), Some(state)) = (it.next(), it.next()) {
                match state {
                    "device" => serials.push(s.to_string()),
                    "unauthorized" => unauthorized.push(s.to_string()),
                    "offline" => offline.push(s.to_string()),
                    _ => {}
                }
            }
        }
        match serials.len() {
            1 => Ok(serials.remove(0)),
            0 if !unauthorized.is_empty() => Err(
                "device connected but unauthorized; unlock your phone screen and tap 'Allow USB debugging'"
                    .to_string(),
            ),
            0 if !offline.is_empty() => Err(
                "device is offline in adb; unplug and replug the USB cable".to_string(),
            ),
            0 => Err("no device in adb mode; plug in and enable USB debugging".to_string()),
            n => Err(format!(
                "multiple devices connected ({n}); connect exactly one"
            )),
        }
    }

    pub fn shell(&self, cmd: &str) -> Result<String, String> {
        let out = self.run(&["shell", cmd])?;
        Ok(out.replace("\r\n", "\n"))
    }

    pub fn shell_bytes(&self, cmd: &str) -> Result<Vec<u8>, String> {
        self.run_bytes(&["shell", cmd])
    }

    pub fn getprop(&self, key: &str) -> Result<String, String> {
        Ok(self.shell(&format!("getprop {key}"))?.trim().to_string())
    }

    pub fn setprop(&self, key: &str, val: &str) -> Result<(), String> {
        self.shell(&format!("setprop {key} {val}"))?;
        Ok(())
    }

    pub fn is_package_installed(&self, pkg: &str) -> Result<bool, String> {
        let out = self.shell(&format!("pm list packages {pkg}"))?;
        let exact = format!("package:{pkg}");
        Ok(out.lines().any(|l| l.trim() == exact))
    }

    pub fn install_apk(&self, apk_path: &str) -> Result<(), String> {
        self.run(&["install", "-r", apk_path])?;
        Ok(())
    }

    pub fn push(&self, local: &Path, remote: &str) -> Result<(), String> {
        let local_str = local.to_string_lossy();
        self.run(&["push", &local_str, remote])?;
        Ok(())
    }

    /// Resolve the launcher activity for a package, e.g. `com.example/.Main`.
    pub fn resolve_launcher(&self, pkg: &str) -> Result<String, String> {
        let out = self.shell(&format!(
            "cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {pkg}"
        ))?;
        let last = out.lines().filter(|l| l.contains('/')).last();
        match last {
            Some(l) if l.contains(pkg) => Ok(l.trim().to_string()),
            _ => Err(format!("could not resolve DFRoot launcher for {pkg}")),
        }
    }

    pub fn start_launcher(&self, component: &str) -> Result<(), String> {
        self.shell(&format!(
            "am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n {component}"
        ))?;
        Ok(())
    }
}
