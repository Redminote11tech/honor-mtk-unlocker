//! Newline-delimited JSON protocol between the Flutter UI and the Rust core.
//!
//! Requests (UI -> core):
//! ```json
//! {"id":1,"cmd":"check","args":{}}
//! ```
//! Responses (core -> UI):
//! ```json
//! {"id":1,"ok":true,"result":{...}}
//! {"id":1,"ok":false,"error":"..."}
//! ```
//! Async events (core -> UI):
//! ```json
//! {"event":"log","level":"info","message":"..."}
//! {"event":"progress","stage":"...","message":"..."}
//! ```

use crate::adb::Adb;
use crate::device::{collect_device_info, RootSession};
use crate::lk;
use crate::partition;

use crate::unlock;
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::Value;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct Request {
    id: u64,
    cmd: String,
    #[serde(default)]
    args: Value,
}

fn make_response(id: u64, ok: bool, result: Option<Value>, error: Option<String>) -> Value {
    let mut v = serde_json::Map::new();
    v.insert("id".into(), Value::from(id));
    v.insert("ok".into(), Value::from(ok));
    if let Some(r) = result {
        v.insert("result".into(), r);
    }
    if let Some(e) = error {
        v.insert("error".into(), Value::from(e));
    }
    Value::Object(v)
}

struct Server {
    adb: Adb,
    /// Verified active root session (DirectAdb, Su, or confirmed DfRoot).
    session: Option<RootSession>,
    /// Unverified DFRoot session created by `root_prepare`; promoted to
    /// `session` only after `root_wait` confirms uid 0.
    pending_session: Option<RootSession>,
    outdir: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct DumpFileEntry {
    pub name: String,
    pub size: usize,
    pub sha256: String,
    pub saved_as: String,
}

/// Device identity fields used to write a PR support pack.
#[derive(Serialize)]
struct DeviceIdentity {
    model: String,
    product: String,
    platform: String,
    soc_model: String,
    sdk: String,
    build_display_id: String,
    build_incremental: String,
    kernel_version: String,
    slot: String,
    serial: String,
}

#[derive(Serialize)]
struct SupportManifest {
    app_version: String,
    created_at: String,
    device: DeviceIdentity,
    root_status: String,
    files: Vec<DumpFileEntry>,
    failures: Vec<serde_json::Value>,
    notes: Vec<String>,
    pr_template: String,
}

fn arg_string(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

fn now_iso8601() -> String {
    // Simple UTC timestamp; avoids pulling chrono for one string.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs} (unix seconds)")
}

#[derive(Debug)]
pub struct SupportPackResult {
    pub dir: PathBuf,
    pub zip_path: Option<PathBuf>,
    pub manifest: PathBuf,
    pub template: PathBuf,
    pub pr_template: String,
    pub files: Vec<DumpFileEntry>,
    pub failures: Vec<serde_json::Value>,
    pub notes: Vec<String>,
    pub root_status: String,
    pub model: String,
    pub serial: String,
}

/// Create a read-only support pack: dumps both LK slots plus device identity,
/// and writes a PR template. Never writes to the device.
pub fn make_support_pack(
    adb: &Adb,
    session: Option<&RootSession>,
    outdir: &Path,
    root_error: &str,
) -> Result<SupportPackResult, String> {
    let serial = adb.single_device()?;
    let info = collect_device_info(adb, &serial)?;
    if !info.is_mtk {
        return Err(
            "Snapdragon / non-MediaTek device detected; support packs are only available for MTK devices"
                .to_string(),
        );
    }

    let safe_serial: String = serial
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dir = outdir.join(format!("support-pack-{safe_serial}"));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create support pack dir: {e}"))?;

    let mut files: Vec<DumpFileEntry> = Vec::new();
    let mut failures: Vec<serde_json::Value> = Vec::new();
    let mut notes = Vec::new();

    if session.is_none() && root_error.is_empty() {
        notes.push("no temp root session; LK partitions were not readable".to_string());
    }
    if !root_error.is_empty() {
        notes.push(format!("temp root failed during this run: {root_error}"));
    }

    if let Some(sess) = session {
        for name in ["lk_a", "lk_b"] {
            match crate::partition::resolve_by_name(sess, name) {
                Ok(path) => match crate::partition::read_partition(sess, &path, unlock::LK_MAX_MB) {
                    Ok(data) => {
                        let fname = format!("{name}.bin");
                        let dest = dir.join(&fname);
                        if let Err(e) = std::fs::write(&dest, &data) {
                            failures.push(json!({"name": name, "error":
                                format!("save failed: {e}")}));
                            continue;
                        }
                        files.push(DumpFileEntry {
                            name: name.to_string(),
                            size: data.len(),
                            sha256: lk::sha256(&data),
                            saved_as: dest.display().to_string(),
                        });
                    }
                    Err(e) => failures.push(json!({"name": name, "error": e})),
                },
                Err(e) => failures.push(json!({"name": name, "error": e})),
            }
        }

        // Best-effort preloader dump so maintainers can verify whether the
        // preloader's DER parser accepts the cert2 hash-override block before
        // enabling a new SoC/build.
        match crate::partition::resolve_preloader(sess) {
            Ok(path) => match crate::partition::read_partition(sess, &path, 4) {
                Ok(data) => {
                    let dest = dir.join("preloader.bin");
                    if let Err(e) = std::fs::write(&dest, &data) {
                        failures.push(json!({"name": "preloader", "error":
                            format!("save failed: {e}")}));
                    } else {
                        files.push(DumpFileEntry {
                            name: "preloader".to_string(),
                            size: data.len(),
                            sha256: lk::sha256(&data),
                            saved_as: dest.display().to_string(),
                        });
                    }
                }
                Err(e) => failures.push(json!({"name": "preloader", "error": e})),
            },
            Err(e) => notes.push(format!("preloader not dumped ({e})")),
        }
    }

    let identity = DeviceIdentity {
        model: info.model.clone(),
        product: info.product.clone(),
        platform: info.platform.clone(),
        soc_model: info.soc_model.clone(),
        sdk: info.sdk.clone(),
        build_display_id: adb.getprop("ro.build.display.id").unwrap_or_default(),
        build_incremental: adb
            .getprop("ro.build.version.incremental")
            .unwrap_or_default(),
        kernel_version: adb.getprop("ro.kernel.version").unwrap_or_default(),
        slot: info.slot.clone(),
        serial: serial.clone(),
    };

    let pr_template = format!(
        "## Device support request\n\n\
         Model: {model}\n\
         Product: {product}\n\
         SoC: {platform} / {soc}\n\
         Build: {build}\n\
         Incremental: {incr}\n\
         Kernel: {kernel}\n\
         SDK: {sdk}\n\
         Slot: {slot}\n\n\
         Dumps:\n\
         - {lk_a} (sha256 {sha_a})\n\
         - {lk_b} (sha256 {sha_b})\n\
         - {preloader} (sha256 {sha_pl})\n\n\
         Attach the generated `.zip` (containing `lk_a.bin`, `lk_b.bin`,\n\
         `preloader.bin` if present, and `manifest.json`) to a GitHub issue.\n\
         No GitHub account? Send the `.zip` directly to:\n\
         - Discord: @jadeaoi\n\
         - Telegram: @RedmiNote11HypeTech\n\n\
         Do not attach seccfg, oeminfo, or any other partition dumps.\n\n\
         `lk_a.bin`/`lk_b.bin` let a contributor derive the patch fingerprint in\n\
         `core/src/lk.rs`, and `preloader.bin` lets reviewers verify that the\n\
         preloader accepts the `cert2` hash-override block.",
        model = identity.model,
        product = identity.product,
        platform = identity.platform,
        soc = identity.soc_model,
        build = identity.build_display_id,
        incr = identity.build_incremental,
        kernel = identity.kernel_version,
        sdk = identity.sdk,
        slot = identity.slot,
        lk_a = files
            .iter()
            .find(|f| f.name == "lk_a")
            .map(|f| f.saved_as.clone())
            .unwrap_or_default(),
        sha_a = files
            .iter()
            .find(|f| f.name == "lk_a")
            .map(|f| f.sha256.clone())
            .unwrap_or_default(),
        lk_b = files
            .iter()
            .find(|f| f.name == "lk_b")
            .map(|f| f.saved_as.clone())
            .unwrap_or_default(),
        sha_b = files
            .iter()
            .find(|f| f.name == "lk_b")
            .map(|f| f.sha256.clone())
            .unwrap_or_default(),
        preloader = files
            .iter()
            .find(|f| f.name == "preloader")
            .map(|f| f.saved_as.clone())
            .unwrap_or_else(|| "(not dumped)".to_string()),
        sha_pl = files
            .iter()
            .find(|f| f.name == "preloader")
            .map(|f| f.sha256.clone())
            .unwrap_or_default(),
    );

    let root_status = if root_error.is_empty() {
        if session.is_some() {
            "rooted".to_string()
        } else {
            "not_attempted".to_string()
        }
    } else {
        format!("failed: {root_error}")
    };

    let manifest = SupportManifest {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: now_iso8601(),
        device: identity,
        root_status: root_status.clone(),
        files,
        failures,
        notes,
        pr_template: pr_template.clone(),
    };

    let manifest_path = dir.join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .map_err(|e| format!("cannot write manifest: {e}"))?;
    let template_path = dir.join("PR_TEMPLATE.md");
    std::fs::write(&template_path, &pr_template)
        .map_err(|e| format!("cannot write template: {e}"))?;

    // Auto-zip the support pack into a single file in `outdir` so users can
    // easily attach or send it via GitHub, Discord, or Telegram.
    let safe_model: String = info
        .model
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let zip_dest = outdir.join(format!("support-pack-{safe_model}-{safe_serial}.zip"));
    let zip_path = match create_support_zip(&dir, &zip_dest) {
        Ok(()) => Some(zip_dest),
        Err(_) => None,
    };

    Ok(SupportPackResult {
        dir,
        zip_path,
        manifest: manifest_path,
        template: template_path,
        pr_template,
        files: manifest.files,
        failures: manifest.failures,
        notes: manifest.notes,
        root_status,
        model: info.model,
        serial,
    })
}

fn create_support_zip(dir: &Path, zip_dest: &Path) -> Result<(), String> {
    let file = std::fs::File::create(zip_dest).map_err(|e| e.to_string())?;
    let mut writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        writer.start_file(name, opts).map_err(|e| e.to_string())?;
        use std::io::Write;
        writer.write_all(&bytes).map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())?;
    Ok(())
}

impl Server {
    fn handle(&mut self, req: &Request) -> Value {
        let id = req.id;
        match req.cmd.as_str() {
            "ping" => make_response(
                id,
                true,
                Some(json!({"pong": true, "version": env!("CARGO_PKG_VERSION")})),
                None,
            ),
            "check" => self.cmd_check(id),
            "root" => self.cmd_root(id, arg_string(&req.args, "apk").unwrap_or_default()),
            "root_prepare" => {
                self.cmd_root_prepare(id, arg_string(&req.args, "apk").unwrap_or_default())
            }
            "root_wait" => self.cmd_root_wait(id),
            "root_detect" => self.cmd_root_detect(id),
            "root_status" => self.cmd_root_status(id),
            "ensure_outdir" => self.cmd_ensure_outdir(id),
            "fetch_adb" => self.cmd_fetch_adb(id),
            "partitions" => self.cmd_partitions(id),
            "read_partition" => {
                let name = arg_string(&req.args, "name");
                let path = arg_string(&req.args, "path");
                let out = arg_string(&req.args, "out")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.outdir.clone());
                let mb = arg_u64(&req.args, "max_mb").unwrap_or(64);
                self.cmd_read_partition(id, name, path, out, mb)
            }
            "dump_support" => {
                let root_error = arg_string(&req.args, "root_error").unwrap_or_default();
                self.cmd_dump_support(id, root_error)
            }
            "unlock_plan" => self.cmd_unlock_plan(id),
            "unlock_execute" => {
                let out = arg_string(&req.args, "out")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.outdir.clone());
                self.cmd_unlock_execute(id, out)
            }
            _ => make_response(
                id,
                false,
                None,
                Some(format!("unknown command {:?}", req.cmd)),
            ),
        }
    }

    fn session(&self) -> Result<&RootSession, String> {
        self.session
            .as_ref()
            .ok_or_else(|| "not rooted yet; run 'root' first".to_string())
    }

    fn cmd_check(&mut self, id: u64) -> Value {
        match self.adb.single_device() {
            Ok(serial) => match collect_device_info(&self.adb, &serial) {
                Ok(mut info) => {
                    info.bootloader_unlocked =
                        info.flash_locked.as_deref().map(|v| v.trim() == "0");
                    // Auto-detect existing root (`adb root` or `su`) so rooted
                    // devices skip DFRoot completely.
                    if self.session.is_none() {
                        if let Some(existing) =
                            RootSession::detect_existing(self.adb.clone(), serial.clone())
                        {
                            self.session = Some(existing);
                        }
                    }
                    info.root_present = match &self.session {
                        Some(s) => s.is_root(),
                        None => false,
                    };
                    if !info.root_present {
                        self.session = None;
                    }
                    make_response(id, true, Some(serde_json::to_value(&info).unwrap()), None)
                }
                Err(e) => make_response(id, false, None, Some(e)),
            },
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_ensure_outdir(&self, id: u64) -> Value {
        let existed = self.outdir.exists();
        match std::fs::create_dir_all(&self.outdir) {
            Ok(_) => make_response(
                id,
                true,
                Some(json!({
                    "path": self.outdir.display().to_string(),
                    "created": !existed,
                })),
                None,
            ),
            Err(e) => make_response(id, false, None, Some(format!("cannot create outdir: {e}"))),
        }
    }

    fn cmd_fetch_adb(&mut self, id: u64) -> Value {
        match crate::adb::fetch_platform_tools() {
            Ok(dir) => {
                // Refresh our Adb handle so subsequent commands use the newly
                // downloaded binary immediately without needing a restart.
                self.adb = Adb::default();
                make_response(
                    id,
                    true,
                    Some(json!({
                        "dir": dir.display().to_string(),
                        "adb": self.adb.bin.display().to_string(),
                    })),
                    None,
                )
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_root_prepare(&mut self, id: u64, apk: String) -> Value {
        match self.adb.single_device() {
            Ok(serial) => {
                // If the device already has root (`adb root` or `su`), use it
                // directly without launching DFRoot.
                if let Some(existing) =
                    RootSession::detect_existing(self.adb.clone(), serial.clone())
                {
                    self.session = Some(existing);
                    self.pending_session = None;
                    return make_response(
                        id,
                        true,
                        Some(json!({"prepared": true, "already_root": true})),
                        None,
                    );
                }
                if apk.is_empty() {
                    return make_response(id, false, None, Some("apk arg required".into()));
                }
                match crate::device::prepare_dfroot(&self.adb, &serial, &apk) {
                    Ok(session) => {
                        self.pending_session = Some(session);
                        make_response(
                            id,
                            true,
                            Some(json!({"prepared": true, "already_root": false})),
                            None,
                        )
                    }
                    Err(e) => make_response(id, false, None, Some(e)),
                }
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_root_wait(&mut self, id: u64) -> Value {
        if let Some(s) = &self.session {
            if s.is_root() {
                return make_response(id, true, Some(json!({"root": true})), None);
            }
        }
        let pending = match self.pending_session.as_ref() {
            Some(s) => s,
            None => return make_response(id, false, None, Some("run 'root_prepare' first".into())),
        };
        match crate::device::wait_for_root(pending, 45) {
            Ok(_) => {
                self.session = self.pending_session.take();
                make_response(id, true, Some(json!({"root": true})), None)
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_root_detect(&mut self, id: u64) -> Value {
        if let Some(s) = &self.session {
            if s.is_root() {
                return make_response(id, true, Some(json!({"root": true})), None);
            }
        }
        match self.adb.single_device() {
            Ok(serial) => {
                if let Some(existing) =
                    RootSession::detect_existing(self.adb.clone(), serial)
                {
                    self.session = Some(existing);
                    self.pending_session = None;
                    make_response(id, true, Some(json!({"root": true})), None)
                } else {
                    make_response(id, true, Some(json!({"root": false})), None)
                }
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_root_status(&self, id: u64) -> Value {
        let root = match &self.session {
            Some(s) => s.is_root(),
            None => false,
        };
        make_response(id, true, Some(json!({"root": root})), None)
    }

    fn cmd_root(&mut self, id: u64, apk: String) -> Value {
        if apk.is_empty() {
            return make_response(id, false, None, Some("apk arg required".into()));
        }
        match self.adb.single_device() {
            Ok(serial) => match RootSession::bring_up(self.adb.clone(), serial, &apk) {
                Ok(session) => {
                    self.session = Some(session);
                    make_response(id, true, Some(json!({"root": true})), None)
                }
                Err(e) => make_response(id, false, None, Some(e)),
            },
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_partitions(&self, id: u64) -> Value {
        match self.session().and_then(|s| partition::discover(s)) {
            Ok(parts) => {
                let v = serde_json::to_value(&parts).unwrap();
                make_response(id, true, Some(json!({"partitions": v})), None)
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_read_partition(
        &self,
        id: u64,
        name: Option<String>,
        path: Option<String>,
        out: PathBuf,
        max_mb: u64,
    ) -> Value {
        let session = match self.session() {
            Ok(s) => s,
            Err(e) => return make_response(id, false, None, Some(e)),
        };
        let block_path = match (name.clone(), path.clone()) {
            (Some(n), _) => match partition::resolve_by_name(session, &n) {
                Ok(p) => p,
                Err(e) => return make_response(id, false, None, Some(e)),
            },
            (None, Some(p)) => p,
            (None, None) => {
                return make_response(id, false, None, Some("give 'name' or 'path'".into()));
            }
        };
        let data = match partition::read_partition(session, &block_path, max_mb) {
            Ok(d) => d,
            Err(e) => return make_response(id, false, None, Some(e)),
        };
        let sha = lk::sha256(&data);

        // Save host-side copy; never expose raw bytes over the protocol.
        let fname = name.clone().unwrap_or_else(|| {
            block_path
                .rsplit('/')
                .next()
                .unwrap_or("partition")
                .to_string()
        });
        let saved = match std::fs::create_dir_all(&out)
            .and_then(|_| std::fs::write(out.join(format!("{fname}.bin")), &data))
        {
            Ok(_) => out.join(format!("{fname}.bin")).display().to_string(),
            Err(e) => {
                return make_response(id, false, None, Some(format!("save failed: {e}")));
            }
        };

        let mut parsed = serde_json::Map::new();
        if fname.starts_with("lk") {
            match lk::parse_header(&data) {
                Ok(h) => {
                    parsed.insert(
                        "container".into(),
                        json!({"blob_len": h.blob_len, "id": h.id}),
                    );
                    parsed.insert(
                        "identity".into(),
                        serde_json::to_value(format!("{:?}", lk::identify(&data))).unwrap(),
                    );
                }
                Err(e) => {
                    parsed.insert("error".into(), json!(e));
                }
            }
        }

        make_response(
            id,
            true,
            Some(json!({
                "name": name,
                "path": block_path,
                "bytes": data.len(),
                "sha256": sha,
                "saved_as": saved,
                "parsed": Value::Object(parsed),
            })),
            None,
        )
    }

    /// Read-only support pack: dumps both LK slots plus device identity, and
    /// writes a PR template. Used to contribute a new device fingerprint.
    /// Never writes to the device.
    fn cmd_dump_support(&self, id: u64, root_error: String) -> Value {
        match make_support_pack(&self.adb, self.session.as_ref(), &self.outdir, &root_error) {
            Ok(res) => make_response(
                id,
                true,
                Some(json!({
                    "serial": res.serial,
                    "model": res.model,
                    "dir": res.dir.display().to_string(),
                    "manifest": res.manifest.display().to_string(),
                    "template": res.template.display().to_string(),
                    "pr_template": res.pr_template,
                    "files": serde_json::to_value(&res.files).unwrap_or(Value::Null),
                    "failures": serde_json::to_value(&res.failures).unwrap_or(Value::Null),
                    "notes": serde_json::to_value(&res.notes).unwrap_or(Value::Null),
                    "root_status": res.root_status,
                })),
                None,
            ),
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn emit_progress(e: unlock::ProgressEvent) {
        let ev = match e {
            unlock::ProgressEvent::Stage { stage, message } => {
                json!({"event": "progress", "stage": stage, "message": message})
            }
            unlock::ProgressEvent::Log { level, message } => {
                json!({"event": "log", "level": level, "message": message})
            }
        };
        if let Ok(s) = serde_json::to_string(&ev) {
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{s}");
            let _ = stdout.flush();
        }
    }

    fn cmd_unlock_plan(&self, id: u64) -> Value {
        let session = match self.session() {
            Ok(s) => s,
            Err(e) => return make_response(id, false, None, Some(e)),
        };
        match unlock::plan(session, &self.outdir, &Self::emit_progress) {
            Ok(plan) => make_response(id, true, Some(serde_json::to_value(&plan).unwrap()), None),
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }

    fn cmd_unlock_execute(&self, id: u64, out: PathBuf) -> Value {
        let session = match self.session() {
            Ok(s) => s,
            Err(e) => return make_response(id, false, None, Some(e)),
        };
        match unlock::execute(session, &out, &Self::emit_progress) {
            Ok(report) => {
                make_response(id, true, Some(serde_json::to_value(&report).unwrap()), None)
            }
            Err(e) => make_response(id, false, None, Some(e)),
        }
    }
}

/// Run the JSON server loop on stdin/stdout.
pub fn serve(outdir: PathBuf) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut server = Server {
        adb: Adb::default(),
        session: None,
        pending_session: None,
        outdir,
    };
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = make_response(0, false, None, Some(format!("invalid JSON: {e}")));
                if let Ok(s) = serde_json::to_string(&err_resp) {
                    let _ = writeln!(stdout, "{s}");
                    stdout.flush().ok();
                }
                continue;
            }
        };
        let resp = server.handle(&req);
        let s = serde_json::to_string(&resp).unwrap();
        if writeln!(stdout, "{s}").is_err() {
            break;
        }
        stdout.flush().ok();
    }
    Ok(())
}
