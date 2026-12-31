#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, RichText, Stroke, Vec2};
use honor_core::adb::{self, Adb};
use honor_core::device::{self, RootSession};
use honor_core::model::DeviceInfo;
use honor_core::proto::{self, SupportPackResult};
use honor_core::unlock::{self, ProgressEvent, UnlockPlan, UnlockReport};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

// Palette (refined dark slate)
const BG_CANVAS: Color32 = Color32::from_rgb(15, 19, 26);
const BG_CARD: Color32 = Color32::from_rgb(23, 28, 38);
const BG_SUBCARD: Color32 = Color32::from_rgb(30, 37, 50);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(44, 54, 72);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(232, 237, 245);
const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184);
const ACCENT_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_GREEN: Color32 = Color32::from_rgb(16, 185, 129);
const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const ACCENT_RED: Color32 = Color32::from_rgb(239, 68, 68);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowMode {
    Unlock,
    SupportPack,
}

#[derive(Debug)]
enum WorkerMsg {
    Log(String),
    Status(String),
    AdbFetched(Result<PathBuf, String>),
    Checked(Result<DeviceInfo, String>),
    RootDetected(Result<bool, String>),
    DfRootPrepared(Result<bool, String>), // Ok(true) => already root
    DfRootWaited(Result<(), String>),
    Planned(Result<UnlockPlan, String>),
    Executed(Result<UnlockReport, String>),
    SupportPacked(Result<SupportPackResult, String>),
}

enum Screen {
    Home,
    Busy {
        title: String,
        detail: String,
    },
    AlreadyUnlocked,
    RejectedNonMtk,
    UnsupportedMtk,
    RootPicker {
        notice: Option<String>,
    },
    CustomRoot {
        notice: Option<String>,
    },
    DfRootReady {
        notice: Option<String>,
    },
    ConfirmPlan {
        plan: UnlockPlan,
        entered_at: Instant,
    },
    DoneUnlock(UnlockReport),
    DoneSupport(SupportPackResult),
    Error {
        title: String,
        detail: String,
    },
}

struct SharedState {
    adb: Adb,
    session: Option<RootSession>,
    pending_session: Option<RootSession>,
}

struct HonorApp {
    screen: Screen,
    mode: FlowMode,
    outdir: PathBuf,
    apk_path: String,
    device: Option<DeviceInfo>,
    shared: Arc<Mutex<SharedState>>,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    logs: Vec<String>,
    show_logs: bool,
    toast: Option<(String, Instant)>,
    busy_detail: String,
    root_error: String,
}

impl HonorApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_style(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let outdir = default_outdir();
        let apk_path = resolve_default_apk();
        let shared = Arc::new(Mutex::new(SharedState {
            adb: Adb::default(),
            session: None,
            pending_session: None,
        }));
        Self {
            screen: Screen::Home,
            mode: FlowMode::Unlock,
            outdir,
            apk_path,
            device: None,
            shared,
            tx,
            rx,
            logs: vec![format!("Honor MTK Unlocker v{APP_VERSION} ready.")],
            show_logs: false,
            toast: None,
            busy_detail: String::new(),
            root_error: String::new(),
        }
    }

    fn log(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        self.logs.push(s);
        if self.logs.len() > 500 {
            self.logs.drain(0..100);
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    fn reset_home(&mut self) {
        self.screen = Screen::Home;
        self.device = None;
        self.root_error.clear();
        if let Ok(mut st) = self.shared.lock() {
            st.session = None;
            st.pending_session = None;
        }
    }

    fn start_flow(&mut self, ctx: &egui::Context, mode: FlowMode) {
        self.mode = mode;
        self.device = None;
        self.root_error.clear();
        if let Err(e) = std::fs::create_dir_all(&self.outdir) {
            self.screen = Screen::Error {
                title: "Cannot create output folder".into(),
                detail: format!("{}: {e}", self.outdir.display()),
            };
            return;
        }
        self.log(format!("Output folder: {}", self.outdir.display()));
        self.run_check(ctx);
    }

    fn run_fetch_adb(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Downloading ADB".into(),
            detail: "Fetching Google Android platform-tools...".into(),
        };
        self.log("Downloading Android platform-tools (adb)...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let res = adb::fetch_platform_tools();
            if res.is_ok() {
                if let Ok(mut st) = shared.lock() {
                    st.adb = Adb::default();
                }
            }
            let _ = tx.send(WorkerMsg::AdbFetched(res));
            ctx.request_repaint();
        });
    }

    fn run_check(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Checking device".into(),
            detail: "Looking for an Honor MediaTek phone over ADB...".into(),
        };
        self.log("Checking connected ADB device...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let adb = { shared.lock().unwrap().adb.clone() };
            let res = (|| -> Result<DeviceInfo, String> {
                let serial = adb.single_device()?;
                let mut info = device::collect_device_info(&adb, &serial)?;
                if let Some(fl) = info.flash_locked.as_deref() {
                    info.bootloader_unlocked = Some(fl.trim() == "0");
                }
                if let Some(existing) = RootSession::detect_existing(adb.clone(), serial) {
                    info.root_present = true;
                    let mut st = shared.lock().unwrap();
                    st.session = Some(existing);
                    st.pending_session = None;
                }
                Ok(info)
            })();
            let _ = tx.send(WorkerMsg::Checked(res));
            ctx.request_repaint();
        });
    }

    fn run_root_detect(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Checking root".into(),
            detail: "Testing adb root and su -c id...".into(),
        };
        self.log("Checking for active su / adb root session...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let res = (|| -> Result<bool, String> {
                let adb = {
                    let st = shared.lock().unwrap();
                    if let Some(s) = &st.session {
                        if s.is_root() {
                            return Ok(true);
                        }
                    }
                    st.adb.clone()
                };
                let serial = adb.single_device()?;
                if let Some(existing) = RootSession::detect_existing(adb, serial) {
                    let mut st = shared.lock().unwrap();
                    st.session = Some(existing);
                    st.pending_session = None;
                    Ok(true)
                } else {
                    Ok(false)
                }
            })();
            let _ = tx.send(WorkerMsg::RootDetected(res));
            ctx.request_repaint();
        });
    }

    fn run_dfroot_prepare(&mut self, ctx: &egui::Context) {
        let apk = self.apk_path.trim().to_string();
        if apk.is_empty() || !std::path::Path::new(&apk).exists() {
            self.screen = Screen::RootPicker {
                notice: Some(format!(
                    "DFRoot.apk not found at '{apk}'. Enter a valid path or use your own temp root."
                )),
            };
            return;
        }
        self.screen = Screen::Busy {
            title: "Preparing DFRoot".into(),
            detail: "Installing and launching DFRoot.apk on the phone...".into(),
        };
        self.log(format!("Preparing DFRoot using {apk}..."));
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let res = (|| -> Result<bool, String> {
                let adb = { shared.lock().unwrap().adb.clone() };
                let serial = adb.single_device()?;
                if let Some(existing) = RootSession::detect_existing(adb.clone(), serial.clone()) {
                    let mut st = shared.lock().unwrap();
                    st.session = Some(existing);
                    st.pending_session = None;
                    return Ok(true);
                }
                let pending = device::prepare_dfroot(&adb, &serial, &apk)?;
                let mut st = shared.lock().unwrap();
                st.pending_session = Some(pending);
                Ok(false)
            })();
            let _ = tx.send(WorkerMsg::DfRootPrepared(res));
            ctx.request_repaint();
        });
    }

    fn run_dfroot_wait(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Waiting for DFRoot".into(),
            detail: "Tap LAUNCH ROOT on your phone (waiting up to 45s)...".into(),
        };
        self.log("Waiting for DFRoot root channel (up to 45s)...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let res = (|| -> Result<(), String> {
                let pending = {
                    let st = shared.lock().unwrap();
                    st.pending_session.clone()
                }
                .ok_or_else(|| "DFRoot not prepared yet".to_string())?;
                device::wait_for_root(&pending, 45)?;
                let mut st = shared.lock().unwrap();
                st.session = Some(pending);
                st.pending_session = None;
                Ok(())
            })();
            let _ = tx.send(WorkerMsg::DfRootWaited(res));
            ctx.request_repaint();
        });
    }

    fn proceed_after_root(&mut self, ctx: &egui::Context) {
        match self.mode {
            FlowMode::Unlock => self.run_plan(ctx),
            FlowMode::SupportPack => self.run_support_pack(ctx),
        }
    }

    fn run_plan(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Dumping & analyzing LK".into(),
            detail: "Reading lk_a and lk_b over ADB...".into(),
        };
        self.log("Dumping lk_a / lk_b and building unlock plan...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let outdir = self.outdir.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let session = { shared.lock().unwrap().session.clone() };
            let res = match session {
                Some(s) => {
                    let tx2 = tx.clone();
                    let ctx2 = ctx.clone();
                    unlock::plan(&s, &outdir, &move |ev| {
                        let msg = match ev {
                            ProgressEvent::Stage { message, .. } => message,
                            ProgressEvent::Log { message, .. } => message,
                        };
                        let _ = tx2.send(WorkerMsg::Status(msg.clone()));
                        let _ = tx2.send(WorkerMsg::Log(msg));
                        ctx2.request_repaint();
                    })
                }
                None => Err("no active root session".into()),
            };
            let _ = tx.send(WorkerMsg::Planned(res));
            ctx.request_repaint();
        });
    }

    fn run_execute(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Patching & flashing LK".into(),
            detail: "Backing up, patching, re-signing cert2, writing, and verifying...".into(),
        };
        self.log("Executing unlock (backup -> patch -> cert2 re-sign -> write -> SHA-256 readback)...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let outdir = self.outdir.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let session = { shared.lock().unwrap().session.clone() };
            let res = match session {
                Some(s) => {
                    let tx2 = tx.clone();
                    let ctx2 = ctx.clone();
                    unlock::execute(&s, &outdir, &move |ev| {
                        let msg = match ev {
                            ProgressEvent::Stage { message, .. } => message,
                            ProgressEvent::Log { message, .. } => message,
                        };
                        let _ = tx2.send(WorkerMsg::Status(msg.clone()));
                        let _ = tx2.send(WorkerMsg::Log(msg));
                        ctx2.request_repaint();
                    })
                }
                None => Err("no active root session".into()),
            };
            let _ = tx.send(WorkerMsg::Executed(res));
            ctx.request_repaint();
        });
    }

    fn run_support_pack(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Busy {
            title: "Creating support pack".into(),
            detail: "Dumping lk_a, lk_b, preloader (best-effort), and device manifest...".into(),
        };
        self.log("Creating read-only support pack...");
        let tx = self.tx.clone();
        let shared = self.shared.clone();
        let outdir = self.outdir.clone();
        let root_err = self.root_error.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let (adb, session) = {
                let st = shared.lock().unwrap();
                (st.adb.clone(), st.session.clone())
            };
            let res = proto::make_support_pack(&adb, session.as_ref(), &outdir, &root_err);
            let _ = tx.send(WorkerMsg::SupportPacked(res));
            ctx.request_repaint();
        });
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Log(s) => self.log(s),
                WorkerMsg::Status(s) => {
                    self.busy_detail = s.clone();
                    if let Screen::Busy { detail, .. } = &mut self.screen {
                        *detail = s;
                    }
                }
                WorkerMsg::AdbFetched(res) => match res {
                    Ok(dir) => {
                        self.log(format!("Downloaded ADB to {}", dir.display()));
                        self.set_toast(format!("ADB downloaded to {}", dir.display()));
                        self.screen = Screen::Home;
                    }
                    Err(e) => {
                        self.log(format!("ADB download failed: {e}"));
                        self.screen = Screen::Error {
                            title: "ADB download failed".into(),
                            detail: e,
                        };
                    }
                },
                WorkerMsg::Checked(res) => match res {
                    Ok(info) => {
                        self.log(format!(
                            "Device: {} ({}) | SoC: {} / {} | Slot: _{} | Root: {}",
                            info.model,
                            info.product,
                            info.platform,
                            info.soc_model,
                            info.slot,
                            info.root_present
                        ));
                        let is_mtk = info.is_mtk;
                        let supported = info.supported;
                        let unlocked = info.bootloader_unlocked == Some(true);
                        let rooted = info.root_present;
                        self.device = Some(info);

                        if !is_mtk {
                            self.screen = Screen::RejectedNonMtk;
                        } else if self.mode == FlowMode::SupportPack {
                            if rooted {
                                self.run_support_pack(ctx);
                            } else {
                                self.screen = Screen::RootPicker { notice: None };
                            }
                        } else if !supported {
                            self.screen = Screen::UnsupportedMtk;
                        } else if unlocked {
                            self.screen = Screen::AlreadyUnlocked;
                        } else if rooted {
                            self.run_plan(ctx);
                        } else {
                            self.screen = Screen::RootPicker { notice: None };
                        }
                    }
                    Err(e) => {
                        self.log(format!("Device check failed: {e}"));
                        self.screen = Screen::Error {
                            title: "Device not ready".into(),
                            detail: format!(
                                "Connect your Honor device with USB Debugging enabled and authorize this PC.\n\nDetails: {e}"
                            ),
                        };
                    }
                },
                WorkerMsg::RootDetected(res) => match res {
                    Ok(true) => {
                        self.log("Root verified (uid 0).");
                        if let Some(d) = &mut self.device {
                            d.root_present = true;
                        }
                        self.proceed_after_root(ctx);
                    }
                    Ok(false) => {
                        self.log("Root not detected yet (uid != 0).");
                        self.screen = Screen::CustomRoot {
                            notice: Some(
                                "ADB shell is not uid 0 and `su -c id` did not return root. \
                                 Make sure your temp-root succeeded and Shell (com.android.shell) \
                                 has root permission in your superuser manager, then recheck."
                                    .into(),
                            ),
                        };
                    }
                    Err(e) => {
                        self.log(format!("Root check error: {e}"));
                        self.screen = Screen::CustomRoot {
                            notice: Some(format!("ADB error while checking root: {e}")),
                        };
                    }
                },
                WorkerMsg::DfRootPrepared(res) => match res {
                    Ok(true) => {
                        self.log("Root already active (uid 0).");
                        if let Some(d) = &mut self.device {
                            d.root_present = true;
                        }
                        self.proceed_after_root(ctx);
                    }
                    Ok(false) => {
                        self.log("DFRoot installed and launched on phone.");
                        self.screen = Screen::DfRootReady { notice: None };
                    }
                    Err(e) => {
                        self.log(format!("DFRoot prepare failed: {e}"));
                        self.root_error = e.clone();
                        self.screen = Screen::RootPicker {
                            notice: Some(format!("Could not prepare DFRoot: {e}")),
                        };
                    }
                },
                WorkerMsg::DfRootWaited(res) => match res {
                    Ok(()) => {
                        self.log("DFRoot channel reached uid=0(root).");
                        if let Some(d) = &mut self.device {
                            d.root_present = true;
                        }
                        self.proceed_after_root(ctx);
                    }
                    Err(e) => {
                        self.log(format!("DFRoot wait failed: {e}"));
                        self.root_error = e.clone();
                        self.screen = Screen::DfRootReady {
                            notice: Some(format!(
                                "DFRoot did not reach uid 0: {e}\n\n\
                                 If your security patch is newer (MagicOS 10/11), DFRoot may be patched. \
                                 Click 'Switch root method' to use TimerRoot / KernelSU / Magisk instead."
                            )),
                        };
                    }
                },
                WorkerMsg::Planned(res) => match res {
                    Ok(plan) => {
                        self.log(format!(
                            "Plan ready (proceed={}): lk_a={}, lk_b={}",
                            plan.proceed, plan.lk_a.identity, plan.lk_b.identity
                        ));
                        self.screen = Screen::ConfirmPlan {
                            plan,
                            entered_at: Instant::now(),
                        };
                    }
                    Err(e) => {
                        self.log(format!("Plan failed: {e}"));
                        self.screen = Screen::Error {
                            title: "Analysis failed".into(),
                            detail: e,
                        };
                    }
                },
                WorkerMsg::Executed(res) => match res {
                    Ok(report) => {
                        self.log(format!(
                            "Unlock finished! Writes: {:?}, fastboot_steps: {}",
                            report.writes,
                            report.fastboot_steps.len()
                        ));
                        self.screen = Screen::DoneUnlock(report);
                    }
                    Err(e) => {
                        self.log(format!("Unlock execution failed: {e}"));
                        self.screen = Screen::Error {
                            title: "Unlock failed".into(),
                            detail: e,
                        };
                    }
                },
                WorkerMsg::SupportPacked(res) => match res {
                    Ok(pack) => {
                        self.log(format!("Support pack saved to {}", pack.dir.display()));
                        self.screen = Screen::DoneSupport(pack);
                    }
                    Err(e) => {
                        self.log(format!("Support pack failed: {e}"));
                        self.screen = Screen::Error {
                            title: "Support pack failed".into(),
                            detail: e,
                        };
                    }
                },
            }
        }
    }

    fn current_step_index(&self) -> Option<usize> {
        match self.screen {
            Screen::Home => None,
            Screen::Busy { ref title, .. } => {
                if title.contains("Device") || title.contains("Checking device") {
                    Some(0)
                } else if title.contains("root") || title.contains("DFRoot") {
                    Some(1)
                } else if title.contains("Dumping") || title.contains("support") {
                    Some(2)
                } else if title.contains("Patching") {
                    Some(3)
                } else {
                    None
                }
            }
            Screen::RootPicker { .. } | Screen::CustomRoot { .. } | Screen::DfRootReady { .. } => {
                Some(1)
            }
            Screen::ConfirmPlan { .. } => Some(2),
            Screen::DoneUnlock(_) | Screen::DoneSupport(_) => Some(4),
            _ => None,
        }
    }
}

impl eframe::App for HonorApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);

        // Keep countdown ticking smoothly during 5-second safety delay.
        if let Screen::ConfirmPlan { entered_at, .. } = self.screen {
            if entered_at.elapsed() < Duration::from_secs(5) {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        // Clear toast after 4 seconds.
        if let Some((_, at)) = &self.toast {
            if at.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            }
        }

        // Top header bar
        egui::TopBottomPanel::top("header")
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .inner_margin(Margin::symmetric(20, 12))
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Honor MTK Unlocker")
                            .font(FontId::proportional(18.0))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    pill(ui, &format!("v{APP_VERSION}"), ACCENT_BLUE);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let logs_label = if self.show_logs {
                            format!("Hide Logs ({})", self.logs.len())
                        } else {
                            format!("Logs ({})", self.logs.len())
                        };
                        if ui.button(logs_label).clicked() {
                            self.show_logs = !self.show_logs;
                        }
                        if !matches!(self.screen, Screen::Home | Screen::Busy { .. })
                            && ui.button("Home").clicked()
                        {
                            self.reset_home();
                        }
                    });
                });
            });

        // Collapsible Live Logs drawer at the bottom
        if self.show_logs {
            egui::TopBottomPanel::bottom("logs_drawer")
                .resizable(true)
                .default_height(170.0)
                .min_height(100.0)
                .frame(
                    egui::Frame::new()
                        .fill(BG_CARD)
                        .inner_margin(Margin::symmetric(16, 10))
                        .stroke(Stroke::new(1.0, BORDER_SUBTLE)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Live Logs").strong().color(TEXT_PRIMARY));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Copy logs").clicked() {
                                ctx.copy_text(self.logs.join("\n"));
                                self.set_toast("Logs copied to clipboard");
                            }
                            if ui.button("Clear").clicked() {
                                self.logs.clear();
                            }
                        });
                    });
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.logs {
                                ui.label(
                                    RichText::new(line)
                                        .monospace()
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                            }
                        });
                });
        }

        // Main content area
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 20)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if let Some((msg, _)) = &self.toast {
                        banner(ui, msg, ACCENT_GREEN);
                        ui.add_space(10.0);
                    }

                    if let Some(step) = self.current_step_index() {
                        step_bar(ui, step, self.mode);
                        ui.add_space(14.0);
                    }

                    if let Some(dev) = &self.device {
                        device_card(ui, dev);
                        ui.add_space(14.0);
                    }

                    self.render_screen(ui, ctx);
                });
            });
    }
}

impl HonorApp {
    fn render_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        enum Action {
            None,
            StartUnlock,
            StartSupport,
            FetchAdb,
            RetryCheck,
            GoHome,
            SwitchToSupport,
            PickCustomRoot,
            PickDfRoot,
            RecheckRoot,
            BackToRootPicker,
            WaitDfRoot,
            ExecuteUnlock,
            CopyText(String, String),
            OpenFolder(PathBuf),
        }

        let mut action = Action::None;

        match &mut self.screen {
            Screen::Home => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Unlock Your Honor MediaTek Bootloader")
                            .size(22.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "LK-only bootloader unlock with automatic backups, cert2 re-signing, \
                             SHA-256 readback verification, and automatic UFS write-protect bypass. \
                             Does not wipe userdata. MediaTek devices only.",
                        )
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(14.0);

                    subcard(ui, |ui| {
                        ui.label(RichText::new("Supported Devices").strong().color(TEXT_PRIMARY));
                        ui.add_space(6.0);
                        for line in [
                            "Honor 90 Lite (CRT-NX1 / Dimensity 6020 / MT6833) - MagicOS 7.1 & 9 (live-verified)",
                            "Honor 600 Lite (LNA-NX1 / Dimensity 7100 Elite / MT6858) - MagicOS 10 & 11 (live-verified)",
                            "Honor 400 Lite (ABR-NX1 / Dimensity 7025 Ultra / MT6855) - MagicOS 11 (live-verified)",
                            "Honor X5c Plus (NLA-LX2P / Helio G81 / MT6768/69) - MagicOS 9 (preloader verified, pending live test)",
                            "Honor X6c (NIC-LX2 / Helio G81 Ultra / MT6768/69) - MagicOS 9 (preloader verified, pending live test)",
                            "Honor Magic8 Pro Air (LDY-AN00 / MT6993) - MagicOS 10",
                        ] {
                            ui.label(RichText::new(format!("•  {line}")).size(13.0).color(TEXT_MUTED));
                        }
                    });

                    ui.add_space(16.0);
                    ui.horizontal_wrapped(|ui| {
                        if primary_button(ui, "Start Unlock Wizard").clicked() {
                            action = Action::StartUnlock;
                        }
                        if secondary_button(ui, "Create Support Pack (PR)").clicked() {
                            action = Action::StartSupport;
                        }
                        if secondary_button(ui, "Download ADB").clicked() {
                            action = Action::FetchAdb;
                        }
                    });

                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(format!("Backups folder: {}", self.outdir.display()))
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );
                });
            }

            Screen::Busy { title, detail } => {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(title.as_str())
                                .size(18.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new(detail.as_str()).color(TEXT_MUTED));
                });
            }

            Screen::AlreadyUnlocked => {
                card(ui, |ui| {
                    banner(ui, "Your bootloader is already unlocked (flash.locked = 0)!", ACCENT_GREEN);
                    ui.add_space(12.0);
                    if primary_button(ui, "Back to Home").clicked() {
                        action = Action::GoHome;
                    }
                });
            }

            Screen::RejectedNonMtk => {
                card(ui, |ui| {
                    banner(
                        ui,
                        "Non-MediaTek device detected. Honor MTK Unlocker only supports MediaTek bootloaders.",
                        ACCENT_RED,
                    );
                    ui.add_space(12.0);
                    if secondary_button(ui, "Back to Home").clicked() {
                        action = Action::GoHome;
                    }
                });
            }

            Screen::UnsupportedMtk => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Unsupported Honor MediaTek Device")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "This MediaTek device is not in the verified firmware catalog yet. \
                             Unknown firmware is never guessed. Click below to create a read-only \
                             Support Pack (.zip with lk_a, lk_b, preloader, and device info) and \
                             send it via GitHub Issue, Discord (@jadeaoi), or Telegram (@RedmiNote11HypeTech).",
                        )
                        .color(TEXT_MUTED),
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Create Support Pack (PR)").clicked() {
                            action = Action::SwitchToSupport;
                        }
                        if secondary_button(ui, "Cancel").clicked() {
                            action = Action::GoHome;
                        }
                    });
                });
            }

            Screen::RootPicker { notice } => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Temporary Root Required")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Reading and patching LK requires a temporary uid-0 root shell over ADB. \
                             Choose how you want to provide root:",
                        )
                        .color(TEXT_MUTED),
                    );
                    if let Some(n) = notice {
                        ui.add_space(10.0);
                        banner(ui, n, ACCENT_AMBER);
                    }
                    ui.add_space(14.0);

                    subcard(ui, |ui| {
                        ui.label(
                            RichText::new("Option 1: Use your own temp root (su / adb root)")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(
                                "Recommended for MagicOS 10 / 11 (TimerRoot, MultiRoot, KernelSU late-load, \
                                 or Magisk). Grant root to Shell (com.android.shell), then click Recheck.",
                            )
                            .size(13.0)
                            .color(TEXT_MUTED),
                        );
                        ui.add_space(8.0);
                        if primary_button(ui, "Use my own temp root").clicked() {
                            action = Action::PickCustomRoot;
                        }
                    });

                    ui.add_space(10.0);

                    subcard(ui, |ui| {
                        ui.label(
                            RichText::new("Option 2: Try built-in DFRoot")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(
                                "1-click temp root for older security patches (e.g. Honor 90 Lite on MagicOS 7.1 / 9). \
                                 May fail on newer MagicOS 10 / 11 security patches.",
                            )
                            .size(13.0)
                            .color(TEXT_MUTED),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("DFRoot.apk:").size(12.5).color(TEXT_MUTED));
                            ui.add(
                                egui::TextEdit::singleline(&mut self.apk_path)
                                    .desired_width(360.0),
                            );
                        });
                        ui.add_space(8.0);
                        if secondary_button(ui, "Install & Launch DFRoot").clicked() {
                            action = Action::PickDfRoot;
                        }
                    });

                    ui.add_space(12.0);
                    if ui.button("Cancel").clicked() {
                        action = Action::GoHome;
                    }
                });
            }

            Screen::CustomRoot { notice } => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Provide Temporary Root (su / adb root)")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "1. Run your temp-root tool (TimerRoot, MultiRoot, KernelSU late-load, or Magisk) on your phone.\n\
                             2. Grant root permission to Shell (com.android.shell / ADB).\n\
                             3. Click 'Recheck Root' below.",
                        )
                        .color(TEXT_MUTED),
                    );
                    if let Some(n) = notice {
                        ui.add_space(10.0);
                        banner(ui, n, ACCENT_AMBER);
                    }
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Recheck Root").clicked() {
                            action = Action::RecheckRoot;
                        }
                        if secondary_button(ui, "Back").clicked() {
                            action = Action::BackToRootPicker;
                        }
                    });
                });
            }

            Screen::DfRootReady { notice } => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Launch DFRoot on Your Phone")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "1. Accept any Play Protect or USB install prompt on the phone.\n\
                             2. Tap LAUNCH ROOT inside DFRoot on your phone.\n\
                             3. Click 'Wait for Root' below.",
                        )
                        .color(TEXT_MUTED),
                    );
                    if let Some(n) = notice {
                        ui.add_space(10.0);
                        banner(ui, n, ACCENT_AMBER);
                    }
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Wait for Root").clicked() {
                            action = Action::WaitDfRoot;
                        }
                        if secondary_button(ui, "Switch Root Method").clicked() {
                            action = Action::BackToRootPicker;
                        }
                    });
                });
            }

            Screen::ConfirmPlan { plan, entered_at } => {
                let elapsed = entered_at.elapsed().as_secs();
                let remaining = 5u64.saturating_sub(elapsed);
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Review Unlock Plan & Confirm")
                            .size(18.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(10.0);

                    subcard(ui, |ui| {
                        lk_plan_row(ui, "lk_a", &plan.lk_a);
                        ui.add_space(6.0);
                        lk_plan_row(ui, "lk_b", &plan.lk_b);
                    });

                    ui.add_space(10.0);
                    if !plan.proceed {
                        banner(
                            ui,
                            &format!("Cannot proceed: {}", plan.why_not.join("; ")),
                            ACCENT_RED,
                        );
                        ui.add_space(12.0);
                        if secondary_button(ui, "Back to Home").clicked() {
                            action = Action::GoHome;
                        }
                    } else {
                        banner(
                            ui,
                            "Safety warning: Keep your backups. Do NOT install OTA updates or relock \
                             while patched LK is installed. Userdata is NOT wiped.",
                            ACCENT_AMBER,
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            let label = if remaining > 0 {
                                format!("Proceed & Flash LK ({remaining}s)")
                            } else {
                                "Proceed & Flash LK".to_string()
                            };
                            let clicked = ui
                                .add_enabled(
                                    remaining == 0,
                                    egui::Button::new(
                                        RichText::new(label).strong().color(Color32::WHITE),
                                    )
                                    .fill(if remaining == 0 {
                                        ACCENT_BLUE
                                    } else {
                                        BORDER_SUBTLE
                                    })
                                    .min_size(Vec2::new(180.0, 36.0))
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked();
                            if clicked {
                                action = Action::ExecuteUnlock;
                            }
                            if secondary_button(ui, "Cancel").clicked() {
                                action = Action::GoHome;
                            }
                        });
                    }
                });
            }

            Screen::DoneUnlock(report) => {
                card(ui, |ui| {
                    let has_fb = !report.fastboot_steps.is_empty();
                    if has_fb {
                        banner(
                            ui,
                            "Inactive slot patched & verified! Active slot is UFS write-protected; \
                             run the Fastboot commands below to finish unlocking.",
                            ACCENT_AMBER,
                        );
                    } else {
                        banner(
                            ui,
                            "Unlock complete! Both LK slots verified by SHA-256 readback. Reboot to apply.",
                            ACCENT_GREEN,
                        );
                    }

                    ui.add_space(12.0);
                    if has_fb {
                        let joined = report.fastboot_steps.join("\n");
                        subcard(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Finish in Fastboot (userdata stays intact)")
                                        .strong()
                                        .color(ACCENT_AMBER),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Copy commands").clicked() {
                                            action = Action::CopyText(
                                                joined.clone(),
                                                "Fastboot commands copied!".into(),
                                            );
                                        }
                                    },
                                );
                            });
                            ui.add_space(6.0);
                            let mut buf = joined.clone();
                            ui.add(
                                egui::TextEdit::multiline(&mut buf)
                                    .font(FontId::monospace(12.5))
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(4),
                            );
                        });
                        ui.add_space(10.0);
                    }

                    subcard(ui, |ui| {
                        ui.label(RichText::new("Summary").strong().color(TEXT_PRIMARY));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Writes verified: {}", report.writes.join(", ")))
                                .size(13.0)
                                .color(TEXT_MUTED),
                        );
                        for b in &report.backups {
                            ui.label(
                                RichText::new(format!("Backup: {b}"))
                                    .monospace()
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                        }
                        for n in &report.notes {
                            ui.label(RichText::new(format!("•  {n}")).size(12.5).color(TEXT_MUTED));
                        }
                    });

                    ui.add_space(14.0);
                    if primary_button(ui, "Done").clicked() {
                        action = Action::GoHome;
                    }
                });
            }

            Screen::DoneSupport(pack) => {
                card(ui, |ui| {
                    let share_path = pack
                        .zip_path
                        .as_ref()
                        .unwrap_or(&pack.dir)
                        .display()
                        .to_string();
                    banner(
                        ui,
                        &format!("Support pack ready: {share_path}"),
                        ACCENT_GREEN,
                    );
                    ui.add_space(10.0);
                    subcard(ui, |ui| {
                        ui.label(
                            RichText::new("How to submit (no GitHub account required)")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Send the generated .zip file using any of these:\n\
                                 •  GitHub Issues: github.com/Redminote11tech/honor-mtk-unlocker/issues\n\
                                 •  Discord: @jadeaoi\n\
                                 •  Telegram: @RedmiNote11HypeTech",
                            )
                            .size(13.0)
                            .color(TEXT_MUTED),
                        );
                    });
                    ui.add_space(10.0);
                    subcard(ui, |ui| {
                        ui.label(RichText::new("Captured files").strong().color(TEXT_PRIMARY));
                        for f in &pack.files {
                            ui.label(
                                RichText::new(format!(
                                    "•  {} ({} bytes, sha256 {}...)",
                                    f.name,
                                    f.size,
                                    &f.sha256[..12.min(f.sha256.len())]
                                ))
                                .monospace()
                                .size(12.0)
                                .color(TEXT_MUTED),
                            );
                        }
                        for n in &pack.notes {
                            ui.label(RichText::new(format!("Note: {n}")).size(12.5).color(TEXT_MUTED));
                        }
                    });
                    ui.add_space(14.0);
                    ui.horizontal_wrapped(|ui| {
                        if primary_button(ui, "Open Folder").clicked() {
                            let target = pack
                                .zip_path
                                .as_ref()
                                .and_then(|p| p.parent())
                                .map(|p| p.to_path_buf())
                                .unwrap_or_else(|| pack.dir.clone());
                            action = Action::OpenFolder(target);
                        }
                        if secondary_button(ui, "Copy .zip path").clicked() {
                            action = Action::CopyText(
                                share_path,
                                "Support pack path copied!".into(),
                            );
                        }
                        if secondary_button(ui, "Back to Home").clicked() {
                            action = Action::GoHome;
                        }
                    });
                });
            }

            Screen::Error { title, detail } => {
                card(ui, |ui| {
                    ui.label(
                        RichText::new(title.as_str())
                            .size(18.0)
                            .strong()
                            .color(ACCENT_RED),
                    );
                    ui.add_space(8.0);
                    let mut buf = detail.clone();
                    ui.add(
                        egui::TextEdit::multiline(&mut buf)
                            .font(FontId::monospace(12.5))
                            .desired_width(f32::INFINITY)
                            .desired_rows(4),
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Retry Device Check").clicked() {
                            action = Action::RetryCheck;
                        }
                        if secondary_button(ui, "Back to Home").clicked() {
                            action = Action::GoHome;
                        }
                    });
                });
            }
        }

        match action {
            Action::None => {}
            Action::StartUnlock => self.start_flow(ctx, FlowMode::Unlock),
            Action::StartSupport => self.start_flow(ctx, FlowMode::SupportPack),
            Action::FetchAdb => self.run_fetch_adb(ctx),
            Action::RetryCheck => self.run_check(ctx),
            Action::GoHome => self.reset_home(),
            Action::SwitchToSupport => {
                self.mode = FlowMode::SupportPack;
                if self.device.as_ref().map(|d| d.root_present).unwrap_or(false) {
                    self.run_support_pack(ctx);
                } else {
                    self.screen = Screen::RootPicker { notice: None };
                }
            }
            Action::PickCustomRoot => self.screen = Screen::CustomRoot { notice: None },
            Action::PickDfRoot => self.run_dfroot_prepare(ctx),
            Action::RecheckRoot => self.run_root_detect(ctx),
            Action::BackToRootPicker => self.screen = Screen::RootPicker { notice: None },
            Action::WaitDfRoot => self.run_dfroot_wait(ctx),
            Action::ExecuteUnlock => self.run_execute(ctx),
            Action::CopyText(text, toast) => {
                ctx.copy_text(text);
                self.set_toast(toast);
            }
            Action::OpenFolder(dir) => {
                open_folder(&dir);
            }
        }
    }
}

fn open_folder(path: &std::path::Path) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

// ---- UI helpers ------------------------------------------------------------

fn configure_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(12, 15, 21);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_SUBCARD;
    visuals.widgets.inactive.weak_bg_fill = BG_SUBCARD;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 52, 70);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(42, 52, 70);
    visuals.selection.bg_fill = ACCENT_BLUE;
    ctx.set_visuals(visuals);
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(BG_CARD)
        .corner_radius(CornerRadius::same(12))
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn subcard(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(BG_SUBCARD)
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(6))
        .stroke(Stroke::new(1.0, color))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(color));
        });
}

fn banner(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(8))
        .stroke(Stroke::new(1.0, color))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(13.0).color(TEXT_PRIMARY));
        });
}

fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE))
            .fill(ACCENT_BLUE)
            .min_size(Vec2::new(150.0, 36.0))
            .corner_radius(CornerRadius::same(8)),
    )
}

fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(TEXT_PRIMARY))
            .fill(BG_SUBCARD)
            .stroke(Stroke::new(1.0, BORDER_SUBTLE))
            .min_size(Vec2::new(130.0, 36.0))
            .corner_radius(CornerRadius::same(8)),
    )
}

fn step_bar(ui: &mut egui::Ui, current: usize, mode: FlowMode) {
    let labels = match mode {
        FlowMode::Unlock => ["1. Device", "2. Temp Root", "3. Plan", "4. Flash & Verify"],
        FlowMode::SupportPack => ["1. Device", "2. Temp Root", "3. Dump", "4. Saved"],
    };
    ui.horizontal_wrapped(|ui| {
        for (i, label) in labels.iter().enumerate() {
            let color = if i < current {
                ACCENT_GREEN
            } else if i == current {
                ACCENT_BLUE
            } else {
                TEXT_MUTED
            };
            pill(ui, label, color);
        }
    });
}

fn device_card(ui: &mut egui::Ui, dev: &DeviceInfo) {
    subcard(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("{} ({})", dev.model, dev.product))
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            let soc = if !dev.soc_model.is_empty() {
                dev.soc_model.as_str()
            } else {
                dev.platform.as_str()
            };
            if !soc.is_empty() {
                pill(ui, soc, ACCENT_BLUE);
            }
            if !dev.slot.is_empty() {
                pill(ui, &format!("slot _{}", dev.slot), TEXT_MUTED);
            }
            if dev.root_present {
                pill(ui, "root: uid 0", ACCENT_GREEN);
            } else {
                pill(ui, "no root yet", ACCENT_AMBER);
            }
            if dev.bootloader_unlocked == Some(true) {
                pill(ui, "UNLOCKED", ACCENT_GREEN);
            } else {
                pill(ui, "LOCKED", ACCENT_AMBER);
            }
        });
    });
}

fn lk_plan_row(ui: &mut egui::Ui, name: &str, p: &unlock::LkPlan) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(name).monospace().strong().color(TEXT_PRIMARY));
        pill(
            ui,
            &p.identity,
            if p.already_patched {
                ACCENT_GREEN
            } else if p.needs_patch {
                ACCENT_BLUE
            } else {
                ACCENT_RED
            },
        );
        if let Some(v) = &p.variant {
            ui.label(RichText::new(v).size(12.5).color(TEXT_MUTED));
        }
        if let Some(off) = &p.site_offset {
            ui.label(RichText::new(format!("@ {off}")).monospace().size(12.0).color(TEXT_MUTED));
        }
    });
}

fn default_outdir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join("honor-mtk-unlocker-output")
}

fn resolve_default_apk() -> String {
    if let Ok(env) = std::env::var("HONOR_DFROOT_APK") {
        if !env.is_empty() {
            return env;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside = dir.join("DFRoot.apk");
            if beside.exists() {
                return beside.display().to_string();
            }
        }
    }
    for candidate in [
        "/opt/honor-mtk-unlocker/DFRoot.apk",
        "vendor/DFRoot.apk",
        "DFRoot.apk",
    ] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "vendor/DFRoot.apk".to_string()
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Honor MTK Unlocker")
            .with_inner_size([760.0, 560.0])
            .with_min_inner_size([620.0, 440.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Honor MTK Unlocker",
        options,
        Box::new(|cc| Ok(Box::new(HonorApp::new(cc)))),
    )
}
