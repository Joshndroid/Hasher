#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId,
    Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke, TextStyle, Vec2, Visuals,
};
use hasher::{
    Algorithm, FileInspection, HashResult, ManifestEntry, ManifestFormat, VerifyOutcome,
    build_report, collect_files_recursively, detect_expected_algorithm, format_manifest,
    format_results, hash_bytes, hash_ewf_media_with_progress, hash_file_with_progress,
    hash_raw_media_with_progress, inspect_file, is_ewf_path, is_raw_segment_path, read_hash_list,
    read_manifest,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant, SystemTime},
};

const ICON: &[u8] = include_bytes!("../assets/hasher-icon.png");
const BLUE: Color32 = Color32::from_rgb(35, 111, 255);
const CYAN: Color32 = Color32::from_rgb(0, 190, 225);
const GREEN: Color32 = Color32::from_rgb(27, 198, 125);
const RED: Color32 = Color32::from_rgb(239, 92, 92);
const SIDEBAR_WIDTH: f32 = 190.0;
const SELECT_COLUMN_WIDTH: f32 = 34.0;
const RESIZE_HANDLE_WIDTH: f32 = 8.0;
const ROW_HEIGHT: f32 = 36.0;
const NOTICE_DURATION: Duration = Duration::from_secs(6);
/// Files larger than this are never sniffed as manifests when dropped on Verify.
const MANIFEST_SNIFF_LIMIT: u64 = 16 * 1024 * 1024;
const MIN_COLUMN_RATIOS: [f32; 4] = [0.18, 0.08, 0.16, 0.16];

fn default_column_ratios() -> [f32; 4] {
    [0.30, 0.10, 0.38, 0.22]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Files,
    Text,
    Verify,
    History,
}

#[derive(Clone)]
enum Status {
    Hashing,
    Complete,
    Failed(String),
}

struct FileEntry {
    id: u64,
    path: PathBuf,
    size: u64,
    status: Status,
    progress: f32,
    hashes: Vec<HashResult>,
    inspection: Option<FileInspection>,
    selected: bool,
    cancel: Arc<AtomicBool>,
}

impl FileEntry {
    fn hash(&self, algorithm: Algorithm) -> Option<&str> {
        self.hashes
            .iter()
            .find(|hash| hash.algorithm == algorithm)
            .map(|hash| hash.value.as_str())
    }
}

enum WorkerMessage {
    Progress(u64, u64, u64),
    Finished(u64, anyhow::Result<(Vec<HashResult>, FileInspection)>),
    Manifest(PathBuf, Vec<ManifestResult>),
}

struct ManifestResult {
    path: PathBuf,
    algorithm: Algorithm,
    expected: String,
    computed: Option<String>,
    error: Option<String>,
}

impl ManifestResult {
    fn matches(&self) -> bool {
        self.computed.as_deref() == Some(self.expected.as_str())
    }
}

enum HistoryItem {
    Hash(PathBuf, Algorithm, String),
    Verification(String, bool),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Saved {
    dark: bool,
    algorithm: Algorithm,
    // Renamed from `column_ratios` when the table went from 5 to 4 columns; old values are ignored.
    #[serde(default = "default_column_ratios")]
    columns: [f32; 4],
}

struct App {
    page: Page,
    dark: bool,
    algorithm: Algorithm,
    files: Vec<FileEntry>,
    inspected: Option<u64>,
    next_id: u64,
    tx: Sender<WorkerMessage>,
    rx: Receiver<WorkerMessage>,
    checksum: String,
    verification: Option<bool>,
    manifest: Option<PathBuf>,
    manifest_results: Vec<ManifestResult>,
    manifest_working: bool,
    manifest_base: Option<PathBuf>,
    hash_list: Vec<HashResult>,
    hash_list_path: Option<PathBuf>,
    text: String,
    text_hashes: Vec<HashResult>,
    text_expected: String,
    text_verification: Option<bool>,
    history: Vec<HistoryItem>,
    notice: Option<(String, Instant)>,
    logo: Option<egui::TextureHandle>,
    column_ratios: [f32; 4],
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, rx) = mpsc::channel();
        let saved = cc
            .storage
            .and_then(|storage| eframe::get_value::<Saved>(storage, eframe::APP_KEY));
        let (dark, algorithm, column_ratios) = saved
            .map(|saved| (saved.dark, saved.algorithm, saved.columns))
            .unwrap_or((true, Algorithm::Sha256, default_column_ratios()));
        install_font(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, dark);
        Self {
            page: Page::Files,
            dark,
            algorithm,
            files: Vec::new(),
            inspected: None,
            next_id: 1,
            tx,
            rx,
            checksum: String::new(),
            verification: None,
            manifest: None,
            manifest_results: Vec::new(),
            manifest_working: false,
            manifest_base: None,
            hash_list: Vec::new(),
            hash_list_path: None,
            text: String::new(),
            text_hashes: hash_bytes(b""),
            text_expected: String::new(),
            text_verification: None,
            history: Vec::new(),
            notice: None,
            logo: None,
            column_ratios,
        }
    }

    fn ensure_logo(&mut self, ctx: &egui::Context) {
        if self.logo.is_none()
            && let Ok(icon) = eframe::icon_data::from_png_bytes(ICON)
        {
            let image = egui::ColorImage::from_rgba_unmultiplied(
                [icon.width as usize, icon.height as usize],
                &icon.rgba,
            );
            self.logo = Some(ctx.load_texture("hasher-logo", image, egui::TextureOptions::LINEAR));
        }
    }

    fn add_paths(&mut self, paths: impl IntoIterator<Item = PathBuf>, ctx: &egui::Context) {
        let mut files = Vec::new();
        for path in paths {
            if path.is_dir() {
                match collect_files_recursively(&path) {
                    Ok(mut found) => files.append(&mut found),
                    Err(error) => self.notify(format!("Could not read folder: {error}")),
                }
            } else {
                files.push(path);
            }
        }
        for path in files {
            if !path.is_file() || self.files.iter().any(|entry| entry.path == path) {
                continue;
            }
            let id = self.next_id;
            self.next_id += 1;
            let size = path.metadata().map(|metadata| metadata.len()).unwrap_or(0);
            let cancel = Arc::new(AtomicBool::new(false));
            self.files.push(FileEntry {
                id,
                path: path.clone(),
                size,
                status: Status::Hashing,
                progress: 0.0,
                hashes: Vec::new(),
                inspection: None,
                selected: false,
                cancel: cancel.clone(),
            });
            self.inspected.get_or_insert(id);
            spawn_hash(id, path, size, cancel, self.tx.clone(), ctx.clone());
        }
    }

    fn notify(&mut self, message: impl Into<String>) {
        self.notice = Some((message.into(), Instant::now()));
    }

    /// Adds one file (if new) and makes it the inspected/compared item.
    fn add_and_inspect(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.add_paths([path.clone()], ctx);
        if let Some(entry) = self.files.iter().find(|entry| entry.path == path) {
            self.inspected = Some(entry.id);
            self.verification = None;
        }
    }

    fn pick_files(&mut self, ctx: &egui::Context) {
        if let Some(paths) = rfd::FileDialog::new().set_title("Add files").pick_files() {
            self.add_paths(paths, ctx);
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        while let Ok(message) = self.rx.try_recv() {
            match message {
                WorkerMessage::Progress(id, done, total) => {
                    if let Some(entry) = self.files.iter_mut().find(|entry| entry.id == id) {
                        entry.progress = if total == 0 {
                            1.0
                        } else {
                            (done as f32 / total as f32).clamp(0.0, 1.0)
                        };
                    }
                }
                WorkerMessage::Finished(id, result) => {
                    if let Some(entry) = self.files.iter_mut().find(|entry| entry.id == id) {
                        entry.progress = 1.0;
                        match result {
                            Ok((hashes, inspection)) => {
                                entry.hashes = hashes;
                                entry.inspection = Some(inspection);
                                entry.status = Status::Complete;
                                if let Some(value) = entry.hash(self.algorithm).map(str::to_owned) {
                                    self.history.push(HistoryItem::Hash(
                                        entry.path.clone(),
                                        self.algorithm,
                                        value,
                                    ));
                                }
                            }
                            Err(error) => entry.status = Status::Failed(error.to_string()),
                        }
                    }
                }
                WorkerMessage::Manifest(path, results) => {
                    let matched =
                        !results.is_empty() && results.iter().all(ManifestResult::matches);
                    self.history.push(HistoryItem::Verification(
                        format!("Manifest: {}", file_name(&path)),
                        matched,
                    ));
                    self.manifest = Some(path);
                    self.manifest_results = results;
                    self.manifest_working = false;
                }
            }
            ctx.request_repaint();
        }
    }

    fn remove_selected(&mut self) {
        let inspected_removed = self.inspected.is_some_and(|id| {
            self.files
                .iter()
                .any(|entry| entry.id == id && entry.selected)
        });
        for entry in self.files.iter().filter(|entry| entry.selected) {
            entry.cancel.store(true, Ordering::Relaxed);
        }
        self.files.retain(|entry| !entry.selected);
        if inspected_removed {
            self.inspected = self.files.first().map(|entry| entry.id);
        }
    }

    fn rehash_selected(&mut self, ctx: &egui::Context) {
        for entry in self
            .files
            .iter_mut()
            .filter(|entry| entry.selected && !matches!(entry.status, Status::Hashing))
        {
            entry.status = Status::Hashing;
            entry.progress = 0.0;
            entry.hashes.clear();
            entry.inspection = None;
            spawn_hash(
                entry.id,
                entry.path.clone(),
                entry.size,
                entry.cancel.clone(),
                self.tx.clone(),
                ctx.clone(),
            );
        }
    }

    fn inspected(&self) -> Option<&FileEntry> {
        self.inspected
            .and_then(|id| self.files.iter().find(|entry| entry.id == id))
    }

    fn copy(ctx: &egui::Context, text: String) {
        ctx.output_mut(|output| output.commands.push(egui::OutputCommand::CopyText(text)));
    }

    fn export(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export hash report")
            .set_file_name("hasher-report.txt")
            .add_filter("Text report", &["txt", "log"])
            .save_file()
        else {
            return;
        };
        let mut report = String::from("HASHER REPORT\n\n");
        for entry in &self.files {
            report.push_str(&format!(
                "File: {}\nSize: {}\n",
                entry.path.display(),
                format_bytes(entry.size)
            ));
            for hash in &entry.hashes {
                report.push_str(&format!("{}: {}\n", hash.algorithm, hash.value));
            }
            report.push('\n');
        }
        self.notify(match fs::write(&path, report) {
            Ok(()) => format!("Report saved to {}", path.display()),
            Err(error) => format!("Could not save report: {error}"),
        });
    }

    fn open_manifest(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.manifest_working = true;
        self.manifest_results.clear();
        self.manifest = Some(path.clone());
        let tx = self.tx.clone();
        let repaint = ctx.clone();
        let base = self.manifest_base.clone().unwrap_or_else(|| {
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        });
        std::thread::spawn(move || {
            let mut results = Vec::new();
            match read_manifest(&path) {
                Ok(entries) => {
                    for item in entries {
                        let target = if item.path.is_absolute() {
                            item.path.clone()
                        } else {
                            base.join(&item.path)
                        };
                        let (computed, error) = match hash_file_with_progress(&target, |_| true) {
                            Ok(hashes) => (
                                hashes
                                    .into_iter()
                                    .find(|hash| hash.algorithm == item.hash.algorithm)
                                    .map(|hash| hash.value),
                                None,
                            ),
                            Err(error) => (None, Some(error.to_string())),
                        };
                        results.push(ManifestResult {
                            path: item.path,
                            algorithm: item.hash.algorithm,
                            expected: item.hash.value,
                            computed,
                            error,
                        });
                    }
                }
                Err(error) => results.push(ManifestResult {
                    path: path.clone(),
                    algorithm: Algorithm::Sha256,
                    expected: String::new(),
                    computed: None,
                    error: Some(error.to_string()),
                }),
            }
            let _ = tx.send(WorkerMessage::Manifest(path, results));
            repaint.request_repaint();
        });
    }

    /// Writes a GNU/BSD/SFV manifest like `hasher-cli folder`, with paths relative to its folder.
    fn export_manifest(&mut self, format: ManifestFormat) {
        let (default_name, filter, extensions) = match format {
            ManifestFormat::Gnu => (
                "SHA256SUMS",
                "GNU checksum manifest",
                &["txt", "sha256"][..],
            ),
            ManifestFormat::Bsd => (
                "checksums.bsd",
                "BSD checksum manifest",
                &["bsd", "txt"][..],
            ),
            ManifestFormat::Sfv => ("checksums.sfv", "SFV manifest", &["sfv"][..]),
        };
        let Some(output) = rfd::FileDialog::new()
            .set_title("Export checksum manifest")
            .set_file_name(default_name)
            .add_filter(filter, extensions)
            .save_file()
        else {
            return;
        };
        let algorithm = if format == ManifestFormat::Sfv {
            Algorithm::Crc32
        } else {
            self.algorithm
        };
        let root = output.parent().unwrap_or_else(|| Path::new("."));
        let mut skipped = 0;
        let mut entries = Vec::new();
        for entry in &self.files {
            // EWF/raw-set hashes cover the logical media, which a manifest check can't reproduce.
            let logical = is_ewf_path(&entry.path) || is_raw_segment_path(&entry.path);
            let hash = entry.hashes.iter().find(|hash| hash.algorithm == algorithm);
            match hash {
                Some(hash) if !logical && entry.path != output => entries.push(ManifestEntry {
                    path: entry
                        .path
                        .strip_prefix(root)
                        .map(PathBuf::from)
                        .unwrap_or_else(|_| entry.path.clone()),
                    hash: hash.clone(),
                }),
                _ => skipped += 1,
            }
        }
        if entries.is_empty() {
            self.notify("No completed files to put in a manifest");
            return;
        }
        let written = format_manifest(&entries, format)
            .and_then(|text| fs::write(&output, text).map_err(Into::into));
        self.notify(match written {
            Ok(()) if skipped > 0 => format!(
                "Manifest saved to {} ({skipped} unfinished or forensic-image item(s) left out)",
                output.display()
            ),
            Ok(()) => format!("Manifest saved to {}", output.display()),
            Err(error) => format!("Could not save manifest: {error:#}"),
        });
    }

    fn load_hash_list(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Read hashes from a text or log file")
            .add_filter("Text or log", &["txt", "log"])
            .pick_file()
        else {
            return;
        };
        match read_hash_list(&path) {
            Ok(found) => {
                if found.is_empty() {
                    self.notify(format!("No hashes found in {}", file_name(&path)));
                }
                self.hash_list = found;
                self.hash_list_path = Some(path);
            }
            Err(error) => self.notify(format!("Could not read hashes: {error:#}")),
        }
    }

    /// Runs `build_report`, records the outcome in history, and returns Some(matched).
    fn compare(&mut self, expected: &str, hashes: &[HashResult], label: String) -> Option<bool> {
        let report = build_report(expected, hashes);
        let matched = match report.outcome {
            VerifyOutcome::Match => Some(true),
            VerifyOutcome::Mismatch => Some(false),
            VerifyOutcome::Invalid => None,
        };
        match matched {
            Some(matched) => self.history.push(HistoryItem::Verification(label, matched)),
            None => self.notify(report.note),
        }
        matched
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let typing = ctx.egui_wants_keyboard_input();
        let (open, delete) = ctx.input(|input| {
            (
                input.modifiers.command && input.key_pressed(egui::Key::O),
                !typing
                    && (input.key_pressed(egui::Key::Delete)
                        || input.key_pressed(egui::Key::Backspace)),
            )
        });
        if open {
            self.page = Page::Files;
            self.pick_files(ctx);
        }
        if delete && self.page == Page::Files {
            self.remove_selected();
        }
    }

    fn toast(&mut self, ctx: &egui::Context) {
        let Some((message, shown)) = &self.notice else {
            return;
        };
        let elapsed = shown.elapsed();
        if elapsed >= NOTICE_DURATION {
            self.notice = None;
            return;
        }
        let message = message.clone();
        let mut dismiss = false;
        egui::Area::new(egui::Id::unique("notice"))
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -20.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(card_fill(self.dark))
                    .stroke(border(self.dark))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(14, 8))
                    .shadow(ui.visuals().popup_shadow)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(message);
                            dismiss = ui.small_button("Dismiss").clicked();
                        });
                    });
            });
        if dismiss {
            self.notice = None;
        } else {
            ctx.request_repaint_after(NOTICE_DURATION - elapsed);
        }
    }

    fn sidebar(&mut self, root: &mut egui::Ui, ctx: &egui::Context) {
        egui::Panel::left("navigation")
            .resizable(false)
            .exact_size(SIDEBAR_WIDTH)
            .frame(panel_frame(self.dark, 8))
            .show(root, |ui| {
                ui.add_space(2.0);
                nav(ui, &mut self.page, Page::Files, "Hash files");
                nav(ui, &mut self.page, Page::Text, "Hash text");
                nav(ui, &mut self.page, Page::Verify, "Verify");
                nav(ui, &mut self.page, Page::History, "History");
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Theme").small().weak());
                        if ui.selectable_label(!self.dark, "Light").clicked() {
                            self.dark = false;
                            apply_theme(ctx, false);
                        }
                        if ui.selectable_label(self.dark, "Dark").clicked() {
                            self.dark = true;
                            apply_theme(ctx, true);
                        }
                    });
                    ui.separator();
                });
            });
    }

    fn header(&mut self, root: &mut egui::Ui) {
        egui::Panel::top("header")
            .exact_size(48.0)
            .frame(panel_frame(self.dark, 12))
            .show(root, |ui| {
                ui.horizontal_centered(|ui| {
                    if let Some(logo) = &self.logo {
                        ui.image((logo.id(), Vec2::splat(22.0)));
                    }
                    ui.label(RichText::new("Hasher").size(16.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                                .small()
                                .weak(),
                        );
                    });
                });
            });
    }

    fn inspector(&mut self, root: &mut egui::Ui, ctx: &egui::Context) {
        if self.page != Page::Files {
            return;
        }
        egui::Panel::right("inspector")
            .resizable(false)
            .exact_size(360.0)
            .frame(panel_frame(self.dark, 18))
            .show(root, |ui| {
                let Some(entry) = self.inspected() else {
                    ui.centered_and_justified(|ui| {
                        ui.label(RichText::new("Select a file to see its details").weak());
                    });
                    return;
                };
                let algorithm = self.algorithm;
                let path = entry.path.clone();
                let size = entry.size;
                let hash = entry.hash(algorithm).map(str::to_owned);
                let (box_text, box_color) = match &entry.status {
                    Status::Hashing => (
                        format!("Hashing… {:.0}%", entry.progress * 100.0),
                        ui.visuals().weak_text_color(),
                    ),
                    Status::Failed(error) => (format!("Could not hash: {error}"), RED),
                    Status::Complete => (
                        hash.clone().unwrap_or_default(),
                        ui.visuals().strong_text_color(),
                    ),
                };
                let hashes = entry.hashes.clone();
                let inspection = entry.inspection.clone();
                let metadata = path.metadata().ok();
                let modified = metadata
                    .as_ref()
                    .and_then(|metadata| metadata.modified().ok())
                    .map(relative_time)
                    .unwrap_or_else(|| "Unavailable".into());
                let access = if metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.permissions().readonly())
                {
                    "Read-only"
                } else {
                    "Read and write"
                };
                ui.horizontal(|ui| {
                    file_badge(ui, 38.0);
                    ui.vertical(|ui| {
                        ui.add(
                            egui::Label::new(RichText::new(file_name(&path)).size(15.0).strong())
                                .truncate(),
                        )
                        .on_hover_text(path.display().to_string());
                        ui.label(RichText::new(format_bytes(size)).small().weak());
                    });
                });
                ui.add_space(10.0);
                Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .stroke(border(self.dark))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.set_min_height(84.0);
                        ui.label(RichText::new(algorithm.to_string()).small().weak().strong());
                        ui.add_space(2.0);
                        ui.label(RichText::new(box_text).monospace().color(box_color));
                    });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
                    if ui
                        .add_enabled(
                            hash.is_some(),
                            egui::Button::new(RichText::new("Copy hash").color(Color32::WHITE))
                                .fill(BLUE)
                                .min_size(Vec2::new(width, 36.0)),
                        )
                        .clicked()
                    {
                        Self::copy(ctx, hash.clone().unwrap_or_default());
                        self.notify(format!("{algorithm} copied to clipboard"));
                    }
                    if ui
                        .add_enabled(
                            !hashes.is_empty(),
                            egui::Button::new("Copy all").min_size(Vec2::new(width, 36.0)),
                        )
                        .on_hover_text("Copy every computed hash")
                        .clicked()
                    {
                        Self::copy(ctx, format_results(&hashes));
                        self.notify("All hashes copied to clipboard");
                    }
                });
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("inspector_details")
                    .show(ui, |ui| {
                        detail(ui, "Path", &path.display().to_string());
                        detail(ui, "Modified", &modified);
                        if let Some(info) = inspection.as_ref() {
                            detail(ui, "Type", &info.kind.to_string());
                        }
                        detail(ui, "Access", access);
                        detail(ui, "Size", &format_bytes(size));
                        if let Some(info) = inspection.as_ref() {
                            detail(ui, "Segments", &info.segment_count.to_string());
                            if !info.note.is_empty() {
                                ui.label(RichText::new(&info.note).small().weak());
                            }
                            digest_list(
                                ui,
                                "Embedded acquisition digests",
                                &info.embedded_hashes,
                                &hashes,
                            );
                            digest_list(
                                ui,
                                "Sidecar hashes (.txt/.log)",
                                &info.sidecar_hashes,
                                &hashes,
                            );
                            if let Some(ewf) = &info.ewf {
                                ui.add_space(6.0);
                                detail(ui, "Media size", &format_bytes(ewf.media_size));
                                detail(ui, "Chunk size", &format_bytes(ewf.chunk_size));
                                detail(ui, "Chunks", &ewf.chunk_count.to_string());
                                detail(
                                    ui,
                                    "Read errors",
                                    &format!(
                                        "{} acquisition error range(s)",
                                        ewf.acquisition_errors.len()
                                    ),
                                );
                                for (name, value) in &ewf.metadata {
                                    detail(ui, name, value);
                                }
                            }
                        }
                        if !hashes.is_empty() {
                            ui.add_space(8.0);
                            egui::CollapsingHeader::new("All hashes")
                                .default_open(true)
                                .show(ui, |ui| {
                                    for result in hashes {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .selectable_label(
                                                    result.algorithm == self.algorithm,
                                                    RichText::new(result.algorithm.to_string())
                                                        .small()
                                                        .strong(),
                                                )
                                                .on_hover_text("Show this algorithm everywhere")
                                                .clicked()
                                            {
                                                self.algorithm = result.algorithm;
                                            }
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui.small_button("Copy").clicked() {
                                                        Self::copy(ctx, result.value.clone());
                                                    }
                                                },
                                            );
                                        });
                                        ui.label(
                                            RichText::new(result.value).monospace().small().weak(),
                                        );
                                        ui.add_space(4.0);
                                    }
                                });
                        }
                    });
            });
    }

    fn files_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let any_selected = self.files.iter().any(|entry| entry.selected);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("+  Add files").color(Color32::WHITE))
                        .fill(BLUE)
                        .min_size(Vec2::new(104.0, 36.0)),
                )
                .on_hover_text(format!("{SHORTCUT_PREFIX}O"))
                .clicked()
            {
                self.pick_files(ctx);
            }
            if ui.button("Add folder").clicked()
                && let Some(folder) = rfd::FileDialog::new().set_title("Add folder").pick_folder()
            {
                self.add_paths([folder], ctx);
            }
            if ui
                .add_enabled(any_selected, egui::Button::new("Remove"))
                .on_hover_text("Remove the ticked files (Delete)")
                .clicked()
            {
                self.remove_selected();
            }
            if ui
                .add_enabled(any_selected, egui::Button::new("Re-hash"))
                .on_hover_text("Read the ticked files again, e.g. after they changed on disk")
                .clicked()
            {
                self.rehash_selected(ctx);
            }
            ui.separator();
            ui.label(RichText::new("Algorithm").weak());
            algorithm_picker(ui, &mut self.algorithm);
            let algorithm = self.algorithm;
            ui.menu_button("Export", |ui| {
                if ui.button("Hash report (.txt/.log)…").clicked() {
                    ui.close();
                    self.export();
                }
                ui.separator();
                ui.label(RichText::new("Checksum manifest").small().weak());
                for (label, format) in [
                    (
                        format!("GNU / SHA256SUMS ({algorithm})…"),
                        ManifestFormat::Gnu,
                    ),
                    (format!("BSD ({algorithm})…"), ManifestFormat::Bsd),
                    ("SFV (CRC32)…".to_owned(), ManifestFormat::Sfv),
                ] {
                    if ui.button(label).clicked() {
                        ui.close();
                        self.export_manifest(format);
                    }
                }
            });
        });
        ui.add_space(12.0);
        let algorithm = self.algorithm;
        // Leave room for the status line under the table.
        let table_height = (ui.available_height() - 44.0).max(180.0);
        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.set_height(table_height);
                table_header(ui, &mut self.files, &mut self.column_ratios, algorithm);
                ui.separator();
                let column_ratios = self.column_ratios;
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        if self.files.is_empty() {
                            empty_state(
                                ui,
                                "Drop files or folders here",
                                &format!(
                                    "Or use Add files ({SHORTCUT_PREFIX}O) or Add folder. Every algorithm is computed in one pass."
                                ),
                            );
                        } else {
                            let mut inspect = None;
                            for entry in &mut self.files {
                                if file_row(
                                    ui,
                                    entry,
                                    self.inspected == Some(entry.id),
                                    column_ratios,
                                    algorithm,
                                ) {
                                    inspect = Some(entry.id);
                                }
                            }
                            if let Some(id) = inspect {
                                self.inspected = Some(id);
                            }
                        }
                    });
            });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let selected = self.files.iter().filter(|entry| entry.selected).count();
            let summary = if selected > 0 {
                format!("{selected} of {} files ticked", self.files.len())
            } else {
                format!("{} file(s)", self.files.len())
            };
            ui.label(RichText::new(summary).weak());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let active = self
                    .files
                    .iter()
                    .filter(|entry| matches!(entry.status, Status::Hashing))
                    .count();
                let failed = self
                    .files
                    .iter()
                    .filter(|entry| matches!(entry.status, Status::Failed(_)))
                    .count();
                if active > 0 {
                    status_cell(ui, 170.0, &format!("Hashing {active} file(s)"), CYAN);
                } else if failed > 0 {
                    status_cell(ui, 170.0, &format!("{failed} file(s) failed"), RED);
                } else if !self.files.is_empty() {
                    status_cell(ui, 170.0, "All files hashed", GREEN);
                }
            });
        });
    }

    fn verify_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.set_min_width(ui.available_width());
        ui.heading("Verify checksums");
        ui.label(
            RichText::new("Compare one file directly or validate an entire checksum manifest.")
                .weak(),
        );
        ui.add_space(14.0);

        let selected = self.inspected().map(|entry| {
            let status = match &entry.status {
                Status::Hashing => format!("Hashing… {:.0}%", entry.progress * 100.0),
                Status::Complete => "Ready to compare".to_owned(),
                Status::Failed(error) => format!("Could not hash: {error}"),
            };
            (
                file_name(&entry.path),
                entry.path.display().to_string(),
                entry.size,
                status,
                entry.hashes.clone(),
            )
        });

        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("DIRECT COMPARISON").small().weak().strong());
                        ui.label(RichText::new("Compare a file").strong().size(16.0));
                    });
                    let mut choose = false;
                    let mut pick = None;
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        choose = ui.button("Choose file…").clicked();
                        let current = selected
                            .as_ref()
                            .map_or("Pick from queue".to_owned(), |item| item.0.clone());
                        egui::ComboBox::from_id_salt("verify_file")
                            .selected_text(current)
                            .width(220.0)
                            .show_ui(ui, |ui| {
                                if self.files.is_empty() {
                                    ui.label(RichText::new("The queue is empty").weak());
                                }
                                for entry in &self.files {
                                    if ui
                                        .selectable_label(
                                            self.inspected == Some(entry.id),
                                            file_name(&entry.path),
                                        )
                                        .clicked()
                                    {
                                        pick = Some(entry.id);
                                    }
                                }
                            });
                    });
                    if let Some(id) = pick {
                        self.inspected = Some(id);
                        self.verification = None;
                    }
                    if choose
                        && let Some(path) =
                            rfd::FileDialog::new().set_title("Choose a file").pick_file()
                    {
                        self.add_and_inspect(path, ctx);
                    }
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);

                let available = ui.available_width();
                let left_width = (available * 0.34).clamp(260.0, 430.0);
                let right_width = (available - left_width - 26.0).max(320.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_width, 168.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_width(left_width);
                            if let Some((name, path, size, status, _)) = &selected {
                                ui.horizontal(|ui| {
                                    file_badge(ui, 38.0);
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(name).strong().size(16.0));
                                        ui.label(RichText::new(format_bytes(*size)).small().weak());
                                    });
                                });
                                ui.add_space(12.0);
                                detail(ui, "Status", status);
                                ui.add_space(2.0);
                                ui.label(RichText::new("Path").small().weak());
                                ui.add(
                                    egui::Label::new(RichText::new(path).small())
                                        .truncate()
                                        .sense(Sense::hover()),
                                )
                                .on_hover_text(path);
                            } else {
                                ui.allocate_ui_with_layout(
                                    Vec2::new(left_width, 132.0),
                                    Layout::centered_and_justified(egui::Direction::TopDown),
                                    |ui| {
                                        ui.label(
                                            RichText::new(
                                                "Choose a file, pick one from the queue, or drop one here",
                                            )
                                            .weak(),
                                        );
                                    },
                                );
                            }
                        },
                    );
                    ui.add_space(6.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(right_width, 168.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_width(right_width);
                            ui.label(RichText::new("Expected checksum").strong());
                            ui.label(
                                RichText::new(
                                    "Paste an ADLER32, CRC32, MD5, SHA-1, SHA-256, SHA-512, or BLAKE3 value.",
                                )
                                .small()
                                .weak(),
                            );
                            ui.add_space(8.0);
                            let can_verify = selected
                                .as_ref()
                                .is_some_and(|(_, _, _, _, hashes)| !hashes.is_empty());
                            let (verify_clicked, edited) =
                                checksum_input(ui, &mut self.checksum, "Verify checksum", can_verify);
                            if edited {
                                self.verification = None;
                            }
                            if verify_clicked && let Some((name, _, _, _, hashes)) = &selected {
                                let expected = self.checksum.clone();
                                self.verification =
                                    self.compare(&expected, hashes, format!("Checksum: {name}"));
                            }
                            ui.horizontal(|ui| {
                                if ui
                                    .small_button("Read hashes from .txt/.log…")
                                    .clicked()
                                {
                                    self.load_hash_list();
                                }
                                detected_hint(ui, &self.checksum);
                            });
                            ui.add_space(6.0);
                            verification_banner(ui, self.verification, can_verify, self.dark);
                        },
                    );
                });
            });

        if let Some(path) = self.hash_list_path.clone() {
            ui.add_space(14.0);
            Frame::new()
                .fill(card_fill(self.dark))
                .stroke(border(self.dark))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("HASHES FOUND IN").small().weak().strong());
                        ui.label(RichText::new(file_name(&path)).strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Close").clicked() {
                                self.hash_list.clear();
                                self.hash_list_path = None;
                            }
                        });
                    });
                    ui.separator();
                    if self.hash_list.is_empty() {
                        ui.label(RichText::new("No supported hash values were found.").weak());
                    }
                    ScrollArea::vertical()
                        .id_salt("hash_list")
                        .max_height(180.0)
                        .show(ui, |ui| {
                            for result in &self.hash_list {
                                ui.horizontal(|ui| {
                                    if ui.small_button("Use").clicked() {
                                        self.checksum =
                                            format!("{}: {}", result.algorithm, result.value);
                                        self.verification = None;
                                    }
                                    if ui.small_button("Copy").clicked() {
                                        Self::copy(ctx, result.value.clone());
                                    }
                                    ui.add_sized(
                                        [72.0, 18.0],
                                        egui::Label::new(
                                            RichText::new(result.algorithm.to_string())
                                                .small()
                                                .strong(),
                                        ),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&result.value).monospace().small(),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&result.value);
                                });
                            }
                        });
                });
        }

        ui.add_space(14.0);
        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("MANIFEST VERIFICATION")
                                .small()
                                .weak()
                                .strong(),
                        );
                        ui.label(RichText::new("Check a list of files").strong().size(16.0));
                        ui.label(
                            RichText::new("GNU, BSD, SHA256SUMS, and SFV formats are supported.")
                                .small()
                                .weak(),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !self.manifest_working,
                                egui::Button::new(
                                    RichText::new("Check manifest…").color(Color32::WHITE),
                                )
                                .fill(BLUE)
                                .min_size(Vec2::new(140.0, 36.0)),
                            )
                            .clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .set_title("Open checksum manifest")
                                .pick_file()
                        {
                            self.open_manifest(path, ctx);
                        }
                        if self.manifest_base.is_some() && ui.button("Reset base").clicked() {
                            self.manifest_base = None;
                        }
                        if ui
                            .button("Base folder…")
                            .on_hover_text(
                                "Resolve relative manifest entries from this folder instead of the manifest's folder",
                            )
                            .clicked()
                            && let Some(folder) = rfd::FileDialog::new()
                                .set_title("Base folder for relative entries")
                                .pick_folder()
                        {
                            self.manifest_base = Some(folder);
                        }
                    });
                });
                if let Some(base) = &self.manifest_base {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Base folder").small().weak());
                        ui.add(
                            egui::Label::new(RichText::new(base.display().to_string()).small())
                                .truncate(),
                        )
                        .on_hover_text(base.display().to_string());
                    });
                }
                ui.add_space(10.0);
                ui.separator();

                if let Some(path) = &self.manifest {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Manifest").small().weak());
                        ui.add(
                            egui::Label::new(RichText::new(path.display().to_string()).small())
                                .truncate(),
                        )
                        .on_hover_text(path.display().to_string());
                    });
                }

                if self.manifest_working {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 160.0),
                        Layout::centered_and_justified(egui::Direction::TopDown),
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label("Checking files in the background…");
                            });
                        },
                    );
                } else if self.manifest_results.is_empty() {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 160.0),
                        Layout::centered_and_justified(egui::Direction::TopDown),
                        |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("No manifest checked yet").strong());
                                ui.label(
                                    RichText::new(
                                        "Choose or drop a checksum manifest to verify every listed file.",
                                    )
                                    .weak(),
                                );
                            });
                        },
                    );
                } else {
                    ui.add_space(6.0);
                    manifest_header(ui);
                    ui.separator();
                    ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        for result in &self.manifest_results {
                            manifest_row(ui, result);
                            ui.separator();
                        }
                    });
                    ui.add_space(6.0);
                    let matches = self
                        .manifest_results
                        .iter()
                        .filter(|result| result.matches())
                        .count();
                    let failures = self.manifest_results.len() - matches;
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{matches} of {} file(s) match",
                                self.manifest_results.len()
                            ))
                            .small()
                            .weak(),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if failures == 0 {
                                status_cell(ui, 170.0, "All files match", GREEN);
                            } else {
                                status_cell(ui, 170.0, &format!("{failures} need attention"), RED);
                            }
                        });
                    });
                }
            });
    }

    fn text_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.set_min_width(ui.available_width());
        ui.heading("Hash text");
        ui.label(
            RichText::new(
                "Hashes the exact UTF-8 text. Nothing is trimmed and no newline is added.",
            )
            .weak(),
        );
        ui.add_space(14.0);
        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let edited = ui
                    .add(
                        egui::TextEdit::multiline(&mut self.text)
                            .font(TextStyle::Monospace)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY)
                            .hint_text("Type or paste text"),
                    )
                    .changed();
                if edited {
                    self.text_hashes = hash_bytes(self.text.as_bytes());
                    self.text_verification = None;
                }
                ui.label(
                    RichText::new(format!(
                        "{} character(s) · {} byte(s)",
                        self.text.chars().count(),
                        self.text.len()
                    ))
                    .small()
                    .weak(),
                );
                ui.add_space(8.0);
                for (index, result) in self.text_hashes.iter().enumerate() {
                    let current = result.algorithm == self.algorithm;
                    Frame::new()
                        .fill(if current {
                            BLUE.linear_multiply(0.10)
                        } else if index % 2 == 0 {
                            ui.visuals().faint_bg_color.linear_multiply(0.5)
                        } else {
                            Color32::TRANSPARENT
                        })
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [72.0, 26.0],
                                    egui::Label::new(
                                        RichText::new(result.algorithm.to_string())
                                            .small()
                                            .strong(),
                                    ),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Copy").clicked() {
                                        Self::copy(ctx, result.value.clone());
                                    }
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&result.value).monospace().small(),
                                        )
                                        .truncate()
                                        .halign(Align::Min),
                                    )
                                    .on_hover_text(&result.value);
                                });
                            });
                        });
                }
            });
        ui.add_space(14.0);
        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("Expected checksum").strong());
                ui.add_space(6.0);
                let (clicked, edited) =
                    checksum_input(ui, &mut self.text_expected, "Verify text", true);
                if edited {
                    self.text_verification = None;
                }
                detected_hint(ui, &self.text_expected);
                if clicked {
                    let expected = self.text_expected.clone();
                    let hashes = self.text_hashes.clone();
                    self.text_verification =
                        self.compare(&expected, &hashes, "Text: typed text".into());
                }
                ui.add_space(10.0);
                verification_banner(ui, self.text_verification, true, self.dark);
            });
    }

    fn history_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.heading("History");
                ui.label(RichText::new("Kept for this session only.").weak());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(!self.history.is_empty(), egui::Button::new("Clear"))
                    .clicked()
                {
                    self.history.clear();
                }
            });
        });
        ui.add_space(14.0);
        Frame::new()
            .fill(card_fill(self.dark))
            .stroke(border(self.dark))
            .corner_radius(CornerRadius::same(8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                history_header(ui);
                ui.separator();
                if self.history.is_empty() {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), 220.0),
                        Layout::centered_and_justified(egui::Direction::TopDown),
                        |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new("No completed work yet").strong());
                                ui.label(
                                    RichText::new(
                                        "Finished hashes and checksum comparisons appear here.",
                                    )
                                    .weak(),
                                );
                            });
                        },
                    );
                } else {
                    let mut copied = None;
                    ScrollArea::vertical()
                        .max_height((ui.available_height() - 30.0).max(160.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for (index, item) in self.history.iter().rev().enumerate() {
                                if let Some(value) = history_row(ui, item, index, self.dark) {
                                    copied = Some(value);
                                }
                                ui.separator();
                            }
                        });
                    if let Some(value) = copied {
                        Self::copy(ctx, value);
                        self.notify("Hash copied to clipboard");
                    }
                }
            });
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("{} history item(s)", self.history.len()))
                .small()
                .weak(),
        );
    }
}

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        self.ensure_logo(&ctx);
        self.poll(&ctx);
        let mut dropped = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect::<Vec<_>>()
        });
        if self.page == Page::Verify && dropped.len() == 1 && dropped[0].is_file() {
            // On Verify a dropped manifest is checked; any other file becomes the comparison target.
            let path = dropped.remove(0);
            if looks_like_manifest(&path) {
                self.open_manifest(path, &ctx);
            } else {
                self.add_and_inspect(path, &ctx);
            }
        } else if !dropped.is_empty() {
            self.page = Page::Files;
            self.add_paths(dropped, &ctx);
        }
        self.shortcuts(&ctx);
        self.header(root);
        self.sidebar(root, &ctx);
        self.inspector(root, &ctx);
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(base_fill(self.dark))
                    .inner_margin(Margin::same(16)),
            )
            .show(root, |ui| match self.page {
                Page::Files => self.files_page(ui, &ctx),
                Page::History => self.history_page(ui, &ctx),
                Page::Text | Page::Verify => {
                    ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                        if self.page == Page::Text {
                            self.text_page(ui, &ctx);
                        } else {
                            self.verify_page(ui, &ctx);
                        }
                    });
                }
            });
        self.toast(&ctx);
        drop_overlay(&ctx, self.page);
        if self
            .files
            .iter()
            .any(|entry| matches!(entry.status, Status::Hashing))
            || self.manifest_working
        {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(
            storage,
            eframe::APP_KEY,
            &Saved {
                dark: self.dark,
                algorithm: self.algorithm,
                columns: self.column_ratios,
            },
        );
    }
}

#[cfg(target_os = "macos")]
const SHORTCUT_PREFIX: &str = "Cmd+";
#[cfg(not(target_os = "macos"))]
const SHORTCUT_PREFIX: &str = "Ctrl+";

fn spawn_hash(
    id: u64,
    path: PathBuf,
    total: u64,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
    ctx: egui::Context,
) {
    std::thread::spawn(move || {
        let progress = |done| {
            let connected = tx.send(WorkerMessage::Progress(id, done, total)).is_ok();
            ctx.request_repaint();
            // Returning false stops the hasher; set when the file is removed from the queue.
            connected && !cancel.load(Ordering::Relaxed)
        };
        let result = if is_ewf_path(&path) {
            hash_ewf_media_with_progress(&path, progress)
                .map(|analysis| (analysis.results, analysis.inspection))
        } else if is_raw_segment_path(&path) {
            hash_raw_media_with_progress(&path, progress)
                .map(|analysis| (analysis.results, analysis.inspection))
        } else {
            hash_file_with_progress(&path, progress)
                .and_then(|hashes| inspect_file(&path).map(|info| (hashes, info)))
        };
        let _ = tx.send(WorkerMessage::Finished(id, result));
        ctx.request_repaint();
    });
}

fn nav(ui: &mut egui::Ui, page: &mut Page, target: Page, label: &str) {
    let selected = *page == target;
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), Sense::click());
    let visuals = ui.visuals();
    let fill = if selected {
        BLUE
    } else if response.hovered() {
        visuals.widgets.hovered.bg_fill
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
    let color = if selected {
        Color32::WHITE
    } else {
        visuals.text_color()
    };
    let icon_center = egui::pos2(rect.left() + 18.0, rect.center().y);
    match target {
        Page::Files => {
            let icon = egui::Rect::from_center_size(icon_center, Vec2::new(11.0, 15.0));
            ui.painter().rect_filled(icon, CornerRadius::same(2), color);
        }
        Page::Text => {
            let stroke = Stroke::new(1.5, color);
            for (dy, width) in [(-5.0, 12.0), (0.0, 12.0), (5.0, 7.0)] {
                ui.painter().line_segment(
                    [
                        icon_center + egui::vec2(-6.0, dy),
                        icon_center + egui::vec2(width - 6.0, dy),
                    ],
                    stroke,
                );
            }
        }
        Page::Verify => {
            ui.painter()
                .circle_stroke(icon_center, 7.0, Stroke::new(1.5, color));
            ui.painter().line_segment(
                [
                    icon_center + egui::vec2(-3.0, 0.0),
                    icon_center + egui::vec2(-0.5, 3.0),
                ],
                Stroke::new(1.5, color),
            );
            ui.painter().line_segment(
                [
                    icon_center + egui::vec2(-0.5, 3.0),
                    icon_center + egui::vec2(4.0, -3.0),
                ],
                Stroke::new(1.5, color),
            );
        }
        Page::History => {
            ui.painter()
                .circle_stroke(icon_center, 7.0, Stroke::new(1.5, color));
            ui.painter().line_segment(
                [icon_center, icon_center + egui::vec2(0.0, -4.0)],
                Stroke::new(1.5, color),
            );
            ui.painter().line_segment(
                [icon_center, icon_center + egui::vec2(3.5, 2.0)],
                Stroke::new(1.5, color),
            );
        }
    }
    ui.painter().text(
        egui::pos2(rect.left() + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::new(14.0, FontFamily::Proportional),
        color,
    );
    if response.clicked() {
        *page = target;
    }
}

fn table_header(
    ui: &mut egui::Ui,
    files: &mut [FileEntry],
    column_ratios: &mut [f32; 4],
    algorithm: Algorithm,
) {
    let available = ui.available_width();
    let usable = table_usable_width(available);
    let widths = table_widths(available, *column_ratios);
    let auto_widths = content_widths(ui, files, algorithm);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let mut all_selected = !files.is_empty() && files.iter().all(|entry| entry.selected);
        if ui
            .add_sized(
                [SELECT_COLUMN_WIDTH, ROW_HEIGHT],
                egui::Checkbox::without_text(&mut all_selected),
            )
            .on_hover_text("Tick all")
            .changed()
        {
            for entry in files {
                entry.selected = all_selected;
            }
        }
        let hash_title = format!("{algorithm} hash");
        for (index, (width, title)) in widths
            .into_iter()
            .zip(["File", "Size", hash_title.as_str(), "Status"])
            .enumerate()
        {
            label_cell(ui, width, RichText::new(title).small().strong().weak());
            if index < 3 {
                column_resize_handle(ui, index, column_ratios, usable, auto_widths[index]);
            }
        }
    });
}

fn file_row(
    ui: &mut egui::Ui,
    entry: &mut FileEntry,
    inspected: bool,
    column_ratios: [f32; 4],
    algorithm: Algorithm,
) -> bool {
    let widths = table_widths(ui.available_width(), column_ratios);
    let row_rect =
        egui::Rect::from_min_size(ui.cursor().min, Vec2::new(ui.available_width(), ROW_HEIGHT));
    let hovered = ui.rect_contains_pointer(row_rect);
    let fill = if inspected {
        BLUE.linear_multiply(0.16)
    } else if entry.selected {
        BLUE.linear_multiply(0.07)
    } else if hovered {
        ui.visuals().faint_bg_color.linear_multiply(0.8)
    } else {
        Color32::TRANSPARENT
    };
    Frame::new().fill(fill).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.add_sized(
                [SELECT_COLUMN_WIDTH, ROW_HEIGHT],
                egui::Checkbox::without_text(&mut entry.selected),
            );
            for (index, width) in widths.into_iter().enumerate() {
                match index {
                    0 => file_cell(ui, width, &file_name(&entry.path))
                        .on_hover_text(entry.path.display().to_string()),
                    1 => label_cell(ui, width, RichText::new(format_bytes(entry.size)).weak()),
                    2 => match entry.hash(algorithm) {
                        Some(hash) => ui
                            .add_sized(
                                [width, ROW_HEIGHT],
                                egui::Label::new(RichText::new(hash).monospace().small())
                                    .truncate()
                                    .halign(Align::Min),
                            )
                            .on_hover_text(hash),
                        None => label_cell(ui, width, RichText::new("—").weak()),
                    },
                    3 => match &entry.status {
                        Status::Hashing => progress_cell(ui, width, entry.progress),
                        Status::Complete => status_cell(ui, width, "Complete", GREEN),
                        Status::Failed(error) => {
                            status_cell(ui, width, "Failed", RED).on_hover_text(error)
                        }
                    },
                    _ => unreachable!(),
                };
                if index < 3 {
                    ui.allocate_space(Vec2::new(RESIZE_HANDLE_WIDTH, ROW_HEIGHT));
                }
            }
        });
    });
    if inspected {
        let accent = egui::Rect::from_min_size(row_rect.min, Vec2::new(3.0, ROW_HEIGHT));
        ui.painter().rect_filled(accent, CornerRadius::ZERO, BLUE);
    }
    ui.separator();
    hovered && ui.input(|input| input.pointer.primary_clicked())
}

fn label_cell(ui: &mut egui::Ui, width: f32, text: impl Into<egui::WidgetText>) -> egui::Response {
    ui.add_sized(
        [width, ROW_HEIGHT],
        egui::Label::new(text).truncate().halign(Align::Min),
    )
}

fn file_cell(ui: &mut egui::Ui, width: f32, name: &str) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::hover());
    let color = ui.visuals().weak_text_color();
    let icon = egui::Rect::from_min_size(
        egui::pos2(rect.left(), rect.center().y - 8.5),
        Vec2::new(14.0, 17.0),
    );
    ui.painter().rect_filled(icon, CornerRadius::same(2), color);
    ui.painter().rect_filled(
        icon.shrink(1.5),
        CornerRadius::same(1),
        ui.visuals().panel_fill,
    );
    for offset in [6.0, 9.0, 12.0] {
        ui.painter().line_segment(
            [
                egui::pos2(icon.left() + 3.5, icon.top() + offset),
                egui::pos2(icon.right() - 3.5, icon.top() + offset),
            ],
            Stroke::new(1.0, color),
        );
    }
    // Clip so long names don't paint over the next column.
    ui.painter()
        .with_clip_rect(rect.shrink2(Vec2::new(4.0, 0.0)))
        .text(
            egui::pos2(rect.left() + 24.0, rect.center().y),
            Align2::LEFT_CENTER,
            name,
            FontId::new(14.0, FontFamily::Proportional),
            ui.visuals().strong_text_color(),
        );
    response
}

fn status_cell(ui: &mut egui::Ui, width: f32, label: &str, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::hover());
    let center = egui::pos2(rect.left() + 6.0, rect.center().y);
    ui.painter().circle_filled(center, 4.5, color);
    ui.painter().text(
        egui::pos2(rect.left() + 17.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::new(14.0, FontFamily::Proportional),
        ui.visuals().text_color(),
    );
    response
}

fn progress_cell(ui: &mut egui::Ui, width: f32, progress: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, ROW_HEIGHT), Sense::hover());
    let bar_width = (width - 54.0).max(24.0);
    let bar = egui::Rect::from_min_size(
        egui::pos2(rect.left(), rect.center().y - 3.0),
        Vec2::new(bar_width, 6.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(4), ui.visuals().extreme_bg_color);
    if progress > 0.0 {
        let filled = egui::Rect::from_min_max(
            bar.min,
            egui::pos2(
                bar.left() + bar.width() * progress.clamp(0.0, 1.0),
                bar.bottom(),
            ),
        );
        ui.painter()
            .rect_filled(filled, CornerRadius::same(4), CYAN);
    }
    ui.painter().text(
        egui::pos2(bar.right() + 8.0, rect.center().y),
        Align2::LEFT_CENTER,
        format!("{:.0}%", progress * 100.0),
        FontId::new(12.0, FontFamily::Proportional),
        ui.visuals().weak_text_color(),
    );
    response
}

fn table_usable_width(available: f32) -> f32 {
    (available - SELECT_COLUMN_WIDTH - RESIZE_HANDLE_WIDTH * 3.0).max(320.0)
}

fn table_widths(available: f32, ratios: [f32; 4]) -> [f32; 4] {
    let usable = table_usable_width(available);
    ratios.map(|ratio| usable * ratio)
}

fn content_widths(ui: &egui::Ui, files: &[FileEntry], algorithm: Algorithm) -> [f32; 4] {
    let font = FontId::new(14.0, FontFamily::Proportional);
    let color = ui.visuals().text_color();
    let measure = |text: &str| {
        ui.painter()
            .layout_no_wrap(text.to_owned(), font.clone(), color)
            .size()
            .x
    };
    let hash_width = ui
        .painter()
        .layout_no_wrap(
            "0".repeat(algorithm.hex_len()),
            FontId::new(12.0, FontFamily::Monospace),
            color,
        )
        .size()
        .x;
    let mut widths = [
        measure("File") + 38.0,
        measure("Size") + 24.0,
        hash_width + 16.0,
        measure("Complete") + 30.0,
    ];
    for entry in files {
        widths[0] = widths[0].max(measure(&file_name(&entry.path)) + 38.0);
        widths[1] = widths[1].max(measure(&format_bytes(entry.size)) + 24.0);
    }
    widths
}

fn column_resize_handle(
    ui: &mut egui::Ui,
    index: usize,
    ratios: &mut [f32; 4],
    usable: f32,
    auto_width: f32,
) {
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(RESIZE_HANDLE_WIDTH, ROW_HEIGHT),
        Sense::click_and_drag(),
    );
    let response = response
        .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
        .on_hover_text("Drag to resize, double-click to fit");
    let color = if response.hovered() || response.dragged() {
        BLUE
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke.color
    };
    ui.painter().line_segment(
        [
            egui::pos2(rect.center().x, rect.top() + 7.0),
            egui::pos2(rect.center().x, rect.bottom() - 7.0),
        ],
        Stroke::new(if response.hovered() { 2.0 } else { 1.0 }, color),
    );

    let requested_delta = if response.double_clicked() {
        auto_width / usable - ratios[index]
    } else if response.dragged() {
        ui.input(|input| input.pointer.delta().x) / usable
    } else {
        0.0
    };
    if requested_delta != 0.0 {
        let delta = requested_delta.clamp(
            MIN_COLUMN_RATIOS[index] - ratios[index],
            ratios[index + 1] - MIN_COLUMN_RATIOS[index + 1],
        );
        ratios[index] += delta;
        ratios[index + 1] -= delta;
    }
}

fn history_widths(available: f32) -> [f32; 5] {
    let usable = available.max(620.0);
    [
        usable * 0.30,
        usable * 0.12,
        usable * 0.38,
        usable * 0.12,
        usable * 0.08,
    ]
}

fn history_header(ui: &mut egui::Ui) {
    let widths = history_widths(ui.available_width());
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (width, title) in
            widths
                .into_iter()
                .zip(["Item", "Type", "Hash or activity", "Result", ""])
        {
            label_cell(ui, width, RichText::new(title).small().strong().weak());
        }
    });
}

fn history_row(ui: &mut egui::Ui, item: &HistoryItem, index: usize, dark: bool) -> Option<String> {
    let widths = history_widths(ui.available_width());
    let (name, kind, activity, result, color, copy_value) = match item {
        HistoryItem::Hash(path, algorithm, value) => (
            file_name(path),
            algorithm.to_string(),
            value.clone(),
            "Complete",
            GREEN,
            Some(value.clone()),
        ),
        HistoryItem::Verification(label, matched) => {
            let (kind, name) = label.split_once(": ").unwrap_or(("Check", label));
            let activity = match (kind, matched) {
                ("Manifest", true) => "Every manifest entry matched",
                ("Manifest", false) => "One or more manifest entries failed",
                _ => "Compared with an expected checksum",
            };
            (
                name.to_owned(),
                format!("{kind} check"),
                activity.to_owned(),
                if *matched { "Match" } else { "Mismatch" },
                if *matched { GREEN } else { RED },
                None,
            )
        }
    };
    let mut copy = false;
    Frame::new()
        .fill(if index.is_multiple_of(2) {
            ui.visuals()
                .faint_bg_color
                .linear_multiply(if dark { 0.35 } else { 0.55 })
        } else {
            Color32::TRANSPARENT
        })
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_sized(
                    [widths[0], 42.0],
                    egui::Label::new(RichText::new(&name).strong())
                        .truncate()
                        .halign(Align::Min),
                )
                .on_hover_text(&name);
                label_cell(ui, widths[1], kind);
                ui.add_sized(
                    [widths[2], 42.0],
                    egui::Label::new(RichText::new(&activity).monospace().small())
                        .truncate()
                        .halign(Align::Min),
                )
                .on_hover_text(&activity);
                status_cell(ui, widths[3], result, color);
                if copy_value.is_some() {
                    copy = ui
                        .add_sized(
                            [widths[4], 42.0],
                            egui::Button::new(RichText::new("Copy").color(BLUE)).frame(false),
                        )
                        .clicked();
                } else {
                    label_cell(ui, widths[4], RichText::new("—").weak());
                }
            });
        });
    if copy { copy_value } else { None }
}

fn file_badge(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect(
        rect,
        CornerRadius::same(5),
        Color32::TRANSPARENT,
        border(ui.visuals().dark_mode),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        "FILE",
        FontId::new(9.0, FontFamily::Monospace),
        ui.visuals().text_color(),
    );
}

fn verification_banner(
    ui: &mut egui::Ui,
    verification: Option<bool>,
    can_verify: bool,
    dark: bool,
) {
    let (message, color) = match verification {
        Some(true) => ("Verified — the checksums match", GREEN),
        Some(false) => ("Mismatch — do not trust this file", RED),
        None if can_verify => ("Ready — paste a checksum and press Enter", CYAN),
        None => (
            "Choose a file to compare once it has finished hashing",
            ui.visuals().weak_text_color(),
        ),
    };
    let fill = if verification.is_some() {
        color.linear_multiply(if dark { 0.13 } else { 0.10 })
    } else {
        ui.visuals().faint_bg_color.linear_multiply(0.75)
    };
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, color.linear_multiply(0.55)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(7))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_centered(|ui| {
                let (indicator, _) = ui.allocate_exact_size(Vec2::new(12.0, 28.0), Sense::hover());
                ui.painter().circle_filled(indicator.center(), 5.0, color);
                ui.label(RichText::new(message).strong());
            });
        });
}

fn manifest_widths(available: f32) -> [f32; 4] {
    let usable = available.max(480.0);
    [usable * 0.34, usable * 0.12, usable * 0.38, usable * 0.16]
}

fn manifest_header(ui: &mut egui::Ui) {
    let widths = manifest_widths(ui.available_width());
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (width, title) in
            widths
                .into_iter()
                .zip(["File", "Algorithm", "Expected checksum", "Result"])
        {
            label_cell(ui, width, RichText::new(title).small().strong().weak());
        }
    });
}

fn manifest_row(ui: &mut egui::Ui, result: &ManifestResult) {
    let widths = manifest_widths(ui.available_width());
    let matches = result.matches();
    let failed = !matches;
    Frame::new()
        .fill(if failed {
            RED.linear_multiply(0.07)
        } else {
            Color32::TRANSPARENT
        })
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_sized(
                    [widths[0], 40.0],
                    egui::Label::new(file_name(&result.path))
                        .truncate()
                        .halign(Align::Min),
                )
                .on_hover_text(result.path.display().to_string());
                label_cell(ui, widths[1], result.algorithm.to_string());
                ui.add_sized(
                    [widths[2], 40.0],
                    egui::Label::new(RichText::new(&result.expected).monospace().small())
                        .truncate()
                        .halign(Align::Min),
                )
                .on_hover_text(&result.expected);
                let (label, color) = if result.error.is_some() {
                    ("Error", RED)
                } else if matches {
                    ("Match", GREEN)
                } else {
                    ("Mismatch", RED)
                };
                let response = status_cell(ui, widths[3], label, color);
                if let Some(error) = &result.error {
                    response.on_hover_text(error);
                } else if let Some(computed) = &result.computed
                    && !matches
                {
                    response.on_hover_text(format!("Computed: {computed}"));
                }
            });
        });
}

/// Lists reference digests with their match state against the computed hashes.
fn digest_list(ui: &mut egui::Ui, title: &str, digests: &[HashResult], computed: &[HashResult]) {
    if digests.is_empty() {
        return;
    }
    ui.add_space(6.0);
    ui.label(RichText::new(title).small().strong());
    for digest in digests {
        let (status, color) = match computed.iter().find(|c| c.algorithm == digest.algorithm) {
            Some(c) if c.value.eq_ignore_ascii_case(&digest.value) => ("Match", GREEN),
            Some(_) => ("Mismatch", RED),
            None => ("Not computed", ui.visuals().weak_text_color()),
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new(digest.algorithm.to_string()).small());
            ui.label(RichText::new(status).small().strong().color(color));
        });
        ui.label(RichText::new(&digest.value).monospace().small().weak());
    }
}

fn algorithm_picker(ui: &mut egui::Ui, algorithm: &mut Algorithm) {
    egui::ComboBox::from_id_salt("algorithm")
        .selected_text(algorithm.to_string())
        .width(110.0)
        .show_ui(ui, |ui| {
            for option in Algorithm::ALL {
                ui.selectable_value(algorithm, option, option.to_string());
            }
        });
}

/// Single-line checksum field plus button; returns (submitted, edited). Enter also submits.
fn checksum_input(
    ui: &mut egui::Ui,
    value: &mut String,
    button: &str,
    enabled: bool,
) -> (bool, bool) {
    ui.horizontal(|ui| {
        let input_width = (ui.available_width() - 158.0).max(160.0);
        let field = ui.add_sized(
            [input_width, 38.0],
            egui::TextEdit::singleline(value)
                .font(TextStyle::Monospace)
                .hint_text("Paste checksum here"),
        );
        let entered = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        let clicked = ui
            .add_enabled(
                enabled,
                egui::Button::new(RichText::new(button).color(Color32::WHITE))
                    .fill(BLUE)
                    .min_size(Vec2::new(148.0, 38.0)),
            )
            .clicked();
        (clicked || (enabled && entered), field.changed())
    })
    .inner
}

fn detected_hint(ui: &mut egui::Ui, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    let text = match detect_expected_algorithm(value) {
        Some(algorithm) => format!("Looks like {algorithm}"),
        None => "Not a recognised checksum length".to_owned(),
    };
    ui.label(RichText::new(text).small().weak());
}

fn empty_state(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() / 2.0 - 30.0).max(40.0));
        ui.label(RichText::new(title).size(17.0).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(subtitle).weak());
    });
}

fn looks_like_manifest(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|metadata| metadata.len() <= MANIFEST_SNIFF_LIMIT)
        && read_manifest(path).is_ok_and(|entries| !entries.is_empty())
}

fn drop_overlay(ctx: &egui::Context, page: Page) {
    if ctx.input(|input| input.raw.hovered_files.is_empty()) {
        return;
    }
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("drop_overlay"),
    ));
    let rect = ctx.content_rect();
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::from_black_alpha(150));
    painter.rect_stroke(
        rect.shrink(16.0),
        CornerRadius::same(12),
        Stroke::new(2.0, BLUE),
        egui::StrokeKind::Inside,
    );
    let message = if page == Page::Verify {
        "Drop a manifest to check it, or a file to compare"
    } else {
        "Drop files or folders to hash them"
    };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        message,
        FontId::new(20.0, FontFamily::Proportional),
        Color32::WHITE,
    );
}

fn detail(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.add_sized(
            [84.0, 20.0],
            egui::Label::new(RichText::new(label).small().weak()).halign(Align::Min),
        );
        ui.label(value);
    });
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn relative_time(value: SystemTime) -> String {
    let Ok(elapsed) = SystemTime::now().duration_since(value) else {
        return "In the future".into();
    };
    if elapsed.as_secs() < 60 {
        "Just now".into()
    } else if elapsed.as_secs() < 60 * 60 {
        format!("{} minutes ago", elapsed.as_secs() / 60)
    } else if elapsed.as_secs() < 24 * 60 * 60 {
        format!("{} hours ago", elapsed.as_secs() / (60 * 60))
    } else {
        format!("{} days ago", elapsed.as_secs() / (24 * 60 * 60))
    }
}

fn install_font(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "JetBrains Mono".into(),
        FontData::from_static(include_bytes!("../assets/JetBrainsMono-Regular.ttf")).into(),
    );
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "JetBrains Mono".into());
    // Use the platform UI font when present; egui's bundled font stays as the fallback.
    let system_fonts: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
        ]
    } else {
        &[r"C:\Windows\Fonts\segoeui.ttf"]
    };
    if let Some(bytes) = system_fonts.iter().find_map(|path| fs::read(path).ok()) {
        fonts
            .font_data
            .insert("System UI".into(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "System UI".into());
    }
    ctx.set_fonts(fonts);
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    visuals.selection.bg_fill = BLUE;
    visuals.selection.stroke = Stroke::new(1.0, Color32::WHITE);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);
    visuals.widgets.open.corner_radius = CornerRadius::same(6);
    visuals.menu_corner_radius = CornerRadius::same(8);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.panel_fill = if dark {
        Color32::from_rgb(12, 25, 39)
    } else {
        Color32::from_rgb(248, 250, 253)
    };
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(8, 18, 29)
    } else {
        Color32::WHITE
    };
    visuals.faint_bg_color = if dark {
        Color32::from_rgb(18, 35, 52)
    } else {
        Color32::from_rgb(237, 244, 253)
    };
    ctx.set_visuals(visuals);
    ctx.all_styles_mut(|style| {
        style.text_styles.insert(
            TextStyle::Heading,
            FontId::new(20.0, FontFamily::Proportional),
        );
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
        style.text_styles.insert(
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        );
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(13.0, FontFamily::Monospace),
        );
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 8.0);
        style.spacing.interact_size.y = 36.0;
    });
}

fn card_fill(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(16, 31, 47)
    } else {
        Color32::WHITE
    }
}

fn base_fill(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(11, 25, 38)
    } else {
        Color32::from_rgb(250, 252, 255)
    }
}

fn border(dark: bool) -> Stroke {
    Stroke::new(
        1.0,
        if dark {
            Color32::from_rgb(49, 68, 88)
        } else {
            Color32::from_rgb(217, 225, 236)
        },
    )
}

fn panel_frame(dark: bool, margin: i8) -> Frame {
    Frame::new()
        .fill(card_fill(dark))
        .stroke(border(dark))
        .inner_margin(Margin::same(margin))
}

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(ICON).ok();
    let options = eframe::NativeOptions {
        viewport: {
            let viewport = egui::ViewportBuilder::default()
                .with_title("Hasher")
                .with_inner_size([1280.0, 760.0])
                .with_min_inner_size([980.0, 620.0])
                .with_drag_and_drop(true);
            if let Some(icon) = icon {
                viewport.with_icon(icon)
            } else {
                viewport
            }
        },
        ..Default::default()
    };
    eframe::run_native("Hasher", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
