//! WinZip Self-Extractor-style GUI stub (`arcmax-sfx-gui`) powered by `liminalkit`.
//!
//! Build with (GUI feature is off by default):
//! ```text
//! cargo build --profile sfx --no-default-features --features sfx-gui --bin arcmax-sfx-gui
//! ```
//!
//! Supports:
//! - Headless CLI overrides (`--info`, `--list`, `--verify`, `--silent`, `-y`, `--no-run`, `-o`, `--overwrite`, `-p`)
//! - Classic WinZip Self-Extractor single-window layout:
//!   - Title & introductory banner message
//!   - Optional license text panel with "I accept" gate
//!   - "Unzip to folder:" editable path field + native folder Browse dialog
//!   - Overwrite toggle + optional password input
//!   - Visible post-extract command preview + opt-out toggle
//!   - Live progress bar & file counter during background extraction
//!   - Unzip / Verify / Close actions (with optional `--sfx-auto-close`)

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Instant;

use arcmax::archive::{
    extract_sfx_entries, read_sfx_config_file, resolve_sfx_dir, run_post_extract,
    AnyArchiveReader, OverwriteDecision, SfxConfig, SfxOverwriteMode,
};
use liminalkit::prelude::*;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let exe_path = env::current_exe()?;
    let baked = read_sfx_config_file(&exe_path)?.unwrap_or_default();
    let args: Vec<String> = env::args().skip(1).collect();

    let mut mode_help = false;
    let mut mode_info = false;
    let mut mode_list = false;
    let mut mode_verify = false;
    let mut silent = baked.silent;
    let mut no_run = false;
    let mut dest_override: Option<PathBuf> = None;
    let mut overwrite_override: Option<SfxOverwriteMode> = None;
    let mut password_override: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => mode_help = true,
            "--info" => mode_info = true,
            "-l" | "--list" => mode_list = true,
            "-v" | "--verify" => mode_verify = true,
            "-y" | "--silent" | "/S" => silent = true,
            "--no-run" => no_run = true,
            "-o" | "--output" => {
                i += 1;
                let dir = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing path after -o/--output"))?;
                dest_override = Some(PathBuf::from(dir));
            }
            "--overwrite" => {
                i += 1;
                let m = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing mode after --overwrite"))?;
                overwrite_override = Some(SfxOverwriteMode::parse(m)?);
            }
            "-p" | "--password" => {
                i += 1;
                let pw = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing value after -p/--password"))?;
                password_override = Some(pw.clone());
            }
            other if !other.starts_with('-') => dest_override = Some(PathBuf::from(other)),
            other => anyhow::bail!("unknown option '{other}' (use --help)"),
        }
        i += 1;
    }

    let exe_name = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.exe")
        .to_string();

    if mode_help {
        println!("Self-extracting arcmax GUI archive ({exe_name})");
        println!("  --info | --list | --verify | --silent | --no-run | -o <dir> | --overwrite <mode> | -p <pass>");
        return Ok(());
    }

    if mode_info {
        println!("Self-extracting arcmax GUI archive: {exe_name}");
        if baked.is_empty() {
            println!("Config:       default");
        } else {
            print!("{}", baked.format_summary());
        }
        return Ok(());
    }

    if mode_list {
        let reader = AnyArchiveReader::open_file(&exe_path, password_override.as_deref())?;
        println!("Format: {}", reader.format().display_name());
        for e in reader.entries() {
            println!("{:>12}  {:<18}  {}", e.original_size, e.method, e.path);
        }
        return Ok(());
    }

    if mode_verify {
        let mut reader = AnyArchiveReader::open_file(&exe_path, password_override.as_deref())?;
        let (count, bytes) = reader.verify_with_progress(|_| {})?;
        println!("Verified {count} files ({bytes} bytes) — OK");
        return Ok(());
    }

    // Silent/unattended mode skips opening a window completely
    if silent {
        let using_temp = baked.delete_temp && dest_override.is_none();
        let dest = dest_override.unwrap_or_else(|| {
            resolve_sfx_dir(baked.default_dir.as_deref(), &exe_path, baked.delete_temp)
        });
        let overwrite = overwrite_override.unwrap_or(match baked.overwrite {
            SfxOverwriteMode::Prompt => SfxOverwriteMode::Always,
            other => other,
        });
        let mut reader = AnyArchiveReader::open_file(&exe_path, password_override.as_deref())?;
        extract_sfx_entries(
            &mut reader,
            &dest,
            overwrite,
            |_| OverwriteDecision::Overwrite,
            |_| {},
        )?;
        if !no_run {
            if let Some(cmd) = &baked.run_cmd {
                let _ = run_post_extract(cmd, &baked.run_args, &dest, baked.run_wait || using_temp)?;
            }
        }
        if using_temp {
            let _ = std::fs::remove_dir_all(&dest);
        }
        return Ok(());
    }

    // Probe archive metadata for initial display
    let (format_label, entry_count, needs_password) =
        match AnyArchiveReader::open_file(&exe_path, password_override.as_deref()) {
            Ok(r) => (r.format().display_name().to_string(), r.entries().len(), false),
            Err(_) => ("Encrypted / ArcMax SFX".to_string(), 0, true),
        };

    let initial_dest = dest_override.unwrap_or_else(|| {
        resolve_sfx_dir(baked.default_dir.as_deref(), &exe_path, baked.delete_temp)
    });
    let title = baked
        .title
        .clone()
        .unwrap_or_else(|| format!("ArcMax Self-Extractor — {exe_name}"));

    let fonts = load_system_font_set()?;

    let mut height = 340.0f64;
    if baked.license.is_some() {
        height += 110.0;
    }
    if needs_password || password_override.is_some() {
        height += 44.0;
    }
    if baked.run_cmd.is_some() && !no_run {
        height += 36.0;
    }

    let screen = SfxGuiScreen {
        exe_path,
        baked: baked.clone(),
        title: title.clone(),
        format_label,
        entry_count,
        dest_field: TextFieldState::with_text(initial_dest.to_string_lossy().into_owned()),
        pass_field: TextFieldState::with_text(password_override.unwrap_or_default()),
        show_password: needs_password,
        focus_password: needs_password,
        overwrite_without_prompt: matches!(
            overwrite_override.unwrap_or(baked.overwrite),
            SfxOverwriteMode::Always
        ),
        overwrite_mode: overwrite_override.unwrap_or(baked.overwrite),
        license_accepted: baked.license.is_none(),
        run_after_checked: !no_run && baked.run_cmd.is_some(),
        status: "Ready to unzip.".to_string(),
        progress: 0.0,
        state: WorkerState::Idle,
        rx: None,
    };

    liminalkit::run(screen, fonts, WindowConfig::new(&title, 540.0, height))
        .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerState {
    Idle,
    Running,
    Done,
    Error,
}

enum WorkerEvent {
    Progress { fraction: f32, text: String },
    Done { message: String, auto_close: bool },
    Error(String),
}

struct SfxGuiScreen {
    exe_path: PathBuf,
    baked: SfxConfig,
    title: String,
    format_label: String,
    entry_count: usize,
    dest_field: TextFieldState,
    pass_field: TextFieldState,
    show_password: bool,
    focus_password: bool,
    overwrite_without_prompt: bool,
    overwrite_mode: SfxOverwriteMode,
    license_accepted: bool,
    run_after_checked: bool,
    status: String,
    progress: f32,
    state: WorkerState,
    rx: Option<Receiver<WorkerEvent>>,
}

impl SfxGuiScreen {
    fn poll_worker(&mut self, ctx: &mut Context) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    WorkerEvent::Progress { fraction, text } => {
                        self.progress = fraction.clamp(0.0, 1.0);
                        self.status = text;
                    }
                    WorkerEvent::Done {
                        message,
                        auto_close,
                    } => {
                        self.progress = 1.0;
                        self.status = message;
                        self.state = WorkerState::Done;
                        finished = true;
                        if auto_close {
                            ctx.exit = true;
                        }
                    }
                    WorkerEvent::Error(err) => {
                        self.status = format!("Error: {err}");
                        self.state = WorkerState::Error;
                        finished = true;
                    }
                }
            }
        }
        if finished {
            self.rx = None;
        }
        if self.state == WorkerState::Running {
            ctx.request_frame();
        }
    }

    fn start_extract(&mut self, verify_only: bool) {
        if self.state == WorkerState::Running {
            return;
        }
        let exe = self.exe_path.clone();
        let dest = PathBuf::from(self.dest_field.text().trim());
        let pass = if self.pass_field.text().is_empty() {
            None
        } else {
            Some(self.pass_field.text().to_string())
        };
        let overwrite = if self.overwrite_without_prompt {
            SfxOverwriteMode::Always
        } else if self.overwrite_mode == SfxOverwriteMode::Prompt {
            SfxOverwriteMode::Skip
        } else {
            self.overwrite_mode
        };
        let run_cmd = if !verify_only && self.run_after_checked {
            self.baked.run_cmd.clone()
        } else {
            None
        };
        let run_args = self.baked.run_args.clone();
        let run_wait = self.baked.run_wait;
        let delete_temp = self.baked.delete_temp;
        let auto_close = self.baked.auto_close && !verify_only;

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.state = WorkerState::Running;
        self.progress = 0.0;
        self.status = if verify_only {
            "Verifying archive integrity...".to_string()
        } else {
            "Extracting files...".to_string()
        };

        thread::spawn(move || {
            let t0 = Instant::now();
            let result = (|| -> anyhow::Result<String> {
                let mut reader = AnyArchiveReader::open_file(&exe, pass.as_deref())?;
                if verify_only {
                    let tx_p = tx.clone();
                    let (count, bytes) = reader.verify_with_progress(move |p| {
                        let frac = if p.total_bytes > 0 {
                            p.total_bytes_done as f32 / p.total_bytes as f32
                        } else if p.total_files > 0 {
                            (p.file_index + 1) as f32 / p.total_files as f32
                        } else {
                            1.0
                        };
                        let _ = tx_p.send(WorkerEvent::Progress {
                            fraction: frac,
                            text: format!(
                                "Verifying [{}/{}]: {}",
                                p.file_index + 1,
                                p.total_files,
                                p.path
                            ),
                        });
                    })?;
                    return Ok(format!(
                        "Verified {count} files ({bytes} bytes) in {:.2}s — OK.",
                        t0.elapsed().as_secs_f64()
                    ));
                }

                let tx_p = tx.clone();
                let count = extract_sfx_entries(
                    &mut reader,
                    &dest,
                    overwrite,
                    |_| OverwriteDecision::Skip,
                    move |p| {
                        let frac = if p.total_bytes > 0 {
                            p.total_bytes_done as f32 / p.total_bytes as f32
                        } else if p.total_files > 0 {
                            (p.file_index + 1) as f32 / p.total_files as f32
                        } else {
                            1.0
                        };
                        let _ = tx_p.send(WorkerEvent::Progress {
                            fraction: frac,
                            text: format!(
                                "Unzipping [{}/{}]: {}",
                                p.file_index + 1,
                                p.total_files,
                                p.path
                            ),
                        });
                    },
                )?;

                if let Some(cmd) = run_cmd {
                    let _ = tx.send(WorkerEvent::Progress {
                        fraction: 1.0,
                        text: format!("Launching {cmd}..."),
                    });
                    let _ = run_post_extract(&cmd, &run_args, &dest, run_wait || delete_temp)?;
                    if delete_temp {
                        let _ = std::fs::remove_dir_all(&dest);
                    }
                }

                Ok(format!(
                    "{count} file(s) unzipped successfully in {:.2}s.",
                    t0.elapsed().as_secs_f64()
                ))
            })();

            match result {
                Ok(message) => {
                    let _ = tx.send(WorkerEvent::Done {
                        message,
                        auto_close,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerEvent::Error(format!("{e:#}")));
                }
            }
        });
    }
}

impl Screen for SfxGuiScreen {
    fn draw(&mut self, ui: &mut Ui<'_>, ctx: &mut Context) {
        self.poll_worker(ctx);

        ui.painter.clear(ui.theme.background);

        let pad = ui.px(16);
        let root = Rect::new(pad, pad, ctx.size.0 - pad * 2, ctx.size.1 - pad * 2);
        let mut flow = Flow::down(root, ui.px(10));

        // 1. Classic WinZip-style header banner panel
        let header_box = ui.panel(flow.take(ui.px(64)));
        let mut hflow = Flow::down(header_box, ui.px(4));
        ui.heading(hflow.take(ui.px(24)), &self.title);
        let subtitle = self.baked.banner.clone().unwrap_or_else(|| {
            if self.entry_count > 0 {
                format!(
                    "{} — {} file(s) ready to extract",
                    self.format_label, self.entry_count
                )
            } else {
                self.format_label.clone()
            }
        });
        ui.label(hflow.take(ui.px(18)), &subtitle, ui.theme.text_dim, Align::Left);

        // 2. Optional License panel with acceptance gate
        if let Some(lic) = &self.baked.license {
            let lic_panel = ui.panel(flow.take(ui.px(74)));
            let preview: String = lic.lines().take(3).collect::<Vec<_>>().join("  ");
            ui.label(lic_panel, &preview, ui.theme.text_dim, Align::Left);
            let chk_row = flow.take(ui.px(24));
            ui.checkbox(
                chk_row,
                &mut self.license_accepted,
                "I accept the license terms",
            );
        }

        // 3. "Unzip to folder:" label + input + Browse button
        ui.label(
            flow.take(ui.px(18)),
            "Unzip to folder:",
            ui.theme.text,
            Align::Left,
        );
        let folder_row = hstack(
            flow.take(ui.px(32)),
            ui.px(8),
            &[Length::FILL, Length::Px(ui.px(92))],
        );
        if ui
            .input
            .press_position()
            .is_some_and(|(x, y)| folder_row[0].contains(x, y))
        {
            self.focus_password = false;
        }
        ui.text_field(
            &mut self.dest_field,
            folder_row[0],
            "Destination folder",
            !self.focus_password,
            false,
        );
        if ui.button(folder_row[1], "Browse...") && self.state != WorkerState::Running {
            if let Some(picked) = native_folder_picker(Path::new(self.dest_field.text())) {
                self.dest_field
                    .set_text(picked.to_string_lossy().into_owned());
            }
        }

        // 4. Optional Password input
        if self.show_password {
            let pass_row = hstack(
                flow.take(ui.px(32)),
                ui.px(8),
                &[Length::Px(ui.px(90)), Length::FILL],
            );
            ui.label(pass_row[0], "Password:", ui.theme.text, Align::Left);
            if ui
                .input
                .press_position()
                .is_some_and(|(x, y)| pass_row[1].contains(x, y))
            {
                self.focus_password = true;
            }
            ui.text_field(
                &mut self.pass_field,
                pass_row[1],
                "Enter archive password",
                self.focus_password,
                true,
            );
        }

        // 5. Overwrite checkbox
        ui.checkbox(
            flow.take(ui.px(24)),
            &mut self.overwrite_without_prompt,
            "Overwrite files without prompting",
        );

        // 6. Optional Post-extract command preview + checkbox
        if let Some(cmd) = &self.baked.run_cmd {
            let args_s = if self.baked.run_args.is_empty() {
                String::new()
            } else {
                format!(" {}", self.baked.run_args.join(" "))
            };
            let label = format!("After unzip, run: {cmd}{args_s}");
            ui.checkbox(flow.take(ui.px(24)), &mut self.run_after_checked, &label);
        }

        // 7. Progress bar + status text
        let track_rect = flow.take(ui.px(14));
        let fill_colour = match self.state {
            WorkerState::Error => ui.theme.alarm,
            WorkerState::Done => ui.theme.good,
            _ => ui.theme.accent,
        };
        ui.track(track_rect, self.progress, ui.theme.panel_edge, fill_colour);
        let status_colour = match self.state {
            WorkerState::Error => ui.theme.alarm,
            WorkerState::Done => ui.theme.good,
            _ => ui.theme.text_dim,
        };
        ui.label(
            flow.take(ui.px(20)),
            &self.status,
            status_colour,
            Align::Left,
        );

        // 8. Bottom WinZip-style action bar: [Unzip] [Verify] [spacer] [Close]
        let btn_row = hstack(
            flow.take_end(ui.px(36)),
            ui.px(8),
            &[
                Length::Px(ui.px(110)),
                Length::Px(ui.px(96)),
                Length::FILL,
                Length::Px(ui.px(96)),
            ],
        );

        let can_unzip = self.license_accepted && self.state != WorkerState::Running;
        let unzip_label = if self.state == WorkerState::Running {
            "Unzipping..."
        } else {
            "Unzip"
        };
        if ui.button(btn_row[0], unzip_label) && can_unzip {
            self.start_extract(false);
            ctx.request_frame();
        }
        if ui.button(btn_row[1], "Verify") && self.state != WorkerState::Running {
            self.start_extract(true);
            ctx.request_frame();
        }
        if ui.button(btn_row[3], "Close") || ctx.key_pressed(KeyInput::Escape) {
            ctx.exit = true;
        }
    }
}

/// Load a crisp system TrueType font into a static [`FontSet`] for `liminalkit`.
fn load_system_font_set() -> anyhow::Result<&'static FontSet> {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\arial.ttf",
            r"C:\Windows\Fonts\tahoma.ttf",
            r"C:\Windows\Fonts\calibri.ttf",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/Library/Fonts/Arial.ttf",
        ]
    } else {
        &[
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        ]
    };

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let leaked: &'static [u8] = Box::leak(bytes.into_boxed_slice());
            if let Some(face) = Face::from_bytes(leaked) {
                let face_ref: &'static Face = Box::leak(Box::new(face));
                let mut set = FontSet::new();
                set.add(face_ref);
                return Ok(Box::leak(Box::new(set)));
            }
        }
    }
    anyhow::bail!("no readable system TrueType font found for GUI SFX stub")
}

/// Zero-dependency native OS folder browser dialog.
fn native_folder_picker(initial: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let init_str = initial.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
             $d.SelectedPath = '{init_str}'; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.SelectedPath }}"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", &script])
            .output()
            .ok()?;
        let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !picked.is_empty() {
            return Some(PathBuf::from(picked));
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let _ = initial;
        let out = Command::new("osascript")
            .args([
                "-e",
                "POSIX path of (choose folder with prompt \"Select extraction folder\")",
            ])
            .output()
            .ok()?;
        let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !picked.is_empty() {
            Some(PathBuf::from(picked))
        } else {
            None
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = initial;
        let out = Command::new("zenity")
            .args(["--file-selection", "--directory", "--title=Select extraction folder"])
            .output()
            .ok()?;
        let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !picked.is_empty() {
            Some(PathBuf::from(picked))
        } else {
            None
        }
    }
}
