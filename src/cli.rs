//! arcmax CLI — command dispatch and interactive wizard.

use anyhow::{bail, Context, Result};
use arcmax::archive::{
    build_sfx, repair_archive, AnyArchiveReader, ArchiveWriter, ExtractProgress, FreeArcOptions,
    FreeArcWriter, SfxConfig, SfxOverwriteMode, VolumeWriter, WriteProgress,
};
#[cfg(feature = "zstd")]
use arcmax::codec::ZstdOptions;
use arcmax::Method;
use std::io::{self, IsTerminal, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

// ============================================================================
// Color + terminal helpers
// ============================================================================

struct ColorConfig {
    pub bright_green: &'static str,
    pub bright_cyan: &'static str,
    pub dim_cyan: &'static str,
    pub reset: &'static str,
}

const COLORS: ColorConfig = ColorConfig {
    bright_green: "\x1b[92m",
    bright_cyan: "\x1b[96m",
    dim_cyan: "\x1b[2;36m",
    reset: "\x1b[0m",
};

fn timestamp() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = now.as_secs();
    let h = (total_secs % 86400) / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    format!("[{h:02}:{m:02}:{s:02}]")
}

fn format_duration(d: Duration) -> String {
    let total_secs = d.as_secs();
    let ms = d.subsec_millis();
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else if m > 0 {
        format!("{m:02}m {s:02}s")
    } else if ms > 0 {
        format!("{s:02}.{ms:03}s")
    } else {
        format!("{s:02}s")
    }
}

fn format_bytes(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.2} GiB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1} KiB", n as f64 / (1u64 << 10) as f64)
    } else {
        format!("{n} B")
    }
}

// ============================================================================
// 3-line progress renderer (sync, channel-driven)
// ============================================================================

enum ProgressEvent {
    Writing {
        block_id: u32,
        total_blocks_hint: u32,
        files_in_block: usize,
        ratio: f64,
        bytes_done: u64,
        total_bytes: u64,
    },
    Extracting {
        file_index: usize,
        total_files: usize,
        path: String,
        bytes_done: u64,
        total_bytes: u64,
        block_id: u32,
        total_blocks: u32,
    },
    Done {
        elapsed: Duration,
        summary: String,
    },
}

/// Spawn a thread that reads `ProgressEvent`s and redraws a 3-line status block
/// (or prints a clean single summary line when stdout is not a terminal).
fn spawn_progress_renderer() -> (mpsc::SyncSender<ProgressEvent>, std::thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<ProgressEvent>(64);
    let handle = std::thread::spawn(move || {
        run_renderer(rx);
    });
    (tx, handle)
}

fn run_renderer(rx: mpsc::Receiver<ProgressEvent>) {
    let is_tty = io::stdout().is_terminal();
    if !is_tty {
        for event in rx {
            if let ProgressEvent::Done { elapsed, summary } = event {
                println!("{summary} ({})", format_duration(elapsed));
                let _ = io::stdout().flush();
                break;
            }
        }
        return;
    }

    struct CursorGuard;
    impl Drop for CursorGuard {
        fn drop(&mut self) {
            print!("\x1b[?25h");
            let _ = io::stdout().flush();
        }
    }
    let _cg = CursorGuard;
    print!("\x1b[?25l");
    println!();
    println!();
    println!(); // reserve 3 lines
    let _ = io::stdout().flush();

    let mut last = ("".to_string(), "".to_string(), "".to_string());

    loop {
        let event = match rx.recv() {
            Ok(e) => e,
            Err(_) => break,
        };

        let (l0, l1, l2, color) = match event {
            ProgressEvent::Writing {
                block_id,
                total_blocks_hint,
                files_in_block,
                ratio,
                bytes_done,
                total_bytes,
            } => {
                let pct = if total_bytes > 0 {
                    bytes_done * 100 / total_bytes
                } else {
                    0
                };
                let block_disp = if total_blocks_hint > 0 {
                    format!("{}/{}", block_id + 1, total_blocks_hint)
                } else {
                    format!("{}", block_id + 1)
                };
                (
                    format!("Creating archive — block {block_disp} ({files_in_block} files)"),
                    format!(
                        "{} / {} ({pct}%)",
                        format_bytes(bytes_done),
                        format_bytes(total_bytes)
                    ),
                    format!("Compression ratio: {:.1}%", ratio * 100.0),
                    COLORS.bright_cyan,
                )
            }
            ProgressEvent::Extracting {
                file_index,
                total_files,
                path,
                bytes_done,
                total_bytes,
                block_id,
                total_blocks,
            } => {
                let pct = if total_bytes > 0 {
                    bytes_done * 100 / total_bytes
                } else {
                    0
                };
                (
                    format!(
                        "Extracting — file {}/{total_files} (block {}/{total_blocks})",
                        file_index + 1,
                        block_id + 1
                    ),
                    format!(
                        "{} / {} ({pct}%)",
                        format_bytes(bytes_done),
                        format_bytes(total_bytes)
                    ),
                    path,
                    COLORS.bright_cyan,
                )
            }
            ProgressEvent::Done { elapsed, summary } => {
                let ts = timestamp();
                print!("\x1b[3F\x1b[0J");
                println!("{ts} {}Status{} Done", COLORS.bright_green, COLORS.reset);
                println!(
                    "{ts} {}Detail{} {}",
                    COLORS.bright_green, COLORS.reset, summary
                );
                println!(
                    "{ts} {}Detail{} Completed in {}.",
                    COLORS.bright_green,
                    COLORS.reset,
                    format_duration(elapsed)
                );
                let _ = io::stdout().flush();
                break;
            }
        };

        // Only redraw when lines actually changed.
        let new = (l0, l1, l2);
        if (new.0.as_str(), new.1.as_str(), new.2.as_str())
            != (last.0.as_str(), last.1.as_str(), last.2.as_str())
        {
            let ts = timestamp();
            print!("\x1b[3F\x1b[0J");
            println!("{ts} {color}Status{} {}", COLORS.reset, new.0);
            println!(
                "{ts} {color}Detail{} {}{}{}",
                COLORS.reset, color, new.1, COLORS.reset
            );
            println!("{ts} {}Detail{} {}", COLORS.dim_cyan, COLORS.reset, new.2);
            let _ = io::stdout().flush();
            last = new;
        }
    }
}

// ============================================================================
// Argument parsing
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum CreateFormat {
    ArcMax,
    FreeArc,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SfxUiMode {
    #[default]
    Cli,
    Gui,
}

struct SfxBuildOpts {
    ui: SfxUiMode,
    stub: Option<PathBuf>,
    config: SfxConfig,
}

impl Default for SfxBuildOpts {
    fn default() -> Self {
        Self {
            ui: SfxUiMode::Cli,
            stub: None,
            config: SfxConfig::default(),
        }
    }
}

struct CreateOpts {
    output: PathBuf,
    inputs: Vec<PathBuf>,
    format: CreateFormat,
    method: Method,
    method_str: String,
    level: i32,
    encryption: Option<String>,
    password: Option<String>,
    block_threshold: usize,
    volume_size: Option<u64>,
    recovery_percent: u8,
    sfx: bool,
    sfx_opts: SfxBuildOpts,
}

struct SfxOpts {
    input: PathBuf,
    output: PathBuf,
    sfx_opts: SfxBuildOpts,
}

struct ExtractOpts {
    input: PathBuf,
    dest: PathBuf,
    password: Option<String>,
}

struct ListOpts {
    input: PathBuf,
    password: Option<String>,
}

struct VerifyOpts {
    input: PathBuf,
    password: Option<String>,
}

struct RepairOpts {
    input: PathBuf,
}

enum Command {
    Create(CreateOpts),
    Extract(ExtractOpts),
    List(ListOpts),
    Verify(VerifyOpts),
    Repair(RepairOpts),
    Sfx(SfxOpts),
    Interactive,
    Help,
    Version,
}

fn parse_args(args: &[String]) -> Result<Command> {
    if args.len() <= 1 {
        return Ok(Command::Interactive);
    }

    match args[1].as_str() {
        "--help" | "-h" | "help" => return Ok(Command::Help),
        "--version" | "-V" | "version" => return Ok(Command::Version),
        _ => {}
    }

    let sub = args[1].as_str();
    let rest = &args[2..];

    match sub {
        "create" | "c" => parse_create(rest),
        "extract" | "x" | "e" => parse_extract(rest),
        "list" | "l" | "t" => parse_list(rest),
        "verify" | "v" => parse_verify(rest),
        "repair" | "r" => parse_repair(rest),
        "sfx" => parse_sfx(rest),
        _ => bail!(
            "Unknown subcommand '{}'. Use: create, extract, list, verify, repair, sfx, or run without args for interactive mode.",
            sub
        ),
    }
}

fn parse_create(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("create requires an output path.\nUsage: arcmax create <output.arc> <path...> [--format arcmax|freearc] [--method zstd] [--level 22] [--block 256M] [--volume <SIZE>] [--recovery <PCT>] [-p <PASS>]");
    }

    let mut output: Option<PathBuf> = None;
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut format = CreateFormat::ArcMax;
    let mut method_str: Option<String> = None;
    let mut level: Option<i32> = None;
    let mut encryption: Option<String> = None;
    let mut password: Option<String> = None;
    let mut block_threshold: usize = 256 * 1024 * 1024;
    let mut volume_size: Option<u64> = None;
    let mut recovery_percent: u8 = 0;
    let mut sfx = false;
    let mut sfx_opts = SfxBuildOpts::default();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --format"))?;
                format = match v.trim().to_ascii_lowercase().as_str() {
                    "arcmax" | "amx" => CreateFormat::ArcMax,
                    "freearc" | "fa" | "arc" => CreateFormat::FreeArc,
                    other => bail!("Unknown --format '{other}'. Use 'arcmax' or 'freearc'."),
                };
            }
            "--method" | "-m" => {
                i += 1;
                method_str = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("Missing value after --method"))?
                        .clone(),
                );
            }
            "--level" | "-l" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --level"))?;
                level = Some(
                    v.parse()
                        .with_context(|| format!("Invalid --level '{v}'"))?,
                );
            }
            "--encrypt" | "-e" => {
                i += 1;
                encryption = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("Missing value after --encrypt"))?
                        .clone(),
                );
            }
            "--password" | "-p" => {
                i += 1;
                password = Some(
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("Missing value after --password"))?
                        .clone(),
                );
            }
            "--block" | "-b" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --block"))?;
                block_threshold =
                    parse_size(v).with_context(|| format!("Invalid --block '{v}'"))?;
            }
            "--volume" | "-v" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --volume"))?;
                let sz = parse_size_u64(v).with_context(|| format!("Invalid --volume '{v}'"))?;
                if sz < VolumeWriter::MIN_VOLUME_SIZE {
                    bail!(
                        "Volume size {} is below minimum {} bytes",
                        sz,
                        VolumeWriter::MIN_VOLUME_SIZE
                    );
                }
                volume_size = Some(sz);
            }
            "--recovery" | "-r" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --recovery"))?;
                let trimmed = v.trim().trim_end_matches('%');
                let pct: u8 = trimmed
                    .parse()
                    .with_context(|| format!("Invalid --recovery '{v}'"))?;
                if pct > 100 {
                    bail!("--recovery percentage must be 0..=100, got {pct}");
                }
                recovery_percent = pct;
            }
            "--sfx" => {
                sfx = true;
            }
            flag if flag.starts_with("--sfx-") || flag == "--stub" => {
                sfx = true;
                parse_sfx_flag(args, &mut i, &mut sfx_opts)?;
            }
            arg if !arg.starts_with('-') => {
                if output.is_none() {
                    output = Some(PathBuf::from(arg));
                } else {
                    inputs.push(PathBuf::from(arg));
                }
            }
            other => bail!("Unknown flag '{other}' for create"),
        }
        i += 1;
    }

    let output = output.ok_or_else(|| anyhow::anyhow!("Missing output path for create"))?;
    if inputs.is_empty() {
        bail!("create requires at least one input path");
    }

    let default_method = match format {
        CreateFormat::FreeArc => "lzma",
        CreateFormat::ArcMax => {
            #[cfg(feature = "zstd")]
            {
                "zstd"
            }
            #[cfg(not(feature = "zstd"))]
            {
                "lzma"
            }
        }
    };
    let method_str = method_str.unwrap_or_else(|| default_method.to_string());
    let level = level.unwrap_or(match format {
        CreateFormat::FreeArc => 5,
        CreateFormat::ArcMax => {
            #[cfg(feature = "zstd")]
            {
                22
            }
            #[cfg(not(feature = "zstd"))]
            {
                5
            }
        }
    });

    if password.is_some() && encryption.is_none() && format == CreateFormat::FreeArc {
        encryption = Some("aes-256".to_string());
    }

    if sfx && volume_size.is_some() {
        bail!("--sfx cannot be combined with --volume multi-volume splits");
    }

    let method = match format {
        CreateFormat::ArcMax => build_method(&method_str, level)?,
        CreateFormat::FreeArc => Method::Store,
    };
    Ok(Command::Create(CreateOpts {
        output,
        inputs,
        format,
        method,
        method_str,
        level,
        encryption,
        password,
        block_threshold,
        volume_size,
        recovery_percent,
        sfx,
        sfx_opts,
    }))
}

fn parse_extract(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("extract requires an archive path.\nUsage: arcmax extract <input.arc> [dest-dir] [-o <dir>] [-p <password>]");
    }
    let mut input: Option<PathBuf> = None;
    let mut dest: Option<PathBuf> = None;
    let mut password: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--output" | "-o" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --output"))?;
                dest = Some(PathBuf::from(v));
            }
            "--password" | "-p" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --password"))?;
                password = Some(v.clone());
            }
            arg if !arg.starts_with('-') => {
                if input.is_none() {
                    input = Some(PathBuf::from(arg));
                } else if dest.is_none() {
                    dest = Some(PathBuf::from(arg));
                } else {
                    bail!("Unexpected extra argument '{arg}' for extract");
                }
            }
            other => bail!("Unknown flag '{other}' for extract"),
        }
        i += 1;
    }

    let input = input.ok_or_else(|| anyhow::anyhow!("Missing archive path for extract"))?;
    let dest = dest.unwrap_or_else(|| PathBuf::from("."));
    Ok(Command::Extract(ExtractOpts {
        input,
        dest,
        password,
    }))
}

fn parse_list(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("list requires an archive path.\nUsage: arcmax list <input.arc> [-p <password>]");
    }
    let mut input: Option<PathBuf> = None;
    let mut password: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--password" | "-p" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --password"))?;
                password = Some(v.clone());
            }
            arg if !arg.starts_with('-') => {
                if input.is_none() {
                    input = Some(PathBuf::from(arg));
                } else {
                    bail!("Unexpected extra argument '{arg}' for list");
                }
            }
            other => bail!("Unknown flag '{other}' for list"),
        }
        i += 1;
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("Missing archive path for list"))?;
    Ok(Command::List(ListOpts { input, password }))
}

fn parse_verify(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("verify requires an archive path.\nUsage: arcmax verify <input.arc> [-p <password>]");
    }
    let mut input: Option<PathBuf> = None;
    let mut password: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--password" | "-p" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing value after --password"))?;
                password = Some(v.clone());
            }
            arg if !arg.starts_with('-') => {
                if input.is_none() {
                    input = Some(PathBuf::from(arg));
                } else {
                    bail!("Unexpected extra argument '{arg}' for verify");
                }
            }
            other => bail!("Unknown flag '{other}' for verify"),
        }
        i += 1;
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("Missing archive path for verify"))?;
    Ok(Command::Verify(VerifyOpts { input, password }))
}

fn parse_repair(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("repair requires an archive path.\nUsage: arcmax repair <input.arc>");
    }
    if args.len() > 1 {
        bail!("Unexpected extra argument '{}' for repair", args[1]);
    }
    Ok(Command::Repair(RepairOpts {
        input: PathBuf::from(&args[0]),
    }))
}

fn parse_sfx_flag(args: &[String], i: &mut usize, opts: &mut SfxBuildOpts) -> Result<()> {
    let flag = args[*i].as_str();
    match flag {
        "--stub" | "-s" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing path after {flag}"))?;
            opts.stub = Some(PathBuf::from(v));
        }
        "--sfx-ui" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing value after --sfx-ui"))?;
            opts.ui = match v.trim().to_ascii_lowercase().as_str() {
                "cli" | "console" => SfxUiMode::Cli,
                "gui" | "winzip" | "liminalkit" => SfxUiMode::Gui,
                other => bail!("Unknown --sfx-ui '{other}' (expected 'cli' or 'gui')"),
            };
        }
        "--sfx-dir" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing path after --sfx-dir"))?;
            opts.config.default_dir = Some(v.clone());
        }
        "--sfx-overwrite" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing mode after --sfx-overwrite"))?;
            opts.config.overwrite =
                SfxOverwriteMode::parse(v).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        "--sfx-silent" => {
            opts.config.silent = true;
        }
        "--sfx-auto-close" => {
            opts.config.auto_close = true;
        }
        "--sfx-title" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing value after --sfx-title"))?;
            opts.config.title = Some(v.clone());
        }
        "--sfx-banner" | "--sfx-message" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing value after {flag}"))?;
            opts.config.banner = Some(v.clone());
        }
        "--sfx-license" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing path after --sfx-license"))?;
            let text = std::fs::read_to_string(v)
                .with_context(|| format!("reading --sfx-license file '{v}'"))?;
            opts.config.license = Some(text);
        }
        "--sfx-icon" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing path after --sfx-icon"))?;
            let bytes = std::fs::read(v)
                .with_context(|| format!("reading --sfx-icon file '{v}'"))?;
            opts.config.icon_bytes = bytes;
        }
        "--sfx-run" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing command after --sfx-run"))?;
            opts.config.run_cmd = Some(v.clone());
        }
        "--sfx-run-args" => {
            *i += 1;
            let v = args
                .get(*i)
                .ok_or_else(|| anyhow::anyhow!("Missing value after --sfx-run-args"))?;
            opts.config
                .run_args
                .extend(v.split_whitespace().map(str::to_string));
        }
        "--sfx-run-wait" => {
            opts.config.run_wait = true;
        }
        "--sfx-delete-temp" => {
            opts.config.delete_temp = true;
            opts.config.run_wait = true;
        }
        other => bail!("Unknown SFX flag '{other}'"),
    }
    Ok(())
}

fn parse_sfx(args: &[String]) -> Result<Command> {
    if args.is_empty() {
        bail!("sfx requires an input archive.\nUsage: arcmax sfx <input.arc> [output.exe] [--sfx-ui cli|gui] [--stub <path>] [SFX options...]");
    }
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut sfx_opts = SfxBuildOpts::default();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("Missing path after --output"))?;
                output = Some(PathBuf::from(v));
            }
            flag if flag.starts_with("--sfx-") || flag == "--stub" || flag == "-s" => {
                parse_sfx_flag(args, &mut i, &mut sfx_opts)?;
            }
            arg if !arg.starts_with('-') => {
                if input.is_none() {
                    input = Some(PathBuf::from(arg));
                } else if output.is_none() {
                    output = Some(PathBuf::from(arg));
                } else {
                    bail!("Unexpected extra argument '{arg}' for sfx");
                }
            }
            other => bail!("Unknown flag '{other}' for sfx"),
        }
        i += 1;
    }

    let input = input.ok_or_else(|| anyhow::anyhow!("Missing input archive for sfx"))?;
    let output = output.unwrap_or_else(|| default_sfx_output(&input));
    Ok(Command::Sfx(SfxOpts {
        input,
        output,
        sfx_opts,
    }))
}

fn default_sfx_output(input: &Path) -> PathBuf {
    let ext = if cfg!(windows) { "exe" } else { "sfx" };
    input.with_extension(ext)
}

/// Parse a size string: accepts plain integers or suffixes K/M/G (case-insensitive).
fn parse_size_u64(s: &str) -> Result<u64> {
    let s = s.trim();
    let (digits, suffix) = s
        .find(|c: char| c.is_ascii_alphabetic())
        .map(|i| (&s[..i], &s[i..]))
        .unwrap_or((s, ""));
    let n: u64 = digits
        .parse()
        .with_context(|| format!("Not a number: '{digits}'"))?;
    let mul: u64 = match suffix.to_ascii_uppercase().as_str() {
        "" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        other => bail!("Unknown size suffix '{other}'. Use K, M, or G."),
    };
    n.checked_mul(mul)
        .ok_or_else(|| anyhow::anyhow!("Size overflows u64: '{s}'"))
}

fn parse_size(s: &str) -> Result<usize> {
    let sz = parse_size_u64(s)?;
    usize::try_from(sz).with_context(|| format!("Size overflows usize: '{s}'"))
}

fn build_method(name: &str, level: i32) -> Result<Method> {
    // Handle the common cases with level injection, then fall through to
    // the full method string parser so any codec (tornado, lzma, ppmd, …)
    // works without having to enumerate them here.
    match name.trim().to_ascii_lowercase().as_str() {
        "store" => return Ok(Method::Store),
        "auto" => return Ok(Method::Auto),
        #[cfg(feature = "lz4")]
        "lz4" => return Ok(Method::Lz4(arcmax::codec::Lz4Options::default())),
        #[cfg(feature = "zstd")]
        "zstd" => return Ok(Method::Zstd(ZstdOptions { level })),
        _ => {
            let _ = level;
        }
    }
    // Delegate to the full parser (supports tornado, lzma, ppmd, brotli,
    // pipeline chains like "lz4+zstd:3", etc.)
    name.parse::<Method>()
        .map_err(|e| anyhow::anyhow!("Unknown method '{}': {}", name, e))
}

// ============================================================================
// Interactive wizard
// ============================================================================

fn interactive_wizard() -> Result<()> {
    println!("arcmax — FreeARC-compatible archive utility");
    println!();
    println!("Operations:");
    println!("  1) create   — pack files/directories into a new .arc archive");
    println!("  2) extract  — unpack an archive to disk");
    println!("  3) list     — display archive contents");
    println!("  4) verify   — verify archive integrity");
    println!();
    print!("Select operation [1-4]: ");
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let choice = line.trim();

    match choice {
        "1" | "create" | "c" => wizard_create(),
        "2" | "extract" | "x" | "e" => wizard_extract(),
        "3" | "list" | "l" | "t" => wizard_list(),
        "4" | "verify" | "v" => wizard_verify(),
        "" => {
            println!("No operation selected. Exiting.");
            Ok(())
        }
        other => bail!("Unknown selection '{other}'"),
    }
}

fn prompt(msg: &str) -> Result<String> {
    print!("{msg}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn wizard_create() -> Result<()> {
    let output_str = prompt("Output archive path [output.arc]: ")?;
    let output = PathBuf::from(if output_str.is_empty() {
        "output.arc".to_string()
    } else {
        output_str
    });

    let inputs_str = prompt("Input paths (space-separated): ")?;
    let inputs: Vec<PathBuf> = inputs_str.split_whitespace().map(PathBuf::from).collect();
    if inputs.is_empty() {
        bail!("No input paths provided");
    }

    let method_str = prompt("Compression method [zstd/lz4/tornado/store, default zstd]: ")?;
    let method_str = if method_str.is_empty() {
        "zstd".to_string()
    } else {
        method_str
    };

    let level_hint = match method_str
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "zstd" => "1-22, default 22",
        "tornado" => "0-16, default 5",
        "lz4" | "store" => "",
        _ => "codec-specific",
    };
    let level = if level_hint.is_empty() {
        // method has no level concept
        0
    } else {
        let l = prompt(&format!("Compression level [{level_hint}]: "))?;
        if l.is_empty() {
            match method_str
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "tornado" => 5,
                _ => 22,
            }
        } else {
            l.parse::<i32>()
                .with_context(|| format!("Invalid level '{l}'"))?
        }
    };

    let method = build_method(&method_str, level)?;
    cmd_create(CreateOpts {
        output,
        inputs,
        format: CreateFormat::ArcMax,
        method,
        method_str,
        level,
        encryption: None,
        password: None,
        block_threshold: 256 * 1024 * 1024,
        volume_size: None,
        recovery_percent: 0,
        sfx: false,
        sfx_opts: SfxBuildOpts::default(),
    })
}

fn wizard_extract() -> Result<()> {
    let input_str = prompt("Archive path: ")?;
    if input_str.is_empty() {
        bail!("No archive path provided");
    }
    let dest_str = prompt("Destination directory [. (current dir)]: ")?;
    let dest = PathBuf::from(if dest_str.is_empty() {
        ".".to_string()
    } else {
        dest_str
    });
    let password = prompt("Password (leave blank if unencrypted): ")?;
    cmd_extract(ExtractOpts {
        input: PathBuf::from(input_str),
        dest,
        password: if password.is_empty() {
            None
        } else {
            Some(password)
        },
    })
}

fn wizard_list() -> Result<()> {
    let input_str = prompt("Archive path: ")?;
    if input_str.is_empty() {
        bail!("No archive path provided");
    }
    let password = prompt("Password (leave blank if unencrypted): ")?;
    cmd_list(ListOpts {
        input: PathBuf::from(input_str),
        password: if password.is_empty() {
            None
        } else {
            Some(password)
        },
    })
}

fn wizard_verify() -> Result<()> {
    let input_str = prompt("Archive path: ")?;
    if input_str.is_empty() {
        bail!("No archive path provided");
    }
    let password = prompt("Password (leave blank if unencrypted): ")?;
    cmd_verify(VerifyOpts {
        input: PathBuf::from(input_str),
        password: if password.is_empty() {
            None
        } else {
            Some(password)
        },
    })
}

// ============================================================================
// Command implementations
// ============================================================================

fn cmd_create(opts: CreateOpts) -> Result<()> {
    // Pre-scan to get total uncompressed bytes for progress.
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    for input in &opts.inputs {
        if !input.exists() {
            bail!("Input not found: {}", input.display());
        }
        let (n, b) = scan_path(input)?;
        total_files += n;
        total_bytes += b;
    }
    // Estimate block count (rough — solid blocks at threshold).
    let est_blocks = ((total_bytes as usize).saturating_sub(1) / opts.block_threshold + 1) as u32;

    if let Some(parent) = opts.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }

    // Print summary before spawning the renderer so it doesn't clobber the 3-line block.
    println!(
        "Packing {total_files} files ({}) into {}",
        format_bytes(total_bytes),
        opts.output.display()
    );

    let (tx, renderer) = spawn_progress_renderer();
    let tx2 = tx.clone();
    let start = Instant::now();

    let archive_target = if opts.sfx {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "arcmax_sfx_stage_{}_{}.arc",
            std::process::id(),
            stamp
        ))
    } else {
        opts.output.clone()
    };

    let (arc_size, vol_count) = match opts.format {
        CreateFormat::FreeArc => {
            let fa_opts = FreeArcOptions {
                compression: opts.method_str,
                compression_level: opts.level,
                encryption: opts.encryption,
                password: opts.password,
            };
            if let Some(vol_size) = opts.volume_size {
                let mut writer = FreeArcWriter::create_volumes(&archive_target, vol_size, fa_opts)
                    .context("initializing multi-volume FreeArc writer")?
                    .with_recovery_percent(opts.recovery_percent);
                let write_res = (|| -> Result<Vec<PathBuf>> {
                    for input in &opts.inputs {
                        add_path_freearc(&mut writer, input)?;
                    }
                    let vol = writer.finish().context("finalizing FreeArc archive")?;
                    vol.finish_volumes().context("flushing volumes")
                })();
                match write_res {
                    Ok(paths) => {
                        let total_vol_bytes: u64 = paths
                            .iter()
                            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                            .sum();
                        (total_vol_bytes, Some(paths.len()))
                    }
                    Err(err) => {
                        drop(tx);
                        let _ = renderer.join();
                        return Err(err);
                    }
                }
            } else {
                let file = std::fs::File::create(&archive_target)
                    .with_context(|| format!("creating {}", archive_target.display()))?;
                let mut writer = FreeArcWriter::new(file, fa_opts)
                    .context("initializing FreeArc writer")?
                    .with_recovery_percent(opts.recovery_percent);
                let write_res = (|| -> Result<()> {
                    for input in &opts.inputs {
                        add_path_freearc(&mut writer, input)?;
                    }
                    writer.finish().context("finalizing FreeArc archive")?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    drop(tx);
                    let _ = renderer.join();
                    return Err(err);
                }
                let size = std::fs::metadata(&archive_target)
                    .map(|m| m.len())
                    .unwrap_or(0);
                (size, None)
            }
        }
        CreateFormat::ArcMax => {
            if let Some(vol_size) = opts.volume_size {
                let mut writer = ArchiveWriter::create_volumes(&archive_target, vol_size)
                    .context("initializing multi-volume archive writer")?
                    .with_method(opts.method)
                    .with_block_threshold(opts.block_threshold)
                    .with_recovery_percent(opts.recovery_percent)
                    .with_progress(move |p: WriteProgress| {
                        let _ = tx2.try_send(ProgressEvent::Writing {
                            block_id: p.block_id,
                            total_blocks_hint: est_blocks,
                            files_in_block: p.files_in_block,
                            ratio: p.block_ratio,
                            bytes_done: p.total_uncompressed_bytes,
                            total_bytes,
                        });
                    });

                let write_res = (|| -> Result<Vec<PathBuf>> {
                    for input in &opts.inputs {
                        add_path(&mut writer, input)?;
                    }
                    let vol = writer.finish().context("finalizing archive")?;
                    vol.finish_volumes().context("flushing volumes")
                })();
                match write_res {
                    Ok(paths) => {
                        let total_vol_bytes: u64 = paths
                            .iter()
                            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                            .sum();
                        (total_vol_bytes, Some(paths.len()))
                    }
                    Err(err) => {
                        drop(tx);
                        let _ = renderer.join();
                        return Err(err);
                    }
                }
            } else {
                let file = std::fs::File::create(&archive_target)
                    .with_context(|| format!("creating {}", archive_target.display()))?;
                let mut writer = ArchiveWriter::new(file)
                    .context("initializing archive writer")?
                    .with_method(opts.method)
                    .with_block_threshold(opts.block_threshold)
                    .with_recovery_percent(opts.recovery_percent)
                    .with_progress(move |p: WriteProgress| {
                        let _ = tx2.try_send(ProgressEvent::Writing {
                            block_id: p.block_id,
                            total_blocks_hint: est_blocks,
                            files_in_block: p.files_in_block,
                            ratio: p.block_ratio,
                            bytes_done: p.total_uncompressed_bytes,
                            total_bytes,
                        });
                    });

                let write_res = (|| -> Result<()> {
                    for input in &opts.inputs {
                        add_path(&mut writer, input)?;
                    }
                    writer.finish().context("finalizing archive")?;
                    Ok(())
                })();
                if let Err(err) = write_res {
                    drop(tx);
                    let _ = renderer.join();
                    return Err(err);
                }

                let size = std::fs::metadata(&archive_target)
                    .map(|m| m.len())
                    .unwrap_or(0);
                (size, None)
            }
        }
    };

    let final_size = if opts.sfx {
        let stub_path = locate_sfx_stub(opts.sfx_opts.ui, opts.sfx_opts.stub.as_deref());
        let sfx_res = stub_path.and_then(|stub| {
            build_sfx(&stub, &archive_target, &opts.output, &opts.sfx_opts.config)
                .map_err(|e| anyhow::anyhow!("{e}"))
        });
        let _ = std::fs::remove_file(&archive_target);
        match sfx_res {
            Ok(rep) => rep.total_bytes,
            Err(err) => {
                drop(tx);
                let _ = renderer.join();
                return Err(err);
            }
        }
    } else {
        arc_size
    };

    let elapsed = start.elapsed();
    let ratio_pct = final_size as f64 / total_bytes.max(1) as f64 * 100.0;

    let summary = match vol_count {
        Some(n) => format!(
            "{total_files} files | {} → {} ({ratio_pct:.1}%, {n} volumes)",
            format_bytes(total_bytes),
            format_bytes(final_size),
        ),
        None => format!(
            "{total_files} files | {} → {} ({ratio_pct:.1}%){}",
            format_bytes(total_bytes),
            format_bytes(final_size),
            if opts.sfx { " [SFX]" } else { "" },
        ),
    };
    let _ = tx.send(ProgressEvent::Done { elapsed, summary });
    let _ = renderer.join();

    Ok(())
}

fn cmd_extract(opts: ExtractOpts) -> Result<()> {
    let mut reader = AnyArchiveReader::open_file(&opts.input, opts.password.as_deref())
        .with_context(|| format!("reading {}", opts.input.display()))?;

    let entries = reader.entries();
    let total_files = entries.iter().filter(|e| !e.is_dir).count();
    let total_bytes: u64 = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.original_size)
        .sum();
    println!(
        "Format: {} — extracting {total_files} files ({}) from {}",
        reader.format().display_name(),
        format_bytes(total_bytes),
        opts.input.display()
    );

    let (tx, renderer) = spawn_progress_renderer();
    let tx2 = tx.clone();
    let start = Instant::now();

    let extract_res = reader
        .extract_to_dir(&opts.dest, |progress: ExtractProgress| {
            let _ = tx2.try_send(ProgressEvent::Extracting {
                file_index: progress.file_index,
                total_files: progress.total_files,
                path: progress.path,
                bytes_done: progress.total_bytes_done,
                total_bytes: progress.total_bytes,
                block_id: progress.block_id,
                total_blocks: progress.total_blocks,
            });
        })
        .with_context(|| format!("extracting {}", opts.input.display()));

    if let Err(err) = extract_res {
        drop(tx2);
        drop(tx);
        let _ = renderer.join();
        return Err(err);
    }

    let elapsed = start.elapsed();
    let summary = format!("{total_files} files extracted to {}", opts.dest.display());
    drop(tx2);
    let _ = tx.send(ProgressEvent::Done { elapsed, summary });
    drop(tx);
    let _ = renderer.join();

    Ok(())
}

fn cmd_list(opts: ListOpts) -> Result<()> {
    let reader = AnyArchiveReader::open_file(&opts.input, opts.password.as_deref())
        .with_context(|| format!("reading {}", opts.input.display()))?;

    let entries = reader.entries();
    let total_bytes: u64 = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.original_size)
        .sum();
    let file_count = entries.iter().filter(|e| !e.is_dir).count();

    println!(
        "Format: {} ({} blocks)",
        reader.format().display_name(),
        reader.block_count()
    );
    println!("{:<22}  {:<12}  {}", "Method", "Size", "Path");
    println!("{}", "-".repeat(72));
    for entry in &entries {
        let size_str = if entry.is_dir {
            "<DIR>".to_string()
        } else {
            format_bytes(entry.original_size)
        };
        println!("{:<22}  {:<12}  {}", entry.method, size_str, entry.path);
    }
    println!("{}", "-".repeat(72));
    println!("{file_count} files, {} total", format_bytes(total_bytes));

    Ok(())
}

fn cmd_verify(opts: VerifyOpts) -> Result<()> {
    let mut reader = AnyArchiveReader::open_file(&opts.input, opts.password.as_deref())
        .with_context(|| format!("reading {}", opts.input.display()))?;

    let entries = reader.entries();
    let total_files = entries.iter().filter(|e| !e.is_dir).count();
    let total_bytes: u64 = entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| e.original_size)
        .sum();
    println!(
        "Format: {} — verifying {total_files} files ({}) in {}",
        reader.format().display_name(),
        format_bytes(total_bytes),
        opts.input.display()
    );

    let (tx, renderer) = spawn_progress_renderer();
    let tx2 = tx.clone();
    let start = Instant::now();
    let verify_res = reader
        .verify_with_progress(|progress: ExtractProgress| {
            let _ = tx2.try_send(ProgressEvent::Extracting {
                file_index: progress.file_index,
                total_files: progress.total_files,
                path: progress.path,
                bytes_done: progress.total_bytes_done,
                total_bytes: progress.total_bytes,
                block_id: progress.block_id,
                total_blocks: progress.total_blocks,
            });
        })
        .with_context(|| format!("verifying {}", opts.input.display()));

    let verified = match verify_res {
        Ok((count, _)) => count,
        Err(err) => {
            drop(tx2);
            drop(tx);
            let _ = renderer.join();
            return Err(err);
        }
    };

    let elapsed = start.elapsed();
    let summary = format!("{verified}/{total_files} files verified OK");
    drop(tx2);
    let _ = tx.send(ProgressEvent::Done { elapsed, summary });
    drop(tx);
    let _ = renderer.join();

    Ok(())
}

fn cmd_repair(opts: RepairOpts) -> Result<()> {
    let report = repair_archive(&opts.input)
        .with_context(|| format!("repairing {}", opts.input.display()))?;
    println!(
        "Checked {} shards: {} corrupted, {} repaired ({} bytes repaired, footer_repaired={}, locator_repaired={})",
        report.shards_checked,
        report.corrupted_shards,
        report.repaired_shards,
        report.bytes_repaired,
        report.footer_repaired,
        report.locator_repaired
    );
    Ok(())
}

fn cmd_sfx(opts: SfxOpts) -> Result<()> {
    let stub = locate_sfx_stub(opts.sfx_opts.ui, opts.sfx_opts.stub.as_deref())?;
    let report = build_sfx(&stub, &opts.input, &opts.output, &opts.sfx_opts.config)
        .with_context(|| format!("creating SFX '{}'", opts.output.display()))?;
    println!(
        "Created {} self-extractor: {} (stub {} + archive {} + config {} + trailer {} = {})",
        report.format.display_name(),
        opts.output.display(),
        format_bytes(report.stub_bytes),
        format_bytes(report.archive_bytes),
        format_bytes(report.config_bytes),
        format_bytes(report.trailer_bytes),
        format_bytes(report.total_bytes),
    );
    Ok(())
}

fn locate_sfx_stub(ui: SfxUiMode, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("SFX stub not found at '{}'", p.display());
        }
        return Ok(p.to_path_buf());
    }
    let (base, feature_hint) = match ui {
        SfxUiMode::Cli => (
            "arcmax-sfx",
            "--no-default-features --features sfx-stub --bin arcmax-sfx",
        ),
        SfxUiMode::Gui => (
            "arcmax-sfx-gui",
            "--no-default-features --features sfx-gui --bin arcmax-sfx-gui",
        ),
    };
    let stub_name = if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    };

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(&stub_name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("sfx").join(&stub_name));
                candidates.push(parent.join("release").join(&stub_name));
                candidates.push(parent.join("debug").join(&stub_name));
            }
        }
    }
    candidates.push(PathBuf::from("target").join("sfx").join(&stub_name));
    candidates.push(PathBuf::from("target").join("release").join(&stub_name));
    candidates.push(PathBuf::from("target").join("debug").join(&stub_name));

    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }

    bail!(
        "Could not locate SFX stub '{stub_name}'. Build it with:\n  \
         cargo build --profile sfx {feature_hint}\n\
         or pass --stub <path>"
    );
}

// ============================================================================
// Filesystem helpers
// ============================================================================

/// Recursively walk a path and add all files to the writer.
/// Directories are stored with the directory name as the archive prefix.
/// Plain files are stored under their filename only.
fn add_path<W: Write + Seek>(writer: &mut ArchiveWriter<W>, path: &Path) -> Result<()> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .with_context(|| format!("non-UTF-8 filename: {}", path.display()))?;
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        writer
            .add_file(name, &data)
            .with_context(|| format!("adding {name}"))?;
        return Ok(());
    }

    // Directory: use directory name as prefix.
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("non-UTF-8 directory name: {}", path.display()))?;

    for entry in WalkDir::new(path).sort_by_file_name() {
        let entry = entry.with_context(|| format!("walking {}", path.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(path)
            .expect("walkdir always returns paths under root");
        let rel_str = rel
            .to_str()
            .with_context(|| format!("non-UTF-8 path: {}", rel.display()))?;
        let arc_path = format!("{base_name}/{}", rel_str.replace('\\', "/"));
        let data = std::fs::read(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        writer
            .add_file(&arc_path, &data)
            .with_context(|| format!("adding {arc_path}"))?;
    }
    Ok(())
}

/// Recursively walk a path and add all files/directories to a `FreeArcWriter`.
fn add_path_freearc<W: Write + Seek>(writer: &mut FreeArcWriter<W>, path: &Path) -> Result<()> {
    if path.is_file() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .with_context(|| format!("non-UTF-8 filename: {}", path.display()))?;
        writer
            .add_path(path, name)
            .with_context(|| format!("adding {name}"))?;
        return Ok(());
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("non-UTF-8 directory name: {}", path.display()))?;

    for entry in WalkDir::new(path).sort_by_file_name() {
        let entry = entry.with_context(|| format!("walking {}", path.display()))?;
        let rel = entry
            .path()
            .strip_prefix(path)
            .expect("walkdir always returns paths under root");
        let arc_path = if rel.as_os_str().is_empty() {
            base_name.to_string()
        } else {
            let rel_str = rel
                .to_str()
                .with_context(|| format!("non-UTF-8 path: {}", rel.display()))?;
            format!("{base_name}/{}", rel_str.replace('\\', "/"))
        };
        if entry.file_type().is_dir() || entry.file_type().is_file() {
            writer
                .add_path(entry.path(), &arc_path)
                .with_context(|| format!("adding {arc_path}"))?;
        }
    }
    Ok(())
}

/// Return (file_count, total_bytes) for a file or directory tree.
fn scan_path(path: &Path) -> Result<(u64, u64)> {
    let mut count = 0u64;
    let mut bytes = 0u64;
    for entry in WalkDir::new(path).sort_by_file_name() {
        let entry = entry.with_context(|| format!("scanning {}", path.display()))?;
        if entry.file_type().is_file() {
            bytes += entry.metadata()?.len();
            count += 1;
        }
    }
    Ok((count, bytes))
}

// ============================================================================
// Help / version
// ============================================================================

fn print_help() {
    println!(
        "arcmax {version} — fast native CLI .arc decompressor & archiver",
        version = env!("CARGO_PKG_VERSION")
    );
    println!("Auto-detects FreeArc (.arc), Classic SEA ARC (.arc), and ArcMax (.arc).");
    println!();
    println!("USAGE:");
    println!("  arcmax extract <input.arc> [dest-dir] [-o <dir>] [-p <password>]");
    println!("  arcmax list    <input.arc> [-p <password>]");
    println!("  arcmax verify  <input.arc> [-p <password>]");
    println!("  arcmax repair  <input.arc>");
    println!("  arcmax sfx     <input.arc> [output.exe] [--sfx-ui cli|gui] [--stub <path>] [SFX options...]");
    println!("  arcmax create  <output.arc> <path...> [--format arcmax|freearc] [--method zstd|auto|amxf+zstd] [--sfx] [--level 22] [--block 256M] [--volume <SIZE>] [--recovery <PCT>] [-e <CIPHER>] [-p <PASS>]");
    println!("  arcmax                                           — interactive wizard");
    println!();
    println!("OPTIONS:");
    println!("  -f, --format   FMT         Archive format for create: arcmax (default) or freearc");
    println!("  -o, --output   DIR         Destination directory for extract (default: .)");
    println!("  -p, --password PASS        Password for encrypted FreeArc archives");
    println!("  -e, --encrypt  CIPHER      Encryption cipher for --format freearc (e.g. aes-256, twofish-256/cfb)");
    println!("  -m, --method   METHOD      Compression method or AMXF pipeline (e.g. zstd, auto, safetensors+zstd, gguf+lzma, coff+lzma, pdb+lzma, pagededup+zstd, bcn+lzma, sqlite+zstd)");
    println!("  -l, --level    N           Compression level (default: 22 for zstd, 5 for freearc)");
    println!("  -b, --block    N[K|M|G]    Solid block size for create (default: 256M)");
    println!("  -v, --volume   N[K|M|G]    Split output into multi-volume files (.001, .002, ...)");
    println!("  -r, --recovery PCT         Add Reed-Solomon recovery record (1-100%)");
    println!();
    println!("SFX OPTIONS (for `arcmax sfx` and `arcmax create --sfx`):");
    println!("      --sfx                  Wrap output into a self-extracting executable");
    println!("      --sfx-ui   cli|gui     SFX stub UI: cli (default) or gui (WinZip-style liminalkit)");
    println!("      --stub     PATH        Explicit SFX stub binary (cross-platform supported)");
    println!("      --sfx-dir  PATH        Default extract dir (tokens: {{cwd}}, {{exe_dir}}, {{temp}}, {{desktop}})");
    println!("      --sfx-overwrite MODE   Overwrite policy: prompt (default), always, skip, newer");
    println!("      --sfx-silent           Unattended extraction without interactive prompts");
    println!("      --sfx-auto-close       Close GUI automatically after extraction completes");
    println!("      --sfx-title TEXT       Window / banner title");
    println!("      --sfx-banner TEXT      Introductory banner message (alias: --sfx-message)");
    println!("      --sfx-license FILE     License file requiring acceptance before extraction");
    println!("      --sfx-icon FILE        Embedded .ico / .png window icon");
    println!("      --sfx-run CMD          Program/script to launch after verified extraction");
    println!("      --sfx-run-args ARGS    Arguments passed to --sfx-run");
    println!("      --sfx-run-wait         Wait for --sfx-run to finish");
    println!("      --sfx-delete-temp      Extract to temp, run --sfx-run, and delete temp on exit");
    println!();
    println!("ALIASES: extract=x/e, list=l/t, verify=v, create=c, repair=r");
}

fn print_version() {
    println!("arcmax {}", env!("CARGO_PKG_VERSION"));
}

// ============================================================================
// Entry point
// ============================================================================

pub fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match parse_args(&args)? {
        Command::Create(opts) => cmd_create(opts),
        Command::Extract(opts) => cmd_extract(opts),
        Command::List(opts) => cmd_list(opts),
        Command::Verify(opts) => cmd_verify(opts),
        Command::Repair(opts) => cmd_repair(opts),
        Command::Sfx(opts) => cmd_sfx(opts),
        Command::Interactive => interactive_wizard(),
        Command::Help => {
            print_help();
            Ok(())
        }
        Command::Version => {
            print_version();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arcmax_cli_unit_test_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cli_create_list_verify_extract_multi_volume_with_recovery() {
        let root = temp_dir("cli_vol_rec");
        let src = root.join("payload");
        std::fs::create_dir_all(&src).unwrap();
        let data = b"CLI multi-volume recovery test content! ".repeat(400);
        std::fs::write(src.join("data.txt"), &data).unwrap();

        let base_arc = root.join("out.arc");
        let vol1 = root.join("out.arc.001");
        let extract_dir = root.join("extracted");

        let args = vec![
            "arcmax".to_string(),
            "create".to_string(),
            base_arc.to_string_lossy().into_owned(),
            src.to_string_lossy().into_owned(),
            "--method".to_string(),
            "store".to_string(),
            "--volume".to_string(),
            "4K".to_string(),
            "--recovery".to_string(),
            "15".to_string(),
        ];
        match parse_args(&args).unwrap() {
            Command::Create(opts) => {
                assert_eq!(opts.volume_size, Some(4096));
                assert_eq!(opts.recovery_percent, 15);
                cmd_create(opts).unwrap();
            }
            _ => panic!("expected Command::Create"),
        }

        assert!(vol1.exists());
        assert!(root.join("out.arc.002").exists());
        assert!(root.join("out.arc.003").exists());

        cmd_list(ListOpts {
            input: vol1.clone(),
            password: None,
        })
        .unwrap();
        cmd_verify(VerifyOpts {
            input: vol1.clone(),
            password: None,
        })
        .unwrap();
        cmd_extract(ExtractOpts {
            input: vol1,
            dest: extract_dir.clone(),
            password: None,
        })
        .unwrap();

        assert_eq!(std::fs::read(extract_dir.join("payload/data.txt")).unwrap(), data);

        let _ = std::fs::remove_dir_all(&root);
    }
}
