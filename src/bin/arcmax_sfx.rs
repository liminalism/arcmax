//! Minimal standalone pure-Rust Self-Extractor (SFX) CLI stub (`arcmax-sfx`).
//!
//! Build with:
//! ```text
//! cargo build --profile sfx --no-default-features --features sfx-stub --bin arcmax-sfx
//! ```
//!
//! Supports both **ArcMax** (`AMX2`/`AMXS`, BLAKE3 verified) and **FreeArc**
//! (`ArC\x01`, CRC-32 verified) payloads, full `AMXF` inverse filter decoding
//! (zero format parsers compiled in), baked-in `SfxConfig` TLV options, and
//! full recipient-side CLI overrides (`--info`, `--list`, `--verify`,
//! `--no-run`, `-o`, `--overwrite`, `-p`, `--silent`).

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use arcmax::archive::{
    extract_sfx_entries, read_sfx_config_file, resolve_sfx_dir, run_post_extract,
    AnyArchiveReader, OverwriteDecision, SfxConfig, SfxOverwriteMode,
};

enum Action {
    Extract,
    Info,
    List,
    Verify,
    Help,
}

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

    let mut action = Action::Extract;
    let mut dest_override: Option<PathBuf> = None;
    let mut overwrite_override: Option<SfxOverwriteMode> = None;
    let mut password: Option<String> = None;
    let mut silent_override = false;
    let mut no_run = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                action = Action::Help;
                break;
            }
            "--info" => action = Action::Info,
            "-l" | "--list" => action = Action::List,
            "-v" | "--verify" => action = Action::Verify,
            "--no-run" => no_run = true,
            "-y" | "--silent" | "/S" => silent_override = true,
            "-o" | "--output" => {
                i += 1;
                let dir = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing path after -o/--output"))?;
                dest_override = Some(PathBuf::from(dir));
            }
            "--overwrite" => {
                i += 1;
                let mode = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing mode after --overwrite"))?;
                overwrite_override = Some(SfxOverwriteMode::parse(mode)?);
            }
            "-p" | "--password" => {
                i += 1;
                let pw = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing value after -p/--password"))?;
                password = Some(pw.clone());
            }
            other if !other.starts_with('-') => {
                dest_override = Some(PathBuf::from(other));
            }
            other => {
                anyhow::bail!("unknown option '{other}' (use --help)");
            }
        }
        i += 1;
    }

    let name = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive.exe");

    if matches!(action, Action::Help) {
        print_help(name, &baked);
        return Ok(());
    }

    if matches!(action, Action::Info) {
        println!("Self-extracting arcmax archive: {name}");
        if baked.is_empty() {
            println!("Config:       default (no embedded SfxConfig block)");
        } else {
            print!("{}", baked.format_summary());
        }
        return Ok(());
    }

    let mut reader = AnyArchiveReader::open_file(&exe_path, password.as_deref()).map_err(|e| {
        anyhow::anyhow!("no embedded ArcMax/FreeArc payload found in self-extractor: {e}")
    })?;

    match action {
        Action::List => {
            println!("Format: {}", reader.format().display_name());
            let entries = reader.entries();
            let mut total = 0u64;
            for e in &entries {
                total += e.original_size;
                println!("{:>12}  {:<18}  {}", e.original_size, e.method, e.path);
            }
            println!("{} entries, {} bytes total", entries.len(), total);
        }
        Action::Verify => {
            let t0 = Instant::now();
            let (count, bytes) = reader.verify_with_progress(|p| {
                print!(
                    "\rVerifying [{}/{}] {}...",
                    p.file_index + 1,
                    p.total_files,
                    p.path
                );
                let _ = io::stdout().flush();
            })?;
            println!(
                "\rVerified {} files ({} bytes) in {:.2}s — OK",
                count,
                bytes,
                t0.elapsed().as_secs_f64()
            );
        }
        Action::Extract => {
            let silent = silent_override || baked.silent;
            let overwrite = overwrite_override.unwrap_or(if silent && baked.overwrite == SfxOverwriteMode::Prompt {
                SfxOverwriteMode::Always
            } else {
                baked.overwrite
            });

            if !silent {
                if let Some(title) = &baked.title {
                    println!("=== {title} ===");
                }
                if let Some(banner) = &baked.banner {
                    println!("{banner}");
                }
                if let Some(lic) = &baked.license {
                    println!("\n--- LICENSE ---\n{lic}\n---------------");
                    if !confirm_prompt("Do you accept the license terms? [y/N]: ")? {
                        anyhow::bail!("license declined; extraction aborted");
                    }
                }
            }

            let using_temp = baked.delete_temp && dest_override.is_none();
            let dest = dest_override.unwrap_or_else(|| {
                resolve_sfx_dir(baked.default_dir.as_deref(), &exe_path, baked.delete_temp)
            });

            let t0 = Instant::now();
            let count = extract_sfx_entries(
                &mut reader,
                &dest,
                overwrite,
                |existing| {
                    if silent {
                        return OverwriteDecision::Overwrite;
                    }
                    prompt_overwrite(existing)
                },
                |p| {
                    if !silent {
                        print!(
                            "\rExtracting [{}/{}] {}...",
                            p.file_index + 1,
                            p.total_files,
                            p.path
                        );
                        let _ = io::stdout().flush();
                    }
                },
            )?;

            if !silent {
                println!(
                    "\rExtracted {} files to '{}' in {:.2}s",
                    count,
                    dest.display(),
                    t0.elapsed().as_secs_f64()
                );
            }

            // Post-extract command (only runs after verified extraction succeeds!)
            if !no_run {
                if let Some(cmd) = &baked.run_cmd {
                    let full_cmd = if baked.run_args.is_empty() {
                        cmd.clone()
                    } else {
                        format!("{cmd} {}", baked.run_args.join(" "))
                    };
                    let proceed = if silent {
                        true
                    } else {
                        confirm_prompt(&format!(
                            "Run post-extract command `{full_cmd}`? [y/N]: "
                        ))?
                    };
                    if proceed {
                        let wait = baked.run_wait || using_temp;
                        let code = run_post_extract(cmd, &baked.run_args, &dest, wait)?;
                        if let Some(c) = code {
                            if c != 0 {
                                if using_temp {
                                    let _ = std::fs::remove_dir_all(&dest);
                                }
                                anyhow::bail!("post-extract command exited with code {c}");
                            }
                        }
                    }
                }
            }

            if using_temp {
                let _ = std::fs::remove_dir_all(&dest);
            }
        }
        Action::Help | Action::Info => unreachable!(),
    }

    Ok(())
}

fn print_help(name: &str, baked: &SfxConfig) {
    if let Some(title) = &baked.title {
        println!("{title} ({name})");
    } else {
        println!("Self-extracting arcmax archive ({name})");
    }
    println!();
    println!("Usage:");
    println!("  {name} [dest-dir]                       Extract all files");
    println!("  {name} -o <dir> [--overwrite MODE]      Extract to directory (prompt|always|skip|newer)");
    println!("  {name} --silent / -y                    Unattended extraction");
    println!("  {name} --no-run                         Extract without launching post-extract command");
    println!("  {name} --info                           Display baked-in SFX configuration");
    println!("  {name} --list   [-p <pass>]             List archive contents");
    println!("  {name} --verify [-p <pass>]             Verify integrity without writing files");
}

fn confirm_prompt(msg: &str) -> io::Result<bool> {
    print!("{msg}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let a = line.trim().to_ascii_lowercase();
    Ok(a == "y" || a == "yes")
}

fn prompt_overwrite(path: &std::path::Path) -> OverwriteDecision {
    print!(
        "\nFile exists: '{}'. Overwrite? [y]es / [a]ll / [n]o / [s]kip all / [q]uit: ",
        path.display()
    );
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return OverwriteDecision::Abort;
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => OverwriteDecision::Overwrite,
        "a" | "all" => OverwriteDecision::OverwriteAll,
        "n" | "no" => OverwriteDecision::Skip,
        "s" | "skip" => OverwriteDecision::SkipAll,
        _ => OverwriteDecision::Abort,
    }
}
