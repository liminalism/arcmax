//! `arcmax-ship` — CLI for lossy game-ship `.glb` cooking, `AMXG` GPU-ready
//! package creation, inspection, and head-to-head benchmarking vs. LZMA2.

use std::fs::File;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use arcmax::archive::ArchiveWriter;
use arcmax::{CodecPipeline, Method};
use arcmax_gameship::{
    compress_glb_ship, cook_glb, decompress_glb_ship, AmxgPackage, GlbShipNormalMode,
    GlbShipOptions, GlbShipPreset, PackageBuildOptions,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return Ok(());
    }
    match args[0].as_str() {
        "cook" => cmd_cook(&args[1..]),
        "pack-glb" => cmd_pack_glb(&args[1..]),
        "unpack" => cmd_unpack(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        other => bail!("unknown command '{other}' (use --help)"),
    }
}

fn print_help() {
    println!("arcmax-ship {} — lossy game-ship GLB cooker & AMXG GPU package tool", env!("CARGO_PKG_VERSION"));
    println!();
    println!("USAGE:");
    println!("  arcmax-ship cook     <out.arc> <inputs...> [--preset high|balanced|compact] [--pos-bits N] [--uv-bits N] [--nrm oct16|oct10|oct8|recompute|angle] [--maxtex N] [--tex-quality Q] [--bcn] [--method zstd:19] [--block 2M] [--threads N]");
    println!("  arcmax-ship pack-glb <out.arc> <model.glb> [--preset high|balanced|compact] [--khr-quant] [--maxtex N] [--tex-quality Q] [--method lzma2:9:d64m]");
    println!("  arcmax-ship unpack   <in.arc>  <dest-dir>");
    println!("  arcmax-ship inspect  <in.arc>");
    println!("  arcmax-ship bench    <model.glb>");
}

fn parse_ship_flags(
    args: &[String],
) -> Result<(Vec<String>, GlbShipOptions, String, usize, usize)> {
    let mut positionals = Vec::new();
    let mut opts = GlbShipOptions::default();
    let mut method = "zstd:19".to_string();
    let mut block_size = 2 * 1024 * 1024usize;
    let mut threads = 0usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preset" => {
                i += 1;
                let v = args.get(i).context("missing value after --preset")?;
                opts = GlbShipPreset::parse(v)?.options();
            }
            "--pos-bits" => {
                i += 1;
                opts.pos_bits = args.get(i).context("missing --pos-bits")?.parse()?;
            }
            "--uv-bits" => {
                i += 1;
                opts.uv_bits = args.get(i).context("missing --uv-bits")?.parse()?;
            }
            "--nrm" | "--normal" => {
                i += 1;
                let v = args.get(i).context("missing --nrm")?;
                opts.normal_mode = GlbShipNormalMode::parse(v)?;
            }
            "--khr-quant" => opts.emit_khr_quantization = true,
            "--maxtex" => {
                i += 1;
                opts.max_texture_dim = Some(args.get(i).context("missing --maxtex")?.parse()?);
            }
            "--tex-quality" => {
                i += 1;
                opts.texture_quality = Some(args.get(i).context("missing --tex-quality")?.parse()?);
            }
            "--bcn" => opts.encode_bcn_textures = true,
            "--method" | "-m" => {
                i += 1;
                method = args.get(i).context("missing --method")?.clone();
            }
            "--block" | "-b" => {
                i += 1;
                block_size = parse_size(args.get(i).context("missing --block")?)?;
            }
            "--threads" | "-j" => {
                i += 1;
                threads = args.get(i).context("missing --threads")?.parse()?;
            }
            other if !other.starts_with('-') => positionals.push(other.to_string()),
            other => bail!("unknown flag '{other}'"),
        }
        i += 1;
    }
    opts.validate()?;
    Ok((positionals, opts, method, block_size, threads))
}

fn parse_size(s: &str) -> Result<usize> {
    let s = s.trim();
    let (num, mul) = match s.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 1024usize),
        Some(b'm' | b'M') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    Ok(num.parse::<usize>()? * mul)
}

fn cmd_cook(args: &[String]) -> Result<()> {
    let (pos, ship, method_str, block_size, threads) = parse_ship_flags(args)?;
    if pos.len() < 2 {
        bail!("cook requires <out.arc> <inputs...>");
    }
    let out = PathBuf::from(&pos[0]);
    let inputs: Vec<PathBuf> = pos[1..].iter().map(PathBuf::from).collect();
    let method = Method::from_str(&method_str)?;

    let t0 = Instant::now();
    let report = AmxgPackage::build(
        &out,
        &inputs,
        PackageBuildOptions {
            ship,
            method,
            block_size,
            threads,
            dedup: true,
        },
    )?;
    let elapsed = t0.elapsed().as_secs_f64();
    let ratio = report.package_bytes as f64 / report.raw_input_bytes.max(1) as f64 * 100.0;
    println!(
        "Cooked {} mesh(es) + {} unique texture(s) into {} in {:.2}s",
        report.mesh_count,
        report.unique_texture_count,
        out.display(),
        elapsed
    );
    println!(
        "  Raw GLB: {:.2} MB -> AMXG Package: {:.2} MB ({:.1}%) | Mesh GPU VRAM: {:.2} MB",
        report.raw_input_bytes as f64 / 1e6,
        report.package_bytes as f64 / 1e6,
        ratio,
        report.total_gpu_vram_bytes as f64 / 1e6,
    );
    Ok(())
}

fn cmd_pack_glb(args: &[String]) -> Result<()> {
    let (pos, ship, method_str, block_size, threads) = parse_ship_flags(args)?;
    if pos.len() < 2 {
        bail!("pack-glb requires <out.arc> <model.glb...>");
    }
    let out = PathBuf::from(&pos[0]);
    let method = Method::from_str(&method_str)?;

    let file = File::create(&out)?;
    let mut writer = ArchiveWriter::new(file)?
        .with_method(method)
        .try_with_block_threshold(block_size)?
        .with_threads(threads);

    let mut total_raw = 0u64;
    for inp in &pos[1..] {
        let p = Path::new(inp);
        let raw = std::fs::read(p)?;
        total_raw += raw.len() as u64;
        let cooked = cook_glb(&raw, ship)?;
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("model.glb");
        if ship.emit_khr_quantization {
            writer.add_file(fname, &cooked.glb_bytes)?;
        } else {
            writer.add_file(&format!("{fname}.glbs"), &cooked.glbs_bytes)?;
        }
        println!(
            "  {fname}: ACMR {:.2} -> {:.2} | pos_err {:.5} | nrm_mean {:.2}° | uv_err {:.5}",
            cooked.acmr_before,
            cooked.acmr_after,
            cooked.metrics.pos_max_rel,
            cooked.metrics.normal_mean_deg,
            cooked.metrics.uv_max_err,
        );
    }
    writer.finish()?;
    let out_sz = std::fs::metadata(&out)?.len();
    println!(
        "Packed {:.2} MB -> {:.2} MB ({:.1}%)",
        total_raw as f64 / 1e6,
        out_sz as f64 / 1e6,
        out_sz as f64 / total_raw.max(1) as f64 * 100.0
    );
    Ok(())
}

fn cmd_unpack(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("unpack requires <in.arc> <dest-dir>");
    }
    let input = Path::new(&args[0]);
    let dest = Path::new(&args[1]);
    std::fs::create_dir_all(dest)?;

    let mut reader = arcmax::archive::AnyArchiveReader::open_file(input, None)?;
    let mut count = 0usize;
    reader.extract_all(|p, is_dir, data| {
        if is_dir {
            return Ok(());
        }
        let (rel_path, out_bytes) = if let Some(stripped) = p.path.strip_suffix(".glbs") {
            let glb = arcmax_gameship::decode_glbs(&data)?;
            (stripped.to_string(), glb)
        } else {
            (p.path.clone(), data)
        };
        let safe = arcmax::archive::sanitize_entry_path(&rel_path)?;
        let dst = dest.join(safe);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dst, out_bytes)?;
        count += 1;
        Ok(())
    })?;
    println!("Unpacked {count} file(s) to {}", dest.display());
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("inspect requires <in.arc>");
    }
    let path = Path::new(&args[0]);
    let t0 = Instant::now();
    let mut pkg = AmxgPackage::open(path)?;
    let open_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let meshes: Vec<String> = pkg.list_meshes().into_iter().map(str::to_string).collect();
    let textures: Vec<String> = pkg.list_textures().into_iter().map(str::to_string).collect();
    println!(
        "Opened {} in {:.2} ms | {} mesh(es), {} unique texture(s)",
        path.display(),
        open_ms,
        meshes.len(),
        textures.len()
    );
    for m in &meshes {
        let tm = Instant::now();
        let asset = pkg.load_mesh(m)?;
        let load_ms = tm.elapsed().as_secs_f64() * 1000.0;
        let nverts: usize = asset.meshlets.iter().map(|ml| ml.positions_q.len()).sum();
        let ntris: usize = asset.meshlets.iter().map(|ml| ml.indices.len() / 3).sum();
        println!(
            "  {m}: {} meshlet(s), {} verts, {} tris, {:.2} MB GPU VRAM, {} tex ref(s) (loaded in {:.2} ms)",
            asset.meshlets.len(),
            nverts,
            ntris,
            asset.total_mesh_vram_bytes() as f64 / 1e6,
            asset.textures.len(),
            load_ms,
        );
    }
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("bench requires <model.glb>");
    }
    let path = Path::new(&args[0]);
    let raw = std::fs::read(path)?;
    let raw_mb = raw.len() as f64 / 1e6;
    println!(
        "=== {} ({:.2} MB) ===",
        path.file_name().unwrap().to_string_lossy(),
        raw_mb
    );

    let run_core = |_label: &str, method_str: &str, data: &[u8]| -> Result<(usize, f64, f64)> {
        let m = Method::from_str(method_str)?;
        let t0 = Instant::now();
        let mut comp = Vec::with_capacity(data.len() / 2);
        CodecPipeline::new(m)
            .with_block_size(128 * 1024 * 1024)
            .compress(Cursor::new(data), &mut comp)?;
        let enc = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let mut dec = Vec::with_capacity(data.len());
        CodecPipeline::new(Method::Store).decompress(Cursor::new(&comp), &mut dec)?;
        let dec_s = t1.elapsed().as_secs_f64();
        Ok((comp.len(), enc, dec_s))
    };

    let (base_sz, base_e, base_d) = run_core("lzma2:9:d64m", "lzma2:9:d64m", &raw)?;
    println!(
        "  {:<36} {:>7.2} MB ({:>5.1}%) | vs lzma2:   0.0% | enc {:>5.1}s | dec {:>4.2}s",
        "lzma2:9:d64m (raw baseline)",
        base_sz as f64 / 1e6,
        100.0 * base_sz as f64 / raw.len() as f64,
        base_e,
        base_d
    );

    for (label, m) in [
        ("glb v2 + lzma2:9 (100% bit-exact)", "glb+lzma2:9:d64m"),
        ("glb:reorder v2 + lzma2:9 (lossless)", "glb:reorder+lzma2:9:d64m"),
        ("glb:reorder v2 + zstd:22 (lossless)", "glb:reorder+zstd:22"),
    ] {
        let (sz, e, d) = run_core(label, m, &raw)?;
        let save = 100.0 * (1.0 - sz as f64 / base_sz as f64);
        println!(
            "  {:<36} {:>7.2} MB ({:>5.1}%) | vs lzma2: {:>+6.1}% | enc {:>5.1}s | dec {:>4.2}s",
            label,
            sz as f64 / 1e6,
            100.0 * sz as f64 / raw.len() as f64,
            -save,
            e,
            d
        );
    }

    for (label, opts, backend) in [
        ("ship=high + lzma2:9 (16b/oct10)", GlbShipPreset::High.options(), "lzma2:9:d64m"),
        ("ship=balanced + lzma2:9 (14b/oct8)", GlbShipPreset::Balanced.options(), "lzma2:9:d64m"),
        ("ship=balanced + zstd:22 (14b/oct8)", GlbShipPreset::Balanced.options(), "zstd:22"),
        (
            "ship=balanced:nrm=recompute + lzma2",
            GlbShipOptions {
                normal_mode: GlbShipNormalMode::RecomputeArea,
                ..GlbShipPreset::Balanced.options()
            },
            "lzma2:9:d64m",
        ),
        ("ship=compact + lzma2:9 (12b/2K/q85)", GlbShipPreset::Compact.options(), "lzma2:9:d64m"),
    ] {
        let t0 = Instant::now();
        let (comp, rep) = compress_glb_ship(&raw, opts, Method::from_str(backend)?)?;
        let enc = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let dec = decompress_glb_ship(&comp)?;
        let dec_s = t1.elapsed().as_secs_f64();
        assert_eq!(dec.len(), rep.glb_bytes.len());
        let save = 100.0 * (1.0 - comp.len() as f64 / base_sz as f64);
        println!(
            "  {:<36} {:>7.2} MB ({:>5.1}%) | vs lzma2: {:>+6.1}% | enc {:>5.1}s | dec {:>4.2}s | pos={:.5} nrm={:.2}°",
            label,
            comp.len() as f64 / 1e6,
            100.0 * comp.len() as f64 / raw.len() as f64,
            -save,
            enc,
            dec_s,
            rep.metrics.pos_max_rel,
            rep.metrics.normal_mean_deg,
        );
    }

    // AMXG Cooked Package benchmark
    let tmp_pkg = std::env::temp_dir().join(format!("arcmax_ship_bench_{}.arc", std::process::id()));
    for (label, ship_opts, method_s) in [
        ("AMXG balanced + zstd:22", GlbShipPreset::Balanced.options(), "zstd:22"),
        (
            "AMXG compact+BCn + zstd:22",
            GlbShipOptions {
                encode_bcn_textures: true,
                ..GlbShipPreset::Compact.options()
            },
            "zstd:22",
        ),
    ] {
        let t0 = Instant::now();
        let rep = AmxgPackage::build(
            &tmp_pkg,
            &[path.to_path_buf()],
            PackageBuildOptions {
                ship: ship_opts,
                method: Method::from_str(method_s)?,
                block_size: 4 * 1024 * 1024,
                threads: 4,
                dedup: true,
            },
        )?;
        let enc = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let mut pkg = AmxgPackage::open(&tmp_pkg)?;
        let mesh_name = pkg.list_meshes()[0].to_string();
        let _asset = pkg.load_mesh(&mesh_name)?;
        let load_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let save = 100.0 * (1.0 - rep.package_bytes as f64 / base_sz as f64);
        println!(
            "  {:<36} {:>7.2} MB ({:>5.1}%) | vs lzma2: {:>+6.1}% | enc {:>5.1}s | open+load {:>5.1}ms | VRAM {:.1}MB",
            label,
            rep.package_bytes as f64 / 1e6,
            100.0 * rep.package_bytes as f64 / raw.len() as f64,
            -save,
            enc,
            load_ms,
            rep.total_gpu_vram_bytes as f64 / 1e6,
        );
    }
    let _ = std::fs::remove_file(&tmp_pkg);
    Ok(())
}
