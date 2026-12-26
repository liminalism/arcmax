# arcmax

A 100% pure-Rust, MIT-licensed `.arc` archive library and CLI with zero C/C++ FFI dependencies.

`arcmax` reads, verifies, extracts, repairs, and creates **FreeArc** (`ArC\x01`), **Classic SEA ARC / PKARC** (`0x1A`), and **ArcMax** (`ARCMAX\x01\x00`) archives, and provides a modular suite of pure-Rust compression codecs, prefilters, encryption ciphers, Reed-Solomon recovery records, and multi-volume splitting.

---

## Highlights

- **100% Pure Rust, MIT Licensed** — no `cc` build script, no bundled C/C++ libraries, no system dependencies.
- **Official FreeArc 0.67 / 0.666 Interoperability** — read and write FreeArc `.arc` archives across multi-stage pipelines, solid blocks, directory entries, timestamps, legacy & `:f` password encryption, and constant-memory streaming extraction.
- **Full Pure-Rust Codec Suite** — symmetric encode & decode for FreeArc's specialty codecs (`ppmd`, `tor`/`tornado`, `grzip`, `rep`, `dict`, `srep`, `lzp`, `mm`, `tta`, `delta`, `exe`/`bcj`, `dispack`, parallel `4x4`) alongside `lzma`/`lzma2`/`xz`, `zstd`, `lz4`, `brotli`, `snappy`, and `deflate`/`zlib`.
- **Complete PPMd Family** — pure-Rust PPMd Variant I rev. 1 (FreeArc, orders `2..=128`, `r0` Restart / `r1` CutOff / `r2` Freeze), PPMdH / PPMd7a, PPMd7 (7z), PPMd8 (ZIP method 98), PPMd-J, PPMd-G, and RAR3-PPMd.
- **Built-in Encryption, Recovery & Multi-Volume Support** — pure-Rust AES, Blowfish, Twofish, and Serpent (CTR & CFB), AVX2/SSSE3 + Rayon GF(2⁸) Reed-Solomon recovery records (`arcmax repair`), and `.001`/`.002` multi-volume archives.

---

## Installation

### From Source

```bash
git clone https://github.com/liminalism/arcmax
cd arcmax
cargo build --release --bin arcmax
```

### As a Rust Library

```toml
[dependencies]
arcmax = "0.3"
```

For a minimal pure-Rust core library build (no CLI, no optional modern codecs):

```toml
[dependencies]
arcmax = { version = "0.3", default-features = false }
```

---

## CLI Usage

Format detection is automatic across FreeArc, Classic SEA ARC, ArcMax, and `.001` multi-volume sets.

```bash
# Extract any .arc archive (or .001 multi-volume set)
arcmax extract archive.arc ./output_dir
arcmax x archive.arc.001 -o ./output_dir

# Extract an encrypted FreeArc archive
arcmax extract secret.arc ./output_dir -p mypassword

# List contents and detected container format
arcmax list archive.arc

# Verify integrity without writing files to disk
arcmax verify archive.arc

# Create an ArcMax archive (optional multi-volume split, AMXF / GLB filters, or Reed-Solomon recovery)
arcmax create out.arc ./folder --method zstd --level 22
arcmax create weights.arc ./model.safetensors --method safetensors+zstd:3
arcmax create meshes.arc ./models/ --method glb+zstd:3
arcmax create bundle.arc ./mixed_dir   # default method: adaptive, chosen per file type
arcmax create out.arc ./folder --volume 10M --recovery 10

# Create a standalone Self-Extracting Archive (CLI or WinZip-style liminalkit GUI stub)
arcmax sfx out.arc installer.exe --sfx-ui gui --sfx-title "MyApp Setup" --sfx-banner "Extract MyApp files" --sfx-dir "{cwd}/MyApp" --sfx-overwrite always
arcmax create installer.exe ./folder --method amxf+zstd:3 --sfx --sfx-ui cli --sfx-run setup.bat --sfx-run-wait

# Build the SFX stubs (CLI stub is in the root crate; GUI stub is in unpublished crates/arcmax-sfx-gui)
cargo build --profile sfx --no-default-features --features sfx-stub --bin arcmax-sfx
cargo build --profile sfx -p arcmax-sfx-gui --bin arcmax-sfx-gui

# Create an official FreeArc 0.67-compatible archive (with optional encryption & recovery)
arcmax create out.arc ./folder --format freearc --method rep:16m+exe+delta+lzma:16m
arcmax create secret.arc ./folder --format freearc -e aes-256 -p mypassword --recovery 10

# Repair a damaged archive in place using its recovery record
arcmax repair out.arc

# Launch interactive wizard
arcmax
```

| Command | Aliases | Description |
|---|---|---|
| `extract <input.arc> [dest] [-o dir] [-p pass]` | `x`, `e` | Extract archive contents (also supports SFX `.exe`) |
| `list <input.arc> [-p pass]` | `l`, `t` | List archive entries and format |
| `verify <input.arc> [-p pass]` | `v` | Verify checksums without extracting |
| `create <out.arc> <paths...> [opts]` | `c` | Create an ArcMax, FreeArc (`--format freearc`), or SFX (`--sfx`) archive |
| `sfx <in.arc> [out.exe] [sfx-opts]` | — | Wrap an ArcMax/FreeArc archive into a configurable self-extractor |
| `repair <input.arc>` | `r` | Repair a damaged archive via Reed-Solomon recovery |

---

## Library Quick Start

### Auto-detect and extract any `.arc` archive

```rust
use std::path::Path;
use arcmax::archive::AnyArchiveReader;

let mut archive = AnyArchiveReader::open_file(Path::new("sample.arc"), None)?;
println!("Format: {}", archive.format().display_name());

for entry in archive.entries() {
    println!("{} ({} bytes, {})", entry.path, entry.original_size, entry.method);
}

archive.extract_to_dir(Path::new("./out"), |_progress| {})?;
```

### Create an official FreeArc-compatible archive

```rust
use std::fs::File;
use arcmax::archive::{FreeArcOptions, FreeArcWriter};

let file = File::create("bundle.arc")?;
let mut writer = FreeArcWriter::new(
    file,
    FreeArcOptions {
        compression: "rep:16m+exe+delta+lzma:16m".to_string(),
        compression_level: 5,
        encryption: None,
        password: None,
    },
)?
.with_recovery_percent(10);

writer.add_file("docs/readme.txt", b"Hello FreeArc from pure Rust!")?;
writer.finish()?;
```

### Self-describing compressed (and optionally encrypted) byte streams

```rust
use std::str::FromStr;
use arcmax::{compress_with, decompress, CompressionOptions, Method};

let method = Method::from_str("ppmd:o8:mem16m").unwrap();
let frame = compress_with(b"repeated text ".repeat(512).as_slice(),
    CompressionOptions::default().with_method(method))?;
let plain = decompress(&frame)?;
```

---

## Supported Formats & Codecs

### Archive Containers

| Format | Magic | Read | Write | Integrity | Recovery | Multi-Volume |
|---|---|:---:|:---:|---|:---:|:---:|
| **FreeArc** (`.arc`) | `ArC\x01` | Yes | Yes | CRC-32 | Reed-Solomon (`BlockType::Recovery`) | `.001`+ |
| **ArcMax** (`.arc`) | `ARCMAX\x01\x00` | Yes | Yes | BLAKE3 | Reed-Solomon (`AMXR`) | `.001`+ |
| **Classic SEA ARC / PKARC** (`.arc`) | `0x1A` | Yes (methods 1–9) | — | CRC-16/ARC | — | — |

### Compression Codecs & Prefilters

- **FreeArc native codecs (encode & decode):** `store`/`storing`, `lzma`, `lzma2`, `ppmd`, `tor`/`tornado`, `grzip`, `rep`, `dict`, `srep` (M0–M5), `lzp`, `mm`, `tta`, `delta` (table-detecting), `exe`/`bcj`, `dispack`, `4x4` (Rayon parallel).
- **PPMd variants:** `ppmd` / `ppmdi` (Variant I rev. 1, orders `2..=128`, `r0`/`r1`/`r2`), `ppmdh` / `ppmd7a`, `ppmd7` (7z, up to order `64`), `ppmd8` (ZIP method 98), `ppmdj`, `ppmdg`, `rar3ppmd`.
- **Additional codecs & filters:** `xz`, `zstd` (`mzstd`), `lz4`, `brotli`, `snappy`, `deflate`/`zlib`, `ooxml`, `rawbayer`, `rowfilter`, `floatxor`, `lpc`, `tokendict`, `sqltemplate`.
- **ArcMax-only density codecs:** `bwt` (block sorting with context mixing), `bcj2` (x86/x86-64 branch splitter, e.g. `bcj2+lzma2:9:d64m`; chosen by `adaptive` for executables), `fot` (subword text filter for LZ backends, e.g. `fot+zstd:19`), and `jxl` (optional feature).
- **Encryption:** `aes-128`/`192`/`256`, `blowfish-448`, `twofish-128`/`192`/`256`, `serpent-128`/`192`/`256` (CTR & CFB, cascadable, PBKDF2-HMAC-SHA512 & optional Argon2id).

---

## Cargo Features

Minimum Supported Rust Version (MSRV): **1.89** (verified in CI).

Default features enable the `arcmax` CLI binary, specialized filters, and all optional pure-Rust codecs:

| Feature | Default | Enables |
|---|:---:|---|
| `cli` | Yes | `arcmax` CLI binary (`walkdir`, `filters-encode`, `glb`, `fot`) |
| `glb` | Yes | Full GLB/glTF 2.0 mesh prefilter (`glb-encode` + `glb-decode`) |
| `glb-encode` | via `glb` | GLB/glTF 2.0 encoding & canonical mesh reordering (`glb-decode`) |
| `glb-decode` | via `glb-encode` | Decode-only GLB/glTF 2.0 inverse filter (minimal footprint for stubs) |
| `fot` | Yes | Subword text filter (`fot-encode` + `fot-decode`) |
| `jxl` | No | Byte-exact JPEG XL recompression of JPEG, PNG, TIFF, BMP and PNM (`jpxl`, `preflate-rs`; needs Rust 1.97). Archives using it need this feature to extract. |
| `filters-encode` | Yes | Encoding paths for specialized AMXF & domain prefilters (decoders are always compiled) |
| `sfx-stub` | No | Minimal decode-only `arcmax-sfx` self-extractor stub (`fot-decode`, `glb-decode`, `zstd-decode`, `argon2`, `deflate`) |
| `zstd` | Yes | Full Zstandard compression & decompression via pure-Rust `mzstd` (`zstd-decode` + `mzstd/compression`) |
| `zstd-decode` | via `zstd` | Decode-only Zstandard via `mzstd` (no encoder tables) |
| `lz4` | Yes | LZ4 via `lz4_flex` |
| `brotli` | Yes | Brotli via `brotli` |
| `snappy` | Yes | Snappy via `snap` |
| `deflate` | Yes | Deflate / zlib via `flate2` (`zlib-rs`) |
| `ooxml` | Yes | OOXML / ODF container unwrapper (`zip`) |
| `tar-zst` | Yes | `.tar.zst` archive helpers (`tar`, `zstd`) |
| `mmap` | Yes | Memory-mapped file reads (`memmap2`) |
| `argon2` | Yes | Argon2id key derivation (`argon2`; default KDF for new ArcMax encryption) |
| `unstable-tagged-offsets` | No | Experimental tagged-offset allocator optimization in PPMd-H |

The WinZip-style GUI self-extractor stub (`arcmax-sfx-gui`, powered by `liminalkit`) lives in the unpublished workspace crate [`crates/arcmax-sfx-gui`](crates/arcmax-sfx-gui/Cargo.toml) so the published `arcmax` crate remains 100% crates.io-compatible.

### GLB / glTF 2.0 Compression & Game-Ship Asset Packages

- **Core `arcmax` (100% lossless, `GLBF v2`):** `glb` (100% bit-exact, including pure-Rust baseline JPEG Huffman↔DCT band-plane transcoding and 64-entry edge/vertex FIFO index coding) and `glb:reorder` (semantic-lossless vertex canonicalization + pixel-exact PNG `IDAT` SubGreen/MED unwrap with exact byte-length preservation via RFC 2083 `aMXp` padding). Pass `:img=raw` to disable embedded image transcoding. ArcMax archives also embed an O(1) seekable block-offset table (`FLAG_BLOCK_OFFSETS`) while staying backward-compatible with older archives.
- **Lossy Game-Ship Mode & GPU-Ready `AMXG` Packages (non-default workspace crate [`crates/arcmax-gameship`](crates/arcmax-gameship/Cargo.toml)):** Keeps core `arcmax` strictly lossless while providing the `arcmax-ship` CLI and `arcmax_gameship` Rust library (`cook_glb`, `compress_glb_ship`, `AmxgAsset`, `AmxgPackage`): Tipsify GPU vertex-cache optimization, 10–16-bit AABB quantization, octahedral (`oct8`/`oct10`/`oct16`) or zero-byte recomputed normals, optional `KHR_mesh_quantization` output, pure-Rust texture downscaling + BC1/BC5 GPU block encoding, cross-model BLAKE3 texture deduplication, and O(1) seekable loading directly into Rust engines (`cargo run --release -p arcmax-gameship --bin arcmax-ship -- --help`).

---

## Development & Testing

```bash
# Run the full test suite (unit, codec round-trips, CLI, and 25 official FreeArc golden fixtures)
cargo test --all-targets

# Verify minimal pure-Rust library build
cargo test --lib --no-default-features

# Dry-run crates.io package verification
cargo package --allow-dirty
```

---

## License

Licensed under the [MIT License](LICENSE). Third-party credits are in [NOTICE.md](NOTICE.md). The optional `jxl` feature, off by default, pulls in the LGPL-3.0-or-later crate `cabac`.
