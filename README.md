# arcmax

Fast native Rust CLI `.arc` decompressor & archiver (restored from OpenArc's git history and upgraded for standalone use).

## Supported `.arc` formats (auto-detected)

- **FreeArc (`.arc`, `ArC\x01`)** — solid-block batched extraction & verification with CRC-32 checks, subdirectory preservation, password decryption (`-p`), and native Rust decoders for `store`/`storing`, `lzma`, `lzma2`, `ppmd` (PPMd-H), `tor`/`tornado`, `grzip`, `rep`, `dict`, `srep`, `mm`, `delta`, `lzp`, `exe`/`bcj`, `dispack`, `4x4` (parallelized via Rayon), `zstd`, `lz4`, `brotli`, `snappy`, `deflate`/`zlib`, and `xz`.
- **Classic SEA ARC / PKARC (`.arc`, `0x1A`)** — methods 1–9 (stored, RLE90 packed, Huffman squeezed, static/dynamic LZW crunched, PKARC 13-bit squashed) with CRC-16/ARC verification.
- **ArcMax (`.arc`, `ARCMAX\x01\x00`)** — create, list, verify, and extract with BLAKE3 integrity verification.

## Usage

```powershell
# Extract any .arc file (FreeArc, Classic SEA ARC, or ArcMax)
arcmax extract archive.arc .\output_dir
arcmax x archive.arc -o .\output_dir

# Extract an encrypted FreeArc archive
arcmax extract secret.arc .\output_dir -p mypassword

# List archive contents & detected format
arcmax list archive.arc

# Verify archive integrity without writing files
arcmax verify archive.arc

# Create an ArcMax archive
arcmax create out.arc .\folder --method zstd --level 22

# Interactive wizard (no arguments)
arcmax
```

## Build

```powershell
cargo build --release --bin arcmax
# Binary: target\release\arcmax.exe
```
