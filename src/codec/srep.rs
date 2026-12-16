use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::traits::{Codec, CodecReport, Direction, MemoryUsage};
use crate::error::Result;
use crate::srep::SrepConfig;

const STREAM_BUF_SIZE: usize = 64 * 1024;
static SREP_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempSpoolFile {
    path: PathBuf,
    file: File,
}

impl TempSpoolFile {
    fn create() -> io::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..16 {
            let seq = SREP_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("arcmax_srep_{pid}_{seq}.tmp"));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate temp SREP spool file",
        ))
    }
}

impl Drop for TempSpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn copy_bounded(src: &mut dyn Read, dst: &mut dyn Write) -> io::Result<u64> {
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = match src.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok(total)
}

#[derive(Debug, Clone)]
pub struct SrepCodec {
    options: SrepConfig,
}

impl SrepCodec {
    pub fn new(options: SrepConfig) -> Self {
        Self { options }
    }

    pub fn options(&self) -> &SrepConfig {
        &self.options
    }
}

impl Codec for SrepCodec {
    fn name(&self) -> &'static str {
        "srep"
    }

    fn compress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut in_spool = TempSpoolFile::create()?;
        copy_bounded(input, &mut in_spool.file)?;
        in_spool.file.flush()?;
        in_spool.file.seek(SeekFrom::Start(0))?;

        let mut out_spool = TempSpoolFile::create()?;
        let report = crate::srep::compress(
            &mut in_spool.file,
            &mut out_spool.file,
            self.options.clone(),
        )?;
        out_spool.file.flush()?;
        out_spool.file.seek(SeekFrom::Start(0))?;

        let bytes_out = copy_bounded(&mut out_spool.file, output)?;

        Ok(CodecReport {
            bytes_in: report.bytes_in,
            bytes_out,
        })
    }

    fn decompress(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
        let mut in_spool = TempSpoolFile::create()?;
        let bytes_in = copy_bounded(input, &mut in_spool.file)?;
        in_spool.file.flush()?;
        in_spool.file.seek(SeekFrom::Start(0))?;

        let mut out_spool = TempSpoolFile::create()?;
        let report = crate::srep::decompress(&mut in_spool.file, &mut out_spool.file)?;
        out_spool.file.flush()?;
        out_spool.file.seek(SeekFrom::Start(0))?;

        copy_bounded(&mut out_spool.file, output)?;

        Ok(CodecReport {
            bytes_in,
            bytes_out: report.bytes_out,
        })
    }

    fn memory_usage(&self, _direction: Direction) -> MemoryUsage {
        MemoryUsage {
            working_bytes: (self.options.block_size + self.options.dict_size) as u64,
            ..MemoryUsage::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn srep_codec_spools_and_roundtrips_without_read_to_end() {
        let data: Vec<u8> = b"SrepCodec streaming temp spool test payload 0123456789\n"
            .iter()
            .copied()
            .cycle()
            .take(128 * 1024)
            .collect();
        let mut codec = SrepCodec::new(SrepConfig::default());
        let mut compressed = Vec::new();
        let rep = codec
            .compress(&mut Cursor::new(&data), &mut compressed)
            .unwrap();
        assert_eq!(rep.bytes_in, data.len() as u64);
        assert_eq!(rep.bytes_out, compressed.len() as u64);

        let mut decoded = Vec::new();
        let drep = codec
            .decompress(&mut Cursor::new(&compressed), &mut decoded)
            .unwrap();
        assert_eq!(drep.bytes_in, compressed.len() as u64);
        assert_eq!(drep.bytes_out, data.len() as u64);
        assert_eq!(decoded, data);
    }
}
