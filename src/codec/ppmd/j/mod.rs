mod coder;
mod model;
mod suballoc;

use std::io::{self, Read, Write};

use crate::codec::ppmd::{PpmdOptions, PpmdVariant};
use crate::error::{ArcError, Result};
use coder::{RangeDecoder, RangeEncoder};
use model::{PpmdJModel, SYM_END};

fn validate_j_options(options: PpmdOptions) -> Result<()> {
    options.validate()?;
    if options.variant != PpmdVariant::J {
        return Err(ArcError::InvalidMethod(
            "PPMd-J codec requires PpmdVariant::J options".to_string(),
        ));
    }
    Ok(())
}

/// Pure-Rust Shkarin PPMd Variant J rev. 1 encoder (orders `2..=128`, `r0`/`r1`/`r2`).
pub struct PpmdJEncoder<W: Write> {
    model: PpmdJModel,
    rc: RangeEncoder<W>,
    finished: bool,
}

impl<W: Write> PpmdJEncoder<W> {
    pub fn new(writer: W, options: PpmdOptions) -> Result<Self> {
        validate_j_options(options)?;
        Ok(Self {
            model: PpmdJModel::new(
                options.order,
                options.memory_size as u32,
                options.restore_method as u8,
            ),
            rc: RangeEncoder::new(writer),
            finished: false,
        })
    }

    #[allow(dead_code)]
    pub fn encode_symbol(&mut self, sym: i32) -> io::Result<bool> {
        self.model.encode_symbol(&mut self.rc, sym)
    }

    pub fn finish(mut self, with_end_marker: bool) -> io::Result<W> {
        if !self.finished {
            if with_end_marker {
                let _ = self.model.encode_symbol(&mut self.rc, SYM_END)?;
            }
            self.rc.flush()?;
            self.finished = true;
        }
        Ok(self.rc.writer)
    }
}

impl<W: Write> Write for PpmdJEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &b in buf {
            let cont = self.model.encode_symbol(&mut self.rc, b as i32)?;
            if !cont {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PPMd-J encoder stopped unexpectedly before EOF",
                ));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.rc.writer.flush()
    }
}

/// Pure-Rust Shkarin PPMd Variant J rev. 1 decoder (orders `2..=128`, `r0`/`r1`/`r2`).
pub struct PpmdJDecoder<R: Read> {
    model: PpmdJModel,
    rc: RangeDecoder<R>,
    finished: bool,
}

impl<R: Read> PpmdJDecoder<R> {
    pub fn new(reader: R, options: PpmdOptions) -> Result<Self> {
        validate_j_options(options)?;
        let rc = RangeDecoder::new(reader).map_err(|e| ArcError::Codec {
            codec: "ppmd",
            message: format!("PPMd-J decoder init failed: {e}"),
        })?;
        Ok(Self {
            model: PpmdJModel::new(
                options.order,
                options.memory_size as u32,
                options.restore_method as u8,
            ),
            rc,
            finished: false,
        })
    }

    pub fn decode_symbol(&mut self) -> io::Result<i32> {
        if self.finished {
            return Ok(SYM_END);
        }
        let sym = self.model.decode_symbol(&mut self.rc)?;
        if sym == SYM_END {
            self.finished = true;
        }
        Ok(sym)
    }
}

impl<R: Read> Read for PpmdJDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        let mut decoded = 0usize;
        for byte in buf.iter_mut() {
            match self.decode_symbol() {
                Ok(SYM_END) => {
                    self.finished = true;
                    break;
                }
                Ok(sym) => {
                    *byte = sym as u8;
                    decoded += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.finished = true;
                    return Ok(decoded);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(decoded)
    }
}
