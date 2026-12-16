mod model;

use std::io::{self, Read, Write};

use crate::codec::ppmd::i::coder::{RangeDecoder, RangeEncoder};
use crate::codec::ppmd::{PpmdOptions, PpmdVariant};
use crate::error::{ArcError, Result};
use model::{Rar3PpmdModel, SYM_END};

fn validate_rar3_options(options: PpmdOptions) -> Result<()> {
    options.validate()?;
    if options.variant != PpmdVariant::Rar3 {
        return Err(ArcError::InvalidMethod(
            "RAR3-PPMd codec requires PpmdVariant::Rar3 options".to_string(),
        ));
    }
    Ok(())
}

/// Pure-Rust RAR3 (RAR 2.9–4.x) PPMd encoder (orders `2..=64`).
pub struct Rar3PpmdEncoder<W: Write> {
    model: Rar3PpmdModel,
    rc: RangeEncoder<W>,
    finished: bool,
}

impl<W: Write> Rar3PpmdEncoder<W> {
    pub fn new(writer: W, options: PpmdOptions) -> Result<Self> {
        validate_rar3_options(options)?;
        Ok(Self {
            model: Rar3PpmdModel::new(options.order, options.memory_size as u32),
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

impl<W: Write> Write for Rar3PpmdEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &b in buf {
            let cont = self.model.encode_symbol(&mut self.rc, b as i32)?;
            if !cont {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "RAR3-PPMd encoder stopped unexpectedly before EOF",
                ));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.rc.writer.flush()
    }
}

/// Pure-Rust RAR3 (RAR 2.9–4.x) PPMd decoder (orders `2..=64`).
pub struct Rar3PpmdDecoder<R: Read> {
    model: Rar3PpmdModel,
    rc: RangeDecoder<R>,
    finished: bool,
}

impl<R: Read> Rar3PpmdDecoder<R> {
    pub fn new(reader: R, options: PpmdOptions) -> Result<Self> {
        validate_rar3_options(options)?;
        let rc = RangeDecoder::new(reader).map_err(|e| ArcError::Codec {
            codec: "ppmd",
            message: format!("RAR3-PPMd decoder init failed: {e}"),
        })?;
        Ok(Self {
            model: Rar3PpmdModel::new(options.order, options.memory_size as u32),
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

impl<R: Read> Read for Rar3PpmdDecoder<R> {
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
