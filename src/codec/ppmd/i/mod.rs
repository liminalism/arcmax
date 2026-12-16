pub(crate) mod coder;
mod model;
pub(crate) mod suballoc;

use std::io::{self, Read, Write};

use crate::codec::ppmd::{PpmdOptions, PpmdVariant};
use crate::error::{ArcError, Result};
use coder::{RangeDecoder, RangeEncoder};
use model::{PpmdIModel, SYM_END};

fn validate_i_options(options: PpmdOptions) -> Result<()> {
    options.validate()?;
    if options.variant != PpmdVariant::I {
        return Err(ArcError::InvalidMethod(
            "PPMd-I codec requires PpmdVariant::I options".to_string(),
        ));
    }
    Ok(())
}

/// Pure-Rust FreeArc PPMd Variant I rev. 1 encoder (orders `2..=128`, `r0`/`r1`/`r2`).
pub struct PpmdIEncoder<W: Write> {
    model: PpmdIModel,
    rc: RangeEncoder<W>,
    finished: bool,
}

impl<W: Write> PpmdIEncoder<W> {
    pub fn new(writer: W, options: PpmdOptions) -> Result<Self> {
        validate_i_options(options)?;
        Ok(Self {
            model: PpmdIModel::new(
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

    /// Finish encoding by writing the EOF escape path (`-1`) and flushing the 4-byte range state.
    pub fn finish(mut self) -> io::Result<W> {
        if !self.finished {
            let _ = self.model.encode_symbol(&mut self.rc, SYM_END)?;
            self.rc.flush()?;
            self.finished = true;
        }
        Ok(self.rc.writer)
    }

    #[allow(dead_code)]
    pub fn finish_with_end_marker(mut self, with_end_marker: bool) -> io::Result<W> {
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

impl<W: Write> Write for PpmdIEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for &b in buf {
            let cont = self.model.encode_symbol(&mut self.rc, b as i32)?;
            if !cont {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PPMd-I encoder stopped unexpectedly before EOF",
                ));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.rc.writer.flush()
    }
}

/// Pure-Rust FreeArc PPMd Variant I rev. 1 decoder (orders `2..=128`, `r0`/`r1`/`r2`).
pub struct PpmdIDecoder<R: Read> {
    model: PpmdIModel,
    rc: RangeDecoder<R>,
    finished: bool,
}

impl<R: Read> PpmdIDecoder<R> {
    pub fn new(reader: R, options: PpmdOptions) -> Result<Self> {
        validate_i_options(options)?;
        let rc = RangeDecoder::new(reader).map_err(|e| ArcError::Codec {
            codec: "ppmd",
            message: format!("PPMd-I decoder init failed: {e}"),
        })?;
        Ok(Self {
            model: PpmdIModel::new(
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

impl<R: Read> Read for PpmdIDecoder<R> {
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
