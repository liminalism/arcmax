use std::io::{self, Read, Write};

const RC_TOP: u32 = 1 << 24;
const RC_BOT: u32 = 1 << 15;
const IO_BUF_CAP: usize = 8192;

#[derive(Clone, Copy, Default)]
pub(crate) struct SubRange {
    pub(crate) low_count: u32,
    pub(crate) high_count: u32,
    pub(crate) scale: u32,
}

pub(crate) struct RangeEncoder<W: Write> {
    pub(crate) low: u32,
    pub(crate) range: u32,
    pub(crate) writer: W,
    buf: [u8; IO_BUF_CAP],
    pos: usize,
}

impl<W: Write> RangeEncoder<W> {
    pub(crate) fn new(writer: W) -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            writer,
            buf: [0u8; IO_BUF_CAP],
            pos: 0,
        }
    }

    #[inline(always)]
    fn write_byte(&mut self, b: u8) -> io::Result<()> {
        if self.pos == IO_BUF_CAP {
            self.flush_buf()?;
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    #[cold]
    fn flush_buf(&mut self) -> io::Result<()> {
        if self.pos > 0 {
            self.writer.write_all(&self.buf[..self.pos])?;
            self.pos = 0;
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn encode_symbol(&mut self, sr: &SubRange) {
        self.range /= sr.scale;
        self.low = self.low.wrapping_add(sr.low_count.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(sr.high_count - sr.low_count);
    }

    #[inline(always)]
    pub(crate) fn shift_encode_symbol(&mut self, sr: &SubRange, shift: u32) {
        self.range >>= shift;
        self.low = self.low.wrapping_add(sr.low_count.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(sr.high_count - sr.low_count);
    }

    #[inline(always)]
    pub(crate) fn normalize(&mut self) -> io::Result<()> {
        while (self.low ^ self.low.wrapping_add(self.range)) < RC_TOP
            || (self.range < RC_BOT && {
                self.range = 0u32.wrapping_sub(self.low) & (RC_BOT - 1);
                true
            })
        {
            self.write_byte((self.low >> 24) as u8)?;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        for _ in 0..4 {
            self.write_byte((self.low >> 24) as u8)?;
            self.low <<= 8;
        }
        self.flush_buf()?;
        self.writer.flush()
    }
}

pub(crate) struct RangeDecoder<R: Read> {
    pub(crate) low: u32,
    pub(crate) code: u32,
    pub(crate) range: u32,
    pub(crate) reader: R,
    buf: [u8; IO_BUF_CAP],
    pos: usize,
    len: usize,
}

impl<R: Read> RangeDecoder<R> {
    pub(crate) fn new(reader: R) -> io::Result<Self> {
        let mut dec = Self {
            low: 0,
            code: 0,
            range: u32::MAX,
            reader,
            buf: [0u8; IO_BUF_CAP],
            pos: 0,
            len: 0,
        };
        let mut code = 0u32;
        for _ in 0..4 {
            let b = dec.read_byte()?;
            code = (code << 8) | b;
        }
        dec.code = code;
        Ok(dec)
    }

    #[cold]
    fn refill(&mut self) -> io::Result<()> {
        self.pos = 0;
        loop {
            match self.reader.read(&mut self.buf) {
                Ok(0) => {
                    self.len = 0;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in PPMd-I range decoder",
                    ));
                }
                Ok(n) => {
                    self.len = n;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[inline(always)]
    fn read_byte(&mut self) -> io::Result<u32> {
        if self.pos >= self.len {
            self.refill()?;
        }
        let b = self.buf[self.pos] as u32;
        self.pos += 1;
        Ok(b)
    }

    #[inline(always)]
    pub(crate) fn get_current_count(&mut self, scale: u32) -> io::Result<u32> {
        if scale == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PPMd-I range decoder scale is zero",
            ));
        }
        self.range /= scale;
        if self.range == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PPMd-I range decoder range underflow",
            ));
        }
        Ok(self.code.wrapping_sub(self.low) / self.range)
    }

    #[inline(always)]
    pub(crate) fn get_current_shift_count(&mut self, shift: u32) -> io::Result<u32> {
        self.range >>= shift;
        if self.range == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PPMd-I range decoder range underflow",
            ));
        }
        Ok(self.code.wrapping_sub(self.low) / self.range)
    }

    #[inline(always)]
    pub(crate) fn remove_subrange(&mut self, sr: &SubRange) {
        self.low = self.low.wrapping_add(self.range.wrapping_mul(sr.low_count));
        self.range = self.range.wrapping_mul(sr.high_count - sr.low_count);
    }

    #[inline(always)]
    pub(crate) fn normalize(&mut self) -> io::Result<()> {
        while (self.low ^ self.low.wrapping_add(self.range)) < RC_TOP
            || (self.range < RC_BOT && {
                self.range = 0u32.wrapping_sub(self.low) & (RC_BOT - 1);
                true
            })
        {
            let b = self.read_byte()?;
            self.code = (self.code << 8) | b;
            self.range <<= 8;
            self.low <<= 8;
        }
        Ok(())
    }
}
