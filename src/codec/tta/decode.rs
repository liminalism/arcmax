use std::io::{self, Read};

use super::{invalid, predict, rice, samples, Format, PcmLayout, SAMPLES};

fn next_word(input: &mut impl Read) -> io::Result<Option<[u8; 4]>> {
    let mut bytes = [0; 4];
    if input.read(&mut bytes[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut bytes[1..])?;
    Ok(Some(bytes))
}

fn number(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn raw_planes(input: &mut impl Read, count: usize) -> io::Result<Vec<i32>> {
    let mut values = Vec::new();
    let mut buffer = [0; 8192];
    while values.len() < count {
        let n = buffer.len().min((count - values.len()) * 4);
        input.read_exact(&mut buffer[..n])?;
        values.extend(
            buffer[..n]
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(i32::from_le_bytes),
        );
    }
    Ok(values)
}

fn packed_planes(
    input: &mut impl Read,
    packed: usize,
    count: usize,
    samples: usize,
) -> io::Result<Vec<i32>> {
    if count == 0 || count > packed * 8 {
        return Err(invalid("impossible tta sample count"));
    }
    let mut payload = Vec::new();
    if input.take(packed as u64).read_to_end(&mut payload)? != packed {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut unpack = rice::Unpack::new(&payload);
    let mut values = vec![0; count];
    for plane in values.chunks_exact_mut(samples) {
        unpack.plane(plane)?;
    }
    unpack.finish()?;
    Ok(values)
}

enum State {
    Header,
    Stored,
    Frames(Format),
    End,
}

pub(crate) struct TtaReader<R: Read> {
    inner: R,
    state: State,
    remaining: usize,
    frame: Vec<u8>,
    pos: usize,
}

impl<R: Read> TtaReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            state: State::Header,
            remaining: 0,
            frame: Vec::new(),
            pos: 0,
        }
    }

    fn header(&mut self) -> io::Result<State> {
        let Some([level, flags, channels, bits]) = next_word(&mut self.inner)? else {
            return Ok(State::End);
        };
        if level > 3 || flags > 3 {
            return Err(invalid("invalid tta level or flags"));
        }
        if level == 0 {
            return Ok(State::Stored);
        }
        let layout = PcmLayout {
            is_float: flags & 1 != 0,
            channels,
            bits,
            offset: number(&mut self.inner)?,
        };
        if !Format::supports(layout) {
            return Err(invalid("invalid tta layout"));
        }
        self.remaining = layout.offset as usize;
        Ok(State::Frames(Format {
            layout,
            level,
            raw: flags & 2 != 0,
        }))
    }

    fn next_frame(&mut self, format: Format) -> io::Result<()> {
        self.frame = Vec::new();
        self.pos = 0;
        let Some(length) = next_word(&mut self.inner)? else {
            self.state = State::End;
            return Ok(());
        };
        let n = u32::from_le_bytes(length) as usize;
        let stride = format.layout.stride();
        let samples = n / stride;
        if samples > SAMPLES {
            return Err(invalid("tta frame too long"));
        }
        let count = samples * format.planes();
        let mut values = if format.raw {
            raw_planes(&mut self.inner, count)?
        } else {
            let packed = number(&mut self.inner)? as usize;
            if packed >= n {
                return Err(invalid("invalid packed length"));
            }
            if packed == 0 {
                self.remaining = n;
                return Ok(());
            }
            packed_planes(&mut self.inner, packed, count, samples)?
        };
        self.remaining = n % stride;
        if samples == 0 {
            return Ok(());
        }
        for plane in values.chunks_exact_mut(samples) {
            predict::transform::<false>(plane, format.layout.width(), format.level);
        }
        self.frame = samples::interleave(&mut values, format.layout, samples);
        Ok(())
    }
}

impl<R: Read> Read for TtaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.frame.len() {
                let n = buf.len().min(self.frame.len() - self.pos);
                buf[..n].copy_from_slice(&self.frame[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.remaining > 0 {
                let n = buf.len().min(self.remaining);
                self.inner.read_exact(&mut buf[..n])?;
                self.remaining -= n;
                return Ok(n);
            }
            match self.state {
                State::Header => self.state = self.header()?,
                State::Stored => return self.inner.read(buf),
                State::Frames(format) => self.next_frame(format)?,
                State::End => return Ok(0),
            }
        }
    }
}
