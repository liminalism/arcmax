use std::io::{Read, Write};

use crate::codec::traits::CodecReport;
use crate::error::Result;

use super::{fill, invalid, read_block, CHUNK, MAX_PLAIN};

pub fn dict_decompress(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    Ok(decompress(input, output)?.bytes_out)
}

pub(super) fn decompress(input: &mut dyn Read, output: &mut dyn Write) -> Result<CodecReport> {
    let mut report = CodecReport::default();
    let mut data = Vec::new();
    let mut buffer = Vec::new();
    let mut header = [0; 4];
    loop {
        match fill(input, &mut header)? {
            0 => break,
            4 => (),
            _ => return Err(invalid("truncated size")),
        }
        let size = i32::from_le_bytes(header);
        if size == 0 || size == i32::MIN {
            return Err(invalid("invalid block size"));
        }
        let count = size.unsigned_abs() as usize;
        report.bytes_in += 4 + count as u64;
        let length = if size < 0 {
            stored(input, output, &mut data, count)?
        } else {
            read_block(input, &mut data, count)?;
            if data.len() != count {
                return Err(invalid("truncated coded block"));
            }
            let (book, body) = Book::parse(&data)?;
            buffer.resize(CHUNK, 0);
            book.expand(body, output, &mut buffer)?
        };
        report.bytes_out += length as u64;
    }
    Ok(report)
}

fn stored(
    input: &mut dyn Read,
    output: &mut dyn Write,
    data: &mut Vec<u8>,
    count: usize,
) -> Result<usize> {
    if count > MAX_PLAIN {
        return Err(invalid("stored block exceeds 256 MiB"));
    }
    let mut left = count;
    while left > 0 {
        let n = CHUNK.min(left);
        read_block(input, data, n)?;
        if data.len() != n {
            return Err(invalid("truncated stored block"));
        }
        output.write_all(data)?;
        left -= n;
    }
    Ok(count)
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, tail) = data
        .split_at_checked(n)
        .ok_or_else(|| invalid("incomplete dictionary"))?;
    *data = tail;
    Ok(head)
}

#[derive(Clone, Copy, Default)]
struct Span {
    offset: u32,
    length: u32,
}

impl Span {
    fn literal(byte: u32) -> Self {
        Self {
            offset: byte,
            length: 1,
        }
    }

    fn lead(index: u32) -> Self {
        Self {
            offset: index,
            length: 0,
        }
    }
}

const SHORT: usize = 8;

struct Book {
    actions: [Span; 256],
    pairs: Vec<Span>,
    strings: Vec<u8>,
    max_storage: usize,
    longest: usize,
}

impl Book {
    fn parse(mut data: &[u8]) -> Result<(Self, &[u8])> {
        let kinds = take(&mut data, 256)?;
        let leads = kinds.iter().filter(|&&kind| kind == 1).count();
        let keeps = take(&mut data, leads * 256)?;
        if keeps.first().is_some_and(|&keep| keep != 0) {
            return Err(invalid("first code has a prefix"));
        }
        let mut book = Self {
            actions: [Span::default(); 256],
            pairs: Vec::with_capacity(keeps.len() + 256),
            strings: (0..=255).collect(),
            max_storage: 256 + data.len() + keeps.len() * 255 + SHORT,
            longest: 1,
        };
        let mut first = 0;
        for (i, &kind) in kinds.iter().enumerate() {
            book.actions[i] = match kind {
                0 => Span::literal(i as u32),
                1 => {
                    first += 256;
                    Span::lead(first - 256)
                }
                n => book.append(Span::default(), take(&mut data, n as usize)?)?,
            };
        }
        let separator = take(&mut data, 1)?[0];
        let mut last = Span::default();
        for &keep in keeps {
            let n = data
                .iter()
                .position(|&b| b == separator)
                .ok_or_else(|| invalid("missing separator"))?;
            let tail = take(&mut data, n + 1)?;
            last.length = last.length.min(u32::from(keep));
            last = book.append(last, &tail[..n])?;
            book.pairs.push(last);
        }
        let escape = take(&mut data, 1)?[0];
        book.actions[escape as usize] = Span::lead(book.pairs.len() as u32);
        book.pairs.extend((0..256).map(Span::literal));
        book.strings.extend([0; SHORT]);
        Ok((book, data))
    }

    fn append(&mut self, prefix: Span, tail: &[u8]) -> Result<Span> {
        let offset = self.strings.len();
        let length = prefix.length as usize + tail.len();
        let needed = offset + length + SHORT;
        if needed > self.strings.capacity() {
            let target = needed
                .max(self.strings.capacity().saturating_mul(2))
                .min(self.max_storage);
            self.strings
                .try_reserve_exact(target - offset)
                .map_err(|_| invalid("dictionary too large"))?;
        }
        let start = prefix.offset as usize;
        self.strings
            .extend_from_within(start..start + prefix.length as usize);
        self.strings.extend_from_slice(tail);
        self.longest = self.longest.max(length);
        Ok(Span {
            offset: offset as u32,
            length: length as u32,
        })
    }

    #[inline]
    fn next(&self, body: &mut &[u8]) -> Result<Span> {
        let span = self.actions[body[0] as usize];
        *body = &body[1..];
        if span.length == 0 {
            let (&c, rest) = body
                .split_first()
                .ok_or_else(|| invalid("incomplete code"))?;
            *body = rest;
            return Ok(self.pairs[span.offset as usize + c as usize]);
        }
        Ok(span)
    }

    fn check_size(&self, mut body: &[u8]) -> Result<()> {
        let mut left = MAX_PLAIN;
        while !body.is_empty() {
            left = left
                .checked_sub(self.next(&mut body)?.length as usize)
                .ok_or_else(|| invalid("decoded block exceeds 256 MiB"))?;
        }
        Ok(())
    }

    fn expand(&self, mut body: &[u8], output: &mut dyn Write, buffer: &mut [u8]) -> Result<usize> {
        if body.len() > MAX_PLAIN / self.longest {
            self.check_size(body)?;
        }
        let mut produced = 0;
        let mut used = 0;
        while !body.is_empty() {
            let span = self.next(&mut body)?;
            let start = span.offset as usize;
            let n = span.length as usize;
            let width = n.max(SHORT);
            produced += n;
            if used + width > CHUNK {
                output.write_all(&buffer[..used])?;
                used = 0;
            }
            if n <= SHORT {
                buffer[used..used + SHORT].copy_from_slice(&self.strings[start..start + SHORT]);
            } else if n <= CHUNK {
                buffer[used..used + n].copy_from_slice(&self.strings[start..start + n]);
            } else {
                for part in self.strings[start..start + n].chunks(CHUNK) {
                    output.write_all(part)?;
                }
                continue;
            }
            used += n;
        }
        output.write_all(&buffer[..used])?;
        Ok(produced)
    }
}
