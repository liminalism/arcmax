use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{Read, Seek, SeekFrom, Write};

use byteorder::{ByteOrder, LittleEndian as Le, ReadBytesExt};

use super::{
    add, allocation, digest::Check, reserve, spool::Spool, DecompressionReport, Result, Run,
    SrepError, FOOTER, MAGIC, NAME, RECORD,
};
use SrepError::Format;

struct Layout {
    version: u8,
    id: u8,
    digest: usize,
    check: Check,
    base: u32,
    start: u64,
    end: u64,
    sizes: Vec<u32>,
}

impl Layout {
    fn read(input: &mut (impl Read + Seek)) -> Result<Self> {
        let mut header = [0; 16];
        input.read_exact(&mut header)?;
        if Le::read_u32(&header) != MAGIC || Le::read_u32(&header[4..]) != NAME {
            return Err(Format("signature"));
        }
        let version = header[8];
        if !(1..=4).contains(&version) {
            return Err(Format("layout version"));
        }
        let base = Le::read_u32(&header[12..]);
        if version == 1 && base == 0 {
            return Err(Format("zero rounding unit"));
        }
        let mut key = [0; 255];
        let seed = &mut key[..header[10] as usize];
        input.read_exact(seed)?;
        let id = header[9];
        let digest = header[11].wrapping_add(16) as usize;
        let check = Check::new(id, seed, digest)?;
        let start = input.stream_position()?;
        let end = input.seek(SeekFrom::End(0))?;
        let mut layout = Self {
            version,
            id,
            digest,
            check,
            base,
            start,
            end,
            sizes: Vec::new(),
        };
        if version == 4 {
            layout.read_index(input)?;
        }
        Ok(layout)
    }

    fn read_index(&mut self, input: &mut (impl Read + Seek)) -> Result<()> {
        let available = self
            .end
            .checked_sub(self.start)
            .ok_or(Format("invalid extent"))?;
        if available < u64::from(FOOTER) {
            return Err(Format("missing index"));
        }
        input.seek(SeekFrom::End(-i64::from(FOOTER)))?;
        let total = input.read_u64::<Le>()?;
        let tail = input.read_u32::<Le>()?;
        if input.read_u32::<Le>()? != 1
            || input.read_u32::<Le>()? != !NAME
            || input.read_u32::<Le>()? != !MAGIC
        {
            return Err(Format("index footer"));
        }
        if tail < FOOTER || tail % 4 != 0 || add(total, u64::from(tail))? > available {
            return Err(Format("index extent"));
        }
        let count = (tail - FOOTER) / 4;
        let table = self.end - u64::from(tail);
        self.end = table - total;
        if u64::from(count) * (12 + self.digest as u64) > self.end - self.start {
            return Err(Format("too many indexed blocks"));
        }
        input.seek(SeekFrom::Start(table))?;
        let mut remaining = total;
        let mut reader = std::io::BufReader::new(input);
        for _ in 0..count {
            let size = reader.read_u32::<Le>()?;
            if size % RECORD != 0 || u64::from(size) > remaining {
                return Err(Format("index record size"));
            }
            remaining -= u64::from(size);
            reserve(&mut self.sizes, 1, "index sizes")?;
            self.sizes.push(size);
        }
        if remaining != 0 {
            return Err(Format("index total"));
        }
        Ok(())
    }

    fn select_order(&mut self, input: &mut (impl Read + Seek)) -> Result<Order> {
        let old = self.id == 1 && self.digest == 0;
        let ambiguous = self.version == 4 && matches!(self.id, 3 | 5);
        let recover = old && matches!(self.version, 2 | 4) && self.base != 512;
        if !recover && !ambiguous {
            return Ok(match self.version {
                1 | 2 => Order::Destination,
                4 if old => Order::Destination,
                _ => Order::Source,
            });
        }
        let mut scan = Frames::new(input, self)?;
        let (mut stored, mut fixed) = (true, true);
        while let Some(block) = scan.next()? {
            let fits = |base: u32| {
                let covered: u64 = scan
                    .records
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|r| u64::from(Le::read_u32(&r[12..]).wrapping_add(base)))
                    .sum();
                covered + u64::from(block.literals) == u64::from(block.original)
            };
            stored &= fits(self.base);
            fixed &= recover && fits(512);
            if !stored && !fixed {
                return if ambiguous {
                    Ok(Order::Source)
                } else {
                    Err(Format("match totals"))
                };
            }
            scan.input
                .seek(SeekFrom::Current(i64::from(block.literals)))?;
        }
        if ambiguous {
            return Ok(Order::Trial);
        }
        if !stored {
            self.base = 512;
        }
        Ok(Order::Destination)
    }
}

#[derive(Clone, Copy)]
enum Order {
    Source,
    Destination,
    Trial,
}

struct Block {
    literals: u32,
    original: u32,
    digest: [u8; 255],
}

struct Frames<'a, R> {
    input: &'a mut R,
    layout: &'a Layout,
    pos: u64,
    index_pos: u64,
    count: u64,
    records: Vec<u8>,
}

impl<'a, R: Read + Seek> Frames<'a, R> {
    fn new(input: &'a mut R, layout: &'a Layout) -> Result<Self> {
        input.seek(SeekFrom::Start(layout.start))?;
        Ok(Self {
            input,
            layout,
            pos: layout.start,
            index_pos: layout.end,
            count: 0,
            records: Vec::new(),
        })
    }

    fn next(&mut self) -> Result<Option<Block>> {
        let layout = self.layout;
        let indexed = layout.version == 4;
        if self.pos == layout.end {
            if indexed && self.count != layout.sizes.len() as u64 {
                return Err(Format("missing indexed block"));
            }
            return Ok(None);
        }
        let header_len = 12 + layout.digest;
        if add(self.pos, header_len as u64)? > layout.end {
            return Err(Format("truncated block header"));
        }
        let mut header = [0; 267];
        self.input.read_exact(&mut header[..header_len])?;
        let literals = Le::read_u32(&header);
        let original = Le::read_u32(&header[4..]);
        let inline = Le::read_u32(&header[8..]);
        if !indexed && literals == 0 && original == 0 {
            return Ok(None);
        }
        if original == 0 || literals > original || (indexed && inline != 0) {
            return Err(Format("block sizes"));
        }
        let body = self.pos + header_len as u64;
        self.pos = add(body, u64::from(inline) + u64::from(literals))?;
        let width = if layout.version == 1 { 12 } else { RECORD };
        if self.pos > layout.end || inline % width != 0 {
            return Err(Format("block extent"));
        }
        let size = if indexed {
            *layout
                .sizes
                .get(self.count as usize)
                .ok_or(Format("unindexed block"))?
        } else {
            inline
        };
        if indexed && size != 0 {
            self.input.seek(SeekFrom::Start(self.index_pos))?;
            self.index_pos += u64::from(size);
        }
        read_region(self.input, &mut self.records, 0, size as usize)?;
        self.records.truncate(size as usize);
        if indexed && size != 0 {
            self.input.seek(SeekFrom::Start(body))?;
        }
        self.count += 1;
        let mut digest = [0; 255];
        digest[..layout.digest].copy_from_slice(&header[12..header_len]);
        Ok(Some(Block {
            literals,
            original,
            digest,
        }))
    }
}

const GROWTH: usize = 1 << 20;

fn read_region(
    input: &mut impl Read,
    bytes: &mut Vec<u8>,
    mut start: usize,
    end: usize,
) -> Result<()> {
    while start < end {
        let next = end.min(bytes.len().saturating_add(GROWTH));
        if next > bytes.len() {
            let extra = next - bytes.len();
            reserve(bytes, extra, "block data")?;
            bytes.resize(next, 0);
        }
        input.read_exact(&mut bytes[start..next])?;
        start = next;
    }
    Ok(())
}

#[derive(Default)]
struct Schedule {
    pending: BinaryHeap<Reverse<Run>>,
    current: Vec<Run>,
}

impl Schedule {
    fn source(&mut self, records: &[u8], base: u32, start: u64, end: u64) -> Result<()> {
        let mut src = start;
        for r in records.as_chunks::<16>().0 {
            src = add(src, u64::from(Le::read_u32(r)))?;
            let distance = Le::read_u64(&r[4..]);
            let len = Le::read_u32(&r[12..]).wrapping_add(base);
            let dest = add(src, distance)?;
            if distance == 0 || len == 0 || add(src, u64::from(len))? > end {
                return Err(Format("invalid source match"));
            }
            add(dest, u64::from(len))?;
            self.pending
                .try_reserve(1)
                .map_err(|_| allocation::<Run>("future matches", self.pending.len() + 1))?;
            self.pending.push(Reverse(Run { dest, src, len }));
        }
        while self.pending.peek().is_some_and(|r| r.0.dest < end) {
            reserve(&mut self.current, 1, "matches")?;
            self.current.push(self.pending.pop().unwrap().0);
        }
        Ok(())
    }

    fn destination(&mut self, records: &[u8], layout: &Layout, start: u64, end: u64) -> Result<()> {
        let rounded = layout.version == 1;
        let width = if rounded { 12 } else { 16 };
        let unit = if rounded { layout.base } else { 1 };
        let mut cursor = start;
        for r in records.chunks_exact(width) {
            let dest = add(cursor, u64::from(Le::read_u32(r)))?;
            let offset = if rounded {
                u64::from(Le::read_u32(&r[4..]))
            } else {
                Le::read_u64(&r[4..])
            };
            let distance = offset
                .checked_mul(u64::from(unit))
                .ok_or(SrepError::Overflow("match distance"))?;
            let len = Le::read_u32(&r[width - 4..])
                .wrapping_mul(unit)
                .wrapping_add(layout.base);
            let aligned = dest - dest % u64::from(unit);
            let src = aligned
                .checked_sub(distance)
                .ok_or(Format("match before start"))?;
            cursor = add(dest, u64::from(len))?;
            if src >= dest || len == 0 || cursor > end {
                return Err(Format("invalid destination match"));
            }
            reserve(&mut self.current, 1, "matches")?;
            self.current.push(Run { dest, src, len });
        }
        Ok(())
    }

    fn validate(&self, start: u64, end: u64, literals: u32) -> Result<()> {
        let mut cursor = start;
        let mut needed = 0;
        for run in &self.current {
            if run.dest < cursor || run.end() > end {
                return Err(Format("overlapping or out-of-block destination"));
            }
            needed += run.dest - cursor;
            cursor = run.end();
        }
        if needed + (end - cursor) != u64::from(literals) {
            return Err(Format("literal count"));
        }
        Ok(())
    }
}

fn repeat<W: Read + Write + Seek>(
    out: &mut W,
    origin: u64,
    data: &mut Vec<u8>,
    start: u64,
    run: Run,
) -> Result<()> {
    let mut left = run.len as usize;
    let mut src = run.src;
    let mut dest = (run.dest - start) as usize;
    if src < start {
        let count = (start - src).min(left as u64) as usize;
        out.seek(SeekFrom::Start(add(origin, src)?))?;
        read_region(out, data, dest, dest + count)?;
        out.seek(SeekFrom::Start(add(origin, start)?))?;
        dest += count;
        left -= count;
        src += count as u64;
    }
    if left == 0 {
        return Ok(());
    }
    let mut from = (src - start) as usize;
    while left != 0 {
        let count = left.min(dest - from).min(GROWTH);
        let existing = count.min(data.len() - dest);
        data.copy_within(from..from + existing, dest);
        if existing < count {
            reserve(data, count - existing, "expanded match")?;
            data.extend_from_within(from + existing..from + count);
        }
        if count == GROWTH {
            from += count;
        }
        dest += count;
        left -= count;
    }
    Ok(())
}

fn decode<R: Read + Seek, W: Read + Write + Seek>(
    input: &mut R,
    output: &mut W,
    layout: &Layout,
    order: Order,
) -> Result<DecompressionReport> {
    let origin = output.stream_position()?;
    let mut frames = Frames::new(input, layout)?;
    let mut runs = Schedule::default();
    let mut start = 0;
    let mut data = Vec::new();
    while let Some(block) = frames.next()? {
        let end = add(start, u64::from(block.original))?;
        add(origin, end)?;
        runs.current.clear();
        match order {
            Order::Source | Order::Trial => {
                runs.source(&frames.records, layout.base, start, end)?
            }
            Order::Destination => runs.destination(&frames.records, layout, start, end)?,
        }
        runs.validate(start, end, block.literals)?;
        let mut cursor = 0;
        for &run in &runs.current {
            let dest = (run.dest - start) as usize;
            read_region(frames.input, &mut data, cursor, dest)?;
            repeat(output, origin, &mut data, start, run)?;
            cursor = dest + run.len as usize;
        }
        read_region(frames.input, &mut data, cursor, block.original as usize)?;
        data.truncate(block.original as usize);
        layout.check.verify(&data, &block.digest[..layout.digest])?;
        output.write_all(&data)?;
        start = end;
    }
    if !runs.pending.is_empty() {
        return Err(Format("unused future matches"));
    }
    if layout.version == 4 {
        frames.input.seek(SeekFrom::End(0))?;
    }
    Ok(DecompressionReport {
        bytes_out: start,
        blocks_decoded: frames.count,
    })
}

pub fn decompress<R: Read + Seek, W: Read + Write + Seek>(
    mut input: R,
    mut output: W,
) -> Result<DecompressionReport> {
    let mut layout = Layout::read(&mut input)?;
    let order = layout.select_order(&mut input)?;
    if !matches!(order, Order::Trial) {
        return decode(&mut input, &mut output, &layout, order);
    }
    let mut trial = Spool::new();
    let report = match decode(&mut input, &mut trial, &layout, Order::Source) {
        Ok(report) => report,
        Err(SrepError::Format(_) | SrepError::Overflow(_)) => {
            trial = Spool::new();
            decode(&mut input, &mut trial, &layout, Order::Destination)?
        }
        Err(err) => return Err(err),
    };
    trial.copy_to(&mut output)?;
    Ok(report)
}
