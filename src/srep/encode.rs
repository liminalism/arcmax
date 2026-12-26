use std::collections::HashMap;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

use byteorder::{ByteOrder, LittleEndian as Le, WriteBytesExt};
use rand::RngCore;

use super::{
    allocation, digest::Check, reserve, search::Search, CompressionReport, OutputMode, Result, Run,
    SrepConfig, SrepError, FOOTER, MAGIC, NAME, RECORD,
};

struct Blocks {
    origin: u64,
    size: u64,
    step: u64,
    data: Vec<u8>,
}

impl Blocks {
    fn new(input: &mut impl Seek, step: usize) -> Result<Self> {
        if step == 0 || step > u32::MAX as usize {
            return Err(SrepError::Unsupported("block size"));
        }
        let origin = input.stream_position()?;
        let size = input
            .seek(SeekFrom::End(0))?
            .checked_sub(origin)
            .ok_or(SrepError::Overflow("input size"))?;
        Ok(Self {
            origin,
            size,
            step: step as u64,
            data: Vec::new(),
        })
    }

    fn read(&mut self, input: &mut (impl Read + Seek), start: u64) -> Result<()> {
        let n = (self.size - start).min(self.step) as usize;
        let more = n.saturating_sub(self.data.len());
        reserve(&mut self.data, more, "input block")?;
        self.data.resize(n, 0);
        input.seek(SeekFrom::Start(self.origin + start))?;
        input.read_exact(&mut self.data)?;
        Ok(())
    }
}

#[derive(Default)]
struct Plan {
    destinations: Vec<Run>,
    sources: Vec<Run>,
    counts: HashMap<u64, u32>,
}

impl Plan {
    fn record(&mut self, run: Run, blocks: &Blocks) -> Result<()> {
        let first = run.src / blocks.step;
        let head = (blocks.step - run.src % blocks.step).min(u64::from(run.len)) as u32;
        let last = first + u64::from(head < run.len);
        self.counts
            .try_reserve(2)
            .map_err(|_| allocation::<(u64, u32)>("source counts", self.counts.len() + 2))?;
        for index in first..=last {
            let limit = (blocks.size - index * blocks.step).min(blocks.step) as u32 / RECORD;
            if self.counts.get(&index).copied().unwrap_or(0) >= limit {
                return Ok(());
            }
        }
        reserve(&mut self.destinations, 1, "destination plan")?;
        reserve(&mut self.sources, 2, "source plan")?;
        self.destinations.push(run);
        self.sources.push(Run { len: head, ..run });
        if head < run.len {
            self.sources.push(Run {
                src: run.src + u64::from(head),
                dest: run.dest + u64::from(head),
                len: run.len - head,
            });
        }
        for index in first..=last {
            *self.counts.entry(index).or_default() += 1;
        }
        Ok(())
    }
}

struct Encoder<W: Write> {
    output: BufWriter<W>,
    base: u32,
    mode: OutputMode,
    digest: usize,
    check: Check,
}

impl<W: Write> Encoder<W> {
    fn new(output: W, config: &SrepConfig) -> Result<Self> {
        let version = match config.output_mode {
            OutputMode::IoLz => 2,
            OutputMode::FutureLz => 3,
            OutputMode::IndexLz => 4,
        };
        let base = u32::try_from(config.min_match.max(1))
            .map_err(|_| SrepError::Unsupported("minimum match"))?;
        let (id, n, digest) = config.hash.fields();
        let mut seed = [0; 32];
        if n != 0 {
            rand::rng().fill_bytes(&mut seed[..n]);
        }
        let check = Check::new(id, &seed[..n], digest)?;
        let mut output = BufWriter::new(output);
        output.write_u32::<Le>(MAGIC)?;
        output.write_u32::<Le>(NAME)?;
        output.write_all(&[version, id, n as u8, (digest as u8).wrapping_sub(16)])?;
        output.write_u32::<Le>(base)?;
        output.write_all(&seed[..n])?;
        Ok(Self {
            output,
            base,
            mode: config.output_mode,
            digest,
            check,
        })
    }

    fn records(&mut self, start: u64, runs: &[Run]) -> Result<()> {
        let mut prev = start;
        for &run in runs {
            let (pos, next) = match self.mode {
                OutputMode::IoLz => (run.dest, run.end()),
                OutputMode::FutureLz | OutputMode::IndexLz => (run.src, run.src),
            };
            let mut bytes = [0; 16];
            Le::write_u32(&mut bytes, (pos - prev) as u32);
            Le::write_u64(&mut bytes[4..], run.dest - run.src);
            Le::write_u32(&mut bytes[12..], run.len.wrapping_sub(self.base));
            self.output.write_all(&bytes)?;
            prev = next;
        }
        Ok(())
    }

    fn frame(
        &mut self,
        start: u64,
        data: &[u8],
        destinations: &[Run],
        inline: &[Run],
    ) -> Result<()> {
        let covered: u32 = destinations.iter().map(|r| r.len).sum();
        let size = data.len() as u32;
        self.output.write_u32::<Le>(size - covered)?;
        self.output.write_u32::<Le>(size)?;
        self.output.write_u32::<Le>(inline.len() as u32 * RECORD)?;
        self.output
            .write_all(&self.check.digest(data)[..self.digest])?;
        self.records(start, inline)?;
        let mut from = 0;
        for &run in destinations {
            let to = (run.dest - start) as usize;
            self.output.write_all(&data[from..to])?;
            from = to + run.len as usize;
        }
        self.output.write_all(&data[from..])?;
        Ok(())
    }

    fn by_source(
        &mut self,
        input: &mut (impl Read + Seek),
        blocks: &mut Blocks,
        plan: &mut Plan,
    ) -> Result<()> {
        plan.sources.sort_unstable_by_key(|r| (r.src, r.dest));
        let mut destinations = plan.destinations.as_slice();
        let mut sources = plan.sources.as_slice();
        let mut start = 0;
        while start < blocks.size {
            blocks.read(input, start)?;
            let end = start + blocks.data.len() as u64;
            let d = destinations.partition_point(|r| r.dest < end);
            let s = sources.partition_point(|r| r.src < end);
            let count = if self.mode == OutputMode::FutureLz {
                s
            } else {
                0
            };
            self.frame(start, &blocks.data, &destinations[..d], &sources[..count])?;
            destinations = &destinations[d..];
            sources = &sources[s..];
            start = end;
        }
        Ok(())
    }

    fn finish(&mut self, blocks: &Blocks, plan: &Plan) -> Result<()> {
        if self.mode != OutputMode::IndexLz {
            self.output.write_all(&[0; 76][..12 + self.digest])?;
            self.output.flush()?;
            return Ok(());
        }
        let count = blocks.size.div_ceil(blocks.step);
        let mut sources = plan.sources.as_slice();
        for i in 0..count {
            let n = plan.counts.get(&i).copied().unwrap_or(0) as usize;
            self.records(i * blocks.step, &sources[..n])?;
            sources = &sources[n..];
        }
        for i in 0..count {
            self.output
                .write_u32::<Le>(plan.counts.get(&i).copied().unwrap_or(0) * RECORD)?;
        }
        self.output
            .write_u64::<Le>(plan.sources.len() as u64 * u64::from(RECORD))?;
        self.output.write_u32::<Le>(FOOTER + 4 * count as u32)?;
        self.output.write_u32::<Le>(1)?;
        self.output.write_u32::<Le>(!NAME)?;
        self.output.write_u32::<Le>(!MAGIC)?;
        self.output.flush()?;
        Ok(())
    }
}

pub fn compress<R: Read + Seek, W: Write + Seek>(
    mut input: R,
    mut output: W,
    config: SrepConfig,
) -> Result<CompressionReport> {
    let mut blocks = Blocks::new(&mut input, config.block_size)?;
    let count = blocks.size.div_ceil(blocks.step);
    if config.output_mode == OutputMode::IndexLz && count > u64::from((u32::MAX - FOOTER) / 4) {
        return Err(SrepError::Overflow("index sizes"));
    }
    let begin = output.stream_position()?;
    let mut encoder = Encoder::new(&mut output, &config)?;
    let mut search = Search::new(&config, blocks.size)?;
    let mut plan = Plan::default();
    let mut runs = Vec::new();
    let mut matches = 0;
    let mut start = 0;
    while start < blocks.size {
        blocks.read(&mut input, start)?;
        runs.clear();
        search.find(&mut input, blocks.origin, start, &blocks.data, &mut runs)?;
        if config.output_mode == OutputMode::IoLz {
            matches += runs.len() as u64;
            encoder.frame(start, &blocks.data, &runs, &runs)?;
        } else {
            for &run in &runs {
                plan.record(run, &blocks)?;
            }
        }
        start += blocks.data.len() as u64;
    }
    drop(search);
    if config.output_mode != OutputMode::IoLz {
        matches = plan.sources.len() as u64;
        encoder.by_source(&mut input, &mut blocks, &mut plan)?;
    }
    encoder.finish(&blocks, &plan)?;
    drop(encoder);
    input.seek(SeekFrom::Start(blocks.origin + blocks.size))?;
    let bytes_out = output
        .stream_position()?
        .checked_sub(begin)
        .ok_or(SrepError::Overflow("encoded size"))?;
    Ok(CompressionReport {
        bytes_in: blocks.size,
        bytes_out,
        blocks_written: count,
        matches_written: matches,
    })
}
