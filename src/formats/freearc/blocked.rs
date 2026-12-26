use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;

use crate::error::{ArcError, Result};

const LIMIT: usize = 256 << 20;
const MAX_WORKERS: usize = 64;
const DEFAULT_INNER: &str = "tor:3:1mb";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockedOptions {
    pub inner: String,
    pub chunk_size: Option<usize>,
    pub threads: usize,
    pub extra_buffers: usize,
    pub threshold: u8,
}

impl Default for BlockedOptions {
    fn default() -> Self {
        Self {
            inner: DEFAULT_INNER.to_owned(),
            chunk_size: None,
            threads: thread::available_parallelism().map_or(1, usize::from),
            extra_buffers: 0,
            threshold: 99,
        }
    }
}

impl BlockedOptions {
    fn workers(&self) -> usize {
        self.threads.clamp(1, MAX_WORKERS)
    }

    fn window(&self) -> usize {
        match self.workers() {
            1 => 1,
            workers => workers + self.extra_buffers.min(4),
        }
    }

    pub fn resolved_chunk_size(&self, dictionary: usize) -> Result<usize> {
        let size = self.chunk_size.unwrap_or(dictionary);
        if !(1..=LIMIT).contains(&size) {
            return Err(ArcError::InvalidMethod(format!("4x4 chunk size {size}")));
        }
        Ok(size)
    }

    fn option(&mut self, text: &str) -> Option<()> {
        let lower = text.to_ascii_lowercase();
        let value = lower.as_str();
        match value.as_bytes().first()? {
            b'i' => self.extra_buffers = value[1..].parse().ok()?,
            b'r' => self.threshold = value[1..].parse().ok().filter(|&n| n <= 100)?,
            b't' => self.threads = value[1..].parse().ok()?,
            b'b' => self.chunk_size = Some(parse_size(&value[1..])?),
            b'0'..=b'9' if value.bytes().all(|b| b.is_ascii_digit()) => {
                self.threads = value.parse().ok()?;
            }
            b'0'..=b'9' => self.chunk_size = Some(parse_size(value)?),
            _ => return None,
        }
        (self.threads != 0).then_some(())
    }

    fn archive_name(&self, size: usize) -> String {
        let chunk = if size.is_multiple_of(1 << 20) {
            format!("{}mb", size >> 20)
        } else if size.is_multiple_of(1024) {
            format!("{}kb", size >> 10)
        } else {
            format!("{size}b")
        };
        format!("4x4:b{chunk}:{}", self.inner)
    }
}

fn parse_size(value: &str) -> Option<usize> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let unit = match &value[digits..] {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1 << 20,
        _ => return None,
    };
    let bytes = value[..digits].parse::<usize>().ok()?.checked_mul(unit)?;
    (1..=LIMIT).contains(&bytes).then_some(bytes)
}

pub fn parse_method(method: &str) -> Result<BlockedOptions> {
    let invalid = || ArcError::InvalidMethod(method.to_owned());
    let (name, mut rest) = match method.split_once(':') {
        Some((name, fields)) => (name, Some(fields)),
        None => (method, None),
    };
    if !name.eq_ignore_ascii_case("4x4") {
        return Err(invalid());
    }
    let mut options = BlockedOptions::default();
    while let Some(suffix) = rest {
        let (field, next) = match suffix.split_once(':') {
            Some((field, next)) => (field, Some(next)),
            None => (suffix, None),
        };
        rest = next;
        if field.is_empty() {
            return Err(invalid());
        }
        if !field.chars().take(2).any(|c| c.is_ascii_digit()) {
            options.inner = suffix.to_owned();
            break;
        }
        options.option(field).ok_or_else(invalid)?;
    }
    Ok(options)
}

struct Chunk {
    raw: Option<usize>,
    payload: Vec<u8>,
}

impl Chunk {
    fn read(input: &mut dyn Read, scratch: &mut [u8]) -> Result<Option<Self>> {
        let Some(header) = read_header::<8>(input)? else {
            return Ok(None);
        };
        let raw = i32::from_le_bytes(header[..4].try_into().unwrap());
        let size = u32::from_le_bytes(header[4..].try_into().unwrap()) as usize;
        if !(-1..=LIMIT as i32).contains(&raw) || size > LIMIT {
            return Err(ArcError::InvalidArchive("invalid 4x4 chunk length"));
        }
        let payload = read_bytes(input, size, scratch)?;
        if payload.len() != size {
            return Err(ArcError::InvalidArchive("truncated 4x4 chunk"));
        }
        Ok(Some(Self {
            raw: usize::try_from(raw).ok(),
            payload,
        }))
    }

    fn write(&self, output: &mut dyn Write) -> Result<()> {
        let raw = self.raw.map_or(-1, |n| n as i32);
        output.write_all(&raw.to_le_bytes())?;
        output.write_all(&(self.payload.len() as u32).to_le_bytes())?;
        output.write_all(&self.payload)?;
        Ok(())
    }
}

fn read_header<const N: usize>(input: &mut dyn Read) -> Result<Option<[u8; N]>> {
    let mut bytes = [0; N];
    loop {
        match input.read(&mut bytes) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                input.read_exact(&mut bytes[n..])?;
                return Ok(Some(bytes));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

fn read_bytes(input: &mut dyn Read, size: usize, buf: &mut [u8]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while bytes.len() < size {
        let take = buf.len().min(size - bytes.len());
        match input.read(&mut buf[..take]) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(bytes)
}

struct ChunkOutput {
    data: Vec<u8>,
    limit: usize,
    decoding: bool,
    overflow: bool,
}

impl ChunkOutput {
    fn new(limit: usize, decoding: bool) -> Self {
        Self {
            data: Vec::new(),
            limit,
            decoding,
            overflow: false,
        }
    }
}

impl Write for ChunkOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.overflow || bytes.len() > self.limit - self.data.len() {
            self.overflow = true;
            if self.decoding {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "4x4 inner output too long",
                ));
            }
        } else {
            self.data.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn worker_failure() -> ArcError {
    ArcError::Codec {
        codec: "4x4",
        message: "inner codec panicked".into(),
    }
}

fn process(
    chunks: &mut [Chunk],
    workers: usize,
    operation: impl Fn(&mut Chunk) -> Result<()> + Sync,
) -> Result<()> {
    let run = |group: &mut [Chunk]| {
        catch_unwind(AssertUnwindSafe(|| {
            group.iter_mut().try_for_each(&operation)
        }))
        .map_err(|_| worker_failure())?
    };
    let count = workers.min(chunks.len());
    if count <= 1
        || chunks
            .iter()
            .all(|c| c.payload.len().max(c.raw.unwrap_or(0)) < 256)
    {
        return run(chunks);
    }
    thread::scope(|scope| {
        let mut jobs = Vec::with_capacity(count - 1);
        let mut rest = chunks;
        for n in (2..=count).rev() {
            let (group, remaining) = rest.split_at_mut(rest.len() / n);
            rest = remaining;
            jobs.push(thread::Builder::new().spawn_scoped(scope, move || run(group))?);
        }
        let local = run(rest);
        for job in jobs {
            job.join().map_err(|_| worker_failure())??;
        }
        local
    })
}

pub struct BlockedReader<R, F> {
    input: R,
    options: BlockedOptions,
    unpack: F,
    pending: Vec<Chunk>,
    scratch: Box<[u8; 8192]>,
    position: usize,
    started: bool,
    ended: bool,
}

impl<R, F> BlockedReader<R, F>
where
    R: Read,
    F: Fn(&str, &[u8], usize, &mut dyn Write) -> Result<()> + Sync,
{
    pub fn new(input: R, options: &BlockedOptions, unpack: F) -> Self {
        Self {
            input,
            options: options.clone(),
            unpack,
            pending: Vec::new(),
            scratch: Box::new([0; 8192]),
            position: 0,
            started: false,
            ended: false,
        }
    }

    fn start(&mut self) -> Result<()> {
        self.started = true;
        match read_header::<4>(&mut self.input)? {
            Some([0, 0, 0, 0]) => Ok(()),
            Some(_) => Err(ArcError::InvalidArchive("unknown 4x4 version")),
            None => {
                self.ended = true;
                Ok(())
            }
        }
    }

    fn decode_batch(&mut self) -> Result<()> {
        if self.pending.iter().all(|chunk| chunk.raw.is_none()) {
            return Ok(());
        }
        let unpack = &self.unpack;
        let inner = &self.options.inner;
        process(&mut self.pending, self.options.workers(), |chunk| {
            let Some(raw) = chunk.raw else { return Ok(()) };
            let mut output = ChunkOutput::new(raw, true);
            unpack(inner, &chunk.payload, raw, &mut output)?;
            if output.overflow || output.data.len() != raw {
                return Err(ArcError::InvalidArchive(
                    "incorrect 4x4 inner output length",
                ));
            }
            chunk.payload = output.data;
            Ok(())
        })
    }

    fn refill(&mut self) -> Result<()> {
        if !self.started {
            self.start()?;
        }
        while self.pending.is_empty() && !self.ended {
            for _ in 0..self.options.window() {
                let Some(chunk) = Chunk::read(&mut self.input, &mut *self.scratch)? else {
                    self.ended = true;
                    break;
                };
                self.pending.push(chunk);
            }
            self.decode_batch()?;
            self.pending.retain(|c| !c.payload.is_empty());
            self.pending.reverse();
        }
        Ok(())
    }
}

impl<R, F> Read for BlockedReader<R, F>
where
    R: Read,
    F: Fn(&str, &[u8], usize, &mut dyn Write) -> Result<()> + Sync,
{
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            self.refill().map_err(|err| {
                self.ended = true;
                self.pending.clear();
                match err {
                    ArcError::Io(io_error) if io_error.kind() != io::ErrorKind::Interrupted => {
                        io_error
                    }
                    other => io::Error::new(io::ErrorKind::InvalidData, other),
                }
            })?;
        }
        let Some(chunk) = self.pending.last() else {
            return Ok(0);
        };
        let available = &chunk.payload[self.position..];
        let n = bytes.len().min(available.len());
        bytes[..n].copy_from_slice(&available[..n]);
        self.position += n;
        if n == available.len() {
            self.pending.pop();
            self.position = 0;
        }
        Ok(n)
    }
}

#[cfg(test)]
pub fn decode(
    input: &mut dyn Read,
    output: &mut dyn Write,
    options: &BlockedOptions,
    unpack: impl Fn(&str, &[u8], usize, &mut dyn Write) -> Result<()> + Sync,
) -> Result<()> {
    io::copy(&mut BlockedReader::new(input, options, unpack), output)?;
    Ok(())
}

fn worth_trying(data: &[u8], threshold: u8) -> bool {
    if threshold == 0 || threshold >= 100 {
        return threshold != 0;
    }
    let sample = &data[..data.len().min(16384)];
    let mut counts = [0u32; 256];
    for &byte in sample {
        counts[byte as usize] += 1;
    }
    let n = sample.len() as f64;
    let bits = counts
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| f64::from(count) * (n / f64::from(count)).log2())
        .sum::<f64>();
    if bits * 100.0 <= n * 8.0 * f64::from(threshold) {
        return true;
    }
    let mut seen = [0u32; 1024];
    let mut repeats = 0;
    for &word in sample.as_chunks::<4>().0 {
        let x = u32::from_le_bytes(word);
        let slot = &mut seen[(x.wrapping_mul(0x9e37_79b9) >> 22) as usize];
        repeats += usize::from(*slot == x);
        *slot = x;
    }
    repeats * 400 >= sample.len() * (100 - threshold as usize)
}

pub fn encode(
    input: &mut dyn Read,
    output: &mut dyn Write,
    options: &BlockedOptions,
    dictionary: usize,
    pack: impl Fn(&str, &[u8], &mut dyn Write) -> Result<()> + Sync,
) -> Result<String> {
    let size = options.resolved_chunk_size(dictionary)?;
    let mut chunks = Vec::new();
    let mut scratch = [0; 8192];
    output.write_all(&0u32.to_le_bytes())?;
    let mut done = false;
    while !done {
        for _ in 0..options.window() {
            let payload = read_bytes(input, size, &mut scratch)?;
            done = payload.len() < size;
            if !payload.is_empty() {
                chunks.push(Chunk { raw: None, payload });
            }
            if done {
                break;
            }
        }
        process(&mut chunks, options.workers(), |chunk| {
            if !worth_trying(&chunk.payload, options.threshold) {
                return Ok(());
            }
            let raw = chunk.payload.len();
            let mut candidate = ChunkOutput::new(raw - 1, false);
            pack(&options.inner, &chunk.payload, &mut candidate)?;
            if !candidate.overflow {
                chunk.raw = Some(raw);
                chunk.payload = candidate.data;
            }
            Ok(())
        })?;
        for chunk in chunks.drain(..) {
            chunk.write(output)?;
        }
    }
    Ok(options.archive_name(size))
}

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod tests_4x4 {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn parameters_stop_at_inner() {
        for method in [
            "4x4:2:32kb:tor:3",
            "4x4:32kb:tor:3",
            "4x4:t2:i1:b32kb:tor:3",
        ] {
            let options = parse_method(method).unwrap();
            assert_eq!(options.inner, "tor:3");
            assert_eq!(options.chunk_size, Some(32768));
            assert_eq!(options.archive_name(32768), "4x4:b32kb:tor:3");
        }
        let options = parse_method("4x4:t2:i1:b32kb:r97:tor:3:100kb:i4:b2m").unwrap();
        assert_eq!(options.inner, "tor:3:100kb:i4:b2m");
        assert_eq!(
            (options.threads, options.extra_buffers, options.threshold),
            (2, 1, 97)
        );
        assert_eq!(options.resolved_chunk_size(8192).unwrap(), 32768);
        let default = parse_method("4x4").unwrap();
        assert_eq!(default.inner, "tor:3:1mb");
        assert_eq!(default.threshold, 99);
        assert_eq!(default.resolved_chunk_size(1 << 20).unwrap(), 1 << 20);
        let dict = parse_method("4x4:2:tor:3:100kb").unwrap();
        assert_eq!(dict.threads, 2);
        assert_eq!(dict.resolved_chunk_size(100 << 10).unwrap(), 100 << 10);
        assert!(dict.resolved_chunk_size(0).is_err());
        for method in [
            "bad:4x4",
            "4x4:",
            "4x4:b0",
            "4x4:0",
            "4x4:t0",
            "4x4:b257m",
            "4x4:r101",
            "4x4:1x",
            "4x4:q3",
            "4x4:99999999999999999999mb",
        ] {
            assert!(parse_method(method).is_err(), "{method}");
        }
    }

    fn record(raw: i32, payload: &[u8]) -> Vec<u8> {
        let chunk = Chunk {
            raw: usize::try_from(raw).ok(),
            payload: payload.to_vec(),
        };
        let mut data = vec![0; 4];
        chunk.write(&mut data).unwrap();
        data
    }

    fn echo(data: &[u8]) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        decode(
            &mut &data[..],
            &mut output,
            &parse_method("4x4:t1")?,
            |_, bytes, _, dst| {
                dst.write_all(bytes)?;
                Ok(())
            },
        )?;
        Ok(output)
    }

    #[test]
    fn malformed_chunks_and_all_header_bits() {
        assert_eq!(echo(&[]).unwrap(), []);
        assert_eq!(echo(&[0; 4]).unwrap(), []);
        for raw in [-1, 4] {
            let data = record(raw, b"abcd");
            assert_eq!(echo(&data).unwrap(), b"abcd");
            for n in (1..4).chain(5..data.len()) {
                assert!(echo(&data[..n]).is_err(), "{raw} {n}");
            }
            for bit in 0..96 {
                let mut bad = data.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                assert!(echo(&bad).is_err(), "{raw} {bit}");
            }
        }
        for raw in [-2, i32::MIN, LIMIT as i32 + 1] {
            let mut bad = record(0, &[]);
            bad[4..8].copy_from_slice(&raw.to_le_bytes());
            assert!(echo(&bad).is_err());
        }
        let mut too_big = record(-1, &[]);
        too_big[8..12].copy_from_slice(&((LIMIT + 1) as u32).to_le_bytes());
        assert!(echo(&too_big).is_err());
    }

    #[test]
    fn inner_bounds_are_enforced_during_writes() {
        let options = parse_method("4x4:1").unwrap();
        let data = record(3, b"x");
        let attempts = AtomicUsize::new(0);
        let result = decode(
            &mut data.as_slice(),
            &mut io::sink(),
            &options,
            |_, _, _, dst| {
                for _ in 0..100000 {
                    attempts.fetch_add(1, Ordering::Relaxed);
                    dst.write_all(&[1])?;
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::Relaxed), 4);
        assert!(decode(
            &mut data.as_slice(),
            &mut io::sink(),
            &options,
            |_, _, _, dst| {
                dst.write_all(b"abc")?;
                let _ = dst.write_all(b"extra");
                Ok(())
            }
        )
        .is_err());
        assert!(echo(&record(0, b"abcd")).is_err());
        assert!(echo(&record(5, b"abcd")).is_err());
        assert!(echo(&record(LIMIT as i32, &[])).is_err());
    }

    #[test]
    fn empty_and_tiny_records_make_progress() {
        let mut stream = vec![0; 4];
        stream.extend_from_slice(&[0; 8].repeat(10_000));
        stream.extend_from_slice(&record(-1, &[])[4..].repeat(10_000));
        stream.extend_from_slice(&record(1, b"x")[4..].repeat(10_000));
        assert_eq!(echo(&stream).unwrap(), vec![b'x'; 10_000]);
    }

    #[test]
    fn deterministic_store_policy() {
        let mut noise = vec![0u8; 16384];
        let mut state = 1u32;
        for byte in &mut noise {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        assert!(!worth_trying(&noise, 99));
        assert!(worth_trying(&noise, 100));
        assert!(worth_trying(&(0..=255).collect::<Vec<_>>().repeat(64), 99));
        assert!(!worth_trying(b"aaaaa", 0));
        let mut out = Vec::new();
        encode(
            &mut noise.as_slice(),
            &mut out,
            &parse_method("4x4:1:r99").unwrap(),
            noise.len(),
            |_, _, _| panic!(),
        )
        .unwrap();
        assert_eq!(out, record(-1, &noise));
    }

    #[test]
    fn real_workers_and_failures() {
        let options = parse_method("4x4:t2:b1kb:r100").unwrap();
        let data = [b'a'; 2048];
        let caller = thread::current().id();
        let other = AtomicUsize::new(0);
        let mut stream = Vec::new();
        encode(
            &mut data.as_slice(),
            &mut stream,
            &options,
            0,
            |_, _, dst| {
                if thread::current().id() != caller {
                    other.fetch_add(1, Ordering::Relaxed);
                }
                dst.write_all(b"a")?;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(other.load(Ordering::Relaxed), 1);
        let failed = decode(
            &mut stream.as_slice(),
            &mut io::sink(),
            &options,
            |_, _, _, dst| {
                if thread::current().id() != caller {
                    return Err(ArcError::InvalidArchive("worker error"));
                }
                dst.write_all(&data[..1024])?;
                Ok(())
            },
        );
        assert!(failed.unwrap_err().to_string().contains("worker error"));
        let failed = encode(
            &mut data.as_slice(),
            &mut io::sink(),
            &options,
            0,
            |_, _, _| {
                assert_eq!(thread::current().id(), caller);
                Ok(())
            },
        );
        assert!(failed.unwrap_err().to_string().contains("panicked"));
        let mut single = options;
        single.threads = 1;
        encode(
            &mut data.as_slice(),
            &mut io::sink(),
            &single,
            0,
            |_, _, _| {
                assert_eq!(thread::current().id(), caller);
                Ok(())
            },
        )
        .unwrap();
    }
}
