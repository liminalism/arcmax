use super::traits::Filter;
use crate::error::{ArcError, Result};

#[derive(Clone, Copy, Debug)]
pub struct DispackOptions {
    pub min_executable_score: u8,
    pub origin: u32,
}

impl Default for DispackOptions {
    fn default() -> Self {
        Self {
            min_executable_score: 64,
            origin: 0x0040_1000,
        }
    }
}

#[derive(Default)]
pub struct DispackFilter {
    options: DispackOptions,
}

impl DispackFilter {
    pub fn new(options: DispackOptions) -> Self {
        Self { options }
    }
}

impl Filter for DispackFilter {
    fn name(&self) -> &'static str {
        "dispack"
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        output.extend_from_slice(&dis_filter(input, self.options.origin));
        Ok(())
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        dis_unfilter(input, output, self.options.origin)
    }
}

const STREAMS: usize = 19;
pub(crate) const HEADER: usize = 4 * STREAMS;
const OPS: usize = 0;
const SIB: usize = 1;
const INDEX: usize = 2;
const DISP8: usize = 3;
const REL8: usize = 11;
const IMM8: usize = 12;
const IMM16: usize = 13;
const IMM32: usize = 14;
const DISP32: usize = 15;
const ABS: usize = 16;
const CALL: usize = 17;
const JUMP: usize = 18;

const TABLE: u8 = 0xce;
const ESCAPE: u8 = 0xf1;

#[derive(Clone, Copy)]
enum Form {
    Simple(usize),
    ModRm(usize),
    Group,
    Invalid,
}

use Form::*;

const fn forms(two: bool) -> [Form; 256] {
    let mut table = [Invalid; 256];
    let mut i = 0;
    while i < table.len() {
        table[i] = if two {
            secondary(i as u8)
        } else {
            primary(i as u8)
        };
        i += 1;
    }
    table
}

static PRIMARY: [Form; 256] = forms(false);
static SECONDARY: [Form; 256] = forms(true);

const fn primary(op: u8) -> Form {
    match op {
        0x04
        | 0x0c
        | 0x14
        | 0x1c
        | 0x24
        | 0x2c
        | 0x34
        | 0x3c
        | 0x6a
        | 0xa8
        | 0xb0..=0xb7
        | 0xc8
        | 0xcd
        | 0xd4
        | 0xd5
        | 0xe4..=0xe7 => Simple(IMM8),
        0xc2 | 0xca => Simple(IMM16),
        0x05 | 0x0d | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x68 | 0xa9 | 0xb8..=0xbf => {
            Simple(IMM32)
        }
        0xa0..=0xa3 | 0xea => Simple(ABS),
        0x9a | 0xe9 => Simple(JUMP),
        0xe8 => Simple(CALL),
        0x70..=0x7f | 0xe0..=0xe3 | 0xeb => Simple(REL8),
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33
        | 0x38..=0x3b
        | 0x62
        | 0x63
        | 0x84..=0x8f
        | 0xc4
        | 0xc5
        | 0xd0..=0xd3
        | 0xd8..=0xdf => ModRm(0),
        0x6b | 0x80 | 0x82 | 0x83 | 0xc0 | 0xc1 | 0xc6 => ModRm(IMM8),
        0x69 | 0x81 | 0xc7 => ModRm(IMM32),
        0xf6 | 0xf7 | 0xfe | 0xff => Group,
        TABLE | ESCAPE => Invalid,
        _ => Simple(0),
    }
}

const fn secondary(op: u8) -> Form {
    match op {
        0x06 | 0x08 | 0x09 | 0x30..=0x35 | 0x37 | 0x77 | 0xa0..=0xa2 | 0xc8..=0xcf => Simple(0),
        0x80..=0x8f => Simple(JUMP),
        0x10..=0x18
        | 0x20..=0x23
        | 0x28..=0x2f
        | 0x40..=0x6f
        | 0x74..=0x76
        | 0x7e..=0x7f
        | 0x90..=0x9f
        | 0xa3
        | 0xa5..=0xa7
        | 0xab
        | 0xad
        | 0xaf..=0xb7
        | 0xbb..=0xc7
        | 0xd0..=0xfe => ModRm(0),
        0x70..=0x73 | 0xa4 | 0xac => ModRm(IMM8),
        _ => Invalid,
    }
}

fn group_operand(op: u8, reg: u8) -> Option<usize> {
    match (op, reg) {
        (0xf6, 0) => Some(IMM8),
        (0xf7, 0) => Some(IMM32),
        (0xf6 | 0xf7, 1) | (0xfe, 2..) | (0xff, 3 | 5 | 7) => None,
        _ => Some(0),
    }
}

const WIDTHS: [usize; STREAMS] = [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 4, 4, 4, 4, 4];

fn width(stream: usize) -> usize {
    WIDTHS[stream]
}

fn put_head(out: &mut Vec<u8>, head: &[u8]) {
    match head {
        [x] => out.push(*x),
        [x, y] => out.extend_from_slice(&[*x, *y]),
        _ => out.extend_from_slice(head),
    }
}

#[derive(Clone, Copy)]
struct Instruction {
    opcode: u8,
    head: usize,
    modrm: u8,
    operand: usize,
}

impl Instruction {
    #[inline]
    fn parse(bytes: &[u8]) -> Option<Self> {
        let short = usize::from(*bytes.first()? == 0x66);
        let opcode = *bytes.get(short)?;
        let mut head = short + 1;
        let form = if opcode == 0x0f {
            head += 1;
            SECONDARY[*bytes.get(head - 1)? as usize]
        } else {
            PRIMARY[opcode as usize]
        };
        let mut modrm = 0xc0;
        let mut operand = match form {
            Invalid => return None,
            Simple(stream) => stream,
            ModRm(_) | Group => {
                modrm = *bytes.get(head)?;
                head += 1;
                match form {
                    ModRm(stream) => stream,
                    _ => group_operand(opcode, (modrm >> 3) & 7)?,
                }
            }
        };
        if short == 1 && operand == IMM32 {
            operand = IMM16;
        }
        Some(Self {
            opcode,
            head,
            modrm,
            operand,
        })
    }

    fn has_sib(self) -> bool {
        self.modrm < 0xc0 && self.modrm & 7 == 4
    }

    fn displacement(self, sib: u8) -> usize {
        const DISP: [usize; 32] = [
            0, 0, 0, 0, 0, ABS, 0, 0, DISP8, 4, 5, 6, 7, 8, 9, 10, DISP32, DISP32, DISP32, DISP32,
            DISP32, DISP32, DISP32, DISP32, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let index = ((self.modrm >> 3) & 24) | (self.modrm & 7);
        if index == 4 && sib & 7 == 5 {
            DISP32
        } else {
            DISP[index as usize]
        }
    }

    fn extra_word(self) -> bool {
        matches!(self.opcode, 0x9a | 0xea | 0xc8)
    }

    fn len(self, displacement: usize) -> usize {
        self.head
            + usize::from(self.has_sib())
            + 2 * usize::from(self.extra_word())
            + width(displacement)
            + width(self.operand)
    }

    fn ends_function(self) -> bool {
        matches!(self.opcode, 0xc2 | 0xc3 | 0xcc)
    }
}

struct Recent {
    entries: [u32; 256],
    function: bool,
}

impl Recent {
    fn new() -> Self {
        Self {
            entries: [0; 256],
            function: true,
        }
    }

    fn start(&mut self, first: u8, address: u32) {
        if self.function && first != 0xcc {
            self.promote(address, 255);
            self.function = false;
        }
    }

    fn promote(&mut self, address: u32, position: usize) {
        if position == 0 {
            return;
        }
        self.entries.copy_within(..position, 1);
        self.entries[0] = address;
    }

    fn find(&self, address: u32) -> usize {
        for (i, chunk) in self.entries.as_chunks::<8>().0.iter().enumerate() {
            if chunk.iter().fold(false, |hit, &x| hit | (x == address)) {
                return i * 8 + chunk.iter().position(|&x| x == address).unwrap();
            }
        }
        255
    }

    fn encode(&mut self, streams: &mut [Vec<u8>; STREAMS], address: u32) {
        let pos = self.find(address);
        streams[INDEX].push((pos + 1) as u8);
        if pos == 255 {
            streams[CALL].extend_from_slice(&address.to_be_bytes());
        }
        self.promote(address, pos);
    }

    fn decode(&mut self, streams: &mut Streams) -> Result<u32> {
        let pos = take::<1>(&mut streams[INDEX])?[0].wrapping_sub(1) as usize;
        let address = if pos == 255 {
            u32::from_be_bytes(take(&mut streams[CALL])?)
        } else {
            self.entries[pos]
        };
        self.promote(address, pos);
        Ok(address)
    }
}

fn little(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.first_chunk().copied().unwrap())
}

fn table_entries(bytes: &[u8]) -> usize {
    if bytes.len() < 12 {
        return 0;
    }
    let base = little(bytes);
    if base < 65536 || little(&bytes[4..]).abs_diff(base) >= 65536 {
        return 0;
    }
    let count = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .take(256)
        .take_while(|&&b| u32::from_le_bytes(b).abs_diff(base) < 65536)
        .count();
    if count < 3 {
        0
    } else {
        count
    }
}

fn put_value(stream: &mut Vec<u8>, bytes: &[u8], size: usize) {
    match size {
        1 => stream.push(bytes[0]),
        2 => stream.extend_from_slice(&[bytes[1], bytes[0]]),
        4 => stream.extend_from_slice(&little(bytes).to_be_bytes()),
        _ => {}
    }
}

#[inline]
fn encode_instruction(
    bytes: &[u8],
    address: u32,
    streams: &mut [Vec<u8>; STREAMS],
    recent: &mut Recent,
) -> Option<usize> {
    let ins = Instruction::parse(bytes)?;
    let sib = if ins.has_sib() {
        *bytes.get(ins.head)?
    } else {
        0
    };
    let disp = ins.displacement(sib);
    let len = ins.len(disp);
    let body = bytes.get(ins.head..len)?;
    put_head(&mut streams[OPS], &bytes[..ins.head]);
    recent.function = ins.ends_function();
    let mut used = 0;
    if ins.extra_word() {
        put_value(&mut streams[IMM16], body, 2);
        used += 2;
    }
    if ins.has_sib() {
        streams[SIB].push(sib);
        used += 1;
    }
    if disp != 0 {
        put_value(&mut streams[disp], &body[used..], width(disp));
        used += width(disp);
    }
    let operand = &body[used..];
    let next = address.wrapping_add(len as u32);
    match ins.operand {
        CALL => recent.encode(streams, next.wrapping_add(little(operand))),
        JUMP if ins.opcode != 0x9a => {
            let target = next.wrapping_add(little(operand));
            streams[JUMP].extend_from_slice(&target.to_be_bytes());
        }
        0 => {}
        s => put_value(&mut streams[s], operand, width(s)),
    }
    Some(len)
}

pub fn dis_filter(mut input: &[u8], mut origin: u32) -> Vec<u8> {
    let mut streams: [Vec<u8>; STREAMS] = std::array::from_fn(|_| Vec::new());
    streams[OPS].reserve(HEADER + input.len() / 2);
    streams[OPS].resize(HEADER, 0);
    let mut recent = Recent::new();
    while let Some(&first) = input.first() {
        let entries = table_entries(input);
        let size = if entries != 0 {
            streams[OPS].extend_from_slice(&[TABLE, (entries - 1) as u8]);
            for &value in input[..entries * 4].as_chunks::<4>().0 {
                recent.encode(&mut streams, u32::from_le_bytes(value));
            }
            entries * 4
        } else {
            recent.start(first, origin);
            encode_instruction(input, origin, &mut streams, &mut recent).unwrap_or_else(|| {
                streams[OPS].extend_from_slice(&[ESCAPE, first]);
                1
            })
        };
        origin = origin.wrapping_add(size as u32);
        input = &input[size..];
    }
    let sizes = streams.each_ref().map(Vec::len);
    let mut blob = std::mem::take(&mut streams[OPS]);
    blob.reserve(sizes[1..].iter().sum());
    for (i, size) in sizes.into_iter().enumerate() {
        let size = if i == OPS { size - HEADER } else { size };
        blob[i * 4..][..4].copy_from_slice(&(size as u32).to_le_bytes());
        blob.extend_from_slice(&streams[i]);
    }
    blob
}

type Streams<'a> = [&'a [u8]; STREAMS];

fn invalid() -> ArcError {
    ArcError::InvalidArchive("invalid dispack instruction or stream")
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk().ok_or_else(invalid)?;
    *input = rest;
    Ok(*bytes)
}

fn split_streams(input: &[u8]) -> Result<Streams<'_>> {
    let (header, mut payload) = input.split_at_checked(HEADER).ok_or_else(invalid)?;
    let mut streams: Streams = [&[]; STREAMS];
    for (stream, size) in streams.iter_mut().zip(header.as_chunks::<4>().0) {
        (*stream, payload) = payload
            .split_at_checked(little(size) as usize)
            .ok_or_else(invalid)?;
    }
    if !payload.is_empty() {
        return Err(invalid());
    }
    Ok(streams)
}

fn get_value(stream: &mut &[u8], output: &mut Vec<u8>, size: usize) -> Result<()> {
    match size {
        1 => output.push(take::<1>(stream)?[0]),
        2 => output.extend_from_slice(&u16::from_be_bytes(take(stream)?).to_le_bytes()),
        4 => output.extend_from_slice(&u32::from_be_bytes(take(stream)?).to_le_bytes()),
        _ => {}
    }
    Ok(())
}

#[inline]
fn decode_instruction(
    streams: &mut Streams,
    output: &mut Vec<u8>,
    remaining: usize,
    address: u32,
    recent: &mut Recent,
) -> Result<()> {
    let ins = Instruction::parse(streams[OPS]).ok_or_else(invalid)?;
    let sib = if ins.has_sib() {
        take::<1>(&mut streams[SIB])?[0]
    } else {
        0
    };
    let disp = ins.displacement(sib);
    let len = ins.len(disp);
    if len > remaining {
        return Err(invalid());
    }
    let (head, rest) = streams[OPS].split_at(ins.head);
    streams[OPS] = rest;
    put_head(output, head);
    recent.function = ins.ends_function();
    if ins.extra_word() {
        get_value(&mut streams[IMM16], output, 2)?;
    }
    if ins.has_sib() {
        output.push(sib);
    }
    if disp != 0 {
        get_value(&mut streams[disp], output, width(disp))?;
    }
    let next = address.wrapping_add(len as u32);
    match ins.operand {
        CALL => {
            let target = recent.decode(streams)?;
            output.extend_from_slice(&target.wrapping_sub(next).to_le_bytes());
        }
        JUMP if ins.opcode != 0x9a => {
            let target = u32::from_be_bytes(take(&mut streams[JUMP])?);
            output.extend_from_slice(&target.wrapping_sub(next).to_le_bytes());
        }
        0 => {}
        s => get_value(&mut streams[s], output, width(s))?,
    }
    Ok(())
}

#[inline]
fn decode_table(
    streams: &mut Streams,
    recent: &mut Recent,
    output: &mut Vec<u8>,
    remaining: usize,
) -> Result<()> {
    let entries = take::<2>(&mut streams[OPS])?[1] as usize + 1;
    if entries * 4 > remaining {
        return Err(invalid());
    }
    for _ in 0..entries {
        output.extend_from_slice(&recent.decode(streams)?.to_le_bytes());
    }
    Ok(())
}

fn unfilter(
    input: &[u8],
    output: &mut Vec<u8>,
    origin: u32,
    expected: Option<usize>,
) -> Result<()> {
    let mut streams = split_streams(input)?;
    let start = output.len();
    let limit = expected.unwrap_or(usize::MAX);
    let payload_size = input.len() - HEADER;
    output.reserve(
        expected
            .unwrap_or(payload_size)
            .min(payload_size.saturating_mul(4)),
    );
    let mut recent = Recent::new();
    while let Some(&first) = streams[OPS].first() {
        let size = output.len() - start;
        let remaining = limit - size;
        if first == TABLE {
            decode_table(&mut streams, &mut recent, output, remaining)?;
            continue;
        }
        let address = origin.wrapping_add(size as u32);
        recent.start(first, address);
        if first == ESCAPE && remaining != 0 {
            output.push(take::<2>(&mut streams[OPS])?[1]);
        } else {
            decode_instruction(&mut streams, output, remaining, address, &mut recent)?;
        }
    }
    if streams.iter().any(|s| !s.is_empty()) || expected.is_some_and(|n| n != output.len() - start)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn dis_unfilter_exact(
    input: &[u8],
    output: &mut Vec<u8>,
    origin: u32,
    expected: usize,
) -> Result<()> {
    let start = output.len();
    unfilter(input, output, origin, Some(expected)).inspect_err(|_| output.truncate(start))
}

pub fn dis_unfilter(input: &[u8], output: &mut Vec<u8>, origin: u32) -> Result<()> {
    let start = output.len();
    unfilter(input, output, origin, None).inspect_err(|_| output.truncate(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_and_incomplete_are_one_byte_escapes() {
        let data = [0x0f, 0xff, 0xf9, 0xf1, 0xce, 0xc2, 0xb8];
        let blob = dis_filter(&data, 0);
        assert_eq!(
            split_streams(&blob).unwrap()[OPS],
            [
                ESCAPE, 0x0f, ESCAPE, 0xff, 0xf9, ESCAPE, 0xf1, ESCAPE, 0xce, ESCAPE, 0xc2, ESCAPE,
                0xb8
            ]
        );
        let blob = dis_filter(&[0xc3, 0xff, 0xf9, 0xe8, 0xf9, 0xff, 0xff, 0xff], 0);
        assert_eq!(split_streams(&blob).unwrap()[INDEX], [1]);
    }

    #[test]
    fn table_limit_and_function_start() {
        let mut streams = [0; HEADER];
        streams[0] = 5;
        streams[INDEX * 4..INDEX * 4 + 4].copy_from_slice(&257u32.to_le_bytes());
        let mut encoded = streams.to_vec();
        encoded.extend_from_slice(&[TABLE, 255, ESCAPE, 0x0f, 0xe8]);
        encoded.extend_from_slice(&[1; 257]);
        let mut output = Vec::new();
        assert!(dis_unfilter_exact(&encoded, &mut output, 5, 1023).is_err());
        assert!(output.is_empty());
        dis_unfilter_exact(&encoded, &mut output, 5, 1030).unwrap();
        assert_eq!(&output[..1024], &[0; 1024]);
        assert_eq!(&output[1024..], &[0x0f, 0xe8, 0xfa, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn separate_far_and_relative_operands() {
        let data = [
            0x9a, 1, 2, 3, 4, 5, 6, 0xea, 7, 8, 9, 10, 11, 12, 0xc8, 13, 14, 15, 0x66, 0xe9, 0, 0,
            0, 0,
        ];
        let blob = dis_filter(&data, 0);
        let streams = split_streams(&blob).unwrap();
        assert_eq!(streams[IMM16], [2, 1, 8, 7, 14, 13]);
        assert_eq!(streams[ABS], [12, 11, 10, 9]);
        assert_eq!(streams[IMM8], [15]);
        assert_eq!(streams[JUMP], [6, 5, 4, 3, 0, 0, 0, 24]);
    }
}
