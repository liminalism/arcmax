use std::io::{Read, Write};

use crate::error::{ArcError, Result};

pub const AMXF_MAGIC: &[u8; 4] = b"AMXF";
pub const AMXF_VERSION: u8 = 1;

pub const AMXF_FLAG_CANONICAL: u8 = 0b0000_0001;

pub const TAG_EOF: u8 = 0x00;
pub const TAG_CHUNK: u8 = 0x01;

pub const MAX_PARAM_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OPS_PER_CHUNK: usize = 1_000_000;
pub const MAX_SEGMENT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OpId {
    Raw = 0,
    FloatPlane = 1,
    BlockSplit = 2,
    BcjX86 = 3,
    BcjArm64 = 4,
    PageMap = 5,
    ColumnarDelta = 6,
}

impl OpId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::FloatPlane),
            2 => Ok(Self::BlockSplit),
            3 => Ok(Self::BcjX86),
            4 => Ok(Self::BcjArm64),
            5 => Ok(Self::PageMap),
            6 => Ok(Self::ColumnarDelta),
            _ => Err(ArcError::InvalidArchive("unknown AMXF op id")),
        }
    }
}

pub fn write_stream_header<W: Write>(out: &mut W, flags: u8) -> Result<()> {
    out.write_all(AMXF_MAGIC)?;
    out.write_all(&[AMXF_VERSION, flags])?;
    Ok(())
}

pub fn read_stream_header<R: Read>(input: &mut R) -> Result<u8> {
    let mut hdr = [0u8; 6];
    input.read_exact(&mut hdr)?;
    if &hdr[0..4] != AMXF_MAGIC {
        return Err(ArcError::InvalidArchive("bad AMXF magic"));
    }
    if hdr[4] != AMXF_VERSION {
        return Err(ArcError::InvalidArchive("unsupported AMXF version"));
    }
    Ok(hdr[5])
}

pub fn write_eof<W: Write>(out: &mut W) -> Result<()> {
    out.write_all(&[TAG_EOF])?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SegmentHeader {
    pub op: OpId,
    pub raw_len: u64,
    pub params: Vec<u8>,
    pub payload_len: u64,
}

pub fn write_chunk_header<W: Write>(out: &mut W, raw_len: u64, op_count: u32) -> Result<()> {
    out.write_all(&[TAG_CHUNK])?;
    out.write_all(&raw_len.to_le_bytes())?;
    out.write_all(&op_count.to_le_bytes())?;
    Ok(())
}

pub fn write_segment<W: Write>(
    out: &mut W,
    op: OpId,
    raw_len: u64,
    params: &[u8],
    payload: &[u8],
) -> Result<()> {
    let param_len = u32::try_from(params.len())
        .map_err(|_| ArcError::Codec {
            codec: "amxf",
            message: "AMXF segment params exceed u32".into(),
        })?;
    out.write_all(&[op as u8])?;
    out.write_all(&raw_len.to_le_bytes())?;
    out.write_all(&param_len.to_le_bytes())?;
    out.write_all(params)?;
    out.write_all(&(payload.len() as u64).to_le_bytes())?;
    out.write_all(payload)?;
    Ok(())
}

pub fn read_chunk_header<R: Read>(input: &mut R) -> Result<Option<(u64, u32)>> {
    let mut tag = [0u8; 1];
    input.read_exact(&mut tag)?;
    match tag[0] {
        TAG_EOF => Ok(None),
        TAG_CHUNK => {
            let mut buf = [0u8; 12];
            input.read_exact(&mut buf)?;
            let raw_len = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let op_count = u32::from_le_bytes(buf[8..12].try_into().unwrap());
            if op_count as usize > MAX_OPS_PER_CHUNK {
                return Err(ArcError::InvalidArchive("AMXF op_count exceeds safety cap"));
            }
            Ok(Some((raw_len, op_count)))
        }
        _ => Err(ArcError::InvalidArchive("invalid AMXF chunk tag")),
    }
}

pub fn read_segment_header<R: Read>(input: &mut R) -> Result<SegmentHeader> {
    let mut head = [0u8; 13];
    input.read_exact(&mut head)?;
    let op = OpId::from_u8(head[0])?;
    let raw_len = u64::from_le_bytes(head[1..9].try_into().unwrap());
    let param_len = u32::from_le_bytes(head[9..13].try_into().unwrap()) as usize;
    if raw_len > MAX_SEGMENT_BYTES {
        return Err(ArcError::InvalidArchive("AMXF segment raw_len exceeds cap"));
    }
    if param_len > MAX_PARAM_BYTES {
        return Err(ArcError::InvalidArchive("AMXF segment param_len exceeds cap"));
    }
    let mut params = vec![0u8; param_len];
    if param_len > 0 {
        input.read_exact(&mut params)?;
    }
    let mut plen_buf = [0u8; 8];
    input.read_exact(&mut plen_buf)?;
    let payload_len = u64::from_le_bytes(plen_buf);
    if payload_len > MAX_SEGMENT_BYTES {
        return Err(ArcError::InvalidArchive(
            "AMXF segment payload_len exceeds cap",
        ));
    }
    Ok(SegmentHeader {
        op,
        raw_len,
        params,
        payload_len,
    })
}
