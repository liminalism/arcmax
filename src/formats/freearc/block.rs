use crate::formats::freearc::constants::{BlockType, ARC_SIGNATURE};
use crate::formats::freearc::utils::{read_stringz, read_varint};
use anyhow::{bail, Result};
use std::io::{Read, Write};

struct RecordingReader<'a, R: Read> {
    inner: &'a mut R,
    recorded: Vec<u8>,
}

impl<'a, R: Read> RecordingReader<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            recorded: Vec::with_capacity(64),
        }
    }
}

impl<R: Read> Read for RecordingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.recorded.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

#[derive(Debug, Clone)]
pub struct BlockDescriptor {
    pub block_type: BlockType,
    pub compressor: String,
    pub orig_size: u64,
    pub comp_size: u64,
    pub crc: u32,
    pub pos: Option<u64>,
}

impl BlockDescriptor {
    pub fn read<R: Read>(reader: &mut R) -> Result<Self> {
        let mut rec = RecordingReader::new(reader);

        let mut sig = [0u8; 4];
        rec.read_exact(&mut sig)?;
        if sig != ARC_SIGNATURE {
            bail!("Invalid block signature: {:02x?}", sig);
        }

        let (block_type_val, _) = read_varint(&mut rec)?;
        let block_type = BlockType::from(block_type_val as u8);

        let compressor = read_stringz(&mut rec)?;

        let (orig_size, _) = read_varint(&mut rec)?;

        let (comp_size, _) = read_varint(&mut rec)?;

        let mut crc_buf = [0u8; 4];
        rec.read_exact(&mut crc_buf)?;
        let crc = u32::from_le_bytes(crc_buf);

        let recorded = rec.recorded;

        let mut desc_crc_buf = [0u8; 4];
        reader.read_exact(&mut desc_crc_buf)?;
        let desc_crc = u32::from_le_bytes(desc_crc_buf);

        let crc_with_sig = crc32fast::hash(&recorded);
        let crc_without_sig = crc32fast::hash(&recorded[4..]);
        if desc_crc != crc_with_sig && desc_crc != crc_without_sig {
            bail!(
                "Block descriptor CRC mismatch: expected {desc_crc:#010x}, got {crc_with_sig:#010x}/{crc_without_sig:#010x}"
            );
        }

        Ok(BlockDescriptor {
            block_type,
            compressor,
            orig_size,
            comp_size,
            crc,
            pos: None,
        })
    }

    pub fn write<W: Write>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::new();

        buf.extend_from_slice(&ARC_SIGNATURE);

        buf.extend_from_slice(&crate::core::varint::encode_varint(
            u8::from(self.block_type) as u64,
        ));

        buf.extend_from_slice(self.compressor.as_bytes());
        buf.push(0);

        buf.extend_from_slice(&crate::core::varint::encode_varint(self.orig_size));

        buf.extend_from_slice(&crate::core::varint::encode_varint(self.comp_size));

        buf.extend_from_slice(&self.crc.to_le_bytes());

        let desc_crc = crc32fast::hash(&buf);

        writer.write_all(&buf)?;

        writer.write_all(&desc_crc.to_le_bytes())?;

        Ok(())
    }
}
