use std::io::{self, Read, Write};

pub const SIZE_HEADER_LEN: usize = 8;

pub fn read_size_header<R: Read + ?Sized>(input: &mut R) -> io::Result<usize> {
    let mut buf = [0u8; SIZE_HEADER_LEN];
    input.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf) as usize)
}

pub fn write_size_header<W: Write + ?Sized>(
    uncompressed_len: usize,
    output: &mut W,
) -> io::Result<()> {
    output.write_all(&(uncompressed_len as u64).to_le_bytes())
}
