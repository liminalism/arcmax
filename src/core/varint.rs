use anyhow::Result;

pub fn encode_varint(value: u64) -> Vec<u8> {
    if value < (1 << 7) {
        vec![(value << 1) as u8]
    } else if value < (1 << 14) {
        let v = (value << 2) | 0b01;
        v.to_le_bytes()[..2].to_vec()
    } else if value < (1 << 21) {
        let v = (value << 3) | 0b011;
        v.to_le_bytes()[..3].to_vec()
    } else if value < (1 << 28) {
        let v = (value << 4) | 0b0111;
        v.to_le_bytes()[..4].to_vec()
    } else if value < (1 << 35) {
        let v = (value << 5) | 0b01111;
        v.to_le_bytes()[..5].to_vec()
    } else if value < (1 << 42) {
        let v = (value << 6) | 0b011111;
        v.to_le_bytes()[..6].to_vec()
    } else if value < (1 << 49) {
        let v = (value << 7) | 0b0111111;
        v.to_le_bytes()[..7].to_vec()
    } else if value < (1 << 56) {
        let v = (value << 8) | 0b01111111;
        v.to_le_bytes().to_vec()
    } else {
        let mut result = vec![0xFF];
        result.extend_from_slice(&value.to_le_bytes());
        result
    }
}

pub fn decode_varint(data: &[u8]) -> Result<(u64, usize)> {
    if data.is_empty() {
        anyhow::bail!("Cannot decode varint from empty slice");
    }

    let mut buf = [0u8; 8];
    let available = std::cmp::min(8, data.len());
    buf[..available].copy_from_slice(&data[..available]);

    let x32 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let x64 = u64::from_le_bytes(buf);

    let (value, consumed) = if (x32 & 1) == 0 {
        ((buf[0] >> 1) as u64, 1)
    } else if (x32 & 3) == 1 {
        let v = u16::from_le_bytes([buf[0], buf[1]]);
        ((v >> 2) as u64, 2)
    } else if (x32 & 7) == 3 {
        let v = u32::from_le_bytes([buf[0], buf[1], buf[2], 0]);
        ((v >> 3) as u64, 3)
    } else if (x32 & 15) == 7 {
        ((x32 >> 4) as u64, 4)
    } else if (x32 & 31) == 15 {
        ((x64 >> 5) & ((1u64 << 35) - 1), 5)
    } else if (x32 & 63) == 31 {
        ((x64 >> 6) & ((1u64 << 42) - 1), 6)
    } else if (x32 & 127) == 63 {
        ((x64 >> 7) & ((1u64 << 49) - 1), 7)
    } else if (x32 & 255) == 127 {
        (x64 >> 8, 8)
    } else {
        if data.len() < 9 {
            anyhow::bail!("Not enough data for 9-byte varint");
        }
        let v = u64::from_le_bytes([
            data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
        ]);
        (v, 9)
    };

    Ok((value, consumed))
}
