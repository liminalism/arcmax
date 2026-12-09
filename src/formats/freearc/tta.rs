//! Native Rust port of FreeArc's True Audio (`tta`) lossless audio decompressor
//! (`freearc_cpp_lib/Compression/MM/{tta.cpp, filters.cpp, entropy.cpp}`).

use anyhow::{bail, Result};

const BIT_MASK32: [u32; 33] = [
    0x0000_0000, 0x0000_0001, 0x0000_0003, 0x0000_0007, 0x0000_000f, 0x0000_001f, 0x0000_003f,
    0x0000_007f, 0x0000_00ff, 0x0000_01ff, 0x0000_03ff, 0x0000_07ff, 0x0000_0fff, 0x0000_1fff,
    0x0000_3fff, 0x0000_7fff, 0x0000_ffff, 0x0001_ffff, 0x0003_ffff, 0x0007_ffff, 0x000f_ffff,
    0x001f_ffff, 0x003f_ffff, 0x007f_ffff, 0x00ff_ffff, 0x01ff_ffff, 0x03ff_ffff, 0x07ff_ffff,
    0x0fff_ffff, 0x1fff_ffff, 0x3fff_ffff, 0x7fff_ffff, 0xffff_ffff,
];

const BIT_SHIFT: [u32; 40] = [
    0x0000_0001, 0x0000_0002, 0x0000_0004, 0x0000_0008, 0x0000_0010, 0x0000_0020, 0x0000_0040,
    0x0000_0080, 0x0000_0100, 0x0000_0200, 0x0000_0400, 0x0000_0800, 0x0000_1000, 0x0000_2000,
    0x0000_4000, 0x0000_8000, 0x0001_0000, 0x0002_0000, 0x0004_0000, 0x0008_0000, 0x0010_0000,
    0x0020_0000, 0x0040_0000, 0x0080_0000, 0x0100_0000, 0x0200_0000, 0x0400_0000, 0x0800_0000,
    0x1000_0000, 0x2000_0000, 0x4000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000,
    0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000,
];

const FLT_SET: [[[[usize; 3]; 4]; 3]; 3] = [
    [
        [[8, 10, 0], [8, 9, 0], [8, 10, 0], [8, 12, 1]],
        [[8, 10, 0], [8, 11, 0], [8, 10, 0], [16, 12, 1]],
        [[8, 10, 0], [8, 11, 0], [8, 10, 0], [32, 12, 1]],
    ],
    [
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[16, 10, 1], [16, 9, 1], [16, 10, 1], [0, 0, 0]],
        [[32, 11, 1], [32, 11, 1], [32, 11, 1], [0, 0, 0]],
    ],
    [
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 0]],
        [[0, 0, 0], [16, 9, 1], [16, 10, 1], [0, 0, 0]],
    ],
];

struct BitReader {
    words: Vec<u32>,
    bits: usize,
}

impl BitReader {
    fn new(bytes: &[u8]) -> Self {
        let word_count = (bytes.len() + 3) / 4 + 2;
        let mut words = vec![0u32; word_count];
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            words[i] = u32::from_le_bytes(b);
        }
        Self { words, bits: 0 }
    }

    #[inline]
    fn get_binary(&mut self, bits: u32) -> u32 {
        let fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let pos = self.bits >> 5;
        if pos >= self.words.len() {
            return 0;
        }
        let val = if bits <= rbit {
            (self.words[pos] >> fbit) & BIT_MASK32[bits as usize]
        } else {
            let lo = (self.words[pos] >> fbit) & BIT_MASK32[rbit as usize];
            let hi = (self.words.get(pos + 1).copied().unwrap_or(0)
                & BIT_MASK32[(bits - rbit) as usize])
                << rbit;
            lo | hi
        };
        self.bits += bits as usize;
        val
    }

    #[inline]
    fn get_unary(&mut self) -> u32 {
        let mut fbit = (self.bits & 31) as u32;
        let rbit = 32 - fbit;
        let mut pos = self.bits >> 5;
        if pos >= self.words.len() {
            return 0;
        }
        let mut value: u32 = 0;
        if (self.words[pos] >> fbit) == BIT_MASK32[rbit as usize] {
            value += rbit;
            fbit = 0;
            pos += 1;
            while pos < self.words.len() && self.words[pos] == BIT_MASK32[32] {
                value += 32;
                pos += 1;
            }
        }
        let w = self.words.get(pos).copied().unwrap_or(0);
        let mut mask = 1u32 << fbit;
        while (w & mask) != 0 {
            value += 1;
            mask <<= 1;
            if mask == 0 {
                break;
            }
        }
        self.bits += (value + 1) as usize;
        value
    }
}

fn decode_frame(br: &mut BitReader, out: &mut [i32]) {
    let mut k0: usize = 10;
    let mut k1: usize = 10;
    let mut sum0: u32 = BIT_SHIFT[4 + k0];
    let mut sum1: u32 = BIT_SHIFT[4 + k1];

    for slot in out.iter_mut() {
        let mut unary = br.get_unary();
        if unary == 50 {
            unary = br.get_binary(32);
        }

        let (depth, k) = if unary == 0 {
            (0usize, k0)
        } else {
            unary -= 1;
            (1usize, k1)
        };

        let mut value: u32 = if k > 0 {
            let binary = br.get_binary(k as u32);
            (unary << k).wrapping_add(binary)
        } else {
            unary
        };

        if depth == 1 {
            sum1 = sum1.wrapping_add(value).wrapping_sub(sum1 >> 4);
            if k1 > 0 && sum1 < BIT_SHIFT[4 + k1] {
                k1 -= 1;
            } else if k1 + 5 < BIT_SHIFT.len() && sum1 > BIT_SHIFT[4 + k1 + 1] {
                k1 += 1;
            }
            value = value.wrapping_add(BIT_SHIFT[k0]);
        }

        sum0 = sum0.wrapping_add(value).wrapping_sub(sum0 >> 4);
        if k0 > 0 && sum0 < BIT_SHIFT[4 + k0] {
            k0 -= 1;
        } else if k0 + 5 < BIT_SHIFT.len() && sum0 > BIT_SHIFT[4 + k0 + 1] {
            k0 += 1;
        }

        let signed = if (value & 1) != 0 {
            ((value.wrapping_add(1)) >> 1) as i32
        } else {
            -((value >> 1) as i32)
        };
        *slot = signed;
    }
}

const BUF_SIZE: usize = 256;

struct FilterState {
    order: usize,
    mode: usize,
    shift: u32,
    round: i32,
    qm: [i32; 32],
    dx: [i32; BUF_SIZE],
    dl: [i32; BUF_SIZE],
    px: usize,
    pl: usize,
}

impl FilterState {
    fn new(cfg: [usize; 3]) -> Self {
        let order = cfg[0];
        let shift = cfg[1] as u32;
        let mode = cfg[2];
        Self {
            order,
            mode,
            shift,
            round: if shift > 0 { 1i32 << (shift - 1) } else { 0 },
            qm: [0; 32],
            dx: [0; BUF_SIZE],
            dl: [0; BUF_SIZE],
            px: 0,
            pl: 0,
        }
    }

    #[inline]
    fn decompress_sample(&mut self, sample: &mut i32) {
        let inp = *sample;
        let mut sum: i32 = self.round;
        for i in 0..self.order {
            sum = sum.wrapping_add(self.dl[self.pl + i].wrapping_mul(self.qm[i]));
        }
        let out = inp.wrapping_add(sum >> self.shift);

        let pa = self.pl + self.order;
        self.dl[pa] = out;

        if self.mode == 0 {
            let pb = pa - 1;
            self.dl[pb] = self.dl[pa].wrapping_sub(self.dl[pb]);
            self.dl[pb - 1] = self.dl[pa - 1].wrapping_sub(self.dl[pb - 1]);
            self.dl[pb - 2] = self.dl[pa - 2].wrapping_sub(self.dl[pb - 2]);
        }

        if inp < 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_add(self.dx[self.px + i]);
            }
        } else if inp > 0 {
            for i in 0..self.order {
                self.qm[i] = self.qm[i].wrapping_sub(self.dx[self.px + i]);
            }
        }

        let pxa = self.px + self.order;
        let plb = self.pl + self.order;
        self.dx[pxa] = ((self.dl[plb] >> 28) & 8) - 4;
        self.dx[pxa - 1] = ((self.dl[plb - 1] >> 29) & 4) - 2;
        self.dx[pxa - 2] = ((self.dl[plb - 2] >> 29) & 4) - 2;
        self.dx[pxa - 3] = ((self.dl[plb - 3] >> 30) & 2) - 1;

        if self.px + self.order == BUF_SIZE - 1 {
            self.dx.copy_within(self.px + 1..self.px + 1 + self.order, 0);
            self.px = 0;
        } else {
            self.px += 1;
        }

        if self.pl + self.order == BUF_SIZE - 1 {
            self.dl.copy_within(self.pl + 1..self.pl + 1 + self.order, 0);
            self.pl = 0;
        } else {
            self.pl += 1;
        }

        *sample = out;
    }
}

#[inline]
fn predictor1(x: i32, k: u32) -> i32 {
    let u = (x as i64) as u64;
    (((u << k).wrapping_sub(u)) >> k) as i32
}

fn filters_decompress(data: &mut [i32], level: usize, byte_size: usize) {
    let mut fst1 = FilterState::new(FLT_SET[0][level - 1][byte_size - 1]);
    let mut fst2 = FilterState::new(FLT_SET[1][level - 1][byte_size - 1]);
    let mut fst3 = FilterState::new(FLT_SET[2][level - 1][byte_size - 1]);

    let mut last: i32 = 0;
    for p in data.iter_mut() {
        if fst3.order != 0 {
            fst3.decompress_sample(p);
        }
        if fst2.order != 0 {
            fst2.decompress_sample(p);
        }
        if fst1.order != 0 {
            fst1.decompress_sample(p);
        }

        match byte_size {
            1 => *p = p.wrapping_add(predictor1(last, 4)),
            2 => *p = p.wrapping_add(predictor1(last, 5)),
            3 => *p = p.wrapping_add(predictor1(last, 5)),
            4 => *p = p.wrapping_add(last),
            _ => {}
        }
        last = *p;
    }
}

fn combine_int(frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    if num_chan > 1 {
        let n = num_chan - 1;
        for i in 0..frame_len {
            buffer[n][i] = buffer[n][i].wrapping_add(buffer[n - 1][i] / 2);
            for j in (1..=n).rev() {
                buffer[j - 1][i] = buffer[j][i].wrapping_sub(buffer[j - 1][i]);
            }
        }
    }
}

fn combine_float(frame_len: usize, num_chan: usize, buffer: &mut [Vec<i32>]) {
    for i in 0..frame_len {
        for j in 0..num_chan {
            let lo_signed = buffer[j + num_chan][i];
            let negative = (lo_signed as u32) & 0x8000_0000;
            let data_hi = (buffer[j][i] as u32).wrapping_add(0x3F80);
            let data_lo = (lo_signed.wrapping_abs() as u32).wrapping_sub(1);
            let swap16 = ((data_lo & 0xFF) << 8) | ((data_lo >> 8) & 0xFF);
            buffer[j][i] = ((data_hi << 16) | swap16 | negative) as i32;
        }
    }
}

/// Decompress a FreeArc `tta` block stream.
pub fn decompress_tta_native(data: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    if data.len() < 4 {
        bail!("TTA stream truncated (missing 4-byte header)");
    }
    let level = data[0] as usize;
    let is_float = (data[1] % 2) as usize;
    let raw_data = (data[1] / 2) as usize;
    let num_chan = data[2] as usize;
    let word_size = data[3] as usize;
    let byte_size = (word_size + 7) / 8;

    if level > 3
        || raw_data > 1
        || (is_float != 0 && byte_size != 4)
        || (is_float == 0 && byte_size >= 4)
    {
        bail!(
            "Unsupported TTA header: level={level}, is_float={is_float}, raw={raw_data}, chan={num_chan}, bits={word_size}"
        );
    }

    if level == 0 {
        return Ok(data[4..].to_vec());
    }

    if num_chan == 0 || byte_size == 0 {
        bail!("Invalid TTA channel/word layout: chan={num_chan}, word_size={word_size}");
    }

    let mut pos = 4usize;
    if pos + 4 > data.len() {
        bail!("TTA stream truncated (missing offset)");
    }
    let offset = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if pos + offset > data.len() {
        bail!("TTA original header exceeds stream bounds");
    }

    let mut output = Vec::with_capacity(expected_size.unwrap_or(data.len() * 2));
    output.extend_from_slice(&data[pos..pos + offset]);
    pos += offset;

    let sample_stride = num_chan * byte_size;

    while pos < data.len() {
        if pos + 4 > data.len() {
            bail!("TTA block header truncated at offset {pos}");
        }
        let bytes_read = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if bytes_read > (1 << 30) {
            bail!("Invalid TTA block uncompressed size: {bytes_read}");
        }
        let frame_len = bytes_read / sample_stride;
        let rest_len = bytes_read % sample_stride;

        let mut bit_reader = if raw_data == 0 {
            if pos + 4 > data.len() {
                bail!("TTA compressed block size truncated at offset {pos}");
            }
            let bit_array_size =
                u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if bit_array_size > (1 << 30) {
                bail!("Invalid TTA bit array size: {bit_array_size}");
            }
            if bit_array_size == 0 {
                // Stored block.
                if pos + bytes_read > data.len() {
                    bail!("TTA stored block truncated");
                }
                output.extend_from_slice(&data[pos..pos + bytes_read]);
                pos += bytes_read;
                continue;
            }
            if pos + bit_array_size > data.len() {
                bail!("TTA compressed payload truncated");
            }
            let br = BitReader::new(&data[pos..pos + bit_array_size]);
            pos += bit_array_size;
            Some(br)
        } else {
            None
        };

        let buf_chans = num_chan << is_float;
        let mut buffer = vec![vec![0i32; frame_len]; buf_chans];

        for ch in 0..buf_chans {
            if raw_data != 0 {
                let raw_bytes = frame_len * 4;
                if pos + raw_bytes > data.len() {
                    bail!("TTA raw frame truncated");
                }
                for s in 0..frame_len {
                    let off = pos + s * 4;
                    buffer[ch][s] = i32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                }
                pos += raw_bytes;
            } else {
                decode_frame(bit_reader.as_mut().unwrap(), &mut buffer[ch]);
            }
            filters_decompress(&mut buffer[ch], level, byte_size);
        }

        if is_float != 0 {
            combine_float(frame_len, num_chan, &mut buffer);
        } else {
            combine_int(frame_len, num_chan, &mut buffer);
        }

        // Write interleaved samples.
        match byte_size {
            1 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        output.push((buffer[ch][s].wrapping_add(0x80)) as u8);
                    }
                }
            }
            2 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        output.extend_from_slice(&(buffer[ch][s] as i16).to_le_bytes());
                    }
                }
            }
            3 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        let b = buffer[ch][s].to_le_bytes();
                        output.extend_from_slice(&b[..3]);
                    }
                }
            }
            4 => {
                for s in 0..frame_len {
                    for ch in 0..num_chan {
                        output.extend_from_slice(&buffer[ch][s].to_le_bytes());
                    }
                }
            }
            _ => unreachable!(),
        }

        if rest_len > 0 {
            if pos + rest_len > data.len() {
                bail!("TTA trailing remainder bytes truncated");
            }
            output.extend_from_slice(&data[pos..pos + rest_len]);
            pos += rest_len;
        }
    }

    Ok(output)
}
