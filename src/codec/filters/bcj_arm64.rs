use crate::codec::filters::Filter;
use crate::error::Result;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BcjArm64Options {
    pub start_offset: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BcjArm64Filter {
    opts: BcjArm64Options,
}

impl BcjArm64Filter {
    pub fn new(opts: BcjArm64Options) -> Self {
        Self { opts }
    }

    pub fn options(&self) -> BcjArm64Options {
        self.opts
    }

    pub fn transform_in_place(buf: &mut [u8], start_offset: u32, encode: bool) {
        let mut pc = start_offset & !3u32;
        let chunks = buf.chunks_exact_mut(4);

        for chunk in chunks {
            let mut instr = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);

            if (instr & 0xFC00_0000) == 0x9400_0000 {
                let pc_words = pc >> 2;
                let src = instr & 0x03FF_FFFF;
                let dst = if encode {
                    src.wrapping_add(pc_words)
                } else {
                    src.wrapping_sub(pc_words)
                };
                instr = 0x9400_0000 | (dst & 0x03FF_FFFF);
                chunk.copy_from_slice(&instr.to_le_bytes());
            } else if (instr & 0x9F00_0000) == 0x9000_0000 {
                let src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
                if src.wrapping_add(0x0002_0000) & 0x001C_0000 == 0 {
                    let pc_pages = pc >> 12;
                    let mut dst = if encode {
                        src.wrapping_add(pc_pages)
                    } else {
                        src.wrapping_sub(pc_pages)
                    };
                    dst &= 0x0003_FFFF;
                    let imm21 = (0u32.wrapping_sub(dst & 0x0002_0000) & 0x001E_0000) | dst;
                    instr = (instr & 0x9F00_001F)
                        | ((imm21 & 3) << 29)
                        | ((imm21 & 0x001F_FFFC) << 3);
                    chunk.copy_from_slice(&instr.to_le_bytes());
                }
            }

            pc = pc.wrapping_add(4);
        }
    }
}

impl Filter for BcjArm64Filter {
    fn name(&self) -> &'static str {
        "bcj_arm64"
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let start = output.len();
        output.extend_from_slice(input);
        Self::transform_in_place(&mut output[start..], self.opts.start_offset, true);
        Ok(())
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let start = output.len();
        output.extend_from_slice(input);
        Self::transform_in_place(&mut output[start..], self.opts.start_offset, false);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_bl_adrp_and_random_bytes() {
        let mut data = Vec::with_capacity(4096 + 3);
        for i in 0..512u32 {
            let pc = i * 4;
            let rel = (0x1000u32.wrapping_sub(pc) >> 2) & 0x03FF_FFFF;
            let bl = 0x9400_0000 | rel;
            data.extend_from_slice(&bl.to_le_bytes());
        }
        let mut state = 0x1234_5678u32;
        for i in 0..512u32 {
            if i % 3 == 0 {
                let imm21 = 4u32;
                let adrp = 0x9000_0000 | ((imm21 & 3) << 29) | ((imm21 & 0x001F_FFFC) << 3);
                data.extend_from_slice(&adrp.to_le_bytes());
            } else {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                data.extend_from_slice(&state.to_le_bytes());
            }
        }
        data.extend_from_slice(&[0xDE, 0xAD, 0xBE]);

        let mut enc = Vec::new();
        let mut dec = Vec::new();
        let mut filter = BcjArm64Filter::default();
        filter.encode(&data, &mut enc).unwrap();
        assert_eq!(enc.len(), data.len());
        let first_bl = &enc[0..4];
        for i in 1..512 {
            assert_eq!(&enc[i * 4..i * 4 + 4], first_bl);
        }
        filter.decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, data);
    }

    #[test]
    fn bijective_over_all_edge_adrp_and_bl_patterns() {
        let mut data = Vec::new();
        for hi in [0x9000_0000u32, 0xB000_0000, 0xD000_0000, 0xF000_0000, 0x9400_0000] {
            for imm in [
                0u32, 1, 2, 3, 0x1_FFFF, 0x2_0000, 0x3_FFFF, 0x1E_0000, 0x1F_FFFF,
            ] {
                let word = if hi == 0x9400_0000 {
                    hi | (imm & 0x03FF_FFFF)
                } else {
                    hi | ((imm & 3) << 29) | ((imm & 0x001F_FFFC) << 3) | 7
                };
                data.extend_from_slice(&word.to_le_bytes());
            }
        }
        let mut enc = Vec::new();
        let mut dec = Vec::new();
        let mut f = BcjArm64Filter::new(BcjArm64Options { start_offset: 0x4000 });
        f.encode(&data, &mut enc).unwrap();
        f.decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, data);
    }
}
