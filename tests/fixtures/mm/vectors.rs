use super::{compress_mm_native, MmOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub struct Bytewise<'a>(pub &'a [u8]);

impl Read for Bytewise<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(1);
        self.0.read(&mut out[..n])
    }
}

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(PathBuf::from("tests/fixtures/mm").join(name)).unwrap()
}

pub fn good_vectors(mut check: impl FnMut(&str, &[u8], &[u8])) {
    let cases = [
        ("arcexe.noise.mm", 0, 0, 0, 0, 0x6485e76b),
        ("arcexe.one.2_16.mm", 1, 2, 16, 0, 0xc8e5fa3c),
        ("arcexe.one.2_16_o5.mm", 1, 2, 16, 1, 0x1ccd8497),
        ("arcexe.one.mm", 0, 0, 0, 0, 0x5db5739d),
        ("arcexe.pcm16s_odd.1_40.mm", 1, 1, 40, 0, 0x7e2e2557),
        ("arcexe.pcm16s_odd.1_8.mm", 1, 1, 8, 0, 0x387b42cd),
        ("arcexe.pcm16s_odd.200_32.mm", 1, 200, 32, 0, 0xb93cd32f),
        ("arcexe.pcm16s_odd.2_16.mm", 1, 2, 16, 0, 0xac513f4e),
        ("arcexe.pcm16s_odd.2_32f.mm", 1, 2, 32, 0, 0x04007309),
        ("arcexe.pcm16s_odd.3_24_o5.mm", 1, 3, 24, 5, 0x8b032ff9),
        ("arcexe.pcm16s_odd.mm", 1, 2, 16, 1, 0xe289824c),
        ("arcexe.pcm16s_odd.w12.mm", 1, 1, 12, 0, 0xe2cda51c),
        ("arcexe.rgb.mm", 1, 3, 8, 0, 0x0df756b3),
        ("arcexe.rgb.r2.mm", 5, 3, 8, 0, 0xc67789d7),
        ("arcexe.rgbtext.mm", 1, 3, 8, 0, 0x1dd42731),
        ("arcexe.text.mm", 0, 0, 0, 0, 0x866d989e),
        ("arcexe.wav16s.mm", 1, 2, 16, 44, 0x65960766),
        ("arcexe.wav16s.s.mm", 1, 2, 16, 0, 0xd4f6c464),
        ("arcexe.wav16s_list.mm", 1, 2, 16, 78, 0x1fc2a147),
        ("arcexe.wav16x6.mm", 1, 6, 16, 68, 0x67a904cb),
        ("arcexe.wav24s.mm", 1, 2, 24, 44, 0xa5a92c4b),
        ("arcexe.wav32m.mm", 1, 1, 32, 44, 0x28a81a45),
        ("arcexe.wav8m.mm", 1, 1, 8, 44, 0x688c3ed0),
        ("arcexe.wavf32s.mm", 1, 2, 32, 44, 0xd95187f6),
        ("arcmax.one.r1_2x16.mm", 3, 2, 16, 0, 0xe613d2ba),
        ("arcmax.pcm16s_odd.r1_2x16_o1.mm", 3, 2, 16, 1, 0xce0e8eb8),
        ("arcmax.pcm16s_odd.r1_3x24.mm", 3, 3, 24, 0, 0x81bf8dc0),
        ("arcmax.rgb.r1_3x8.mm", 3, 3, 8, 0, 0x4c73b7b8),
    ];
    let dir = std::env::var_os("ARCMAX_MM_VECTORS").map(PathBuf::from);
    for (name, flags, num_chan, word_size, offset, checksum) in cases {
        let set = name.split('.').nth(1).unwrap();
        let original = fixture(&format!("{set}.in"));
        let mut options = MmOptions {
            num_chan,
            word_size,
            offset,
            reorder: u8::from(flags == 3),
            is_float: name.contains("32f"),
            ..MmOptions::default()
        };
        if name.contains("_o5") {
            options.offset = 5;
        }
        if name.contains(".w12.") {
            options.num_chan = 0;
        }
        let mut encoded = Vec::new();
        compress_mm_native(&mut Bytewise(&original), &mut encoded, &options).unwrap();
        if flags == 5 {
            encoded[0] = 5;
        }
        let mut crc = flate2::Crc::new();
        crc.update(&encoded);
        assert_eq!(crc.sum(), checksum, "{name}");
        let path = dir
            .as_deref()
            .unwrap_or(Path::new("tests/fixtures/mm"))
            .join(name);
        if dir.is_some() || path.is_file() {
            let golden = std::fs::read(path).unwrap();
            assert_eq!(encoded, golden, "{name}");
        }
        check(name, &encoded, &original);
    }
}
