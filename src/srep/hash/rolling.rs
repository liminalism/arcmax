#[derive(Clone)]
pub struct PolyRolling64 {
    value: u64,
    prime: u64,
    prime_l: u64,
    window: usize,
}

pub const PRIME_M3: u64 = 153191;
pub const PRIME_M3_ALT: u64 = 3141601;

impl PolyRolling64 {
    pub fn new(window: usize, prime: u64) -> Self {
        let prime_l = pow_wrapping(prime, window);
        PolyRolling64 {
            value: 0,
            prime,
            prime_l,
            window,
        }
    }

    #[inline]
    pub fn move_to(&mut self, data: &[u8]) {
        self.value = 0;
        for &b in data.iter().take(self.window) {
            self.value = self.value.wrapping_mul(self.prime).wrapping_add(b as u64);
        }
    }

    #[inline(always)]
    pub fn update(&mut self, sub: u8, add: u8) {
        self.value = self
            .value
            .wrapping_mul(self.prime)
            .wrapping_add(add as u64)
            .wrapping_sub(self.prime_l.wrapping_mul(sub as u64));
    }

    #[inline(always)]
    pub fn value(&self) -> u64 {
        self.value
    }

    pub fn window(&self) -> usize {
        self.window
    }
}

pub fn pow_wrapping(base: u64, exp: usize) -> u64 {
    let mut result = 1u64;
    let mut b = base;
    let mut e = exp;
    while e > 0 {
        if e & 1 == 1 {
            result = result.wrapping_mul(b);
        }
        b = b.wrapping_mul(b);
        e >>= 1;
    }
    result
}

#[derive(Clone)]
pub struct CrcRollingHash {
    value: u32,
    crc_tab: Box<[u32; 256]>,
    rolling_tab: Box<[u32; 256]>,
    window: usize,
}

pub const CRC32_CASTAGNOLI: u32 = 0x82F63B78;
pub const CRC32_IEEE: u32 = 0xEDB88320;

impl CrcRollingHash {
    pub fn new(window: usize, polynom: u32) -> Self {
        let crc_tab = fast_table_build(polynom, polynom);

        let mut crc = update_crc_tab(&crc_tab, 0, 128);
        for _ in 0..window {
            crc = update_crc_tab(&crc_tab, crc, 0);
        }
        let rolling_tab = fast_table_build(crc, polynom);

        CrcRollingHash {
            value: 0,
            crc_tab: Box::new(crc_tab),
            rolling_tab: Box::new(rolling_tab),
            window,
        }
    }

    #[inline]
    pub fn move_to(&mut self, data: &[u8]) {
        self.value = 0;
        for &b in data.iter().take(self.window) {
            self.value = update_crc_tab(&self.crc_tab, self.value, b);
        }
    }

    #[inline(always)]
    pub fn update(&mut self, sub: u8, add: u8) {
        self.value =
            update_crc_tab(&self.crc_tab, self.value, add) ^ self.rolling_tab[sub as usize];
    }

    #[inline(always)]
    pub fn value(&self) -> u32 {
        self.value
    }

    pub fn window(&self) -> usize {
        self.window
    }
}

#[inline(always)]
fn update_crc_tab(tab: &[u32; 256], v: u32, c: u8) -> u32 {
    tab[((v ^ c as u32) & 0xFF) as usize] ^ (v >> 8)
}

/// Port of `FastTableBuild<uint32>` in `srep.cpp` lines 498–508.
fn fast_table_build(seed: u32, polynom: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut crc = seed;
    table[128] = crc;

    let mut i = 64usize;
    loop {
        crc = (crc >> 1) ^ (if crc & 1 == 1 { polynom } else { 0 });
        table[i] = crc;
        if i == 1 {
            break;
        }
        i /= 2;
    }

    let mut i = 2usize;
    while i < 256 {
        let mut j = 1usize;
        while j < i {
            table[i + j] = table[i] ^ table[j];
            j += 1;
        }
        i *= 2;
    }
    table
}
