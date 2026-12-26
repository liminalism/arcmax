#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    M0,
    M1,
    M2,
    M3,
    M4,
    M5,
}

impl Default for Method {
    fn default() -> Self {
        Method::M3
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    IndexLz,
    IoLz,
    FutureLz,
}

impl Default for OutputMode {
    fn default() -> Self {
        OutputMode::IndexLz
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    None,
    Md5,
    Sha1,
    Sha512,
    Vmac,
    SipHash,
}

impl Default for HashKind {
    fn default() -> Self {
        HashKind::SipHash
    }
}

impl HashKind {
    pub fn archive_num(self) -> u8 {
        match self {
            HashKind::Md5 => 0,
            HashKind::None => 1,
            HashKind::Sha1 => 2,
            HashKind::Sha512 => 3,
            HashKind::Vmac => 4,
            HashKind::SipHash => 5,
        }
    }

    pub fn from_archive_num(n: u8) -> Option<Self> {
        match n {
            0 => Some(HashKind::Md5),
            1 => Some(HashKind::None),
            2 => Some(HashKind::Sha1),
            3 => Some(HashKind::Sha512),
            4 => Some(HashKind::Vmac),
            5 => Some(HashKind::SipHash),
            _ => None,
        }
    }

    pub fn seed_len(self) -> usize {
        match self {
            HashKind::Vmac => 32,
            HashKind::SipHash => 16,
            _ => 0,
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            HashKind::None => 0,
            HashKind::Md5 => 16,
            HashKind::Sha1 => 20,
            HashKind::Sha512 => 64,
            HashKind::Vmac => 16,
            HashKind::SipHash => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargePageMode {
    #[default]
    Try,
    Force,
    Disable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acceleration(pub u8);

impl Default for Acceleration {
    fn default() -> Self {
        Acceleration(1)
    }
}

impl Acceleration {
    pub fn probe_stride(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone)]
pub struct SrepConfig {
    pub method: Method,
    pub output_mode: OutputMode,
    pub chunk_len: usize,
    pub min_match: usize,
    pub block_size: usize,
    pub dict_size: usize,
    pub threads: usize,
    pub hash: HashKind,
    pub large_pages: LargePageMode,
    pub acceleration: Acceleration,
    pub use_mmap: bool,
}

impl Default for SrepConfig {
    fn default() -> Self {
        Self {
            method: Method::M3,
            output_mode: OutputMode::IndexLz,
            chunk_len: 512,
            min_match: 512,
            block_size: 8 * 1024 * 1024,
            dict_size: 0,
            threads: 1,
            hash: HashKind::None,
            large_pages: LargePageMode::Try,
            acceleration: Acceleration(1),
            use_mmap: true,
        }
    }
}

impl SrepConfig {
    pub fn round_matches(&self) -> bool {
        self.method == Method::M3 && self.dict_size == 0
    }

    pub fn precompute_digests(&self) -> bool {
        self.method == Method::M3
    }

    pub fn compare_digests(&self) -> bool {
        matches!(
            self.method,
            Method::M0 | Method::M1 | Method::M2 | Method::M3
        )
    }

    pub fn base_len(&self) -> u32 {
        self.chunk_len.min(self.min_match) as u32
    }
}

#[derive(Debug, Default, Clone)]
pub struct PerfCounters {
    pub max_offset: u64,
    pub find_match: u64,
    pub find_match_memaccess: u64,
    pub check_hasharr: u64,
    pub hash_found: u64,
    pub check_len: u64,
    pub record_match: u64,
    pub total_match_len: u64,
}
