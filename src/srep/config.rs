#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Method {
    M0,
    M1,
    M2,
    #[default]
    M3,
    M4,
    M5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    IndexLz,
    #[default]
    IoLz,
    FutureLz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashKind {
    None,
    Md5,
    Sha1,
    Sha512,
    Vmac,
    #[default]
    SipHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acceleration(pub u8);

impl Default for Acceleration {
    fn default() -> Self {
        Self(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LargePageMode {
    #[default]
    Try,
    Force,
    Disable,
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
            method: Method::default(),
            output_mode: OutputMode::default(),
            chunk_len: 512,
            min_match: 512,
            block_size: 8 << 20,
            dict_size: 0,
            threads: 1,
            hash: HashKind::None,
            large_pages: LargePageMode::default(),
            acceleration: Acceleration::default(),
            use_mmap: false,
        }
    }
}
