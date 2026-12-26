#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliOptions {
    pub quality: u32,
    pub lgwin: u32,
}

impl Default for BrotliOptions {
    fn default() -> Self {
        Self {
            quality: 6,
            lgwin: 22,
        }
    }
}
