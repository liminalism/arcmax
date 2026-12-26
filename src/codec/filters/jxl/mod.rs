#[cfg(feature = "jxl")]
mod codec;
#[cfg(feature = "jxl")]
mod png;
#[cfg(feature = "jxl")]
mod raster;
#[cfg(feature = "jxl")]
mod scan;
#[cfg(feature = "jxl")]
mod wire;

#[cfg(feature = "jxl")]
pub use codec::JxlCodec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JxlOptions {
    pub effort: u8,
}

impl JxlOptions {
    pub const DEFAULT_EFFORT: u8 = 7;
}

impl Default for JxlOptions {
    fn default() -> Self {
        Self {
            effort: Self::DEFAULT_EFFORT,
        }
    }
}

#[cfg(feature = "jxl")]
fn jxl_err(message: impl Into<String>) -> crate::error::ArcError {
    crate::error::ArcError::Codec {
        codec: "jxl",
        message: message.into(),
    }
}
