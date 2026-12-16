pub(crate) mod g;
pub(crate) mod h;
pub(crate) mod i;
pub(crate) mod j;
pub(crate) mod rar3;

use crate::error::{ArcError, Result};

/// Which PPMd variant to use for encoding/decoding.
///
/// - `I`: FreeArc-compatible PPMd Variant I rev. 1 (orders `2..=128`, `r0`/`r1`/`r2`).
/// - `H`: Shkarin PPMdH / 7z PPMd7a with Subbotin carryless range coder (orders `2..=64`).
/// - `Seven`: 7-Zip PPMd7 (orders `2..=64`, 7-Zip carry range coder).
/// - `Eight`: ZIP method 98 / PPMd8 (PPMdI rev. 1 with 7-Zip range coder, orders `2..=16`).
/// - `J`: Shkarin PPMd Variant J rev. 1 (orders `2..=128`, `r0`/`r1`/`r2`).
/// - `Rar3`: RAR3 (RAR 2.9–4.x) PPMd Variant H-derived model (orders `2..=64`).
/// - `G`: Shkarin PPMd Variant G (orders `2..=128`, `r0`/`r1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PpmdVariant {
    /// FreeArc-compatible PPMd Variant I rev. 1 (orders 2..=128, r0/r1/r2). Default for FreeArc `ppmd`.
    #[default]
    I,
    /// Shkarin PPMdH / 7z PPMd7a with Subbotin carryless range coder (orders 2..=64).
    H,
    /// 7-Zip PPMd7 (orders 2..=64, 7-Zip carry range coder).
    Seven,
    /// ZIP method 98 / PPMd8 (PPMdI rev. 1 with 7-Zip range coder, orders 2..=16).
    Eight,
    /// Shkarin PPMd Variant J rev. 1 (orders 2..=128, r0/r1/r2).
    J,
    /// RAR3 (RAR 2.9-4.x) PPMd Variant H-derived model (orders 2..=64).
    Rar3,
    /// Shkarin PPMd Variant G (orders 2..=128, r0/r1).
    G,
}

/// Model restoration method used when PPMd sub-allocator memory is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PpmdRestoreMethod {
    /// `r0`: Restart model from scratch (default).
    #[default]
    Restart = 0,
    /// `r1`: Cut off low-frequency contexts to reclaim memory.
    CutOff = 1,
    /// `r2`: Freeze context tree when memory is exhausted.
    Freeze = 2,
}

impl TryFrom<u8> for PpmdRestoreMethod {
    type Error = ArcError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Restart),
            1 => Ok(Self::CutOff),
            2 => Ok(Self::Freeze),
            other => Err(ArcError::InvalidMethod(format!(
                "invalid PPMd restore method: {other} (expected 0=Restart, 1=CutOff, 2=Freeze)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpmdOptions {
    pub order: u8,
    pub memory_size: usize,
    pub variant: PpmdVariant,
    pub restore_method: PpmdRestoreMethod,
}

impl PpmdOptions {
    pub const MIN_ORDER: u8 = 2;
    pub const MAX_ORDER: u8 = 128;
    pub const MIN_MEMORY_SIZE: usize = 1 << 11;
    pub const MAX_MEMORY_SIZE: usize = u32::MAX as usize - 36;

    pub fn new(order: u8, memory_size: usize, variant: PpmdVariant) -> Self {
        Self {
            order,
            memory_size,
            variant,
            restore_method: PpmdRestoreMethod::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        let (min_order, max_order, min_mem, max_mem, allow_freeze) = match self.variant {
            PpmdVariant::I | PpmdVariant::J => (
                2u8,
                128u8,
                Self::MIN_MEMORY_SIZE,
                Self::MAX_MEMORY_SIZE,
                true,
            ),
            PpmdVariant::G => (
                2u8,
                128u8,
                Self::MIN_MEMORY_SIZE,
                Self::MAX_MEMORY_SIZE,
                false,
            ),
            PpmdVariant::Seven | PpmdVariant::H | PpmdVariant::Rar3 => (
                2u8,
                64u8,
                Self::MIN_MEMORY_SIZE,
                Self::MAX_MEMORY_SIZE,
                true,
            ),
            PpmdVariant::Eight => (2u8, 16u8, 2064usize, u32::MAX as usize, false),
        };

        if !(min_order..=max_order).contains(&self.order) {
            return Err(ArcError::InvalidMethod(format!(
                "PPMd {:?} order must be {}..={}, got {}",
                self.variant, min_order, max_order, self.order
            )));
        }
        if !(min_mem..=max_mem).contains(&self.memory_size) {
            return Err(ArcError::InvalidMethod(format!(
                "PPMd {:?} memory must be {}..={} bytes, got {}",
                self.variant, min_mem, max_mem, self.memory_size
            )));
        }
        if !allow_freeze && self.restore_method == PpmdRestoreMethod::Freeze {
            return Err(ArcError::InvalidMethod(format!(
                "PPMd {:?} does not support Freeze (r2) restoration method",
                self.variant
            )));
        }
        Ok(())
    }
}

impl Default for PpmdOptions {
    fn default() -> Self {
        Self {
            order: 6,
            memory_size: 16 * 1024 * 1024,
            variant: PpmdVariant::I,
            restore_method: PpmdRestoreMethod::Restart,
        }
    }
}

/// Pack `PpmdOptions` into the 2-byte little-endian ZIP method 98 (PPMd) header.
///
/// Format (PKWARE APPNOTE §5.7.1):
/// - Bits 0..=3: `order - 1` (orders `2..=16`)
/// - Bits 4..=11: `(memory_size_mib - 1)` (`1..=256` MiB)
/// - Bits 12..=15: `restore_method` (`0` = Restart, `1` = CutOff)
pub fn pack_zip_method98_header(options: &PpmdOptions) -> Result<[u8; 2]> {
    if !(2..=16).contains(&options.order) {
        return Err(ArcError::InvalidMethod(format!(
            "ZIP method 98 order must be 2..=16, got {}",
            options.order
        )));
    }
    const MIB: usize = 1024 * 1024;
    if options.memory_size < MIB
        || options.memory_size > 256 * MIB
        || options.memory_size % MIB != 0
    {
        return Err(ArcError::InvalidMethod(format!(
            "ZIP method 98 memory_size must be an exact multiple of 1 MiB in 1..=256 MiB, got {}",
            options.memory_size
        )));
    }
    let restore_bits = match options.restore_method {
        PpmdRestoreMethod::Restart => 0u16,
        PpmdRestoreMethod::CutOff => 1u16,
        PpmdRestoreMethod::Freeze => {
            return Err(ArcError::InvalidMethod(
                "ZIP method 98 does not support Freeze restoration method".to_string(),
            ))
        }
    };
    let mem_mib = (options.memory_size / MIB) as u16;
    let packed = ((options.order as u16 - 1) & 0x0F)
        | (((mem_mib - 1) & 0xFF) << 4)
        | ((restore_bits & 0x0F) << 12);
    Ok(packed.to_le_bytes())
}

/// Unpack a 2-byte little-endian ZIP method 98 (PPMd) header into `PpmdOptions`.
pub fn unpack_zip_method98_header(bytes: [u8; 2]) -> Result<PpmdOptions> {
    let val = u16::from_le_bytes(bytes);
    let order = ((val & 0x0F) + 1) as u8;
    let mem_mib = (((val >> 4) & 0xFF) + 1) as usize;
    let restore_method = match (val >> 12) & 0x0F {
        0 => PpmdRestoreMethod::Restart,
        1 => PpmdRestoreMethod::CutOff,
        other => {
            return Err(ArcError::InvalidMethod(format!(
                "unsupported ZIP method 98 restore method: {other}"
            )))
        }
    };
    let opts = PpmdOptions {
        order,
        memory_size: mem_mib * 1024 * 1024,
        variant: PpmdVariant::Eight,
        restore_method,
    };
    opts.validate()?;
    Ok(opts)
}
