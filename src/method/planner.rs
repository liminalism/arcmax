use std::fmt;
use std::io::Cursor;

use crate::codec::filters::{
    AmxfCodec, BcjArm64Filter, BcjX86Filter, BcjX86Options, DeltaFilter, DispackFilter, Filter,
    FloatXorFilter, LpcFilter, RawBayerFilter, RowFilter,
};
use crate::codec::{
    BlockedCodec, BrotliCodec, Codec, DictCodec, EncryptionCodec, GlbCodec, GrzipCodec, Lz4Codec,
    LzmaCodec, LzpCodec, MmCodec, OoxmlCodec, PpmdCodec, RepCodec, SnappyCodec, SqlTemplateCodec,
    SrepCodec, TokenDictCodec, TornadoCodec, TtaCodec, XzCodec, ZstdCodec,
};
use crate::error::{ArcError, Result};
use crate::method::Method;

/// Runtime context passed to the planner so it can construct context-dependent
/// stages (e.g. the encryption codec needs the password at planning time).
#[derive(Clone, Default)]
pub struct PipelineContext {
    /// Raw password bytes. When `None`, `Method::Encryption` stages are left
    /// as `Stage::Unsupported` rather than failing at construction.
    pub password: Option<Vec<u8>>,
}

impl fmt::Debug for PipelineContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineContext")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A single planned pipeline stage ready for execution.
///
/// Stages are produced by [`plan`]. `Unsupported` entries pass through the planner
/// without error; execution fails with a precise message only if a stage is actually
/// run, which lets callers inspect or validate the plan before committing to it.
pub enum Stage {
    Codec(Box<dyn Codec>),
    Filter(Box<dyn Filter>),
    /// Placeholder for codecs that are recognized but not yet implemented natively.
    Unsupported(String),
}

impl Stage {
    pub fn compress(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Stage::Codec(c) => {
                c.compress(&mut Cursor::new(input), &mut out)?;
            }
            Stage::Filter(f) => {
                f.encode(input, &mut out)?;
            }
            Stage::Unsupported(name) => {
                return Err(ArcError::UnsupportedCodec(format!(
                    "pipeline execution not wired for: {name}"
                )));
            }
        }
        Ok(out)
    }

    pub fn decompress(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Stage::Codec(c) => {
                c.decompress(&mut Cursor::new(input), &mut out)?;
            }
            Stage::Filter(f) => {
                f.decode(input, &mut out)?;
            }
            Stage::Unsupported(name) => {
                return Err(ArcError::UnsupportedCodec(format!(
                    "pipeline execution not wired for: {name}"
                )));
            }
        }
        Ok(out)
    }

    /// Returns the stage display name for diagnostics.
    pub fn name(&self) -> &str {
        match self {
            Stage::Codec(c) => c.name(),
            Stage::Filter(f) => f.name(),
            Stage::Unsupported(n) => n.as_str(),
        }
    }

    /// Returns true if this stage can be executed (not `Unsupported`).
    pub fn is_supported(&self) -> bool {
        !matches!(self, Stage::Unsupported(_))
    }
}

/// Translate a `Method` into a flat list of executable [`Stage`]s.
///
/// `Pipeline` variants are flattened; `Blocked` (`4x4`) wraps its inner
/// pipeline in a parallel [`BlockedCodec`]. This function never fails:
/// unresolved methods (such as `Method::Auto`) become `Stage::Unsupported`
/// entries.
pub fn plan(method: &Method) -> Vec<Stage> {
    plan_with_context(method, &PipelineContext::default())
}

/// Like [`plan`] but with a context that carries runtime values (e.g. password).
pub fn plan_with_context(method: &Method, ctx: &PipelineContext) -> Vec<Stage> {
    match method {
        Method::Store => Vec::new(),

        Method::Srep(opts) => vec![Stage::Codec(Box::new(SrepCodec::new(opts.clone())))],

        Method::Lz4(opts) => vec![Stage::Codec(Box::new(Lz4Codec::new(*opts)))],

        Method::Ppmd(opts) => vec![Stage::Codec(Box::new(PpmdCodec::new(*opts)))],

        Method::Delta(opts) => match DeltaFilter::new(*opts) {
            Ok(f) => vec![Stage::Filter(Box::new(f))],
            Err(e) => vec![Stage::Unsupported(e.to_string())],
        },

        Method::BcjX86(_) => vec![Stage::Filter(Box::new(BcjX86Filter::new(BcjX86Options)))],

        Method::BcjArm64(opts) => vec![Stage::Filter(Box::new(BcjArm64Filter::new(*opts)))],

        Method::Amxf(opts) => vec![Stage::Codec(Box::new(AmxfCodec::new(*opts)))],

        Method::Dispack(opts) => vec![Stage::Filter(Box::new(DispackFilter::new(opts.clone())))],

        Method::RawBayer(opts) => vec![Stage::Filter(Box::new(RawBayerFilter::new(*opts)))],

        Method::RowFilter(opts) => match RowFilter::new(*opts) {
            Ok(f) => vec![Stage::Filter(Box::new(f))],
            Err(e) => vec![Stage::Unsupported(e.to_string())],
        },

        Method::Tornado(opts) => vec![Stage::Codec(Box::new(TornadoCodec::new(opts.clone())))],

        Method::Rep(opts) => vec![Stage::Codec(Box::new(RepCodec::new(opts.clone())))],

        Method::Dict(opts) => vec![Stage::Codec(Box::new(DictCodec::new(opts.clone())))],

        Method::Grzip(opts) => vec![Stage::Codec(Box::new(GrzipCodec::new(*opts)))],

        Method::Mm(opts) => vec![Stage::Codec(Box::new(MmCodec::new(*opts)))],

        Method::Tta(opts) => vec![Stage::Codec(Box::new(TtaCodec::new(*opts)))],

        Method::Xz(opts) => vec![Stage::Codec(Box::new(XzCodec::new(*opts)))],

        Method::Zstd(opts) => vec![Stage::Codec(Box::new(ZstdCodec::new(opts.clone())))],

        Method::Brotli(opts) => vec![Stage::Codec(Box::new(BrotliCodec::new(*opts)))],

        Method::Snappy(opts) => vec![Stage::Codec(Box::new(SnappyCodec::new(*opts)))],

        Method::Lzma(opts) => vec![Stage::Codec(Box::new(LzmaCodec::new(*opts)))],

        Method::Lzp(opts) => vec![Stage::Codec(Box::new(LzpCodec::new(*opts)))],

        Method::Encryption(opts) => {
            if let Some(password) = &ctx.password {
                vec![Stage::Codec(Box::new(EncryptionCodec::new(
                    opts.clone(),
                    password.clone(),
                )))]
            } else {
                vec![Stage::Unsupported(
                    "encryption: no password provided in pipeline context".to_string(),
                )]
            }
        }

        Method::Ooxml => vec![Stage::Codec(Box::new(OoxmlCodec))],

        Method::TokenDict => vec![Stage::Codec(Box::new(TokenDictCodec))],

        Method::SqlTemplate => vec![Stage::Codec(Box::new(SqlTemplateCodec))],

        Method::FloatXor(opts) => match FloatXorFilter::new(*opts) {
            Ok(f) => vec![Stage::Filter(Box::new(f))],
            Err(e) => vec![Stage::Unsupported(e.to_string())],
        },

        Method::Lpc(opts) => match LpcFilter::new(*opts) {
            Ok(f) => vec![Stage::Filter(Box::new(f))],
            Err(e) => vec![Stage::Unsupported(e.to_string())],
        },

        Method::Glb(opts) => vec![Stage::Codec(Box::new(GlbCodec::new(*opts)))],

        Method::Blocked(opts) => vec![Stage::Codec(Box::new(BlockedCodec::new(
            opts.clone(),
            ctx.clone(),
        )))],

        Method::Pipeline(stages) => stages
            .iter()
            .flat_map(|s| plan_with_context(s, ctx))
            .collect(),

        Method::Auto => vec![Stage::Unsupported("auto".to_string())],
    }
}
