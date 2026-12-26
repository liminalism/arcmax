use std::fmt;
use std::io::Cursor;

use crate::codec::filters::bcj2::{self, Bcj2Codec};
use crate::codec::filters::{
    AmxfCodec, BcjArm64Filter, BcjX86Filter, BcjX86Options, DeltaFilter, DispackFilter, Filter,
    FloatXorFilter, LpcFilter, RawBayerFilter, RowFilter,
};
use crate::codec::{
    BlockedCodec, BrotliCodec, BwtCodec, Codec, DictCodec, EncryptionCodec, GlbCodec, GrzipCodec, Lz4Codec,
    LzmaCodec, LzpCodec, MmCodec, OoxmlCodec, PpmdCodec, RepCodec, SnappyCodec, SqlTemplateCodec,
    SrepCodec, TokenDictCodec, TornadoCodec, TtaCodec, XzCodec, ZstdCodec,
};
use crate::error::{ArcError, Result};
use crate::method::Method;

#[derive(Clone, Default)]
pub struct PipelineContext {
    pub password: Option<Vec<u8>>,
}

impl fmt::Debug for PipelineContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineContext")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub enum Stage {
    Codec(Box<dyn Codec>),
    Filter(Box<dyn Filter>),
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

    pub fn name(&self) -> &str {
        match self {
            Stage::Codec(c) => c.name(),
            Stage::Filter(f) => f.name(),
            Stage::Unsupported(n) => n.as_str(),
        }
    }

    pub fn is_supported(&self) -> bool {
        !matches!(self, Stage::Unsupported(_))
    }
}

pub fn plan(method: &Method) -> Vec<Stage> {
    plan_with_context(method, &PipelineContext::default())
}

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

        Method::Bwt(opts) => vec![Stage::Codec(Box::new(BwtCodec::new(*opts)))],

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

        Method::Fot(opts) => vec![Stage::Filter(Box::new(crate::codec::FotFilter::new(*opts)))],
        Method::Glb(opts) => vec![Stage::Codec(Box::new(GlbCodec::new(*opts)))],

        Method::Blocked(opts) => vec![Stage::Codec(Box::new(BlockedCodec::new(
            opts.clone(),
            ctx.clone(),
        )))],

        #[cfg(feature = "jxl")]
        Method::Jxl(opts) => vec![Stage::Codec(Box::new(
            crate::codec::filters::JxlCodec::new(*opts),
        ))],
        #[cfg(not(feature = "jxl"))]
        Method::Jxl(_) => vec![Stage::Unsupported(
            "jxl (build arcmax with the `jxl` feature)".to_string(),
        )],

        Method::Bcj2 => vec![Stage::Codec(Box::new(Bcj2Codec::new(None)))],

        Method::Pipeline(stages) => {
            let mut planned = Vec::with_capacity(stages.len());
            let mut rest = stages.as_slice();
            while let [stage, tail @ ..] = rest {
                rest = tail;
                let fused = tail.first().filter(|next| bcj2::supports_backend(next));
                if let (Method::Bcj2, Some(backend)) = (stage, fused) {
                    planned.push(Stage::Codec(Box::new(Bcj2Codec::new(Some(backend.clone())))));
                    rest = &tail[1..];
                    continue;
                }
                planned.extend(plan_with_context(stage, ctx));
            }
            planned
        }

        Method::Adaptive => vec![Stage::Unsupported("adaptive".to_string())],
    }
}
