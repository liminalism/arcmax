use super::lzp::decimal;
use super::lzp_freearc::{format_size, size};
use crate::error::{ArcError, Result};

pub(super) const NO_FILTER: i32 = 1;
pub(super) const ST4: i32 = 2;
pub(super) const MTF: i32 = 4;
const CYCLIC: i32 = 8;
const ALGORITHMS: [i32; 4] = [0, MTF, ST4, ST4 | MTF];

fn invalid(value: &str) -> ArcError {
    ArcError::InvalidMethod(format!("invalid grzip parameter: {value}"))
}

fn number(s: &str) -> Result<usize> {
    decimal(s).map_err(|_| invalid(s))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GrzipOptions {
    pub mode: i32,
}

impl GrzipOptions {
    pub fn parse(params: &[String]) -> Result<Self> {
        let mode = match params {
            [] => 0,
            [value] => i32::try_from(number(value)?).map_err(|_| invalid(value))?,
            _ => return Err(invalid(&params.join(":"))),
        };
        validate(mode)?;
        Ok(Self { mode })
    }

    pub fn method_string(&self) -> String {
        format!("grzip:{}", self.mode)
    }
}

pub(super) fn validate(mode: i32) -> Result<()> {
    if mode < 0 || mode & 0xf0 != 0 || ((mode >> 8) & 255) > 26 {
        return Err(invalid(&mode.to_string()));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrzipParams {
    pub block_size: usize,
    pub mode: i32,
}

#[derive(Default)]
struct Hints {
    adaptive: bool,
    threads: Option<usize>,
    buffers: Option<usize>,
}

impl Default for GrzipParams {
    fn default() -> Self {
        Self {
            block_size: 8 << 20,
            mode: (32 << 16) | (15 << 8) | CYCLIC | NO_FILTER,
        }
    }
}

impl GrzipParams {
    pub fn parse(params: &[String]) -> Result<Self> {
        Self::read_params(params).map(|(options, _)| options)
    }

    pub fn parse_with_method(params: &[String]) -> Result<(Self, String)> {
        let (options, hints) = Self::read_params(params)?;
        Ok((options, options.render(hints)))
    }

    fn read_params(params: &[String]) -> Result<(Self, Hints)> {
        let mut hints = Hints::default();
        let mut result = Self::default();
        let mut minimum = Some(32);
        let mut bits = 15;
        let mut flags = NO_FILTER | CYCLIC;
        for token in params {
            let arg = token.to_ascii_lowercase();
            match arg.as_str() {
                "s" => flags &= !CYCLIC,
                "d" => flags &= !NO_FILTER,
                "a" => hints.adaptive = true,
                "l" => minimum = None,
                "p" => {
                    minimum = None;
                    flags &= !NO_FILTER;
                    hints.adaptive = false;
                }
                _ if arg.starts_with('m') => {
                    let m = number(&arg[1..])?;
                    if !(1..=4).contains(&m) {
                        return Err(invalid(token));
                    }
                    flags = (flags & !(MTF | ST4)) | ALGORITHMS[m - 1];
                }
                _ if arg.starts_with('h') => {
                    bits = number(&arg[1..])?;
                    if bits > 26 {
                        return Err(invalid(token));
                    }
                }
                _ if arg.starts_with('t') => hints.threads = Some(number(&arg[1..])?),
                _ if arg.starts_with('i') => hints.buffers = Some(number(&arg[1..])?),
                _ if arg.starts_with('l') || arg.bytes().all(|b| b.is_ascii_digit()) => {
                    let n = number(arg.strip_prefix('l').unwrap_or(&arg))?;
                    if n > 32767 {
                        return Err(invalid(token));
                    }
                    minimum = Some(n);
                }
                _ => {
                    result.block_size =
                        size(arg.strip_prefix('b').unwrap_or(&arg)).map_err(|_| invalid(token))?;
                    if result.block_size == 0 {
                        return Err(invalid(token));
                    }
                }
            }
        }
        if let Some(min) = minimum {
            let field = if min == 0 && bits == 0 { 32767 } else { min };
            flags |= ((field as i32) << 16) | ((bits as i32) << 8);
        }
        result.mode = flags;
        Ok((result, hints))
    }

    pub fn method_string(&self) -> String {
        self.render(Hints::default())
    }

    fn render(&self, hints: Hints) -> String {
        let mode = self.mode;
        let algo = 1 + (mode & MTF) / 4 + (mode & ST4);
        let mut result = format!("grzip:{}:m{algo}:l", format_size(self.block_size));
        if mode >> 8 != 0 {
            result.push_str(&format!("{}:h{}", mode >> 16, (mode >> 8) & 255));
        }
        if mode & CYCLIC == 0 {
            result.push_str(":s");
        }
        if hints.adaptive {
            result.push_str(":a");
        }
        if mode & NO_FILTER == 0 {
            result.push_str(":d");
        }
        if let Some(n) = hints.threads {
            result.push_str(&format!(":t{n}"));
        }
        if let Some(n) = hints.buffers {
            result.push_str(&format!(":i{n}"));
        }
        result
    }
}
