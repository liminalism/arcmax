use crate::codec::filters::Filter;
use crate::error::{ArcError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowFilterOptions {
    pub row_stride: usize,
    pub bytes_per_pixel: usize,
}

impl Default for RowFilterOptions {
    fn default() -> Self {
        Self {
            row_stride: 4096,
            bytes_per_pixel: 4,
        }
    }
}

const FILTER_NONE: u8 = 0;
const FILTER_SUB: u8 = 1;
const FILTER_UP: u8 = 2;
const FILTER_AVERAGE: u8 = 3;
const FILTER_PAETH: u8 = 4;

pub struct RowFilter {
    options: RowFilterOptions,
}

impl RowFilter {
    pub fn new(options: RowFilterOptions) -> Result<Self> {
        if options.row_stride == 0 {
            return Err(ArcError::InvalidMethod(
                "row_filter: row_stride must be > 0".to_string(),
            ));
        }
        if options.bytes_per_pixel == 0 || options.bytes_per_pixel > options.row_stride {
            return Err(ArcError::InvalidMethod(format!(
                "row_filter: bytes_per_pixel must be 1..=row_stride, got {}",
                options.bytes_per_pixel
            )));
        }
        Ok(Self { options })
    }

    pub fn options(&self) -> RowFilterOptions {
        self.options
    }
}

impl Filter for RowFilter {
    fn name(&self) -> &'static str {
        "row_filter"
    }

    fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let stride = self.options.row_stride;
        let bpp = self.options.bytes_per_pixel;

        let full_rows = input.len() / stride;
        let tail_len = input.len() - full_rows * stride;

        output.reserve(input.len() + full_rows + if tail_len > 0 { 1 } else { 0 });

        let mut prev_row: Option<&[u8]> = None;
        let mut candidate = vec![0u8; stride];

        for row_idx in 0..full_rows {
            let row_start = row_idx * stride;
            let row = &input[row_start..row_start + stride];

            let (best_filter, best_bytes) = pick_best_filter(row, prev_row, bpp, &mut candidate);

            output.push(best_filter);
            output.extend_from_slice(best_bytes);

            prev_row = Some(row);
        }

        if tail_len > 0 {
            output.push(FILTER_NONE);
            output.extend_from_slice(&input[full_rows * stride..]);
        }

        Ok(())
    }

    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let stride = self.options.row_stride;
        let bpp = self.options.bytes_per_pixel;
        let start = output.len();

        let mut i = 0;
        while i < input.len() {
            let filter_byte = input[i];
            i += 1;
            let remaining = input.len() - i;
            let row_len = remaining.min(stride);
            let row = &input[i..i + row_len];
            i += row_len;

            let prev_row_start = if output.len() >= start + stride {
                Some(output.len() - stride)
            } else {
                None
            };

            let row_decoded_start = output.len();
            output.reserve(row_len);
            for (j, &b) in row.iter().enumerate() {
                let left = if j >= bpp && row_len == stride {
                    output[row_decoded_start + j - bpp]
                } else {
                    0
                };
                let up = if let Some(p) = prev_row_start {
                    input_or_zero(output, p + j, row_len == stride)
                } else {
                    0
                };
                let up_left =
                    if let (Some(p), true) = (prev_row_start, j >= bpp && row_len == stride) {
                        output[p + j - bpp]
                    } else {
                        0
                    };

                let recovered = match filter_byte {
                    FILTER_NONE => b,
                    FILTER_SUB => b.wrapping_add(left),
                    FILTER_UP => b.wrapping_add(up),
                    FILTER_AVERAGE => b.wrapping_add(((left as u16 + up as u16) / 2) as u8),
                    FILTER_PAETH => b.wrapping_add(paeth_predictor(left, up, up_left)),
                    _ => {
                        return Err(ArcError::Codec {
                            codec: "row_filter",
                            message: format!("unknown row filter byte: {filter_byte}"),
                        })
                    }
                };
                output.push(recovered);
            }
        }
        Ok(())
    }
}

#[inline]
fn input_or_zero(vec: &[u8], idx: usize, valid_row: bool) -> u8 {
    if valid_row && idx < vec.len() {
        vec[idx]
    } else {
        0
    }
}

fn pick_best_filter<'s>(
    row: &[u8],
    prev_row: Option<&[u8]>,
    bpp: usize,
    scratch: &'s mut [u8],
) -> (u8, &'s [u8]) {
    let n = row.len();
    debug_assert!(scratch.len() >= n);

    let none_score = sum_abs_signed(row);

    let mut best_type = FILTER_NONE;
    let mut best_score = none_score;

    apply_sub(row, bpp, scratch);
    let score = sum_abs_signed(&scratch[..n]);
    if score < best_score {
        best_score = score;
        best_type = FILTER_SUB;
    }

    if let Some(prev) = prev_row {
        let mut buf = vec![0u8; n];
        apply_up(row, prev, &mut buf);
        let score = sum_abs_signed(&buf);
        if score < best_score {
            best_score = score;
            best_type = FILTER_UP;
            scratch[..n].copy_from_slice(&buf);
        }

        let mut buf = vec![0u8; n];
        apply_average(row, prev, bpp, &mut buf);
        let score = sum_abs_signed(&buf);
        if score < best_score {
            best_score = score;
            best_type = FILTER_AVERAGE;
            scratch[..n].copy_from_slice(&buf);
        }

        let mut buf = vec![0u8; n];
        apply_paeth(row, prev, bpp, &mut buf);
        let score = sum_abs_signed(&buf);
        if score < best_score {
            best_score = score;
            best_type = FILTER_PAETH;
            scratch[..n].copy_from_slice(&buf);
        }
    }

    let _ = best_score;
    if best_type == FILTER_NONE {
        scratch[..n].copy_from_slice(row);
    }
    (best_type, &scratch[..n])
}

#[inline]
fn sum_abs_signed(buf: &[u8]) -> u64 {
    buf.iter().map(|&b| ((b as i8).unsigned_abs()) as u64).sum()
}

fn apply_sub(row: &[u8], bpp: usize, out: &mut [u8]) {
    for i in 0..row.len() {
        let left = if i >= bpp { row[i - bpp] } else { 0 };
        out[i] = row[i].wrapping_sub(left);
    }
}

fn apply_up(row: &[u8], prev: &[u8], out: &mut [u8]) {
    for i in 0..row.len() {
        out[i] = row[i].wrapping_sub(prev[i]);
    }
}

fn apply_average(row: &[u8], prev: &[u8], bpp: usize, out: &mut [u8]) {
    for i in 0..row.len() {
        let left = if i >= bpp { row[i - bpp] } else { 0 };
        let up = prev[i];
        let avg = ((left as u16 + up as u16) / 2) as u8;
        out[i] = row[i].wrapping_sub(avg);
    }
}

fn apply_paeth(row: &[u8], prev: &[u8], bpp: usize, out: &mut [u8]) {
    for i in 0..row.len() {
        let left = if i >= bpp { row[i - bpp] } else { 0 };
        let up = prev[i];
        let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
        out[i] = row[i].wrapping_sub(paeth_predictor(left, up, up_left));
    }
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let p = a as i32 + b as i32 - c as i32;
    let pa = (p - a as i32).abs();
    let pb = (p - b as i32).abs();
    let pc = (p - c as i32).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}
