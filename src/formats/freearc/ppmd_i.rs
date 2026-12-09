//! Safe Rust bridge to the 64-bit-safe FreeArc PPMd Variant I.1 decoder
//! (`freearc_cpp_lib/ppmd_i_64bit.cpp`).

use anyhow::{bail, Result};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::os::raw::c_int;

type ReadCb = extern "C" fn(ctx: *mut c_void, buf: *mut u8, len: c_int) -> c_int;
type WriteCb = extern "C" fn(ctx: *mut c_void, buf: *const u8, len: c_int) -> c_int;

extern "C" {
    fn freearc_ppmd_i_decompress(
        order: c_int,
        mem_bytes: u32,
        mr_method: c_int,
        read_cb: ReadCb,
        write_cb: WriteCb,
        ctx: *mut c_void,
    ) -> c_int;
}

struct BridgeState<'a, R: Read, W: Write> {
    reader: &'a mut R,
    writer: &'a mut W,
    err: Option<std::io::Error>,
}

extern "C" fn read_trampoline<R: Read, W: Write>(
    ctx: *mut c_void,
    buf: *mut u8,
    len: c_int,
) -> c_int {
    let state = unsafe { &mut *(ctx as *mut BridgeState<'_, R, W>) };
    if state.err.is_some() || len <= 0 {
        return -1;
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(buf, len as usize) };
    match state.reader.read(slice) {
        Ok(n) => n as c_int,
        Err(e) => {
            state.err = Some(e);
            -1
        }
    }
}

extern "C" fn write_trampoline<R: Read, W: Write>(
    ctx: *mut c_void,
    buf: *const u8,
    len: c_int,
) -> c_int {
    let state = unsafe { &mut *(ctx as *mut BridgeState<'_, R, W>) };
    if state.err.is_some() || len < 0 {
        return -1;
    }
    let slice = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    match state.writer.write_all(slice) {
        Ok(()) => len,
        Err(e) => {
            state.err = Some(e);
            -1
        }
    }
}

/// Decompress a FreeArc PPMd Variant I.1 stream from `reader` into `writer`.
pub fn decompress_ppmd_i_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    order: u8,
    mem_bytes: u32,
    mr_method: u8,
) -> Result<()> {
    let mut state = BridgeState {
        reader,
        writer,
        err: None,
    };
    let rc = unsafe {
        freearc_ppmd_i_decompress(
            order as c_int,
            mem_bytes,
            mr_method as c_int,
            read_trampoline::<R, W>,
            write_trampoline::<R, W>,
            (&mut state as *mut BridgeState<'_, R, W>).cast(),
        )
    };
    if let Some(io_err) = state.err {
        return Err(io_err.into());
    }
    if rc != 0 {
        bail!("FreeArc PPMd-I.1 decompression failed with error code {rc}");
    }
    Ok(())
}
