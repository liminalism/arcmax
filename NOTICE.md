# Third-party credits

arcmax is licensed under the MIT License (see `LICENSE`). These parts follow the work of others:

| Part | Origin | Terms |
|---|---|---|
| PPMd models (`src/codec/ppmd`) | Dmitry Shkarin's PPMd; variant H also follows the `ppmd-rust` crate | public domain; CC0-1.0 or MIT-0 |
| x86 branch filter (`exe`, `bcj`) | Igor Pavlov's LZMA SDK | public domain |
| x86 code filter (`src/codec/filters/dispack.rs`) | Fabian Giesen's disfilter, from [x86 code compression in kkrunchy](https://fgiesen.wordpress.com/2011/01/24/x86-code-compression-in-kkrunchy/) | public domain |
| Suffix sorter (`src/codec/bwt/sais.rs`) | sais-lite, copyright (c) 2008-2010 Yuta Mori | MIT, below |

The FreeArc codecs `tor`, `grzip`, `lzp`, `rep`, `dict`, `srep`, `mm`, `tta`, `delta`, the `dispack` and `4x4` containers, and the classic ARC decoders are independent implementations written from descriptions of the stored formats.

The optional `jxl` feature, off by default, depends through `preflate-rs` on the `cabac` crate, which is licensed under LGPL-3.0-or-later. Programs built with that feature must follow its terms.

## sais-lite

Copyright (c) 2008-2010 Yuta Mori All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
