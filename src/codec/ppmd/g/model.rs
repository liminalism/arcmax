use std::io::{self, Read, Write};

use crate::codec::ppmd::i::coder::{RangeDecoder, RangeEncoder, SubRange};
use crate::codec::ppmd::i::suballoc::{HEAP_ORIGIN, STATE_SIZE, SubAllocator};

pub(crate) const SYM_END: i32 = -1;

const MAX_O: usize = 128;
const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const TOT_BITS: u32 = INT_BITS + PERIOD_BITS;
const INTERVAL: u32 = 1 << INT_BITS;
const BIN_SCALE: u32 = 1 << TOT_BITS;
const MAX_FREQ: u8 = 124;
const O_BOUND: i32 = 9;

const MRM_RESTART: u8 = 0;

const INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

#[derive(Clone, Copy, Default)]
struct See2Context {
    summ: u16,
    shift: u8,
    count: u8,
}

impl See2Context {
    fn init(&mut self, init_val: u32) {
        self.shift = (PERIOD_BITS - 4) as u8;
        self.summ = (init_val << self.shift) as u16;
        self.count = 4;
    }

    #[inline(always)]
    fn get_mean(&mut self) -> u32 {
        let ret = (self.summ as u32) >> (self.shift as u32);
        self.summ = (self.summ as u32 - ret) as u16;
        ret + (ret == 0) as u32
    }

    #[inline(always)]
    fn update(&mut self) {
        if (self.shift as u32) < PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_add(self.summ);
                self.count = (3u8) << self.shift;
                self.shift += 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum SeeTarget {
    Dummy,
    Table(usize, usize),
}

/// Pure-Rust Shkarin PPMd Variant G model using `Vec<u8>` + `u32` offsets (`num_stats: u16`).
pub(crate) struct PpmdGModel {
    ns2bs_indx: [u8; 256],
    ns2_indx: [u8; 256],
    hb2_flag: [u8; 256],
    alloc: SubAllocator,

    see2_cont: [[See2Context; 16]; 25],
    dummy_see2_cont: See2Context,
    bin_summ: [[u16; 64]; 128],

    min_context: u32,
    max_context: u32,
    found_state: u32,

    init_esc: i32,
    order_fall: i32,
    run_length: i32,
    init_rl: i32,
    max_order: i32,
    mr_method: u8,
    char_mask: [u8; 256],
    prev_success: u8,
    esc_count: u8,
    hi_bits_flag: u8,

    sr: SubRange,
    needs_normalize: bool,
}

impl PpmdGModel {
    pub(crate) fn new(order: u8, mem_bytes: u32, mr_method: u8) -> Self {
        let mut ns2bs_indx = [0u8; 256];
        ns2bs_indx[0] = 0;
        ns2bs_indx[1] = 2;
        ns2bs_indx[2..11].fill(4);
        ns2bs_indx[11..256].fill(6);

        let mut ns2_indx = [0u8; 256];
        ns2_indx[0] = 0;
        ns2_indx[1] = 1;
        ns2_indx[2] = 2;
        let mut m = 3usize;
        let mut k = 1usize;
        for entry in ns2_indx.iter_mut().skip(3) {
            *entry = m as u8;
            k -= 1;
            if k == 0 {
                m += 1;
                k = m - 2;
            }
        }

        let mut hb2_flag = [0u8; 256];
        for (i, flag) in hb2_flag.iter_mut().enumerate() {
            *flag = if i >= 0x40 { 8 } else { 0 };
        }

        let dummy_see2_cont = See2Context {
            summ: 0,
            shift: PERIOD_BITS as u8,
            count: 64,
        };

        let mut model = Self {
            ns2bs_indx,
            ns2_indx,
            hb2_flag,
            alloc: SubAllocator::new(mem_bytes),
            see2_cont: [[See2Context::default(); 16]; 25],
            dummy_see2_cont,
            bin_summ: [[0u16; 64]; 128],
            min_context: 0,
            max_context: 0,
            found_state: 0,
            init_esc: 0,
            order_fall: 0,
            run_length: 0,
            init_rl: 0,
            max_order: order as i32,
            mr_method,
            char_mask: [0u8; 256],
            prev_success: 0,
            esc_count: 1,
            hi_bits_flag: 0,
            sr: SubRange::default(),
            needs_normalize: false,
        };
        model.start_model_rare(order as i32, mr_method);
        model
    }

    #[inline(always)]
    fn ctx_num_stats(&self, ctx_off: u32) -> u16 {
        self.alloc.u16_at(ctx_off)
    }

    #[inline(always)]
    fn set_ctx_num_stats(&mut self, ctx_off: u32, v: u16) {
        self.alloc.set_u16_at(ctx_off, v);
    }

    fn start_model_rare(&mut self, max_order: i32, mr_method: u8) {
        self.char_mask.fill(0);
        self.esc_count = 1;
        self.max_order = max_order;
        self.order_fall = max_order;
        self.mr_method = mr_method;
        self.alloc.init();
        self.init_rl = -(if max_order < 12 { max_order } else { 12 }) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        self.hi_bits_flag = 0;

        let mc = self.alloc.alloc_context();
        self.min_context = mc;
        self.max_context = mc;
        self.set_ctx_num_stats(mc, 256);
        self.alloc.set_ctx_summ_freq(mc, 256 + 1);
        let stats = self.alloc.alloc_units(256 / 2);
        self.alloc.set_ctx_stats(mc, stats);
        self.alloc.set_ctx_suffix(mc, 0);
        self.found_state = stats;

        for i in 0..256u32 {
            let st = stats + i * STATE_SIZE;
            self.alloc.set_st_symbol(st, i as u8);
            self.alloc.set_st_freq(st, 1);
            self.alloc.set_st_successor(st, 0);
        }

        for i in 0..128usize {
            for k in 0..8usize {
                let val = (BIN_SCALE - (INIT_BIN_ESC[k] as u32) / (i as u32 + 2)) as u16;
                for m in (0..64usize).step_by(8) {
                    self.bin_summ[i][k + m] = val;
                }
            }
        }

        for (i, row) in self.see2_cont.iter_mut().enumerate() {
            row[0].init((5 * i as u32) + 10);
            let proto = row[0];
            row.fill(proto);
        }
    }

    fn ctx_refresh(&mut self, ctx_off: u32, old_nu: u32, scale: u32) {
        let num_stats = self.ctx_num_stats(ctx_off) as u32;
        let old_stats = self.alloc.ctx_stats(ctx_off);
        let new_stats = self
            .alloc
            .shrink_units(old_stats, old_nu, (num_stats + 1) >> 1);
        self.alloc.set_ctx_stats(ctx_off, new_stats);

        let mut p = new_stats;
        let mut esc_freq = self.alloc.ctx_summ_freq(ctx_off) as i32 - self.alloc.st_freq(p) as i32;
        let f0 = ((self.alloc.st_freq(p) as u32 + scale) >> scale).max(1) as u8;
        self.alloc.set_st_freq(p, f0);
        let mut summ_freq = f0 as u16;

        for _ in 1..num_stats {
            p += STATE_SIZE;
            let f = self.alloc.st_freq(p);
            esc_freq -= f as i32;
            let nf = ((f as u32 + scale) >> scale) as u8;
            self.alloc.set_st_freq(p, nf);
            summ_freq = summ_freq.wrapping_add(nf as u16);
        }
        summ_freq = summ_freq.wrapping_add(((esc_freq + scale as i32).max(0) >> scale) as u16);
        self.alloc.set_ctx_summ_freq(ctx_off, summ_freq);
    }

    fn ctx_cut_off(&mut self, ctx_off: u32, order: i32) -> u32 {
        let num_stats = self.ctx_num_stats(ctx_off);
        if num_stats == 1 {
            let p = SubAllocator::one_state_off(ctx_off);
            let succ = self.alloc.st_successor(p);
            if succ >= self.alloc.units_start {
                let new_succ = if order < self.max_order {
                    self.ctx_cut_off(succ, order + 1)
                } else {
                    0
                };
                self.alloc.set_st_successor(p, new_succ);
                if new_succ == 0 && order > O_BOUND {
                    self.alloc.special_free_unit(ctx_off);
                    return 0;
                }
                return ctx_off;
            } else {
                self.alloc.special_free_unit(ctx_off);
                return 0;
            }
        }

        let tmp = (num_stats as u32 + 1) >> 1;
        let old_stats = self.alloc.ctx_stats(ctx_off);
        let stats = self.alloc.move_units_up(old_stats, tmp);
        self.alloc.set_ctx_stats(ctx_off, stats);

        let mut i = num_stats as usize;
        for idx in (0..num_stats as usize).rev() {
            let p = stats + (idx as u32) * STATE_SIZE;
            let succ = self.alloc.st_successor(p);
            if succ < self.alloc.units_start {
                self.alloc.set_st_successor(p, 0);
                i -= 1;
                let target = stats + (i as u32) * STATE_SIZE;
                self.alloc.swap_states(p, target);
            } else if order < self.max_order {
                let new_succ = self.ctx_cut_off(succ, order + 1);
                self.alloc.set_st_successor(p, new_succ);
            } else {
                self.alloc.set_st_successor(p, 0);
            }
        }

        if i != num_stats as usize && order != 0 {
            if i == 0 {
                self.alloc.free_units(stats, tmp);
                self.alloc.special_free_unit(ctx_off);
                return 0;
            } else if i == 1 {
                let first = self.alloc.read_state(stats);
                self.set_ctx_num_stats(ctx_off, 1);
                let one_off = SubAllocator::one_state_off(ctx_off);
                self.alloc.write_state(one_off, first);
                self.alloc.free_units(stats, tmp);
                let freq = (((self.alloc.st_freq(one_off) as u32 + 11) >> 3).clamp(1, 128)) as u8;
                self.alloc.set_st_freq(one_off, freq);
            } else {
                self.set_ctx_num_stats(ctx_off, i as u16);
                let scale = (self.alloc.ctx_summ_freq(ctx_off) as usize > 16 * (i - 1)) as u32;
                self.ctx_refresh(ctx_off, tmp, scale);
            }
        }
        ctx_off
    }

    fn restore_model(&mut self) {
        self.alloc.p_text = HEAP_ORIGIN;
        if self.mr_method == MRM_RESTART
            || self.alloc.get_used_memory() < (self.alloc.sub_alloc_size >> 1)
        {
            let mo = self.max_order;
            let mr = self.mr_method;
            self.start_model_rare(mo, mr);
            self.esc_count = 0;
            return;
        }

        let mut root = self.max_context;
        while self.alloc.ctx_suffix(root) != 0 {
            root = self.alloc.ctx_suffix(root);
        }
        self.min_context = root;
        self.max_context = root;

        let mut prev_used = self.alloc.get_used_memory();
        loop {
            let r = self.max_context;
            self.ctx_cut_off(r, 0);
            self.alloc.expand_text_area();
            let used = self.alloc.get_used_memory();
            if used <= 3 * (self.alloc.sub_alloc_size >> 2) || used >= prev_used {
                if used > 3 * (self.alloc.sub_alloc_size >> 2) {
                    let mo = self.max_order;
                    let mr = self.mr_method;
                    self.start_model_rare(mo, mr);
                    self.esc_count = 0;
                }
                break;
            }
            prev_used = used;
        }
        self.alloc.glue_count = 0;
        self.order_fall = self.max_order;
    }

    fn ctx_rescale(&mut self, ctx_off: u32) {
        let stats = self.alloc.ctx_stats(ctx_off);
        let mut s = self.found_state;
        while s != stats {
            self.alloc.swap_states(s, s - STATE_SIZE);
            s -= STATE_SIZE;
        }

        let mut sum_freq = self.alloc.st_freq(s) as u32;
        let mut esc_freq = (self.alloc.ctx_summ_freq(ctx_off) as u32) - sum_freq;
        let adder = (self.order_fall != 0) as u32;

        sum_freq = (sum_freq + 4 + adder) >> 1;
        let num_stats = self.ctx_num_stats(ctx_off) as u32;
        self.alloc.set_st_freq(s, sum_freq as u8);

        for _ in 0..(num_stats - 1) {
            s += STATE_SIZE;
            let mut freq = self.alloc.st_freq(s) as u32;
            esc_freq = esc_freq.wrapping_sub(freq);
            freq = (freq + adder) >> 1;
            sum_freq += freq;
            self.alloc.set_st_freq(s, freq as u8);
            if freq > self.alloc.st_freq(s - STATE_SIZE) as u32 {
                let tmp = self.alloc.read_state(s);
                let mut s1 = s;
                loop {
                    let prev = self.alloc.read_state(s1 - STATE_SIZE);
                    self.alloc.write_state(s1, prev);
                    s1 -= STATE_SIZE;
                    if s1 == stats || freq <= self.alloc.st_freq(s1 - STATE_SIZE) as u32 {
                        break;
                    }
                }
                self.alloc.write_state(s1, tmp);
            }
        }

        if self.alloc.st_freq(s) == 0 {
            let mut removed = 0u32;
            while self.alloc.st_freq(s) == 0 {
                removed += 1;
                s -= STATE_SIZE;
            }
            esc_freq += removed;
            let num_stats_new = num_stats - removed;
            self.set_ctx_num_stats(ctx_off, num_stats_new as u16);
            let n0 = (num_stats + 1) >> 1;

            if num_stats_new == 1 {
                let mut tmp = self.alloc.read_state(stats);
                let mut freq = tmp[1] as u32;
                loop {
                    esc_freq >>= 1;
                    freq = (freq + 1) >> 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                tmp[1] = freq as u8;
                let one_off = SubAllocator::one_state_off(ctx_off);
                self.alloc.write_state(one_off, tmp);
                self.found_state = one_off;
                self.alloc.free_units(stats, n0);
                return;
            }

            let n1 = (num_stats_new + 1) >> 1;
            if n0 != n1 {
                let new_stats = self.alloc.shrink_units(stats, n0, n1);
                self.alloc.set_ctx_stats(ctx_off, new_stats);
            }
        }

        self.alloc
            .set_ctx_summ_freq(ctx_off, (sum_freq + esc_freq - (esc_freq >> 1)) as u16);
        self.found_state = self.alloc.ctx_stats(ctx_off);
    }

    fn create_successors(&mut self) -> u32 {
        let mut c = self.min_context;
        let up_branch = self.alloc.st_successor(self.found_state);
        let mut ps = [0u32; MAX_O + 1];
        let mut num_ps = 0usize;

        if self.order_fall != 0 {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }

        while self.alloc.ctx_suffix(c) != 0 {
            c = self.alloc.ctx_suffix(c);
            let mut s = if self.ctx_num_stats(c) != 1 {
                let sym = self.alloc.st_symbol(self.found_state);
                let mut p = self.alloc.ctx_stats(c);
                while self.alloc.st_symbol(p) != sym {
                    p += STATE_SIZE;
                }
                p
            } else {
                SubAllocator::one_state_off(c)
            };
            let succ = self.alloc.st_successor(s);
            if succ != up_branch {
                c = succ;
                if num_ps == 0 {
                    return c;
                }
                break;
            }
            ps[num_ps] = s;
            num_ps += 1;
            s += 0; // silence unused mut lint
            let _ = s;
        }

        let new_sym = self.alloc.byte(up_branch);
        let new_succ = up_branch + 1;

        let new_freq = if self.ctx_num_stats(c) == 1 {
            self.alloc.st_freq(SubAllocator::one_state_off(c))
        } else {
            let mut s = self.alloc.ctx_stats(c);
            while self.alloc.st_symbol(s) != new_sym {
                s += STATE_SIZE;
            }
            let cf = (self.alloc.st_freq(s) as u32) - 1;
            let s0 =
                (self.alloc.ctx_summ_freq(c) as u32) - (self.ctx_num_stats(c) as u32) - cf;
            (1 + if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                ((2 * cf + s0 - 1) / (2 * s0)) + 1
            }) as u8
        };

        while num_ps > 0 {
            let c1 = self.alloc.alloc_context();
            if c1 == 0 {
                return 0;
            }
            self.set_ctx_num_stats(c1, 1);
            let one_off = SubAllocator::one_state_off(c1);
            self.alloc.set_st_symbol(one_off, new_sym);
            self.alloc.set_st_freq(one_off, new_freq);
            self.alloc.set_st_successor(one_off, new_succ);
            self.alloc.set_ctx_suffix(c1, c);
            num_ps -= 1;
            self.alloc.set_st_successor(ps[num_ps], c1);
            c = c1;
        }
        c
    }

    fn update_model(&mut self) {
        let mc = self.min_context;
        let f_freq = self.alloc.st_freq(self.found_state) as u32;
        let f_sym = self.alloc.st_symbol(self.found_state);
        let suf = self.alloc.ctx_suffix(mc);

        if f_freq < (MAX_FREQ as u32) / 4 && suf != 0 {
            if self.ctx_num_stats(suf) == 1 {
                let s = SubAllocator::one_state_off(suf);
                let f = self.alloc.st_freq(s);
                if f < 32 {
                    self.alloc.set_st_freq(s, f + 1);
                }
            } else {
                let mut s = self.alloc.ctx_stats(suf);
                if self.alloc.st_symbol(s) != f_sym {
                    while self.alloc.st_symbol(s) != f_sym {
                        s += STATE_SIZE;
                    }
                    if self.alloc.st_freq(s) >= self.alloc.st_freq(s - STATE_SIZE) {
                        self.alloc.swap_states(s, s - STATE_SIZE);
                        s -= STATE_SIZE;
                    }
                }
                if self.alloc.st_freq(s) < MAX_FREQ - 9 {
                    let nf = self.alloc.st_freq(s) + 2;
                    self.alloc.set_st_freq(s, nf);
                    let sf = self.alloc.ctx_summ_freq(suf).wrapping_add(2);
                    self.alloc.set_ctx_summ_freq(suf, sf);
                }
            }
        }

        if self.order_fall == 0 {
            let new_mc = self.create_successors();
            if new_mc == 0 {
                self.restore_model();
                return;
            }
            self.min_context = new_mc;
            self.max_context = new_mc;
            self.alloc.set_st_successor(self.found_state, new_mc);
            return;
        }

        let pt = self.alloc.p_text;
        self.alloc.set_byte(pt, f_sym);
        self.alloc.p_text = pt + 1;
        if self.alloc.p_text >= self.alloc.units_start {
            self.restore_model();
            return;
        }
        let mut max_successor = self.alloc.p_text;
        let mut min_successor = self.alloc.st_successor(self.found_state);

        if min_successor == 0 {
            self.alloc.set_st_successor(self.found_state, max_successor);
            min_successor = self.min_context;
        } else {
            if min_successor < self.alloc.units_start {
                let created = self.create_successors();
                if created == 0 {
                    self.restore_model();
                    return;
                }
                min_successor = created;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                max_successor = min_successor;
                if self.max_context != self.min_context {
                    self.alloc.p_text -= 1;
                }
            }
        }

        let mut c = self.max_context;
        self.min_context = min_successor;
        self.max_context = min_successor;
        if c == mc {
            return;
        }

        let ns = self.ctx_num_stats(mc) as u32;
        let s0 = (self.alloc.ctx_summ_freq(mc) as u32) - ns - (f_freq - 1);

        while c != mc {
            let ns1 = self.ctx_num_stats(c) as u32;
            let mut sum;
            if ns1 != 1 {
                if (ns1 & 1) == 0 {
                    let old_nu = ns1 >> 1;
                    let i0 = self.alloc.units2indx[old_nu as usize - 1];
                    let i1 = self.alloc.units2indx[old_nu as usize];
                    if i0 != i1 {
                        let ptr = self.alloc.alloc_units(old_nu + 1);
                        if ptr == 0 {
                            self.restore_model();
                            return;
                        }
                        let old_ptr = self.alloc.ctx_stats(c);
                        self.alloc.units_cpy(ptr, old_ptr, old_nu);
                        self.alloc.free_units(old_ptr, old_nu);
                        self.alloc.set_ctx_stats(c, ptr);
                    }
                }
                sum = self.alloc.ctx_summ_freq(c) as u32;
                sum += ((2 * ns1 < ns) as u32) + 2 * (((4 * ns1 <= ns) && (sum <= 8 * ns1)) as u32);
            } else {
                let s_ptr = self.alloc.alloc_units(1);
                if s_ptr == 0 {
                    self.restore_model();
                    return;
                }
                let one = self.alloc.read_state(SubAllocator::one_state_off(c));
                self.alloc.write_state(s_ptr, one);
                self.alloc.set_ctx_stats(c, s_ptr);
                let mut freq = self.alloc.st_freq(s_ptr) as u32;
                if freq < (MAX_FREQ as u32) / 4 - 1 {
                    freq <<= 1;
                } else {
                    freq = (MAX_FREQ - 4) as u32;
                }
                self.alloc.set_st_freq(s_ptr, freq as u8);
                sum = freq + (self.init_esc as u32) + ((ns > 3) as u32);
            }

            let s = self.alloc.ctx_stats(c) + ns1 * STATE_SIZE;
            let mut cf = 2 * (sum + 6) * f_freq;
            let sf = s0 + sum;
            self.alloc.set_st_symbol(s, f_sym);
            self.set_ctx_num_stats(c, (ns1 + 1) as u16);
            self.alloc.set_st_successor(s, max_successor);
            if cf < 6 * sf {
                cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                sum += 3;
            } else {
                cf = 4 + (cf >= 9 * sf) as u32 + (cf >= 12 * sf) as u32 + (cf >= 15 * sf) as u32;
                sum += cf;
            }
            self.alloc.set_ctx_summ_freq(c, sum as u16);
            self.alloc.set_st_freq(s, cf as u8);
            c = self.alloc.ctx_suffix(c);
        }
    }

    #[inline(always)]
    const fn get_mean(summ: u32) -> u32 {
        (summ + (1u32 << (PERIOD_BITS - 2))) >> PERIOD_BITS
    }

    #[inline(always)]
    fn next_context(&mut self) {
        let succ = self.alloc.st_successor(self.found_state);
        if self.order_fall == 0 && succ >= self.alloc.units_start {
            self.min_context = succ;
            self.max_context = succ;
        } else {
            self.update_model();
        }
    }

    #[inline(always)]
    fn see_mut(&mut self, target: SeeTarget) -> &mut See2Context {
        match target {
            SeeTarget::Dummy => &mut self.dummy_see2_cont,
            SeeTarget::Table(r, c) => &mut self.see2_cont[r][c],
        }
    }

    #[inline(always)]
    fn make_esc_freq(&mut self, ctx_off: u32, num_masked: u16) -> (SeeTarget, u32) {
        let num_stats = self.ctx_num_stats(ctx_off);
        if num_stats != 256 {
            let non_masked = (num_stats - num_masked) as usize;
            let row = self.ns2_indx[non_masked - 1] as usize;
            let suf = self.alloc.ctx_suffix(ctx_off);
            let suf_ns = self.ctx_num_stats(suf);
            let sf = self.alloc.ctx_summ_freq(ctx_off) as u32;
            let col = (non_masked < (suf_ns - num_stats) as usize) as usize
                + 2 * ((sf < 11 * (num_stats as u32)) as usize)
                + 4 * ((num_masked > non_masked as u16) as usize)
                + self.hi_bits_flag as usize;
            let esc_freq = self.see2_cont[row][col].get_mean();
            (SeeTarget::Table(row, col), esc_freq)
        } else {
            (SeeTarget::Dummy, 1)
        }
    }

    pub(crate) fn encode_symbol<W: Write>(
        &mut self,
        rc: &mut RangeEncoder<W>,
        sym: i32,
    ) -> io::Result<bool> {
        let heap_end = HEAP_ORIGIN + self.alloc.sub_alloc_size;
        let mut mc = self.min_context;
        if mc == 0 || mc < self.alloc.units_start || mc >= heap_end {
            return Ok(false);
        }

        let ns = self.ctx_num_stats(mc);
        if ns != 1 {
            let summ_freq = self.alloc.ctx_summ_freq(mc) as u32;
            let mut s = self.alloc.ctx_stats(mc);
            self.sr.scale = summ_freq;

            if self.alloc.st_symbol(s) as i32 == sym {
                let mut f = self.alloc.st_freq(s) as u32;
                self.sr.low_count = 0;
                self.sr.high_count = f;
                rc.encode_symbol(&self.sr);
                self.found_state = s;
                self.prev_success = ((2 * f) > summ_freq) as u8;
                self.run_length += self.prev_success as i32;
                self.alloc.set_ctx_summ_freq(mc, (summ_freq + 4) as u16);
                f += 4;
                self.alloc.set_st_freq(s, f as u8);
                if f > MAX_FREQ as u32 {
                    self.ctx_rescale(mc);
                }
                self.next_context();
                rc.normalize()?;
                return Ok(true);
            }

            self.prev_success = 0;
            let mut sum = self.alloc.st_freq(s) as u32;
            let mut found = false;
            for _ in 1..ns {
                s += STATE_SIZE;
                if self.alloc.st_symbol(s) as i32 == sym {
                    let f = self.alloc.st_freq(s) as u32;
                    self.sr.low_count = sum;
                    self.sr.high_count = sum + f;
                    rc.encode_symbol(&self.sr);
                    self.found_state = s;
                    let nf = (f + 4) as u8;
                    self.alloc.set_st_freq(s, nf);
                    let sf = self.alloc.ctx_summ_freq(mc).wrapping_add(4);
                    self.alloc.set_ctx_summ_freq(mc, sf);
                    if nf > self.alloc.st_freq(s - STATE_SIZE) {
                        self.alloc.swap_states(s, s - STATE_SIZE);
                        self.found_state = s - STATE_SIZE;
                        if nf > MAX_FREQ {
                            self.ctx_rescale(mc);
                        }
                    }
                    self.next_context();
                    rc.normalize()?;
                    found = true;
                    break;
                }
                sum += self.alloc.st_freq(s) as u32;
            }
            if found {
                return Ok(true);
            }

            self.sr.low_count = sum;
            self.sr.high_count = summ_freq;
            rc.encode_symbol(&self.sr);
            self.hi_bits_flag = self.hb2_flag[self.alloc.st_symbol(self.found_state) as usize];
            let mut p = self.alloc.ctx_stats(mc);
            for _ in 0..ns {
                self.char_mask[self.alloc.st_symbol(p) as usize] = self.esc_count;
                p += STATE_SIZE;
            }
        } else {
            let s = SubAllocator::one_state_off(mc);
            let sym0 = self.alloc.st_symbol(s);
            let freq0 = self.alloc.st_freq(s);
            let suf = self.alloc.ctx_suffix(mc);
            let suf_ns = self.ctx_num_stats(suf) as usize;
            self.hi_bits_flag = self.hb2_flag[self.alloc.st_symbol(self.found_state) as usize];
            let col = self.prev_success as usize
                + (((self.run_length as u32 >> 26) & 0x20) as usize)
                + self.ns2bs_indx[suf_ns - 1] as usize
                + (2 * self.hb2_flag[sym0 as usize]) as usize
                + self.hi_bits_flag as usize;
            let pr = self.bin_summ[freq0 as usize - 1][col] as u32;
            if sym0 as i32 == sym {
                self.sr.low_count = 0;
                self.sr.high_count = pr;
                rc.shift_encode_symbol(&self.sr, TOT_BITS);
                self.bin_summ[freq0 as usize - 1][col] =
                    (pr + INTERVAL - Self::get_mean(pr)) as u16;
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                self.alloc.set_st_freq(s, freq0 + (freq0 < 128) as u8);
                self.next_context();
                rc.normalize()?;
                return Ok(true);
            }
            let new_pr = pr - Self::get_mean(pr);
            self.bin_summ[freq0 as usize - 1][col] = new_pr as u16;
            self.sr.low_count = pr;
            self.sr.high_count = BIN_SCALE;
            rc.shift_encode_symbol(&self.sr, TOT_BITS);
            self.init_esc = EXP_ESCAPE[(new_pr >> 10) as usize] as i32;
            self.char_mask[sym0 as usize] = self.esc_count;
            self.prev_success = 0;
        }

        loop {
            rc.normalize()?;
            let num_masked = self.ctx_num_stats(mc);
            loop {
                self.order_fall += 1;
                let suf = self.alloc.ctx_suffix(mc);
                if suf == 0 {
                    self.esc_count = self.esc_count.wrapping_add(1);
                    if self.esc_count == 0 {
                        self.esc_count = 1;
                        self.char_mask.fill(0);
                    }
                    return Ok(false);
                }
                mc = suf;
                if self.ctx_num_stats(mc) != num_masked {
                    break;
                }
            }
            self.min_context = mc;
            let (see_target, esc_freq) = self.make_esc_freq(mc, num_masked);
            let ns_mc = self.ctx_num_stats(mc);
            let mut s = self.alloc.ctx_stats(mc);
            let mut sum = 0u32;
            let mut match_off = 0u32;
            let mut match_low = 0u32;
            let mut match_freq = 0u32;

            for _ in 0..ns_mc {
                let cur = self.alloc.st_symbol(s);
                if self.char_mask[cur as usize] != self.esc_count {
                    let f = self.alloc.st_freq(s) as u32;
                    if cur as i32 == sym {
                        match_off = s;
                        match_low = sum;
                        match_freq = f;
                    }
                    sum += f;
                }
                s += STATE_SIZE;
            }

            self.sr.scale = sum + esc_freq;
            if match_off != 0 {
                self.sr.low_count = match_low;
                self.sr.high_count = match_low + match_freq;
                rc.encode_symbol(&self.sr);
                self.see_mut(see_target).update();
                self.found_state = match_off;
                self.run_length = self.init_rl;
                let nf = self.alloc.st_freq(match_off).wrapping_add(4);
                self.alloc.set_st_freq(match_off, nf);
                let sf = self.alloc.ctx_summ_freq(mc).wrapping_add(4);
                self.alloc.set_ctx_summ_freq(mc, sf);
                if nf > MAX_FREQ {
                    self.ctx_rescale(mc);
                }
                self.update_model();
                self.esc_count = self.esc_count.wrapping_add(1);
                if self.esc_count == 0 {
                    self.esc_count = 1;
                    self.char_mask.fill(0);
                }
                rc.normalize()?;
                return Ok(true);
            }

            self.sr.low_count = sum;
            self.sr.high_count = self.sr.scale;
            rc.encode_symbol(&self.sr);
            let scale = self.sr.scale;
            let see = self.see_mut(see_target);
            see.summ = see.summ.wrapping_add(scale as u16);

            let mut p = self.alloc.ctx_stats(mc);
            for _ in 0..ns_mc {
                self.char_mask[self.alloc.st_symbol(p) as usize] = self.esc_count;
                p += STATE_SIZE;
            }
        }
    }

    pub(crate) fn decode_symbol<R: Read>(
        &mut self,
        rc: &mut RangeDecoder<R>,
    ) -> io::Result<i32> {
        if self.needs_normalize {
            rc.normalize()?;
            self.needs_normalize = false;
        }
        let heap_end = HEAP_ORIGIN + self.alloc.sub_alloc_size;
        let mut mc = self.min_context;
        if mc == 0 || mc < self.alloc.units_start || mc >= heap_end {
            return Ok(SYM_END);
        }

        let ns = self.ctx_num_stats(mc);
        if ns != 1 {
            let summ_freq = self.alloc.ctx_summ_freq(mc) as u32;
            self.sr.scale = summ_freq;
            let count = rc.get_current_count(summ_freq)?;
            let mut s = self.alloc.ctx_stats(mc);
            let mut f = self.alloc.st_freq(s) as u32;
            if count < f {
                self.sr.low_count = 0;
                self.sr.high_count = f;
                rc.remove_subrange(&self.sr);
                let sym = self.alloc.st_symbol(s) as i32;
                self.found_state = s;
                self.prev_success = ((2 * f) > summ_freq) as u8;
                self.run_length += self.prev_success as i32;
                self.alloc.set_ctx_summ_freq(mc, (summ_freq + 4) as u16);
                f += 4;
                self.alloc.set_st_freq(s, f as u8);
                if f > MAX_FREQ as u32 {
                    self.ctx_rescale(mc);
                }
                self.next_context();
                self.needs_normalize = true;
                return Ok(sym);
            }

            self.prev_success = 0;
            let mut sum = f;
            for _ in 1..ns {
                s += STATE_SIZE;
                let freq = self.alloc.st_freq(s) as u32;
                if count < sum + freq {
                    self.sr.low_count = sum;
                    self.sr.high_count = sum + freq;
                    rc.remove_subrange(&self.sr);
                    let sym = self.alloc.st_symbol(s) as i32;
                    self.found_state = s;
                    let nf = (freq + 4) as u8;
                    self.alloc.set_st_freq(s, nf);
                    let sf = self.alloc.ctx_summ_freq(mc).wrapping_add(4);
                    self.alloc.set_ctx_summ_freq(mc, sf);
                    if nf > self.alloc.st_freq(s - STATE_SIZE) {
                        self.alloc.swap_states(s, s - STATE_SIZE);
                        self.found_state = s - STATE_SIZE;
                        if nf > MAX_FREQ {
                            self.ctx_rescale(mc);
                        }
                    }
                    self.next_context();
                    self.needs_normalize = true;
                    return Ok(sym);
                }
                sum += freq;
            }

            if count >= summ_freq {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PPMd-G decoded count out of range",
                ));
            }
            self.sr.low_count = sum;
            self.sr.high_count = summ_freq;
            rc.remove_subrange(&self.sr);
            self.hi_bits_flag = self.hb2_flag[self.alloc.st_symbol(self.found_state) as usize];
            let mut p = self.alloc.ctx_stats(mc);
            for _ in 0..ns {
                self.char_mask[self.alloc.st_symbol(p) as usize] = self.esc_count;
                p += STATE_SIZE;
            }
        } else {
            let s = SubAllocator::one_state_off(mc);
            let sym0 = self.alloc.st_symbol(s);
            let freq0 = self.alloc.st_freq(s);
            let suf = self.alloc.ctx_suffix(mc);
            let suf_ns = self.ctx_num_stats(suf) as usize;
            self.hi_bits_flag = self.hb2_flag[self.alloc.st_symbol(self.found_state) as usize];
            let col = self.prev_success as usize
                + (((self.run_length as u32 >> 26) & 0x20) as usize)
                + self.ns2bs_indx[suf_ns - 1] as usize
                + (2 * self.hb2_flag[sym0 as usize]) as usize
                + self.hi_bits_flag as usize;
            let pr = self.bin_summ[freq0 as usize - 1][col] as u32;
            let count = rc.get_current_shift_count(TOT_BITS)?;
            if count < pr {
                self.sr.low_count = 0;
                self.sr.high_count = pr;
                rc.remove_subrange(&self.sr);
                self.bin_summ[freq0 as usize - 1][col] =
                    (pr + INTERVAL - Self::get_mean(pr)) as u16;
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                self.alloc.set_st_freq(s, freq0 + (freq0 < 128) as u8);
                self.next_context();
                self.needs_normalize = true;
                return Ok(sym0 as i32);
            }
            let new_pr = pr - Self::get_mean(pr);
            self.bin_summ[freq0 as usize - 1][col] = new_pr as u16;
            self.sr.low_count = pr;
            self.sr.high_count = BIN_SCALE;
            rc.remove_subrange(&self.sr);
            self.init_esc = EXP_ESCAPE[(new_pr >> 10) as usize] as i32;
            self.char_mask[sym0 as usize] = self.esc_count;
            self.prev_success = 0;
        }

        loop {
            rc.normalize()?;
            let num_masked = self.ctx_num_stats(mc);
            loop {
                self.order_fall += 1;
                let suf = self.alloc.ctx_suffix(mc);
                if suf == 0 {
                    return Ok(SYM_END);
                }
                mc = suf;
                if self.ctx_num_stats(mc) != num_masked {
                    break;
                }
            }
            self.min_context = mc;
            let (see_target, esc_freq) = self.make_esc_freq(mc, num_masked);
            let ns_mc = self.ctx_num_stats(mc);
            let mut s = self.alloc.ctx_stats(mc);
            let mut hi_cnt = 0u32;
            let mut ps = [0u32; 256];
            let mut pps = 0usize;

            for _ in 0..ns_mc {
                let cur = self.alloc.st_symbol(s);
                if self.char_mask[cur as usize] != self.esc_count {
                    hi_cnt += self.alloc.st_freq(s) as u32;
                    ps[pps] = s;
                    pps += 1;
                }
                s += STATE_SIZE;
            }

            self.sr.scale = hi_cnt + esc_freq;
            let count = rc.get_current_count(self.sr.scale)?;
            if count < hi_cnt {
                let mut acc = 0u32;
                let mut hit = ps[0];
                let mut hit_f = 0u32;
                for &st_off in &ps[..pps] {
                    let f = self.alloc.st_freq(st_off) as u32;
                    acc += f;
                    if acc > count {
                        hit = st_off;
                        hit_f = f;
                        break;
                    }
                }
                self.sr.low_count = acc - hit_f;
                self.sr.high_count = acc;
                rc.remove_subrange(&self.sr);
                self.see_mut(see_target).update();
                let sym = self.alloc.st_symbol(hit) as i32;
                self.found_state = hit;
                self.run_length = self.init_rl;
                let nf = self.alloc.st_freq(hit).wrapping_add(4);
                self.alloc.set_st_freq(hit, nf);
                let sf = self.alloc.ctx_summ_freq(mc).wrapping_add(4);
                self.alloc.set_ctx_summ_freq(mc, sf);
                if nf > MAX_FREQ {
                    self.ctx_rescale(mc);
                }
                self.update_model();
                self.esc_count = self.esc_count.wrapping_add(1);
                if self.esc_count == 0 {
                    self.esc_count = 1;
                    self.char_mask.fill(0);
                }
                self.needs_normalize = true;
                return Ok(sym);
            }

            if count >= self.sr.scale {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PPMd-G escape count out of range",
                ));
            }
            self.sr.low_count = hi_cnt;
            self.sr.high_count = self.sr.scale;
            rc.remove_subrange(&self.sr);
            let scale = self.sr.scale;
            let see = self.see_mut(see_target);
            see.summ = see.summ.wrapping_add(scale as u16);

            for &st_off in &ps[..pps] {
                self.char_mask[self.alloc.st_symbol(st_off) as usize] = self.esc_count;
            }
        }
    }
}
