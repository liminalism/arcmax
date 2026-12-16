use std::io::{self, Read, Write};

use super::coder::{RangeDecoder, RangeEncoder, SubRange};
use super::suballoc::{HEAP_ORIGIN, STATE_SIZE, SubAllocator};

pub(crate) const SYM_END: i32 = -1;

const MAX_O: usize = 128;
const UP_FREQ: usize = 5;
const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const TOT_BITS: u32 = INT_BITS + PERIOD_BITS;
const INTERVAL: u32 = 1 << INT_BITS;
const BIN_SCALE: u32 = 1 << TOT_BITS;
const MAX_FREQ: u8 = 124;
const O_BOUND: i32 = 9;

const MRM_RESTART: u8 = 0;
const MRM_FREEZE: u8 = 2;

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
        self.count = 7;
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

/// Pure-Rust Shkarin PPMd Variant J rev. 1 model using `Vec<u8>` + `u32` offsets.
pub(crate) struct PpmdJModel {
    ns2bs_indx: [u8; 256],
    q_table: [u8; 260],
    alloc: SubAllocator,

    see2_cont: [[See2Context; 32]; 24],
    dummy_see2_cont: See2Context,
    bin_summ: [[u16; 64]; 25],

    max_context: u32,
    found_state: u32,

    init_esc: i32,
    order_fall: i32,
    run_length: i32,
    init_rl: i32,
    max_order: i32,
    mr_method: u8,
    char_mask: [u8; 256],
    num_masked: u8,
    prev_success: u8,
    esc_count: u8,

    sr: SubRange,
    needs_normalize: bool,
}

impl PpmdJModel {
    pub(crate) fn new(order: u8, mem_bytes: u32, mr_method: u8) -> Self {
        let mut ns2bs_indx = [0u8; 256];
        ns2bs_indx[0] = 0;
        ns2bs_indx[1] = 2;
        ns2bs_indx[2..11].fill(4);
        ns2bs_indx[11..256].fill(6);

        let mut q_table = [0u8; 260];
        for (i, q) in q_table.iter_mut().enumerate().take(UP_FREQ) {
            *q = i as u8;
        }
        let mut m = UP_FREQ as u8;
        let mut k = 1usize;
        let mut step = 1usize;
        for q in q_table.iter_mut().skip(UP_FREQ) {
            *q = m;
            k -= 1;
            if k == 0 {
                step += 1;
                k = step;
                m += 1;
            }
        }

        let dummy_see2_cont = See2Context {
            summ: 0xAF8F,
            shift: 0xAC,
            count: 0x84,
        };

        let mut model = Self {
            ns2bs_indx,
            q_table,
            alloc: SubAllocator::new(mem_bytes),
            see2_cont: [[See2Context::default(); 32]; 24],
            dummy_see2_cont,
            bin_summ: [[0u16; 64]; 25],
            max_context: 0,
            found_state: 0,
            init_esc: 0,
            order_fall: 0,
            run_length: 0,
            init_rl: 0,
            max_order: order as i32,
            mr_method,
            char_mask: [0u8; 256],
            num_masked: 0,
            prev_success: 0,
            esc_count: 1,
            sr: SubRange::default(),
            needs_normalize: false,
        };
        model.start_model_rare(order as i32, mr_method);
        model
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
        self.max_context = self.alloc.alloc_context();
        let mc = self.max_context;
        self.alloc.set_ctx_suffix(mc, 0);
        self.alloc.set_ctx_num_stats(mc, 255);
        self.alloc.set_ctx_flags(mc, 0);
        self.alloc.set_ctx_summ_freq(mc, 255 + 2);
        let stats = self.alloc.alloc_units(256 / 2);
        self.alloc.set_ctx_stats(mc, stats);
        self.prev_success = 0;
        for i in 0..256u32 {
            let st = stats + i * STATE_SIZE;
            self.alloc.set_st_symbol(st, i as u8);
            self.alloc.set_st_freq(st, 1);
            self.alloc.set_st_successor(st, 0);
        }

        let mut i = 0usize;
        for m in 0..25usize {
            while self.q_table[i] as usize == m {
                i += 1;
            }
            for k in 0..8usize {
                self.bin_summ[m][k] =
                    (BIN_SCALE - (INIT_BIN_ESC[k] as u32) / (i as u32 + 1)) as u16;
            }
            for k in (8..64usize).step_by(8) {
                let row = self.bin_summ[m];
                self.bin_summ[m][k..k + 8].copy_from_slice(&row[..8]);
            }
        }

        let mut i = 0usize;
        for m in 0..24usize {
            while self.q_table[i + 3] as usize == m + 3 {
                i += 1;
            }
            self.see2_cont[m][0].init((2 * i + 5) as u32);
            let proto = self.see2_cont[m][0];
            self.see2_cont[m][1..32].fill(proto);
        }
    }

    fn ctx_refresh(&mut self, ctx_off: u32, old_nu: u32, scale: u32) {
        let i = self.alloc.ctx_num_stats(ctx_off) as usize;
        let old_stats = self.alloc.ctx_stats(ctx_off);
        let new_stats = self.alloc.shrink_units(old_stats, old_nu, (i as u32 + 2) >> 1);
        self.alloc.set_ctx_stats(ctx_off, new_stats);

        let mut p = new_stats;
        let sym0 = self.alloc.st_symbol(p);
        let old_flags = self.alloc.ctx_flags(ctx_off);
        let mut flags =
            ((old_flags as u32) & (0x10 + 0x04 * scale)) + 0x08 * (sym0 >= 0x40) as u32;
        let mut esc_freq = self.alloc.ctx_summ_freq(ctx_off) as i32 - self.alloc.st_freq(p) as i32;
        let f0 = ((self.alloc.st_freq(p) as u32 + scale) >> scale) as u8;
        self.alloc.set_st_freq(p, f0);
        let mut summ_freq = f0 as u16;

        for _ in 0..i {
            p += STATE_SIZE;
            let f = self.alloc.st_freq(p);
            esc_freq -= f as i32;
            let nf = ((f as u32 + scale) >> scale) as u8;
            self.alloc.set_st_freq(p, nf);
            summ_freq = summ_freq.wrapping_add(nf as u16);
            flags |= 0x08 * (self.alloc.st_symbol(p) >= 0x40) as u32;
        }
        self.alloc.set_ctx_flags(ctx_off, flags as u8);
        summ_freq = summ_freq.wrapping_add(((esc_freq + scale as i32) >> scale) as u16);
        self.alloc.set_ctx_summ_freq(ctx_off, summ_freq);
    }

    fn ctx_cut_off(&mut self, ctx_off: u32, order: i32) -> u32 {
        if self.alloc.ctx_num_stats(ctx_off) == 0 {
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

        let num_stats_init = self.alloc.ctx_num_stats(ctx_off) as i32;
        let tmp = ((num_stats_init + 2) >> 1) as u32;
        let old_stats = self.alloc.ctx_stats(ctx_off);
        let stats = self.alloc.move_units_up(old_stats, tmp);
        self.alloc.set_ctx_stats(ctx_off, stats);

        let mut i = num_stats_init;
        for idx in (0..=num_stats_init).rev() {
            let p = stats + (idx as u32) * STATE_SIZE;
            let succ = self.alloc.st_successor(p);
            if succ < self.alloc.units_start {
                self.alloc.set_st_successor(p, 0);
                let target = stats + (i as u32) * STATE_SIZE;
                self.alloc.swap_states(p, target);
                i -= 1;
            } else if order < self.max_order {
                let new_succ = self.ctx_cut_off(succ, order + 1);
                self.alloc.set_st_successor(p, new_succ);
            } else {
                self.alloc.set_st_successor(p, 0);
            }
        }

        if i != num_stats_init && order != 0 {
            self.alloc.set_ctx_num_stats(ctx_off, i as u8);
            if i < 0 {
                self.alloc.free_units(stats, tmp);
                self.alloc.special_free_unit(ctx_off);
                return 0;
            } else if i == 0 {
                let first = self.alloc.read_state(stats);
                let flags = (self.alloc.ctx_flags(ctx_off) & 0x10)
                    + if first[0] >= 0x40 { 0x08 } else { 0 };
                self.alloc.set_ctx_flags(ctx_off, flags);
                let one_off = SubAllocator::one_state_off(ctx_off);
                self.alloc.write_state(one_off, first);
                self.alloc.free_units(stats, tmp);
                let freq = ((self.alloc.st_freq(one_off) as u32 + 11) >> 3) as u8;
                self.alloc.set_st_freq(one_off, freq);
            } else {
                let scale = (self.alloc.ctx_summ_freq(ctx_off) as i32 > 16 * i) as u32;
                self.ctx_refresh(ctx_off, tmp, scale);
            }
        }
        ctx_off
    }

    fn ctx_remove_bin_conts(&mut self, ctx_off: u32, order: i32) -> u32 {
        if self.alloc.ctx_num_stats(ctx_off) == 0 {
            let p = SubAllocator::one_state_off(ctx_off);
            let succ = self.alloc.st_successor(p);
            let new_succ = if succ >= self.alloc.units_start && order < self.max_order {
                self.ctx_remove_bin_conts(succ, order + 1)
            } else {
                0
            };
            self.alloc.set_st_successor(p, new_succ);
            let suf = self.alloc.ctx_suffix(ctx_off);
            if new_succ == 0
                && (self.alloc.ctx_num_stats(suf) == 0 || self.alloc.ctx_flags(suf) == 0xFF)
            {
                self.alloc.free_units(ctx_off, 1);
                return 0;
            }
            return ctx_off;
        }
        let stats = self.alloc.ctx_stats(ctx_off);
        let ns = self.alloc.ctx_num_stats(ctx_off) as u32;
        for idx in (0..=ns).rev() {
            let p = stats + idx * STATE_SIZE;
            let succ = self.alloc.st_successor(p);
            let new_succ = if succ >= self.alloc.units_start && order < self.max_order {
                self.ctx_remove_bin_conts(succ, order + 1)
            } else {
                0
            };
            self.alloc.set_st_successor(p, new_succ);
        }
        ctx_off
    }

    fn restore_model_rare(&mut self, pc1: u32, min_ctx: u32, f_succ: u32) {
        let mut pc_off = self.max_context;
        self.alloc.p_text = HEAP_ORIGIN;
        while pc_off != pc1 {
            let ns = self.alloc.ctx_num_stats(pc_off).wrapping_sub(1);
            self.alloc.set_ctx_num_stats(pc_off, ns);
            if ns == 0 {
                let old_stats = self.alloc.ctx_stats(pc_off);
                let first = self.alloc.read_state(old_stats);
                let flags = (self.alloc.ctx_flags(pc_off) & 0x10)
                    + if first[0] >= 0x40 { 0x08 } else { 0 };
                self.alloc.set_ctx_flags(pc_off, flags);
                let one_off = SubAllocator::one_state_off(pc_off);
                self.alloc.write_state(one_off, first);
                self.alloc.special_free_unit(old_stats);
                let freq = ((self.alloc.st_freq(one_off) as u32 + 11) >> 3) as u8;
                self.alloc.set_st_freq(one_off, freq);
            } else {
                self.ctx_refresh(pc_off, (ns as u32 + 3) >> 1, 0);
            }
            pc_off = self.alloc.ctx_suffix(pc_off);
        }

        while pc_off != min_ctx {
            let ns = self.alloc.ctx_num_stats(pc_off);
            if ns == 0 {
                let one_off = SubAllocator::one_state_off(pc_off);
                let f = self.alloc.st_freq(one_off);
                self.alloc.set_st_freq(one_off, f - (f >> 1));
            } else {
                let sf = self.alloc.ctx_summ_freq(pc_off).wrapping_add(4);
                self.alloc.set_ctx_summ_freq(pc_off, sf);
                if sf as u32 > 128 + 4 * (ns as u32) {
                    self.ctx_refresh(pc_off, (ns as u32 + 2) >> 1, 1);
                }
            }
            pc_off = self.alloc.ctx_suffix(pc_off);
        }

        if self.mr_method > MRM_FREEZE {
            self.max_context = f_succ;
            self.alloc.glue_count += ((self.alloc.b_list[1].stamp & 1) == 0) as u32;
        } else if self.mr_method == MRM_FREEZE {
            while self.alloc.ctx_suffix(self.max_context) != 0 {
                self.max_context = self.alloc.ctx_suffix(self.max_context);
            }
            let mc = self.max_context;
            self.ctx_remove_bin_conts(mc, 0);
            self.mr_method += 1;
            self.alloc.glue_count = 0;
            self.order_fall = self.max_order;
        } else if self.mr_method == MRM_RESTART
            || self.alloc.get_used_memory() < (self.alloc.sub_alloc_size >> 1)
        {
            let mo = self.max_order;
            let mr = self.mr_method;
            self.start_model_rare(mo, mr);
            self.esc_count = 0;
        } else {
            while self.alloc.ctx_suffix(self.max_context) != 0 {
                self.max_context = self.alloc.ctx_suffix(self.max_context);
            }
            loop {
                let mc = self.max_context;
                self.ctx_cut_off(mc, 0);
                self.alloc.expand_text_area();
                if self.alloc.get_used_memory() <= 3 * (self.alloc.sub_alloc_size >> 2) {
                    break;
                }
            }
            self.alloc.glue_count = 0;
            self.order_fall = self.max_order;
        }
    }

    fn ctx_rescale(&mut self, ctx_off: u32) {
        let mut i = self.alloc.ctx_num_stats(ctx_off) as u32;
        let stats = self.alloc.ctx_stats(ctx_off);
        let mut p = self.found_state;
        while p != stats {
            self.alloc.swap_states(p, p - STATE_SIZE);
            p -= STATE_SIZE;
        }
        let pf = self.alloc.st_freq(p).wrapping_add(4);
        self.alloc.set_st_freq(p, pf);
        let mut ctx_sf = self.alloc.ctx_summ_freq(ctx_off).wrapping_add(4);
        self.alloc.set_ctx_summ_freq(ctx_off, ctx_sf);
        let mut esc_freq = (ctx_sf as u32) - (pf as u32);
        let adder = (self.order_fall != 0 || self.mr_method > MRM_FREEZE) as u32;
        let f0 = (((pf as u32) + adder) >> 1) as u8;
        self.alloc.set_st_freq(p, f0);
        let mut new_summ_freq = f0 as u16;

        while i != 0 {
            p += STATE_SIZE;
            let f = self.alloc.st_freq(p);
            esc_freq = esc_freq.wrapping_sub(f as u32);
            let nf = (((f as u32) + adder) >> 1) as u8;
            self.alloc.set_st_freq(p, nf);
            new_summ_freq = new_summ_freq.wrapping_add(nf as u16);
            if nf > self.alloc.st_freq(p - STATE_SIZE) {
                let tmp = self.alloc.read_state(p);
                let mut p1 = p;
                loop {
                    let prev = self.alloc.read_state(p1 - STATE_SIZE);
                    self.alloc.write_state(p1, prev);
                    p1 -= STATE_SIZE;
                    if tmp[1] <= self.alloc.st_freq(p1 - STATE_SIZE) {
                        break;
                    }
                }
                self.alloc.write_state(p1, tmp);
            }
            i -= 1;
        }

        if self.alloc.st_freq(p) == 0 {
            let mut removed = 0u32;
            loop {
                removed += 1;
                p -= STATE_SIZE;
                if self.alloc.st_freq(p) != 0 {
                    break;
                }
            }
            esc_freq += removed;
            let ns_old = self.alloc.ctx_num_stats(ctx_off) as u32;
            let old_nu = (ns_old + 2) >> 1;
            let ns_new = ns_old - removed;
            self.alloc.set_ctx_num_stats(ctx_off, ns_new as u8);
            if ns_new == 0 {
                let mut tmp = self.alloc.read_state(stats);
                let mut tf = ((2 * (tmp[1] as u32) + esc_freq - 1) / esc_freq) as u8;
                if tf > MAX_FREQ / 3 {
                    tf = MAX_FREQ / 3;
                }
                tmp[1] = tf;
                self.alloc.free_units(stats, old_nu);
                let one_off = SubAllocator::one_state_off(ctx_off);
                self.alloc.write_state(one_off, tmp);
                let flags = (self.alloc.ctx_flags(ctx_off) & 0x10)
                    + if tmp[0] >= 0x40 { 0x08 } else { 0 };
                self.alloc.set_ctx_flags(ctx_off, flags);
                self.found_state = one_off;
                return;
            }
            let new_stats = self.alloc.shrink_units(stats, old_nu, (ns_new + 2) >> 1);
            self.alloc.set_ctx_stats(ctx_off, new_stats);
            let mut flags = self.alloc.ctx_flags(ctx_off) & !0x08;
            let mut p_scan = new_stats;
            if self.alloc.st_symbol(p_scan) >= 0x40 {
                flags |= 0x08;
            }
            for _ in 0..ns_new {
                p_scan += STATE_SIZE;
                if self.alloc.st_symbol(p_scan) >= 0x40 {
                    flags |= 0x08;
                }
            }
            self.alloc.set_ctx_flags(ctx_off, flags);
        }

        esc_freq -= esc_freq >> 1;
        ctx_sf = new_summ_freq.wrapping_add(esc_freq as u16);
        self.alloc.set_ctx_summ_freq(ctx_off, ctx_sf);
        let flags = self.alloc.ctx_flags(ctx_off) | 0x04;
        self.alloc.set_ctx_flags(ctx_off, flags);
        self.found_state = self.alloc.ctx_stats(ctx_off);
    }

    fn create_successors(&mut self, skip: bool, mut p_off: u32, mut pc_off: u32) -> u32 {
        let up_branch = self.alloc.st_successor(self.found_state);
        let mut ps = [0u32; MAX_O + 1];
        let mut pps = 0usize;
        let sym0 = self.alloc.st_symbol(self.found_state);

        let mut skip_loop = false;
        if !skip {
            ps[pps] = self.found_state;
            pps += 1;
            if self.alloc.ctx_suffix(pc_off) == 0 {
                skip_loop = true;
            }
        }

        if !skip_loop {
            let mut first_entry = true;
            loop {
                if first_entry && p_off != 0 {
                    pc_off = self.alloc.ctx_suffix(pc_off);
                    first_entry = false;
                } else {
                    first_entry = false;
                    pc_off = self.alloc.ctx_suffix(pc_off);
                    if self.alloc.ctx_num_stats(pc_off) != 0 {
                        p_off = self.alloc.ctx_stats(pc_off);
                        while self.alloc.st_symbol(p_off) != sym0 {
                            p_off += STATE_SIZE;
                        }
                        let inc = (self.alloc.st_freq(p_off) < MAX_FREQ - 9) as u8;
                        let nf = self.alloc.st_freq(p_off).wrapping_add(inc);
                        self.alloc.set_st_freq(p_off, nf);
                        let sf = self.alloc.ctx_summ_freq(pc_off).wrapping_add(inc as u16);
                        self.alloc.set_ctx_summ_freq(pc_off, sf);
                    } else {
                        p_off = SubAllocator::one_state_off(pc_off);
                        let suf = self.alloc.ctx_suffix(pc_off);
                        let f = self.alloc.st_freq(p_off);
                        let inc = (self.alloc.ctx_num_stats(suf) == 0 && f < 24) as u8;
                        self.alloc.set_st_freq(p_off, f.wrapping_add(inc));
                    }
                }

                let succ = self.alloc.st_successor(p_off);
                if succ != up_branch {
                    pc_off = succ;
                    break;
                }
                ps[pps] = p_off;
                pps += 1;
                if self.alloc.ctx_suffix(pc_off) == 0 {
                    break;
                }
            }
        }

        if pps == 0 {
            return pc_off;
        }

        let mut ct_flags = if sym0 >= 0x40 { 0x10 } else { 0 };
        let new_sym = self.alloc.byte(up_branch);
        let new_succ = up_branch + 1;
        if new_sym >= 0x40 {
            ct_flags |= 0x08;
        }
        // PPMd-J rev. 1 successor frequency scaling
        let ct_freq = if self.alloc.ctx_num_stats(pc_off) != 0 {
            let mut p = self.alloc.ctx_stats(pc_off);
            while self.alloc.st_symbol(p) != new_sym {
                p += STATE_SIZE;
            }
            let cf = (self.alloc.st_freq(p) as u32) - 1;
            let s0 = (self.alloc.ctx_summ_freq(pc_off) as u32)
                - (self.alloc.ctx_num_stats(pc_off) as u32)
                - cf;
            let val = if 2 * cf <= s0 {
                (5 * cf > s0) as u32
            } else {
                (2 * cf + s0 - 1) / (2 * s0) + 1
            };
            (1 + val) as u8
        } else {
            self.alloc.st_freq(SubAllocator::one_state_off(pc_off))
        };

        while pps > 0 {
            let pc1_off = self.alloc.alloc_context();
            if pc1_off == 0 {
                return 0;
            }
            self.alloc.set_ctx_num_stats(pc1_off, 0);
            self.alloc.set_ctx_flags(pc1_off, ct_flags);
            let one_off = SubAllocator::one_state_off(pc1_off);
            self.alloc.set_st_symbol(one_off, new_sym);
            self.alloc.set_st_freq(one_off, ct_freq);
            self.alloc.set_st_successor(one_off, new_succ);
            self.alloc.set_ctx_suffix(pc1_off, pc_off);
            pc_off = pc1_off;
            pps -= 1;
            self.alloc.set_st_successor(ps[pps], pc1_off);
        }
        pc_off
    }

    fn reduce_order(&mut self, mut p_off: u32, mut pc_off: u32) -> u32 {
        let mut ps = [0u32; MAX_O + 1];
        let mut pps = 0usize;
        let pc1 = pc_off;
        let up_branch = self.alloc.p_text;
        let sym = self.alloc.st_symbol(self.found_state);
        ps[pps] = self.found_state;
        pps += 1;
        self.alloc.set_st_successor(self.found_state, up_branch);
        self.order_fall += 1;

        let mut first_entry = p_off != 0;
        if first_entry {
            pc_off = self.alloc.ctx_suffix(pc_off);
        }

        loop {
            if !first_entry {
                if self.alloc.ctx_suffix(pc_off) == 0 {
                    if self.mr_method > MRM_FREEZE {
                        while pps > 0 {
                            pps -= 1;
                            self.alloc.set_st_successor(ps[pps], pc_off);
                        }
                        self.alloc.p_text = HEAP_ORIGIN + 1;
                        self.order_fall = 1;
                    }
                    return pc_off;
                }
                pc_off = self.alloc.ctx_suffix(pc_off);
                if self.alloc.ctx_num_stats(pc_off) != 0 {
                    p_off = self.alloc.ctx_stats(pc_off);
                    while self.alloc.st_symbol(p_off) != sym {
                        p_off += STATE_SIZE;
                    }
                    let inc = 2 * (self.alloc.st_freq(p_off) < MAX_FREQ - 9) as u8;
                    let nf = self.alloc.st_freq(p_off).wrapping_add(inc);
                    self.alloc.set_st_freq(p_off, nf);
                    let sf = self.alloc.ctx_summ_freq(pc_off).wrapping_add(inc as u16);
                    self.alloc.set_ctx_summ_freq(pc_off, sf);
                } else {
                    p_off = SubAllocator::one_state_off(pc_off);
                    let f = self.alloc.st_freq(p_off);
                    self.alloc.set_st_freq(p_off, f + (f < 32) as u8);
                }
            }
            first_entry = false;

            if self.alloc.st_successor(p_off) != 0 {
                break;
            }
            ps[pps] = p_off;
            pps += 1;
            self.alloc.set_st_successor(p_off, up_branch);
            self.order_fall += 1;
        }

        if self.mr_method > MRM_FREEZE {
            let target = self.alloc.st_successor(p_off);
            while pps > 0 {
                pps -= 1;
                self.alloc.set_st_successor(ps[pps], target);
            }
            self.alloc.p_text = HEAP_ORIGIN + 1;
            self.order_fall = 1;
            return target;
        } else if self.alloc.st_successor(p_off) <= up_branch {
            let saved_fs = self.found_state;
            self.found_state = p_off;
            let new_succ = self.create_successors(false, 0, pc_off);
            self.alloc.set_st_successor(p_off, new_succ);
            self.found_state = saved_fs;
        }
        let succ = self.alloc.st_successor(p_off);
        if self.order_fall == 1 && pc1 == self.max_context {
            self.alloc.set_st_successor(self.found_state, succ);
            self.alloc.p_text -= 1;
        }
        succ
    }

    fn update_model(&mut self, min_ctx: u32) {
        let mut p_off = 0u32;
        let mut pc1 = self.max_context;
        let f_freq = self.alloc.st_freq(self.found_state) as u32;
        let f_sym = self.alloc.st_symbol(self.found_state);
        let mut f_succ = self.alloc.st_successor(self.found_state);
        let pc_off = self.alloc.ctx_suffix(min_ctx);

        if f_freq < (MAX_FREQ as u32) / 4 && pc_off != 0 {
            if self.alloc.ctx_num_stats(pc_off) != 0 {
                p_off = self.alloc.ctx_stats(pc_off);
                if self.alloc.st_symbol(p_off) != f_sym {
                    loop {
                        p_off += STATE_SIZE;
                        if self.alloc.st_symbol(p_off) == f_sym {
                            break;
                        }
                    }
                    if self.alloc.st_freq(p_off) >= self.alloc.st_freq(p_off - STATE_SIZE) {
                        self.alloc.swap_states(p_off, p_off - STATE_SIZE);
                        p_off -= STATE_SIZE;
                    }
                }
                let cf = 2 * (self.alloc.st_freq(p_off) < MAX_FREQ - 9) as u8;
                let nf = self.alloc.st_freq(p_off).wrapping_add(cf);
                self.alloc.set_st_freq(p_off, nf);
                let sf = self.alloc.ctx_summ_freq(pc_off).wrapping_add(cf as u16);
                self.alloc.set_ctx_summ_freq(pc_off, sf);
            } else {
                p_off = SubAllocator::one_state_off(pc_off);
                let f = self.alloc.st_freq(p_off);
                self.alloc.set_st_freq(p_off, f + (f < 32) as u8);
            }
        }

        if self.order_fall == 0 && f_succ != 0 {
            let ns = self.create_successors(true, p_off, min_ctx);
            self.alloc.set_st_successor(self.found_state, ns);
            if ns == 0 {
                self.restore_model_rare(pc1, min_ctx, f_succ);
                return;
            }
            self.max_context = ns;
            return;
        }

        let pt = self.alloc.p_text;
        self.alloc.set_byte(pt, f_sym);
        self.alloc.p_text = pt + 1;
        let mut successor = self.alloc.p_text;
        if self.alloc.p_text >= self.alloc.units_start {
            self.restore_model_rare(pc1, min_ctx, f_succ);
            return;
        }

        if f_succ != 0 {
            if f_succ < self.alloc.units_start {
                f_succ = self.create_successors(false, p_off, min_ctx);
            }
        } else {
            f_succ = self.reduce_order(p_off, min_ctx);
        }

        if f_succ == 0 {
            self.restore_model_rare(pc1, min_ctx, f_succ);
            return;
        }

        self.order_fall -= 1;
        if self.order_fall == 0 {
            successor = f_succ;
            if self.max_context != min_ctx {
                self.alloc.p_text -= 1;
            }
        } else if self.mr_method > MRM_FREEZE {
            successor = f_succ;
            self.alloc.p_text = HEAP_ORIGIN;
            self.order_fall = 0;
        }

        let ns = self.alloc.ctx_num_stats(min_ctx) as u32;
        let s0 = (self.alloc.ctx_summ_freq(min_ctx) as u32) - ns - f_freq;
        let flag = if f_sym >= 0x40 { 0x08u8 } else { 0u8 };

        while pc1 != min_ctx {
            let ns1 = self.alloc.ctx_num_stats(pc1) as u32;
            if ns1 != 0 {
                if (ns1 & 1) != 0 {
                    let old_stats = self.alloc.ctx_stats(pc1);
                    let np = self.alloc.expand_units(old_stats, (ns1 + 1) >> 1);
                    if np == 0 {
                        self.restore_model_rare(pc1, min_ctx, f_succ);
                        return;
                    }
                    self.alloc.set_ctx_stats(pc1, np);
                }
                let sf = self
                    .alloc
                    .ctx_summ_freq(pc1)
                    .wrapping_add((3 * ns1 + 1 < ns) as u16);
                self.alloc.set_ctx_summ_freq(pc1, sf);
            } else {
                let np = self.alloc.alloc_units(1);
                if np == 0 {
                    self.restore_model_rare(pc1, min_ctx, f_succ);
                    return;
                }
                let one = self.alloc.read_state(SubAllocator::one_state_off(pc1));
                self.alloc.write_state(np, one);
                self.alloc.set_ctx_stats(pc1, np);
                let mut f0 = self.alloc.st_freq(np);
                if f0 < MAX_FREQ / 4 - 1 {
                    f0 = f0.wrapping_add(f0);
                } else {
                    f0 = MAX_FREQ - 4;
                }
                self.alloc.set_st_freq(np, f0);
                let sf = (f0 as i32 + self.init_esc + (ns > 2) as i32) as u16;
                self.alloc.set_ctx_summ_freq(pc1, sf);
            }

            let ctx_sf = self.alloc.ctx_summ_freq(pc1) as u32;
            let mut cf = 2 * f_freq * (ctx_sf + 6);
            let sf = s0 + ctx_sf;
            if cf < 6 * sf {
                cf = 1 + (cf > sf) as u32 + (cf >= 4 * sf) as u32;
                self.alloc
                    .set_ctx_summ_freq(pc1, (ctx_sf as u16).wrapping_add(4));
            } else {
                cf = 4 + (cf >= 9 * sf) as u32 + (cf >= 12 * sf) as u32 + (cf >= 15 * sf) as u32;
                self.alloc
                    .set_ctx_summ_freq(pc1, (ctx_sf as u16).wrapping_add(cf as u16));
            }
            let new_ns = (ns1 + 1) as u8;
            self.alloc.set_ctx_num_stats(pc1, new_ns);
            let added = self.alloc.ctx_stats(pc1) + (new_ns as u32) * STATE_SIZE;
            self.alloc.set_st_successor(added, successor);
            self.alloc.set_st_symbol(added, f_sym);
            self.alloc.set_st_freq(added, cf as u8);
            let old_flags = self.alloc.ctx_flags(pc1);
            self.alloc.set_ctx_flags(pc1, old_flags | flag);
            pc1 = self.alloc.ctx_suffix(pc1);
        }
        self.max_context = f_succ;
    }

    #[inline(always)]
    const fn get_mean(summ: u32, shift: u32, round: u32) -> u32 {
        (summ + (1u32 << (shift - round))) >> shift
    }

    #[inline(always)]
    fn encode_bin_symbol(&mut self, ctx_off: u32, symbol: i32) {
        let suf = self.alloc.ctx_suffix(ctx_off);
        let suf_ns = self.alloc.ctx_num_stats(suf) as usize;
        let indx = (self.ns2bs_indx[suf_ns] + self.prev_success + self.alloc.ctx_flags(ctx_off))
            as usize;
        let rs_off = SubAllocator::one_state_off(ctx_off);
        let rs_sym = self.alloc.st_symbol(rs_off);
        let rs_freq = self.alloc.st_freq(rs_off);
        let col = indx + ((((self.run_length as u32) >> 26) & 0x20) as usize);
        let bs = &mut self.bin_summ[self.q_table[rs_freq as usize - 1] as usize][col];
        let bs_val = *bs as u32;
        if rs_sym as i32 == symbol {
            self.found_state = rs_off;
            self.alloc
                .set_st_freq(rs_off, rs_freq + (rs_freq < 196) as u8);
            self.sr.low_count = 0;
            self.sr.high_count = bs_val;
            *bs = (bs_val + INTERVAL - Self::get_mean(bs_val, PERIOD_BITS, 2)) as u16;
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            self.sr.low_count = bs_val;
            let new_bs = (bs_val - Self::get_mean(bs_val, PERIOD_BITS, 2)) as u16;
            *bs = new_bs;
            self.sr.high_count = BIN_SCALE;
            self.init_esc = EXP_ESCAPE[(new_bs >> 10) as usize] as i32;
            self.char_mask[rs_sym as usize] = self.esc_count;
            self.num_masked = 0;
            self.prev_success = 0;
            self.found_state = 0;
        }
    }

    #[inline(always)]
    fn decode_bin_symbol<R: Read>(
        &mut self,
        ctx_off: u32,
        rc: &mut RangeDecoder<R>,
    ) -> io::Result<()> {
        let suf = self.alloc.ctx_suffix(ctx_off);
        let suf_ns = self.alloc.ctx_num_stats(suf) as usize;
        let indx = (self.ns2bs_indx[suf_ns] + self.prev_success + self.alloc.ctx_flags(ctx_off))
            as usize;
        let rs_off = SubAllocator::one_state_off(ctx_off);
        let rs_sym = self.alloc.st_symbol(rs_off);
        let rs_freq = self.alloc.st_freq(rs_off);
        let col = indx + ((((self.run_length as u32) >> 26) & 0x20) as usize);
        let cnt = rc.get_current_shift_count(TOT_BITS)?;
        let bs = &mut self.bin_summ[self.q_table[rs_freq as usize - 1] as usize][col];
        let bs_val = *bs as u32;
        if cnt < bs_val {
            self.found_state = rs_off;
            self.alloc
                .set_st_freq(rs_off, rs_freq + (rs_freq < 196) as u8);
            self.sr.low_count = 0;
            self.sr.high_count = bs_val;
            *bs = (bs_val + INTERVAL - Self::get_mean(bs_val, PERIOD_BITS, 2)) as u16;
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            self.sr.low_count = bs_val;
            let new_bs = (bs_val - Self::get_mean(bs_val, PERIOD_BITS, 2)) as u16;
            *bs = new_bs;
            self.sr.high_count = BIN_SCALE;
            self.init_esc = EXP_ESCAPE[(new_bs >> 10) as usize] as i32;
            self.char_mask[rs_sym as usize] = self.esc_count;
            self.num_masked = 0;
            self.prev_success = 0;
            self.found_state = 0;
        }
        Ok(())
    }

    #[inline(always)]
    fn update1(&mut self, ctx_off: u32, st_off: u32) {
        self.found_state = st_off;
        let pf = self.alloc.st_freq(st_off).wrapping_add(4);
        self.alloc.set_st_freq(st_off, pf);
        let sf = self.alloc.ctx_summ_freq(ctx_off).wrapping_add(4);
        self.alloc.set_ctx_summ_freq(ctx_off, sf);
        if pf > self.alloc.st_freq(st_off - STATE_SIZE) {
            self.alloc.swap_states(st_off, st_off - STATE_SIZE);
            self.found_state = st_off - STATE_SIZE;
            if pf > MAX_FREQ {
                self.ctx_rescale(ctx_off);
            }
        }
    }

    #[inline(always)]
    fn encode_symbol1(&mut self, ctx_off: u32, symbol: i32) {
        let mut p_off = self.alloc.ctx_stats(ctx_off);
        self.sr.scale = self.alloc.ctx_summ_freq(ctx_off) as u32;
        if self.alloc.st_symbol(p_off) as i32 == symbol {
            let mut f = self.alloc.st_freq(p_off) as u32;
            self.sr.high_count = f;
            self.prev_success = (2 * f >= self.sr.scale) as u8;
            self.found_state = p_off;
            f += 4;
            self.alloc.set_st_freq(p_off, f as u8);
            let sf = self.alloc.ctx_summ_freq(ctx_off).wrapping_add(4);
            self.alloc.set_ctx_summ_freq(ctx_off, sf);
            self.run_length += self.prev_success as i32;
            if f > MAX_FREQ as u32 {
                self.ctx_rescale(ctx_off);
            }
            self.sr.low_count = 0;
            return;
        }

        let mut lo_cnt = self.alloc.st_freq(p_off) as u32;
        let mut i = self.alloc.ctx_num_stats(ctx_off);
        self.prev_success = 0;
        loop {
            p_off += STATE_SIZE;
            if self.alloc.st_symbol(p_off) as i32 == symbol {
                break;
            }
            lo_cnt += self.alloc.st_freq(p_off) as u32;
            i -= 1;
            if i == 0 {
                self.sr.low_count = lo_cnt;
                self.char_mask[self.alloc.st_symbol(p_off) as usize] = self.esc_count;
                let ns = self.alloc.ctx_num_stats(ctx_off);
                self.num_masked = ns;
                self.found_state = 0;
                for _ in 0..ns {
                    p_off -= STATE_SIZE;
                    self.char_mask[self.alloc.st_symbol(p_off) as usize] = self.esc_count;
                }
                self.sr.high_count = self.sr.scale;
                return;
            }
        }
        self.sr.low_count = lo_cnt;
        self.sr.high_count = lo_cnt + self.alloc.st_freq(p_off) as u32;
        self.update1(ctx_off, p_off);
    }

    #[inline(always)]
    fn decode_symbol1<R: Read>(
        &mut self,
        ctx_off: u32,
        rc: &mut RangeDecoder<R>,
    ) -> io::Result<()> {
        let mut p_off = self.alloc.ctx_stats(ctx_off);
        let mut hi_cnt = self.alloc.st_freq(p_off) as u32;
        self.sr.scale = self.alloc.ctx_summ_freq(ctx_off) as u32;
        let count = rc.get_current_count(self.sr.scale)?;
        if count < hi_cnt {
            self.prev_success = (2 * hi_cnt >= self.sr.scale) as u8;
            self.sr.high_count = hi_cnt;
            self.found_state = p_off;
            hi_cnt += 4;
            self.alloc.set_st_freq(p_off, hi_cnt as u8);
            let sf = self.alloc.ctx_summ_freq(ctx_off).wrapping_add(4);
            self.alloc.set_ctx_summ_freq(ctx_off, sf);
            self.run_length += self.prev_success as i32;
            if hi_cnt > MAX_FREQ as u32 {
                self.ctx_rescale(ctx_off);
            }
            self.sr.low_count = 0;
            return Ok(());
        }

        let mut i = self.alloc.ctx_num_stats(ctx_off);
        self.prev_success = 0;
        loop {
            p_off += STATE_SIZE;
            hi_cnt += self.alloc.st_freq(p_off) as u32;
            if hi_cnt > count {
                break;
            }
            i -= 1;
            if i == 0 {
                self.sr.low_count = hi_cnt;
                self.char_mask[self.alloc.st_symbol(p_off) as usize] = self.esc_count;
                let ns = self.alloc.ctx_num_stats(ctx_off);
                self.num_masked = ns;
                self.found_state = 0;
                for _ in 0..ns {
                    p_off -= STATE_SIZE;
                    self.char_mask[self.alloc.st_symbol(p_off) as usize] = self.esc_count;
                }
                self.sr.high_count = self.sr.scale;
                return Ok(());
            }
        }
        self.sr.high_count = hi_cnt;
        self.sr.low_count = hi_cnt - self.alloc.st_freq(p_off) as u32;
        self.update1(ctx_off, p_off);
        Ok(())
    }

    #[inline(always)]
    fn update2(&mut self, ctx_off: u32, st_off: u32) {
        self.found_state = st_off;
        let pf = self.alloc.st_freq(st_off).wrapping_add(4);
        self.alloc.set_st_freq(st_off, pf);
        let sf = self.alloc.ctx_summ_freq(ctx_off).wrapping_add(4);
        self.alloc.set_ctx_summ_freq(ctx_off, sf);
        if pf > MAX_FREQ {
            self.ctx_rescale(ctx_off);
        }
        self.esc_count = self.esc_count.wrapping_add(1);
        self.run_length = self.init_rl;
    }

    #[inline(always)]
    fn see_mut(&mut self, target: SeeTarget) -> &mut See2Context {
        match target {
            SeeTarget::Dummy => &mut self.dummy_see2_cont,
            SeeTarget::Table(r, c) => &mut self.see2_cont[r][c],
        }
    }

    #[inline(always)]
    fn make_esc_freq2(&mut self, ctx_off: u32) -> SeeTarget {
        let ns = self.alloc.ctx_num_stats(ctx_off);
        if ns != 0xFF {
            let suf = self.alloc.ctx_suffix(ctx_off);
            let t = self.alloc.ctx_num_stats(suf) as u32;
            let row = (self.q_table[ns as usize + 2] - 3) as usize;
            let sf = self.alloc.ctx_summ_freq(ctx_off) as u32;
            let flags = self.alloc.ctx_flags(ctx_off) as usize;
            let col = ((sf > 11 * (ns as u32 + 1)) as usize)
                + 2 * ((2 * (ns as u32) < t + (self.num_masked as u32)) as usize)
                + flags;
            self.sr.scale = self.see2_cont[row][col].get_mean();
            SeeTarget::Table(row, col)
        } else {
            self.sr.scale = 1;
            SeeTarget::Dummy
        }
    }

    #[inline(always)]
    fn encode_symbol2(&mut self, ctx_off: u32, symbol: i32) {
        let see_target = self.make_esc_freq2(ctx_off);
        let ns = self.alloc.ctx_num_stats(ctx_off);
        let mut i = (ns - self.num_masked) as u32;
        let mut p_off = self.alloc.ctx_stats(ctx_off) - STATE_SIZE;
        let mut lo_cnt = 0u32;

        loop {
            let sym = loop {
                p_off += STATE_SIZE;
                let s = self.alloc.st_symbol(p_off);
                if self.char_mask[s as usize] != self.esc_count {
                    break s;
                }
            };
            self.char_mask[sym as usize] = self.esc_count;
            if sym as i32 == symbol {
                self.sr.low_count = lo_cnt;
                lo_cnt += self.alloc.st_freq(p_off) as u32;
                self.sr.high_count = lo_cnt;
                let mut p1 = p_off;
                i -= 1;
                while i != 0 {
                    loop {
                        p1 += STATE_SIZE;
                        let s1 = self.alloc.st_symbol(p1);
                        if self.char_mask[s1 as usize] != self.esc_count {
                            break;
                        }
                    }
                    lo_cnt += self.alloc.st_freq(p1) as u32;
                    i -= 1;
                }
                self.sr.scale += lo_cnt;
                self.see_mut(see_target).update();
                self.update2(ctx_off, p_off);
                return;
            }
            lo_cnt += self.alloc.st_freq(p_off) as u32;
            i -= 1;
            if i == 0 {
                break;
            }
        }

        self.sr.low_count = lo_cnt;
        self.sr.scale += lo_cnt;
        self.sr.high_count = self.sr.scale;
        let scale = self.sr.scale;
        let see = self.see_mut(see_target);
        see.summ = see.summ.wrapping_add(scale as u16);
        self.num_masked = ns;
    }

    #[inline(always)]
    fn decode_symbol2<R: Read>(
        &mut self,
        ctx_off: u32,
        rc: &mut RangeDecoder<R>,
    ) -> io::Result<()> {
        let see_target = self.make_esc_freq2(ctx_off);
        let ns = self.alloc.ctx_num_stats(ctx_off);
        let mut ps = [0u32; 256];
        let mut pps = 0usize;
        let mut hi_cnt = 0u32;
        let i = (ns - self.num_masked) as u32;
        let mut p_off = self.alloc.ctx_stats(ctx_off) - STATE_SIZE;

        for _ in 0..i {
            loop {
                p_off += STATE_SIZE;
                let sym = self.alloc.st_symbol(p_off);
                if self.char_mask[sym as usize] != self.esc_count {
                    break;
                }
            }
            hi_cnt += self.alloc.st_freq(p_off) as u32;
            ps[pps] = p_off;
            pps += 1;
        }

        self.sr.scale += hi_cnt;
        let count = rc.get_current_count(self.sr.scale)?;
        if count < hi_cnt {
            let mut idx = 0usize;
            hi_cnt = 0;
            loop {
                let f = self.alloc.st_freq(ps[idx]) as u32;
                hi_cnt += f;
                if hi_cnt > count {
                    self.sr.high_count = hi_cnt;
                    self.sr.low_count = hi_cnt - f;
                    break;
                }
                idx += 1;
            }
            self.see_mut(see_target).update();
            self.update2(ctx_off, ps[idx]);
        } else {
            self.sr.low_count = hi_cnt;
            self.sr.high_count = self.sr.scale;
            self.num_masked = ns;
            for &st_off in &ps[..i as usize] {
                let sym = self.alloc.st_symbol(st_off);
                self.char_mask[sym as usize] = self.esc_count;
            }
            let scale = self.sr.scale;
            let see = self.see_mut(see_target);
            see.summ = see.summ.wrapping_add(scale as u16);
        }
        Ok(())
    }

    pub(crate) fn encode_symbol<W: Write>(
        &mut self,
        rc: &mut RangeEncoder<W>,
        sym: i32,
    ) -> io::Result<bool> {
        let heap_end = HEAP_ORIGIN + self.alloc.sub_alloc_size;
        let mut min_ctx = self.max_context;
        if min_ctx == 0 || min_ctx < self.alloc.units_start || min_ctx >= heap_end {
            return Ok(false);
        }
        let ns = self.alloc.ctx_num_stats(min_ctx);
        if ns != 0 {
            self.encode_symbol1(min_ctx, sym);
            rc.encode_symbol(&self.sr);
        } else {
            self.encode_bin_symbol(min_ctx, sym);
            rc.shift_encode_symbol(&self.sr, TOT_BITS);
        }
        while self.found_state == 0 {
            rc.normalize()?;
            loop {
                self.order_fall += 1;
                min_ctx = self.alloc.ctx_suffix(min_ctx);
                if min_ctx == 0 {
                    return Ok(false);
                }
                if self.alloc.ctx_num_stats(min_ctx) != self.num_masked {
                    break;
                }
            }
            self.encode_symbol2(min_ctx, sym);
            rc.encode_symbol(&self.sr);
        }

        let succ = self.alloc.st_successor(self.found_state);
        if self.order_fall == 0 && succ >= self.alloc.units_start {
            self.max_context = succ;
        } else {
            self.update_model(min_ctx);
            if self.esc_count == 0 {
                self.esc_count = 1;
                self.char_mask.fill(0);
            }
        }
        rc.normalize()?;
        Ok(true)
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
        let mut min_ctx = self.max_context;
        if min_ctx == 0 || min_ctx < self.alloc.units_start || min_ctx >= heap_end {
            return Ok(SYM_END);
        }
        let ns = self.alloc.ctx_num_stats(min_ctx);
        if ns != 0 {
            self.decode_symbol1(min_ctx, rc)?;
        } else {
            self.decode_bin_symbol(min_ctx, rc)?;
        }
        rc.remove_subrange(&self.sr);
        while self.found_state == 0 {
            rc.normalize()?;
            loop {
                self.order_fall += 1;
                min_ctx = self.alloc.ctx_suffix(min_ctx);
                if min_ctx == 0 {
                    return Ok(SYM_END);
                }
                if self.alloc.ctx_num_stats(min_ctx) != self.num_masked {
                    break;
                }
            }
            self.decode_symbol2(min_ctx, rc)?;
            rc.remove_subrange(&self.sr);
        }

        let sym = self.alloc.st_symbol(self.found_state) as i32;
        let succ = self.alloc.st_successor(self.found_state);
        if self.order_fall == 0 && succ >= self.alloc.units_start {
            self.max_context = succ;
        } else {
            self.update_model(min_ctx);
            if self.esc_count == 0 {
                self.esc_count = 1;
                self.char_mask.fill(0);
            }
        }
        self.needs_normalize = true;
        Ok(sym)
    }
}
