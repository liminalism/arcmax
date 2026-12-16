pub(crate) const UNIT_SIZE: u32 = 12;
pub(crate) const STATE_SIZE: u32 = 6;
pub(crate) const HEAP_ORIGIN: u32 = 12;

pub(crate) const N1: usize = 4;
pub(crate) const N2: usize = 4;
pub(crate) const N3: usize = 4;
pub(crate) const N4: usize = (128 + 3 - N1 - 2 * N2 - 3 * N3) / 4; // 26
pub(crate) const N_INDEXES: usize = N1 + N2 + N3 + N4; // 38

#[derive(Clone, Copy, Default)]
pub(crate) struct BlkHead {
    pub(crate) stamp: u32,
    pub(crate) next: u32,
}

pub(crate) struct SubAllocator {
    pub(crate) indx2units: [u8; N_INDEXES],
    pub(crate) units2indx: [u8; 128],
    pub(crate) heap: Vec<u8>,
    pub(crate) sub_alloc_size: u32,
    pub(crate) p_text: u32,
    pub(crate) units_start: u32,
    pub(crate) lo_unit: u32,
    pub(crate) hi_unit: u32,
    pub(crate) glue_count: u32,
    pub(crate) b_list: [BlkHead; N_INDEXES],
}

impl SubAllocator {
    pub(crate) fn new(sub_alloc_size: u32) -> Self {
        let mut indx2units = [0u8; N_INDEXES];
        let mut units2indx = [0u8; 128];

        let mut i = 0usize;
        let mut k = 1u32;
        while i < N1 {
            indx2units[i] = k as u8;
            i += 1;
            k += 1;
        }
        k += 1;
        while i < N1 + N2 {
            indx2units[i] = k as u8;
            i += 1;
            k += 2;
        }
        k += 1;
        while i < N1 + N2 + N3 {
            indx2units[i] = k as u8;
            i += 1;
            k += 3;
        }
        k += 1;
        while i < N1 + N2 + N3 + N4 {
            indx2units[i] = k as u8;
            i += 1;
            k += 4;
        }

        let mut idx = 0usize;
        for u in 0..128usize {
            if (indx2units[idx] as usize) < u + 1 {
                idx += 1;
            }
            units2indx[u] = idx as u8;
        }

        // Extra HEAP_ORIGIN + 16 sentinel bytes at the end of heap so offset 0 is NULL
        // and HiUnit can safely be inspected at sentinel boundary.
        let total = HEAP_ORIGIN as usize + sub_alloc_size as usize + 16;
        let heap = vec![0u8; total];

        Self {
            indx2units,
            units2indx,
            heap,
            sub_alloc_size,
            p_text: HEAP_ORIGIN,
            units_start: HEAP_ORIGIN,
            lo_unit: HEAP_ORIGIN,
            hi_unit: HEAP_ORIGIN,
            glue_count: 0,
            b_list: [BlkHead::default(); N_INDEXES],
        }
    }

    pub(crate) fn init(&mut self) {
        self.b_list.fill(BlkHead::default());
        self.p_text = HEAP_ORIGIN;
        self.hi_unit = HEAP_ORIGIN + self.sub_alloc_size;
        let diff = UNIT_SIZE * (self.sub_alloc_size / 8 / UNIT_SIZE * 7);
        self.units_start = self.hi_unit - diff;
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        let hi = self.hi_unit as usize;
        self.heap[hi..hi + 16].fill(0);
    }

    #[inline(always)]
    pub(crate) const fn u2b(nu: u32) -> u32 {
        UNIT_SIZE * nu
    }

    #[inline(always)]
    pub(crate) fn byte(&self, off: u32) -> u8 {
        self.heap[off as usize]
    }

    #[inline(always)]
    pub(crate) fn set_byte(&mut self, off: u32, v: u8) {
        self.heap[off as usize] = v;
    }

    #[inline(always)]
    pub(crate) fn u16_at(&self, off: u32) -> u16 {
        let i = off as usize;
        u16::from_le_bytes([self.heap[i], self.heap[i + 1]])
    }

    #[inline(always)]
    pub(crate) fn set_u16_at(&mut self, off: u32, v: u16) {
        let i = off as usize;
        let b = v.to_le_bytes();
        self.heap[i] = b[0];
        self.heap[i + 1] = b[1];
    }

    #[inline(always)]
    pub(crate) fn u32_at(&self, off: u32) -> u32 {
        let i = off as usize;
        u32::from_le_bytes([
            self.heap[i],
            self.heap[i + 1],
            self.heap[i + 2],
            self.heap[i + 3],
        ])
    }

    #[inline(always)]
    pub(crate) fn set_u32_at(&mut self, off: u32, v: u32) {
        let i = off as usize;
        let b = v.to_le_bytes();
        self.heap[i..i + 4].copy_from_slice(&b);
    }

    // ---- PPM_CONTEXT (12 bytes): NumStats(u8), Flags(u8), SummFreq(u16), Stats(u32), Suffix(u32) ----

    #[inline(always)]
    pub(crate) fn ctx_num_stats(&self, off: u32) -> u8 {
        self.heap[off as usize]
    }

    #[inline(always)]
    pub(crate) fn set_ctx_num_stats(&mut self, off: u32, v: u8) {
        self.heap[off as usize] = v;
    }

    #[inline(always)]
    pub(crate) fn ctx_flags(&self, off: u32) -> u8 {
        self.heap[off as usize + 1]
    }

    #[inline(always)]
    pub(crate) fn set_ctx_flags(&mut self, off: u32, v: u8) {
        self.heap[off as usize + 1] = v;
    }

    #[inline(always)]
    pub(crate) fn ctx_summ_freq(&self, off: u32) -> u16 {
        self.u16_at(off + 2)
    }

    #[inline(always)]
    pub(crate) fn set_ctx_summ_freq(&mut self, off: u32, v: u16) {
        self.set_u16_at(off + 2, v);
    }

    #[inline(always)]
    pub(crate) fn ctx_stats(&self, off: u32) -> u32 {
        self.u32_at(off + 4)
    }

    #[inline(always)]
    pub(crate) fn set_ctx_stats(&mut self, off: u32, v: u32) {
        self.set_u32_at(off + 4, v);
    }

    #[inline(always)]
    pub(crate) fn ctx_suffix(&self, off: u32) -> u32 {
        self.u32_at(off + 8)
    }

    #[inline(always)]
    pub(crate) fn set_ctx_suffix(&mut self, off: u32, v: u32) {
        self.set_u32_at(off + 8, v);
    }

    #[inline(always)]
    pub(crate) const fn one_state_off(ctx_off: u32) -> u32 {
        ctx_off + 2
    }

    // ---- STATE (6 bytes): Symbol(u8), Freq(u8), Successor(u32) ----

    #[inline(always)]
    pub(crate) fn st_symbol(&self, off: u32) -> u8 {
        self.heap[off as usize]
    }

    #[inline(always)]
    pub(crate) fn set_st_symbol(&mut self, off: u32, v: u8) {
        self.heap[off as usize] = v;
    }

    #[inline(always)]
    pub(crate) fn st_freq(&self, off: u32) -> u8 {
        self.heap[off as usize + 1]
    }

    #[inline(always)]
    pub(crate) fn set_st_freq(&mut self, off: u32, v: u8) {
        self.heap[off as usize + 1] = v;
    }

    #[inline(always)]
    pub(crate) fn st_successor(&self, off: u32) -> u32 {
        self.u32_at(off + 2)
    }

    #[inline(always)]
    pub(crate) fn set_st_successor(&mut self, off: u32, v: u32) {
        self.set_u32_at(off + 2, v);
    }

    #[inline(always)]
    pub(crate) fn read_state(&self, off: u32) -> [u8; 6] {
        let i = off as usize;
        let mut out = [0u8; 6];
        out.copy_from_slice(&self.heap[i..i + 6]);
        out
    }

    #[inline(always)]
    pub(crate) fn write_state(&mut self, off: u32, st: [u8; 6]) {
        let i = off as usize;
        self.heap[i..i + 6].copy_from_slice(&st);
    }

    #[inline(always)]
    pub(crate) fn swap_states(&mut self, a_off: u32, b_off: u32) {
        if a_off == b_off {
            return;
        }
        let sa = self.read_state(a_off);
        let sb = self.read_state(b_off);
        self.write_state(a_off, sb);
        self.write_state(b_off, sa);
    }

    // ---- MEM_BLK (12 bytes): Stamp(u32), next(u32), NU(u32) ----

    #[inline(always)]
    fn blk_stamp(&self, off: u32) -> u32 {
        self.u32_at(off)
    }

    #[inline(always)]
    fn set_blk_stamp(&mut self, off: u32, v: u32) {
        self.set_u32_at(off, v);
    }

    #[inline(always)]
    fn blk_next(&self, off: u32) -> u32 {
        self.u32_at(off + 4)
    }

    #[inline(always)]
    fn set_blk_next(&mut self, off: u32, v: u32) {
        self.set_u32_at(off + 4, v);
    }

    #[inline(always)]
    fn blk_nu(&self, off: u32) -> u32 {
        self.u32_at(off + 8)
    }

    #[inline(always)]
    fn set_blk_nu(&mut self, off: u32, v: u32) {
        self.set_u32_at(off + 8, v);
    }

    #[inline(always)]
    fn blist_insert(&mut self, idx: usize, off: u32, nu: u32) {
        let next = self.b_list[idx].next;
        self.set_blk_next(off, next);
        self.b_list[idx].next = off;
        self.set_blk_stamp(off, !0u32);
        self.set_blk_nu(off, nu);
        self.b_list[idx].stamp = self.b_list[idx].stamp.wrapping_add(1);
    }

    #[inline(always)]
    fn blist_remove(&mut self, idx: usize) -> u32 {
        let p = self.b_list[idx].next;
        self.b_list[idx].next = self.blk_next(p);
        self.b_list[idx].stamp = self.b_list[idx].stamp.wrapping_sub(1);
        p
    }

    pub(crate) fn get_used_memory(&self) -> u32 {
        let mut ret = self.sub_alloc_size
            - (self.hi_unit - self.lo_unit)
            - (self.units_start - self.p_text);
        for i in 0..N_INDEXES {
            ret -= UNIT_SIZE * (self.indx2units[i] as u32) * self.b_list[i].stamp;
        }
        ret
    }

    fn split_block(&mut self, pv: u32, old_indx: usize, new_indx: usize) {
        let mut udiff = (self.indx2units[old_indx] as u32) - (self.indx2units[new_indx] as u32);
        let mut p = pv + Self::u2b(self.indx2units[new_indx] as u32);
        let mut i = self.units2indx[udiff as usize - 1] as usize;
        if (self.indx2units[i] as u32) != udiff {
            i -= 1;
            let k = self.indx2units[i] as u32;
            self.blist_insert(i, p, k);
            p += Self::u2b(k);
            udiff -= k;
        }
        let idx = self.units2indx[udiff as usize - 1] as usize;
        self.blist_insert(idx, p, udiff);
    }

    fn glue_free_blocks(&mut self) {
        if self.lo_unit != self.hi_unit {
            self.set_byte(self.lo_unit, 0);
        }
        let mut head_next = 0u32;
        let mut tail = 0u32;
        let heap_limit = HEAP_ORIGIN + self.sub_alloc_size;

        for i in 0..N_INDEXES {
            while self.b_list[i].next != 0 {
                let p = self.blist_remove(i);
                let mut nu = self.blk_nu(p);
                if nu == 0 {
                    continue;
                }
                loop {
                    let p1_off = p + Self::u2b(nu);
                    if p1_off >= heap_limit {
                        break;
                    }
                    if self.blk_stamp(p1_off) != !0u32 {
                        break;
                    }
                    let p1_nu = self.blk_nu(p1_off);
                    nu += p1_nu;
                    self.set_blk_nu(p, nu);
                    self.set_blk_nu(p1_off, 0);
                }
                self.set_blk_next(p, 0);
                if head_next == 0 {
                    head_next = p;
                    tail = p;
                } else {
                    self.set_blk_next(tail, p);
                    tail = p;
                }
            }
        }

        let mut cur = head_next;
        while cur != 0 {
            let nxt = self.blk_next(cur);
            let mut sz = self.blk_nu(cur);
            let mut p = cur;
            cur = nxt;
            if sz == 0 {
                continue;
            }
            while sz > 128 {
                self.blist_insert(N_INDEXES - 1, p, 128);
                sz -= 128;
                p += Self::u2b(128);
            }
            let mut i = self.units2indx[sz as usize - 1] as usize;
            if (self.indx2units[i] as u32) != sz {
                i -= 1;
                let k = sz - (self.indx2units[i] as u32);
                self.blist_insert(k as usize - 1, p + Self::u2b(sz - k), k);
            }
            let nu_i = self.indx2units[i] as u32;
            self.blist_insert(i, p, nu_i);
        }
        self.glue_count = 1u32 << 13;
    }

    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        let mut i = indx;
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.b_list[i].next != 0 {
                return self.blist_remove(i);
            }
        }
        loop {
            i += 1;
            if i == N_INDEXES {
                self.glue_count -= 1;
                let bytes = Self::u2b(self.indx2units[indx] as u32);
                if self.units_start - self.p_text > bytes {
                    self.units_start -= bytes;
                    return self.units_start;
                }
                return 0;
            }
            if self.b_list[i].next != 0 {
                break;
            }
        }
        let ret = self.blist_remove(i);
        self.split_block(ret, i, indx);
        ret
    }

    #[inline(always)]
    pub(crate) fn alloc_units(&mut self, nu: u32) -> u32 {
        let indx = self.units2indx[nu as usize - 1] as usize;
        if self.b_list[indx].next != 0 {
            return self.blist_remove(indx);
        }
        let ret = self.lo_unit;
        self.lo_unit += Self::u2b(self.indx2units[indx] as u32);
        if self.lo_unit <= self.hi_unit {
            return ret;
        }
        self.lo_unit -= Self::u2b(self.indx2units[indx] as u32);
        self.alloc_units_rare(indx)
    }

    #[inline(always)]
    pub(crate) fn alloc_context(&mut self) -> u32 {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= UNIT_SIZE;
            return self.hi_unit;
        }
        if self.b_list[0].next != 0 {
            return self.blist_remove(0);
        }
        self.alloc_units_rare(0)
    }

    #[inline(always)]
    pub(crate) fn units_cpy(&mut self, dest: u32, src: u32, nu: u32) {
        let len = Self::u2b(nu) as usize;
        self.heap
            .copy_within(src as usize..src as usize + len, dest as usize);
    }

    #[inline(always)]
    pub(crate) fn expand_units(&mut self, old_ptr: u32, old_nu: u32) -> u32 {
        let i0 = self.units2indx[old_nu as usize - 1] as usize;
        let i1 = self.units2indx[old_nu as usize] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        let ptr = self.alloc_units(old_nu + 1);
        if ptr != 0 {
            self.units_cpy(ptr, old_ptr, old_nu);
            self.blist_insert(i0, old_ptr, old_nu);
        }
        ptr
    }

    #[inline(always)]
    pub(crate) fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> u32 {
        let i0 = self.units2indx[old_nu as usize - 1] as usize;
        let i1 = self.units2indx[new_nu as usize - 1] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        if self.b_list[i1].next != 0 {
            let ptr = self.blist_remove(i1);
            self.units_cpy(ptr, old_ptr, new_nu);
            let nu0 = self.indx2units[i0] as u32;
            self.blist_insert(i0, old_ptr, nu0);
            ptr
        } else {
            self.split_block(old_ptr, i0, i1);
            old_ptr
        }
    }

    #[inline(always)]
    pub(crate) fn free_units(&mut self, ptr: u32, nu: u32) {
        let indx = self.units2indx[nu as usize - 1] as usize;
        let nu_aligned = self.indx2units[indx] as u32;
        self.blist_insert(indx, ptr, nu_aligned);
    }

    #[inline(always)]
    pub(crate) fn special_free_unit(&mut self, ptr: u32) {
        if ptr != self.units_start {
            self.blist_insert(0, ptr, 1);
        } else {
            self.set_blk_stamp(ptr, !0u32);
            self.units_start += UNIT_SIZE;
        }
    }

    #[inline(always)]
    pub(crate) fn move_units_up(&mut self, old_ptr: u32, nu: u32) -> u32 {
        let indx = self.units2indx[nu as usize - 1] as usize;
        if old_ptr > self.units_start + 16 * 1024 || old_ptr > self.b_list[indx].next {
            return old_ptr;
        }
        let ptr = self.blist_remove(indx);
        self.units_cpy(ptr, old_ptr, nu);
        let aligned_nu = self.indx2units[indx] as u32;
        if old_ptr != self.units_start {
            self.blist_insert(indx, old_ptr, aligned_nu);
        } else {
            self.units_start += Self::u2b(aligned_nu);
        }
        ptr
    }

    pub(crate) fn expand_text_area(&mut self) {
        let mut count = [0u32; N_INDEXES];
        let heap_limit = HEAP_ORIGIN + self.sub_alloc_size;
        while self.units_start < heap_limit && self.blk_stamp(self.units_start) == !0u32 {
            let nu = self.blk_nu(self.units_start);
            self.set_blk_stamp(self.units_start, 0);
            self.units_start += Self::u2b(nu);
            let idx = self.units2indx[nu as usize - 1] as usize;
            count[idx] += 1;
        }
        for (i, cnt) in count.iter_mut().enumerate() {
            if *cnt == 0 {
                continue;
            }
            let mut prev_off: Option<u32> = None;
            let mut cur = self.b_list[i].next;
            while *cnt != 0 && cur != 0 {
                let nxt = self.blk_next(cur);
                if self.blk_stamp(cur) == 0 {
                    match prev_off {
                        None => self.b_list[i].next = nxt,
                        Some(p) => self.set_blk_next(p, nxt),
                    }
                    self.b_list[i].stamp = self.b_list[i].stamp.wrapping_sub(1);
                    *cnt -= 1;
                } else {
                    prev_off = Some(cur);
                }
                cur = nxt;
            }
        }
    }
}
