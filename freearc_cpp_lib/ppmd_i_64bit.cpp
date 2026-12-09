// 64-bit-safe, thread-safe, 32-bit-offset port of Dmitry Shkarin's PPMd Variant I.1
// (exact bit-for-bit match with FreeArc's 32-bit Compression/PPMD/Model.cpp).
//
// All internal heap pointers are stored as 32-bit byte offsets from `heap_base`
// (0 == NULL, HeapStart == 12), guaranteeing exact 32-bit FreeArc struct sizes:
//   sizeof(STATE)       == 6
//   sizeof(PPM_CONTEXT) == 12 (== UNIT_SIZE)
//   sizeof(MEM_BLK)     == 12 (== UNIT_SIZE)

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace {

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t UINT;
typedef uint32_t DWORD;
typedef uint32_t OFF32;

enum {
    UNIT_SIZE   = 12,
    N1          = 4,
    N2          = 4,
    N3          = 4,
    N4          = (128 + 3 - 1 * N1 - 2 * N2 - 3 * N3) / 4,
    N_INDEXES   = N1 + N2 + N3 + N4,
    MAX_O       = 128,
    UP_FREQ     = 5,
    INT_BITS    = 7,
    PERIOD_BITS = 7,
    TOT_BITS    = INT_BITS + PERIOD_BITS,
    INTERVAL    = 1 << INT_BITS,
    BIN_SCALE   = 1 << TOT_BITS,
    MAX_FREQ    = 124,
    O_BOUND     = 9,
    RC_TOP      = 1u << 24,
    RC_BOT      = 1u << 15,
    HEAP_ORIGIN = 12u,
};

enum MR_METHOD { MRM_RESTART = 0, MRM_CUT_OFF = 1, MRM_FREEZE = 2 };

#pragma pack(push, 1)
struct SEE2_CONTEXT {
    WORD Summ;
    BYTE Shift;
    BYTE Count;
    void init(UINT init_val) {
        Shift = PERIOD_BITS - 4;
        Summ = (WORD)(init_val << Shift);
        Count = 7;
    }
    UINT getMean() {
        UINT ret = Summ >> Shift;
        Summ = (WORD)(Summ - ret);
        return ret + (ret == 0);
    }
    void update() {
        if (Shift < PERIOD_BITS && --Count == 0) {
            Summ = (WORD)(Summ + Summ);
            Count = (BYTE)(3u << Shift++);
        }
    }
};

struct STATE {
    BYTE Symbol;
    BYTE Freq;
    OFF32 Successor;
};

struct PPM_CONTEXT {
    BYTE NumStats;
    BYTE Flags;
    WORD SummFreq;
    OFF32 Stats;
    OFF32 Suffix;

    inline STATE& oneState() {
        return *reinterpret_cast<STATE*>(&SummFreq);
    }
    inline const STATE& oneState() const {
        return *reinterpret_cast<const STATE*>(&SummFreq);
    }
};

struct MEM_BLK {
    DWORD Stamp;
    OFF32 next;
    DWORD NU;
};
#pragma pack(pop)

static_assert(sizeof(STATE) == 6, "STATE must be 6 bytes");
static_assert(sizeof(PPM_CONTEXT) == 12, "PPM_CONTEXT must be 12 bytes");
static_assert(sizeof(MEM_BLK) == 12, "MEM_BLK must be 12 bytes");

struct BLK_HEAD {
    DWORD Stamp;
    OFF32 next;
};

typedef int (*ReadCb)(void* ctx, unsigned char* buf, int len);
typedef int (*WriteCb)(void* ctx, const unsigned char* buf, int len);

struct StreamIO {
    ReadCb read_cb;
    WriteCb write_cb;
    void* ctx;
    BYTE in_buf[65536];
    BYTE out_buf[65536];
    int in_pos;
    int in_len;
    int out_pos;
    int err;

    StreamIO(ReadCb r, WriteCb w, void* c)
        : read_cb(r), write_cb(w), ctx(c), in_pos(0), in_len(0), out_pos(0), err(0) {}

    inline int getc_in() {
        if (in_pos < in_len) {
            return in_buf[in_pos++];
        }
        if (err < 0) return -1;
        int n = read_cb(ctx, in_buf, (int)sizeof(in_buf));
        if (n < 0) {
            err = n;
            in_pos = in_len = 0;
            return -1;
        }
        if (n == 0) {
            in_pos = in_len = 0;
            return -1;
        }
        in_pos = 1;
        in_len = n;
        return in_buf[0];
    }

    inline void putc_out(BYTE b) {
        if (out_pos == (int)sizeof(out_buf)) {
            flush();
        }
        if (err >= 0) {
            out_buf[out_pos++] = b;
        }
    }

    void flush() {
        if (err >= 0 && out_pos > 0) {
            int r = write_cb(ctx, out_buf, out_pos);
            if (r < 0) err = r;
        }
        out_pos = 0;
    }
};

struct PpmdI1Decoder {
    BYTE Indx2Units[N_INDEXES];
    BYTE Units2Indx[128];
    BYTE NS2BSIndx[256];
    BYTE QTable[260];

    BYTE* heap;
    UINT sub_alloc_size;
    OFF32 pText;
    OFF32 UnitsStart;
    OFF32 LoUnit;
    OFF32 HiUnit;
    DWORD GlueCount;
    BLK_HEAD BList[N_INDEXES];

    SEE2_CONTEXT SEE2Cont[24][32];
    SEE2_CONTEXT DummySEE2Cont;
    WORD BinSumm[25][64];

    OFF32 MaxContext;
    OFF32 FoundState; // byte offset of a STATE inside heap (0 == NULL)

    int InitEsc;
    int OrderFall;
    int RunLength;
    int InitRL;
    int MaxOrder;
    int MRMethod;
    BYTE CharMask[256];
    BYTE NumMasked;
    BYTE PrevSuccess;
    BYTE EscCount;

    // Range decoder state (identical to Coder.hpp)
    DWORD low;
    DWORD code;
    DWORD range;
    DWORD sr_low;
    DWORD sr_high;
    DWORD sr_scale;

    StreamIO* io;

    inline BYTE* ptr_byte(OFF32 off) { return heap + off; }
    inline PPM_CONTEXT* ptr_ctx(OFF32 off) { return reinterpret_cast<PPM_CONTEXT*>(heap + off); }
    inline STATE* ptr_state(OFF32 off) { return reinterpret_cast<STATE*>(heap + off); }
    inline MEM_BLK* ptr_blk(OFF32 off) { return reinterpret_cast<MEM_BLK*>(heap + off); }

    inline OFF32 one_state_off(OFF32 ctx_off) const { return ctx_off + 2u; }

    static inline void swap_states(STATE& s1, STATE& s2) {
        STATE tmp = s1;
        s1 = s2;
        s2 = tmp;
    }

    PpmdI1Decoder() : heap(nullptr), sub_alloc_size(0), io(nullptr) {
        UINT i, k, m, step;
        for (i = 0, k = 1; i < N1; i++, k += 1) Indx2Units[i] = (BYTE)k;
        for (k++; i < N1 + N2; i++, k += 2) Indx2Units[i] = (BYTE)k;
        for (k++; i < N1 + N2 + N3; i++, k += 3) Indx2Units[i] = (BYTE)k;
        for (k++; i < N1 + N2 + N3 + N4; i++, k += 4) Indx2Units[i] = (BYTE)k;
        for (k = i = 0; k < 128; k++) {
            i += (Indx2Units[i] < k + 1);
            Units2Indx[k] = (BYTE)i;
        }
        NS2BSIndx[0] = 0;
        NS2BSIndx[1] = 2;
        memset(NS2BSIndx + 2, 4, 9);
        memset(NS2BSIndx + 11, 6, 256 - 11);
        for (i = 0; i < UP_FREQ; i++) QTable[i] = (BYTE)i;
        for (m = i = UP_FREQ, k = step = 1; i < 260; i++) {
            QTable[i] = (BYTE)m;
            if (!--k) {
                k = ++step;
                m++;
            }
        }
        DWORD sig = 0x84ACAF8Fu;
        memcpy(&DummySEE2Cont, &sig, sizeof(sig));
    }

    ~PpmdI1Decoder() {
        stop_sub_allocator();
    }

    bool start_sub_allocator(UINT size) {
        stop_sub_allocator();
        // Allocate extra HEAP_ORIGIN + 16 bytes so offset 0 is never valid and
        // `HiUnit` can safely be dereferenced at sentinel boundary.
        heap = (BYTE*)malloc((size_t)size + HEAP_ORIGIN + 16);
        if (!heap) return false;
        sub_alloc_size = size;
        return true;
    }

    void stop_sub_allocator() {
        if (heap) {
            free(heap);
            heap = nullptr;
            sub_alloc_size = 0;
        }
    }

    static inline UINT U2B(UINT nu) { return 12u * nu; }

    inline void blist_insert(UINT idx, OFF32 off, UINT nu) {
        MEM_BLK* p = ptr_blk(off);
        p->next = BList[idx].next;
        BList[idx].next = off;
        p->Stamp = ~0u;
        p->NU = nu;
        BList[idx].Stamp++;
    }

    inline OFF32 blist_remove(UINT idx) {
        OFF32 p = BList[idx].next;
        BList[idx].next = ptr_blk(p)->next;
        BList[idx].Stamp--;
        return p;
    }

    void init_sub_allocator() {
        memset(BList, 0, sizeof(BList));
        pText = HEAP_ORIGIN;
        HiUnit = HEAP_ORIGIN + sub_alloc_size;
        UINT diff = UNIT_SIZE * (sub_alloc_size / 8u / UNIT_SIZE * 7u);
        LoUnit = UnitsStart = HiUnit - diff;
        GlueCount = 0;
        // Zero sentinel byte at HiUnit so GlueFreeBlocks' `p1->Stamp == ~0u` stops cleanly.
        memset(heap + HiUnit, 0, 16);
    }

    DWORD get_used_memory() {
        DWORD ret = sub_alloc_size - (HiUnit - LoUnit) - (UnitsStart - pText);
        for (UINT i = 0; i < N_INDEXES; i++) {
            ret -= UNIT_SIZE * (DWORD)Indx2Units[i] * BList[i].Stamp;
        }
        return ret;
    }

    void split_block(OFF32 pv, UINT old_indx, UINT new_indx) {
        UINT udiff = Indx2Units[old_indx] - Indx2Units[new_indx];
        OFF32 p = pv + U2B(Indx2Units[new_indx]);
        UINT i = Units2Indx[udiff - 1];
        if (Indx2Units[i] != udiff) {
            UINT k = Indx2Units[--i];
            blist_insert(i, p, k);
            p += U2B(k);
            udiff -= k;
        }
        blist_insert(Units2Indx[udiff - 1], p, udiff);
    }

    void glue_free_blocks() {
        if (LoUnit != HiUnit) {
            *ptr_byte(LoUnit) = 0;
        }
        OFF32 head_next = 0;
        OFF32 tail = 0;
        for (UINT i = 0; i < N_INDEXES; i++) {
            while (BList[i].next != 0) {
                OFF32 p = blist_remove(i);
                MEM_BLK* pm = ptr_blk(p);
                if (!pm->NU) continue;
                for (;;) {
                    OFF32 p1_off = p + U2B(pm->NU);
                    if (p1_off >= HEAP_ORIGIN + sub_alloc_size) break;
                    MEM_BLK* p1 = ptr_blk(p1_off);
                    if (p1->Stamp != ~0u) break;
                    pm->NU += p1->NU;
                    p1->NU = 0;
                }
                pm->next = 0;
                if (head_next == 0) {
                    head_next = p;
                    tail = p;
                } else {
                    ptr_blk(tail)->next = p;
                    tail = p;
                }
            }
        }
        OFF32 cur = head_next;
        while (cur != 0) {
            MEM_BLK* pm = ptr_blk(cur);
            OFF32 nxt = pm->next;
            UINT sz = pm->NU;
            OFF32 p = cur;
            cur = nxt;
            if (!sz) continue;
            for (; sz > 128; sz -= 128, p += U2B(128)) {
                blist_insert(N_INDEXES - 1, p, 128);
            }
            UINT i = Units2Indx[sz - 1];
            if (Indx2Units[i] != sz) {
                UINT k = sz - Indx2Units[--i];
                blist_insert(k - 1, p + U2B(sz - k), k);
            }
            blist_insert(i, p, Indx2Units[i]);
        }
        GlueCount = 1u << 13;
    }

    OFF32 alloc_units_rare(UINT indx) {
        UINT i = indx;
        if (!GlueCount) {
            glue_free_blocks();
            if (BList[i].next != 0) return blist_remove(i);
        }
        do {
            if (++i == N_INDEXES) {
                GlueCount--;
                UINT bytes = U2B(Indx2Units[indx]);
                if (UnitsStart - pText > bytes) {
                    UnitsStart -= bytes;
                    return UnitsStart;
                }
                return 0;
            }
        } while (BList[i].next == 0);
        OFF32 ret = blist_remove(i);
        split_block(ret, i, indx);
        return ret;
    }

    inline OFF32 alloc_units(UINT nu) {
        UINT indx = Units2Indx[nu - 1];
        if (BList[indx].next != 0) return blist_remove(indx);
        OFF32 ret = LoUnit;
        LoUnit += U2B(Indx2Units[indx]);
        if (LoUnit <= HiUnit) return ret;
        LoUnit -= U2B(Indx2Units[indx]);
        return alloc_units_rare(indx);
    }

    inline OFF32 alloc_context() {
        if (HiUnit != LoUnit) {
            HiUnit -= UNIT_SIZE;
            return HiUnit;
        }
        if (BList[0].next != 0) return blist_remove(0);
        return alloc_units_rare(0);
    }

    inline void units_cpy(OFF32 dest, OFF32 src, UINT nu) {
        memcpy(heap + dest, heap + src, U2B(nu));
    }

    inline OFF32 expand_units(OFF32 old_ptr, UINT old_nu) {
        UINT i0 = Units2Indx[old_nu - 1];
        UINT i1 = Units2Indx[old_nu];
        if (i0 == i1) return old_ptr;
        OFF32 ptr = alloc_units(old_nu + 1);
        if (ptr) {
            units_cpy(ptr, old_ptr, old_nu);
            blist_insert(i0, old_ptr, old_nu);
        }
        return ptr;
    }

    inline OFF32 shrink_units(OFF32 old_ptr, UINT old_nu, UINT new_nu) {
        UINT i0 = Units2Indx[old_nu - 1];
        UINT i1 = Units2Indx[new_nu - 1];
        if (i0 == i1) return old_ptr;
        if (BList[i1].next != 0) {
            OFF32 ptr = blist_remove(i1);
            units_cpy(ptr, old_ptr, new_nu);
            blist_insert(i0, old_ptr, Indx2Units[i0]);
            return ptr;
        } else {
            split_block(old_ptr, i0, i1);
            return old_ptr;
        }
    }

    inline void free_units(OFF32 ptr, UINT nu) {
        UINT indx = Units2Indx[nu - 1];
        blist_insert(indx, ptr, Indx2Units[indx]);
    }

    inline void special_free_unit(OFF32 ptr) {
        if (ptr != UnitsStart) {
            blist_insert(0, ptr, 1);
        } else {
            ptr_blk(ptr)->Stamp = ~0u;
            UnitsStart += UNIT_SIZE;
        }
    }

    inline OFF32 move_units_up(OFF32 old_ptr, UINT nu) {
        UINT indx = Units2Indx[nu - 1];
        if (old_ptr > UnitsStart + 16 * 1024 || old_ptr > BList[indx].next) {
            return old_ptr;
        }
        OFF32 ptr = blist_remove(indx);
        units_cpy(ptr, old_ptr, nu);
        nu = Indx2Units[indx];
        if (old_ptr != UnitsStart) {
            blist_insert(indx, old_ptr, nu);
        } else {
            UnitsStart += U2B(nu);
        }
        return ptr;
    }

    void expand_text_area() {
        UINT count[N_INDEXES];
        memset(count, 0, sizeof(count));
        while (UnitsStart < HEAP_ORIGIN + sub_alloc_size && ptr_blk(UnitsStart)->Stamp == ~0u) {
            MEM_BLK* pm = ptr_blk(UnitsStart);
            UnitsStart += U2B(pm->NU);
            count[Units2Indx[pm->NU - 1]]++;
            pm->Stamp = 0;
        }
        for (UINT i = 0; i < N_INDEXES; i++) {
            if (count[i] == 0) continue;
            OFF32* prev_next = &BList[i].next;
            while (count[i] != 0 && *prev_next != 0) {
                MEM_BLK* cur = ptr_blk(*prev_next);
                if (cur->Stamp == 0) {
                    *prev_next = cur->next;
                    BList[i].Stamp--;
                    count[i]--;
                } else {
                    prev_next = &cur->next;
                }
            }
        }
    }

    // ---- Range coder (exact Coder.hpp) ----

    inline void ari_init_decoder() {
        low = code = 0;
        range = ~0u;
        for (UINT i = 0; i < 4; i++) {
            int c = io->getc_in();
            code = (code << 8) | (DWORD)(c < 0 ? 0 : c);
        }
    }

    inline void ari_dec_normalize() {
        while ((low ^ (low + range)) < RC_TOP ||
               (range < RC_BOT && ((range = (0u - low) & (RC_BOT - 1u)), 1))) {
            int c = io->getc_in();
            code = (code << 8) | (DWORD)(c < 0 ? 0 : c);
            range <<= 8;
            low <<= 8;
        }
    }

    inline UINT ari_get_current_count() {
        range /= sr_scale;
        return (code - low) / range;
    }

    inline UINT ari_get_current_shift_count(UINT shift) {
        range >>= shift;
        return (code - low) / range;
    }

    inline void ari_remove_subrange() {
        low += range * sr_low;
        range *= sr_high - sr_low;
    }

    // ---- PPMd-I.1 model (exact Model.cpp) ----

    void start_model_rare(int max_order, int mr_method) {
        memset(CharMask, 0, sizeof(CharMask));
        EscCount = 1;
        OrderFall = MaxOrder = max_order;
        MRMethod = mr_method;
        init_sub_allocator();
        RunLength = InitRL = -((MaxOrder < 12) ? MaxOrder : 12) - 1;
        MaxContext = alloc_context();
        PPM_CONTEXT* mc = ptr_ctx(MaxContext);
        mc->Suffix = 0;
        mc->NumStats = 255;
        mc->Flags = 0;
        mc->SummFreq = 255 + 2;
        mc->Stats = alloc_units(256 / 2);
        STATE* st = ptr_state(mc->Stats);
        PrevSuccess = 0;
        for (UINT i = 0; i < 256; i++) {
            st[i].Symbol = (BYTE)i;
            st[i].Freq = 1;
            st[i].Successor = 0;
        }
        static const WORD InitBinEsc[8] = {
            0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051
        };
        UINT i = 0;
        for (UINT m = 0; m < 25; m++) {
            while (QTable[i] == m) i++;
            for (UINT k = 0; k < 8; k++) {
                BinSumm[m][k] = (WORD)(BIN_SCALE - InitBinEsc[k] / (i + 1));
            }
            for (UINT k = 8; k < 64; k += 8) {
                memcpy(BinSumm[m] + k, BinSumm[m], 8 * sizeof(WORD));
            }
        }
        i = 0;
        for (UINT m = 0; m < 24; m++) {
            while (QTable[i + 3] == m + 3) i++;
            SEE2Cont[m][0].init(2 * i + 5);
            for (UINT k = 1; k < 32; k++) {
                SEE2Cont[m][k] = SEE2Cont[m][0];
            }
        }
    }

    void ctx_refresh(OFF32 ctx_off, int old_nu, int scale) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        int i = ctx->NumStats;
        ctx->Stats = shrink_units(ctx->Stats, old_nu, (i + 2) >> 1);
        STATE* p = ptr_state(ctx->Stats);
        ctx->Flags = (BYTE)((ctx->Flags & (0x10 + 0x04 * scale)) + 0x08 * (p->Symbol >= 0x40));
        int esc_freq = ctx->SummFreq - p->Freq;
        p->Freq = (BYTE)((p->Freq + scale) >> scale);
        ctx->SummFreq = p->Freq;
        do {
            p++;
            esc_freq -= p->Freq;
            p->Freq = (BYTE)((p->Freq + scale) >> scale);
            ctx->SummFreq = (WORD)(ctx->SummFreq + p->Freq);
            ctx->Flags |= (BYTE)(0x08 * (p->Symbol >= 0x40));
        } while (--i);
        ctx->SummFreq = (WORD)(ctx->SummFreq + ((esc_freq + scale) >> scale));
    }

    OFF32 ctx_cut_off(OFF32 ctx_off, int order) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        if (!ctx->NumStats) {
            STATE* p = &ctx->oneState();
            if (p->Successor >= UnitsStart) {
                if (order < MaxOrder) {
                    p->Successor = ctx_cut_off(p->Successor, order + 1);
                } else {
                    p->Successor = 0;
                }
                if (!p->Successor && order > O_BOUND) {
                    special_free_unit(ctx_off);
                    return 0;
                }
                return ctx_off;
            } else {
                special_free_unit(ctx_off);
                return 0;
            }
        }
        int tmp = (ctx->NumStats + 2) >> 1;
        ctx->Stats = move_units_up(ctx->Stats, tmp);
        int i = ctx->NumStats;
        STATE* stats = ptr_state(ctx->Stats);
        for (int idx = i; idx >= 0; idx--) {
            STATE* p = &stats[idx];
            if (p->Successor < UnitsStart) {
                p->Successor = 0;
                swap_states(*p, stats[i--]);
            } else if (order < MaxOrder) {
                OFF32 new_succ = ctx_cut_off(p->Successor, order + 1);
                // Re-fetch stats pointer (heap base doesn't change, only offsets inside heap)
                p->Successor = new_succ;
            } else {
                p->Successor = 0;
            }
        }
        if (i != ctx->NumStats && order) {
            ctx->NumStats = (BYTE)i;
            if (i < 0) {
                free_units(ctx->Stats, tmp);
                special_free_unit(ctx_off);
                return 0;
            } else if (i == 0) {
                STATE first = stats[0];
                ctx->Flags = (BYTE)((ctx->Flags & 0x10) + 0x08 * (first.Symbol >= 0x40));
                ctx->oneState() = first;
                free_units(ctx->Stats, tmp);
                ctx->oneState().Freq = (BYTE)((ctx->oneState().Freq + 11) >> 3);
            } else {
                ctx_refresh(ctx_off, tmp, ctx->SummFreq > 16 * i);
            }
        }
        return ctx_off;
    }

    OFF32 ctx_remove_bin_conts(OFF32 ctx_off, int order) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        if (!ctx->NumStats) {
            STATE* p = &ctx->oneState();
            if (p->Successor >= UnitsStart && order < MaxOrder) {
                p->Successor = ctx_remove_bin_conts(p->Successor, order + 1);
            } else {
                p->Successor = 0;
            }
            PPM_CONTEXT* suf = ptr_ctx(ctx->Suffix);
            if (!p->Successor && (!suf->NumStats || suf->Flags == 0xFF)) {
                free_units(ctx_off, 1);
                return 0;
            }
            return ctx_off;
        }
        STATE* stats = ptr_state(ctx->Stats);
        for (int idx = ctx->NumStats; idx >= 0; idx--) {
            if (stats[idx].Successor >= UnitsStart && order < MaxOrder) {
                stats[idx].Successor = ctx_remove_bin_conts(stats[idx].Successor, order + 1);
            } else {
                stats[idx].Successor = 0;
            }
        }
        return ctx_off;
    }

    void restore_model_rare(OFF32 pc1, OFF32 min_ctx, OFF32 f_succ) {
        OFF32 pc_off = MaxContext;
        pText = HEAP_ORIGIN;
        while (pc_off != pc1) {
            PPM_CONTEXT* pc = ptr_ctx(pc_off);
            if (--(pc->NumStats) == 0) {
                STATE first = *ptr_state(pc->Stats);
                pc->Flags = (BYTE)((pc->Flags & 0x10) + 0x08 * (first.Symbol >= 0x40));
                OFF32 old_stats = pc->Stats;
                pc->oneState() = first;
                special_free_unit(old_stats);
                pc->oneState().Freq = (BYTE)((pc->oneState().Freq + 11) >> 3);
            } else {
                ctx_refresh(pc_off, (pc->NumStats + 3) >> 1, 0);
            }
            pc_off = pc->Suffix;
        }
        while (pc_off != min_ctx) {
            PPM_CONTEXT* pc = ptr_ctx(pc_off);
            if (!pc->NumStats) {
                pc->oneState().Freq = (BYTE)(pc->oneState().Freq - (pc->oneState().Freq >> 1));
            } else {
                pc->SummFreq = (WORD)(pc->SummFreq + 4);
                if (pc->SummFreq > 128 + 4 * pc->NumStats) {
                    ctx_refresh(pc_off, (pc->NumStats + 2) >> 1, 1);
                }
            }
            pc_off = pc->Suffix;
        }
        if (MRMethod > MRM_FREEZE) {
            MaxContext = f_succ;
            GlueCount += !(BList[1].Stamp & 1);
        } else if (MRMethod == MRM_FREEZE) {
            while (ptr_ctx(MaxContext)->Suffix) {
                MaxContext = ptr_ctx(MaxContext)->Suffix;
            }
            ctx_remove_bin_conts(MaxContext, 0);
            MRMethod = MRMethod + 1;
            GlueCount = 0;
            OrderFall = MaxOrder;
        } else if (MRMethod == MRM_RESTART || get_used_memory() < (sub_alloc_size >> 1)) {
            start_model_rare(MaxOrder, MRMethod);
            EscCount = 0;
        } else {
            while (ptr_ctx(MaxContext)->Suffix) {
                MaxContext = ptr_ctx(MaxContext)->Suffix;
            }
            do {
                ctx_cut_off(MaxContext, 0);
                expand_text_area();
            } while (get_used_memory() > 3 * (sub_alloc_size >> 2));
            GlueCount = 0;
            OrderFall = MaxOrder;
        }
    }

    void ctx_rescale(OFF32 ctx_off) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        UINT i = ctx->NumStats;
        STATE* stats = ptr_state(ctx->Stats);
        STATE* p = ptr_state(FoundState);
        for (; p != stats; p--) {
            swap_states(p[0], p[-1]);
        }
        p->Freq = (BYTE)(p->Freq + 4);
        ctx->SummFreq = (WORD)(ctx->SummFreq + 4);
        UINT esc_freq = ctx->SummFreq - p->Freq;
        UINT adder = (OrderFall != 0 || MRMethod > MRM_FREEZE) ? 1u : 0u;
        p->Freq = (BYTE)((p->Freq + adder) >> 1);
        ctx->SummFreq = p->Freq;
        do {
            p++;
            esc_freq -= p->Freq;
            p->Freq = (BYTE)((p->Freq + adder) >> 1);
            ctx->SummFreq = (WORD)(ctx->SummFreq + p->Freq);
            if (p[0].Freq > p[-1].Freq) {
                STATE tmp = *p;
                STATE* p1 = p;
                do {
                    p1[0] = p1[-1];
                    p1--;
                } while (tmp.Freq > p1[-1].Freq);
                *p1 = tmp;
            }
        } while (--i);
        if (p->Freq == 0) {
            do {
                i++;
            } while ((--p)->Freq == 0);
            esc_freq += i;
            UINT old_nu = (ctx->NumStats + 2) >> 1;
            ctx->NumStats = (BYTE)(ctx->NumStats - i);
            if (ctx->NumStats == 0) {
                STATE tmp = stats[0];
                tmp.Freq = (BYTE)((2 * tmp.Freq + esc_freq - 1) / esc_freq);
                if (tmp.Freq > MAX_FREQ / 3) tmp.Freq = MAX_FREQ / 3;
                free_units(ctx->Stats, old_nu);
                ctx->oneState() = tmp;
                ctx->Flags = (BYTE)((ctx->Flags & 0x10) + 0x08 * (tmp.Symbol >= 0x40));
                FoundState = one_state_off(ctx_off);
                return;
            }
            ctx->Stats = shrink_units(ctx->Stats, old_nu, (ctx->NumStats + 2) >> 1);
            ctx->Flags &= (BYTE)~0x08;
            i = ctx->NumStats;
            p = ptr_state(ctx->Stats);
            ctx->Flags |= (BYTE)(0x08 * (p->Symbol >= 0x40));
            do {
                p++;
                ctx->Flags |= (BYTE)(0x08 * (p->Symbol >= 0x40));
            } while (--i);
        }
        esc_freq -= esc_freq >> 1;
        ctx->SummFreq = (WORD)(ctx->SummFreq + esc_freq);
        ctx->Flags |= 0x04;
        FoundState = ctx->Stats;
    }

    OFF32 create_successors(bool skip, OFF32 p_off, OFF32 pc_off) {
        OFF32 up_branch = ptr_state(FoundState)->Successor;
        OFF32 ps[MAX_O];
        int pps = 0;
        BYTE sym = ptr_state(FoundState)->Symbol;

        if (!skip) {
            ps[pps++] = FoundState;
            if (!ptr_ctx(pc_off)->Suffix) goto NO_LOOP;
        }
        if (p_off) {
            pc_off = ptr_ctx(pc_off)->Suffix;
            goto LOOP_ENTRY;
        }
        do {
            pc_off = ptr_ctx(pc_off)->Suffix;
            PPM_CONTEXT* pc = ptr_ctx(pc_off);
            if (pc->NumStats) {
                p_off = pc->Stats;
                if (ptr_state(p_off)->Symbol != sym) {
                    do {
                        p_off += sizeof(STATE);
                    } while (ptr_state(p_off)->Symbol != sym);
                }
                BYTE inc = (ptr_state(p_off)->Freq < MAX_FREQ - 9) ? 1 : 0;
                ptr_state(p_off)->Freq = (BYTE)(ptr_state(p_off)->Freq + inc);
                pc->SummFreq = (WORD)(pc->SummFreq + inc);
            } else {
                p_off = one_state_off(pc_off);
                STATE* st = ptr_state(p_off);
                st->Freq = (BYTE)(st->Freq + ((!ptr_ctx(pc->Suffix)->NumStats) & (st->Freq < 24)));
            }
        LOOP_ENTRY:
            if (ptr_state(p_off)->Successor != up_branch) {
                pc_off = ptr_state(p_off)->Successor;
                break;
            }
            ps[pps++] = p_off;
        } while (ptr_ctx(pc_off)->Suffix);

    NO_LOOP:
        if (pps == 0) return pc_off;
        PPM_CONTEXT ct;
        memset(&ct, 0, sizeof(ct));
        ct.NumStats = 0;
        ct.Flags = (BYTE)(0x10 * (sym >= 0x40));
        sym = *ptr_byte(up_branch);
        ct.oneState().Symbol = sym;
        ct.oneState().Successor = up_branch + 1;
        ct.Flags |= (BYTE)(0x08 * (sym >= 0x40));
        PPM_CONTEXT* pc = ptr_ctx(pc_off);
        if (pc->NumStats) {
            p_off = pc->Stats;
            if (ptr_state(p_off)->Symbol != sym) {
                do {
                    p_off += sizeof(STATE);
                } while (ptr_state(p_off)->Symbol != sym);
            }
            UINT cf = ptr_state(p_off)->Freq - 1;
            UINT s0 = pc->SummFreq - pc->NumStats - cf;
            ct.oneState().Freq = (BYTE)(1 + ((2 * cf <= s0) ? (5 * cf > s0) : ((cf + 2 * s0 - 3) / s0)));
        } else {
            ct.oneState().Freq = pc->oneState().Freq;
        }
        do {
            OFF32 pc1_off = alloc_context();
            if (!pc1_off) return 0;
            PPM_CONTEXT* pc1 = ptr_ctx(pc1_off);
            *pc1 = ct;
            pc1->Suffix = pc_off;
            pc_off = pc1_off;
            ptr_state(ps[--pps])->Successor = pc1_off;
        } while (pps > 0);
        return pc_off;
    }

    OFF32 reduce_order(OFF32 p_off, OFF32 pc_off) {
        OFF32 ps[MAX_O];
        int pps = 0;
        OFF32 pc1 = pc_off;
        OFF32 up_branch = pText;
        BYTE sym = ptr_state(FoundState)->Symbol;
        ps[pps++] = FoundState;
        ptr_state(FoundState)->Successor = up_branch;
        OrderFall++;
        if (p_off) {
            pc_off = ptr_ctx(pc_off)->Suffix;
            goto LOOP_ENTRY;
        }
        for (;;) {
            if (!ptr_ctx(pc_off)->Suffix) {
                if (MRMethod > MRM_FREEZE) {
                FROZEN:
                    while (pps > 0) {
                        ptr_state(ps[--pps])->Successor = pc_off;
                    }
                    pText = HEAP_ORIGIN + 1;
                    OrderFall = 1;
                }
                return pc_off;
            }
            pc_off = ptr_ctx(pc_off)->Suffix;
            PPM_CONTEXT* pc = ptr_ctx(pc_off);
            if (pc->NumStats) {
                p_off = pc->Stats;
                if (ptr_state(p_off)->Symbol != sym) {
                    do {
                        p_off += sizeof(STATE);
                    } while (ptr_state(p_off)->Symbol != sym);
                }
                BYTE inc = (BYTE)(2 * (ptr_state(p_off)->Freq < MAX_FREQ - 9));
                ptr_state(p_off)->Freq = (BYTE)(ptr_state(p_off)->Freq + inc);
                pc->SummFreq = (WORD)(pc->SummFreq + inc);
            } else {
                p_off = one_state_off(pc_off);
                STATE* st = ptr_state(p_off);
                st->Freq = (BYTE)(st->Freq + (st->Freq < 32));
            }
        LOOP_ENTRY:
            if (ptr_state(p_off)->Successor) break;
            ps[pps++] = p_off;
            ptr_state(p_off)->Successor = up_branch;
            OrderFall++;
        }
        if (MRMethod > MRM_FREEZE) {
            pc_off = ptr_state(p_off)->Successor;
            goto FROZEN;
        } else if (ptr_state(p_off)->Successor <= up_branch) {
            OFF32 saved_fs = FoundState;
            FoundState = p_off;
            ptr_state(p_off)->Successor = create_successors(false, 0, pc_off);
            FoundState = saved_fs;
        }
        if (OrderFall == 1 && pc1 == MaxContext) {
            ptr_state(FoundState)->Successor = ptr_state(p_off)->Successor;
            pText--;
        }
        return ptr_state(p_off)->Successor;
    }

    void update_model(OFF32 min_ctx) {
        OFF32 p_off = 0;
        OFF32 pc1 = MaxContext;
        UINT f_freq = ptr_state(FoundState)->Freq;
        BYTE f_sym = ptr_state(FoundState)->Symbol;
        OFF32 f_succ = ptr_state(FoundState)->Successor;
        OFF32 pc_off = ptr_ctx(min_ctx)->Suffix;

        if (f_freq < MAX_FREQ / 4 && pc_off) {
            PPM_CONTEXT* pc = ptr_ctx(pc_off);
            if (pc->NumStats) {
                p_off = pc->Stats;
                if (ptr_state(p_off)->Symbol != f_sym) {
                    do {
                        p_off += sizeof(STATE);
                    } while (ptr_state(p_off)->Symbol != f_sym);
                    STATE* cur = ptr_state(p_off);
                    if (cur[0].Freq >= cur[-1].Freq) {
                        swap_states(cur[0], cur[-1]);
                        p_off -= sizeof(STATE);
                    }
                }
                UINT cf = 2 * (ptr_state(p_off)->Freq < MAX_FREQ - 9);
                ptr_state(p_off)->Freq = (BYTE)(ptr_state(p_off)->Freq + cf);
                pc->SummFreq = (WORD)(pc->SummFreq + cf);
            } else {
                p_off = one_state_off(pc_off);
                STATE* st = ptr_state(p_off);
                st->Freq = (BYTE)(st->Freq + (st->Freq < 32));
            }
        }

        if (!OrderFall && f_succ) {
            OFF32 ns = create_successors(true, p_off, min_ctx);
            ptr_state(FoundState)->Successor = ns;
            if (!ns) {
                restore_model_rare(pc1, min_ctx, f_succ);
                return;
            }
            MaxContext = ns;
            return;
        }

        *ptr_byte(pText++) = f_sym;
        OFF32 successor = pText;
        if (pText >= UnitsStart) {
            restore_model_rare(pc1, min_ctx, f_succ);
            return;
        }
        if (f_succ) {
            if (f_succ < UnitsStart) {
                f_succ = create_successors(false, p_off, min_ctx);
            }
        } else {
            f_succ = reduce_order(p_off, min_ctx);
        }
        if (!f_succ) {
            restore_model_rare(pc1, min_ctx, f_succ);
            return;
        }
        if (!--OrderFall) {
            successor = f_succ;
            pText -= (MaxContext != min_ctx) ? 1u : 0u;
        } else if (MRMethod > MRM_FREEZE) {
            successor = f_succ;
            pText = HEAP_ORIGIN;
            OrderFall = 0;
        }

        UINT ns = ptr_ctx(min_ctx)->NumStats;
        UINT s0 = ptr_ctx(min_ctx)->SummFreq - ns - f_freq;
        BYTE flag = (BYTE)(0x08 * (f_sym >= 0x40));

        while (pc1 != min_ctx) {
            PPM_CONTEXT* ctx1 = ptr_ctx(pc1);
            UINT ns1 = ctx1->NumStats;
            if (ns1 != 0) {
                if ((ns1 & 1) != 0) {
                    OFF32 np = expand_units(ctx1->Stats, (ns1 + 1) >> 1);
                    if (!np) {
                        restore_model_rare(pc1, min_ctx, f_succ);
                        return;
                    }
                    ctx1->Stats = np;
                }
                ctx1->SummFreq = (WORD)(ctx1->SummFreq + (3 * ns1 + 1 < ns));
            } else {
                OFF32 np = alloc_units(1);
                if (!np) {
                    restore_model_rare(pc1, min_ctx, f_succ);
                    return;
                }
                *ptr_state(np) = ctx1->oneState();
                ctx1->Stats = np;
                STATE* p0 = ptr_state(np);
                if (p0->Freq < MAX_FREQ / 4 - 1) {
                    p0->Freq = (BYTE)(p0->Freq + p0->Freq);
                } else {
                    p0->Freq = MAX_FREQ - 4;
                }
                ctx1->SummFreq = (WORD)(p0->Freq + InitEsc + (ns > 2));
            }
            UINT cf = 2 * f_freq * (ctx1->SummFreq + 6);
            UINT sf = s0 + ctx1->SummFreq;
            if (cf < 6 * sf) {
                cf = 1 + (cf > sf) + (cf >= 4 * sf);
                ctx1->SummFreq = (WORD)(ctx1->SummFreq + 4);
            } else {
                cf = 4 + (cf > 9 * sf) + (cf > 12 * sf) + (cf > 15 * sf);
                ctx1->SummFreq = (WORD)(ctx1->SummFreq + cf);
            }
            ctx1->NumStats = (BYTE)(ctx1->NumStats + 1);
            STATE* added = ptr_state(ctx1->Stats) + ctx1->NumStats;
            added->Successor = successor;
            added->Symbol = f_sym;
            added->Freq = (BYTE)cf;
            ctx1->Flags |= flag;
            pc1 = ctx1->Suffix;
        }
        MaxContext = f_succ;
    }

    static inline UINT get_mean(UINT summ, UINT shift, UINT round) {
        return (summ + (1u << (shift - round))) >> shift;
    }

    inline void decode_bin_symbol(OFF32 ctx_off) {
        static const BYTE ExpEscape[16] = {
            25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2
        };
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        BYTE indx = (BYTE)(NS2BSIndx[ptr_ctx(ctx->Suffix)->NumStats] + PrevSuccess + ctx->Flags);
        STATE& rs = ctx->oneState();
        WORD& bs = BinSumm[QTable[rs.Freq - 1]][indx + (((UINT)RunLength >> 26) & 0x20)];
        if (ari_get_current_shift_count(TOT_BITS) < bs) {
            FoundState = one_state_off(ctx_off);
            rs.Freq = (BYTE)(rs.Freq + (rs.Freq < 196));
            sr_low = 0;
            sr_high = bs;
            bs = (WORD)(bs + INTERVAL - get_mean(bs, PERIOD_BITS, 2));
            PrevSuccess = 1;
            RunLength++;
        } else {
            sr_low = bs;
            bs = (WORD)(bs - get_mean(bs, PERIOD_BITS, 2));
            sr_high = BIN_SCALE;
            InitEsc = ExpEscape[bs >> 10];
            CharMask[rs.Symbol] = EscCount;
            NumMasked = PrevSuccess = 0;
            FoundState = 0;
        }
    }

    inline void update1(OFF32 ctx_off, OFF32 st_off) {
        FoundState = st_off;
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        STATE* p = ptr_state(st_off);
        p->Freq = (BYTE)(p->Freq + 4);
        ctx->SummFreq = (WORD)(ctx->SummFreq + 4);
        if (p[0].Freq > p[-1].Freq) {
            swap_states(p[0], p[-1]);
            FoundState = st_off - (OFF32)sizeof(STATE);
            if (p[-1].Freq > MAX_FREQ) {
                ctx_rescale(ctx_off);
            }
        }
    }

    inline void decode_symbol1(OFF32 ctx_off) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        OFF32 p_off = ctx->Stats;
        STATE* p = ptr_state(p_off);
        UINT hi_cnt = p->Freq;
        sr_scale = ctx->SummFreq;
        UINT count = ari_get_current_count();
        if (count < hi_cnt) {
            PrevSuccess = (BYTE)(2 * hi_cnt >= sr_scale);
            sr_high = hi_cnt;
            FoundState = p_off;
            hi_cnt += 4;
            p->Freq = (BYTE)hi_cnt;
            ctx->SummFreq = (WORD)(ctx->SummFreq + 4);
            RunLength += PrevSuccess;
            if (hi_cnt > MAX_FREQ) {
                ctx_rescale(ctx_off);
            }
            sr_low = 0;
            return;
        }
        UINT i = ctx->NumStats;
        PrevSuccess = 0;
        for (;;) {
            p_off += sizeof(STATE);
            p++;
            hi_cnt += p->Freq;
            if (hi_cnt > count) break;
            if (--i == 0) {
                sr_low = hi_cnt;
                CharMask[p->Symbol] = EscCount;
                i = NumMasked = ctx->NumStats;
                FoundState = 0;
                do {
                    p--;
                    CharMask[p->Symbol] = EscCount;
                } while (--i);
                sr_high = sr_scale;
                return;
            }
        }
        sr_high = hi_cnt;
        sr_low = hi_cnt - p->Freq;
        update1(ctx_off, p_off);
    }

    inline void update2(OFF32 ctx_off, OFF32 st_off) {
        FoundState = st_off;
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        STATE* p = ptr_state(st_off);
        p->Freq = (BYTE)(p->Freq + 4);
        ctx->SummFreq = (WORD)(ctx->SummFreq + 4);
        if (p->Freq > MAX_FREQ) {
            ctx_rescale(ctx_off);
        }
        EscCount++;
        RunLength = InitRL;
    }

    inline SEE2_CONTEXT* make_esc_freq2(OFF32 ctx_off) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        if (ctx->NumStats != 0xFF) {
            UINT t = ptr_ctx(ctx->Suffix)->NumStats;
            SEE2_CONTEXT* psee2c =
                SEE2Cont[QTable[ctx->NumStats + 2] - 3] +
                (ctx->SummFreq > 11 * (ctx->NumStats + 1));
            psee2c += 2 * (2 * ctx->NumStats < t + NumMasked) + ctx->Flags;
            sr_scale = psee2c->getMean();
            return psee2c;
        } else {
            sr_scale = 1;
            return &DummySEE2Cont;
        }
    }

    inline void decode_symbol2(OFF32 ctx_off) {
        PPM_CONTEXT* ctx = ptr_ctx(ctx_off);
        SEE2_CONTEXT* psee2c = make_esc_freq2(ctx_off);
        OFF32 ps[256];
        int pps = 0;
        UINT hi_cnt = 0;
        UINT i = ctx->NumStats - NumMasked;
        OFF32 p_off = ctx->Stats - (OFF32)sizeof(STATE);
        do {
            BYTE sym;
            do {
                p_off += sizeof(STATE);
                sym = ptr_state(p_off)->Symbol;
            } while (CharMask[sym] == EscCount);
            hi_cnt += ptr_state(p_off)->Freq;
            ps[pps++] = p_off;
        } while (--i);
        sr_scale += hi_cnt;
        UINT count = ari_get_current_count();
        int idx = 0;
        if (count < hi_cnt) {
            hi_cnt = 0;
            for (;;) {
                UINT f = ptr_state(ps[idx])->Freq;
                hi_cnt += f;
                if (hi_cnt > count) {
                    sr_high = hi_cnt;
                    sr_low = hi_cnt - f;
                    break;
                }
                idx++;
            }
            psee2c->update();
            update2(ctx_off, ps[idx]);
        } else {
            sr_low = hi_cnt;
            sr_high = sr_scale;
            i = ctx->NumStats - NumMasked;
            NumMasked = ctx->NumStats;
            for (UINT k = 0; k < i; k++) {
                CharMask[ptr_state(ps[k])->Symbol] = EscCount;
            }
            psee2c->Summ = (WORD)(psee2c->Summ + sr_scale);
        }
    }

    int decode_file(int max_order, int mr_method, StreamIO* stream) {
        io = stream;
        ari_init_decoder();
        start_model_rare(max_order, mr_method);
        OFF32 heap_end = HEAP_ORIGIN + sub_alloc_size;
        OFF32 min_ctx = MaxContext;
        BYTE ns = ptr_ctx(min_ctx)->NumStats;
        for (;;) {
            if (!min_ctx || min_ctx < UnitsStart || min_ctx >= heap_end) {
                break;
            }
            if (ns) {
                decode_symbol1(min_ctx);
            } else {
                decode_bin_symbol(min_ctx);
            }
            ari_remove_subrange();
            while (!FoundState) {
                ari_dec_normalize();
                do {
                    OrderFall++;
                    min_ctx = ptr_ctx(min_ctx)->Suffix;
                    if (!min_ctx) {
                        io->flush();
                        return io->err;
                    }
                } while (ptr_ctx(min_ctx)->NumStats == NumMasked);
                decode_symbol2(min_ctx);
                ari_remove_subrange();
            }
            io->putc_out(ptr_state(FoundState)->Symbol);
            OFF32 succ = ptr_state(FoundState)->Successor;
            if (!OrderFall && succ >= UnitsStart) {
                MaxContext = succ;
            } else {
                update_model(min_ctx);
                if (EscCount == 0) {
                    EscCount = 1;
                    memset(CharMask, 0, sizeof(CharMask));
                }
            }
            min_ctx = MaxContext;
            if (!min_ctx || min_ctx < UnitsStart || min_ctx >= heap_end) {
                break;
            }
            ns = ptr_ctx(min_ctx)->NumStats;
            ari_dec_normalize();
            if (io->err < 0) {
                return io->err;
            }
        }
        io->flush();
        return io->err;
    }
};

} // namespace

extern "C" int freearc_ppmd_i_decompress(
    int order,
    unsigned int mem_bytes,
    int mr_method,
    ReadCb read_cb,
    WriteCb write_cb,
    void* ctx
) {
    if (order < 2 || order > MAX_O || mem_bytes < 2048) {
        return -1;
    }
    PpmdI1Decoder* dec = new PpmdI1Decoder();
    if (!dec) return -2;
    if (!dec->start_sub_allocator(mem_bytes)) {
        delete dec;
        return -3;
    }
    StreamIO* sio = new StreamIO(read_cb, write_cb, ctx);
    if (!sio) {
        delete dec;
        return -2;
    }
    int rc = dec->decode_file(order, mr_method, sio);
    delete sio;
    delete dec;
    return rc;
}
