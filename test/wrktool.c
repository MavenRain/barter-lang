/* S14b3 U2 (D-4): crypto-free WRK preprocessing host driver.
 * Includes ONLY libc and src/barterd/wasm_interp.h (no crypto or front headers).
 * Instantiates build/wrk.wasm fresh per call (byte parity with barterd call).
 */
#include "barterd/wasm_interp.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  WRK_SEED_OFF = 192u,
  WRK_IN_OFF = 256u,
  WRK_WIDE_OFF = 524552u,
  WRK_BUF_MAX = 65536u,
  WRK_SEGS_MAX = 64u,
  WRK_DEST_SELF = 0xfffffffeu,
  WRK_DEST_ALL = 0xffffffffu,
  WRK_SLOT_U = 1u,
  WRK_SLOT_T = 2u,
  WRK_SLOT_CH = 3u,
  WRK_SLOT_Q = 4u,
  WRK_SLOT_CK = 5u,
  WRK_SLOT_CM = 6u,
  WRK_SLOT_OP = 7u,
  WRK_SLOT_OB = 8u,
  WRK_SLOT_D = 9u,
  WRK_SLOT_UB = 10u,
  WRK_SLOT_WB = 11u,
  WRK_SLOT_ZS = 12u,
  WRK_SLOT_GS = 13u,
  WRK_SLOT_GC = 14u,
  WRK_SLOT_ON = 15u,
  WRK_SLOT_ATT = 16u
};

typedef struct {
  uint32_t dest;
  uint32_t slot;
  uint32_t len;
  const uint32_t *data;
} WrkSeg;

typedef struct {
  int active;
  int auto_u;
  uint32_t party;
  char step[16];
  char slot[16];
  uint32_t word_idx;
  uint32_t bit_idx;
  int injected;
  int rejected;
} FaultSpec;

static unsigned char *read_file_all(const char *fpath, size_t *len_out) {
  FILE *fp = fopen(fpath, "rb");
  long sz;
  unsigned char *buf;
  size_t got;
  if (fp == NULL)
    return NULL;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return NULL;
  }
  sz = ftell(fp);
  if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return NULL;
  }
  buf = (unsigned char *)malloc((size_t)sz + 1u);
  if (buf == NULL) {
    fclose(fp);
    return NULL;
  }
  got = sz > 0 ? fread(buf, 1u, (size_t)sz, fp) : 0u;
  fclose(fp);
  if (got != (size_t)sz) {
    free(buf);
    return NULL;
  }
  *len_out = (size_t)sz;
  return buf;
}

static int wrk_call(WasmModule *mod, const char *entry,
                    const uint32_t seed[8], const uint32_t *in_w, size_t in_len,
                    uint32_t *out_w, size_t out_cap, size_t *out_len,
                    uint32_t *rej_code, uint64_t *steps_acc) {
  WasmInstance *inst = NULL;
  WasmStats st;
  uint32_t fidx = 0u, pc = 0u, rc = 0u;
  uint64_t seed64[8];
  uint64_t *in64 = NULL;
  uint64_t *out64 = NULL;
  uint64_t ret = 0u, wcount = 0u, out0 = 0u;
  char eb[256];
  WasmErr err;
  size_t i;

  *out_len = 0u;
  *rej_code = 0u;
  if (in_len > WRK_BUF_MAX) {
    fprintf(stderr, "wrktool: %s input len %zu > %u\n", entry, in_len, WRK_BUF_MAX);
    return -1;
  }
  if (!wasm_find_export_func(mod, entry, &fidx, &pc, &rc) || pc != 0u || rc != 1u) {
    fprintf(stderr, "wrktool: export %s not found or bad signature\n", entry);
    return -1;
  }
  err = wasm_instance_new(mod, &inst);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: instance_new failed: %s\n", wasm_err_str(err));
    return -1;
  }
  wasm_mem_zero(inst);
  for (i = 0u; i < 8u; i++)
    seed64[i] = (uint64_t)seed[i];
  err = wasm_mem_write_u64s(inst, WRK_SEED_OFF, seed64, 8u);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: seed write failed: %s\n", wasm_err_str(err));
    wasm_instance_free(inst);
    return -1;
  }
  in64 = (uint64_t *)malloc((in_len + 1u) * sizeof(uint64_t));
  if (in64 == NULL) {
    fprintf(stderr, "wrktool: oom\n");
    wasm_instance_free(inst);
    return -1;
  }
  in64[0] = (uint64_t)in_len;
  for (i = 0u; i < in_len; i++)
    in64[i + 1u] = (uint64_t)in_w[i];
  err = wasm_mem_write_u64s(inst, WRK_IN_OFF, in64, in_len + 1u);
  free(in64);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: input write failed: %s\n", wasm_err_str(err));
    wasm_instance_free(inst);
    return -1;
  }
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  err = wasm_call(inst, fidx, NULL, 0u, WASM_STEP_LIMIT_DEFAULT, &ret, &st, eb, sizeof eb);
  if (steps_acc != NULL)
    *steps_acc += st.steps;
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: call %s failed: %s (%s)\n", entry, wasm_err_str(err), eb);
    wasm_instance_free(inst);
    return -1;
  }
  if (ret == 0u) {
    err = wasm_mem_read_u64s(inst, 0u, &out0, 1u);
    if (err == WASM_OK)
      err = wasm_mem_read_u64s(inst, WRK_WIDE_OFF, &wcount, 1u);
    if (err != WASM_OK || wcount > WRK_BUF_MAX || wcount > out_cap || out0 != wcount) {
      fprintf(stderr, "wrktool: %s bad wide count %llu (out0=%llu, cap=%zu)\n",
              entry, (unsigned long long)wcount, (unsigned long long)out0, out_cap);
      wasm_instance_free(inst);
      return -1;
    }
    if (wcount > 0u) {
      out64 = (uint64_t *)malloc((size_t)wcount * sizeof(uint64_t));
      if (out64 == NULL) {
        fprintf(stderr, "wrktool: oom\n");
        wasm_instance_free(inst);
        return -1;
      }
      err = wasm_mem_read_u64s(inst, WRK_WIDE_OFF + 8u, out64, (size_t)wcount);
      if (err != WASM_OK) {
        fprintf(stderr, "wrktool: wide read failed: %s\n", wasm_err_str(err));
        free(out64);
        wasm_instance_free(inst);
        return -1;
      }
      for (i = 0u; i < (size_t)wcount; i++)
        out_w[i] = (uint32_t)out64[i];
      free(out64);
    }
    *out_len = (size_t)wcount;
  } else if (ret == 2u) {
    err = wasm_mem_read_u64s(inst, 0u, &out0, 1u);
    if (err != WASM_OK) {
      fprintf(stderr, "wrktool: reject code read failed: %s\n", wasm_err_str(err));
      wasm_instance_free(inst);
      return -1;
    }
    *rej_code = (uint32_t)out0;
  }
  wasm_instance_free(inst);
  return (int)ret;
}

static int parse_segs(const uint32_t *buf, size_t len, uint32_t n_parties,
                      WrkSeg segs[WRK_SEGS_MAX], uint32_t *seg_count_out) {
  uint32_t sc, i;
  size_t off;
  if (len < 1u)
    return 0;
  sc = buf[0];
  if (sc == 0u || sc > WRK_SEGS_MAX || (size_t)(1u + 3u * sc) > len)
    return 0;
  off = (size_t)(1u + 3u * sc);
  for (i = 0u; i < sc; i++) {
    uint32_t dest = buf[1u + 3u * i];
    uint32_t slot = buf[1u + 3u * i + 1u];
    uint32_t slen = buf[1u + 3u * i + 2u];
    if (dest != WRK_DEST_SELF && dest != WRK_DEST_ALL && dest >= n_parties)
      return 0;
    if (off + (size_t)slen > len)
      return 0;
    segs[i].dest = dest;
    segs[i].slot = slot;
    segs[i].len = slen;
    segs[i].data = buf + off;
    off += (size_t)slen;
  }
  if (off != len)
    return 0;
  *seg_count_out = sc;
  return 1;
}

static const WrkSeg *find_seg(const WrkSeg *segs, uint32_t sc, uint32_t dest, uint32_t slot) {
  uint32_t i;
  for (i = 0u; i < sc; i++) {
    if (segs[i].dest == dest && segs[i].slot == slot)
      return &segs[i];
  }
  return NULL;
}

static void gen_seed(uint32_t base, uint32_t out[8]) {
  uint32_t k;
  for (k = 0u; k < 8u; k++)
    out[k] = (base + k) * 0x9e3779b1u;
}

static int parse_u32(const char *s, uint32_t *out) {
  char *end = NULL;
  unsigned long v;
  if (s == NULL || s[0] == '\0' || s[0] == '-')
    return 0;
  v = strtoul(s, &end, 10);
  if (end == NULL || *end != '\0' || v > 0xffffffffUL)
    return 0;
  *out = (uint32_t)v;
  return 1;
}

static int parse_fault(const char *spec, FaultSpec *f) {
  const char *p1, *p2, *p3, *p4;
  size_t len;
  char tmp[32];
  memset(f, 0, sizeof *f);
  f->active = 1;
  if (strcmp(spec, "U") == 0) {
    f->auto_u = 1;
    f->party = 0u;
    strcpy(f->step, "cotR1");
    strcpy(f->slot, "U");
    f->word_idx = 0u;
    f->bit_idx = 0u;
    return 1;
  }
  if (strcmp(spec, "CK") == 0) {
    f->party = 0u;
    strcpy(f->step, "cotR2");
    strcpy(f->slot, "CK");
    f->word_idx = 0u;
    f->bit_idx = 0u;
    return 1;
  }
  if (spec[0] == 'P' || spec[0] == 'p')
    spec++;
  p1 = strchr(spec, ':');
  if (p1 == NULL)
    return 0;
  p2 = strchr(p1 + 1, ':');
  if (p2 == NULL)
    return 0;
  p3 = strchr(p2 + 1, ':');
  if (p3 == NULL)
    return 0;
  p4 = strchr(p3 + 1, ':');
  if (p4 == NULL)
    return 0;
  len = (size_t)(p1 - spec);
  if (len == 0u || len >= sizeof tmp)
    return 0;
  memcpy(tmp, spec, len);
  tmp[len] = '\0';
  if (!parse_u32(tmp, &f->party))
    return 0;
  len = (size_t)(p2 - (p1 + 1));
  if (len == 0u || len >= sizeof f->step)
    return 0;
  memcpy(f->step, p1 + 1, len);
  f->step[len] = '\0';
  len = (size_t)(p3 - (p2 + 1));
  if (len == 0u || len >= sizeof f->slot)
    return 0;
  memcpy(f->slot, p2 + 1, len);
  f->slot[len] = '\0';
  len = (size_t)(p4 - (p3 + 1));
  if (len == 0u || len >= sizeof tmp)
    return 0;
  memcpy(tmp, p3 + 1, len);
  tmp[len] = '\0';
  if (!parse_u32(tmp, &f->word_idx) || !parse_u32(p4 + 1, &f->bit_idx) || f->bit_idx >= 32u)
    return 0;
  return 1;
}

static int cmd_cot(int argc, char **argv) {
  uint32_t n_parties = 0u, rows_req = 0u, l_val = 4096u, s_val = 40u;
  const char *wasm_path = "build/wrk.wasm";
  FaultSpec fault;
  unsigned char *wasm_bytes = NULL;
  size_t wasm_len = 0u;
  WasmModule *mod = NULL;
  uint32_t max_ctrl = 0u;
  char eb[256];
  WasmErr err;
  uint32_t seeds[4][8], sid[8];
  uint32_t c_bits[4][128], r_del[4][4];
  uint32_t bot_m[4][4][1024];
  uint32_t *io_in = NULL, *io_out = NULL, *u_buf = NULL, *t_buf = NULL, *q_buf = NULL;
  uint32_t *w_in_all = NULL;
  uint64_t steps_total = 0u;
  uint32_t m_batch, n_batches, nw, pairs = 0u;
  uint64_t checked_rows = 0u, mismatches = 0u;
  uint32_t rejects = 0u;
  uint32_t p, a, b, bt;
  int i, rc = 1;

  memset(&fault, 0, sizeof fault);
  if (argc < 4 || !parse_u32(argv[2], &n_parties) || !parse_u32(argv[3], &rows_req)) {
    fputs("usage: wrktool cot N ROWS [--L l] [--s s] [--wasm PATH] [--fault U|CK|P:STEP:SLOT:WORD:BIT]\n", stderr);
    return 2;
  }
  for (i = 4; i < argc; i++) {
    if (strcmp(argv[i], "--L") == 0 && i + 1 < argc) {
      if (!parse_u32(argv[++i], &l_val))
        return 2;
    } else if (strcmp(argv[i], "--s") == 0 && i + 1 < argc) {
      if (!parse_u32(argv[++i], &s_val))
        return 2;
    } else if (strcmp(argv[i], "--wasm") == 0 && i + 1 < argc) {
      wasm_path = argv[++i];
    } else if (strcmp(argv[i], "--fault") == 0 && i + 1 < argc) {
      if (!parse_fault(argv[++i], &fault)) {
        fputs("wrktool: bad --fault spec\n", stderr);
        return 2;
      }
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[i]);
      return 2;
    }
  }
  if (n_parties < 2u || n_parties > 4u || rows_req == 0u ||
      l_val == 0u || (l_val & 511u) != 0u || l_val > 7680u ||
      (s_val != 40u && s_val != 128u)) {
    fputs("wrktool: invalid cot parameters\n", stderr);
    return 2;
  }
  m_batch = l_val - s_val;
  nw = l_val >> 5;
  n_batches = 1u + (rows_req - 1u) / m_batch;
  if (n_batches > UINT32_MAX / l_val) {
    fputs("wrktool: cot row count exceeds stream index range\n", stderr);
    return 2;
  }

  wasm_bytes = read_file_all(wasm_path, &wasm_len);
  if (wasm_bytes == NULL) {
    fprintf(stderr, "wrktool: cannot read '%s'\n", wasm_path);
    return 2;
  }
  eb[0] = '\0';
  err = wasm_module_load(wasm_bytes, wasm_len, &mod, eb, sizeof eb);
  free(wasm_bytes);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: load failed: %s (%s)\n", wasm_err_str(err), eb);
    return 2;
  }
  err = wasm_module_validate_all(mod, &max_ctrl, eb, sizeof eb);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: validate failed: %s (%s)\n", wasm_err_str(err), eb);
    wasm_module_free(mod);
    return 2;
  }

  io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  u_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  t_buf = (uint32_t *)malloc((size_t)(4u * l_val + nw) * sizeof(uint32_t));
  q_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  w_in_all = (uint32_t *)malloc((size_t)(4u * nw) * sizeof(uint32_t));
  if (io_in == NULL || io_out == NULL || u_buf == NULL || t_buf == NULL ||
      q_buf == NULL || w_in_all == NULL) {
    fputs("wrktool: out of memory\n", stderr);
    goto done;
  }

  gen_seed(1u, sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), seeds[p]);

  /* Step 1: wkCotInit for every party. */
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    io_in[0] = n_parties;
    io_in[1] = p;
    cret = wrk_call(mod, "wkCotInit", seeds[p], io_in, 2u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || olen != 132u) {
      fprintf(stderr, "wrktool: wkCotInit p=%u failed (ret=%d len=%zu rej=%u)\n", p, cret, olen, rej);
      goto done;
    }
    memcpy(c_bits[p], io_out, 128u * sizeof(uint32_t));
    memcpy(r_del[p], io_out + 128u, 4u * sizeof(uint32_t));
  }

  /* Step 2: S14b2 base OT (2 batches of 64 per directed pair, j0 per D-7). */
  for (a = 0u; a < n_parties; a++) {
    for (b = 0u; b < n_parties; b++) {
      uint32_t pc, half;
      if (a == b)
        continue;
      pairs++;
      pc = a * n_parties + b;
      for (half = 0u; half < 2u; half++) {
        uint32_t j0 = (pc << 7) + (half << 6);
        size_t r1_len = 0u, s_len = 0u, r2_len = 0u;
        uint32_t rej = 0u;
        int cret;
        /* Base-OT receiver is P_b (COT sender), choice bits c_bits[b]. */
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotRecv1", seeds[b], io_in, 74u, io_out, WRK_BUF_MAX, &r1_len, &rej, &steps_total);
        if (cret != 0 || r1_len != 296u * 64u) {
          fprintf(stderr, "wrktool: wkBotRecv1 (%u->%u) half=%u failed (ret=%d len=%zu)\n", a, b, half, cret, r1_len);
          goto done;
        }
        /* Base-OT sender is P_a (COT receiver). */
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, io_out, r1_len * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotSend", seeds[a], io_in, 10u + r1_len, io_out, WRK_BUF_MAX, &s_len, &rej, &steps_total);
        if (cret != 0 || s_len != 560u * 64u) {
          fprintf(stderr, "wrktool: wkBotSend (%u->%u) half=%u failed (ret=%d len=%zu)\n", a, b, half, cret, s_len);
          goto done;
        }
        /* Base-OT receiver P_b recovers m_{j, c_j}. */
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        memcpy(io_in + 74u, io_out, s_len * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotRecv2", seeds[b], io_in, 74u + s_len, io_out, WRK_BUF_MAX, &r2_len, &rej, &steps_total);
        if (cret != 0 || r2_len != 8u * 64u) {
          fprintf(stderr, "wrktool: wkBotRecv2 (%u->%u) half=%u failed (ret=%d len=%zu)\n", a, b, half, cret, r2_len);
          goto done;
        }
        memcpy(bot_m[a][b] + half * 512u, io_out, 512u * sizeof(uint32_t));
      }
    }
  }

  /* Step 3: OOS17 COT extension batches covering ROWS per directed pair. */
  for (bt = 0u; bt < n_batches; bt++) {
    uint32_t batch_use = rows_req - bt * m_batch;
    if (batch_use > m_batch)
      batch_use = m_batch;
    for (p = 0u; p < n_parties; p++) {
      size_t olen = 0u;
      uint32_t rej = 0u;
      uint32_t *wp = w_in_all + p * nw;
      int cret;
      io_in[0] = 1u;
      io_in[1] = bt * l_val;
      io_in[2] = l_val;
      cret = wrk_call(mod, "wkTnRand", seeds[p], io_in, 3u, wp, nw, &olen, &rej, &steps_total);
      if (cret != 0 || olen != nw) {
        fprintf(stderr, "wrktool: wkTnRand p=%u bt=%u failed\n", p, bt);
        goto done;
      }
      if (s_val == 40u) {
        wp[nw - 2u] &= 0x00ffffffu;
        wp[nw - 1u] = 0u;
      } else {
        wp[nw - 4u] = 0u;
        wp[nw - 3u] = 0u;
        wp[nw - 2u] = 0u;
        wp[nw - 1u] = 0u;
      }
    }

    for (a = 0u; a < n_parties; a++) {
      for (b = 0u; b < n_parties; b++) {
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *su, *st, *sch, *sq, *sck;
        uint32_t sc = 0u, rej = 0u;
        uint32_t chs[8], ck_buf[640];
        size_t olen = 0u;
        const uint32_t *wp = w_in_all + a * nw;
        int cret;
        int pair_faulted = 0;
        if (a == b)
          continue;

        /* wkCotR1 at P_a */
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = n_parties;
        io_in[9] = a;
        io_in[10] = b;
        io_in[11] = bt;
        io_in[12] = l_val;
        io_in[13] = s_val;
        memcpy(io_in + 14u, wp, nw * sizeof(uint32_t));
        cret = wrk_call(mod, "wkCotR1", seeds[a], io_in, 14u + nw, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc)) {
          fprintf(stderr, "wrktool: wkCotR1 (%u->%u) bt=%u failed (ret=%d len=%zu rej=%u)\n", a, b, bt, cret, olen, rej);
          goto done;
        }
        su = find_seg(segs, sc, b, WRK_SLOT_U);
        st = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_T);
        if (su == NULL || st == NULL || su->len != 4u * l_val || st->len != 4u * l_val + nw) {
          fprintf(stderr, "wrktool: wkCotR1 bad segs (%u->%u)\n", a, b);
          goto done;
        }
        memcpy(u_buf, su->data, (size_t)su->len * sizeof(uint32_t));
        memcpy(t_buf, st->data, (size_t)st->len * sizeof(uint32_t));
        if (fault.active && !fault.injected && fault.party == a &&
            strcmp(fault.step, "cotR1") == 0 && strcmp(fault.slot, "U") == 0) {
          if (fault.auto_u) {
            uint32_t fcol = 0u;
            while (fcol < 128u && c_bits[b][fcol] == 0u)
              fcol++;
            if (fcol == 128u) {
              fputs("wrktool: no nonzero choice bit in R_b for --fault U\n", stderr);
              goto done;
            }
            fault.word_idx = fcol * nw + (m_batch >> 5);
            fault.bit_idx = m_batch & 31u;
          }
          if (fault.word_idx >= 4u * l_val) {
            fputs("wrktool: fault word_idx out of range for U\n", stderr);
            goto done;
          }
          u_buf[fault.word_idx] ^= (1u << fault.bit_idx);
          fault.injected = 1;
          pair_faulted = 1;
        }

        /* wkCotS1 at P_b */
        io_in[0] = n_parties;
        io_in[1] = b;
        io_in[2] = a;
        io_in[3] = bt;
        io_in[4] = l_val;
        io_in[5] = s_val;
        memcpy(io_in + 6u, bot_m[a][b], 1024u * sizeof(uint32_t));
        memcpy(io_in + 1030u, u_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
        cret = wrk_call(mod, "wkCotS1", seeds[b], io_in, 1030u + (size_t)(4u * l_val), io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc)) {
          fprintf(stderr, "wrktool: wkCotS1 (%u->%u) bt=%u failed (ret=%d len=%zu rej=%u)\n", a, b, bt, cret, olen, rej);
          goto done;
        }
        sch = find_seg(segs, sc, a, WRK_SLOT_CH);
        sq = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_Q);
        if (sch == NULL || sq == NULL || sch->len != 8u || sq->len != 4u * l_val) {
          fprintf(stderr, "wrktool: wkCotS1 bad segs (%u->%u)\n", a, b);
          goto done;
        }
        memcpy(chs, sch->data, 8u * sizeof(uint32_t));
        memcpy(q_buf, sq->data, (size_t)sq->len * sizeof(uint32_t));

        /* wkCotR2 at P_a */
        io_in[0] = n_parties;
        io_in[1] = a;
        io_in[2] = b;
        io_in[3] = bt;
        io_in[4] = l_val;
        io_in[5] = s_val;
        memcpy(io_in + 6u, chs, 8u * sizeof(uint32_t));
        memcpy(io_in + 14u, t_buf, (size_t)(4u * l_val + nw) * sizeof(uint32_t));
        cret = wrk_call(mod, "wkCotR2", seeds[a], io_in, 14u + (size_t)(4u * l_val + nw), io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc)) {
          fprintf(stderr, "wrktool: wkCotR2 (%u->%u) bt=%u failed (ret=%d len=%zu rej=%u)\n", a, b, bt, cret, olen, rej);
          goto done;
        }
        sck = find_seg(segs, sc, b, WRK_SLOT_CK);
        if (sck == NULL || sck->len != 5u * s_val) {
          fprintf(stderr, "wrktool: wkCotR2 bad segs (%u->%u)\n", a, b);
          goto done;
        }
        memcpy(ck_buf, sck->data, (size_t)sck->len * sizeof(uint32_t));
        if (fault.active && !fault.injected && fault.party == a &&
            strcmp(fault.step, "cotR2") == 0 && strcmp(fault.slot, "CK") == 0) {
          if (fault.word_idx >= 5u * s_val) {
            fputs("wrktool: fault word_idx out of range for CK\n", stderr);
            goto done;
          }
          ck_buf[fault.word_idx] ^= (1u << fault.bit_idx);
          fault.injected = 1;
          pair_faulted = 1;
        }

        /* wkCotS2 at P_b: refuse to use any batch before wkCotS2 accepts. */
        io_in[0] = n_parties;
        io_in[1] = b;
        io_in[2] = a;
        io_in[3] = bt;
        io_in[4] = l_val;
        io_in[5] = s_val;
        memcpy(io_in + 6u, chs, 8u * sizeof(uint32_t));
        memcpy(io_in + 14u, q_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
        memcpy(io_in + 14u + (size_t)(4u * l_val), ck_buf, (size_t)(5u * s_val) * sizeof(uint32_t));
        cret = wrk_call(mod, "wkCotS2", seeds[b], io_in, 14u + (size_t)(4u * l_val + 5u * s_val),
                        io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (pair_faulted) {
          if (cret == 2 && rej == 1u) {
            fault.rejected = 1;
            printf("wrktool fault P%u:%s:%s:%u:%u: rejected (status 2 code %u)\n",
                   fault.party, fault.step, fault.slot, fault.word_idx, fault.bit_idx, rej);
            rc = 0;
            goto done;
          }
          fprintf(stderr, "wrktool: FAIL fault not rejected (ret=%d rej=%u)\n", cret, rej);
          goto done;
        }
        if (cret != 0 || olen != 1u || io_out[0] != m_batch) {
          rejects++;
          fprintf(stderr, "wrktool: wkCotS2 (%u->%u) bt=%u rejected (ret=%d len=%zu rej=%u)\n",
                  a, b, bt, cret, olen, rej);
          goto done;
        }

        /* Clear check (XOR and AND only): M_b^a == K_a^b XOR w_i * R_b. */
        {
          uint32_t row_i, q;
          const uint32_t *w_full = t_buf + 4u * l_val;
          for (row_i = 0u; row_i < batch_use; row_i++) {
            uint32_t wi = (w_full[row_i >> 5] >> (row_i & 31u)) & 1u;
            uint32_t wi_orig = (wp[row_i >> 5] >> (row_i & 31u)) & 1u;
            uint32_t mask = 0u - wi;
            int bad_row = (wi != wi_orig);
            for (q = 0u; q < 4u; q++) {
              if (t_buf[4u * row_i + q] != (q_buf[4u * row_i + q] ^ (mask & r_del[b][q])))
                bad_row = 1;
            }
            if (bad_row)
              mismatches++;
            checked_rows++;
          }
        }
      }
    }
  }

  if (fault.active) {
    fputs("wrktool: FAIL fault spec was never triggered\n", stderr);
    goto done;
  }
  printf("wrktool cot n=%u rows=%u L=%u s=%u pairs=%u batches=%u: checked %llu, mismatches %llu, rejects %u, steps %llu\n",
         n_parties, rows_req, l_val, s_val, pairs, n_batches,
         (unsigned long long)checked_rows, (unsigned long long)mismatches, rejects,
         (unsigned long long)steps_total);
  rc = (mismatches == 0u && rejects == 0u) ? 0 : 1;

done:
  free(w_in_all);
  free(q_buf);
  free(t_buf);
  free(u_buf);
  free(io_out);
  free(io_in);
  wasm_module_free(mod);
  return rc;
}

/* S14b3 U3 end-to-end smoke: base OT + COT -> F_Commit/F_Rand -> Pi_Open ->
 * Fig. 4.16 authenticated-bit check -> optional raw AND triples + clear checks.
 * Fault modes: CM (bad commit open), OB (bad Pi_Open MAC),
 * BITS_SUM (nonzero Z sum), BITS_MAC (zero Z sum, bad MAC).
 */
enum {
  U3_FAULT_NONE = 0,
  U3_FAULT_CM = 1,
  U3_FAULT_OB = 2,
  U3_FAULT_BITS_SUM = 3,
  U3_FAULT_BITS_MAC = 4
};

static int parse_u3_fault(const char *s, int *out) {
  if (strcmp(s, "CM") == 0) { *out = U3_FAULT_CM; return 1; }
  if (strcmp(s, "OB") == 0) { *out = U3_FAULT_OB; return 1; }
  if (strcmp(s, "BITS_SUM") == 0) { *out = U3_FAULT_BITS_SUM; return 1; }
  if (strcmp(s, "BITS_MAC") == 0) { *out = U3_FAULT_BITS_MAC; return 1; }
  return 0;
}

static int cmd_u3(int do_triples, int argc, char **argv) {
  uint32_t n_parties = 0u, count = 0u, nw = 0u, l_val = 512u, s_val = 40u;
  uint32_t m_batch, data_bits, total_bits, n_batches, total_w;
  const char *wasm_path = "build/wrk.wasm";
  const char *mode_name = do_triples ? "rawtriples" : "bits";
  int fault_mode = U3_FAULT_NONE;
  unsigned char *wasm_bytes = NULL;
  size_t wasm_len = 0u;
  WasmModule *mod = NULL;
  uint32_t max_ctrl = 0u;
  char eb[256];
  WasmErr err;
  uint32_t seeds[4][8], sid[8], coin_seed[8];
  uint32_t c_bits[4][128], r_del[4][4];
  uint32_t bot_m[4][4][1024];
  uint32_t *io_in = NULL, *io_out = NULL;
  uint32_t *bits_all[4] = {NULL, NULL, NULL, NULL};
  uint32_t *mac_all[4][4];
  uint32_t *key_all[4][4];
  uint32_t *u_buf = NULL, *t_buf = NULL, *q_buf = NULL;
  uint32_t acc[4][28], opened_z[4][20], c_share[4][4], c_tot[4];
  uint32_t cm_store[4][8], op_store[4][64];
  uint32_t tri_d[4][4][16], tri_u[4][4][16], tri_w[4][4][16], tri_z[4][16];
  uint64_t steps_total = 0u;
  uint32_t mac_bad = 0u, tri_bad = 0u;
  uint32_t p, q, a, b, bt, w, bi;
  int i, rc = 1;

  memset(mac_all, 0, sizeof mac_all);
  memset(key_all, 0, sizeof key_all);
  if (argc < 4 || !parse_u32(argv[2], &n_parties) || !parse_u32(argv[3], &count)) {
    fprintf(stderr, "usage: wrktool %s N COUNT [--wasm PATH] [--fault CM|OB|BITS_SUM|BITS_MAC]\n", mode_name);
    return 2;
  }
  for (i = 4; i < argc; i++) {
    if (strcmp(argv[i], "--wasm") == 0 && i + 1 < argc) {
      wasm_path = argv[++i];
    } else if (strcmp(argv[i], "--fault") == 0 && i + 1 < argc) {
      if (!parse_u3_fault(argv[++i], &fault_mode)) {
        fputs("wrktool: bad U3 --fault spec (use CM|OB|BITS_SUM|BITS_MAC)\n", stderr);
        return 2;
      }
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[i]);
      return 2;
    }
  }
  if (n_parties < 2u || n_parties > 4u || count == 0u || (count & 31u) != 0u || count > 512u) {
    fputs("wrktool: invalid U3 parameters (2<=N<=4, 32<=COUNT<=512, 32|COUNT)\n", stderr);
    return 2;
  }
  nw = count >> 5;
  m_batch = l_val - s_val;
  data_bits = do_triples ? (2u * count) : count;
  total_bits = data_bits + 128u;
  n_batches = (total_bits + m_batch - 1u) / m_batch;
  total_w = ((n_batches * m_batch) + 31u) >> 5;

  wasm_bytes = read_file_all(wasm_path, &wasm_len);
  if (wasm_bytes == NULL) {
    fprintf(stderr, "wrktool: cannot read '%s'\n", wasm_path);
    return 2;
  }
  eb[0] = '\0';
  err = wasm_module_load(wasm_bytes, wasm_len, &mod, eb, sizeof eb);
  free(wasm_bytes);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: load failed: %s (%s)\n", wasm_err_str(err), eb);
    return 2;
  }
  err = wasm_module_validate_all(mod, &max_ctrl, eb, sizeof eb);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: validate failed: %s (%s)\n", wasm_err_str(err), eb);
    wasm_module_free(mod);
    return 2;
  }

  io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  u_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  t_buf = (uint32_t *)malloc((size_t)(4u * l_val + (l_val >> 5)) * sizeof(uint32_t));
  q_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  if (io_in == NULL || io_out == NULL || u_buf == NULL || t_buf == NULL || q_buf == NULL) {
    fputs("wrktool: out of memory\n", stderr);
    goto done;
  }
  for (p = 0u; p < n_parties; p++) {
    bits_all[p] = (uint32_t *)calloc((size_t)total_w, sizeof(uint32_t));
    if (bits_all[p] == NULL)
      goto done;
    for (q = 0u; q < n_parties; q++) {
      if (p == q)
        continue;
      mac_all[p][q] = (uint32_t *)calloc((size_t)(4u * n_batches * m_batch), sizeof(uint32_t));
      key_all[p][q] = (uint32_t *)calloc((size_t)(4u * n_batches * m_batch), sizeof(uint32_t));
      if (mac_all[p][q] == NULL || key_all[p][q] == NULL)
        goto done;
    }
  }

  gen_seed(1u, sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), seeds[p]);

  /* Step 1: wkCotInit for every party. */
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    io_in[0] = n_parties;
    io_in[1] = p;
    cret = wrk_call(mod, "wkCotInit", seeds[p], io_in, 2u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || olen != 132u) {
      fprintf(stderr, "wrktool: wkCotInit p=%u failed\n", p);
      goto done;
    }
    memcpy(c_bits[p], io_out, 128u * sizeof(uint32_t));
    memcpy(r_del[p], io_out + 128u, 4u * sizeof(uint32_t));
  }

  /* Step 2: base OT for every ordered pair (a, b). */
  for (a = 0u; a < n_parties; a++) {
    for (b = 0u; b < n_parties; b++) {
      uint32_t pc, half;
      if (a == b)
        continue;
      pc = a * n_parties + b;
      for (half = 0u; half < 2u; half++) {
        uint32_t j0 = (pc << 7) + (half << 6);
        size_t r1_len = 0u, s_len = 0u, r2_len = 0u;
        uint32_t rej = 0u;
        int cret;
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotRecv1", seeds[b], io_in, 74u, io_out, WRK_BUF_MAX, &r1_len, &rej, &steps_total);
        if (cret != 0 || r1_len != 296u * 64u)
          goto done;
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, io_out, r1_len * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotSend", seeds[a], io_in, 10u + r1_len, io_out, WRK_BUF_MAX, &s_len, &rej, &steps_total);
        if (cret != 0 || s_len != 560u * 64u)
          goto done;
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = j0;
        io_in[9] = 64u;
        memcpy(io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        memcpy(io_in + 74u, io_out, s_len * sizeof(uint32_t));
        cret = wrk_call(mod, "wkBotRecv2", seeds[b], io_in, 74u + s_len, io_out, WRK_BUF_MAX, &r2_len, &rej, &steps_total);
        if (cret != 0 || r2_len != 512u)
          goto done;
        memcpy(bot_m[a][b] + half * 512u, io_out, 512u * sizeof(uint32_t));
      }
    }
  }

  /* Step 3: generate authenticated bits via wkTnRand + OOS17 COT. */
  for (bt = 0u; bt < n_batches; bt++) {
    uint32_t w_batch[4][16];
    uint32_t nw_l = l_val >> 5;
    for (p = 0u; p < n_parties; p++) {
      size_t olen = 0u;
      uint32_t rej = 0u;
      int cret;
      io_in[0] = 1u;
      io_in[1] = bt * l_val;
      io_in[2] = l_val;
      cret = wrk_call(mod, "wkTnRand", seeds[p], io_in, 3u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
      if (cret != 0 || olen != nw_l)
        goto done;
      memcpy(w_batch[p], io_out, nw_l * sizeof(uint32_t));
      for (bi = m_batch; bi < l_val; bi++)
        w_batch[p][bi >> 5] &= ~(1u << (bi & 31u));
      for (bi = 0u; bi < m_batch; bi++) {
        uint32_t gidx = bt * m_batch + bi;
        uint32_t bit = (w_batch[p][bi >> 5] >> (bi & 31u)) & 1u;
        if (bit)
          bits_all[p][gidx >> 5] |= (1u << (gidx & 31u));
      }
    }
    for (a = 0u; a < n_parties; a++) {
      for (b = 0u; b < n_parties; b++) {
        size_t olen = 0u, pos = 0u;
        uint32_t rej = 0u, sc = 0u, ch_save[8], ck_save[200];
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *su, *st, *sch, *sq, *sck;
        int cret;
        if (a == b)
          continue;
        memcpy(io_in, sid, 8u * sizeof(uint32_t));
        io_in[8] = n_parties; io_in[9] = a; io_in[10] = b;
        io_in[11] = bt; io_in[12] = l_val; io_in[13] = s_val;
        memcpy(io_in + 14u, w_batch[a], nw_l * sizeof(uint32_t));
        cret = wrk_call(mod, "wkCotR1", seeds[a], io_in, 14u + nw_l, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
          goto done;
        su = find_seg(segs, sc, b, WRK_SLOT_U);
        st = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_T);
        if (su == NULL || st == NULL || su->len != 4u * l_val || st->len != 4u * l_val + nw_l)
          goto done;
        memcpy(u_buf, su->data, su->len * sizeof(uint32_t));
        memcpy(t_buf, st->data, st->len * sizeof(uint32_t));

        io_in[0] = n_parties; io_in[1] = b; io_in[2] = a;
        io_in[3] = bt; io_in[4] = l_val; io_in[5] = s_val;
        pos = 6u;
        memcpy(io_in + pos, bot_m[a][b], 1024u * sizeof(uint32_t));
        pos += 1024u;
        memcpy(io_in + pos, u_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
        pos += (size_t)(4u * l_val);
        cret = wrk_call(mod, "wkCotS1", seeds[b], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
          goto done;
        sch = find_seg(segs, sc, a, WRK_SLOT_CH);
        sq = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_Q);
        if (sch == NULL || sq == NULL || sch->len != 8u || sq->len != 4u * l_val)
          goto done;
        memcpy(ch_save, sch->data, 8u * sizeof(uint32_t));
        memcpy(q_buf, sq->data, sq->len * sizeof(uint32_t));

        io_in[0] = n_parties; io_in[1] = a; io_in[2] = b;
        io_in[3] = bt; io_in[4] = l_val; io_in[5] = s_val;
        pos = 6u;
        memcpy(io_in + pos, ch_save, 8u * sizeof(uint32_t));
        pos += 8u;
        memcpy(io_in + pos, t_buf, (size_t)(4u * l_val + nw_l) * sizeof(uint32_t));
        pos += (size_t)(4u * l_val + nw_l);
        cret = wrk_call(mod, "wkCotR2", seeds[a], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
          goto done;
        sck = find_seg(segs, sc, b, WRK_SLOT_CK);
        if (sck == NULL || sck->len != 5u * s_val)
          goto done;
        memcpy(ck_save, sck->data, sck->len * sizeof(uint32_t));

        io_in[0] = n_parties; io_in[1] = b; io_in[2] = a;
        io_in[3] = bt; io_in[4] = l_val; io_in[5] = s_val;
        pos = 6u;
        memcpy(io_in + pos, ch_save, 8u * sizeof(uint32_t));
        pos += 8u;
        memcpy(io_in + pos, q_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
        pos += (size_t)(4u * l_val);
        memcpy(io_in + pos, ck_save, (size_t)(5u * s_val) * sizeof(uint32_t));
        pos += (size_t)(5u * s_val);
        cret = wrk_call(mod, "wkCotS2", seeds[b], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || olen != 1u || io_out[0] != m_batch)
          goto done;

        /* Store authenticated MACs M_b^a (t_buf) and keys K_a^b (q_buf) + clear MAC check. */
        memcpy(mac_all[a][b] + 4u * bt * m_batch, t_buf, (size_t)(4u * m_batch) * sizeof(uint32_t));
        memcpy(key_all[a][b] + 4u * bt * m_batch, q_buf, (size_t)(4u * m_batch) * sizeof(uint32_t));
        for (bi = 0u; bi < m_batch; bi++) {
          uint32_t gidx = bt * m_batch + bi;
          uint32_t bit = (bits_all[a][gidx >> 5] >> (gidx & 31u)) & 1u;
          uint32_t mask = 0u - bit;
          for (w = 0u; w < 4u; w++) {
            if (mac_all[a][b][4u * gidx + w] != (key_all[a][b][4u * gidx + w] ^ (mask & r_del[b][w])))
              mac_bad++;
          }
        }
      }
    }
  }

  /* Step 4: F_Commit + F_Rand (commit random 8-W seeds, open, XOR -> coin_seed, wkTnCoins). */
  memset(coin_seed, 0, sizeof coin_seed);
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u, sc = 0u, r8[8];
    WrkSeg segs[WRK_SEGS_MAX];
    const WrkSeg *scm, *sop;
    int cret;
    io_in[0] = 2u; io_in[1] = 0u; io_in[2] = 512u;
    cret = wrk_call(mod, "wkTnRand", seeds[p], io_in, 3u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || olen != 16u)
      goto done;
    memcpy(r8, io_out, 8u * sizeof(uint32_t));
    memcpy(io_in, sid, 8u * sizeof(uint32_t));
    io_in[8] = n_parties; io_in[9] = p; io_in[10] = 0u; io_in[11] = 8u;
    memcpy(io_in + 12u, r8, 8u * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnCommit", seeds[p], io_in, 20u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
      goto done;
    scm = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_CM);
    sop = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_OP);
    if (scm == NULL || sop == NULL || scm->len != 8u || sop->len != 16u)
      goto done;
    memcpy(cm_store[p], scm->data, 8u * sizeof(uint32_t));
    memcpy(op_store[p], sop->data, 16u * sizeof(uint32_t));
  }
  if (fault_mode == U3_FAULT_CM)
    cm_store[0][0] ^= 1u;
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    memcpy(io_in, sid, 8u * sizeof(uint32_t));
    io_in[8] = n_parties; io_in[9] = 0u; io_in[10] = p; io_in[11] = 0u; io_in[12] = 8u;
    memcpy(io_in + 13u, cm_store[p], 8u * sizeof(uint32_t));
    memcpy(io_in + 21u, op_store[p], 16u * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnOpen", seeds[0], io_in, 37u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (fault_mode == U3_FAULT_CM && p == 0u) {
      if (cret == 2 && rej == 1u) {
        printf("wrktool %s fault CM: rejected (status 2 code %u)\n", mode_name, rej);
        rc = 0;
        goto done;
      }
      fprintf(stderr, "wrktool: FAIL CM fault not rejected (ret=%d rej=%u)\n", cret, rej);
      goto done;
    }
    if (cret != 0 || olen != 8u)
      goto done;
    for (w = 0u; w < 8u; w++)
      coin_seed[w] ^= io_out[w];
  }
  {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    io_in[0] = 1u; io_in[1] = 0u; io_in[2] = 16u;
    memcpy(io_in + 3u, coin_seed, 8u * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnCoins", seeds[0], io_in, 11u, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || olen != 16u)
      goto done;
  }

  /* Step 5: Pi_Open smoke (broadcast + private open on first COUNT bits). */
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u, pos = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    int cret;
    io_in[0] = n_parties; io_in[1] = p; io_in[2] = count; io_in[3] = WRK_DEST_ALL;
    memcpy(io_in + 4u, bits_all[p], (size_t)nw * sizeof(uint32_t));
    pos = 4u + (size_t)nw;
    for (q = 0u; q < n_parties; q++) {
      if (q == p)
        continue;
      memcpy(io_in + pos, mac_all[p][q], (size_t)(4u * count) * sizeof(uint32_t));
      pos += (size_t)(4u * count);
    }
    cret = wrk_call(mod, "wkTnOpenOut", seeds[p], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc) || sc != n_parties - 1u)
      goto done;
    for (q = 0u; q < n_parties; q++) {
      const WrkSeg *sob;
      uint32_t ob_copy[16u + 4u * 512u];
      size_t chk_olen = 0u;
      uint32_t chk_rej = 0u;
      if (q == p)
        continue;
      sob = find_seg(segs, sc, q, WRK_SLOT_OB);
      if (sob == NULL || sob->len != nw + 4u * count)
        goto done;
      memcpy(ob_copy, sob->data, sob->len * sizeof(uint32_t));
      if (fault_mode == U3_FAULT_OB && p == 0u && q == 1u)
        ob_copy[nw] ^= 1u;
      io_in[0] = n_parties; io_in[1] = q; io_in[2] = p; io_in[3] = count;
      memcpy(io_in + 4u, ob_copy, sob->len * sizeof(uint32_t));
      memcpy(io_in + 4u + sob->len, key_all[p][q], (size_t)(4u * count) * sizeof(uint32_t));
      cret = wrk_call(mod, "wkTnOpenChk", seeds[q], io_in, 4u + sob->len + (size_t)(4u * count),
                      io_out, WRK_BUF_MAX, &chk_olen, &chk_rej, &steps_total);
      if (fault_mode == U3_FAULT_OB && p == 0u && q == 1u) {
        if (cret == 2 && chk_rej == 1u) {
          printf("wrktool %s fault OB: rejected (status 2 code %u)\n", mode_name, chk_rej);
          rc = 0;
          goto done;
        }
        fprintf(stderr, "wrktool: FAIL OB fault not rejected (ret=%d rej=%u)\n", cret, chk_rej);
        goto done;
      }
      if (cret != 0 || chk_olen != nw || memcmp(io_out, bits_all[p], (size_t)nw * sizeof(uint32_t)) != 0)
        goto done;
    }
  }
  /* Also smoke private Pi_Open (to = 1 from party 0). */
  {
    size_t olen = 0u, chk_olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    const WrkSeg *sob;
    int cret;
    io_in[0] = n_parties; io_in[1] = 0u; io_in[2] = count; io_in[3] = 1u;
    memcpy(io_in + 4u, bits_all[0], (size_t)nw * sizeof(uint32_t));
    memcpy(io_in + 4u + nw, mac_all[0][1], (size_t)(4u * count) * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnOpenOut", seeds[0], io_in, 4u + (size_t)(nw + 4u * count),
                    io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc) || sc != 1u)
      goto done;
    sob = find_seg(segs, sc, 1u, WRK_SLOT_OB);
    if (sob == NULL || sob->len != nw + 4u * count)
      goto done;
    io_in[0] = n_parties; io_in[1] = 1u; io_in[2] = 0u; io_in[3] = count;
    memcpy(io_in + 4u, sob->data, sob->len * sizeof(uint32_t));
    memcpy(io_in + 4u + sob->len, key_all[0][1], (size_t)(4u * count) * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnOpenChk", seeds[1], io_in, 4u + sob->len + (size_t)(4u * count),
                    io_out, WRK_BUF_MAX, &chk_olen, &rej, &steps_total);
    if (cret != 0 || chk_olen != nw || memcmp(io_out, bits_all[0], (size_t)nw * sizeof(uint32_t)) != 0)
      goto done;
  }

  /* Step 6: Fig. 4.16 authenticated-bit consistency check (wkTnBitAcc + wkTnBitZ + wkTnBitChk). */
  memset(c_tot, 0, sizeof c_tot);
  for (p = 0u; p < n_parties; p++) {
    uint32_t acc_len = 4u + 8u * (n_parties - 1u);
    uint32_t off = 0u;
    memset(acc[p], 0, (size_t)acc_len * sizeof(uint32_t));
    while (off < data_bits) {
      uint32_t chunk = data_bits - off;
      size_t pos = 0u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      if (chunk > 256u)
        chunk = 256u;
      io_in[0] = n_parties; io_in[1] = p; io_in[2] = off; io_in[3] = chunk; io_in[4] = 0u;
      memcpy(io_in + 5u, coin_seed, 8u * sizeof(uint32_t));
      memcpy(io_in + 13u, acc[p], (size_t)acc_len * sizeof(uint32_t));
      pos = 13u + (size_t)acc_len;
      for (bi = 0u; bi < chunk; bi++) {
        uint32_t gidx = off + bi;
        io_in[pos++] = (bits_all[p][gidx >> 5] >> (gidx & 31u)) & 1u;
        for (q = 0u; q < n_parties; q++) {
          if (q == p)
            continue;
          memcpy(io_in + pos, mac_all[p][q] + 4u * gidx, 4u * sizeof(uint32_t));
          pos += 4u;
          memcpy(io_in + pos, key_all[q][p] + 4u * gidx, 4u * sizeof(uint32_t));
          pos += 4u;
        }
      }
      cret = wrk_call(mod, "wkTnBitAcc", seeds[p], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
      if (cret != 0 || olen != acc_len)
        goto done;
      memcpy(acc[p], io_out, (size_t)acc_len * sizeof(uint32_t));
      off += chunk;
    }
    /* Mask bits (128 bits, isMask = 1). */
    {
      size_t pos = 0u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      io_in[0] = n_parties; io_in[1] = p; io_in[2] = 0u; io_in[3] = 128u; io_in[4] = 1u;
      memcpy(io_in + 5u, coin_seed, 8u * sizeof(uint32_t));
      memcpy(io_in + 13u, acc[p], (size_t)acc_len * sizeof(uint32_t));
      pos = 13u + (size_t)acc_len;
      for (bi = 0u; bi < 128u; bi++) {
        uint32_t gidx = data_bits + bi;
        io_in[pos++] = (bits_all[p][gidx >> 5] >> (gidx & 31u)) & 1u;
        for (q = 0u; q < n_parties; q++) {
          if (q == p)
            continue;
          memcpy(io_in + pos, mac_all[p][q] + 4u * gidx, 4u * sizeof(uint32_t));
          pos += 4u;
          memcpy(io_in + pos, key_all[q][p] + 4u * gidx, 4u * sizeof(uint32_t));
          pos += 4u;
        }
      }
      cret = wrk_call(mod, "wkTnBitAcc", seeds[p], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
      if (cret != 0 || olen != acc_len)
        goto done;
      memcpy(acc[p], io_out, (size_t)acc_len * sizeof(uint32_t));
    }
    memcpy(c_share[p], acc[p], 4u * sizeof(uint32_t));
    for (w = 0u; w < 4u; w++)
      c_tot[w] ^= c_share[p][w];
  }
  /* Each party commits (C^p, Z_0^p..Z_{n-1}^p) via wkTnBitZ and opens via wkTnOpen. */
  for (p = 0u; p < n_parties; p++) {
    uint32_t acc_len = 4u + 8u * (n_parties - 1u);
    uint32_t z_len = 4u * (n_parties + 1u);
    size_t olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    const WrkSeg *scm, *sop;
    int cret;
    memcpy(io_in, sid, 8u * sizeof(uint32_t));
    io_in[8] = n_parties; io_in[9] = p; io_in[10] = 1u;
    memcpy(io_in + 11u, c_tot, 4u * sizeof(uint32_t));
    memcpy(io_in + 15u, acc[p], (size_t)acc_len * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnBitZ", seeds[p], io_in, 15u + (size_t)acc_len, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
      goto done;
    scm = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_CM);
    sop = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_OP);
    if (scm == NULL || sop == NULL || scm->len != 8u || sop->len != z_len + 8u)
      goto done;
    memcpy(cm_store[p], scm->data, 8u * sizeof(uint32_t));
    memcpy(op_store[p], sop->data, sop->len * sizeof(uint32_t));

    memcpy(io_in, sid, 8u * sizeof(uint32_t));
    io_in[8] = n_parties; io_in[9] = 0u; io_in[10] = p; io_in[11] = 1u; io_in[12] = z_len;
    memcpy(io_in + 13u, cm_store[p], 8u * sizeof(uint32_t));
    memcpy(io_in + 21u, op_store[p], (size_t)(z_len + 8u) * sizeof(uint32_t));
    cret = wrk_call(mod, "wkTnOpen", seeds[0], io_in, 29u + (size_t)z_len, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if (cret != 0 || olen != z_len)
      goto done;
    memcpy(opened_z[p], io_out, (size_t)z_len * sizeof(uint32_t));
  }
  if (fault_mode == U3_FAULT_BITS_SUM) {
    opened_z[0][4] ^= 1u;
  } else if (fault_mode == U3_FAULT_BITS_MAC) {
    opened_z[0][4] ^= 1u;
    opened_z[1][4] ^= 1u;
  }
  for (p = 0u; p < n_parties; p++) {
    uint32_t z_len = 4u * (n_parties + 1u);
    size_t pos = 0u, olen = 0u;
    uint32_t rej = 0u;
    int cret;
    io_in[0] = n_parties; io_in[1] = p;
    pos = 2u;
    for (q = 0u; q < n_parties; q++) {
      memcpy(io_in + pos, opened_z[q], (size_t)z_len * sizeof(uint32_t));
      pos += (size_t)z_len;
    }
    for (q = 0u; q < n_parties - 1u; q++) {
      memcpy(io_in + pos, acc[p] + 8u + 8u * q, 4u * sizeof(uint32_t));
      pos += 4u;
    }
    cret = wrk_call(mod, "wkTnBitChk", seeds[p], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
    if ((fault_mode == U3_FAULT_BITS_SUM || fault_mode == U3_FAULT_BITS_MAC) && p == 0u) {
      if (cret == 2 && rej == 1u) {
        printf("wrktool %s fault %s: rejected (status 2 code %u)\n",
               mode_name, fault_mode == U3_FAULT_BITS_SUM ? "BITS_SUM" : "BITS_MAC", rej);
        rc = 0;
        goto done;
      }
      fprintf(stderr, "wrktool: FAIL bits fault not rejected (ret=%d rej=%u)\n", cret, rej);
      goto done;
    }
    if (cret != 0 || olen != 1u || io_out[0] != 1u)
      goto done;
  }

  /* Step 7 (rawtriples): wkTriD + wkTriW + wkTriZ + clear AND check. */
  if (do_triples) {
    for (p = 0u; p < n_parties; p++) {
      for (q = 0u; q < n_parties; q++) {
        size_t olen = 0u;
        uint32_t rej = 0u, sc = 0u;
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *sd, *su;
        int cret;
        if (p == q)
          continue;
        io_in[0] = n_parties; io_in[1] = p; io_in[2] = q; io_in[3] = 0u; io_in[4] = count;
        memcpy(io_in + 5u, key_all[q][p], (size_t)(4u * count) * sizeof(uint32_t));
        memcpy(io_in + 5u + (size_t)(4u * count), bits_all[p] + nw, (size_t)nw * sizeof(uint32_t));
        cret = wrk_call(mod, "wkTriD", seeds[p], io_in, 5u + (size_t)(4u * count + nw),
                        io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
          goto done;
        sd = find_seg(segs, sc, q, WRK_SLOT_D);
        su = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_UB);
        if (sd == NULL || su == NULL || sd->len != nw || su->len != nw)
          goto done;
        memcpy(tri_d[p][q], sd->data, (size_t)nw * sizeof(uint32_t));
        memcpy(tri_u[p][q], su->data, (size_t)nw * sizeof(uint32_t));
      }
    }
    for (a = 0u; a < n_parties; a++) {
      for (b = 0u; b < n_parties; b++) {
        size_t olen = 0u;
        uint32_t rej = 0u, sc = 0u;
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *sw;
        int cret;
        if (a == b)
          continue;
        io_in[0] = n_parties; io_in[1] = a; io_in[2] = b; io_in[3] = 0u; io_in[4] = count;
        memcpy(io_in + 5u, mac_all[a][b], (size_t)(4u * count) * sizeof(uint32_t));
        memcpy(io_in + 5u + (size_t)(4u * count), bits_all[a], (size_t)nw * sizeof(uint32_t));
        memcpy(io_in + 5u + (size_t)(4u * count + nw), tri_d[b][a], (size_t)nw * sizeof(uint32_t));
        cret = wrk_call(mod, "wkTriW", seeds[a], io_in, 5u + (size_t)(4u * count + 2u * nw),
                        io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
        if (cret != 0 || !parse_segs(io_out, olen, n_parties, segs, &sc))
          goto done;
        sw = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_WB);
        if (sw == NULL || sw->len != nw)
          goto done;
        memcpy(tri_w[a][b], sw->data, (size_t)nw * sizeof(uint32_t));
      }
    }
    for (p = 0u; p < n_parties; p++) {
      size_t pos = 0u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      io_in[0] = n_parties; io_in[1] = p; io_in[2] = count;
      memcpy(io_in + 3u, bits_all[p], (size_t)nw * sizeof(uint32_t));
      memcpy(io_in + 3u + nw, bits_all[p] + nw, (size_t)nw * sizeof(uint32_t));
      pos = 3u + 2u * (size_t)nw;
      for (q = 0u; q < n_parties; q++) {
        if (q == p)
          continue;
        memcpy(io_in + pos, tri_w[p][q], (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      for (q = 0u; q < n_parties; q++) {
        if (q == p)
          continue;
        memcpy(io_in + pos, tri_u[p][q], (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      cret = wrk_call(mod, "wkTriZ", seeds[p], io_in, pos, io_out, WRK_BUF_MAX, &olen, &rej, &steps_total);
      if (cret != 0 || olen != nw)
        goto done;
      memcpy(tri_z[p], io_out, (size_t)nw * sizeof(uint32_t));
    }
    for (w = 0u; w < nw; w++) {
      uint32_t x_all = 0u, y_all = 0u, z_all = 0u;
      for (p = 0u; p < n_parties; p++) {
        x_all ^= bits_all[p][w];
        y_all ^= bits_all[p][nw + w];
        z_all ^= tri_z[p][w];
      }
      if (z_all != (x_all & y_all))
        tri_bad++;
    }
  }

  if (fault_mode != U3_FAULT_NONE) {
    fputs("wrktool: FAIL fault mode was never triggered\n", stderr);
    goto done;
  }
  printf("wrktool %s n=%u count=%u: bit_mac_bad %u, bit_chk ok, tri_bad %u, steps %llu\n",
         mode_name, n_parties, count, mac_bad, tri_bad, (unsigned long long)steps_total);
  rc = (mac_bad == 0u && tri_bad == 0u) ? 0 : 1;

done:
  for (p = 0u; p < 4u; p++) {
    free(bits_all[p]);
    for (q = 0u; q < 4u; q++) {
      free(mac_all[p][q]);
      free(key_all[p][q]);
    }
  }
  free(q_buf);
  free(t_buf);
  free(u_buf);
  free(io_out);
  free(io_in);
  wasm_module_free(mod);
  return rc;
}

/* S14b3 U4: full end-to-end WRK preprocessing driver (wrktool prep).
 * Drives base OT -> OOS17 COT -> raw AND triples -> chosen-input COT for [z] ->
 * F_Commit/F_Rand -> Fig. 4.16 bits check -> Pi_TripleBucketing (Step I/II/III) ->
 * clear XOR/AND and MAC verification (D-4: libc + wasm_interp.h only).
 */
enum {
  PREP_FAULT_NONE = 0,
  PREP_FAULT_COT = 1,
  PREP_FAULT_CM = 2,
  PREP_FAULT_OB = 3,
  PREP_FAULT_BITS = 4,
  PREP_FAULT_CC = 5,
  PREP_FAULT_SAC = 6,
  PREP_FAULT_TRI_D = 7
};

static int parse_prep_fault(const char *s, int *out) {
  if (strcmp(s, "COT") == 0) { *out = PREP_FAULT_COT; return 1; }
  if (strcmp(s, "CM") == 0) { *out = PREP_FAULT_CM; return 1; }
  if (strcmp(s, "OB") == 0) { *out = PREP_FAULT_OB; return 1; }
  if (strcmp(s, "BITS") == 0) { *out = PREP_FAULT_BITS; return 1; }
  if (strcmp(s, "CC") == 0) { *out = PREP_FAULT_CC; return 1; }
  if (strcmp(s, "SAC") == 0) { *out = PREP_FAULT_SAC; return 1; }
  if (strcmp(s, "TRI_D") == 0) { *out = PREP_FAULT_TRI_D; return 1; }
  return 0;
}

typedef struct {
  WasmModule *mod;
  WasmInstance *inst;
  uint64_t *in64;
  uint64_t *out64;
  uint32_t *io_in;
  uint32_t *io_out;
  uint32_t n_parties;
  uint32_t seeds[4][8];
  uint32_t sid[8];
  uint64_t steps_total;
  uint64_t calls_total;
} PrepCtx;

static int prep_call(PrepCtx *ctx, const char *entry, const uint32_t seed[8],
                     const uint32_t *in_w, size_t in_len,
                     uint32_t *out_w, size_t out_cap, size_t *out_len,
                     uint32_t *rej_code) {
  WasmStats st;
  uint32_t fidx = 0u, pc = 0u, rc_cnt = 0u;
  uint64_t seed64[8], ret = 0u, wcount = 0u, out0 = 0u;
  char eb[256];
  WasmErr err;
  size_t i;
  *out_len = 0u;
  *rej_code = 0u;
  if (in_len > WRK_BUF_MAX) {
    fprintf(stderr, "wrktool: %s input len %zu > %u\n", entry, in_len, WRK_BUF_MAX);
    return -1;
  }
  if (!wasm_find_export_func(ctx->mod, entry, &fidx, &pc, &rc_cnt) || pc != 0u || rc_cnt != 1u) {
    fprintf(stderr, "wrktool: export %s not found\n", entry);
    return -1;
  }
  wasm_mem_zero(ctx->inst);
  for (i = 0u; i < 8u; i++)
    seed64[i] = (uint64_t)seed[i];
  err = wasm_mem_write_u64s(ctx->inst, WRK_SEED_OFF, seed64, 8u);
  if (err != WASM_OK)
    return -1;
  ctx->in64[0] = (uint64_t)in_len;
  for (i = 0u; i < in_len; i++)
    ctx->in64[i + 1u] = (uint64_t)in_w[i];
  err = wasm_mem_write_u64s(ctx->inst, WRK_IN_OFF, ctx->in64, in_len + 1u);
  if (err != WASM_OK)
    return -1;
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  err = wasm_call(ctx->inst, fidx, NULL, 0u, WASM_STEP_LIMIT_DEFAULT, &ret, &st, eb, sizeof eb);
  ctx->steps_total += st.steps;
  ctx->calls_total++;
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: call %s failed: %s (%s)\n", entry, wasm_err_str(err), eb);
    return -1;
  }
  if (ret == 0u) {
    err = wasm_mem_read_u64s(ctx->inst, 0u, &out0, 1u);
    if (err == WASM_OK)
      err = wasm_mem_read_u64s(ctx->inst, WRK_WIDE_OFF, &wcount, 1u);
    if (err != WASM_OK || wcount > WRK_BUF_MAX || wcount > out_cap || out0 != wcount) {
      fprintf(stderr, "wrktool: %s bad wide count %llu\n", entry, (unsigned long long)wcount);
      return -1;
    }
    if (wcount > 0u) {
      err = wasm_mem_read_u64s(ctx->inst, WRK_WIDE_OFF + 8u, ctx->out64, (size_t)wcount);
      if (err != WASM_OK)
        return -1;
      for (i = 0u; i < (size_t)wcount; i++)
        out_w[i] = (uint32_t)ctx->out64[i];
    }
    *out_len = (size_t)wcount;
  } else if (ret == 2u) {
    err = wasm_mem_read_u64s(ctx->inst, 0u, &out0, 1u);
    if (err != WASM_OK)
      return -1;
    *rej_code = (uint32_t)out0;
  }
  return (int)ret;
}

typedef struct {
  uint32_t count;
  uint32_t n_words;
  uint32_t *bits[4];
  uint32_t *mac[4][4];
  uint32_t *key[4][4];
} AuthPool;

static int pool_alloc(AuthPool *pl, uint32_t n_parties, uint32_t count) {
  uint32_t p, q;
  memset(pl, 0, sizeof *pl);
  pl->count = count;
  pl->n_words = (count + 31u) >> 5;
  for (p = 0u; p < n_parties; p++) {
    pl->bits[p] = (uint32_t *)calloc((size_t)(pl->n_words ? pl->n_words : 1u), sizeof(uint32_t));
    if (pl->bits[p] == NULL)
      return 0;
    for (q = 0u; q < n_parties; q++) {
      if (p == q)
        continue;
      pl->mac[p][q] = (uint32_t *)calloc((size_t)(4u * (count ? count : 1u)), sizeof(uint32_t));
      pl->key[p][q] = (uint32_t *)calloc((size_t)(4u * (count ? count : 1u)), sizeof(uint32_t));
      if (pl->mac[p][q] == NULL || pl->key[p][q] == NULL)
        return 0;
    }
  }
  return 1;
}

static void pool_free(AuthPool *pl) {
  uint32_t p, q;
  for (p = 0u; p < 4u; p++) {
    free(pl->bits[p]);
    pl->bits[p] = NULL;
    for (q = 0u; q < 4u; q++) {
      free(pl->mac[p][q]);
      free(pl->key[p][q]);
      pl->mac[p][q] = NULL;
      pl->key[p][q] = NULL;
    }
  }
}

static uint32_t pool_get_bit(const AuthPool *pl, uint32_t p, uint32_t idx) {
  return (pl->bits[p][idx >> 5] >> (idx & 31u)) & 1u;
}

static void pool_set_bit(AuthPool *pl, uint32_t p, uint32_t idx, uint32_t bit) {
  if (bit)
    pl->bits[p][idx >> 5] |= (1u << (idx & 31u));
  else
    pl->bits[p][idx >> 5] &= ~(1u << (idx & 31u));
}

static void pool_copy_elem(AuthPool *dst, uint32_t di, const AuthPool *src, uint32_t si, uint32_t n_parties) {
  uint32_t p, q;
  for (p = 0u; p < n_parties; p++) {
    pool_set_bit(dst, p, di, pool_get_bit(src, p, si));
    for (q = 0u; q < n_parties; q++) {
      if (p == q)
        continue;
      memcpy(dst->mac[p][q] + 4u * di, src->mac[p][q] + 4u * si, 4u * sizeof(uint32_t));
      memcpy(dst->key[p][q] + 4u * di, src->key[p][q] + 4u * si, 4u * sizeof(uint32_t));
    }
  }
}

typedef struct {
  uint32_t bits[4][16];
  uint32_t mac[4][4][2048];
  uint32_t key[4][4][2048];
} ChunkRec;

typedef struct {
  PrepCtx *ctx;
  uint32_t kind;
  uint32_t seed[8];
  uint32_t k0;
  uint32_t buf[1024];
  uint32_t pos;
  uint32_t len;
} CoinStream;

static int coin_next_word(CoinStream *cs, uint32_t *out) {
  if (cs->pos >= cs->len) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    cs->ctx->io_in[0] = cs->kind;
    cs->ctx->io_in[1] = cs->k0;
    cs->ctx->io_in[2] = 1024u;
    memcpy(cs->ctx->io_in + 3u, cs->seed, 8u * sizeof(uint32_t));
    cret = prep_call(cs->ctx, "wkTnCoins", cs->ctx->seeds[0], cs->ctx->io_in, 11u,
                     cs->buf, 1024u, &olen, &rej);
    if (cret != 0 || olen != 1024u)
      return 0;
    cs->k0 += 1024u;
    cs->pos = 0u;
    cs->len = 1024u;
  }
  *out = cs->buf[cs->pos++];
  return 1;
}

static int coin_uniform(CoinStream *cs, uint32_t bound, uint32_t *out) {
  uint32_t limit;
  if (bound <= 1u) {
    *out = 0u;
    return 1;
  }
  limit = (uint32_t)(0x100000000ULL - (0x100000000ULL % (uint64_t)bound));
  for (;;) {
    uint32_t r = 0u;
    if (!coin_next_word(cs, &r))
      return 0;
    if (limit == 0u || r < limit) {
      *out = r % bound;
      return 1;
    }
  }
}

static void prep_gather_chunk(const AuthPool *pl, const uint32_t *idxs, uint32_t cnt,
                              uint32_t n_parties, ChunkRec *cr) {
  uint32_t p, q, i;
  uint32_t nw = cnt >> 5;
  for (p = 0u; p < n_parties; p++) {
    memset(cr->bits[p], 0, (size_t)nw * sizeof(uint32_t));
    for (i = 0u; i < cnt; i++) {
      if (pool_get_bit(pl, p, idxs[i]))
        cr->bits[p][i >> 5] |= (1u << (i & 31u));
      for (q = 0u; q < n_parties; q++) {
        if (p == q)
          continue;
        memcpy(cr->mac[p][q] + 4u * i, pl->mac[p][q] + 4u * idxs[i], 4u * sizeof(uint32_t));
        memcpy(cr->key[p][q] + 4u * i, pl->key[p][q] + 4u * idxs[i], 4u * sizeof(uint32_t));
      }
    }
  }
}

static size_t prep_pack_rec(uint32_t *dst, const AuthPool *pl, const uint32_t *idxs,
                            uint32_t cnt, uint32_t me, uint32_t peer) {
  uint32_t nw = cnt >> 5;
  uint32_t i;
  memset(dst, 0, (size_t)nw * sizeof(uint32_t));
  for (i = 0u; i < cnt; i++) {
    if (pool_get_bit(pl, me, idxs[i]))
      dst[i >> 5] |= (1u << (i & 31u));
    memcpy(dst + nw + 4u * i, pl->mac[me][peer] + 4u * idxs[i], 4u * sizeof(uint32_t));
    memcpy(dst + nw + 4u * cnt + 4u * i, pl->key[peer][me] + 4u * idxs[i], 4u * sizeof(uint32_t));
  }
  return (size_t)(nw + 8u * cnt);
}

static int prep_open_chunk(PrepCtx *ctx, const ChunkRec *cr, uint32_t cnt,
                           int inject_ob, uint32_t tot_out[16], int *rejected_out) {
  uint32_t n = ctx->n_parties;
  uint32_t nw = cnt >> 5;
  uint32_t p, q, w;
  *rejected_out = 0;
  memset(tot_out, 0, (size_t)nw * sizeof(uint32_t));
  for (p = 0u; p < n; p++) {
    size_t pos = 0u, olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    int cret;
    ctx->io_in[0] = n;
    ctx->io_in[1] = p;
    ctx->io_in[2] = cnt;
    ctx->io_in[3] = WRK_DEST_ALL;
    memcpy(ctx->io_in + 4u, cr->bits[p], (size_t)nw * sizeof(uint32_t));
    pos = 4u + (size_t)nw;
    for (q = 0u; q < n; q++) {
      if (q == p)
        continue;
      memcpy(ctx->io_in + pos, cr->mac[p][q], (size_t)(4u * cnt) * sizeof(uint32_t));
      pos += (size_t)(4u * cnt);
    }
    cret = prep_call(ctx, "wkTnOpenOut", ctx->seeds[p], ctx->io_in, pos,
                     ctx->io_out, WRK_BUF_MAX, &olen, &rej);
    if (cret != 0 || !parse_segs(ctx->io_out, olen, n, segs, &sc) || sc != n - 1u)
      return 0;
    for (q = 0u; q < n; q++) {
      const WrkSeg *sob;
      uint32_t ob_copy[16u + 4u * 512u];
      size_t chk_olen = 0u;
      uint32_t chk_rej = 0u;
      if (q == p)
        continue;
      sob = find_seg(segs, sc, q, WRK_SLOT_OB);
      if (sob == NULL || sob->len != nw + 4u * cnt)
        return 0;
      memcpy(ob_copy, sob->data, sob->len * sizeof(uint32_t));
      if (inject_ob && p == 0u && q == 1u)
        ob_copy[nw] ^= 1u;
      ctx->io_in[0] = n;
      ctx->io_in[1] = q;
      ctx->io_in[2] = p;
      ctx->io_in[3] = cnt;
      memcpy(ctx->io_in + 4u, ob_copy, sob->len * sizeof(uint32_t));
      memcpy(ctx->io_in + 4u + sob->len, cr->key[p][q], (size_t)(4u * cnt) * sizeof(uint32_t));
      cret = prep_call(ctx, "wkTnOpenChk", ctx->seeds[q], ctx->io_in,
                       4u + sob->len + (size_t)(4u * cnt),
                       ctx->io_out, WRK_BUF_MAX, &chk_olen, &chk_rej);
      if (cret == 2 && chk_rej == 1u) {
        *rejected_out = 1;
        return 1;
      }
      if (cret != 0 || chk_olen != nw || memcmp(ctx->io_out, cr->bits[p], (size_t)nw * sizeof(uint32_t)) != 0)
        return 0;
    }
    for (w = 0u; w < nw; w++)
      tot_out[w] ^= cr->bits[p][w];
  }
  return 1;
}

static int prep_bk_step(PrepCtx *ctx, const char *entry, uint32_t nrec, uint32_t cnt,
                        const uint32_t *dw, const uint32_t *ew,
                        const AuthPool *const pools[4], const uint32_t *const idxs[4],
                        ChunkRec *out_rec) {
  uint32_t n = ctx->n_parties;
  uint32_t nw = cnt >> 5;
  uint32_t p, q, r;
  for (p = 0u; p < n; p++) {
    int first = 1;
    for (q = 0u; q < n; q++) {
      size_t pos = 0u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      if (p == q)
        continue;
      ctx->io_in[0] = n;
      ctx->io_in[1] = p;
      ctx->io_in[2] = q;
      ctx->io_in[3] = cnt;
      pos = 4u;
      if (nrec >= 3u) {
        memcpy(ctx->io_in + pos, dw, (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      if (nrec >= 4u) {
        memcpy(ctx->io_in + pos, ew, (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      for (r = 0u; r < nrec; r++)
        pos += prep_pack_rec(ctx->io_in + pos, pools[r], idxs[r], cnt, p, q);
      cret = prep_call(ctx, entry, ctx->seeds[p], ctx->io_in, pos,
                       ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || olen != (size_t)(nw + 8u * cnt))
        return 0;
      if (first) {
        memcpy(out_rec->bits[p], ctx->io_out, (size_t)nw * sizeof(uint32_t));
        first = 0;
      } else if (memcmp(out_rec->bits[p], ctx->io_out, (size_t)nw * sizeof(uint32_t)) != 0) {
        return 0;
      }
      memcpy(out_rec->mac[p][q], ctx->io_out + nw, (size_t)(4u * cnt) * sizeof(uint32_t));
      memcpy(out_rec->key[q][p], ctx->io_out + nw + 4u * cnt, (size_t)(4u * cnt) * sizeof(uint32_t));
    }
  }
  return 1;
}

static int prep_bit_acc_pool(PrepCtx *ctx, uint32_t p, const uint32_t coin_seed[8],
                             uint32_t acc[28], const AuthPool *pl, uint32_t k0_base,
                             uint32_t is_mask) {
  uint32_t n = ctx->n_parties;
  uint32_t acc_len = 4u + 8u * (n - 1u);
  uint32_t off = 0u;
  while (off < pl->count) {
    uint32_t chunk = pl->count - off;
    uint32_t bi, q;
    size_t pos = 0u, olen = 0u;
    uint32_t rej = 0u;
    int cret;
    if (chunk > 256u)
      chunk = 256u;
    ctx->io_in[0] = n;
    ctx->io_in[1] = p;
    ctx->io_in[2] = is_mask ? off : (k0_base + off);
    ctx->io_in[3] = chunk;
    ctx->io_in[4] = is_mask;
    memcpy(ctx->io_in + 5u, coin_seed, 8u * sizeof(uint32_t));
    memcpy(ctx->io_in + 13u, acc, (size_t)acc_len * sizeof(uint32_t));
    pos = 13u + (size_t)acc_len;
    for (bi = 0u; bi < chunk; bi++) {
      uint32_t gidx = off + bi;
      ctx->io_in[pos++] = pool_get_bit(pl, p, gidx);
      for (q = 0u; q < n; q++) {
        if (q == p)
          continue;
        memcpy(ctx->io_in + pos, pl->mac[p][q] + 4u * gidx, 4u * sizeof(uint32_t));
        pos += 4u;
        memcpy(ctx->io_in + pos, pl->key[q][p] + 4u * gidx, 4u * sizeof(uint32_t));
        pos += 4u;
      }
    }
    cret = prep_call(ctx, "wkTnBitAcc", ctx->seeds[p], ctx->io_in, pos,
                     ctx->io_out, WRK_BUF_MAX, &olen, &rej);
    if (cret != 0 || olen != acc_len)
      return 0;
    memcpy(acc, ctx->io_out, (size_t)acc_len * sizeof(uint32_t));
    off += chunk;
  }
  return 1;
}

static int prep_cot_batch(PrepCtx *ctx, uint32_t bt, uint32_t l_val, uint32_t s_val,
                          const uint32_t bot_m[4][4][1024], const uint32_t w_batch[4][240],
                          uint32_t *u_buf, uint32_t *t_buf, uint32_t *q_buf,
                          int inject_cot, int *rejected_out,
                          AuthPool *dst_pools[4], const uint32_t dst_offs[4],
                          const uint32_t dst_lens[4], uint32_t n_dst, uint32_t base_idx) {
  uint32_t n = ctx->n_parties;
  uint32_t m_batch = l_val - s_val;
  uint32_t nw_l = l_val >> 5;
  uint32_t a, b, bi, d;
  *rejected_out = 0;
  for (a = 0u; a < n; a++) {
    for (b = 0u; b < n; b++) {
      size_t olen = 0u, pos = 0u;
      uint32_t rej = 0u, sc = 0u, ch_save[8], ck_save[640];
      WrkSeg segs[WRK_SEGS_MAX];
      const WrkSeg *su, *st, *sch, *sq, *sck;
      int cret;
      if (a == b)
        continue;
      memcpy(ctx->io_in, ctx->sid, 8u * sizeof(uint32_t));
      ctx->io_in[8] = n;
      ctx->io_in[9] = a;
      ctx->io_in[10] = b;
      ctx->io_in[11] = bt;
      ctx->io_in[12] = l_val;
      ctx->io_in[13] = s_val;
      memcpy(ctx->io_in + 14u, w_batch[a], (size_t)nw_l * sizeof(uint32_t));
      cret = prep_call(ctx, "wkCotR1", ctx->seeds[a], ctx->io_in, 14u + (size_t)nw_l,
                       ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || !parse_segs(ctx->io_out, olen, n, segs, &sc))
        return 0;
      su = find_seg(segs, sc, b, WRK_SLOT_U);
      st = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_T);
      if (su == NULL || st == NULL || su->len != 4u * l_val || st->len != 4u * l_val + nw_l)
        return 0;
      memcpy(u_buf, su->data, su->len * sizeof(uint32_t));
      memcpy(t_buf, st->data, st->len * sizeof(uint32_t));

      ctx->io_in[0] = n; ctx->io_in[1] = b; ctx->io_in[2] = a;
      ctx->io_in[3] = bt; ctx->io_in[4] = l_val; ctx->io_in[5] = s_val;
      pos = 6u;
      memcpy(ctx->io_in + pos, bot_m[a][b], 1024u * sizeof(uint32_t));
      pos += 1024u;
      memcpy(ctx->io_in + pos, u_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
      pos += (size_t)(4u * l_val);
      cret = prep_call(ctx, "wkCotS1", ctx->seeds[b], ctx->io_in, pos,
                       ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || !parse_segs(ctx->io_out, olen, n, segs, &sc))
        return 0;
      sch = find_seg(segs, sc, a, WRK_SLOT_CH);
      sq = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_Q);
      if (sch == NULL || sq == NULL || sch->len != 8u || sq->len != 4u * l_val)
        return 0;
      memcpy(ch_save, sch->data, 8u * sizeof(uint32_t));
      memcpy(q_buf, sq->data, sq->len * sizeof(uint32_t));

      ctx->io_in[0] = n; ctx->io_in[1] = a; ctx->io_in[2] = b;
      ctx->io_in[3] = bt; ctx->io_in[4] = l_val; ctx->io_in[5] = s_val;
      pos = 6u;
      memcpy(ctx->io_in + pos, ch_save, 8u * sizeof(uint32_t));
      pos += 8u;
      memcpy(ctx->io_in + pos, t_buf, (size_t)(4u * l_val + nw_l) * sizeof(uint32_t));
      pos += (size_t)(4u * l_val + nw_l);
      cret = prep_call(ctx, "wkCotR2", ctx->seeds[a], ctx->io_in, pos,
                       ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || !parse_segs(ctx->io_out, olen, n, segs, &sc))
        return 0;
      sck = find_seg(segs, sc, b, WRK_SLOT_CK);
      if (sck == NULL || sck->len != 5u * s_val)
        return 0;
      memcpy(ck_save, sck->data, sck->len * sizeof(uint32_t));
      if (inject_cot && a == 0u && b == 1u)
        ck_save[0] ^= 1u;

      ctx->io_in[0] = n; ctx->io_in[1] = b; ctx->io_in[2] = a;
      ctx->io_in[3] = bt; ctx->io_in[4] = l_val; ctx->io_in[5] = s_val;
      pos = 6u;
      memcpy(ctx->io_in + pos, ch_save, 8u * sizeof(uint32_t));
      pos += 8u;
      memcpy(ctx->io_in + pos, q_buf, (size_t)(4u * l_val) * sizeof(uint32_t));
      pos += (size_t)(4u * l_val);
      memcpy(ctx->io_in + pos, ck_save, (size_t)(5u * s_val) * sizeof(uint32_t));
      pos += (size_t)(5u * s_val);
      cret = prep_call(ctx, "wkCotS2", ctx->seeds[b], ctx->io_in, pos,
                       ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret == 2 && rej == 1u) {
        *rejected_out = 1;
        return 1;
      }
      if (cret != 0 || olen != 1u || ctx->io_out[0] != m_batch)
        return 0;

      for (bi = 0u; bi < m_batch; bi++) {
        uint32_t gidx = base_idx + bi;
        for (d = 0u; d < n_dst; d++) {
          if (gidx >= dst_offs[d] && gidx < dst_offs[d] + dst_lens[d]) {
            uint32_t li = gidx - dst_offs[d];
            memcpy(dst_pools[d]->mac[a][b] + 4u * li, t_buf + 4u * bi, 4u * sizeof(uint32_t));
            memcpy(dst_pools[d]->key[a][b] + 4u * li, q_buf + 4u * bi, 4u * sizeof(uint32_t));
            break;
          }
        }
      }
    }
  }
  return 1;
}

typedef struct {
  WasmModule *mod;
  WasmInstance *inst;
  uint32_t r_del[4][4];
  uint32_t bot_m[4][4][1024];
  uint64_t calls_base;
  uint64_t steps_base;
} PrepBase;

static int prep_init_base(const char *wasm_path, uint32_t n_parties, PrepBase *base) {
  unsigned char *wasm_bytes = NULL;
  size_t wasm_len = 0u;
  uint32_t max_ctrl = 0u, p, a, b;
  char eb[256];
  WasmErr err;
  PrepCtx ctx;
  uint32_t c_bits[4][128];
  int ok = 0;

  memset(base, 0, sizeof *base);
  memset(&ctx, 0, sizeof ctx);
  wasm_bytes = read_file_all(wasm_path, &wasm_len);
  if (wasm_bytes == NULL) {
    fprintf(stderr, "wrktool: cannot read '%s'\n", wasm_path);
    return 0;
  }
  eb[0] = '\0';
  err = wasm_module_load(wasm_bytes, wasm_len, &base->mod, eb, sizeof eb);
  free(wasm_bytes);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: load failed: %s (%s)\n", wasm_err_str(err), eb);
    return 0;
  }
  err = wasm_module_validate_all(base->mod, &max_ctrl, eb, sizeof eb);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: validate failed: %s (%s)\n", wasm_err_str(err), eb);
    wasm_module_free(base->mod);
    base->mod = NULL;
    return 0;
  }
  err = wasm_instance_new(base->mod, &base->inst);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: instance_new failed: %s\n", wasm_err_str(err));
    wasm_module_free(base->mod);
    base->mod = NULL;
    return 0;
  }
  ctx.mod = base->mod;
  ctx.inst = base->inst;
  ctx.n_parties = n_parties;
  ctx.in64 = (uint64_t *)malloc((WRK_BUF_MAX + 1u) * sizeof(uint64_t));
  ctx.out64 = (uint64_t *)malloc(WRK_BUF_MAX * sizeof(uint64_t));
  ctx.io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  ctx.io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  if (ctx.in64 == NULL || ctx.out64 == NULL || ctx.io_in == NULL || ctx.io_out == NULL) {
    fputs("wrktool: out of memory\n", stderr);
    goto base_done;
  }
  gen_seed(1u, ctx.sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), ctx.seeds[p]);
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    ctx.io_in[0] = n_parties;
    ctx.io_in[1] = p;
    if (prep_call(&ctx, "wkCotInit", ctx.seeds[p], ctx.io_in, 2u, ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != 132u)
      goto base_done;
    memcpy(c_bits[p], ctx.io_out, 128u * sizeof(uint32_t));
    memcpy(base->r_del[p], ctx.io_out + 128u, 4u * sizeof(uint32_t));
  }
  for (a = 0u; a < n_parties; a++) {
    for (b = 0u; b < n_parties; b++) {
      uint32_t pc, half;
      if (a == b)
        continue;
      pc = a * n_parties + b;
      for (half = 0u; half < 2u; half++) {
        uint32_t j0 = (pc << 7) + (half << 6);
        size_t r1_len = 0u, s_len = 0u, r2_len = 0u;
        uint32_t rej = 0u;
        memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
        ctx.io_in[8] = j0; ctx.io_in[9] = 64u;
        memcpy(ctx.io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        if (prep_call(&ctx, "wkBotRecv1", ctx.seeds[b], ctx.io_in, 74u, ctx.io_out, WRK_BUF_MAX, &r1_len, &rej) != 0 || r1_len != 296u * 64u)
          goto base_done;
        memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
        ctx.io_in[8] = j0; ctx.io_in[9] = 64u;
        memcpy(ctx.io_in + 10u, ctx.io_out, r1_len * sizeof(uint32_t));
        if (prep_call(&ctx, "wkBotSend", ctx.seeds[a], ctx.io_in, 10u + r1_len, ctx.io_out, WRK_BUF_MAX, &s_len, &rej) != 0 || s_len != 560u * 64u)
          goto base_done;
        memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
        ctx.io_in[8] = j0; ctx.io_in[9] = 64u;
        memcpy(ctx.io_in + 10u, c_bits[b] + (half << 6), 64u * sizeof(uint32_t));
        memcpy(ctx.io_in + 74u, ctx.io_out, s_len * sizeof(uint32_t));
        if (prep_call(&ctx, "wkBotRecv2", ctx.seeds[b], ctx.io_in, 74u + s_len, ctx.io_out, WRK_BUF_MAX, &r2_len, &rej) != 0 || r2_len != 512u)
          goto base_done;
        memcpy(base->bot_m[a][b] + half * 512u, ctx.io_out, 512u * sizeof(uint32_t));
      }
    }
  }
  base->calls_base = ctx.calls_total;
  base->steps_base = ctx.steps_total;
  ok = 1;
base_done:
  free(ctx.io_out);
  free(ctx.io_in);
  free(ctx.out64);
  free(ctx.in64);
  if (!ok) {
    wasm_instance_free(base->inst);
    wasm_module_free(base->mod);
    base->inst = NULL;
    base->mod = NULL;
  }
  return ok;
}

typedef struct {
  AuthPool out_x, out_y, out_z, wire_pool;
  uint32_t r_del[4][4];
  uint64_t calls_total;
  uint64_t steps_total;
} PrepOut;

static void prep_out_free(PrepOut *po) {
  pool_free(&po->out_z);
  pool_free(&po->out_y);
  pool_free(&po->out_x);
  pool_free(&po->wire_pool);
}

static int prep_exec_ex(uint32_t n_parties, uint32_t m_and, uint32_t n_in,
                        uint32_t b_val, uint32_t c_val, uint32_t l_val, uint32_t s_val,
                        const char *wasm_path, int fault_mode, const char *fault_name,
                        int verbose, const PrepBase *shared_base, PrepOut *keep_out) {
  uint32_t m_raw, m_raw_pad, n_wire, n_wire_pad, m_batch, nb_a, nb_b;
  PrepBase own_base;
  const PrepBase *base = shared_base;
  PrepCtx ctx;
  uint32_t r_del[4][4];
  uint32_t bot_m[4][4][1024];
  uint32_t *u_buf = NULL, *t_buf = NULL, *q_buf = NULL;
  AuthPool wire_pool, mask_pool, raw_x, raw_y, raw_z, out_x, out_y, out_z;
  ChunkRec *cr0 = NULL, *cr1 = NULL, *cr2 = NULL;
  uint32_t *perm = NULL, *surv2 = NULL;
  uint32_t coin_seed[8], acc[4][28], opened_z[4][20], c_share[4][4], c_tot[4];
  uint32_t cm_store[4][8], op_store[4][64];
  uint32_t p, q, a, b, bt, w, k, round, off;
  uint32_t mac_bad = 0u, tri_bad = 0u;
  uint64_t s_prev = 0u, c_prev = 0u;
  int rc = 1;

  memset(&own_base, 0, sizeof own_base);
  memset(&ctx, 0, sizeof ctx);
  memset(&wire_pool, 0, sizeof wire_pool);
  memset(&mask_pool, 0, sizeof mask_pool);
  memset(&raw_x, 0, sizeof raw_x);
  memset(&raw_y, 0, sizeof raw_y);
  memset(&raw_z, 0, sizeof raw_z);
  memset(&out_x, 0, sizeof out_x);
  memset(&out_y, 0, sizeof out_y);
  memset(&out_z, 0, sizeof out_z);

  m_raw = b_val * b_val * m_and + c_val;
  m_raw_pad = (m_raw + 31u) & ~31u;
  n_wire = n_in + m_and;
  n_wire_pad = (n_wire + 3u) & ~3u;
  m_batch = l_val - s_val;
  nb_a = (n_wire_pad + 2u * m_raw_pad + 128u + m_batch - 1u) / m_batch;
  nb_b = (m_raw_pad + m_batch - 1u) / m_batch;
  verbose = verbose || (m_raw >= 50000u);

  if (base == NULL) {
    if (!prep_init_base(wasm_path, n_parties, &own_base))
      return 2;
    base = &own_base;
  }
  ctx.mod = base->mod;
  ctx.inst = base->inst;
  ctx.n_parties = n_parties;
  ctx.calls_total = (shared_base == NULL) ? base->calls_base : 0u;
  ctx.steps_total = (shared_base == NULL) ? base->steps_base : 0u;
  c_prev = ctx.calls_total;
  s_prev = ctx.steps_total;
  memcpy(r_del, base->r_del, sizeof r_del);
  memcpy(bot_m, base->bot_m, sizeof bot_m);
  if (verbose && shared_base == NULL)
    fprintf(stderr, "[prep] phase 1 base-OT: calls=%llu steps=%llu\n",
            (unsigned long long)ctx.calls_total, (unsigned long long)ctx.steps_total);

  ctx.in64 = (uint64_t *)malloc((WRK_BUF_MAX + 1u) * sizeof(uint64_t));
  ctx.out64 = (uint64_t *)malloc(WRK_BUF_MAX * sizeof(uint64_t));
  ctx.io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  ctx.io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  u_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  t_buf = (uint32_t *)malloc((size_t)(4u * l_val + (l_val >> 5)) * sizeof(uint32_t));
  q_buf = (uint32_t *)malloc((size_t)(4u * l_val) * sizeof(uint32_t));
  cr0 = (ChunkRec *)calloc(1u, sizeof *cr0);
  cr1 = (ChunkRec *)calloc(1u, sizeof *cr1);
  cr2 = (ChunkRec *)calloc(1u, sizeof *cr2);
  perm = (uint32_t *)malloc((size_t)m_raw * sizeof(uint32_t));
  surv2 = (uint32_t *)malloc((size_t)(b_val * m_and) * sizeof(uint32_t));
  if (ctx.in64 == NULL || ctx.out64 == NULL || ctx.io_in == NULL || ctx.io_out == NULL ||
      u_buf == NULL || t_buf == NULL || q_buf == NULL || cr0 == NULL || cr1 == NULL || cr2 == NULL ||
      perm == NULL || surv2 == NULL ||
      !pool_alloc(&wire_pool, n_parties, n_wire_pad) ||
      !pool_alloc(&mask_pool, n_parties, 128u) ||
      !pool_alloc(&raw_x, n_parties, m_raw_pad) ||
      !pool_alloc(&raw_y, n_parties, m_raw_pad) ||
      !pool_alloc(&raw_z, n_parties, m_raw_pad) ||
      !pool_alloc(&out_x, n_parties, m_and) ||
      !pool_alloc(&out_y, n_parties, m_and) ||
      !pool_alloc(&out_z, n_parties, m_and)) {
    fputs("wrktool: out of memory\n", stderr);
    goto done;
  }

  gen_seed(1u, ctx.sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), ctx.seeds[p]);

  /* Phase 2: random OOS17 COT for wire_pool, raw_x, raw_y, mask_pool. */
  {
    AuthPool *dst_pools[4];
    uint32_t dst_offs[4], dst_lens[4];
    dst_pools[0] = &wire_pool; dst_offs[0] = 0u; dst_lens[0] = n_wire_pad;
    dst_pools[1] = &raw_x; dst_offs[1] = n_wire_pad; dst_lens[1] = m_raw_pad;
    dst_pools[2] = &raw_y; dst_offs[2] = n_wire_pad + m_raw_pad; dst_lens[2] = m_raw_pad;
    dst_pools[3] = &mask_pool; dst_offs[3] = n_wire_pad + 2u * m_raw_pad; dst_lens[3] = 128u;
    for (bt = 0u; bt < nb_a; bt++) {
      uint32_t w_batch[4][240];
      uint32_t nw_l = l_val >> 5;
      uint32_t base_idx = bt * m_batch;
      uint32_t bi, d;
      int rejected = 0;
      for (p = 0u; p < n_parties; p++) {
        size_t olen = 0u;
        uint32_t rej = 0u;
        ctx.io_in[0] = 1u; ctx.io_in[1] = bt * l_val; ctx.io_in[2] = l_val;
        if (prep_call(&ctx, "wkTnRand", ctx.seeds[p], ctx.io_in, 3u, ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != nw_l)
          goto done;
        memcpy(w_batch[p], ctx.io_out, (size_t)nw_l * sizeof(uint32_t));
        for (bi = m_batch; bi < l_val; bi++)
          w_batch[p][bi >> 5] &= ~(1u << (bi & 31u));
        for (bi = 0u; bi < m_batch; bi++) {
          uint32_t gidx = base_idx + bi;
          uint32_t bit = (w_batch[p][bi >> 5] >> (bi & 31u)) & 1u;
          for (d = 0u; d < 4u; d++) {
            if (gidx >= dst_offs[d] && gidx < dst_offs[d] + dst_lens[d]) {
              pool_set_bit(dst_pools[d], p, gidx - dst_offs[d], bit);
              break;
            }
          }
        }
      }
      if (!prep_cot_batch(&ctx, bt, l_val, s_val, bot_m, w_batch, u_buf, t_buf, q_buf,
                          (fault_mode == PREP_FAULT_COT && bt == 0u), &rejected,
                          dst_pools, dst_offs, dst_lens, 4u, base_idx))
        goto done;
      if (rejected) {
        if (fault_mode == PREP_FAULT_COT) {
          printf("wrktool prep fault COT: rejected (wkCotS2, status 2 code 1)\n");
          rc = 0;
          goto done;
        }
        fprintf(stderr, "wrktool: unexpected COT reject at batch %u\n", bt);
        goto done;
      }
    }
  }
  if (verbose) {
    fprintf(stderr, "[prep] phase 2 COT-A (%u batches): calls=%llu steps=%llu\n",
            nb_a, (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }

  /* Phase 3: raw AND triples (wkTriD, wkTriW, wkTriZ) in 512-bit chunks. */
  for (off = 0u; off < m_raw_pad; off += 512u) {
    uint32_t chunk = m_raw_pad - off;
    uint32_t nw, ow;
    uint32_t tri_d[4][4][16], tri_u[4][4][16], tri_w[4][4][16];
    if (chunk > 512u)
      chunk = 512u;
    nw = chunk >> 5;
    ow = off >> 5;
    for (p = 0u; p < n_parties; p++) {
      for (q = 0u; q < n_parties; q++) {
        size_t olen = 0u;
        uint32_t rej = 0u, sc = 0u;
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *sd, *su;
        if (p == q)
          continue;
        ctx.io_in[0] = n_parties; ctx.io_in[1] = p; ctx.io_in[2] = q;
        ctx.io_in[3] = off; ctx.io_in[4] = chunk;
        memcpy(ctx.io_in + 5u, raw_x.key[q][p] + 4u * off, (size_t)(4u * chunk) * sizeof(uint32_t));
        memcpy(ctx.io_in + 5u + (size_t)(4u * chunk), raw_y.bits[p] + ow, (size_t)nw * sizeof(uint32_t));
        if (prep_call(&ctx, "wkTriD", ctx.seeds[p], ctx.io_in, 5u + (size_t)(4u * chunk + nw),
                      ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
            !parse_segs(ctx.io_out, olen, n_parties, segs, &sc))
          goto done;
        sd = find_seg(segs, sc, q, WRK_SLOT_D);
        su = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_UB);
        if (sd == NULL || su == NULL || sd->len != nw || su->len != nw)
          goto done;
        memcpy(tri_d[p][q], sd->data, (size_t)nw * sizeof(uint32_t));
        memcpy(tri_u[p][q], su->data, (size_t)nw * sizeof(uint32_t));
      }
    }
    if (fault_mode == PREP_FAULT_TRI_D && off == 0u)
      tri_d[0][1][0] ^= 0xffffffffu;
    for (a = 0u; a < n_parties; a++) {
      for (b = 0u; b < n_parties; b++) {
        size_t olen = 0u;
        uint32_t rej = 0u, sc = 0u;
        WrkSeg segs[WRK_SEGS_MAX];
        const WrkSeg *sw;
        if (a == b)
          continue;
        ctx.io_in[0] = n_parties; ctx.io_in[1] = a; ctx.io_in[2] = b;
        ctx.io_in[3] = off; ctx.io_in[4] = chunk;
        memcpy(ctx.io_in + 5u, raw_x.mac[a][b] + 4u * off, (size_t)(4u * chunk) * sizeof(uint32_t));
        memcpy(ctx.io_in + 5u + (size_t)(4u * chunk), raw_x.bits[a] + ow, (size_t)nw * sizeof(uint32_t));
        memcpy(ctx.io_in + 5u + (size_t)(4u * chunk + nw), tri_d[b][a], (size_t)nw * sizeof(uint32_t));
        if (prep_call(&ctx, "wkTriW", ctx.seeds[a], ctx.io_in, 5u + (size_t)(4u * chunk + 2u * nw),
                      ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
            !parse_segs(ctx.io_out, olen, n_parties, segs, &sc))
          goto done;
        sw = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_WB);
        if (sw == NULL || sw->len != nw)
          goto done;
        memcpy(tri_w[a][b], sw->data, (size_t)nw * sizeof(uint32_t));
      }
    }
    for (p = 0u; p < n_parties; p++) {
      size_t pos = 0u, olen = 0u;
      uint32_t rej = 0u;
      ctx.io_in[0] = n_parties; ctx.io_in[1] = p; ctx.io_in[2] = chunk;
      memcpy(ctx.io_in + 3u, raw_x.bits[p] + ow, (size_t)nw * sizeof(uint32_t));
      memcpy(ctx.io_in + 3u + nw, raw_y.bits[p] + ow, (size_t)nw * sizeof(uint32_t));
      pos = 3u + 2u * (size_t)nw;
      for (q = 0u; q < n_parties; q++) {
        if (q == p)
          continue;
        memcpy(ctx.io_in + pos, tri_w[p][q], (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      for (q = 0u; q < n_parties; q++) {
        if (q == p)
          continue;
        memcpy(ctx.io_in + pos, tri_u[p][q], (size_t)nw * sizeof(uint32_t));
        pos += (size_t)nw;
      }
      if (prep_call(&ctx, "wkTriZ", ctx.seeds[p], ctx.io_in, pos,
                    ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != nw)
        goto done;
      memcpy(raw_z.bits[p] + ow, ctx.io_out, (size_t)nw * sizeof(uint32_t));
    }
  }
  /* Corrupt raw z BEFORE chosen-input COT so MACs are valid (tests Step I CC / Step II SAC). */
  if (fault_mode == PREP_FAULT_CC) {
    for (w = 0u; w < raw_z.n_words; w++)
      raw_z.bits[0][w] ^= 0xffffffffu;
  } else if (fault_mode == PREP_FAULT_SAC) {
    raw_z.bits[0][0] ^= 2u;
  }
  if (verbose) {
    fprintf(stderr, "[prep] phase 3 raw triples: calls=%llu steps=%llu\n",
            (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }

  /* Phase 4: chosen-input OOS17 COT to authenticate [z]. */
  {
    AuthPool *dst_pools[4];
    uint32_t dst_offs[4], dst_lens[4];
    dst_pools[0] = &raw_z; dst_offs[0] = 0u; dst_lens[0] = m_raw_pad;
    for (k = 0u; k < nb_b; k++) {
      uint32_t w_batch[4][240];
      uint32_t base_idx = k * m_batch;
      uint32_t bi;
      int rejected = 0;
      memset(w_batch, 0, sizeof w_batch);
      for (p = 0u; p < n_parties; p++) {
        for (bi = 0u; bi < m_batch && base_idx + bi < m_raw_pad; bi++) {
          if (pool_get_bit(&raw_z, p, base_idx + bi))
            w_batch[p][bi >> 5] |= (1u << (bi & 31u));
        }
      }
      if (!prep_cot_batch(&ctx, nb_a + k, l_val, s_val, bot_m, w_batch, u_buf, t_buf, q_buf,
                          0, &rejected, dst_pools, dst_offs, dst_lens, 1u, base_idx) || rejected)
        goto done;
    }
  }
  if (verbose) {
    fprintf(stderr, "[prep] phase 4 COT-B [z] (%u batches): calls=%llu steps=%llu\n",
            nb_b, (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }

  /* Phase 5: F_Commit + F_Rand -> coin_seed. */
  memset(coin_seed, 0, sizeof coin_seed);
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u, sc = 0u, r8[8];
    WrkSeg segs[WRK_SEGS_MAX];
    const WrkSeg *scm, *sop;
    ctx.io_in[0] = 2u; ctx.io_in[1] = 0u; ctx.io_in[2] = 512u;
    if (prep_call(&ctx, "wkTnRand", ctx.seeds[p], ctx.io_in, 3u, ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != 16u)
      goto done;
    memcpy(r8, ctx.io_out, 8u * sizeof(uint32_t));
    memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
    ctx.io_in[8] = n_parties; ctx.io_in[9] = p; ctx.io_in[10] = 0u; ctx.io_in[11] = 8u;
    memcpy(ctx.io_in + 12u, r8, 8u * sizeof(uint32_t));
    if (prep_call(&ctx, "wkTnCommit", ctx.seeds[p], ctx.io_in, 20u, ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
        !parse_segs(ctx.io_out, olen, n_parties, segs, &sc))
      goto done;
    scm = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_CM);
    sop = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_OP);
    if (scm == NULL || sop == NULL || scm->len != 8u || sop->len != 16u)
      goto done;
    memcpy(cm_store[p], scm->data, 8u * sizeof(uint32_t));
    memcpy(op_store[p], sop->data, 16u * sizeof(uint32_t));
  }
  if (fault_mode == PREP_FAULT_CM)
    cm_store[0][0] ^= 1u;
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret;
    memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
    ctx.io_in[8] = n_parties; ctx.io_in[9] = 1u; ctx.io_in[10] = p;
    ctx.io_in[11] = 0u; ctx.io_in[12] = 8u;
    memcpy(ctx.io_in + 13u, cm_store[p], 8u * sizeof(uint32_t));
    memcpy(ctx.io_in + 21u, op_store[p], 16u * sizeof(uint32_t));
    cret = prep_call(&ctx, "wkTnOpen", ctx.seeds[1], ctx.io_in, 37u, ctx.io_out, WRK_BUF_MAX, &olen, &rej);
    if (fault_mode == PREP_FAULT_CM && p == 0u) {
      if (cret == 2 && rej == 1u) {
        printf("wrktool prep fault CM: rejected (wkTnOpen, status 2 code 1)\n");
        rc = 0;
        goto done;
      }
      goto done;
    }
    if (cret != 0 || olen != 8u)
      goto done;
    for (w = 0u; w < 8u; w++)
      coin_seed[w] ^= ctx.io_out[w];
  }

  /* Phase 6: Fig. 4.16 bits check over wire + x + y + z + 128 mask bits. */
  memset(c_tot, 0, sizeof c_tot);
  for (p = 0u; p < n_parties; p++) {
    uint32_t acc_len = 4u + 8u * (n_parties - 1u);
    memset(acc[p], 0, (size_t)acc_len * sizeof(uint32_t));
    if (!prep_bit_acc_pool(&ctx, p, coin_seed, acc[p], &wire_pool, 0u, 0u) ||
        !prep_bit_acc_pool(&ctx, p, coin_seed, acc[p], &raw_x, n_wire_pad, 0u) ||
        !prep_bit_acc_pool(&ctx, p, coin_seed, acc[p], &raw_y, n_wire_pad + m_raw_pad, 0u) ||
        !prep_bit_acc_pool(&ctx, p, coin_seed, acc[p], &raw_z, n_wire_pad + 2u * m_raw_pad, 0u) ||
        !prep_bit_acc_pool(&ctx, p, coin_seed, acc[p], &mask_pool, 0u, 1u))
      goto done;
    memcpy(c_share[p], acc[p], 4u * sizeof(uint32_t));
    for (w = 0u; w < 4u; w++)
      c_tot[w] ^= c_share[p][w];
  }
  for (p = 0u; p < n_parties; p++) {
    size_t pos = 0u, olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    const WrkSeg *scm, *sop;
    uint32_t k_z = 4u + 4u * n_parties;
    memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
    ctx.io_in[8] = n_parties; ctx.io_in[9] = p; ctx.io_in[10] = 1u;
    memcpy(ctx.io_in + 11u, c_tot, 4u * sizeof(uint32_t));
    memcpy(ctx.io_in + 15u, c_share[p], 4u * sizeof(uint32_t));
    pos = 19u;
    memcpy(ctx.io_in + pos, acc[p] + 4u, (size_t)(8u * (n_parties - 1u)) * sizeof(uint32_t));
    pos += (size_t)(8u * (n_parties - 1u));
    if (prep_call(&ctx, "wkTnBitZ", ctx.seeds[p], ctx.io_in, pos, ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
        !parse_segs(ctx.io_out, olen, n_parties, segs, &sc))
      goto done;
    scm = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_CM);
    sop = find_seg(segs, sc, WRK_DEST_SELF, WRK_SLOT_OP);
    if (scm == NULL || sop == NULL || scm->len != 8u || sop->len != k_z + 8u)
      goto done;
    memcpy(cm_store[p], scm->data, 8u * sizeof(uint32_t));
    memcpy(op_store[p], sop->data, (size_t)(k_z + 8u) * sizeof(uint32_t));
  }
  for (p = 0u; p < n_parties; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    uint32_t k_z = 4u + 4u * n_parties;
    memcpy(ctx.io_in, ctx.sid, 8u * sizeof(uint32_t));
    ctx.io_in[8] = n_parties; ctx.io_in[9] = 0u; ctx.io_in[10] = p;
    ctx.io_in[11] = 1u; ctx.io_in[12] = k_z;
    memcpy(ctx.io_in + 13u, cm_store[p], 8u * sizeof(uint32_t));
    memcpy(ctx.io_in + 21u, op_store[p], (size_t)(k_z + 8u) * sizeof(uint32_t));
    if (prep_call(&ctx, "wkTnOpen", ctx.seeds[0], ctx.io_in, 21u + (size_t)(k_z + 8u),
                  ctx.io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != k_z)
      goto done;
    memcpy(opened_z[p], ctx.io_out, (size_t)k_z * sizeof(uint32_t));
  }
  if (fault_mode == PREP_FAULT_BITS)
    opened_z[0][4] ^= 1u;
  for (p = 0u; p < n_parties; p++) {
    size_t pos = 0u, olen = 0u;
    uint32_t rej = 0u;
    uint32_t k_z = 4u + 4u * n_parties;
    int cret;
    ctx.io_in[0] = n_parties; ctx.io_in[1] = p;
    pos = 2u;
    for (q = 0u; q < n_parties; q++) {
      memcpy(ctx.io_in + pos, opened_z[q], (size_t)k_z * sizeof(uint32_t));
      pos += (size_t)k_z;
    }
    for (q = 0u; q < n_parties; q++) {
      uint32_t pi = (q < p) ? q : (q - 1u);
      if (q == p)
        continue;
      memcpy(ctx.io_in + pos, acc[p] + 4u + 8u * pi + 4u, 4u * sizeof(uint32_t));
      pos += 4u;
    }
    if (fault_mode == PREP_FAULT_BITS && p == 0u)
      continue;
    cret = prep_call(&ctx, "wkTnBitChk", ctx.seeds[p], ctx.io_in, pos,
                     ctx.io_out, WRK_BUF_MAX, &olen, &rej);
    if (fault_mode == PREP_FAULT_BITS && p != 0u) {
      if (cret == 2 && rej == 1u) {
        printf("wrktool prep fault BITS: rejected (wkTnBitChk, status 2 code 1)\n");
        rc = 0;
        goto done;
      }
      goto done;
    }
    if (cret != 0 || olen != 1u || ctx.io_out[0] != 1u)
      goto done;
  }
  if (verbose) {
    fprintf(stderr, "[prep] phase 5+6 F_Commit+bits check: calls=%llu steps=%llu\n",
            (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }

  /* Phase 7: Pi_TripleBucketing (HSS17 Fig. 4.17).
   * Step I: F_Rand kind 2 picks c raw triples; open x, y, z; reject unless x & y == z. */
  for (k = 0u; k < m_raw; k++)
    perm[k] = k;
  {
    CoinStream cs;
    memset(&cs, 0, sizeof cs);
    cs.ctx = &ctx;
    cs.kind = 2u;
    memcpy(cs.seed, coin_seed, 8u * sizeof(uint32_t));
    for (k = 0u; k < c_val; k++) {
      uint32_t j = 0u, tmp;
      if (!coin_uniform(&cs, m_raw - k, &j))
        goto done;
      tmp = perm[k];
      perm[k] = perm[k + j];
      perm[k + j] = tmp;
    }
  }
  for (off = 0u; off < c_val; off += 512u) {
    uint32_t rem = c_val - off;
    uint32_t cnt, nw, i;
    uint32_t idxs[512], x_tot[16], y_tot[16], z_tot[16];
    int rej_x = 0, rej_y = 0, rej_z = 0;
    if (rem > 512u)
      rem = 512u;
    cnt = (rem + 31u) & ~31u;
    nw = cnt >> 5;
    for (i = 0u; i < cnt; i++)
      idxs[i] = perm[off + (i < rem ? i : (rem - 1u))];
    prep_gather_chunk(&raw_x, idxs, cnt, n_parties, cr0);
    if (!prep_open_chunk(&ctx, cr0, cnt, (fault_mode == PREP_FAULT_OB && off == 0u), x_tot, &rej_x))
      goto done;
    if (rej_x) {
      if (fault_mode == PREP_FAULT_OB) {
        printf("wrktool prep fault OB: rejected (wkTnOpenChk, status 2 code 1)\n");
        rc = 0;
        goto done;
      }
      goto done;
    }
    prep_gather_chunk(&raw_y, idxs, cnt, n_parties, cr0);
    if (!prep_open_chunk(&ctx, cr0, cnt, 0, y_tot, &rej_y) || rej_y)
      goto done;
    prep_gather_chunk(&raw_z, idxs, cnt, n_parties, cr0);
    if (!prep_open_chunk(&ctx, cr0, cnt, 0, z_tot, &rej_z) || rej_z)
      goto done;
    for (w = 0u; w < nw; w++) {
      uint32_t mask = 0xffffffffu;
      if ((w + 1u) * 32u > rem) {
        uint32_t bits_left = rem - w * 32u;
        mask = bits_left >= 32u ? 0xffffffffu : ((1u << bits_left) - 1u);
      }
      if (((x_tot[w] & y_tot[w]) ^ z_tot[w]) & mask) {
        if (fault_mode == PREP_FAULT_CC || fault_mode == PREP_FAULT_TRI_D) {
          printf("wrktool prep fault %s: rejected (step1 cut-and-choose)\n", fault_name);
          rc = 0;
          goto done;
        }
        fprintf(stderr, "wrktool: FAIL Step I cut-and-choose mismatch\n");
        goto done;
      }
    }
  }

  /* Permutation of remaining B^2 * m triples via F_Rand kind 3 (Fisher-Yates). */
  {
    uint32_t rem_tri = b_val * b_val * m_and;
    CoinStream cs;
    memset(&cs, 0, sizeof cs);
    cs.ctx = &ctx;
    cs.kind = 3u;
    memcpy(cs.seed, coin_seed, 8u * sizeof(uint32_t));
    for (k = rem_tri; k > 1u; k--) {
      uint32_t j = 0u, tmp;
      if (!coin_uniform(&cs, k, &j))
        goto done;
      tmp = perm[c_val + k - 1u];
      perm[c_val + k - 1u] = perm[c_val + j];
      perm[c_val + j] = tmp;
    }
  }

  /* Step II: B*m buckets of B; sacrifice B - 1 triples against survivor 0. */
  {
    uint32_t n_b2 = b_val * m_and;
    for (k = 0u; k < n_b2; k++)
      surv2[k] = perm[c_val + k * b_val];
    for (round = 1u; round < b_val; round++) {
      for (off = 0u; off < n_b2; off += 512u) {
        uint32_t rem = n_b2 - off;
        uint32_t cnt, nw, i;
        uint32_t idx_a[512], idx_b[512], d_tot[16], e_tot[16], f_tot[16];
        const AuthPool *pl2[4], *pl4[4];
        const uint32_t *ix2[4], *ix4[4];
        int rej = 0;
        if (rem > 512u)
          rem = 512u;
        cnt = (rem + 31u) & ~31u;
        nw = cnt >> 5;
        for (i = 0u; i < cnt; i++) {
          uint32_t bi_k = off + (i < rem ? i : (rem - 1u));
          idx_a[i] = surv2[bi_k];
          idx_b[i] = perm[c_val + bi_k * b_val + round];
        }
        pl2[0] = &raw_x; pl2[1] = &raw_x; pl2[2] = NULL; pl2[3] = NULL;
        ix2[0] = idx_a; ix2[1] = idx_b; ix2[2] = NULL; ix2[3] = NULL;
        if (!prep_bk_step(&ctx, "wkBkDE", 2u, cnt, NULL, NULL, pl2, ix2, cr0))
          goto done;
        if (!prep_open_chunk(&ctx, cr0, cnt, 0, d_tot, &rej) || rej)
          goto done;
        pl2[0] = &raw_y; pl2[1] = &raw_y;
        if (!prep_bk_step(&ctx, "wkBkDE", 2u, cnt, NULL, NULL, pl2, ix2, cr1))
          goto done;
        if (!prep_open_chunk(&ctx, cr1, cnt, 0, e_tot, &rej) || rej)
          goto done;
        pl4[0] = &raw_z; pl4[1] = &raw_z; pl4[2] = &raw_y; pl4[3] = &raw_x;
        ix4[0] = idx_a; ix4[1] = idx_b; ix4[2] = idx_a; ix4[3] = idx_a;
        if (!prep_bk_step(&ctx, "wkBkF", 4u, cnt, d_tot, e_tot, pl4, ix4, cr2))
          goto done;
        if (!prep_open_chunk(&ctx, cr2, cnt, 0, f_tot, &rej) || rej)
          goto done;
        for (w = 0u; w < nw; w++) {
          uint32_t mask = 0xffffffffu;
          if ((w + 1u) * 32u > rem) {
            uint32_t bits_left = rem - w * 32u;
            mask = bits_left >= 32u ? 0xffffffffu : ((1u << bits_left) - 1u);
          }
          if (f_tot[w] & mask) {
            if (fault_mode == PREP_FAULT_SAC || fault_mode == PREP_FAULT_TRI_D) {
              printf("wrktool prep fault %s: rejected (step2 sacrifice)\n", fault_name);
              rc = 0;
              goto done;
            }
            fprintf(stderr, "wrktool: FAIL Step II sacrifice f != 0\n");
            goto done;
          }
        }
      }
    }
  }
  if (verbose) {
    fprintf(stderr, "[prep] phase 7 Step I+II sacrifice: calls=%llu steps=%llu\n",
            (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }

  /* Step III: m buckets of B survivors; fold into out_x, out_y, out_z. */
  for (k = 0u; k < m_and; k++) {
    uint32_t s0 = surv2[k * b_val];
    pool_copy_elem(&out_x, k, &raw_x, s0, n_parties);
    pool_copy_elem(&out_y, k, &raw_y, s0, n_parties);
    pool_copy_elem(&out_z, k, &raw_z, s0, n_parties);
  }
  for (round = 1u; round < b_val; round++) {
    for (off = 0u; off < m_and; off += 512u) {
      uint32_t rem = m_and - off;
      uint32_t cnt, i;
      uint32_t idx_a[512], idx_b[512], d_tot[16];
      const AuthPool *pl2[4], *pl3[4];
      const uint32_t *ix2[4], *ix3[4];
      int rej = 0;
      if (rem > 512u)
        rem = 512u;
      cnt = (rem + 31u) & ~31u;
      for (i = 0u; i < cnt; i++) {
        uint32_t bi_k = off + (i < rem ? i : (rem - 1u));
        idx_a[i] = bi_k;
        idx_b[i] = surv2[bi_k * b_val + round];
      }
      pl2[0] = &out_y; pl2[1] = &raw_y; pl2[2] = NULL; pl2[3] = NULL;
      ix2[0] = idx_a; ix2[1] = idx_b; ix2[2] = NULL; ix2[3] = NULL;
      if (!prep_bk_step(&ctx, "wkBkDE", 2u, cnt, NULL, NULL, pl2, ix2, cr0))
        goto done;
      if (!prep_open_chunk(&ctx, cr0, cnt, 0, d_tot, &rej) || rej)
        goto done;
      pl2[0] = &out_x; pl2[1] = &raw_x;
      if (!prep_bk_step(&ctx, "wkBkDE", 2u, cnt, NULL, NULL, pl2, ix2, cr1))
        goto done;
      pl3[0] = &out_z; pl3[1] = &raw_z; pl3[2] = &raw_x; pl3[3] = NULL;
      ix3[0] = idx_a; ix3[1] = idx_b; ix3[2] = idx_b; ix3[3] = NULL;
      if (!prep_bk_step(&ctx, "wkBkComb", 3u, cnt, d_tot, NULL, pl3, ix3, cr2))
        goto done;
      for (i = 0u; i < rem; i++) {
        uint32_t dst_i = off + i;
        for (p = 0u; p < n_parties; p++) {
          pool_set_bit(&out_x, p, dst_i, (cr1->bits[p][i >> 5] >> (i & 31u)) & 1u);
          pool_set_bit(&out_z, p, dst_i, (cr2->bits[p][i >> 5] >> (i & 31u)) & 1u);
          for (q = 0u; q < n_parties; q++) {
            if (p == q)
              continue;
            memcpy(out_x.mac[p][q] + 4u * dst_i, cr1->mac[p][q] + 4u * i, 4u * sizeof(uint32_t));
            memcpy(out_x.key[p][q] + 4u * dst_i, cr1->key[p][q] + 4u * i, 4u * sizeof(uint32_t));
            memcpy(out_z.mac[p][q] + 4u * dst_i, cr2->mac[p][q] + 4u * i, 4u * sizeof(uint32_t));
            memcpy(out_z.key[p][q] + 4u * dst_i, cr2->key[p][q] + 4u * i, 4u * sizeof(uint32_t));
          }
        }
      }
    }
  }

  /* Phase 8: Clear verification (XOR/AND + MAC invariant on all m triples and n_wire bits). */
  if (verbose) {
    fprintf(stderr, "[prep] phase 7 Step III combine: calls=%llu steps=%llu\n",
            (unsigned long long)(ctx.calls_total - c_prev), (unsigned long long)(ctx.steps_total - s_prev));
    c_prev = ctx.calls_total; s_prev = ctx.steps_total;
  }
  for (k = 0u; k < m_and; k++) {
    uint32_t xv = 0u, yv = 0u, zv = 0u;
    for (p = 0u; p < n_parties; p++) {
      xv ^= pool_get_bit(&out_x, p, k);
      yv ^= pool_get_bit(&out_y, p, k);
      zv ^= pool_get_bit(&out_z, p, k);
      for (q = 0u; q < n_parties; q++) {
        uint32_t bx, by, bz;
        if (p == q)
          continue;
        bx = 0u - pool_get_bit(&out_x, p, k);
        by = 0u - pool_get_bit(&out_y, p, k);
        bz = 0u - pool_get_bit(&out_z, p, k);
        for (w = 0u; w < 4u; w++) {
          if (out_x.mac[p][q][4u * k + w] != (out_x.key[p][q][4u * k + w] ^ (bx & r_del[q][w])))
            mac_bad++;
          if (out_y.mac[p][q][4u * k + w] != (out_y.key[p][q][4u * k + w] ^ (by & r_del[q][w])))
            mac_bad++;
          if (out_z.mac[p][q][4u * k + w] != (out_z.key[p][q][4u * k + w] ^ (bz & r_del[q][w])))
            mac_bad++;
        }
      }
    }
    if ((xv & yv) != zv)
      tri_bad++;
  }
  for (k = 0u; k < n_wire; k++) {
    for (p = 0u; p < n_parties; p++) {
      uint32_t bw = 0u - pool_get_bit(&wire_pool, p, k);
      for (q = 0u; q < n_parties; q++) {
        if (p == q)
          continue;
        for (w = 0u; w < 4u; w++) {
          if (wire_pool.mac[p][q][4u * k + w] != (wire_pool.key[p][q][4u * k + w] ^ (bw & r_del[q][w])))
            mac_bad++;
        }
      }
    }
  }

  if (fault_mode != PREP_FAULT_NONE) {
    fprintf(stderr, "wrktool: FAIL fault %s was not rejected\n", fault_name);
    goto done;
  }
  rc = (tri_bad == 0u && mac_bad == 0u) ? 0 : 1;
  if (keep_out == NULL) {
    printf("wrktool prep n=%u and=%u in=%u B=%u c=%u L=%u s=%u: triples %u, bits %u, clear %s, tri_bad %u, mac_bad %u, calls %llu, steps %llu\n",
           n_parties, m_and, n_in, b_val, c_val, l_val, s_val,
           m_and, n_wire, (tri_bad == 0u && mac_bad == 0u) ? "ok" : "FAIL",
           tri_bad, mac_bad, (unsigned long long)ctx.calls_total, (unsigned long long)ctx.steps_total);
  } else if (rc == 0) {
    keep_out->out_x = out_x; memset(&out_x, 0, sizeof out_x);
    keep_out->out_y = out_y; memset(&out_y, 0, sizeof out_y);
    keep_out->out_z = out_z; memset(&out_z, 0, sizeof out_z);
    keep_out->wire_pool = wire_pool; memset(&wire_pool, 0, sizeof wire_pool);
    memcpy(keep_out->r_del, r_del, sizeof r_del);
    keep_out->calls_total = ctx.calls_total;
    keep_out->steps_total = ctx.steps_total;
  }

done:
  pool_free(&out_z);
  pool_free(&out_y);
  pool_free(&out_x);
  pool_free(&raw_z);
  pool_free(&raw_y);
  pool_free(&raw_x);
  pool_free(&mask_pool);
  pool_free(&wire_pool);
  free(surv2);
  free(perm);
  free(cr2);
  free(cr1);
  free(cr0);
  free(q_buf);
  free(t_buf);
  free(u_buf);
  free(ctx.io_out);
  free(ctx.io_in);
  free(ctx.out64);
  free(ctx.in64);
  if (shared_base == NULL) {
    wasm_instance_free(own_base.inst);
    wasm_module_free(own_base.mod);
  }
  return rc;
}

static int prep_exec(uint32_t n_parties, uint32_t m_and, uint32_t n_in,
                     uint32_t b_val, uint32_t c_val, uint32_t l_val, uint32_t s_val,
                     const char *wasm_path, int fault_mode, const char *fault_name,
                     int verbose, const PrepBase *shared_base) {
  return prep_exec_ex(n_parties, m_and, n_in, b_val, c_val, l_val, s_val,
                      wasm_path, fault_mode, fault_name, verbose, shared_base, NULL);
}

static int cmd_prep(int argc, char **argv) {
  uint32_t n_parties = 0u, m_and = 0u, n_in = 0u;
  uint32_t b_val = 0u, c_val = 0u, l_val = 4096u, s_val = 40u;
  const char *wasm_path = "build/wrk.wasm";
  const char *fault_name = NULL;
  int fault_mode = PREP_FAULT_NONE;
  int opt_i = 0, verbose = 0;

  if (argc < 4 || !parse_u32(argv[2], &n_parties)) {
    fputs("usage: wrktool prep N (1/1|4/3|64/32 | AND IN) [--B b] [--c c] [--L l] [--s s] [--wasm PATH] [--fault SPEC]\n", stderr);
    return 2;
  }
  if (strcmp(argv[3], "1/1") == 0) {
    m_and = 15u; n_in = 6u; b_val = 9u; c_val = 9u; opt_i = 4;
  } else if (strcmp(argv[3], "4/3") == 0) {
    m_and = 159u; n_in = 21u; b_val = 6u; c_val = 6u; opt_i = 4;
  } else if (strcmp(argv[3], "64/32") == 0) {
    m_and = 24676u; n_in = 288u; b_val = 4u; c_val = 4u; opt_i = 4;
  } else if (argc >= 5 && parse_u32(argv[3], &m_and) && parse_u32(argv[4], &n_in)) {
    b_val = 4u; c_val = 4u; opt_i = 5;
  } else {
    fprintf(stderr, "wrktool: unknown circuit '%s' (use 1/1, 4/3, 64/32, or AND IN)\n", argv[3]);
    return 2;
  }
  for (; opt_i < argc; opt_i++) {
    if (strcmp(argv[opt_i], "--B") == 0 && opt_i + 1 < argc) {
      if (!parse_u32(argv[++opt_i], &b_val)) return 2;
    } else if (strcmp(argv[opt_i], "--c") == 0 && opt_i + 1 < argc) {
      if (!parse_u32(argv[++opt_i], &c_val)) return 2;
    } else if (strcmp(argv[opt_i], "--L") == 0 && opt_i + 1 < argc) {
      if (!parse_u32(argv[++opt_i], &l_val)) return 2;
    } else if (strcmp(argv[opt_i], "--s") == 0 && opt_i + 1 < argc) {
      if (!parse_u32(argv[++opt_i], &s_val)) return 2;
    } else if (strcmp(argv[opt_i], "--wasm") == 0 && opt_i + 1 < argc) {
      wasm_path = argv[++opt_i];
    } else if (strcmp(argv[opt_i], "--stats") == 0) {
      verbose = 1;
    } else if (strcmp(argv[opt_i], "--fault") == 0 && opt_i + 1 < argc) {
      fault_name = argv[++opt_i];
      if (!parse_prep_fault(fault_name, &fault_mode)) {
        fputs("wrktool: bad prep --fault (use COT|CM|OB|BITS|CC|SAC|TRI_D)\n", stderr);
        return 2;
      }
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[opt_i]);
      return 2;
    }
  }
  if (n_parties < 2u || n_parties > 4u || m_and == 0u || b_val < 2u || c_val == 0u ||
      l_val == 0u || (l_val & 511u) != 0u || l_val > 7680u || (s_val != 40u && s_val != 128u) || l_val <= s_val) {
    fputs("wrktool: invalid prep parameters\n", stderr);
    return 2;
  }
  {
    uint64_t square = (uint64_t)b_val * b_val;
    uint64_t raw_limit = (UINT32_MAX / 4u) & ~UINT32_C(31);
    uint64_t raw_pad, wire_pad, batches_a, batch_rows = l_val - s_val;
    /* Check before multiplying by m_and, including overflow of uint64_t. */
    if (c_val > raw_limit || square > (raw_limit - c_val) / m_and) {
      fputs("wrktool: prep counts exceed pool index range\n", stderr);
      return 2;
    }
    raw_pad = (square * m_and + c_val + 31u) & ~UINT64_C(31);
    wire_pad = ((uint64_t)n_in + m_and + 3u) & ~UINT64_C(3);
    batches_a = (wire_pad + 2u * raw_pad + 128u + batch_rows - 1u) / batch_rows;
    if (wire_pad > UINT32_MAX / 4u ||
        wire_pad + 3u * raw_pad + 128u > UINT32_MAX - (uint64_t)l_val ||
        batches_a > UINT32_MAX / l_val) {
      fputs("wrktool: prep counts exceed stream index range\n", stderr);
      return 2;
    }
  }
  return prep_exec(n_parties, m_and, n_in, b_val, c_val, l_val, s_val, wasm_path, fault_mode, fault_name, verbose, NULL);
}

static int cmd_abort(int argc, char **argv) {
  static const int FAULTS[6] = {
    PREP_FAULT_COT, PREP_FAULT_CM, PREP_FAULT_OB,
    PREP_FAULT_BITS, PREP_FAULT_CC, PREP_FAULT_SAC
  };
  static const char *const FNAMES[6] = {
    "COT", "CM", "OB", "BITS", "CC", "SAC"
  };
  uint32_t n_parties = 0u, k, ok = 0u;
  const char *wasm_path = "build/wrk.wasm";
  PrepBase base;
  int i;

  if (argc < 3 || !parse_u32(argv[2], &n_parties) || n_parties < 2u || n_parties > 4u) {
    fputs("usage: wrktool abort N [--wasm PATH]\n", stderr);
    return 2;
  }
  for (i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--wasm") == 0 && i + 1 < argc) {
      wasm_path = argv[++i];
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[i]);
      return 2;
    }
  }
  if (!prep_init_base(wasm_path, n_parties, &base))
    return 2;
  for (k = 0u; k < 6u; k++) {
    if (prep_exec(n_parties, 4u, 2u, 2u, 1u, 512u, 40u, wasm_path, FAULTS[k], FNAMES[k], 0, &base) == 0)
      ok++;
  }
  wasm_instance_free(base.inst);
  wasm_module_free(base.mod);
  printf("wrktool abort n=%u: %u/6 rejected (COT CM OB BITS CC SAC)\n", n_parties, ok);
  return ok == 6u ? 0 : 1;
}

/* S14b4 U4 (U1-design Sec. 4, 10): Bristol Fashion circuit text, topology
   only (no crypto). Header "G W", then "6 w_o w_m w_wl w_s w_hc w_so", then
   "1 1", then one gate per line: "2 1 a b out XOR", "2 1 a b out AND" or
   "1 1 a out INV". Gate g writes wire n_in + g; the output wire is W - 1.
   Input bits are LSB first. Base wires = the n_in input wires, then the AND
   outputs in file order. */
enum {
  BR_OP_XOR = 0,
  BR_OP_INV = 1,
  BR_OP_AND = 2,
  BR_INPUTS = 6,
  BR_GATES_MAX = 1 << 20,
  BR_CHUNK_GATES = 512,
  BR_CD_CHUNK_GATES = 8192
};

typedef struct {
  uint32_t op, a, b; /* b = 0 for INV */
} BrGate;

typedef struct {
  uint32_t n_gates, n_wires, n_in, n_and;
  uint32_t in_w[BR_INPUTS];
  BrGate *gates;
  uint32_t *base;      /* wire -> base index; UINT32_MAX for an XOR or INV output */
  uint32_t *lin_order; /* gates by garbling level (bucket 0 = the AND gates) */
  uint32_t *lin_start; /* d_lin + 2 bucket bounds into lin_order */
  uint32_t *all_order; /* gates by evaluation level (bucket 0 is empty) */
  uint32_t *all_start; /* d_all + 2 bucket bounds into all_order */
  uint32_t d_lin, d_all;
} BrCirc;

typedef struct {
  const unsigned char *p, *end;
} BrCur;

static void br_free(BrCirc *c) {
  free(c->gates);
  free(c->base);
  free(c->lin_order);
  free(c->lin_start);
  free(c->all_order);
  free(c->all_start);
  memset(c, 0, sizeof(*c));
}

static int br_is_space(unsigned char ch) {
  return ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t';
}

static void br_skip(BrCur *cur) {
  while (cur->p < cur->end && br_is_space(*cur->p))
    cur->p++;
}

static int br_u32(BrCur *cur, uint32_t *out) {
  uint64_t v = 0u;
  int digits = 0;
  br_skip(cur);
  while (cur->p < cur->end && *cur->p >= '0' && *cur->p <= '9') {
    v = v * 10u + (uint64_t)(*cur->p - '0');
    if (v > UINT32_MAX) return 0;
    cur->p++;
    digits++;
  }
  if (digits == 0 || (cur->p < cur->end && !br_is_space(*cur->p))) return 0;
  *out = (uint32_t)v;
  return 1;
}

static int br_op(BrCur *cur, uint32_t *out) {
  br_skip(cur);
  if (cur->end - cur->p < 3) return 0;
  if (memcmp(cur->p, "XOR", 3) == 0) {
    *out = BR_OP_XOR;
  } else if (memcmp(cur->p, "INV", 3) == 0) {
    *out = BR_OP_INV;
  } else if (memcmp(cur->p, "AND", 3) == 0) {
    *out = BR_OP_AND;
  } else {
    return 0;
  }
  cur->p += 3;
  return cur->p == cur->end || br_is_space(*cur->p);
}

/* Stable counting sort of the gates by level (lvl[g] in 0..depth). Bucket l
   is order[start[l] .. start[l + 1]), in file order. */
static int br_sort_levels(const uint32_t *lvl, uint32_t n_gates, uint32_t depth, uint32_t **order_out, uint32_t **start_out) {
  uint32_t *order = (uint32_t *)malloc((size_t)n_gates * sizeof(uint32_t));
  uint32_t *start = (uint32_t *)calloc((size_t)depth + 2u, sizeof(uint32_t));
  uint32_t *fill = (uint32_t *)calloc((size_t)depth + 1u, sizeof(uint32_t));
  uint32_t g, l;
  if (order == NULL || start == NULL || fill == NULL) {
    free(order);
    free(start);
    free(fill);
    return 0;
  }
  for (g = 0u; g < n_gates; g++)
    start[lvl[g] + 1u]++;
  for (l = 0u; l <= depth; l++) {
    start[l + 1u] += start[l];
    fill[l] = start[l];
  }
  for (g = 0u; g < n_gates; g++)
    order[fill[lvl[g]]++] = g;
  free(fill);
  *order_out = order;
  *start_out = start;
  return 1;
}

/* Calls of one level pass: the sum over levels 1..depth of
   ceil(gates in the level / chunk). */
static uint64_t br_calls(const uint32_t *start, uint32_t depth, uint32_t chunk) {
  uint64_t calls = 0u;
  uint32_t l;
  for (l = 1u; l <= depth; l++)
    calls += ((uint64_t)(start[l + 1u] - start[l]) + chunk - 1u) / chunk;
  return calls;
}

/* wkCdStep calls: fixed chunks of 8192 gates in file order. */
static uint32_t br_cd_calls(uint32_t n_gates) {
  return (n_gates + (uint32_t)BR_CD_CHUNK_GATES - 1u) / (uint32_t)BR_CD_CHUNK_GATES;
}

/* Parses the text into c. Returns 1, or 0 with *why set (c is then empty). */
static int br_parse(const unsigned char *text, size_t len, BrCirc *c, const char **why) {
  BrCur cur;
  uint32_t niv = 0u, nov = 0u, out_w = 0u, g, k;
  uint32_t *lin_w = NULL, *all_w = NULL;
  uint64_t n_in = 0u;
  int ok = 0;

  memset(c, 0, sizeof(*c));
  cur.p = text;
  cur.end = text + len;
  *why = "header";
  if (!br_u32(&cur, &c->n_gates) || !br_u32(&cur, &c->n_wires) || !br_u32(&cur, &niv) || niv != (uint32_t)BR_INPUTS)
    goto done;
  for (k = 0u; k < (uint32_t)BR_INPUTS; k++) {
    if (!br_u32(&cur, &c->in_w[k]) || c->in_w[k] == 0u || c->in_w[k] > 64u) goto done;
    n_in += c->in_w[k];
  }
  if (!br_u32(&cur, &nov) || nov != 1u || !br_u32(&cur, &out_w) || out_w != 1u) goto done;
  *why = "counts";
  if (c->n_gates == 0u || c->n_gates > (uint32_t)BR_GATES_MAX || (uint64_t)c->n_wires != n_in + c->n_gates) goto done;
  c->n_in = (uint32_t)n_in;
  *why = "out of memory";
  c->gates = (BrGate *)calloc(c->n_gates, sizeof(BrGate));
  c->base = (uint32_t *)calloc(c->n_wires, sizeof(uint32_t));
  lin_w = (uint32_t *)calloc(c->n_wires, sizeof(uint32_t));
  all_w = (uint32_t *)calloc(c->n_wires, sizeof(uint32_t));
  if (c->gates == NULL || c->base == NULL || lin_w == NULL || all_w == NULL) goto done;
  for (k = 0u; k < c->n_in; k++)
    c->base[k] = k;
  *why = "gate";
  for (g = 0u; g < c->n_gates; g++) {
    uint32_t nin = 0u, nout = 0u, a = 0u, b = 0u, w = 0u, op = 0u, wire = c->n_in + g, la, lb;
    if (!br_u32(&cur, &nin) || !br_u32(&cur, &nout) || nout != 1u || (nin != 1u && nin != 2u)) goto done;
    if (!br_u32(&cur, &a) || (nin == 2u && !br_u32(&cur, &b)) || !br_u32(&cur, &w) || !br_op(&cur, &op)) goto done;
    if ((op == (uint32_t)BR_OP_INV) != (nin == 1u) || a >= wire || b >= wire || w != wire) goto done;
    c->gates[g].op = op;
    c->gates[g].a = a;
    c->gates[g].b = b;
    la = all_w[a];
    lb = nin == 2u ? all_w[b] : 0u;
    all_w[wire] = 1u + (la > lb ? la : lb);
    if (all_w[wire] > c->d_all) c->d_all = all_w[wire];
    if (op == (uint32_t)BR_OP_AND) {
      c->base[wire] = c->n_in + c->n_and;
      c->n_and++;
    } else {
      c->base[wire] = UINT32_MAX;
      la = lin_w[a];
      lb = nin == 2u ? lin_w[b] : 0u;
      lin_w[wire] = 1u + (la > lb ? la : lb);
      if (lin_w[wire] > c->d_lin) c->d_lin = lin_w[wire];
    }
  }
  *why = "trailing text";
  br_skip(&cur);
  if (cur.p != cur.end) goto done;
  *why = "out of memory";
  if (!br_sort_levels(lin_w + c->n_in, c->n_gates, c->d_lin, &c->lin_order, &c->lin_start) ||
      !br_sort_levels(all_w + c->n_in, c->n_gates, c->d_all, &c->all_order, &c->all_start))
    goto done;
  *why = "";
  ok = 1;
done:
  free(lin_w);
  free(all_w);
  if (!ok) br_free(c);
  return ok;
}

/* Puts the 6 values (o m wl s hc so) on the input wires, LSB first. Returns
   0 if a value does not fit its width. */
static int br_put_inputs(const BrCirc *c, const uint64_t *vals, uint8_t *wires) {
  uint32_t k, bit, w = 0u;
  for (k = 0u; k < (uint32_t)BR_INPUTS; k++) {
    if (c->in_w[k] < 64u && (vals[k] >> c->in_w[k]) != 0u) return 0;
    for (bit = 0u; bit < c->in_w[k]; bit++)
      wires[w++] = (uint8_t)((vals[k] >> bit) & 1u);
  }
  return 1;
}

/* Clear evaluation on bits (XOR, INV, AND). wires has n_wires bytes and its
   first n_in bytes hold the inputs. Returns the output bit (wire W - 1). */
static uint32_t br_eval_clear(const BrCirc *c, uint8_t *wires) {
  uint32_t g;
  for (g = 0u; g < c->n_gates; g++) {
    const BrGate *gt = &c->gates[g];
    uint8_t a = wires[gt->a], b = wires[gt->b];
    if (gt->op == (uint32_t)BR_OP_XOR) {
      wires[c->n_in + g] = (uint8_t)(a ^ b);
    } else if (gt->op == (uint32_t)BR_OP_INV) {
      wires[c->n_in + g] = (uint8_t)(a ^ 1u);
    } else {
      wires[c->n_in + g] = (uint8_t)(a & b);
    }
  }
  return wires[c->n_wires - 1u];
}

/* Online faults (U1-design Sec. 10), one bit each. */
enum {
  ON_FAULT_NONE = 0,
  ON_FAULT_MULD,
  ON_FAULT_LAM,
  ON_FAULT_GC,
  ON_FAULT_KEY,
  ON_FAULT_SIG,
  ON_FAULT_CD,
  ON_FAULT_OUT,
  ON_FAULT_COUNT
};

static const char *const ON_FAULT_NAMES[ON_FAULT_COUNT] = {"", "MULD", "LAM", "GC", "KEY", "SIG", "CD", "OUT"};

static int parse_online_fault(const char *s, int *out) {
  int k;
  for (k = 1; k < ON_FAULT_COUNT; k++) {
    if (strcmp(s, ON_FAULT_NAMES[k]) == 0) {
      *out = k;
      return 1;
    }
  }
  return 0;
}

/* e2e presets. vals = o m wl s hc so. The 4/3 and 64/32 values are the
   S13b Share fixture of test/ir/t1-rows.txt line 47 (Q-S14b4-U4-D1 (a)):
   settleT4 runs on pf 1 and pf 2; the 1/1 run prints "settle na". */
typedef struct {
  const char *name, *circ;
  uint32_t m_and, n_in, b_val, c_val, pf;
  uint64_t vals[BR_INPUTS];
} E2ePreset;

static const E2ePreset E2E_PRESETS[3] = {
  {"1/1", "test/bristol/tiny.txt", 15u, 6u, 9u, 9u, 0u, {1u, 1u, 1u, 0u, 1u, 1u}},
  {"4/3", "test/bristol/small.txt", 159u, 21u, 6u, 6u, 1u, {3u, 2u, 2u, 1u, 2u, 4u}},
  {"64/32", "test/bristol/full.txt", 24676u, 288u, 4u, 4u, 2u, {3u, 2u, 2u, 1u, 2u, 4u}}
};

/* S14b4 U4 part 4 (D2a): garbling helpers and online driver. */
typedef struct {
  uint32_t n_parties;
  size_t arec_w;
  size_t wrec_w;
  uint32_t *wrec[4]; /* n_wires * wrec_w Words per party: AREC(lambda_w) ++ k0_w */
  uint32_t *c_tilde; /* n_and * 16 * n_parties Words: joined garbled rows */
} GarbleState;

static void garble_state_free(GarbleState *gs) {
  uint32_t p;
  for (p = 0u; p < 4u; p++) {
    free(gs->wrec[p]);
    gs->wrec[p] = NULL;
  }
  free(gs->c_tilde);
  gs->c_tilde = NULL;
}

static int file_readable(const char *path) {
  FILE *fp = fopen(path, "rb");
  if (fp == NULL) {
    fprintf(stderr, "wrktool: cannot read '%s'\n", path);
    return 0;
  }
  fclose(fp);
  return 1;
}

static int wasm_load_inst(const char *path, WasmModule **mod_out, WasmInstance **inst_out) {
  unsigned char *bytes;
  size_t len = 0u;
  uint32_t max_ctrl = 0u;
  char eb[256];
  WasmErr err;
  *mod_out = NULL;
  *inst_out = NULL;
  bytes = read_file_all(path, &len);
  if (bytes == NULL) {
    fprintf(stderr, "wrktool: cannot read '%s'\n", path);
    return 0;
  }
  eb[0] = '\0';
  err = wasm_module_load(bytes, len, mod_out, eb, sizeof eb);
  free(bytes);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: load failed: %s (%s)\n", wasm_err_str(err), eb);
    return 0;
  }
  err = wasm_module_validate_all(*mod_out, &max_ctrl, eb, sizeof eb);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: validate failed: %s (%s)\n", wasm_err_str(err), eb);
    wasm_module_free(*mod_out);
    *mod_out = NULL;
    return 0;
  }
  err = wasm_instance_new(*mod_out, inst_out);
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: instance_new failed: %s\n", wasm_err_str(err));
    wasm_module_free(*mod_out);
    *mod_out = NULL;
    return 0;
  }
  return 1;
}

static size_t arec_words(uint32_t n) {
  return (size_t)(1u + 8u * (n - 1u));
}

static size_t wrec_words(uint32_t n) {
  return arec_words(n) + 4u;
}

static void pack_pool_arec(uint32_t *dst, const AuthPool *pl, uint32_t n, uint32_t me, uint32_t idx) {
  uint32_t q;
  size_t pos = 1u;
  dst[0] = pool_get_bit(pl, me, idx);
  for (q = 0u; q < n; q++) {
    if (q == me) continue;
    memcpy(dst + pos, pl->mac[me][q] + 4u * idx, 4u * sizeof(uint32_t));
    pos += 4u;
    memcpy(dst + pos, pl->key[q][me] + 4u * idx, 4u * sizeof(uint32_t));
    pos += 4u;
  }
}

static void arec_to_chunk(ChunkRec *cr, uint32_t n, uint32_t me, uint32_t i, const uint32_t *arec) {
  uint32_t q;
  size_t pos = 1u;
  if (arec[0])
    cr->bits[me][i >> 5] |= (1u << (i & 31u));
  for (q = 0u; q < n; q++) {
    if (q == me) continue;
    memcpy(cr->mac[me][q] + 4u * i, arec + pos, 4u * sizeof(uint32_t));
    pos += 4u;
    memcpy(cr->key[q][me] + 4u * i, arec + pos, 4u * sizeof(uint32_t));
    pos += 4u;
  }
}

static int check_arec_macs(uint32_t n, const uint32_t r_del[4][4], const uint32_t *const arecs[4]) {
  uint32_t p, q, w;
  for (p = 0u; p < n; p++) {
    uint32_t bp = arecs[p][0];
    uint32_t mask;
    if (bp > 1u) return 0;
    mask = 0u - bp;
    for (q = 0u; q < n; q++) {
      uint32_t qi, pi;
      const uint32_t *mq, *kp;
      if (q == p) continue;
      qi = (q < p) ? q : (q - 1u);
      pi = (p < q) ? p : (p - 1u);
      mq = arecs[p] + 1u + 8u * qi;
      kp = arecs[q] + 1u + 8u * pi + 4u;
      for (w = 0u; w < 4u; w++) {
        if (mq[w] != (kp[w] ^ (mask & r_del[q][w]))) return 0;
      }
    }
  }
  return 1;
}

static int e2e_gb_wires(PrepCtx *on_ctx, const BrCirc *circ, const PrepOut *po, GarbleState *gs, int verbose) {
  uint32_t n = on_ctx->n_parties;
  uint32_t n_base = circ->n_in + circ->n_and;
  uint32_t n_base_pad = (n_base + 3u) & ~3u;
  uint32_t *base_k0[4] = {NULL, NULL, NULL, NULL};
  uint64_t c0 = on_ctx->calls_total, s0 = on_ctx->steps_total;
  uint32_t p, k0, w, lvl, off, i, g;
  int ok = 0;

  for (p = 0u; p < n; p++) {
    base_k0[p] = (uint32_t *)calloc((size_t)(4u * (n_base ? n_base : 1u)), sizeof(uint32_t));
    gs->wrec[p] = (uint32_t *)calloc((size_t)circ->n_wires * gs->wrec_w, sizeof(uint32_t));
    if (base_k0[p] == NULL || gs->wrec[p] == NULL) {
      fputs("wrktool: out of memory in e2e_gb_wires\n", stderr);
      goto done;
    }
  }
  for (k0 = 0u; k0 < n_base_pad; k0 += 4096u) {
    uint32_t cnt = n_base_pad - k0;
    uint32_t take;
    if (cnt > 4096u) cnt = 4096u;
    take = (k0 + cnt <= n_base) ? cnt : (n_base - k0);
    for (p = 0u; p < n; p++) {
      size_t olen = 0u;
      uint32_t rej = 0u;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = k0;
      on_ctx->io_in[3] = cnt;
      if (prep_call(on_ctx, "wkGbKeys", on_ctx->seeds[p], on_ctx->io_in, 4u,
                    on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != (size_t)(4u * cnt)) {
        fprintf(stderr, "wrktool: FAIL wkGbKeys p=%u k0=%u cnt=%u\n", p, k0, cnt);
        goto done;
      }
      memcpy(base_k0[p] + 4u * k0, on_ctx->io_out, (size_t)(4u * take) * sizeof(uint32_t));
    }
  }
  for (w = 0u; w < circ->n_wires; w++) {
    uint32_t bi = circ->base[w];
    if (bi == UINT32_MAX) continue;
    for (p = 0u; p < n; p++) {
      uint32_t *dst = gs->wrec[p] + (size_t)w * gs->wrec_w;
      pack_pool_arec(dst, &po->wire_pool, n, p, bi);
      memcpy(dst + gs->arec_w, base_k0[p] + 4u * bi, 4u * sizeof(uint32_t));
    }
  }
  for (p = 0u; p < 4u; p++) {
    free(base_k0[p]);
    base_k0[p] = NULL;
  }
  for (lvl = 1u; lvl <= circ->d_lin; lvl++) {
    uint32_t s = circ->lin_start[lvl], e = circ->lin_start[lvl + 1u];
    for (off = s; off < e; off += (uint32_t)BR_CHUNK_GATES) {
      uint32_t cnt = e - off;
      if (cnt > (uint32_t)BR_CHUNK_GATES) cnt = (uint32_t)BR_CHUNK_GATES;
      for (p = 0u; p < n; p++) {
        size_t pos = 3u, olen = 0u;
        uint32_t rej = 0u;
        on_ctx->io_in[0] = n;
        on_ctx->io_in[1] = p;
        on_ctx->io_in[2] = cnt;
        for (i = 0u; i < cnt; i++) {
          const BrGate *gt = &circ->gates[circ->lin_order[off + i]];
          on_ctx->io_in[pos++] = gt->op;
          memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->a * gs->wrec_w, gs->wrec_w * sizeof(uint32_t));
          pos += gs->wrec_w;
          if (gt->op == (uint32_t)BR_OP_INV) {
            memset(on_ctx->io_in + pos, 0, gs->wrec_w * sizeof(uint32_t));
          } else {
            memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->b * gs->wrec_w, gs->wrec_w * sizeof(uint32_t));
          }
          pos += gs->wrec_w;
        }
        if (prep_call(on_ctx, "wkGbLin", on_ctx->seeds[p], on_ctx->io_in, pos,
                      on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != (size_t)cnt * gs->wrec_w) {
          fprintf(stderr, "wrktool: FAIL wkGbLin lvl=%u p=%u cnt=%u\n", lvl, p, cnt);
          goto done;
        }
        for (i = 0u; i < cnt; i++) {
          uint32_t out_w = circ->n_in + circ->lin_order[off + i];
          memcpy(gs->wrec[p] + (size_t)out_w * gs->wrec_w,
                 on_ctx->io_out + (size_t)i * gs->wrec_w, gs->wrec_w * sizeof(uint32_t));
        }
      }
    }
  }
  for (w = 0u; w < circ->n_wires; w++) {
    const uint32_t *arecs[4] = {NULL, NULL, NULL, NULL};
    for (p = 0u; p < n; p++) arecs[p] = gs->wrec[p] + (size_t)w * gs->wrec_w;
    if (!check_arec_macs(n, po->r_del, arecs)) {
      fprintf(stderr, "wrktool: FAIL wire MAC invariant at wire %u\n", w);
      goto done;
    }
  }
  for (g = 0u; g < circ->n_gates; g++) {
    const BrGate *gt = &circ->gates[g];
    uint32_t ow = circ->n_in + g, k;
    if (gt->op == (uint32_t)BR_OP_AND) continue;
    for (p = 0u; p < n; p++) {
      const uint32_t *wu = gs->wrec[p] + (size_t)gt->a * gs->wrec_w;
      const uint32_t *wv = gs->wrec[p] + (size_t)gt->b * gs->wrec_w;
      const uint32_t *ww = gs->wrec[p] + (size_t)ow * gs->wrec_w;
      uint32_t exp_b = (gt->op == (uint32_t)BR_OP_INV) ? (wu[0] ^ (p == 0u ? 1u : 0u)) : (wu[0] ^ wv[0]);
      if (ww[0] != exp_b) {
        fprintf(stderr, "wrktool: FAIL linear gate %u bit mismatch p=%u\n", g, p);
        goto done;
      }
      for (k = 0u; k < 4u; k++) {
        uint32_t exp_k = (gt->op == (uint32_t)BR_OP_INV) ? wu[gs->arec_w + k] : (wu[gs->arec_w + k] ^ wv[gs->arec_w + k]);
        if (ww[gs->arec_w + k] != exp_k) {
          fprintf(stderr, "wrktool: FAIL linear gate %u key mismatch p=%u\n", g, p);
          goto done;
        }
      }
    }
  }
  if (verbose)
    fprintf(stderr, "[e2e] garble keys+lin: calls=%llu steps=%llu\n",
            (unsigned long long)(on_ctx->calls_total - c0), (unsigned long long)(on_ctx->steps_total - s0));
  ok = 1;
done:
  for (p = 0u; p < 4u; p++) free(base_k0[p]);
  return ok;
}

static int e2e_gb_mult(PrepCtx *wrk_ctx, PrepCtx *on_ctx, const BrCirc *circ, const PrepOut *po,
                       const GarbleState *gs, uint32_t *luvw[4], int fault, int *detected, int verbose) {
  uint32_t n = on_ctx->n_parties;
  ChunkRec *cr_d = NULL, *cr_e = NULL;
  uint64_t cw0 = wrk_ctx->calls_total, sw0 = wrk_ctx->steps_total;
  uint64_t co0 = on_ctx->calls_total, so0 = on_ctx->steps_total;
  uint32_t p, off, i, ai;
  int ok = 0;

  if (circ->lin_start[0] != 0u || circ->lin_start[1] != circ->n_and) {
    fputs("wrktool: FAIL bad AND bucket bounds\n", stderr);
    return 0;
  }
  cr_d = (ChunkRec *)calloc(1u, sizeof *cr_d);
  cr_e = (ChunkRec *)calloc(1u, sizeof *cr_e);
  if (cr_d == NULL || cr_e == NULL) {
    fputs("wrktool: out of memory in e2e_gb_mult\n", stderr);
    goto done;
  }
  for (p = 0u; p < n; p++) {
    luvw[p] = (uint32_t *)calloc((size_t)circ->n_and * gs->arec_w, sizeof(uint32_t));
    if (luvw[p] == NULL) {
      fputs("wrktool: out of memory in e2e_gb_mult\n", stderr);
      goto done;
    }
  }
  for (off = 0u; off < circ->n_and; off += (uint32_t)BR_CHUNK_GATES) {
    uint32_t rem = circ->n_and - off;
    uint32_t cnt_open, d_tot[16], e_tot[16];
    int open_rej = 0;
    if (rem > (uint32_t)BR_CHUNK_GATES) rem = (uint32_t)BR_CHUNK_GATES;
    cnt_open = (rem + 31u) & ~31u;
    memset(cr_d, 0, sizeof *cr_d);
    memset(cr_e, 0, sizeof *cr_e);
    for (p = 0u; p < n; p++) {
      size_t pos = 3u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = rem;
      for (i = 0u; i < rem; i++) {
        uint32_t g = circ->lin_order[off + i];
        const BrGate *gt = &circ->gates[g];
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->a * gs->wrec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
        pack_pool_arec(on_ctx->io_in + pos, &po->out_x, n, p, off + i);
        pos += gs->arec_w;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->b * gs->wrec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
        pack_pool_arec(on_ctx->io_in + pos, &po->out_y, n, p, off + i);
        pos += gs->arec_w;
      }
      cret = prep_call(on_ctx, "wkGbMulDE", on_ctx->seeds[p], on_ctx->io_in, pos,
                       on_ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || olen != (size_t)(2u * rem) * gs->arec_w) {
        fprintf(stderr, "wrktool: FAIL wkGbMulDE off=%u p=%u\n", off, p);
        goto done;
      }
      for (i = 0u; i < cnt_open; i++) {
        uint32_t src_i = (i < rem) ? i : (rem - 1u);
        arec_to_chunk(cr_d, n, p, i, on_ctx->io_out + (size_t)(2u * src_i) * gs->arec_w);
        arec_to_chunk(cr_e, n, p, i, on_ctx->io_out + (size_t)(2u * src_i + 1u) * gs->arec_w);
      }
    }
    if (!prep_open_chunk(wrk_ctx, cr_d, cnt_open, fault == ON_FAULT_MULD && off == 0u, d_tot, &open_rej)) {
      fprintf(stderr, "wrktool: FAIL open d off=%u\n", off);
      goto done;
    }
    if (open_rej) {
      if (fault == ON_FAULT_MULD) {
        *detected = 1;
        goto done;
      }
      fprintf(stderr, "wrktool: FAIL unexpected open d reject off=%u\n", off);
      goto done;
    }
    if (!prep_open_chunk(wrk_ctx, cr_e, cnt_open, 0, e_tot, &open_rej)) {
      fprintf(stderr, "wrktool: FAIL open e off=%u\n", off);
      goto done;
    }
    if (open_rej) {
      fprintf(stderr, "wrktool: FAIL unexpected open e reject off=%u\n", off);
      goto done;
    }
    for (p = 0u; p < n; p++) {
      size_t pos = 3u, olen = 0u;
      uint32_t rej = 0u;
      int cret;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = rem;
      for (i = 0u; i < rem; i++) {
        uint32_t ow = circ->n_in + circ->lin_order[off + i];
        on_ctx->io_in[pos++] = (d_tot[i >> 5] >> (i & 31u)) & 1u;
        on_ctx->io_in[pos++] = (e_tot[i >> 5] >> (i & 31u)) & 1u;
        pack_pool_arec(on_ctx->io_in + pos, &po->out_x, n, p, off + i);
        pos += gs->arec_w;
        pack_pool_arec(on_ctx->io_in + pos, &po->out_y, n, p, off + i);
        pos += gs->arec_w;
        pack_pool_arec(on_ctx->io_in + pos, &po->out_z, n, p, off + i);
        pos += gs->arec_w;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)ow * gs->wrec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
      }
      cret = prep_call(on_ctx, "wkGbMulZ", on_ctx->seeds[p], on_ctx->io_in, pos,
                       on_ctx->io_out, WRK_BUF_MAX, &olen, &rej);
      if (cret != 0 || olen != (size_t)rem * gs->arec_w) {
        fprintf(stderr, "wrktool: FAIL wkGbMulZ off=%u p=%u\n", off, p);
        goto done;
      }
      memcpy(luvw[p] + (size_t)off * gs->arec_w, on_ctx->io_out, (size_t)rem * gs->arec_w * sizeof(uint32_t));
    }
  }
  for (ai = 0u; ai < circ->n_and; ai++) {
    uint32_t g = circ->lin_order[ai];
    const BrGate *gt = &circ->gates[g];
    uint32_t ow = circ->n_in + g;
    uint32_t lu_x = 0u, lv_x = 0u, lw_x = 0u, luvw_x = 0u;
    const uint32_t *arecs[4] = {NULL, NULL, NULL, NULL};
    for (p = 0u; p < n; p++) {
      arecs[p] = luvw[p] + (size_t)ai * gs->arec_w;
      lu_x ^= gs->wrec[p][(size_t)gt->a * gs->wrec_w];
      lv_x ^= gs->wrec[p][(size_t)gt->b * gs->wrec_w];
      lw_x ^= gs->wrec[p][(size_t)ow * gs->wrec_w];
      luvw_x ^= arecs[p][0];
    }
    if (!check_arec_macs(n, po->r_del, arecs) || luvw_x != ((lu_x & lv_x) ^ lw_x)) {
      fprintf(stderr, "wrktool: FAIL Pi_Mult invariant at and=%u (gate %u)\n", ai, g);
      goto done;
    }
  }
  if (verbose)
    fprintf(stderr, "[e2e] garble Pi_Mult: calls=%llu steps=%llu\n",
            (unsigned long long)((wrk_ctx->calls_total - cw0) + (on_ctx->calls_total - co0)),
            (unsigned long long)((wrk_ctx->steps_total - sw0) + (on_ctx->steps_total - so0)));
  ok = 1;
done:
  free(cr_e);
  free(cr_d);
  return ok;
}

static int e2e_gb_tables(PrepCtx *on_ctx, const BrCirc *circ, GarbleState *gs,
                         uint32_t *const luvw[4], int verbose) {
  uint32_t n = on_ctx->n_parties;
  uint32_t total_blks = circ->n_and * n;
  size_t total_words = (size_t)total_blks * 16u;
  uint32_t max_blks = (n == 4u) ? 512u : 1024u;
  uint32_t *gs_sh[4] = {NULL, NULL, NULL, NULL};
  uint32_t *ms_chunk = NULL;
  uint32_t pair_seed[4][4][8];
  uint64_t c0 = on_ctx->calls_total, s0 = on_ctx->steps_total;
  uint32_t p, q, off, i, blk0;
  int ok = 0;

  memset(pair_seed, 0, sizeof pair_seed);
  gs->c_tilde = (uint32_t *)calloc(total_words ? total_words : 1u, sizeof(uint32_t));
  ms_chunk = (uint32_t *)calloc((size_t)n * max_blks * 16u, sizeof(uint32_t));
  if (gs->c_tilde == NULL || ms_chunk == NULL) {
    fputs("wrktool: out of memory in e2e_gb_tables\n", stderr);
    goto done;
  }
  for (p = 0u; p < n; p++) {
    gs_sh[p] = (uint32_t *)calloc(total_words ? total_words : 1u, sizeof(uint32_t));
    if (gs_sh[p] == NULL) {
      fputs("wrktool: out of memory in e2e_gb_tables\n", stderr);
      goto done;
    }
  }
  for (off = 0u; off < circ->n_and; off += (uint32_t)BR_CHUNK_GATES) {
    uint32_t cnt = circ->n_and - off;
    if (cnt > (uint32_t)BR_CHUNK_GATES) cnt = (uint32_t)BR_CHUNK_GATES;
    for (p = 0u; p < n; p++) {
      size_t pos = 3u, olen = 0u;
      uint32_t rej = 0u;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = cnt;
      for (i = 0u; i < cnt; i++) {
        uint32_t g = circ->lin_order[off + i];
        const BrGate *gt = &circ->gates[g];
        uint32_t ow = circ->n_in + g;
        on_ctx->io_in[pos++] = g;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->a * gs->wrec_w + gs->arec_w, 4u * sizeof(uint32_t));
        pos += 4u;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->b * gs->wrec_w + gs->arec_w, 4u * sizeof(uint32_t));
        pos += 4u;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)ow * gs->wrec_w + gs->arec_w, 4u * sizeof(uint32_t));
        pos += 4u;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->a * gs->wrec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)gt->b * gs->wrec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
        memcpy(on_ctx->io_in + pos, luvw[p] + (size_t)(off + i) * gs->arec_w, gs->arec_w * sizeof(uint32_t));
        pos += gs->arec_w;
      }
      if (prep_call(on_ctx, "wkGbRows", on_ctx->seeds[p], on_ctx->io_in, pos,
                    on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != (size_t)cnt * 16u * n) {
        fprintf(stderr, "wrktool: FAIL wkGbRows off=%u p=%u\n", off, p);
        goto done;
      }
      memcpy(gs_sh[p] + (size_t)off * 16u * n, on_ctx->io_out, olen * sizeof(uint32_t));
    }
  }
  for (p = 0u; p < n; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    WrkSeg segs[WRK_SEGS_MAX];
    on_ctx->io_in[0] = n;
    on_ctx->io_in[1] = p;
    if (prep_call(on_ctx, "wkGbZs", on_ctx->seeds[p], on_ctx->io_in, 2u,
                  on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0) {
      fprintf(stderr, "wrktool: FAIL wkGbZs p=%u\n", p);
      goto done;
    }
    if (p == n - 1u) {
      if (olen != 1u || on_ctx->io_out[0] != 0u) {
        fprintf(stderr, "wrktool: FAIL wkGbZs tail p=%u olen=%zu\n", p, olen);
        goto done;
      }
    } else {
      if (!parse_segs(on_ctx->io_out, olen, n, segs, &sc) || sc != n - 1u - p) {
        fprintf(stderr, "wrktool: FAIL wkGbZs segs p=%u sc=%u\n", p, sc);
        goto done;
      }
      for (q = p + 1u; q < n; q++) {
        const WrkSeg *s = find_seg(segs, sc, q, WRK_SLOT_ZS);
        if (s == NULL || s->len != 8u) {
          fprintf(stderr, "wrktool: FAIL wkGbZs missing seed (%u,%u)\n", p, q);
          goto done;
        }
        memcpy(pair_seed[p][q], s->data, 8u * sizeof(uint32_t));
        memcpy(pair_seed[q][p], s->data, 8u * sizeof(uint32_t));
      }
    }
  }
  for (blk0 = 0u; blk0 < total_blks; blk0 += max_blks) {
    uint32_t nblks = total_blks - blk0;
    uint32_t nw, k;
    if (nblks > max_blks) nblks = max_blks;
    nw = 16u * nblks;
    for (p = 0u; p < n; p++) {
      size_t pos = 4u, olen = 0u;
      uint32_t rej = 0u, sc = 0u;
      WrkSeg segs[WRK_SEGS_MAX];
      const WrkSeg *sg;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = blk0;
      on_ctx->io_in[3] = nblks;
      for (q = 0u; q < n; q++) {
        if (q == p) continue;
        memcpy(on_ctx->io_in + pos, pair_seed[p][q], 8u * sizeof(uint32_t));
        pos += 8u;
      }
      memcpy(on_ctx->io_in + pos, gs_sh[p] + (size_t)blk0 * 16u, (size_t)nw * sizeof(uint32_t));
      pos += (size_t)nw;
      if (prep_call(on_ctx, "wkGbMask", on_ctx->seeds[p], on_ctx->io_in, pos,
                    on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
          !parse_segs(on_ctx->io_out, olen, n, segs, &sc) || sc != 1u) {
        fprintf(stderr, "wrktool: FAIL wkGbMask blk0=%u p=%u\n", blk0, p);
        goto done;
      }
      sg = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_GS);
      if (sg == NULL || sg->len != nw) {
        fprintf(stderr, "wrktool: FAIL wkGbMask slot blk0=%u p=%u\n", blk0, p);
        goto done;
      }
      memcpy(ms_chunk + (size_t)p * nw, sg->data, (size_t)nw * sizeof(uint32_t));
    }
    on_ctx->io_in[0] = n;
    on_ctx->io_in[1] = nw;
    memcpy(on_ctx->io_in + 2u, ms_chunk, (size_t)n * nw * sizeof(uint32_t));
    for (p = 0u; p < n; p++) {
      size_t olen = 0u;
      uint32_t rej = 0u, sc = 0u;
      WrkSeg segs[WRK_SEGS_MAX];
      const WrkSeg *sg;
      if (prep_call(on_ctx, "wkGbJoin", on_ctx->seeds[p], on_ctx->io_in, 2u + (size_t)n * nw,
                    on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
          !parse_segs(on_ctx->io_out, olen, n, segs, &sc) || sc != 1u) {
        fprintf(stderr, "wrktool: FAIL wkGbJoin blk0=%u p=%u\n", blk0, p);
        goto done;
      }
      sg = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_GC);
      if (sg == NULL || sg->len != nw) {
        fprintf(stderr, "wrktool: FAIL wkGbJoin slot blk0=%u p=%u\n", blk0, p);
        goto done;
      }
      if (p == 0u) {
        memcpy(gs->c_tilde + (size_t)blk0 * 16u, sg->data, (size_t)nw * sizeof(uint32_t));
      } else if (memcmp(gs->c_tilde + (size_t)blk0 * 16u, sg->data, (size_t)nw * sizeof(uint32_t)) != 0) {
        fprintf(stderr, "wrktool: FAIL wkGbJoin party %u disagrees with party 0 at blk0=%u\n", p, blk0);
        goto done;
      }
    }
    for (k = 0u; k < nw; k++) {
      uint32_t acc = 0u;
      size_t idx = (size_t)blk0 * 16u + (size_t)k;
      for (p = 0u; p < n; p++) acc ^= gs_sh[p][idx];
      if (gs->c_tilde[idx] != acc) {
        fprintf(stderr, "wrktool: FAIL wkGbJoin mask cancel mismatch at word %zu\n", idx);
        goto done;
      }
    }
  }
  if (verbose)
    fprintf(stderr, "[e2e] garble rows+zs+mask+join: calls=%llu steps=%llu\n",
            (unsigned long long)(on_ctx->calls_total - c0), (unsigned long long)(on_ctx->steps_total - s0));
  ok = 1;
done:
  free(ms_chunk);
  for (p = 0u; p < 4u; p++) free(gs_sh[p]);
  return ok;
}

/* Online driver: prep -> garble -> open -> eval -> digest -> attest ->
   settleT4 (U1-design Sec. 3..10). D2a builds prep keep + garbling;
   D2b/D2c add online eval, digest, attest, settleT4, and faults. */
/* Online result (S14b4 U4 Task D Slice D2b). */
typedef struct {
  uint32_t rho_out;  /* wkOnOut value: lambda_out XOR Lambda_out */
  uint32_t key_bad;  /* (wire, party) pairs with a wrong active key */
  uint32_t lam_bad;  /* wires with a wrong public value Lambda_w */
  uint32_t cd[8];    /* last wkCdStep value */
} OnlineOut;

/* cd_0 presets. D-4 keeps hashing out of this file, and wkCdStep needs
   cnt > 0, so cd_0 (initial header digest of the 9 LE32 header Words [G, W,
   the 6 input widths, the output width]) is static data here (LE32 Words of
   the cd0 values for test/bristol tiny, small, full). Match is on G and W. */
typedef struct {
  uint32_t n_gates, n_wires;
  uint32_t cd0[8];
} CdPreset;

static const CdPreset CD_PRESETS[3] = {
  {29u, 35u,
   {0xe9a50820u, 0xc17f5771u, 0xfef44517u, 0x102f3f6eu, 0xbb369362u, 0x337ebf69u, 0x0654dd02u, 0xccc7cab5u}},
  {425u, 446u,
   {0x8c71aee4u, 0x3af49364u, 0xdba7d51du, 0xda7f175fu, 0xab6c51e0u, 0x646eb3f2u, 0x6c6135cdu, 0xcc4e94bfu}},
  {73535u, 73823u,
   {0x18830761u, 0x6a177b9eu, 0xb0ad2f89u, 0x06d9a56fu, 0xe8ed4236u, 0x133ab170u, 0x45e10c77u, 0x6d4a272fu}}
};

/* Static S13b Share fixture (test/ir/t1-rows.txt line 47, Q-S14b4-U4-D1 (a))
   and precomputed Certificate sigs on smMsg (smFill 1 2) for seeds 10..40.
   Generated offline as static data only (D-4). */
static const uint32_t T4_STMT[8] = {
  0xb5f30fd4u, 0x935555e8u, 0x044942ebu, 0xadd5bb93u,
  0x34e1bc8cu, 0x6df53924u, 0x58ac92f7u, 0x12b3a398u
};
static const uint32_t T4_RID[8] = {
  0xc5c9f677u, 0x62f277b4u, 0xf6ca941fu, 0x84546dd6u,
  0x1f685e33u, 0x77f31207u, 0x922b8a49u, 0x1ab48afeu
};
static const uint32_t T4_FIX_S1[] = {
  0x00000002u, 0x00000002u, 0x00000001u, 0x00000001u, 0x00000002u
};
static const uint32_t T4_FIX_S2[] = {
  0x00000001u, 0x00000001u, 0x00000001u
};
static const uint32_t T4_FIX_S3[] = {
  0x00000002u, 0x94f0ffe6u, 0x882e46acu, 0x693b6115u, 0xd02031ebu, 0x7cd0a083u, 0xc4b97370u, 0x2a8b2ebdu, 0x101a055au, 0x9f1f130fu,
  0x44ec06f1u, 0xc49fbc8cu, 0x0aaade75u, 0x298fbeccu, 0x83fe42fdu, 0x99e23d8cu, 0x1c91e3d2u, 0x00000001u, 0x00000003u, 0x00000000u,
  0x9a3b0d6fu, 0x7f28c143u, 0x56901316u, 0x4f8d03ddu, 0x7719e6a8u, 0xb497e746u, 0x8c9625f8u, 0x0e2717c4u, 0xa5db1c17u, 0xb57c36e6u,
  0x504546a6u, 0x6ec31f11u, 0xe6538064u, 0x10efdd4bu, 0xe9557921u, 0x1a2aa21au, 0x00000002u, 0x00000003u, 0x00000000u
};
static const uint32_t T4_FIX_S4[] = {
  0x00000000u
};
static const uint32_t T4_FIX_S5[] = {
  0x00000001u, 0x00000002u, 0x00000003u, 0x00000002u, 0x00000000u, 0x00000004u, 0x00000001u, 0x00000001u, 0x00000005u, 0x00000001u,
  0x94f0ffe6u, 0x882e46acu, 0x693b6115u, 0xd02031ebu, 0x7cd0a083u, 0xc4b97370u, 0x2a8b2ebdu, 0x101a055au, 0x9f1f130fu, 0x44ec06f1u,
  0xc49fbc8cu, 0x0aaade75u, 0x298fbeccu, 0x83fe42fdu, 0x99e23d8cu, 0x1c91e3d2u, 0x5fcd054cu, 0x7a232dc9u, 0x2c506b58u, 0x302b6d4fu,
  0xe7bf0453u, 0x96d7dfa8u, 0x18603692u, 0x0393e1d1u, 0xaa6b018eu, 0x6ed36982u, 0x3391550du, 0xa243c0bbu, 0x780484e6u, 0xf06aaf12u,
  0x7c01df05u, 0x1a7db13cu, 0x6cf763e3u, 0x3445907cu, 0x9c407a4eu, 0xe194bc94u, 0xf18c78feu, 0xa4b246a7u, 0xd1f2896eu, 0x2ca1ae5au
};
static const uint32_t T4_FIX_S6[] = {
  0x00000003u, 0x9a3b0d6fu, 0x7f28c143u, 0x56901316u, 0x4f8d03ddu, 0x7719e6a8u, 0xb497e746u, 0x8c9625f8u, 0x0e2717c4u, 0xa5db1c17u,
  0xb57c36e6u, 0x504546a6u, 0x6ec31f11u, 0xe6538064u, 0x10efdd4bu, 0xe9557921u, 0x1a2aa21au
};
static const uint32_t T4_FIX_S7[] = {
  0x00000000u, 0x00000001u, 0x00000002u
};
static const uint32_t T4_FIX_S9[] = {
  0x00000002u, 0xb5f30fd4u, 0x935555e8u, 0x044942ebu, 0xadd5bb93u, 0x34e1bc8cu, 0x6df53924u, 0x58ac92f7u, 0x12b3a398u, 0x00000014u
};
static const uint32_t T4_FIX_S10[] = {
  0x00000001u, 0x00000010u, 0x12b3a398u, 0x58ac92f7u, 0x6df53924u, 0x34e1bc8cu, 0xadd5bb93u, 0x044942ebu, 0x935555e8u, 0xb5f30fd4u,
  0x2c628e16u, 0x9627c7bcu, 0xe69da907u, 0x42ef1a59u, 0xe95a9b1eu, 0x0080af10u, 0xc2fda5e0u, 0x6549064au
};
static const uint32_t T4_FIX_S11[] = {
  0x00000029u, 0x00000040u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000040u, 0x007cd604u, 0x6bcb4c06u, 0xf77b1333u,
  0x66f13908u, 0x0d4b5725u, 0xaa107b6eu, 0xf2223e6bu, 0x2a808ea0u, 0x135f8130u, 0x52567490u, 0x4e2a7df0u, 0x9967168bu, 0xb71dce01u,
  0x4beb2507u, 0xcf11dabeu, 0x0cfaf622u, 0x0f38230cu, 0x1a664e0eu, 0x04979c26u, 0x908f6086u, 0x334a0c57u, 0x5b09ff3cu, 0x6a6a80f0u,
  0x68389745u, 0x2ab7b15au, 0xc691d3cfu, 0xd9952e00u, 0xf2a3f59eu, 0xf21c89e3u, 0xf65a1d17u, 0xd6a2c4b7u, 0xe6efcc65u, 0x1dba3d8au,
  0x24495be8u, 0x1a353573u, 0x0703a3cau, 0xc641f4dbu, 0x386efcccu, 0xf0738fa4u, 0xdfe9120cu, 0x09de9172u, 0x20983999u, 0xddeb5359u,
  0xa7e7c0b8u, 0x8549a146u, 0x964a8e52u, 0x82a69fabu, 0x5a10a652u, 0x2075a196u, 0xf388ae73u, 0x35ce9493u, 0xa31ad7adu, 0x52faab84u,
  0xe7633ba3u, 0xd458ccecu, 0xdf6fd91du, 0x2b151079u, 0x4c573353u, 0x82cdf87fu, 0x7f5e5b3bu, 0xfe9188afu, 0x03838bbau, 0x00dcdc07u,
  0xc6c5d1cdu, 0x00000040u, 0x19c79571u, 0xe0d30bdbu, 0x52d2a50du, 0x41e54cbfu, 0x1494c806u, 0xdf1f3bd9u, 0xcd38d3ebu, 0x6c4b694eu,
  0x2b0a6bb3u, 0xd99b7512u, 0x5f2ac935u, 0x7762e662u, 0x69eed60cu, 0x03c2de23u, 0xb1b6789cu, 0x150c3ca4u, 0x2ab75957u, 0xcad6000cu,
  0x477cdd4bu, 0xfa9732a7u, 0xdb406b6bu, 0xb9774ac6u, 0x44cf0299u, 0x34f242efu, 0x170db2f2u, 0xd8d2dde3u, 0x84ecf078u, 0x8fcb0ad0u,
  0x366640aeu, 0xfb3d52a6u, 0x0d58878au, 0x99257d2cu, 0x292681e1u, 0x5d130d17u, 0x1ae1d22fu, 0xc173baa9u, 0x6a440f8au, 0x120f0f49u,
  0xf0f7c843u, 0xcf03147au, 0x03ea1611u, 0x5628a5d2u, 0x3725880bu, 0xd60b42b1u, 0x505c2a6au, 0x5ab44ea6u, 0xdc97306cu, 0xe7959a7bu,
  0x094ec725u, 0xe279cce6u, 0xbae9b4b0u, 0x1f634c76u, 0x508b8128u, 0x536e2cfeu, 0x8de04ba7u, 0x5c582be7u, 0x120d7fc5u, 0x3202473fu,
  0xea6f1addu, 0x8ad207f6u, 0x9454c87cu, 0x40ef1d20u, 0xe6e8db66u, 0x5c3939d8u, 0x00000040u, 0x0cca7533u, 0x4b6622cfu, 0x44f764e6u,
  0x72820f43u, 0xd6b107a4u, 0x5949455eu, 0x7ea06abeu, 0x063b1ee0u, 0x2c170732u, 0xf0084e79u, 0x7422c896u, 0x467f19cau, 0x188bc009u,
  0x56bbb626u, 0xcac6727cu, 0xd72af4dfu, 0x085303b3u, 0xa2b7cafau, 0x13d63d56u, 0x1888cd04u, 0xa0d22aa5u, 0x409b9395u, 0x28a5eaadu,
  0xc5093546u, 0x06117762u, 0x3b9058d0u, 0x1104e904u, 0x154d8eabu, 0x14e5d3d4u, 0xb6fae894u, 0x0f7407f0u, 0x005f0498u, 0x288e547au,
  0xc947c8a5u, 0xd96e9541u, 0x6965c458u, 0x2b2628ddu, 0x2b6a8c4cu, 0xf084a264u, 0x350ed89du, 0x0d7e5126u, 0x609bc1fcu, 0x65c218cdu,
  0xb8fe92ffu, 0xcef149c8u, 0x9802d8d6u, 0x20b0891bu, 0xe18617cdu, 0x1a458500u, 0x0d8d27f3u, 0xf82b59cfu, 0x44492bdcu, 0x7cc5140bu,
  0x159ceba8u, 0xddfa2b5du, 0x358e9921u, 0x20ad7dfeu, 0x3f8e2ab6u, 0x95005aabu, 0xb226f6bcu, 0x72869548u, 0x660c980bu, 0xbd88015au,
  0xd3ea2e95u, 0x00000040u, 0x18e7bff4u, 0x1404a88du, 0x60864f07u, 0x97a3d8e1u, 0x1952706eu, 0x0dea97ceu, 0xee42f707u, 0x37031062u,
  0x211346b2u, 0x01ff9894u, 0x1c94f5f1u, 0xf8cce989u, 0xa3786ca6u, 0x883f92f0u, 0xd327131fu, 0xc5d38500u, 0x147c7abdu, 0x1317ebebu,
  0x263afc4cu, 0x0f0dbad1u, 0x60f8e241u, 0x853e2fcau, 0xa956c291u, 0x6f364c2eu, 0x0a2890b9u, 0x818e5c48u, 0xab5f2c33u, 0xe94b69f2u,
  0x4f8ed364u, 0xbf735c6bu, 0xa9a3c04bu, 0x7a973634u, 0x1780733au, 0x368fd0a2u, 0xb2064b93u, 0xa6791f37u, 0x37979fd5u, 0x9ba0af10u,
  0xb4bbf703u, 0x1b58c139u, 0x0f005291u, 0x5fad203cu, 0x12d342b1u, 0x6c45061au, 0x14fd08e7u, 0xb9836825u, 0x9d72fcb6u, 0xb8d6d144u,
  0x1cc06437u, 0xe501f194u, 0x2015ccb3u, 0xb475b10cu, 0xc65ca888u, 0x82073e8eu, 0x87ecccefu, 0x21a4c97fu, 0x1edf00c5u, 0x7da17b6au,
  0xd4407e60u, 0x2e0bb425u, 0x2368c4d9u, 0x14aedc48u, 0xc55cc22fu, 0x2cdd6ba0u, 0x00000040u, 0x29551528u, 0xa8bb569au, 0x167c76c8u,
  0x13ef9be3u, 0x33a84667u, 0xc9d26d93u, 0x31e4e1cau, 0xa86a78a6u, 0x0ea0a712u, 0x90031c26u, 0xabc9da3du, 0xa9c66704u, 0x648cd91du,
  0xb8bfc903u, 0xe796af3du, 0x188024e1u, 0x238ee990u, 0xef0c4ef6u, 0xfc927c2eu, 0xf3930518u, 0x1b853966u, 0xac4c4410u, 0xc68e840bu,
  0x6dab6eceu, 0x2344cbe0u, 0x77999b8fu, 0xbe07be0bu, 0xba9d6782u, 0x69b9910au, 0xad87cd1au, 0xa2c7e5f0u, 0xb810fc88u, 0x0f94828fu,
  0x15e87462u, 0xf5c97aa1u, 0xd8d1e196u, 0xb659e907u, 0x28073e7eu, 0x3f4829a8u, 0x7b013ac3u, 0x1d4778f4u, 0x303138b6u, 0xb40ad4e2u,
  0x8e8b7d25u, 0xa6fc9d62u, 0x868332dbu, 0xc94b9452u, 0x9632501au, 0x172ade70u, 0x272bd029u, 0x739c3c7du, 0x54487092u, 0xb4d1ac9fu,
  0x1e512baeu, 0x71c1042au, 0xa3ce9b3au, 0x138606c6u, 0xd6723e82u, 0x8a40449du, 0x6495d4f7u, 0x0d0a36fbu, 0xb6e4bef9u, 0xa3af994du,
  0xe8c22a18u, 0x00000040u, 0x0c9dc650u, 0x2e820fa0u, 0xaed5becbu, 0x7b73a63du, 0x937af3e9u, 0x1bd44a0cu, 0x096267e4u, 0xd4325303u,
  0x1a896310u, 0x85f90dd7u, 0x41e321c6u, 0x2ba2de86u, 0x6d32e58du, 0x74642170u, 0x3aa65e8du, 0x256efe44u, 0x0bfaf193u, 0xe783bf58u,
  0x69a8c5c3u, 0x1396b783u, 0xc3ba0ed1u, 0x2385bffcu, 0x94ab5277u, 0x9cbf0adau, 0x200402c6u, 0x073da16bu, 0x88454494u, 0x5fbb65afu,
  0xd091dfd9u, 0x84c8412au, 0xc841be37u, 0xf8c05f93u, 0x1c84e738u, 0xde647664u, 0x129045b3u, 0x177c6bf7u, 0x6968717cu, 0x4d37d224u,
  0x45ec8eabu, 0x594ed285u, 0x0fc02f9cu, 0x8f96c297u, 0x662bda62u, 0x7e5aef84u, 0x34f281aeu, 0x41aab3bfu, 0x72d0dee0u, 0x5d053bacu,
  0x1b81b20eu, 0xbabad12au, 0x118f005cu, 0x02b96dcdu, 0x16370e9bu, 0x2dc3630du, 0x18e9e3fcu, 0x283744aeu, 0x0179aa79u, 0xe42fba9du,
  0x16c00bdbu, 0x37e67319u, 0x1c9da688u, 0xb7d39e9bu, 0xb28b03c4u, 0xc6adff54u, 0x00000040u, 0x08d6b367u, 0x27daa740u, 0xb2fa815eu,
  0x5579e923u, 0x51eb12cbu, 0x72c7adc5u, 0x8c43c8c5u, 0x73c087ddu, 0x245d35b6u, 0x65cf2fdbu, 0x0c3099a7u, 0xebe28581u, 0x491d9d4eu,
  0x7612d000u, 0x919b5d71u, 0xa00bda08u, 0x07627571u, 0x9b7db020u, 0x63550748u, 0xa2db709du, 0x10d30ebfu, 0xc4829c79u, 0x5280e9a6u,
  0xca96f7beu, 0x1075a9c0u, 0xb9aa2ce6u, 0xc00cd4b7u, 0x3f49000bu, 0x2faab586u, 0x45e4668fu, 0xb57f3bb9u, 0x4a842bb6u, 0x16c82c38u,
  0x6dd97387u, 0xa6cecd0du, 0xd2a8af75u, 0x99648700u, 0x18c76901u, 0x227223c8u, 0x95cd4855u, 0x1b5eee17u, 0xaea45406u, 0xe56f3b93u,
  0x5ff0dd2bu, 0x89e9ac6eu, 0x78c3d334u, 0x9c7dbd4bu, 0x01829278u, 0x094d209eu, 0x0053843fu, 0x63b683d1u, 0xbedbc811u, 0x3cae0a4du,
  0x53baab04u, 0x4626cf65u, 0x824c2577u, 0x1c087b22u, 0xa44a9683u, 0xbf9852d8u, 0x42a7e423u, 0xa8808185u, 0xd643cfefu, 0x5c7d9132u,
  0xd938dfc8u, 0x00000040u, 0x078f06bdu, 0x640e49f3u, 0x37ec6a31u, 0x6d2ae1cau, 0xa61fd248u, 0xd887a081u, 0x7596a106u, 0x706a8a18u,
  0x2750d847u, 0xbe71b5feu, 0x59ea842du, 0x89ff7c78u, 0x99837274u, 0xf9a8aa81u, 0xa14d81ceu, 0x02643f17u, 0x24e4bd04u, 0xcd4d050du,
  0x76a5e48cu, 0xec69a80bu, 0x83ab4bbeu, 0x9c13f2d4u, 0x99bec8a9u, 0x1986284bu, 0x253588cfu, 0xd66cdfb7u, 0x08986efeu, 0x876e736au,
  0xbff282a0u, 0x76fc3f35u, 0xeadfd643u, 0x143a0ffeu, 0x03f3b276u, 0x07e59632u, 0xe6d7b2e3u, 0xeda3aec0u, 0xd80aa974u, 0xf087bce5u,
  0xd785273eu, 0x2b66df19u, 0x2a4e5bacu, 0x86b80945u, 0x0cd9224du, 0x68dc7962u, 0x744948d8u, 0x8e5ac25au, 0x76f252efu, 0x152b80c5u,
  0x0487d54fu, 0xe7fc3dd2u, 0x2ec3e8e6u, 0x595edda1u, 0x7d24127eu, 0x5016c342u, 0x74da71ceu, 0xd671ab88u, 0x13869762u, 0xa067fd33u,
  0x0545022eu, 0x9bdf0437u, 0x6e005261u, 0xd3a94afeu, 0xe64cf18cu, 0x1c7f2321u, 0x00000040u, 0x24d7e636u, 0xdb400797u, 0x6a8ba863u,
  0x18f2fcdfu, 0x8659cfd3u, 0x0b03f5b1u, 0xba096d52u, 0x2a927f13u, 0x24447f40u, 0x2043e7a4u, 0x23edab75u, 0x47a9d418u, 0x85ab4392u,
  0x21429372u, 0xeb276d5cu, 0x169b27e1u, 0x0c0a3070u, 0xacc13a6fu, 0xcb82056cu, 0x5da67d1fu, 0xe870fbd4u, 0x77d20d35u, 0x4e16d071u,
  0x1bcd8afbu, 0x15abc674u, 0x4cb6fde3u, 0x7598909au, 0xcfd4e301u, 0x4d737a09u, 0x31bfa3b9u, 0x0a53a11bu, 0x3993967cu, 0x00ce9007u,
  0xff9a886eu, 0xd739e75eu, 0x5105c723u, 0x223575f9u, 0xf67d01a7u, 0xf5c6c89au, 0x338939edu, 0x2a10af68u, 0x6265b591u, 0xaa4fb3ccu,
  0xc8936962u, 0x82df375cu, 0x3d515faeu, 0x74b80160u, 0x0c130d90u, 0x21dd116bu, 0x208bb003u, 0x0d3d53f7u, 0x8ed02040u, 0xc70af008u,
  0xb494e086u, 0xb9d61b32u, 0xc168eb6cu, 0x021242beu, 0x03dabab6u, 0x3b0d372fu, 0x5b4e9134u, 0x9b594024u, 0xb42f7813u, 0x661fc480u,
  0xa9ea6731u, 0x00000040u, 0x2960a1b6u, 0xba6efd1fu, 0x3f037f56u, 0x2f3bc995u, 0x887ac1c8u, 0xe8d1a1d3u, 0x18af3585u, 0x733ae90fu,
  0x117846fcu, 0x939e322bu, 0x8d5a41b7u, 0xd64b9a63u, 0xe50d590au, 0xd61d7b78u, 0xaec224fdu, 0xae461f3au, 0x0cc79d90u, 0xa1133a71u,
  0x81597535u, 0x9e0d5720u, 0x76df5fa9u, 0x936244dau, 0x2827eef9u, 0xfc09989du, 0x0b4e5d67u, 0xa7c1cb43u, 0x1dc6a1c1u, 0x59c4fa28u,
  0x085c4906u, 0x1b379f0eu, 0xf2261debu, 0x315dc0e8u, 0x127beadeu, 0x5ca1c69bu, 0xd88679f9u, 0xced7d962u, 0x6b158e41u, 0xa5c97083u,
  0x1961456au, 0xb8f09decu, 0x09ad3ddeu, 0x30846050u, 0x00a6897au, 0xe3fedddcu, 0xeec16d5eu, 0x1ef94422u, 0xda330f48u, 0x2b8d14c4u,
  0x277ecf76u, 0x5ac11fc4u, 0xea9b9286u, 0x2e85acaeu, 0x56d963e7u, 0x8d2e5000u, 0x892e8c25u, 0x135f8972u, 0x2e40cb23u, 0xccaf1154u,
  0x948b6e8eu, 0xae5b5429u, 0x9f7ec85du, 0x3bfd014au, 0x7b124badu, 0x7afb07e3u, 0x00000040u, 0x17228c24u, 0xeebd84bdu, 0x5fa61c25u,
  0x6a14e81bu, 0xcc4679efu, 0x21423f54u, 0xf808a0bau, 0xf251c925u, 0x0d609263u, 0x7fcad999u, 0x388f533bu, 0x0766c83au, 0x1cd80ccau,
  0xe0412cf3u, 0xbee39da6u, 0xfc53b9d2u, 0x0a16cfaau, 0x3c0f958bu, 0xf296f136u, 0x3910fa9cu, 0x27f77810u, 0xfa6aa28fu, 0x7304d827u,
  0xf049ca86u, 0x226bc8ddu, 0x2f45437au, 0x2782cf16u, 0xaa903546u, 0x2e7a3ffau, 0x76ecc682u, 0x7dda7bbdu, 0x61422234u, 0x0d31cefau,
  0x85ed2d65u, 0x59d22a13u, 0xe777d2b6u, 0x945bcb6du, 0x2c3373d0u, 0x14d4ea02u, 0x4823e737u, 0x2a6b759bu, 0x0708cd45u, 0x5c5192cau,
  0x5dce8269u, 0x0ec801edu, 0x0c99dfd1u, 0x3dfd20e1u, 0xdeb1732eu, 0x2c297893u, 0x6796b699u, 0x9cf1fdc5u, 0xcc07b421u, 0x2b97f8b2u,
  0xbb6001f4u, 0x7e67a98cu, 0xc57c0040u, 0x0f04a339u, 0x868ab096u, 0x70fa0160u, 0xc1af0ae3u, 0xc11e2a88u, 0xd13c22fdu, 0x0c02c517u,
  0x61327b1cu, 0x00000040u, 0x2c14dcaau, 0x0183a022u, 0x3966eabfu, 0x958772d8u, 0x2c8b50c3u, 0x6e14a704u, 0x245d5fa9u, 0x4f3d2624u,
  0x0553d7cbu, 0xd43dbcf5u, 0xae5de2cbu, 0x2c344c60u, 0x8f4bf684u, 0x6f25d34eu, 0x726034ebu, 0x175aff4eu, 0x0d561759u, 0x591dba81u,
  0x0c9a0d9fu, 0xa88ed959u, 0x700b2d0cu, 0x01cf85bcu, 0x9c87a141u, 0xc98b8881u, 0x01c604b1u, 0x497c524du, 0x9287dad5u, 0xc21d862fu,
  0x35258adeu, 0xfa180309u, 0x730a29e3u, 0xe2299bcdu, 0x0fa1e4b0u, 0x09275268u, 0x43cec2eau, 0x15098aabu, 0xaad7f0c5u, 0xc4cac3bdu,
  0x21d5811fu, 0xe317fd8du, 0x0dee4245u, 0x6893a16cu, 0x16615fdeu, 0x8a4ef815u, 0x396d21cdu, 0x13c85b77u, 0x92974f00u, 0xce490da6u,
  0x16403c3fu, 0x96084d1bu, 0x003af4bfu, 0xb826b381u, 0x05a906d3u, 0xa1d003b6u, 0xef60e0dbu, 0x65595953u, 0x2583ea92u, 0xbd0baf0bu,
  0xf3036cb2u, 0x48728152u, 0x0e30ae84u, 0xa3c0db66u, 0x47a5b96bu, 0x95b60614u, 0x00000040u, 0x0003fbd4u, 0x21e36cebu, 0x0dac21f3u,
  0xbbfa2338u, 0xa2839925u, 0xf27abf52u, 0x9d2fd793u, 0x36dbe9eau, 0x2a4d5d48u, 0xe4348abbu, 0x6fd3c725u, 0x35ce8ed4u, 0x50fede08u,
  0xf5e41963u, 0x456fdf66u, 0xfb5617e6u, 0x02b7c3f5u, 0xcfc969f2u, 0x450b3673u, 0x18f75d66u, 0x7cd96461u, 0xd3d86a51u, 0x2a1875d9u,
  0x60b985e5u, 0x1b77f86au, 0x9b7751bdu, 0x68389d92u, 0x7e49d686u, 0xa33aea20u, 0x56e6d5a8u, 0x4e3e16fcu, 0x63b6af0eu, 0x2d77ffa7u,
  0x377973b6u, 0x62a433a4u, 0x268cd770u, 0xaae6db97u, 0xbc1376b6u, 0x55ef23f2u, 0xb7cde77eu, 0x11f550e5u, 0x77fb9705u, 0x9c9f7093u,
  0x321b9ba5u, 0xe40c99e1u, 0x8c9c7904u, 0x7911da49u, 0x7dc4d73du, 0x1ce201b9u, 0xf428fc1fu, 0xc25fd7dcu, 0xecb660acu, 0x50332173u,
  0x8bc788c6u, 0x9496f8d3u, 0x0058afd1u, 0x0042b240u, 0xfd74ee9cu, 0x40165a4au, 0x14c4127du, 0x215ba60au, 0x65d10c8fu, 0x6b076a99u,
  0xb517b04bu, 0x00000040u, 0x2669f3bau, 0xc7807d97u, 0x36f80a3bu, 0x84eef3c0u, 0x386edbb3u, 0x698e6ab7u, 0xc6011645u, 0xd9ff5076u,
  0x2577c81au, 0x094aaf2fu, 0xfcf18c5eu, 0x9c487684u, 0x40a735e9u, 0x235903a8u, 0x3f1a87eau, 0x9486df70u, 0x22e0d548u, 0x95d5d064u,
  0x5aa2039au, 0x6f9e00f0u, 0xfb50c9ccu, 0x6d0db22eu, 0xb0eb118bu, 0x2cfa28f2u, 0x0a49cc1eu, 0xa2a47a3fu, 0x3cfc4839u, 0x95393a48u,
  0x182b3764u, 0x6d55afbcu, 0xef9b7de0u, 0xae09c7d8u, 0x16130254u, 0x9fc297d1u, 0x109d4bb3u, 0xa902fea2u, 0x1f354fb0u, 0x3d26d014u,
  0x9b5cc5b1u, 0xc89069a6u, 0x081d167au, 0x52802dd2u, 0xfe9dd8adu, 0xe20c2d86u, 0x95857b01u, 0xc397a459u, 0xbb401b3eu, 0x6c58f6fbu,
  0x01b39670u, 0xda109685u, 0x29160161u, 0x70fdb06eu, 0x7f0d4a30u, 0x8ad4cc5eu, 0xfaf5f828u, 0xedbec9abu, 0x29b6db13u, 0x687c291au,
  0xcd6abe73u, 0x2534612au, 0xe8910e59u, 0x8881fcacu, 0x63854ff5u, 0x79b8bfa5u, 0x00000040u, 0x1b583d21u, 0x2758e104u, 0x8884d1dau,
  0xde420e42u, 0x6dfe4fe7u, 0x6e566687u, 0x358bdaf2u, 0x7f1f1da4u, 0x2a8d648cu, 0x9fd4b921u, 0x232eccf6u, 0x645cdb76u, 0x0cd723fau,
  0x939ffdb5u, 0xe1b62099u, 0x516be01fu, 0x277f050fu, 0x3fd72049u, 0xefa6d95fu, 0x37743686u, 0x372b1535u, 0xe2351397u, 0x1cd2394au,
  0xa9f47f6au, 0x1da6d42eu, 0x30efea0du, 0x13026f13u, 0xd731edf4u, 0x008f8dafu, 0x125778c7u, 0xa8282cc2u, 0x5963421eu, 0x206d3a58u,
  0x95c94392u, 0x213fed33u, 0x2826ffcdu, 0x99cb5bc8u, 0xad7d54f5u, 0x138bd490u, 0x1c63a619u, 0x2abfbe9cu, 0xaacabb97u, 0x26ca0d9bu,
  0x926e27a1u, 0x6104dbbbu, 0x1507651bu, 0x8dea8638u, 0xd3decf5au, 0x08acdc1du, 0x2cbb0f10u, 0x1e697d38u, 0x4b2a83a2u, 0x92c7b7d2u,
  0x629a588bu, 0x47e8c4ffu, 0x7f023cc6u, 0x270119acu, 0xeffc7a59u, 0x3b8430dfu, 0x951e6091u, 0xaa2dec36u, 0x3ee16f7cu, 0xd81a0c6bu,
  0x35bb1a15u, 0x00000040u, 0x2b977609u, 0xa368787eu, 0x81eba7d7u, 0x15d30b5eu, 0xdec58524u, 0xc5451a1fu, 0x523ff041u, 0xe9728b65u,
  0x0ffcd552u, 0xd6a15c07u, 0xdbdce7dcu, 0xe62a295au, 0x931669b4u, 0x663e07aau, 0xcc0456d8u, 0x0728495bu, 0x1802dbe9u, 0x776c7c3du,
  0x60e6d889u, 0x0e2d616au, 0xf956121du, 0x26f5f851u, 0x6951c8d5u, 0xd4d3dbc5u, 0x0a16ff59u, 0xab7189e9u, 0x961997a8u, 0x4ca37323u,
  0x0c654aabu, 0xcb6339f7u, 0xd9234404u, 0x8869fc63u, 0x1861489au, 0xd7350957u, 0xf05ec77du, 0x2b6eef36u, 0xf6a68697u, 0xd3ab5776u,
  0xa3cc6f91u, 0xe2645e5au, 0x21b8734au, 0x5f350114u, 0x77ea79e4u, 0x28d2ee9fu, 0x053f5f3au, 0xdaccd54eu, 0x1834778au, 0xdde2e2e7u,
  0x2f4fa301u, 0xcc87f052u, 0x6008531bu, 0x4674bc96u, 0x184e0511u, 0xe688cce6u, 0x89133dbdu, 0x64b619ebu, 0x1f4ae064u, 0x9d8ac4eeu,
  0x738aa48au, 0xbaba9df0u, 0x9b6d8951u, 0x9714246bu, 0x4888c991u, 0xe5742e4bu, 0x00000040u, 0x2a9ee74bu, 0x116ab090u, 0xfb67ba55u,
  0x6f302f8fu, 0xe665e9ecu, 0x934bcff2u, 0x6a4a8660u, 0x5c9495a5u, 0x03fb5dcfu, 0x62c55ed5u, 0x5b472700u, 0xe483c67cu, 0x0eced0b8u,
  0xfd9f4a04u, 0x4acb9e97u, 0x6b0ab5edu, 0x2a1a7da5u, 0x77a6454fu, 0x4ca785cbu, 0xec368d5bu, 0x19ad70bau, 0xd8216fb3u, 0x48f6629du,
  0xdb448fc4u, 0x2ee377ffu, 0x14299f6au, 0x282b3055u, 0x50f3bf26u, 0x732af639u, 0xfaa9201du, 0x28aee52au, 0x52e3389fu, 0x2ba66413u,
  0x10a90124u, 0x866e81f1u, 0xc75b1275u, 0xa9909fe5u, 0x2d0da252u, 0x638be597u, 0xa6851215u, 0x2199ec46u, 0x65fc1e3fu, 0x886040e3u,
  0x633731c1u, 0xa0e4dc2eu, 0x0bc5c800u, 0xac7fe7e6u, 0x581d37e1u, 0x2a917d81u, 0xb11a3975u, 0x1e45e397u, 0xd06fdbf2u, 0x646e6b47u,
  0xf9b61faau, 0x751348e1u, 0xc4ff6729u, 0x07454f59u, 0x85c3a629u, 0x219cf94bu, 0xe96b6f95u, 0x3091c6e1u, 0xb7a47327u, 0x03000a96u,
  0xe6a9a703u, 0x00000040u, 0x1e369f4au, 0x42c4b5a9u, 0x76f422c7u, 0xa95651efu, 0x9e70a478u, 0xcf611d7cu, 0xb049bd7fu, 0x423a8f0du,
  0x0163a1ebu, 0x41b027ceu, 0xb74df109u, 0x6844a406u, 0xa2dea5adu, 0xfc6dd10au, 0xba58f909u, 0x273952aeu, 0x0b79738au, 0xab7dd4fbu,
  0x95676b08u, 0x59df30bau, 0xab4e1f03u, 0xf0a95476u, 0xb637a9bau, 0xa43b1d9fu, 0x2de699e2u, 0x7478df03u, 0x6c7b58c4u, 0x5e22190eu,
  0x6454083du, 0x8eac37e3u, 0xf68e2e24u, 0xc46d4014u, 0x198941feu, 0xe1c88da2u, 0x9608ae5fu, 0x1eb20795u, 0x33d2d16bu, 0xe4139f45u,
  0xccbf002eu, 0x6d80e92au, 0x0f9ab59bu, 0xdf13565bu, 0x96e6e284u, 0x55a23082u, 0x7fe7a806u, 0x1658ea6eu, 0xb22a3ed1u, 0x78e89ad4u,
  0x211fdb3du, 0xf51860f3u, 0xaab05b54u, 0xc4288be0u, 0x5d315a3eu, 0xc4fecdbbu, 0x05ce2a62u, 0x4d7f529au, 0x09779612u, 0xac84a47bu,
  0x73989d7bu, 0x3d09771eu, 0xae24b5dfu, 0x78a05499u, 0x318c0828u, 0x0fad4184u, 0x00000040u, 0x1053ade1u, 0x58312a20u, 0x16879326u,
  0xa77063dcu, 0xb47204edu, 0xe819004bu, 0xfe04faa1u, 0x305d2fbcu, 0x17d19500u, 0x638c1afeu, 0x1af067dbu, 0x6633f84eu, 0x2790b90fu,
  0xb6fdbdbdu, 0x1436efa0u, 0xe9a1aa36u, 0x243d9bcdu, 0xd6252cdau, 0xe5fda871u, 0x91f248aau, 0xdbdb519du, 0xe33c5762u, 0x61b8e95bu,
  0xc55adca9u, 0x2dc1cc53u, 0x14ef2243u, 0x16b5ce7eu, 0x0c07cfe6u, 0x8545b0fau, 0x34340666u, 0x1a0368a7u, 0x1d7050c8u, 0x27e129c7u,
  0xca512799u, 0xd738c847u, 0x7122f360u, 0xad015b43u, 0xe07e4d5du, 0x6c641962u, 0xfa912958u, 0x23fb1d9au, 0x7b9d7ef9u, 0x5175554bu,
  0xc461b4bdu, 0x0d06ebdcu, 0x5fe14fe2u, 0x4960146bu, 0xd50b993au, 0x1ca2e69au, 0xa6d9b1dbu, 0xa78e06e8u, 0x59b47e07u, 0x4301a170u,
  0x8be286c3u, 0xa7543f84u, 0x92a06680u, 0x2a50e0acu, 0xf7fed455u, 0xd01dfc7cu, 0x2ed0d815u, 0x4392764cu, 0x19d2a2b9u, 0xe7ab4e83u,
  0xf11bbf43u, 0x00000040u, 0x26ad1a19u, 0x95374821u, 0xcc7286c2u, 0x42ee31bdu, 0xd74451c6u, 0xb1288455u, 0xc078dfc3u, 0xd3780532u,
  0x0f4fc6eau, 0x50939abfu, 0xd59705fcu, 0x5165f56eu, 0xd75c39a0u, 0x9f1a0745u, 0x64aa558au, 0x40a86ed9u, 0x065b6c78u, 0xe69c656au,
  0x97be5559u, 0x88526711u, 0xcb8d3059u, 0x5a9e360cu, 0x8c888d55u, 0xc5204d6cu, 0x242e56ebu, 0x372ce635u, 0x5134ef71u, 0x9c240dc7u,
  0x96913246u, 0xc2559691u, 0xf3cc5abeu, 0x92c3ab10u, 0x20ce4267u, 0x6b6bc143u, 0xc34564b2u, 0x930fe3f5u, 0x4700eb20u, 0x6eea3084u,
  0x4e5d2b6eu, 0x4b142177u, 0x29b4bfc7u, 0xe33a1676u, 0xb4544b44u, 0x62c1a12fu, 0x7249c822u, 0x698e8bf4u, 0x269a1d71u, 0x4ac534bfu,
  0x2f5980f1u, 0xdc97d52du, 0x192e27e5u, 0xb9c5c08au, 0x40a30143u, 0xfbd822dfu, 0x68ce5f34u, 0x1e280f1fu, 0x2d31ca40u, 0xa8679469u,
  0x372ca101u, 0x8708bdd0u, 0xb82bdddeu, 0x7cfd2421u, 0x1cbcb99du, 0xb4207f6du, 0x00000040u, 0x1126f624u, 0xa6ce55d3u, 0x499e835cu,
  0x84174a7eu, 0xbc5f2565u, 0x4c9c90a4u, 0xe66b8f75u, 0x2b8ee19cu, 0x0f36e506u, 0x3e6e0764u, 0x02446c5eu, 0x30b12398u, 0xdf759a1eu,
  0x8fb28f9du, 0xfaf9f2d2u, 0x99a68658u, 0x1a44be4fu, 0x1428fb7fu, 0x2491de0eu, 0x2bd7ac8fu, 0x71124e40u, 0xb2443897u, 0x5280b64bu,
  0x64e0cacdu, 0x10ea8644u, 0xd8ceb93bu, 0x41ccca3du, 0xf77edb91u, 0x71bef309u, 0x9343bfa1u, 0x17fa6ba2u, 0x63e95e57u, 0x1203ff90u,
  0x5cc75d6cu, 0x70db37c0u, 0x5349b0d1u, 0xd84912f3u, 0x8594d39cu, 0x54fdd7aeu, 0x0853f8f6u, 0x018d1727u, 0x94d10102u, 0x0f3a897au,
  0x30956358u, 0xe625b1e4u, 0x9b7770a8u, 0x512197e0u, 0xefaf3ce4u, 0x0cfcef4bu, 0x607bdc6au, 0xd5e931fcu, 0x6bb44cdfu, 0x6468b998u,
  0xa1217e48u, 0xa9298c60u, 0x0e970244u, 0x053ff8ceu, 0x2ff44d47u, 0x04d711a1u, 0xf9cde05bu, 0xd76224a9u, 0x89695af5u, 0x0516ebaeu,
  0x980ad2b2u, 0x00000040u, 0x224c5800u, 0x3e9cf4d7u, 0x4210eff1u, 0x51198bcbu, 0x7ad68b74u, 0x1c206991u, 0x2706d8fau, 0x4b0d9578u,
  0x041fbd17u, 0x53ba5795u, 0xec6c759au, 0x52ba69aau, 0xf08485c5u, 0x535d245bu, 0x8a92cd45u, 0xc2ef6b74u, 0x0afcfc07u, 0xdf4e00d4u,
  0x9ec4a7a9u, 0x7b67aa9cu, 0xb5a58e24u, 0x9cdfa371u, 0xbc09bbe7u, 0xc8d2e503u, 0x06070275u, 0x00dcc48eu, 0x99012315u, 0xde250a30u,
  0x1b27d6ffu, 0xb4280c2au, 0x6e4ce214u, 0x06377c6eu, 0x1bbe36feu, 0xfda3dbb4u, 0xf399145du, 0x540a4939u, 0xbc92dffau, 0x70fd7326u,
  0x453b8a58u, 0x387c28c4u, 0x0082b51au, 0xd19d69f0u, 0xb71900b2u, 0x2e6d42f8u, 0xcdee5c51u, 0xd45bf101u, 0x8c1573d2u, 0xf4a6f235u,
  0x023c938eu, 0x57609ea5u, 0xbe29e30du, 0xe006f137u, 0x17a0a591u, 0x398b0ee5u, 0x468b7aa7u, 0xb3ea4b6cu, 0x27ad58cau, 0xe0a35862u,
  0xc1edd1d9u, 0xb844864du, 0xa481e18fu, 0xdba83748u, 0x998d7bf2u, 0x5f357686u, 0x00000040u, 0x1e81d5e1u, 0x5b24dd7cu, 0x3f3ea7dbu,
  0x5e639688u, 0xf7ab9a6au, 0xecc82173u, 0x3f6152eau, 0x67db286cu, 0x2ef0ede4u, 0x2b5cc988u, 0x9f739a03u, 0xc5e051ebu, 0x7536936cu,
  0x076d683au, 0x078adf36u, 0x79f0caf6u, 0x246d729au, 0x57b96be7u, 0x34ff6ad2u, 0x920f7c89u, 0x2f780cc6u, 0xebd8afd4u, 0xa0f41afdu,
  0x36374f3du, 0x27be5986u, 0x0efe2353u, 0x7ce5e54du, 0x15badadeu, 0xb06c1a56u, 0xbcc1dd2eu, 0x2ac905a4u, 0x3c7ade79u, 0x04f0b396u,
  0x5b4aa84bu, 0x55cf70a6u, 0x7d6e591au, 0x971d4b73u, 0x9b2e6c65u, 0x7f0aaecbu, 0x7c234d38u, 0x1a3699cdu, 0x1d4b20a9u, 0x657ff5cbu,
  0xf0e0b74cu, 0xcdff6d96u, 0x7947335cu, 0xedc37286u, 0x71a5b532u, 0x1a189d9au, 0x5fdf8d48u, 0xe669418du, 0xac8aa562u, 0xb583a647u,
  0x88acb50cu, 0x9b9ccffau, 0x0201a967u, 0x1c3ab9b7u, 0xf06458bdu, 0x5317cc53u, 0xda59dab7u, 0x120aaae2u, 0xc2e7d02au, 0xe16f68f5u,
  0x49142cb1u, 0x00000040u, 0x17f90345u, 0xf8fa3183u, 0xba39af41u, 0xa4fc0762u, 0xf7089c6eu, 0x67c7d0d9u, 0x1d99c14bu, 0x476673d8u,
  0x294461a1u, 0x85eb445fu, 0xb9b98699u, 0x44085866u, 0xbc1ad766u, 0xd8b1f479u, 0xf466319au, 0x40aa2c1fu, 0x2aeb44e5u, 0xa2e1e9ddu,
  0x9cb4cda9u, 0x217b9708u, 0x99f6b3adu, 0x23b24d1eu, 0xfbfca206u, 0x10a51a5fu, 0x2f885fc4u, 0xf6fdc11eu, 0x95d8089bu, 0x1b3ba193u,
  0x2f539330u, 0xb406d9d3u, 0xd0a1c016u, 0xdabc4ad4u, 0x20fde107u, 0xdd1305dbu, 0xcceb3c20u, 0xa755f4e4u, 0x33bd19f2u, 0x9ada6d69u,
  0xe39821c3u, 0x1b85a861u, 0x230f8c34u, 0xa0cff8bdu, 0xc2ac3faau, 0xa1a5584du, 0xfafca794u, 0x8865a572u, 0x445a8de0u, 0x5eeec00fu,
  0x1110c5a1u, 0x550471e5u, 0xa9202ffcu, 0x16de40d0u, 0x913bb4a6u, 0xc215484bu, 0xcf6a09c2u, 0x405ed6feu, 0x00aefc18u, 0xb6b9f74du,
  0x0fc11c2bu, 0x93e928e6u, 0x3b1e46d1u, 0xa2d325e7u, 0xc70ae601u, 0x3081b7a8u, 0x00000040u, 0x2deb1014u, 0x4a262bc2u, 0x204bfa59u,
  0xda3b001du, 0xb4ed0483u, 0xce23d354u, 0xd19118bbu, 0xc7fb344au, 0x0bb7787du, 0xd27cb8cbu, 0x2b65bf9eu, 0xc473825eu, 0xac44c399u,
  0x2778e421u, 0xfa077e5au, 0xa912fb4du, 0x16ba1063u, 0x17812e48u, 0x7c17c9a9u, 0x6597b382u, 0x00782093u, 0x68ab5a01u, 0x899c6880u,
  0x973ceafau, 0x23a7c70cu, 0x1dedd19au, 0x2b768962u, 0xdea2753fu, 0x301ec55eu, 0x5bfa7c04u, 0x3e4e3f01u, 0xb69b8094u, 0x24b0a56du,
  0x3d342a8eu, 0x9a1d885fu, 0x3ffd9237u, 0xa196173du, 0x5ff9954cu, 0x5866c446u, 0x4a9d8de2u, 0x0b0985e0u, 0xb7e1e57du, 0x782306b9u,
  0x41302957u, 0x444c7b07u, 0xe3afcbb3u, 0x4df990beu, 0x35f199a9u, 0x28aac532u, 0xbfd882b1u, 0x9d59bc8cu, 0xdfcccee8u, 0x44dc05dcu,
  0x51adeaecu, 0x74f6110eu, 0x9aad5973u, 0x2e3fb636u, 0x9c2942d9u, 0x46d7ce0eu, 0x55a7eb12u, 0xba347975u, 0x175d4c11u, 0xe2bab048u,
  0xb663f8e5u, 0x00000040u, 0x26785407u, 0x2b155f56u, 0x3dc2a3c2u, 0xe89535f3u, 0xb38353cfu, 0xb2275f99u, 0x35eb7468u, 0x0e25aae6u,
  0x24a00e9du, 0x7e5418efu, 0x882318cbu, 0x871708ecu, 0xfe592293u, 0x38485dd9u, 0x73398a77u, 0x6898769fu, 0x2e1afce4u, 0x657ebcddu,
  0xb5b8f548u, 0x69adf032u, 0x18f49b2cu, 0x4e8ca597u, 0x90b63f81u, 0x219bbc84u, 0x06adfc4du, 0x8124dc5cu, 0x169e7cd8u, 0x149a99a9u,
  0x7c4b55aau, 0x787bc39fu, 0x3acca915u, 0x8d32c749u, 0x12056c34u, 0xab7c8d3eu, 0x6c39ade2u, 0x76ed855bu, 0xc2a52658u, 0x534ba83fu,
  0x1a472221u, 0x0a711680u, 0x1aebb6cfu, 0x34e9ad49u, 0x517b199cu, 0xe85a93d2u, 0x71c5c9e0u, 0x94f32df5u, 0x0aa18c68u, 0x1c149332u,
  0x0c68f437u, 0xa5017e14u, 0xb88e73beu, 0x69f7f308u, 0x2672e41fu, 0xb7ce912eu, 0x8bdfc55au, 0xdc2d7bd9u, 0x19bf7a44u, 0x7a0561adu,
  0xf98e98fau, 0x3ab53334u, 0xb803420cu, 0x767fe69cu, 0x4ca18e8du, 0xd64e56d4u, 0x00000040u, 0x2a54c207u, 0xdf87516au, 0x8e89d9a4u,
  0x80cf16ccu, 0xbe83364du, 0x65b6abefu, 0x1e1a20feu, 0x094e78deu, 0x08a4940eu, 0x3a11b874u, 0x7782f7aeu, 0x1e7b913fu, 0xe10d522eu,
  0xa9e65ffau, 0xb27a2f5cu, 0xb65c7b71u, 0x05ec8a3fu, 0x09af1385u, 0x2feb398au, 0xc6f75ad9u, 0x0cd5da8fu, 0x74b939a0u, 0x6df58da9u,
  0x487e8ce8u, 0x129e0611u, 0xd1ce7813u, 0xc9afe23fu, 0xcac979aeu, 0xc49321b1u, 0x4fb8f1c9u, 0x5fa2fb2au, 0x63375b3du, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000040u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x240c831fu, 0x45757e79u, 0xd73ddf32u, 0x34805ab3u, 0x309e38b6u, 0xb63837dfu, 0x04c65263u, 0xcf72bac4u, 0x12285ef3u, 0x18bbcf84u,
  0xbe8b6518u, 0x322bb6d3u, 0xa4751e79u, 0x1a037972u, 0x431f5a5du, 0x2c92eaccu, 0x02ff64a3u, 0x77134a38u, 0x8d6e483eu, 0x2e9ad1feu,
  0x4f143c08u, 0xd5e4ad1eu, 0x26db82d2u, 0xce385fbdu, 0x25a70831u, 0xea8c3a94u, 0xa0976404u, 0x5c8bd01cu, 0xb09f0fcau, 0x8931c896u,
  0xde74c578u, 0x51b326f1u, 0x01a941f9u, 0x0d9ca2e6u, 0x4589f7a2u, 0xb895326au, 0x6095b1eau, 0x009be1a9u, 0xbcb43fd1u, 0x3c3c6041u,
  0x257f94e7u, 0xb3dae20eu, 0x47ba67f0u, 0x94db2c18u, 0xdd3538c3u, 0x2982e755u, 0x32b8554du, 0xd1cd08f4u, 0x0a649966u, 0x234f2d3bu,
  0x714c413eu, 0x041d3867u, 0x1e8680bcu, 0x2168a7b0u, 0x7bbea7b1u, 0xed97585du, 0x00000040u, 0x18c008f0u, 0x8136f089u, 0x5a0cb0e3u,
  0x705718b2u, 0x3338fe7cu, 0xf98b020eu, 0x45c499c3u, 0x15bb5a8fu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
  0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x024a684fu, 0x766ac5c5u, 0x8caac9deu, 0x753748e1u, 0xc10d32c7u,
  0xbc3ae95eu, 0x4d18d5a0u, 0x53ef62ddu, 0x1b3cecbeu, 0x5df33567u, 0xe77867d3u, 0x1600f12cu, 0xb55345c9u, 0x73b75dc2u, 0xba2f7f6fu,
  0x76e8ed8fu, 0x00000040u, 0x08cfed03u, 0xaeab37a1u, 0xe46dbda2u, 0x78e2e510u, 0x5eccee3fu, 0xf22ac02au, 0xb3a736adu, 0x62d53665u,
  0x1537e803u, 0x0bbd789eu, 0xb6ee0d94u, 0xbb0e23f8u, 0xcca027d6u, 0x4dcbca43u, 0x9bff4a67u, 0x28c6b69eu, 0x1742e1c9u, 0x2438d11cu,
  0x5e554a55u, 0xfb51c19au, 0xc0d6da84u, 0xa8e746c2u, 0x0dcc06c3u, 0x322d57a7u, 0x201f78fcu, 0x886b2ba2u, 0xcddabed2u, 0x5fcc18f1u,
  0xde505da3u, 0x352041e0u, 0xaa18feadu, 0xcbac4db7u, 0x100398f8u, 0x3fbab3eau, 0x75b1774cu, 0x95fd35dau, 0x421bfd34u, 0xe8fa578bu,
  0xf3fef6deu, 0xd2ae8164u, 0x1305b60eu, 0x0a41853au, 0x2aa14772u, 0x50dec43du, 0x7bd33bb1u, 0x74b6f441u, 0xb9bb59d1u, 0x99148c74u,
  0x04e694d6u, 0xaa681eefu, 0xc5fe6427u, 0x1bb23b12u, 0xa4d44cecu, 0xa5845a8eu, 0x2d92a036u, 0xbe7eb7b7u, 0x11b901c4u, 0x926ea9f9u,
  0x23a1da64u, 0x1ebd4843u, 0xb52b3ad6u, 0x76c808e7u, 0x4f4d7a76u, 0x9524f808u, 0x00000040u, 0x23b3178eu, 0x9863e12cu, 0xe501037du,
  0x70018105u, 0x525431d9u, 0xdabcbe65u, 0xba72352eu, 0x1a946acbu, 0x29ee6af1u, 0x23a6f860u, 0x6367c1feu, 0xe3eb79e8u, 0xfbe02531u,
  0xa8dbee70u, 0x10306953u, 0x85b3c39du, 0x2dbdf891u, 0xbabd2ec1u, 0xd59433c7u, 0x04d6fd4eu, 0x61348bb5u, 0xb83dcce3u, 0xd71b6c79u,
  0xe17f5348u, 0x120f0e57u, 0xdd73ab94u, 0x2c92db6du, 0x95d6a900u, 0x5401f931u, 0xc472d00au, 0x1c41f73cu, 0x550381bbu, 0x2538e0ecu,
  0x73983c60u, 0x7ae0fa80u, 0x90cd3ac2u, 0xe731c7d6u, 0x69c58800u, 0x27fb8248u, 0x3832e39bu, 0x25f9b459u, 0x19e72e83u, 0xae0908bdu,
  0xc245b8cdu, 0x54545da3u, 0xae85f4e8u, 0xc3293615u, 0x195e0310u, 0x0db914e8u, 0xe31309cdu, 0x0a9e16f2u, 0xf27a7511u, 0xb4c77fdbu,
  0x27eb7afcu, 0x69b28fc9u, 0x6622d814u, 0x172a050fu, 0x4aa3104cu, 0x8c5f68ccu, 0x2b01d350u, 0x1ef88afeu, 0x589c9fb8u, 0x2e751a97u,
  0x5909139cu, 0x00000040u, 0x11b6e68du, 0x4de40f11u, 0xd1e33a5du, 0x8d75d3c0u, 0xfcf945b7u, 0x64c457ddu, 0xc775805fu, 0x1939abd0u,
  0x1dd268d0u, 0x7c7bd1c0u, 0x91a09b4bu, 0x658d0a84u, 0x66abab92u, 0xac5318a9u, 0x87e2a57bu, 0x0996f218u, 0x0b4edf03u, 0x7522f3eau,
  0x82dc3f39u, 0x12211821u, 0x75c47fe4u, 0x128c73cbu, 0x166b4731u, 0x83d84560u, 0x16e30994u, 0xa2aa2f28u, 0xb9e89dacu, 0xf7ac876fu,
  0x392efd34u, 0xcc184602u, 0xdb6ed48fu, 0x062276a1u, 0x01b91fbau, 0xeac29feau, 0xb30ba0d9u, 0x03281461u, 0x2a1a7f53u, 0xcdbbec84u,
  0xfcd93e4au, 0x6ec43cbfu, 0x0513d603u, 0x487154ffu, 0x65851cfbu, 0x89ef5a86u, 0xc63bf410u, 0x698ebae0u, 0x69e8cae4u, 0xa44eec91u,
  0x0f027bd0u, 0xad302dd1u, 0x1a8834d4u, 0xefca1f70u, 0xe4f40f6cu, 0xaba21dc1u, 0x7a57f120u, 0x421db674u, 0x0e619b32u, 0xd5bd0325u,
  0x348e6cf7u, 0xb0223879u, 0x4a756eccu, 0x26fad1e1u, 0xa0f1b4abu, 0xe5e19eefu, 0x00000040u, 0x2dd3c8a4u, 0x9b1aade7u, 0xc1862214u,
  0x9a3a9c3du, 0x9d66dba0u, 0x2fc09681u, 0x308231a1u, 0xf4cf0caeu, 0x2a7cf85eu, 0x16ab33ccu, 0x09fbb319u, 0xca7b36dcu, 0x532e0e17u,
  0xe964edfbu, 0x472709f9u, 0x3ccb50e5u, 0x0f4a2623u, 0xaebcb521u, 0x104183e4u, 0xf6917842u, 0x0872c185u, 0x78da3867u, 0x23ad04f1u,
  0x2d356980u, 0x22a6b2bcu, 0x07981b20u, 0x462a34c2u, 0x74a79818u, 0x815c0721u, 0xb1b82ea2u, 0x5b660f2eu, 0x4ca64bb5u, 0x11df6ffeu,
  0x4e259ed1u, 0x082cd14au, 0x75c8c78eu, 0x42734bc1u, 0xae6bf213u, 0xa38421ebu, 0x3de85b75u, 0x160df59bu, 0xce360403u, 0xbe998c35u,
  0x1161a7dau, 0x1a94132cu, 0x800a0e70u, 0x49d4a0f8u, 0xe8eed639u, 0x11d02e31u, 0x1e32491du, 0x7dca924eu, 0x16bf75adu, 0xd8584afeu,
  0xa24669a8u, 0x02472ea4u, 0xae5f3c63u, 0x272bb9bfu, 0xf8e642a1u, 0x688ca712u, 0x12e5d5a6u, 0x04bb63a1u, 0xae71a64eu, 0x0c81318bu,
  0x0dc45883u, 0x00000040u, 0x02c568c1u, 0x2242ed22u, 0x643fecfbu, 0x144c003cu, 0xa86ab85au, 0x3a734d1eu, 0xb23e0689u, 0x6f64804au,
  0x20199abbu, 0xdb87aeb4u, 0x75911be0u, 0x7dbdc8fdu, 0x19c7f2b6u, 0x2f53c883u, 0xd7c0de3fu, 0x0688ab3bu, 0x09149dd0u, 0x20af951au,
  0xa43e69c9u, 0x6be116cau, 0x7c640234u, 0x44a08998u, 0x52242879u, 0x32b91425u, 0x00a630b4u, 0x12b41769u, 0x1afd4ba7u, 0x94ce70d5u,
  0x201d79d5u, 0x5d0967f8u, 0xe8898d85u, 0xc642ae10u, 0x21c90200u, 0x72fcf04du, 0x14ac45bcu, 0x1717df13u, 0x8aba72e3u, 0x26ccd6f4u,
  0x1ff93668u, 0xeae8f68cu, 0x301eebdau, 0xb147ca0fu, 0x5f0a20a5u, 0x0f60a85eu, 0x9b79e761u, 0x36956d5cu, 0x5eada24au, 0x03716bfcu,
  0x2b5040b4u, 0xaf369f8bu, 0x172d5806u, 0x43a355d9u, 0x433a3f3au, 0x28b8d75au, 0x99c8cdc2u, 0x616caa31u, 0x288fe61au, 0x3e4ee537u,
  0xe2b9fbd3u, 0x2cf9f149u, 0x92fbb3f6u, 0xadf63c72u, 0xea80ac89u, 0x349f33deu, 0x00000040u, 0x1fa6e351u, 0xb28c67dcu, 0x2aa8ce3bu,
  0x1fcea833u, 0x68a76e3bu, 0xe948415cu, 0xde8816fdu, 0x6d46064au, 0x159807e3u, 0xf62b76a5u, 0x25848d75u, 0xaa1e55ebu, 0xaae7dcf8u,
  0x8b822cb8u, 0xfa74b3d0u, 0x04e61a9cu, 0x1f2a3c41u, 0x09a109cdu, 0x23ea8993u, 0x59f28084u, 0xfd54124eu, 0xd5ba36dcu, 0xc45e6a12u,
  0xc8d2e9e7u, 0x2c8953d2u, 0x0ea1fdb8u, 0x1f55f19eu, 0xbf832066u, 0xe304a36du, 0xd5d5e1c3u, 0x0f59fe55u, 0xfe38809au, 0x1ce38dd4u,
  0x6c0f6cfcu, 0x74a5e954u, 0x9370e687u, 0x4a34c71du, 0x4bd1c6a3u, 0x964fa5f2u, 0xdd36d782u, 0x2f0dc896u, 0x65f0cdc7u, 0x87d24c81u,
  0x651ff8efu, 0xaa7b4dd2u, 0x784cff0bu, 0xd646753du, 0x34ae4eecu, 0x05e1ede6u, 0x0f91dc89u, 0x9985598fu, 0xa5d9f80eu, 0x74f081f8u,
  0xa71ba8a1u, 0xbe444caau, 0xa6de38eeu, 0x2f70b996u, 0x6323cbdfu, 0xefd519ecu, 0x0a22b3e0u, 0x0136aa88u, 0xf015a342u, 0xf13c3b06u,
  0x389224cau, 0x00000040u, 0x0df632c0u, 0x5e4e8b41u, 0x011ede38u, 0x1901e955u, 0x4e515cd3u, 0x39afb035u, 0xc2b5ee12u, 0xa61af36bu,
  0x061bdfbau, 0x73cc642fu, 0xd4aa443du, 0xfa3573eeu, 0x81fdd9f7u, 0xce077c8eu, 0x5233e5d8u, 0xa6160150u, 0x296dffc6u, 0xd40adc0cu,
  0x14ab7b36u, 0xaa3f7690u, 0xdd6343d4u, 0x57f54ff0u, 0x38653e51u, 0x22e887bau, 0x28015b7fu, 0x8298ebbeu, 0xeafabf07u, 0xda6c686eu,
  0x81e4554fu, 0x3e759aeau, 0x04d86c95u, 0x3bf254aeu, 0x1c4073d7u, 0x2a5acf18u, 0x1ece61d6u, 0x49790c02u, 0x0b4cbd3au, 0xcbdf424au,
  0xc6a54d2eu, 0x0aa21162u, 0x14a59344u, 0x9499d854u, 0xfd44b51du, 0x4d289fafu, 0xe19dcbccu, 0x07ac301du, 0x33667286u, 0xf731dbeau,
  0x1b4baffdu, 0x2cc6655du, 0x8ade8781u, 0x6a6d5a20u, 0x9b2feed9u, 0xe9063427u, 0x18452e23u, 0x714a56dau, 0x0f9c37edu, 0x2486acbfu,
  0xd2a36fdau, 0x80823632u, 0xad4d2d07u, 0x00df4be4u, 0x2bb3e6c1u, 0x782c8cf3u, 0x00000040u, 0x1d952b93u, 0x859fb946u, 0x26b34f91u,
  0x6b168e0eu, 0x11ea57c2u, 0xb061d087u, 0xadc20c21u, 0xd928c352u, 0x25c1635fu, 0x76b923e7u, 0x90ff869au, 0x56021e45u, 0xaec9fcf2u,
  0xfe770241u, 0xd9d74bddu, 0x0b74b8c2u, 0x237389c8u, 0xf01646d7u, 0xc25eadefu, 0x65f2ec7du, 0x4ad2640bu, 0xaf3bcc66u, 0xf0c524d5u,
  0xef0db6f6u, 0x2f3cc486u, 0x8fcf3b6fu, 0x0a5d8423u, 0x92303505u, 0x37a2c78eu, 0x91b9760eu, 0x7f5bec28u, 0x2a42c8f3u, 0x0ef89609u,
  0xcf30553eu, 0x3d245719u, 0x9bd17e83u, 0xc5baeca1u, 0x27e60d86u, 0x46a0d29fu, 0x3aeab956u, 0x02674f26u, 0x264de265u, 0xb7e4102fu,
  0xdde7f86eu, 0x01d5ef78u, 0xe3a37357u, 0x57b1cec0u, 0x83dc8c11u, 0x086f6350u, 0x74d0cb45u, 0x22e62da5u, 0xca0d88c9u, 0x71612b52u,
  0xf7949768u, 0x1b60d56bu, 0xb826de14u, 0x0149e824u, 0x5b0c507bu, 0x42bc40bdu, 0xa0bf0e16u, 0x4cf063f4u, 0xb526b723u, 0x1344a57du,
  0x33cb3ba5u, 0x00000040u, 0x2ab8ae19u, 0x82079b17u, 0x19af9fa7u, 0xeecdfe14u, 0xfc78d5dbu, 0x2f3cb8e9u, 0x0680eeefu, 0x6157582fu,
  0x235273bdu, 0xbf112609u, 0xc964b5bcu, 0xbfb05da8u, 0xe6b37d53u, 0x5cdd70c8u, 0x0320627fu, 0x96c12a85u, 0x1fdcc56au, 0xc79d9a9au,
  0x36c55524u, 0x86ece3ffu, 0x4775e3c4u, 0xe58b61cau, 0xc5dd12c6u, 0x216e7a13u, 0x10b3ce1cu, 0x13873470u, 0x0c40dfb8u, 0xcf71bd4au,
  0xe0941b7cu, 0x3c277693u, 0xc176e8c6u, 0xa09f56ccu, 0x167cea5cu, 0x813bec61u, 0xf6d1df66u, 0x947bb203u, 0x1eaea7b0u, 0x1cc3b38eu,
  0x3c3cd14bu, 0x5db8c56au, 0x29416026u, 0x32e1df8au, 0x7f4cab2eu, 0xe3f304cbu, 0x874ed3e9u, 0xd6a4684bu, 0x9a6493a9u, 0x43b4f31bu,
  0x1a017df7u, 0x1d220009u, 0x14fd329au, 0xf85164e8u, 0xe475fd0fu, 0x0fdc1002u, 0xbeece0e3u, 0x3764b4b5u, 0x1f6c30bcu, 0x802fd1ebu,
  0x77b7c280u, 0xc0205319u, 0xd47370f8u, 0x2eff30a1u, 0xe3a093ecu, 0xa5d24198u, 0x00000040u, 0x2305513eu, 0xa843cfd3u, 0x882f8416u,
  0x763c305au, 0xff82a79du, 0xc9ccedd7u, 0x3e2dd0acu, 0x3047136du, 0x19faa55cu, 0x43ea4fbdu, 0xbcecdefbu, 0xcf3e0e3du, 0x1162e3f0u,
  0xdb342120u, 0x4784a1eau, 0x7475c6b7u, 0x120009e3u, 0x74205307u, 0x780fd450u, 0x134aa50au, 0xe6934e6bu, 0x1a5612aau, 0xa851b8aau,
  0x42444295u, 0x0b216b81u, 0x68fe163fu, 0x1cded43cu, 0x0512aca7u, 0xdf5c6e23u, 0xd12e38e6u, 0xe8aba350u, 0x64e4006fu, 0x17801165u,
  0xbe727496u, 0x0334bef5u, 0x2d25b8c6u, 0x84c2f124u, 0x6fe272b8u, 0x99b802d8u, 0x9762add2u, 0x0ef6fb44u, 0xb995b75du, 0xd2cbfca4u,
  0xa369cf2bu, 0xdaa1bbbbu, 0x7d537b42u, 0x9bcfeb89u, 0x1f1b30d3u, 0x20859c2bu, 0x59410936u, 0xc339aba5u, 0x23e47b00u, 0xd69160f4u,
  0x8ffd729bu, 0xd27cd83au, 0xa7a813b4u, 0x1378eb6eu, 0x2ce8c983u, 0xebd7a54du, 0xc6ea7cddu, 0xcb1ca9dbu, 0xdf69d705u, 0xfea8e230u,
  0x686d2266u, 0x00000010u, 0x2bf50c82u, 0x3f25402cu, 0xd7f4adedu, 0x7fae39f3u, 0xcaeec8c2u, 0xa436ab15u, 0x25f416deu, 0xb19f0e5fu,
  0x0103c544u, 0x93c1e802u, 0x18cc4eadu, 0x08a2185bu, 0xfc44b05au, 0x7e438171u, 0xd2566040u, 0x1d64f989u
};
typedef struct {
  uint64_t off;
  const uint32_t *words;
  size_t count;
} T4FixSpan;
static const T4FixSpan T4_FIX_SPANS[10] = {
  {2248ULL, T4_FIX_S1, 5u},
  {18656ULL, T4_FIX_S2, 3u},
  {18680ULL, T4_FIX_S3, 39u},
  {174336ULL, T4_FIX_S4, 1u},
  {182536ULL, T4_FIX_S5, 50u},
  {182936ULL, T4_FIX_S6, 17u},
  {183072ULL, T4_FIX_S7, 3u},
  {188360ULL, T4_FIX_S9, 10u},
  {188440ULL, T4_FIX_S10, 18u},
  {211328ULL, T4_FIX_S11, 2618u}
};
static const uint32_t T4_CERT_SIGS[4][40] = {
  {
    0x9fc40116u, 0x69566891u, 0xfaa63ae1u, 0xbaa4686eu,
    0x4bf26fe0u, 0xec78c1f6u, 0x601b0a99u, 0x180f5c69u,
    0x80c0742fu, 0x6e94ec26u, 0x87727f9fu, 0x23073c30u,
    0x0aaa2a6eu, 0x5dd9bc91u, 0xc41d512cu, 0x2c9c48b6u,
    0xae01ef5eu, 0xe2a7fc0fu, 0x471aabe6u, 0x5845b557u,
    0x073eed0du, 0xc31c1a15u, 0xfa5dd937u, 0x0a3ea9cbu,
    0xbb8c9cf5u, 0x616ac321u, 0x848388c1u, 0x76b1cf89u,
    0xc765b7a4u, 0x608e580fu, 0xc993f766u, 0x2d62c959u,
    0x793b0c9bu, 0x1aadde15u, 0xa2f7a2f4u, 0x187c3aeau,
    0xa66e1395u, 0x6f52bf6eu, 0x740769f0u, 0x247a3b57u
  },
  {
    0x2e6c7d1au, 0xbf856b80u, 0xe025b170u, 0xb6bce3c3u,
    0x003e4fa9u, 0x5d2165c9u, 0xa62c8d21u, 0x1fe0ddcbu,
    0xa03a8075u, 0x7ed50a31u, 0x73104239u, 0x11d1fdb8u,
    0x214c4b6fu, 0x01197637u, 0x263b74fbu, 0x226d4ccau,
    0xdbd344f7u, 0x4524b8a2u, 0x7b792eeeu, 0xdb64527bu,
    0xb9502c4cu, 0x977f3920u, 0xe97debedu, 0x1a2b9af4u,
    0x8bcbc5bau, 0x425de316u, 0xb50e8ffau, 0x24b4a729u,
    0x455d94ceu, 0xecd0699eu, 0x65cde682u, 0x2ce4a35du,
    0x3e3530e5u, 0x5bc995b8u, 0xa9a266f6u, 0xbf5aa441u,
    0x23d9d4d7u, 0xb94ffba9u, 0x23c61308u, 0x13aa1cccu
  },
  {
    0xd0cb6b11u, 0x7bac5d0cu, 0x949ce910u, 0xa18c01d7u,
    0x939ae61bu, 0x7b63b21eu, 0x5a6c4d96u, 0x10b4f8afu,
    0x08b8394fu, 0xcfc755afu, 0xc151dc94u, 0xafb5fde6u,
    0x6d6706aeu, 0x5aefe01au, 0xd486ff7fu, 0x0efd99a6u,
    0xcb790de2u, 0x57533cbbu, 0xcd22119cu, 0xa13729fdu,
    0xbb87c92du, 0xf9f8337eu, 0x43ba52b2u, 0x06639287u,
    0x5b55317eu, 0x79bf7b7eu, 0xbb50ee05u, 0xd02f09fcu,
    0x9a658468u, 0xf8765120u, 0xa55ca61au, 0x2eb275f8u,
    0x0b0637c6u, 0x834390bfu, 0xcf0c05dfu, 0x89304a3eu,
    0x0ecb2bbcu, 0xf830bbbdu, 0xbf4227feu, 0x066d651cu
  },
  {
    0xdf3b48beu, 0x306fa9a8u, 0xf0b31962u, 0xf4f56b98u,
    0x718e3ef8u, 0x5122a315u, 0x5fd36dbbu, 0x2d5bea5du,
    0xa79cb6efu, 0x8b2b6078u, 0x14451595u, 0x11d6b9f2u,
    0xdda99445u, 0xb52af0c2u, 0x67a2412bu, 0x15307d84u,
    0xf6d9a926u, 0xa2d40910u, 0x41cbefd4u, 0x82236311u,
    0x13be5694u, 0xaa8b0848u, 0x9a860badu, 0x17615fc9u,
    0x80413e5au, 0x796f608bu, 0x71fb7b89u, 0x965a5a4au,
    0x5d06113cu, 0x480cc6d2u, 0xb2b5357du, 0x2c66c02cu,
    0x64e03227u, 0xeaf27491u, 0xcd6438cbu, 0x185578d3u,
    0xe8e684a1u, 0xc23dee90u, 0xf3c141ecu, 0x2e4903a7u
  }
};

/* Circuit digest chain: wkCdStep on chunks of BR_CD_CHUNK_GATES gates in
   file order. Bit 0 of flags marks chunk 0; bit 1 marks the last chunk so
   the guest returns the reduced scalar digest in cd_out (8 W). */
static int e2e_cd_chain(PrepCtx *on_ctx, const BrCirc *circ, uint32_t cd_out[8], int fault, int verbose) {
  uint64_t co0 = on_ctx->calls_total, so0 = on_ctx->steps_total;
  const CdPreset *cp = NULL;
  uint32_t k, off, i;
  for (k = 0u; k < 3u; k++) {
    if (CD_PRESETS[k].n_gates == circ->n_gates && CD_PRESETS[k].n_wires == circ->n_wires)
      cp = &CD_PRESETS[k];
  }
  if (cp == NULL) {
    fprintf(stderr, "wrktool: FAIL no cd_0 preset for gates=%u wires=%u\n", circ->n_gates, circ->n_wires);
    return 0;
  }
  memcpy(cd_out, cp->cd0, 8u * sizeof(uint32_t));
  for (off = 0u; off < circ->n_gates; off += (uint32_t)BR_CD_CHUNK_GATES) {
    uint32_t cnt = circ->n_gates - off;
    uint32_t flags;
    size_t pos = 10u, olen = 0u;
    uint32_t rej = 0u;
    if (cnt > (uint32_t)BR_CD_CHUNK_GATES) cnt = (uint32_t)BR_CD_CHUNK_GATES;
    flags = ((off == 0u) ? 1u : 0u) | ((off + cnt >= circ->n_gates) ? 2u : 0u);
    memcpy(on_ctx->io_in, cd_out, 8u * sizeof(uint32_t));
    on_ctx->io_in[8] = flags;
    on_ctx->io_in[9] = cnt;
    for (i = 0u; i < cnt; i++) {
      const BrGate *gt = &circ->gates[off + i];
      on_ctx->io_in[pos++] = gt->op;
      on_ctx->io_in[pos++] = gt->a;
      on_ctx->io_in[pos++] = (gt->op == (uint32_t)BR_OP_INV) ? 0u : gt->b;
      on_ctx->io_in[pos++] = circ->n_in + off + i;
    }
    if (prep_call(on_ctx, "wkCdStep", on_ctx->seeds[0], on_ctx->io_in, pos,
                  on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != 8u) {
      fprintf(stderr, "wrktool: FAIL wkCdStep off=%u\n", off);
      return 0;
    }
    memcpy(cd_out, on_ctx->io_out, 8u * sizeof(uint32_t));
  }
  if (fault == ON_FAULT_CD)
    cd_out[0] ^= 1u;
  if (verbose)
    printf("wrktool e2e cd: chunks %u, cd %08x %08x, on calls %llu, steps %llu\n",
           br_cd_calls(circ->n_gates), cd_out[0], cd_out[1],
           (unsigned long long)(on_ctx->calls_total - co0), (unsigned long long)(on_ctx->steps_total - so0));
  return 1;
}

/* Online phase (HSS17 Fig. 4.11): input Lambdas and active keys (wkOnIn),
   evaluation by level for every party (wkOnEval), output (wkOnOut), then
   the host checks over all wires. Returns 0 on a driver failure or a guest
   reject (a reject sets *detected). */
static int e2e_online(PrepCtx *wrk_ctx, PrepCtx *on_ctx, const BrCirc *circ, const E2ePreset *ps,
                      const PrepOut *po, const GarbleState *gs, OnlineOut *oo, int fault, int *detected, int verbose) {
  uint32_t n = on_ctx->n_parties;
  uint32_t n_priv = circ->in_w[0] + circ->in_w[1];
  uint32_t n_pub = circ->n_in - n_priv;
  size_t kw = (size_t)4u * n; /* key Words for one wire (all parties) */
  size_t rec_w = 1u + kw;     /* one wkOnEval output record */
  uint64_t cw0 = wrk_ctx->calls_total, sw0 = wrk_ctx->steps_total;
  uint64_t co0 = on_ctx->calls_total, so0 = on_ctx->steps_total;
  WrkSeg segs[WRK_SEGS_MAX];
  ChunkRec *cr = NULL;
  uint8_t *x_bits = NULL, *lam_pub = NULL;
  uint32_t *keys = NULL;
  uint32_t tot[16];
  uint32_t p, w, off, i, lvl, sc = 0u, lambda_out;
  int open_rej = 0, gc_injected = 0, ok = 0;

  cr = (ChunkRec *)calloc(1u, sizeof *cr);
  x_bits = (uint8_t *)calloc(circ->n_wires, 1u);
  lam_pub = (uint8_t *)calloc(circ->n_wires, 1u);
  keys = (uint32_t *)calloc((size_t)circ->n_wires * kw, sizeof(uint32_t));
  if (cr == NULL || x_bits == NULL || lam_pub == NULL || keys == NULL) {
    fputs("wrktool: out of memory in e2e_online\n", stderr);
    goto done;
  }
  if (!br_put_inputs(circ, ps->vals, x_bits)) {
    fputs("wrktool: FAIL e2e_online inputs\n", stderr);
    goto done;
  }
  (void)br_eval_clear(circ, x_bits);

  /* Private inputs (o, m): party 0 holds x_w, the other shares are 0. Each
     member sends x_i XOR lambda_{w,i}; Lambda_w is the XOR of the n values. */
  for (w = 0u; w < n_priv; w++) {
    uint32_t acc = x_bits[w];
    for (p = 0u; p < n; p++)
      acc ^= gs->wrec[p][(size_t)w * gs->wrec_w] & 1u;
    lam_pub[w] = (uint8_t)acc;
  }
  /* Public inputs (wl, s, hc, so): open lambda_w with MAC checks. */
  for (off = 0u; off < n_pub; off += (uint32_t)BR_CHUNK_GATES) {
    uint32_t rem = n_pub - off;
    uint32_t cnt_open;
    if (rem > (uint32_t)BR_CHUNK_GATES) rem = (uint32_t)BR_CHUNK_GATES;
    cnt_open = (rem + 31u) & ~31u;
    memset(cr, 0, sizeof *cr);
    for (p = 0u; p < n; p++) {
      for (i = 0u; i < cnt_open; i++) {
        uint32_t src_i = (i < rem) ? i : (rem - 1u);
        arec_to_chunk(cr, n, p, i, gs->wrec[p] + (size_t)(n_priv + off + src_i) * gs->wrec_w);
      }
    }
    if (!prep_open_chunk(wrk_ctx, cr, cnt_open, fault == ON_FAULT_LAM && off == 0u, tot, &open_rej)) {
      fprintf(stderr, "wrktool: FAIL open input lambda off=%u\n", off);
      goto done;
    }
    if (open_rej) {
      if (fault == ON_FAULT_LAM) {
        *detected = 1;
        goto done;
      }
      fprintf(stderr, "wrktool: FAIL unexpected open input lambda reject off=%u\n", off);
      goto done;
    }
    for (i = 0u; i < rem; i++) {
      w = n_priv + off + i;
      lam_pub[w] = (uint8_t)(x_bits[w] ^ ((tot[i >> 5] >> (i & 31u)) & 1u));
    }
  }
  /* Active input keys: wkOnIn for each party. */
  for (off = 0u; off < circ->n_in; off += (uint32_t)BR_CHUNK_GATES) {
    uint32_t cnt = circ->n_in - off;
    if (cnt > (uint32_t)BR_CHUNK_GATES) cnt = (uint32_t)BR_CHUNK_GATES;
    for (p = 0u; p < n; p++) {
      const WrkSeg *sg;
      size_t pos = 3u, olen = 0u;
      uint32_t rej = 0u;
      on_ctx->io_in[0] = n;
      on_ctx->io_in[1] = p;
      on_ctx->io_in[2] = cnt;
      for (i = 0u; i < cnt; i++) {
        w = off + i;
        on_ctx->io_in[pos++] = lam_pub[w];
        memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)w * gs->wrec_w + gs->arec_w, 4u * sizeof(uint32_t));
        pos += 4u;
      }
      if (prep_call(on_ctx, "wkOnIn", on_ctx->seeds[p], on_ctx->io_in, pos,
                    on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 ||
          !parse_segs(on_ctx->io_out, olen, n, segs, &sc) || sc != 1u) {
        fprintf(stderr, "wrktool: FAIL wkOnIn off=%u p=%u\n", off, p);
        goto done;
      }
      sg = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_ON);
      if (sg == NULL || sg->len != 4u * cnt) {
        fprintf(stderr, "wrktool: FAIL wkOnIn slot off=%u p=%u\n", off, p);
        goto done;
      }
      for (i = 0u; i < cnt; i++)
        memcpy(keys + (size_t)(off + i) * kw + 4u * p, sg->data + 4u * i, 4u * sizeof(uint32_t));
    }
  }
  if (fault == ON_FAULT_KEY)
    keys[0] ^= 1u;
  /* Evaluation by level. Each party runs each batch; party 0 fixes the
     values and the other parties must agree. */
  for (lvl = 1u; lvl <= circ->d_all; lvl++) {
    uint32_t lo = circ->all_start[lvl], hi = circ->all_start[lvl + 1u];
    for (off = lo; off < hi; off += (uint32_t)BR_CHUNK_GATES) {
      uint32_t cnt = hi - off;
      if (cnt > (uint32_t)BR_CHUNK_GATES) cnt = (uint32_t)BR_CHUNK_GATES;
      for (p = 0u; p < n; p++) {
        size_t pos = 3u, olen = 0u;
        uint32_t rej = 0u;
        int cret;
        on_ctx->io_in[0] = n;
        on_ctx->io_in[1] = p;
        on_ctx->io_in[2] = cnt;
        for (i = 0u; i < cnt; i++) {
          uint32_t g = circ->all_order[off + i];
          const BrGate *gt = &circ->gates[g];
          uint32_t ow = circ->n_in + g;
          int is_inv = gt->op == (uint32_t)BR_OP_INV;
          on_ctx->io_in[pos++] = gt->op;
          on_ctx->io_in[pos++] = g;
          on_ctx->io_in[pos++] = lam_pub[gt->a];
          on_ctx->io_in[pos++] = is_inv ? 0u : lam_pub[gt->b];
          memcpy(on_ctx->io_in + pos, keys + (size_t)gt->a * kw, kw * sizeof(uint32_t));
          pos += kw;
          if (is_inv)
            memset(on_ctx->io_in + pos, 0, kw * sizeof(uint32_t));
          else
            memcpy(on_ctx->io_in + pos, keys + (size_t)gt->b * kw, kw * sizeof(uint32_t));
          pos += kw;
          if (gt->op == (uint32_t)BR_OP_AND) {
            size_t ai = (size_t)(circ->base[ow] - circ->n_in);
            size_t ct_pos = pos;
            memcpy(on_ctx->io_in + pos, gs->c_tilde + ai * 16u * n, (size_t)16u * n * sizeof(uint32_t));
            if (fault == ON_FAULT_GC && p == 0u && !gc_injected) {
              uint32_t row = 2u * (uint32_t)lam_pub[gt->a] + (uint32_t)lam_pub[gt->b];
              on_ctx->io_in[ct_pos + 4u * row] ^= 1u;
              gc_injected = 1;
            }
            pos += (size_t)16u * n;
            memcpy(on_ctx->io_in + pos, gs->wrec[p] + (size_t)ow * gs->wrec_w + gs->arec_w, 4u * sizeof(uint32_t));
            pos += 4u;
          }
        }
        cret = prep_call(on_ctx, "wkOnEval", on_ctx->seeds[p], on_ctx->io_in, pos,
                         on_ctx->io_out, WRK_BUF_MAX, &olen, &rej);
        if (cret == 2 && rej == 1u && (fault == ON_FAULT_GC || fault == ON_FAULT_KEY)) {
          *detected = 1;
          goto done;
        }
        if (cret != 0 || olen != (size_t)cnt * rec_w) {
          fprintf(stderr, "wrktool: FAIL wkOnEval lvl=%u off=%u p=%u\n", lvl, off - lo, p);
          goto done;
        }
        for (i = 0u; i < cnt; i++) {
          uint32_t ow = circ->n_in + circ->all_order[off + i];
          const uint32_t *rec = on_ctx->io_out + (size_t)i * rec_w;
          if (rec[0] > 1u) {
            fprintf(stderr, "wrktool: FAIL wkOnEval Lambda lvl=%u wire=%u p=%u\n", lvl, ow, p);
            goto done;
          }
          if (p == 0u) {
            lam_pub[ow] = (uint8_t)rec[0];
            memcpy(keys + (size_t)ow * kw, rec + 1u, kw * sizeof(uint32_t));
          } else if (lam_pub[ow] != (uint8_t)rec[0] ||
                     memcmp(keys + (size_t)ow * kw, rec + 1u, kw * sizeof(uint32_t)) != 0) {
            fprintf(stderr, "wrktool: FAIL wkOnEval parties disagree lvl=%u wire=%u p=%u\n", lvl, ow, p);
            goto done;
          }
        }
      }
    }
  }
  /* Host checks over all wires (x_bits holds the clear wire values). */
  oo->key_bad = 0u;
  oo->lam_bad = 0u;
  for (w = 0u; w < circ->n_wires; w++) {
    uint32_t lam = 0u;
    for (p = 0u; p < n; p++)
      lam ^= gs->wrec[p][(size_t)w * gs->wrec_w] & 1u;
    if (lam_pub[w] != (uint8_t)(x_bits[w] ^ lam))
      oo->lam_bad++;
    for (p = 0u; p < n; p++) {
      const uint32_t *k0 = gs->wrec[p] + (size_t)w * gs->wrec_w + gs->arec_w;
      const uint32_t *act = keys + (size_t)w * kw + 4u * p;
      uint32_t diff = 0u;
      for (i = 0u; i < 4u; i++)
        diff |= act[i] ^ k0[i] ^ (lam_pub[w] ? po->r_del[p][i] : 0u);
      if (diff != 0u)
        oo->key_bad++;
    }
  }
  if (fault == ON_FAULT_KEY && (oo->key_bad != 0u || oo->lam_bad != 0u)) {
    *detected = 1;
    goto done;
  }
  /* Output: open lambda of wire W - 1 (one 32-bit chunk), then wkOnOut. */
  memset(cr, 0, sizeof *cr);
  for (p = 0u; p < n; p++) {
    for (i = 0u; i < 32u; i++)
      arec_to_chunk(cr, n, p, i, gs->wrec[p] + (size_t)(circ->n_wires - 1u) * gs->wrec_w);
  }
  if (!prep_open_chunk(wrk_ctx, cr, 32u, fault == ON_FAULT_OUT, tot, &open_rej)) {
    fputs("wrktool: FAIL open output lambda\n", stderr);
    goto done;
  }
  if (open_rej) {
    if (fault == ON_FAULT_OUT) {
      *detected = 1;
      goto done;
    }
    fputs("wrktool: FAIL unexpected open output lambda reject\n", stderr);
    goto done;
  }
  lambda_out = tot[0] & 1u;
  {
    size_t olen = 0u;
    uint32_t rej = 0u;
    on_ctx->io_in[0] = lambda_out;
    on_ctx->io_in[1] = lam_pub[circ->n_wires - 1u];
    if (prep_call(on_ctx, "wkOnOut", on_ctx->seeds[0], on_ctx->io_in, 2u,
                  on_ctx->io_out, WRK_BUF_MAX, &olen, &rej) != 0 || olen != 1u) {
      fputs("wrktool: FAIL wkOnOut\n", stderr);
      goto done;
    }
    oo->rho_out = on_ctx->io_out[0];
  }
  if (verbose)
    printf("wrktool e2e online: in %u (pub %u), d_all %u, out %u, key_bad %u, lam_bad %u, wrk calls %llu, steps %llu, on calls %llu, steps %llu\n",
           circ->n_in, n_pub, circ->d_all, oo->rho_out, oo->key_bad, oo->lam_bad,
           (unsigned long long)(wrk_ctx->calls_total - cw0), (unsigned long long)(wrk_ctx->steps_total - sw0),
           (unsigned long long)(on_ctx->calls_total - co0), (unsigned long long)(on_ctx->steps_total - so0));
  ok = 1;

done:
  free(keys);
  free(lam_pub);
  free(x_bits);
  free(cr);
  return ok;
}

/* Member attestation (wkAttKey + wkAttSign) for every party p in 0..n-1. */
static int e2e_attest(PrepCtx *on_ctx, const E2ePreset *ps, const OnlineOut *oo,
                      uint32_t att_pks[4][16], uint32_t att_sigs[4][24],
                      int fault, int verbose) {
  uint32_t n = on_ctx->n_parties, p;
  uint32_t pub[8];
  uint64_t co0 = on_ctx->calls_total, so0 = on_ctx->steps_total;
  WrkSeg segs[WRK_SEGS_MAX];

  memset(pub, 0, sizeof pub);
  pub[0] = (uint32_t)(ps->vals[2] & 0xffffffffu);
  pub[1] = (uint32_t)(ps->vals[3] & 0xffffffffu);
  pub[2] = (uint32_t)(ps->vals[4] & 0xffffffffu);
  pub[3] = (uint32_t)(ps->vals[5] & 0xffffffffu);
  pub[4] = (uint32_t)(ps->vals[5] >> 32);

  for (p = 0u; p < n; p++) {
    size_t olen = 0u;
    uint32_t rej = 0u;
    int cret = prep_call(on_ctx, "wkAttKey", on_ctx->seeds[p], on_ctx->io_in, 0u,
                         on_ctx->io_out, WRK_BUF_MAX, &olen, &rej);
    if (cret != 0 || olen != 16u) {
      fprintf(stderr, "wrktool: FAIL wkAttKey p=%u\n", p);
      return 0;
    }
    memcpy(att_pks[p], on_ctx->io_out, 16u * sizeof(uint32_t));
  }
  for (p = 0u; p < n; p++) {
    const WrkSeg *sg;
    size_t olen = 0u;
    uint32_t rej = 0u, sc = 0u;
    int cret;
    memcpy(on_ctx->io_in, T4_STMT, 8u * sizeof(uint32_t));
    memcpy(on_ctx->io_in + 8u, oo->cd, 8u * sizeof(uint32_t));
    memcpy(on_ctx->io_in + 16u, pub, 8u * sizeof(uint32_t));
    on_ctx->io_in[24] = oo->rho_out;
    memcpy(on_ctx->io_in + 25u, T4_RID, 8u * sizeof(uint32_t));
    memcpy(on_ctx->io_in + 33u, T4_FIX_S6 + 1u, 16u * sizeof(uint32_t));
    if (oo->rho_out == 1u) {
      on_ctx->io_in[49] = (uint32_t)(ps->vals[0] & 0xffffffffu);
      on_ctx->io_in[50] = (uint32_t)(ps->vals[0] >> 32);
    } else {
      on_ctx->io_in[49] = 0u;
      on_ctx->io_in[50] = 0u;
    }
    cret = prep_call(on_ctx, "wkAttSign", on_ctx->seeds[p], on_ctx->io_in, 51u,
                     on_ctx->io_out, WRK_BUF_MAX, &olen, &rej);
    if (cret != 0 || !parse_segs(on_ctx->io_out, olen, n, segs, &sc) || sc != 1u) {
      fprintf(stderr, "wrktool: FAIL wkAttSign p=%u\n", p);
      return 0;
    }
    sg = find_seg(segs, sc, WRK_DEST_ALL, WRK_SLOT_ATT);
    if (sg == NULL || sg->len != 24u) {
      fprintf(stderr, "wrktool: FAIL wkAttSign slot p=%u\n", p);
      return 0;
    }
    memcpy(att_sigs[p], sg->data, 24u * sizeof(uint32_t));
  }
  if (fault == ON_FAULT_SIG)
    att_sigs[0][16] ^= 1u;
  if (verbose)
    printf("wrktool e2e att: n %u, pf %u, on calls %llu, steps %llu\n",
           n, ps->pf,
           (unsigned long long)(on_ctx->calls_total - co0),
           (unsigned long long)(on_ctx->steps_total - so0));
  return 1;
}

/* T4 settlement: live prMembers (wkAttKey), static S13b fixture + Certificate
   sigs (Q-S14b4-U4-D1 (a)), and live member attestation Sigs (wkAttSign). */
static int e2e_settle_t4(PrepCtx *on_ctx, uint32_t pf, uint32_t bit,
                         const uint32_t att_pks[4][16], const uint32_t att_sigs[4][24],
                         int fault, int *settle_st, uint32_t *settle_val, int *detected, int verbose) {
  uint32_t n = on_ctx->n_parties, fidx = 0u, pc = 0u, rc_cnt = 0u, p, i;
  uint64_t ret = 0u, out0 = 0u;
  uint64_t co0 = on_ctx->calls_total, so0 = on_ctx->steps_total;
  WasmStats st;
  char eb[256];
  WasmErr err;
  size_t s, pos;

  *settle_st = -1;
  *settle_val = 0u;
  if (!wasm_find_export_func(on_ctx->mod, "settleT4", &fidx, &pc, &rc_cnt) || pc != 0u || rc_cnt != 1u) {
    fputs("wrktool: export settleT4 not found\n", stderr);
    return 0;
  }
  wasm_mem_zero(on_ctx->inst);

  pos = 0u;
  on_ctx->in64[pos++] = (uint64_t)n;
  for (p = 0u; p < n; p++) {
    for (i = 0u; i < 16u; i++)
      on_ctx->in64[pos++] = (uint64_t)att_pks[p][i];
  }
  if (wasm_mem_write_u64s(on_ctx->inst, 192u, on_ctx->in64, pos) != WASM_OK) {
    fputs("wrktool: settleT4 write prMembers failed\n", stderr);
    return 0;
  }
  for (s = 0u; s < 10u; s++) {
    const T4FixSpan *sp = &T4_FIX_SPANS[s];
    for (pos = 0u; pos < sp->count; pos++)
      on_ctx->in64[pos] = (uint64_t)sp->words[pos];
    if (wasm_mem_write_u64s(on_ctx->inst, sp->off, on_ctx->in64, sp->count) != WASM_OK) {
      fprintf(stderr, "wrktool: settleT4 write span %zu failed\n", s);
      return 0;
    }
  }
  pos = 0u;
  on_ctx->in64[pos++] = (uint64_t)n;
  for (p = 0u; p < n; p++) {
    for (i = 0u; i < 40u; i++)
      on_ctx->in64[pos++] = (uint64_t)T4_CERT_SIGS[p][i];
  }
  if (wasm_mem_write_u64s(on_ctx->inst, 183232u, on_ctx->in64, pos) != WASM_OK) {
    fputs("wrktool: settleT4 write ctSigs failed\n", stderr);
    return 0;
  }
  pos = 0u;
  on_ctx->in64[pos++] = (uint64_t)pf;
  on_ctx->in64[pos++] = (uint64_t)bit;
  on_ctx->in64[pos++] = (uint64_t)n;
  for (p = 0u; p < n; p++) {
    for (i = 0u; i < 16u; i++)
      on_ctx->in64[pos++] = (uint64_t)att_pks[p][i];
    for (i = 0u; i < 24u; i++)
      on_ctx->in64[pos++] = (uint64_t)att_sigs[p][i];
  }
  if (wasm_mem_write_u64s(on_ctx->inst, 234216u, on_ctx->in64, pos) != WASM_OK) {
    fputs("wrktool: settleT4 write tail failed\n", stderr);
    return 0;
  }

  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  err = wasm_call(on_ctx->inst, fidx, NULL, 0u, WASM_STEP_LIMIT_DEFAULT, &ret, &st, eb, sizeof eb);
  on_ctx->steps_total += st.steps;
  on_ctx->calls_total++;
  if (err != WASM_OK) {
    fprintf(stderr, "wrktool: call settleT4 failed: %s (%s)\n", wasm_err_str(err), eb);
    return 0;
  }
  if (wasm_mem_read_u64s(on_ctx->inst, 0u, &out0, 1u) != WASM_OK) {
    fputs("wrktool: settleT4 read out0 failed\n", stderr);
    return 0;
  }
  *settle_st = (int)ret;
  *settle_val = (uint32_t)out0;
  if (ret == 2u) {
    if (out0 == 6u && (fault == ON_FAULT_SIG || fault == ON_FAULT_CD)) {
      *detected = 1;
      return 0;
    }
    if (fault == ON_FAULT_NONE && bit == 0u && out0 == 5u) {
      if (verbose)
        printf("wrktool e2e settle: belowFloor, on calls %llu, steps %llu\n",
               (unsigned long long)(on_ctx->calls_total - co0),
               (unsigned long long)(on_ctx->steps_total - so0));
      return 1;
    }
    fprintf(stderr, "wrktool: FAIL settleT4 rejected reason=%llu\n", (unsigned long long)out0);
    return 0;
  }
  if (ret != 0u || out0 != 1u) {
    fprintf(stderr, "wrktool: FAIL settleT4 ret=%llu out0=%llu\n",
            (unsigned long long)ret, (unsigned long long)out0);
    return 0;
  }
  if (verbose)
    printf("wrktool e2e settle: ok (%u), on calls %llu, steps %llu\n",
           *settle_val,
           (unsigned long long)(on_ctx->calls_total - co0),
           (unsigned long long)(on_ctx->steps_total - so0));
  return 1;
}

/* Garble, online eval, circuit digest, attestation, and T4 settlement using
   live preprocessing pools. Shared by e2e_exec and cmd_abortonline. */
static int e2e_stage_online(PrepCtx *wrk_ctx, PrepCtx *on_ctx, const E2ePreset *ps, const BrCirc *circ,
                            uint32_t clear_out, PrepOut *po, int free_triples, int fault, int verbose,
                            OnlineOut *oo, int *settle_st, uint32_t *settle_val, int *detected) {
  GarbleState gs;
  uint32_t *luvw[4] = {NULL, NULL, NULL, NULL};
  uint32_t att_pks[4][16];
  uint32_t att_sigs[4][24];
  uint32_t p;
  int ok = 0;

  *detected = 0;
  *settle_st = -1;
  *settle_val = 0u;
  memset(&gs, 0, sizeof gs);
  memset(oo, 0, sizeof *oo);
  memset(att_pks, 0, sizeof att_pks);
  memset(att_sigs, 0, sizeof att_sigs);

  gs.n_parties = on_ctx->n_parties;
  gs.arec_w = arec_words(gs.n_parties);
  gs.wrec_w = wrec_words(gs.n_parties);

  if (!e2e_gb_wires(on_ctx, circ, po, &gs, verbose))
    goto done;
  if (!e2e_gb_mult(wrk_ctx, on_ctx, circ, po, &gs, luvw, fault, detected, verbose))
    goto done;
  if (free_triples) {
    pool_free(&po->out_z);
    pool_free(&po->out_y);
    pool_free(&po->out_x);
  }
  if (!e2e_gb_tables(on_ctx, circ, &gs, luvw, verbose))
    goto done;
  for (p = 0u; p < 4u; p++) {
    free(luvw[p]);
    luvw[p] = NULL;
  }
  if (!e2e_online(wrk_ctx, on_ctx, circ, ps, po, &gs, oo, fault, detected, verbose))
    goto done;
  if (!e2e_cd_chain(on_ctx, circ, oo->cd, fault, verbose))
    goto done;
  if (!e2e_attest(on_ctx, ps, oo, att_pks, att_sigs, fault, verbose))
    goto done;
  if (ps->pf > 0u) {
    if (!e2e_settle_t4(on_ctx, ps->pf, oo->rho_out, att_pks, att_sigs, fault, settle_st, settle_val, detected, verbose))
      goto done;
  }
  (void)clear_out;
  ok = 1;

done:
  for (p = 0u; p < 4u; p++) free(luvw[p]);
  garble_state_free(&gs);
  return ok;
}

static int e2e_exec(uint32_t n_parties, const E2ePreset *ps, const BrCirc *circ, uint32_t clear_out,
                    const char *wasm_path, const char *wasm_on_path, int fault, int verbose, int *detected) {
  PrepBase base;
  PrepOut po;
  PrepCtx wrk_ctx, on_ctx;
  WasmModule *on_mod = NULL;
  WasmInstance *on_inst = NULL;
  uint64_t *in64 = NULL, *out64 = NULL;
  uint32_t *io_in = NULL, *io_out = NULL;
  uint64_t calls_tot, steps_tot;
  OnlineOut oo;
  uint32_t p, settle_val = 0u;
  int settle_st = -1, ok, rc = 1;

  *detected = 0;
  memset(&oo, 0, sizeof oo);
  memset(&base, 0, sizeof base);
  memset(&po, 0, sizeof po);
  memset(&wrk_ctx, 0, sizeof wrk_ctx);
  memset(&on_ctx, 0, sizeof on_ctx);

  if (!file_readable(wasm_path) || !file_readable(wasm_on_path))
    return 2;
  if (!prep_init_base(wasm_path, n_parties, &base))
    return 2;
  rc = prep_exec_ex(n_parties, ps->m_and, ps->n_in, ps->b_val, ps->c_val, 4096u, 40u,
                    wasm_path, PREP_FAULT_NONE, NULL, verbose, &base, &po);
  if (rc != 0)
    goto done;
  rc = 1;
  if (!wasm_load_inst(wasm_on_path, &on_mod, &on_inst)) {
    rc = 2;
    goto done;
  }
  in64 = (uint64_t *)malloc((WRK_BUF_MAX + 1u) * sizeof(uint64_t));
  out64 = (uint64_t *)malloc(WRK_BUF_MAX * sizeof(uint64_t));
  io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  if (in64 == NULL || out64 == NULL || io_in == NULL || io_out == NULL) {
    fputs("wrktool: out of memory in e2e_exec\n", stderr);
    goto done;
  }
  wrk_ctx.mod = base.mod;
  wrk_ctx.inst = base.inst;
  wrk_ctx.in64 = in64;
  wrk_ctx.out64 = out64;
  wrk_ctx.io_in = io_in;
  wrk_ctx.io_out = io_out;
  wrk_ctx.n_parties = n_parties;
  gen_seed(1u, wrk_ctx.sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), wrk_ctx.seeds[p]);
  on_ctx = wrk_ctx;
  on_ctx.mod = on_mod;
  on_ctx.inst = on_inst;

  ok = e2e_stage_online(&wrk_ctx, &on_ctx, ps, circ, clear_out, &po, 1, fault, verbose,
                        &oo, &settle_st, &settle_val, detected);
  if (fault != ON_FAULT_NONE) {
    if (*detected) {
      printf("wrktool e2e fault %s: detected\n", ON_FAULT_NAMES[fault]);
      rc = 0;
    } else {
      fprintf(stderr, "wrktool: FAIL online fault %s was not detected\n", ON_FAULT_NAMES[fault]);
      rc = 1;
    }
    goto done;
  }
  if (!ok)
    goto done;

  calls_tot = base.calls_base + po.calls_total + wrk_ctx.calls_total + on_ctx.calls_total;
  steps_tot = base.steps_base + po.steps_total + wrk_ctx.steps_total + on_ctx.steps_total;
  {
    const char *settle_str = "na";
    if (ps->pf > 0u)
      settle_str = (settle_st == 0 && settle_val == 1u) ? "1" : "belowFloor";
    printf("wrktool e2e n=%u and=%u in=%u: out %u, clear %s, key_bad %u, lam_bad %u, sig ok, settle %s, calls %llu, steps %llu\n",
           n_parties, circ->n_and, circ->n_in, oo.rho_out, (oo.rho_out == clear_out) ? "ok" : "BAD",
           oo.key_bad, oo.lam_bad, settle_str,
           (unsigned long long)calls_tot, (unsigned long long)steps_tot);
  }
  rc = (oo.rho_out == clear_out && oo.key_bad == 0u && oo.lam_bad == 0u) ? 0 : 1;

done:
  free(io_out);
  free(io_in);
  free(out64);
  free(in64);
  wasm_instance_free(on_inst);
  wasm_module_free(on_mod);
  prep_out_free(&po);
  wasm_instance_free(base.inst);
  wasm_module_free(base.mod);
  return rc;
}

/* Circuit stage (before any wasm read): parse, preset count check, clear
   evaluation. Then the online driver. */
static int e2e_run(uint32_t n_parties, const E2ePreset *ps, const char *circ_path, const char *wasm_path,
                   const char *wasm_on_path, int fault, int verbose, int *detected) {
  BrCirc circ;
  const char *why = "";
  size_t text_len = 0u;
  unsigned char *text = read_file_all(circ_path, &text_len);
  uint8_t *wires;
  uint32_t clear_out;
  int rc;

  *detected = 0;
  if (text == NULL) {
    fprintf(stderr, "wrktool: cannot read circuit '%s'\n", circ_path);
    return 2;
  }
  if (!br_parse(text, text_len, &circ, &why)) {
    fprintf(stderr, "wrktool: bad circuit '%s' (%s)\n", circ_path, why);
    free(text);
    return 2;
  }
  free(text);
  if (circ.n_and != ps->m_and || circ.n_in != ps->n_in ||
      circ.n_gates != CD_PRESETS[ps->pf].n_gates || circ.n_wires != CD_PRESETS[ps->pf].n_wires) {
    fprintf(stderr, "wrktool: circuit '%s' has and=%u in=%u gates=%u wires=%u, preset %s wants and=%u in=%u gates=%u wires=%u\n",
            circ_path, circ.n_and, circ.n_in, circ.n_gates, circ.n_wires,
            ps->name, ps->m_and, ps->n_in, CD_PRESETS[ps->pf].n_gates, CD_PRESETS[ps->pf].n_wires);
    br_free(&circ);
    return 2;
  }
  wires = (uint8_t *)calloc(circ.n_wires, 1u);
  if (wires == NULL || !br_put_inputs(&circ, ps->vals, wires)) {
    fputs("wrktool: e2e inputs exceed the circuit widths\n", stderr);
    free(wires);
    br_free(&circ);
    return 2;
  }
  clear_out = br_eval_clear(&circ, wires);
  free(wires);
  if (verbose)
    printf("wrktool e2e topo n=%u and=%u in=%u: gates %u, wires %u, d_lin %u, lin_calls %llu, d_all %u, eval_calls %llu, cd_calls %u, clear out %u\n",
           n_parties, circ.n_and, circ.n_in, circ.n_gates, circ.n_wires, circ.d_lin,
           (unsigned long long)br_calls(circ.lin_start, circ.d_lin, (uint32_t)BR_CHUNK_GATES), circ.d_all,
           (unsigned long long)br_calls(circ.all_start, circ.d_all, (uint32_t)BR_CHUNK_GATES),
           br_cd_calls(circ.n_gates), clear_out);
  rc = e2e_exec(n_parties, ps, &circ, clear_out, wasm_path, wasm_on_path, fault, verbose, detected);
  br_free(&circ);
  return rc;
}

static int cmd_e2e(int argc, char **argv) {
  uint32_t n_parties = 0u, k;
  const E2ePreset *ps = NULL;
  const char *circ_path, *wasm_path = "build/wrk.wasm", *wasm_on_path = "build/wrkon.wasm";
  int fault = ON_FAULT_NONE, opt_i, verbose = 0, detected = 0;

  if (argc < 4 || !parse_u32(argv[2], &n_parties)) {
    fputs("usage: wrktool e2e N (1/1|4/3|64/32) [--circ PATH] [--wasm PATH] [--wasm-on PATH] [--fault SPEC] [--stats]\n", stderr);
    return 2;
  }
  for (k = 0u; k < 3u; k++) {
    if (strcmp(argv[3], E2E_PRESETS[k].name) == 0) ps = &E2E_PRESETS[k];
  }
  if (ps == NULL) {
    fprintf(stderr, "wrktool: unknown circuit '%s' (use 1/1, 4/3, 64/32)\n", argv[3]);
    return 2;
  }
  circ_path = ps->circ;
  for (opt_i = 4; opt_i < argc; opt_i++) {
    if (strcmp(argv[opt_i], "--circ") == 0 && opt_i + 1 < argc) {
      circ_path = argv[++opt_i];
    } else if (strcmp(argv[opt_i], "--wasm") == 0 && opt_i + 1 < argc) {
      wasm_path = argv[++opt_i];
    } else if (strcmp(argv[opt_i], "--wasm-on") == 0 && opt_i + 1 < argc) {
      wasm_on_path = argv[++opt_i];
    } else if (strcmp(argv[opt_i], "--stats") == 0) {
      verbose = 1;
    } else if (strcmp(argv[opt_i], "--fault") == 0 && opt_i + 1 < argc) {
      if (!parse_online_fault(argv[++opt_i], &fault)) {
        fputs("wrktool: bad e2e --fault (use MULD|LAM|GC|KEY|SIG|CD|OUT)\n", stderr);
        return 2;
      }
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[opt_i]);
      return 2;
    }
  }
  if (n_parties < 2u || n_parties > 4u) {
    fputs("wrktool: invalid e2e parameters (N in 2..4)\n", stderr);
    return 2;
  }
  if (ps->pf == 0u && (fault == ON_FAULT_SIG || fault == ON_FAULT_CD)) {
    fprintf(stderr, "wrktool: e2e preset 1/1 skips settlement; --fault %s requires 4/3 or 64/32\n",
            ON_FAULT_NAMES[fault]);
    return 2;
  }
  return e2e_run(n_parties, ps, circ_path, wasm_path, wasm_on_path, fault, verbose, &detected);
}

/* All 7 online faults on the 4/3 preset. Preprocessing runs once and its
   pools are reused read-only across the 7 online fault runs. Each fault
   must end in status 2 from an entry or in a failed check (detected = 1). */
static int cmd_abortonline(int argc, char **argv) {
  const E2ePreset *ps = &E2E_PRESETS[1];
  uint32_t n_parties = 0u, rejected = 0u, clear_out = 0u, p;
  const char *wasm_path = "build/wrk.wasm", *wasm_on_path = "build/wrkon.wasm";
  const char *why = "";
  BrCirc circ;
  PrepBase base;
  PrepOut po;
  PrepCtx wrk_ctx, on_ctx;
  WasmModule *on_mod = NULL;
  WasmInstance *on_inst = NULL;
  uint64_t *in64 = NULL, *out64 = NULL;
  uint32_t *io_in = NULL, *io_out = NULL;
  unsigned char *text = NULL;
  uint8_t *wires = NULL;
  size_t text_len = 0u;
  int opt_i, k, rc = 1;

  if (argc < 3 || !parse_u32(argv[2], &n_parties)) {
    fputs("usage: wrktool abortonline N [--wasm PATH] [--wasm-on PATH]\n", stderr);
    return 2;
  }
  for (opt_i = 3; opt_i < argc; opt_i++) {
    if (strcmp(argv[opt_i], "--wasm") == 0 && opt_i + 1 < argc) {
      wasm_path = argv[++opt_i];
    } else if (strcmp(argv[opt_i], "--wasm-on") == 0 && opt_i + 1 < argc) {
      wasm_on_path = argv[++opt_i];
    } else {
      fprintf(stderr, "wrktool: unknown option '%s'\n", argv[opt_i]);
      return 2;
    }
  }
  if (n_parties < 2u || n_parties > 4u) {
    fputs("wrktool: invalid abortonline parameters (N in 2..4)\n", stderr);
    return 2;
  }
  memset(&circ, 0, sizeof circ);
  memset(&base, 0, sizeof base);
  memset(&po, 0, sizeof po);
  memset(&wrk_ctx, 0, sizeof wrk_ctx);
  memset(&on_ctx, 0, sizeof on_ctx);

  text = read_file_all(ps->circ, &text_len);
  if (text == NULL) {
    fprintf(stderr, "wrktool: cannot read circuit '%s'\n", ps->circ);
    return 2;
  }
  if (!br_parse(text, text_len, &circ, &why)) {
    fprintf(stderr, "wrktool: bad circuit '%s' (%s)\n", ps->circ, why);
    free(text);
    return 2;
  }
  free(text);
  wires = (uint8_t *)calloc(circ.n_wires, 1u);
  if (wires == NULL || !br_put_inputs(&circ, ps->vals, wires)) {
    fputs("wrktool: abortonline inputs exceed the circuit widths\n", stderr);
    free(wires);
    br_free(&circ);
    return 2;
  }
  clear_out = br_eval_clear(&circ, wires);
  free(wires);

  if (!file_readable(wasm_path) || !file_readable(wasm_on_path)) {
    br_free(&circ);
    return 2;
  }
  if (!prep_init_base(wasm_path, n_parties, &base)) {
    br_free(&circ);
    return 2;
  }
  rc = prep_exec_ex(n_parties, ps->m_and, ps->n_in, ps->b_val, ps->c_val, 4096u, 40u,
                    wasm_path, PREP_FAULT_NONE, NULL, 0, &base, &po);
  if (rc != 0)
    goto done;
  rc = 1;
  if (!wasm_load_inst(wasm_on_path, &on_mod, &on_inst)) {
    rc = 2;
    goto done;
  }
  in64 = (uint64_t *)malloc((WRK_BUF_MAX + 1u) * sizeof(uint64_t));
  out64 = (uint64_t *)malloc(WRK_BUF_MAX * sizeof(uint64_t));
  io_in = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  io_out = (uint32_t *)malloc(WRK_BUF_MAX * sizeof(uint32_t));
  if (in64 == NULL || out64 == NULL || io_in == NULL || io_out == NULL) {
    fputs("wrktool: out of memory in cmd_abortonline\n", stderr);
    goto done;
  }
  wrk_ctx.mod = base.mod;
  wrk_ctx.inst = base.inst;
  wrk_ctx.in64 = in64;
  wrk_ctx.out64 = out64;
  wrk_ctx.io_in = io_in;
  wrk_ctx.io_out = io_out;
  wrk_ctx.n_parties = n_parties;
  gen_seed(1u, wrk_ctx.sid);
  for (p = 0u; p < n_parties; p++)
    gen_seed(10u * (p + 1u), wrk_ctx.seeds[p]);
  on_ctx = wrk_ctx;
  on_ctx.mod = on_mod;
  on_ctx.inst = on_inst;

  for (k = 1; k < ON_FAULT_COUNT; k++) {
    OnlineOut oo;
    uint32_t settle_val = 0u;
    int settle_st = -1, detected = 0;
    (void)e2e_stage_online(&wrk_ctx, &on_ctx, ps, &circ, clear_out, &po, 0, k, 0,
                           &oo, &settle_st, &settle_val, &detected);
    if (!detected) {
      fprintf(stderr, "wrktool: online fault %s was not detected\n", ON_FAULT_NAMES[k]);
      rc = 1;
      goto done;
    }
    printf("wrktool e2e fault %s: detected\n", ON_FAULT_NAMES[k]);
    rejected++;
  }
  printf("wrktool abortonline n=%u: %u/7 rejected (MULD LAM GC KEY SIG CD OUT)\n", n_parties, rejected);
  rc = (rejected == 7u) ? 0 : 1;

done:
  free(io_out);
  free(io_in);
  free(out64);
  free(in64);
  wasm_instance_free(on_inst);
  wasm_module_free(on_mod);
  prep_out_free(&po);
  wasm_instance_free(base.inst);
  wasm_module_free(base.mod);
  br_free(&circ);
  return rc;
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "e2e") == 0)
    return cmd_e2e(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "abortonline") == 0)
    return cmd_abortonline(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "cot") == 0)
    return cmd_cot(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "bits") == 0)
    return cmd_u3(0, argc, argv);
  if (argc >= 2 && strcmp(argv[1], "rawtriples") == 0)
    return cmd_u3(1, argc, argv);
  if (argc >= 2 && strcmp(argv[1], "prep") == 0)
    return cmd_prep(argc, argv);
  if (argc >= 2 && strcmp(argv[1], "abort") == 0)
    return cmd_abort(argc, argv);
  fputs("usage: wrktool cot N ROWS ... | wrktool bits N COUNT ... | wrktool rawtriples N COUNT ... | wrktool prep N CIRCUIT ... | wrktool abort N ... | wrktool e2e N CIRCUIT ... | wrktool abortonline N ...\n", stderr);
  return 2;
}
