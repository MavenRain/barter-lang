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
  WRK_SLOT_WB = 11u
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

static int prep_exec(uint32_t n_parties, uint32_t m_and, uint32_t n_in,
                     uint32_t b_val, uint32_t c_val, uint32_t l_val, uint32_t s_val,
                     const char *wasm_path, int fault_mode, const char *fault_name,
                     int verbose, const PrepBase *shared_base) {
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
  printf("wrktool prep n=%u and=%u in=%u B=%u c=%u L=%u s=%u: triples %u, bits %u, clear %s, tri_bad %u, mac_bad %u, calls %llu, steps %llu\n",
         n_parties, m_and, n_in, b_val, c_val, l_val, s_val,
         m_and, n_wire, (tri_bad == 0u && mac_bad == 0u) ? "ok" : "FAIL",
         tri_bad, mac_bad, (unsigned long long)ctx.calls_total, (unsigned long long)ctx.steps_total);
  rc = (tri_bad == 0u && mac_bad == 0u) ? 0 : 1;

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

int main(int argc, char **argv) {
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
  fputs("usage: wrktool cot N ROWS ... | wrktool bits N COUNT ... | wrktool rawtriples N COUNT ... | wrktool prep N CIRCUIT ... | wrktool abort N ...\n", stderr);
  return 2;
}
