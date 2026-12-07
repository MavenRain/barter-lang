/* JSON report writer for barterd replay (see report.h). */
#include "report.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "layout.h"

typedef struct {
  char *data;
  size_t len;
  size_t cap;
  int oom;
} JsonBuf;

static int jbuf_grow(JsonBuf *b, size_t need) {
  size_t ncap;
  char *nd;
  if (b->oom) return 0;
  if (need > SIZE_MAX - b->len) {
    b->oom = 1;
    return 0;
  }
  if (b->len + need <= b->cap) return 1;
  ncap = b->cap == 0u ? 512u : b->cap;
  while (ncap < b->len + need) {
    if (ncap > SIZE_MAX / 2u) {
      ncap = b->len + need;
      break;
    }
    ncap *= 2u;
  }
  nd = realloc(b->data, ncap);
  if (nd == NULL) {
    b->oom = 1;
    return 0;
  }
  b->data = nd;
  b->cap = ncap;
  return 1;
}

static void jbuf_bytes(JsonBuf *b, const char *s, size_t n) {
  if (!jbuf_grow(b, n)) return;
  memcpy(b->data + b->len, s, n);
  b->len += n;
}

static void jbuf_lit(JsonBuf *b, const char *s) {
  jbuf_bytes(b, s, strlen(s));
}

static void jbuf_char(JsonBuf *b, char c) {
  if (!jbuf_grow(b, 1u)) return;
  b->data[b->len++] = c;
}

static void jbuf_str(JsonBuf *b, const char *s) {
  static const char hex[] = "0123456789abcdef";
  const unsigned char *p = (const unsigned char *)s;
  jbuf_char(b, '"');
  for (; *p != '\0'; p++) {
    unsigned char c = *p;
    if (c == '"') jbuf_bytes(b, "\\\"", 2u);
    else if (c == '\\') jbuf_bytes(b, "\\\\", 2u);
    else if (c == '\b') jbuf_bytes(b, "\\b", 2u);
    else if (c == '\f') jbuf_bytes(b, "\\f", 2u);
    else if (c == '\n') jbuf_bytes(b, "\\n", 2u);
    else if (c == '\r') jbuf_bytes(b, "\\r", 2u);
    else if (c == '\t') jbuf_bytes(b, "\\t", 2u);
    else if (c < 0x20u) {
      char esc[6];
      esc[0] = '\\';
      esc[1] = 'u';
      esc[2] = '0';
      esc[3] = '0';
      esc[4] = hex[(c >> 4) & 0x0fu];
      esc[5] = hex[c & 0x0fu];
      jbuf_bytes(b, esc, 6u);
    } else {
      jbuf_char(b, (char)c);
    }
  }
  jbuf_char(b, '"');
}

static void jbuf_u64_num(JsonBuf *b, uint64_t v) {
  char tmp[24];
  int n = snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)v);
  if (n > 0) jbuf_bytes(b, tmp, (size_t)n);
}

static void jbuf_u64_str(JsonBuf *b, uint64_t v) {
  jbuf_char(b, '"');
  jbuf_u64_num(b, v);
  jbuf_char(b, '"');
}

static void jbuf_prices(JsonBuf *b, const uint64_t prices[LAYOUT_PRICE_COUNT]) {
  size_t i;
  jbuf_char(b, '[');
  for (i = 0u; i < (size_t)LAYOUT_PRICE_COUNT; i++) {
    if (i > 0u) jbuf_char(b, ',');
    jbuf_u64_str(b, prices[i]);
  }
  jbuf_char(b, ']');
}

int report_write_json(FILE *out, const ReplayEnd *end, const ReplayRec *rec) {
  JsonBuf b;
  int is_halt, is_reject, is_accept, has_entry_stop, ok;
  const char *verdict;
  const char *stage;
  uint64_t exit_code;
  size_t i, n;

  memset(&b, 0, sizeof b);
  is_halt = end->halt != REPLAY_HALT_NONE;
  is_reject = !is_halt && (end->rc == REPLAY_RC_REJECT || end->stopped_step > 0u);
  is_accept = !is_halt && !is_reject;
  verdict = is_accept ? "accept" : (is_reject ? "reject" : "halt");
  exit_code = is_accept ? (uint64_t)REPLAY_RC_ACCEPT
                        : (is_reject ? (uint64_t)REPLAY_RC_REJECT : (uint64_t)REPLAY_RC_HALT);
  if (is_accept) stage = NULL;
  else if (is_reject) stage = "entry";
  else if (end->halt == REPLAY_HALT_LOG) stage = "log";
  else if (end->halt == REPLAY_HALT_MEMORY) stage = "memory";
  else if (end->genesis) stage = "genesis";
  else stage = "entry";
  has_entry_stop = stage != NULL && strcmp(stage, "entry") == 0 && end->stopped_step > 0u;

  jbuf_lit(&b, "{\"schema\":\"barter-t5-replay-v1\",\"abi\":");
  jbuf_str(&b, LAYOUT_ABI_LINE);
  jbuf_lit(&b, ",\"verdict\":");
  jbuf_str(&b, verdict);
  jbuf_lit(&b, ",\"exit\":");
  jbuf_u64_num(&b, exit_code);
  jbuf_lit(&b, ",\"reason\":");
  if (is_reject || end->halt == REPLAY_HALT_REJECT) {
    jbuf_str(&b, replay_reason_str(end->reason));
  } else {
    jbuf_lit(&b, "null");
  }
  jbuf_lit(&b, ",\"halt\":");
  if (!is_halt) {
    jbuf_lit(&b, "null");
  } else {
    jbuf_lit(&b, "{\"cause\":");
    jbuf_str(&b, replay_halt_str(end->halt));
    jbuf_lit(&b, ",\"text\":");
    if (end->halt == REPLAY_HALT_STEP && end->has_halt_text) {
      jbuf_str(&b, end->halt_text);
    } else {
      jbuf_lit(&b, "null");
    }
    jbuf_lit(&b, ",\"log_error\":");
    if (end->halt == REPLAY_HALT_LOG) {
      jbuf_str(&b, log_err_str(end->log_err));
    } else {
      jbuf_lit(&b, "null");
    }
    jbuf_lit(&b, ",\"log_line\":");
    if (end->halt == REPLAY_HALT_LOG) {
      jbuf_u64_num(&b, (uint64_t)end->log_line);
    } else {
      jbuf_lit(&b, "null");
    }
    jbuf_char(&b, '}');
  }
  jbuf_lit(&b, ",\"stopped_stage\":");
  if (stage != NULL) jbuf_str(&b, stage);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"stopped_step\":");
  if (has_entry_stop) jbuf_u64_num(&b, end->stopped_step);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"stopped_height\":");
  if (has_entry_stop) jbuf_u64_str(&b, end->stopped_height);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"entries_processed\":");
  jbuf_u64_num(&b, end->steps);
  jbuf_lit(&b, ",\"head\":");
  if (is_accept) jbuf_u64_str(&b, end->head);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"swap\":{\"fills\":");
  jbuf_u64_num(&b, end->fills);
  jbuf_lit(&b, ",\"paid\":");
  jbuf_u64_num(&b, end->paid);
  jbuf_lit(&b, ",\"deposits\":");
  jbuf_u64_num(&b, end->deposits);
  jbuf_lit(&b, ",\"withdraws\":");
  jbuf_u64_num(&b, end->withdraws);
  jbuf_lit(&b, ",\"accts\":");
  if (is_accept) jbuf_u64_str(&b, end->accts);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"spent\":");
  if (is_accept) jbuf_u64_str(&b, end->spent);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, "},\"governance\":{\"amends\":");
  jbuf_u64_num(&b, end->amends);
  jbuf_lit(&b, ",\"at\":");
  if (is_accept) jbuf_u64_str(&b, end->at);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"cur\":");
  if (is_accept) jbuf_prices(&b, end->cur_prices);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, ",\"next\":");
  if (is_accept) jbuf_prices(&b, end->next_prices);
  else jbuf_lit(&b, "null");
  jbuf_lit(&b, "},\"liveness\":{\"guaranteed_output\":false,\"aborted_run\":\"liveness_loss\",\"safety\":\"kept\",\"item\":\"OI-12\"},\"verdicts\":[");
  n = rec != NULL ? rec->len : 0u;
  for (i = 0u; i < n; i++) {
    const ReplayRow *r = &rec->rows[i];
    if (i > 0u) jbuf_char(&b, ',');
    jbuf_lit(&b, "{\"step\":");
    jbuf_u64_num(&b, r->step);
    jbuf_lit(&b, ",\"height\":");
    jbuf_u64_str(&b, r->height);
    jbuf_lit(&b, ",\"kind\":");
    jbuf_str(&b, replay_kind_str((uint64_t)r->kind));
    if (r->accepted) {
      jbuf_lit(&b, ",\"verdict\":\"accept\",\"next\":");
      jbuf_u64_str(&b, r->next);
      jbuf_lit(&b, ",\"paid\":");
      jbuf_u64_str(&b, r->paid);
      jbuf_lit(&b, ",\"reason\":null}");
    } else {
      jbuf_lit(&b, ",\"verdict\":\"reject\",\"next\":null,\"paid\":null,\"reason\":");
      jbuf_str(&b, replay_reason_str((uint64_t)r->reason));
      jbuf_char(&b, '}');
    }
  }
  jbuf_lit(&b, "]}\n");

  if (b.oom || b.data == NULL) {
    free(b.data);
    return 0;
  }
  ok = out != NULL && fwrite(b.data, 1u, b.len, out) == b.len && fflush(out) == 0;
  free(b.data);
  return ok ? 1 : 0;
}
