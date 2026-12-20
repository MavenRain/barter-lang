/* Most specific matching range wins even when its quality is zero.
   The server chooses only JSON, so positive weights need no sorting. */
typedef struct { unsigned rank; int allowed; } MediaRange;
typedef struct { MediaRange json, events; int present; } HttpAccept;

static int quality(McpSpan value) {
  size_t i;
  int positive;
  if (!value.len || (value.data[0] != '0' && value.data[0] != '1')) return -1;
  positive = value.data[0] == '1';
  if (value.len == 1) return positive;
  if (value.len > 5 || value.data[1] != '.') return -1;
  for (i = 2; i < value.len; ++i) {
    if (value.data[i] < '0' || value.data[i] > '9') return -1;
    if (value.data[i] != '0') {
      if (value.data[0] == '1') return -1;
      positive = 1;
    }
  }
  return positive;
}

static void accept_range(MediaRange *range, unsigned rank, int allowed) {
  if (rank > range->rank) {
    range->rank = rank;
    range->allowed = allowed;
  } else if (rank == range->rank && !allowed) {
    range->allowed = 0;
  }
}

static int http_accept(HttpAccept *a, McpSpan list) {
  a->present = 1;
  while (list.data) {
    McpSpan item = http_take(&list, ',');
    McpSpan sub = http_trim(http_take(&item, ';'));
    McpSpan type = http_take(&sub, '/');
    int allowed = 1, seen = 0, matches = 1;
    if (!http_token(type) || !http_token(sub)) return 0;
    while (item.data) {
      McpSpan value = http_trim(http_take(&item, ';'));
      McpSpan name = http_trim(http_take(&value, '='));
      value = http_trim(value);
      if (!http_token(name) || !value.len) return 0;
      if (header_is(name, "q")) {
        if (seen || (allowed = quality(value)) < 0) return 0;
        seen = 1;
      } else if (!header_is(name, "charset") ||
                 !(header_is(value, "utf-8") || header_is(value, "\"utf-8\""))) {
        matches = 0;
      }
    }
    if (!matches) continue;
    if (http_equal(type, "*")) {
      if (!http_equal(sub, "*")) return 0;
      accept_range(&a->json, 1, allowed);
      accept_range(&a->events, 1, allowed);
    } else if (header_is(type, "application")) {
      if (http_equal(sub, "*")) accept_range(&a->json, 2, allowed);
      if (header_is(sub, "json")) accept_range(&a->json, 3, allowed);
    } else if (header_is(type, "text")) {
      if (http_equal(sub, "*")) accept_range(&a->events, 2, allowed);
      if (header_is(sub, "event-stream")) accept_range(&a->events, 3, allowed);
    }
  }
  return 1;
}
