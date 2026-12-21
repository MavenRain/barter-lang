/* Canonical LF records. Only the closed vocabulary below can reach the
   file. Decimal fields retain their full integer precision. */
enum { COUNT_LINE = 128 };
static const char *const count_transport[] = {
  "unknown", "direct", "modern", "legacy"
};
static const char *const count_subject[] = {
  "none", "check", "fmt", "explain", "list-base", "show-law"
};
static const char *const count_event[] = {
  "received", "control", "challenge", "malformed", "reprice", "verify",
  "verify-denied", "complete", "guest-refused", "miss", "cancelled",
  "submit", "confirmed", "declined", "unresolved", "delivery-failed",
  "delivered", "unavailable"
};

static int count_fields(CountRecord row) {
  int priced = row.cents > 0 && row.cents <= 20 &&
               row.subject != COUNT_NONE && row.transport != COUNT_UNKNOWN;
  int free_event = !row.cents && !row.height;
  if ((unsigned)row.transport > COUNT_LEGACY || (unsigned)row.subject > COUNT_SHOW_LAW ||
      (unsigned)row.event >= COUNT_EVENT_LIMIT) return 0;
  switch (row.event) {
    case COUNT_RECEIVED:
    case COUNT_MALFORMED:
      return free_event;
    case COUNT_CONTROL:
      return free_event && row.subject == COUNT_NONE &&
             (row.transport == COUNT_MODERN || row.transport == COUNT_LEGACY);
    case COUNT_CANCELLED:
    case COUNT_UNAVAILABLE:
    case COUNT_DELIVERY_FAILED:
    case COUNT_DELIVERED:
      return priced || free_event;
    case COUNT_GUEST_REFUSED:
      return priced && (row.subject == COUNT_CHECK || row.subject == COUNT_FMT);
    case COUNT_MISS:
      return priced && (row.subject == COUNT_EXPLAIN || row.subject == COUNT_SHOW_LAW);
    case COUNT_CHALLENGE:
    case COUNT_REPRICE:
    case COUNT_VERIFY:
    case COUNT_VERIFY_DENIED:
    case COUNT_COMPLETE:
    case COUNT_SUBMIT:
    case COUNT_CONFIRMED:
    case COUNT_DECLINED:
    case COUNT_UNRESOLVED:
      return priced;
    case COUNT_EVENT_LIMIT:
      return 0;
  }
  return 0;
}

static size_t encode_record(char bytes[COUNT_LINE], uint64_t sequence, CountRecord row) {
  char terms[32] = "- -";
  int n;
  if (row.cents) {
    n = snprintf(terms, sizeof terms, "%llu %u",
                 (unsigned long long)row.height, row.cents);
    if (n <= 0 || (size_t)n >= sizeof terms) return 0;
  }
  n = snprintf(bytes, COUNT_LINE, "B1 %llu %s %s %s %s\n",
               (unsigned long long)sequence, count_transport[row.transport],
               count_subject[row.subject], count_event[row.event], terms);
  return n > 0 && n < COUNT_LINE ? (size_t)n : 0;
}

static int count_decimal(const char *text, uint64_t *result) {
  uint64_t parsed = 0;
  if (!*text || (text[0] == '0' && text[1])) return 0;
  while (*text) {
    unsigned digit = (unsigned char)*text++ - (unsigned)'0';
    if (digit > 9 || parsed > (UINT64_MAX - digit) / 10) return 0;
    parsed = parsed * 10 + digit;
  }
  *result = parsed;
  return 1;
}

static int count_name(const char *text, const char *const *names, int limit) {
  int i;
  for (i = 0; i < limit; ++i)
    if (!strcmp(text, names[i])) return i;
  return -1;
}

/* Input is a mutable, complete line without its terminal LF. No C
   string function sees an unbounded span or an embedded NUL. */
static int decode_record(char *line, size_t n, uint64_t expected, CountRecord *row) {
  char *field[7];
  size_t i, fields = 1;
  int transport, subject, event;
  uint64_t sequence, price = 0, height = 0;
  if (!n || n >= COUNT_LINE || memchr(line, 0, n)) return 0;
  line[n] = 0;
  field[0] = line;
  for (i = 0; i < n; ++i) {
    if (line[i] != ' ') continue;
    if (fields == 7) return 0;
    line[i] = 0;
    field[fields++] = line + i + 1;
  }
  if (fields != 7 || strcmp(field[0], "B1") ||
      !count_decimal(field[1], &sequence) || sequence != expected) return 0;
  transport = count_name(field[2], count_transport, COUNT_LEGACY + 1);
  subject = count_name(field[3], count_subject, COUNT_SHOW_LAW + 1);
  event = count_name(field[4], count_event, COUNT_EVENT_LIMIT);
  if (transport < 0 || subject < 0 || event < 0) return 0;
  if (strcmp(field[5], "-") || strcmp(field[6], "-")) {
    if (!count_decimal(field[5], &height) || !count_decimal(field[6], &price) ||
        !price || price > 20) return 0;
  }
  *row = (CountRecord){(CountTransport)transport, (CountSubject)subject,
                       (CountEvent)event, height, (unsigned)price};
  return count_fields(*row);
}

/* The writer and the read-only usage report share these state transitions. */
static int count_allows(const CountLog *book, CountRecord row) {
  int disposition = row.event == COUNT_CONFIRMED || row.event == COUNT_DECLINED ||
                    row.event == COUNT_UNRESOLVED;
  const CountRecord *pending = &book->pending;
  if (!count_fields(row)) return 0;
  if (book->state == COUNT_READY) return !disposition;
  return book->state == COUNT_SUBMITTED && disposition &&
         row.transport == pending->transport && row.subject == pending->subject &&
         row.height == pending->height && row.cents == pending->cents;
}

/* A submission needs headroom for every disposition. Only a confirmed
   payment can add revenue. Failure here closes admission before I/O. */
static int count_capacity(const CountLog *book, CountRecord row) {
  if (book->sequence == UINT64_MAX || book->totals[row.event] == UINT64_MAX)
    return 0;
  if ((row.event == COUNT_SUBMIT || row.event == COUNT_CONFIRMED) &&
      book->revenue_cents > UINT64_MAX - row.cents) return 0;
  return row.event != COUNT_SUBMIT ||
         (book->sequence < UINT64_MAX - 1 &&
          book->totals[COUNT_CONFIRMED] != UINT64_MAX &&
          book->totals[COUNT_DECLINED] != UINT64_MAX &&
          book->totals[COUNT_UNRESOLVED] != UINT64_MAX);
}

static void count_commit(CountLog *book, CountRecord row, size_t bytes) {
  ++book->sequence;
  ++book->totals[row.event];
  book->length += bytes;
  if (row.event == COUNT_SUBMIT) {
    book->pending = row;
    book->state = COUNT_SUBMITTED;
  } else if (book->state == COUNT_SUBMITTED) {
    if (row.event == COUNT_CONFIRMED) book->revenue_cents += row.cents;
    book->pending = (CountRecord){0};
    book->state = row.event == COUNT_UNRESOLVED ? COUNT_HELD : COUNT_READY;
  }
}
