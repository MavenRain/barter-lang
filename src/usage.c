/* Summarize an operator-supplied snapshot. Never open a log for writing. */
#define _POSIX_C_SOURCE 200809L
#include "serve/counts.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "serve/count_record.h"

typedef struct {
  uint64_t events[COUNT_EVENT_LIMIT], cents;
} Totals;
typedef struct {
  CountLog book;
  Totals tool[COUNT_SHOW_LAW + 1], transport[COUNT_LEGACY + 1];
} Usage;

/* All subtotals are bounded by the corresponding count_capacity checks. */
static void observe(Totals *t, CountRecord row) {
  ++t->events[row.event];
  if (row.event == COUNT_CONFIRMED) t->cents += row.cents;
}

static int read_snapshot(Usage *usage) {
  CountLog *book = &usage->book;
  char input[COUNT_LINE], line[COUNT_LINE], canonical[COUNT_LINE];
  int c;
  size_t n = 0;
  book->fd = -1;
  book->state = COUNT_READY;
  while ((c = getchar()) != EOF) {
    CountRecord row;
    if (c != '\n') {
      if (n == COUNT_LINE - 1) return 0;
      input[n++] = (char)c;
      continue;
    }
    memcpy(line, input, n);
    if (book->sequence == UINT64_MAX ||
        !decode_record(line, n, book->sequence + 1, &row) ||
        !count_allows(book, row) || !count_capacity(book, row) ||
        book->length > UINT64_MAX - n - 1 ||
        encode_record(canonical, book->sequence + 1, row) != n + 1 ||
        memcmp(input, canonical, n)) return 0;
    count_commit(book, row, n + 1);
    observe(&usage->tool[row.subject], row);
    observe(&usage->transport[row.transport], row);
    n = 0;
  }
  return !n && !ferror(stdin);
}

static void print_totals(const uint64_t *events, uint64_t cents) {
  int i;
  printf("\"confirmed_cents\":%llu,\"events\":{", (unsigned long long)cents);
  for (i = 0; i < COUNT_EVENT_LIMIT; ++i)
    printf("%s\"%s\":%llu", i ? "," : "", count_event[i],
           (unsigned long long)events[i]);
  putchar('}');
}

static void breakdown(const char *label, const char *const *names,
                      const Totals *totals, int n) {
  int i;
  printf(",\"%s\":{", label);
  for (i = 0; i < n; ++i) {
    printf("%s\"%s\":{", i ? "," : "", names[i]);
    print_totals(totals[i].events, totals[i].cents);
    putchar('}');
  }
  putchar('}');
}

int main(int argc, char **argv) {
  Usage usage = {0};
  const CountLog *book = &usage.book;
  const char *state;
  (void)argv;
  /* Let stdio report a closed pipe as an output error. */
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
  if (argc != 1) {
    fputs("Usage: barter-usage < count-snapshot\n", stderr);
    return 2;
  }
  if (!read_snapshot(&usage)) {
    fputs("Cannot read a complete, valid B1 count snapshot.\n", stderr);
    return 1;
  }
  state = book->state == COUNT_READY ? "ready" :
          book->state == COUNT_SUBMITTED ? "submitted" : "held";
  printf("{\"schema\":\"barter-usage-v1\",\"state\":\"%s\",\"records\":%llu,",
         state, (unsigned long long)book->sequence);
  print_totals(book->totals, book->revenue_cents);
  breakdown("by_tool", count_subject, usage.tool, COUNT_SHOW_LAW + 1);
  breakdown("by_transport", count_transport, usage.transport, COUNT_LEGACY + 1);
  puts("}");
  if (fflush(stdout) || ferror(stdout)) return 1;
  return book->state == COUNT_READY ? 0 : 3;
}
