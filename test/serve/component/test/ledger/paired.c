/* Pair the existing flow test and its original observations with the
   real count log. Only the private test translation unit adapts notices. */
#define B01_IO_INTERPOSE
#include "../counts/count_fixture.h"
#include "serve/sequence.h"
#undef CHECK
#undef ITEMS
static ServeOperation counted(ServeFlow *, ServeReservations *, const ServeNotice *);
#define serve_advance counted
#define main original_sequence_entry
#include "../sequence/cases.c"
#undef main
#undef serve_advance

typedef struct {
  Variant id;
  const char *subject, *transcript;
  unsigned hold, durable;
} Pair;

static const Pair pairs[] = {
  {STABLE,          "check",   "rvcsfd",    0,1},
  {REFUSE_FMT,      "fmt",     "rvgsfd",    0,1},
  {MISS_HINT,       "explain", "rvmj",      0,0},
  {DENY_SETTLE,     "check",   "rvcsbhq",   0,0},
  {PENDING,         "check",   "rvcsu",     1,0},
  {DROPPED,         "check",   "rvcsu",     1,0},
  {LATE_LOSS,       "check",   "rvcsfl",    0,1},
  {EXPIRED_SYNC,    "check",   "rvcsbxd",   0,0},
  {CANCEL_SYNC,     "check",   "rvcsbtd",   0,0},
  {MARKER_FAIL,     "check",   "rvc",       0,0},
  {DISPOSITION_FAIL,"check",   "rvcs",      1,0},
  {LATE_CANCEL,     "check",   "rvcsfRCDd", 0,1}
};

static const struct { char letter; const char *text; } words[] = {
  {'r',"received - -"}, {'v',"verify 3 1"}, {'c',"complete 3 1"},
  {'g',"guest-refused 3 1"}, {'m',"miss 3 1"}, {'j',"delivered 3 1"},
  {'s',"submit 4 1"}, {'f',"confirmed 4 1"}, {'b',"declined 4 1"},
  {'u',"unresolved 4 1"}, {'h',"challenge 4 2"}, {'q',"delivered 4 2"},
  {'x',"unavailable 4 1"}, {'t',"cancelled 4 1"}, {'l',"delivery-failed 4 1"},
  {'d',"delivered 4 1"}, {'R',"received - -"}, {'C',"control - -"},
  {'D',"delivered - -"}
};
static CountLog book;
static const Pair *active;
static char path[1025], wanted[1024];
static size_t filled, offsets[12];
static unsigned total_rows, markers, guards, revenue, blocked, flushes, faults;

void fixture_failure(int line, const char *file) {
  (void)file;
  fail(line);
}

static void transcript(CountTransport channel) {
  const char *via = channel == COUNT_DIRECT ? "direct" :
                    channel == COUNT_MODERN ? "modern" : "legacy";
  filled = 0;
  offsets[0] = 0;
  for (unsigned i = 0; active->transcript[i]; ++i) {
    char key = active->transcript[i];
    int control = key >= 'A' && key <= 'Z';
    unsigned j = 0;
    int n;
    while (j < ITEMS(words) && words[j].letter != key) ++j;
    CHECK(j < ITEMS(words) && i+1 < ITEMS(offsets));
    n = snprintf(wanted+filled,sizeof wanted-filled,"B1 %u %s %s %s\n",i+1,
                 control ? "legacy" : via,control ? "none" : active->subject,words[j].text);
    CHECK(n > 0 && (size_t)n < sizeof wanted-filled);
    filled += (size_t)n;
    offsets[i+1] = filled;
  }
}

#include "storage.inc"
#include "boundary.inc"

int main(void) {
  const CountTransport carriers[] = {COUNT_DIRECT,COUNT_MODERN,COUNT_LEGACY};
  (void)umask(077);
  CHECK(!mkdir("book",0700));
  CHECK(ITEMS(pairs) == 12);
  for (unsigned h = 0; h < ITEMS(carriers); ++h) {
    for (unsigned i = 0; i < ITEMS(pairs); ++i) {
      active = pairs+i;
      CHECK(scenarios[active->id].id == active->id);
      transcript(carriers[h]);
      start_writer(cases+1);
      exercise(&scenarios[active->id],carriers[h],0);
      finish_writer();
    }
    unsigned n = h+1;
    CHECK(cases == 12*n && total_rows == 69*n && markers == 10*n);
    CHECK(verifies == 12*n && workers == 12*n && submits == 8*n && confirms == 5*n);
    CHECK(revenue == 4*n && blocked == 3*n && guards == 30*n &&
          faults == 2*n && flushes == 90*n && rejected == 4*transitions+cases);
  }
  CHECK(printf("ledger cases %u rows %u markers %u sent %u confirmed %u durable %u "
               "blocked %u guards %u syncs %u\n",cases,total_rows,markers,submits,
               confirms,revenue,blocked,guards,flushes) > 0);
  return fflush(stdout) != 0;
}
