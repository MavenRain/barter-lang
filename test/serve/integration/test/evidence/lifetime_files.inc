typedef struct {
  unsigned attempts, rows, prices, verifies, workers, exits, kills, recovered, controls;
} Counts;

static int load_lifetime(int dir, Hop hop, const Fault *fault, Counts *o) {
  Lifetime x;
  Trial t = {{NULL,0},{NULL,0},hop,UNFINISHED,0};
  char file[48], log[48];
  int n = snprintf(file,sizeof file,"%s.bin",fault->name);
  int m = snprintf(log,sizeof log,"%s.counts",fault->name);
  if (n < 1 || m < 1 || (size_t)n >= sizeof file || (size_t)m >= sizeof log ||
      !fetch(dir,&t,file,&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,log,&t.book,logbytes,sizeof logbytes) ||
      trace_lifetime(&x,&t,fault) != GOOD || !lifetime_controls(&t,&x)) return 0;
  ++o->attempts;
  o->rows += x.r.totals.rows;
  o->prices += x.r.totals.prices;
  o->verifies += x.r.totals.verifies;
  o->workers += x.r.totals.workers;
  o->exits += x.exits;
  o->kills += x.kills;
  o->recovered += x.recovered;
  o->controls += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  Counts o = {0};
  struct stat st;
  int dir, ok;
  (void)argv;
  if (argc != 1 || sizeof faults/sizeof *faults != 14 ||
      sizeof cases/sizeof *cases != PAID_EXAMPLES) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
       (st.st_mode & 07777) == 0700;
  for (unsigned h=0; ok && h<3; ++h) {
    unsigned k = h+1, extra = h == LEGACY;
    for (size_t j=0; ok && j<sizeof faults/sizeof *faults; ++j) {
      if (faults[j].reason != MATCHED || h == LEGACY)
        ok = load_lifetime(dir,(Hop)h,faults+j,&o);
    }
    ok = ok && o.attempts == 13*k+extra && o.rows == 238*k+40*extra &&
         o.prices == 37*k+3*extra && o.verifies == o.attempts && o.workers == o.attempts &&
         o.exits == k && o.kills == 4*k+extra && o.recovered == 11*k+extra &&
         o.controls == 263*k+25*extra;
  }
  if (close(dir) || !ok) return 1;
  return printf("lifetime %u rows %u prices %u verifies %u reaped %u exit7 %u killed %u "
                "recovered %u submits 0 consumes 0 controls %u\n",
                o.attempts,o.rows,o.prices,o.verifies,o.workers,o.exits,o.kills,
                o.recovered,o.controls) > 0 && !fflush(stdout) ? 0 : 1;
}
