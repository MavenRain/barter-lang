typedef struct {
  unsigned jobs, rows, prices, verifies, workers, submissions, consumed;
  unsigned confirmed, recorded, sent, partial, blocked, stops, checks;
  unsigned objects, texts;
} Findings;

static int compare_pair(int dir, Hop h, const Scenario *s, Findings *f) {
  Audit a;
  Trial t = {{NULL,0},{NULL,0},h,s->example,0};
  char bin[40], counts[40];
  int i = snprintf(bin,sizeof bin,"%s.bin",s->name);
  int j = snprintf(counts,sizeof counts,"%s.counts",s->name);
  if (i <= 0 || j <= 0 || (size_t)i >= sizeof bin || (size_t)j >= sizeof counts ||
      !fetch(dir,&t,bin,&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,counts,&t.book,logbytes,sizeof logbytes) ||
      audit_book(&a,&t,s) != GOOD || !negative_books(&t,&a) ||
      !body_controls(&t,&a,&f->objects,&f->texts)) return 0;
  ++f->jobs;
  f->rows += a.r.totals.rows;
  f->prices += a.r.totals.prices;
  f->verifies += a.r.totals.verifies;
  f->workers += a.r.totals.workers;
  f->submissions += a.r.totals.submits;
  f->consumed += a.r.totals.consumes;
  f->confirmed += a.confirmations;
  f->recorded += a.saved;
  f->sent += a.sent;
  f->partial += a.incomplete;
  f->blocked += a.restarts;
  f->stops += a.failed;
  f->checks += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  Findings f = {0};
  int dir, ok;
  struct stat st;
  (void)argv;
  if (argc != 1 || sizeof scenarios/sizeof *scenarios != 10 ||
      sizeof cases/sizeof *cases != PAID_EXAMPLES) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) &&
       st.st_uid == geteuid() && (st.st_mode & 07777) == 0700;
  for (unsigned h=0; ok && h<3; ++h)
    for (size_t i=0; ok && i<sizeof scenarios/sizeof *scenarios; ++i)
      if (eligible((Hop)h,scenarios[i].effect))
        ok = compare_pair(dir,(Hop)h,scenarios+i,&f);
  if (close(dir) || !ok || f.jobs != 24 || f.rows != 375 || f.prices != 68 ||
      f.verifies != 24 || f.workers != 24 || f.submissions != 12 || f.consumed != 12 ||
      f.confirmed != 12 || f.recorded != 9 || f.sent != 11 || f.partial != 1 ||
      f.blocked != 3 || f.stops != 12 || f.checks != 497 ||
      f.objects != 22 || f.texts != 11) return 1;
  return printf("durability %u rows %u prices %u verifies %u workers %u submits %u "
                "consumes %u confirmed %u recorded %u delivered %u partial %u "
                "restart-refused %u unavailable %u controls %u\n",
                f.jobs,f.rows,f.prices,f.verifies,f.workers,f.submissions,f.consumed,
                f.confirmed,f.recorded,f.sent,f.partial,f.blocked,f.stops,f.checks) > 0 &&
         !fflush(stdout) ? 0 : 1;
}
