typedef struct {
  unsigned trials, rows, prices, verifies, workers, consumes;
  unsigned busy, refusals, denials, offers, rejected;
} IdentitySummary;

static int check_payment(int dir, Hop h, Record rec, IdentitySummary *sum) {
  Comparison x;
  Trial t = {{NULL,0},{NULL,0},h,ALL_BASE,0};
  char proof[52], count[52];
  int n = snprintf(proof,sizeof proof,"%s.bin",rec.suffix);
  int m = snprintf(count,sizeof count,"%s.counts",rec.suffix);
  if (n < 1 || m < 1 || (size_t)n >= sizeof proof || (size_t)m >= sizeof count ||
      !fetch(dir,&t,proof,&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,count,&t.book,logbytes,sizeof logbytes) ||
      compare_identity(&x,&t,&rec) != GOOD || !changes_detected(&t,&x)) return 0;
  ++sum->trials;
  sum->rows += x.r.totals.rows;
  sum->prices += x.r.totals.prices;
  sum->verifies += x.r.totals.verifies+x.second_check;
  sum->workers += x.r.totals.workers;
  sum->consumes += x.r.totals.consumes;
  sum->busy += x.rivals;
  sum->refusals += x.duplicates;
  sum->denials += x.second_check;
  sum->offers += x.later_offer;
  sum->rejected += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  IdentitySummary s = {0};
  int dir, ok;
  struct stat st;
  (void)argv;
  if (argc != 1 || sizeof cases/sizeof *cases != PAID_EXAMPLES) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) &&
       st.st_uid == geteuid() && (st.st_mode & 07777) == 0700;
  for (unsigned i=0; ok && i<3; ++i) {
    Hop first = (Hop)i;
    Hop rival = first == DIRECT ? MODERN : DIRECT;
    unsigned k = i+1;
    ok = check_payment(dir,first,(Record){NEW_HEAD,rival,"head-advanced"},&s) &&
         check_payment(dir,first,(Record){OTHER_HOP,rival,"other-carrier"},&s);
    for (unsigned j=0; ok && j<3; ++j)
      if (i != j)
        ok = check_payment(dir,first,(Record){CONTEST,(Hop)j,carriers[j]},&s);
    ok = ok && s.trials == 4*k && s.rows == 112*k && s.prices == 22*k &&
         s.verifies == 6*k && s.workers == 4*k && s.consumes == 4*k &&
         s.busy == 4*k && s.refusals == 5*k && s.denials == 2*k &&
         s.offers == k && s.rejected == 89*k;
  }
  if (close(dir) || !ok) return 1;
  return printf("identities %u rows %u answers %u verifies %u workers %u consumes %u "
                "busy %u retained %u denied %u updated %u controls %u\n",
                s.trials,s.rows,s.prices,s.verifies,s.workers,s.consumes,
                s.busy,s.refusals,s.denials,s.offers,s.rejected) > 0 && !fflush(stdout) ? 0 : 1;
}
