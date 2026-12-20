typedef struct {
  unsigned attempts, rows, quotes, offline, checked, workers, repriced, denied, controls;
} Observed;

static int scan_pair(int dir, Hop h, const Scenario *s, Observed *o) {
  Trial t = {{NULL,0},{NULL,0},h,chosen(s),0};
  Inspection x;
  char frames[48], counts[48];
  int n = snprintf(frames,sizeof frames,"%s.bin",s->key);
  int m = snprintf(counts,sizeof counts,"%s.counts",s->key);
  if (n < 1 || m < 1 || (size_t)n >= sizeof frames || (size_t)m >= sizeof counts ||
      !fetch(dir,&t,frames,&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,counts,&t.book,logbytes,sizeof logbytes) ||
      inspect_attempt(&x,&t,s) != GOOD || !exercise(&t,&x)) return 0;
  ++o->attempts;
  o->rows += x.r.totals.rows;
  o->quotes += x.r.totals.prices;
  o->offline += x.offline;
  o->checked += x.r.totals.verifies;
  o->workers += x.r.totals.workers;
  o->repriced += s->outcome == FIRST_CHANGE || s->outcome == LAST_CHANGE;
  o->denied += s->outcome == DENIED;
  o->controls += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  Observed o = {0};
  struct stat st;
  int fd, ok;
  (void)argv;
  if (argc != 1 || sizeof scenarios/sizeof *scenarios != 19 ||
      sizeof cases/sizeof *cases != PAID_EXAMPLES) return 2;
  fd = open("../proof",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if (fd < 0) return 1;
  ok = !fstat(fd,&st) && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
       (st.st_mode & 07777) == 0700;
  for (unsigned i=0; ok && i<3; ++i) {
    unsigned k = i+1;
    for (size_t j=0; ok && j<sizeof scenarios/sizeof *scenarios; ++j)
      ok = scan_pair(fd,(Hop)i,scenarios+j,&o);
    ok = ok && o.attempts == 19*k && o.rows == 310*k && o.quotes == 42*k &&
         o.offline == 2*k && o.checked == 15*k && o.workers == 4*k &&
         o.repriced == 4*k && o.denied == 2*k && o.controls == 383*k;
  }
  if (close(fd) || !ok) return 1;
  return printf("pretransfer %u rows %u answers %u offline %u verifies %u workers %u "
                "reprices %u denials %u submits 0 consumes 0 controls %u\n",
                o.attempts,o.rows,o.quotes,o.offline,o.checked,o.workers,
                o.repriced,o.denied,o.controls) > 0 && !fflush(stdout) ? 0 : 1;
}
