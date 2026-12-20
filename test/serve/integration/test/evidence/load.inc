static int identity(int dir, const char *name, int fd, struct stat *st) {
  struct stat link;
  return !fstatat(dir,name,&link,AT_SYMLINK_NOFOLLOW) && !fstat(fd,st) &&
         S_ISREG(st->st_mode) && S_ISREG(link.st_mode) && st->st_nlink == 1 &&
         st->st_uid == geteuid() && (st->st_mode & 07777) == 0600 &&
         link.st_dev == st->st_dev && link.st_ino == st->st_ino;
}

static int fetch(int dir, Trial *t, const char *suffix, Span *span,
                 unsigned char *dst, size_t cap) {
  char name[80];
  struct stat initial, final;
  size_t n = 0;
  unsigned char extra;
  int fd, ok;
  int k = snprintf(name,sizeof name,"%s-%s.%s",carriers[t->hop],
                   cases[t->example].label,suffix);
  if (k < 1 || (size_t)k >= sizeof name) return 0;
  fd = openat(dir,name,O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
  if (fd < 0) return 0;
  ok = identity(dir,name,fd,&initial) &&
       initial.st_size > 0 && (uint64_t)initial.st_size <= cap;
  while (ok) {
    ssize_t used = read(fd,n == cap ? &extra : dst+n,n == cap ? 1 : cap-n);
    if (used < 0 && errno == EINTR) continue;
    if (used <= 0 || (size_t)used > cap-n) {
      ok = used == 0 && n == (size_t)initial.st_size;
      break;
    }
    n += (size_t)used;
  }
  ok = ok && identity(dir,name,fd,&final) && final.st_dev == initial.st_dev &&
       final.st_ino == initial.st_ino && final.st_size == initial.st_size;
  if (close(fd) || !ok) return 0;
  span->p = dst;
  span->n = n;
  return 1;
}

static int load_example(int dir, Hop h, PaidExample x, Totals *sum, unsigned *controls) {
  Trial t = {{NULL,0},{NULL,0},h,x,0};
  Reader r;
  if (!fetch(dir,&t,"bin",&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,"counts",&t.book,logbytes,sizeof logbytes) ||
      reconcile(&r,t.frames,t.book,h,x) != GOOD || !sensitive(&t,&r)) return 0;
  sum->rows += r.totals.rows;
  sum->prices += r.totals.prices;
  sum->verifies += r.totals.verifies;
  sum->workers += r.totals.workers;
  sum->submits += r.totals.submits;
  sum->consumes += r.totals.consumes;
  sum->paid += r.totals.paid;
  sum->cents += r.totals.cents;
  *controls += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  struct stat st;
  int dir, ok;
  unsigned tests = 0, controls = 0;
  Totals sum = {0};
  (void)argv;
  if (argc != 1 || sizeof cases/sizeof *cases != PAID_EXAMPLES) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) &&
       st.st_uid == geteuid() && (st.st_mode & 07777) == 0700;
  for (unsigned h = 0; ok && h < 3; ++h) {
    unsigned k = h+1;
    for (unsigned i = 0; ok && i < PAID_EXAMPLES; ++i) {
      ok = load_example(dir,(Hop)h,(PaidExample)i,&sum,&controls);
      if (ok) ++tests;
    }
    ok = ok && tests == k*11 && sum.rows == k*194 && sum.prices == k*31 &&
         sum.verifies == k*11 && sum.workers == k*11 && sum.submits == k*9 &&
         sum.consumes == k*9 && sum.paid == k*9 && sum.cents == k*9 && controls == k*132;
  }
  if (close(dir) || !ok) return 1;
  return printf("examples %u rows %u prices %u verifies %u workers %u submits %u "
                "consumes %u paid %u cents %u controls %u\n",
                tests,sum.rows,sum.prices,sum.verifies,sum.workers,sum.submits,
                sum.consumes,sum.paid,sum.cents,controls) > 0 && !fflush(stdout) ? 0 : 1;
}
