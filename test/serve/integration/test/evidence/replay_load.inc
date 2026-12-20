/* All files are freshly sealed 0600 copies in the same 0700 enclosure.
   External manifest verification precedes this independent comparison. */
static int replay_file(int dir, const char *stem, const char *suffix,
                       unsigned char *dst, size_t cap, Span *out) {
  char name[72];
  struct stat first, last;
  size_t n = 0;
  int fd, ok, k = snprintf(name,sizeof name,"%s.%s",stem,suffix);
  unsigned char end;
  if (k < 1 || (size_t)k >= sizeof name) return 0;
  fd = openat(dir,name,O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
  if (fd < 0) return 0;
  ok = identity(dir,name,fd,&first) && first.st_size > 0 && (uint64_t)first.st_size <= cap;
  while (ok) {
    ssize_t got = read(fd,n == cap ? &end : dst+n,n == cap ? 1 : cap-n);
    if (got < 0 && errno == EINTR) continue;
    if (got <= 0 || (size_t)got > cap-n) {
      ok = got == 0 && n == (size_t)first.st_size;
      break;
    }
    n += (size_t)got;
  }
  ok = ok && identity(dir,name,fd,&last) && last.st_dev == first.st_dev &&
       last.st_ino == first.st_ino && last.st_size == first.st_size;
  if (close(fd) || !ok) return 0;
  *out = (Span){dst,n};
  return 1;
}

static int replay_copies(int dir, Copies *c) {
  static unsigned char data[5][FIVE_LINES];
  static const char *const stems[] = {
    "priceGenesis","priceAmend","priceActive","priceBad","priceBadLow"
  };
  Span *pieces[] = {&c->genesis,&c->amend,&c->active,&c->high,&c->low};
  for (unsigned i = 0; i < 5; ++i) {
    size_t bytes = i == 0 ? GENESIS_BYTES : i == 2 ? FIVE_LINES : FOUR_LINES;
    if (!replay_file(dir,stems[i],"log",data[i],bytes,pieces[i]) ||
        pieces[i]->n != bytes || data[i][bytes-1] != '\n' ||
        memcmp(data[i],data[0],GENESIS_BYTES)) return 0;
  }
  return !memcmp(data[1],data[2],FOUR_LINES) &&
         memcmp(data[1],data[3],FOUR_LINES) && memcmp(data[1],data[4],FOUR_LINES) &&
         memcmp(data[3],data[4],FOUR_LINES) &&
         !memchr(data[2]+FOUR_LINES,'\n',FIVE_LINES-FOUR_LINES-1);
}

int main(int argc, char **argv) {
  Copies copies;
  int ok, dir;
  struct stat st;
  unsigned frames = 0, observations = 0, offers = 0, down = 0, rows = 0, controls = 0;
  (void)argv;
  if (argc != 1) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
       (st.st_mode & 07777) == 0700 && replay_copies(dir,&copies);
  for (unsigned i = 0; ok && i < 3; ++i) {
    unsigned char after[FIVE_LINES];
    Playback watch;
    ReplayInput in = {{NULL,0},{NULL,0},{NULL,0},(Sequence)i,0};
    ok = replay_file(dir,branches[i],"bin",journal,sizeof journal,&in.stream) &&
         replay_file(dir,branches[i],"counts",logbytes,sizeof logbytes,&in.counts) &&
         replay_file(dir,branches[i],"copy",after,sizeof after,&in.actual) &&
         replay_read(&watch,&in,&copies) == GOOD && replay_sensitivity(&in,&copies,&watch);
    if (!ok) break;
    frames += watch.reader.ordinal;
    observations += watch.reader.totals.prices;
    rows += watch.reader.totals.rows;
    offers += watch.offers;
    down += watch.unavailable;
    controls += in.rejected;
  }
  if (close(dir) || !ok || frames != 517 || observations != 36 ||
      rows != 135 || offers != 18 || down != 18 || controls != 54) return 1;
  return printf("replay branches 3 frames %u observations %u offers %u "
                "unavailable %u rows %u payments 0 controls %u\n",
                frames,observations,offers,down,rows,controls) > 0 && !fflush(stdout) ? 0 : 1;
}
