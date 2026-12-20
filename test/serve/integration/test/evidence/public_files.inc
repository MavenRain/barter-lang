int main(int argc, char **argv) {
  unsigned tested = 0, rows = 0, prices = 0, offers = 0, denied = 0, controls = 0;
  struct stat st;
  (void)argv;
  if (argc!=1 || sizeof public_cases/sizeof *public_cases!=16) return 2;
  int dir = open("../proof",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
  if (dir<0) return 1;
  int ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) && st.st_uid==geteuid() &&
           (st.st_mode&07777)==0700;
  for (unsigned i=0;ok && i<16;++i) {
    Trial t = {{NULL,0},{NULL,0},DIRECT,ALL_BASE,0};
    PublicRead x;
    char evidence[48], counts[48];
    int a = snprintf(evidence,sizeof evidence,"%s.bin",public_cases[i].label);
    int b = snprintf(counts,sizeof counts,"%s.counts",public_cases[i].label);
    ok = a>0 && (size_t)a<sizeof evidence && b>0 && (size_t)b<sizeof counts &&
         fetch(dir,&t,evidence,&t.frames,journal,sizeof journal) &&
         fetch(dir,&t,counts,&t.book,logbytes,sizeof logbytes) &&
         public_record(&x,&t,(PublicCase)i)==GOOD && public_controls(&t,&x);
    if (ok) {
      ++tested;
      rows += x.r.totals.rows;
      prices += x.r.totals.prices;
      offers += x.offers;
      denied += x.denied;
      controls += t.rejected;
    }
  }
  if (close(dir) || !ok || tested!=16 || rows!=638 || prices!=38 ||
      offers!=34 || denied!=4 || controls!=184) return 1;
  return printf("public cases %u rows %u prices %u offers %u denied %u "
                "workers 0 submitted 0 controls %u\n",
                tested,rows,prices,offers,denied,controls)>0 && !fflush(stdout) ? 0 : 1;
}
