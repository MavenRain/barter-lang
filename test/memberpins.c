/* Offline build utility. The build verifies both the original modules
   and the exact generated translation unit before linking either host. */
#include <stdio.h>

static int emit(const char *name,const char *path,unsigned n) {
  static const char digits[]="01234567";
  FILE *in=fopen(path,"rb");
  unsigned i;
  int c;
  if (!in) return 0;
  printf("const unsigned char %s[%u] =\n",name,n+1);
  for (i=0;i<n;i++) {
    if ((c=fgetc(in))==EOF) { fclose(in); return 0; }
    if (!(i%256)) putchar('"');
    putchar('\\');
    putchar(digits[c>>6]); putchar(digits[(c>>3)&7]); putchar(digits[c&7]);
    if (i%256==255 || i+1==n) puts("\"");
  }
  puts(";");
  c=fgetc(in);
  if (c!=EOF || ferror(in)) { fclose(in); return 0; }
  return !fclose(in);
}
int main(void) {
  if (!emit("mb_wrk","build/wrk.wasm",12765464) ||
      !emit("mb_on","build/wrkon.wasm",4318848) ||
      !emit("mb_fill","build/wrkfill.wasm",357883)) return 1;
  return fflush(stdout) || ferror(stdout);
}
