/* Only the extra settle-time media cases. The original trials entry,
   case table, compiled product and selectors remain independent. */
#define main original_edges_entry
#include "edges.c"
#undef main

int main(int argc, char **argv) {
  static const Trial media = {"media",UNCLEAR,WRONG_MEDIA,0,14,1,1,1,0,1};
  static const char *const route[] = {"direct","modern","legacy"};
  if (argc != 4 || strcmp(argv[1],"edges") || strcmp(argv[3],media.name)) return 2;
  for (unsigned i=0; i<3; ++i) {
    if (strcmp(argv[2],route[i])) continue;
    if (!paid_examples_ready()) return 2;
    client_begin();
    edge_case((Hop)i,&media);
    client_finish();
    return printf("edge %s media rows 14 verify 1 work 1 submit 1 paid 0 consume 1\n",
                  route[i]) > 0 && !fflush(stdout) ? 0 : 1;
  }
  return 2;
}
