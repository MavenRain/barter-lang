#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
#define main wrktool_main
#include "wrktool.c"
#undef main

static unsigned failures;

static void check_args(char **args, const char *diagnostic) {
  FILE *capture = tmpfile();
  int saved = dup(STDERR_FILENO), argc = 0, status;
  char message[256] = {0};
  if (capture == NULL || saved < 0) exit(3);
  while (args[argc] != NULL) argc++;
  fflush(stderr);
  if (dup2(fileno(capture), STDERR_FILENO) < 0) exit(3);
  status = wrktool_main(argc, args);
  fflush(stderr);
  if (dup2(saved, STDERR_FILENO) < 0) exit(3);
  close(saved);
  rewind(capture);
  (void)fread(message, 1, sizeof(message) - 1, capture);
  fclose(capture);
  if (status != 2 || strstr(message, diagnostic) == NULL) {
    fprintf(stderr, "FAIL %s %s: status %d, diagnostic %s", args[1], args[3], status, message);
    failures++;
  }
}

#define RUN(DIAG, ...) do { char *args[] = {"wrktool", __VA_ARGS__, "--wasm", "/nonexistent/wrk-params.wasm", NULL}; check_args(args, DIAG); } while (0)

/* S14b4 U4: topology counts of the Bristol parser (AND count, wire count,
   depths, level calls at 512 gates per chunk). */
static void check_topo(const char *label, const unsigned char *text, size_t len, int want_ok, uint32_t n_and,
                       uint32_t n_in, uint32_t d_lin, uint64_t lin_calls, uint32_t d_all, uint64_t eval_calls) {
  BrCirc c;
  const char *why = "";
  int ok = br_parse(text, len, &c, &why);
  if (ok != want_ok ||
      (ok && (c.n_and != n_and || c.n_in != n_in || c.n_wires != c.n_in + c.n_gates || c.d_lin != d_lin ||
              br_calls(c.lin_start, c.d_lin, (uint32_t)BR_CHUNK_GATES) != lin_calls || c.d_all != d_all ||
              br_calls(c.all_start, c.d_all, (uint32_t)BR_CHUNK_GATES) != eval_calls))) {
    fprintf(stderr, "FAIL topo %s: ok %d (%s)\n", label, ok, why);
    failures++;
  }
  if (ok) br_free(&c);
}

#define TOPO_BAD(LABEL, TEXT) check_topo(LABEL, (const unsigned char *)(TEXT), strlen(TEXT), 0, 0u, 0u, 0u, 0u, 0u, 0u)

/* One level of GATES XOR gates on input wires: CALLS chunks in each pass. */
static void check_flat(uint32_t gates, uint64_t calls) {
  size_t cap = 64u + (size_t)gates * 24u, len;
  char *text = (char *)malloc(cap);
  uint32_t g;
  if (text == NULL) exit(3);
  len = (size_t)snprintf(text, cap, "%u %u\n6 1 1 1 1 1 1\n1 1\n\n", gates, gates + 6u);
  for (g = 0u; g < gates; g++)
    len += (size_t)snprintf(text + len, cap - len, "2 1 0 1 %u XOR\n", g + 6u);
  check_topo("flat", (const unsigned char *)text, len, 1, 0u, 6u, 1u, calls, 1u, calls);
  free(text);
}

static void check_file(const char *fpath, uint32_t n_and, uint32_t n_in, uint32_t d_lin, uint64_t lin_calls,
                       uint32_t d_all, uint64_t eval_calls) {
  size_t len = 0u;
  unsigned char *text = read_file_all(fpath, &len);
  if (text == NULL) {
    fprintf(stderr, "FAIL topo %s: cannot read\n", fpath);
    failures++;
    return;
  }
  check_topo(fpath, text, len, 1, n_and, n_in, d_lin, lin_calls, d_all, eval_calls);
  free(text);
}

static void check_online(void) {
  static const char mini[] = "3 9\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 6 XOR\n2 1 6 2 7 AND\n1 1 7 8 INV\n";
  RUN("invalid e2e", "e2e", "1", "1/1");
  RUN("invalid e2e", "e2e", "5", "1/1");
  RUN("unknown circuit", "e2e", "2", "9/9");
  RUN("bad e2e --fault", "e2e", "2", "1/1", "--fault", "COT");
  RUN("skips settlement", "e2e", "2", "1/1", "--fault", "SIG");
  RUN("skips settlement", "e2e", "2", "1/1", "--fault", "CD");
  RUN("cannot read circuit", "e2e", "2", "1/1", "--circ", "/nonexistent/wrk-params.txt");
  RUN("preset 1/1 wants and=15 in=6 gates=29 wires=35", "e2e", "2", "1/1", "--circ", "test/bristol/small.txt");
  {
    /* Valid 30-gate, 36-wire circuit with and=15, in=6: must fail upfront on gates/wires mismatch. */
    size_t tlen = 0u;
    unsigned char *tiny = read_file_all("test/bristol/tiny.txt", &tlen);
    char tmpl[] = "/tmp/wrkparam-circ.XXXXXX";
    int fd = -1;
    FILE *fp = NULL;
    if (tiny == NULL || tlen < 6u || strncmp((const char *)tiny, "29 35\n", 6u) != 0) exit(3);
    fd = mkstemp(tmpl);
    if (fd < 0) exit(3);
    fp = fdopen(fd, "wb");
    if (fp == NULL) { close(fd); remove(tmpl); exit(3); }
    fputs("30 36\n", fp);
    fwrite(tiny + 6u, 1u, tlen - 6u, fp);
    fputs("2 1 34 0 35 XOR\n", fp);
    fclose(fp);
    free(tiny);
    RUN("preset 1/1 wants and=15 in=6 gates=29 wires=35", "e2e", "2", "1/1", "--circ", tmpl);
    remove(tmpl);
  }
  RUN("cannot read '/nonexistent", "e2e", "2", "1/1");
  RUN("cannot read '/nonexistent", "e2e", "3", "4/3");
  RUN("cannot read '/nonexistent", "e2e", "4", "64/32");
  RUN("invalid abortonline", "abortonline", "1");
  RUN("invalid abortonline", "abortonline", "5");
  RUN("cannot read '/nonexistent", "abortonline", "3");
  check_topo("mini", (const unsigned char *)mini, sizeof(mini) - 1u, 1, 1u, 6u, 1u, 1u, 3u, 3u);
  TOPO_BAD("wire count", "3 10\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 6 XOR\n2 1 6 2 7 AND\n1 1 7 8 INV\n");
  TOPO_BAD("out wire", "1 7\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 5 XOR\n");
  TOPO_BAD("forward operand", "2 8\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 7 6 XOR\n2 1 0 1 7 AND\n");
  TOPO_BAD("INV arity", "1 7\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 6 INV\n");
  TOPO_BAD("unknown op", "1 7\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 6 NOR\n");
  TOPO_BAD("trailing text", "1 7\n6 1 1 1 1 1 1\n1 1\n\n2 1 0 1 6 XOR\n2 1 0 1 7 XOR\n");
  TOPO_BAD("5 inputs", "1 6\n5 1 1 1 1 1\n1 1\n\n2 1 0 1 5 XOR\n");
  check_flat(512u, 1u);
  check_flat(513u, 2u);
  if (br_cd_calls(8192u) != 1u || br_cd_calls(8193u) != 2u || br_cd_calls(73535u) != 9u) {
    fputs("FAIL cd chunk counts\n", stderr);
    failures++;
  }
  check_file("test/bristol/tiny.txt", 15u, 6u, 3u, 3u, 12u, 12u);
  check_file("test/bristol/small.txt", 159u, 21u, 10u, 10u, 31u, 31u);
  check_file("test/bristol/full.txt", 24676u, 288u, 128u, 160u, 356u, 379u);
}

int main(void) {
  RUN("exceed", "cot", "2", "4294967295");
  RUN("exceed", "cot", "2", "4253020201");
  RUN("exceed", "prep", "2", "1", "1", "--B", "65536");
  RUN("exceed", "prep", "2", "4294967295", "0");
  RUN("exceed", "prep", "2", "1", "4294967295");
  RUN("exceed", "prep", "2", "1", "0", "--c", "4294967295");
  RUN("exceed", "prep", "2", "1", "0", "--B", "4294967295");
  RUN("exceed", "prep", "2", "1", "1073741823");
  RUN("cannot read", "cot", "2", "4253020200");
  RUN("cannot read", "cot", "2", "32");
  RUN("cannot read", "prep", "2", "1/1");
  RUN("cannot read", "prep", "3", "4/3");
  RUN("cannot read", "prep", "4", "64/32");
  check_online();
  printf("wrk parameter regressions: %u failures across 42 cases\n", failures);
  return failures != 0;
}
