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
  printf("wrk parameter regressions: %u failures across 13 cases\n", failures);
  return failures != 0;
}
