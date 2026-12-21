/* End-to-end checks use anonymous files containing only synthetic events. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/json.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static McpDocument doc;
static char response[16384];
static int runs;

enum Output { CAPTURE, CLOSED_PIPE };

static int report_to(const char *data, size_t size, int code, enum Output output) {
  FILE *in = tmpfile(), *out = tmpfile(), *err = tmpfile();
  int status, ok = 0;
  pid_t pid, got;
  size_t n;
  ++runs;
  if (!in || !out || !err || fwrite(data, 1, size, in) != size ||
      fseek(in, 0, SEEK_SET)) goto done;
  pid = fork();
  if (pid < 0) goto done;
  if (pid == 0) {
    if (dup2(fileno(in), STDIN_FILENO) < 0 ||
        dup2(fileno(out), STDOUT_FILENO) < 0 ||
        dup2(fileno(err), STDERR_FILENO) < 0) _exit(125);
    if (output == CLOSED_PIPE) {
      int p[2];
      sigset_t set;
      /* Only the child owns the pipe. No reader can race the first write. */
      if (pipe(p) || close(p[0]) || dup2(p[1], STDOUT_FILENO) < 0 || close(p[1]) ||
          signal(SIGPIPE, SIG_DFL) == SIG_ERR || sigemptyset(&set) ||
          sigaddset(&set, SIGPIPE) || sigprocmask(SIG_UNBLOCK, &set, NULL))
        _exit(125);
    }
    execl("build/barter-usage", "barter-usage", code == 2 ? "extra" : NULL, (char *)NULL);
    _exit(126);
  }
  do {
    got = waitpid(pid, &status, 0);
  } while (got < 0 && errno == EINTR);
  if (got != pid) goto done;
  if (WIFSIGNALED(status))
    fprintf(stderr, "Reader terminated by signal %d.\n", WTERMSIG(status));
  if (!WIFEXITED(status) || WEXITSTATUS(status) != code) goto done;
  if (output == CLOSED_PIPE) {
    ok = 1;
    goto done;
  }
  if (fseek(out, 0, SEEK_SET) || fseek(err, 0, SEEK_SET)) goto done;
  n = fread(response, 1, sizeof response, out);
  if (n == sizeof response || ferror(out)) goto done;
  if (code == 1 || code == 2) {
    const char *message = code == 1 ? "Cannot read a complete, valid B1 count snapshot.\n" :
                                     "Usage: barter-usage < count-snapshot\n";
    ok = !n && fread(response, 1, sizeof response, err) == strlen(message) &&
         !memcmp(response, message, strlen(message));
  } else {
    ok = fgetc(err) == EOF && n && response[n-1] == '\n' &&
         mcp_parse(&doc, response, n - 1) == MCP_PARSED &&
         mcp_is(mcp_get(doc.nodes, "schema"), "barter-usage-v1");
  }
done:
  if (in) fclose(in);
  if (out) fclose(out);
  if (err) fclose(err);
  if (!ok) fprintf(stderr, "Usage case %d failed (expected exit %d).\n", runs, code);
  return ok;
}

static int report(const char *data, size_t size, int code) {
  return report_to(data, size, code, CAPTURE);
}

static int number(const McpValue *object, const char *key, const char *expected) {
  const McpValue *v = mcp_get(object, key);
  return v && v->kind == MCP_INTEGER && mcp_equal(v->text, expected);
}

static int event(const McpValue *object, const char *key, const char *expected) {
  return number(mcp_get(object, "events"), key, expected);
}

#define SUB "B1 1 modern check submit 3 1\n"
#define HELD SUB "B1 2 modern check unresolved 3 1\n"
#define RUN(input, code) report(input, sizeof(input) - 1, code)
#define REQUIRE(test) do { if (!(test)) { \
  fprintf(stderr, "Usage assertion failed at line %d.\n", __LINE__); return 1; \
} } while (0)

int main(void) {
  static const char mixed[] =
    "B1 1 unknown none malformed - -\n"
    "B1 2 direct check received - -\n"
    "B1 3 direct check challenge 0 1\n"
    "B1 4 direct check received - -\n"
    "B1 5 direct check guest-refused 0 1\n"
    "B1 6 direct check submit 0 1\n"
    "B1 7 direct check confirmed 0 1\n"
    "B1 8 direct check delivery-failed 0 1\n"
    "B1 9 modern fmt submit 18446744073709551615 20\n"
    "B1 10 modern fmt confirmed 18446744073709551615 20\n"
    "B1 11 legacy list-base submit 7 13\n"
    "B1 12 legacy list-base declined 7 13\n";
  const McpValue *root = doc.nodes, *tools, *transports;
  char long_line[260], sample[1024];
  FILE *f = fopen("test/usage.b1", "rb");
  size_t len;
  REQUIRE(f);
  len = fread(sample, 1, sizeof sample, f);
  REQUIRE(len && len < sizeof sample && feof(f) && !ferror(f) && !fclose(f));
  REQUIRE(report(sample, len, 0) && number(root, "records", "9") &&
          event(root, "received", "2") && event(root, "challenge", "1") &&
          event(root, "guest-refused", "1") && event(root, "confirmed", "1") &&
          event(root, "delivered", "2") && number(root, "confirmed_cents", "1"));
  REQUIRE(RUN("", 2));
  REQUIRE(RUN("", 0) && number(root, "records", "0") &&
          number(root, "confirmed_cents", "0") && event(root, "received", "0"));
  REQUIRE(RUN(mixed, 0) && mcp_is(mcp_get(root, "state"), "ready") &&
          number(root, "records", "12") && number(root, "confirmed_cents", "21"));
  REQUIRE(event(root, "submit", "3") && event(root, "confirmed", "2") &&
          event(root, "declined", "1") && event(root, "unresolved", "0"));
  tools = mcp_get(root, "by_tool");
  transports = mcp_get(root, "by_transport");
  REQUIRE(event(mcp_get(tools, "check"), "received", "2") &&
          event(mcp_get(tools, "check"), "guest-refused", "1") &&
          event(mcp_get(tools, "none"), "malformed", "1") &&
          number(mcp_get(tools, "list-base"), "confirmed_cents", "0") &&
          number(mcp_get(tools, "fmt"), "confirmed_cents", "20"));
  REQUIRE(event(mcp_get(transports, "direct"), "challenge", "1") &&
          event(mcp_get(transports, "direct"), "delivery-failed", "1") &&
          number(mcp_get(transports, "direct"), "confirmed_cents", "1") &&
          event(mcp_get(transports, "unknown"), "malformed", "1") &&
          event(mcp_get(transports, "legacy"), "declined", "1"));
  REQUIRE(RUN(SUB, 3) && mcp_is(mcp_get(root, "state"), "submitted") &&
          event(root, "submit", "1") && number(root, "confirmed_cents", "0"));
  REQUIRE(RUN(HELD, 3) && mcp_is(mcp_get(root, "state"), "held") &&
          event(root, "unresolved", "1") && number(root, "confirmed_cents", "0"));
  REQUIRE(RUN(SUB "B1 2 modern check confirmed 3 1\n"
              "B1 3 direct fmt submit 4 7\nB1 4 direct fmt unresolved 4 7\n", 3) &&
          number(root, "confirmed_cents", "1") && event(root, "confirmed", "1") &&
          event(root, "unresolved", "1"));
  REQUIRE(RUN(HELD "B1 3 legacy none control - -\n", 1));
  REQUIRE(RUN(SUB "B1 2 modern check received - -\n", 1));
  REQUIRE(RUN(SUB "B1 2 direct check confirmed 3 1\n", 1));
  REQUIRE(RUN(SUB "B1 2 modern fmt declined 3 1\n", 1));
  REQUIRE(RUN(SUB "B1 2 modern check confirmed 4 1\n", 1));
  REQUIRE(RUN(SUB "B1 2 modern check unresolved 3 2\n", 1));
  REQUIRE(RUN("B1 1 modern check confirmed 3 1\n", 1));
  REQUIRE(RUN("B1 1 direct check challenge 3 21\n", 1));
  REQUIRE(RUN("B1 1 direct check challenge 18446744073709551616 1\n", 1));
  REQUIRE(RUN("B1 1 direct check challenge 3 01\n", 1));
  REQUIRE(RUN("B1 2 direct check received - -\n", 1));
  REQUIRE(RUN("B1 1 direct check received - -\nB1 1 direct check received - -\n", 1));
  REQUIRE(RUN("B1 1 direct check received - -", 1));
  REQUIRE(RUN("B1 1 direct check received - -\r\n", 1));
  REQUIRE(RUN("B1 1 direct check received - -\0private\n", 1));
  REQUIRE(report(mixed, sizeof mixed - 2, 1));
  memset(long_line, 'x', sizeof long_line);
  long_line[sizeof long_line - 1] = '\n';
  REQUIRE(report(long_line, sizeof long_line, 1));
  REQUIRE(report_to(sample, len, 1, CLOSED_PIPE));
  REQUIRE(report_to(SUB, sizeof SUB - 1, 1, CLOSED_PIPE));
  REQUIRE(report_to(HELD, sizeof HELD - 1, 1, CLOSED_PIPE));
  printf("PASS %d usage checks on synthetic snapshots.\n", runs);
  return 0;
}
