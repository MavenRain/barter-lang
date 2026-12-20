/* Shared pipe client and fixed protocol literals. The test driver owns
   the server process and checks both EOFs, stderr and wait status. */
#ifndef TEST_MCP_CLIENT_H
#define TEST_MCP_CLIENT_H

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char *server;
static const char *group, *fixture;
static pid_t child;
static int in_fd, out_fd, err_fd;
/* An opt-in extra writer lets the client fill the pipe before a response. */
static int hold_output, output_writer = -1;
static unsigned replies, sessions;

static void fail(int line, const char *want, const char *got) {
  fprintf(stderr, "mcptool %s %s at %d (server %s) expected %.160s, got %.160s\n",
          group, fixture, line, server, want, got);
  if (child > 0) {
    /* A failed assertion may leave a worker at a barrier. Give the parent
       EOF and a bounded opportunity to stop and reap it before fallback. */
    close(in_fd);
    close(out_fd);
    for (int i = 0; i < 200; i++) {
      struct timespec tick = {0, 1000000};
      pid_t pid = waitpid(child, NULL, WNOHANG);
      if (pid == child || (pid < 0 && errno == ECHILD)) exit(1);
      nanosleep(&tick, NULL);
    }
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
  }
  exit(1);
}

#define REQUIRE(cond) do { if (!(cond)) fail(__LINE__, #cond, "false"); } while (0)

static void start(const char *name, char *a, char *b, char *c) {
  char *args[] = {server, a, b, c, NULL};
  int input[2], output[2], error[2];
  fixture = name;
  REQUIRE(child == 0);
  REQUIRE(pipe(input) == 0 && pipe(output) == 0 && pipe(error) == 0);
  child = fork();
  REQUIRE(child >= 0);
  if (!child) {
    if (dup2(input[0], 0) < 0 || dup2(output[1], 1) < 0 ||
        dup2(error[1], 2) < 0) _exit(126);
    close(input[0]);
    close(input[1]);
    close(output[0]);
    close(output[1]);
    close(error[0]);
    close(error[1]);
    signal(SIGPIPE, SIG_DFL);
    execv(server, args);
    _exit(127);
  }
  close(input[0]);
  if (hold_output) {
    output_writer = output[1];
    REQUIRE(fcntl(output_writer, F_SETFL, O_NONBLOCK) == 0);
  } else {
    close(output[1]);
  }
  close(error[1]);
  in_fd = input[1];
  out_fd = output[0];
  err_fd = error[0];
  REQUIRE(fcntl(in_fd, F_SETFL, O_NONBLOCK) == 0);
  sessions++;
}

static void launch(const char *name) {
  start(name, "mcp", NULL, NULL);
}

static int ready(int fd, short which, int ms) {
  struct pollfd p = {fd, which, 0};
  int rc;
  do { rc = poll(&p, 1, ms); } while (rc < 0 && errno == EINTR);
  REQUIRE(rc >= 0);
  return rc;
}

static void quiet(void) {
  struct pollfd p[] = {{out_fd, POLLIN, 0}, {err_fd, POLLIN, 0}};
  int rc;
  do { rc = poll(p, 2, 30); } while (rc < 0 && errno == EINTR);
  if (rc != 0) fail(__LINE__, "open, idle stdout and stderr", "data, close or poll failure");
}

static void send_bytes(const char *s, size_t n) {
  while (n) {
    REQUIRE(ready(in_fd, POLLOUT, 2000));
    ssize_t w = write(in_fd, s, n);
    if (w < 0 && (errno == EINTR || errno == EAGAIN)) continue;
    REQUIRE(w > 0);
    s += w;
    n -= (size_t)w;
  }
}

static void send_line(const char *s) {
  send_bytes(s, strlen(s));
}

static ssize_t receive(int fd, char *s, size_t n) {
  ssize_t r;
  do {
    REQUIRE(ready(fd, POLLIN, 2000));
    r = read(fd, s, n);
  } while (r < 0 && errno == EINTR);
  REQUIRE(r >= 0);
  return r;
}

/* Exact JSON including types, keys, escaping, order and the final LF.
   Do not read past this response even when several arrive together. */
static void expect_line(int line, const char *want) {
  char s[8192];
  size_t len = 0;
  do {
    REQUIRE(len < sizeof s - 1);
    if (!receive(out_fd, s + len, 1)) fail(line, want, "EOF before LF");
  } while (s[len++] != '\n');
  s[len] = '\0';
  if (len != strlen(want) || memcmp(s, want, len)) {
    size_t first = 0;
    while (first < len && want[first] && s[first] == want[first]) first++;
    fprintf(stderr, "First difference at byte %zu\n", first);
    fail(line, want + first, s + first);
  }
  replies++;
}

#define EXPECT(want) expect_line(__LINE__, want)
#define EXCHANGE(label, input, want) do { \
  fixture = label; send_line(input "\n"); EXPECT(want "\n"); \
} while (0)

/* EOF on both channels catches extra replies and leaked write ends. */
static void wait_server(int status, const char *reason) {
  char note[2048];
  size_t used = 0;
  int st = 0;
  for (;;) {
    REQUIRE(used < sizeof note - 1);
    ssize_t n = receive(err_fd, note + used, sizeof note - 1 - used);
    if (!n) break;
    used += (size_t)n;
  }
  close(err_fd);
  note[used] = '\0';
  pid_t done;
  do { done = waitpid(child, &st, 0); } while (done < 0 && errno == EINTR);
  REQUIRE(done == child);
  child = 0;
  if (!WIFEXITED(st) || WEXITSTATUS(st) != status) {
    fprintf(stderr, "Expected exit %d, observed wait status %d\n", status, st);
    fail(__LINE__, "normal exit with expected status", note);
  }
  if (reason == NULL) REQUIRE(used == 0);
  else if (!strncmp(reason, "mcp:", 4)) {
    if (used != strlen(reason) || memcmp(note, reason, used)) fail(__LINE__, reason, note);
  } else if (strstr(note, reason) == NULL) fail(__LINE__, reason, note);
}

static void finish(int status, const char *reason) {
  char byte;
  close(in_fd);
  REQUIRE(receive(out_fd, &byte, 1) == 0);
  close(out_fd);
  wait_server(status, reason);
}

#define RPC "{\"jsonrpc\":\"2.0\","
#define ID(i) RPC "\"id\":" i ","
#define METHOD(m) "\"method\":\"" m "\""
#define REQUEST(i,m,p) ID(i) METHOD(m) ",\"params\":" p "}"
#define PING(i) ID(i) METHOD("ping") "}"
#define OK(i,r) ID(i) "\"result\":" r "}"
#define ERROR(code,msg) "\"error\":{\"code\":" #code ",\"message\":\"" msg "\"}}"
#define INVALID(i) ID(i) ERROR(-32600,"Invalid Request")
#define BAD(i) ID(i) ERROR(-32602,"Invalid params")
#define PARSE RPC ERROR(-32700,"Parse error")
#define EARLY(i) ID(i) ERROR(-32602,"Send initialize then notifications/initialized")
#define SERVER "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}"
#define VERSIONS "[\"2026-07-28\",\"2025-11-25\"]"
#define KEY "io.modelcontextprotocol/"
#define VERSION(v) "\"" KEY "protocolVersion\":\"" v "\""
#define CAPS "\"" KEY "clientCapabilities\":{}"
#define BOTH VERSION("2026-07-28") "," CAPS
#define META "\"_meta\":{" BOTH "}"
#define MODERN "\"resultType\":\"complete\","
#define INFO ",\"_meta\":{\"" KEY "serverInfo\":" SERVER "}"
#define DISCOVERY "{\"_meta\":{" BOTH "}}"
#define DISCOVERED "{" MODERN "\"supportedVersions\":" VERSIONS \
                   ",\"capabilities\":{\"tools\":{}}" INFO "}"
#define HELLO(v) "{\"protocolVersion\":\"" v "\",\"capabilities\":{}," \
                 "\"clientInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}"
#define OLD "{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}}," \
            "\"serverInfo\":" SERVER "}"
#define INITIALIZED RPC METHOD("notifications/initialized") "}\n"
#define LIST(i) ID(i) METHOD("tools/list") "}"
#define CALL(i,p) REQUEST(i,"tools/call",p)
#define TOOL(t) "\"name\":\"" t "\""
#define ARGS(s) ",\"arguments\":" s
#define FMT TOOL("fmt") ARGS("{\"source\":\"a\\n\\uD83D\\uDE3A\"}")

#endif
