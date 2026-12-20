/* Test-only fixture calls use the explain slot. Their implementation is
   linked only into the dedicated worker test server. */
#ifndef TEST_MCP_LIFECYCLE_H
#define TEST_MCP_LIFECYCLE_H

#define MOCK(i, key) CALL(i, "{" META "," TOOL("explain") ARGS("{\"code\":\"" key "\"}") "}") "\n"
#define HOLD(i) MOCK(i, "HOLD")
#define OLD_HOLD(i) CALL(i, "{" TOOL("explain") ARGS("{\"code\":\"HOLD\"}") "}") "\n"
#define CANCEL(i) RPC METHOD("notifications/cancelled") ",\"params\":{\"requestId\":" i "}}\n"
#define CANCEL_NEW(i) RPC METHOD("notifications/cancelled") ",\"params\":{" META ",\"requestId\":" i "}}\n"
#define BUSY "{\"error\":{\"kind\":\"busy\",\"message\":\"A tool is already running\"}}"
#define HELD "{\"held\":true}"
#define INTERNAL(i) ID(i) ERROR(-32603,"Internal error")

static int events, release;

static void pass_fd(const char *key, int fd) {
  char s[32];
  checked(snprintf(s, sizeof s, "%d", fd), sizeof s);
  REQUIRE(setenv(key, s, 1) == 0);
}

static void barrier(const char *label) {
  int report[2], gate[2];
  fixture = label;
  REQUIRE(pipe(report) == 0 && pipe(gate) == 0);
  events = report[0];
  release = gate[1];
  REQUIRE(fcntl(events, F_SETFD, FD_CLOEXEC) == 0);
  REQUIRE(fcntl(release, F_SETFD, FD_CLOEXEC) == 0);
  pass_fd("MCP_TEST_REPORT", report[1]);
  pass_fd("MCP_TEST_GATE", gate[0]);
  launch(label);
  REQUIRE(unsetenv("MCP_TEST_REPORT") == 0 && unsetenv("MCP_TEST_GATE") == 0);
  close(report[1]);
  close(gate[0]);
}

/* A release can never be consumed by a later worker. Each one reports its
   PID after checking its descriptor ownership, before reading the gate. */
static pid_t held(void) {
  pid_t pid = 0;
  REQUIRE(receive(events, (char *)&pid, sizeof pid) == (ssize_t)sizeof pid);
  REQUIRE(pid > 1 && pid != child && getpgid(pid) == getpgrp());
  return pid;
}

static void resume_one(void) {
  REQUIRE(write(release, "G", 1) == 1);
}

static void gone(pid_t pid) {
  REQUIRE(kill(pid, 0) == -1 && errno == ESRCH);
}

static void barrier_done(int status, const char *error) {
  finish(status, error);
  char byte;
  REQUIRE(receive(events, &byte, 1) == 0);
  close(events);
  close(release);
}

static void control(void) {
  barrier("active, cancel and reuse");
  initialize();
  send_line(HOLD("-0"));
  pid_t first = held();
  send_line(CANCEL("\"0\"") CANCEL("12") CANCEL("false") CANCEL("0.0") CANCEL("null")
            PING("\"0\"") "\n" OLD_HOLD("2"));
  EXPECT(OK("\"0\"", "{}") "\n");
  result("2", 0, 1, BUSY);
  REQUIRE(kill(first, 0) == 0);
  send_line(CANCEL_NEW("0") CANCEL("0") PING("3") "\n");
  EXPECT(OK("3", "{}") "\n");
  gone(first);

  send_line(OLD_HOLD("\"a\\u0000b\""));
  pid_t second = held();
  send_line(CANCEL("\"a\"") HOLD("4"));
  result("4", 1, 1, BUSY);
  REQUIRE(kill(second, 0) == 0);
  send_line(CANCEL("\"\\u0061\\u0000b\"") PING("5") "\n");
  EXPECT(OK("5", "{}") "\n");
  gone(second);

  for (int i = 0; i < 3; i++) {
    send_line(HOLD("\"job\""));
    pid_t current = held();
    resume_one();
    result("\"job\"", 1, 0, HELD);
    gone(current);
    send_line(CANCEL_NEW("\"job\""));
  }
  send_line(PING("6") "\n");
  EXPECT(OK("6","{}") "\n");
  barrier_done(0, NULL);
}

static void close_active(const char *name, const char *job, const char *tail,
                         int status, const char *message) {
  barrier(name);
  send_line(job);
  pid_t pid = held();
  send_line(tail);
  barrier_done(status, message);
  gone(pid);
}

static void shutdowns(void) {
  close_active("EOF", HOLD("1"), "", 0, NULL);
  close_active("partial EOF", HOLD("2"), "{\"id\":", 2, "mcp: incomplete frame\n");
  close_active("numeric collision", HOLD("-0"), PING("0") "\n",
               2, "mcp: duplicate active id\n");
  close_active("string collision", HOLD("\"a\""), PING("\"\\u0061\"") "\n",
               2, "mcp: duplicate active id\n");
}

static void faults(void) {
  barrier("worker death, invalid results, timeout and recovery");
  /* Dispatch the faults one at a time to avoid depending on their speed. */
  send_line(MOCK("1","EXIT"));
  EXPECT(INTERNAL("1") "\n");
  send_line(MOCK("2","BAD_JSON"));
  EXPECT(INTERNAL("2") "\n");
  send_line(MOCK("3","NO_RESULT"));
  EXPECT(INTERNAL("3") "\n");
  send_line(MOCK("4","DUPLICATE"));
  EXPECT(INTERNAL("4") "\n");
  send_line(MOCK("5","FAILED"));
  EXPECT(INTERNAL("5") "\n");
  send_line(MOCK("6","TIMEOUT"));
  pid_t slow = held();
  result("6", 1, 1, "{\"error\":{\"kind\":\"timeout\",\"message\":\"Tool deadline exceeded\"}}");
  gone(slow);
  send_line(HOLD("7"));
  pid_t recovered = held();
  resume_one();
  result("7", 1, 0, HELD);
  gone(recovered);
  barrier_done(0, NULL);
}

static void packets(void) {
  launch("malformed packets and failed exit after valid body");
  send_line(MOCK("1","SHORT"));
  EXPECT(INTERNAL("1") "\n");
  send_line(MOCK("2","EXTRA"));
  EXPECT(INTERNAL("2") "\n");
  send_line(MOCK("3","INVALID"));
  EXPECT(INTERNAL("3") "\n");
  send_line(MOCK("4","HUGE"));
  EXPECT(INTERNAL("4") "\n");
  send_line(MOCK("5","LATE_EXIT"));
  EXPECT(INTERNAL("5") "\n");
  send_line(MOCK("6","SIGNAL"));
  EXPECT(INTERNAL("6") "\n");
  guest_call("7", "fmt", 1, "", 0,
             "{\"text\":\"\",\"changed\":false,\"firstDifferenceLine\":null}");
  finish(0, NULL);
}

static void bytes(const char *want, size_t len) {
  char buf[8192];
  while (len) {
    size_t cap = len < sizeof buf ? len : sizeof buf;
    ssize_t n = receive(out_fd, buf, cap);
    REQUIRE(n > 0 && !memcmp(buf, want, (size_t)n));
    want += n;
    len -= (size_t)n;
  }
}

static void repeated(char c, size_t len) {
  char block[8192];
  memset(block, c, sizeof block);
  while (len) {
    size_t take = len < sizeof block ? len : sizeof block;
    bytes(block, take);
    len -= take;
  }
}

#define BYTES(s) bytes(s, sizeof(s) - 1)

/* Fill from the client before submitting anything. No races with a writer,
   no dependency on the operating system's default pipe capacity. */
static size_t fill_output(void) {
  char block[4096];
  memset(block, '#', sizeof block);
  size_t total = 0, chunk = sizeof block;
  for (;;) {
    ssize_t n = write(output_writer, block, chunk);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (chunk == 1) break;
      chunk = 1;
      continue;
    }
    REQUIRE(n > 0);
    total += (size_t)n;
    REQUIRE(total <= 8u << 20);
  }
  REQUIRE(total > 0);
  close(output_writer);
  output_writer = -1;
  hold_output = 0;
  return total;
}

static void unsent(void) {
  hold_output = 1;
  barrier("cancel after reap before first byte");
  size_t filled = fill_output();
  send_line(HOLD("1"));
  pid_t pid = held();
  resume_one();
  /* Wait for reaping, never for an assumed amount of worker runtime. */
  for (int i = 0; i < 1500 && kill(pid, 0) == 0; i++) {
    struct timespec interval = {0, 1000000};
    nanosleep(&interval, NULL);
  }
  gone(pid);
  send_line(CANCEL_NEW("1") HOLD("2"));
  pid = held();
  repeated('#', filled);
  resume_one();
  result("2", 1, 0, HELD);
  gone(pid);
  barrier_done(0, NULL);
}

static void committed(void) {
  launch("cancel after first byte");
  send_line(MOCK("42","BLOB"));
  BYTES(ID("42"));
  send_line(CANCEL_NEW("42") PING("43") "\n");
  BYTES("\"result\":{" MODERN "\"isError\":false,\"structuredContent\":{\"blob\":\"");
  repeated('x', 1u << 20);
  BYTES("\"},\"content\":[{\"type\":\"text\",\"text\":\"{\\\"blob\\\":\\\"");
  repeated('x', 1u << 20);
  BYTES("\\\"}\"}]" INFO "}}\n");
  replies++;
  EXPECT(OK("43","{}") "\n");
  finish(0, NULL);
}

static void broken(void) {
  barrier("broken stdout while worker is live");
  send_line(HOLD("1"));
  pid_t pid = held();
  close(out_fd);
  send_line(PING("2") "\n");
  wait_server(2, "mcp: output failed\n");
  close(in_fd);
  close(events);
  close(release);
  gone(pid);
}

static void stalled(void) {
  hold_output = 1;
  launch("stalled writer");
  size_t filled = fill_output();
  send_line(PING("9") "\n");
  REQUIRE(ready(err_fd, POLLIN, 7000));
  repeated('#', filled);
  finish(2, "mcp: output failed\n");
}
#endif
