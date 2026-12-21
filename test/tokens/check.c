/* Offline S19 comparison. Run from the repository root under the serial meter. */
#define _DARWIN_C_SOURCE
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIR "test/tokens/"
#define MANIFEST DIR "counts.tsv"
#define REPORT "docs/TOKEN-BASELINE.md"
#define MODEL "claude-sonnet-5-5"
#define VERSION "2026-10-21"
#define PROTOCOL "POST /v1/messages/count_tokens\t" VERSION "\t" MODEL "\n"
#define BEGIN "<!-- s19 results begin -->\n"
#define END "<!-- s19 results end -->\n"

enum { DECAY, ONEUSE, TASKS };
enum { BARTER, PYTHON, RUST, LANGS };
enum { SOURCE = 8192, BODY = 2 * SOURCE + 128, TEXT = 32768 };

static const char *const task[TASKS] = {"decay", "oneuse"};
static const char *const ext[LANGS] = {"lang", "py", "rs"};

/* No parameters, calculation or expected output travel on guest stdin. */
static const char *const names[TASKS] = {
  "before\natStart\ninside\natEnd\nafter\n",
  "firstCast\nreuseCast\notherCast\nrepeatCast\nfreshPoll\nduplicate\nsplitVote\n"
};

/* Written from the task tables, independently of all three evaluators. */
static const char *const expected[TASKS] = {
  "pair (htSucc htZero) (pair (inl unit) (inr unit))\n"
  "pair (htSucc htZero) (pair (inr unit) (inr unit))\n"
  "pair (htSucc (htSucc htZero)) (pair (inl unit) (inr unit))\n"
  "pair (htSucc (htSucc (htSucc htZero))) (pair (inr unit) (inl unit))\n"
  "pair (htSucc (htSucc (htSucc htZero))) (pair (inl unit) (inr unit))\n",
  "pair (inl unit) (pair (szS sz0) sz0)\n"
  "pair (inr unit) (pair (szS sz0) sz0)\n"
  "pair (inl unit) (pair (szS (szS sz0)) sz0)\n"
  "pair (inr unit) (pair (szS (szS sz0)) sz0)\n"
  "pair (inl unit) (pair sz0 (szS sz0))\n"
  "pair (inr unit) (pair sz0 (szS sz0))\n"
  "pair (inl unit) (pair (szS sz0) (szS sz0))\n"
};

static void fail(const char *what, const char *where) {
  fprintf(stderr, "FAIL tokens: %s: %s\n", where, what);
  exit(1);
}

static void format(char *out, size_t cap, const char *fmt, ...) {
  va_list args;
  int n;
  va_start(args, fmt);
  n = vsnprintf(out, cap, fmt, args);
  va_end(args);
  if (n < 0 || (size_t)n >= cap) fail("text too long", fmt);
}

static void read_text(FILE *f, const char *name, char *buf, size_t cap) {
  size_t n = fread(buf, 1, cap, f);
  if (ferror(f) || n == cap || memchr(buf, 0, n) || fclose(f))
    fail("unreadable, oversized or contains NUL", name);
  buf[n] = 0;
}

static void load(const char *name, char *buf, size_t cap) {
  FILE *f = fopen(name, "rb");
  if (!f) fail(strerror(errno), name);
  read_text(f, name, buf, cap);
}

/* Separate regular files avoid pipe deadlocks. Never strip a trailing byte. */
static void run(const char *name, const char *input, char *buf, size_t cap, char **argv) {
  FILE *in = tmpfile(), *out = tmpfile(), *err = tmpfile();
  char diagnostics[TEXT];
  int status;
  pid_t pid;
  if (!in || !out || !err || fputs(input, in) == EOF || fseek(in, 0, SEEK_SET))
    fail("cannot prepare streams", name);
  pid = fork();
  if (pid < 0) fail(strerror(errno), name);
  if (pid == 0) {
    int fds[3] = {fileno(in), fileno(out), fileno(err)};
    int i;
    for (i = 0; i < 3; i++) {
      if (fds[i] <= 2) {
        fds[i] = fcntl(fds[i], F_DUPFD, 3);
        if (fds[i] < 0) _exit(126);
      }
    }
    for (i = 0; i < 3; i++) {
      if (dup2(fds[i], i) < 0) _exit(126);
    }
    for (i = 0; i < 3; i++) close(fds[i]);
    execvp(argv[0], argv);
    _exit(127);
  }
  while (waitpid(pid, &status, 0) < 0)
    if (errno != EINTR) fail("waitpid failed", name);
  if (fclose(in) || fseek(out, 0, SEEK_SET) || fseek(err, 0, SEEK_SET))
    fail("stream error", name);
  read_text(err, name, diagnostics, sizeof diagnostics);
  read_text(out, name, buf, cap);
  if (*diagnostics || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    fprintf(stderr, "%s %s returned %d\n", argv[0], argv[1] ? argv[1] : "",
            WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    if (*diagnostics) fprintf(stderr, "%.512s\n", diagnostics);
    if (!strcmp(argv[0], "build/langc") && !strcmp(argv[1], "check"))
      fprintf(stderr, "%.1024s\n", buf);
    fail("diagnostics or unsuccessful exit", name);
  }
}

static void expect(const char *name, const char *input, const char *want, char **argv) {
  char actual[TEXT];
  run(name, input, actual, sizeof actual, argv);
  if (strcmp(actual, want)) {
    size_t i = 0;
    while (actual[i] == want[i]) i++;
    fprintf(stderr, "%s %s first difference at byte %zu, got 0x%02x, expected 0x%02x\n",
            argv[0], argv[1] ? argv[1] : "", i, (unsigned char)actual[i], (unsigned char)want[i]);
    fail("stdout mismatch", name);
  }
}

typedef struct {
  char path[64], source[SOURCE], request[BODY], sha[65], body_sha[65];
  unsigned long long tokens;
} Program;

static Program programs[TASKS][LANGS];
static char work[PATH_MAX], executable[PATH_MAX];

static void cleanup(void) {
  if (executable[0]) unlink(executable);
  if (work[0]) rmdir(work);
}

static void compare_rust(void) {
  const char *tmp = getenv("TMPDIR");
  int t;
  format(work, sizeof work, "%s/barter-tokens.XXXXXX", tmp && *tmp ? tmp : "/tmp");
  if (!mkdtemp(work)) fail(strerror(errno), work);
  if (atexit(cleanup)) fail("cannot register cleanup", work);
  format(executable, sizeof executable, "%s/program", work);
  for (t = 0; t < TASKS; t++) {
    char *rs = programs[t][RUST].path;
    expect(rs, "", "", (char *[]){"rustc", "--edition=2021", "-Dwarnings", rs,
                                    "-o", executable, NULL});
    expect(rs, "", expected[t], (char *[]){executable, NULL});
    if (unlink(executable)) fail(strerror(errno), executable);
  }
}

static void compare_python(void) {
  int t;
  for (t = 0; t < TASKS; t++) {
    char *py = programs[t][PYTHON].path;
    expect(py, "", expected[t], (char *[]){"python3", "-I", "-B", "-S", py, NULL});
  }
}

static void compare_guests(void) {
  int t;
  for (t = 0; t < TASKS; t++) {
    char *lang = programs[t][BARTER].path;
    char json[256];
    int defs = 0;
    const char *p;
    for (p = programs[t][BARTER].source; *p; p++)
      if ((p == programs[t][BARTER].source || p[-1] == '\n') && !strncmp(p, "def ", 4)) defs++;
    format(json, sizeof json,
           "{\"diagnostics\":[],\"progress\":{\"parsed\":%d,\"typed\":%d,"
           "\"laws_discharged\":0,\"laws_total\":0}}\n", defs, defs);
    expect(lang, "", "", (char *[]){"build/langc", "fmt", "--check", lang, NULL});
    expect(lang, "", json, (char *[]){"build/langc", "check", "--json", lang, NULL});
    expect(lang, names[t], expected[t], (char *[]){"build/langc", "eval", lang, "-", NULL});
  }
}

static void digest(const char *text, char hash[65]) {
  char line[128];
  run("SHA-256", text, line, sizeof line, (char *[]){"shasum", "-a", "256", NULL});
  if (strspn(line, "0123456789abcdef") != 64 || strcmp(line + 64, "  -\n"))
    fail("unexpected digest format", "shasum");
  memcpy(hash, line, 64);
  hash[64] = 0;
}

/* The six canonical sources use printable ASCII and LF, a subset of UTF-8.
   BODY allows two bytes per source byte plus the fixed JSON wrapper. */
static void prepare(int t, int l) {
  Program *p = &programs[t][l];
  const char *s;
  char *out;
  format(p->path, sizeof p->path, DIR "%s.%s", task[t], ext[l]);
  load(p->path, p->source, sizeof p->source);
  if (!*p->source || p->source[strlen(p->source) - 1] != '\n')
    fail("empty source or missing final LF", p->path);
  strcpy(p->request, "{\"model\":\"" MODEL "\",\"messages\":[{\"role\":\"user\",\"content\":\"");
  out = p->request + strlen(p->request);
  for (s = p->source; *s; s++) {
    if (*s == '\n') {
      *out++ = '\\';
      *out++ = 'n';
    } else {
      if (*s < ' ' || *s > '~') fail("outside the source alphabet", p->path);
      if (*s == '"' || *s == '\\') *out++ = '\\';
      *out++ = *s;
    }
  }
  strcpy(out, "\"}]}");
  digest(p->source, p->sha);
  digest(p->request, p->body_sha);
}

static void unchanged(void) {
  int t, l;
  for (t = 0; t < TASKS; t++) {
    for (l = 0; l < LANGS; l++) {
      const Program *p = &programs[t][l];
      char now[SOURCE];
      if (!p->path[0]) continue;
      load(p->path, now, sizeof now);
      if (strcmp(now, p->source)) fail("changed during run", p->path);
    }
  }
}

#define COLUMNS "file\tsource_sha256\trequest_sha256\tinput_tokens\n"
#define PENDING "pending"
static char date[11] = PENDING;

static void template(FILE *out) {
  int t, l;
  fputs(PROTOCOL "UTC\t" PENDING "\n" COLUMNS, out);
  for (t = 0; t < TASKS; t++) {
    for (l = 0; l < LANGS; l++) {
      const Program *p = &programs[t][l];
      fprintf(out, "%s\t%s\t%s\t" PENDING "\n", p->path, p->sha, p->body_sha);
    }
  }
}

static int valid_date(const char *s) {
  static const int days[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  int y, m, d, leap;
  if (strlen(s) != 10 || s[4] != '-' || s[7] != '-' ||
      strspn(s, "0123456789") != 4 || strspn(s + 5, "0123456789") != 2 ||
      strspn(s + 8, "0123456789") != 2) return 0;
  y = atoi(s);
  m = atoi(s + 5);
  d = atoi(s + 8);
  leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
  return y >= 2026 && m >= 1 && m <= 12 && d >= 1 && d <= days[m] + (m == 2 && leap);
}

static const char *take(const char *s, const char *want, const char *name) {
  size_t n = strlen(want);
  if (strncmp(s, want, n)) fail("stale or malformed count record", name);
  return s + n;
}

/* Accept one strict, ordered run: no mixed pending rows, extra fields or
   reusing a result under a different model, filename, body or source. */
static void read_counts(const char *path) {
  char text[TEXT], prefix[256];
  const char *s;
  size_t n;
  int t, l, pending;
  load(path, text, sizeof text);
  s = take(text, PROTOCOL "UTC\t", path);
  n = strcspn(s, "\n");
  if (n >= sizeof date) fail("invalid UTC date", path);
  memcpy(date, s, n);
  date[n] = 0;
  pending = !strcmp(date, PENDING);
  if (!pending && !valid_date(date)) fail("invalid UTC date", path);
  s = take(s + n, "\n" COLUMNS, path);
  for (t = 0; t < TASKS; t++) {
    for (l = 0; l < LANGS; l++) {
      Program *p = &programs[t][l];
      format(prefix, sizeof prefix, "%s\t%s\t%s\t", p->path, p->sha, p->body_sha);
      s = take(s, prefix, p->path);
      if (pending) {
        s = take(s, PENDING "\n", p->path);
      } else {
        n = strspn(s, "0123456789");
        if (n == 0 || n > 9 || *s == '0' || s[n] != '\n')
          fail("invalid input_tokens", p->path);
        p->tokens = strtoull(s, NULL, 10);
        s += n + 1;
      }
    }
  }
  if (*s) fail("extra count data", path);
}

static void row(FILE *out, const char *label, const unsigned long long v[LANGS]) {
  int l;
  fprintf(out, "| %s |", label);
  if (!v[BARTER]) {
    fputs(" pending | pending | pending | pending | pending |\n", out);
    return;
  }
  for (l = 0; l < LANGS; l++) fprintf(out, " %llu |", v[l]);
  for (l = PYTHON; l <= RUST; l++) {
    unsigned long long r = (100 * v[l] + v[BARTER] / 2) / v[BARTER];
    fprintf(out, " %llu.%02llu |", r / 100, r % 100);
  }
  fputc('\n', out);
}

static void table(FILE *out) {
  unsigned long long total[LANGS] = {0}, v[LANGS];
  int t, l;
  fputs(BEGIN "Raw `input_tokens` for `" MODEL "` using API version `" VERSION "`. ", out);
  if (!strcmp(date, PENDING))
    fputs("All six measurements are pending. Q-S0-30 (a) remains open.\n\n", out);
  else
    fprintf(out, "Counted %s UTC.\n\n", date);
  fputs("| Task | Barter | Python | Rust | Python/Barter | Rust/Barter |\n"
        "| --- | ---: | ---: | ---: | ---: | ---: |\n", out);
  for (t = 0; t < TASKS; t++) {
    for (l = 0; l < LANGS; l++) {
      v[l] = programs[t][l].tokens;
      total[l] += v[l];
    }
    row(out, task[t], v);
  }
  row(out, "Total", total);
  fputs(END, out);
}

static void check_report(void) {
  char doc[TEXT], block[TEXT];
  const char *s, *e;
  FILE *f = tmpfile();
  if (!f) fail(strerror(errno), REPORT);
  table(f);
  if (ferror(f) || fseek(f, 0, SEEK_SET)) fail("cannot render table", REPORT);
  read_text(f, REPORT, block, sizeof block);
  load(REPORT, doc, sizeof doc);
  s = strstr(doc, BEGIN);
  e = strstr(doc, END);
  if (!s || !e || (s != doc && s[-1] != '\n') || strstr(s + 1, BEGIN) ||
      strstr(e + 1, END) || strncmp(s, block, strlen(block)))
    fail("stale or malformed results table", REPORT);
}

static FILE *create(const char *dir, const char *name) {
  char path[PATH_MAX];
  FILE *out;
  format(path, sizeof path, "%s/%s", dir, name);
  out = fopen(path, "wb");
  if (!out) fail(strerror(errno), path);
  return out;
}

static void export_requests(const char *dir) {
  char clean[PATH_MAX], name[64], parent[PATH_MAX], resolved[PATH_MAX], root[PATH_MAX];
  size_t len, n;
  FILE *out;
  int t, l;
  if (*dir != '/') fail("use an absolute path to a new directory outside the repo", dir);
  format(clean, sizeof clean, "%s", dir);
  len = strlen(clean);
  while (len > 1 && clean[len - 1] == '/') clean[--len] = 0;
  if (len == 1) fail("use an absolute path to a new directory outside the repo", dir);
  format(parent, sizeof parent, "%s", clean);
  strrchr(parent, '/')[1] = 0;
  if (!realpath(parent, resolved) || !getcwd(root, sizeof root)) fail(strerror(errno), dir);
  n = strlen(root);
  if (!strncmp(resolved, root, n) && (resolved[n] == 0 || resolved[n] == '/'))
    fail("keep request bodies outside the repository", dir);
  if (mkdir(clean, 0700)) fail(strerror(errno), clean);
  for (t = 0; t < TASKS; t++) {
    for (l = 0; l < LANGS; l++) {
      format(name, sizeof name, "%s.%s.json", task[t], ext[l]);
      out = create(clean, name);
      if (fputs(programs[t][l].request, out) == EOF || fclose(out)) fail("write failed", name);
    }
  }
  out = create(clean, "counts.tsv");
  template(out);
  if (ferror(out) || fclose(out)) fail("write failed", clean);
}

/* A diagnostic for one runtime. It has no path to a table or request export. */
static int outputs(const char *language) {
  static const char *const languages[LANGS] = {"barter", "python", "rust"};
  static void (*const compare[LANGS])(void) = {compare_guests, compare_python, compare_rust};
  int t, l;
  for (l = 0; l < LANGS; l++)
    if (!strcmp(language, languages[l])) break;
  if (l == LANGS) fail("expected barter, python or rust", language);
  for (t = 0; t < TASKS; t++) prepare(t, l);
  compare[l]();
  unchanged();
  for (t = 0; t < TASKS; t++) {
    const Program *p = &programs[t][l];
    printf("%s  %s\n", p->sha, p->path);
  }
  if (ferror(stdout) || fflush(stdout)) fail("write failed", "stdout");
  return 0;
}

int main(int argc, char **argv) {
  int t, l;
  int init = argc == 2 && !strcmp(argv[1], "--template");
  int render = argc == 3 && !strcmp(argv[1], "--table");
  int export = argc == 3 && !strcmp(argv[1], "--requests");
  if (argc == 3 && !strcmp(argv[1], "--outputs")) return outputs(argv[2]);
  if (argc != 1 && !init && !render && !export) {
    fputs("usage: tokencheck [--outputs LANGUAGE | --template | --table COUNTS | --requests NEW_DIR]\n", stderr);
    return 2;
  }
  for (t = 0; t < TASKS; t++)
    for (l = 0; l < LANGS; l++) prepare(t, l);
  if (!init) read_counts(render ? argv[2] : MANIFEST);
  if (!init && !render) check_report();
  compare_python();
  compare_rust();
  compare_guests();
  unchanged();
  if (init) template(stdout);
  else if (render) table(stdout);
  else {
    if (export) export_requests(argv[2]);
    printf("PASS tokens: 2 guests, 6 programs, 12 rows each language, hashes and table agree. "
           "Count date (UTC): %s\n", date);
  }
  if (ferror(stdout) || fflush(stdout)) fail("write failed", "stdout");
  return 0;
}
