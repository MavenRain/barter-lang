/* Serial gate for the single-line membertool interface. The normal gate
   supervises one fresh group at a time. In a bounded pass the external
   meter owns the group, captures both streams and reports its own status. */
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const char *id;
    unsigned seconds, mib;
    const char *expect;
} Row;

#define ROW(id, wall, mib, msg) { #id, wall, mib, "member " #id " " msg "\n" }
static const Row rows[] = {
    ROW(G01, 120, 2048, "unit 12/12"),
    ROW(G02, 900, 2048, "n=2 pf=0 clear=1 signed=2 settle=na"),
    ROW(G03, 1200, 3072, "n=3 pf=0 clear=1 signed=3 settle=na"),
    ROW(G04, 1800, 3584, "n=4 pf=0 clear=1 signed=4 settle=na"),
    ROW(G05, 2400, 3072, "n=3 pf=1 clear=1 signed=3 settle=filled"),
    ROW(G06, 900, 2048, "n=2 pf=0 clear=0 signed=2 settle=na"),
    ROW(G07, 30, 1536, "lost_link refused 4"),
    ROW(G08, 30, 1536, "late_message read 5"),
    ROW(G09, 30, 1536, "bad_message session 6"),
    ROW(G10, 30, 1536, "bad_message truncated 6"),
    ROW(G11, 900, 2048, "guest_reject badShare 1 tag=1"),
    ROW(G12, 30, 1536, "interrupted term 143"),
    ROW(V01, 120, 2048, "public verified"),
    ROW(V02, 120, 2048, "public rejected"),
    ROW(V03, 120, 2048, "public isolated")
};
#undef ROW

typedef struct {
    char dir[1024], wrk[1024], online[1024], fill[1024], t1[1024], capture[1024];
    char *meter, *logs, *prefix;
    int verified;
} Gate;

static volatile sig_atomic_t stopped;
static void stop(int sig) { stopped = sig; }

static int path(char *out, const char *dir, const char *name, const char *suffix) {
    int n = snprintf(out, 1024, "%s/%s%s", dir, name, suffix);
    return n > 0 && n < 1024;
}

static int absent(const char *name) {
    struct stat st;
    return lstat(name, &st) < 0 && errno == ENOENT;
}

/* Do not copy bytes from a record to supply the independent inputs.
   V01 checks the contents and re-evaluates the claim. */
static int captured(const char *dir) {
    static const char *const files[] = { "context", "members", "record" };
    static const off_t lengths[] = { 240, 192, 1136 };
    struct stat st;
    char file[1024];
    if (lstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0700) return 0;
    for (int i = 0; i < 3; ++i) {
        if (!path(file, dir, files[i], "") || lstat(file, &st) ||
            !S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
            (st.st_mode & 0777) != 0600 || st.st_size != lengths[i]) return 0;
    }
    return 1;
}

static int exact(const char *file, const char *expected) {
    unsigned char data[128];
    struct stat st;
    size_t n = strlen(expected);
    if (n >= sizeof data || lstat(file, &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink != 1 || st.st_size != (off_t)n) return 0;
    FILE *f = fopen(file, "rb");
    if (!f) return 0;
    int ok = fread(data, 1, n + 1, f) == n && feof(f) && !ferror(f) &&
             !memcmp(data, expected, n);
    return !fclose(f) && ok;
}

static double now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) { stopped = 1; return 0; }
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* The meter reaps and checks its own group. Never put a group inside it. */
static int finish(pid_t child, double deadline, int metered) {
    int status, cancelled = 0;
    const struct timespec delay = { 0, 10000000 };
    for (;;) {
        pid_t p = waitpid(child, &status, WNOHANG);
        if (p == child) break;
        if (p < 0 && errno != EINTR) return -1;
        if (!cancelled && (stopped || (!metered && now() >= deadline))) {
            if (metered) kill(child, SIGTERM);
            else { kill(child, SIGKILL); kill(-child, SIGKILL); }
            cancelled = 1;
        }
        nanosleep(&delay, NULL);
    }
    if (!metered && (!kill(-child, 0) || errno != ESRCH)) {
        kill(-child, SIGKILL);
        return -1;
    }
    if (cancelled || stopped || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

static void launch(Gate *g, const Row *r, char *label, unsigned seconds,
                   const char *out, const char *err) {
    char wall[16], mib[16];
    char *cmd[13];
    int n = 0;
    if (!strcmp(r->id, "G05") && setenv("MEMBER_CAPTURE", g->capture, 1)) _exit(126);
    if (!strcmp(r->id, "V01") && g->verified && setenv("MEMBER_G05", g->capture, 1)) _exit(126);
    if (!strcmp(r->id, "V03") && setenv("MEMBER_T1", g->t1, 1)) _exit(126);
    if (g->meter) {
        snprintf(wall, sizeof wall, "%u", seconds);
        snprintf(mib, sizeof mib, "%u", r->mib);
        cmd[n++] = g->meter;
        cmd[n++] = wall;
        cmd[n++] = mib;
        cmd[n++] = label;
        /* The meter keeps its own receipt. Do not mix it into gate output. */
        if (!freopen("/dev/null", "w", stdout)) _exit(126);
    } else {
        if (setpgid(0, 0) || !freopen(out, "wx", stdout) ||
            !freopen(err, "wx", stderr)) _exit(126);
    }
    cmd[n++] = "build/membertool";
    if (!strcmp(r->id, "G01")) cmd[n++] = "unit";
    else {
        cmd[n++] = "live";
        cmd[n++] = (char *)r->id;
        cmd[n++] = "build/barterd";
        cmd[n++] = g->wrk;
        cmd[n++] = g->online;
        cmd[n++] = g->fill;
        cmd[n++] = "test/bristol";
    }
    cmd[n] = NULL;
    long max = sysconf(_SC_OPEN_MAX);
    if (max < 3 || max > 1048576) _exit(126);
    for (int fd = 3; fd < max; ++fd) close(fd);
    execv(cmd[0], cmd);
    _exit(126);
}

/* Return -1 on loss of supervision. A row failure counts once, even
   when more than one of the exit, stdout and stderr checks fails. */
static int run(Gate *g, const Row *r) {
    char label[96], out[1024], err[1024];
    int save = !strcmp(r->id, "G05"), readback = !strcmp(r->id, "V01");
    double start = now();
    if (readback && g->verified && !captured(g->capture)) g->verified = 0;
    for (int attempt = 1; attempt <= 3; ++attempt) {
        int n = snprintf(label, sizeof label, "%s-%s-%d", g->prefix, r->id, attempt);
        if (n < 1 || (size_t)n >= sizeof label ||
            !path(out, g->logs, label, ".out") || !path(err, g->logs, label, ".err") ||
            !absent(out) || !absent(err)) return -1;
        if (save && (!path(g->capture, g->dir, label, "") || !absent(g->capture))) return 0;
        double elapsed = now() - start;
        if (stopped || elapsed < 0 || elapsed >= r->seconds) return -1;
        unsigned seconds = r->seconds - (unsigned)elapsed;
        pid_t child = fork();
        if (child < 0) return -1;
        if (!child) launch(g, r, label, seconds, out, err);
        int rc = finish(child, start + r->seconds, g->meter != NULL);
        if (rc < 0 || rc >= 125 || now() - start >= r->seconds || stopped) return -1;
        /* Only memberlive's observed bind collision can request a new
           launch. Never retry a protocol result or a stream mismatch. */
        if (rc == 75 && r->id[0] == 'G' && strcmp(r->id, "G01") &&
            exact(out, "") && exact(err, "")) continue;
        int ok = rc == 0 && exact(out, r->expect) && exact(err, "");
        if (save) ok = g->verified = ok && captured(g->capture);
        return ok && (!readback || g->verified);
    }
    return 0;
}

int main(int argc, char **argv) {
    Gate g = {0};
    struct sigaction sa = {0};
    int failed = 0;
    sa.sa_handler = stop;
    umask(077);
    if ((argc != 2 && argc != 5) || !*argv[1] ||
        sigemptyset(&sa.sa_mask) || sigaction(SIGINT, &sa, NULL) ||
        sigaction(SIGTERM, &sa, NULL) || sigaction(SIGHUP, &sa, NULL) ||
        sigaction(SIGPIPE, &sa, NULL) ||
        unsetenv("MEMBER_G05") || unsetenv("MEMBER_CAPTURE") || unsetenv("MEMBER_T1") ||
        !path(g.wrk, argv[1], "wrk.wasm", "") || !path(g.online, argv[1], "wrkon.wasm", "") ||
        !path(g.fill, argv[1], "wrkfill.wasm", "") || !path(g.t1, argv[1], "t1.wasm", "") ||
        !path(g.dir, argv[1], "member.XXXXXX", "") || !mkdtemp(g.dir)) return 125;
    g.logs = g.dir;
    g.prefix = "row";
    if (argc == 5) {
        g.meter = argv[2];
        g.logs = argv[3];
        g.prefix = argv[4];
        if (!*g.meter || !*g.logs || !*g.prefix || strchr(g.prefix, '/')) return 125;
    }
    double start = now();
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
        int result = run(&g, rows + i);
        if (result < 0 || stopped || now() - start >= 9000) {
            fprintf(stderr, "incomplete member %s\n", rows[i].id);
            return 125;
        }
        if (result) fputs(rows[i].expect, stdout);
        else { ++failed; printf("FAIL member %s\n", rows[i].id); }
        if (fflush(stdout) || ferror(stdout)) return 125;
    }
    return failed;
}
