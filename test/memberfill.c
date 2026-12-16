/* Serial D-3 gate. Each child stays in the caller's supervised group.
   Use the gate's modules, keep the reference program separate, and check
   status and both streams before accepting any row. */
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PATH_CAP = 1024, TEXT_CAP = 8192 };
static char scratch[PATH_CAP];

static int path(char *buf, const char *base, const char *leaf) {
    int n = snprintf(buf, PATH_CAP, "%s/%s", base, leaf);
    return n > 0 && n < PATH_CAP;
}

static int identical(const char *a, const char *b) {
    FILE *x = fopen(a, "rb"), *y = fopen(b, "rb");
    int ok = 0;
    if (x && y) {
        unsigned char bx[8192], by[8192];
        size_t n;
        do {
            n = fread(bx, 1, sizeof bx, x);
            if (fread(by, 1, sizeof by, y) != n || memcmp(bx, by, n)) break;
            if (n < sizeof bx) ok = feof(x) && feof(y) && !ferror(x) && !ferror(y);
        } while (n == sizeof bx);
    }
    if (x && fclose(x)) ok = 0;
    if (y && fclose(y)) ok = 0;
    return ok;
}

static int text(const char *name, char *buf) {
    FILE *f = fopen(name, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, TEXT_CAP, f);
    int ok = n < TEXT_CAP && feof(f) && !ferror(f) && !memchr(buf, 0, n);
    if (ok) buf[n] = 0;
    return !fclose(f) && ok;
}

static int exact(const char *name, const char *want) {
    char buf[TEXT_CAP];
    return text(name, buf) && !strcmp(buf, want);
}

static int prepare(char *name, const char *leaf, const char *source,
                   const char *replace, const char *tail) {
    const char *p = replace ? strstr(source, replace) : NULL;
    if (replace && (!p || strstr(p + strlen(replace), replace))) return 0;
    if (!path(name, scratch, leaf)) return 0;
    FILE *out = fopen(name, "wx");
    if (!out) return 0;
    int ok = p ? fprintf(out, "%.*sfeZero%s", (int)(p - source), source,
                         p + strlen(replace)) >= 0
               : fprintf(out, "%s%s", source, tail) >= 0;
    return !fclose(out) && ok;
}

static int run(const char *id, const char *want, const char *err, char *const argv[]) {
    char outpath[PATH_CAP], errpath[PATH_CAP], leaf[64];
    int n = snprintf(leaf, sizeof leaf, "%s.err", id);
    if (n < 0 || (size_t)n >= sizeof leaf || !path(outpath, scratch, id) ||
        !path(errpath, scratch, leaf)) return 0;
    pid_t pid = fork();
    if (!pid) {
        int out = open(outpath, O_CREAT | O_EXCL | O_WRONLY, 0600);
        int diag = open(errpath, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (out < 3 || diag < 3 || dup2(out, 1) < 0 || dup2(diag, 2) < 0 ||
            close(out) || close(diag) || setenv("MallocMediumZone", "0", 1)) _exit(126);
        execvp(argv[0], argv);
        _exit(127);
    }
    if (pid < 0) return 0;
    int status = 0;
    pid_t w;
    do { w = waitpid(pid, &status, 0); } while (w < 0 && errno == EINTR);
    if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        !exact(outpath, want) || !exact(errpath, err)) {
        fprintf(stderr, "fill parity failed: %s\n", id);
        return 0;
    }
    return 1;
}

#define ROW(id, out, err, ...) \
    do { if (!run(id, out, err, (char *[]){__VA_ARGS__, NULL})) return 1; } while (0)
#define KIT "build/langc", "--kit"
#define SIGNER "domain/wrkfill.lang"
#define CHECKED(n) "{\"diagnostics\":[],\"progress\":{\"parsed\":" #n ",\"typed\":" #n \
    ",\"laws_discharged\":0,\"laws_total\":0}}\n"

int main(int argc, char **argv) {
    char online[PATH_CAP], fill[PATH_CAP], repeat[PATH_CAP], boundary[PATH_CAP];
    char combined[PATH_CAP], key[PATH_CAP], nonce[PATH_CAP];
    char source[TEXT_CAP], tests[TEXT_CAP], oracle[TEXT_CAP];
    const char *reject = "2 1\n2 1\n2 1\n2 1\n2 1\n2 1\n2 1\n";
    struct stat st;
    umask(077);
    if (argc != 2 || lstat(argv[1], &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077) ||
        !path(online, argv[1], "wrkon.wasm") || !path(fill, argv[1], "wrkfill.wasm") ||
        !identical(online, "build/wrkon.wasm") || !identical(fill, "build/wrkfill.wasm")) {
        fputs("fill parity failed: modules\n", stderr);
        return 1;
    }
    if (!path(scratch, argv[1], "fill.XXXXXX") || !mkdtemp(scratch) ||
        !path(repeat, scratch, "repeat.wasm") || !path(boundary, scratch, "boundary.wasm") ||
        !text(SIGNER, source) || !text("test/wrkfill/checks.lang", tests) ||
        !text("test/wrkfill/signatures.expected", oracle) ||
        !prepare(combined, "checked.lang", source, NULL, tests) ||
        !prepare(key, "zero-key.lang", source, "(atSk sd)", NULL) ||
        !prepare(nonce, "zero-nonce.lang", source, "(kcModR (kcHash64 sk m))", NULL)) {
        fputs("fill parity failed: inputs\n", stderr);
        return 1;
    }
    ROW("check", CHECKED(1), "", KIT, "check", "--json", SIGNER);
    ROW("guest-check", CHECKED(4), "", KIT, "check", "--json", combined);
    ROW("abi", "wkFillCert slot 65545 out 1 err 1 wide 524552 65537\n", "", KIT, "abi", SIGNER);
    ROW("build", "", "", KIT, "build", SIGNER, "-o", repeat);
    if (!identical(repeat, fill)) {
        fputs("fill parity failed: repeat build\n", stderr);
        return 1;
    }
    ROW("validate", "", "", "wasm-validate", fill);
    ROW("notrap", "", "", "build/notraptool", fill);
    ROW("shape", "ok funcs=18 exports=2 globals=1 pages=65 max_ctrl=33\n", "",
        "build/barterd", "check", fill);
    ROW("oracle", oracle, "reference equation passed, 4 legacy rows matched, "
        "5 signatures and 2 invalid lengths\n", "build/filloracle");
    ROW("eval", oracle, "", "build/fillvectors", "eval", SIGNER);
    ROW("node", oracle, "", "build/fillvectors", "node", fill);
    ROW("interp", oracle, "", "build/fillvectors", "interp", fill);
    ROW("guest", "0 1\n0 1\n0 1\n0 1\n", "", "build/fillvectors", "guest", combined);
    ROW("zero-key", reject, "", "build/fillvectors", "eval", key);
    ROW("zero-nonce", reject, "", "build/fillvectors", "eval", nonce);

    ROW("boundary", "", "", KIT, "build", "test/wrkfill/boundary.lang", "-o", boundary);
    ROW("old", "pass old\n", "", "build/fillsettle", "old", online, fill, boundary, "--summary");
    ROW("cases", "pass cases\n", "", "build/fillsettle", "cases", online, fill, boundary, "--summary");
    ROW("zero", "pass zero\n", "", "build/fillsettle", "zero", online, fill, boundary, "--summary");
    ROW("fresh", "fresh bit=1 3/3 workers verified status=0 value=1 distinct public keys\n"
        "fresh bit=0 3/3 workers verified status=2 value=5 distinct public keys\n"
        "two independent fresh committees, no repeated public key\n", "",
        "build/fillsettle", "fresh", online, fill, boundary, "--summary");
    return 0;
}
