/* Source boundary for gate and review. This executable is never linked
   into the host, the member tools or the standalone guest oracle. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* The eighth path owns the member test helpers, headers and fixtures.
   Also inspect shared definitions and the fill parity driver. */
static const char *const roots[] = {
    "src/barterd", "test/barterdtool.c", "test/wrktool.c",
    "test/wrkparamtool.c", "test/pricetool.c", "test/reporttool.c",
    "test/barterd", "test/membertool.c"
};
static const char *const lists[] = {
    "BARTERD_SRC", "BARTERD_TOOL", "BARTERD_HDR", "BARTERD_MEMBER",
    "WRK_TOOL", "WRK_PARAM_TOOL", "PRICE_TOOL", "REPORT_TOOL",
    "MEMBER_SRC", "MEMBER_TOOL", "MEMBER_LIVE", "MEMBER_HDR"
};

static int error_at(const char *file, unsigned line, const char *reason, const char *text) {
    fprintf(stderr, "%s:%u: %s %.200s\n", file, line, reason, text);
    return 0;
}

static int starts(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static int host_list(const char *s) {
    return starts(s, "BARTERD_") || starts(s, "WRK_") || starts(s, "PRICE_") ||
           starts(s, "REPORT_") || starts(s, "MEMBER_");
}

static int check_line(const char *path, unsigned n, char *s) {
    static const char *const banned[] = {
        "crypto/", "keccak", "poseidon", "bn254", "schnorr", "honk", "pairing", "u256",
        "sha256", "sha-256", "sha_256", "shasum", "commoncrypto", "openssl/", "evp_digest"
    };
    char *p;
    if (!strcmp(path, "Makefile")) {
        while (isspace((unsigned char)*s)) s++;
        if (host_list(s) && strchr(s, '=') &&
            (strstr(s, "src/front") || strstr(s, "src/crypto")))
            return error_at(path, n, "forbidden source in", s);
        return 1;
    }
    for (p = s; *p; p++) *p = (char)tolower((unsigned char)*p);
    for (size_t i = 0; i < COUNT(banned); i++)
        if (strstr(s, banned[i])) return error_at(path, n, "forbidden reference", banned[i]);
    p = strchr(s, '#');
    if (p && strstr(p, "include")) {
        for (const char *q = p; (q = strstr(q, "front/")) != NULL; q++)
            if (q[-1] == '"' || q[-1] == '<' || q[-1] == '/')
                return error_at(path, n, "forbidden include", p);
    }
    return 1;
}

/* Read every byte, including ignored and hidden files. Join continued
   directives and refuse overlong lines, embedded NULs and read errors. */
static int scan(const char *path) {
    static char line[65536];
    FILE *f = fopen(path, "rb");
    if (!f) return error_at(path, 0, "open failed", strerror(errno));
    int c, ok = 1;
    unsigned n = 1, first = 1;
    size_t used = 0;
    while ((c = fgetc(f)) != EOF) {
        if (c == 0 || c > 127 || used == sizeof line - 1) {
            ok = error_at(path, n, "invalid ASCII text or oversized line", "");
            break;
        }
        if (c != '\n') {
            line[used++] = (char)c;
            continue;
        }
        n++;
        if (used && line[used - 1] == '\r') used--;
        if (used && line[used - 1] == '\\') { used--; continue; }
        line[used] = 0;
        ok = check_line(path, first, line);
        if (!ok) break;
        first = n;
        used = 0;
    }
    if (ok && used) {
        line[used] = 0;
        ok = check_line(path, first, line);
    }
    if (ferror(f)) ok = error_at(path, n, "read failed", strerror(errno));
    if (fclose(f)) ok = error_at(path, n, "close failed", strerror(errno));
    return ok;
}

static int walk(const char *path, int members, unsigned depth) {
    struct stat st;
    if (lstat(path, &st)) return error_at(path, 0, "stat failed", strerror(errno));
    if (S_ISREG(st.st_mode)) return scan(path);
    if (!S_ISDIR(st.st_mode) || depth > 32)
        return error_at(path, 0, "invalid source path", "");
    DIR *dir = opendir(path);
    if (!dir) return error_at(path, 0, "opendir failed", strerror(errno));
    int ok = 1;
    while (ok) {
        char next[4096];
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) {
            if (errno) ok = error_at(path, 0, "readdir failed", strerror(errno));
            break;
        }
        const char *name = e->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        if (members && (!starts(name, "member") || !strcmp(name, "membertool.c"))) continue;
        int len = snprintf(next, sizeof next, "%s/%s", path, name);
        if (len < 0 || (size_t)len >= sizeof next)
            ok = error_at(path, 0, "path too long", name);
        else ok = walk(next, 0, depth + 1);
    }
    if (closedir(dir)) ok = error_at(path, 0, "closedir failed", strerror(errno));
    return ok;
}

/* Only local C sources and headers that the scan covers may reach the
   host lists. In particular an alias cannot add an object or a library. */
static int allowed(const char *file) {
    struct stat st;
    if (lstat(file, &st) || !S_ISREG(st.st_mode)) return 0;
    if (!strcmp(file, "src/wasmop.h")) return 1;
    for (size_t i = 1; i < COUNT(roots); i++)
        if (!strcmp(file, roots[i])) return 1;
    const char *name;
    if (starts(file, "src/barterd/")) name = file + strlen("src/barterd/");
    else if (starts(file, "test/member")) name = file + strlen("test/");
    else return 0;
    const char *ext = strrchr(name, '.');
    return !strchr(name, '/') && ext && (!strcmp(ext, ".c") || !strcmp(ext, ".h"));
}

static int inventory(FILE *in) {
    char line[65536];
    int seen[COUNT(lists)] = {0};
    while (fgets(line, sizeof line, in)) {
        if (!strchr(line, '\n')) return error_at("Makefile", 0, "invalid list", line);
        char *key = strtok(line, " \t\n");
        if (!key || !host_list(key)) return error_at("Makefile", 0, "unexpected inventory", line);
        for (size_t i = 0; i < COUNT(lists); i++)
            if (!strcmp(key, lists[i])) seen[i]++;
        char *file = strtok(NULL, " \t\n");
        if (!file) return error_at("Makefile", 0, "empty list", key);
        do {
            if (!allowed(file)) return error_at("Makefile", 0, key, file);
        } while ((file = strtok(NULL, " \t\n")) != NULL);
    }
    if (ferror(in)) return error_at("Makefile", 0, "inventory read failed", "");
    for (size_t i = 0; i < COUNT(lists); i++)
        if (seen[i] != 1) return error_at("Makefile", 0, "missing or duplicate list", lists[i]);
    return 1;
}

static int expanded(void) {
    int fd[2], status;
    if (pipe(fd)) return error_at("Makefile", 0, "pipe failed", strerror(errno));
    pid_t child = fork();
    if (child == 0) {
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) < 0) _exit(126);
        close(fd[1]);
        execlp("make", "make", "-j", "1", "-s", "--no-print-directory",
               "host-inputs", (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    if (child < 0) { close(fd[0]); return error_at("Makefile", 0, "fork failed", ""); }
    FILE *in = fdopen(fd[0], "r");
    int ok = in && inventory(in);
    if (!in) close(fd[0]);
    else if (fclose(in)) ok = 0;
    pid_t done;
    do { done = waitpid(child, &status, 0); } while (done < 0 && errno == EINTR);
    if (done != child || !WIFEXITED(status) || WEXITSTATUS(status))
        return error_at("Makefile", 0, "host-inputs failed", "");
    return ok;
}

int main(void) {
    for (size_t i = 0; i < COUNT(roots); i++)
        if (!walk(roots[i], 0, 0)) return 1;
    if (!walk("test", 1, 0) || !walk("src/wasmop.h", 0, 0) ||
        !walk("test/wrkfill/vectors.c", 0, 0) || !scan("Makefile") || !expanded()) return 1;
    return 0;
}
