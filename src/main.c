/* The langc command line. SHARED by the tcc kits.
   Exit 0: ok. Exit 1: the program is refused. Exit 2: usage or IO. */
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "front/check.h"
#include "front/fmt.h"
#include "front/front.h"
#include "front/json.h"
#include "front/lower.h"
#include "front/noir.h"
#include "front/report.h"
#include "front/tfhe.h"
#include "front/bristol.h"
#include "target.h"

#define ARENA_LIMIT_BYTES ((size_t)5 << 30) /* 1 << 32 before S8c2 u6 (Q-S8c2-u6-7 (a)): the FA verifier row stopped at 4 GiB; 1 << 31 before S8c2 u4 (ruling A): the FA delta row (one feInv) stopped at 2 GB; 1 << 30 before S8c u3b (Q-S8c-12 (a)): the u3b domain load adds 65 MB to each row; fpPtGuest rows 5 and 6 take 1.11 GB */

typedef enum {
  CMD_CHECK,
  CMD_EVAL,
  CMD_IR,
  CMD_ABI,
  CMD_BUILD,
  CMD_REPORT,
  CMD_NOIR,
  CMD_TFHE,
  CMD_BRISTOL,
  CMD_FMT,
} Command;

typedef struct {
  Command command;
  const char *prog_path;
  const char *entry;
  char **args;
  int arg_count;
  const char *out_path;
  int runtime;
  int json;
  int fmt_check; /* fmt --check (S8, Q-S8-4 (a)) */
  unsigned tfhe_amt;
  unsigned tfhe_ht;
  unsigned bristol_amt;
  unsigned bristol_ht;
  CheckMode mode; /* orbit-lang S3: --kit selects the kit mode */
} Options;

static const struct {
  const char *word;
  Command command;
} COMMANDS[] = {
  {"check", CMD_CHECK},
  {"eval", CMD_EVAL},
  {"ir", CMD_IR},
  {"abi", CMD_ABI},
  {"build", CMD_BUILD},
  {"report", CMD_REPORT},
  {"noir", CMD_NOIR},
  {"tfhe", CMD_TFHE},
  {"bristol", CMD_BRISTOL},
  {"fmt", CMD_FMT},
};

static int usage(FILE *err) {
  fputs("usage: langc [--kit] check [--json] PROG\n"
        "       langc [--kit] eval PROG NAME [ARGS...] | -\n"
        "       langc [--kit] ir PROG\n"
        "       langc [--kit] abi PROG [--text]\n"
        "       langc [--kit] build PROG -o OUT [--runtime]\n"
        "       langc [--kit] report PROG\n"
        "       langc [--kit] noir PROG\n"
        "       langc [--kit] tfhe PROG [--amt A] [--ht H]\n"
        "       langc [--kit] bristol PROG [--amt A] [--ht H]\n"
        "       langc fmt [--check] PROG\n"
        "--kit: the kit mode, the trusted test scope of the kit gate\n", err);
  return 2;
}

static int find_command(const char *word, Command *out) {
  for (size_t i = 0; i < sizeof COMMANDS / sizeof COMMANDS[0]; i++) {
    if (strcmp(COMMANDS[i].word, word) == 0) {
      *out = COMMANDS[i].command;
      return 1;
    }
  }
  return 0;
}

static int parse_build_options(int argc, char **argv, Options *opt, Diag *diag) {
  for (int i = 3; i < argc; i++) {
    int is_out = strcmp(argv[i], "-o") == 0 && i + 1 < argc;
    int is_runtime = strcmp(argv[i], "--runtime") == 0;
    if (!is_out && !is_runtime) return diag_fail(diag, "USAGE", NULL, "unknown build argument '%s'", argv[i]);
    opt->out_path = is_out ? argv[i + 1] : opt->out_path;
    opt->runtime |= is_runtime;
    i += is_out;
  }
  return opt->out_path != NULL ? 1 : diag_fail(diag, "USAGE", NULL, "build needs -o OUT");
}

static int parse_u32_range(const char *text, unsigned min_v, unsigned max_v, unsigned *out) {
  unsigned v = 0u;
  const char *p = text;
  if (p == NULL || *p == '\0') return 0;
  for (; *p != '\0'; p++) {
    if (*p < '0' || *p > '9') return 0;
    v = v * 10u + (unsigned)(*p - '0');
    if (v > max_v) return 0;
  }
  if (v < min_v) return 0;
  *out = v;
  return 1;
}

static int parse_tfhe_options(int argc, char **argv, Options *opt, Diag *diag) {
  opt->tfhe_amt = TFHE_AMT_DEF;
  opt->tfhe_ht = TFHE_HT_DEF;
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--amt") == 0) {
      if (i + 1 >= argc) return diag_fail(diag, "USAGE", NULL, "--amt needs a bit width");
      if (!parse_u32_range(argv[++i], TFHE_AMT_MIN, TFHE_AMT_MAX, &opt->tfhe_amt))
        return diag_fail(diag, "USAGE", NULL, "--amt must be an integer in %u..%u", TFHE_AMT_MIN, TFHE_AMT_MAX);
    } else if (strcmp(argv[i], "--ht") == 0) {
      if (i + 1 >= argc) return diag_fail(diag, "USAGE", NULL, "--ht needs a bit width");
      if (!parse_u32_range(argv[++i], TFHE_HT_MIN, TFHE_HT_MAX, &opt->tfhe_ht))
        return diag_fail(diag, "USAGE", NULL, "--ht must be an integer in %u..%u", TFHE_HT_MIN, TFHE_HT_MAX);
    } else {
      return diag_fail(diag, "USAGE", NULL, "unknown tfhe argument '%s'", argv[i]);
    }
  }
  return 1;
}

static int parse_bristol_options(int argc, char **argv, Options *opt, Diag *diag) {
  opt->bristol_amt = BRISTOL_AMT_DEF;
  opt->bristol_ht = BRISTOL_HT_DEF;
  for (int i = 3; i < argc; i++) {
    if (strcmp(argv[i], "--amt") == 0) {
      if (i + 1 >= argc) return diag_fail(diag, "USAGE", NULL, "--amt needs a bit width");
      if (!parse_u32_range(argv[++i], BRISTOL_AMT_MIN, BRISTOL_AMT_MAX, &opt->bristol_amt))
        return diag_fail(diag, "USAGE", NULL, "--amt must be an integer in %u..%u", BRISTOL_AMT_MIN, BRISTOL_AMT_MAX);
    } else if (strcmp(argv[i], "--ht") == 0) {
      if (i + 1 >= argc) return diag_fail(diag, "USAGE", NULL, "--ht needs a bit width");
      if (!parse_u32_range(argv[++i], BRISTOL_HT_MIN, BRISTOL_HT_MAX, &opt->bristol_ht))
        return diag_fail(diag, "USAGE", NULL, "--ht must be an integer in %u..%u", BRISTOL_HT_MIN, BRISTOL_HT_MAX);
    } else {
      return diag_fail(diag, "USAGE", NULL, "unknown bristol argument '%s'", argv[i]);
    }
  }
  return 1;
}

static int parse_options(int argc, char **argv, Options *opt, Diag *diag) {
  memset(opt, 0, sizeof *opt);
  if (argc < 3 || !find_command(argv[1], &opt->command)) {
    return diag_fail(diag, "USAGE", NULL, "expected a command and a program path");
  }
  opt->prog_path = argv[2];
  switch (opt->command) {
    case CMD_CHECK:
      /* check --json PROG (S8, Q-S8-3 (a)): the json_check line. */
      opt->json = strcmp(argv[2], "--json") == 0;
      if (opt->json && argc < 4) return diag_fail(diag, "USAGE", NULL, "check --json needs a program path");
      opt->prog_path = argv[2 + opt->json];
      return argc == 3 + opt->json ? 1 : diag_fail(diag, "USAGE", NULL, "too many arguments");
    case CMD_IR:
    case CMD_REPORT:
    case CMD_NOIR:
      return argc == 3 ? 1 : diag_fail(diag, "USAGE", NULL, "too many arguments");
    case CMD_TFHE:
      return parse_tfhe_options(argc, argv, opt, diag);
    case CMD_BRISTOL:
      return parse_bristol_options(argc, argv, opt, diag);
    case CMD_ABI:
      /* The JSON ABI is the default; --text gives the C-K4-16 lines (C-c7-1). */
      opt->json = argc == 3;
      return argc == 3 || (argc == 4 && strcmp(argv[3], "--text") == 0) ? 1
        : diag_fail(diag, "USAGE", NULL, "abi takes only --text after the program");
    case CMD_EVAL:
      if (argc < 4) return diag_fail(diag, "USAGE", NULL, "eval needs a definition name");
      opt->entry = argv[3];
      opt->args = argv + 4;
      opt->arg_count = argc - 4;
      if (strcmp(opt->entry, "-") == 0 && opt->arg_count != 0)
        return diag_fail(diag, "USAGE", NULL, "eval - takes no extra arguments");
      return 1;
    case CMD_BUILD:
      return parse_build_options(argc, argv, opt, diag);
    case CMD_FMT:
      /* fmt [--check] PROG (S8, Q-S8-4 (a)), or fmt PROG --check as in
         tranche-lang. */
      opt->fmt_check = strcmp(argv[2], "--check") == 0;
      if (opt->fmt_check && argc < 4) return diag_fail(diag, "USAGE", NULL, "fmt --check needs a program path");
      opt->prog_path = argv[2 + opt->fmt_check];
      if (!opt->fmt_check && argc == 4 && strcmp(argv[3], "--check") == 0) opt->fmt_check = 1;
      return argc == 3 + opt->fmt_check ? 1 : diag_fail(diag, "USAGE", NULL, "fmt takes only --check and a program path");
  }
  return 0;
}

static int read_source(Arena *arena, const char *path, char **out, size_t *len, Diag *diag) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) return diag_fail(diag, "IO", NULL, "cannot open %s", path);
  char *buf = arena_alloc(arena, SOURCE_MAX_BYTES + 1);
  size_t count = buf == NULL ? 0 : fread(buf, 1, SOURCE_MAX_BYTES + 1, file);
  int read_error = ferror(file);
  fclose(file);
  if (buf == NULL) return diag_fail(diag, "OOM", NULL, "no memory for %s", path);
  if (read_error) return diag_fail(diag, "IO", NULL, "cannot read %s", path);
  if (count > SOURCE_MAX_BYTES) return diag_fail(diag, "IO_SIZE", NULL, "%s is larger than %zu bytes", path, SOURCE_MAX_BYTES);
  *out = buf;
  *len = count;
  return 1;
}

/* Emit the module before opening the destination so a refusal preserves it. */
static int write_module(const Options *opt, const IrProgram *prog, Diag *diag) {
  unsigned char buf[8192];
  FILE *module = tmpfile();
  FILE *out;
  size_t count;
  int ok;
  if (module == NULL)
    return diag_fail(diag, "IO", NULL, "cannot open a temporary module file") + 1;
  if (!target_write(prog, opt->runtime ? TARGET_PART_RUNTIME : TARGET_PART_MAIN, module, stderr)) {
    fclose(module);
    return 1;
  }
  if (fseek(module, 0L, SEEK_SET) != 0) {
    fclose(module);
    return diag_fail(diag, "IO", NULL, "cannot rewind the temporary module file") + 1;
  }
  out = fopen(opt->out_path, "wb");
  if (out == NULL) {
    fclose(module);
    return diag_fail(diag, "IO", NULL, "cannot write '%s'", opt->out_path) + 1;
  }
  ok = 1;
  while (ok && (count = fread(buf, 1, sizeof buf, module)) != 0u)
    ok = fwrite(buf, 1, count, out) == count;
  ok = !ferror(module) && ok;
  fclose(module);
  if (fclose(out) != 0 || !ok)
    return diag_fail(diag, "IO", NULL, "cannot write '%s'", opt->out_path) + 1;
  return 0;
}

/* Lowers the entries, then runs the ir, abi or build command. */
static int run_target(const Options *opt, Machine *machine, Diag *diag) {
  IrProgram prog;
  size_t i;
  int ok = 1;
  if (!lower_program(machine, &prog)) return 1;
  switch (opt->command) {
    case CMD_IR:
      ir_print(&prog, stdout);
      return 0;
    case CMD_ABI:
      for (i = 0; i < prog.func_count && ok; i++) ok = target_abi_line(&prog.funcs[i], stdout, stderr);
      return ok ? 0 : 1;
    case CMD_CHECK:
    case CMD_EVAL:
    case CMD_BUILD:
    case CMD_REPORT:
    case CMD_NOIR:
    case CMD_TFHE:
    case CMD_BRISTOL:
    case CMD_FMT:
      break;
  }
  return write_module(opt, &prog, diag);
}

/* langc [--kit] check --json PROG (S8, Q-S8-3 (a)): exit 0 or 1 with the
   json_check line on stdout and nothing on stderr; exit 2 with no JSON on
   IO or OOM. A parse error gives all progress counts 0. */
static int check_json(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  DeclList decls;
  Machine machine;
  CheckProgress progress;
  int ok;
  memset(&progress, 0, sizeof progress);
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  ok = front_load(arena, opt->prog_path, text, len, &decls, diag)
    && check_program_progress(arena, &decls, &machine, diag, opt->mode, &progress);
  if (!ok && diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
  json_check(stdout, opt->prog_path, diag, &progress);
  return ok ? 0 : 1;
}

/* langc [--kit] report PROG: exit 0 or 1 with the single-line static report
   on stdout and nothing on stderr; exit 2 with no stdout on usage, IO or OOM. */
static int run_report(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  DeclList decls;
  Machine machine;
  CheckProgress progress;
  int loaded;
  int ok;
  memset(&machine, 0, sizeof machine);
  memset(&progress, 0, sizeof progress);
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  loaded = front_load(arena, opt->prog_path, text, len, &decls, diag);
  ok = loaded && check_program_progress(arena, &decls, &machine, diag, opt->mode, &progress);
  if (!ok && diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
  if (!report_static_json(stdout, opt->prog_path, opt->mode, ok, loaded ? &machine : NULL, diag, &progress)) {
    return diag_fail(diag, "IO", NULL, "cannot write the report") + 2;
  }
  return ok ? 0 : 1;
}

/* langc [--kit] noir PROG: checks PROG and writes the T2 Noir library to
   stdout; exit 1 on a check refusal or REFUSE_NOIR, exit 2 on usage, IO or OOM. */
static int run_noir(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  DeclList decls;
  Machine machine;
  int ok;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  ok = front_load(arena, opt->prog_path, text, len, &decls, diag)
    && check_program(arena, &decls, &machine, diag, opt->mode);
  if (!ok) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
#ifdef SIGPIPE
  /* Report a closed pipe as an I/O error from the stream. */
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
    return diag_fail(diag, "IO", "noir", "cannot ignore SIGPIPE") + 2;
  }
#endif
  if (!report_noir(&machine, stdout, diag)) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
  return 0;
}

/* langc [--kit] tfhe PROG [--amt A] [--ht H]: checks PROG and writes the T3
   TFHE circuit JSON Lines to stdout; exit 1 on a check refusal or
   REFUSE_DEPTH, exit 2 on usage, IO or OOM. */
static int run_tfhe(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  DeclList decls;
  Machine machine;
  int ok;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  ok = front_load(arena, opt->prog_path, text, len, &decls, diag)
    && check_program(arena, &decls, &machine, diag, opt->mode);
  if (!ok) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
#ifdef SIGPIPE
  /* Report a closed pipe as an I/O error from the stream. */
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
    return diag_fail(diag, "IO", "tfhe", "cannot ignore SIGPIPE") + 2;
  }
#endif
  if (!report_tfhe(&machine, opt->tfhe_amt, opt->tfhe_ht, stdout, diag)) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
  return 0;
}

/* langc [--kit] bristol PROG [--amt A] [--ht H]: checks PROG and writes the T4
   Bristol Fashion circuit to stdout; exit 1 on a check refusal or INTERNAL,
   exit 2 on usage, IO or OOM. */
static int run_bristol(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  DeclList decls;
  Machine machine;
  int ok;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  ok = front_load(arena, opt->prog_path, text, len, &decls, diag)
    && check_program(arena, &decls, &machine, diag, opt->mode);
  if (!ok) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
#ifdef SIGPIPE
  /* Report a closed pipe as an I/O error from the stream. */
  if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
    return diag_fail(diag, "IO", "bristol", "cannot ignore SIGPIPE") + 2;
  }
#endif
  if (!report_bristol(&machine, opt->bristol_amt, opt->bristol_ht, stdout, diag)) {
    if (diag->set && (strncmp(diag->code, "IO", 2) == 0 || strcmp(diag->code, "OOM") == 0)) return 2;
    return 1;
  }
  return 0;
}

/* The line of the first byte where TEXT and the canonical text CANON
   differ (1 + the newlines in the common prefix), or 0 when they are equal. */
static size_t first_diff_line(const char *text, size_t len, const FmtText *canon) {
  size_t same = 0;
  size_t line = 1;
  for (; same < len && same < canon->len && text[same] == canon->data[same]; same++) line += text[same] == '\n' ? 1u : 0u;
  return same == len && same == canon->len ? 0 : line;
}

/* langc fmt (S8, Q-S8-4 (a), ported from tranche-lang): lexes and parses
   the program only (no domain, no check), then prints the canonical text.
   With --check it prints nothing when the file is canonical, else
   `PROG:LINE: not canonical` on stderr at the first line that differs
   (exit 1). */
static int run_fmt(const Options *opt, Arena *arena, Diag *diag) {
  char *text = NULL;
  size_t len = 0;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  TokenList toks;
  DeclList decls = {0};
  if (!lex_source(arena, opt->prog_path, text, len, &toks, diag)) return 1;
  if (!parse_source(arena, opt->prog_path, ORIGIN_PROGRAM, &toks, &decls, diag)) return 1;
  FmtText out;
  fmt_text_init(&out, arena);
  if (!fmt_program(&out, decls.items, decls.count, &toks)) {
    return diag_fail(diag, "OOM", NULL, "no memory for the canonical text of %s", opt->prog_path) + 2;
  }
  if (!fmt_validate(&out, opt->prog_path, diag)) return strcmp(diag->code, "OOM") == 0 ? 2 : 1;
  if (opt->fmt_check) {
    size_t line = first_diff_line(text, len, &out);
    if (line != 0) fprintf(stderr, "%s:%zu: not canonical\n", opt->prog_path, line);
    return line != 0;
  }
  size_t written = out.len == 0 ? 0 : fwrite(out.data, 1, out.len, stdout);
  if (written != out.len || fflush(stdout) != 0) return diag_fail(diag, "IO", NULL, "cannot write the canonical text") + 2;
  return 0;
}

static int run(const Options *opt, Arena *arena, Diag *diag) {
  if (opt->command == CMD_CHECK && opt->json) return check_json(opt, arena, diag);
  if (opt->command == CMD_REPORT) return run_report(opt, arena, diag);
  if (opt->command == CMD_NOIR) return run_noir(opt, arena, diag);
  if (opt->command == CMD_TFHE) return run_tfhe(opt, arena, diag);
  if (opt->command == CMD_BRISTOL) return run_bristol(opt, arena, diag);
  char *text = NULL;
  size_t len = 0;
  if (!read_source(arena, opt->prog_path, &text, &len, diag)) return 2;
  DeclList decls;
  if (!front_load(arena, opt->prog_path, text, len, &decls, diag)) return 1;
  Machine machine;
  if (!check_program(arena, &decls, &machine, diag, opt->mode)) return 1;
  switch (opt->command) {
    case CMD_CHECK:
      puts("ok");
      return 0;
    case CMD_EVAL:
      if (strcmp(opt->entry, "-") == 0)
        return eval_batch(&machine, stdin, stdout, stderr);
      return eval_command(&machine, opt->entry, opt->args, opt->arg_count, stdout, stderr);
    case CMD_IR:
    case CMD_ABI:
    case CMD_BUILD:
    case CMD_REPORT:
    case CMD_NOIR:
    case CMD_TFHE:
    case CMD_BRISTOL:
    case CMD_FMT:
      break;
  }
  return run_target(opt, &machine, diag);
}

int main(int argc, char **argv) {
  Diag diag;
  diag_init(&diag);
  Options opt;
  int kit = argc > 1 && strcmp(argv[1], "--kit") == 0;
  if (!parse_options(argc - kit, argv + kit, &opt, &diag)) {
    diag_print(&diag, stderr);
    return usage(stderr);
  }
  opt.mode = kit ? CHECK_KIT : CHECK_GUEST;
  Arena arena;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  int status = opt.command == CMD_FMT ? run_fmt(&opt, &arena, &diag) : run(&opt, &arena, &diag);
  arena_release(&arena);
  /* check --json puts a refusal on stdout only (S8, Q-S8-3 (a)); fmt
     --check prints its own `PROG:LINE: not canonical` line, with no diag
     (Q-S8-4 (a)); the Wasm writer prints its refusal line with no diag. */
  int in_json = status == 1 && ((opt.command == CMD_CHECK && opt.json) || opt.command == CMD_REPORT);
  if (status != 0 && !in_json && diag.set) diag_print(&diag, stderr);
  return status;
}
