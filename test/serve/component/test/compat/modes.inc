/* Missing source on every route is a real input failure. It cannot
   lower a program, load a domain or create the requested Wasm file. */
#define MISSING "absent-s16-input.lang"
static char *const modes[][6] = {
  {"check",MISSING},
  {"check","--json",MISSING},
  {"eval",MISSING,"paidAt"},
  {"eval",MISSING,"-"},
  {"ir",MISSING},
  {"abi",MISSING},
  {"abi",MISSING,"--text"},
  {"build",MISSING,"-o","must-not-exist.wasm","--runtime"},
  {"report",MISSING},
  {"noir",MISSING},
  {"tfhe",MISSING},
  {"bristol",MISSING},
  {"fmt",MISSING},
  {"fmt","--check",MISSING}
};

static void run_mode(char *const tail[], int kit, int expected,
                     const char *out, const char *err) {
  char *cmd[9] = {"build/langc"};
  unsigned n = 1;
  if (kit) cmd[n++] = "--kit";
  for (unsigned i = 0; tail[i]; ++i) {
    EXACT(n < 8);
    cmd[n++] = tail[i];
  }
  spawn_compiler(cmd);
  seal_input();
  expect_bytes(1,out);
  expect_bytes(2,err);
  finish_compiler(expected);
}

static void compare_modes(void) {
  struct stat file;
  static const char canonical[] =
    "-- Keep this line with the quoted word \"stamp\".\n"
    "def paidAt : Height := htSucc htZero\n\n"
    "def quotedFee : Amount := amSucc amZero\n";
  char *layout[] = {"fmt","layout.lang",NULL};
  char *check[] = {"fmt","--check","layout.lang",NULL};
  char *stable[] = {"fmt","canonical.lang","--check",NULL};
  char *canonicalize[] = {"fmt","canonical.lang",NULL};
  EXACT(lstat(MISSING,&file) < 0 && errno == ENOENT);
  EXACT(lstat("must-not-exist.wasm",&file) < 0 && errno == ENOENT);
  for (int kit = 0; kit < 2; ++kit)
    for (size_t k = 0; k < sizeof modes/sizeof modes[0]; ++k)
      run_mode(modes[k],kit,2,"","langc: IO: -: cannot open " MISSING "\n");
  run_mode(layout,0,0,canonical,"");
  run_mode(check,0,1,"","layout.lang:2: not canonical\n");
  run_mode(stable,1,0,"","");
  run_mode(canonicalize,1,0,canonical,"");
  EXACT(ordinal == 32);
  EXACT(lstat(MISSING,&file) < 0 && errno == ENOENT);
  EXACT(lstat("must-not-exist.wasm",&file) < 0 && errno == ENOENT);
}
