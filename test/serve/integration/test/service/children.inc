/* Fresh standard streams, private optional IPC at 3 and no inherited log,
   listener, journal or other peer descriptor. All children keep the group. */
static int input_copy[2] = {-1,-1};

static void spawn_with_input(Child *c, char *const argv[], int channel,
                             const char *input_text) {
  posix_spawn_file_actions_t io;
  posix_spawnattr_t attr;
  int k, input[2], output[2], err[2];
  char *const env[] = {"LC_ALL=C","MallocMediumZone=0",NULL};
  char *const decoy[] = {
    "LC_ALL=C","MallocMediumZone=0","BARTER_PROFILE=eip155:84532",
    "BARTER_LISTEN_PORT=15551","BARTER_PRICE_PORT=15552",
    "BARTER_ORIGIN=https://decoy.invalid","BARTER_COUNTS=/discard/decoy",
    "BARTER_SERVE_TEST=1","BARTER_MCP_WORKER_TEST=1",NULL
  };
  REQUIRE(c && !c->pid && argv && argv[0] && test_ms() < deadline);
  for (k = 0; k < CHILDREN && active[k]; ++k) REQUIRE(active[k] != c);
  REQUIRE(k < CHILDREN && !pipe(input) && !pipe(output) && !pipe(err));
  REQUIRE(input[0] > 3 && output[0] > 3 && err[0] > 3);
  nonblocking(output[0]);
  nonblocking(err[0]);
  if (input_text) {
    size_t n = strlen(input_text);
    REQUIRE(channel == -1 && input_copy[0] == -1 && input_copy[1] == -1 &&
            n && n <= 3072);
    nonblocking(input[1]);
    exact_write(input[1],input_text,n);
    input_copy[0] = input[0];
    input_copy[1] = input[1];
  } else REQUIRE(!close(input[1]));
  REQUIRE(!posix_spawn_file_actions_init(&io) &&
          !posix_spawnattr_init(&attr) &&
          !posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT) &&
          !posix_spawn_file_actions_adddup2(&io,input[0],0) &&
          !posix_spawn_file_actions_adddup2(&io,output[1],1) &&
          !posix_spawn_file_actions_adddup2(&io,err[1],2));
  if (channel >= 0) {
    REQUIRE(channel > 3 && !posix_spawn_file_actions_adddup2(&io,channel,3));
    REQUIRE(!posix_spawn_file_actions_addclose(&io,channel));
  }
  REQUIRE(!posix_spawn_file_actions_addclose(&io,input[0]) &&
          !posix_spawn_file_actions_addclose(&io,output[1]) &&
          !posix_spawn_file_actions_addclose(&io,err[1]));
  REQUIRE(!posix_spawn(&c->pid,argv[0],&io,&attr,argv,input_text ? decoy : env));
  active[k] = c;
  c->out = output[0];
  c->err = err[0];
  REQUIRE(c->pid > 0 && !posix_spawn_file_actions_destroy(&io) &&
          !posix_spawnattr_destroy(&attr) && (input_text || !close(input[0])) &&
          !close(output[1]) && !close(err[1]));
  if (channel >= 0) REQUIRE(!close(channel));
}

void start_child(Child *c, char *const argv[], int channel) {
  spawn_with_input(c,argv,channel,NULL);
}

void start_ordinary(Child *c, char *const argv[], const char *text) {
  REQUIRE(text && *text);
  spawn_with_input(c,argv,-1,text);
}

void check_decoy(const char *text) {
  char recovered[3072];
  size_t n = strlen(text);
  REQUIRE(n <= sizeof recovered && input_copy[0] >= 0 && !close(input_copy[1]));
  nonblocking(input_copy[0]);
  read_exact(input_copy[0],recovered,n);
  REQUIRE(!memcmp(recovered,text,n));
  require_eof(input_copy[0]);
  REQUIRE(!close(input_copy[0]));
  input_copy[0] = input_copy[1] = -1;
  record_line(JOURNAL_GATE,"input-untouched");
}

void reap_child(Child *c, int expected) {
  int k, status;
  pid_t got;
  uint32_t proof[4];
  for (k = 0; k < CHILDREN && active[k] != c; ++k) {}
  REQUIRE(k < CHILDREN && c && c->pid > 0);
  require_eof(c->out);
  require_eof(c->err);
  for (;;) {
    REQUIRE(test_ms() < deadline);
    got = waitpid(c->pid,&status,WNOHANG);
    if (got > 0) break;
    if (got < 0) { REQUIRE(errno == EINTR); continue; }
    REQUIRE(poll(NULL,0,1) == 0 || errno == EINTR);
  }
  REQUIRE(got == c->pid);
  active[k] = NULL;
  proof[0] = htonl((uint32_t)k);
  proof[1] = htonl((uint32_t)c->pid);
  proof[2] = htonl(c->port);
  proof[3] = htonl((uint32_t)status);
  c->pid = 0;
  record_bytes(JOURNAL_REAP,proof,sizeof proof);
  REQUIRE(!close(c->out) && !close(c->err));
  c->out = c->err = -1;
  REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

void stop_child(Child *c) {
  REQUIRE(c && c->pid > 0 && kill(c->pid,SIGTERM) == 0);
  reap_child(c,0);
}
