/* This file is part of the external process client. The executable under
   observation gets ordinary CLI words and its three standard streams. */
static char origin[] = "https://author.invalid";
static char profile[] = "eip155:8453";
static char base[128], destination[43], reader[6], listener[6], preload[3073];
static char *const keys[] = {
  "--listen-port","--price-port","--origin","--facilitator","--pay-to","--profile","--counts"
};
static char *values[7];
static Child app;

static void prepare(unsigned port, unsigned prices, char *book, char *to) {
  int n;
  REQUIRE(port >= 1024 && port <= 65535 && prices >= 1024 && prices <= 65535 &&
          prices != port && book && strlen(to) == 42);
  n = snprintf(listener,sizeof listener,"%u",port);
  REQUIRE(n > 0 && (size_t)n < sizeof listener);
  n = snprintf(reader,sizeof reader,"%u",prices);
  REQUIRE(n > 0 && (size_t)n < sizeof reader);
  n = snprintf(base,sizeof base,"%s://%s.%s/%s","https","unset","invalid","unused");
  REQUIRE(n > 0 && (size_t)n < sizeof base);
  memcpy(destination,to,sizeof destination);
  values[0] = listener;
  values[1] = reader;
  values[2] = origin;
  values[3] = base;
  values[4] = destination;
  values[5] = profile;
  values[6] = book;
  n = snprintf(preload,sizeof preload,"serve");
  REQUIRE(n == 5);
  for (unsigned i=0; i<7; ++i) {
    size_t used = (size_t)n;
    int wrote = snprintf(preload+used,sizeof preload-used," %s %s",keys[i],values[i]);
    REQUIRE(wrote > 0 && (size_t)wrote < sizeof preload-used);
    n += wrote;
  }
  REQUIRE((size_t)n+2 <= sizeof preload);
  preload[n] = '\n';
  preload[n+1] = 0;
}

static void expect_diagnostic(const char *message) {
  char actual[600];
  size_t n = strlen(message);
  REQUIRE(n && n <= sizeof actual);
  read_exact(app.err,actual,n);
  record_bytes(JOURNAL_CHILD_STREAM,actual,n);
  REQUIRE(!memcmp(actual,message,n));
  require_eof(app.err);
}

static void arguments(char **v) {
  v[0] = "build/langc";
  v[1] = "serve";
  for (unsigned i=0; i<7; ++i) {
    v[2+2*i] = keys[i];
    v[3+2*i] = values[i];
  }
  v[16] = NULL;
}

static void launch(char *const words[]) {
  start_ordinary(&app,words,preload);
}
