/* Literal expected fragments from the public S15 contract, independent
   of the implementation's descriptor table, JSON decoder and emitter. */
#define PROPERTIES "\",\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\"," \
                   "\"type\":\"object\",\"properties\":{"
#define ONE_ARG(s) "\"" s "\":{\"type\":\"string\"}},\"required\":[\"" s "\"]"
#define CLOSED ",\"additionalProperties\":false}}"
static const char *const permitted[] = {
  "{\"name\":\"check\",\"description\":\"Check guest source and report progress and the first refusal. "
  "No execution or kit mode." PROPERTIES ONE_ARG("source") CLOSED,
  "{\"name\":\"fmt\",\"description\":\"Format guest syntax without type checking or writing files."
  PROPERTIES ONE_ARG("source") CLOSED,
  "{\"name\":\"explain\",\"description\":\"Look up a public compiler hint. "
  "Historical hints never permit kit mode or guest law declarations." PROPERTIES ONE_ARG("code") CLOSED,
  "{\"name\":\"list-base\",\"description\":\"List implemented guest types and operations "
  "with restrictions on their use." PROPERTIES "},\"required\":[]" CLOSED,
  "{\"name\":\"show-law\",\"description\":\"Look up an embedded law definition or a named "
  "plan obligation. No proof is rechecked." PROPERTIES ONE_ARG("name") CLOSED
};
static unsigned list_controls;

static int accept_fragment(const char **p, const char *fragment) {
  size_t n = strlen(fragment);
  if (strncmp(*p,fragment,n)) return 0;
  *p += n;
  return 1;
}

static int exact_list(const char *p, int current, const char **cuts) {
  if (!accept_fragment(&p,RPC ID "\"result\":{")) return 0;
  if (current && !accept_fragment(&p,COMPLETE ",")) return 0;
  if (!accept_fragment(&p,"\"tools\":[")) return 0;
  for (unsigned i=0; i<ITEMS(permitted); ++i) {
    if (i && !accept_fragment(&p,",")) return 0;
    if (cuts) cuts[i] = p;
    if (!accept_fragment(&p,permitted[i])) return 0;
  }
  if (cuts) cuts[ITEMS(permitted)] = p;
  if (!accept_fragment(&p,"]")) return 0;
  if (current && !accept_fragment(&p,",\"_meta\":{" SERVER "}")) return 0;
  return accept_fragment(&p,"}}") && (!*p || !strcmp(p,"\n"));
}

static void list_result(int current) {
  const char *cuts[ITEMS(permitted)+1];
  char other[sizeof result+512];
  const char *extra = "{\"name\":\"build\",\"description\":\"inactive\","
                       "\"inputSchema\":{\"type\":\"object\"}}";
  CHECK(message.transport == (current ? COUNT_MODERN : COUNT_LEGACY));
  CHECK(strstr(result,"\"tools\":[") && !strstr(result,"nextCursor"));
  CHECK(!strstr(result,"x-mcp-header") && !strstr(result,"x402/"));
  CHECK(!!strstr(result,COMPLETE) == current && !!strstr(result,SERVER) == current);
  CHECK(!message.session[0] && ITEMS(permitted) == 5);
  CHECK(exact_list(result,current,cuts));
  for (unsigned i=0; i<ITEMS(cuts); ++i) {
    int last = i == ITEMS(permitted);
    int n = snprintf(other,sizeof other,"%.*s%s%s%s%s",(int)(cuts[i]-result),result,
                     last ? "," : "",extra,last ? "" : ",",cuts[i]);
    CHECK(n>0 && (size_t)n<sizeof other);
    CHECK(!exact_list(other,current,NULL));
    ++list_controls;
  }
  for (unsigned i=0; i<ITEMS(permitted); ++i) {
    char token[64];
    int n = snprintf(token,sizeof token,"\"name\":\"%s\",\"description\":",names[i]);
    CHECK(n>0 && (size_t)n<sizeof token);
    CHECK(!strncmp(cuts[i]+1,token,(size_t)n) && !strstr(cuts[i]+1+n,token));
    memcpy(other,result,strlen(result)+1);
    other[cuts[i]-result+10] = 'Z';
    CHECK(!exact_list(other,current,NULL));
    ++list_controls;
  }
  CHECK(!exact_list(result,!current,NULL));
  ++list_controls;
}
