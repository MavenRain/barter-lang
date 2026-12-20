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
