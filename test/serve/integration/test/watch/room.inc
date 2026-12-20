/* Private admission of one known hint. Compute both representations
   directly from the stipulated JSON, with the entire receipt allowance. */
#include "serve/response.h"
#if defined(TEST_ROOM_EXACT) && defined(TEST_ROOM_SHORT)
#error Choose one fixed capacity
#endif

static int measured_room(const ServeFlow *f, const McpPending *id,
                         McpSpan raw, char *buf, size_t cap) {
  static const char object[] =
    "{\"code\":\"REFUSE_OPEN\",\"hint\":\"Use open only in a law def of domain/domain.lang.\"}";
  static const char direct[] = "{\"isError\":false,\"structuredContent\":";
  static const char modern[] =
    "{\"jsonrpc\":\"2.0\",\"id\":\"a\\u0000\\\"\\\\\",\"result\":{\"resultType\":\"complete\",";
  static const char legacy[] = "{\"jsonrpc\":\"2.0\",\"id\":-0,\"result\":{";
  static const char content[] = ",\"content\":[{\"type\":\"text\",\"text\":\"";
  static const char metadata[] = "\"}],\"_meta\":{";
  static const char server[] =
    "\"io.modelcontextprotocol/serverInfo\":{\"name\":\"barter-lang\",\"version\":\"0.1.0\"},";
  static const char reference[] = "\"x402/payment-response\":";
  size_t n = strlen(direct)+strlen(object)+1;
  size_t offered;
  int verdict;
  OBSERVE(raw.len == strlen(object) && !memcmp(raw.data,object,raw.len) &&
          f && f->tool == MCP_EXPLAIN && !f->submitted && !f->confirmed &&
          f->paid && f->evaluation.kind == SERVE_ANSWER && cap >= 1024);
  if (f->record.transport != COUNT_DIRECT) {
    int current = f->record.transport == COUNT_MODERN;
    OBSERVE(id && (current || f->record.transport == COUNT_LEGACY));
    n = strlen(current ? modern : legacy)+strlen(direct+1)+strlen(object)+
        strlen(content)+strlen(object)+8+strlen(metadata)+
        (current ? strlen(server) : 0)+strlen(reference)+512+3;
  }
  OBSERVE(n <= cap);
  offered = n;
#ifdef TEST_ROOM_SHORT
  --offered;
#endif
  verdict = serve_answer_room(f,id,raw,buf,offered);
  OBSERVE(verdict == (offered == n));
  SIGNAL_EVENT(WATCH_ROOM,verdict);
  return verdict;
}
#define serve_answer_room measured_room
