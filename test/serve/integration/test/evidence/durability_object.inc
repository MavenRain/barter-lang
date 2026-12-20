/* Compare the complete caller entity against frozen test data. The
   second MCP copy is a JSON string containing the first object. */
#include "../paid/catalog.h"

static int piece(Span *b, const char *s) {
  size_t n = strlen(s);
  if (!begins(*b,s)) return 0;
  b->p += n;
  b->n -= n;
  return 1;
}

static int quoted_object(Span *b, const char *expected) {
  if (!piece(b,"\"")) return 0;
  for (; *expected; ++expected) {
    unsigned char c;
    if (!b->n) return 0;
    c = *b->p++;
    --b->n;
    if (c < 32 || c == '"') return 0;
    if (c == '\\') {
      if (piece(b,"\"")) c = '"';
      else if (piece(b,"\\")) c = '\\';
      else if (piece(b,"/")) c = '/';
      else return 0;
    }
    if (c != (unsigned char)*expected) return 0;
  }
  return piece(b,"\"");
}

static int observed_object(Audit *a, Span *p, const char *object) {
  a->payload = (Span){p->p,strlen(object)};
  return piece(p,object);
}

static int expected_entity(Audit *a, Span body, int good) {
  static const char hint[] =
    "{\"code\":\"REFUSE_OPEN\",\"hint\":\"Use open only in a law def of domain/domain.lang.\"}";
  static const char expired[] =
    "{\"error\":{\"kind\":\"payment_expired\",\"message\":\"Payment expired\"}}";
  static const char unavailable[] =
    "{\"error\":{\"kind\":\"unavailable\",\"message\":\"Service unavailable\"}}";
  static const char internal[] =
    "{\"error\":{\"kind\":\"internal\",\"message\":\"Internal error\"}}";
  static const char failure[] = "{\"code\":-32603,\"message\":\"Internal error\"}";
  char catalog[32768];
  Condition c = a->s->effect;
  int direct = a->r.hop == DIRECT;
  int modern = a->r.hop == MODERN;
  int rpc_error = c == NO_ROOM || c == OWNER_GONE;
  const char *object;
  if (good) {
    if (c == FITS) object = hint;
    else {
      if (!paid_catalog(catalog,sizeof catalog)) return 0;
      object = catalog;
    }
  } else object = rpc_error ? internal : c == TOO_LATE ? expired : unavailable;
  if (direct) {
    if (!good) return observed_object(a,&body,object) && !body.n;
    return piece(&body,"{\"isError\":false,\"structuredContent\":") &&
           observed_object(a,&body,object) && piece(&body,"}") && !body.n;
  }
  if (!piece(&body,"{\"jsonrpc\":\"2.0\",\"id\":") ||
      !piece(&body,modern ? "\"a\\u0000\\\"\\\\\"," : "-0,")) return 0;
  if (rpc_error)
    return piece(&body,"\"error\":") && observed_object(a,&body,failure) &&
           piece(&body,"}\n") && !body.n;
  if (!piece(&body,"\"result\":{") ||
      (modern && !piece(&body,"\"resultType\":\"complete\",")) ||
      !piece(&body,good ? "\"isError\":false," : "\"isError\":true,") ||
      !piece(&body,"\"structuredContent\":") || !observed_object(a,&body,object) ||
      !piece(&body,",\"content\":[{\"type\":\"text\",\"text\":")) return 0;
  a->repeated = body;
  if (!quoted_object(&body,object)) return 0;
  a->repeated.n -= body.n;
  if (!piece(&body,"}]")) return 0;
  if (modern || good) {
    if (!piece(&body,",\"_meta\":{")) return 0;
    if (modern && !piece(&body,"\"io.modelcontextprotocol/serverInfo\":"
                                "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}")) return 0;
    if (good) {
      if ((modern && !piece(&body,",")) || !piece(&body,"\"x402/payment-response\":") ||
          !a->receipt.n || body.n < a->receipt.n ||
          memcmp(body.p,a->receipt.p,a->receipt.n)) return 0;
      body.p += a->receipt.n;
      body.n -= a->receipt.n;
    }
    if (!piece(&body,"}")) return 0;
  }
  return piece(&body,"}}") && !body.n;
}
