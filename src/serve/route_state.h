/* Only the router carries rate history. An initialized stamp is the
   monotonic instant plus one, so instant zero cannot refill a bucket. */
static int debit(uint64_t *stamp, unsigned *left, unsigned cost, unsigned cap,
                 uint64_t now) {
  uint64_t delta = *stamp ? now-(*stamp-1) : 0;
  if (!*stamp || delta >= cap-*left) *left = cap;
  else *left += (unsigned)delta;
  *stamp = now+1;
  if (*left < cost) return 0;
  *left -= cost;
  return 1;
}

static int tool_credit(ServeRouter *r) {
  return debit(&r->last_tool,&r->tool_credit,250,2000,r->high_ms);
}

static int control_credit(ServeRouter *r) {
  return debit(&r->last_control,&r->control_credit,100,6400,r->high_ms);
}

static int advance_time(ServeRouter *r, uint64_t now) {
  if (now < r->high_ms || now == UINT64_MAX) return 0;
  r->high_ms = now;
  for (unsigned i = 0; i < SERVE_SESSIONS; ++i) {
    ServeSession *s = r->slots+i;
    if (s->token[0] && i+1 != r->owner && now-s->touched >= 300000)
      memset(s,0,sizeof *s);
  }
  return 1;
}

/* Session indices start at one. Slot zero is never an HTTP session. */
static unsigned find_session(const ServeRouter *r, McpSpan token) {
  if (!token.data || token.len != SERVE_SESSION_CHARS) return 0;
  for (unsigned i = 0; i < SERVE_SESSIONS; ++i) {
    const ServeSession *s = r->slots+i;
    if (s->token[0] && !memcmp(token.data,s->token,token.len)) return i+1;
  }
  return 0;
}

static int create_session(ServeRouter *r, const McpSession *session, ServeMessage *out) {
  static const char hex[] = "0123456789abcdef";
  unsigned char secret[SERVE_SESSION_CHARS/2];
  char token[SERVE_SESSION_CHARS+1];
  unsigned i;
  for (i = 0; i < SERVE_SESSIONS; ++i) if (!r->slots[i].token[0]) break;
  if (i == SERVE_SESSIONS) return 0;
  arc4random_buf(secret,sizeof secret);
  for (size_t j = 0; j < sizeof secret; ++j) {
    token[2*j] = hex[secret[j]>>4];
    token[2*j+1] = hex[secret[j]&15u];
  }
  token[SERVE_SESSION_CHARS] = 0;
  if (find_session(r,(McpSpan){token,SERVE_SESSION_CHARS})) return 0;
  r->slots[i].session = *session;
  r->slots[i].touched = r->high_ms;
  memcpy(r->slots[i].token,token,sizeof token);
  memcpy(out->session,token,sizeof token);
  return 1;
}

int serve_retire(ServeRouter *r, uint64_t job, uint64_t now) {
  if (!r || !job || job != r->active || !advance_time(r,now)) return 0;
  if (r->owner) {
    ServeSession *s = &r->slots[r->owner-1];
    if (s->closing) memset(s,0,sizeof *s);
    else {
      memset(&s->session.pending,0,sizeof s->session.pending);
      s->touched = now;
    }
  }
  r->active = 0;
  r->owner = 0;
  return 1;
}

static ServeRoute own(ServeRouter *r, ServeMessage *out, const McpCall *call,
                      const McpSession *s, unsigned slot) {
  if (r->active || r->issued == UINT64_MAX) return reject(out,503);
  if (out->transport != COUNT_DIRECT) out->id = s->pending;
  if (slot) r->slots[slot-1].session = *s;
  out->call = *call;
  r->owner = slot;
  out->job = r->active = ++r->issued;
  return ROUTE_TOOL;
}
