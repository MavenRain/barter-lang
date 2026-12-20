/* Only the control channel selects a fault. Ordinary requests never
   select a special response. Do not include authorization, terms or
   nonces in a response. The private fixture uses a fresh synthetic
   transaction value distinct from every input field. */
static int stub_hex(char *dst, size_t cap, const unsigned char *p, unsigned n) {
  unsigned i;
  if (n > 32 || cap < 2*n+3) return 0;
  dst[0] = '0';
  dst[1] = 'x';
  for (i=0; i<n; ++i)
    if (snprintf(dst+2+2*i,3,"%02x",(unsigned)p[i]) != 2) return 0;
  return 1;
}

static int make_reply(const Stub *s, Step step, int accepted, StubReply *out) {
  ReplyMode mode = s->mode;
  unsigned char receipt[32], who[20];
  char payer[43], reference[67] = {0};
  const char *network;
  int n;
  *out = (StubReply){0};
  out->approved = accepted;
  out->code = mode == MISLEADING_STATUS ? 503 : mode == REDIRECT ? 307 : 200;
  memcpy(who,s->expected.payer,sizeof who);
  if (mode == WRONG_PAYER) who[19] ^= 1;
  if (!stub_hex(payer,sizeof payer,who,20)) return 0;
  network = mode == WRONG_NETWORK ? "eip155:99999999" : "eip155:84532";
  if (accepted && step == DO_SETTLE && mode != MISSING_TRANSACTION) {
    arc4random_buf(receipt,sizeof receipt);
    receipt[0] = 0x74;
    if (!stub_hex(reference,sizeof reference,receipt,32)) return 0;
  }
  if (mode == BAD_JSON) {
    out->size = 1;
    out->bytes[0] = '{';
    return 1;
  }
  if (step == DO_VERIFY) {
    if (accepted) {
      n = snprintf(out->bytes,sizeof out->bytes,
        "{\"isValid\":true,%s\"payer\":\"%s\"%s}",
        mode == REPEATED_MEMBER ? "\"isValid\":true," : "", payer,
        mode == CONTRADICT ? ",\"invalidReason\":\"denied\"" : "");
    } else {
      n = snprintf(out->bytes,sizeof out->bytes,
        "{\"isValid\":false,\"invalidReason\":\"invalid_exact_evm_payload_signature\"%s}",
        mode == UPSTREAM_SECRET ? ",\"invalidMessage\":\"upstream-private-sentinel\"" : "");
    }
  } else if (!accepted) {
    n = snprintf(out->bytes,sizeof out->bytes,
      "{\"success\":false,\"transaction\":\"\",\"network\":\"%s\","
      "\"errorReason\":\"invalid_exact_evm_payload_signature\"%s}",network,
      mode == UPSTREAM_SECRET ? ",\"errorMessage\":\"upstream-private-sentinel\"" : "");
  } else if (mode == PENDING) {
    n = snprintf(out->bytes,sizeof out->bytes,
      "{\"success\":false,\"transaction\":\"%s\",\"network\":\"%s\","
      "\"errorReason\":\"settlement_pending\"}",reference,network);
  } else {
    unsigned amount = s->expected.cents*10000u + (mode == WRONG_AMOUNT);
    n = snprintf(out->bytes,sizeof out->bytes,
      "{\"success\":true,%s\"transaction\":\"%s\",\"network\":\"%s\","
      "\"payer\":\"%s\",\"amount\":\"%u\"%s}",
      mode == REPEATED_MEMBER ? "\"success\":true," : "",
      reference,network,payer,amount,
      mode == CONTRADICT ? ",\"errorReason\":\"denied\"" : "");
  }
  if (n < 1 || (size_t)n+3 >= sizeof out->bytes) return 0;
  out->size = (size_t)n;
  if (mode == TRAILING_JSON) {
    memcpy(out->bytes+out->size,"{}",3);
    out->size += 2;
  }
  return 1;
}
