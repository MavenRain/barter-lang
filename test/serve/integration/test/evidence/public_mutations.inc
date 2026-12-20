/* Compare each single change with the actual restored payload. Retain
   the distinction between encoded field defects and JSON defects. */
typedef struct { Span head, body; } PublicPayment;
static const struct { const char *label, *before, *after; } edits[] = {
  {"version","\"x402Version\":2","\"x402Version\":1"},
  {"required","\"maxTimeoutSeconds\":60,",""},
  {"schema","\"minimum\":1","\"minimum\":2"},
  {"timeout-type","\"maxTimeoutSeconds\":60","\"maxTimeoutSeconds\":\"60\""},
  {"decimal","\"amount\":\"10000\"","\"amount\":\"010000\""},
  {"decoded-key","\"x402Version\":2","\"x402Version\":2,\"x402Versi\\u006fn\":2"}
};

static Verdict changed_value(Span original, Span received, unsigned i) {
  size_t old = strlen(edits[i].before), add = strlen(edits[i].after);
  size_t pos = offset_of(original,edits[i].before,old);
  NEED(pos<original.n && original.n-old+add==received.n &&
       !memcmp(received.p,original.p,pos) &&
       !memcmp(received.p+pos,edits[i].after,add) &&
       !memcmp(received.p+pos+add,original.p+pos+old,original.n-pos-old),BODY);
  return GOOD;
}

static Verdict bad_field(Span field, Span clean, Span plain, unsigned i) {
  static const char label[] = "\r\nPAYMENT-SIGNATURE: ";
  static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned char fixed[16384], decoded[12288];
  size_t n = 0, pos = offset_of(field,label,sizeof label-1);
  NEED(pos<field.n,REQUEST);
  pos += sizeof label-1;
  Span raw = {field.p+pos,field.n-pos};
  size_t end = offset_of(raw,"\r\n",2);
  NEED(end<raw.n && end>40 && end<=sizeof fixed,REQUEST);
  raw.n = end;
  NEED(!decode_field(raw,decoded,sizeof decoded,&n) && clean.n>16,BODY);
  memcpy(fixed,raw.p,end);
  if (i<3) {
    static const unsigned at[] = {10,15,16};
    NEED(raw.p[at[i]]==(unsigned char)"%\t="[i],BODY);
    fixed[at[i]] = clean.p[at[i]];
  } else if (i==3) {
    NEED(end<sizeof fixed && end%4==3 && fixed[end-1]=='=',BODY);
    fixed[end++] = '=';
  } else {
    const char *p = memchr(alphabet,fixed[end-3],64);
    NEED(p && (p-alphabet)%16==1,BODY);
    fixed[end-3] = (unsigned char)p[-1];
  }
  Span repaired = {fixed,end};
  NEED(end%4==0 && fixed[end-1]=='=' && fixed[end-2]=='=' &&
       decode_field(repaired,decoded,sizeof decoded,&n) &&
       n>=plain.n && n-plain.n<=2 && !memcmp(decoded,plain.p,plain.n),BODY);
  for (size_t j=plain.n;j<n;++j) NEED(decoded[j]==' ',BODY);
  return GOOD;
}

static Verdict public_inputs(PublicRead *x, PublicPayment seen[7], Span original, Span clean) {
  unsigned char decoded[12288];
  size_t n = 0;
  Reader *r = &x->r;
  Hop h = r->hop;
  int field = x->which==PAY_FIELD;
  unsigned limit = field ? 5 : 6;
  Span raw;
  NEED(has(original,authority(h)) &&
       matches_hex(original,"\"nonce\":\"0x",r->ticket.nonce,32) &&
       matches_hex(original,"\"from\":\"0x",r->ticket.payer,20) &&
       matches_hex(original,"\"payTo\":\"0x",r->ticket.payee,20),BODY);
  for (unsigned i=0;i<limit;++i) {
    if (field) {
      NEED(literal(seen[i].body,"{}"),REQUEST);
      READ(bad_field(seen[i].head,clean,original,i));
    } else {
      READ(payload_span(seen[i].head,seen[i].body,h,&raw,decoded,sizeof decoded,&n));
      Span altered_value = {decoded,n};
      READ(changed_value(original,altered_value,i));
    }
  }
  if (field || h!=DIRECT) {
    PublicPayment mixed = seen[limit];
    READ(payload_span(mixed.head,mixed.body,DIRECT,&raw,decoded,sizeof decoded,&n));
    NEED(n==original.n && !memcmp(original.p,decoded,n),BODY);
    if (field) {
      const char *prefix = "{\"_meta\":{\"x402/payment\":";
      size_t start = strlen(prefix);
      NEED(begins(mixed.body,prefix) && mixed.body.n==start+n+2 &&
           !memcmp(mixed.body.p+start,decoded,n) &&
           !memcmp(mixed.body.p+start+n,"}}",2),BODY);
    } else {
      READ(payload_span(mixed.head,mixed.body,h,&raw,decoded,sizeof decoded,&n));
      NEED(n==original.n && !memcmp(original.p,decoded,n),BODY);
    }
  }
  return GOOD;
}
