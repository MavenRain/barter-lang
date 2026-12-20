/* Independent parser for the peer's narrow ASCII fixture. It accepts only
   the object, string, integer, array and false forms the fixture needs.
   Unknown or repeated members cannot become consumed by a successful
   parse. The full span, including any trailing octet, is checked. */
enum { PARTS = 144, MAX_NESTING = 12 };
typedef struct { const unsigned char *bytes; size_t size; } Part;
typedef enum { MAP, SEQUENCE, TEXT, WHOLE, NO } Kind;
typedef struct Element Element;
struct Element {
  Part key, value;
  Kind kind;
  Element *parent;
  unsigned consumed;
};
typedef struct {
  const unsigned char *next;
  size_t remaining;
  Element nodes[PARTS];
  unsigned used;
} Reader;

static int equal_part(Part s, const char *name) {
  size_t n = strlen(name);
  return n == s.size && (!n || !memcmp(s.bytes,name,n));
}

static void skip_space(Reader *r) {
  while (r->remaining) {
    unsigned char c = *r->next;
    if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
    ++r->next;
    --r->remaining;
  }
}

static int take(Reader *r, unsigned char c) {
  if (!r->remaining || *r->next != c) return 0;
  ++r->next;
  --r->remaining;
  return 1;
}

static int quoted(Reader *r, Part *out) {
  if (!take(r,'"')) return 0;
  out->bytes = r->next;
  out->size = 0;
  while (r->remaining) {
    unsigned char c = *r->next;
    if (take(r,'"')) return 1;
    if (c < 32 || c > 126 || c == '\\') return 0;
    ++r->next;
    --r->remaining;
    ++out->size;
  }
  return 0;
}

static int parse_part(Reader *r, Element *parent, Part key, unsigned depth) {
  Element *e;
  unsigned char end;
  if (r->used == PARTS || depth > MAX_NESTING) return 0;
  e = &r->nodes[r->used++];
  e->parent = parent;
  e->key = key;
  skip_space(r);
  if (!r->remaining) return 0;
  if (*r->next == '"') {
    e->kind = TEXT;
    return quoted(r,&e->value);
  }
  if (*r->next >= '0' && *r->next <= '9') {
    e->kind = WHOLE;
    e->value.bytes = r->next;
    while (r->remaining && *r->next >= '0' && *r->next <= '9') {
      ++r->next;
      --r->remaining;
      ++e->value.size;
    }
    return e->value.size == 1 || *e->value.bytes != '0';
  }
  if (r->remaining >= 5 && !memcmp(r->next,"false",5)) {
    e->kind = NO;
    r->next += 5;
    r->remaining -= 5;
    return 1;
  }
  if (take(r,'{')) {
    e->kind = MAP;
    end = '}';
  } else if (take(r,'[')) {
    e->kind = SEQUENCE;
    end = ']';
  } else return 0;
  skip_space(r);
  if (take(r,end)) return 1;
  for (;;) {
    Part name = {NULL,0};
    if (e->kind == MAP) {
      if (!quoted(r,&name) || !name.size) return 0;
      skip_space(r);
      if (!take(r,':')) return 0;
    }
    if (!parse_part(r,e,name,depth+1)) return 0;
    skip_space(r);
    if (take(r,end)) return 1;
    if (!take(r,',')) return 0;
    skip_space(r);
  }
}

static Element *member(Reader *r, const Element *object, const char *key, Kind kind) {
  Element *found = NULL;
  unsigned i;
  if (!object || object->kind != MAP) return NULL;
  for (i=1; i<r->used; ++i) {
    Element *e = &r->nodes[i];
    if (e->parent != object || !equal_part(e->key,key)) continue;
    if (found || e->kind != kind || e->consumed) return NULL;
    found = e;
  }
  if (found) found->consumed = 1;
  return found;
}

static int array_names(Reader *r, const Element *parent, const char *key,
                       const char *const names[], size_t count) {
  Element *list = member(r,parent,key,SEQUENCE);
  unsigned i;
  size_t next = 0;
  if (!list) return 0;
  for (i=1; i<r->used; ++i) {
    Element *e = &r->nodes[i];
    if (e->parent != list) continue;
    if (next >= count || e->consumed || e->kind != TEXT ||
        !equal_part(e->value,names[next++])) return 0;
    e->consumed = 1;
  }
  return next == count;
}

static int tag(Reader *r, Element *o, const char *key, const char *expected) {
  Element *e = member(r,o,key,TEXT);
  return e && equal_part(e->value,expected);
}

static int number(Reader *r, Element *o, const char *key, Kind kind, uint64_t expected) {
  Element *e = member(r,o,key,kind);
  uint64_t value = 0;
  size_t i;
  if (!e || !e->value.size || e->value.size > 20 ||
      (e->value.size > 1 && e->value.bytes[0] == '0')) return 0;
  for (i=0; i<e->value.size; ++i) {
    unsigned b = e->value.bytes[i];
    if (b < '0' || b > '9' || value > (UINT64_MAX-(b-'0'))/10) return 0;
    value = 10*value+(b-'0');
  }
  return value == expected;
}

static int half_byte(unsigned char c) {
  if (c >= '0' && c <= '9') return c-'0';
  if (c >= 'a' && c <= 'f') return c-'a'+10;
  if (c >= 'A' && c <= 'F') return c-'A'+10;
  return -1;
}

static int octets(Reader *r, Element *o, const char *key,
                  const unsigned char *expected, size_t size) {
  Element *e = member(r,o,key,TEXT);
  size_t i;
  if (!e || size > 65 || e->value.size != 2+size*2 ||
      e->value.bytes[0] != '0' || e->value.bytes[1] != 'x') return 0;
  for (i=0; i<size; ++i) {
    int a = half_byte(e->value.bytes[2*i+2]), b = half_byte(e->value.bytes[2*i+3]);
    if (a < 0 || b < 0 || 16*a+b != expected[i]) return 0;
  }
  return 1;
}
