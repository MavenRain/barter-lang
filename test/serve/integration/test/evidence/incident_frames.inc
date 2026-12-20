/* Re-read complete peer reports without depending on the positions
   saved by the accounting pass. The journals have already passed it. */
static int frame_pair(const Trial *t, Span *responses) {
  Span left = t->frames;
  unsigned order = 0, filled = 0, pending = 0;
  while (left.n) {
    Span current;
    uint32_t type;
    if (left.n < 12 || read_be(left.p) != ++order ||
        read_be(left.p+8) > left.n-12) return 0;
    current = (Span){left.p+12,read_be(left.p+8)};
    type = read_be(left.p+4);
    left.p += 12+current.n;
    left.n -= 12+current.n;
    if (pending && type != JOURNAL_STUB) return 0;
    if (type != JOURNAL_STUB) continue;
    if (pending == 1) {
      if (!begins(current,filled ? "POST /settle HTTP/1.1\r\n" :
                                   "POST /verify HTTP/1.1\r\n")) return 0;
      pending = 2;
    } else if (pending == 2) {
      responses[filled++] = current;
      pending = 0;
    } else {
      StubMessage event;
      if (current.n != sizeof event) return 0;
      memcpy(&event,current.p,sizeof event);
      if (event.action == STUB_FINISHED) {
        if (filled >= 2 || event.step != (filled ? DO_SETTLE : DO_VERIFY)) return 0;
        pending = 1;
      }
    }
  }
  return !pending && filled == 2;
}

static int wire_change(const Examination *x, int verify, Span raw, size_t index) {
  unsigned char save;
  int denied;
  if (index >= raw.n) return 0;
  save = raw.p[index];
  raw.p[index] = save == '1' ? '2' : '1';
  denied = !wire_image(x,verify,raw);
  raw.p[index] = save;
  return denied && wire_image(x,verify,raw);
}

static int frames_exact(const Examination *x, const Trial *t, unsigned *checks) {
  Span f[2];
  if (!frame_pair(t,f) || !wire_image(x,1,f[0]) || !wire_image(x,0,f[1])) return 0;
  if (f[0].n < 3 || !wire_change(x,1,f[0],f[0].n-3)) return 0;
  if (f[1].n) {
    static const char tag[] = "\"amount\":\"";
    size_t at = offset_of(f[1],tag,sizeof tag-1);
    at = at == f[1].n ? f[1].n-1 : at+sizeof tag-1;
    if (!wire_change(x,0,f[1],0) || !wire_change(x,0,f[1],at)) return 0;
  } else {
    unsigned char one = 'x';
    if (wire_image(x,0,(Span){&one,1}) || wire_image(x,0,f[0])) return 0;
  }
  *checks += 3;
  return wire_image(x,1,f[0]) && wire_image(x,0,f[1]);
}
