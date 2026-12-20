/* Restore every byte even on disagreement. Alterations stay in the
   verifier's address space and can never reach the meter's input files. */
static int change_copy(ReplayInput *in, const Copies *copies, Span bytes,
                       size_t at, Verdict reason) {
  Playback observed;
  Verdict v;
  if (at >= bytes.n) return 0;
  bytes.p[at] ^= 1;
  v = replay_read(&observed,in,copies);
  bytes.p[at] ^= 1;
  if (v != reason) return 0;
  ++in->rejected;
  return 1;
}

static int replay_sensitivity(ReplayInput *in, const Copies *copies, Playback *w) {
  Playback again;
  Span amount = w->answer;
  static const char label[] = "\r\nPAYMENT-REQUIRED: ";
  size_t pos = offset_of(amount,label,sizeof label-1);
  size_t last = offset_of(w->control,"HTTP/1.1 ",9);
  size_t consumed = offsetof(StubMessage,totals)+offsetof(StubTotals,consumed);
  Verdict v;
  if (!in->stream.n || !in->counts.n || pos >= amount.n || last >= w->control.n)
    return 0;
  if (!change_copy(in,copies,in->stream,3,ORDER) ||
      !change_copy(in,copies,w->banner,0,CHANNEL) ||
      !change_copy(in,copies,w->first_update,w->first_update.n-1,FILE_BYTES) ||
      !change_copy(in,copies,w->last_update,0,FILE_BYTES) ||
      !change_copy(in,copies,w->observation,0,PRICE) ||
      !change_copy(in,copies,w->bound,offsetof(WatchEvent,value),PRICE) ||
      !change_copy(in,copies,w->bound,offsetof(WatchEvent,data),PRICE) ||
      !change_copy(in,copies,w->exchange,0,CASE) ||
      !change_copy(in,copies,amount,pos+sizeof label-1,ANSWER_BYTES) ||
      !change_copy(in,copies,w->control,last+9,ANSWER_BYTES) ||
      !change_copy(in,copies,w->reader.sites.count,0,COUNTS) ||
      !change_copy(in,copies,in->counts,0,FILE_BYTES) ||
      !change_copy(in,copies,in->actual,FOUR_LINES,FILE_BYTES) ||
      !change_copy(in,copies,w->close_event,consumed,TOTAL)) return 0;
  for (unsigned i = 0; i < 3; ++i)
    if (!change_copy(in,copies,w->child[i],15,REAP)) return 0;
  --in->stream.n;
  v = replay_read(&again,in,copies);
  ++in->stream.n;
  if (v != FRAME) return 0;
  ++in->rejected;
  return in->rejected == 18 && replay_read(&again,in,copies) == GOOD;
}
