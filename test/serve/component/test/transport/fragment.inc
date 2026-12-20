static void fragmented(void) {
  McpSpan all = TEXT(SIMPLE);
  size_t i;
  FrameRequest out;
  ServeFrame bytes_one = {0}, exact = {0}, extra = {0}, doubled = {0};
  CHECK(all.len == 99);
  for (i=0; i<=all.len; ++i) {
    McpSpan prefix = {all.data,i};
    ServeFrame f = {0};
    FrameState state = i == all.len ? FRAME_FULL : FRAME_WAIT;
    CHECK(feed(&f,prefix,FRAME_MORE,&out) == state);
    CHECK(feed(&f,all,FRAME_MORE,&out) == FRAME_FULL);
    CHECK(feed(&f,all,FRAME_BOUNDARY,&out) == FRAME_ACCEPT &&
          out.route == FRAME_CHECK && equals(out.body,"{}"));
    CHECK(feed(&bytes_one,prefix,FRAME_MORE,&out) == state);
    ++splits;
    if (i < all.len) {
      ServeFrame short_read = {0}, timeout = {0};
      CHECK(feed(&short_read,prefix,FRAME_EOF,&out) == FRAME_REJECT &&
            short_read.status == 400);
      ++cut_short;
      CHECK(feed(&timeout,prefix,FRAME_EXPIRED,&out) == FRAME_REJECT &&
            timeout.status == 408);
      ++timed_out;
    }
  }
  CHECK(feed(&bytes_one,all,FRAME_BOUNDARY,&out) == FRAME_ACCEPT &&
        out.route == FRAME_CHECK && equals(out.body,"{}"));
  CHECK(feed(&exact,all,FRAME_EOF,&out) == FRAME_ACCEPT && equals(out.body,"{}"));
  reset(SIMPLE);
  CHECK(feed(&extra,(McpSpan){bytes,have},FRAME_MORE,&out) == FRAME_FULL);
  CHECK(feed(&doubled,(McpSpan){bytes,have},FRAME_MORE,&out) == FRAME_FULL);
  push(SIMPLE);
  CHECK(feed(&extra,(McpSpan){bytes,all.len+1},FRAME_BOUNDARY,&out) == FRAME_REJECT &&
        extra.status == 400);
  CHECK(feed(&doubled,(McpSpan){bytes,have},FRAME_BOUNDARY,&out) == FRAME_REJECT &&
        doubled.status == 400);
}
