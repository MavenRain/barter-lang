#include "serve/frame.h"
#include "serve/field.h"
#include <string.h>

#include "http_text.h"
#include "http_accept.h"
#include "http_head.h"

static FrameState reject_frame(ServeFrame *f, unsigned status) {
  f->status = status;
  f->partial = (FrameRequest){0};
  f->state = FRAME_REJECT;
  return f->state;
}

/* Scan each incoming header octet once, even across single-byte reads.
   Until the empty line, wanted records the end of the request line.
   Afterwards it is the exact body length. No body byte is interpreted. */
static unsigned scan_headers(ServeFrame *f, McpSpan input, McpSpan origin) {
  while (f->consumed < input.len) {
    size_t i = f->consumed++;
    unsigned char c = (unsigned char)input.data[i];
    if (!f->wanted && i >= HTTP_REQUEST_LINE) return 414;
    if (i >= HTTP_HEADERS) return 431;
    if ((i && input.data[i-1] == '\r' && c != '\n') ||
        (c == '\n' && (!i || input.data[i-1] != '\r'))) return 400;
    if (c == '\n') {
      if (!f->wanted) f->wanted = i + 1;
      if (i >= 3 && input.data[i-2] == '\n') {
        f->headers = i + 1;
        return http_head(f, origin);
      }
    } else if (c != '\r' && c != '\t' && (c < 32 || c > 126)) {
      return 400;
    }
  }
  if (!f->wanted && f->consumed >= HTTP_REQUEST_LINE) return 414;
  return f->consumed >= HTTP_HEADERS ? 431 : 0;
}

FrameState serve_http_frame(ServeFrame *f, McpSpan configured_origin,
                            McpSpan available, FrameInput signal, FrameRequest *out) {
  size_t total;
  unsigned error;
  if (out) *out = (FrameRequest){0};
  if (!f) return FRAME_REJECT;
  if (!out || (!available.data && available.len) || available.len < f->consumed ||
      (f->base && f->base != available.data)) {
    f->consumed = 0;
    return reject_frame(f, 400);
  }
  if (f->state == FRAME_REJECT) return FRAME_REJECT;
  if (f->state == FRAME_ACCEPT || (unsigned)signal > FRAME_EXPIRED)
    return reject_frame(f, 400);
  if (signal == FRAME_EXPIRED) return reject_frame(f, 408);
  if (!f->base) f->base = available.data;
  if (!f->headers) {
    error = scan_headers(f, available, configured_origin);
    if (error) return reject_frame(f, error);
  }
  total = f->headers + f->wanted;
  if (!f->headers || available.len < total) {
    f->consumed = available.len;
    if (signal != FRAME_MORE) return reject_frame(f, 400);
    f->state = FRAME_WAIT;
    return f->state;
  }
  if (available.len != total) return reject_frame(f, 400);
  f->consumed = total;
  if (signal == FRAME_MORE) {
    f->state = FRAME_FULL;
    return f->state;
  }
  if (f->wanted) f->partial.body = (McpSpan){f->base + f->headers, f->wanted};
  *out = f->partial;
  f->state = FRAME_ACCEPT;
  return f->state;
}
