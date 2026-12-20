#include "contract.h"
#include "field.h"

int main(void) {
  ServeFrame frame = {0};
  FrameRequest request;
  McpSpan empty = {NULL, 0}, out;
  char dst[4];
  int decode = serve_field_decode(empty, dst, sizeof dst, &out);
  int encode = serve_field_encode(empty, dst, sizeof dst, &out);
  FrameState state = serve_http_frame(&frame, empty, empty, FRAME_EOF, &request);
  return decode || encode || state != FRAME_REJECT;
}
