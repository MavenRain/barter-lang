#include "contract.h"
int main(void) {
  ServeFrame frame = {0};
  FrameRequest request;
  McpSpan empty = {NULL,0};
  return serve_http_frame(&frame,empty,empty,FRAME_EOF,&request) != FRAME_REJECT;
}
