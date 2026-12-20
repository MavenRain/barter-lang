#ifndef BARTER_SERVE_FIELD_H
#define BARTER_SERVE_FIELD_H
#include "mcp/json.h"

enum { SERVE_FIELD_WIRE = 16384, SERVE_FIELD_BYTES = 12288 };
/* Nonempty standard padded Base64 only, disjoint input and output.
   On error clear the result view and leave the destination untouched. */
int serve_field_decode(McpSpan encoded, char *dst, size_t cap, McpSpan *out);
int serve_field_encode(McpSpan binary, char *dst, size_t cap, McpSpan *out);
#endif
