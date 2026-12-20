#ifndef TEST_TRANSPORT_FIELD_H
#define TEST_TRANSPORT_FIELD_H

#include "mcp/json.h"

/* Nonempty, standard padded Base64. No terminator, whitespace, aliases
   or nonzero padding bits. Inputs and destinations are disjoint. Return
   one with a counted view of the destination, or zero with a null view.
   Failure exposes no prefix and does not modify the destination. */
int serve_field_decode(McpSpan encoded, char *dst, size_t cap, McpSpan *out);
int serve_field_encode(McpSpan binary, char *dst, size_t cap, McpSpan *out);

#endif
