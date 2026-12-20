#ifndef BARTER_MCP_JSON_H
#define BARTER_MCP_JSON_H

#include <stddef.h>

/* Wire limits count bytes after decoding, except for the line before LF. */
#define MCP_LINE_MAX ((size_t)8 << 20)
#define MCP_KEY_MAX 256u
#define MCP_ID_MAX 256u
#define MCP_VERSION_MAX 128u
#define MCP_TOKENS 8192u
#define MCP_DEPTH 32u
#define MCP_MEMBERS 256u

typedef struct {
  const char *data;
  size_t len;
} McpSpan;

typedef enum {
  MCP_OBJECT, MCP_ARRAY, MCP_STRING, MCP_INTEGER, MCP_NUMBER, MCP_TRUE, MCP_FALSE, MCP_NULL
} McpKind;

typedef struct McpValue McpValue;
struct McpValue {
  McpKind kind;
  McpSpan key;   /* Only for members of objects. */
  McpSpan text;  /* Decoded string or original decimal number. */
  McpValue *child;
  McpValue *next;
};

typedef struct {
  McpValue nodes[MCP_TOKENS];
} McpDocument;

typedef enum {
  MCP_PARSED, MCP_MALFORMED, MCP_DUPLICATE, MCP_LIMIT
} McpParse;

/* Decodes strings in the frame itself. The root is nodes[0] on success
   or duplicate keys. Spans borrow the frame and need not be NUL terminated. */
McpParse mcp_parse(McpDocument *doc, char *line, size_t len);
int mcp_equal(McpSpan span, const char *literal);
const McpValue *mcp_get(const McpValue *object, const char *key);
int mcp_is(const McpValue *v, const char *literal);

/* Fixed storage, no trailing NUL. Never send the buffer after failure. */
typedef struct {
  char *data;
  size_t len, cap;
  int failed;
} McpWriter;

void mcp_append(McpWriter *w, McpSpan bytes);
void mcp_put(McpWriter *w, const char *literal);
void mcp_quote(McpWriter *w, McpSpan text);
void mcp_string(McpWriter *w, const char *text);

#endif
