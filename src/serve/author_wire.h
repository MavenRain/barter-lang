#ifndef BARTER_SERVE_AUTHOR_WIRE_H
#define BARTER_SERVE_AUTHOR_WIRE_H

#include "serve/author.h"
#include <string.h>

/* Host-order words on a private, single-use socketpair. No native
   structs, pointers, deadlines, paths or configuration cross it.
   The request is job, tool, length, then exactly that many bytes.
   A half-close from the owner means abandon the job at any phase. */
#define AUTHOR_SOURCE_LIMIT ((size_t)1 << 20)
#define AUTHOR_CHUNK ((size_t)65536)
enum {
  AR_JOB, AR_PID, AR_STATE, AR_STATUS, AR_EOF, AR_OUTCOME, AR_SIZE, AR_END
};
#define AUTHOR_ACK (2 * sizeof(uint64_t))

/* Recheck the decoded S15 argument contract on both sides. */
static inline int author_argument(const McpCall *call) {
  McpSpan s = call->input;
  if (s.len > AUTHOR_SOURCE_LIMIT || (s.len && !s.data)) return 0;
  switch (call->tool) {
    case MCP_LIST_BASE: return !s.len;
    case MCP_CHECK:
    case MCP_FMT: return !s.len || !memchr(s.data,0,s.len);
    case MCP_EXPLAIN:
    case MCP_SHOW_LAW:
      if (!s.len || s.len>128) return 0;
      for (size_t i=0;i<s.len;++i) {
        char c = s.data[i];
        if (c>='A' && c<='Z') continue;
        if (call->tool==MCP_SHOW_LAW && c>='a' && c<='z') continue;
        if (!i || (c!='_' && !(c>='0' && c<='9'))) return 0;
      }
      return 1;
  }
  return 0;
}

int serve_author_process(void);
#endif
