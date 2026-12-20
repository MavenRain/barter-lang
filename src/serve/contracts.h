#ifndef BARTER_SERVE_CONTRACTS_H
#define BARTER_SERVE_CONTRACTS_H

#include "mcp/mcp.h"
#include <stdint.h>

/* One reader, zero-initialized, per price observation. Feed arbitrary
   fragments. Only finish can expose a price, after a clean end of input. */
typedef struct {
  char bytes[200]; /* The producer's bound includes LF and a spare NUL. */
  size_t used;
  int failed, finished;
} ServePriceReader;

typedef enum { SERVE_READ_FAILED, SERVE_CLEAN_EOF } ServeEnd;
typedef enum {
  SERVE_UNAVAILABLE, SERVE_MALFORMED, SERVE_OUT_OF_RANGE,
  SERVE_EMPTY, SERVE_BAD_PRICE, SERVE_IO, SERVE_LIMIT, SERVE_REMOTE_ERROR,
  SERVE_PRICE_OK
} ServePriceStatus;

typedef struct {
  unsigned low, build, exports;
} ServeTiers;

typedef struct {
  ServePriceStatus status;
  uint64_t head, at;
  ServeTiers current, next;
} ServePrice;

void serve_price_feed(ServePriceReader *r, const char *bytes, size_t len);
ServePrice serve_price_finish(ServePriceReader *r, ServeEnd end);

typedef struct {
  McpTool tool;
  unsigned cents;
  char height[21]; /* Full decimal u64 and terminator. */
  char amount[7];  /* Decimal USDC atoms, at most 200000. */
} ServeQuote;

/* Exact decoded tool name. A failure clears the output. */
int serve_quote(const ServePrice *p, McpSpan name, ServeQuote *out);

typedef struct { unsigned char bytes[20]; } ServeAddress;

/* Decoded fields only. The caller owns the immutable spans through both
   comparisons and supplies the canonical resource for the requested tool.
   Only a missing method or flow ({NULL, 0}) has a default. */
typedef struct {
  ServeQuote quote;
  McpSpan scheme, network;
  ServeAddress asset, recipient;
  McpSpan method, flow;
  McpSpan domain_name, domain_version;
  McpSpan resource;
  unsigned timeout_seconds;
} ServeTerms;

typedef enum { SERVE_BLOCKED, SERVE_REQUOTE, SERVE_MATCH } ServeDecision;

/* Validation of a complete answer includes its shape, bounds and clean
   worker completion. Refusals have distinct shapes for check and fmt. */
typedef enum {
  SERVE_INCOMPLETE, SERVE_ANSWER, SERVE_CHECK_DIAGNOSTIC, SERVE_FMT_DIAGNOSTIC,
  SERVE_LOOKUP_MISS, SERVE_INVALID_CALL, SERVE_MALFORMED_RESULT,
  SERVE_CANCELLED, SERVE_TIMEOUT
} ServeResultKind;
typedef struct {
  McpOutcome outcome;
  ServeResultKind kind;
} ServeEvaluation;

/* A match is local eligibility only. The caller supplies independent
   observations and retains the terms actually verified. No transfer or
   assertion about settlement, expiry or delivery occurs here. */
ServeDecision serve_at_payment(const ServeTerms *current, const ServeTerms *paid);
int serve_billable(McpTool tool, ServeEvaluation result);
ServeDecision serve_before_settlement(const ServeTerms *verified,
                                      ServeEvaluation result,
                                      const ServeTerms *current);

typedef enum { SERVE_DIRECT, SERVE_MCP } ServeCarrier;
typedef enum {
  SERVE_INVALID_REQUEST, SERVE_TOOL_CALL, SERVE_DISCOVERY, SERVE_HANDSHAKE,
  SERVE_LIST_TOOLS, SERVE_LIFECYCLE
} ServeRequest;
typedef enum {
  SERVE_REJECT, SERVE_FREE, SERVE_HTTP_402, SERVE_MCP_TOOL_ERROR
} ServeChallenge;

/* Classification of an unpaid request, independent of transport I/O. */
ServeChallenge serve_challenge(ServeCarrier carrier, ServeRequest request);

#endif
