#ifndef BARTER_SERVE_CONFIG_H
#define BARTER_SERVE_CONFIG_H

#include "serve/contracts.h"

/* Exactly seven occurrences. Preserve unknown and positional input. */
typedef enum {
  SERVE_NO_FIELD, SERVE_LISTEN, SERVE_PRICE_PORT, SERVE_ORIGIN,
  SERVE_FACILITATOR, SERVE_PAY_TO, SERVE_PROFILE, SERVE_COUNTS,
  SERVE_UNKNOWN, SERVE_POSITIONAL
} ServeConfigField;

typedef struct {
  McpSpan asset; /* Binary, exactly 20 bytes. */
  unsigned decimals;
  McpSpan domain_name, domain_version;
} ServeTokenInput;

typedef struct {
  ServeConfigField field;
  McpSpan value; /* Explicit network selection for SERVE_PROFILE. */
  const ServeTokenInput *token; /* Resolved candidate, only on that occurrence. */
} ServeSetting;

/* The caller supplies a separately sourced row, never the candidate itself.
   Equality checks consistency only. This unit cannot establish provenance. */
typedef struct {
  McpSpan network;
  ServeTokenInput token;
} ServeProfileReference;

typedef enum { SERVE_HTTPS = 1, SERVE_TEST_LOOPBACK } ServeTransport;
typedef struct {
  ServeTransport transport;
  unsigned assigned_port; /* Zero for HTTPS, independently assigned for test. */
} ServeTransportPolicy;

typedef struct {
  unsigned char ipv4[4];
  uint16_t port;
} ServeLocalEndpoint;

typedef struct {
  struct { char bytes[12]; size_t len; } network;
  ServeAddress asset;
  unsigned decimals;
  struct { char bytes[128]; size_t len; } domain_name;
  struct { char bytes[32]; size_t len; } domain_version;
} ServeConfigProfile;

/* Owned, length-delimited bytes. Unused capacity is zero. A full field
   has no terminator. */
typedef struct {
  ServeLocalEndpoint listen, price;
  struct { char bytes[267]; size_t len; } origin;
  struct { char bytes[512]; size_t len; } facilitator;
  ServeAddress recipient;
  ServeConfigProfile profile;
  struct { char bytes[1024]; size_t len; } counts;
} ServeConfig;

typedef enum {
  SERVE_CFG_OK, SERVE_CFG_SHAPE, SERVE_CFG_EXCESS, SERVE_CFG_UNEXPECTED,
  SERVE_CFG_MISSING, SERVE_CFG_DUPLICATE, SERVE_CFG_NO_VALUE,
  SERVE_CFG_LENGTH, SERVE_CFG_SYNTAX, SERVE_CFG_RANGE, SERVE_CFG_CONFLICT,
  SERVE_CFG_POLICY
} ServeConfigReason;

typedef struct {
  ServeConfigField field;
  ServeConfigReason reason;
} ServeConfigResult;

/* Inputs are immutable through the call and disjoint from out. Null spans
   with length zero mean missing values. Every in-range, non-null span must
   have that many readable bytes. Failure clears all fields of non-null out.
   Success is a local shape check only, never permission to start a service. */
ServeConfigResult serve_config_validate(const ServeSetting *settings, size_t count,
                                        const ServeProfileReference *reference,
                                        const ServeTransportPolicy *policy,
                                        ServeConfig *out);

#endif
