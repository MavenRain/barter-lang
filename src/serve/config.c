/* Local configuration only. No dispatch, resolution or filesystem access. */
#include "serve/config.h"

#include <string.h>

#define LITERAL(s) ((McpSpan){(s), sizeof(s) - 1})

static ServeConfigResult result(ServeConfigField field, ServeConfigReason why) {
  ServeConfigResult r = {field, why};
  return r;
}

static ServeConfigReason bounded(McpSpan s, size_t cap) {
  if (s.len > cap) return SERVE_CFG_LENGTH;
  if (!s.data) return s.len ? SERVE_CFG_SHAPE : SERVE_CFG_NO_VALUE;
  return s.len ? SERVE_CFG_OK : SERVE_CFG_LENGTH;
}

/* All span operations below use bounded, readable inputs. */
static int equal(McpSpan a, McpSpan b) {
  return a.len == b.len && !memcmp(a.data, b.data, a.len);
}

static int starts(McpSpan s, McpSpan prefix) {
  return s.len >= prefix.len && !memcmp(s.data, prefix.data, prefix.len);
}

static int digit(char c) {
  return c >= '0' && c <= '9';
}

static int lower(char c) {
  return c >= 'a' && c <= 'z';
}

static ServeConfigReason port(McpSpan s, uint16_t *out) {
  uint32_t n = 0;
  size_t i;
  ServeConfigReason why = bounded(s, 5);
  if (why != SERVE_CFG_OK) return why;
  if (s.len > 1 && s.data[0] == '0') return SERVE_CFG_SYNTAX;
  for (i = 0; i < s.len; ++i) {
    if (!digit(s.data[i])) return SERVE_CFG_SYNTAX;
    n = 10*n + (unsigned)(s.data[i] - '0');
  }
  if (!n || n > 65535) return SERVE_CFG_RANGE;
  *out = (uint16_t)n;
  return SERVE_CFG_OK;
}

static int dns_name(McpSpan host) {
  size_t i, start = 0;
  if (host.len > 253) return 0;
  for (i = 0; i <= host.len; ++i) {
    if (i < host.len && host.data[i] != '.') {
      char c = host.data[i];
      if (!lower(c) && !digit(c) && c != '-') return 0;
    } else {
      size_t len = i - start;
      if (!len || len > 63 || host.data[start] == '-' || host.data[i-1] == '-')
        return 0;
      if (i == host.len) {
        McpSpan last = {host.data + start, len};
        return start != 0 && lower(last.data[0]) && !equal(last, LITERAL("localhost"));
      }
      start = i + 1;
    }
  }
  return 0;
}

/* Both path roles require a final name. Operation suffixes are reserved
   only on the facilitator base. */
static int path(McpSpan s, int base) {
  size_t i, start = 1;
  if (!s.len || s.data[0] != '/') return 0;
  for (i = 1; i <= s.len; ++i) {
    if (i < s.len && s.data[i] != '/') {
      char c = s.data[i];
      if (!lower(c) && !(c >= 'A' && c <= 'Z') && !digit(c) &&
          c != '-' && c != '_' && c != '.' && c != '~') return 0;
    } else {
      McpSpan part = {s.data + start, i - start};
      if (!part.len || equal(part, LITERAL(".")) || equal(part, LITERAL("..")))
        return 0;
      if (base && i == s.len &&
          (equal(part, LITERAL("verify")) || equal(part, LITERAL("settle"))))
        return 0;
      start = i + 1;
    }
  }
  return 1;
}

static int https(McpSpan s, int allow_path) {
  McpSpan scheme = LITERAL("https://");
  size_t i = scheme.len;
  if (!starts(s, scheme)) return 0;
  while (i < s.len && s.data[i] != ':' && s.data[i] != '/') ++i;
  if (!dns_name((McpSpan){s.data + scheme.len, i - scheme.len})) return 0;
  if (i < s.len && s.data[i] == ':') {
    uint16_t number;
    size_t start = ++i;
    while (i < s.len && s.data[i] != '/') ++i;
    if (port((McpSpan){s.data + start, i - start}, &number) != SERVE_CFG_OK)
      return 0;
  }
  return i == s.len || (allow_path && path((McpSpan){s.data + i, s.len - i}, 1));
}

static ServeConfigReason facilitator(McpSpan s, const ServeTransportPolicy *policy,
                                     uint16_t listen, uint16_t price) {
  McpSpan scheme = LITERAL("http://"), host = LITERAL("127.0.0.1:");
  uint16_t number;
  if (policy->transport == SERVE_HTTPS) {
    if (policy->assigned_port) return SERVE_CFG_POLICY;
    return https(s, 1) ? SERVE_CFG_OK : SERVE_CFG_SYNTAX;
  }
  if (policy->transport != SERVE_TEST_LOOPBACK) return SERVE_CFG_POLICY;
  if (!policy->assigned_port || policy->assigned_port > 65535) return SERVE_CFG_RANGE;
  if (!starts(s, scheme)) return SERVE_CFG_SYNTAX;
  s.data += scheme.len;
  s.len -= scheme.len;
  if (!starts(s, host)) return SERVE_CFG_SYNTAX;
  s.data += host.len;
  s.len -= host.len;
  if (port(s, &number) != SERVE_CFG_OK) return SERVE_CFG_SYNTAX;
  if (number != policy->assigned_port) return SERVE_CFG_POLICY;
  if (number == listen || number == price) return SERVE_CFG_CONFLICT;
  return SERVE_CFG_OK;
}

static int hex_digit(char c) {
  if (digit(c)) return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static const ServeConfigProfile empty_profile;

static ServeConfigReason recipient(McpSpan s, ServeAddress *out) {
  size_t i;
  ServeConfigReason why = bounded(s, 2 + 2*sizeof out->bytes);
  if (why != SERVE_CFG_OK) return why;
  if (s.len != 2 + 2*sizeof out->bytes) return SERVE_CFG_LENGTH;
  if (!starts(s, LITERAL("0x"))) return SERVE_CFG_SYNTAX;
  for (i = 0; i < sizeof out->bytes; ++i) {
    int hi = hex_digit(s.data[2 + 2*i]), lo = hex_digit(s.data[3 + 2*i]);
    if (hi < 0 || lo < 0) return SERVE_CFG_SYNTAX;
    out->bytes[i] = (unsigned char)(hi * 16 + lo);
  }
  if (!memcmp(out->bytes, empty_profile.asset.bytes, sizeof out->bytes))
    return SERVE_CFG_RANGE;
  return SERVE_CFG_OK;
}

static ServeConfigReason domain_text(McpSpan s, size_t cap) {
  size_t i;
  ServeConfigReason why = bounded(s, cap);
  if (why != SERVE_CFG_OK) return why;
  if (s.data[0] == ' ' || s.data[s.len-1] == ' ') return SERVE_CFG_SYNTAX;
  for (i = 0; i < s.len; ++i) {
    unsigned char c = (unsigned char)s.data[i];
    if (c < 32 || c > 126) return SERVE_CFG_SYNTAX;
  }
  return SERVE_CFG_OK;
}

static ServeConfigReason row(McpSpan network, const ServeTokenInput *token,
                             ServeTransport transport) {
  ServeConfigReason why = bounded(network, sizeof empty_profile.network.bytes);
  if (why != SERVE_CFG_OK) return why;
  if (equal(network, LITERAL("eip155:8453"))) {
    if (transport != SERVE_HTTPS) return SERVE_CFG_POLICY;
  } else if (equal(network, LITERAL("eip155:84532"))) {
    if (transport != SERVE_HTTPS && transport != SERVE_TEST_LOOPBACK)
      return SERVE_CFG_POLICY;
  } else return SERVE_CFG_SYNTAX;

  why = bounded(token->asset, sizeof empty_profile.asset.bytes);
  if (why != SERVE_CFG_OK) return why;
  if (token->asset.len != sizeof empty_profile.asset.bytes) return SERVE_CFG_LENGTH;
  if (token->decimals != 6 ||
      !memcmp(token->asset.data, empty_profile.asset.bytes, sizeof empty_profile.asset.bytes))
    return SERVE_CFG_RANGE;
  why = domain_text(token->domain_name, sizeof empty_profile.domain_name.bytes);
  if (why != SERVE_CFG_OK) return why;
  return domain_text(token->domain_version, sizeof empty_profile.domain_version.bytes);
}

static ServeConfigReason profile(const ServeSetting *selection,
                                 const ServeProfileReference *reference,
                                 ServeTransport transport) {
  const ServeTokenInput *candidate = selection->token, *expected;
  ServeConfigReason why;
  if (!candidate || !reference) return SERVE_CFG_SHAPE;
  expected = &reference->token;
  if (candidate == expected) return SERVE_CFG_POLICY;
  why = row(selection->value, candidate, transport);
  if (why != SERVE_CFG_OK) return why;
  why = row(reference->network, expected, transport);
  if (why != SERVE_CFG_OK) return why;
  if (!equal(selection->value, reference->network) ||
      !equal(candidate->asset, expected->asset) ||
      candidate->decimals != expected->decimals ||
      !equal(candidate->domain_name, expected->domain_name) ||
      !equal(candidate->domain_version, expected->domain_version))
    return SERVE_CFG_POLICY;
  return SERVE_CFG_OK;
}

/* Preserve multiplicity until we have ruled out duplicate and extra inputs. */
static ServeConfigResult collect(const ServeSetting *settings, size_t count,
                                 const ServeSetting **by_field) {
  size_t i;
  if (count > SERVE_COUNTS) return result(SERVE_NO_FIELD, SERVE_CFG_EXCESS);
  if (!settings && count) return result(SERVE_NO_FIELD, SERVE_CFG_SHAPE);
  for (i = 0; i < count; ++i) {
    ServeConfigField field = settings[i].field;
    if (field == SERVE_NO_FIELD || (unsigned)field > SERVE_COUNTS)
      return result(field == SERVE_POSITIONAL ? field : SERVE_UNKNOWN, SERVE_CFG_UNEXPECTED);
    if (by_field[field]) return result(field, SERVE_CFG_DUPLICATE);
    if (field != SERVE_PROFILE && settings[i].token) return result(field, SERVE_CFG_SHAPE);
    by_field[field] = &settings[i];
  }
  for (i = SERVE_LISTEN; i <= SERVE_COUNTS; ++i) {
    if (!by_field[i]) return result((ServeConfigField)i, SERVE_CFG_MISSING);
  }
  return result(SERVE_NO_FIELD, SERVE_CFG_OK);
}

/* Copy only validated spans into their corresponding fixed-size fields. */
static size_t copy(char *dst, McpSpan src) {
  memcpy(dst, src.data, src.len);
  return src.len;
}

ServeConfigResult serve_config_validate(const ServeSetting *settings, size_t count,
                                        const ServeProfileReference *reference,
                                        const ServeTransportPolicy *policy,
                                        ServeConfig *out) {
  const ServeSetting *fields[SERVE_COUNTS + 1] = {NULL};
  const ServeTokenInput *token;
  McpSpan origin, base, counts;
  uint16_t listen, price;
  ServeAddress pay_to;
  ServeConfigResult found;
  ServeConfigReason why;
  if (!out) return result(SERVE_NO_FIELD, SERVE_CFG_SHAPE);
  memset(out, 0, sizeof *out);
  found = collect(settings, count, fields);
  if (found.reason != SERVE_CFG_OK) return found;

  why = port(fields[SERVE_LISTEN]->value, &listen);
  if (why != SERVE_CFG_OK) return result(SERVE_LISTEN, why);
  why = port(fields[SERVE_PRICE_PORT]->value, &price);
  if (why != SERVE_CFG_OK) return result(SERVE_PRICE_PORT, why);
  if (listen == price) return result(SERVE_PRICE_PORT, SERVE_CFG_CONFLICT);

  origin = fields[SERVE_ORIGIN]->value;
  why = bounded(origin, sizeof out->origin.bytes);
  if (why != SERVE_CFG_OK) return result(SERVE_ORIGIN, why);
  if (!https(origin, 0)) return result(SERVE_ORIGIN, SERVE_CFG_SYNTAX);
  base = fields[SERVE_FACILITATOR]->value;
  why = bounded(base, sizeof out->facilitator.bytes);
  if (why != SERVE_CFG_OK) return result(SERVE_FACILITATOR, why);
  if (!policy) return result(SERVE_FACILITATOR, SERVE_CFG_SHAPE);
  why = facilitator(base, policy, listen, price);
  if (why != SERVE_CFG_OK) return result(SERVE_FACILITATOR, why);

  why = recipient(fields[SERVE_PAY_TO]->value, &pay_to);
  if (why != SERVE_CFG_OK) return result(SERVE_PAY_TO, why);
  why = profile(fields[SERVE_PROFILE], reference, policy->transport);
  if (why != SERVE_CFG_OK) return result(SERVE_PROFILE, why);
  counts = fields[SERVE_COUNTS]->value;
  why = bounded(counts, sizeof out->counts.bytes);
  if (why != SERVE_CFG_OK) return result(SERVE_COUNTS, why);
  if (!path(counts, 0)) return result(SERVE_COUNTS, SERVE_CFG_SYNTAX);

  /* No partially validated configuration can escape. */
  out->listen = (ServeLocalEndpoint){{127, 0, 0, 1}, listen};
  out->price = (ServeLocalEndpoint){{127, 0, 0, 1}, price};
  out->origin.len = copy(out->origin.bytes, origin);
  out->facilitator.len = copy(out->facilitator.bytes, base);
  out->recipient = pay_to;
  token = fields[SERVE_PROFILE]->token;
  out->profile.network.len = copy(out->profile.network.bytes, fields[SERVE_PROFILE]->value);
  memcpy(out->profile.asset.bytes, token->asset.data, sizeof out->profile.asset.bytes);
  out->profile.decimals = token->decimals;
  out->profile.domain_name.len = copy(out->profile.domain_name.bytes, token->domain_name);
  out->profile.domain_version.len = copy(out->profile.domain_version.bytes, token->domain_version);
  out->counts.len = copy(out->counts.bytes, counts);
  return result(SERVE_NO_FIELD, SERVE_CFG_OK);
}
