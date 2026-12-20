#ifndef BARTER_SERVE_ARGUMENT_PARSE_H
#define BARTER_SERVE_ARGUMENT_PARSE_H

#include <string.h>
#include "serve/argument_words.h"
#include "serve/argument_rows.h"

static inline ServeConfigResult argument_structure(const ServeSetting *settings,
                                                    unsigned count) {
  unsigned i, j, seen = 0;
  for (i = 0; i < count; ++i) {
    unsigned bit = 1u << settings[i].field;
    if (seen & bit) {
      for (j = 0; j < i; ++j) {
        if (settings[j].field == settings[i].field) {
          ArgumentRepeat repeat = argument_pair(2 + 2*j, 2 + 2*i,
                                                settings[j].value, settings[i].value);
          /* Equal repetitions point to the original occurrence. A
             conflicting repetition points to the second occurrence.
             Both expose only the role, never any value bytes. */
          unsigned key = repeat.equal ? repeat.earlier : repeat.later;
          return (ServeConfigResult){settings[key/2-1].field, SERVE_CFG_DUPLICATE};
        }
      }
    }
    seen |= bit;
  }
  for (i = SERVE_LISTEN; i <= SERVE_COUNTS; ++i)
    if (!(seen & (1u << i)))
      return (ServeConfigResult){(ServeConfigField)i, SERVE_CFG_MISSING};
  return (ServeConfigResult){SERVE_NO_FIELD, SERVE_CFG_OK};
}

static inline ServeConfigResult argument_resolve(ServeSetting *items,
    unsigned profile, int known_network, const ServeCandidateRows *candidate,
    const ServeReviewedRows *reference, const ServeTransportPolicy *policy,
    ServeConfig *out) {
  ArgumentTable offered, reviewed;
  ArgumentChoice a, b;
  ServeConfigReason reason;
  McpSpan selector = items[profile].value;
  if (!policy) return (ServeConfigResult){SERVE_FACILITATOR, SERVE_CFG_SHAPE};
  if (!candidate || !reference)
    return (ServeConfigResult){SERVE_PROFILE, SERVE_CFG_SHAPE};
  offered = (ArgumentTable){1, candidate, candidate->count, candidate->row};
  reviewed = (ArgumentTable){2, reference, reference->count, reference->row};
  reason = (ServeConfigReason)argument_shape(offered);
  if (reason == SERVE_CFG_OK) reason = (ServeConfigReason)argument_shape(reviewed);
  if (reason != SERVE_CFG_OK) return (ServeConfigResult){SERVE_PROFILE, reason};
  a = argument_search(offered, selector);
  b = argument_search(reviewed, selector);
  if (!known_network) return (ServeConfigResult){SERVE_PROFILE, SERVE_CFG_SYNTAX};
  if (a.matches > 1 || b.matches > 1)
    return (ServeConfigResult){SERVE_PROFILE, SERVE_CFG_DUPLICATE};
  if (!a.chosen || !b.chosen)
    return (ServeConfigResult){SERVE_PROFILE, SERVE_CFG_MISSING};
  items[profile].token = argument_project(a.chosen);
  return serve_config_validate(items, SERVE_COUNTS, b.chosen, policy, out);
}

static inline ServeArgumentResult argument_parse(ArgumentCursor *cursor,
    ServeSetting *items, const ServeCandidateRows *candidate,
    const ServeReviewedRows *reference, const ServeTransportPolicy *policy,
    ServeConfig *out) {
  ServeArgumentResult result = {SERVE_ARGS_BYPASS, {SERVE_NO_FIELD, SERVE_CFG_OK}};
  unsigned count = 0, profile = 0;
  int known_network = 0;
  memset(out, 0, sizeof *out);
  if (cursor->argc < 2 || !argument_word(cursor, SERVE_NO_FIELD).command)
    return result;
  argument_advance(cursor);
  result.route = SERVE_ARGS_SELECTED;
  if (cursor->argc > 2 + 2*SERVE_COUNTS) {
    result.config.reason = SERVE_CFG_EXCESS;
    return result;
  }
  while (cursor->next < cursor->argc) {
    ArgumentWord key = argument_word(cursor, SERVE_NO_FIELD);
    ServeConfigField field = key.status.field;
    ArgumentWord value;
    if (key.status.reason != SERVE_CFG_OK) {
      result.config = key.status;
      return result;
    }
    argument_advance(cursor);
    if (cursor->next == cursor->argc) {
      result.config = (ServeConfigResult){field, SERVE_CFG_NO_VALUE};
      return result;
    }
    value = argument_word(cursor, field);
    if (value.status.reason != SERVE_CFG_OK) {
      result.config = value.status;
      return result;
    }
    if (field == SERVE_PROFILE) {
      profile = count;
      known_network = value.known_network;
    }
    items[count++] = (ServeSetting){field, value.text, NULL};
    argument_advance(cursor);
  }
  result.config = argument_structure(items, count);
  if (result.config.reason == SERVE_CFG_OK)
    result.config = argument_resolve(items, profile, known_network,
                                     candidate, reference, policy, out);
  return result;
}
#endif
