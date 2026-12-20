#ifndef BARTER_SERVE_ARGUMENT_ROWS_H
#define BARTER_SERVE_ARGUMENT_ROWS_H

#include "serve/argument_match.h"

static inline int argument_shape(ArgumentTable table) {
  unsigned i;
  if (!table.identity || !table.rows || table.count > 2) return SERVE_CFG_SHAPE;
  for (i = 0; i < table.count; ++i) {
    const ServeProfileReference *row = argument_row(table.side, table.rows, i);
    if (!row || !row->network.data) return SERVE_CFG_SHAPE;
    if (!row->network.len || row->network.len > 12) return SERVE_CFG_LENGTH;
  }
  return SERVE_CFG_OK;
}

/* Complete each traversal, including a second matching row. Never
   project a token from just the first match. */
static inline ArgumentChoice argument_search(ArgumentTable table, McpSpan selector) {
  ArgumentChoice answer = {NULL,0};
  unsigned i;
  for (i = 0; i < table.count; ++i) {
    const ServeProfileReference *row = argument_row(table.side, table.rows, i);
    if (argument_match(selector, row->network)) {
      ++answer.matches;
      answer.chosen = answer.matches == 1 ? row : NULL;
    }
  }
  return answer;
}
#endif
