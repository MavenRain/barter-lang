#ifndef BARTER_SERVE_ARGUMENT_ACCESS_H
#define BARTER_SERVE_ARGUMENT_ACCESS_H

#include "serve/argument_types.h"

static inline const char *argument_slot(char *const *vector, int index) {
  return vector[index];
}

static inline unsigned char argument_octet(const char *address, size_t offset) {
  return (unsigned char)address[offset];
}

static inline unsigned char argument_peer_byte(const char *address, size_t offset) {
  return (unsigned char)address[offset];
}

static inline const ServeProfileReference *argument_row(
    unsigned side, const ServeProfileReference *const *rows, unsigned index) {
  (void)side;
  return rows[index];
}

static inline const ServeTokenInput *argument_project(const ServeProfileReference *row) {
  return &row->token;
}

#include "serve/argument_scan.h"
#endif
