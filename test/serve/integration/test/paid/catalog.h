#ifndef TEST_PAID_CATALOG_H
#define TEST_PAID_CATALOG_H

#include <stddef.h>

/* Full expected list-base object, excluding the terminating NUL.
   Zero means the buffer cannot hold the object and its terminator. */
size_t paid_catalog(char *dst, size_t size);

#endif
