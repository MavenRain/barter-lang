/* Static JSON report writer for `langc [--kit] report PROG`
   (schema barter-t5-static-v1). */
#ifndef LANG_FRONT_REPORT_H
#define LANG_FRONT_REPORT_H

#include <stdio.h>

#include "front/check.h"

/* Read-only domain inventory shared with authoring. No report generation
   or checker state is needed. An unclassified name returns NULL. */
size_t report_law_count(void);
const char *report_law_group(const char *name);

/* Formats the single-line static JSON record in memory and writes it with a
   trailing LF to OUT. M may be NULL when loading failed before the checker
   ran. OK is 1 when the program passed, 0 when it was refused. Returns 1 on
   success, or 0 on allocation or write failure (leaving OUT untouched on
   allocation failure). */
int report_static_json(FILE *out, const char *path, CheckMode mode, int ok,
                       Machine *m, const Diag *diag,
                       const CheckProgress *progress);

#endif
