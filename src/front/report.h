/* Static JSON report writer for `langc [--kit] report PROG`
   (schema barter-t5-static-v1). */
#ifndef LANG_FRONT_REPORT_H
#define LANG_FRONT_REPORT_H

#include <stdio.h>

#include "front/check.h"

/* Formats the single-line static JSON record in memory and writes it with a
   trailing LF to OUT. M may be NULL when loading failed before the checker
   ran. OK is 1 when the program passed, 0 when it was refused. Returns 1 on
   success, or 0 on allocation or write failure (leaving OUT untouched on
   allocation failure). */
int report_static_json(FILE *out, const char *path, CheckMode mode, int ok,
                       Machine *m, const Diag *diag,
                       const CheckProgress *progress);

#endif
