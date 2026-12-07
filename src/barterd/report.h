/* JSON report writer for barterd replay (schema barter-t5-replay-v1). */
#ifndef BARTER_REPORT_H
#define BARTER_REPORT_H

#include <stdio.h>

#include "replay.h"

/* Formats the complete single-line JSON record in memory and writes it with
 * a trailing LF to OUT. Returns 1 on success, 0 on allocation or write error
 * (writing nothing to OUT on an allocation error). */
int report_write_json(FILE *out, const ReplayEnd *end, const ReplayRec *rec);

#endif
