/* T2 Noir library export for `langc [--kit] noir PROG`. */
#ifndef LANG_FRONT_NOIR_H
#define LANG_FRONT_NOIR_H

#include <stdio.h>

#include "front/core.h"

/* Writes the T2 Noir library for the checked program on M to OUT: the
   circomlib Poseidon constants, the pub globals N_<P>, T_<P> and Q_<P> for
   each closed program Params definition P in def order, and the fixed
   barter-lang relations (r_intent, r_cross, r_elig, r_share). All refusals
   (REFUSE_NOIR: clashing Noir names or counts above the u32 range) happen
   before the first byte is written. Returns 1, or 0 after a diagnostic on
   DIAG. */
int report_noir(Machine *m, FILE *out, Diag *diag);

#endif
