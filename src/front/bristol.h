/* T4 Bristol Fashion Boolean circuit export for `langc [--kit] bristol PROG`.
   Writes one canonical circuit (`cross`) for the swap crossing inequality
   `wl*so + hc*m + s*so <= wl*o + hc*so + s*m` at amount width AMT (1..64)
   and height width HT (1..32).

   Format summary:
     Line 1: G W (gate count and wire count, W = 3*AMT + 3*HT + G)
     Line 2: 6 AMT AMT HT HT HT AMT (inputs o, m, wl, s, hc, so; LSB first)
     Line 3: 1 1 (one output wire W - 1: 1 = cross, 0 = no cross)
     Line 4: empty line
     Gates: `2 1 a b o XOR`, `2 1 a b o AND`, `1 1 a o INV` (gate k writes
            wire 3*AMT + 3*HT + k; no trailing space; LF line ends).

   Static AND bound:
     Band(A, H) = 12*A*H - A + 5*H + 4.
     Equality holds for A >= 2 and H >= 2; the H = 1 and A = 1 edges lie
     strictly below Band(A, H). */
#ifndef LANG_FRONT_BRISTOL_H
#define LANG_FRONT_BRISTOL_H

#include <stdint.h>
#include <stdio.h>

#include "front/core.h"

#define BRISTOL_GATE_MAX 131072u
#define BRISTOL_AMT_MIN 1u
#define BRISTOL_AMT_MAX 64u
#define BRISTOL_AMT_DEF 64u
#define BRISTOL_HT_MIN 1u
#define BRISTOL_HT_MAX 32u
#define BRISTOL_HT_DEF 32u

/* Returns the static AND bound Band(amt, ht) = 12*amt*ht - amt + 5*ht + 4. */
uint32_t bristol_and_bound(unsigned amt, unsigned ht);

/* Writes the T4 Bristol Fashion circuit for the checked program on M to OUT
   at amount bit width AMT (1..64) and height bit width HT (1..32). All checks
   and the full circuit build finish before the first byte is written. Returns
   1, or 0 after a diagnostic on DIAG. */
int report_bristol(Machine *m, unsigned amt, unsigned ht, FILE *out, Diag *diag);

#endif
