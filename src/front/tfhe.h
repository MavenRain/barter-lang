/* T3 TFHE Boolean circuit export for `langc [--kit] tfhe PROG`.
   Follows the gavel-lang Boolean gate list precedent.

   Static depth bound proof sketch (rule F1):
     Inputs: sealed o (A bits), sealed m (A bits), public wl (H bits),
     public s (H bits), public hc (H bits), public so (A bits).
     A gate output is sealed when one or more of its inputs are sealed.
     Depth rule F1: a two-input gate with two sealed inputs costs 1; a
     two-input gate with one or two public inputs costs 0; NOT costs 0.
     Constants K0 and K1 are public and have depth 0.

     Let L = clog2(H) (least L >= 0 with 2^L >= H), W = A + H + 2, and
       B(A, H) = 2 * W + 2 * L + 1 = 2 * (A + H) + 2 * L + 5.

     1. Partial product leaves AND(pub_bit, word_bit) have a public input,
        so every leaf bit has depth 0.
     2. Sealed+sealed ripple adder emit_add(a, b): if d(a_0), d(b_0) <= max(0, D)
        and d(a_k), d(b_k) <= D + 2*k for k >= 1 (D >= -1), then c_0 = K0
        gives d(sum_0), d(c_1) <= max(0, D) + 1. By induction for k >= 1,
        d(c_k) <= (D + 1) + 2*k, d(sum_k) <= (D + 2) + 2*k, and any top bit k
        where both inputs are K0 has d(sum_k) = d(c_k) <= (D + 1) + 2*k.
     3. Sealed+public ripple adder emit_add(x, p): if d(x_k) <= D + 2*k (D >= 0)
        and p is public (depth 0), then XOR(x_k, p_k) and AND(x_k, p_k) cost 0.
        By induction, d(c_k) <= D + 2*k, d(sum_k) <= (D + 1) + 2*k, and any
        carry-only top bit k has d(sum_k) <= D + 2*k.
     4. Case H >= 2 (L >= 1):
        - Each height-1 merge adds leaf lo and leaf lo + 1 (shifted by 1, both
          depth 0): bit lo passes through (depth 0), bit lo + 1 is a half adder
          (depth <= 1), and induction gives d(c_k) <= 2*k - 3 and
          d(sum_k) <= 2*k - 1 for k >= 1. Thus every height <= 1 node meets
          step 2 with D = -1.
        - The remaining L - 1 tree levels add 2 each, so every product meets
          step 2 with D_prod = 2*L - 3.
        - rhs_seal = (wl * o) + (s * m) adds 2: D_rhs_seal = 2*L - 1.
        - rhs = rhs_seal + (hc * so) (step 3) gives d(rhs_k) <= 2*L + 2*k for
          k < W - 1 and d(rhs_{W-1}) <= (2*L - 1) + 2*(W - 1).
        - lhs_pub = (wl * so) + (s * so) is public (depth 0), so
          lhs = (hc * m) + lhs_pub has d(lhs_k) <= (2*L - 2) + 2*k for
          k < W - 1 and d(lhs_{W-1}) <= (2*L - 3) + 2*(W - 1).
     5. Ripple comparator emit_le(lhs, rhs, W) for H >= 2: with M = 2*L,
        d(lhs_k), d(rhs_k) <= M + 2*k for k < W - 1 and <= M - 1 + 2*(W - 1)
        at k = W - 1. Starting from le_0 = K1 gives d(le_1) <= M + 2 <=
        (M + 1) + 2*1; induction gives d(le_k) <= (M + 1) + 2*k for
        1 <= k <= W - 1; bit W - 1 gives d(le_W) <= (M + 3) + 2*(W - 1) =
        2*W + 2*L + 1 = B(A, H).
     6. Case H = 1 (L = 0, W = A + 3): every product has width A and depth 0.
        rhs_seal has d(bit_0) <= 1, d(bit_k) <= 2*k (1 <= k < A),
        d(bit_A) <= 2*A - 1, and bit_{A+1} = K0. Adding public hc * so (width A)
        gives d(rhs_0) <= 1, d(rhs_k) <= 2*k + 1 (1 <= k <= A),
        d(rhs_{A+1}) <= 2*A + 1, and rhs_{A+2} = K0. Similarly lhs has
        d(lhs_k) <= 2*k - 1 (k >= 1) and lhs_{A+2} = K0. Bit A + 2 of emit_le
        folds away (K0 <= K0 keeps le_{A+2}), so d(le_W) = d(le_{A+2}) <=
        2*A + 6 = B(A, 1) - 1 < B(A, 1).
     Constant folding only preserves or lowers wire depth. */
#ifndef LANG_FRONT_TFHE_H
#define LANG_FRONT_TFHE_H

#include <stdint.h>
#include <stdio.h>

#include "front/core.h"

#define FHE_GATE_MAX 131072u
#define TFHE_AMT_MIN 1u
#define TFHE_AMT_MAX 64u
#define TFHE_AMT_DEF 64u
#define TFHE_HT_MIN 1u
#define TFHE_HT_MAX 32u
#define TFHE_HT_DEF 32u
#define TFHE_SHARE_MAX 1024u

#define TFHE_PARAM_SET "V1_4_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128"
#define TFHE_PARAM_KEYGEN "EXTERNAL"
#define TFHE_PARAM_LWE_N 918u
#define TFHE_PARAM_GLWE_K 1u
#define TFHE_PARAM_POLY_N 2048u
#define TFHE_PARAM_Q_TEXT "18446744073709551616"
#define TFHE_PARAM_NOISE_BOUND_BITS 46u

/* Returns the static F1 depth bound B(amt, ht) = 2 * (amt + ht + 2) + 2 * clog2(ht) + 1. */
uint32_t tfhe_depth_bound(unsigned amt, unsigned ht);

/* Writes the T3 TFHE JSON Lines circuit for the checked program on M to OUT
   at amount bit width AMT (1..64) and height bit width HT (1..32). All
   refusals (REFUSE_DEPTH: committee size above 1024 or gate count above
   FHE_GATE_MAX) and the full circuit build happen before the first byte is
   written. Returns 1, or 0 after a diagnostic on DIAG. */
int report_tfhe(Machine *m, unsigned amt, unsigned ht, FILE *out, Diag *diag);

#endif
