# T3 TFHE Boolean circuit export

barter-lang exports its T3 fully homomorphic encryption (FHE) crossing check as
a Boolean gate list in JSON Lines format with a static multiplicative depth
bound. The export follows the gavel-lang Boolean gate list precedent: `langc`
writes to stdout only, creates no files or directories, calls no FHE library,
and holds no key material.

## CLI: `langc [--kit] tfhe PROG [--amt A] [--ht H]`

`langc [--kit] tfhe PROG [--amt A] [--ht H]` checks `PROG` in guest mode (or
kit mode with `--kit`) and writes the T3 circuit and committee records to
stdout as RFC 8785 canonical JSON Lines (sorted object keys, no extra spaces,
one LF-terminated JSON object per line). It does not lower `PROG`.

Bit-width options:

- `--amt A`: bit width of `Amount` values (`o`, `m`, `so`). Default `64`,
  allowed range `1` to `64`.
- `--ht H`: bit width of `Height` values (`wl`, `s`, `hc`). Default `32`,
  allowed range `1` to `32`.

Small widths exist for compact golden fixtures and exhaustive simulation.

Exit status:

- `0`: JSON Lines text is written to stdout and stderr is empty.
- `1`: the checker refused `PROG`, the exporter refused `PROG` with
  `REFUSE_DEPTH`, or the builder reported `INTERNAL`. Stdout is empty and the
  diagnostic prints on stderr. All refusal checks and the full circuit build
  complete before the first output byte.
- `2`: usage error (missing program, bit width outside the allowed range, or
  unknown argument), unreadable input file, out of memory (`OOM`), or a stdout
  write or flush failure (`IO`, `"cannot write the TFHE circuit"`).

## JSON Lines format

Output contains `2 + K` lines, where `K` is the number of closed `Params`
definitions in `PROG` (in definition order; non-closed `Params` definitions are
skipped):

1. Line 1 (`"kind":"program"`): program header with keys `amt_bits`, `barter`
   (`1`), `circuits` (`1`), `committees` (`K`), `gate_max` (`131072`),
   `ht_bits`, `kind` (`"program"`), and `tfhe_params`. The `tfhe_params` object
   fixes the TFHE profile:
   - `glwe_k`: `1`
   - `keygen`: `"EXTERNAL"`
   - `lwe_n`: `918`
   - `poly_n`: `2048`
   - `q`: `"18446744073709551616"` (`2^64`)
   - `set`: `"V1_4_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128"`
   - `share_max`: `1024`
   - `share_noise_bound_bits`: `46`
2. Line 2 (`"kind":"circuit"`): the `"cross"` circuit with keys `bound`,
   `depth`, `gate_count`, `gates`, `inputs`, `kind` (`"circuit"`), `name`
   (`"cross"`), `nots`, `out`, `public` (`["wl","s","hc","so"]`), and `sealed`
   (`["o","m"]`). Each element of `gates` is a three-element array `[OP, a, b]`
   where `OP` is one of `AND`, `OR`, `XOR`, `NAND`, `NOR`, `XNOR`, `NOT` (for
   `NOT`, `a` equals `b`).
3. Lines `3` to `2 + K` (`"kind":"committee"`): one record per closed `Params`
   definition with keys `kind` (`"committee"`), `n` (member count), `name`,
   `q` (quorum `prQuorum`), and `t` (threshold `prT`).

## Circuit relation and wire layout

The `"cross"` circuit computes the exact cross-multiplied decay crossing
inequality of `decayTest` in `domain/domain.lang`:

```text
wl * so + hc * m + s * so <= wl * o + hc * so + s * m
```

All arithmetic is exact unsigned integer arithmetic with no subtraction and no
division. Each product has width `amt + ht`, each side sum has width
`amt + ht + 2`, and the comparator compares the two `amt + ht + 2`-bit sums.

Before encoding inputs, check that `wl`, `s`, and `hc` are less than `2^ht`
and that `o`, `m`, and `so` are less than `2^amt`. The guest accepts window
lengths up to `2^32` and clamped heights up to `2^33 - 1`, so even the
default `--ht 32` covers only part of the guest range. Reject out-of-range
values before encoding them. Truncating a value can change the result. For
example, at `s = hc = o = m = 0` and `so = 1`, a window length of `2^32`
gives a false comparison in `decayTest`, but its low 32 bits give true.

Wire indices (`inputs = 3 * amt + 3 * ht`):

- Sealed inputs first, least significant bit first: `o` (`0` to `amt - 1`),
  then `m` (`amt` to `2 * amt - 1`).
- Public inputs next, least significant bit first: `wl` (`ht` bits), `s`
  (`ht` bits), `hc` (`ht` bits), and `so` (`amt` bits).
- Gate `k` (0-based) defines wire index `inputs + k`. `out` is the wire index
  of the comparison result (`1` for cross, `0` for no cross).

The builder (`src/front/tfhe.{h,c}`) is fixed C code using six shift-and-add
ripple-carry partial-product trees, four ripple-carry adders, and one ripple
`<=` comparator.

## Depth rule F1 and static bound

Wire classes:

- An input wire is `sealed` (`o`, `m`) or `public` (`wl`, `s`, `hc`, `so`).
- A gate output is `sealed` when one or more of its inputs are `sealed`;
  otherwise it is `public`.
- Constant wires `0` and `1` are `public` with depth `0`.

Depth rule F1:

- A two-input gate with two `sealed` inputs costs `1`.
- A two-input gate with one or two `public` inputs costs `0` (the evaluator
  knows the public bit, so the gate lowers to a copy, a `NOT`, or a constant).
- `NOT` costs `0`.
- `depth` is the maximum path cost from the inputs to `out`.

Static depth bound:

```text
B(amt, ht) = 2 * (amt + ht + 2) + 2 * clog2(ht) + 1
```

where `clog2(ht)` is the smallest integer `L >= 0` with `2^L >= ht`. The proof
sketch by induction on ripple-carry adders and the ripple comparator is in
`src/front/tfhe.h`. A measured depth above `B(amt, ht)` is reported as
`INTERNAL`, not a user refusal.

Measured circuit sizes (`src/front/tfhe.c`):

| Widths (`amt / ht`) | Inputs | Gates | `NOT` gates | Depth | Bound | Fixture |
|---|---|---|---|---|---|---|
| `4 / 3` | 21 | 434 | 9 | 22 | 23 | `test/tfhe/small.jsonl` |
| `64 / 32` | 288 | 74041 | 98 | 206 | 207 | `test/tfhe/gov.jsonl`, `test/tfhe/none.jsonl` |

An exhaustive sweep over all 2048 pairs `(amt, ht)` in `1..64 x 1..32` confirms
zero overflows, zero dead gates, and `depth <= B(amt, ht)` for every pair
(with tight equality `15 == 15` at `2 / 2` and `139 == 139` at `64 / 2`).

## Refusals (`REFUSE_DEPTH`)

`report_tfhe` refuses a program with `REFUSE_DEPTH` (exit 1, empty stdout,
diagnostic on stderr, hint in `src/front/codes.c`) in two cases:

- Committee share limit: any closed `Params` definition has member count
  `n > 1024`, because `n * 2^46` must remain below `Delta / 2 = 2^58` for
  threshold decryption share noise (`test/tfhe/refuse/big.lang` has `n = 1025`).
- Gate limit: the circuit exceeds `FHE_GATE_MAX = 131072` gates.

## Simulator: `build/tfhetool`

`test/tfhetool.c` builds `build/tfhetool` with zero shared source code from the
emitter. It checks exported JSON Lines files in two modes:

- `build/tfhetool sim FILE`: checks strict JSON Lines structure, key order,
  wire indices, wire classes, F1 depth recount, and static bound, then
  evaluates the gate list against an exact unsigned 128-bit C oracle for
  `wl * so + hc * m + s * so <= wl * o + hc * so + s * m`.
  - When `inputs <= 21` (`4 / 3`), it tests all `2^21 = 2,097,152` input
    vectors (`sim cross: amt 4 ht 3 gates 434 depth 22 bound 23 vectors 2097152 all`).
  - Above 21 inputs (`64 / 32`), it tests 1099 fixed edge, near-boundary, and
    deterministic pseudo-random vectors
    (`sim cross: amt 64 ht 32 gates 74041 depth 206 bound 207 vectors 1099 fixed`).
- `build/tfhetool guest FILE`: evaluates 10 fixed parity vectors (`parLt`,
  `parGt`, `parTie`, `parGtOne`, `parLtOne`, `parSwapYes`, `parSwapNo`,
  `parHcNo`, `parSNo`, `parSYes`) through both the oracle and the circuit and
  prints one `inr unit` (yes) or `inl unit` (no) line per vector, matching
  `langc --kit eval test/tfhe/parity.lang`.

## Gate rows

`test/gate.sh` checks the T3 export with bytes, simulator, and guest parity
rows (zero external FHE tools):

| Gate row | Check |
|---|---|
| `tfhe rows: 3 checked` | `langc tfhe` output matches `test/tfhe/gov.jsonl` (2 committees), `test/tfhe/none.jsonl` (0 committees), and `test/tfhe/small.jsonl` (`--amt 4 --ht 3`, 1 committee) |
| `tfhe refusals: 1 checked` | `langc tfhe test/tfhe/refuse/big.lang` exits 1 with 0 stdout bytes and `langc: REFUSE_DEPTH: ` |
| `tfhe io: 1 checked` | `langc tfhe test/tfhe/small.lang --amt 4 --ht 3` with closed stdout exits 2 with `langc: IO: ` |
| `tfhe sim: 3 checked` | `build/tfhetool sim` prints the pinned summary line on `gov.jsonl`, `none.jsonl`, and `small.jsonl` |
| `tfhe guest parity: 10 checked` | all 10 `langc --kit eval test/tfhe/parity.lang` calls match `build/tfhetool guest` on `small.jsonl` and `gov.jsonl` |
| `tfhe usage` (6 checks) | bare `langc tfhe`, `--amt 0`, `--amt 65`, `--ht 0`, `--ht 33`, and `--unknown` each exit 2 |

## Mutation verification

Mutation testing against the T3 gate block in an isolated scratch copy gave:

- Clean control `m0`: PASS (0 failures).
- 11 killed + 1 equivalent (`t1`, where `NOT` costs 1 in `measure_depth`): 8 of
  9 emitter mutants (`t2` to `t9`, covering public-input gate cost, `<`
  comparator, swapped `o`/`m` wires, dropped partial product row, dropped
  `n > 1024` refusal, early header write before checks, dropped IO check, and
  `--amt 65` allowed) and all 3 `tfhetool` simulator mutants (oracle `<`
  compare, wire-class OR, and depth minimum recount) were killed on their named
  gate rows.
- Equivalent mutant `t1`: mutant `langc` and clean `langc` produce identical
  exit code, stdout, and stderr for all 2048 pairs `(amt, ht)` in
  `1..64 x 1..32`. The "NOT costs 0" clause of depth rule F1 has no effect on
  the depth of `cross`, because `NOT` gates appear only in the comparator where
  the parallel equality path is never shallower than the `NOT` path.
- Extra depth-rule mutant `t1b` (a two-sealed-input `OR` costs 0) stands in for
  `t1` and is killed by both `tfhe rows` and the depth recount in
  `build/tfhetool sim`. Extra simulator mutant `s3n` (recount charges `NOT` 1)
  is equivalent on the three goldens for the same reason.

## Limits

- Exports the `cross` circuit (`decayTest`) only. No amendment tally circuit is
  exported because `domain/domain.lang` has no tally definition yet.
- Does not read `itDecoy` (the decoy bundle remains open).
- Fixed C builder, not lowered from IR; alignment with guest `decayTest` is
  enforced by `tfhe guest parity` and `tfhe sim`.
- No FHE library call and no key generation (`keygen` is `"EXTERNAL"`). The
  dimension-918 LWE decryption claim is carried from gavel-lang as an external
  assumption and is not verified against an FHE library here.
