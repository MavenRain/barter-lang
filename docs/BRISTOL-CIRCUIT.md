# T4 Bristol Fashion circuit export

barter-lang exports its T4 multiparty computation (MPC) crossing check as one
Boolean circuit in strict Bristol Fashion text. The circuit is the input of
the authenticated garbling protocol of Wang, Ranellucci and Katz (WRK). `langc`
writes to stdout only, creates no files or directories, calls no crypto
function, and holds no key material.

## CLI: `langc [--kit] bristol PROG [--amt A] [--ht H]`

`langc [--kit] bristol PROG [--amt A] [--ht H]` checks `PROG` in guest mode
(or kit mode with `--kit`) and writes one circuit (`cross`) to stdout. It does
not lower `PROG`.

The circuit text does not depend on the content of `PROG`. The format has no
place for a committee record, and the party count is a run-time value. `PROG`
stays in the CLI so that a refused program gets no export, as in the T2 and T3
exports.

Bit-width options:

- `--amt A`: bit width of `Amount` values (`o`, `m`, `so`). Default `64`,
  allowed range `1` to `64`.
- `--ht H`: bit width of `Height` values (`wl`, `s`, `hc`). Default `32`,
  allowed range `1` to `32`.

Small widths exist for compact golden fixtures and exhaustive simulation.

Exit status:

- `0`: the circuit text is written to stdout and stderr is empty.
- `1`: the checker refused `PROG`, or the builder reported `INTERNAL`. Stdout
  is empty and the diagnostic prints on stderr. The check and the full circuit
  build complete before the first output byte.
- `2`: usage error (missing program, bit width outside the allowed range, or
  unknown argument), unreadable input file, out of memory (`OOM`), or a stdout
  write or flush failure (`IO`, `"cannot write the Bristol circuit"`).

## Bristol Fashion format

```text
G W
6 A A H H H A
1 1

2 1 a b o XOR
2 1 a b o AND
1 1 a o INV
```

- Line 1: the gate count `G` and the wire count `W`.
- Line 2: 6 input values and their bit widths.
- Line 3: 1 output value of 1 wire.
- Line 4: empty.
- One line for each gate: input count, output count, input wires, output
  wire, operation.

The text is strict:

- ASCII text with LF line ends. The file ends with the LF of the last gate
  line.
- One space between fields. No trailing space (the published circuit files
  have trailing spaces; this export does not).
- Decimal numbers with no leading zero.
- Operations `XOR`, `AND` and `INV` only. No `EQ`, no `EQW`, no `MAND`. No
  constant wire.
- `W = inputs + G` with `inputs = 3 * A + 3 * H`. Gate `k` (0-based) writes
  wire `inputs + k`. Each gate reads only wires below its output wire, so the
  gate list is in topological order.
- The output is the last wire, `W - 1`. `1` is a cross (`inr unit`) and `0`
  is no cross (`inl unit`).

## Circuit relation and wire layout

The circuit computes the `decayTest` relation of the domain, with exact
unsigned arithmetic, no subtraction and no division:

`wl*so + hc*m + s*so <= wl*o + hc*so + s*m`

The left side is `(wl*so + s*so) + hc*m` and the right side is
`(wl*o + s*m) + hc*so`.

The 6 input values come in header order, the same order as the T3 export:

| Value | Width | First wire |
|---|---|---|
| `o` | `A` | `0` |
| `m` | `A` | `A` |
| `wl` | `H` | `2 * A` |
| `s` | `H` | `2 * A + H` |
| `hc` | `H` | `2 * A + 2 * H` |
| `so` | `A` | `2 * A + 3 * H` |

The bit order is least significant bit first: bit `k` of a value is wire
`first + k`.

Range rule (the same as T3): the caller must reject `wl`, `s`, `hc` at or
above `2^H` and `o`, `m`, `so` at or above `2^A` before it encodes the inputs.
Truncation can change the result.

## Builder and static AND bound

In WRK the cost of a circuit is its AND count. XOR and INV gates are free in
the garbling, and the protocol has a constant number of rounds, so depth is
not a cost. The builder in `src/front/bristol.{h,c}` is fixed C code that
keeps the AND count low:

- Partial product bit: 1 AND.
- Half adder: `sum = a XOR b`, `carry = a AND b`.
- Full adder with 1 AND: `t1 = a XOR c`, `t2 = b XOR c`, `n = t1 AND t2`,
  `carry = c XOR n`, `sum = t1 XOR b`.
- Product of an `H`-bit value and an `A`-bit value: shift and add, result
  width `A + H`.
- Side sum: two ripple adds, widths `A + H + 1` then `A + H + 2`.
- Comparator `lhs <= rhs` over `A + H + 2` bits, from the least significant
  bit: 1 AND for each bit. Its last gate is an XOR, and that gate is the
  output wire.
- A bit that is always zero is not a wire. The builder folds
  `XOR(a, zero) = a` and `AND(a, zero) = zero`. No constant one exists.

Static AND bound:

`Band(A, H) = 12*A*H - A + 5*H + 4`

The parts are 6 products at `A * (2*H - 1)` AND gates each, 2 side sums at
`2*(A + H) + 1` each, and the comparator at `A + H + 2`. The AND count is
equal to `Band(A, H)` when `A >= 2` and `H >= 2`, and it is below the bound
when `A = 1` or `H = 1`. The builder reports `INTERNAL` above the bound.

Measured counts (equal to the formulas):

| `A / H` | Wires | Gates | AND | XOR | INV | Text bytes |
|---|---|---|---|---|---|---|
| `1 / 1` | 35 | 29 | 15 | 12 | 2 | 488 |
| `4 / 3` | 446 | 425 | 159 | 264 | 2 | 8110 |
| `64 / 32` | 73823 | 73535 | 24676 | 48857 | 2 | 1830391 |

A one-time sweep of all 2048 width pairs (`A` in 1 to 64, `H` in 1 to 32)
passed: the AND count is equal to the bound at the 1953 interior pairs and at
or below the bound at the 95 edge pairs, no wire is dead, and
`build/bristoltool sim` passes on each circuit (exhaustive on 21 pairs, fixed
vectors on 2027 pairs).

## Refusals and limits

The export adds no refusal code. The widths are usage limits, the circuit does
not read `Params`, and the largest circuit (73535 gates at `64 / 32`) is below
the gate cap of 131072. A cap overflow, an output that is not the last wire,
or an AND count above the bound is `INTERNAL`. A user program cannot cause
these conditions.

A program that the checker refuses gets exit status 1, the checker diagnostic
on stderr and 0 bytes on stdout.

## Simulator: `build/bristoltool`

`test/bristoltool.c` is an independent C99 tool. It shares no source with the
exporter, includes only C library headers, and does not use a 128-bit integer
type.

- `bristoltool sim FILE` parses the exact bytes of the strict format (field
  counts, single spaces, no leading zero, no trailing byte, the header lines,
  `A` in 1 to 64, `H` in 1 to 32, `W = inputs + G`, `G` at or below 131072,
  the output wire of each gate, gate inputs below the gate output, two
  different inputs for each 2-input gate, the 3 operations). It checks that
  each wire except `W - 1` is read one or more times, counts the AND gates
  again and checks the bound. Then it evaluates the gate list, 64 vectors in
  each pass, and compares each result with an exact two-limb 128-bit unsigned
  oracle of the relation. The run is exhaustive when the circuit has 21 or
  fewer input wires. For a larger circuit it uses a fixed set: 11 edge
  vectors, `6 * H` single-bit vectors, 512 pseudo-random vectors and 384
  vectors near the boundary (1099 vectors at `H = 32`).
- `bristoltool guest FILE` evaluates the 10 fixed parity vectors of
  `test/tfhe/parity.lang` and prints one `inr unit` or `inl unit` line for
  each. It refuses a circuit with widths too small for the vector values.
- Exit status: 0 pass, 1 check failure (`bristoltool: FILE: ...`), 2 usage or
  IO error.

Summary lines of `sim` on the 3 goldens:

```text
sim cross: amt 1 ht 1 wires 35 gates 29 and 15 xor 12 inv 2 vectors 64 all
sim cross: amt 4 ht 3 wires 446 gates 425 and 159 xor 264 inv 2 vectors 2097152 all
sim cross: amt 64 ht 32 wires 73823 gates 73535 and 24676 xor 48857 inv 2 vectors 1099 fixed
```

## Gate rows

`test/gate.sh` checks the export with zero external MPC tools:

| Summary line | Check |
|---|---|
| `bristol rows: 4 checked` | `build/langc bristol` bytes: `test/tfhe/small.lang` at `1 / 1` equals `test/bristol/tiny.txt` and at `4 / 3` equals `test/bristol/small.txt`; `test/tfhe/gov.lang` and `test/tfhe/none.lang` at the defaults equal `test/bristol/full.txt` (program independence) |
| `bristol refusals: 1 checked` | `test/bristol/refuse/read-amount.lang` exits 1 with 0 stdout bytes and `langc: REFUSE_DIV` |
| `bristol io: 1 checked` | closed stdout exits 2 with `langc: IO: ` |
| `bristol sim: 3 checked` | `build/bristoltool sim` prints the exact summary line on `tiny.txt`, `small.txt` and `full.txt` |
| `bristol tool rejects: 5 checked` | each file in `test/bristol/bad/` exits 1 with its exact reason line: forward wire, gate count, output not last, `EQW` operation, trailing space |
| `bristol guest parity: 10 checked` | `build/langc --kit eval test/tfhe/parity.lang` on 10 fixed vectors equals `build/bristoltool guest` on `small.txt` and `full.txt` |

The gate also checks 6 `langc bristol` usage cases (no program, `--amt 0`,
`--amt 65`, `--ht 0`, `--ht 33`, an unknown argument): each exits 2.

Each file in `test/bristol/bad/` is `tiny.txt` with one defect. The row pins
the exact reason line, not only the `bristoltool: ` prefix: a tool that loses
one check can fail a later check with a different reason, and the prefix
alone does not show that.

## Mutation verification

A campaign on a scratch copy ran the T4 gate rows on a clean control and on
16 mutants. The control had 0 failures. All 16 mutants were killed:

- 7 exporter circuit mutants: killed by `bristol rows`. The unchanged
  `bristoltool sim` also exits 1 on the mutant output at `4 / 3` and
  `64 / 32` for all 7, and at `1 / 1` for 5 of them.
- The driver without the program check: killed by `bristol refusals`.
- The driver without the write and flush check: killed by `bristol io`.
- An `--amt` limit of 65: killed by the usage row `--amt 65`.
- A tool oracle with `<` in place of `<=`: killed by `bristol sim` and
  `bristol guest parity`.
- A tool without the forward-wire check, without the dead-wire check, without
  the wire count check, or with `EQW` accepted: killed by
  `bristol tool rejects`, each on its own file.
- A tool that reads values most significant bit first: killed by
  `bristol sim` and `bristol guest parity`.

## Limits

- The export is the circuit only. The WRK party program (base oblivious
  transfer, extension, preprocessing, garbling and evaluation) is a later
  slice.
- The export is the `cross` circuit only. The amendment check of the domain
  counts public signatures and has no secret input, so no tally circuit
  exists (see the open items in `docs/PLAN.md`).
- All 6 values are input wires, public values too. The assignment of each
  value to a party is not part of the circuit text.
