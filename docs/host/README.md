# TinyCC Wasm host kit

This kit compiles a small typed language to a WebAssembly MVP module.
One C99 program, `build/langc`, holds the parser, the checker, the
evaluator, the lowering to a first-order IR and the Wasm writer.
TinyCC builds it.

## Files

These files make the language and its Wasm target:

- the front end: `src/front/`, `src/ir.h`, `src/target.h` and
  `src/main.c`
- the target files: `src/wasm.c` and its opcode list `src/wasmop.h`
- the replay host: `src/barterd/` (`wasm_interp.h`, `wasm_interp.c`,
  `layout.h`, `log.h`, `log.c`, `replay.h`, `replay.c`, `price.h`,
  `price.c` and `main.c`)
- member mode in `src/barterd/member*.{c,h}`, its fixed signer in
  `domain/wrkfill.lang`, and tests in `test/member*`, `test/wrkfill/`
  and `test/hostcheck.c`
- the domain and its embed tool: `domain/` and `gen/`
- the examples: `examples/`
- the tests: `test/parse/`, `test/check/`, `test/eval/`, `test/ir/`,
  `test/notrap/`, `test/barterd/`, `test/json/`, `test/noir/`, `test/tfhe/`,
  `test/bristol/`, `test/review.sh`, `test/fronttool.c`, `test/pathtool.c`,
  `test/notraptool.c`, `test/barterdtool.c`, `test/wrktool.c`,
  `test/wrkparamtool.c`, `test/pricetool.c`, `test/reporttool.c`, `test/tfhetool.c` and
  `test/bristoltool.c`
- the Noir packages and offline runner: `noir/barter/`, `noir/intent/`,
  `noir/cross/`, `noir/elig/`, `noir/share/` and `noir/make.sh`
- the differential files: `test/grid.awk` and `test/run-wasm.mjs`. They
  run in the S3 gate (see "Gate").
- the build and gate files: `Makefile`, `test/gate.sh` and `PIN`
- the host docs: `docs/host/README.md`, `docs/host/CAPABILITY.md`,
  `docs/NOIR-RELATIONS.md`, `docs/TFHE-CIRCUIT.md`,
  `docs/BRISTOL-CIRCUIT.md`, `docs/WRK-PARTY.md` and `formers/tcc-wasm.md`

## Build

The build targets below run from the repository root. For S14c, use
serial supervision and the memory and wall limits in
[validation](../VALIDATION.md#s14c-u6-member-mode-close). The full
`make check` recipe includes held work. Do not run it unchanged.

```sh
make -j 1 build
make -j 1 check-clang
```

`build` runs `tcc -run gen/embed.c` to copy `domain/domain.lang` into
`build/domain.c`. Then it builds `build/langc`, `build/barterd` and the
test tools (`build/fronttool`, `build/pathtool`, `build/notraptool`,
`build/barterdtool`, `build/wrktool`, `build/wrkparamtool`, `build/pricetool`,
`build/reporttool`, `build/cryptotool`, `build/tfhetool`,
`build/bristoltool`, `build/poseidongen` and `build/pairinggen`) with
`tcc -std=c99 -Wall -Werror`. The domain is part of `build/langc`.
`build/barterd`, `build/barterdtool`, `build/wrktool` and
`build/pricetool` link no file of `src/crypto/` or `src/front/`.
Member mode also needs `shasum`, TinyCC for the host, resource
generator and diagnostics, and clang for `membertool-clang`,
`memberlive`, `membergate`, `fillparity` and `fillsettle`.
`check-clang` checks the Makefile's C source lists with
`cc -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only`.
`check` does both steps, then runs `test/gate.sh`, `test/review.sh`,
`build/fronttool`, `build/pathtool` and `build/wrkparamtool`.
The gate needs `node`, `wasm-validate`, `wasm-objdump` and `wat2wasm` on
the `PATH`.
`PIN` records the tool versions of the last GREEN gate.
The build and gate need no external network access. Price and member
tests use loopback `127.0.0.1` links only.

## Source language

A program is a sequence of `def NAME : TYPE := TERM`. A line comment
starts with `--`. Lambdas are `fun (x : A) => t`. There is no text type.

In kit mode, names include types `Nat Flag Prod Sum Option List Path PathP I`, values
`flagYes flagNo pair first second inl inr either none some option nil cons
pure map bind fold unfold filter pack witness payload refl sym trans
transport cong`, Nat operations `natAdd natSub natDiv natMod natEq natLe`,
the divisor type `NonZero Nat` with `nonZero` and `nonZeroValue`, and the
Flag eliminator `flagIf b yes no`. `Type 0 : Type 1` is the universe
chain. `Sigma (x : A) B` and `(x : A) * B` are dependent pairs.
`FORMERS.md` gives the status of each former.

The compiler enforces these rules:

| Rule | Code | The compiler refuses |
|---|---|---|
| R1 | `REFUSE_DATA` | a `family` declaration in a program |
| R2 | `REFUSE_AXIOM` | an `axiom` declaration |
| R3 | `REFUSE_REC` | `def rec`, or a definition that refers to itself or to a later definition |
| R4 | `REFUSE_NAME` | a core name, a domain name, a reserved name or a repeated name as a new definition |

## CLI

```sh
build/langc check PROG
build/langc eval PROG NAME [ARGS...]
build/langc eval PROG -
build/langc ir PROG
build/langc abi PROG
build/langc build PROG -o OUT [--runtime]
build/langc [--kit] report PROG
build/langc [--kit] noir PROG
build/langc [--kit] tfhe PROG [--amt A] [--ht H]
build/langc [--kit] bristol PROG [--amt A] [--ht H]
```

- `check` prints `ok`, or refuses the program.
- `eval` prints the normal form of `NAME`. Each argument is a decimal
  number. An entry has no trap (see "No traps").
- `eval PROG -` is the batch mode (Q-S9a-2 (a)). It reads one call
  `NAME ARGS...` from each line of stdin and prints one result for
  each line. It checks the domain and `PROG` one time, and it sets the
  fuel and the depth again for each line. The batch stops at the first
  line that it refuses.
- `ir` prints the first-order IR. It has one `func` for each entry.
- `abi` prints one line for each entry: the name of an old-form entry,
  or `NAME slot S out O err E` for a host-form entry (see "Host
  form"). S is the slot words, O is the out words, and E is 1 when
  status 2 puts a reason in out word 0. A wide result appends
  `wide B W`, the byte offset and reserved word count including the
  length slot.
- `build` writes the Wasm module to `OUT`. On this target, `--runtime`
  gives the same bytes.
- `report` (`src/front/report.{h,c}`, schema `barter-t5-static-v1`,
  Q-S11-1 to Q-S11-7 (a)) checks `PROG` in guest mode (or kit mode with
  `--kit`) and writes one LF-terminated buffered JSON line on stdout
  with empty stderr: diagnostics, progress counts, domain and program
  law counts (24 domain `law def` across 5 groups plus `unclassified`
  and the 4 `docs/PLAN.md` section 6 buckets), static swap facts
  (`Reason` and `Entry` constructors, `Book` cap 1024, swap
  `program_defs`), governance facts (`price_count` 3, governance
  `program_defs`), the fixed OI-12 `liveness` object
  (`"liveness":{"guaranteed_output":false,"aborted_run":"liveness_loss","safety":"kept","item":"OI-12","protocol":"WRK"}`),
  and entry ABI lines. Exit status is 0 when accepted, 1 when refused
  (the JSON record still prints on stdout with `"ok":false`), and 2 with
  no stdout record on a usage error, an unreadable file, or an
  out-of-memory error.
- `noir` (`src/front/noir.{h,c}`, `src/front/poseidon_nr.h`, Q-S12-1 (a))
  checks `PROG` in guest mode (or kit mode with `--kit`) and writes the T2
  Noir library module (`lib.nr`, BN254 circomlib Poseidon constants,
  `N_<P>`/`T_<P>`/`Q_<P>` globals for each closed `Params` definition,
  helpers, and the four relations `r_intent`, `r_cross`, `r_elig`,
  `r_share`) to stdout. It creates no directories and does not lower
  `PROG`. Exit status is 0 on success, 1 with empty stdout when the
  checker refuses `PROG` or on `REFUSE_NOIR` (duplicate Noir `Params` name
  or count above `u32`), and 2 on a usage error, an unreadable file, or a
  stdout write or flush failure (`IO`). See `docs/NOIR-RELATIONS.md`.
- `tfhe` (`src/front/tfhe.{h,c}`) checks `PROG` in guest mode (or kit mode
  with `--kit`) and writes the T3 TFHE Boolean circuit export (`program`,
  `circuit` `"cross"` for `decayTest`, and one `committee` line for each
  closed `Params` definition) as RFC 8785 JSON Lines on stdout. Optional
  `--amt A` (default 64, range 1 to 64) and `--ht H` (default 32, range 1
  to 32) set the bit widths. Exit status is 0 on success, 1 with empty
  stdout when the checker refuses `PROG` or on `REFUSE_DEPTH` (committee
  size above 1024 shares or gate count above 131072), and 2 on a usage
  error, an unreadable file, or a stdout write or flush failure (`IO`).
  See `docs/TFHE-CIRCUIT.md`.
- `bristol` (`src/front/bristol.{h,c}`) checks `PROG` in guest mode (or kit
  mode with `--kit`) and writes the T4 circuit export (`cross` for
  `decayTest`) as strict Bristol Fashion text on stdout. The text does not
  depend on the content of `PROG`. Optional `--amt A` (default 64, range 1
  to 64) and `--ht H` (default 32, range 1 to 32) set the bit widths. Exit
  status is 0 on success, 1 with empty stdout when the checker refuses
  `PROG`, and 2 on a usage error, an unreadable file, or a stdout write or
  flush failure (`IO`). See `docs/BRISTOL-CIRCUIT.md`.

The exit status is 0 for success, 1 for a refused program and 2 for a
usage or IO error. A diagnostic on stderr has the form
`langc: CODE: DEF: message`.

## Entries

An entry is a top-level program definition whose declared type is `Nat`,
`Flag`, or a first-order function from `Nat` and `Flag` arguments to a
`Nat` or `Flag` result. `build` exports each entry by its name. Each
parameter and the result is an `i64`. Other definitions are not exported.

`Nat` is an unsigned 64-bit integer. `natAdd` gives an `Option Nat`:
`none` on an overflow past 2^64 - 1. `natSub` stops at 0. The divisor of
`natDiv` and `natMod` is a `NonZero Nat`. `Flag` is 0 or 1.

Other first-order entries use the host form (S9a). A host-form entry
has no Wasm parameter. It reads its inputs from memory (see "Host
form").

## Host form

S9a adds the host form of an entry (Q-S9-3 (a), Q-S9-4 (a), Q-S9a-1
(a) and Q-S9a-4 (a)). The host and the module share linear memory:

- The module exports memory 0 as `memory` only when it has a host-form
  entry. A module with only old-form entries exports no memory
  (`test/ir/natops.lang`, `test/ir/memnohost.lang`). A program def
  with the name `memory` clashes with the export: `langc ir` refuses it
  with `REFUSE_LOWER` (`test/ir/memclash.lang`).
- Bytes 0 to 191 are the 24 out words. The entry writes its result
  there. A record result gives its leaf words. A record with one
  constructor has no tag word, thus `CcSt` is 16 out words.
- The input slots start at byte 192. Each parameter has one fixed slot,
  in binder order. A record is its leaf words. A list is one count word
  and B cells of k words, where B is the bound of its family. A
  fixed-width tagged sum (such as `Statement`, 20 words) can be a slot.
  A `Word` input keeps its low 32 bits.
- `LIST_BOUNDS` gives the bound B of each host-slot list family: 16 for
  `Members` and `Sigs`, 1024 for `Spent`, `Pairs` and `Accts`, and at
  S9c1 `WL` 64 and `WLL` 44 for one-level bounded nested list slots
  (`Share` is 5723 words: `shN` plus two `WLL` slots of `1 + 44 * 65`
  words each, covering L <= 22, Q-S9c-2 (a)). Active inner cells check
  the inner count guard (status 1 above 64).
- A wide result reserves W words just after the input slots. A
  `WkBuf` allows 65536 payload words plus a count. For example,
  `wkOnEval slot 65545 out 1 err 1 wide 524552 65537` takes an
  eight-word seed and a counted input. On success the output count
  appears at byte 0 and again before the payload at byte 524552.
- The bump heap starts at byte `192 + 8 * (S + W)`. S counts input
  slot words. W counts reserved wide result words and is zero for
  ordinary results. Each call restores this base. A loop with a
  `reset` restores its heap pointer after each step.
- The entry returns a status: 0 is ok, 1 is a failed bound or tag guard,
  and 2 is a failed law. A list count above its bound, a bad tag, a
  `Height` input of 2^32 or more, or an `Amount` or `Height` operation
  that exceeds the 64-bit representation gives status 1.
- For `Verdict A`, `accept a` gives status 0 with the words of `A` at
  out word 0 and up. `reject why` gives status 2 and writes the
  `Reason` tag (0 to 9) in out word 0 (Q-S9a-1 (a)). For `Sum Unit R`,
  `inr r` gives status 0 with `R` at out word 0 and up, and `inl unit`
  gives status 2 with no out words. `langc eval` prints `2 WHY` for a
  reject and `2` for `inl`.
- A `Seed` parameter comes first, thus its 8 words are the first slot
  at byte 192 (Q-S9-4 (a)). The kit file `domain/t1.lang` has the
  entry `sdExpandT1 : Seed -> Word -> Word -> CcSt`. The seed, the
  block index and the tag give 16 out words. Its golden rows are the
  RFC 8439 answers.
- An entry takes at most 512 parameters (`ENTRY_PARAMS_MAX`). Above
  that, `langc ir` refuses it with `ENTRY_PARAMS`
  (`test/ir/entryparams.lang`, Q-S9a-3 (a)).
- The lowering refuses `amSucc` on a run-time `Amount`, and an elim
  over a run-time `Amount` or `Height`, with `REFUSE_LOWER`
  (`test/ir/amsucc.lang`, `test/ir/amelim.lang`).

- S9b adds `gsAmendT1 : Params -> Params -> Height -> Amendment ->
  Certificate -> Height -> Verdict Height` to `domain/t1.lang` (Q-S9b-1
  (a), ABI `gsAmendT1 slot 7597 out 1 err 1`, 7 pages, 153855 B at S9b).
  It checks the `Path` laws of `cur` and `next` (`htLe tMin` for
  `belowTMin` and `pcIn` for `badPrice`) on the host input, then runs
  `gsAmend` with `bkZero` and returns `prT` of the new `next` `Params`.
- S9b lowers the five native crypto operations (`feMulC`, `ptMulC`,
  `poseidon2C`, `schnorrCheckC`, `pairingCheckC`) to `IR_STMT_KERNEL`
  calls backed by hand-written Wasm kernels (Q-S9-1 (a), Q-S9b-4 (a)),
  retiring the 4 HOST-LIMIT IR refusals (Q-S9b-2 (a)).
- S9b lowers `amToFr`, `htToFr` and `natToFr` directly via `word_to_fr`
  (splitting a 64-bit word into low and high 32-bit limbs) and adds
  `IR_STMT_CALL` helpers for `keyEq`, `smEq`, `smMsg`, `pcIn`, `feAdd`
  and `feSub` (up to 64 helpers per module, Q-S9b-3 (a)). `feAdd` and
  `feSub` key on their closed modulus (`mask = 6`). The flag helpers
  (`keyEq`, `smEq`, `pcIn`) return the tag word and restore `global 0`
  after each call so helper heap is reclaimed. Helpers refuse
  `word_bound` and host-bounded `elim_walk`.
- S9c1 adds `IR_STMT_PUT` (slot-word store with zero new opcodes in
  `src/wasmop.h`), raises `SEAL_MAX` to 64 (Q-S9c-u3b-1 (a)), adds
  `LOOP_BOUNDS` (`FeL` 512, `PtL` 128; read only by loop drivers and
  list-building `elim_walk`, returning status 1 on overflow, Q-S9c-u3b-2
  (a)), and lowers two function-motive loop shapes (Q-S9c-3r (a)):
  shape T tail-recursive folds (`LOOP_DEFS`, 15 defs) with `HELPER_SLOT`
  step helpers, per-step heap-mark reset and static provenance checks
  (`step_ptr_safe`), and shape N single-IH non-tail folds (`LOOP_N_DEFS`,
  13 defs) with a pass-1 frame chain and pass-2 up-walk. S9c1 adds
  `feMul` (`mask = 6`), `ptMadd` (`mask = 6`), `ptDbl` and `keccakF` to
  `HELPER_DEFS` (10 defs total; Q-S9c-4 (a)) and adds the
  `test/ir/honk.lang` verifier-piece hostrows module.
- S9c2 adds `settleT1 : Params -> Book -> Intent -> Quote -> Certificate ->
  Height -> Fe -> Share -> Verdict (Sum Unit Unit)` to `domain/t1.lang`
  (Q-S9c-2 (a), Q-S9c-5 (a), Q-S9c-6 (a), Q-S9c-7 (a), Q-S9c-8 (a), ABI
  `settleT1 slot 29253 out 1 err 1`, 64 KiB scratch tier, `t1.wasm`
  2438226 B, 1524 pages, 42/64 helpers, 83 funcs at S9c2). It checks the
  `Path` laws of `p` (`htLe tMin` for `belowTMin` and `pcIn` for
  `badPrice`) and `shN e <= 22` (`badShare`) on the host input in that
  order, then runs `settle` (including full `zkVrf` lowering). Out word 0
  is 1 for `settled` or 0 for `unfilled`, and `err 1` carries the reject
  `Reason`.
- S9d adds `govStepT1 : GovState -> Entry -> Verdict StepOut` to
  `domain/t1.lang` (Q-S9-2 (a), Q-S9-3 (a), Q-S9d-1 to Q-S9d-5 (a), ABI
  `govStepT1 slot 31558 out 2 err 1`, `t1.wasm` 3817310 B, 1526 pages,
  42/64 helpers, 52/64 sealed defs, 84 funcs; `sdExpandT1`, `gsAmendT1`
  and `settleT1` unchanged). `govStepT1` wraps `govStepOut` in
  `domain/domain.lang`: it checks `htLe tMin` (`belowTMin`) and `pcIn`
  (`badPrice`) on both `ssCur` and `ssNext`, then dispatches on the
  `Entry` tag (`0` fill with `shN <= 22` guard before `settle`, `1`
  amend, `2` deposit, `3` withdraw).

### Replay step protocol (S9d)

The host holds `GovState` `s = (cur, next, at, book)` where `book =
(accts, spent)` and lists are head-first. Replay starts at `govState p p
0 bkZero` (`govReplay`). For each `Entry` `e` at height `h`, in log
order:

1. Write the slot image of `s` at byte 192 (`ssCur` at 192, `ssNext` at
   18680, `ssAt` at 37168, `Accts` at 37176, `Spent` at 192832) and the
   slot image of `e` at byte 201032 (tag word `0` fill, `1` amend, `2`
   deposit, `3` withdraw; payload starts at byte 201040). Call
   `govStepT1`.
2. Inspect the returned status:
   - Status 1: halt with a bound or tag error (not a domain verdict).
   - Status 2: replay rejects with `Reason` in out word 0; stop at the
     first reject (`rpGo`).
   - Status 0: check out word 0 (`soNext`) equals `1` if `h > at` else
     `0`, and out word 1 (`soPaid`) is in `{0, 1}` with `1` only for a
     fill; halt on any mismatch (host defect).
3. Update `s` with `cur' = next` when `h > at` else `cur` (`gsCur`):
   - Fill `(i, q, c, h, sh)` with `soPaid = 1`: prepend
     `credit(owner, outTok, qtOut)`, `debit(solver, outTok, qtOut)`,
     `credit(solver, inTok, amtIn)`, `debit(owner, inTok, amtIn)` in
     that head-first order onto `accts` (matching `gsBook`: debit before
     credit on each transfer leg), prepend `itNf i` onto `spent`, and set
     `s' = (cur', next, at, (accts', spent'))`.
   - Fill with `soPaid = 0` (unfilled): `s' = (cur', next, at, book)`.
   - Amend `(a, c, h)`: `s' = (cur', P(a), h, book)`, where `P(a)` is the
     first 2311 words of the `Amendment` image (`adMembers`, `adT`,
     `adQuorum`, `adPairs`, `adPrices`, with `adRoot` dropped).
   - Deposit `(k, t, x, h)`: `s' = (cur', next, at, (credit(k, t, x) ::
     accts, spent))`.
   - Withdraw `(k, t, x, c, h)`: `s' = (cur', next, at, (debit(k, t, x)
     :: accts, spent))`.
   Here `credit(k, t, x)` is `acct k t x 0` and `debit(k, t, x)` is
   `acct k t 0 x`.
4. Check the updated `Accts` and `Spent` counts. Halt with a bound error
   if either exceeds 1024.
5. After the last entry, accept `s`.

The guest-language lockstep model (`HParams`, `HState`, `hsApply`,
`lsGo` in `domain/domain.lang`) encodes these exact rules and checks them
against `govReplay` in `examples/params.lang` and `examples/spend.lang`.

## Compilation

Compilation is partial evaluation. The compiler normalizes the body of
each entry with the parameters as free variables. Types and universes erase.
Proof contents erase. A lambda stays only as the direct function argument of
`fold`, `unfold`, `map`, `bind`, `filter`, `either` or `option`. The
lowering puts its body into a loop or a branch. The lowering refuses two
programs with a HOST-LIMIT code (see `docs/CAPABILITY.md`):

- `REFUSE_RUNTIME_CLOSURE`: a function value must exist at run time.
- `REFUSE_RUNTIME_TREE`: a fold walks a tree that exists only at run time.

## No traps

No entry can trap (R0, `docs/PLAN.md` section 2). Each op of the IR is
total, and a value is one word with no trap flag. `natAdd` gives
`none` on an overflow. The divisor of `natDiv` and `natMod` is a
`NonZero Nat`, so the checker refuses a literal 0 with `REFUSE_PARTIAL`.
`langc eval` and the Wasm module give the same value for each entry.

The Wasm writer emits no trap form:

- No `unreachable`. A `SWITCH` on a constructor tag uses its last arm as
  the `br_table` default.
- No `memory.grow`. The memory minimum is equal to the maximum: the
  pages of the largest static heap bound of an entry.
- Each `div_u` and `rem_u` has a guard on its divisor.

`test/notraptool.c` reads each built module and refuses each of these
forms. The differential row runs each case on the module and compares
the result with the `langc eval` result. It runs node in the S3 gate.
A `trap` result on either side fails the gate.

The lowering lowers a value one time in a block. The blocks in that
block use the same result, but the two arms of a branch do not share
results.

The evaluation fuel (`EVAL_FUEL`) is a host limit, not a trap.

Decision record: `docs/PLAN.md` sections 1 and 2.

## Wasm layout

- The module has one memory of a fixed size and one mutable `i64` global,
  the heap pointer. The size is the pages of the largest heap end of an
  entry (its heap base plus its heap bound) plus kernel scratch, at
  least 1 page. Kernel scratch starts at `scratch_base` (the largest
  heap end rounded up to 8 bytes): 0 bytes when no kernel is emitted,
  4 KiB (4096 bytes) for non-pairing kernels (`feMulC`, `ptMulC`,
  `poseidon2C`, `schnorrCheckC`), and 64 KiB (65536 bytes, 1024 blocks
  of 64 B) when `pairingCheckC` is used (Q-S9b-4 (a)). Modules have no
  Data section and use only the opcodes in `src/wasmop.h`. More than
  65536 pages is a refused build (`WASM_MEMORY`). `langc` adds the
  words of each heap block on the
  longest path of an entry. When an entry makes heap blocks in a loop with a
  run-time count, its heap use has no static bound: `langc ir` and `langc
  build` refuse it with `REFUSE_LOWER` (`heap use has no static bound`). A
  bound larger than 1 GiB gets the same refusal.
- Function 0 is the internal allocator `alloc (bytes : i32) -> i64`. It
  increases the heap pointer. It does not check the size, because the
  memory holds the heap bound of each entry.
- Functions `1` through `func_count` are the exported entries, followed
  by internal IR helpers (`helper_count`) and then any emitted Wasm
  crypto kernel functions (14 for non-pairing kernels, 37 with
  `pairingCheckC`). Each entry first sets the heap pointer to its heap
  base. This is 0 for an old-form entry and the end of the input slots
  and any wide result for a host-form entry. Each call starts with an
  empty heap.
- The IR locals share Wasm locals. An IR local gets a new Wasm local
  only when no earlier one is free (live-interval reuse). Each entry
  has three scratch locals after its local slots.
- `langc build` refuses a module above a limit: `WASM_DEPTH` (the IR
  nests deeper than 2000 levels), `WASM_LOCALS` (an entry needs more
  than 50000 locals), `WASM_BODY` (a function body is larger than
  7654321 bytes) or `WASM_MEMORY`. The exit status is 1, stderr has one
  line, and `langc` removes `OUT` (`test/ir/deepnest.lang`,
  `manylocals.lang` and `bigbody.lang`).
- A `Flag` argument is true when it is not 0. The entry sets it to 1.
- A word is 8 bytes. A heap block holds the tag in word 0 and the word of
  field K in word 1 + K. Each op is total; a value is one word.
- A tag switch is nested blocks and `br_table`. The last arm is the
  default, so a tag out of range runs the last arm.

## Domain slot

`domain/domain.lang` holds the families and the operations of the domain.
Only this file can declare a `family` (rule R1). `domain/README.md` tells
how to replace the sample domain.

## Replay host (`barterd`)

`build/barterd` is a C99 WebAssembly interpreter and replay host (S10,
Q-S0-19 (a), Q-S10-1 (a)). It runs compiled `t1.wasm` modules with no
JavaScript engine.

### Build and no-crypto isolation

`make -j 1 build` builds `build/barterd` from `src/barterd/` (the
interpreter, log, replay, report, price, main and member sources) and
the generated `build/member_pins.c` with
`tcc -std=c99 -Wall -Werror`, together with `build/barterdtool`,
`build/wrktool`, `build/pricetool` and `build/reporttool`. `make
-j 1 check-clang` checks the host sources with
`cc -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only`.

Per Q-S0-17 (b) and D-4, `src/barterd/`, `test/barterdtool.c`,
`test/wrktool.c`, `test/wrkparamtool.c`, `test/pricetool.c`,
`test/reporttool.c`, `test/barterd/` and `test/membertool.c` contain
no crypto code or identifiers. Both gate and review run `build/hostcheck`
on those eight paths, the other member test files, `src/wasmop.h` and
`test/wrkfill/vectors.c`. The check excludes `front/` and `crypto/`
includes and checks the expanded `BARTERD_*`, `WRK_*`, `PRICE_*`,
`REPORT_*` and `MEMBER_*` Makefile lists against the allowed sources.
`build/wrktool` links libc and
`src/barterd/wasm_interp.c` only. Its seven modes exercise the two WRK
modules in one process. The guest runs the protocol primitives on the
37-opcode interpreter of `src/wasmop.h`.
The interpreter decodes each function body once, checks memory and stack
bounds, refuses imports, custom section 0 and Data sections, and enforces
a step limit (`WASM_STEP_LIMIT_DEFAULT` = 50000000000; 0 means
unlimited). `src/barterd/layout.h` pins `LAYOUT_ABI_LINE`
(`govStepT1 slot 31558 out 2 err 1`, Q-S10-6 (a)).

### Subcommands and flags

```sh
build/barterd check MODULE.wasm
build/barterd call [--limit N] [--stats] MODULE.wasm NAME [ARGS...]
build/barterd call [--limit N] [--stats] MODULE.wasm -
build/barterd replay [--json] [--limit N] [--stats] [--dump W:N] MODULE.wasm LOG
build/barterd price [--limit N] MODULE.wasm LOG
build/barterd serve --port P [--limit N] MODULE.wasm LOG
```

- `check`: loads and validates `MODULE.wasm` against the 37-opcode subset
  (1 fixed memory with `min = max`, 1 mutable `i64` global, no imports,
  no custom section 0, no Data section) and prints
  `ok funcs=F exports=E globals=G pages=P max_ctrl=C` on stdout.
- `call`: runs an exported entry (one call or stdin batch `-`) with the
  token grammar of `test/run-wasm.mjs` (`at:B:W,...`, `out:N`, `err:E`,
  `mem:B:N`, `wide:B:M`, optional `w` suffix on input words) and prints
  `STATUS [WORDS]` or `trap`.
- `replay`: replays `LOG` against `govStepT1` using the Replay step
  protocol. In text mode it prints `step K h H KIND accept next X paid Y`
  or `step K h H KIND reject WHY` for each entry, then
  `head H at AT accts A spent S` after accept, or `halt ...` on halt.
- `--json` (`replay` only, `src/barterd/report.{h,c}`, schema
  `barter-t5-replay-v1`, Q-S11-1 to Q-S11-8 (a)): buffers and prints one
  LF-terminated single-line JSON record on stdout instead of the text
  verdict lines whenever `replay_run` ran (exit 0 accept, exit 1 reject,
  or exit 3 engine halt). Guest words (heights, `GovState` counts,
  `next`, `paid`, prices) are decimal strings; host counts and exit
  codes are JSON numbers. Final `GovState` image facts (`head`, `accts`,
  `spent`, `at`, `cur`, `next`) appear on accept and are `null` on reject
  or halt. The record includes the fixed OI-12 `liveness` object
  (`"liveness":{"guaranteed_output":false,"aborted_run":"liveness_loss","safety":"kept","item":"OI-12"}`)
  and one `verdicts` row per judged entry. `--json` with `--dump` is a
  usage error (exit 2, no stdout record). An unreadable log (exit 2), or
  a module load, validate or ABI pin failure (exit 3), prints no record
  on stdout. A report write failure exits 3 with a diagnostic on stderr.
  `--stats` still writes to stderr.
- `price`: reads `LOG` once and prints one line on stdout:
  `price H AT C0 C1 C2 N0 N1 N2` (last accepted height `H`, `ssAt` `AT`,
  `ssCur` `prPrices` `C0..C2`, `ssNext` `prPrices` `N0..N2`, Q-S10-4 (a))
  or `error CODE`.
- `serve`: listens on `127.0.0.1:P` only (Q-S10-3 (a)), writes
  `barterd: serve 127.0.0.1 P` on stderr, and handles one request per
  connection. The client sends `price` and LF; the server reads any new
  complete lines appended to `LOG`, replies with one `price ...` or
  `error CODE` line, and closes. A bad request, a request over 64 bytes
  or a 2 s timeout closes the connection with no reply. Reject, halt and
  `io` errors stay latched (`empty` does not latch). `SIGINT` or
  `SIGTERM` stops the loop cleanly.
- `--limit N`: overrides the interpreter step limit. On exhaustion,
  `call` prints `trap` and exits 3 with `limit steps` on stderr; `replay`
  prints `halt genesis limit steps` or `halt limit steps step K` (or the
  JSON halt record with `--json`) and exits 3; `price` prints
  `error limit` and exits 3.
- `--dump W:N` (`replay` only): prints `dump W:N w0 w1 ...` (decimal
  words of the final `GovState` starting at word `W`, with
  `W + N <= 25105`) after the `head` line on accept. An out-of-range
  `W:N` or `--dump` combined with `--json` is a usage error (exit 2).
- `--stats`: prints step counts and observed maxima (`calls`, `steps`,
  `call_depth`, `vstack`, `lstack`, `ctrl`) on stderr.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: `check` accepted, `call` completed, `replay` accepted, `price` printed a price line, or `serve` stopped cleanly on `SIGINT`/`SIGTERM` |
| `1` | Refusal or domain reject: `check` refused the module, or `replay` / `price` hit a domain `Reason` reject |
| `2` | Usage or IO error: bad arguments, `--json` with `--dump`, bad `--dump` range, unreadable or missing file (no JSON record on stdout), shortened/replaced log (`error io`), or `serve` listen failure |
| `3` | Halt: bad module or ABI mismatch (in `call`/`replay`/`price`/`serve`; empty stdout in `replay --json`), trap, `--limit` exhaustion, bound error, unexpected status, `soNext`/`soPaid` cross-check failure, genesis probe reject, bad log, or out of memory |

See [Member mode](#member-mode-s14c) for the member and offline
verification exit classes. Only the member uses peer links.

### Member mode (S14c)

```text
barterd member --me I --n N --listen 127.0.0.1:P
  --peer J=127.0.0.1:Q ... --wrk PATH --wrkon PATH
  --circ PATH --profile A/H --session HEX64 --public PATH --private-fd F
  [--settle-s13b FILL_WASM] [--t4-record-fd R] [--timeout MS]
  [--limit STEPS] [--stats]
barterd verify-t4 --record PATH --public PATH --members PATH --wrkon PATH
  [--limit STEPS] [--timeout MS]
```

- Supply flags in any order. Only `--peer` repeats. No positional arguments,
  aliases, stdin, `-` paths, joined values, unknown or duplicate flags,
  or values starting with `--`. Numbers are unsigned decimal without
  leading zeroes.
- N is 2..4 and I is 0..N-1, with N-1 distinct peers. Endpoints are the
  literal `127.0.0.1` with a base port in 1..65536-N. Reserve N
  consecutive ports per base without overlap. For i < j, member i
  dials member j at base[j]+i. Direct loopback assumes a trusted host.
  External links require authenticated, private forwarding for each
  pair. Profile is `1/1`, `4/3` or `64/32`. Module files are at
  most 16 MiB, the circuit 2 MiB and the public context exactly 240 bytes
  (BPC1). HEX64 is 64 lowercase hex digits, nonzero, fresh per attempt.
- `--timeout MS` (1..3600000, default 300000) bounds setup and each
  logical round separately. `--limit STEPS` (1..50000000000, default
  50000000000) bounds each guest call. `--stats` takes no
  value.
- Pass `--private-fd F` the inherited read end of a dedicated pipe
  (F >= 3, read-only). Supply this member's XOR shares of o and m in order,
  two little-endian 64-bit values fitting A bits, then EOF. The host
  rejects short, extra or late data.
- BPC1 mode 0 evaluates and signs with `settle=na`. Mode 1 requires
  `--settle-s13b` with the fixed public fixture and profile `4/3` or
  `64/32`. Only mode 1 allows `--t4-record-fd R`. Omitting that flag
  suppresses export without changing settlement. Keep full size offline.
- R must be a distinct inherited write-only descriptor >= 3 for an
  empty regular file owned by the caller, one link, offset zero, mode
  0200 or 0600, no append. The member sets close-on-exec. After DONE,
  verification and teardown it writes and closes the record before
  reporting success. **Discard the file on every nonzero exit.** Even
  a complete file can precede a late close or reporting failure.
- For `verify-t4`, supply the exact trusted BPC1 file and N distinct
  public keys in authenticated index order (64 bytes each with no
  header). Obtain both independently of the record. The reader checks
  the fixed fixture offline and recomputes the verdict in `wrkon`.
  It neither opens peer links nor updates the log or governance state.
- A live member requests 32 bytes from `getentropy` once before
  reading shares. Each requested module is compared with bytes embedded at
  build time (`build/member_pins.c`, generated by `build/memberpins`
  outside the host). The host computes no module digest. See the
  [limits of memory cleanup](../WRK-PARTY.md#member-mode-s14c).

On success the command prints exactly one stdout line `member ok me=I n=N
profile=A/H bit=B signed=1 settle=OUTCOME` (or `verify-t4 ok n=N
profile=A/H bit=B settle=OUTCOME`) and empty stderr, except one
`member stats calls=C steps=S sent=TX received=RX` stderr line with
`--stats`. On failure the diagnostic is one stderr line `member
error reason=NAME detail=DETAIL stage=S peer=P slot=K tag=T` (or
`verify-t4 error reason=NAME detail=DETAIL tag=T`), with a hyphen for an
unknown field. No errno text, hex or untrusted strings. A closed R gives
`bad_config/usage` on working stderr. The command suppresses diagnostics
when stderr aliases the record file or it cannot rule out that alias.
A failure before DONE emits no result, stats or record. Late output faults
can interrupt delivery or leave earlier bytes in place. Always check the
exit status.

In mode 0 the outcome is `na`. The `signed=1` field reports local
signing and complete receipt. Mode 1 and the offline reader accept
exactly two verified outcomes for the fixed fixture. Bit 1 with guest
status 0 and value 1 gives `filled`. Bit 0 with guest status 2 and tag 5
gives `belowFloor`. Both exit 0. A status-0 value of 0 (`unfilled`)
cannot pass this fixture. Other guest rejections remain failures.

| Code | NAME | DETAIL |
|---|---|---|
| `0` | success | completed, including verified `belowFloor` |
| `1` | guest_reject | guest status 2 with the reason name of tag 0..9 |
| `2` | bad_config | `usage`, `map`, `file`, `public`, `private`, `circuit`, `listen` |
| `3` | host_halt | `entropy`, `memory`, `module`, `abi`, `trap`, `limit`, `system`, `output` |
| `4` | lost_link | `refused`, `connect`, `eof`, `reset`, `pipe`, `io` |
| `5` | late_message | `read`, `write`, `round` |
| `6` | bad_message | `length`, `count`, `magic`, `version`, `kind`, `session`, `sender`, `recipient`, `origin`, `stage`, `order`, `slot`, `batch`, `chunk`, `truncated`, `trailing`, `context`, `echo`, `value`, `check` |
| `130`, `143` | interrupted | `int` (SIGINT) or `term` (SIGTERM) after controlled shutdown |

An abort gives no guaranteed output (OI-12). A peer may observe only
link loss. See [WRK member mode](../WRK-PARTY.md#member-mode-s14c)
for disclosure, the opt-in record and its trust limits.

### Log grammar

Logs are ASCII text with LF line endings (Q-S10-2 (a), Q-S10-5 (a)). No
NUL or CR bytes are allowed. The maximum line length is 262144 bytes
including LF, and the last line must end with LF:

```text
barter-log 1 govStepT1 slot 31558 out 2 err 1
genesis [OFF:W,W,... ...]
fill|amend|deposit|withdraw [OFF:W,W,... ...]
```

- Line 1 (header): version `1` and the pinned `LAYOUT_ABI_LINE`.
- Line 2 (genesis): sparse `OFF:W,W,...` groups (decimal or `0x` hex u64
  words) writing into the 2311-word `Params` image. Unmentioned words are
  0; overlapping writes or out-of-range offsets are refused. `barterd`
  validates genesis with an all-zero deposit probe at height 0 before
  stepping entries.
- Lines 3 and up (entries): sparse `OFF:W,W,...` groups writing into the
  6452-word `Entry` payload image; the record name sets the tag word (`0`
  fill, `1` amend, `2` deposit, `3` withdraw).

## WRK test host

From the repository root, build the driver and its two guest modules.
The following example runs three parties on the small circuit.

```sh
make -j 1 build/wrktool build/wrk.wasm build/wrkon.wasm
build/wrktool e2e 3 4/3 --stats
```

Use `build/wrktool MODE N ...` with 2 to 4 parties. All modes take
`--wasm PATH` (default `build/wrk.wasm`). Only `e2e` and `abortonline`
also take `--wasm-on PATH` (default `build/wrkon.wasm`). The driver
knows every seed, routes every message and checks clear values. It
uses fixed test inputs. It provides no network transport or privacy.

| Mode and arguments after N | Operation and result |
|---|---|
| `cot ROWS` | Check a positive number of correlated OT rows per directed pair. Report batches, checked rows, mismatches, rejects and steps. |
| `bits COUNT`, `rawtriples COUNT` | Check authenticated bits or raw AND triples. Use multiples of 32 from 32 to 512. Report bit checks, MAC and triple errors and steps. |
| `prep PROFILE` or `prep AND IN` | Produce and check one triple per AND and one bit per input and AND. Report pool sizes, clear and MAC checks, calls and steps. Explicit counts default to B = c = 4. |
| `abort` | Inject COT, CM, OB, BITS, CC and SAC separately on a small preparation. Require 6/6 rejections. |
| `e2e PROFILE` | Preprocess, garble, evaluate, digest and sign. Run settlement for 4/3 and 64/32. See the result fields below. |
| `abortonline` | Prepare 4/3 once. Replay the online stages with seven separate faults against the same read-only pools. Require 7/7 detections. |

Profiles use `test/bristol/` and least significant bit first within each
of the six inputs. Only `e2e` and `abortonline` read the circuit.

| Profile | File | AND / inputs | B = c | o m wl s hc so | Settlement |
|---|---|---:|---:|---|---|
| `1/1` | `tiny.txt` | 15 / 6 | 9 | `1 1 1 0 1 1` | skipped |
| `4/3` | `small.txt` | 159 / 21 | 6 | `3 2 2 1 2 4` | profile 1 |
| `64/32` | `full.txt` | 24676 / 288 | 4 | `3 2 2 1 2 4` | profile 2, offline |

- `cot` and `prep` accept `--L` (multiples of 512 through 7680) and
  `--s` (40 or 128). Their defaults and the fixed online settings are
  L = 4096 and s = 40. Only `prep` takes `--B` (at least 2) and
  `--c` (positive). Counts must fit the stream and pool bounds.
- `prep` and `e2e` accept `--stats` for stage counts. Capture both
  streams. `prep --stats` writes `[prep]` stage counts to stderr (also
  enabled automatically for `64/32`) and the final summary line to
  stdout. `e2e --stats` writes `[prep]` and `[e2e]` garble stage counts
  to stderr and writes the intermediate `topo`, `online`, `cd`, `att`
  and (for `4/3` and `64/32`) `settle` stage lines to stdout ahead of
  the final summary line.
- `e2e N PROFILE --circ PATH` overrides the file for that profile.
  The parser requires six widths in 1..64, one output bit, 1..1048576
  gates, sequential output wires, earlier inputs and XOR, INV or AND.
  The AND, input, gate and wire totals must match the preset. Use the
  built-in files for validation. Digest initialization uses a preset
  header selected by gate and wire counts, even for an override.
- `--fault SPEC` selects one injection. For `cot` use `U`, `CK` or
  a location such as `P0:cotR2:CK:0:0` (party, step, slot, word, bit).
  For `bits` and `rawtriples` use CM, OB, BITS_SUM or BITS_MAC.
  For `prep` use a fault from `abort` or TRI_D. For `e2e` use MULD,
  LAM, GC, KEY, SIG, CD or OUT. `--fault SIG` and `--fault CD` require
  `4/3` or `64/32` (rejected upfront with exit 2 on `1/1`, which skips
  settlement). Use 4/3 to exercise all seven, including settlement.

An honest `e2e` reports the output bit, agreement with clear evaluation,
`key_bad` and `lam_bad` counts (both must be zero), signing, settlement,
total calls and interpreter steps. `sig ok` means signing completed.
`settle na` skips verification on 1/1. The other profiles require
attestation and print `settle 1` for a fill or `settle belowFloor` for
a valid zero result. A successful fault test reports detection. Exit
0 indicates success, 1 a failed check or execution error, and 2 a
usage, input or setup error.

`build/wrkparamtool` checks parameter boundaries, parser failures and
topology without running the protocol. See the [party program](../WRK-PARTY.md)
and [validation record](../VALIDATION.md) for the layouts and measurements.

## Gate

`make check` runs `test/gate.sh`, then `test/review.sh`, `build/fronttool`,
`build/pathtool` and `build/wrkparamtool`. The table lists the success lines.

| Line | What the gate does |
|---|---|
| `examples: 37 checked, 0 failed` | `langc check` accepts each `examples/*.lang` file (`--kit` for each file of `examples/kit.txt`) |
| `parse refusals: 19 checked` | each `test/parse` file fails with the code in `test/parse/expect.txt`; one file has 1100 nested parentheses |
| `check refusals: 208 checked` | each `test/check` file fails with the code in `test/check/expect.txt`; the `PATH_END` message shows both normal forms |
| `kit-only refusals: 10 checked` | each `REFUSE_KIT` row refuses a kit item in guest mode only: `langc --kit check` accepts the file |
| `time hint: 1 checked` | a `REFUSE_TIME` refusal names the op-count form (`len r`, an `OpPos`) |
| `kernel suffix: 1 checked` | the text line of a mapped code ends with the kernel code: `test/check/read-amount.lang` gives `REFUSE_DIV` and `(kernel REFUSE_READ)` |
| `json refusals: 227 checked` | `langc check --json` exits 1 for each row of `test/parse/expect.txt` and `test/check/expect.txt`: the code and a hint are on stdout, and stderr is empty |
| `json lines: 5 checked` | for each line of `test/json/expect.txt`, `langc check --json` gives the exit code of the line and the stdout of its `test/json` file; `check --json` with no file and with a file that does not exist exits 2 with no JSON |
| `fmt idempotent: 38 checked` | for `domain/domain.lang` and each example, the `fmt` text is canonical: `fmt` of that text gives the same text, and `fmt --check` exits 0 with no output |
| `fmt not canonical: 1 checked` | `fmt --check` refuses `test/fmt/check.lang` at line 3 |
| `fmt usage: 1 checked` | an unknown `fmt` argument is a usage error (exit 2) |
| `evals: 193 checked` | `langc eval` gives each result in `test/eval/expect.txt` (including 9 S9d lockstep rows) |
| `crypto oracle: 1508 rows, 0 mismatches` | `build/cryptotool` emits the kit file, definition, arguments and reference result for each case. `langc --kit eval` agrees on all rows, including 402 in `test/crypto/wrk.lang` and 105 in `test/crypto/mlkem.lang` (NIST ACVP FIPS 203 vectors in `test/mlkem_acvp.h`). |
| `pairing fuel: prPccFuel exit 1, EVAL_FUEL` | on the arguments of the first `prPcc0` row, `langc --kit eval test/crypto/pairing.lang prPccFuel` (57 pairs) exits 1 with `EVAL_FUEL`: the check of the file uses 2169939 of the 160000000 steps, thus one call of `pairingCheckC` can then do 55 pairs at most |
| `pairing fuel: prF3And exit 1, EVAL_FUEL` | on the same arguments, `langc --kit eval test/crypto/pairing.lang prF3And` exits 1 with `EVAL_FUEL`: `prF3And` is `sAnd (inl unit) X` (X is the 57 pair call of `prPccFuel`) and an `sAnd` argument is a value at the call, thus the eval does X |
| `pairing fuel: prF3All exit 0, value 0` | on the same arguments, `langc --kit eval test/crypto/pairing.lang prF3All` exits 0 and prints 0: `prF3All` is `feAll (inl unit) (fun (u : Unit) => X)` and the `feAll` tail is a function, thus the eval does not do X |
| `poseidon constants: 76 lines, same as domain/domain.lang` | the print of `build/poseidongen` is the lines of `domain/domain.lang` from `def psM00` to the last line of `psAll` |
| `poseidon2C table: 228 lines, same as src/front/poseidon_c.h` | the print of `build/poseidongen c` is `src/front/poseidon_c.h` |
| `FA circuit constants: 74 lines, same as test/crypto/honk/fa/src/main.nr` | the print of `build/poseidongen nr` is the lines of `test/crypto/honk/fa/src/main.nr` from `// @PSCONST@ begin` to `// @PSCONST@ end` |
| `pairing constants: 9 lines, same as domain/domain.lang` | the print of `build/pairinggen` is the lines of `domain/domain.lang` from `def frobG1` to `def bnXBits` |
| `pairingCheckC table: 28 lines, same as src/front/pairing_c.h` | the print of `build/pairinggen c` is `src/front/pairing_c.h` |
| `fixtures: 50 lines, same as domain/domain.lang` | the print of `build/cryptotool fixtures` is the lines of `domain/domain.lang` from `-- @FIX@ begin` to `-- @FIX@ end` |
| `pairing fixtures: 35 lines, same as test/crypto/pairing.lang` | the print of `build/cryptotool pairing-fixtures` is the lines of `test/crypto/pairing.lang` from `-- @PFIX@ begin` to `-- @PFIX@ end` |
| `builds: 1 checked` | `langc --kit build examples/functions.lang -o OUT` writes a module that `wasm-validate` accepts |
| `ir: 37 lowered` | `langc ir` lowers each `examples/*.lang` file (`--kit` for each file of `examples/kit.txt`) and gives one `func` line for each `abi` line; `examples/functions.lang` has at least one entry |
| `ir refusals: 10 checked` | `langc --kit check` accepts and `langc --kit ir` refuses `test/ir/closure.lang`, `kmap.lang`, `tree.lang`, `spine.lang`, `lazy.lang`, `hop.lang`, `memclash.lang`, `amsucc.lang`, `amelim.lang` and `entryparams.lang` (513 parameters, `ENTRY_PARAMS`), each with its code |
| `ir lowerings: 15 lowered` | `langc --kit ir` matches the saved `natops.ir` and `block.ir` in `test/ir/`. It also lowers `memnohost.lang`, `slot.lang`, `ptmulc.lang`, `p2c.lang`, `scc.lang`, `pcc.lang`, `kernel.lang`, `pairing.lang`, `honk.lang` and `empty-fold.lang` there, plus `domain/t1.lang`, `domain/wrk.lang` and `domain/wrkon.lang`. |
| `no-memory-export: 2 checked` | the modules of `test/ir/natops.lang` and `test/ir/memnohost.lang` have no host-form entry and export no memory |
| `refused builds: 3 checked` | `langc --kit build` refuses `test/ir/deepnest.lang` (`WASM_DEPTH`), `manylocals.lang` (`WASM_LOCALS`, 50175 locals) and `bigbody.lang` (`WASM_BODY`, 7724906 bytes): exit 1, one stderr line, and no `.wasm` file stays |
| `notrap modules: 4 checked` | `langc build` writes the modules of `test/ir/natops.lang`, `test/ir/block.lang` and `examples/state-no-history.lang`, and `wasm-validate` accepts each one. `build/notraptool` (`test/notraptool.c`) accepts these three modules and the module of `examples/functions.lang`: no `unreachable`, no `memory.grow`, only the opcodes of `src/wasmop.h`, a divisor guard before each `i64.div_u` and `i64.rem_u`, and memory 0 with maximum = minimum. `build` lowers the `state` family of `examples/state-no-history.lang` as a plain family |
| `notrap bad rows: 7 checked` | `build/notraptool` refuses each module of `test/notrap/bad/` (`wat2wasm` makes it from its `.wat` file): exit 1 and the message of its line in `test/notrap/bad/expect.txt`. The 7 modules have `unreachable`, `memory.grow`, an `i64.div_u` and an `i64.rem_u` with no guard, a memory maximum above the minimum, a memory with no maximum, and `i32.add` (an opcode that is not in `src/wasmop.h`) |
| `spine evals: 10 checked` | `langc --kit eval` gives each eval of `test/ir/spine.lang` at 4 |
| `wasm: 52 modules valid` | All examples, `domain/t1.lang`, `domain/wrk.lang`, `domain/wrkon.lang` and twelve files under `test/ir/` pass validation and `build/notraptool`. These are `natops.lang`, `block.lang`, `proof-trap.lang`, `memnohost.lang`, `slot.lang`, `ptmulc.lang`, `p2c.lang`, `scc.lang`, `pcc.lang`, `kernel.lang`, `pairing.lang` and `honk.lang`. |
| `differential: 1846 cases, 0 mismatches` | node and `langc eval` agree on every grid case; a `trap` fails. For each module, `langc eval PROG -` gives all the expected values in one batch (Q-S9a-2 (a)). Host-form entries (`slot bytes,` in the IR) go to the host rows, not to the grid |
| `barterd check: 52 modules checked` | `build/barterd check` accepts every gate module (exit 0 and `ok`). |
| `barterd differential: 1846 cases, 0 mismatches` | `build/barterd call MODULE -` agrees with `langc eval` and Node on all 1846 grid cases across 40 modules (Q-S10-7 (a)) |
| `t1 barterd rows: 74 run, 0 mismatches` | `build/barterd call` agrees with Node and pinned wants on all 52 D and 22 G rows of `domain/t1.lang` (Q-S10-7 (a)) |
| `t1 rows: 52 diff, 22 golden, 4 abi, 9 ir, 4 locals, 0 mismatches` | `test/ir/t1-rows.txt` checks all four `domain/t1.lang` entries. Two builds agree byte for byte and export `memory` (1539 pages). Differential rows with a pinned output also require the evaluator and Node to agree with that value (Q-S9d-U5-1 (a)). See the T1 counts below. |
| `wrk barterd rows: 126 run, 0 mismatches` | `build/barterd call` agrees with Node and pinned wants on all 118 D and 8 G rows of `domain/wrk.lang` (Q-S14b-4 (a), Q-S14b2-3 (a) to Q-S14b2-7 (a), Q-S14b3-1 (a) to Q-S14b3-9 (a)) |
| `wrk rows: 118 diff, 8 golden, 30 abi, 68 ir, 30 locals, 0 mismatches` | the host rows of `domain/wrk.lang` (`test/ir/wrk-rows.txt`, 254 rows, 3459 pages, 30 entries, 33 helpers): two builds give the same bytes, and the module exports `memory`. Covers wide-out ABI entries (`wkEchoT1`, `wkStepProbeT1`, `wkConsT1`), WRK base primitive entries (`wkHashT1`, `wkStreamT1`, `wkTransposeT1`, `wkGfMulT1`), ML-KEM-768 BDDMN17 base OT entries (`wkBotRecv1`, `wkBotSend`, `wkBotRecv2`), OOS17 binary COT entries (`wkCotInit`, `wkTnRand`, `wkCotR1`, `wkCotS1`, `wkCotR2`, `wkCotS2`), `F_Commit`/`F_Rand`/`Pi_Open` entries (`wkTnCommit`, `wkTnOpen`, `wkTnCoins`, `wkTnOpenOut`, `wkTnOpenChk`), Fig. 4.16 bits check entries (`wkTnBitAcc`, `wkTnBitZ`, `wkTnBitChk`), raw AND triple entries (`wkTriD`, `wkTriW`, `wkTriZ`), and `Pi_TripleBucketing` entries (`wkBkDE`, `wkBkF`, `wkBkComb`) |
| `wrktool prep n=3 and=15 in=6 B=9 c=9 L=4096 s=40: triples 15, bits 21, clear ok, tri_bad 0, mac_bad 0, calls 810, steps 14802893889` | `build/wrktool prep 3 1/1` runs full 3-party HSS17 preprocessing on `build/wrk.wasm` and checks all 15 triples and 21 wire bits in the clear (Q-S14b3-7 (a)) |
| `wrktool abort n=3: 6/6 rejected (COT CM OB BITS CC SAC)` | `build/wrktool abort 3` injects one fault in each preprocessing check family and confirms honest-party status-2 rejection. |
| `wrktool e2e n=2 and=15 in=6: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle na, calls 403, steps 5470472232` | `build/wrktool e2e 2 1/1` runs the tiny circuit through signing with two parties. Settlement is skipped. |
| `wrktool e2e n=4 and=15 in=6: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle na, calls 1657, steps 29976628170` | `build/wrktool e2e 4 1/1` checks the same circuit with the maximum party count. |
| `wrktool e2e n=3 and=159 in=21: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle 1, calls 1390, steps 29666568574` | `build/wrktool e2e 3 4/3` replaces the separate `prep 3 4/3` check. It runs preprocessing and the online steps through a settled fill. |
| `wrktool abortonline n=3: 7/7 rejected (MULD LAM GC KEY SIG CD OUT)` | `build/wrktool abortonline 3` uses the 4/3 pools to test seven faults. Each must be detected at its exact target step with the expected guest rejection reason or host check failure. |
| `wrkon barterd rows: 106 run, 0 mismatches` | `build/barterd call` matches Node and the expected results on all 106 execution rows. |
| `wrkon rows: 98 diff, 8 golden, 15 abi, 31 ir, 15 locals, 0 mismatches` | `test/ir/wrkon-rows.txt` covers 14 party steps and `settleT4`. Each entry has a status-2 case. Two builds of `domain/wrkon.lang` agree byte for byte and export the 15 entries and `memory`. |
| `slot barterd rows: 80 run, 0 mismatches` | `build/barterd call` agrees with Node and wants on all 59 D and 21 G rows of `test/ir/slot.lang` |
| `slot rows: 59 diff, 21 golden, 9 abi, 5 ir, 2 locals, 0 mismatches` | the same checks for `test/ir/slot.lang` (20 host-form entries, `test/ir/slot-rows.txt`): D rows for each entry, with full lists of 1024 cells for `pSpent` and `pBkCan`; `pShare` (`slot 5723 out 1 err 1`) nested `WLL`/`WL` rows (0/1/2 cells, outer 44/45, inner 64/65, partial chunks); G rows for RFC 8439 sections 2.3.2 and 2.4.2, the 128-bit `decayTest` and the one-word `Amount` bound; an ir row for a `reset` loop; locals rows `ccBlockT1` 38 and `pBkCan` 36 |
| `kernel barterd rows: 51 run, 0 mismatches` | `build/barterd call` agrees with Node and wants on all 38 D and 13 G rows of `test/ir/kernel.lang` |
| `kernel rows: 38 diff, 13 golden, 7 abi, 7 ir, 2 locals, 0 mismatches` | the host rows of `test/ir/kernel.lang` (`test/ir/kernel-rows.txt`, 16 entries, 4 KiB scratch, 1 page): `feMulC`, `ptMulC`, `poseidon2C`, `schnorrCheckC` (including non-canonical `s + r`), closed-modulus `feMul`/`feAdd`/`feSub` helpers, `word_to_fr` (`natToFr`, `amToFr`, `htToFr`) and `kKeyEqFold` (`keyEq` flag-helper heap restore) |
| `pairing barterd rows: 18 run, 0 mismatches` | `build/barterd call` agrees with Node and wants on all 14 D and 4 G rows of `test/ir/pairing.lang` |
| `pairing rows: 14 diff, 4 golden, 2 abi, 2 ir, 1 locals, 0 mismatches` | the host rows of `test/ir/pairing.lang` (`test/ir/pairing-rows.txt`, 3 entries, 64 KiB scratch, 2 pages): `pairingCheckC` on empty, 1-, 2- and 4-pair lists, EIP-197 vectors, off-curve G1/G2 and non-subgroup G2 (`pfQBad`, including `(inf, pfQBad)`) |
| `honk barterd rows: 74 run, 0 mismatches` | `build/barterd call` agrees with Node and wants on all 68 D and 6 G rows of `test/ir/honk.lang` |
| `honk rows: 68 diff, 6 golden, 25 abi, 33 ir, 25 locals, 0 mismatches` | the host rows of `test/ir/honk.lang` (`test/ir/honk-rows.txt`, 25 entries, 36/64 helpers, 129 pages): shape T folds (`kcPutWl`, `kcPutWll`, `hkPtAt`, `hkMsmL`, `hkSrGo`, `hkBatGo`, `hkDropW`, `hkLastOr`, `hkShSgOf`, `hkShCtaOn`, `hkTake`, `hkLenIs`), shape N folds (`wllFes`/`wlFesOn`, `hkPtSeg`, `hkBInvOn`, `hkShFoldOn`, `hkHorn`, `hkDot`, `hkShGeo`, `hkShScFo`, `hkSqs`, `hkShSqOn`, `hkShFd`, `hkCat`, `hkScGo`), shape V `LOOP_BOUNDS` builders (`hkPtApp`, `hkMonts`, `hkShPm`, `hkShLagOn`), and shared `keccakF`, `feMul`, `ptMadd` and `ptDbl` helper calls |
| `barterd abi: 1 checked` | `LAYOUT_ABI_LINE` in `src/barterd/layout.h` equals the `govStepT1` line of `build/langc --kit abi domain/t1.lang` (Q-S10-6 (a)) |
| `barterdtool: 71 pass, 0 fail` | `build/barterdtool` (`test/barterdtool.c`) passes all 71 C tests (9 bad-module, 23 replay-rule, 24 log-reader, 15 replay JSON report rows) |
| `barterd replay: 6 logs checked, 3 dumps` | `build/barterd replay` matches `test/barterd/expect.txt` on all 6 fixture logs (exit status, verdict lines, and 497 pinned nonzero cells across 3 `0:25105` dumps; Q-S10-U5-1 (a)) |
| `barterd lockstep verdicts: 5 checked` | the final host verdict of `replayRow.log`, `replayLate.log`, `replaySame.log`, `replayPoor.log` and `stepReused.log` agrees with the pinned guest verdict in `test/eval/expect.txt` |
| `pricetool: 31 pass, 0 fail` | `build/pricetool` Mode A (`test/pricetool.c`) passes all 31 in-memory and file-polling price-state tests with a stub step |
| `pricetool: 28 pass, 0 fail` | `build/pricetool` Mode B passes all 28 live `t1.wasm` tests (9 `barterd price` CLI rows and 19 `127.0.0.1` loopback `barterd serve` rows on `test/barterd/price/`) |
| `reporttool: 23 pass, 0 fail` | `build/reporttool` Mode R (`test/reporttool.c` with `build/barterd`, `t1.wasm` and `test/barterd`) passes 23 rows: golden (`test/barterd/json/*.json`), strict RFC 8259 grammar and text-parity checks for all 6 logs of `test/barterd/expect.txt`, golden and grammar checks for `limit.json`, `usage_json_dump`, `io_missing_log` and `io_unwritable_stdout` |
| `reporttool: 11 pass, 0 fail` | `build/reporttool` Mode S (`test/reporttool.c` with `build/langc` and `test/json`) passes 11 rows: golden and strict RFC 8259 grammar checks for the 5 rows of `test/json/report-expect.txt` (`report-params.json`, `report-swap.json`, `report-spend.json`, `report-base.json`, `report-read-amount.json`) and `static_missing_file` |
| `barterd limit: exit 3, limit steps` | `build/barterd replay --limit 1000` on `test/barterd/replayRow.log` exits 3 and prints `halt genesis limit steps` |
| `barterd no crypto: 7 paths, the Makefile lists and the includes checked` | static check confirming zero `crypto/` includes and zero crypto words in `src/barterd`, `test/barterdtool.c`, `test/wrktool.c`, `test/wrkparamtool.c`, `test/pricetool.c`, `test/reporttool.c` and `test/barterd`, zero `src/crypto` or `src/front` entries in `BARTERD_*`/`WRK_*`/`PRICE_*`/`REPORT_*` Makefile lists, and zero `#include "(front|crypto)/` lines in `src/barterd`, `test/wrktool.c`, `test/wrkparamtool.c` and `test/reporttool.c` (Q-S0-17 (b), D-4) |
| `poseidon_nr table: 223 lines, same as src/front/poseidon_nr.h` | `build/poseidongen nrh` equals `src/front/poseidon_nr.h` |
| `noir rows: 2 checked` | `build/langc noir test/noir/{gov,none}.lang` equals `test/noir/{gov,none}.nr` |
| `noir refusals: 1 checked` | `build/langc noir test/noir/refuse/clash.lang` exits 1 with 0 stdout bytes and `langc: REFUSE_NOIR: ` |
| `noir package: 1 checked` | `noir/barter/src/lib.nr` equals `build/langc noir test/noir/gov.lang` |
| `noir constants: 1 checked` | the emitted `// @PSCONST@` block of `build/langc noir test/noir/gov.lang` equals `build/poseidongen nr` |
| `noir io: 1 checked` | `build/langc noir test/noir/gov.lang` with closed stdout exits 2 with `langc: IO: ` |
| `noir kat: 8 checked` | `build/cryptotool noirkat DIR` equals `Prover.toml` and `src/kat.nr` of `noir/{intent,cross,elig,share}` |
| `noir guest parity: 4 checked` | `build/langc --kit eval test/noir/kat.lang` on `katMsg`, `katCrossYes`, `katCrossNo` and `katShareIt` equals `build/cryptotool noirguest` |
| `tfhe rows: 3 checked` | `build/langc tfhe` equals `test/tfhe/{gov,none,small}.jsonl` (`small` with `--amt 4 --ht 3`) |
| `tfhe refusals: 1 checked` | `build/langc tfhe test/tfhe/refuse/big.lang` exits 1 with 0 stdout bytes and `langc: REFUSE_DEPTH: ` |
| `tfhe io: 1 checked` | `build/langc tfhe test/tfhe/small.lang --amt 4 --ht 3` with closed stdout exits 2 with `langc: IO: ` |
| `tfhe sim: 3 checked` | `build/tfhetool sim` verifies shape, wire class, F1 depth recount, bound, and oracle equivalence on `test/tfhe/{gov,none,small}.jsonl` (2,097,152 exhaustive vectors at `4 / 3`; 1099 fixed vectors at `64 / 32`) |
| `tfhe guest parity: 10 checked` | `build/langc --kit eval test/tfhe/parity.lang` on 10 fixed vectors equals `build/tfhetool guest` on `small.jsonl` and `gov.jsonl` |
| `bristol rows: 4 checked` | `build/langc bristol` equals `test/bristol/{tiny,small,full}.txt` (`test/tfhe/small.lang` with `--amt 1 --ht 1` and `--amt 4 --ht 3`; `test/tfhe/gov.lang` and `test/tfhe/none.lang` at the defaults) |
| `bristol refusals: 1 checked` | `build/langc bristol test/bristol/refuse/read-amount.lang` exits 1 with 0 stdout bytes and `langc: REFUSE_DIV` |
| `bristol io: 1 checked` | `build/langc bristol` with closed stdout exits 2 with `langc: IO: ` |
| `bristol sim: 3 checked` | `build/bristoltool sim` prints the exact summary line on `test/bristol/{tiny,small,full}.txt` (64 and 2,097,152 exhaustive vectors at `1 / 1` and `4 / 3`; 1099 fixed vectors at `64 / 32`) |
| `bristol tool rejects: 5 checked` | `build/bristoltool sim` exits 1 with the exact reason line on each file of `test/bristol/bad/` |
| `bristol guest parity: 10 checked` | `build/langc --kit eval test/tfhe/parity.lang` on 10 fixed vectors equals `build/bristoltool guest` on `small.txt` and `full.txt` |
| `gate: 0 failures` | the sum of all failures of `test/gate.sh` |
| `review regressions: passed` | `test/review.sh` passes (including source-only replay host no-crypto, Makefile isolation and ASCII checks) |
| `domain regressions: passed` | `build/fronttool` (the domain declaration rows) passes |
| `path regressions: passed` | `build/pathtool` (the path rows) passes |
| `wrk parameter regressions: 0 failures across 42 cases` | `build/wrkparamtool` accepts the supported profiles and checks invalid parameters, settlement-only fault gating on `1/1`, circuit parsing, preset gate/wire checks and scheduling bounds. |

The T1 build in this gate has 42 helpers. The IR heap sizes are in
words. The locals column counts Wasm locals after lowering.

| T1 entry | Slots | Out | Err | Wasm locals | IR heap words |
|---|---:|---:|---:|---:|---:|
| `sdExpandT1` | 10 | 16 | 0 | 36 | 28 |
| `gsAmendT1` | 7597 | 1 | 1 | 86 | 46703 |
| `settleT1` | 29253 | 1 | 1 | 9670 | 12554047 |
| `govStepT1` | 31558 | 2 | 1 | 9673 | 12564862 |

The gate also checks the usage and IO exit codes (including `langc noir`
with no program, 6 `langc tfhe` usage cases and 6 `langc bristol` usage
cases exiting 2), five `eval`
refusals and the absence of
em-dashes and en-dashes outside `design/DESIGN.md`. It checks memory 0 of
the modules of `test/ir/natops.lang` and `examples/functions.lang` (0 heap
words): 1 page, minimum = maximum. `langc eval` refuses a Flag of 2 with
`EVAL_ARGS` (`pick 2 4 9`). The doc check of lang-template (`perl
bin/doc-check.pl` with this repository as the root) must report 0
problems.

`test/gate.sh` does not run `nargo` or `bb` (Q-S12-8 (a)). Offline Noir
checks run through `sh noir/make.sh test`, `sh noir/make.sh info`, and
`sh noir/make.sh prove OUT` with pinned `nargo 1.0.0` (`NARGO`), pinned
`bb 6.0.0` (`BB`), and optional local `CRS=DIR` (see
`docs/NOIR-RELATIONS.md`). `sh noir/make.sh lists OUT` prints the `shareVk`,
`sharePubA` and `sharePrfA` Word lists from the `OUT/share` files of a
`prove` run. It does not run `nargo` or `bb`.

The differential grid runs at S3. `test/grid.awk` makes cases from each
module's IR; node and `langc eval` must agree on every result.

Each `node` call of the gate uses `--liftoff-only
--wasm-lazy-compilation` (Q-S9a-3 (a)). `build/notraptool` reads a
module of at most 64 MiB. `test/run-wasm.mjs` has a host form:
`at:B:W,W,...` writes words at byte B after it sets the memory to 0,
`out:N` reads N out words on status 0, `err:E` reads out word 0 on
status 2, and `mem:B:N` reads N words at byte B on status 0.
`wide:B:M` reads a count K followed by K words at byte B on status 0,
after any fixed outputs and memory reads. B must be eight-byte aligned
and K <= M <= 131072. Use M = W - 1 from the ABI, for example
`out:1 err:1 wide:524552:65536` for the WRK online party steps.

## Known limits

- A `fold` over a bare `nil` cannot infer its type (`TYPE_INFER`). Use a
  definition with a declared `List` type.
- With no expected type, `either`, `map` and `cong` take the result type
  of the function at a fresh variable. A dependent result needs a
  declared type.
- A definition with a `List`, `Prod` or other non-scalar result is not an
  entry. `ir` and `abi` skip it.
- `langc eval` stops after 160000000 steps (`EVAL_FUEL`). The Wasm module
  has no step limit, so a large loop count can run on Wasm and stop in
  `eval`. The grid of `test/grid.awk` uses large values only for
  entries with no loop.
- The arena of `langc` stops at 5 GiB. The Wasm memory has a fixed size:
  minimum = maximum = the pages of the largest heap bound of an entry, at
  least 1 page. An entry with no static heap bound refuses
  (`REFUSE_LOWER`, `test/ir/spine.lang`).
- Source files are at most 1 MiB. `Nat` literals are at most
  18446744073709551615.
- `langc eval` refuses an `Amount` or `Height` argument from 257 to
  2^32 - 1 with `EVAL_ARGS`, and a batch stops at that line. A host
  row in that range is a golden row, not a D row.
- `govStepT1` keeps the `LIST_BOUNDS` cap of 1024 entries on `Accts` and
  1024 entries on `Spent` (Q-S9d-3 (a)). It returns status 1 if either
  input count exceeds its cap. Each settled fill adds four `Accts` rows
  and one `Spent` row, so the `Accts` cap allows up to 256 fills before
  accounting for deposits or withdrawals.
