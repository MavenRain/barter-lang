# Validation

Date: YYYY-MM-DD. <Tool>: <version>. Host executable: `<path>` at
<commit>.

`<gate command>` passes: <what the gate checks and builds>, and it runs <N>
tests with zero failures. The test runner reported <S> seconds.

> Write here: one paragraph for each slice, in this form.

The <slice> review adds <N> cases in `<test file>`. They check <the forms
and the cases that work>. Refusals cover <the cases that the compiler must
refuse>.

## The FA fixture of the honk rows (S8c2)

Date: 2026-11-15. nargo: 1.0.0 (noirc
1.0.0+275d3ab1a5c916c6ea73e8d6b943f685f574500c). bb: 6.0.0.

`test/crypto/honk/fa` has the Noir source of the FA circuit:
`poseidon2(3, poseidon2(nf, c)) = d`. `d` is the one public input, and
`Prover.toml` has the three values. `sh test/crypto/honk/fa/make.sh
prove OUT` copies the circuit to `OUT` and runs these commands:

    nargo compile --program-dir OUT
    nargo execute --program-dir OUT
    bb prove -b OUT/target/fa.json -w OUT/target/fa.gz -o OUT -t evm --write_vk --verify

`-t evm` gives a proof for the Keccak transcript with zero knowledge.
With `CRS=DIR`, `make.sh` adds `-c DIR` and bb reads the CRS from that
directory. bb reported `Proof verified successfully`. `bb gates -b
OUT/target/fa.json -t evm` reported 630 ACIR opcodes and a circuit size
of 1868. The size log in the key is 11.

`sh test/crypto/honk/fa/make.sh lists OUT` prints `hkFaProof`, `hkFaVk`
and `hkFaPub` from the files of `OUT`. The lists in
`test/crypto/honk.lang` are the print for these files:

| File | Bytes | sha256 |
| --- | --- | --- |
| `OUT/proof` | 6848 | `023b376d37283625df452612c0057b45afef3ab526b6b72531d07ae3889a7a0b` |
| `OUT/vk` | 1888 | `7ac59bb9c85e6866cb90fb3e0b6f8d031f7201b84d26b89823e085290d44157b` |
| `OUT/public_inputs` | 32 | `54c4a31c1c5c2fa5e25768b14f02482edb1ac41c21a99d715be985a2fd6455ee` |

The sha256 of `test/crypto/honk/fa/src/main.nr` is
`55dd7e3a4cda0a118ecb04d0bec9cd48082d31b8fdf1a22e2244eff37ee1e4a9`.

A new run of `prove` gives new proof bytes: the proof has random values
for zero knowledge. The key and the public inputs stay the same. The
gate does not run `make.sh`. The gate compares the Poseidon constants of
`src/main.nr` with the print of `build/poseidongen nr`.

`test/crypto/honk/fb` has the Noir source of the FB circuit (the package
name is `f22m`) and a `make.sh` of the same form: `sh
test/crypto/honk/fb/make.sh lists OUT` prints `hkFbProof`, `hkFbVk` and
`hkFbPub`. For the FB run, `bb gates` reported 713645 ACIR opcodes and a
circuit size of 2104463, and bb reported `Proof verified successfully`.
The FB lists in `test/crypto/honk.lang` have the Words of these files:

| File | Bytes | sha256 |
| --- | --- | --- |
| `OUT/proof` | 11072 | `c33797749523d71c46a04e918e27f13a8a88c99d6d2cc1fa9c2a6946564f7818` |
| `OUT/vk` | 1888 | `048b40200cfae508dd176da9267db415882c3a69df94e9822ded56fb6d0808d3` |
| `OUT/public_inputs` | 32 | `5dda54f1ac112b8b28eabec775d6205980db60c2b19208799d0c66f8f918128e` |

The sha256 of `test/crypto/honk/fb/src/main.nr` is
`a8c3864bc5660189508fb00da98dc1ad1bbe790e59f9654291b96f937714ed04`.

The largest proof that the build measures in the fuel has L = 22: the FB
proof (the circuit size 2104463 is above 2^21). The FA proof has L = 11.
Both accept rows give 1 (`zkFaV 0w`, `zkFbV 0w`) with
`EVAL_FUEL_STEPS` = 160000000 and the 5 GiB arena of `langc`. For the FA
row, the wall time is 3.91 s to 6.65 s and the peak footprint is about
6.7 GB. The plan estimate was L = 20. No constant caps L: a circuit that
is too large gives `EVAL_FUEL`. A relation above the limit must be split
into several proofs, one eval call each.

The transcript rows of `test/crypto/honk.lang` compare the challenges
for the FA proof with the values of a trace. The trace is from a forge
run (forge 0.3.0, solc 0.8.28) of the Solidity verifier contract of bb
6.0.0 on the FA proof. The trace gives these values: `eta`,
`romLogupGamma`, `beta`, `gamma`, `alpha`, `gate0`, `libra`, `u0` to
`u10`, `rho`, `geminiR`, `shplonkNu` and `shplonkZ`. It also gives two
derived values: `alphas29` (the last of the 30 powers of `alpha`) and
`gateLast` (the last of the 11 gate challenges). It also gives the
relation values: `sub0` to `sub30` (the 31 subrelation values), `delta`
(the public inputs delta) and `relSum` (the batched relation sum). It
also gives the values of the end of the sumcheck: `lastTarget` (the
target after the last round), `rowDis` (the row-disabling value),
`libraEval` (the libra evaluation of the proof) and `sumFinal` (the last
sum). It also gives the values of the Shplemini step: `shVan` (the
vanishing value `geminiR^256 - 1`), `shBEv` (the batched evaluation),
`shFold0` (the first fold position), `shCta` (the constant term
accumulator), `shSc1`, `shSc30`, `shSc38` and `shSc48` to `shSc52` (some
of the Shplemini scalars), `shIzr` (the inverse of `shplonkZ -
geminiR`), `shCpe` (the challenge polynomial evaluation), `shDiff` (the
difference of the evaluations consistency check, 0 for a correct proof),
and `shP0x` and `shP0y` (the x and y coordinates of the first pairing
point P_0). The rows have the trace values as literals. The last forge
run of the trace was on 2026-11-26, with this command:

    forge script TRACE/src/Trace.sol:Trace --root TRACE \
      --sig "run(bytes,bytes32[],uint256,uint256,uint256)" \
      PROOF PUBS VKH PIS LOGN

TRACE is the forge project of the trace, PROOF the proof bytes, PUBS the
list of the public inputs, VKH the bytes of `vk_hash`, PIS the number of
public inputs (bytes 60 to 63 of `vk`) and LOGN the log2 of the circuit
size (bytes 28 to 31 of `vk`). The trace contract (`src/Trace.sol`) and
the other files of the trace are not in this repository.

## The mutants of the S8c2 rows (S8c2)

Eight mutants of the S8c2 changes, one change at a time, each in a
copy of the tree, are each killed by a row of the gate. The control
(no change) gives the want of each row. A row kills a mutant when it
exits with a code that is not 0 or prints a value that is not its
want. The rows are the crypto rows of `build/cryptotool`, the eval
rows of `test/eval/expect.txt` and the crypto row-count pin of
`test/gate.sh`.

| Mutant | Change | Killed by |
| --- | --- | --- |
| m1 | `EVAL_FUEL_STEPS` 160000000 to 80000000 (`src/front/core.h`) | `hkP0XV` (2 rows), `hkP0YV` (2 rows) and `zkFaV`: exit 1, `EVAL_FUEL` |
| m2 | The want of `zkShareRow` is `reject Fe badProof` | `zkShareRow` |
| m3 | No `zkShareRow` in `build/cryptotool` | The row-count pin (950 rows) |
| m4 | `zkVrf` gives yes when `zkVrfD` rejects the proof | `zkShareRow` and `zkCheckBadRow` |
| m5 | `zkVrf` gives no when `zkVrfD` accepts the proof | `zkCheckRow` |
| m6 | `zkCheck` rejects with `badShare` | `zkCheckBadRow` |
| m7 | `zkShare` rejects with `badProof` | `zkShareRow` |
| m8 | `settleProof` does not compare `z` with `itStmt i` | `spend stmtFlipRow`: exit 1, the kernel refuses the law `s1Accept` (`TYPE_MISMATCH`) |

## The S8d steps and the domain check (S8d)

Date: 2026-12-02. One `EVAL_FUEL_STEPS` = 160000000 budget is set once
in `check_decls` (`src/front/check.c`) and is not reset before the eval
command. That one budget covers both the domain check and the eval of a
row. A probe binary (a copy of `src/` that counts each `spend` call)
shows that the per-row base of 17.5 M to 18.3 M steps is the domain
check.

Before the Honk verifier moves into `domain/domain.lang`, the domain
check base is 17499484 steps (measured on `ccQA`). The 34 ChaCha20 rows
(`test/crypto/chacha.lang`, RFC 8439 sections 2.1.1, 2.3.2 and 2.4.2)
give 17509857 steps for `ccBX` (10373 steps of block work) and 17509857
steps for `sdX` (10373 steps of work). The 9 MPC output check rows
(`test/crypto/att.lang`, `mpcAtt` on `fxKey1` to `fxKey4`) give
18625615 steps for `ckOutK1` (1126131 eval steps) and 20549252 steps for
`attGood` (3049768 eval steps). With these 34 ChaCha20 rows and 9 MPC
output check rows, `build/cryptotool` writes 994 crypto oracle rows, and
`test/gate.sh` pins the count at 994.

Moving the 26 Honk verifier defs, `shareVk`, `Share`, `settleShare` and
the updated settle and replay laws into `domain/domain.lang` raises the
domain check base (`build/langc check /dev/null`) to 18257884 steps.
Across three serial runs, `build/langc check /dev/null` takes 1.0438 s,
0.9485 s and 0.9569 s before the move and 1.1188 s, 1.0457 s and
0.9741 s after. Across three runs, `build/langc fmt domain/domain.lang`
takes 0.0500 s, 0.0473 s and 0.0493 s before and 0.0493 s, 0.0483 s and
0.0487 s after. On the updated domain, the probe gives 91789979 steps
for `spend freshRow` (73532095 eval steps), 31838237 steps for `spend
badShareRow` (13580353 eval steps) and 92204890 steps for `spend
stepFresh` (73947006 eval steps). Every row stays well below the
160000000 fuel limit.

The full gate (`make -B build`, `make check-clang` and `make check`)
passes in 6690 s with 0 failures: 37 examples (0 failed), 207 check
refusals, 184 eval rows, 994 crypto oracle rows (0 mismatches), 1846
differential cases (0 mismatches), review regressions passed, domain
regressions passed and path regressions passed.

## The mutants of the S8d rows (S8d)

Six mutants of the S8d changes, one change at a time, each in a copy of
the tree, are each killed by a row of the gate. The controls on the
unchanged tree match their wants: all 34 ChaCha20 rows and all 9 MPC
output check rows match `build/cryptotool`, `spend badShareRow` exits 0
with `reject Outcome badShare`, and `langc check` on
`test/check/bound-settle-share.lang` exits 1 with `REFUSE_BOUND`
(`wideShare`). A row kills a mutant when it exits with the wrong code or
prints a value that is not its want.

| Mutant | Change | Killed by |
| --- | --- | --- |
| m1 | `ccQr` first rotation `16w` to `15w` (`domain/domain.lang`) | `ccQA`: want `0xea2a92f4w`, got `0x59d11069w` |
| m2 | `mpcAtt` swaps the `htLe` arguments to `count <= n` (`domain/domain.lang`) | `attMissing`: want `0`, got `1` |
| m3 | `settleShare` rejects with `badProof` (`domain/domain.lang`) | `spend badShareRow`: exit 1, the kernel refuses the law `s1Accept` (`TYPE_MISMATCH`) |
| m4 | `settleShare` skips the share check and calls `settleFloor b i q h` (`domain/domain.lang`) | `spend badShareRow`: exit 1, the kernel refuses the law `s1Accept` (`TYPE_MISMATCH`) |
| m5 | `zkVrf` gives `inr unit` when `zkVrfD` rejects (`domain/domain.lang`) | `spend badShareRow`: want `reject Outcome badShare`, got `accept Outcome` with `settled` |
| m6 | `bound_domain` drops `domain_global(m, h, "settleShare")` (`src/front/check.c`) | `test/check/bound-settle-share.lang`: exit 0 (`ok`), want exit 1 (`REFUSE_BOUND`) |

## The S9a host ABI and kernel lowering (S9a)

Date: 2026-12-03. S9a lowers host-form entries to fixed memory slots
(see `docs/host/README.md`, "Host form"). The new modules and their
measurements:

| Module | Bytes | Measurements |
| --- | --- | --- |
| `t1.wasm` (`domain/t1.lang`) | 38070 | `sdExpandT1`: 36 Wasm locals, 80 slot bytes, 16 out words |
| `slot.wasm` (`test/ir/slot.lang`) | 65918 | `ccBlockT1`: 38 Wasm locals; `pBkCan`: 181 Wasm locals, 164000 slot bytes, 45126 heap words, 2 `reset` loops |
| `memnohost.wasm` (`test/ir/memnohost.lang`) | 80 | no memory export |

Two builds of `t1.wasm` and of `slot.wasm` give the same bytes (`cmp
-s` in the host rows). Against the build before local reuse, 36 of 39
modules have the same bytes. Local reuse changes 3 modules (the
modules of `examples/crypto.lang`, `test/ir/block.lang` and
`test/ir/natops.lang`). The 10 IR refusals of S8d keep their codes.

The 3 refused builds stop at their limits: `deepnest.lang` with
`WASM_DEPTH`, `manylocals.lang` with `WASM_LOCALS` (50175 locals, limit
50000) and `bigbody.lang` with `WASM_BODY` (7724906 bytes, limit
7654321). Each exits 1 with one stderr line and leaves no `.wasm` file.

The batch mode `langc eval PROG -` (Q-S9a-2 (a)) checks the domain one
time for each module, not one time for each case. With it and with
`node --liftoff-only --wasm-lazy-compilation` (Q-S9a-3 (a)),
`test/gate.sh` passes in 3058 s. At S8d it took 6690 s.

The full gate (`make -B build`, `make -B check-clang`, `test/gate.sh`,
`test/review.sh`, `build/fronttool` and `build/pathtool`) passes with
`gate: 0 failures`: 37 examples (0 failed), 19 parse refusals, 207
check refusals, 10 kit-only refusals, 226 json refusals, 5 json lines,
38 fmt idempotent, 184 evals, 994 crypto oracle rows (0 mismatches), 37
example IR lowerings, 14 IR refusals (the 4 HOST-LIMIT rows and 4 S9a
rows), 5 IR lowerings in `test/ir` and `domain/t1.lang`, 2 modules with
no memory export (`natops`, `memnohost`), 3 refused builds, 4 notrap
modules, 7 notrap bad rows, 10 spine evals, 43 valid Wasm modules, 1846
differential cases (0 mismatches), `t1 rows: 5 diff, 3 golden, 1 abi, 2
ir, 1 locals, 0 mismatches` and `slot rows: 55 diff, 11 golden, 8 abi,
4 ir, 2 locals, 0 mismatches`. Review, domain and path regressions
pass.

The S9a review added two golden rows for the one-word `Amount` bound.
`pAmOps` returns the full word at 2^64 - 1 and status 1 at 2^64.

## The mutants of the S9a rows (S9a)

Ten mutants of the S9a changes, one change at a time, each in a copy of
the tree, are each killed by a row of the gate. A row kills a mutant
when it exits with the wrong code, prints a value that is not its want,
or gives a module that is not its want.

| Mutant | Change | Killed by |
| --- | --- | --- |
| m1 | `slot_over` compares with `LT` in place of `LE` (`src/front/lower.c`) | `pSpent` with 1024 cells: want `0 1`, got `1` |
| m2 | no `slot_test` guard (`src/front/lower.c`) | `pVerdict` with `Height` = 2^32: want `1`, got `2 6`; `pStmt(3)`: want `1`, got `0 1` |
| m3 | no `0xffffffffu` mask in `slot_word32` (`src/front/lower.c`) | `sdExpandT1` with a `Seed` word of 0x100000000 or more: out words are not the want |
| m4 | `Verdict` reject status `2` to `0` (`src/front/lower.c`) | `pVerdict` reject: want `2 6`, got `0 6` |
| m5 | `Sum Unit R` `inl` status `2` to `0` (`src/front/lower.c`) | `pSum` `inl`: want `2`, got `0 0 0 0` |
| m6 | no `memory_clash` check (`src/front/lower.c`) | `test/ir/memclash.lang`: want exit 1, got exit 0 |
| m7 | no `reset` in `elim_walk` (`src/front/lower.c`) | `pBkCan`: the IR has no `reset l[0-9]+`, and the heap goes from 45126 to 114794 words |
| m8 | no `remove(opt->out_path)` (`src/main.c`) | the refused `deepnest` build leaves `deepnest.wasm` |
| m9 | no freelist pop in `Live` (`src/wasm.c`) | `bigbody.lang` stops with `WASM_LOCALS` in place of `WASM_BODY`; `ccBlockT1` locals go from 38 to 1993 |
| m10 | no carry `c` in `add128` (`src/front/lower.c`) | `pDecay` with `2^64` and `2^64 - 1`: want `0 0`, got `0 1` |

## The S9b crypto kernels and IR helpers (S9b)

Date: 2026-12-03. S9b lowers the five native crypto operations
(`feMulC`, `ptMulC`, `poseidon2C`, `schnorrCheckC`, `pairingCheckC`) to
hand-written Wasm kernels, adds `IR_STMT_CALL` helpers (`keyEq`,
`smEq`, `smMsg`, `pcIn`, `feAdd`, `feSub`) and direct `word_to_fr`
lowering, and adds `gsAmendT1` to `domain/t1.lang`. The measured
modules:

| Module | Bytes | Pages | Measurements |
| --- | --- | --- | --- |
| `t1.wasm` (`domain/t1.lang`) | 153855 | 7 | `sdExpandT1`: 36 Wasm locals, 80 slot bytes, 16 out words; `gsAmendT1`: 86 Wasm locals, 60776 slot bytes (7597 slot words), 1 out word, `err 1`, 520 IR locals, 46703 heap words |
| `kernel.wasm` (`test/ir/kernel.lang`) | 213111 | 1 | 4 KiB scratch, 16 host-form entries, 5 helpers (`feAdd` x2, `feSub` x2, `keyEq`); `kSchnorr` 15 Wasm locals, `kPtMulFp` 14 Wasm locals, `kKeyEqFold` 2056 slot bytes and 2587 heap words |
| `pairing.wasm` (`test/ir/pairing.lang`) | 142502 | 2 | 64 KiB scratch, 3 host-form entries; `pPair1` 392 slot bytes / 73 heap words, `pPair2` 17 Wasm locals, `pPair4` 1536 slot bytes / 283 heap words |
| `slot.wasm` (`test/ir/slot.lang`) | 62333 | 9 | `pBkCan`: 45124 heap words and 36 Wasm locals via `keyEq` helper hoisting (down from 65918 B, 45126 heap words and 181 Wasm locals at S9a) |

Two builds of `t1.wasm`, `slot.wasm`, `kernel.wasm` and `pairing.wasm`
give the same bytes (`cmp -s` in `hostrows`). All 49 built modules pass
`wasm-validate` and `build/notraptool` (zero new opcodes in
`src/wasmop.h`, no Data section, memory `minimum = maximum`).

The full gate (`make -B build`, `make check-clang`, `make check`)
passes with `gate: 0 failures`: 37 examples (0 failed), 19 parse
refusals, 207 check refusals, 10 kit-only refusals, 226 json refusals,
5 json lines, 38 fmt idempotent, 184 evals, 994 crypto oracle rows (0
mismatches), 37 example IR lowerings, 10 IR refusals (down from 14: the
4 HOST-LIMIT rows retired), 11 IR lowerings (up from 5), 2 modules with
no memory export, 3 refused builds, 4 notrap modules, 7 notrap bad
rows, 10 spine evals, 49 valid Wasm modules, 1846 differential cases (0
mismatches), `t1 rows: 20 diff, 7 golden, 2 abi, 4 ir, 2 locals, 0
mismatches` (35), `slot rows: 55 diff, 13 golden, 8 abi, 4 ir, 2
locals, 0 mismatches` (82), `kernel rows: 38 diff, 13 golden, 7 abi, 7
ir, 2 locals, 0 mismatches` (67), `pairing rows: 14 diff, 4 golden, 2
abi, 2 ir, 1 locals, 0 mismatches` (23), `kernel.wasm` 1 page and
`pairing.wasm` 2 pages. Review, domain and path regressions pass.

## The mutants of the S9b rows (S9b)

Thirteen mutants (`m1` to `m12`, plus `m9b` covering the `lower.c`
callee-heap bound alongside the `wasm.c` flag-helper restore in `m9`),
one change at a time in isolated copies of the tree, are each killed
(13/13 killed, 0 unexpected, `m0` unmutated control PASS across `t1`,
`kernel` and `pairing`):

| Mutant | Change | Killed by |
| --- | --- | --- |
| m1 | skip `cond_sub` in `part_fe_mul` (`src/wasm.c`) | `kernel` (11 mismatches; first `kFeMulFp` at `p`, want 0) |
| m2 | invert scalar bit test in `g_walk` of `part_k_pt_mul` (`src/wasm.c`) | `kernel` (10 mismatches; first `kPtMulFp` at `k = 0`, want `inf`) |
| m3 | skip final round in `part_k_poseidon2` (`src/wasm.c`) | `kernel` (7 mismatches; first `kPoseidon2(0, 0)`) and `t1` (7 mismatches) |
| m4 | delete `g_lt` (`s < r`) guard in `part_k_schnorr_check` (`src/wasm.c`) | `kernel` (2 mismatches: D and G `kSchnorr` on non-canonical `s + r`, want `0 0`, got `0 1`) |
| m5 | flip Keccak pad byte `0x01` to `0x06` in `part_k_schnorr_check` (`src/wasm.c`) | `kernel` (3 mismatches; first valid `kSchnorr`) and `t1` (7 mismatches) |
| m6 | replace Frobenius subgroup result with `1` in `part_g2_valid` (`src/wasm.c`) | `pairing` (2 mismatches: D and G `pPair1` on `(inf, pfQBad)`, want `0 0`, got `0 1`) |
| m7 | drop `KFN_FINAL_EXP` call in `part_pair_run` (`src/wasm.c`) | `pairing` (4 mismatches; first EIP-197 2-pair `pPair2`) |
| m8 | set `scratch_base` to `0` in `target_write` (`src/wasm.c`) | `kernel` (19 mismatches, 9 traps) and `pairing` (5 mismatches, 5 traps) |
| m9 | drop `global.set 0` heap restore on flag-helper `IR_STMT_CALL` (`src/wasm.c`) | `kernel` (2 mismatches, 2 traps: D and G `kKeyEqFold` on 16 equal keys trap past 1 page) |
| m9b | zero `s->callee_heap` in `helper_call` (`src/front/lower.c`) | `t1` (1 mismatch: `I` row `gsAmendT1` `46703 heap words`) |
| m10 | zero high limb in `word_to_fr` (`src/front/lower.c`) | `kernel` (2 mismatches: `kNatToFr` and `kAmToFr` at `4294967301`, want `0 5 1 ...`, got `0 5 0 ...`) |
| m11 | force `closed_same` to `1` in `helper_find` (`src/front/lower.c`) | `kernel` (4 mismatches: `kFeAddFr` calls `fpMod` helper `0`, `I` row `call 1` and `Fr` D rows fail) |
| m12 | drop `htLe tMin` and `pcIn` guards in `gsAmendT1` (`domain/t1.lang`) | `t1` (4 mismatches: untrusted `cur.prT = 1` G row want `2 7`, untrusted `next.prPrices` G row want `2 8`, plus `gsAmendT1` IR/locals rows) |

## The S9c1 nested slots, loop forms and shared helpers (S9c1)

Date: 2026-12-04. S9c1 adds one-level bounded nested list slots (`WL` 64,
`WLL` 44, `Share` slot 5723 words), `IR_STMT_PUT`, shape T tail folds
(`LOOP_DEFS`, 15 defs) with `HELPER_SLOT` step helpers, per-step heap
reset and static provenance checks (`step_ptr_safe`), shape N two-pass
up-walk folds (`LOOP_N_DEFS`, 13 defs), `SEAL_MAX` 64 (52/64 used),
`LOOP_BOUNDS` (`FeL` 512, `PtL` 128), and four shared `IR_STMT_CALL`
helpers (`feMul`, `ptMadd`, `ptDbl`, `keccakF`). The measured modules:

| Module | Bytes | Pages | Measurements |
| --- | --- | --- | --- |
| `slot.wasm` (`test/ir/slot.lang`) | 66263 | 9 | 20 host-form entries, 1 helper; adds `pShare` (`slot 5723 out 1 err 1`, 45784 slot bytes, 278 IR locals, 17991 heap words) |
| `t1.wasm` (`domain/t1.lang`) | 153855 | 7 | unchanged from S9b (4 helpers; `sdExpandT1` 36 locals, `gsAmendT1` 86 locals) |
| `kernel.wasm` (`test/ir/kernel.lang`) | 213136 | 1 | 6 helpers (`feMul` fp, `feAdd` x2, `feSub` x2, `keyEq`); `kSchnorr` 15 locals, `kPtMulFp` 14 locals |
| `pairing.wasm` (`test/ir/pairing.lang`) | 142502 | 2 | unchanged from S9b (0 helpers) |
| `honk.wasm` (`test/ir/honk.lang`) | 1407161 | 129 | 25 host-form entries, 36/64 helpers; before `hScGo` and `hPtMadd`: 706405 B / 50 pages / 35 helpers (down 8.7x from 6148247 B before shared helpers); `hScGo` (`slot 2863 out 8 err 1`) 9639 Wasm locals (unblocked from 102537 Wasm locals before `keccakF` helper); `hPtMadd` (`slot 40 out 24 err 0`) 14 Wasm locals; dropped Wasm locals: `hKcWl` 95 -> 46, `hKcWll` 95 -> 46, `hTake` 96 -> 49, `hMonts` 41 -> 14, `hShLag` 61 -> 23; `feMul` callers: `hBInv3` 21, `hShFold` 37, `hHorn` 20, `hDot` 17, `hShGeo` 33, `hShFdSqs` 22 |

Two builds of all five hostrows modules give the same bytes (`cmp -s`).
All 50 built modules pass `wasm-validate` and `build/notraptool` (zero
new opcodes in `src/wasmop.h`, no Data section, memory `minimum =
maximum`).

The full gate (`make -B build`, `make check-clang`, `make check`) passes
with `gate: 0 failures`: 37 examples (0 failed), 19 parse refusals, 207
check refusals, 10 kit-only refusals, 226 json refusals, 5 json lines,
38 fmt idempotent, 184 evals, 994 crypto oracle rows (0 mismatches), 37
example IR lowerings, 10 IR refusals, 12 IR lowerings (up from 11), 2
modules with no memory export, 3 refused builds, 4 notrap modules, 7
notrap bad rows, 10 spine evals, 50 valid Wasm modules (up from 49),
1846 differential cases (0 mismatches), `t1 rows: 20 diff, 7 golden, 2
abi, 4 ir, 2 locals, 0 mismatches` (35), `slot rows: 59 diff, 21 golden,
9 abi, 5 ir, 2 locals, 0 mismatches` (96), `kernel rows: 38 diff, 13
golden, 7 abi, 7 ir, 2 locals, 0 mismatches` (67), `pairing rows: 14
diff, 4 golden, 2 abi, 2 ir, 1 locals, 0 mismatches` (23), `honk rows:
68 diff, 6 golden, 25 abi, 33 ir, 25 locals, 0 mismatches` (157). Review,
domain and path regressions pass.

## The mutants of the S9c1 rows (S9c1)

Four mutants and two negative refusal checks, each in an isolated copy of
the tree, all pass:

| Mutant / Check | Change | Result |
| --- | --- | --- |
| m5 | skip the last loop step PUT (`src/front/lower.c`) | KILLED by `honk` (`hMsm3` 3-point D rows differ) |
| m6 | skip `HELPER_SLOT` heap-mark reset (`src/wasm.c`) | KILLED by `honk` (`hKcWll` 10 x 64 word golden row traps) |
| pass-2 reverse | reverse the shape N pass-2 frame chain before up-walk (`src/front/lower.c`) | KILLED by `honk` (15 D rows differ: `hBInv3` 2, `hHorn` 2, `hPtSeg` 4, `hScGo` 3, `hShFold` 1, `hShGeo` 2, `hWllFes` 1) |
| m7 | flip round-0 constant in `krAll` (`0x00000001w` to `0x00000003w`, `domain/domain.lang`) | KILLED by `honk` (13 D rows differ vs unmutated eval: `hKcWl` 3, `hKcWll` 3, `hScGo` 4, `hTake` 3; mutant Wasm vs mutant eval: 0 mismatches) |
| negative provenance | store freshly allocated `flCons` in `hkMsmL` step accumulator | PASS (`REFUSE_LOWER` by `step_ptr_safe`) |
| negative 2-IH | add 2-IH `hkShSgOn` to `LOOP_N_DEFS` (`src/front/eval.c`, `src/front/lower.c`) | PASS (`REFUSE_RUNTIME_CLOSURE: hkShSgOn`) |

## The S9c2 settleT1 entry and full zkVrf lowering (S9c2)

Date: 2026-12-04. S9c2 adds `settleT1` to `domain/t1.lang` with full
`zkVrf` lowering (Q-S9c-2 (a), Q-S9c-5 (a), Q-S9c-6 (a), Q-S9c-7 (a),
Q-S9c-8 (a)). The entry checks the untrusted `Params` laws (`htLe tMin`
for `belowTMin` and `pcIn` for `badPrice`) and `shN e <= 22`
(`badShare`) in that order, then runs `settle`. Out word 0 is 1 for
`settled` or 0 for `unfilled`, and `err 1` carries the reject `Reason`.
The measured module:

| Module | Bytes | Pages | Measurements |
| --- | --- | --- | --- |
| `t1.wasm` (`domain/t1.lang`) | 2438226 | 1524 | 3 host-form entries, 42/64 helpers, 83 funcs, 64 KiB scratch tier; `settleT1` (`slot 29253 out 1 err 1`, 234024 slot bytes, 59547 IR locals, 12446967 heap words, 9668 Wasm locals, 1358032 B body); `sdExpandT1` (36 Wasm locals) and `gsAmendT1` (86 Wasm locals) unchanged |

Two builds of all five hostrows modules give the same bytes (`cmp -s`).
All 50 built modules pass `wasm-validate` and `build/notraptool` (zero
new opcodes in `src/wasmop.h`, no Data section, memory `minimum =
maximum`).

The full gate (`make -B build`, `make check-clang`, `make check`) passes
with `gate: 0 failures`: 37 examples (0 failed), 19 parse refusals, 207
check refusals, 10 kit-only refusals, 226 json refusals, 5 json lines,
38 fmt idempotent, 184 evals, 994 crypto oracle rows (0 mismatches), 37
example IR lowerings, 10 IR refusals, 12 IR lowerings, 2 modules with no
memory export, 3 refused builds, 4 notrap modules, 7 notrap bad rows, 10
spine evals, 50 valid Wasm modules, 1846 differential cases (0
mismatches), `t1 rows: 29 diff, 15 golden, 3 abi, 7 ir, 3 locals, 0
mismatches` (57, up from 35), `slot rows: 59 diff, 21 golden, 9 abi, 5
ir, 2 locals, 0 mismatches` (96), `kernel rows: 38 diff, 13 golden, 7
abi, 7 ir, 2 locals, 0 mismatches` (67), `pairing rows: 14 diff, 4
golden, 2 abi, 2 ir, 1 locals, 0 mismatches` (23), `honk rows: 68 diff,
6 golden, 25 abi, 33 ir, 25 locals, 0 mismatches` (157). Review, domain
and path regressions pass.

## The mutants of the S9c2 rows (S9c2)

Eight mutants (`m1` to `m4`, `m8` to `m11`), one change at a time in
isolated copies of the tree, are each killed (8/8 killed: 7 row kills
and `m4` check kill; 12/12 total S9c mutants killed across S9c1 and
S9c2; `m0` unmutated control PASS on `slot` 96/96 and `t1` 57/57; max
child RSS 2529 MB, below the 4096 MB cap):

| Mutant | Change | Killed by |
| --- | --- | --- |
| m1 | drop inner `WL` count guard in `slot_list_load` (`src/front/lower.c`) | `slot` (3 mismatches: `G` `pShare` inner count 65, want `1`, got `0 3150351244`, plus 1 D and 1 G `pShare` row) |
| m2 | use inner cell stride `k` instead of `1 + B*k` for `WLL` (`src/front/lower.c`) | `slot` (10 mismatches: `D` `pShare` 2-cell row, want `0 1003932824`, got `0 12`, plus 9 D/G `pShare` rows) and `t1` (3 `G` `settleT1` rows) |
| m3 | drop `prFloor` (`htLe tMin (prT p)`) re-check in `settleT1` (`domain/t1.lang`) | `t1` (1 mismatch: `G` `settleT1` `prT = 1`, want `2 7`, got `2 3`) |
| m4 | swap `badCert` and `badShare` order (`settleCert` / `settleShare`, `domain/domain.lang`) | killed by the checker (law `s1Accept`: `langc --kit build` refuses both `slot` and `t1` with `TYPE_MISMATCH` because the settle laws unfold `settleCert`); the `t1` `D` row `badCert` + bad share (want `2 6`) stays as the row guard |
| m8 | swap `settled` and `unfilled` out word (`inr unit` / `inl unit`) in `settleT1` (`domain/t1.lang`) | `t1` (2 mismatches: `G` `settleT1` FA accept `settled` want `0 1`, got `0 0`, and `unfilled` want `0 0`, got `0 1`) |
| m9 | ignore `pairingCheckC` result in `zkVrfF` (`domain/domain.lang`, force `inr unit`) | `t1` (1 mismatch: `G` `settleT1` negated on-curve `W` row, want `2 1`, got `0 1`; the other 2 `settleT1` `G` rows with want `2 1` still reject before pairing: FA proof + FB pub at sumcheck round 0, tampered last word at decode) |
| m10 | lower `LIST_BOUNDS` `WLL` from 44 to 43 (`src/front/check.c`) | `slot` (5 mismatches: `G` `pShare` 44-cell row, want `0 2601307331`, got `1`, plus 2 D, 1 G and `E` `pShare` ABI row) and `t1` (4 mismatches: 3 `G` and `E` `settleT1` ABI row) |
| m11 | drop `shN <= 22` guard (`sNot (wLt 22w (shN e))`) in `settleT1` (`domain/t1.lang`) | `t1` (1 mismatch: `D` `settleT1` `shN = 23` with spent nf, want `2 1`, got `2 3`) |

## The S9d govStepT1 entry and lockstep host model (S9d)

Date: 2026-12-05. S9d adds `StepOut`, `stNext`, `stPaid`, `govStepOut`,
`vdMap` and the lockstep host model (`HParams`, `HState`, `hpForget`,
`hsForget`, `hsApply`, `lsGo`) to `domain/domain.lang`, and adds the
one-line host-form wrapper `govStepT1 : GovState -> Entry -> Verdict
StepOut` to `domain/t1.lang` (Q-S9-2 (a), Q-S9-3 (a), Q-S9d-1 to Q-S9d-5
(a), Q-S9d-U5-1 (a), Q-S9d-U5-2 (a)). Zero edits to compiler C sources
and zero new opcodes in `src/wasmop.h`.

`govStepOut` checks the untrusted `Params` laws (`htLe tMin` for
`belowTMin` and `pcIn` for `badPrice`) on both `ssCur` and `ssNext`, then
dispatches on the `Entry` tag: fills check `shN <= 22` (`badShare`)
before `settle (gsCur s h) ...`, amendments call `gsAmend`, deposits
accept, and withdrawals call `gsWithdraw`. Out word 0 is `soNext` (1 when
`h > ssAt`, 0 otherwise), out word 1 is `soPaid` (1 only when a fill
settles, 0 otherwise), and `err 1` carries the reject `Reason` on status
2. Status 1 is a bound or tag guard (list count over 1024, `Entry` tag 4
or above, `Height` at least 2^32, or 64-bit overflow). `sdExpandT1`,
`gsAmendT1` and `settleT1` stay unchanged. The measured module:

| Module | Bytes | Pages | Measurements |
| --- | --- | --- | --- |
| `t1.wasm` (`domain/t1.lang`) | 3817310 | 1526 | 4 host-form entries, 42/64 helpers, 52/64 sealed defs (0 dropped), 84 funcs, 64 KiB scratch tier; `govStepT1` (`slot 31558 out 2 err 1`, 252464 slot bytes, 60653 IR locals, 12457782 heap words, 9671 Wasm locals, 1379064 B body); `sdExpandT1` (36 Wasm locals), `gsAmendT1` (86 Wasm locals) and `settleT1` (9668 Wasm locals, 1358032 B body) unchanged |

Two builds of all five hostrows modules give the same bytes (`cmp -s`).
All 50 built modules pass `wasm-validate` and `build/notraptool` (zero
new opcodes in `src/wasmop.h`, no Data section, memory `minimum =
maximum`).

Multi-step host lockstep (Q-S9d-4 (a)): `examples/params.lang` adds 5
`Path (Verdict HState)` replay laws (`lsReplayRowLaw`, `lsReplayLateLaw`,
`lsReplaySameLaw`, `lsReplayPoorLaw`, `lsReplayDepLaw`) and 5 eval rows
(`lsReplayRow`, `lsReplayLate`, `lsReplaySame`, `lsReplayPoor`,
`lsReplayDep`), proving `lsGo` matches `vdMap hsForget (govReplay ...)`
across accepted and rejected withdrawals, amendments, and a deposit above
`ssAt`. `examples/spend.lang` adds 2 pre-`zkVrf` fill-log rows
(`lsFillReused` with `lsFillReusedRefl`, and `lsFillReject`, using
`shareEmpty` because `vdCheck` is strict in eval) and 2 direct `hsApply`
fill rows (`hsFillPaid` with `hsFillPaidRefl` for debit-before-credit
order, and `hsFillUnpaid` with `hsFillUnpaidRefl` for unfilled).
`test/eval/expect.txt` grows from 184 to 193 rows (first 184 unchanged).

Host rows (`test/ir/t1-rows.txt`, 57 to 91 rows; first 57 unchanged): 34
new `govStepT1` rows consisting of 23 D rows with pinned design wants, 7
G rows (3 slot-bound and tag-guard rows `bkOver`, `spOver`, `tagBad` that
`langc eval` refuses with `EVAL_ARGS` by design, plus 4 full-verify fill
rows `fiPaidAt`, `fiPaidAbove`, `fiUnpaid`, `fiNext`), 1 ABI E row, 2 IR
I rows, and 1 Wasm locals L row. Per Q-S9d-U5-1 (a), `test/gate.sh`
`hostrows` checks a non-empty want on a D row against `langc --kit eval`
(and thus Node); older D rows keep an empty want.

Per Q-S9d-U5-2 (a), the full gate (`make -B build`, `make check-clang`,
`make check`) runs sequentially including the 11 older pre-S9d
`examples/spend.lang` rows in `test/eval/expect.txt` that exceed 4 GiB
RSS within the 5 GiB eval arena, and passes with `gate: 0 failures`: 37
examples (0 failed), 19 parse refusals, 207 check refusals, 10 kit-only
refusals, 226 json refusals, 5 json lines, 38 fmt idempotent, 193 evals
(up from 184), 994 crypto oracle rows (0 mismatches), 37 example IR
lowerings, 10 IR refusals, 13 IR lowerings, 2 modules with no memory
export, 3 refused builds, 4 notrap modules, 7 notrap bad rows, 10 spine
evals, 50 valid Wasm modules, 1846 differential cases (0 mismatches),
`t1 rows: 52 diff, 22 golden, 4 abi, 9 ir, 4 locals, 0 mismatches` (91,
up from 57), `slot rows: 59 diff, 21 golden, 9 abi, 5 ir, 2 locals, 0
mismatches` (96), `kernel rows: 38 diff, 13 golden, 7 abi, 7 ir, 2
locals, 0 mismatches` (67), `pairing rows: 14 diff, 4 golden, 2 abi, 2
ir, 1 locals, 0 mismatches` (23), `honk rows: 68 diff, 6 golden, 25 abi,
33 ir, 25 locals, 0 mismatches` (157). Review, domain and path
regressions pass. S14b1 later added `domain/wrk.lang` to the gate loop,
increasing IR lowerings from 13 to 14, valid Wasm modules from 50 to 51,
and crypto oracle rows to 1112. S14b2 and S14b3 raised the oracle count
to 1246 and 1355. See the S14b4 results below for `domain/wrkon.lang`.

## The mutants of the S9d rows (S9d)

Mutants `m1` to `m10` (plus the three parts `m1a`, `m1b`, `m1c` of `m1`)
and unmutated control `m0` run in isolated scratch copies of the
repository under a 4 GiB per-child memory cap (skipping the 11 pre-S9d
over-cap `spend` rows of `expect.txt`, so 182 capped `expect.txt` rows
run per mutant). Two forms are checked:

- Design form: compares each named kill row against its design want on
  Node (Wasm) and, for D rows, on `langc --kit eval`, or checks the
  isolated lockstep law and raw eval (`m8` to `m10`).
- Gate form: runs the comparisons of `test/gate.sh` (`t1-rows.txt`, all
  37 example checks, and the 182 capped `expect.txt` rows).

On the initial 90-row `t1-rows.txt` (empty wants on the 23 `govStepT1` D
rows, no `fiNext` row), `m2`, `m3` and `m7` died in design form but
survived in gate form because a D row with an empty want compares Wasm
against eval of the same mutated source; `m1c` (`govStepOut` fill arm)
survived both forms because no fill row tested `h > ssAt` with `ssNext !=
ssCur`. Per Q-S9d-U5-1 (a), `test/gate.sh` `hostrows` now checks
non-empty wants on D rows, the 23 `govStepT1` D rows carry their design
wants, and `fiNext` (G row `0 1 1`) is added (90 to 91 rows). Re-running
`m1c`, `m2`, `m3`, `m7` and `m0` on the hardened 91-row tree kills every
mutant in both forms (0 design-form failures, 0 gate-form survivors, 0
cap kills; max child peak 3981.2 MiB on `m7` Node batch; `m0` control
PASS at peak 3553.2 MiB):

| Mutant | Change | Design-form kill | Gate-form kill (after Q-S9d-U5-1 (a)) |
| --- | --- | --- | --- |
| m0 | control (no change) | PASS (91 t1 rows, 30 labelled `govStepT1` rows, 37 examples, 182 capped `expect.txt` rows, 3 lockstep probes) | PASS |
| m1 | `gsFill`, `gsWithdraw` and `govStepOut` fill arm use `ssCur s` for `gsCur s h` (`domain/domain.lang`) | `langc` refuses domain at law `g2Same` (`TYPE_MISMATCH`, no `t1.wasm`) | KILLED at domain check (`g2Same`) |
| m1a | `m1` part: `gsWithdraw` only | `wdNext` (D): want `0 1 0`, Node and eval `2 6` | KILLED (`t1` pinned D want `wdNext`; also `examples/params.lang` `lsReplayLateLaw` and 29 `expect.txt` rows) |
| m1b | `m1` part: `gsFill` only | `langc` refuses domain at law `g2Same` (`TYPE_MISMATCH`) | KILLED at domain check (`g2Same`) |
| m1c | `m1` part: `govStepOut` fill arm only | `fiNext` (G, added by Q-S9d-U5-1 (a)): want `0 1 1`, Node `2 6` (survived on initial 90 rows) | KILLED (`t1` G row `fiNext`) |
| m2 | `govStepOut` drops next `prT` guard (`htLe tMin (prT (ssNext s))`) | `lawNextT` (D): want `2 7`, Node and eval `0 0 0` | KILLED (`t1` pinned D want `lawNextT`; survived before Q-S9d-U5-1 (a)) |
| m3 | `govStepOut` drops next `pcIn` guard (`pcIn (prPrices (ssNext s))`) | `lawNextP` (D): want `2 8`, Node and eval `0 0 0` | KILLED (`t1` pinned D want `lawNextP`; survived before Q-S9d-U5-1 (a)) |
| m4 | `gsWithdraw` checks `bkCan` before `ctCheck` | `wdBoth` (D): want `2 6`, Node and eval `2 9` | KILLED (`t1` pinned D want `wdBoth`; also `examples/params.lang` `lsReplayPoorLaw` and 29 `expect.txt` rows) |
| m5 | `stNext` drops `sNot` | `depAt` (D) want `0 0 0` got `0 1 0`, `depAbove` (D) want `0 1 0` got `0 0 0` (Node and eval) | KILLED (`t1` G rows `fiPaidAt`, `fiPaidAbove`, `fiUnpaid`, pinned D wants, `examples/params.lang` `lsReplayRowLaw` and 29 `expect.txt` rows) |
| m6 | `stPaid` returns `inr unit` on `unfilled` | `fiUnpaid` (G): want `0 0 0`, Node `0 0 1` | KILLED (`t1` G row `fiUnpaid`) |
| m7 | `govStepOut` fill arm relaxes `shN` guard to `wLt 23w` | `fiShN` (D): want `2 1`, Node and eval `2 3` | KILLED (`t1` pinned D want `fiShN`; survived before Q-S9d-U5-1 (a)) |
| m8 | `hsApply` fill arm credits before debit on out leg | `hsFillPaidRefl` check (`PATH_END`); `hsFillPaid` raw eval differs at char 1283 | KILLED (`examples/spend.lang` check and 7 `expect.txt` rows) |
| m9 | `hsApply` amend arm keeps `hsAt hs` | isolated `lsReplaySameLaw` check (`TYPE_MISMATCH`); `lsReplaySame` raw eval differs at char 2123 | KILLED (`examples/params.lang` check at `lsReplayRowLaw` and 29 `expect.txt` rows) |
| m10 | `hsApply` deposit arm keeps `hsCur hs` | `lsReplayDepLaw` check (`PATH_END`); `lsReplayDep` raw eval differs at char 722 | KILLED (`examples/params.lang` check at `lsReplayDepLaw` and 29 `expect.txt` rows) |

## The S10 barterd replay host (S10)

Date: 2026-12-06. S10 adds the C99 WebAssembly interpreter and replay
host `build/barterd` (`src/barterd/wasm_interp.{h,c}`, `layout.h`,
`log.{h,c}`, `replay.{h,c}`, `price.{h,c}`, `main.c`), the C test tools
`build/barterdtool` (`test/barterdtool.c`) and `build/pricetool`
(`test/pricetool.c`), and the replay and price fixture logs
(`test/barterd/*.log`, `test/barterd/expect.txt`,
`test/barterd/price/*.log`) under Q-S0-17 (b), Q-S0-19 (a), Q-S1-7 (a),
Q-S10-1 to Q-S10-7 (a), Q-S10-U5-1 (a), Q-S10-U5-2 (a) and Q-S10-U6-1
(a). Zero edits to `src/wasmop.h`, `src/wasm.c` and `src/front/*`, and
zero crypto code or crypto references in `src/barterd/`,
`test/barterdtool.c`, `test/pricetool.c`, `test/barterd/` and the
`BARTERD_*`/`PRICE_*` Makefile lists.

`build/barterd` implements the exact 37-opcode subset of `src/wasmop.h`
(decode once, step limit `50000000000` default, bounds checks, zero
imports). Measured on `domain/t1.lang` (`t1.wasm` 3817310 B, 84 funcs,
1526 pages, `max_ctrl` 77):

| Row (`t1-rows.txt`) | Steps | `tcc` wall / RSS | `cc -O2` wall / RSS | Maxima (call / vstack / lstack / ctrl) |
| --- | ---: | --- | --- | --- |
| `sdExpandT1` G | 9731 | 0.35 s / 20.2 MB | 0.29 s / 17.3 MB | 2 / 4 / 37 / 4 |
| `gsAmendT1` accept G | 55269923 | 0.41 s / 22.1 MB | 0.12 s / 15.3 MB | 5 / 6 / 148 / 32 |
| `govStepT1` deposit D | 172259 | 0.07 s / 23.0 MB | 0.04 s / 15.4 MB | 3 / 5 / 9682 / 77 |
| `govStepT1` settled fill G | 1047432681 | 6.97 s / 31.9 MB | 1.89 s / 27.4 MB | 9 / 7 / 9821 / 77 |

Across all 50 gate modules and 2143 `barterd call` rows (1846 grid cases
and 297 D+G host rows), observed maxima stay far below the interpreter
caps: pages 1526/16384, locals 9671/50000, lstack 9821/262144, ctrl
77/4096, call depth 9/256, vstack 7/65536, max row steps
1047432681/50000000000. Added `barterd call` wall across all 2143 rows
is about 90 s (below the 1800 s threshold of Q-S10-7 (a)), so all grid
and D+G host rows run in `test/gate.sh`.

Replay fixtures and lockstep (`test/barterd/`): 6 replay logs
(`replayRow.log`, `replayLate.log`, `replaySame.log`, `replayPoor.log`,
`stepFresh.log`, `stepReused.log`) and 5 price logs
(`test/barterd/price/{priceGenesis,priceAmend,priceActive,priceBad,priceBadLow}.log`).
Per Q-S10-U5-1 (a), `test/barterd/expect.txt` pins exit codes, verdict
lines and 497 nonzero `cell` words across 3 full `GovState` dumps
(`dump 0:25105`: 152 cells in `replayRow.log`, 152 in `replaySame.log`,
193 in `stepFresh.log`), matching the guest lockstep states
(`lsReplayRow`, `foldRow` in words 2311 to 4621, `lsReplaySame` and
`hsFillPaid`), and `test/gate.sh` checks the final host verdict of 5
logs against the pinned guest verdicts in `test/eval/expect.txt`.

Per Q-S10-U6-1 (a), the full sequential gate (`make -B build`,
`make check-clang`, `make check`: `test/gate.sh`, `test/review.sh`,
`build/fronttool`, `build/pathtool`) runs all 193 `test/eval/expect.txt`
rows including the 11 pre-S9d over-cap `examples/spend.lang` rows and
passes with `gate: 0 failures`. All S9d gate rows stay unchanged, and
the new S10 gate lines pass:

- `barterd check: 50 modules checked`
- `barterd differential: 1846 cases, 0 mismatches`
- `t1 barterd rows: 74 run, 0 mismatches`
- `slot barterd rows: 80 run, 0 mismatches`
- `kernel barterd rows: 51 run, 0 mismatches`
- `pairing barterd rows: 18 run, 0 mismatches`
- `honk barterd rows: 74 run, 0 mismatches`
- `barterd abi: 1 checked`
- `barterdtool: 56 pass, 0 fail` (9 bad-module, 23 replay-rule, 24 log-reader rows)
- `barterd replay: 6 logs checked, 3 dumps` (497 pinned nonzero cells)
- `barterd lockstep verdicts: 5 checked`
- `pricetool: 30 pass, 0 fail` (Mode A: in-memory and file-polling stub rows)
- `pricetool: 27 pass, 0 fail` (Mode B: 9 `barterd price` CLI rows and 18 live `127.0.0.1` loopback `barterd serve` rows)
- `barterd limit: exit 3, limit steps`
- `barterd no crypto: 4 paths and the Makefile lists checked`

Review, domain and path regressions pass (`test/review.sh` runs the
source-only replay host no-crypto, Makefile list and ASCII checks before
compiler checks).

The S10 review added two price checks. The first keeps a complete
rejection ahead of an oversized incomplete log line. The second refuses
an oversized request that starts with `price` and LF. The price suites
pass 31 Mode A rows and 28 Mode B rows after these fixes. S11 later
expanded `barterdtool` from 56 to 71 rows, added the two `reporttool`
gate lines (22 and 11 rows) and expanded `barterd no crypto` from 4
paths to 5 paths plus Makefile lists and include checks (see the S11
section below). S14b1 later added `domain/wrk.lang`, increasing
`barterd check` from 50 to 51 modules and adding `wrk barterd rows` (40
run, 0 mismatches) and `wrk rows`; S14b2 expanded `wrk barterd rows`
to 64 run and `wrk rows` to 112 rows; S14b3 expanded `wrk barterd rows`
to 126 run, `wrk rows` to 254 rows, and added three `build/wrktool` gate
rows. S14b4 keeps the `wrk` rows and adds a separate `wrkon` suite
and a six-case driver ladder.

## The mutants of the S10 rows (S10)

Control `m0` and 13 single-patch mutants (`m1` to `m13`, patch count 1)
each run in a fresh scratch copy of the repository (`make -B build`,
then the actual text of `test/gate.sh` and `sh test/review.sh`, plus
`make check-clang` on `m0`) sequentially under a fail-closed 4 GiB
memory cap (`m0 PASS`, `m1` to `m13` all KILLED on their named rows, 0
cap kills, peak 2050 MiB). On `m5`, clamping an out-of-range `br` label
to the function frame is an equivalent mutant for the `br 5` fixture
because stack underflow still rejects the module, so `m5` resolves an
out-of-range label as label 0. On `m2`, `test/gate.sh` reports the first
failing row (`sdExpandT1` D row 1 among 34 failing `t1` rows).

| Mutant | Slice | Change | Named kill row | Observed failure | Peak |
| --- | --- | --- | --- | --- | --- |
| m0 | full | control (no change) | none | PASS (build 0, review 0, gate slice 0, `make check-clang` 0, 0 FAIL lines) | 2050 MiB |
| m1 | full | `wasm_interp.c`: `i64.lt_u` runs as `le_u` | `kernel` host rows | `FAIL kernel barterd rows: exit 0, 3 mismatches, first D row 7\|kFeMulSpec ...\|want 0 1 node 0 1 barterd 0 0` | 1980 MiB |
| m2 | full | `wasm_interp.c`: `i64.shr_u` runs as `shl` | `t1` host rows (`sdExpandT1`) | `FAIL t1 barterd rows: exit 0, 34 mismatches, first D row 1\|sdExpandT1 ...` | 1801 MiB |
| m3 | narrow | `wasm_interp.c`: `br_table` default off by one | `replayRow.log` deposit step | `FAIL barterd replay replayRow.log: want exit 0, got exit 3, first bad line: want step 1 h 0 deposit accept next 0 paid 0, got halt genesis xcheck` | 1144 MiB |
| m4 | narrow | `wasm_interp.c`: loader accepts import section | `barterdtool` `bad-import` | `barterdtool: 55 pass, 1 fail: FAIL bad-import: unsupported or malformed section (section length mismatch)` | 976 MiB |
| m5 | narrow | `wasm_interp.c`: out-of-range label accepted as label 0 | `barterdtool` `bad-label` | `barterdtool: 55 pass, 1 fail: FAIL bad-label: ok ()` | 971 MiB |
| m6 | narrow | `replay.c`: `cur' = next` when `h >= at` | `replaySame.log` dump (`ssCur`) | `FAIL barterd replay replaySame.log dump 0:25105: first bad cell: want 257 2, got 257 3` | 1413 MiB |
| m7 | narrow | `replay.c`: fill credit and debit prepend order swapped | `stepFresh.log` dump (`Accts` head) | `FAIL barterd replay stepFresh.log dump 0:25105: first bad cell: want 4624 2498822118, got 4624 2587561327` | 924 MiB |
| m8 | narrow | `replay.c`: amend copies 2310 words (drops `pcExport`) | `pricetool` amend rows | `pricetool: 27 pass, 3 fail: FAIL mem_amend`, `FAIL mem_active`, `FAIL file_append` (Mode A and Mode B fail) | 1194 MiB |
| m9 | narrow | `replay.c`: `soNext` cross-check removed | `barterdtool` `xcheck-next` | `barterdtool: 55 pass, 1 fail: FAIL xcheck-next: rc 0 halt none steps 1 reason badProof` | 1069 MiB |
| m10 | narrow | `replay.c`: book count check removed | `barterdtool` `bound-accts` | `barterdtool: 50 pass, 6 fail: FAIL bound-accts` (plus `bound-accts-fill`, `bound-spent`, `bound-full-ok`, `bound-accts-deposit`, `bound-accts-count-max`) | 1548 MiB |
| m11 | narrow | `price.c`: `ssNext` printed in `ssCur` position | `pricetool` amend rows | `pricetool: 28 pass, 2 fail: FAIL mem_amend`, `FAIL file_append` (Mode A and Mode B fail) | 1922 MiB |
| m12 | narrow | `log.c`: accepts final line with no LF | `barterdtool` `log-no-last-lf` and `pricetool` `mem_final_no_lf` | `FAIL log-no-last-lf: rc 0 ok line 0` and `FAIL mem_final_no_lf` | 934 MiB |
| m13 | narrow | `main.c`: `#include "../crypto/keccak.h"` | gate `barterd no crypto` and `test/review.sh` | `FAIL barterd no crypto: src/barterd/main.c:18:#include "../crypto/keccak.h"` and review rc 1 | 1194 MiB |

## The S11 T5 JSON reports (S11)

Date: 2026-12-07. S11 adds the two single-line buffered T5 JSON report
producers under Q-S11-1 to Q-S11-9 (a) and Q-S11-U6-1 (a):

- Static report: `langc [--kit] report PROG` (`src/front/report.{h,c}`,
  `src/main.c`, schema `barter-t5-static-v1`), reporting check
  diagnostics, progress counts, domain and program law counts (24 domain
  `law def` across 5 groups `enc:4`, `verdict:2`, `swap:11`,
  `nullifier:2`, `governance:5` plus `unclassified:0` and the 4
  `docs/PLAN.md` section 6 buckets `discharged:8`, `assumed:7`,
  `at_target:1`, `external:2`), static swap facts (`Reason` 10
  constructors, `Entry` 4 constructors, `Book` cap 1024, swap
  `program_defs`), governance facts (`price_count:3`, governance
  `program_defs`), the fixed OI-12 `liveness` object
  (`"liveness":{"guaranteed_output":false,"aborted_run":"liveness_loss","safety":"kept","item":"OI-12","protocol":"WRK"}`),
  and entry ABI lines. Exit codes: 0 accepted, 1 refused (with JSON
  record on stdout and empty stderr), 2 usage, unreadable file or OOM
  (empty stdout).
- Replay report: `barterd replay --json MODULE.wasm LOG`
  (`src/barterd/report.{h,c}`, `src/barterd/replay.{h,c}`,
  `src/barterd/main.c`, schema `barter-t5-replay-v1`), reporting the ABI
  pin, overall verdict and exit code (0 accept, 1 reject, 3 engine
  halt), reason and halt object, stop stage/step/height, accepted entry
  counts, final `GovState` image facts (`head`, `accts`, `spent`, `at`,
  `cur`, `next`) on accept only (`null` on reject or halt), the fixed
  OI-12 `liveness` object
  (`"liveness":{"guaranteed_output":false,"aborted_run":"liveness_loss","safety":"kept","item":"OI-12"}`),
  and one `verdicts` row for each judged entry. Guest words are encoded
  as decimal strings and host counts as JSON numbers. `--json` with
  `--dump` is a usage error (exit 2, empty stdout). An unreadable log
  (exit 2) or a module load, validate or ABI pin failure (exit 3) writes
  no record on stdout.

Zero edits to `src/wasmop.h`, `src/wasm.c` and existing `src/front/*`
files. No-crypto isolation expands to 5 paths (`src/barterd`,
`test/barterdtool.c`, `test/pricetool.c`, `test/reporttool.c`,
`test/barterd`), the `BARTERD_*`, `PRICE_*` and `REPORT_*` Makefile
lists, and `#include "(front|crypto)/` checks in `src/barterd` and
`test/reporttool.c` (`test/review.sh` lines 9, 13, 17, 22 and
`test/gate.sh`).

Fixtures and C test tools:

- `test/barterdtool.c`: 15 new Mode A replay JSON rows (`json_accept`,
  `json_accept_fill`, `json_reject`, `json_reject_state_null`,
  `json_fill_unpaid`, `json_prices_next`, `json_u64_max`,
  `json_halt_xcheck`, `json_halt_bound`, `json_halt_step`,
  `json_halt_exit`, `json_genesis_reject`, `json_log_halt`,
  `json_escape`, `text_unchanged`), growing `barterdtool` from 56 to 71
  rows (9 bad-module, 23 replay-rule, 24 log-reader, 15 JSON report).
- `test/reporttool.c` (libc and POSIX only, no `src/` include, strict
  RFC 8259 reader): Mode R (23 rows on `build/barterd`, `t1.wasm`,
  `test/barterd`: golden, grammar and text parity for the 6 logs of
  `test/barterd/expect.txt`, golden and grammar for `limit.json`,
  `usage_json_dump`, `io_missing_log` and `io_unwritable_stdout`) and
  Mode S (11 rows on `build/langc`, `test/json`: golden and grammar for the 5 rows of
  `test/json/report-expect.txt` and `static_missing_file`).
- Goldens: 7 replay records in `test/barterd/json/`
  (`replayRow.log.json`, `replayLate.log.json`, `replaySame.log.json`,
  `replayPoor.log.json`, `stepFresh.log.json`, `stepReused.log.json`,
  `limit.json`) and 5 static records plus `report-expect.txt` in
  `test/json/` (`report-params.json`, `report-swap.json`,
  `report-spend.json`, `report-base.json`, `report-read-amount.json`).

Per Q-S11-U6-1 (a), the full sequential gate (`make -B build`,
`make check-clang`, `make check`: `test/gate.sh`, `test/review.sh`,
`build/fronttool`, `build/pathtool`) runs all 193 `test/eval/expect.txt`
rows including the 11 pre-S9d over-cap `examples/spend.lang` rows and
passes with `gate: 0 failures`. All S9d and S10 gate rows stay green
(including `pricetool: 31 pass, 0 fail` and `pricetool: 28 pass, 0 fail`),
with the updated and new S11 lines below. The review replayed Mode R
with the additional stdout write-error row.

- `barterdtool: 71 pass, 0 fail` (9 bad-module, 23 replay-rule, 24 log-reader, 15 JSON report rows)
- `reporttool: 23 pass, 0 fail` (Mode R: `build/barterd`, `t1.wasm`, `test/barterd`)
- `reporttool: 11 pass, 0 fail` (Mode S: `build/langc`, `test/json`)
- `barterd no crypto: 5 paths, the Makefile lists and the includes checked`

Review, domain and path regressions pass (`review regressions: passed`,
`domain regressions: passed`, `path regressions: passed`).

## The mutants of the S11 rows (S11)

Control `m0` and 20 single-patch mutants (`m1` to `m13`, `m14a`, `m14b`,
`m15a`, `m15b`, `m16`, `m16h`, `m17`; patch count 1 each) each run in a
fresh scratch copy of the repository (`make -B` of 6 binaries, then the
matching host, front or Makefile checks) sequentially under a fail-closed
4 GiB memory cap (`m0 PASS`, all 20 mutants KILLED on their named rows,
0 cap kills, peak 1921 MiB, total wall 3829 s under host load). Column
`rc` gives the exit codes of `barterdtool`/`text`/`modeR` (host suite),
`fronttool`/`modeS` (front suite) or `build`/`review`/`nocrypto` (make
suite). Timings reflect host load, not an idle machine.

| Mutant | Patch (one site, count 1) | Verdict | Observed kill rows | rc | FAIL rows | Wall | Peak |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| m0 | none (control) | PASS | none; build, `t1.wasm`, `check-clang`, `fronttool`, `pathtool`, `barterdtool` 71, text 6 logs + 3 dumps, Mode R 22, Mode S 11, `review.sh`, gate `barterd no crypto` block: all rc 0 | all 0 | 0 | 1014 s | 1921 MiB |
| m1 | `src/barterd/report.c`: verdicts row reason `null` | KILLED | `FAIL golden replayLate.log: exit 1 want 1, 771 bytes want 776, first bad byte 763`; `FAIL json_reject: ... len 771/776 diff@763` | 1/0/1 | 11 | 460 s | 120 MiB |
| m2 | `src/barterd/report.c`: verdicts row `height` as number | KILLED | `FAIL golden replayRow.log: ... 775 bytes want 781, first bad byte 511`; `FAIL json_u64_max: ... len 730/732 diff@634` | 1/0/1 | 27 | 569 s | 121 MiB |
| m3 | `src/barterd/replay.c`: `e->paid++` for each fill | KILLED | `FAIL json_fill_unpaid: ... len 678/678 diff@248` (Mode R 22/22 pass; see limit 2) | 1/0/0 | 1 | 718 s | 120 MiB |
| m4 | `src/barterd/report.c`: `accts` printed when not a halt | KILLED | `FAIL json_reject_state_null: ... len 864/865 diff@289`; `FAIL golden stepReused.log: ... first bad byte 289` | 1/0/1 | 11 | 97 s | 121 MiB |
| m5 | `src/barterd/replay.c`: halt text printed with a recorder | KILLED | `FAIL json_halt_xcheck: rc 3/3 ... len 649/630 diff@0`; `FAIL grammar limit: value expected` | 1/0/1 | 9 | 92 s | 121 MiB |
| m6 | `src/barterd/report.c`: `exit` = reject code on a halt | KILLED | `FAIL json_halt_exit: ... len 542/542 diff@97`; `FAIL golden limit: exit 3 want 3, 548 bytes want 548, first bad byte 97` | 1/0/1 | 9 | 283 s | 121 MiB |
| m7 | `src/barterd/replay.c`: no text step line | KILLED | 6 `FAIL text LOG` rows (first: `replayRow.log`, rc 0/0, step lines absent); `FAIL text_unchanged` | 1/6/1 | 13 | 91 s | 120 MiB |
| m8 | `src/barterd/report.c`: `kind` before `height` | KILLED | `FAIL golden replayRow.log: ... first bad byte 503`; `FAIL grammar replayRow.log: verdicts row keys` | 1/0/1 | 27 | 60 s | 121 MiB |
| m9 | `src/barterd/replay.c`: no recorder row for a rejected entry | KILLED | `FAIL parity replayLate.log: no checked record` (see limit 1); also `golden`, `grammar ... the reject row` and `parity` for `replayLate.log`, `replayPoor.log`, `stepReused.log`; `json_reject`, `json_reject_state_null` | 1/0/1 | 11 | 71 s | 120 MiB |
| m10 | `src/barterd/replay.c`: `next_prices` from `LAYOUT_SS_CUR` | KILLED | `FAIL json_prices_next: ... len 586/589 diff@366` (Mode R 22/22 pass; see limit 2) | 1/0/0 | 1 | 91 s | 121 MiB |
| m11 | `src/barterd/main.c`: `--json --dump` check off | KILLED | `FAIL usage_json_dump: exit 0 want 2, 781 stdout bytes want 0` | 0/0/1 | 1 | 83 s | 121 MiB |
| m12 | `src/front/report.c`: origin filter dropped | KILLED | `FAIL golden report-params.json: ... first bad byte 169`; `FAIL golden report-spend.json: ... first bad byte 170` (`unclassified` grows too; no `grammar` row fails) | 0/1 | 2 | 11 s | 30 MiB |
| m13 | `src/front/report.c`: `"ok"` always `true` | KILLED | `FAIL golden report-read-amount.json: exit 1 want 1, 1199 bytes want 1200, first bad byte 52`; `FAIL grammar report-read-amount.json: ok` | 0/1 | 2 | 12 s | 26 MiB |
| m14a | `src/barterd/report.c`: `guaranteed_output` `true` | KILLED | `FAIL golden replayRow.log: ... 780 bytes want 781, first bad byte 412`; `FAIL grammar replayRow.log: liveness values` | 1/0/1 | 34 | 40 s | 120 MiB |
| m14b | `src/front/report.c`: `guaranteed_output` `true` | KILLED | `FAIL golden report-params.json: ... 768 bytes want 769, first bad byte 670`; `FAIL grammar report-params.json: liveness values` | 0/1 | 10 | 17 s | 24 MiB |
| m15a | `src/main.c`: record printed on missing-file path | KILLED | `FAIL static_missing_file: exit 2 want 2, 830 stdout bytes want 0` | 0/1 | 1 | 11 s | 30 MiB |
| m15b | `src/barterd/main.c`: schema line on missing-log path | KILLED | `FAIL io_missing_log: exit 2 want 2, 33 stdout bytes want 0` | 0/0/1 | 1 | 90 s | 119 MiB |
| m16 | `Makefile`: `src/front/json.c` in `BARTERD_SRC` | KILLED | `review: a replay host list of the Makefile names src/crypto or src/front: 14:BARTERD_SRC = ...` (`review.sh` rc 1); `FAIL barterd no crypto: 14:BARTERD_SRC = ...` (see limit 3) | 2/1/1 | 2 | 2 s | 2 MiB |
| m16h | `Makefile`: `src/front/json.c` in `BARTERD_HDR` | KILLED | same two rows on `18:BARTERD_HDR = ...` (builds rc 0; see limit 3) | 0/1/1 | 2 | 2 s | 2 MiB |
| m17 | `src/front/report.c`: `openSeal` removed from `DOMAIN_LAW_GROUPS` | KILLED | `FAIL golden report-params.json: exit 0 want 0, 769 bytes want 769, first bad byte 188` | 0/1 | 5 | 15 s | 25 MiB |

Limits of this mutant run:

1. `m9`: `parity replayLate.log` fails only by the route `grammar` fails,
   then `json_rows` returns NULL, then `no checked record`. The direct
   kills are `golden` and `grammar ... the reject row`. No mutant in this
   set shows that the `parity` comparison itself kills a defect.
2. `m3` and `m10` are killed only by `barterdtool` rows
   (`json_fill_unpaid`, `json_prices_next`); Mode R stays 22/22 for them
   because the replay goldens have no unpaid fill and no log where
   `ssNext` prices differ from `ssCur` prices.
3. `m16` does not link (build rc 2); `test/review.sh` line 13 and the
   gate `barterd no crypto` block are static checks and still refuse it.
   `m16h` (`BARTERD_HDR`) builds (rc 0) and is refused by both checks.

## T2 Noir relation export and TFHE share relation (S12)

Date: 2026-12-07. nargo: 1.0.0. bb: 6.0.0.

S12 is a pure addition (Q-S12-1 (a) to Q-S12-8 (a), Q-S12-U5-1 (a),
Q-S12-U5-2 (a)): `langc [--kit] noir PROG` (`src/front/noir.{h,c}`,
`src/front/poseidon_nr.h`, `REFUSE_NOIR`, `gen/poseidon.c` `nrh`), the
`barter` Noir library (`noir/barter/src/lib.nr`), four binary relation
packages (`noir/{intent,cross,elig,share}`), offline runner `noir/make.sh`,
`test/cryptotool.c` (`noirkat`, `noirguest`), `test/noir/` fixtures, and
`docs/NOIR-RELATIONS.md`. `domain/domain.lang` code, `t1.wasm`,
`src/barterd/` and `src/wasmop.h` do not change (only two comment notes in
`domain/domain.lang` move from S12 to S13).

### Test profile gate counts and prove run of record (S12)

Commands: `nargo info --program-dir PKG`,
`bb gates -b PKG/target/PKG.json -t evm` (no `-c` flag and no CRS read),
and `sh noir/make.sh prove OUT` with `NARGO`, `BB` (network denied) and
local `CRS=DIR` (Q-S12-U5-1 (a); when `CRS` is set, `noir/make.sh` adds
`-c "$CRS"` to `bb prove`, with no network CRS download).

Test profile (`LWE_N = 8`, `LWE_Q = 2^32`, `LWE_B = 2^10`),
`n = ceil(log2(circuit_size))`:

| Package | ACIR opcodes | Brillig opcodes | circuit_size | n | 2^n |
| --- | ---: | ---: | ---: | ---: | ---: |
| `intent` | 3807 | 17 | 13944 | 14 | 16384 |
| `cross` | 5768 | 17 | 19677 | 15 | 32768 |
| `elig` | 8224 | 0 | 24094 | 15 | 32768 |
| `share` | 13336 | 8 | 42104 | 16 | 65536 |

`bb gates` `acir_opcodes` equals the `nargo info` ACIR count for all four
packages. `nargo compile` took at most 1.3 s (peak physical RSS at most
178.2 MiB); `bb gates` took 0.1 s (peak resident at most 90.2 MiB).

For the test-profile prove run of record, one verbatim invocation of
`sh noir/make.sh prove OUT` ran compile, execute, and
`bb prove -t evm --write_vk --verify` on all four packages. `bb` reported
`Proof verified successfully` for 4 of 4 packages in 6.1 s wall time (peak
physical RSS 189.9 MiB, peak resident 240.2 MiB).

The sha256 of `noir/barter/src/lib.nr` is
`7dbc69161fcab6f75d665ac0e10ccbc8ff0302662f8a581e97dc8c8407a063aa`.

| File | Bytes | sha256 |
| --- | ---: | --- |
| `OUT/intent/proof` | 8000 | `7cbffda7afc3c0228d8a8a00da426f36c2e8932c2ff8beb70736650873fc515b` |
| `OUT/intent/vk` | 1888 | `263e7433bdb708143f9a22fc74df8b7a6152d960901da46afe6e56d4bb94b50b` |
| `OUT/intent/public_inputs` | 32 | `a1cdf468278f18cb8202923819dbbf6a3cfba5181d0193e33b9220c3062110cb` |
| `OUT/cross/proof` | 8384 | `b73eaf9acd132f7bff4349516f1a15bead7ef42a830c2b29058a7fdda1c53522` |
| `OUT/cross/vk` | 1888 | `618625b6198d387bf7b2a1d4d22f360cabadef44cfc5a4a521482a302f854059` |
| `OUT/cross/public_inputs` | 32 | `7882ecce1b8595987c66d25c882cc14634c432cf573a77bed7142a49bc2d8d2b` |
| `OUT/elig/proof` | 8384 | `448e35b349a087f073f34e8db9289ed0497e45fec5c8ba179cee2253c9d2caec` |
| `OUT/elig/vk` | 1888 | `f47a6b431c454f7dbd90eb5b86ad8a83e190c7b762292fba4b31f998feb87503` |
| `OUT/elig/public_inputs` | 32 | `8d523487dc96fb1288fe4ed3978423aa4372f22a048710cb740dcd2fa4dfd5d5` |
| `OUT/share/proof` | 8768 | `8ffca096f63e4eb6ca8858c004ebecf41a3e8cacfbf82843fcd319e3de43d15d` |
| `OUT/share/vk` | 1888 | `7012acdf0143739dca311e28eef9afb5bcda16cdc5fe20969cbf764197833e92` |
| `OUT/share/public_inputs` | 32 | `0a39eb32f421d4e9018e17934337f63db43e881671b523f7cf31ecb098c90376` |

Package source hashes and verification-key checks (all four passed):

| Package | `src/main.nr` sha256 | vk words 0, 1, 2 | n | `384 n + 2624` | `public_inputs` = `Prover.toml` `d` |
| --- | --- | --- | ---: | ---: | --- |
| `intent` | `fa39fc46b1a84feae4ec17507b4481ffee018af40fbe40389c2776ff03ced663` | 14, 9, 5 | 14 | 8000 | yes |
| `cross` | `bb5ae5c3a81976c9cd1e6accbc53063bfb036b03e120b675d499fa9d6a502bfe` | 15, 9, 5 | 15 | 8384 | yes |
| `elig` | `c38a3195ff736c63af9e3c2664edb584686d3cee22986e3088d0ed6bebaa7489` | 15, 9, 5 | 15 | 8384 | yes |
| `share` | `14e7bcd08616ac9cc2731de25150318204fa48689be27d50fd80c47f31defe20` | 16, 9, 5 | 16 | 8768 | yes |

The generated output files (`proof`, `vk`, `vk_hash`, `public_inputs`) are
not stored in the repository, and no Word list is pasted. Word 0 of each
`vk` equals `n` from `bb gates`; word 1 is 9 (`8 + 1`, matching the FA and
FB fixtures for one public input); word 2 is 5 for all four packages.
`public_inputs` is 32 bytes (big-endian) and equals `d` in each
`Prover.toml`. Each proof size equals `384 n + 2624` bytes. A zero-knowledge
proof uses fresh randomness, so a new run of `prove` can produce different
`proof` bytes and a different `proof` sha256; do not expect equal `proof`
bytes across runs. `vk` and `public_inputs` stay fixed.

### Candidate TFHE profile of `r_share` (OI-14, OI-24)

Measured in an external scratch copy of `share` at `q = 2^64`
(`18446744073709551616`) and `bnd = 2^46` (`70368744177664`) under the
4 GiB physical RSS cap.

Measured ladder (`nargo compile`, `nargo info`, `bb gates -t evm`):

| N | ACIR opcodes | Brillig | circuit_size | n | compile wall | compile peak phys | gates peak phys |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 23512 | 8 | 72004 | 17 | 2.2 s | 251.5 MiB | 140.3 MiB |
| 64 | 84568 | 8 | 251404 | 18 | 9.4 s | 837.5 MiB | 307.8 MiB |
| 128 | 165976 | 8 | 490604 | 19 | 26.5 s | 1354.4 MiB | 556.2 MiB |
| 256 | 328792 | 8 | 969004 | 20 | 49.2 s | 2844.9 MiB | 1134.2 MiB |

Exact linear fit from `N = 16` and `N = 64`:

- `ACIR = 1272 N + 3160`
- `circuit_size = 3737.5 N + 12204`

The fit has zero residual at `N = 128` and `N = 256` for ACIR opcodes,
Brillig opcodes (8), and `circuit_size`.

Extrapolated (not directly measured) at `N = 918`:

- `ACIR`: 1170856
- `Brillig`: 8
- `circuit_size`: 3443229
- `n`: 22 (`2^22 = 4194304`, about 18 percent free inside `L = 22`)

Direct compilation at `N = 918` with `nargo 1.0.0` exceeds the 4 GiB memory
cap (`nargo compile` hit the cap at 66.6 s / 4105.9 MiB physical RSS;
`nargo info` hit the cap at 55.6 s / 4096.2 MiB physical RSS; the ladder
projects about 10 GiB for compile and about 4 GiB for `bb gates`). Per
Q-S12-U5-2 (a), the ladder fit is the S12 measure and no direct compile,
execute, or prove run at `N = 918` is performed. Two S13 packing levers
reduce the 3737.5 gates per word further: pack 3 words of 64 bits into one
field element (about one-third of hash-chain steps), and for a binary key
pack 248 bits into one field element (key chain drops from 918 steps to 4).

### Gate rows, offline tests, and mutants (S12)

Per Q-S12-8 (a), the full sequential gate (`make -B build`,
`make check-clang`, `make check`: `test/gate.sh`, `test/review.sh`,
`build/fronttool`, `build/pathtool`) runs all 193 `test/eval/expect.txt`
rows including the 11 pre-S9d over-cap `examples/spend.lang` rows and
passes with `gate: 0 failures`, preserving all S9d, S10, and S11 rows and
adding the eight bytes-only Noir rows (no `nargo` and no `bb` in
`test/gate.sh`):

- `poseidon_nr table: 223 lines, same as src/front/poseidon_nr.h`
- `noir rows: 2 checked`
- `noir refusals: 1 checked`
- `noir package: 1 checked`
- `noir constants: 1 checked`
- `noir io: 1 checked`
- `noir kat: 8 checked`
- `noir guest parity: 3 checked`

The usage block also checks that `langc noir` with no program exits 2.
Offline `sh noir/make.sh test` (`nargo 1.0.0`, `--test-threads 2
--deny-warnings`) passes 39 of 39 tests (`intent` 6, `cross` 10, `elig` 7,
`share` 16) with zero warnings.

Mutants under the 4 GiB physical RSS cap in isolated scratch copies:

- C side: control `m0` PASS (0 failures, peak 1549.5 MiB); all 11
  single-patch mutants `c1` to `c11` KILLED on their named Noir gate rows
  (peak 1549.7 MiB, total wall 190.3 s).
- Noir side (offline `nargo test` across all four packages): opening and
  closing clean controls PASS (39/39 ok); 26 of 27 single-line mutants
  (`a1` to `a10`, `a12` to `a23`, `n1` to `n4`) KILLED on named `#[test]`
  cases (peak `nargo test` 229.8 MiB, total wall 132.5 s); 1 known
  gavel-lang NOT TESTABLE survivor `a11` (`assert(N <= 65536)`, no test has
  `N = 65537`), 0 unexpected survivors. `a19` (`eb.assert_max_bit_size::<65>()`)
  is uniquely killed by `share::noise_hi`, and `n3` (`+ 1` removed from `wl`)
  is killed by `cross::no_below_floor`.

## Packed share relation at the fixed TFHE profile and guest bind

The `share` package is `r_share` in the packed form at the fixed TFHE
profile (`N = 918`, `q = 2^64`, `bnd = 2^46`, OI-14, OI-24). The guest
verifies its proof in `settleShare` with the real `shareVk`. All offline
runs use `nargo 1.0.0` and `bb 6.0.0` with the network denied and a local
CRS. Each offline step has a limit of 4 GiB of physical memory.

### Packed form ladder and direct `N = 918` counts

The ladder runs on a scratch copy with `q = 2^64`, `bnd = 2^46`, and the
public inputs `[it, d]`. The run has 54 rows, a wall time of 25.7 s, and a
peak of 701.4 MiB of physical memory.

| `N` | ACIR opcodes | Permutations | `circuit_size` | `n` | Proof bytes |
|---:|---:|---:|---:|---:|---:|
| 8 | 5174 | 18 | 18083 | 15 | 8384 |
| 18 | 7216 | 24 | 24040 | 15 | 8384 |
| 66 | 18032 | 56 | 55600 | 16 | 8768 |
| 129 | 32228 | 98 | 97022 | 17 | 9152 |
| 258 | 61296 | 184 | 181840 | 18 | 9536 |

The proof length is `384 * n + 2624` bytes in each row. The linear fit from
`N = 18` and `N = 258` is `ACIR = 225.333 N + 3160` and
`circuit_size = 657.5 N + 12205`. At `N = 918` the fit gives 210016 ACIR
opcodes, `circuit_size = 615790`, and `n = 20`. The `u64` type of each input
word gives a 64-bit range opcode (38 at `N = 18`, which is `2 * 18 + 2`), so
`pack3` adds no range check.

Direct run at `N = 918` on the scratch copy (total wall time 36.0 s):

| Step | Result | Wall | Peak physical memory |
|---|---|---:|---:|
| `nargo info` | 210016 ACIR opcodes, 8 Brillig opcodes, 624 permutations | 24.2 s | 2122.4 MiB |
| `nargo compile` | JSON of 18472140 bytes | 0.6 s | 300.8 MiB |
| `bb gates` | `circuit_size = 615790`, `n = 20` | 1.0 s | 759.4 MiB |
| `bb write_vk` | `vk` of 1888 bytes | 2.3 s | 1111.4 MiB |
| `nargo execute` | witness solved | 1.8 s | 305.0 MiB |
| `bb prove` | `verified=1/1`, proof of 10304 bytes | 5.4 s | 1204.8 MiB |

The direct counts are equal to the fit values.

### Offline package checks and Noir mutants

`sh noir/make.sh test` (with `--deny-warnings`) runs 43 tests in the 4
packages: `intent` 6, `cross` 10, `elig` 7, and `share` 20. The `share`
tests are 3 positive known-answer rows, 13 `should_fail` rows, and 4 rows
for the packed chain (`pack3_order`, `chain1_tail`, `chain1_full`,
`chain1_start`). The wall time is 4.6 s and the peak is 159.8 MiB.

On `noir/share` in the repository, `nargo info` gives 210016 ACIR opcodes
and 8 Brillig opcodes (50.7 s, 1887.0 MiB), `bb gates -t evm` gives
`circuit_size = 615790` and `n = 20`, and `nargo execute` solves the
witness.

The `share` tests kill 6 of 6 offline mutants on a scratch copy. The clean
control passes 20 of 20 tests.

| Mutant | Change | Killer tests |
|---|---|---|
| 1 | Swap of the `s` groups 0 and 1 in `r_share` | `share_edge`, `share_neg`, `share_pos` |
| 2 | No tail hash in `chain1` when `N % 3 != 0` | `chain1_start`, `chain1_tail`, `share_neg`, `share_edge`, `share_pos` |
| 3 | Start value `hash2(0, N)` in `chain1` | 6 tests |
| 4 | Noise bound `2 * bnd + 1` in `r_share` | `noise_pos` |
| 5 | Start value `hash2(t, 0)` in `chain1` | 6 tests |
| 6 | Swapped `w1` and `w2` weights in `pack3` | `chain1_full`, `chain1_tail`, `pack3_order` |

### Proof of record and `lists OUT` check

The proof of record is one offline run (exit 0, wall time 136.3 s, peak
1071.7 MiB of physical memory):

| Step | Result | Wall | Peak physical memory |
|---|---|---:|---:|
| `nargo compile` | `share.json` of 18478702 bytes | 12.0 s | 240.6 MiB |
| `bb gates -t evm` | 210016 ACIR opcodes, `circuit_size = 615790`, `n = 20` | 8.1 s | 755.3 MiB |
| `bb write_vk` | `vk` of 1888 bytes | 38.6 s | 987.7 MiB |
| `nargo execute` | `share.gz` of 7298639 bytes | 12.5 s | 294.5 MiB |
| `bb prove --write_vk --verify` | `verified=1/1` | 61.9 s | 1071.7 MiB |
| `bb verify` (independent) | `Proof verified successfully` | 0.1 s | |
| `sh noir/make.sh lists OUT` | 67045 bytes, 386 lines | 0.4 s | |

| File | Bytes | Words | sha256 |
|---|---:|---:|---|
| `vk` | 1888 | 472 | `29af5b783085edca197c2cda110eb4f5ab882f8d8c9207e70a18499d812f335c` |
| `public_inputs` | 64 | 16 | `943a459b3d80a32985c5d19c6aade391edbb19ad8de84d814946e2e1b5ee42e7` |
| `proof` | 10304 | 2576 | `adac7dbce8e84ea3cea21e7d38125e71f0b0a82a890a4e9cd99322632270b905` |
| `vk_hash` | 32 | 8 | `199084f79911a3f72de67f2785d3116f4ace89ea3d958e07be46cdc9bb19deca` |

The `vk` header is `[20, 10, 5]`. For `vk_hash` the last column is the
file content, not a digest of the file. `bb verify` exits 1 on each of 4
negative controls with one flipped bit: the low bit of the public `d`, the
low bit of the public `it`, a bit in the middle of the proof, and the last
bit of the `vk`.

`sh noir/make.sh lists OUT` passes 52 check rows. The text is the same
under `/bin/sh` and `/bin/dash`, and 22 negative rows (a missing file, an
empty file, or a length that is not a multiple of 32 bytes) exit 1. With
`NARGO` and `BB` set to a path that does not exist, the command prints
67045 bytes. This text is equal, byte for byte, to the `shareVk` list in
`domain/domain.lang` (472 Words) and the `sharePubA` (16 Words) and
`sharePrfA` (2576 Words) lists in `examples/spend.lang`.

### Guest bind checks

`zkCheck n vk pub prf d` accepts only when `zkVrf` accepts and `pubOne`
finds that `pub` is the one field element `d`. `zkShare n vk pub prf it`
accepts only when `pubShare` finds that `pub` is `[it, d]` and `zkVrf`
accepts, and its result is `d`. `settleShare` calls `zkShare` with
`shareVk`, the share public inputs, the share proof, and `itStmt i`, and
gives the result to the floor check through `vdThen`. The laws `s1Accept`,
`s1Unfilled`, `s1BadShare`, and `s1BelowFloor` are stated again for this
form and checked. The domain has 24 law definitions, as before.

- The `t1` ABI does not change: `sdExpandT1 slot 10 out 16 err 0`,
  `gsAmendT1 slot 7597 out 1 err 1`, `settleT1 slot 29253 out 1 err 1`, and
  `govStepT1 slot 31558 out 2 err 1`.
- `t1.wasm` has 3828409 bytes. The largest function bodies are `govStepT1`
  (1384611 bytes) and `settleT1` (1363584 bytes); the limit is 7654321
  bytes. `barterd check` gives
  `funcs=84 exports=5 globals=1 pages=1539 max_ctrl=79`.
- The `L` rows of `test/ir/t1-rows.txt` are `L|settleT1|9670` and
  `L|govStepT1|9673` (limit 50000). The 74 rows of the file pass on Node in
  3.27 s with 0 mismatches. One `settleT1` call on Node with the real
  `n = 20` proof takes 1.70 s and 3080.4 MiB of physical memory.
- `barterd` step counts (default limit 50000000000): `settleT1` settles in
  1182486387 steps (7.86 s), the `negW` row fails the pairing check after
  1182478229 steps, the `sharePubBad` row rejects after 143824692 steps, and
  `govStepT1` pays in 1199988758 steps (7.93 s). The replay of
  `stepFresh.log` takes 1200505857 steps and all 193 dump cells match. The
  replay of `stepReused.log` takes 1200880339 steps and exits 1 at step 4
  with `reject reused`.
- `govStepT1` keeps the bound `shN <= 22` through `govStepOut`.
- `test/eval/expect.txt` (193 rows) and `test/json/report-spend.json` do not
  change. `langc fmt` is idempotent on the edited files.
- The crypto oracle has 1001 rows (994 before the bind). 5 of the 7 new rows
  are in `test/crypto/share.lang`: `zkShareOkRow`, `zkShareBadItRow`,
  `zkShareOnePubRow`, `zkShareThreePubRow`, and `zkCheckShareTwoRow`.
  `noir guest parity` has 4 rows (`katShareIt` is new). S14b1 later
  increased the crypto oracle to 1112 rows, S14b2 increased it to 1246
  rows with scratch-arena reclamation during type checking, and S14b3
  increased it to 1355 rows. S14b4 adds 139 comparisons for the online
  module and T4 settlement.

Fuel and arena use of the largest `langc --kit eval` rows:

| Row | Fuel used / limit | Arena bytes used / limit |
|---|---:|---:|
| `examples/spend.lang` `freshRow` | 103926364 / 160000000 | 3985561312 / 5368709120 |
| `test/crypto/share.lang` `zkShareOkRow` | 100332029 / 160000000 | 3980350992 / 5368709120 |
| `test/crypto/honk.lang` `zkFbV 0w` | 125088145 / 160000000 | 5271992976 / 5368709120 |

The fuel limit and the arena limit do not change. The `honk.lang` row has
96.7 MB of arena left. Thus the `n = 20` `zkShare` rows are in the separate
kit file `test/crypto/share.lang`. The eval of `freshRow` has a peak of
5686.8 MiB of physical memory, and the eval of `zkShareOkRow` has a peak of
5681.7 MiB.

### Bind mutants

The control `m0` (no change) passes the full gate. Each mutant below is
KILLED: 9 of 9 design mutants and 1 of 1 extra mutant (`d1b`).

| Mutant | Change | Killer |
|---|---|---|
| `n1` | `pack3` in `src/front/noir.c`: `w0` and `w1` swapped | `noir row gov`, `noir row none`, `noir package` |
| `n2` | `chain1` in `src/front/noir.c`: start `hash2(t, N as Field)` changed to `hash2(t, 0)` | `noir row gov`, `noir row none`, `noir package` |
| `n3` | `r_share` signature in `src/front/noir.c`: `it` and `d` swapped | `noir row gov`, `noir row none`, `noir package` |
| `n4` | `nk_chain` in `test/cryptotool.c` put back to the unpacked chain | `noir kat share/Prover.toml`, `noir kat share/src/kat.nr` |
| `d1` | `pubOne`: list arm changed to `inr unit` | `honk zkCheckRow`, `share zkCheckShareTwoRow` |
| `d1b` | `pubOne`: arm for 2 or more `Fe` changed to `inr unit` | `share zkCheckShareTwoRow` |
| `d2` | `pubShare`: no `feEq x it` compare | `share zkShareBadItRow` (accept in place of `reject Fe badShare`) |
| `d3` | `pubShare`: result `accept Fe x` | `share zkShareOkRow` |
| `d4` | `settleShare`: `(itStmt i)` changed to `feZero` | `langc check` (`TYPE_MISMATCH: s1Accept`) |
| `d5` | `shareVk` put back to the old FA key | 14 host rows (7 of 22 on Node, 7 of 22 on `barterd`) and `spend freshRow` (`reject Outcome badShare`) |

Notes:

- `n1` to `n3`: the in-gate `noir kat` rows compare the host writer
  (`build/cryptotool noirkat`) and do not run `src/front/noir.c`. Thus the
  in-gate killers are the byte compare rows, and the known-answer killers
  are the offline `nargo` tests (the 6 offline mutants above).
- `n3`: `src/front/noir.c` does not write `fn main`. The entry point in
  `noir/share/src/main.nr` is hand-written.
- `d4`: `domain/domain.lang` has no `Intent` constant, so the mutant uses
  the fixed statement word `feZero`.
- `d1b` found a test gap. Before the fix, no `zkCheck` row used a valid
  proof with 2 public inputs, and the mutant passed the 3 `zkCheck` rows of
  `test/crypto/honk.lang`. The row `zkCheckShareTwoRow`
  (`zkCheck 20w shareVk sharePubA sharePrfA shareIt`, expected
  `reject Fe badProof`) closes the gap. It is in `test/crypto/share.lang`,
  `test/cryptotool.c`, and the row count of `test/gate.sh`.

## T3 TFHE Boolean circuit export

`langc [--kit] tfhe PROG [--amt A] [--ht H]` (`src/front/tfhe.{h,c}`,
`REFUSE_DEPTH` in `src/front/codes.c`, documented in `docs/TFHE-CIRCUIT.md`)
exports the `"cross"` Boolean gate list (`decayTest`:
`wl * so + hc * m + s * so <= wl * o + hc * so + s * m`) as RFC 8785 JSON
Lines with zero external FHE tools and zero edits to `domain/domain.lang`,
`t1.wasm`, `src/barterd/`, or `src/wasmop.h`.

Measured sizes and static depth bound `B(amt, ht) = 2 * (amt + ht + 2) + 2 * clog2(ht) + 1`
under depth rule F1 (two-sealed-input gate costs 1; public-input gate and
`NOT` cost 0):

| Widths (`amt / ht`) | Inputs | Gates | `NOT` gates | Depth | Bound | Oracle check (`build/tfhetool sim`) |
|---|---|---|---|---|---|---|
| `4 / 3` | 21 | 434 | 9 | 22 | 23 | `2,097,152` vectors (exhaustive, 0 errors, 0.21 s) |
| `64 / 32` | 288 | 74041 | 98 | 206 | 207 | `1099` fixed vectors (0 errors) |

An exhaustive sweep across all 2048 width pairs `(amt, ht)` in
`1..64 x 1..32` confirmed zero overflows, zero dead gates, and
`depth <= B(amt, ht)` everywhere (tight equality at `2 / 2` with `15 == 15`
and at `64 / 2` with `139 == 139`).

Gate rows in `test/gate.sh` (with independent C simulator `build/tfhetool`
from `test/tfhetool.c`, compiled with TinyCC and checked by `make check-clang`):

- `tfhe rows: 3 checked` (`test/tfhe/{gov,none,small}.jsonl`)
- `tfhe refusals: 1 checked` (`test/tfhe/refuse/big.lang`, 1025 members,
  exit 1, 0 stdout bytes, `langc: REFUSE_DEPTH: `)
- `tfhe io: 1 checked` (closed stdout, exit 2, `langc: IO: `)
- `tfhe sim: 3 checked` (`build/tfhetool sim` pinned output on `gov`, `none`,
  and `small`)
- `tfhe guest parity: 10 checked` (10 `langc --kit eval test/tfhe/parity.lang`
  calls compared against `build/tfhetool guest` on `small.jsonl` and
  `gov.jsonl`)

The usage block adds 6 exit-2 checks (`langc tfhe`, `--amt 0`, `--amt 65`,
`--ht 0`, `--ht 33`, and `--unknown`).

Mutants against the T3 gate block in an isolated scratch copy (sampled peaks
at or below 1549.5 MiB physical RSS):

- Clean control `m0`: PASS (0 failures, wall 20.37 s, peak 1548.1 MiB phys).
- Result: 11 killed + 1 equivalent (`t1`, where `NOT` costs 1 in
  `measure_depth`). Eight of nine emitter mutants (`t2` public-input gate
  cost, `t3` `<` compare, `t4` swapped `o`/`m` wires, `t5` dropped partial
  product row, `t6` dropped `n > 1024` refusal, `t7` early header write
  before committee checks, `t8` dropped IO check, `t9` `--amt 65` allowed)
  and all three `tfhetool` simulator mutants (oracle `<` compare, wire-class
  OR, depth minimum recount) were killed on their named rows.
- Equivalent mutant `t1`: mutant `langc` and clean `langc` gave identical
  exit code, stdout, and stderr across all 2048 `(amt, ht)` pairs in
  `1..64 x 1..32` (0 differing pairs). The "NOT costs 0" clause has no effect
  on the depth of `cross`, because `NOT` gates appear only in the comparator
  where the parallel equality path is never shallower than the `NOT` path.
- Extra depth-rule mutant `t1b` (two-sealed-input `OR` costs 0) stands in for
  `t1` and is killed by `tfhe rows` and by the depth recount in
  `build/tfhetool sim` (wall 18.29 s, peak 1548.1 MiB phys). Extra simulator
  mutant `s3n` (recount charges `NOT` 1) is equivalent on the three goldens
  for the same reason (wall 15.43 s, peak 1549.0 MiB phys).

## T4 Bristol Fashion circuit export

`langc [--kit] bristol PROG [--amt A] [--ht H]` (`src/front/bristol.{h,c}`,
documented in `docs/BRISTOL-CIRCUIT.md`) exports the `cross` circuit
(`decayTest`: `wl * so + hc * m + s * so <= wl * o + hc * so + s * m`) as
strict Bristol Fashion text with zero external MPC tools, no new refusal
code, and zero edits to `domain/domain.lang`, `t1.wasm`, `src/barterd/`,
`noir/`, `src/front/tfhe.{h,c}`, `test/tfhetool.c`, `test/tfhe/`, or
`src/front/codes.c`.

Measured counts, equal to the formulas derived before the build (AND bound
`Band(A, H) = 12 * A * H - A + 5 * H + 4`):

| `A / H` | Wires | Gates | AND | XOR | INV | Bytes |
|---|---|---|---|---|---|---|
| `1 / 1` | 35 | 29 | 15 | 12 | 2 | 488 |
| `4 / 3` | 446 | 425 | 159 | 264 | 2 | 8110 |
| `64 / 32` | 73823 | 73535 | 24676 | 48857 | 2 | 1830391 |

- Exporter checks: the usage text had zero test pins before the edit;
  `make check-clang` is clean with the new command in all three exhaustive
  switches; two builds give the same bytes at `64 / 32`; `gov.lang` and
  `none.lang` give the same bytes as `small.lang` at the defaults (program
  independence); a check-refused program exits 1 with 0 stdout bytes;
  closed stdout exits 2 with
  `langc: IO: -: cannot write the Bristol circuit`; 6 usage cases exit 2.
- Width sweep (one time, not a gate row): all 2048 `(A, H)` pairs in
  `1..64 x 1..32` pass `build/bristoltool sim` (`2048 / 2048`): AND equal
  to the bound at the 1953 interior pairs and at or below the bound at the
  95 edge pairs, zero dead wires, 21 pairs exhaustive and 2027 pairs with
  the fixed vector set. Wall 38.09 s, peak 7.1 MiB phys.
- Tool independence: `test/bristoltool.c` includes 4 C library headers
  only, uses no `__int128`, and its Makefile rule lists no `src/` file.
- Fixtures: 9 files in `test/bristol/`: 3 goldens (`tiny.txt`,
  `small.txt`, `full.txt`), 1 refusal program (`refuse/read-amount.lang`,
  `REFUSE_DIV` with kernel code `REFUSE_READ`), and 5 files in `bad/`, each
  `tiny.txt` with one defect and one exact reason pin.
- Gate rows: 6 summary lines (`bristol rows: 4 checked`,
  `bristol refusals: 1 checked`, `bristol io: 1 checked`,
  `bristol sim: 3 checked`, `bristol tool rejects: 5 checked`,
  `bristol guest parity: 10 checked`) and 6 usage rows.
- Mutation campaign on a scratch copy: the clean control had 0 failures and
  16 of 16 mutants were killed (7 exporter circuit mutants, 3 driver and
  limit mutants, 6 tool mutants), peak 1567.4 MiB phys. The 7 exporter
  circuit mutants fail `bristol rows`; in addition the unchanged
  `build/bristoltool sim` exits 1 on the output of each of them at `4 / 3`
  and `64 / 32` (and at `1 / 1` for 5 of them), and the unchanged
  `build/bristoltool guest` exits 1 for 3 of them.
- Size and cost at `64 / 32`: 1830391 bytes, about 1.1 s wall and a peak of
  about 1566 MiB physical memory.

## S14b1 WRK wide-out ABI and base primitives

S14b1 adds the bounded wide-out ABI (`WkBuf` bound 65536 words, `wide:B:M`
host token in `barterd call` and `test/run-wasm.mjs`), the separate module
`build/wrk.wasm` from `domain/wrk.lang`, and the WRK base guest primitives
appended to `domain/domain.lang` (`wkHash`, `sdStream`, `wkTranspose`,
`wkGfMul`) with 111 independent C oracle rows in `test/cryptotool.c` and
`test/crypto/wrk.lang` (Q-S14b-3 (a), Q-S14b-4 (a), Q-S14b-10 (a),
Q-S14b-12 (a) to Q-S14b-16 (a)).

- Full sequential close gate (`make -B -j 1 build`, `make -B -j 1 check-clang`,
  `make -B -j 1 build/wrk.wasm`, `sh test/gate.sh`, `sh test/review.sh`,
  `build/fronttool`, `build/pathtool`): `gate: 0 failures` (78 summary lines,
  0 stderr bytes, wall 3222.3 s, peak 7537.2 MiB physical / 3580.8 MiB
  resident under the Q-S14b-10 (a) 8 GiB cap for `sh test/gate.sh`; all other
  steps under the 4 GiB cap, peak 1944.0 MiB physical).
- Updated and new gate lines:
  - `crypto oracle: 1112 rows, 0 mismatches` (up from 1001; adds 111 rows in
    `test/crypto/wrk.lang`: 30 hash, 15 stream, 30 transpose, 36 GF(2^128))
  - `ir lowerings: 14 lowered` (up from 13; adds `domain/wrk.lang`)
  - `wasm: 51 modules valid` (up from 50; adds `domain/wrk.lang`)
  - `barterd check: 51 modules checked` (up from 50; adds `domain/wrk.lang`)
  - `wrk barterd rows: 40 run, 0 mismatches`
  - `wrk rows: 32 diff, 8 golden, 7 abi, 19 ir, 7 locals, 0 mismatches`
- Build-time checks (D-3 to D-6):
  - D-3: `t1.wasm` stays byte-identical (3828409 bytes, sha256
    `08deace4ba98b7f27c0cce5646294538626dafc09a63e7d8cad28dce4c0319bf`,
    `barterd check` = `ok funcs=84 exports=5 globals=1 pages=1539 max_ctrl=79`,
    4/4 `t1` ABI lines unchanged, guarded files untouched).
  - D-4: `sh test/review.sh` passes (`review regressions: passed`), and
    `rg -n 'src/(crypto|front)' src/barterd` reports 0 matches.
  - D-5: `build/cryptotool` prints 1112 rows including 111 `test/crypto/wrk`
    rows, with 0 mismatches under `langc --kit eval` (4 GiB cap, peak
    1588.1 MiB physical).
  - D-6: both `Verdict` entries of `domain/wrk.lang` (`wkEchoT1`,
    `wkStepProbeT1`) have status-2 reject rows in `test/ir/wrk-rows.txt`
    (3/3 pass on eval, `barterd`, and Node), and `build/wrk.wasm` (218623
    bytes, deterministic across two builds, `ok funcs=8 exports=8 globals=1
    pages=41 max_ctrl=8`) passes `wasm-validate` and `build/notraptool`.
- Mutation campaign in an isolated scratch copy (4 GiB cap, peak 1596.7 MiB
  physical): clean control `m0` passes and 6 of 6 single-line mutants are
  killed (`w1` wide-out count off by one, `w2` heap base not moved past
  wide-out region, `h1` and `h1b` `wkHash` drops tweak `g` or `j`, `h2`
  transpose `wkTr4` swaps one mask, `g1` GF(2^128) reduction shift wrong).
  Base OT mutants `o1` and `o2` belong to S14b2 (Q-S14b-12 (a)).

## S14b2 ML-KEM-768 guest primitives and BDDMN17 base OT

S14b2 adds little-endian Keccak sponges (`SHA3-256`, `SHA3-512`, `SHAKE128`,
`SHAKE256`), FIPS 203 ML-KEM-768 primitives, `K-PKE` and internal ML-KEM-768
with mandatory Sec. 7.2 Modulus and Sec. 7.3 `dk` hash checks, and BDDMN17
base OT guest definitions appended to `domain/domain.lang` (1013 added lines,
0 deleted lines). It adds three base OT host-form entries (`wkBotRecv1`,
`wkBotSend`, `wkBotRecv2`) to `domain/wrk.lang`, bumps `SEAL_MAX` from 64 to
96 with 14 ML-KEM and base OT helpers in `src/front/`, reclaims transient
type-check `Value` allocations in `src/front/check.c` before eval and
lowering (Q-S14b2-U6-1 (a)), and adds 134 independent C oracle rows in
`test/cryptotool.c`, `test/mlkem_acvp.h`, `test/crypto/mlkem.lang` (105 rows,
including official NIST ACVP FIPS 203 KAT rows), and `test/crypto/wrk.lang`
(29 base OT rows), with 39 new host differential and reject rows in
`test/ir/wrk-rows.txt` (Q-S14b-12 (a), Q-S14b-17 (a), Q-S14b2-1 (a) to
Q-S14b2-12 (a)).

- Original sequential close gate, before the review fix (`make -B -j 1 build`,
  `make -B -j 1 check-clang`,
  `make -B -j 1 build/wrk.wasm`, `sh test/gate.sh`, `sh test/review.sh`,
  `build/fronttool`, `build/pathtool`): `gate: 0 failures` (78 summary lines,
  0 stderr bytes, wall 6093.8 s, peak 4778.5 MiB physical / 3058.4 MiB
  resident under the Q-S14b-10 (a) 8 GiB cap for `sh test/gate.sh`; all other
  steps under the 4 GiB cap, peak 3601.3 MiB physical on `d5_wrk_oracle`).
- Original close gate lines, before the review fix:
  - `crypto oracle: 1238 rows, 0 mismatches` (up from 1112; adds 105 rows in
    `test/crypto/mlkem.lang` and 21 `bot*` rows in `test/crypto/wrk.lang`)
  - `wrk barterd rows: 61 run, 0 mismatches` (up from 40)
  - `wrk rows: 53 diff, 8 golden, 10 abi, 28 ir, 10 locals, 0 mismatches` (up
    from 73 to 109 rows in `test/ir/wrk-rows.txt`)
- Original 128-OT `barterd` benchmark, before the review fix (2 batches of 64,
  `j0 = 0` and `j0 = 64`):
  `1,150,352,680` total steps (2.30 percent of the 50e9 default limit),
  7.145 s exec / 7.832 s wall, child peak RSS 246.1 MiB, 128 of 128 exact
  256-bit seed recovery (`wkBotRecv1` 332,851,758 steps, `wkBotSend`
  648,338,606 steps, `wkBotRecv2` 169,162,316 steps).
- Original build-time checks, before the review fix (D-3 to D-6):
  - D-3: `t1.wasm` stays byte-identical (3828409 bytes, sha256
    `08deace4ba98b7f27c0cce5646294538626dafc09a63e7d8cad28dce4c0319bf`,
    `barterd check` = `ok funcs=84 exports=5 globals=1 pages=1539 max_ctrl=79`,
    4/4 `t1` ABI lines unchanged, 10 guarded paths untouched).
  - D-4: `sh test/review.sh` passes (`review regressions: passed`),
    `git diff --stat -- src/barterd` is 0 lines, and
    `rg -n 'src/(crypto|front)' src/barterd` reports 0 matches.
  - D-5: `build/cryptotool` prints 1238 rows (132 `test/crypto/wrk` including
    21 `bot*`, 105 `test/crypto/mlkem`), with 0 mismatches under
    `langc --kit eval` under the 4 GiB cap (`test/crypto/wrk` peak 3601.3 MiB
    physical; `test/crypto/mlkem` peak 3088.8 MiB physical).
  - D-6: all 5 `Verdict` entries of `domain/wrk.lang` (`wkEchoT1`,
    `wkStepProbeT1`, `wkBotRecv1`, `wkBotSend`, `wkBotRecv2`) have status-2
    reject rows in `test/ir/wrk-rows.txt` (15 rows: 15/15 pass on eval,
    `barterd`, and Node), and `build/wrk.wasm` (4722159 bytes, deterministic
    across two builds, sha256
    `ea544ed4289def599f954de3e394574caa679c30d734f34fafa957a65277c42e`,
    `ok funcs=44 exports=11 globals=1 pages=3459 max_ctrl=201`) passes
    `wasm-validate` and `build/notraptool`.
- U5 mutation campaign in an isolated scratch copy (4 GiB cap, peak 3085 MiB
  RSS, wall 906 s): clean control `m0` passes and 9 of 9 single-line mutants
  are killed by value or reject-status mismatch with 0 eval errors (`o1`
  skips `mkDec12VChk`, `o2` drops `j` in `mkBotRo2`, `n1` shifts NTT zeta,
  `b1` shifts `mkMulB` gamma, `x1` changes SHA3-256 domain byte, `x2`
  changes SHAKE128 domain byte, `k1` drops `k = 3` in `mkPkeKeyGen`, `c1`
  drops `mkCompW` rounding bias, `c2` drops `mkDecompW` rounding bias).

Pre-commit review fixed sender PRG reuse at indices that differ by `2^31`:
the old `2*j` counter discarded bit 31. `mkBotSendPrg` now preserves that
bit in the nonce tag (`0x424f5453 XOR (j AND 0x80000000)`) and uses counter
`2*j + phase`, with phase 0 for the plaintexts and phase 1 for the coins.
Indices below `2^31` retain the original stream. C self-checks require
distinct streams at indices 0, 1, and `2^31`, and verify recovery at 0, 1,
`2^31`, and `2^32 - 1` for both choices.

Validation after the review fix:

- Reused the original full-gate evidence after verifying that the staged
  tree was exactly `8a76fab75825d9a8d20a5f0f2e1437a7ab3b563e`. The full
  gate above predates the PRG fix; the following checks cover the fix.
- `make -j 1 build check-clang`, the C collision regression, and the C
  oracle self-checks pass. The oracle emits 1246 rows, with all 1238 prior
  vectors unchanged and 8 new PRG, sender, and recovery rows.
- WRK guest oracle: 140/140 pass. ML-KEM guest oracle: 105/105 pass.
- The complete WRK host suite passes across eval, Node, and `barterd`:
  `wrk barterd rows: 64 run, 0 mismatches` and
  `wrk rows: 56 diff, 8 golden, 10 abi, 28 ir, 10 locals, 0 mismatches`.
  It adds 3 full-value host fixtures at index `2^31`.
- `wrk.wasm` is deterministic across two builds, passes `wasm-validate`
  and `build/notraptool`, and has 4722243 bytes with sha256
  `8ee3c4cf18a6934bc5aa36c562f8b6614ce7fa88e81547fd292a13ac161a8111`.
  Its `barterd check` line remains
  `ok funcs=44 exports=11 globals=1 pages=3459 max_ctrl=201`.
- `t1.wasm` retains its D-3 size and sha256 above. `sh test/review.sh`,
  `build/fronttool`, and `build/pathtool` pass.

## S14b3 OOS17 binary COT, HSS17 n-TinyOT preprocessing, and wrktool

S14b3 adds 20 guest host entries to `domain/wrk.lang` (30 total) and 1784
new lines to `domain/domain.lang` (0 deleted lines, 0 `src/front/` edits,
0 `src/barterd/` edits): OOS17 binary COT (`wkCotInit`, `wkTnRand`,
`wkCotR1`, `wkCotS1`, `wkCotR2`, `wkCotS2`) with D-7 pair separation,
`F_Commit`/`F_Rand`/`Pi_Open` (`wkTnCommit`, `wkTnOpen`, `wkTnCoins`,
`wkTnOpenOut`, `wkTnOpenChk`), the Fig. 4.16 bits check (`wkTnBitAcc`,
`wkTnBitZ`, `wkTnBitChk`), raw AND triples (`wkTriD`, `wkTriW`, `wkTriZ`),
and `Pi_TripleBucketing` (`wkBkDE`, `wkBkF`, `wkBkComb`) using guest-only
`BqBox`/`BqRec` destructuring to avoid the `family_elim` `2^depth` lowering
blowup. It adds `build/wrktool` (`test/wrktool.c`, libc and
`src/barterd/wasm_interp.h` only; modes `cot`, `bits`, `rawtriples`,
`prep`, `abort`), 109 new independent C oracle rows in `test/cryptotool.c`
and `test/crypto/wrk.lang` (raising the gate pin from 1246 to 1355, with
249 `test/crypto/wrk` rows), 142 new host rows in `test/ir/wrk-rows.txt`
(254 total), and three `build/wrktool` gate rows (`Q-S14b-12 (a)`,
`Q-S14b3-1 (a)` to `Q-S14b3-9 (a)`, `Q-S14b3-U6-1 (a)`).

- Full sequential close gate (`make -B -j 1 build`, `make -B -j 1
  check-clang`, `make -B -j 1 build/wrk.wasm`, `sh test/gate.sh`,
  `sh test/review.sh`, `build/fronttool`, `build/pathtool`): `gate: 0
  failures` (81 summary lines, 0 stderr bytes, wall 8114.4 s, peak
  4844.3 MiB physical / 2008.1 MiB resident under the Q-S14b-10 (a) 8 GiB
  cap for `sh test/gate.sh`; all other steps under the 4 GiB physical RSS
  cap, peak 1629.1 MiB RSS / 4565.8 MiB physical on `d5_wrk_oracle`). Run 1
  of the close gate caught one `#` comment line at line 227 of
  `test/ir/wrk-rows.txt` rejected by `hostrows()` (`bad kind`); per
  `Q-S14b3-U6-1 (a)` and `Q-S14b3-U6-2 (a)`, that line was removed and the
  full close gate was rerun to `gate: 0 failures`.
- Key close gate lines:
  - `crypto oracle: 1355 rows, 0 mismatches` (up from 1246; adds 109 rows
    in `test/crypto/wrk.lang`: 32 OOS17 COT/tag, 60 commit/open/bits/triple,
    17 bucketing; 249 `test/crypto/wrk` rows total)
  - `wrk barterd rows: 126 run, 0 mismatches` (up from 64)
  - `wrk rows: 118 diff, 8 golden, 30 abi, 68 ir, 30 locals, 0 mismatches`
    (up from 112 to 254 rows in `test/ir/wrk-rows.txt`)
  - `wrktool prep n=3 and=15 in=6 B=9 c=9 L=4096 s=40: triples 15, bits 21, clear ok, tri_bad 0, mac_bad 0, calls 810, steps 14802893889`
  - `wrktool prep n=3 and=159 in=21 B=6 c=6 L=4096 s=40: triples 159, bits 180, clear ok, tri_bad 0, mac_bad 0, calls 1198, steps 26926619018`
  - `wrktool abort n=3: 6/6 rejected (COT CM OB BITS CC SAC)`
- Offline `64/32` preprocessing benchmark (`build/wrktool prep 3 64/32`,
  `n = 3`, `and = 24676`, `in = 288`, `B = 4`, `c = 4`, `L = 4096`,
  `s = 40`, `m' = 394820`): PASS (`rc = 0`), `24,676` triples, `24,964`
  bits, `clear ok`, `tri_bad 0`, `mac_bad 0`, `64,038` calls,
  `1,233,621,225,811` (`1.234e12`) steps, wall `9297.61 s`, max RSS
  `461.6 MiB` (`529.0 MiB` peak memory footprint).
- Final D-checks (D-3 to D-7):
  - D-3: `t1.wasm` stays byte-identical (3828409 bytes, sha256
    `08deace4ba98b7f27c0cce5646294538626dafc09a63e7d8cad28dce4c0319bf`,
    `barterd check` = `ok funcs=84 exports=5 globals=1 pages=1539 max_ctrl=79`,
    4/4 `t1` ABI lines unchanged, guarded paths including `src/front`
    untouched).
  - D-4: `sh test/review.sh` passes (`review regressions: passed`),
    `git diff --stat -- src/barterd` is 0 lines, `rg 'src/(crypto|front)'`
    reports 0 matches in `src/barterd` and `test/wrktool.c`,
    `build/fronttool` and `build/pathtool` pass, and `make -B -j 1
    check-clang` exits 0 under `-Werror`.
  - D-5: `build/cryptotool` emits 1355 rows (249 `test/crypto/wrk`
    including 29 `bot*` and 10 `cotTagD`, 105 `test/crypto/mlkem`); all
    249 `test/crypto/wrk` eval rows pass with 0 mismatches under the 4 GiB
    RSS cap (`871.57 s`, `1629.1 MiB` RSS / `4565.8 MiB` physical).
  - D-6: all 25 `Verdict` entries of `domain/wrk.lang` have status-2 reject
    rows in `test/ir/wrk-rows.txt` (51 rows: 51/51 pass on eval, `barterd`,
    and Node), `build/wrktool abort 3` rejects `6/6` check families
    (`COT CM OB BITS CC SAC`), and `build/wrk.wasm` (12,765,464 bytes,
    deterministic across two builds, sha256
    `e761388924302568521522496444e3afa492eac4c6a3bc2ff9df66e8249642a3`,
    `ok funcs=64 exports=31 globals=1 pages=3459 max_ctrl=201`, 30 entries,
    33/64 helpers) passes `wasm-validate` and `build/notraptool`.
  - D-7: all 5 `wkCot*` entries derive base-OT index `j` internally from
    `(n, me, peer)` (`j in [128 * pc, 128 * pc + 128)`); `test/wrktool.c`
    uses `j0 = (pc << 7) + (half << 6)` at all 3 base-OT sites; all 12
    directed pairs at `n = 4` have disjoint `j` ranges in `[0, 2048)`;
    `wkCotR1` lines 127 and 128 at `(0 -> 1)` and `(0 -> 2)` with identical
    `sd`, `bt`, `w` produce distinct `u` payloads (4112 words, verified on
    eval, `barterd`, and Node); all 10 `cotTagD` oracle rows pass.
- U5 mutation campaign in an isolated scratch copy (4 GiB RSS cap, peak
  2541 MiB, wall 2206 s, 0 R edits): clean control `m0` passes 7/7, and
  9 of 9 single-line mutants are killed by value or reject-status mismatch
  with 0 eval errors (`k1` skips `wkCotS2` check compare, `k2` drops
  `w * R` in `cotS2Half`, `k3` drops masking rows in `cotR1`, `p1` ignores
  `pc` in `cotR1` D-7 `j` base, `o1` skips `tnOpenChk` MAC compare, `c1`
  skips `tnOpen` hash compare, `t1` drops `x * d` in `triW`, `b1` drops
  `e [x]` in `bqLin` for `wkBkF`, `b2` drops `d [x']` in `bqLin` for
  `wkBkComb`).

The staged review additionally checks `wrktool` CLI count arithmetic before
loading a module. COT rejects requests outside its 32-bit stream index
range and counts checked rows with 64 bits. Preprocessing checks raw pool
products, padding, MAC offsets, and stream indices before allocation.
`build/wrkparamtool`, run by `make check`, covers eight oversized requests
and five valid boundaries or circuit presets without loading Wasm. The
eight rejection cases fail on the original driver; all 13 pass with the
review fix. The full gate and guest artifact hashes above describe the
unchanged guest code; affected host checks are rerun after this fix.

## S14b4 WRK garbling, evaluation and T4 settlement

The [party program](WRK-PARTY.md) uses a separate `wrkon.wasm` (Plan B).
The [host guide](host/README.md#wrk-test-host) describes how to run it.
The WRK runs use a single-process test host. Its deterministic seeds,
clear checks and fixed proof fixture give no evidence of production
transport, input privacy or liveness.

### Sequential checks

The pre-review U6 full `sh test/gate.sh` exited 0 with
`gate: 0 failures`, 86 summary lines and empty stderr. The run took
11144.518 s. Sampled process-group peaks were 2238955520 bytes RSS
(2135.2 MiB) and 5097575128 bytes physical footprint (4861.4 MiB),
both below the 8192 MiB limits. The other checks used a 4096 MiB RSS
cap and ran one at a time.

That pre-review U6 gate checked 37 examples, 19 parse refusals, 207
check refusals, 193 evaluations, 15 kit IR lowerings and 52 valid Wasm
modules. `barterd check` accepted all 52. The Node and `barterd`
differential runs each reported 1846 cases with zero mismatches. Replay
checked six logs and three dumps. Guest parity passed on four Noir, ten
TFHE and ten Bristol cases. The [host guide](host/README.md#gate) lists
the current post-review summary lines.

Post-review fixes closed 12 verified pre-merge findings: binding
`Quote` (`qtSolver` on-curve non-infinity and `qtOut` when `bit = 1`)
into `t4AttDigest` in `atSign` and `settle4Att` (with `t4OutOk` width
checks), requiring canonical `< r` inputs in `atSign`, moving final
BN254 Fr circuit-digest reduction into `wkCdStep` (`flags` bit 1) so
`test/wrktool.c` and `test/wrkparamtool.c` pass the Q-S0-17 (b)
no-crypto checks enforced by `test/gate.sh` and `test/review.sh`,
adding `settle4`..`settle4Att` to `bound_domain` in `src/front/check.c`
(`test/check/bound-settle4.lang`, 208 check refusals and 227 JSON
refusals) and `fe2..fe7 = 0` checks to `t4WidthOk`, capping `gbJoin`
at `2 + n * nw <= 65536`, rejecting nonzero `b` on INV gates in
`cdGate`, gating `abortonline` fault detection strictly on the active
fault target step and reason code, rejecting `--fault SIG`/`CD` on
`1/1` and mismatched override gate/wire counts upfront in `wrktool`
(42 cases in `wrkparamtool`), and guarding `on_eval_gate_ref` stack
copies in `test/cryptotool.c`. After rebuilding, `make -j 1 build
check-clang` (13 syntax checks), `sh test/review.sh`, `fronttool`,
`pathtool`, `wrkparamtool` (42/42), `langc fmt` idempotence (`fmt`
followed by `fmt --check` on formatted output) on `domain/domain.lang`,
`notraptool`, `wasm-validate`, `barterd check`, `wrkon.wasm` build
determinism, D-3 `t1.wasm`/`wrk.wasm` SHA-256 identity, all 402
`test/crypto/wrk.lang` oracle rows (`build/cryptotool` 1508 rows
total), all 167 `wrkon` host rows (3-way `langc eval` / Node /
`barterd`), and all six `wrktool` gate runs exited 0 with zero
mismatches, and `langc check --json test/check/bound-settle4.lang`
exited 1 with `REFUSE_BOUND` and empty stderr.

The six WRK runs passed in the following order (Q-S14b4-10 (a)).
`e2e 3 4/3` includes preprocessing and replaces `prep 3 4/3`.

| Arguments to `build/wrktool` | Result | Calls | Interpreter steps |
|---|---|---:|---:|
| `prep 3 1/1` | 15 triples and 21 bits, clear and MAC checks passed | 810 | 14802893889 |
| `abort 3` | 6/6 rejected | | |
| `e2e 2 1/1` | Bit 1, signed, no settlement | 403 | 5470472232 |
| `e2e 4 1/1` | Bit 1, signed, no settlement | 1657 | 29976628170 |
| `e2e 3 4/3` | Bit 1, signed and settled a fill | 1390 | 29666568574 |
| `abortonline 3` | 7/7 rejected (MULD, LAM, GC, KEY, SIG, CD, OUT) | | |

All three `e2e` runs agreed with clear evaluation and reported zero
key and masked-bit errors. The two fault suites report rejections
without call or step totals.

### Deterministic builds and limits

| Module | Bytes | Functions | Exports | Pages | Max control depth |
|---|---:|---:|---:|---:|---:|
| `t1.wasm` | 3828409 | 84 | 5 | 1539 | 79 |
| `wrk.wasm` | 12765464 | 64 | 31 | 3459 | 201 |
| `wrkon.wasm` | 4318848 | 95 | 16 | 5153 | 75 |

Each module has one global and exports memory. Two builds of each
module agreed byte for byte. The ABI listings matched all E rows in
order. The 15 `wrkon` functions are the only exports besides memory.
The T1 and WRK bytes and ABI are unchanged. The SHA-256 values in
table order are

```text
08deace4ba98b7f27c0cce5646294538626dafc09a63e7d8cad28dce4c0319bf  t1.wasm
e761388924302568521522496444e3afa492eac4c6a3bc2ff9df66e8249642a3  wrk.wasm
1261a69594e13eeea935f4d35b7d9150568384633f7544aebbe2bb4155aacc9c  wrkon.wasm
```

Plan B matches the U4 measurements. `wrkon` uses 42 of 64 helpers
(below the stop threshold of 56) and 66 of 96 sealed definitions.
`wkOnEval` has the most locals (13713 of 50000). `settleT4` has the
largest function body (1411485 of 7654321 bytes). The page limit is
16384 and the control depth limit is 4096. The U6 pre-review build
used 1003307008 bytes RSS and 3290893096 bytes of physical footprint.

`wrktool` and `wrkparamtool` include only the interpreter header and
standard C headers, carry no crypto code or identifiers (enforced in
`test/gate.sh` and `test/review.sh`), and link libc and the Wasm
interpreter only. Regenerating the static settlement fixture from the
T1 test row reproduced all 40327 bytes in the driver. The generator
runs separately.

### Oracle and host rows

D-5 compared `build/cryptotool` (1508 rows total) with `langc --kit eval`,
with zero mismatches. Of 402 WRK comparisons, 249 were unchanged and
153 are new for S14b4: garbling (57), evaluation and digest (47), and
attestation and settlement (49, including non-canonical Fr rejects,
`fe2..fe7` width rejects, and quote-substitution rejects).

D-6 runs each differential and golden row in Node and `barterd`. It
compares differential results with the evaluator and checks any
pinned outputs. Golden rows use fixed expected results. The
existing T1 and WRK suites are unchanged.

| Module | Differential | Golden | ABI | IR | Locals | `barterd` calls | Mismatches |
|---|---:|---:|---:|---:|---:|---:|---:|
| `t1` | 52 | 22 | 4 | 9 | 4 | 74 | 0 |
| `wrk` | 118 | 8 | 30 | 68 | 30 | 126 | 0 |
| `wrkon` | 98 | 8 | 15 | 31 | 15 | 106 | 0 |

The 167 rows in `test/ir/wrkon-rows.txt` include 106 calls. Both
engines returned the same 41 successes and 65 status-2 results (59
differential and 6 golden), with no traps. Every one of the 15
`Verdict` entries has a rejection. Differential rows check reuse and
expiry in `settleT4`. The eight golden rows with full proofs cover
two fills, a valid zero (`belowFloor`), a modified signature, width
overflow, an unknown profile, an invalid bit, and quote substitution
(`q_evil = quote (seal Amount amZero) (key fxKey1)` under honest
attestation signatures). The last five give `badCert`.

For D-7, the 12 directed pairs at n = 4 have disjoint 128-index base
OT ranges. The host uses `(pc << 7) + (half << 6)`. The C oracle checks
20 distinct tags and their first blocks. These cover ten earlier tags,
WK, ZX, ATSK and seven ZS codes across n = 2, 3 and 4. Eight `gbTagD`
comparisons exercise WK, the six ZS codes at n = 4 and ZX. The extra
code 5 is for pair (1, 2) at n = 3. Signing rows exercise ATSK.
These checks cover the assigned indices and seed roles. Reusing
seeds across sessions is outside the test.

### U5 mutation checks

The clean control `m0` passed, including `e2e 2 1/1` and seven online
faults. All 11 single-line mutants were killed by value or status
differences. All 24 language checks exited 0. Eval and both Wasm
backends agreed on the changed values, with no traps. The seven
structural changes were locals counts and did not count as kills.

| Cases | Change detected | D-5 differences | D-6 value differences |
|---|---|---:|---:|
| g1, g2 | Remove the AND offset term or output zero key | 24 | 4 |
| g3, g4 | Omit the INV flip or the d*e term | 13 | 4 |
| e1, e2 | Bypass the active-key check or swap row selectors | 11 | 3 |
| o1, c1 | Skip the output mask or a gate word in the digest | 6 | 5 |
| a1, a2, a3 | Drop the bit from verification, skip `mpcAtt` or drop the width check | 6 | 5 |
| Total | 11 of 11 killed | 60 | 21 |

The largest U5 RSS sample was 1863 MiB (g2). The scratch copy was
removed. The per-case results and logs, including the stopped attempt,
remain in `s14b4/u5/logs` in the external run-archive directory outside
this repository.

### Offline three-party 64/32 run

`build/wrktool e2e 3 64/32 --stats` ran once with the built-in
`test/bristol/full.txt` under the 4096 MiB RSS cap. The circuit has
73535 gates, 73823 wires, 24676 AND gates and 288 inputs (160 public).
The driver scheduled 128 linear levels in 160 batches and all 356
levels in 379 evaluation batches per party. It used nine digest chunks.
The run exited 0 after 15683.66 s. Peak RSS was 749617152 bytes
(714.9 MiB) and peak physical footprint was 726156584 bytes (692.5 MiB).

| Stage | Calls | Interpreter steps |
|---|---:|---:|
| Shared base OT, by subtraction | 39 | 6909742421 |
| COT-A, 201 batches | 5427 | 443987876709 |
| Raw triples | 11580 | 128219453949 |
| COT-B, 98 batches | 2352 | 215652603852 |
| Commitments and bit check | 14202 | 187362124202 |
| Cut-and-choose and sacrifice | 26469 | 215856200847 |
| Combination | 3969 | 35633223831 |
| Keys and linear records | 501 | 6536474958 |
| Authenticated multiplication, both modules | 1176 | 15623078033 |
| Rows, pair seeds, masks and joins | 588 | 35360653704 |
| Online opens in wrk | 18 | 63745874 |
| Online evaluation in wrkon | 1141 | 52210682327 |
| Circuit digest | 9 | 1228031644 |
| Member keys and signatures | 6 | 155592525 |
| Settlement | 1 | 1381273738 |
| Total | 67478 | 1346180758614 |

The driver includes base OT in the total and omits its separate line
when it shares the setup. Subtracting the other stages gives the first
row. Preprocessing totals 64038 calls and 1233621225811 steps, matching
the S14b3 run. The final line was

```text
wrktool e2e n=3 and=24676 in=288: out 1, clear ok, key_bad 0, lam_bad 0, sig ok, settle 1, calls 67478, steps 1346180758614
```

The offline 64/32 run of record and the pre-review U5/U6 full gate ran
on the U6 snapshot (`wrkon.wasm` SHA-256
`0224614e3dab499a15cd65e4e8c7842b3b2656ee1ea0739829682226b19a893d`,
`domain/domain.lang` SHA-256
`b67fb9727379ba44739d55864fa91d0edf42bad8d974a3795889dee47c7126d4`).
Both manifests, the snapshots and the run logs are archived under
`s14b4/u6` in the external run-archive directory outside this repository
(`before/U4.sha256`, `U6.sha256`, `full.out`, `full.err` and `full.time`).
The post-review fixes above updated `wrkon.wasm` to SHA-256
`1261a69594e13eeea935f4d35b7d9150568384633f7544aebbe2bb4155aacc9c` while
keeping `t1.wasm` and `wrk.wasm` byte-identical, and were re-verified
through `e2e 3 4/3` settlement, `abortonline 3`, all 167 `wrkon` host
rows, and all 402 WRK oracle rows.

## S14c U6 member mode close

2026-12-16. TinyCC 0.9.28rc 2026-09-04 mob@0fb54300, Apple clang
21.0.0 (clang-2100.0.123.102), GNU Make 3.81, Node v23.10.0 and
WABT 1.0.39. Darwin 25.4.0 arm64 (macOS 26.4
25E246), 12 CPUs, 32 GiB. Base commit
ec0083c7ffbffa1d5a8389500ead4ff15449e5f0 with the S14c working tree
changes. This section records a partial close. It does not claim a
successful full gate, a hosted full-size run or a passing 1508-row
oracle assertion.

### Build

The serial targets are `make -j 1 build check-clang`. TinyCC builds
`langc`, `barterd`, `membertool`, `hostcheck`, `memberpins`, `filloracle`
and `fillvectors`. Apple clang builds `membertool-clang`, `memberlive`,
`membergate`, `fillparity` and `fillsettle`. The measured p15 build used
the checked compiler and four separately built and compared modules.
The following are the arguments inside the serial supervisor.

```text
nice -n 10 env MallocMediumZone=0 make -j 1 -o build/langc -o build/t1.wasm -o build/wrk.wasm -o build/wrkon.wasm -o build/wrkfill.wasm build check-clang
```

Only use those `-o` options with verified inputs. The kit builds from
`domain/{t1,wrk,wrkon,wrkfill}.lang` matched the reference images.
The offline generator `build/memberpins` embeds the last three in
`build/member_pins.c`. The link prerequisite checks
`test/wrkfill/pins.sha256` and `test/wrkfill/resource.sha256`.
The member and reader compare bytes without computing module digests.

| Image | Bytes | ABI entries |
| --- | ---: | ---: |
| t1 | 3828409 | 4 |
| wrk | 12765464 | 30 |
| wrkon | 4318848 | 15 |
| wrkfill | 357883 | 1 |

All 15 clang syntax rows passed. Both scripts enforce D-10 via
`build/hostcheck`. The eight paths, Makefile lists and includes passed
(`sh test/gate.sh --host-boundary`), as did the boundary cases and
default, build and check dependency inspections. The link review of 15
images found only libSystem as a dynamic library. The host uses no
external digest tool. The offline test oracle stays outside the host.

`sh test/gate.sh --member-rows DIR METER LOGDIR LABEL` selects the
bounded member block with checked modules, an external meter, a private
log directory and a fresh label. The full recipe includes held work.

### Guest and regression evidence

The fixed signer exports `wkFillCert slot 65545 out 1 err 1 wide
524552 65537`. Its IR matched the reference (24803 lines, 758442 B,
8232 IR locals, 396711 heap words). The module has 18 functions, 65
fixed pages, no imports and at most 94 locals including parameters.
Five deterministic signatures and two length rejections matched the
offline oracle in eval, Node and the C interpreter. Guest checks included
wrong key, changed statement, different message and nonempty input.
Separate zero-key and zero-nonce controls rejected. The 12 settlement
cases, signed zero and fresh committees were checked with both C
compilers. Two distinct fill signers suffice on the fixture. All output
attestations are required. The completed p15 parity check passed.

The legacy blocks retained 71 host checks, one ABI comparison, six replay
logs, three dumps, five lockstep verdicts, price counts 31 and 28, report
counts 23 and 11 and the expected step-limit exit 3. The review script,
fronttool and pathtool passed. The unchanged `wrkparamtool` binary
retains U5's 42 passing parameter cases. The Noir, TFHE and Bristol
export blocks included 4, 10 and 10 guest parity checks and five Bristol tool
rejections. The six WRK driver cases covered prep, 6/6 prep faults, two
and four members, 7/7 online faults and a three-member 4/3 fill (1390
calls, 29666568574 steps). Only the completed replacement receipts count
for the stopped fill and parity attempts.

The front and IR checks include 37 examples, 19 parse, 208 check, 10 kit,
227 + 5 JSON, 38 formatting cases plus negatives, 193 eval, IR groups
37/10/15, writer and negative checks, 52 modules and 1846 differential
cases per engine. These blocks do not supply any held host results.

### Member results and D-11

The two p15 unit suites (TinyCC and clang) each matched all 73 ordered
IDs in 12 groups plus the summary (74 lines, 1432 B). G01..G12 then
V01..V03 each completed on the first p15 attempt with exit 0, exact
output and empty stderr. The block ended in `gate: 0 failures` (16
lines, 562 B). G04 peaked at 2405564416 B RSS and 2707886640 B physical.
G05 took 141.0453 s. The harness observed the public keys independently
and checked agreement of all three records. V01 (33.6155 s) used only
that run's successful G05 capture (context 240 B, roster 192 B, record
1136 B). Opt-out ran separately with the same modules and no export
request, exit 0 in 127.8092 s, empty stderr and one line
`member optout n=3 pf=1 clear=1 signed=3 settle=filled`.

The completed m0 controls passed. Restoring each changed file and
rebuilding gave clean reruns matching the controls. The stopped m27
control receives no credit. Its completed replacement passed.

All 30 named mutants (m1..m30) and five record mutants (q1..q5) were
caught. The latter cover a redaction leak, trusting record membership,
a forged verdict, omitted module comparison and mixed versions.
The first m4 and m14 survived until the decoder maximum and segment
destination checks were strengthened. Both scripts rejected each of
m28..m30. Only selected checks ran on both compilers. The 71 clean
comparisons include auxiliary observations and a separate values
control for m12. The echo reason check caught m12.

### D-12 observations

Twelve stock windows cover 766 of 1508 ordered oracle positions
(168914 of 252945 input bytes). Each group had local exit 0, its
complete row count, zero mismatches and empty stderr. The windows
were 1..90, 91..135, 136..180, 181..241, 242..260, 261..270,
271..360, 361..462, 463..519, 520..613, 954..1001 and 1113..1217.
Only group results are available. The separately authorized Q2 window
242..260 (coverage IDs, 19 rows, 1158 bytes, input SHA-256
`3ab669482e4c1adfcd8a80559cde310a601a748f43059090f9024c261f164a3d`)
ran alone once in 96.4082 s at 2372144224 B physical footprint. It
reported `crypto oracle: 19 rows, 0 mismatches`.

Slot, kernel, pairing and Honk completed independently in `p17-rest`
(exit 0, 343 fixtures, 223 calls, expected bytes matched by both
engines). The scalar row has independent evidence. The 106 C matches
in `p19-wrkon-c` supply no Node result.

### Not observed, held by user ruling

The 2026-12-16 Q1 and Q3 rulings mark all rows below as
"not observed, held by user ruling". No outcome is inferred. No partial
run is joined, repeated or used as a substitute.

| Area | Positions | Reason |
| --- | --- | --- |
| Oracle | 614..947 (334) | Honk batch probe stopped at 3669999616 B tracked |
| Oracle | 948 (1) | Isolated Honk `zkFbV 0w` probe stopped at 3669999616 B tracked |
| Oracle | 949..953 (5) | Related Honk hold |
| Oracle | 1002..1112 (111) | WRK batch probe stopped at 3669966848 B tracked |
| Oracle | 1218..1508 (291) | Related WRK hold |
| Host | t1 fixtures 1..91, calls 1..74 | Group stopped at the memory guard (p17-hosts 3769309784 B, p18-ht1 3764395016 B physical) |
| Host | wrk fixtures 92..345, calls 75..200 | No valid admission estimate under 4 GiB |
| Host | wrkon fixtures 346..512, calls 201..306 | Node file empty at the stop, separate C matches only |

The holds cover 340 Honk and 402 WRK positions (742 total, 84031 input
bytes), plus 512 host fixtures and 306 calls. The 3500 MiB allocation
probes supply no stock verdict. The first 200 host calls receive no
credit despite matching intermediate files in the stopped group.
Neither the original 1508-row assertion nor the combined gate exit
was formed. U6 closes with D-12 explicitly partial (OI-31).

Static review established no whole-group bound for the pinned Node
23.10.0 build. The default 4095 MiB committed Wasm code limit alone
exceeds the 3584 MiB admission line. A limit on one component cannot
predict actual group use. Keep the stops, batch refusals and related
holds in force, including isolated 948, T1 Node, WRK online Node and
the invalid WRK estimates. Do not rerun Q2.

### Resource limits and charges

The resource policy requires serial supervision under the tested meter,
admission strictly below 3758096384 B (3584 MiB) for both RSS and physical
footprint of the whole group, a hard cap of 4294967296 B through reap and sample gaps
at most 100 ms. A gap or monitor stop invalidates the attempt even if
the child reports success. The workload settings include `nice -n 10`,
`MallocMediumZone=0`, 32 MiB stack, 512 MiB file size and core 0.
The starting ceilings were 300 s for probes, 3600 s per serial module
build or baseline bundle and 1200 s for a focused suite unless a
named row set its own limit. Mutants use the applicable row limits.
G and V row caps total 8730 s of the 9000 s member ceiling, including
120 s for each V row. The actual balance falls short of that plan.
The columns below overlap. Balances precede the diagnostic reserve.

| Column | Cap s | Spent s | Left s |
| --- | ---: | ---: | ---: |
| Front | 3600 | 1885.6034 | 1714.3966 |
| Eval | 1200 | 1022.7123 | 177.2877 |
| Oracle | 3600 | 2533.7766 | 1066.2234 |
| IR | 3600 | 367.8847 | 3232.1153 |
| Host | 1200 | 848.7392 | 351.2608 |
| Engines | 3600 | 1191.8441 | 2408.1559 |
| Members | 9000 | 541.0059 | 8458.9941 |

The planning ledger charges each label once. The 158 checkpoint
labels (9856.4964 s), 60 diagnostic labels (23.3511 s) and Q2
(96.4082 s) give 219 labels, 9976.2557 of 28800 s, 18823.7443 s left.
Reserving the full diagnostic overlap leaves at least 1042.8723 s for
oracle, 327.9097 s for host and 153.9366 s for eval. No reset or
release of held work follows from these balances.

The checkpoint already includes 21 exceptions costing 1920.8572 s.
Five completed diagnostics exited 1 (12.0787 s). Sixteen interruptions
(1908.7785 s) include the three oracle probes, two host memory stops
and three incomplete monitor/0 trace audits. Automatic approval review
rejected the earlier `p18-o181` request for 181..270 before launch.
It has no receipt and remains refused.

Two subsequent trace audits cost 2.6869 s (monitor stop, child 0,
no credit) and 3.7613 s (completed, child 0). Both are outside the
named columns. The final total is 221 labels, 9982.7039 of 28800 s,
18817.2961 s left.

## S20 local closeout

The [README](../README.md) and [agent instructions](../AGENTS.md) cover
local authoring, replay and the boundary between free and hosted use.
The three [candidate milestones](PLAN.md#candidate-milestones) are proposals.
The following focused results close S20 locally.

- **Offline demo.** The [fixture](DEMO.md) combined two existing signed
  replay fixtures with four deterministic public test signatures from
  `build/cryptotool demo-fixtures` (the second intent and height-4 fill
  statement). At
  height 2 the guest and the clear-input T3 simulation accepted 3 and
  rejected 2. The second intent expired at 3. The old threshold still
  applied at 3. At 4 the same statement failed with two signatures and
  passed with three. T1 replay and the guest fold agreed on all 2,311 words
  of the next `Params`. All four laws passed. The false floor and all eight
  fixture mutations were rejected.
- **Authoring.** A fresh `make -j 1 check-authoring` checked five Skill
  snippets and nine reference replies. The CLI, modern stdio and legacy
  stdio each gave the expected results on ten source inputs and nine
  formatted inputs. All 66 reference hashes matched. Two complete runs
  took 140.5081 s and 466.7212 s. Seven earlier failed invocations included
  13 worker expiries. Their cause remains unknown. Keep the 30 s worker
  deadline and 32 s client check wait. A timeout earns no proof credit.
- **Usage.** The [reader](USAGE.md) passed 24 existing and three new C
  cases on synthetic data. A closed output pipe now produces exit 1,
  including when the test parent ignores and blocks `SIGPIPE`. The child
  resets and unblocks it before executing the reader. Ready, argument
  error and unresolved results retain exits 0, 2 and 3. The nine-event
  report was byte-identical.

The [open checks](STATUS.md#open-checks) still require separate evidence
for D-12, OI-21 and the six trusted token counts. No full gate, campaign
or release is claimed.
