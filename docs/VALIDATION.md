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
