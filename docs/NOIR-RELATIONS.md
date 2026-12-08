# T2 Noir relations

barter-lang exports its T2 zero-knowledge relations as one Noir library module
over the BN254 scalar field with circomlib Poseidon (width 3, 8 full rounds and
57 partial rounds). The export follows the gavel-lang pattern (Q-S12-1 (a) to
Q-S12-8 (a)): `langc` writes one file to stdout, creates no directories, and
uses zero external Noir git dependencies.

The emitter is a pure addition (Q-S12-2 (a)): it does not change
`domain/domain.lang`, `t1.wasm`, the replay goldens, or the host rows. The
guest verifies the `share` relation: `shareVk` in `domain/domain.lang` is the
real key of `r_share` at the fixed TFHE profile, and `zkShare` binds the
public inputs `[it, d]` of each share proof. `itStmt` is equal to `itMsg`
until the layout change of OI-28 (OI-14, OI-24, OI-27, OI-28).

## Emitter: `langc [--kit] noir PROG`

`langc [--kit] noir PROG` checks `PROG` in guest mode (or kit mode with
`--kit`) and writes one Noir library module (`lib.nr`) to stdout. It does not
lower `PROG`.

Exit status:

- `0`: the Noir library text is written to stdout and stderr is empty.
- `1`: the checker refused `PROG`, or the exporter refused `PROG` with
  `REFUSE_NOIR`. Stdout is empty and the diagnostic prints on stderr. All
  refusal checks run before the first output byte.
- `2`: usage error, unreadable input file, out of memory, or a stdout write or
  flush failure (`IO`, `"cannot write the Noir text"`).

Emitted text order (`src/front/noir.{h,c}`, `src/front/poseidon_nr.h`):

1. Fixed header: message tags (`TAG_INTENT = 3` matching guest `msIntent`, and
   T2 tags 5 to 14: `TAG_STMT`, `TAG_CROSS`, `TAG_ELIG`, `TAG_SECRET`,
   `TAG_LEAF`, `TAG_NODE`, `TAG_HANDLE`, `TAG_SHARE`, `TAG_KEY`, `TAG_CT`),
   `DEPTH = 8`, and the `r_share` test defaults (`LWE_N = 8`,
   `LWE_Q = 4294967296`, `LWE_B = 1024`).
2. Circomlib Poseidon constants between `// @PSCONST@ begin` and
   `// @PSCONST@ end`, matching `build/poseidongen nr` byte for byte.
3. Generated `Params` globals: for each closed program definition of family
   `Params` in definition order, `pub global N_<P>: u32` (member count),
   `pub global T_<P>: u32` (`prT`), and `pub global Q_<P>: u32` (`prQuorum`).
   Non-closed `Params` definitions are skipped. `<P>` maps `a`..`z` to `A`..`Z`,
   keeps `A`..`Z`, `0`..`9`, `_`, and maps any other byte to `_`.
4. Fixed helper functions and the four relations.

Refusals (`REFUSE_NOIR`):

- Name clash: two closed `Params` definitions map to the same Noir name. The
  diagnostic names the later definition (`"its Noir name is the Noir name of
  the Params def '%s'"`).
- Range guard: a `Params` count above the `u32` maximum (`REFUSE_NOIR`).

## Gate compare rows

Per Q-S12-8 (a), `test/gate.sh` checks bytes only and runs neither `nargo` nor
`bb`. The Noir gate block checks:

| Gate row | Check |
|---|---|
| `poseidon_nr table: 223 lines, same as src/front/poseidon_nr.h` | `build/poseidongen nrh` equals `src/front/poseidon_nr.h` |
| `noir rows: 2 checked` | `langc noir test/noir/{gov,none}.lang` equals `test/noir/{gov,none}.nr` |
| `noir refusals: 1 checked` | `test/noir/refuse/clash.lang` exits 1 with empty stdout and `langc: REFUSE_NOIR: ` |
| `noir package: 1 checked` | `noir/barter/src/lib.nr` equals `langc noir test/noir/gov.lang` |
| `noir constants: 1 checked` | the emitted `// @PSCONST@` block equals `build/poseidongen nr` |
| `noir io: 1 checked` | closed stdout exits 2 with `langc: IO: ` |
| `noir kat: 8 checked` | `build/cryptotool noirkat DIR` equals `Prover.toml` and `src/kat.nr` of the 4 packages |
| `noir guest parity: 4 checked` | `langc --kit eval test/noir/kat.lang` on `katMsg`, `katCrossYes`, `katCrossNo` and `katShareIt` equals `build/cryptotool noirguest` |

The usage block also checks that `langc noir` with no program exits 2.

## The `barter` library and the four relations

`r_intent`, `r_cross`, and `r_elig` each have one public input `d: pub Field`
(Q-S12-3 (a)): the statement word folded into a single BN254 scalar field
element. The `public_inputs` file is 32 bytes (big-endian), and the
verification key header count is 9 (`8 + 1`), matching the H1 single-word
form. `r_share` has two public inputs `[it, d]`: the intent statement word
`it` and the share statement word `d`. Its `public_inputs` file is 64 bytes,
and its verification key header count is 10 (`8 + 2`). Sealed amounts enter
as blinded Poseidon commitments `cm(v, rho) = hash2(v, rho)` folded into `d`.

Shared helpers in `noir/barter/src/lib.nr`:

- `hash2(a, b)`: circomlib Poseidon over BN254 `Fr`, `perm([0, a, b])[0]`.
- `ms_word(t, x, y)`: `hash2(t, hash2(x, y))`, matching guest `msWord`.
- `ms_intent(nf, tin, tout, so, ws, wlp, dl)`: tagged intent message hash
  (`TAG_INTENT = 3`), matching guest `msIntent`.
- `cm(v, rho)`: blinded commitment `hash2(v, rho)` of a sealed amount.
- `stmt(msg, cm_a, cm_m)`: `ms_word(TAG_STMT, msg, hash2(cm_a, cm_m))`.
- `merkle_root(leaf, path, bits)`: depth-8 binary Merkle root (`TAG_NODE`),
  asserting each direction bit satisfies `b * (1 - b) == 0`.
- `pack3(w0, w1, w2)`: packs 3 `u64` words into one field element,
  `w0 + w1 * 2^64 + w2 * 2^128`. The `u64` type of each word is its range
  check, so `pack3` adds no range check.
- `chain1<let N: u32>(t, xs)`: packed Poseidon hash chain of `N` `u64` words.
  The start value is `hash2(t, N as Field)`, so it binds the tag and the
  length. Each group of 3 words is one `pack3` value and one `hash2` step
  (one permutation). When `N % 3 != 0`, the last group has zero in the
  missing words.

Relations:

1. `r_intent(d, nf, tin, tout, so, ws, wlp, dl, a, rho_a, m, rho_m)`
   (Q-S12-4 (a)): proves `a >= 1`, `m <= so`, and that
   `stmt(ms_intent(...), cm(a, rho_a), cm(m, rho_m)) == d`. Ownership is
   knowledge of the openings `(a, rho_a)` and `(m, rho_m)`; owner signature
   verification remains Schnorr in `domain/domain.lang`.
2. `r_cross(d, nf, tin, tout, so, ws, wlp, dl, cm_a, m, rho_m, o, rho_o, h, bit)`:
   proves `bit * (1 - bit) == 0`, clamps `h` to `[ws, ws + wlp + 1]`, checks
   the cross-multiplied decay inequality
   `wl * so + hc * m + s * so <= wl * o + hc * so + s * m` (in `u128`, with no
   subtraction and no division) equals `bit == 1`, and proves `d` folds the
   intent statement `st`, `cm(o, rho_o)`, `h`, and `bit` under `TAG_CROSS`.
3. `r_elig(d, root, hu, sm, rho, key_id, path, bits)` (Q-S12-5 (a)): forms
   `c_u = ms_word(TAG_SECRET, rho, 0)` and `leaf = ms_word(TAG_LEAF, key_id,
   c_u)`, checks `merkle_root(leaf, path, bits) == root`, checks the per-member
   per-statement handle `ms_word(TAG_HANDLE, rho, sm) == hu`, and proves `d`
   folds `(root, hu, sm)` under `TAG_ELIG`.
4. `r_share<let N: u32>(q, bnd, it, idx, d, a, b, s, e, k, dsh)`
   (Q-S12-6 (a), ported from gavel-lang): proves LWE partial decryption
   `dsh = <a, s> + e mod q` with `|e| <= bnd` and wrap count plus one `k`.
   Checks `N <= 65536`, `2 <= q <= 2^64`, `bnd < q`, word bounds `< q` on `a`,
   `s`, `b`, and `dsh`, centered noise `eb = e + bnd` (max 65 bits and
   `eb <= 2 * bnd`), `k` max 144 bits, `acc + e + q == dsh + k * q`, and
   statement fold `d` over `it`, `idx`, `key_cm = chain1(TAG_KEY, s)`,
   `ct_cm = ms_word(TAG_CT, chain1(TAG_CT, a), b)`, and `dsh` under
   `TAG_SHARE`. The key share `s` is `N` words mod `q` (not bits). The
   `share` package makes `it` and `d` public, in this order.

## Package layout

```text
noir/
  make.sh
  barter/
    Nargo.toml           # library package, zero external dependencies
    src/lib.nr           # generated by `langc noir test/noir/gov.lang`
  intent/                # bin package calling barter::r_intent (6 tests)
  cross/                 # bin package calling barter::r_cross (10 tests)
  elig/                  # bin package calling barter::r_elig (7 tests)
  share/                 # bin package calling barter::r_share (20 tests)
```

Each binary package has:

- `Nargo.toml`: local path dependency `barter = { path = "../barter" }` only.
- `src/main.nr`: hand-written entry point `fn main(d: pub Field, ...)`
  (`fn main(it: pub Field, d: pub Field, ...)` in `share`) and
  `#[test]` / `#[test(should_fail)]` rows (43 tests total across the 4
  packages). The `share` tests use a small profile (`N = 8`, `q = 2^32`,
  `bnd = 2^10`) through the test helper `t8`, and 4 of them test `pack3` and
  `chain1` directly.
- `Prover.toml` and `src/kat.nr`: generated by `build/cryptotool noirkat` and
  compared byte for byte in `test/gate.sh`.

Compiled build products in `noir/*/target/` are ignored by `.gitignore`.

## Offline runner: `noir/make.sh`

`noir/make.sh` runs the pinned Noir and Barretenberg tools on `intent`,
`cross`, `elig`, and `share`:

```sh
sh noir/make.sh test
sh noir/make.sh info
sh noir/make.sh prove OUT
sh noir/make.sh lists OUT
```

- `test`: runs `nargo test --program-dir noir/P --test-threads 2 --deny-warnings`
  for each package. A compiler warning fails the run.
- `info`: runs `nargo info --program-dir noir/P` for each package.
- `prove OUT`: compiles and executes each package with its `Prover.toml`, then
  runs `bb prove -b noir/P/target/P.json -w noir/P/target/P.gz -o OUT/P -t evm --write_vk --verify`.
- `lists OUT`: prints the 3 Word lists `shareVk`, `sharePubA`, and
  `sharePrfA` from `OUT/share/vk`, `OUT/share/public_inputs`, and
  `OUT/share/proof`. It does not run `nargo` or `bb` and makes no version
  check. It exits 1 with a `make.sh:` message when a file is missing, is
  empty, or has a length that is not a multiple of 32 bytes.

Any other argument form exits 2 with the usage line
`usage: sh noir/make.sh test|info|prove OUT|lists OUT`.

Environment variables:

- `NARGO`: path to `nargo` (default `nargo`). Pinned to `nargo 1.0.0`; a
  different version exits 1.
- `BB`: path to `bb` (default `bb`). Pinned to `bb 6.0.0` for `prove`; a
  different version exits 1.
- `CRS`: optional local CRS directory. When `CRS` is non-empty, `make.sh` adds
  `-c "$CRS"` to `bb prove` so `bb` reads the local CRS with no network
  download.

`prove` writes `OUT/P/proof`, `OUT/P/vk`, `OUT/P/vk_hash`, and
`OUT/P/public_inputs`. These generated artifacts are not checked into the
repository. A new `prove` run can produce different `proof` bytes because zero
knowledge uses fresh randomness; `vk` and `public_inputs` stay fixed. The
checked-in `shareVk`, `sharePubA`, and `sharePrfA` lists come from one proof
of record (see the profile section).

## Fixed TFHE profile of `r_share`

`r_share` is generic over `N`, `q`, and `bnd`. The checked-in `noir/share`
package uses one fixed TFHE profile (OI-14, OI-24):

- `LWE_N = 918`, `LWE_Q = 2^64`, and `LWE_B = 2^46` (globals in
  `noir/barter/src/lib.nr`).
- The committee cap is 1024 members.
- Key generation is external to this repository.

Key shares are words mod `q`. Thus the 3-word packing (`pack3`) and the
one-permutation chain step (`chain1`) apply to the key chain and to the
ciphertext chain. The second packing lever (248 bits of a binary key share
in one field element) is not applicable, because the shares are not bits.

Measured with `nargo 1.0.0` and `bb 6.0.0`:

- `intent` 13944 gates (`n = 14`), `cross` 19677 gates (`n = 15`), and `elig`
  24094 gates (`n = 15`). These 3 relations do not use the hash chain.
- `share` at `N = 918`: 210016 ACIR opcodes, 8 Brillig opcodes, 624 Poseidon
  permutations, `circuit_size = 615790`, and `n = 20` (`2^20 = 1048576`).
  `n = 20` is in the `shN <= 22` bound of the guest verifier entries.
- `nargo info` on `noir/share` has a peak of 1887.0 MiB of physical memory.
- A ladder at `N = 18, 66, 129, 258` gives `circuit_size` 24040, 55600,
  97022, and 181840. The linear fit from `N = 18` and `N = 258` is
  `ACIR = 225.333 N + 3160` and `circuit_size = 657.5 N + 12205`. The fit
  gives the measured `N = 918` values exactly.

The proof of record of `share` is one offline run (network denied, local
CRS): `nargo compile`, `nargo execute`, and
`bb prove -t evm --write_vk --verify` give `verified=1/1`, and an independent
`bb verify` accepts the proof. The peak of the run is 1071.7 MiB of physical
memory.

| File | Bytes | Words | sha256 |
|---|---:|---:|---|
| `vk` | 1888 | 472 | `29af5b783085edca197c2cda110eb4f5ab882f8d8c9207e70a18499d812f335c` |
| `public_inputs` | 64 | 16 | `943a459b3d80a32985c5d19c6aade391edbb19ad8de84d814946e2e1b5ee42e7` |
| `proof` | 10304 | 2576 | `adac7dbce8e84ea3cea21e7d38125e71f0b0a82a890a4e9cd99322632270b905` |

The `vk` header is `[20, 10, 5]`. The `proof` length is `384 * 20 + 2624`
bytes. `public_inputs` is `it` then `d`, where `it` is the statement word of
`intentA` in `examples/spend.lang`. `sh noir/make.sh lists OUT` on these 3
files prints 67045 bytes of text. This text is the same, byte for byte, as
the `shareVk` list in `domain/domain.lang` and the `sharePubA` and
`sharePrfA` lists in `examples/spend.lang`.

The `share` package tests kill 6 offline mutants of the packed form on a
scratch copy:

1. Swap of the `s` groups 0 and 1 in `r_share`.
2. No tail hash in `chain1` when `N % 3 != 0`.
3. Tag `0` in the start value of `chain1` (`hash2(0, N)`).
4. Noise bound `2 * bnd + 1` in `r_share`.
5. Length `0` in the start value of `chain1` (`hash2(t, 0)`).
6. Swapped `w1` and `w2` weights in `pack3`.

Full gate counts, prove hashes, and mutant kill tables are in
`docs/VALIDATION.md`.

## Limits

- `test/gate.sh` does not run `nargo` or `bb`. Noir compilation, tests, and
  proofs run offline through `noir/make.sh`.
- The decoy field (`itDecoy`) is in no relation (OI-6).
- `domain/domain.lang` has no public form yet for sealed-amount commitments or
  the `r_elig` member tree (OI-27). Thus the guest cannot compute the
  `r_intent` statement word, and `itStmt` is equal to `itMsg` until the
  layout change of OI-28.
- The guest binds the public inputs. `zkCheck n vk pub prf d` accepts only
  when `pub` is the one field element `d`. `zkShare n vk pub prf it` accepts
  only when `pub` is `[it, d]`, and its result is `d`. `settleShare` calls
  `zkShare` with the real `shareVk` and `itStmt i`.
- `assert(N <= 65536)` in `r_share` is not exercised by the test suite (no test
  runs at `N = 65537`; known gavel-lang NOT TESTABLE survivor), and the `u32`
  upper-bound refusal in `langc noir` cannot be reached from unary `Params`
  values in source.
- The unpacked form of `r_share` (one hash step for each word) exceeded 4 GiB
  of memory in a direct `N = 918` compile with `nargo 1.0.0`. The packed form
  compiles below this limit (see the profile section).
