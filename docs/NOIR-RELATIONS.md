# T2 Noir relations

barter-lang exports its T2 zero-knowledge relations as one Noir library module
over the BN254 scalar field with circomlib Poseidon (width 3, 8 full rounds and
57 partial rounds). The export follows the gavel-lang pattern (Q-S12-1 (a) to
Q-S12-8 (a)): `langc` writes one file to stdout, creates no directories, and
uses zero external Noir git dependencies.

S12 is a pure addition (Q-S12-2 (a)). `domain/domain.lang` code, `t1.wasm`, the
replay goldens, and the host rows do not change. `shareVk` stays the stand-in
FA key, `itStmt` stays `itMsg`, and `shPub` stays unbound until S13 fixes the
TFHE parameters and performs the guest bind (OI-14, OI-24, OI-27).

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
| `noir guest parity: 3 checked` | `langc --kit eval test/noir/kat.lang` on `katMsg`, `katCrossYes` and `katCrossNo` equals `build/cryptotool noirguest` |

The usage block also checks that `langc noir` with no program exits 2.

## The `barter` library and the four relations

Each relation has one public input `d: pub Field` (Q-S12-3 (a)): the statement
word folded into a single BN254 scalar field element. The `public_inputs` file
is 32 bytes (big-endian), and the verification key header count is 9 (`8 + 1`),
matching the H1 single-word form. Sealed amounts enter as blinded Poseidon
commitments `cm(v, rho) = hash2(v, rho)` folded into `d`.

Shared helpers in `noir/barter/src/lib.nr`:

- `hash2(a, b)`: circomlib Poseidon over BN254 `Fr`, `perm([0, a, b])[0]`.
- `ms_word(t, x, y)`: `hash2(t, hash2(x, y))`, matching guest `msWord`.
- `ms_intent(nf, tin, tout, so, ws, wlp, dl)`: tagged intent message hash
  (`TAG_INTENT = 3`), matching guest `msIntent`.
- `cm(v, rho)`: blinded commitment `hash2(v, rho)` of a sealed amount.
- `stmt(msg, cm_a, cm_m)`: `ms_word(TAG_STMT, msg, hash2(cm_a, cm_m))`.
- `merkle_root(leaf, path, bits)`: depth-8 binary Merkle root (`TAG_NODE`),
  asserting each direction bit satisfies `b * (1 - b) == 0`.
- `chain<let N: u32>(t, xs)`: tagged Poseidon hash chain of `N` `u64` words
  starting from `0`.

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
   statement fold `d` over `it`, `idx`, `key_cm = chain(TAG_KEY, s)`,
   `ct_cm = ms_word(TAG_CT, chain(TAG_CT, a), b)`, and `dsh` under `TAG_SHARE`.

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
  share/                 # bin package calling barter::r_share (16 tests)
```

Each binary package has:

- `Nargo.toml`: local path dependency `barter = { path = "../barter" }` only.
- `src/main.nr`: hand-written entry point `fn main(d: pub Field, ...)` and
  `#[test]` / `#[test(should_fail)]` rows (39 tests total across the 4
  packages).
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
```

- `test`: runs `nargo test --program-dir noir/P --test-threads 2 --deny-warnings`
  for each package. A compiler warning fails the run.
- `info`: runs `nargo info --program-dir noir/P` for each package.
- `prove OUT`: compiles and executes each package with its `Prover.toml`, then
  runs `bb prove -b noir/P/target/P.json -w noir/P/target/P.gz -o OUT/P -t evm --write_vk --verify`.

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
knowledge uses fresh randomness; `vk` and `public_inputs` stay fixed.

## Test profile vs candidate TFHE profile

`r_share` is generic over `N`, `q`, and `bnd`. S12 fixes no TFHE parameters
(OI-14).

- **Test profile** (`LWE_N = 8`, `LWE_Q = 2^32`, `LWE_B = 2^10`): used by the
  checked-in `noir/share` package. Measured with `nargo 1.0.0` and `bb 6.0.0`:
  `intent` 13944 gates (`n = 14`), `cross` 19677 gates (`n = 15`), `elig` 24094
  gates (`n = 15`), and `share` 42104 gates (`n = 16`). All four packages prove
  and verify in `bb prove -t evm --write_vk --verify`.
- **Candidate TFHE profile** (`N = 918`, `q = 2^64`, `bnd = 2^46`, OI-24):
  measured in an external scratch copy across the ladder `N = 16, 64, 128, 256`
  (`circuit_size` 72004, 251404, 490604, 969004). The exact linear fit from
  `N = 16` and `N = 64` is `ACIR = 1272 N + 3160` and
  `circuit_size = 3737.5 N + 12204` (zero residual at `N = 128` and `256`).
  Direct compilation at `N = 918` exceeds 4 GiB of memory with `nargo 1.0.0`,
  so the fit is the S12 measure and no direct `N = 918` compile or prove run is
  performed. Extrapolated at `N = 918`: `ACIR = 1170856`, `Brillig = 8`,
  `circuit_size = 3443229`, `n = 22` (`2^22 = 4194304`, about 18 percent
  headroom inside the `L = 22` limit).

Two packing levers are recorded for S13 to cut `r_share` gates further:

1. Pack 3 words of 64 bits into one BN254 field element (about one-third of the
   hash-chain steps).
2. For a binary key share, pack 248 bits into one field element (reduces the
   key chain from 918 steps to 4).

Full gate counts, prove hashes, and mutant kill tables are in
`docs/VALIDATION.md`.

## Limits

- `test/gate.sh` does not run `nargo` or `bb`. Noir compilation, tests, and
  proofs run offline through `noir/make.sh`.
- The decoy field (`itDecoy`) is in no relation (OI-6).
- `domain/domain.lang` has no public form yet for sealed-amount commitments or
  the `r_elig` member tree, and `zkCheck` / `zkShare` do not yet bind their `d`
  argument to `pub` (OI-27).
- `shareVk` remains the stand-in FA key and `shPub` remains unbound until S13
  fixes TFHE parameters (OI-14, OI-24).
- `assert(N <= 65536)` in `r_share` is not exercised by the test suite (no test
  runs at `N = 65537`; known gavel-lang NOT TESTABLE survivor), and the `u32`
  upper-bound refusal in `langc noir` cannot be reached from unary `Params`
  values in source.
- Compiling `r_share` at `N = 918` with `nargo 1.0.0` exceeds 4 GiB of memory.
