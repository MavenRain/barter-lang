# WRK party program

The T4 party program evaluates the Bristol `cross` circuit and attests to
its output. A party runs a sequence of stateless guest calls. Its host
keeps the wire records, delivers messages and schedules the next batch.
The [test host](host/README.md#wrk-test-host) plays all parties in one
process and compares every wire with a clear evaluation.

## Modules and trust

S14b4 uses Plan B (Q-S14b4-1 (a)). `domain/domain.lang` supplies the kit
definitions. Each module exposes only the entries in its wrapper.

| Module | Responsibility |
|---|---|
| `domain/wrk.lang` -> `build/wrk.wasm` | 30 existing entries for the wide ABI, primitives, OT, preprocessing and authenticated opens |
| `domain/wrkon.lang` -> `build/wrkon.wasm` | 14 party steps and the separate settlement entry `settleT4` |
| `domain/t1.lang` -> `build/t1.wasm` | Existing T1 ABI and settlement path, byte-identical |

`build/wrktool` links libc and the `barterd` Wasm interpreter. It parses
the circuit, packs values, routes segments, stores both modules' results
and runs clear checks. It has every secret and uses reproducible seeds.
This tests interoperability and aborts. It provides no party isolation,
private channels, fresh entropy or guaranteed output. [Member mode](#member-mode-s14c)
adds transport and OS seeds. Persistent T4 replay remains open (OI-30),
as do the amendment tally and its attestation (OI-26, OI-29).

The design assumes independent secret seeds, private authenticated
links, consistent broadcasts and at least one honest member for
security with abort. A real run must protect state, use fresh randomness
and prevent reuse of OT, triples, masks and signing material across
incompatible contexts. The tests do not prove the assumptions, including
correlation robustness of the garbling PRF, or provide side-channel
protection. A member can halt the protocol (OI-12).

## Call and message layout

Party indices start at zero with `2 <= n <= 4` and `me < n`. The host
clears Wasm memory before each call. A `Word` uses the low 32 bits of
an eight-byte slot. In the 14 `Seed -> WkBuf -> Verdict WkBuf` entries,
the seed occupies bytes 192..255. At byte 256 the input holds a count
and up to 65536 words. A success (status 0) writes the count at byte 0
and a counted result at byte 524552. The ABI reserves 65537 wide slots,
so the call reader requests `wide:524552:65536`. A guest rejection
(status 2) returns a reason at byte 0. Distinguish it from a malformed
ABI input (status 1) or an interpreter trap.

Some calls return records directly. A routed result starts with a
segment count, then all `(destination, slot, word count)` descriptors,
then the payloads in descriptor order. A destination is a party index,
`0xfffffffe` for local state or `0xffffffff` for all parties. The host
accepts 1 to 64 segments. It handles the empty `[0]` result of
`wkGbZs` for party n - 1 separately. Direct returns such as wire
records have no descriptor.
The wrappers [wrk](../domain/wrk.lang) and [wrkon](../domain/wrkon.lang)
give the exact word lists.

| Slot | Producer | Payload |
|---:|---|---|
| 1 and 2 | `wkCotR1` | Send U to the peer and retain T locally. |
| 3 and 4 | `wkCotS1` | Send CH to the peer and retain Q locally. |
| 5 | `wkCotR2` | Send CK to the peer. |
| 6 and 7 | Commitment steps | Broadcast CM and retain OP locally. |
| 8 | `wkTnOpenOut` | Opening data OB for each recipient |
| 9 to 11 | `wkTriD`, `wkTriW` | D goes to the peer. UB and WB stay local. |
| 12 | `wkGbZs` | Eight-word pair seed ZS from the lower index to the higher one |
| 13 | `wkGbMask` | Broadcast the masked garbling share GS |
| 14 | `wkGbJoin` | Broadcast GC, the XOR of all shares for this chunk |
| 15 | `wkOnIn` | Broadcast ON, a four-word active key per input wire |
| 16 | `wkAttSign` | Broadcast ATT, a 24-word member signature |

An authenticated record (`AREC`) contains a bit and, for each peer in
ascending order, a four-word MAC and a four-word key. For local party
`p` the pair for `q` is `mac[p][q]` and `key[q][p]`. The invariant is
`mac[p][q] = key[p][q] XOR bit[p] * R_q`, with party offset
`R_q = cotRDel(seed_q)`. A wire record (`WREC`) appends the party's
four-word zero key. Across 2, 3 and 4 parties the two record sizes are
9/13, 17/21 and 25/29 words respectively.

### Randomness and separation

`sdExpand seed tag counter` produces a ChaCha20 block with nonce
`(tag, 0, 0)`. The test host derives its session value with `gen_seed(1)`
and party seeds with `gen_seed(10 * (p + 1))`. For a fixed n the directed
pair code `pc = p*n + q` assigns base OT indices `128*pc .. 128*pc+127`.
The two halves start at offsets 0 and 64. The offset stream RDEL uses
tag `0x5244454c`, block zero.

| New stream | Tag | Counter and use |
|---|---|---|
| WK | `0x574b0000` | Base-wire index divided by four, four zero keys per block |
| ZS | `0x5a530000 OR (pc << 8)` | Block zero, low eight words, p < q |
| ZX | `0x5a580000` | Absolute 16-word block offset under the pair seed |
| ATSK | `0x4154534b` | Block zero, low eight words for the member scalar |

These tag families are disjoint from the earlier base OT, COT, TinyOT,
commitment, challenge and triple streams. Separation depends on the
assigned ranges, seed roles and counters. Tags alone cannot prevent a
host from repeating a call with the same state.

## From OT to garbled tables

1. `wkBotRecv1`, `wkBotSend` and `wkBotRecv2` implement BDDMN17
   `Pi_OT` over FIPS 203 ML-KEM-768 K-PKE. OOS17 active binary COT uses
   128 base OTs per directed pair. `wkCot*` and `wkTnRand` expand the
   columns, transpose bits and check the correlation. With L = 4096
   and s = 40 each batch supplies 4056 data rows.
2. HSS17 Multi-Party TinyOT uses commitments, common coins and checks
   of the authenticated bits. `wkTriD`, `wkTriW` and `wkTriZ` form raw
   triples. For m AND gates, start with `B*B*m + c` raw triples.
   Cut-and-choose, sacrifice and combination (`wkBkDE`, `wkBkF`,
   `wkBkComb`) leave one triple per AND. Inputs and AND outputs each
   get a fresh authenticated mask.
3. `wkGbKeys` creates zero keys for these base wires, in multiples of
   four up to 4096 per call. `wkGbLin` derives the other wire records
   by linear level. XOR combines both records. For INV, party 0 flips
   its mask share, the others XOR their key for party 0 with their own
   offset and the zero key stays unchanged. The unused second record
   must be zero.
4. For an AND with input masks `lu, lv`, output mask `lw` and triple
   `[x], [y], [z]`, `wkGbMulDE` forms `[d] = [lu] XOR [x]` and
   `[e] = [lv] XOR [y]`. Brackets denote authenticated values.
   `wkTnOpenOut` and `wkTnOpenChk` open and check d and e in `wrk.wasm`.
   The host pads the last opening to a multiple of 32 bits.
   `wkGbMulZ` returns `[t] = [z] XOR d[y] XOR e[x] XOR de XOR [lw]`.
5. `wkGbRows` emits 16*n words per AND in destination order j, then
   selector order 00, 01, 10, 11. For local party p, `S_j(v)` is its
   MAC for j when j differs from p. For j = p it is `bit(v) * R_p`
   XOR all its peer keys for v. Each four-word share is

   ```text
   wkHash(k_u[a], k_v[b], g, j) XOR S_j(t) XOR a*S_j(lv) XOR b*S_j(lu)
       XOR [j == p] * (a*b*R_p XOR k0_w)
   ```

   Here `k_v[b] = k0_v XOR b*R_p`. The two-key PRF takes the first four
   words of ChaCha20 keyed by the two ordered keys with gate counter g
   and nonce `(j, 0, 0)`.
6. `wkGbZs` distributes the pair seeds. `wkGbMask` XORs the pair streams
   into each party's share. Every party runs `wkGbJoin`. Each pair mask
   occurs twice and cancels. The host compares all joined tables.
   Mask calls allow 1024 blocks and join allows up to 16384 words per share
   subject to `2 + n * nw <= 65536` (at most 16368 words per share at n = 4).
   The host uses at most 1024 blocks for n = 2 or 3 and 512 for n = 4
   so the two header words and all n shares fit one input.

## Evaluation and output

The [Bristol export](BRISTOL-CIRCUIT.md) has input widths `A A H H H A`
for `o m wl s hc so`, least significant bit first. The last wire is the
single result. Linear propagation treats inputs and AND outputs as
base wires. Evaluation schedules all gates by dependency level. A call
cannot read another result in the same batch. The host caps linear,
multiplication, row and evaluation batches at 512 gates.

| Profile | pf | Inputs | Gates | Wires | AND | B = c | Linear levels / batches | All levels / batches |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1/1 | 0 | 6 | 29 | 35 | 15 | 9 | 3 / 3 | 12 / 12 |
| 4/3 | 1 | 21 | 425 | 446 | 159 | 6 | 10 / 10 | 31 / 31 |
| 64/32 | 2 | 288 | 73535 | 73823 | 24676 | 4 | 128 / 160 | 356 / 379 |

For private o and m, each party contributes its input share XOR its
mask share. XOR of the contributions gives the masked bit `Lambda`.
The test assigns the entire input to party 0 and zero to the others.
This path uses no private `Pi_Open^i`. For public wl, s, hc and so, the
guest checks an authenticated opening of the mask before the host XORs
in the public bit. `wkOnIn` broadcasts `k0 XOR Lambda*R`.

Each party runs `wkOnEval` on the same mixed batches. XOR combines the
two masked bits and key vectors. INV copies them because the mask
already carries the flip. AND selects the row indexed by the two
masked inputs. For each j, XOR that row with the hashes of all parties'
active input keys at (g, j). The local result must equal the zero key
or that key XOR the party offset. Otherwise the batch rejects. The host
checks agreement and counts wrong keys and masked bits on every wire.
After an authenticated output-mask opening, one `wkOnOut` call returns
`rho_out = lambda_out XOR Lambda_out`.

## Circuit digest and member signatures

The digest binds file order, independent of evaluation order. The
initial Keccak-256 input is nine little-endian 32-bit words for gate
count, wire count, six widths and output width. The driver uses a
precomputed initial digest selected by the two counts. It runs one
`wkCdStep` chain for the whole simulation, in chunks of 8192 gates
with a shorter last chunk. Each step hashes the following words.

```text
previous_digest[8]  flags  count  (op  a  b  out) * count
```

`flags` is in 0..3: bit 0 (`first`) is 1 only on the first chunk and is
absorbed into Keccak-256 as 0 or 1; bit 1 (`fin`) is 1 on the last chunk
so the guest returns the digest reduced modulo BN254 Fr via `kcModR`
(keeping the host free of field arithmetic). XOR, INV and AND use 0, 1
and 2. INV requires `b = 0` (nonzero `b` rejects with `badShare`). The
output index is the input count plus the zero-based gate index. The
independent C oracle checks the preset digests. An override via `--circ`
does not recompute the initial header hash and must match the preset gate
and wire counts.

`wkAttKey` takes an empty buffer. It reduces the ATSK words to a
nonzero scalar sk and returns `sk * G1` in 16 Montgomery words.
`wkAttSign` takes 51 words, in order
`stmt[8] cd[8] pub[8] bit r[8] solver[16] qtOut[2]`. It rejects any
non-canonical `Fe >= r`, any off-curve or infinity `solver`, or a
nonzero `qtOut` when `bit = 0`. Writing H for `poseidon2C`, the signed
data are

```text
stmt  = itStmt i
pub   = wl + s * 2^32 + hc * 2^64 + so * 2^96
oBind = open Amount (qtOut q) when bit = 1, else 0
qBind = H(msKey (keyPt (qtSolver q)), oBind)
d     = H(H(H(H(stmt, cd), pub), qBind), bit)
r     = smMsg (smFill (itNf i) h)
m     = msOutput r d
```

The Schnorr nonce is Keccak-256 of the two big-endian 32-byte values
sk and m, reduced modulo Fr. The guest rejects a zero nonce or key.
It emits `R.x, R.y, s` in slot 16. The simulation uses the statement and
round of a fixed settlement fixture. Calling the signer alone does
not establish that its caller evaluated the circuit correctly.

## T4 settlement

`settleT4` takes the eight T1 inputs (parameters, book, intent, quote,
certificate, height, statement and share), then pf, the result bit and
member signatures. It keeps the threshold, price and share-size checks,
then checks reuse, expiry, pair, owner signature, statement equality,
threshold certificate and `zkShare`. The new path reaches `settle4Att`
in place of the clear floor check. The original `settle` and `govAmend`
paths are unchanged.

`settle4Att` selects the pinned circuit digest for pf and recomputes
the public values from window length, start, clamped height and start
output. It checks that limbs `fe2..fe7` are zero on all four values,
checks the first three against H bits and the last against A bits,
checks that `qtSolver` is a finite curve point, and binds `qtSolver`
and `oBind` (`open Amount (qtOut q)` when `bit = 1`, checked against A
bits; `0` when `bit = 0`) into `d`. It derives r internally and calls
`mpcAtt (prMembers p) r d sigs`. Every member must sign, independently
of the fill certificate threshold. An invalid profile, width, solver,
bit or attestation (including any quote substitution) gives `badCert`.
A valid zero gives `belowFloor`. A valid one reaches `settleFunds`,
which can still return an unfilled outcome.

The 4/3 and 64/32 tests use the S13b proof fixture from
`test/ir/t1-rows.txt` row 47 and precomputed certificate signatures.
The member keys and output signatures are generated during the run.
The 1/1 test signs but skips settlement (`settle na`). The test does
not generate fresh proofs or establish a new private-input binding.

## Member mode (S14c)

`barterd member` runs one WRK member per process (Q-S1-3 (a)). The N
members (2 to 4) connect over loopback TCP. Direct loopback assumes a
trusted local machine. For external peers an operator must provide a
private, authenticated stream per pair and bind each ingress to the
expected member. The host provides no TLS or peer authentication.
Each member reads its own private input from an
inherited descriptor (`--private-fd`), takes 32 bytes from
`getentropy` once per run as its seed (Q-S1-4 (a)), loads the pinned
`wrk.wasm` and `wrkon.wasm` bytes and executes the schedule above with
the other members. Full grammar, limits and exit classes are in
[the host README](host/README.md#member-mode-s14c).

Before admitting secrets the member disables core dumps. On orderly
exit, including a controlled abort, it wipes its owned buffers and guest
instances before release. SIGKILL can prevent cleanup. The wipe cannot
cover OS paging, copies spilled by the compiler, hostile local inspection
or side channels. Run each member on a trusted host and protect its state
throughout the run.

A member learns its own private input, the public context (the 240-byte
BPC1 file), the result bit and the settlement
outcome. It never prints keys, signatures, the session identifier, file
names or payloads on stdout or stderr. A member reports only the first
decisive local failure and never diagnoses a remote member. The session
identifier (`--session`) is issued fresh by the coordinator for each
attempt. There is no replay cache. Use a new identifier and fresh
state on each attempt. Never retain link traffic.

Mode 0 evaluates and signs (`settle=na`). The `signed=1` result means
local signing and complete receipt. Mode 1 adds `--settle-s13b` with
the pinned `wrkfill.wasm` and checks the fixed public S13b example
at each member (profile `4/3` or `64/32`, quote 3). Keep full size
offline. Neither mode establishes the correctness of private inputs.

Export is a separate local choice, off by default. In mode 1 only,
with `--t4-record-fd R` a member writes the canonical BTR1 record
(`92 + 64*N` words covering the header, result claim, BPC1 context, SHA-256
identifiers of `wrk`, `wrkon` and `wrkfill`, then per member the public
key, fill signature and attestation) after unanimous completion and its
own local verification, and before its success line. The record makes
the statement, solver, quote, profile, digest, session identifier and
ephemeral public keys public. Runs can be correlated. Use a new
session and fresh keys each time. The caller supplies the descriptor
and keeps the file only on exit 0. A late write failure can leave
partial or complete bytes. A member run without the flag (opt-out)
completes the same protocol and writes no record.

`barterd verify-t4` rechecks a record offline. Provide `--record PATH`,
`--public PATH`, `--members PATH` and `--wrkon PATH`. The trusted
inputs are the exact BPC1 file and the
ordered member public keys from the operator's own independent roster.
The reader never derives membership from the record, from saved link
traffic or from a previous record. It compares the `wrkon` bytes with a
build-time reference, rebuilds the settlement image, uses the existing
threshold and n-of-n checks and re-executes the verdict. The fill
signature covers the fixed fill (nullifier 1, height 2). The output
attestation covers a separate statement. Signatures do
not bind the session identifier, the member order or the record
version, so a record alone cannot prove freshness, authenticate its
roster or show that a live run took place.

A member that fails before the final barrier writes no success line,
no stats line and no record. A verified zero (`settle=belowFloor`,
bit 0, guest status 2 and tag 5 on the fixture) is a
success (exit 0), and `verify-t4` reports it as `verify-t4 ok ...
settle=belowFloor`. The single-process driver remains a separate
tool. Governance, the v1 log and replay are unchanged. A public
record never reaches `govStepT1`.

## Validation

- D-5 compares guest evaluation with `test/cryptotool.c`. The 153
  additional comparisons cover garbling (57), online evaluation and
  digest (47), and attestation and settlement (49).
- D-6 checks `test/ir/wrkon-rows.txt` against Node and `barterd`, with
  `langc eval` on differential rows and pinned results on golden rows.
  Every entry has a status-2 case. The suite also checks ABI, IR and
  locals. Malformed record lengths, padding, bits, opcodes, non-canonical
  field inputs, invalid solver points, quote substitution, failed
  openings and invalid active keys are rejection cases.

`wrktool abort` tests six preprocessing failures. `abortonline` corrupts
an opened d (MULD), public mask opening (LAM), active garbled row (GC),
input key (KEY), signature (SIG), completed digest (CD) or output-mask
opening (OUT). Detection can be a guest rejection or a failed host
check. The driver reuses pools only to isolate the injected faults.

The three-party 64/32 run stays outside the gate. On the built-in
`full.txt`, the output bit was 1 and matched clear evaluation. The host
found no key or masked-bit errors, signed and settled a fill, then
exited 0. It used 67,478 calls and 1,346,180,758,614 interpreter steps
in 15,683.66 s.
Peak RSS was 714.9 MiB and peak physical footprint was 692.5 MiB.
See [validation](VALIDATION.md#offline-three-party-6432-run) for stage
counts, artifact checks and test limits. Member mode validation (rows
G01..G12, V01..V03, the opt-out run and the S14c close) is in
[validation](VALIDATION.md#s14c-u6-member-mode-close).
