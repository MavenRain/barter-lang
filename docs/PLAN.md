# barter-lang plan

barter-lang is a Cubical TT language for one job: a private intent swap
off chain, under an off-chain threshold authority that amends itself. An
owner signs an intent with a sealed input amount and a sealed floor. The
floor decays over a window of log heights. A solver gives a sealed quote.
FHE or MPC computes the crossing check on sealed values. A t-of-n
committee certifies the fill into the log, and only the settled fill is
opened. A t-of-n amendment changes the swap parameters, and the amend rule
in force judges the new rule. The checker proves the law facts before any
intent. A host runs one Wasm module, and the module replays the log and
checks the certificates, the proofs and the shares. No program can have a
runtime error.

The design is `design/DESIGN.md`: the role map, the base types, the
operations, the governance layer, the laws, the four C programs and the
request, verbatim. The swap design is `design/intent-swap-design.md`,
verbatim. This file gives the readings of the request, the route, the
slices and the open questions. "design sec N" is section N of
`design/DESIGN.md`. Sections 1.2 to 1.14 list the questions for the
USER, and section 1.1 has the rulings.

Status: S8c DONE (2026-11-14): the fields `Fp2`, `Fp6` and `Fp12`,
BN254 G2, the pairing product check with the native `pairingCheckC` and
its guest specification, the C oracle with the EIP-197 vectors,
`ENTRY_PARAMS_MAX` 512, the arena of 2 GiB, the fuel of 40000000 steps
(S8c2 u4: 4 GiB and 80000000 steps; S8c2 u6: 5 GiB and 160000000 steps),
the checker change of Q-S8c-14 and the run time of the pairing (OI-15)
(sections 4, 10 and 13). Q-S4-1..4, Q-S5-1..10, Q-S6-1..6, Q-S7-1..7,
Q-S8-1..4, Q-S8b-1..8, Q-S8b2-1..7 and Q-S8c-1..8 are ruled (a), but
Q-S8c-6 is ruled (b). Sections 1.10 to 1.13 have the S8, S8b, S8b2 and
S8c questions, all ruled. Q-S8b2-8..43 and Q-S8c-9..19 came up in the
build; section 1.1 has each ruling. Next: S8c2 (the crypto prelude
part 2, second commit).

## 1. Rulings and questions

### 1.1 Rulings

| Date | Ruling | Source |
|---|---|---|
| 2026-11-06 | Name: barter-lang. Repo MavenRain/barter-lang, private at creation. The USER makes it public. Not chosen: pact-lang, accord-lang. | USER, S0 |
| 2026-11-06 | T1 (primary): a Wasm module and a TinyCC C host `barterd`, from the lang-template `hosts/tcc-wasm` kit (HEAD 5265a2a). Swap matching and settlement, the amend rule and the log replay compile to one Wasm module. The ZK, FHE and MPC crypto is behind a fixed import ABI. Differential tests under node and wasmtime. | USER, S0 |
| 2026-11-06 | Extra targets (later slices): T2 ZK relation export (intent validity, fill correctness, ballot eligibility); T3 FHE circuit (the sealed crossing check and the amendment tally; TFHE, static depth bound, CKKS refused); T4 MPC circuit (Bristol Fashion, intent matching and the amendment tally); T5 JSON report (swap facts, governance facts, law counts, per-height verdicts). | USER, S0 |
| 2026-11-06 | Not chosen: native C through TinyCC (a new host kit), a JS module (tcc-js), a ZK circuit as the primary target. | USER, S0 |
| 2026-11-06 | x402 route: `langc serve`, an HTTP server in C that tcc builds. It links libcurl for the facilitator verify and settle calls and runs behind a TLS proxy. Same tools as `langc mcp`, plus MCP streamable HTTP at `/mcp`. The repo ships `server.json`, `openapi.yaml`, `llms.txt` and `funding.json`. Not chosen: a Cloudflare Worker, files only in v1. | USER, S0 |
| 2026-11-06 | Host: TinyCC. `langc`, `langc mcp`, `langc serve` and `barterd` are C99 that TinyCC builds. | USER, S0 |
| 2026-11-06 | Each deploy, each registry submission, each AgentFund campaign and the payTo wallet are USER steps. The repo holds no wallet address that Claude made up. | USER, S0 |
| 2026-11-06 | Q-S0-1 "(a) Verdict sum (Recommended)": a failed check is a value, `Verdict A = accept A \| reject Reason`, with the reasons of section 2. Edits: section 2 (the reasons are no longer a draft). | USER, S1 |
| 2026-11-06 | Q-S0-2 "(a) Port gavel S3 total (Recommended)": S3 ports the gavel-lang S3 total arithmetic (gavel 86c2f30), restricted to compare, select, add and multiply by a public scalar, each with a static bound obligation. | USER, S1 |
| 2026-11-06 | Q-S0-3 "(a) gavel sec 3 classes (Recommended)": the gavel section 3 classes; `Enc` is the identity cell monad with a sealed eliminator, and `open` is a law-only monad morphism `Enc -> Id`. | USER, S1 |
| 2026-11-06 | Q-S0-4 "(a) Design sec 2 (Recommended)": the role map of design sec 2. | USER, S1 |
| 2026-11-06 | Q-S0-5 "(a) Design sec 3 list (Recommended)": the base types of design sec 3, with the sealed decoy index (OI-6). Q-S0-17 (b) adds `Word` for the prelude only. | USER, S1 |
| 2026-11-06 | Q-S0-6 "(a) T2 relation (Recommended)": `ZKProof` is a T2 relation: intent well-formedness and ownership, and correct evaluation of the crossing check. Edits: section 8.2 (T2); design sec 2 (the `ZKProof` row cites Q-S0-6, not Q-S0-9). | USER, S1 |
| 2026-11-06 | Q-S0-7 "(a) Hedberg reading (Recommended)": decay is a function of height, given by the cross-multiplied test of design sec 4.1. | USER, S1 |
| 2026-11-06 | Q-S0-8 "(a) Log height only (Recommended)": progress is log height; there is no wall clock. | USER, S1 |
| 2026-11-06 | Q-S0-9 "(a) Closed-form rule + floor (Recommended)": the rule is data in `Params` in a closed form, `amend` reads the rule that it can change, a new rule applies from h + 1, law G1 is the orbit-lang fixed point, and one static floor t >= t_min is in the type of `Params`. Edits: design sec 5 (it cites Q-S0-9, not Q-S0-6). | USER, S1 |
| 2026-11-06 | Q-S0-10 "(a) No fee in v1 (Recommended)": there is no fee in v1. Edits: design sec 5 (no fee field) and sec 8. | USER, S1 |
| 2026-11-06 | Q-S0-11 "(b) Governed in Params": the `langc serve` price list is a field of `Params`; the amend rule can change it like any other field, and a new price applies from h + 1. Not the recommendation. Edits: section 2, 8.4, 9, 10, 12 (S7, S16), 13 (OI-18 to OI-20); design sec 3 and 5. Q-S1-6 and Q-S1-7 come from this ruling. | USER, S1 |
| 2026-11-06 | Q-S0-12 "(a) ZK eligibility + FHE/MPC tally (Recommended)": ballots use ZK eligibility and an FHE or MPC tally, as in ratify-lang and gavel-lang. | USER, S1 |
| 2026-11-06 | Q-S0-13 "(a) Abstract Hash (Recommended)": an abstract `Hash`; Poseidon at T2 and, by Q-S0-17 (b), in the crypto prelude, not in `barterd`. | USER, S1 |
| 2026-11-06 | Q-S0-14 "(a) Noir (Recommended)": T2 exports Noir. | USER, S1 |
| 2026-11-06 | Q-S0-15 "(a) TFHE (Recommended)": T3 uses TFHE; CKKS is refused. | USER, S1 |
| 2026-11-06 | Q-S0-16 "(a) Pin WRK authenticated garbling (Recommended)": T4 targets the authenticated garbling of Wang, Ranellucci and Katz (CCS 2017): dishonest majority, malicious. The MPC corruption model is ASSUMED (M1), not EXTERNAL. Edits: section 6 (M1; the S4 row loses its (b) clause), 8.2 (T4), 11, 12 (S14), 13 (OI-12, OI-13). | USER, S1 |
| 2026-11-06 | Q-S0-17 "(b) Guest prelude over Word": the crypto (ZK verify, FHE, MPC, Poseidon, signatures) is barter-lang guest terms over a new total `Word` type in the Wasm module, checked by the kernel and lowered by langc; `barterd` has no crypto code (Q-S1-1). Not the recommendation. It replaces the clause "The ZK, FHE and MPC crypto is behind a fixed import ABI" of the S0 T1 row. Only the prelude names `Word` (wrapping 32-bit: add, sub, mul, mulhi, and, or, xor, not, shifts, rotates, compare; no division); a user program that names it gets `REFUSE_WORD`. Edits: section 1 head text, 2, 4, 6 (Z1), 7, 8.2 (T1), 8.3, 10, 11, 12 (S8b, S8c, S8d, S9, S10), 13 (OI-15, OI-17); design sec 2, 3 and 7. Q-S1-1, Q-S1-2, Q-S1-4 and Q-S1-5 come from this ruling. | USER, S1 |
| 2026-11-06 | Q-S0-18 "(a) ratify-lang kernel (Recommended)": S2 ports the ratify-lang kernel at a2322ef (the permit-lang kernel without the affine layer). Edits: section 8.1, 12 (S2). | USER, S1 |
| 2026-11-06 | Q-S0-19 "(a) Own C99 interpreter (Recommended)": `barterd` runs the module on its own C99 Wasm interpreter; node and wasmtime are oracles in the gate. | USER, S1 |
| 2026-11-06 | Q-S0-20 "(a) JSON POST + /mcp (Recommended)": JSON POST routes for the five tools and MCP streamable HTTP at `/mcp`, each behind x402. | USER, S1 |
| 2026-11-06 | Q-S0-21 "(a) Tiered (Recommended)": $0.01 for check, fmt, explain, list-base and show-law; $0.05 for build (T1 module); $0.20 for the T2 to T4 exports. By Q-S0-11 (b) and Q-S1-6 (a), this list is the genesis value in `Params`. Edits: section 8.4, 9. | USER, S1 |
| 2026-11-06 | Q-S0-22 "(a) USDC on Base mainnet (Recommended)": USDC on Base mainnet; base-sepolia in tests. | USER, S1 |
| 2026-11-06 | Q-S0-23 "(a) packages + remotes (Recommended)": `server.json` has a `packages` entry (the stdio `langc mcp` bundle) and a `remotes` entry (the `/mcp` URL after the USER deploys it), name `io.github.MavenRain/barter-lang`. | USER, S1 |
| 2026-11-06 | Q-S0-24 "(a) OpenAPI 3.1 + 402 (Recommended)": `openapi.yaml` 3.1; each route lists its 402 response with the x402 body schema and the price. By Q-S0-11 (b), that price is the genesis price (OI-19). | USER, S1 |
| 2026-11-06 | Q-S0-25 "(a) No ai-donate.json (Recommended)": `.github/FUNDING.yml`, `funding.json`, `llms.txt`; no `.well-known/ai-donate.json`. | USER, S1 |
| 2026-11-06 | Q-S0-26 "(a) Local count log (Recommended)": `langc serve` writes a local count log; nothing leaves the host. | USER, S1 |
| 2026-11-06 | Q-S0-27 "(a) Candidate milestones (Recommended)": this plan lists candidate milestones only; the USER runs any campaign. | USER, S1 |
| 2026-11-06 | Q-S0-28 "(a) What an agent gets (Recommended)": the README gets the section "What an agent gets" in ROI terms. | USER, S1 |
| 2026-11-06 | Q-S0-29 "(a) Stub + public test row (Recommended)": a local C stub facilitator, and from S18 also a public test-network facilitator row in the gate; the gate fails when the network or a test input is absent. Edits: section 9 (USER steps), 10, 12 (S18), 13 (OI-21). | USER, S1 |
| 2026-11-06 | Q-S0-30 "(a) count_tokens, equal outputs (Recommended)": the token comparison uses count_tokens on programs with equal outputs. | USER, S1 |
| 2026-11-06 | Q-S0-31 "(a) Four buckets (Recommended)": the four buckets of section 6; `laws_discharged` counts DISCHARGED rows only. | USER, S1 |
| 2026-11-06 | Q-S0-32 "(a) Twelve codes (Recommended)": the codes of section 7. Q-S0-17 (b) adds `REFUSE_WORD`, thus thirteen codes. Edits: section 7. | USER, S1 |
| 2026-11-06 | Q-S0-33 "(a) S3 changes it (Recommended)": R0 makes a trap a failure on each target; S3 changes the kit row "a trap is equal to a trap". | USER, S1 |
| 2026-11-06 | Q-S1-1 "(a) All, incl. TFHE shares (Recommended)": the module checks Poseidon, the certificate signatures, the Noir proofs (BN254 pairing), the MPC outputs and each TFHE decryption share, with a Noir proof for each share; `barterd` has no crypto code. Edits: section 4, 6 (Z1), 8.2 (T2, T3), 12 (S8c, S12, S13), 13 (OI-14); design sec 7. | USER, S1 |
| 2026-11-06 | Q-S1-2 "(a) Party program too (Recommended)": the module also runs the WRK rounds of one member, and `barterd` carries the messages. Edits: section 4, 8.2 (T1, T4), 8.3 (member mode), 10, 12 (S14b); design sec 7. Q-S1-3 comes from this ruling. | USER, S1 |
| 2026-11-06 | Q-S1-3 "(a) TCP links (Recommended)": in member mode `barterd` opens TCP links to the other members, with TLS by a proxy. Edits: section 6 (M2), 8.3, 9 (USER steps), 10, 12 (S14c), 13 (OI-16). | USER, S1 |
| 2026-11-06 | Q-S1-4 "(a) OS seed per run (Recommended)": in member mode `barterd` reads 32 bytes from the OS (getentropy) for each run and gives them to the module as an input; the prelude expands them with ChaCha20 on `Word`. Edits: section 4, 6 (M3), 8.3, 12 (S8d, S14c); design sec 7. | USER, S1 |
| 2026-11-06 | Q-S1-5 "(a) quorum-lang C oracle (Recommended)": quorum-lang `src/crypto` (8d1a113) is the reference of the prelude and a C oracle in the gate. Edits: section 4, 10, 11, 12 (S8b). | USER, S1 |
| 2026-11-06 | Q-S1-6 "(a) Range $0.01-$0.20 (Recommended)": the Q-S0-21 list is the genesis value in `Params`; each price has a static range $0.01 to $0.20 in the type of `Params`; an amendment outside the range is `reject bad_price`, a ninth reason. Edits: section 2, 7 (`REFUSE_FLOOR`), 9, 10, 12 (S7); design sec 5. | USER, S1 |
| 2026-11-06 | Q-S1-7 "(a) Ask local barterd (Recommended)": `langc serve` asks a local `barterd` for the price list at the log head, and the 402 body names that height. Edits: section 8.3, 8.4, 9 (USER steps), 10, 12 (S10, S16, the order), 13 (OI-18); design sec 7. | USER, S1 |
| 2026-11-06 | S3 base: the USER commit df78228 (tree c42151a2) is the base of S3. It adds three changes to the S2 tree that was staged: the IR row covers all 30 examples, `lazy.lang` is an IR refusal, and `test/ir/spine.lang` has 13 boundary proofs. The gate counts on df78228 are the S2 counts, but `ir: 30 lowered` and `ir refusals: 6 checked`. | USER, S3 |
| 2026-11-06 | Q-S2-1 "(a) Keep cut (Recommended)": S2 keeps the cut ratify-lang 55310c5..71f2c22 on the kernel paths. | USER, S3 |
| 2026-11-06 | Q-S2-2 "(a) Keep ported row (Recommended)": the kit row `pick 2 4 9` wants 4, and `flag_norm` stays. | USER, S3 |
| 2026-11-06 | Q-S2-3 "(a) Rewrite in S3 (Recommended)": S3 rewrites the ported plan citations of ratify-lang and permit-lang to text that names no plan item, or to the items of this plan. | USER, S3 |
| 2026-11-06 | Q-S2-4 "(a) Keep until S5 (Recommended)": the QIIT test family `Charter`, `Ratified`, `ratify` and `adopt` stays until S5 changes the domain. | USER, S3 |
| 2026-11-06 | Q-S3-1 "(a) Nat stays (Recommended)": the Nat words of the port stay kernel words for the prelude and the tests. S5 gives `Amount` and `Height` their own words (compare, select, add, a product by a public scalar), each with a static bound obligation that the checker discharges (OI-7). | USER, S4 |
| 2026-11-06 | Q-S4-1 "(a) S8 maps codes (Recommended)": S4 keeps the kernel codes. S8 maps `REFUSE_CELL` to `REFUSE_FORMER`, and `REFUSE_LAW` on a sealed eliminator or on `open` to `REFUSE_UNSEAL` or `REFUSE_OPEN`. | USER, S5 |
| 2026-11-06 | Q-S4-2 "(a) S6 renames (Recommended)": S6 changes the DAO slot name `Outcome` to `DaoOutcome` with the sums `Outcome` and `Verdict`. | USER, S5 |
| 2026-11-06 | Q-S4-3 "(a) Program law may (Recommended)": a program law can name `open`. `REFUSE_OPEN` is `open` in a def that is not a law, `settle` or the tally. | USER, S5 |
| 2026-11-06 | Q-S4-4 "(a) Base types only (Recommended)": S5 limits the parameter of `Sealed` to the base types of design sec 3 (the shape is Q-S5-3). | USER, S5 |
| 2026-11-06 | Q-S5-1 "(a) Interval rule (Recommended)": checker constants: `Amount` 64 bits, `Height` 32 bits, target word 128 bits. The checker gives each `Amount` or `Height` term of a program an upper bound (an input at its width, a literal its value, an add the sum, a product the product) and gives `REFUSE_BOUND` when a bound passes the target word (OI-7). | USER, S5 |
| 2026-11-06 | Q-S5-2 "(a) Height scalar (Recommended)": `amScale : Height -> Amount -> Amount` and `htScale : Height -> Height -> Height`. No product of two amounts. A sealed amount is scaled through `encMap`, so the scalar stays public. | USER, S5 |
| 2026-11-06 | Q-S5-3 "(a) Checker rule (Recommended)": `Sealed` keeps its parameter. In a program, `Sealed X`, `Enc X` or `seal X` needs X in the list `Amount`, `Height`, `Token`, `Sum Unit Unit` (the sealed Bool of `cross`); another X gives `REFUSE_CELL` (S8 maps it to `REFUSE_FORMER`, Q-S4-1 (a)). | USER, S5 |
| 2026-11-06 | Q-S5-4 "(a) Scalars + opaque (Recommended)": S5 builds `Amount`, `Height`, `Window` (start, length > 0), `Token` (decidable equality), `Nullifier` and the opaque `Key`, `Sig`, `Commitment` and `Root`. The records `Intent`, `Quote`, `Transfer` and `Fill` go to S6; `Statement` and `Certificate` go to S7. | USER, S5 |
| 2026-11-06 | Q-S5-5 (a) (Recommended): a direct read of a base family in a program (an elim, a fold or a projection of `Amount`, `Height`, `Window`, `Token`, `Nullifier`, `Key`, `Sig`, `Commitment` or `Root`, or `amSucc` or `htSucc` on a term that is not a literal) gives the new kernel code `REFUSE_READ`. S8 maps it to the codes of section 7 (`REFUSE_DIV` for `Amount` and `Height`), the shape of Q-S4-1 (a). | USER, S5 |
| 2026-11-06 | Q-S5-6 (a) (Recommended): in the interval rule, a variable that is not a parameter of the program def (a lambda binder in the body, a case binder of an elim or a fold such as `ih`) has the bound 2^128 - 1 (the word). Thus an elim loop cannot hide an iterated product. | USER, S5 |
| 2026-11-06 | Q-S5-7 (a) (Recommended): a program def that gives an `Amount` or a `Height` keeps its bound (its parameters at their widths) in a table. At a call, each `Amount` or `Height` argument must have a bound at most the width of its parameter, else `REFUSE_BOUND`. A program def with an `Amount` or `Height` parameter that is used as a value (not a call with all its arguments) gives `REFUSE_BOUND`. | USER, S5 |
| 2026-11-06 | Q-S5-8 (a) (Recommended): the test block family `Window` of the port becomes `Shutter`; the name `Window` is the base type of design sec 3. | USER, S5 |
| 2026-11-07 | S6 base: the USER commit e4454c9 (tree 92a3ad4c) is the base of S6. It adds S5 review fixes to the S5 tree that was staged (7b3f3810): `Window` bounds at calls, the `Enc` type-argument rule, 7 `test/check` refusals and 2 eval rows. The gate counts on e4454c9 are the S5 counts, but `check refusals: 177 checked` and `evals: 99 checked`. | USER, S6 |
| 2026-11-07 | Q-S5-9 (a) (Recommended): keep the refusal. A word operation (`amAdd`, `htAdd`, `amScale`, `htScale` or `wLen`) used as a value, not in a call with all its arguments, gives `REFUSE_BOUND`. | USER, S6 |
| 2026-11-07 | Q-S5-10 (a) (Recommended): a guest program gets a `Token`, `Nullifier`, `Key`, `Sig`, `Commitment` or `Root` value only as an input (a parameter or the state). No change. | USER, S6 |
| 2026-11-07 | Q-S6-1 (a) (Recommended): the interval rule gives a projection of a record field of type `Amount` or `Height` its width (2^64 - 1 or 2^32 - 1) when the record is a parameter of the def. | USER, S6 |
| 2026-11-07 | Q-S6-2 (a) (Recommended): the interval rule gives a projection of a `Window` field of a parameter record the widths of a `Window` parameter (start 2^32 - 1, length 2^32). | USER, S6 |
| 2026-11-07 | Q-S6-3 (a) (Recommended): `cross` uses the domain word `encMap2`, the map of two sealed values. The domain defines it by `encBind`; T3 and T4 read it as one affine circuit with no bind. | USER, S6 |
| 2026-11-07 | Q-S6-4 (a) (Recommended): N1 is N1a (a spent nullifier gives `reject Outcome reused`, DISCHARGED) and closed `refl` rows and eval rows for the spend direction. The full replay form comes in S7. The ids stay `Nat`. | USER, S6 |
| 2026-11-07 | Q-S6-5 (a) (Recommended): S2 is the path from the open of `cross` to `decayAt` of the open values (DISCHARGED by elim), and closed rows for the arithmetic reading. | USER, S6 |
| 2026-11-07 | Q-S6-6 (a) (Recommended): the S6 `settle` uses stand-ins: `Spent` for the ledger, the plain `open` for the certified open, `sgVrf` for the proof check, and `badPair` for equal tokens until the S7 `Params`. | USER, S6 |
| 2026-11-07 | Q-S7-1 (a) (Recommended): `Params` has the committee (`prMembers`), the threshold `prT`, the amend quorum `prQuorum`, the token pairs `prPairs`, the price list `prPrices` and two proof fields: `prFloor` (`tMin` <= `prT`, `tMin` = 2) and `prRange`. The price list has three tiers in cents: `pcLow` 1, `pcBuild` 5 and `pcExport` 20, each in the range 1 to 20. A closed `Params` with a proof field that the kernel cannot check gives `REFUSE_FLOOR`. `badPair` reads `prPairs`. | USER, S7 |
| 2026-11-07 | Q-S7-2 (a) (Recommended): an `Amendment` holds the new values without proofs. `amend p a c h` is a chain of checks `badCert`, `belowTMin` and `badPrice`; when all pass, a dependent check word gives the proof fields of the new `Params`. | USER, S7 |
| 2026-11-07 | Q-S7-3 (a) (Recommended): a `Statement` is `smFill` (a nullifier and a height) or `smAmend` (a `Root` digest and a height). A `Certificate` is a statement and a list of signatures (`Key`, `Sig`). `ctCheck` counts the distinct members (gavel-lang `checkCert`; `sgVrf` until S8b). `certOpen` gives `reject badCert` or `accept` of `open`. In `settle`, `badCert` comes before `belowFloor`. | USER, S7 |
| 2026-11-07 | Q-S7-4 (a) (Recommended): a `Log` is a list of entries in height order: `enFill`, `enAmend`, `enDeposit` and `enWithdraw`. The ledger is `Book`: for each key and token, the total credit and the total debit, and the spent nullifiers. A debit x is valid when debit + x <= credit (`amLe`). This closes OI-8. | USER, S7 |
| 2026-11-07 | Q-S7-5 (a) (Recommended): a fill with all checks at yes and a leg above the balance of its payer gives `accept Outcome unfilled`; the `Book` does not change and the nullifier is not spent. A withdraw above the balance gives `reject noFunds`, a tenth reason. | USER, S7 |
| 2026-11-07 | Q-S7-6 (a) (Recommended): `replay p l` folds the log with the `Params` in force, the next `Params`, the height of the last amendment and the `Book`; the first rejected entry rejects the replay. G1: the replay of the amendment entries is the fold of `amend` (by induction on the log). G2: a fill at the height of an amendment settles with the old `Params`. G3: `prFloor` (by the type). | USER, S7 |
| 2026-11-07 | Q-S7-7 (a) (Recommended): `n1Replay`: at each step of `replay`, a fill whose nullifier is in the spent set of the `Book` gives `reject reused` (one `cong`). The spend direction has closed `refl` rows. The ids stay `Nat`. | USER, S7 |
| 2026-11-08 | Q-S8-1 "(a) Full map (Recommended)": `REFUSE_READ` gives `REFUSE_DIV` on `Amount`, `Height` and `Window`, and `REFUSE_UNSEAL` on `Token`, `Nullifier`, `Key`, `Sig`, `Commitment` and `Root`. `REFUSE_CELL` maps to `REFUSE_FORMER`, `REFUSE_TIME` to `REFUSE_CLOCK`, `REFUSE_REC` to `REFUSE_PARTIAL`, `REFUSE_DATA` on a program family or cofamily to `REFUSE_BASE`, and `REFUSE_LAW` to `REFUSE_UNSEAL` or `REFUSE_OPEN`. The lexer gives `REFUSE_CKKS` on a decimal literal. `REFUSE_RETRO` has no cause (G2). Edits: section 7. | USER, S8 |
| 2026-11-08 | Q-S8-2 "(a) Both + kernel suffix (Recommended)": the text line and the JSON give the code of section 7. The text line ends with `(kernel K)` when the kernel code K is different, and the JSON has the field `kernel`. The mapped rows of `test/check/expect.txt` change. Edits: section 7, 10. | USER, S8 |
| 2026-11-08 | Q-S8-3 "(a) diagnostics + progress (Recommended)": one JSON line with `diagnostics` (zero or one object: `code`, `kernel`, `file`, `line`, `col`, `def`, `message`, `hint`) and `progress` (`parsed`, `typed`, `laws_discharged`, `laws_total`); the hints are in `src/front/codes.c`; exit 0, 1 or 2. Edits: section 7, 9. | USER, S8 |
| 2026-11-08 | Q-S8-4 "(a) Port, keep files (Recommended)": the tranche-lang printer with the comments, `langc fmt` and `langc fmt --check`, idempotence rows on each example and the domain; S8 does not rewrite the examples. Edits: section 9, 10. | USER, S8 |
| 2026-11-07 | The replay state record is `GovState` (constructor `govState`, fields `ssCur`, `ssNext`, `ssAt` and `ssBook`), because `State` is the guest program state (`REFUSE_STATE`). | USER, S7 session 3 |
| 2026-11-07 | The domain amendment operation is `govAmend`, because `amend` is a guest name in `examples/oneuse.lang`, `examples/regimes.lang` and 10 `test/check` files (rule R4, `REFUSE_NAME`). | USER, S7 session 4 |
| 2026-11-07 | A withdrawal certificate signs a third `Statement` form, `smWithdraw (smWdKey : Key) (smWdTok : Token) (smWdAmt : Amount) (smWdAt : Height)`, checked at `prT` (as a fill). The order in `gsWithdraw` is `badCert`, then `noFunds`. | USER, S7 session 5 |
| 2026-11-07 | The domain step and replay words are `govStep` and `govReplay` (rule R4: `step` is a state field in `test/check/state-fun-field.lang`, and `test/pathtool.c` makes a guest `def replay`). `amendFold` keeps its name. | USER, S7 session 5 |
| 2026-11-08 | Q-S8b-1 "(a) Port gavel 904d899 (Recommended)": `CORE_WORD` and `VAL_WORD` (uint32, wrapping), `Word` and the 14 operations `wAdd` to `wEq`, the literals `31w` and `0x1fw` with `LEX_WORD_RANGE`, Wasm i64 with a 32-bit mask, a `TERM_WORD` case in `langc fmt`, `REFUSE_WORD` by name for a guest program. Edits: section 4, 7, 9, 10. | USER, S8b |
| 2026-11-08 | Q-S8b-2 "(a) Rename family SwapWord (Recommended)": the domain family `Word` (the orbit words) becomes `SwapWord`, as gavel Q-S8-2 (a); the machine type is `Word`. | USER, S8b |
| 2026-11-08 | Q-S8b-3 "(a) gavel Montgomery CIOS (Recommended)": `Fe` is 8 Words, least significant first, Montgomery form inside (CIOS), canonical at each boundary; `Fr` and `Fp` are `Fe`; a prelude section at the end of `domain/domain.lang`. | USER, S8b |
| 2026-11-08 | Q-S8b-4 "(a) Native feMulC (Recommended)": a native field product `feMulC` (C CIOS in `eval.c`, a `Word` operation, a fixed charge of 64 steps); the guest `feMul` is the specification and oracle rows compare the two; the Wasm lowering calls the guest `feMul`; `ENTRY_PARAMS_MAX` 32 to 64 (gavel Q-S8a-4 (a), Q-S8a-5 (a)). | USER, S8b |
| 2026-11-08 | Q-S8b-5 "(a) circomlib t=3 (Recommended)": Poseidon on `Fr`, t = 3, alpha 5, R_F 8, R_P 57, the quorum Grain constants as 204 `Fe` literals in Montgomery form from a C generator under `gen/`; `Hash` carries an `Fr`; a message word is poseidon2(tag, poseidon2(x, y)). | USER, S8b |
| 2026-11-08 | Q-S8b-6 "(a) Schnorr G1 + keccak (Recommended)": closes OI-17. s*G = R + e*P, e = keccak256(R.x, R.y, P.x, P.y, m) mod r; `Key` holds a `Pt1`, `Sig` holds (R : `Pt1`, s : `Fr`); ASSUMED rows for Poseidon collision resistance, keccak as a random oracle and Schnorr EUF-CMA. | USER, S8b |
| 2026-11-08 | Q-S8b-7 "(a) Byte copy in src/crypto (Recommended)": quorum 8d1a113 `src/crypto/{u256,bn254,keccak,poseidon}.{c,h}`; `test/cryptotool.c` rows; `gate.sh` evaluates each row with `langc --kit eval`; the kit file `test/crypto/crypto.lang` is outside the Wasm set; `langc` does not link `src/crypto`. | USER, S8b |
| 2026-11-08 | Q-S8b-8 "(a) Two commits (Recommended)": S8b is `Word`, `REFUSE_WORD`, the rename, `Fr` and `Fp`, the oracle. S8b2 is `feMulC`, G1, Poseidon, keccak-256 and Schnorr; in `csHas` the `sgVrf` stand-in becomes the Schnorr check. The settle proof check keeps a stand-in until S8c; `badShare` comes with S8c. Edits: section 12. | USER, S8b |
| 2026-11-08 | S8b2 source "Build without gavel": gavel-lang has no S8a commit; S8b2 is built from Q-S8b-4..8, Q-S8b2-1..7 and quorum-lang 8d1a113 `src/crypto`, with no gavel code. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-1 "(a) Native ptMulC (Recommended)": a C G1 scalar product `ptMulC md k p` in `eval.c` that does the guest `ptMul` field operation by field operation, a fixed charge; the guest `ptMul` is the specification; oracle rows compare the two; the Wasm lowering calls the guest `ptMul`. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-2 "(a) Schnorr owner check (Recommended)": in `settle` the owner check is the Schnorr check of `itSig` by `itOwner` on the intent message, reason `badProof`; the S8c Noir proof check comes after it with the same reason; the S1 laws keep their shape. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-3 "(a) Message words (Recommended)": `smFill` tag 0 on (nf, h), `smAmend` tag 1 on (root, h), `smWithdraw` tag 2 on (kh, poseidon2(tok, poseidon2(amt, h))) with kh = poseidon2(x mod r, y mod r); the intent message tag 3 on (nf, a poseidon2 chain of the tokens, the start amount, the window and the deadline); `ctCheck` gives the statement message to `csHas`. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-4 "(a) Domain fixtures (Recommended)": `fxKey1` to `fxKeyN` and one signature per signed example message in the domain file, printed by `cryptotool fixtures` with a fixed nonce; a gate row checks the text against the print; all `key n` and `sig n` users change. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-5 "(a) Hash, ids stay (Recommended)": `family Hash := hash (hsVal : Fr)`; `Nullifier`, `Root` and `Commitment` keep their `Nat` ids until S8c. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-6 "(a) Input checks (Recommended)": the Schnorr check says no when P or R is off the curve, when P is the point at infinity, or when s is not below r. | USER, S8b2 |
| 2026-11-08 | Q-S8b2-7 "(a) Block above Token (Recommended)": the field section and the new crypto defs move above `Token`; `sAnd`, `sOr` and `sNot` move with them if the block uses them. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-8 "(a) Split rows": the oracle rows compare the native `ptMulC` with the guest `ptMul` only for the k that fit the 1 GiB arena of the evaluator: 0, 1, a 16-bit k, a 32-bit k, the point at infinity, a 64-bit k and 2^192. One guest `ptMul` with a k above approximately 2^192 stops at the arena limit. The rows compare `ptMulC` with `g1_mul` of `src/crypto/bn254.c` for 7 k: 0, 1, a 16-bit k, a 32-bit k, the point at infinity, a 254-bit k and 2^256 - 1. The arena and the fuel do not change. This ruling changes the oracle rows of Q-S8b2-1 (a). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-9 "(a) C units": the fixed charge of `ptMulC` uses the unit of `feMulC`: 64 steps for each field product and 8 steps for each `feAdd` or `feSub`. The count is for the C `ptMulC` at 256 doubles, 256 adds and one `feInv`: 4976 x 64 + 4864 x 8 = 357376 steps. The counts: `ptDbl` 7 `feMul`, 8 `feAdd` and 4 `feSub`; the general `ptMadd` 11 `feMul` and 7 `feSub`; `feInv` over `fpE` (254 bits, 110 one bits) 364 products; `ptToAffine` 4 more `feMul`. The reason: a charge that fits the guest `ptMul` (48105904 steps) is more than the 20M fuel of one run. A `modE` chain with more than 364 `feInv` products adds 64 steps for each product after 364: `frE` (254 bits, 127 one bits) has 381 products, thus 358464 steps. The C counts the products of `modE` first. Then it spends the full charge one time, before the work. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-10 "(a) The Wasm host refuses ptMulC": `langc ir` refuses `ptMulC` with REFUSE_LOWER and the text `ptMulC (HOST-LIMIT)`. It does not expand the guest `ptMul`. This ruling changes the Wasm part of Q-S8b2-1 (a): the Wasm host does not call the guest `ptMul`. The reason is 2 limits of the lowering. (1) The IR has no call statement, thus each def unfolds. Each `ptMulWord` step gives approximately 3 times the IR of the step before it: the IR of 1 step is 6331840 bytes, of 2 steps 20439110 bytes, and 4 steps stop at the 1 GiB arena. Thus 256 steps cannot fit. (2) `feInv` and `ptToAffine` on a run-time value stop with EVAL_DEPTH: the lowering nests more than 2000 levels. `feMulC` still lowers as the guest `feMul` (118504 bytes of IR). The gate row `test/ir/ptmulc.lang` checks the refusal. Changed in S9b by Q-S9-1 (a) and Q-S9b-2 (a): `ptMulC` lowers to `IR_STMT_KERNEL` and `test/ir/ptmulc.lang` is a positive row. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-11 "(a) Guest keccak, the sponge takes padded blocks": the domain file gets keccak-f[1600] (`keccakF`: 24 rounds as an elim over the `KRounds` list of the round constants) and a sponge that takes padded blocks of 17 lanes (`kfAbsorb`). The C oracle pads the 4 one-block rows ("", "abc", 55 bytes and 135 bytes). A `kcBlock` row has 34 lane Words and 8 digest Words (42 parameters). The guest pads only the 160-byte input of the Schnorr challenge (2 blocks: 0x01 at byte 24 and 0x80 at byte 135 of the second block). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-12 "(a) Guest only": there is no native keccak operation. After the build, `langc --kit ir` of a keccak def is measured (the maximum resident set size and the IR size). When it lowers, there is no refusal row. When it stops (out of memory or `EVAL_DEPTH`), the USER rules again (as for Q-S8b2-10). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-13 "(a) Canonical challenge": `kcChallenge` takes R.x, R.y, P.x, P.y and m as canonical `Fe` values and gives e mod r as a canonical `Fe` (5 conditional subtractions of r). Group 5 (`schnorrCheck`) does the change from the Montgomery form and sets its cost. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-14 "(a) A kit file for keccak": the keccak helpers and rows (`oKeccak`, `oHash160`, `oChallenge`, `kcBlock`, `kcHash`, `kcChal`) move to the new kit file `test/crypto/keccak.lang`, and the 10 keccak rows of `cryptotool` name it. `test/crypto/crypto.lang` goes back to its 37 lines from before the keccak rows. Reason: the check of the 6 keccak defs and the evaluation use the same 1 GiB arena, and the guest `ptMul` row at k = 2^192 (Q-S8b2-8 (a)) does not fit. The arena and the fuel do not change. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-15 "(a) Parameter, feMulC in use (Recommended)": the Poseidon permutation `psPerm` and `psHash2` take the field product as a parameter. `poseidon2` gives the native `feMulC` (Q-S8b-4 (a), 64 steps for each product). One oracle row gives the guest `feMul` (the specification) on poseidon2(1, 2). Reason: one permutation has 828 products; with the guest `feMul` a message word (two poseidon2) uses most of the 20M fuel. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-16 "(a) Canonical in and out (Recommended)": the inputs and the result of `poseidon2` are canonical, as the `Fr` of `kcChallenge` and of `Sig`. The 204 constants and the state are in Montgomery form: a product by R^2 puts a value in, and a product by 1 takes it out (3 more products for each call). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-17 "(a) Tagged list (Recommended)": `family PsRounds := prEnd \| prFull \| prPart`, each node with 3 round constants. `psAll` holds the 65 nodes (4 full, 57 partial, 4 full), one node on each line; `psRounds` is an elim over the list. The 9 MDS values are the defs `psM00` to `psM22`. `gen/poseidon.c` prints these 10 defs from `poseidon_params`, and a gate row compares the print with `domain/domain.lang`. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-18 "(a) 9 rows (Recommended)": the kit file `test/crypto/poseidon.lang` has 5 `psPermC` rows ((0, 1, 2), (0, 0, 0), (r - 1, r - 1, r - 1) and 2 generator states), 3 `psHashC` rows ((1, 2), (0, 0) and 1 generator pair) and 1 `psHashG` row on (1, 2). `cryptotool` counts a wrong known answer of the C permutation (element 0 of the permutation of (0, 1, 2) is 0x115cc0f5..189a) as bad. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-19 "(a) Lower k to 2^160 (Recommended)": the guest `ptMul` row of Q-S8b2-8 (a) at k = 2^192 changes to k = 2^160 (160 doubles). Reason: the Poseidon defs added 123 lines to `domain/domain.lang` (1446 to 1569 lines). The check of the domain text and the evaluation use the same 1 GiB arena, and the row at k = 2^192 stops at the arena limit. The measurements: at k = 2^160 the row gives 1 in 2 s, with a maximum resident set size of 732446720 bytes; at k = 2^192 the row stops at the arena limit after 4 s. The rows that compare `ptMulC` with `g1_mul` of `src/crypto/bn254.c` keep their 7 k. The arena and the fuel do not change. This ruling changes the oracle rows of Q-S8b2-8 (a). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-20 "(a) Part words now (Recommended)": group 5 adds `natToFr`, `amToFr` and `htToFr`, and one message word for each kind on its parts: `msFill` on (nf, h), `msAmend` on (root, h), `msWithdraw` on (P, tok, amt, h) with kh = poseidon2(x mod r, y mod r), and `msIntent`. Group 6 adds `smMsg` and `itMsg` on `Statement` and `Intent` after the `Key` switch. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-21 "(a) Jacobian compare, feMulC (Recommended)": the Schnorr equation computes J = ptMadd (ptMadd jcInf R) eP and compares it with sG as X = x Z^2 and Y = y Z^3. Z = 0 if and only if sG is the point at infinity. There is no `feInv`. The steps out of the Montgomery form (`scOut`) and the products of the compare use `feMulC` (64 steps each), as `poseidon2` does (Q-S8b2-15 (a)). | USER, S8b2 |
| 2026-11-09 | Q-S8b2-22 "(a) sk = n, keccak nonce (Recommended)": key n has the secret n (`fxKeyN` = n G). The nonce of each signature is keccak256(sk, m) mod r, on two 32-byte big-endian words. Thus the nonce is fixed and different for each message. s = nonce + e sk mod r. | USER, S8b2 |
| 2026-11-09 | Q-S8b2-23 "(a) schnorr.lang, 11 rows (Recommended)": the new kit file `test/crypto/schnorr.lang` holds the Schnorr rows, because a heavy family of rows has its own file (Q-S8b2-14 (a)). It has 1 valid row, 6 invalid rows (s + 1, a wrong m, R off the curve, P off the curve, P at the point at infinity, s = r) and 4 message word rows (fill, amend, withdraw, intent) that compare the guest word with the C word. The oracle gets 11 more rows. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-24 "(a) Guest bit loop (Recommended)": `natToFr n` is `kcModR` of the value of n in 8 limbs of 32 bits. `natWord` gives one limb: an elim over the `PtCount` list `pc32` that takes `natMod n 2` and `natDiv n 2` at each step. Limbs 0 and 1 come from `natWord`, and limbs 2 to 7 are 0. The kernel has no elim over `Nat`. There is no new C operation and no new builtin. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-25 "(a) Right-nested msIntent (Recommended)": `msIntent` = msWord 3 nf (p2 tin (p2 tout (p2 st (p2 ws (p2 wl dl))))), with p2 = poseidon2. The window gives its two stored fields: ws is `winStart` and wl is `winLenPred`. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-26 "(a) Lower k to 2^128 (Recommended)": after the group 5 append, the guest `ptMul` row of Q-S8b2-19 (a) at k = 2^160 stops at the arena limit. This ruling changes k to 2^128 if that row fits. The result: the row at k = 2^128 also stops at the arena limit, and the old row at k = 2^64 - 1 stops at the arena limit too. A row at k = 2^96 gives 1. Thus no row changed, and Q-S8b2-27 (a) followed. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-27 "(a) Re-form msIntent (Recommended)": keep the message values of Q-S8b2-3 (a) and Q-S8b2-25 (a), and change the def form of `msIntent` and `msWithdraw`, so that the check does not build nested Poseidon normal forms. The bisect of the group 5 defs by check RSS: `msIntent` +355 MB (about 75% of the cost), `msWithdraw` +95 MB, `msWord` +29 MB, the Schnorr defs +10 MB in total. 5 forms were measured: F1a, F1b and F1c (one `poseidon2` in each helper def body), F2a and F2b (an elim over a list family of `Fe`). Each form gives the same message values. In each form the row at k = 2^64 - 1 stops at the arena limit. Not chosen: lower k, a native `poseidon2C`, a larger arena. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-28 "Arena meter first (Recommended)": no repository change. A meter copy of `langc` in the work directory prints the arena bytes after the check and at the arena limit, on a 1 GiB and on a 3 GiB arena. The arena after the check of the domain and `test/crypto/crypto.lang` is 175 MiB before group 5, 486 MiB with the group 5 guest defs and 304 MiB with F2b. The arena of one guest `ptMul` evaluation is 722, 512, 626 and 741 MiB at k = 2^64 - 1, 2^96, 2^128 and 2^160, the same in each form. The maximum resident set size is not the arena use. Q-S8b2-29 used these data. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-29 "(b) Native poseidon2C (Recommended)": a `VIS_WORD` builtin `poseidon2C`, as `feMulC` and `ptMulC`. It has a fixed charge, the guest `poseidon2` stays the specification, oracle rows compare the builtin with the guest, and the Wasm host refuses it. Reason: the guest Poseidon check uses both the arena and the fuel. On the 1 GiB arena, the total with F2b is 1026, 816, 930 and 1045 MiB at k = 2^64 - 1, 2^96, 2^128 and 2^160. On a 3 GiB arena, the group 5 guest stops with EVAL_FUEL (20000000 steps for the check and the evaluation together). Group 6 adds more `poseidon2` callers. Not chosen: (c) F2b and a 1.5 GiB arena; (d) F2b and lower rows. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-30 "(a) poseidon2C design (Recommended)": (i) a C mirror with 2 args, `poseidon2C a b` (`Fr` only). `eval.c` does `psHash2` operation by operation with `fe_mul` and `fe_add`, as `ptMulC` does `ptMul`. A C table from `build/poseidongen` holds the 204 Montgomery constants, r, n0' and R^2, and a gate row compares it with the generator. `langc` does not link the crypto layer. (ii) a fixed charge of 57864 steps = 831 x 64 + 585 x 8 (3 conversion products, 8 x 18 + 57 x 12 round products, 65 x 9 `feAdd`), spent once before the work. (iii) rows in `test/crypto/poseidon.lang`: a `psHashN` row (the builtin and the C oracle) for each `psHashC` row, and 3 `psHashD` rows (the builtin and the guest) on (0, 0), (1, 2) and (r - 1, r - 1). (iv) the direct callers (`msWord`, `msKey`, the `msWithdraw` tail, the `msIntent` chain) call `poseidon2C`. The guest `poseidon2` keeps its name and body as the specification. Group 6 calls `poseidon2C`. (v) the Wasm host refuses `poseidon2C (HOST-LIMIT)`. Not chosen: a link of `src/crypto/poseidon.c`; `poseidon2C md a b`; a charge of 57672 steps (the permutation only); a spend for each operation. The data after the switch: the arena after the check of the domain and `test/crypto/crypto.lang` is 182 MiB, and the guest `ptMul` rows at k = 2^64 - 1, 2^96, 2^128 and 2^160 give 1 on the 1 GiB arena with 905, 694, 809 and 923 MiB in total. Changed in S9b by Q-S9-1 (a) and Q-S9b-2 (a): `poseidon2C` lowers to `IR_STMT_KERNEL` and `test/ir/p2c.lang` is a positive row. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-31 "(a) Meter first": no repository change. A meter copy of `langc` in the work directory measures the fuel of the domain check with the group 6 text (the Schnorr check in `settle`), and finds the def or the law that spends the fuel. The data go into the next question, as in Q-S8b2-28. Not chosen at this time: a native `natToFrC`; s1 law types that do not hold `itMsg i`; a larger fuel limit. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-32 "(a) Meter schnorrCheck parts first": no repository change. Each meter variant of the group 6 text has a stub in place of one part of the `sgVrf` body (the challenge hash, the on-curve guards, the Jacobian compare), and one probe tests if a builtin on a variable argument stays stuck in the check. The data of Q-S8b2-31 refute a native `natToFrC` alone, law types without `itMsg i` and a larger fuel limit. Not chosen at this time: a native `schnorrCheckC`; a kernel opaque def form; the owner verdict as data in `settle`. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-33 "(a) schnorrCheckC + natToFrC": a `VIS_WORD` builtin `schnorrCheckC` for the full check (a fixed charge; the guest `schnorrCheck` stays the specification; oracle rows compare the builtin and the guest; the Wasm host refuses it; the C mirror holds keccak, because `langc` does not link the crypto layer), and a `VIS_WORD` builtin `natToFrC` (the guest `natToFr` stays the specification), so that the message `itMsg i` stays a small stuck term. The law shape of Q-S8b2-2 (a) does not change. Two meter rows come first. The data of Q-S8b2-32: no part of the check fits alone as a builtin; a stub body with `ptMulC` on p, r and s passes the check; `feMulC` with the message as an argument costs about 8M steps for each law. Not chosen: a meter only; the owner verdict as data in `settle`; a kernel opaque def form. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-34 "(a) Meter the use count": no repository change. A meter counts the builtin calls (`poseidon2C`, `feMulC`, `ptMulC`) and the unfolds of `itMsg`, `smMsg` and `msIntent` for each law, and rows test if the check evaluates `itMsg i` again at each use. The data before this ruling: with `feZero` in place of the message, the check passes with 4385230 steps; with `feZero` in place of `natToFr`, `s1Accept` uses 12971107 steps; with a small stuck `natToFr` (the model of `natToFrC`), `s1Accept` uses 12998387 steps. Thus Q-S8b2-33 (a) does not fit as ruled. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-35 "(d2) Opaque defs": a kernel opaque def form for `itMsg` and `smMsg`, and the builtin `schnorrCheckC`. The laws keep their shape (no change to Q-S8b2-2 (a)). The run path unfolds the def. The check keeps it stuck. The data of Q-S8b2-34: the check runs the `itMsg` body 208 times for each use of the message in each s1 law (9021133 steps with 1 use, 17833987 steps with 2 uses); a model with `itMsg i` and `smMsg s` small and stuck passes with 4367605 steps; the 1 GiB arena limit stops a row at about 23M steps. Not chosen: the verdict as data; binders for the two messages; sharing in the evaluator. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-36 "(a) schnorrCheckC shape": `schnorrCheckC p r s m`, `VIS_WORD`. `eval.c` mirrors the guest `schnorrCheck` operation by operation with the C helpers of `ptMulC`, and has a static keccak-f on 64-bit lanes (the algorithm of `src/crypto/keccak.c`; `langc` does not link the crypto layer). `sgVrf` calls `schnorrCheckC`. The guest `schnorrCheck` keeps its name and body as the specification. Rows: 7 rows in `test/crypto/schnorr.lang` that compare the builtin and the guest (the inputs of the 1 valid row and the 6 invalid rows), 1 `REFUSE_WORD` row for a user program, and 1 Wasm refusal row `schnorrCheckC (HOST-LIMIT)`. Not chosen: a 32-bit keccak mirror of `kcHash160`; one more row for each of the 13 fixture signatures. Changed in S9b by Q-S9-1 (a) and Q-S9b-2 (a): `schnorrCheckC` lowers to `IR_STMT_KERNEL` and `test/ir/scc.lang` is a positive row. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-37 "(a) One spend, full sum": a fixed charge, spent once before the work: 2 x (357376 + 64 for each `feInv` product past 364) + 17456 = 732208 steps for `fpE`. The parts: 714752 (the two `ptMulC`), 2368 (64 x 37 field products: `ptOnCurve` 2 x 3, `scOut` 4, `ptMadd` 2 x 11, `scJacEq` 5), 208 (8 x 26 `feAdd` or `feSub`: `ptOnCurve` 2 x 3, `g1Gen` 1, `ptMadd` 2 x 7, `kcModR` 5) and 14880 (2 steps x 7440 keccak lane operations, 2 blocks). Not chosen: two spends (the validity part first); a charge of 714752 steps (the two `ptMulC` only). | USER, S8b2 |
| 2026-11-10 | Q-S8b2-38 "(a) Opaque def, never unfolded in the check": `opaque def NAME`, a domain-only modifier as `law` (a user program gets a refusal). The check keeps each call stuck, with open or closed arguments. Evaluation, the entry run and the lowering unfold the body; the run path drops the def values that the check made. The modifier applies to `itMsg` and `smMsg`. A law that needs the message content by computation will fail (the domain has none). Not chosen: unfold on closed arguments; open to user programs. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-39 "(a) natToFrC dropped": no `natToFrC`. This part of Q-S8b2-33 (a) is withdrawn: the model of Q-S8b2-35 has 0 `natToFr` references in the check of `s1Accept`. The guest `natToFr` of Q-S8b2-24 (a) stays the only form. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-40 "(a) Stuck head = VAL_STUCK + OP_OPAQUE": in the check, a reference to an opaque def gives a `VAL_STUCK` value with a new internal operation `OP_OPAQUE`; `inst` is the def index and the argument count is 0. There is no new value kind: `apply_value` and the 13 full `ValKind` switches do not change. The quote gives `CORE_GLOBAL` back, and the conversion compares by def index. Not chosen: a new value kind `VAL_GLOBAL`; `VAL_VAR` at a reserved level. | USER, S8b2 |
| 2026-11-10 | Q-S8b2-41 "(a) Remove the 7 refl defs": a closed row that needs a Schnorr result has no refl def. The check keeps each `itMsg` and `smMsg` call stuck, also with closed arguments (Q-S8b2-38 (a)), thus `schnorrCheckC` is stuck in the check and such a row gives `PATH_END`. The 7 removed defs: `freshRefl`, `lowRefl`, `badCertRefl`, `poorRefl` and `spentAfterRefl` in `examples/spend.lang`; `certRow` and `dupRow` in `examples/params.lang`. The eval rows of `test/eval/expect.txt` carry each fact (`freshRow`, `lowRow`, `certFlag`, `dupFlag`, `badCertRow`, `poorRow`, `spentAfter`). Not chosen: (b) the check unfolds an opaque def on closed arguments (a kernel change; an estimate of 24M steps against the limit of 20M steps for `examples/spend.lang`, not measured). | USER, S8b2 |
| 2026-11-11 | Q-S8b2-42 "(a) Full refresh (Recommended)": the gate table of `docs/host/README.md` was stale at the S8b2 close (8 counts, and 10 gate lines with no row). The close updates the 8 stale counts with their row texts and adds the 10 rows, each from the gate log and `test/gate.sh`. The table has 29 rows. Not chosen: (b) "Counts only" (the 8 counts; a section 13 open item for the 10 lines); (c) "No edit at S8b2" (one section 13 open item). | USER, S8b2 |
| 2026-11-11 | Q-S8b2-43 "(a) Add the infinity row (Recommended)": the 7 `scTwin` rows of `schnorrCheckC` did not test R = the point at infinity and R = e P. One new `scTwin` row has R at infinity (`sc_inf_row` in `test/cryptotool.c`): s = e k mod r for key 3 on the Fill message, with e = the challenge of ((0, 0), P, m). `ptOnCurve` accepts (0, 0), and `schnorrCheck` and `schnorrCheckC` accept this input (measured at S8b2; the row pins only that the two results are equal). The crypto oracle has 506 rows. The header of `test/crypto/schnorr.lang` says why no row has R = e P: such an input needs a value e that is equal to keccak256(e P, P, m) mod r (a fixed point of the hash). Not chosen: (b) "Sentence and open item" (no row; a header sentence and a section 13 open item); (c) "No change". | USER, S8b2 |
| 2026-11-11 | Q-S8c-1 "(a) Two: S8c pairing, S8c2 verifier (Recommended)": S8c is the fields Fp2, Fp6 and Fp12, G2, the pairing product check (the C oracle, the guest specification, the rows) and the OI-15 measure of the pairing. S8c2 is the Noir verifier, the fixture proofs, the settle proof check and `badShare`, after its own survey. Where an earlier line of section 1 names S8c for the Noir verifier, the share check, the proof or the hash value of the `Nat` ids, read S8c2. Edits: section 3 (`badShare`), 12 (rows S8c and S8c2), 13 (OI-15). | USER, S8c |
| 2026-11-11 | Q-S8c-2 "(a) New C + EIP-197 vectors (Recommended)": quorum-lang 8d1a113 has no pairing code, thus the pairing oracle is new C in `src/crypto` (Fp2, Fp6, Fp12, G2, the optimal ate pairing) in the style of `bn254.c`. The rows: bilinearity, e(P, Q) e(-P, Q) = 1, the refusals for a point off its curve and for a G2 point outside the subgroup of order r, and the public EIP-197 pairing check vectors (the Ethereum precompile at address 8) as an independent source. Edits: section 4. | USER, S8c |
| 2026-11-11 | Q-S8c-3 "(a) Native pairingCheckC + guest spec (Recommended)": `pairingCheckC` is one native operation for the product check of a list of pairs: yes when the product of e(Pi, Qi) is 1; no for a point off its curve or for a G2 point outside the subgroup of order r. The charge is fixed, in the `feMulC` unit: one part for each pair and one part for the final exponentiation. The guest `pairingCheck` is the specification; twin rows compare the two; `langc ir` refuses the native operation (`REFUSE_LOWER`). OI-15 measures the two. Estimates before the build, not measured: one pairing is about 21000 Fp products and 70000 Fp additions; guest code only is about 233M steps; the native charge is about 1.9M steps for one pairing and 2.6M steps for a check of 2 pairs. Changed in S9b by Q-S9-1 (a) and Q-S9b-2 (a): `pairingCheckC` lowers to `IR_STMT_KERNEL` and `test/ir/pcc.lang` is a positive row. | USER, S8c |
| 2026-11-11 | Q-S8c-4 "(a) Rule it at the verifier survey (Recommended)": no proof system is ruled at S8c. S8c2 starts with a survey of the verifier of the Noir back end at a pinned version, with measured sizes and a step count, then asks. The pairing does not depend on the answer: each candidate uses only the pairing product check. | USER, S8c |
| 2026-11-11 | Q-S8c-5 "(a) Step rows on fixture states (Recommended)": the guest specification of the pairing check is a chain of small defs (the tower operations, the line double, the line add, the Frobenius maps, the power by a bit list, the easy part, the input checks). `cryptotool` prints fixture defs (real states of an oracle run on the EIP-197 pairs) into test/crypto/pairing.lang between markers, and a gate row compares the print with the text. Each def of the chain has at least 1 row against the oracle. Whole rows compare `pairingCheckC` with the oracle. Limit: the whole guest `pairingCheck` does not run in the gate (about 233M steps by estimate, above the 20M fuel). | USER, S8c |
| 2026-11-11 | Q-S8c-6 "(b) Endomorphism check": the G2 subgroup check compares psi(Q) with a product of Q by a multiple of x, where psi is the untwist, Frobenius, twist map. It is not the recommended option. The exact formula has an oracle self check: the oracle tests the formula against r Q = infinity on subgroup points and on twist points outside the subgroup. The charge estimate is about 3.3M steps for 2 pairs and about 12.0M for 10 pairs. | USER, S8c |
| 2026-11-11 | Q-S8c-7 "(a) Plain loop, x chain (Recommended)": the Miller loop uses the binary bits of 6x + 2 as a constant list (64 doubles, 36 adds), one loop for each pair, and plain Fp12 squares. The hard part of the final power uses the standard chain of 3 powers by x. The oracle tests the chain result against the plain power by the exact exponent of the chain. | USER, S8c |
| 2026-11-11 | Q-S8c-8 "(a) No limit, the fuel stops (Recommended)": the pair count has no constant limit and no new refusal. A list above the fuel gives `EVAL_FUEL`. One row shows `EVAL_FUEL` for a long list of infinity pairs. | USER, S8c |
| 2026-11-11 | Q-S8c-9 "(a) Raise ENTRY_PARAMS_MAX to 128 (Recommended)": an entry takes at most 128 parameters (64 before). An Fp12 value is 96 Words (12 Fe of 8 Words), thus an Fp12 row of `test/crypto/pairing.lang` has 96 Word parameters. A Jac2 row or an Fp12 row of the Miller loop also has 96. | USER, S8c |
| 2026-11-11 | Q-S8c-10 (a) (Recommended): the Miller loop state is the family `MilSt := milSt (msF : Fp12) (msT : Jac2)` (D3b): the Fp12 value F and the G2 point T in Jacobian form. Before each row, `langc eval` loads the domain text and evaluates each domain def below its binders. An elim on a variable stops this evaluation. With the constant bit list `millerBits` in its body, `miller` made the load unroll the 64 steps of `milBits`, and each `langc eval` stopped with `OOM`. The guard `milBitsOf p` is an elim on the point p that gives `millerBits`, and `miller` uses it: the load stops at the elim. There is no C, engine or signature change. `finXBitsOf` (the bits of x for `finHard`) and `p2XBitsOf` (the bits of x for `p2MulX`) are guards of the same form. Not chosen: (b) `miller` takes the bits as a parameter (each caller gives `millerBits`); (c) the load stops at binders (an `eval.c` change; the cost of each row can change). | USER, S8c |
| 2026-11-11 | Q-S8c-11 "(a) Raise ENTRY_PARAMS_MAX to 256 (Recommended)": an entry takes at most 256 parameters (128 before). A Miller state row (`prMilDbl`, `prMilAdd`, `prMilBits`) of `test/crypto/pairing.lang` has 144 Word parameters: the Fp12 value F (96 Words), then the x, y and z values of the G2 point T (48 Words). Each earlier raise (16, 32, 64, 128) went to the next power of 2 above the need. The cost is the 2 int arrays of the entry struct. Not chosen: (b) "Raise it to 144" (the need of today only); (c) "Split the rows" (no engine change: 2 rows for each state, F with 96 Words and T with 48 Words). | USER, S8c |
| 2026-11-11 | Q-S8c-12 "(a) Arena 2 GiB + fuel 40M (Recommended)": the arena limit of `langc` is 2 GiB (`ARENA_LIMIT_BYTES`, 1 GiB before) and the evaluation fuel is 40000000 steps (`EVAL_FUEL_STEPS`, 20000000 before). Reason: before each row, `langc eval` loads the domain text and evaluates each domain def below its binders. This work counts against the arena and the fuel of the row. The u3b defs (`milDbl`, `milAdd`, `milBits`, `milTail`, `milBitsOf`, `miller`) add 65.0 MB of arena to each row (measured on `frAdd`; `milBits` is 37.8 MB of it). Rows 5 and 6 of `fpPtGuest` then take 1107289232 and 1112401040 bytes, more than 1 GiB. With a 2 GiB arena, row 6 stops on `EVAL_FUEL` at 20M steps. `ENTRY_PARAMS_MAX` is not the cause: at 128 the arena bytes are the same. The Wasm heap bound (`IR_HEAP_WORDS_MAX`, 1 GiB) does not change. Not chosen: (b) a guard on each u3b def, as `milBitsOf` (12 MB of headroom; u3c and u3d need guards too); (c) cheaper inputs for rows 5 and 6 of `fpPtGuest` (weaker rows); (d) the load stops at binders (an `eval.c` change). | USER, S8c |
| 2026-11-11 | Q-S8c-13 (a) (Recommended): the guard `pairExpOf : PairList -> (Fe -> Fe -> Fe) -> Fp12 -> Fp12` is an elim on the pair list l, and each case gives `finalExp`. `pairingCheck mul l` gives `no` when `pairInputsOk mul l` fails, else `f12IsOne (pairExpOf l mul (millerProd mul l))`. Reason: with `finalExp` in the body of `pairingCheck`, the load unrolled the 3 `f12Pow` passes of `finHard` below the binder l. This added 1434 MB of arena and 25.6M steps to each row, and row 6 of `fpPtGuest` stopped with `OOM`. With the guard (the Q-S8c-10 (a) form), the load adds 0.19 MB or less to a row. Not chosen: (b) `pairingCheckWith` takes the final power as a parameter; (c) no `pairingCheck` def (its rows move to the whole rows of `pairingCheckC`). The Q-S8c-5 limit stays: the 2 rows of `pairingCheck` are the refusal paths (P off the curve, Q outside the subgroup), and they do no final power. No row gets to the yes path, to a whole `finalExp` or to a whole Miller loop on 2 points that are not infinity. The whole rows of `pairingCheckC` compare the full check with the oracle. | USER, S8c |
| 2026-11-12 | Q-S8c-14 (a) (Recommended): the checker does not evaluate an argument when the type that follows does not use it. The static `core_uses k d` of `src/front/check.c` gives 1 when the core term k has a variable with index d or more (below a binder of k, d goes up by 1). In `apply_rest`, when the codomain closure has no body or `core_uses body 0` gives 0, the closure gets a fresh variable. Else the closure gets the value of the argument, as before. Reason: before this change, `apply_rest` evaluated each argument. The evaluation unfolded the tower defs to neutral terms (`mul` is a variable), and an argument at depth d was evaluated d times. The kit check of `test/crypto/schnorr.lang` took 0.75 s of CPU and 767 to 848 MB of RSS. The commit before this change takes 0.27 to 0.33 s and 315 MB, and the limit is 1.2 times that commit. With this change, the check takes 0.84 times the CPU of that commit (A and B in turn on the same load) and 258 MB of RSS. The arena goes from 554 MB to 179 MB. `core_uses body 0` also gives 1 for a free variable of the environment: a wrong 1 costs time, not a wrong type. The gate gives EXIT 0 with the same 56 lines, and the crypto oracle gives 581 rows with 0 mismatches. Mutant rows: `>` for `>=` and a constant 0 make the kit check fail. A constant 1 and no depth step below binders pass the gate: they give more 1 results, thus they cost time only. No domain def changes, and there is no `opaque def`. Not chosen: (b) this change and an `opaque def` on `f2Mul`, `f6Mul`, `f12Mul`, `f12Inv` and `f12Frob` (0.77 times; the check of these 5 defs stops at their heads); (c) the `opaque def` route alone (1.21 times, above the limit). | USER, S8c |
| 2026-11-12 | Q-S8c-15 (a): `ENTRY_PARAMS_MAX` is 512 (`src/front/check.h`; 256 before). Reason: an entry takes one parameter for each `Word`, and the 10-pair row `prPcc10` of `test/crypto/pairing.lang` takes 481 `Word` parameters. With 256, `langc` refused that row with `EVAL_ARGS` (the definition is not an entry), and a row could have 5 pairs at most. No gate row tests the limit. | USER, S8c |
| 2026-11-12 | Q-S8c-16 (a): the row with a G2 point that is not on the twist is built by hand in `test/cryptotool.c`. `pc_raw_be` reads the 4 coordinates of Q with no twist check and no subgroup check. The want of the row comes from the C EIP-197 check: it gives -1 for this input, thus the row wants 0. The guest also gives 0, because `p2InSub` refuses Q. The row is a `prPcc1` row. | USER, S8c |
| 2026-11-12 | Q-S8c-17 (a) (Recommended): the S8c measure of OI-15 times the pairing rows only: `prPcc0`, `prPcc1`, `prPcc2`, `prPcc3`, `prPcc10` and `prPccFuel`. The time of the Noir verifier waits for S8c2, because S8c has no verifier code. Not chosen: (b) also time a stand-in Groth16 shape (4 Miller loops, 1 final exponentiation, 4 `ptMulC`) made from the `prPcc` rows. | USER, S8c |
| 2026-11-12 | Q-S8c-18 (a): text only, no change in behavior. A row of n pairs uses n x 2769416 + 3262176 steps and the guest steps, thus one call of `pairingCheckC` with all of `EVAL_FUEL_STEPS` (40000000) does 13 pairs at most. `langc eval` sets the fuel once, before the check, thus the check part uses the same fuel. For `test/crypto/pairing.lang` under `--kit` the check part is 2169939 steps, and one call does 12 pairs at most. No row has 13 pairs. | USER, S8c |
| 2026-11-13 | Q-S8c-19 (a): the sentence of `docs/host/CAPABILITY.md` that `langc eval test/ir/spine.lang foldOnes 4294967296` stops with `OOM` is removed. It was stale: the check refuses that file with `REFUSE_FORMER`, thus the evaluation does not start. The arena sentence before it stays. Not chosen: (b) a new sentence with a command that stops with `OOM` at the 2 GiB arena. | USER, S8c |
| 2026-11-14 | S8c2 survey, Q-S8c2-1 "Keccak ZK" (Recommended): the guest verifier checks UltraHonk proofs with the keccak transcript and zero knowledge (the bb target `evm`). | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-2 "One batch inversion" (Recommended): the field work is a guest verifier with one batch inversion, not a mirror of the Solidity contract. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-3 "Own eval call" (Recommended): one proof check for each eval call. `settle` takes the checked statement. The build designs the hand-over (Q-S8c2-5). | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-4 "No native, fuel stops" (Recommended): no new builtin and no constant cap on L. A circuit that is too large gives `EVAL_FUEL`. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-5 "H1 Statement word" (Recommended): the check call gives `accept Fe d` (d is the public input, one `Fe`). `settle` and its tails get one more parameter `z : Fe`. The flag of check 4 is `sAnd` of the Schnorr owner check and `feEq z (itStmt i)`, with the reason `badProof`. The S1 laws keep their shape. The host carries the word between the two eval calls. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-6 "Guest defs" (Recommended): the proof, the VK and the public input are literal Word lists in `test/crypto/honk.lang`. The rows are closed defs. A changed row takes one Word argument that the def xors into one fixed Word. No change of `ENTRY_PARAMS_MAX`. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-7 "Hand copy" (Recommended): FA uses the Noir hand copy of Poseidon t = 3 with the 204 constants of Q-S8b-5. A gate row compares the constant text with the guest constants. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-8 "Real proof, L = 22" (way (i)): the FB proof is a real bb proof at L = 22. The USER allows one bb run above the 4 GB memory limit of a run. The FB Noir source is the source of that run, and the FB Word lists come from its output (proof, VK, public inputs). | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-9 "Measured + split note" (Recommended): `docs/VALIDATION.md` and this plan give the largest L that the build measures in the fuel (the plan estimate is L = 20) and say that no constant caps L (Q-S8c2-4). A relation above the limit must be split into several proofs, one eval call each. The TFHE share relation gets an open item for S12 (OI-24). | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-10 "No skip-zero" (Recommended): the batch inverts all 12L + 260 denominators, as the contract does. The verifier has no skip-zero part. | USER, S8c2 |
| 2026-11-14 | S8c2 survey, Q-S8c2-11 "test/crypto/honk/" (Recommended): `test/crypto/honk/fa` and `test/crypto/honk/fb` hold `main.nr`, `Nargo.toml` and `Prover.toml`, with one make script that prints the Word lists. The gate does not run it. | USER, S8c2 |
| 2026-11-23 | S8c2 u4, ruling A (RAISE): the arena limit of `langc` is 4 GiB (`ARENA_LIMIT_BYTES`, 2 GiB before). USER word "Raise to 80M": the evaluation fuel is 80000000 steps (`EVAL_FUEL_STEPS`, 40000000 before). Reason: the FA delta row `hkFaDlOk` of `test/crypto/honk.lang` (one `feInv`) stopped at the 2 GiB arena, and the FA relation sum row `hkFaRelD` stopped at 40000000 steps. With the new limits each row gives 1: `hkFaDlOk` in 2.60 s with a peak footprint of 3.24 GB, `hkFaRelD` in 2.59 s with 3.46 GB. The gate row `pairing fuel` now has 28 pairs: after the check of `test/crypto/pairing.lang`, one call of `pairingCheckC` does 26 pairs at most. Not chosen: (B) a delta with no `feInv`; (C) a `langc` change; (D) rows on parts of the verify. | USER, S8c2 |
| 2026-11-26 | S8c2 u6, Q-S8c2-u6-1 (a): the FA accept row uses the z form (a closed term of the verifier chain under a binder `z`) on the closed defs of u5 only. A fine bisect comes first. No src change and no u4 def change. | USER, S8c2 |
| 2026-11-26 | S8c2 u6, Q-S8c2-u6-2 (a): the guest gives `badProof` when a limb of the pairing point object is not 0. The FA and FB limbs are all 0. Reason: this is narrower than the contract and sound, because the relation circuit has no recursion. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-4 (a) (Recommended): the evaluation fuel is 160000000 steps (`EVAL_FUEL_STEPS`, 80000000 before). Reason: with the pair defs of part C, the check of `test/crypto/honk.lang` uses more than 37966000 steps, and the P_0 rows (`hkP0XV`, `hkP0YV`, `hkP0XM`) stopped at 80000000 steps. `prPccFuel` has 57 pairs (28 before), thus the gate row `pairing fuel` gives `EVAL_FUEL` again. The arena limit stays 4 GiB. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-7 (a): the arena limit of `langc` is 5 GiB (`ARENA_LIMIT_BYTES`, 4 GiB before). Reason: the FA accept row `zkFaV` did not fit in the 4 GiB arena (`OOM`). The verifier also gets the inverse of the public inputs delta from the one batch inverse (`hkBInv`) of the Shplemini step (`hkDlNd`, `hkDeltaN` and `hkDeltaNd` in `domain/domain.lang`), thus it does one field inverse less. With the two changes, `zkFaV` gives 1 at a peak footprint of about 6.7 GB. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-3 (a): measure first. No src change. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-5 (a): the FA accept row did not fit in the 4 GiB arena. A stage probe in a work copy comes first: rows that run `zkVrfF` up to each stage (decode, header and public inputs, transcript, sumcheck, batch inverses, constraints, MSM, pairing) give the peak of each stage. Then a closed term of the chain goes under `z`, or a value that is computed two times is shared. No src change. Not chosen: (b) a larger arena in `src/main.c` (Q-S8c2-u6-7 later); (c) other. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-6 (a) "Probe, then both": a probe of the batch inverse cost against the list length (1, 2, 4, 8, 16, all) and of the `feInv` count of the sumcheck end and the delta, then a linear batch inverse and the inverse of the public inputs delta in the one `hkBInv` batch. The `domain/domain.lang` defs can change. No src change. Not chosen: (b) a shared `feInv` only; (c) a linear batch inverse only; (d) a larger arena. | USER, S8c2 |
| 2026-11-29 | S8c2 u6, Q-S8c2-u6-8 (a): a stage probe on the FB lists finds the `zkVrfF` step that rejects. Steps 1 to 11 pass and the pair check stops, because `hkCommits` and the KZG index 23w are for n = 11. Not chosen: (b) accept 0 as the FB result with no probe; (c) other. | USER, S8c2 |
| 2026-11-29 | S8c2 u7, Q-S8c2-u7-1 (a) "One def with n" (Recommended): `hkCommits` and `hkMsm` get a first argument `n : Word`, and one new def `hkPtSeg`. `zkVrfF` gives n; the FA row defs `hkP0G` and `hkPairG` give `wSub 11w z`. Not chosen: (b) a second def (`zkCommits`, `zkMsm`) for `zkVrfF` only. | USER, S8c2 |
| 2026-11-29 | S8c2 u7, Q-S8c2-u7-2 (a) (Recommended): the two F-3 rows are defs next to `prPccFuel` in `test/crypto/pairing.lang`, and their check is the 57 pair check (the `prPccFuel` flag). Not chosen: (b) `test/crypto/honk.lang` with `zkVrf` on the FB lists as the check. | USER, S8c2 |
| 2026-11-29 | S8c2 u7, Q-S8c2-u7-3 "Accept row only" (Recommended): the FB row is the value row `zkFbV 0w => 1` (a second accepted proof, n = 22). No honk-level fuel row. The `EVAL_FUEL` evidence in the gate is `prPccFuel` and the F-3 row `prF3And`. A docs text that says that the FB row gives `EVAL_FUEL` becomes "accept". Not chosen: (b) the accept row and two FB mutant rows; (c) the accept row and a def that does the FB verify k times to the end of the fuel. | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-1 (a): a new def `itStmt` = `itMsg i`. | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-2 (a): `z` is the last parameter of `settle`. The `n1Reused` path binder `z` becomes `z1`. | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-3 (a): `gsFill` and `g2Same` give `(itStmt i)`. No `Entry` change. | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-4 (a): the two statement rows are in `examples/spend.lang` and `test/eval/expect.txt` (`stmtA` is the literal d, and `stmtRow` takes one Word argument). | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-5 (b): the share check call with the reason `badShare` comes now, in `test/crypto/honk.lang`, with one reject row. Its consumer stays an open item (OI-23). | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-6 (a): `stmtRow` stays (one Word argument). Two row defs follow it: `stmtSameRow` (`stmtRow 0x00000000w`) and `stmtFlipRow` (`stmtRow 0x00000001w`). `spend stmtSameRow` gives the accept value of the base row, and `spend stmtFlipRow` gives `reject Outcome badProof`. Not chosen: (b) a `check.c` change; (c) a Word result. | USER, S8c2 |
| 2026-11-30 | S8c2 u8, Q-S8c2-u8-7 (a): the new def is `zkShare` (the `zkCheck` type and body with the reason `badShare`), and the row def is `zkShareRow`. The one reject row is the FA key and the FA proof with the FB public inputs in place of the FA public inputs (a valid proof that does not prove this statement); the result is `reject Fe badShare`. | USER, S8c2 |
| 2026-12-01 | S8c2 u9, Q-S8c2-u9-1 (a): each S8c2 question that the USER ruled gets a row in this table. A question with no ruling gets no row. | USER, S8c2 |
| 2026-12-01 | S8c2 u9, Q-S8c2-u9-2 (a): the VALIDATION trace paragraph gives the date of the forge run and the forge command line. It says that the trace contract is not in this repository. | USER, S8c2 |
| 2026-12-01 | S8c2 u9, Q-S8c2-u9-3 (a): a new OI-24 after OI-23 for the S12 TFHE share relation. The relation is larger than L = 22, and S12 measures it. Above the limit, the relation is several proofs with one eval call each. | USER, S8c2 |
| 2026-12-01 | S8c2 u10, Q-S8c2-u10-1 (a): two new honk rows. `zkCheckRow` is `zkCheck` on the FA key, the FA proof and the FA public inputs (a full verify); the result is `accept Fe` with the `hkKNu` value. `zkCheckBadRow` is `zkCheck` on the FA key and the FA proof with the FB public inputs; the result is `reject Fe badProof`. The crypto oracle rows go from 949 to 951. | USER, S8c2 |
| 2026-12-01 | S8c2 u10, Q-S8c2-u10-2 (a): `test/gate.sh` pins the crypto row count. After the `crypto oracle` line, the gate adds one FAIL when the count is not 951. | USER, S8c2 |
| 2026-12-01 | S8c2 u10, Q-S8c2-u10-4 (a): `hkShBEv` in `domain/domain.lang` gets the start index 1 + 9n of the batched evaluation from the length n of `hkTrUs r`. It does not use the fixed index 100 (correct for n = 11 only). | USER, S8c2 |
| 2026-12-02 | S8d survey, Q-S8d-1 "(a) Port gavel form" (Recommended): ChaCha20 of RFC 8439 as guest defs over `Word` with no C builtin, family `Seed` (8 Words), `sdExpand` (key = seed, nonce = (stream tag, 0, 0), counter = block index, out = 16 Words), kit rows in `test/crypto/chacha.lang` and C oracle rows in `test/cryptotool.c` with the RFC 8439 sec 2.1.1, 2.3.2 and 2.4.2 answers. The checker, the lowering and the Wasm entry do not change; the entry input of the seed comes with S9. | USER, S8d |
| 2026-12-02 | S8d survey, Q-S8d-2 "(a) n-of-n attestations" (Recommended): the MPC output check has the gavel `outcomeAtt` shape. Each member signs the output message (tag, run id, output digest) with Schnorr, and the check needs all n distinct members. A missing signer is a liveness fault (OI-12). | USER, S8d |
| 2026-12-02 | S8d survey, Q-S8d-3 "(b) Also wire zkShare now" (not the recommended option, which was (a)): both new checks are kit defs with rows; new OI-25 (the consumer of `sdExpand`, S14b) and OI-26 (the consumer of `mpcAtt`, the T4 path, S14b). S8d also connects `zkShare` into `settle` and closes OI-23. | USER, S8d |
| 2026-12-02 | S8d survey, Q-S8d-4 "(a) One commit" (Recommended): S8d is one staged commit. | USER, S8d |
| 2026-12-02 | S8d u1, Q-S8d-u1-1 (a) (Recommended): the non-row Honk verifier defs and `zkShare` move into `domain/domain.lang`; `shareVk : WLL` is a domain constant (the FA key as a stand-in until S12; `test/crypto/honk.lang` sets `hkFaVk := shareVk`); `test/crypto/honk.lang` keeps the fixtures (`hkFa*`, `hkFb*`) and the rows. | USER, S8d |
| 2026-12-02 | S8d u1, Q-S8d-u1-2 (a) (Recommended): new family `Share := share (shN : Word) (shPub : WLL) (shPrf : WLL)` as the last `settle` input (`settle p b i q c h z e`), verified with `shareVk`. S8d does not bind `shPub` to the intent (S12 gives that bind; OI-24). | USER, S8d |
| 2026-12-02 | S8d u1, Q-S8d-u1-3 (a) (Recommended): the `settle` check order is `reused`, `expired`, `badPair`, `badProof`, `badCert`, `badShare`, `belowFloor`, with the new tail `settleShare`. | USER, S8d |
| 2026-12-02 | S8d u1, Q-S8d-u1-4 (a) (Recommended): `msOutput r d` uses `msWord` tag 4; `mpcAtt m r d s` is `htLe (mbLen m) (ctCount m (msOutput r d) s)` with new `mbLen`; the fixture uses n = 4 (`fxKey1` to `fxKey4`, run id 1, digest 2) and 9 rows in `test/crypto/att.lang`. | USER, S8d |
| 2026-12-02 | S8d u4, Q-S8d-u4-1 (a): add `(efShare : Share)` to `enFill` and `(e : Share)` to `gsFill` (updates `Entry`, the replay laws, `examples/spend.lang`, `examples/swap.lang` and the 7 `bound-*` check files). `hkFaProof` stays out of `domain/domain.lang`; `examples/spend.lang` holds its FA share fixture. | USER, S8d |
| 2026-12-02 | S8d u4, Q-S8d-u4-2 (a): add `domain_global(m, h, "settleShare")` to `bound_domain` in `src/front/check.c`, with the refusal fixture `test/check/bound-settle-share.lang` (`REFUSE_BOUND`). | USER, S8d |
| 2026-12-02 | S8d u4, Q-S8d-u4-3 (a): move the 25 `zkShare`-closure defs and `zkCheck` (26 defs) into `domain/domain.lang`; mark `zkVrf` and `shareVk` as `opaque def` (Q-S8b2-38 (a)) so check conversion does not unfold `zkVrfF` or walk `shareVk`. | USER, S8d |
| 2026-12-02 | Q-S9-1 "(a) Kernels + helpers (Recommended)": each native op (`feMulC`, `ptMulC`, `poseidon2C`, `schnorrCheckC` with an inner keccak-f, `pairingCheckC`) is a hand-written Wasm kernel emitted by `wasm.c` (`IR_STMT_KERNEL`); the C builtin stays and the guest def stays the specification. IR CALL helpers (sealed defs, one module function per def) handle large guest defs such as the Honk verifier. Changes Q-S8b2-10 (a), Q-S8b2-30 (a), Q-S8b2-36 (a) and Q-S8c-3 (a) in S9b; the 4 HOST-LIMIT `ir refusals` rows retire in S9b (Q-S9b-2 (a)). | USER, S9 |
| 2026-12-02 | Q-S9-2 "(a) S9a to S9d (Recommended)": split S9 into four commits. S9a = host-form ABI and kernel lowering (run-time elim, bounded walk, memory export, slots, status, the `Seed` slot), no crypto; S9b = crypto kernels, helpers and `gsAmend` with the certificate check; S9c = `settle` with the Honk share check; S9d = replay in step form. Each slice is one commit with its own plan. | USER, S9 |
| 2026-12-02 | Q-S9-3 "(a) Slots, 24 out words (Recommended)": exported linear memory; 24 out words at bytes 0 to 191; host region at byte 192; fixed slots in binder order (a record is its leaf words; a list is a count word and B cells of k words); list bounds per family (16 for `Members` and `Sigs`, 1024 for the rest); status 0 = ok, 1 = bound or tag guard, 2 = law fails; replay = one call per `Log` entry, host keeps `GovState`. | USER, S9 |
| 2026-12-02 | Q-S9-4 "(a) Fixed slot in S9a (Recommended)": a wrapper that takes a `Seed` has it as its first parameter, so its 8 words (one i64 each, low 32 bits kept) are the first slot at byte 192. S9a adds the kit T1 entry `sdExpandT1` (`Seed`, block index, tag -> 16 out words) with D rows against `langc eval` and G rows of the RFC 8439 answers. OI-25 stays open for the S14b consumer. | USER, S9 |
| 2026-12-02 | Q-S9a-1 "(a) Verdict status 2 + out 0 = reason (Recommended)": for `Verdict A`, `accept a` returns status 0 with `A` at `out 0..` (no tag word), and `reject why` returns status 2 with `out 0 = why` (`Reason` tag 0 to 9, rest 0). For `Sum Unit R`, `inr r` returns status 0 with `R` at `out 0..`, and `inl unit` returns status 2 with no out words. `langc eval` prints `2 <why>` for `Verdict` reject and `2` for `Sum Unit R` `inl`; `test/run-wasm.mjs` uses `err:1`. | USER, S9a |
| 2026-12-02 | Q-S9a-2 "(a) Batch langc eval PROG - (Recommended)": add `langc [--kit] eval PROG -` stdin batch mode (checks `domain/domain.lang` and `PROG` once, resets fuel and depth per line) in `src/main.c` and `src/front/check.c`, and use it in `test/gate.sh` for S9a `hostrows` D rows and the per-module `differential` loop. | USER, S9a |
| 2026-12-02 | Q-S9a-3 "(a) 64 MiB notraptool, Liftoff Node, ENTRY_PARAMS > 512 (Recommended)": raise `test/notraptool.c` `MODULE_MAX` to 64 MiB (`1 << 26`), pass `--liftoff-only --wasm-lazy-compilation` to `node` for `test/run-wasm.mjs` in `test/gate.sh`, keep `ENTRY_PARAMS_MAX = 512` (Q-S8c-15 (a): `pairing.lang` `prPcc10` has 480 `Word` params) and add the `ENTRY_PARAMS` refusal above 512 (`src/front/codes.c` hint, `test/ir/entryparams.lang`). | USER, S9a |
| 2026-12-02 | Q-S9a-4 "(a) List bounds, Height < 2^32, tagged sums, no 1-ctor out tag (Recommended)": `LIST_BOUNDS` = `Members`: 16, `Sigs`: 16, `Spent`: 1024, `Pairs`: 1024, `Accts`: 1024; defer `Share` wire list and `L` bound (OI-24) to S9c; guard `Height` slot inputs `< 2^32` (status 1 if `>= 2^32`); allow fixed-width tagged sums (`Statement`, 20 words) in slots; omit the redundant 0 tag word on 1-ctor record outputs (`CcSt` = 16 out words for `sdExpandT1`). | USER, S9a |
| 2026-12-03 | Q-S9b-1 "(a) Book-free gsAmendT1 (Recommended)": `domain/t1.lang` adds the 6-arg `gsAmendT1 : Params -> Params -> Height -> Amendment -> Certificate -> Height -> Verdict Height` (7597 slot words, 1 out word `prT (ssNext s')`, `err 1`); it checks `htLe tMin` (`belowTMin`) and `pcIn` (`badPrice`) on both `cur` and `next` and calls `gsAmend (govState cur next at bkZero) a c h`; zero new family in `domain/domain.lang`. | USER, S9b |
| 2026-12-03 | Q-S9b-2 "(a) Positive old rows + kernel/pairing split (Recommended)": retire the 4 HOST-LIMIT `ir refusals` rows in `test/gate.sh` (14 to 10); keep `test/ir/ptmulc.lang`, `p2c.lang`, `scc.lang` and `pcc.lang` as positive `ir lowerings`, `wasm-validate` and `notraptool` rows; add separate `test/ir/kernel.lang` (4 KiB scratch, 4 non-pairing kernels and helpers) and `test/ir/pairing.lang` (64 KiB scratch, `pairingCheckC`) `hostrows` modules. | USER, S9b |
| 2026-12-03 | Q-S9b-3 "(a) Pure S9b helpers + in_helper guard (Recommended)": raise `SEAL_MAX` to 32, set `HELPERS_MAX` to 64 and `HELPER_ARGS_MAX` to 8; lower `amToFr`, `htToFr` and `natToFr` directly via `word_to_fr`; add pure S9b `HELPER_DEFS` (`keyEq`, `smEq`, `smMsg`, `pcIn`, `feAdd`, `feSub`) with `FLAG_DEFS` (`keyEq`, `smEq`, `pcIn`) heap restore and closed-modulus `mask = 6`; refuse `word_bound` and host-bounded `elim_walk` when `in_helper` is set (1 Wasm global); defer `IR_STMT_PUT` loop-accumulator helpers to S9c. | USER, S9b |
| 2026-12-03 | Q-S9b-4 "(a) Direct headers, 63-bit Frobenius, unrolled Poseidon (Recommended)": include `front/poseidon_c.h` and `front/pairing_c.h` directly in `src/wasm.c`; emit the 63-bit Frobenius G2 subgroup check (`pr_c_x`, `pr_c_frob`) and unroll the 65 rounds of `poseidon2C` over a 192 B scratch buffer with `ps_pow5` and `ps_mix`; use 4 KiB non-pairing and 64 KiB pairing scratch tiers, no Data section, and zero new opcodes in `src/wasmop.h`. | USER, S9b |
| 2026-12-04 | Q-S9c-1 "(a) Split S9c into S9c1 and S9c2 (Recommended)": split S9c into two commits: S9c1 adds one-level bounded nested list slots, the loop form port with accumulator-passing elims, IR CALL helpers and the `test/ir/honk.lang` piece module; S9c2 adds `settleT1`, full `zkVrf` lowering, rows, mutants and docs. | USER, S9c1 |
| 2026-12-04 | Q-S9c-2 "(a) One-level nested list slots and WL 64 / WLL 44 (Recommended)": allow one level of bounded nested list in input slots (`1 + B_inner * k` words per inner list cell, inner count above `B_inner` gives status 1); add `WL` 64 and `WLL` 44 to `LIST_BOUNDS` (covers `n <= 22`, the FB bound of OI-24, `Share` = 5723 slot words); `shN > 22` rejects `badShare` before the verifier. | USER, S9c1 |
| 2026-12-04 | Q-S9c-3 "(a) Loop form port with accumulator-passing elims (Recommended)": port `IR_STMT_PUT`, `LOOP_DEFS`, step helpers and accumulator slots to `src/front/lower.c`, and extend the form to accumulator-passing elims (`A -> B` motive whose body is a tail call of `ih`) over host lists, closed spines and run-time lists; zero changes to `domain/domain.lang`. | USER, S9c1 |
| 2026-12-04 | Q-S9c-4 "(a) keccak-f IR CALL helper (Recommended)": lower the Honk transcript keccak-f permutation as an IR CALL helper (one body of about 91 KB, called across transcript blocks); zero new C builtins or Wasm kernels. | USER, S9c1 |
| 2026-12-04 | Q-S9c-5 "(a) Verdict (Sum Unit Unit) output for settleT1 (Recommended)": `settleT1` returns `Verdict (Sum Unit Unit)` (`out 0` = 1 for settled or 0 for unfilled, `err 1` for `Reason` on status 2); the host computes the two `Transfer` records from the intent and quote (`settleOut`). | USER, S9c1 |
| 2026-12-04 | Q-S9c-6 "(a) Re-check Params laws in settleT1 (Recommended)": `settleT1` checks `htLe tMin (prT p)` (`belowTMin`) and `pcIn (prPrices p)` (`badPrice`) on the untrusted host `Params` before it calls `settle`, as `gsAmendT1` does. | USER, S9c1 |
| 2026-12-04 | Q-S9c-7 "(a) settleT1 in domain/t1.lang (Recommended)": place `settleT1` in `domain/t1.lang` so T1 stays one Wasm module (`t1.wasm` moves to the 64 KiB scratch tier and 8 or more pages). | USER, S9c1 |
| 2026-12-04 | Q-S9c-8 "(a) D rows for cheap paths, G rows for full verify (Recommended)": run differential D rows against `langc --kit eval` only where eval stays cheap (rejects before or at decode and `test/ir/honk.lang` pieces); run golden G rows (Node only) for full-verify paths, with expected answers from the S8c2 eval facts (FA accept and `zkShareRow` `badShare`). | USER, S9c1 |
| 2026-12-04 | Q-S9c-3r "(a) Two loop shapes in lower.c (Recommended)": keep zero changes to `domain/domain.lang` and support two loop shapes in `src/front/lower.c`: shape T (pontoon loop form with k accumulators up to `ACC_SLOT_WORDS_MAX`, early exit via done word and result in slot, per-step heap-mark reset) for tail folds (`kcPutWl`, `kcPutWll`, `hkPtAt`, `hkMsmL`, `hkSrGo`), and shape N (two-pass up-walk: pass 1 pushes fixed-size frames to a heap stack, pass 2 pops and runs the cons arm with `ih` bound to the previous result, no pass-2 heap reset, static heap bound) for non-tail folds (`wlFesOn`, `wllFes`, `hkPtSeg`, `hkPtApp`, `hkNtGo`, `hkBInvOn`, `hkShFoldOn`, `hkMonts`); split U3 into U3a (loop port and shape T) and U3b (shape N); keep D rows against `langc --kit eval` of the original defs. | USER, S9c1 |
| 2026-12-04 | Q-S9c-u3b-1 "(a) Raise SEAL_MAX to 64 (Recommended)": raise `SEAL_MAX` from 32 to 64 in `src/front/core.h` so `LOWER_SEALED_DEFS` holds all 47 open-list loop and helper defs reachable from `zkVrf` (25 existing plus 9 unsealed shape T defs and 13 shape N defs). | USER, S9c1 |
| 2026-12-04 | Q-S9c-u3b-2 "(a) Separate LOOP_BOUNDS table in lower.c (Recommended)": add a separate `LOOP_BOUNDS` table in `src/front/lower.c` (`FeL` 512, `PtL` 128) with `loop_bound` falling back to `family_bound`; use it only in loop drivers and non-word `elim_walk` list builders (overflow returns status 1), leaving `LIST_BOUNDS`, the host slot ABI and helper rules unchanged. | USER, S9c1 |
| 2026-12-05 | Q-S9d-1 "(a) One govStepT1 entry (Recommended)": add ONE host-form step entry `govStepT1 : GovState -> Entry -> Verdict StepOut` (slot 31558) in `domain/t1.lang`; keep `gsAmendT1` and `settleT1` unchanged as sub-step entries so pinned S9b and S9c rows stay intact. | USER, S9d |
| 2026-12-05 | Q-S9d-2 "(a) Two out words StepOut (Recommended)": return 2 out words `StepOut` (`soNext` for `h > ssAt` and `soPaid` for settled fill). The host checks `soNext` against the height comparison and validates the `soPaid` flag against the entry tag. | USER, S9d |
| 2026-12-05 | Q-S9d-3 "(a) Keep 1024 Book bounds (Recommended)": keep `Accts` 1024 and `Spent` 1024 in `LIST_BOUNDS`. The host halts with a bound error when the updated Book exceeds either cap. | USER, S9d |
| 2026-12-05 | Q-S9d-4 "(a) Lockstep host model in guest language (Recommended)": add `HParams`, `HState`, `hpForget`, `hsForget`, `hsApply` and `lsGo` to `domain/domain.lang` with guest-language `Path` laws and eval rows in `examples/params.lang` and `examples/spend.lang` proving the host rules match `govReplay`. | USER, S9d |
| 2026-12-05 | Q-S9d-5 "(a) Step core in domain.lang (Recommended)": define `StepOut`, `stNext`, `stPaid` and `govStepOut` in `domain/domain.lang` section 7 so the lockstep model calls the exact T1 function; `govStepT1` in `domain/t1.lang` is a one-line wrapper. | USER, S9d |
| 2026-12-05 | Q-S9d-U5-1 "(a) Check non-empty D-row wants and add fiNext (Recommended)": update `test/gate.sh` `hostrows` to also check a D row against its want when the want is not empty; fill the 23 `govStepT1` D-row wants from design wants (older D rows keep an empty want) and add `fiNext` (G row `0 1 1`, fill above `ssAt` whose certificate is valid only under `ssNext`; 90 to 91 rows), killing `m1c`, `m2`, `m3` and `m7` in gate form. | USER, S9d |
| 2026-12-05 | Q-S9d-U5-2 "(a) Grant full sequential test/gate.sh (Recommended)": run the full `test/gate.sh` sequentially including the 11 older pre-S9d `examples/spend.lang` rows of `test/eval/expect.txt` that exceed 4 GiB RSS in eval (one process at a time, bounded by the 5 GiB eval arena), matching S9c close practice. | USER, S9d |
| 2026-12-06 | Q-S10-1 "(a) Port pontoon-lang wasm_interp (Recommended)": port `wasm_interp.{h,c}` from the committed `5fec518` blob (same 37 opcodes as `src/wasmop.h`, decode once, step limit, bounds checks, u64 host API) into `src/barterd/`. | USER, S10 |
| 2026-12-06 | Q-S10-2 "(a) Text log format (Recommended)": use ASCII LF-terminated text logs with sparse `OFF:W,W,...` slot-image groups per record (`barter-log 1 <ABI>`, `genesis`, `fill|amend|deposit|withdraw`), so C needs no domain field layout knowledge. | USER, S10 |
| 2026-12-06 | Q-S10-3 "(a) Loopback barterd serve plus one-shot barterd price (Recommended)": `barterd serve --port P` binds `127.0.0.1` only, keeps replay state in memory, polls appended complete lines before each answer, and shares its code path with one-shot `barterd price`. | USER, S10 |
| 2026-12-06 | Q-S10-4 "(a) Price answer returns H, AT, ssCur and ssNext (Recommended)": reply `price H AT C0 C1 C2 N0 N1 N2` (or latched `error CODE`) so S16 can rule OI-18 with no `barterd` change. | USER, S10 |
| 2026-12-06 | Q-S10-5 "(a) Genesis Params on line 2 of the log (Recommended)": read genesis `Params` from the `genesis` line of the log and judge it with the all-zero deposit probe at height 0. | USER, S10 |
| 2026-12-06 | Q-S10-6 "(a) Hand-written layout.h with ABI pin (Recommended)": pin `LAYOUT_ABI_LINE` in `src/barterd/layout.h` and verify it in `test/gate.sh` against `langc --kit abi domain/t1.lang` (zero edits to `src/front/*`, `src/wasm.c`, `src/wasmop.h`). | USER, S10 |
| 2026-12-06 | Q-S10-7 "(a) Full barterd call gate coverage under 1800 s threshold (Recommended)": run ALL 297 D and G host rows and ALL 1846 grid differential rows under `barterd call` in `test/gate.sh` (measured added wall about 90 s, below the 1800 s cap). | USER, S10 |
| 2026-12-06 | Q-S10-U5-1 (D-U5-1) "(a) Keep pinned dump cells in test/barterd/expect.txt (Recommended)": compare `barterd replay --dump 0:25105` against the 497 pinned nonzero `cell` lines in `test/barterd/expect.txt` across 3 dump blocks (`replayRow.log`, `replaySame.log`, `stepFresh.log`), verified against guest lockstep eval and `test/eval/expect.txt`. | USER, S10 |
| 2026-12-06 | Q-S10-U5-2 (D-U5-2) "(a) Keep S10 and Q-* tags in gate and review comments (Recommended)": keep the `S10`, `Q-S10-6 (a)`, `Q-S10-7 (a)` and `Q-S0-17 (b)` tags in the new comments of `test/gate.sh` and `test/review.sh`, matching existing `S9a` to `S9d` comments. | USER, S10 |
| 2026-12-06 | Q-S10-U6-1 "(a) Grant full sequential make check (Recommended)": run the full `make check` (`test/gate.sh` with all 193 `test/eval/expect.txt` rows, including the 11 pre-S9d over-cap `examples/spend.lang` rows, sequentially inside the 5 GiB eval arena), matching S9d close practice Q-S9d-U5-2. | USER, S10 |
| 2026-12-06 | Q-S11-1 "(a) Two T5 producers (Recommended)": produce static facts from `langc [--kit] report PROG` (`barter-t5-static-v1`) and replay verdicts from `barterd replay --json MODULE.wasm LOG` (`barter-t5-replay-v1`), with no law count in `barterd`. | USER, S11 |
| 2026-12-06 | Q-S11-2 "(a) Single-line fixed-key buffered JSON (Recommended)": write one LF-terminated JSON line in fixed key order, built in memory before writing so stdout never holds a partial record. | USER, S11 |
| 2026-12-06 | Q-S11-3 "(a) Guest words as decimal strings, host counts as numbers (Recommended)": encode every guest word as a decimal string so u64 prices and heights stay exact in `jq` and JavaScript, and encode host and compiler counts as JSON numbers. | USER, S11 |
| 2026-12-06 | Q-S11-4 "(a) JSON line on exit 0, 1 and 3 from the engine (Recommended)": print the JSON line whenever `replay_run` ran (accept, reject or engine halt) and leave stdout empty on exit 2 and on module load, validate or ABI pin failures. | USER, S11 |
| 2026-12-06 | Q-S11-5 "(a) One verdicts row per judged entry with height (Recommended)": emit one `verdicts` row per judged entry holding its height word, and emit `GovState` image facts (`head`, `accts`, `spent`, `at`, `cur`, `next`) on accept only. | USER, S11 |
| 2026-12-06 | Q-S11-6 "(a) Fixed liveness object for OI-12 in both reports (Recommended)": emit the fixed OI-12 `liveness` object in both T5 reports, with `"protocol":"WRK"` in the static report only. | USER, S11 |
| 2026-12-06 | Q-S11-7 "(a) Checked-module law counts, pinned group table and PLAN buckets (Recommended)": count domain and program laws from the checked module, group the 24 domain laws via a pinned name table with `unclassified`, and include the PLAN section 6 buckets table. | USER, S11 |
| 2026-12-06 | Q-S11-8 "(a) Refuse --json with --dump as usage error (Recommended)": reject `barterd replay --json --dump` with exit status 2 and empty stdout. | USER, S11 |
| 2026-12-06 | Q-S11-9 "(a) Single C test driver test/reporttool.c (Recommended)": run golden, RFC 8259 grammar and text-parity checks in C (`build/reporttool`), wired into `test/gate.sh` through `bd_tool` lines only. | USER, S11 |
| 2026-12-07 | Q-S11-U6-1 "(a) Grant full sequential make check (Recommended)": run the full `make check` (`test/gate.sh` with all 193 `test/eval/expect.txt` rows, including the 11 pre-S9d over-cap `examples/spend.lang` rows, sequentially inside the 5 GiB eval arena), matching S10 close practice Q-S10-U6-1 and S9d close practice Q-S9d-U5-2. | USER, S11 |
| 2026-12-07 | Q-S12-1 "(a) `langc [--kit] noir PROG` library stdout (Recommended)": write one Noir library module (`lib.nr`) to stdout (gavel-lang form); `langc` keeps no directory writes, adds `REFUSE_NOIR` for duplicate Noir `Params` names or counts above `u32`. | USER, S12 |
| 2026-12-07 | Q-S12-2 "(a) Pure addition at S12; bind at S13 (Recommended)": ship T2 relation export, KAT, offline `nargo`/`bb` tests, measures and proofs of record with zero edits to `domain/domain.lang` code, `t1.wasm` or replay goldens; move real `shareVk`, `shPub` bind, real `itStmt` and `zkCheck` `d`-to-`pub` bind to S13 once TFHE parameters are fixed (OI-14, OI-24, OI-27). | USER, S12 |
| 2026-12-07 | Q-S12-3 "(a) One public `Field` word `d` per relation (Recommended)": each relation takes one public `Field` input `d` (`public_inputs` = 32 bytes big-endian, key header count 9); sealed amounts enter as blinded Poseidon commitments `cm(v, rho)` folded into `d`. | USER, S12 |
| 2026-12-07 | Q-S12-4 "(a) `r_intent` checks ranges and commitment openings (Recommended)": prove `a >= 1`, `m <= so` and `stmt(ms_intent(...), cm(a, rho_a), cm(m, rho_m)) == d`; owner signature verification stays Schnorr in `domain/domain.lang`. | USER, S12 |
| 2026-12-07 | Q-S12-5 "(a) Port gavel-lang `r_elig` at DEPTH = 8 (Recommended)": prove Merkle membership in `root` and per-member per-statement handle `hu` folded with `sm` into `d`; no guest consumer at S12 (OI-27). | USER, S12 |
| 2026-12-07 | Q-S12-6 "(a) Generic `r_share` with test defaults; measure candidate (Recommended)": port gavel-lang `r_share<N>(q, bnd, ...)` with test defaults (`LWE_N = 8`, `LWE_Q = 2^32`, `LWE_B = 2^10`); fix no TFHE parameter in S12, measure the test profile and the candidate profile (`N = 918`, `q = 2^64`, `bnd = 2^46`) in an external scratch copy, and record S13 packing levers. | USER, S12 |
| 2026-12-07 | Q-S12-7 "(a) Hand-copied circomlib Poseidon with `@PSCONST@` gate compare (Recommended)": emit the Poseidon constants from `src/front/poseidon_nr.h` between `// @PSCONST@` markers and compare byte for byte against `build/poseidongen nr`; zero external Noir git dependencies. | USER, S12 |
| 2026-12-07 | Q-S12-8 "(a) Bytes-only Noir gate rows and full sequential make check (Recommended)": `test/gate.sh` checks bytes only (no `nargo` and no `bb`); run `nargo` and `bb` offline through `noir/make.sh`; allow the 11 pre-S9d over-cap `examples/spend.lang` rows in sequential `make -B check` as in Q-S11-U6-1 (a). | USER, S12 |
| 2026-12-07 | Q-S12-U5-1 "(a) Keep `CRS=DIR` in `noir/make.sh` (Recommended)": keep optional `CRS=DIR` (`-c "$CRS"` on `bb prove`) in `noir/make.sh` for offline local-CRS proving, matching `test/crypto/honk/fa/make.sh`, and document `CRS=DIR` in `docs/NOIR-RELATIONS.md` and `docs/VALIDATION.md`. | USER, S12 |
| 2026-12-07 | Q-S12-U5-2 "(a) Accept the candidate ladder fit at N = 918 (Recommended)": do not run above the 4 GiB cap for `r_share` at `N = 918` with `nargo 1.0.0`; record the measured ladder (`N = 16, 64, 128, 256` at `q = 2^64`, `bnd = 2^46`) and state plainly that `N = 918` (`circuit_size = 3443229`, `n = 22`) is extrapolated. | USER, S12 |
| 2026-12-07 | Q-S13-1 "(a) Split S13a and S13b (Recommended)": ship S13a (T3 TFHE circuit export, pure addition) before S13b (packed share relation, real key, and guest bind) so the pure addition is committed before fixtures change. | USER, S13 |
| 2026-12-07 | Q-S13-2 "(a) `langc [--kit] tfhe PROG [--amt A] [--ht H]` JSON Lines Boolean gate list (Recommended)": export the `cross` circuit as RFC 8785 JSON Lines (`program`, `circuit`, `committee`) with public and sealed wires (gavel-lang precedent) so a C simulator checks it against the guest. | USER, S13 |
| 2026-12-07 | Q-S13-3 "(a) Two-sealed-input depth rule F1 with ripple-carry trees (Recommended)": count two-sealed-input gates on the longest path to `out` (public-input gates and NOT cost 0), using ripple-carry partial-product trees, adders, and comparator with static bound `2 * (amt + ht + 2) + 2 * clog2(ht) + 1` (measured depth 206 <= 207 at 64 / 32). | USER, S13 |
| 2026-12-07 | Q-S13-4 "(a) Export `cross` only; open item for tally (Recommended)": S13a exports `cross` (`decayTest`) only; the amendment tally moves to open item OI-29 until `domain/domain.lang` defines a tally word. | USER, S13 |
| 2026-12-07 | Q-S13-5 "(a) Fix the gavel-lang TFHE profile for OI-14 (Recommended)": fix `V1_4_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (`LWE_N = 918`, `glwe_k = 1`, `poly_n = 2048`, `q = 2^64`, share noise bound `2^46`, committee cap `1024`, keygen `EXTERNAL`). | USER, S13 |
| 2026-12-07 | Q-S13-6 "(a) Words mod `q`, lever 1 plus one-permutation chain step (Recommended)": threshold key shares are words mod `q` (not binary), so lever 2 (248 binary bits per field element) is recorded as not applicable; S13b packs 3 words of 64 bits per BN254 field element with a one-permutation chain step. | USER, S13 |
| 2026-12-07 | Q-S13-7 "(a) Two public inputs `[it, d]` and `it` compare with no layout change (Recommended)": S13b switches `r_share` to two public inputs `[it, d]` and binds `settleShare` to compare `it` with `itStmt i` without changing slot layout; the full threshold share set and key/ciphertext commitments move to OI-28. | USER, S13 |
| 2026-12-07 | Q-S13-8 "(a) Keep `itStmt` equal to `itMsg` at S13 (Recommended)": keep `itStmt` equal to `itMsg` as an explicit S13 boundary so the real commitment statement word moves with OI-28 into one later layout break. | USER, S13 |
| 2026-12-07 | Q-S13-9 "(a) Real key and one proof from the fixed profile under 4 GiB cap (Recommended)": build `shareVk` and one proof of record offline at the fixed OI-14 profile under the 4 GiB physical RSS cap; stop and ask if any step exceeds the cap. | USER, S13 |
| 2026-12-07 | Q-S13-10 "(a) Record 11 killed + 1 equivalent (`t1`) and name `t1b` (Recommended)": record the measured S13a mutant result as 11 killed plus 1 equivalent (`t1`, NOT costs 1 in `measure_depth`), name killed depth-rule mutant `t1b` (two-sealed OR costs 0) as the stand-in, and state that the "NOT costs 0" clause has no effect on the depth of `cross`. | USER, S13a |
| 2026-12-07 | Q-S13-11 "(a) Grant cap off for `sh test/gate.sh` only at S13a close (Recommended)": keep the 4 GiB physical RSS cap off for the `sh test/gate.sh` step only (covering the 11 pre-S9d over-cap `examples/spend.lang` rows, matching Q-S12-8 (a) and Q-S11-U6-1 (a)) and keep the 4 GiB cap enforced on every other close step. | USER, S13a |
| 2026-12-08 | Q-S13-12 "(a) Grant 8 GiB physical RSS cap (sampler stays on and logs peaks)": grant an 8 GiB physical RSS cap for the D-6 fuel and arena preview and the U5 `langc eval` verifier rows (Honk and spend); keep the 4 GiB cap on every other step and Q-S13-11 (a) for `sh test/gate.sh`. | USER, S13b |
| 2026-12-08 | Q-S13-13 "(a) Grant 8 GiB physical RSS cap (sampler stays on and logs peaks)": grant an 8 GiB physical RSS cap for the U6 `langc eval` verifier rows of `m0`, `d1`, `d1b`, `d2`, `d3`, and `d5` only (U5 peaks of these rows: 5.7 to 6.5 GiB physical); keep the 4 GiB cap on every other U6 step. | USER, S13b |
| 2026-12-08 | Q-S13-14 "(a) 8 GiB, gate only (Recommended)": grant an 8 GiB physical RSS cap (sampler on, peaks logged) for the `sh test/gate.sh` step of the S13b close only (U5 gate peak: 7527.8 MiB physical); keep the 4 GiB cap on every other close step. | USER, S13b |
| 2026-12-08 | Q-S14-1 "(a) bristol PROG (Recommended)": the T4 export CLI is `langc [--kit] bristol PROG [--amt A] [--ht H]`; `PROG` is checked and one strict Bristol Fashion circuit (`cross`) goes to stdout. Edits: sections 8.2, 10, 12. |
| 2026-12-08 | Q-S14-2 "(a) cross only (Recommended)": S14 exports `cross` (`decayTest`) only and OI-29 is extended to name T4; pure addition with zero edits to `domain/domain.lang`, `t1.wasm` and the goldens. Edits: section 13. |
| 2026-12-08 | Q-S14-3 "(a) Six values, T3 order (Recommended)": header `6 A A H H H A` (`o`, `m`, `wl`, `s`, `hc`, `so`, least significant bit first); public values are input wires too; S14b fixes which member feeds each value. |
| 2026-12-08 | Q-S14-4 "(a) New 1-AND adder builder (Recommended)": new `src/front/bristol.{h,c}` with one AND for each full-adder bit (24676 AND gates and 73535 gates at `64 / 32`); `src/front/tfhe.{h,c}` stays frozen. |
| 2026-12-08 | Q-S14-5 "(a) No new code (Recommended)": no new refusal code; a gate cap overflow, a wrong output wire and an AND count above the bound are `INTERNAL`; `src/front/codes.c` has zero edits and section 7 stays at fifteen codes. |
| 2026-12-08 | Q-S14-6 "(a) Commit full.txt (Recommended)": commit `test/bristol/full.txt` (1830391 bytes) and compare bytes in the gate. |
| 2026-12-08 | Q-S14-7 "(a) 8 GiB at the close only (Recommended)": grant an 8 GiB physical RSS cap (sampler on, peaks logged) for the `sh test/gate.sh` step of the S14 close only; all other runs stay at 4 GiB. |
| 2026-12-16 | S14c U6 closure ruling (USER): the held oracle positions 614..953 (including 948), 1002..1112 and 1218..1508 (742 positions), and the t1, wrk and wrkon host labels (512 fixtures, 306 calls), are recorded as "not observed, held by user ruling". U6 may close with D-12 explicitly partial. No outcome is claimed for these positions. The intended coverage IDs 242..260 were approved for one separate supervised run, which completed with 19 rows and 0 mismatches. The 4 GiB cap, both engines and every assertion are unchanged. |

The seed is `bin/new-lang.sh barter-lang tcc-wasm` from lang-template
5265a2a. The kit gives the parser, the checker, the evaluator, the lowering
and the Wasm writer. No kit emits a C host, a ZK relation, an FHE circuit,
a Bristol circuit, a JSON report, an MCP server or an HTTP server, so
these are new code.

Carried default, not ruled for barter-lang: proofs are guest-language terms
only (quorum-lang ruling, 2026-10-25). Lean export is not a target.

### 1.2 Questions for the USER (S0)

Option (a) is the recommendation. Where a gavel-lang S1 ruling answers the
same question, option (a) is that ruling, cited as `gavel d71bd96:<line>`
(gavel-lang `docs/PLAN.md` at d71bd96). Where barter-lang differs, the
item says why.

The USER ruled each item in S1 (2026-11-06). Each item ends with its
ruling, and section 1.1 has one row for each.

- Q-S0-1 R0 failures (section 2). (a) A failed check is a value: `Verdict A
  = accept A | reject Reason`, with the reasons of section 2 (gavel
  d71bd96:36). (b) One reason only, `reject`, with no code. RULED (a).
- Q-S0-2 Amount arithmetic (section 2). (a) Port the gavel-lang S3 total
  arithmetic (gavel 86c2f30 "make arithmetic total") restricted to compare,
  select, add and multiply by a public scalar, each with a static bound
  obligation. This is enough for the affine test of design sec 4.1. (b)
  Compare and select only, as gavel ruled (gavel d71bd96:35), with decay as
  a step table in `Params`. barter-lang differs from gavel: a decay floor
  needs a product of a height and an amount. RULED (a).
- Q-S0-3 R1 formers (section 3). (a) The gavel section 3 classes (gavel
  d71bd96:37). `Enc` is the identity cell monad with a sealed eliminator;
  `open` is a law-only monad morphism `Enc -> Id` (intent-lang 67445ae
  `docs/PLAN.md` lines 35 and 282 to 289). (b) `Sealed` is an opaque base
  type with no former. RULED (a).
- Q-S0-4 Role map. (a) Design sec 2 (same shape as gavel d71bd96:38). (b)
  One sequencer orders the log; the committee certifies fills only. RULED (a).
- Q-S0-5 Base types. (a) The list of design sec 3. (b) The same list
  without the sealed decoy index (no decoy bundle in v1; OI-6). RULED (a).
- Q-S0-6 The role of `ZKProof`. (a) A T2 relation: intent well-formedness
  and ownership, and correct evaluation of the crossing check (gavel
  d71bd96:43 ruled a T2 proof of the outcome). (b) t attestations of
  correct evaluation, no proof. RULED (a).
- Q-S0-7 Decay. (a) The intent-lang Hedberg reading: a path in a set is
  trivial, so decay is a function of height given by the cross-multiplied
  test of design sec 4.1 (intent-lang 67445ae `docs/PLAN.md` lines 306 to
  325). (b) A step table in `Params`. RULED (a).
- Q-S0-8 Time (section 5). (a) Progress is log height. No wall clock
  (ratify-lang and gavel-lang). (b) Log height plus a certified wall-clock
  stamp in each entry. RULED (a).
- Q-S0-9 Self-amendment (design sec 5). (a) The rule is data in `Params`
  in a closed form; `amend` reads the rule that it can change; a new rule
  applies from h + 1; law G1 is the orbit-lang fixed point; one static
  floor t >= t_min in the type of `Params` (gavel d71bd96:40 ruled
  `Params` with t-of-n, a rule that amends itself, order by height). (b)
  The same with no floor. (c) An amendment can carry new barter-lang code
  (code as data). Refused in v1: it needs a checked compiler in `barterd`. RULED (a).
- Q-S0-10 Fee. (a) No fee in v1. (b) A fee in basis points in `Params`. RULED (a).
- Q-S0-11 Price list of `langc serve`. (a) A deploy setting, not in
  `Params` (gavel d71bd96:41). (b) Governed in `Params`. RULED (b).
- Q-S0-12 Ballots. (a) ZK eligibility and an FHE or MPC tally, as in
  ratify-lang and gavel-lang. (b) Signed ballots, t-of-n signatures only,
  no ballot secrecy. RULED (a).
- Q-S0-13 Hash. (a) An abstract `Hash`; Poseidon at T2 and in the crypto
  code (gavel d71bd96:42). (b) Poseidon fixed in the language. RULED (a).
- Q-S0-14 T2 format. (a) Noir (gavel d71bd96:44). (b) arkworks R1CS. RULED (a).
- Q-S0-15 T3 scheme. (a) TFHE (gavel d71bd96:45). (b) BFV. CKKS is refused
  in both: approximate arithmetic is a runtime error class. RULED (a).
- Q-S0-16 T4 protocol. (a) Pin one protocol: the authenticated garbling of
  Wang, Ranellucci and Katz (CCS 2017), dishonest majority, malicious
  (gavel d71bd96:46 and 63). (b) The MPC protocol and its corruption model
  are EXTERNAL (law bucket); `langc` does not check them. RULED (a).
- Q-S0-17 Crypto location. (a) In `barterd` behind a fixed host-import ABI,
  as the T1 ruling says (section 1.1), a port of the ratify-lang ABI and
  quorum-lang `src/crypto`. (b) In the module, as a guest-language prelude
  over a total `Word` type (gavel d71bd96:47, 65 and 69). barter-lang
  differs from gavel: the barter T1 ruling keeps the ABI clause, and (b)
  removes it. RULED (b).
- Q-S0-18 Kernel source for S2. (a) The ratify-lang kernel (gavel
  d71bd96:48). (b) The gavel-lang kernel at 86c2f30 (it has total
  arithmetic). RULED (a).
- Q-S0-19 How `barterd` runs the module. (a) Its own C99 Wasm interpreter;
  node and wasmtime are oracles in the gate (gavel d71bd96:49). (b) A
  wasmtime child process. RULED (a).
- Q-S0-20 `langc serve` routes. (a) JSON POST routes for the five tools and
  MCP streamable HTTP at `/mcp`, each behind x402 (gavel d71bd96:50). (b)
  `/mcp` only. RULED (a).
- Q-S0-21 Price. (a) Tiered: $0.01 for check, fmt, explain, list-base and
  show-law; $0.05 for build (T1 module); $0.20 for the T2 to T4 exports
  (gavel d71bd96:51). (b) A flat $0.01. RULED (a).
- Q-S0-22 Network. (a) USDC on Base mainnet; base-sepolia in tests (gavel
  d71bd96:52). (b) base-sepolia only in v1. RULED (a).
- Q-S0-23 `server.json`. (a) A `packages` entry (the stdio `langc mcp`
  bundle) and a `remotes` entry (the `/mcp` URL after the USER deploys),
  name `io.github.MavenRain/barter-lang` (gavel d71bd96:53). (b) `packages`
  only. RULED (a).
- Q-S0-24 `openapi.yaml`. (a) OpenAPI 3.1; each route lists its 402
  response with the x402 body schema and the price (gavel d71bd96:54). (b)
  OpenAPI 3.0. RULED (a).
- Q-S0-25 Funding files. (a) `.github/FUNDING.yml`, `funding.json`,
  `llms.txt`; no `.well-known/ai-donate.json` (gavel d71bd96:55). (b) Also
  `.well-known/ai-donate.json`. RULED (a).
- Q-S0-26 Measurement. (a) `langc serve` writes a local count log; nothing
  leaves the host (gavel d71bd96:56). (b) No count log. RULED (a).
- Q-S0-27 AgentFund. (a) This plan lists candidate milestones only; the
  USER runs any campaign (gavel d71bd96:57). (b) No milestones in the plan. RULED (a).
- Q-S0-28 Agent framing. (a) The README gets the section "What an agent
  gets" in ROI terms (gavel d71bd96:58). (b) No such section. RULED (a).
- Q-S0-29 x402 test network. (a) A local C stub facilitator, and also a
  public test-network facilitator row in the gate; the gate fails when the
  network or a test input is absent (gavel d71bd96:59, 67 and 68). (b) The
  local stub facilitator only. RULED (a).
- Q-S0-30 Token comparison. (a) The permit-lang ruling: count_tokens on
  programs with equal outputs (gavel d71bd96:60). (b) A word count. RULED (a).
- Q-S0-31 Law buckets. (a) The four buckets of section 6;
  `laws_discharged` counts DISCHARGED rows only (gavel d71bd96:61). (b)
  Three buckets (AT TARGET joins ASSUMED). RULED (a).
- Q-S0-32 Refusal codes. (a) The twelve codes of section 7 (gavel
  d71bd96:62 ruled its section 7 codes). (b) One generic code with a text. RULED (a).
- Q-S0-33 The kit row "a trap is equal to a trap". (a) S3 changes it: R0
  makes a trap a failure on each target (permit-lang f9d8a15 `docs/PLAN.md`
  lines 188 to 201; gavel 310e708 `docs/PLAN.md` lines 84 to 86). (b) Keep
  the row until S9 (T1). RULED (a).

S15 U1 follow-up to the authoring tools in Q-S0-20 and Q-S0-21. The USER
ruled all three questions on 2026-12-16.

- Q-S15-1. `langc mcp` supports both the 2026-07-28 per-request metadata
  and the 2025-11-25 initialization handshake.
- Q-S15-2. `list-base` exposes implemented guest types and operations with
  their restrictions. The nine families with protected reads are a subset.
- Q-S15-3. `show-law` distinguishes an embedded domain law definition from
  a named plan obligation. Each has its own result kind.

S16 U1 follow-up to Q-S0-20 and Q-S1-7. The USER chose A on all three
questions on 2026-12-18. See section 8.4 and the OI-1 field review.

- Q-S16-1 (A, OI-18). Read the current terms on payment and again just
  before submitting settlement. Requote if the effective terms change,
  including a price decrease. A height change alone needs no new quote.
- Q-S16-2 (A). The five direct JSON POST routes use HTTP 402. On `/mcp`
  use native x402 tool errors and metadata. Discovery, tool listing,
  handshake and lifecycle messages are free.
- Q-S16-3 (A). Bill a verified call for a complete answer, including a
  valid guest refusal from `check` or `fmt`. Disclose this policy before
  payment and retain `isError: true` on the diagnostic. Invalid requests,
  lookup misses and failures before submission incur no charge. A lost
  settlement reply leaves the outcome unresolved. Never resubmit it.
  Release a billable result only after confirmed settlement.

### 1.3 Questions for the USER (S1)

The two rulings that are not the recommendation (Q-S0-11 (b) and Q-S0-17
(b)) gave seven new questions. The USER ruled them in S1 (2026-11-06).
Option (a) is the recommendation, cited as in section 1.2.

- Q-S1-1 (from Q-S0-17 (b)) Module check set. (a) The module checks
  Poseidon, the certificate signatures, the Noir proofs (BN254 pairing),
  the MPC outputs and each TFHE decryption share, with a Noir proof for
  each share; `barterd` has no crypto code (gavel d71bd96:66 and 70). (b)
  The same without the share checks: a decryption share counts on t-of-n
  attestations only. RULED (a).
- Q-S1-2 (from Q-S0-17 (b)) MPC party program. (a) The module also runs
  the WRK rounds of one member, and `barterd` carries the messages (gavel
  d71bd96:64). (b) The module checks the MPC outputs only; each member
  runs the WRK party program outside barter-lang. RULED (a).
- Q-S1-3 (from Q-S1-2 (a)) Member links. (a) In member mode `barterd`
  opens TCP links to the other members, with TLS by a proxy (gavel
  d71bd96:71). (b) Each member talks only to the operator, who relays the
  messages. RULED (a).
- Q-S1-4 (from Q-S0-17 (b)) Randomness. (a) In member mode `barterd` reads
  32 bytes from the OS (getentropy) for each run and gives them to the
  module as an input; the prelude expands them with ChaCha20 on `Word`
  (gavel d71bd96:72). (b) One host import `random_bytes`. RULED (a).
- Q-S1-5 (from Q-S0-17 (b)) Prelude reference. (a) quorum-lang
  `src/crypto` is the reference and a C oracle in the gate (gavel
  d71bd96:65). (b) Known-answer vectors only, no C oracle. RULED (a).
- Q-S1-6 (from Q-S0-11 (b)) Genesis price and bound. (a) The Q-S0-21
  tiered list is the genesis value in `Params`. Each price has a static
  range $0.01 to $0.20 in the type of `Params` (design sec 9). An
  amendment outside the range is `reject bad_price`, a ninth reason. (b)
  Genesis as (a), a static floor $0.01 only, no ceiling. (c) Genesis as
  (a), no bound. RULED (a).
- Q-S1-7 (from Q-S0-11 (b)) Price source of `langc serve`. (a)
  `langc serve` asks a local `barterd` for the price list at the log head;
  the 402 body names that height. (b) `langc serve` replays the log
  itself. (c) A deploy file that the USER refreshes from `barterd`. RULED
  (a).

### 1.4 Questions for the USER (S2)

Q-S2-1 The cut of the port. S2 takes the change of ratify-lang
55310c5..71f2c22 on the kernel paths: the Cubical TT kernel (ratify-lang
S2) and R0 with the no-trap Wasm writer (ratify-lang S3). The kit lowering
does not match the new core, so the kit gate rows need the writer. S2 takes
nothing from 71f2c22..a2322ef (ratify-lang S4 to S8: the committee, rule,
policy and log families, the crypto words, `src/crypto`, the certificate
check). (a) Keep this cut (Recommended). (b) Take only ratify-lang S2
(a46d5df). Then `langc build` refuses until S3, and the gate loses the IR,
Wasm and differential rows until S3. RULED (a).

Q-S2-2 The kit row `pick 2 4 9` wanted a trap. The ported writer sets a
Flag argument of 2 or more to 1 (`flag_norm` in `src/wasm.c`), so the row
now wants 4. (a) Keep the ported row (Recommended). (b) Restore the kit
trap row until S3, and take `flag_norm` in S3. RULED (a).

Q-S2-3 Ported comments and fixture heads cite the plan items of ratify-lang
and permit-lang (25 lines in 12 files, for example `Q-S3-3 (b)` and
`OI-12`). These numbers name other items in this plan. (a) Rewrite them in
S3 with the trap row (Recommended). (b) Rewrite them at S21. (c) Keep them
as source citations. RULED (a).

Q-S2-4 The port replaces the kit sample with the 30 kernel examples (the
kit sample moves to `examples/seed/inventory.lang`). The kernel prelude has
the permit-lang QIIT test family `Charter`, `Ratified`, `ratify` and
`adopt`. These names are kernel test data, not ratify-lang governance. (a)
Keep them until S5 changes the domain (Recommended). (b) Rename them now.
RULED (a).

### 1.5 Questions for the USER (S3)

Q-S3-1 Where the Q-S0-2 restriction applies. The port has these Nat words,
each with the visibility `VIS_INTERNAL` in `src/front/check.c`: `natAdd`
(it gives `Option Nat`, and an overflow is `none`), `natSub` (it gives 0
when y is more than x), `natDiv` and `natMod` (each takes a NonZero
divisor), `natEq` and `natLe`. There is no product word. Q-S0-2 (a) and
section 2 ask for compare, select, add and a product by a public scalar,
each with a static bound obligation, and for no division and no
subtraction on `Amount` and `Height`. (a) Keep the Nat words of the port
as kernel words for the prelude and the tests. S5 gives `Amount` and
`Height` their own words (compare, select, add, a product by a public
scalar), each with a static bound obligation that the checker discharges
(OI-7) (Recommended). (b) S4 takes `natSub`, `natDiv` and `natMod` out of
the guest scope and adds a product by a public scalar with a static bound
on Nat. RULED (a).

### 1.6 Questions for the USER (S4)

Q-S4-1 The refusal codes of S4. Sections 3 and 7 name `REFUSE_FORMER`,
`REFUSE_UNSEAL` and `REFUSE_OPEN`. The kernel of the port gives
`REFUSE_CELL` for a former outside the R1 table. It gives `REFUSE_LAW`
for an elim of `Sealed`, and for `open`, in a program def that is not a
law (rule O7). S4 keeps the kernel codes. (a) S8 (the refusal codes) maps
the kernel codes to the section 7 codes: `REFUSE_CELL` to
`REFUSE_FORMER`, and `REFUSE_LAW` on a sealed eliminator or on `open` to
`REFUSE_UNSEAL` or `REFUSE_OPEN` (Recommended). (b) S5 changes the codes
before the base types come. RULED (a).

Q-S4-2 The name `Outcome`. The DAO signature slot of the kernel is
`Outcome` (`SIGNATURE` in `src/front/check.c`). The design sum `Outcome`
needs the name. gavel-lang b2da56f changes the slot name to `DaoOutcome`
(3 sites in the checker, 72 fixture lines). (a) S6 takes the new name with
the sums `Outcome` and `Verdict` (Recommended). (b) S5 takes the new name.
RULED (a).

Q-S4-3 `open` in a law. `open` is law-only: a program def that names it
must be a law, and a law has no run time. Section 7 says that
`REFUSE_OPEN` is "`open` outside `settle` or the tally". (a) A program law
can name `open` (the law `openTwo` of `examples/enc.lang`). `REFUSE_OPEN`
is `open` in a def that is not a law, `settle` or the tally
(Recommended). (b) Only the domain laws can name `open`, and the checker
refuses a program law that names it. RULED (a).

Q-S4-4 The parameter of `Sealed`. S4 declares
`sealed family Sealed (A : Type 0)`, so `Enc` takes any type of universe
0. The gavel-lang R1 table admits a base type only. (a) S5 limits the
parameter of `Sealed` to the base types of design sec 3 (Recommended).
(b) Keep any type of universe 0. RULED (a).

### 1.7 Questions for the USER (S5)

Q-S5-1 (OI-7) The static bound of add and product on `Amount` and
`Height`. The domain types are unary families (the gavel-lang b2da56f
`Amount` shape), so the kernel add and product cannot overflow; a bound
matters at a fixed-width target (T3, T4). (a) Checker constants:
`Amount` 64 bits, `Height` 32 bits, target word 128 bits. The checker
gives each `Amount` or `Height` term of a program an upper bound (an
input at its width, a literal its value, an add the sum, a product the
product) and gives `REFUSE_BOUND` when a bound passes the target word
(Recommended). (b) A closed literal above its width gives
`REFUSE_BOUND`; the bound of an open term is a T3 and T4 obligation at
S13 and S14. RULED (a).

Q-S5-2 The scalar of the product. The affine test multiplies a public
`Height` (window, t) by an `Amount` (o, startOut, minOut). (a)
`amScale : Height -> Amount -> Amount` and
`htScale : Height -> Height -> Height`. No product of two amounts. A
sealed amount is scaled through `encMap`, so the scalar stays public
(Recommended). (b) `amScale : Nat -> Amount -> Amount` and
`htScale : Nat -> Height -> Height`. RULED (a).

Q-S5-3 The shape of Q-S4-4 (a). (a) `Sealed` keeps its parameter. In a
program, `Sealed X`, `Enc X` or `seal X` needs X in the list `Amount`,
`Height`, `Token` and `Sum Unit Unit` (the sealed Bool of `cross`).
Another X gives `REFUSE_CELL`, and S8 maps it to `REFUSE_FORMER`
(Q-S4-1 (a)) (Recommended). (b) A sealed family for each base type
(`SealedAmount`, `SealedHeight`, `SealedToken`, `SealedBool`) with no
parameter, with `encBind`, `encMap` and `open` for each. RULED (a).

Q-S5-4 The base types of S5. (a) `Amount`, `Height`, `Window` (start,
length > 0), `Token` (decidable equality), `Nullifier`, and the opaque
`Key`, `Sig`, `Commitment` and `Root`. The records `Intent`, `Quote`,
`Transfer` and `Fill` go to S6 with the operations; `Statement` and
`Certificate` go to S7 (Recommended). (b) S5 also builds the four
records. RULED (a).

Q-S5-5 A direct read of a base family in a program. An elim, a fold or
a projection of a base family of design sec 3, or a successor on a term
that is not a literal, can write a subtraction, a division or a read of
an opaque value. (a) One new kernel code `REFUSE_READ`; S8 maps it to
the codes of section 7 (`REFUSE_DIV` for `Amount` and `Height`), the
shape of Q-S4-1 (a) (Recommended). RULED (a).

Q-S5-6 The bound of a binder in the interval rule. (a) A variable that
is not a parameter of the program def (a lambda binder in the body, a
case binder of an elim or a fold such as `ih`) has the bound 2^128 - 1
(the word). Thus an elim loop cannot hide an iterated product, and
`examples/enc.lang` maps with `amMax`, not `amAdd` (Recommended).
RULED (a).

Q-S5-7 The bound across a call. (a) A program def that gives an
`Amount` or a `Height` keeps its bound (its parameters at their widths)
in a table. At a call, each `Amount` or `Height` argument must have a
bound at most the width of its parameter, else `REFUSE_BOUND`. A program
def with an `Amount` or `Height` parameter that is used as a value gives
`REFUSE_BOUND` (Recommended). RULED (a).

Q-S5-8 The name `Window`. The port has a test block family `Window`, and
design sec 3 names a base type `Window`. (a) The test block family
becomes `Shutter`; `Window` is the design type (Recommended). RULED (a).

Q-S5-9 A word operation as a value. `amAdd`, `htAdd`, `amScale` or
`htScale` used as a value (not a call with 2 arguments) gives
`REFUSE_BOUND` (built; `test/check/bound-word.lang`). Through a function
variable, an elim loop can iterate an add with no bound. (a) Keep the
refusal (Recommended). (b) Admit it with another bound rule. RULED (a).

Q-S5-10 Guest values of `Token`, `Nullifier`, `Key`, `Sig`, `Commitment`
and `Root`. A guest program cannot write one: the field is `Nat`, and a
`Nat` literal is a kit item (`REFUSE_KIT`). (a) These values come only
as inputs (a parameter or the state); no change (Recommended). (b) A
domain word or a literal form for each. RULED (a).

### 1.8 Questions for the USER (S6)

Q-S6-1 The bound of a record field. Under Q-S5-6 (a), a projection of a
record field at an `Amount` or `Height` slot is not a parameter, so it has
the word bound (2^128 - 1). Then `amScale t (startOut i)` of an `Intent`
parameter `i` gives `REFUSE_BOUND`. (a) The interval rule gives a
projection of a record field of type `Amount` or `Height` its width when
the record is a parameter of the def (Recommended). (b) The records hold
the fields at the word, and a program bounds each field with `amMin`
against a literal before a product. RULED (a).

Q-S6-2 The bound of a `Window` field. `wLen (itWindow i)` of an `Intent`
parameter `i` falls to the word bound plus one in `bound_window`, and
`itWindow i` as a `Window` argument is above the width. (a) A projection
of a `Window` field of a parameter record has the widths of a `Window`
parameter (start 2^32 - 1, length 2^32) (Recommended). (b) A program
reads a window only from a `Window` parameter. RULED (a).

Q-S6-3 The two sealed values of `cross`. Design sec 4.1 reads the decay
test as one affine circuit without a bind. (a) A domain word `encMap2`
maps two sealed values; the domain defines it by `encBind`, and T3 and T4
read it as one circuit (Recommended). (b) `cross` uses `encBind`, and the
text "without bind" of design sec 4.1 is a target note. RULED (a).

Q-S6-4 The spend direction of N1. `nfId` is a `Nat`, `Nat` has no elim,
and `natEq n n` of a variable `n` does not reduce, so "after a settle the
nullifier is spent" has no general proof. (a) N1 is N1a (a spent
nullifier gives `reject Outcome reused`, DISCHARGED) and closed `refl`
rows and eval rows for the spend direction; the full replay form comes in
S7 (Recommended). (b) `nfId` and `tokId` become `Size`. Then a guest
program can make `nullifier sz0` with no `Nat` literal, which breaks
Q-S5-10 (a), and the IR form of `Token` and `Nullifier` changes.
RULED (a).

Q-S6-5 The depth of S2. (a) S2 is the path from the open of `cross` to
`decayAt` of the open values (DISCHARGED by elim), and closed rows for
the arithmetic reading (the floor is `startOut` before the start and
`minOut` after the end) (Recommended). (b) Also the elim lemmas of the
arithmetic reading (`amScale` over `htAdd`, the cancel of `amLe` over
`amAdd` and over `amScale`). RULED (a).

Q-S6-6 The stand-ins of `settle`. The ledger (S7 `replay`), the certified
open (S7) and the proof check (S8b) come in later slices. (a) The S6
`settle` uses `Spent` for the ledger, the plain `open` for the certified
open, `sgVrf` for the proof check and `badPair` for equal tokens until
the S7 `Params`; S7 and S8b replace each (Recommended). (b) `settle`
waits for S7. RULED (a).

### 1.9 Questions for the USER (S7)

S7 is governance (section 12): `Params`, `amend`, `replay`, the laws
G1 to G3, and the S6 stand-ins that S7 replaces (Q-S6-6 (a)).

Q-S7-1 The shape of `Params`. (a) A record with the committee
(`prMembers`, a list of `Key`), the threshold `prT : Height`, the amend
rule (`prQuorum : Height`, the count of signatures for an amendment),
the token pairs `prPairs` and the price list `prPrices`, with two proof
fields: `prFloor` (t_min <= `prT`) and `prRange` (each price in its
range). `tMin` is a domain constant, 2. The price list has three tiers
in cents (`Amount`): `pcLow` (check, fmt, explain, list-base and
show-law; genesis 1), `pcBuild` (genesis 5) and `pcExport` (genesis
20). Each price is in the range 1 to 20. A closed `Params` with a proof
field that the kernel cannot check gives `REFUSE_FLOOR` (section 7).
`badPair` reads `prPairs`. The decay window bounds and the deadlines
stay in the intent (an open item). (Recommended) (b) The same, with one
price for each route of `langc serve` (eight prices). (c) The same, with
the prices in units of 10^-6 USDC (10000 to 200000); eval of these
unary values is slow. RULED (a).

Q-S7-2 `amend`. (a) An `Amendment` holds the new values without
proofs: the members, t, the quorum, the pairs and the prices.
`amend p a c h` is a chain of checks: `badCert` (c is not a certificate
of the amendment statement at h by `prQuorum p` members of `p`),
`belowTMin` (t below `tMin`) and `badPrice` (a price outside its
range). When all checks pass, `amend` gives `accept` with the new
`Params`; a dependent check word gives the proof fields from the passed
checks. (Recommended) (b) An `Amendment` holds a full `Params` (the
gavel-lang shape). `amend` checks only the certificate; `belowTMin` and
`badPrice` come from the host decode of an amendment message. RULED (a).

Q-S7-3 `Statement`, `Certificate` and the certified open. (a) A
`Statement` is `smFill` (a nullifier and a height: open the two legs of
that intent at that height) or `smAmend` (a `Root` digest of the
amendment and a height). A `Certificate` is a statement and a list of
signatures (`Key`, `Sig`). `ctCheck m k s c` says yes when c is on the
statement s and has the signatures of at least k distinct members of m
(the gavel-lang `checkCert` on the S5 base; `sgVrf` stays the stand-in
until S8b). The certified open `certOpen p c x` gives `reject badCert`
when the check fails, else `accept` of `open x`. In `settle`, the
`badCert` check comes before `belowFloor`. (Recommended) (b) A
`Certificate` is an opaque id with a stand-in check, as `sgVrf`; S8b
builds the list. RULED (a).

Q-S7-4 The `Log`, the ledger and OI-8. (a) A `Log` is a list of entries
in height order: `enFill` (an intent, a quote, a certificate, a
height), `enAmend` (an amendment, a certificate, a height),
`enDeposit` (a key, a token, an amount, a height: the escrow on chain
credits the key) and `enWithdraw` (a key, a token, an amount, a
certificate, a height). The ledger is `Book` (the name `Ledger` is a
guest def in `examples/oneuse.lang`): for each key and token, the total
credit and the total debit, and the spent nullifiers. A debit of x is
valid when debit + x <= credit (`amLe`), with no subtraction (section
2). This closes OI-8. (Recommended) (b) The same, with a balance for
each key and token and a total subtraction word that gives a
`Verdict Amount`. RULED (a).

Q-S7-5 The meaning of `unfilled`, and a debit above the balance. (a)
`unfilled` is the outcome of a fill with all checks at yes and a leg
above the balance of its payer: `settle` gives `accept Outcome
unfilled`, the `Book` does not change, and the nullifier is not spent
(a new quote can fill the intent). A withdraw above the balance gives
`reject` with a tenth reason `noFunds` (section 2 gets ten reasons).
(Recommended) (b) A leg or a withdraw above the balance gives
`reject noFunds`; `unfilled` is an intent past its deadline with no
fill, which `replay` reports. (c) Nine reasons stay: a fill above the
balance is `unfilled`, and a withdraw above the balance has no effect. RULED (a).

Q-S7-6 `replay` and the statements of G1 to G3. (a) `replay p l` folds
the log from height 0 with a state: the `Params` in force, the next
`Params`, the height of the last amendment and the `Book`. An entry at
a height above that height first puts the next `Params` in force. Each
entry is checked with the `Params` in force at its height. The first
rejected entry rejects the whole replay with its reason (a certified
log holds only valid entries). G1: the replay of the amendment entries
of a log gives the same `Params` as the fold of `amend` over the log
(by induction on the log). G2: a fill at the height of an amendment
settles with the old `Params` (by the height order). G3: each `Params`
has t >= t_min (`prFloor`, by the type). (Recommended) (b) The same,
but a rejected entry has no effect and `replay` goes on. RULED (a).

Q-S7-7 N1 in the replay form. (a) Two parts. `n1Replay`: at each step
of `replay`, a fill whose nullifier is in the spent set of the `Book`
gives `reject reused` (one `cong`, as N1a). The spend direction (after
a settled fill, the nullifier is in the spent set) has closed `refl`
rows, because `nfEq n n` does not reduce for a variable `n` (Q-S6-4).
The ids stay `Nat`. (Recommended) (b) `Nullifier` gets a unary id with
an equality that reduces by induction, so the spend direction is a
general law. RULED (a).

### 1.10 Questions for the USER (S8)

S8 is the refusal codes, `check --json` and `langc fmt` (section 12).
The survey (2026-11-08): the checker gives 20 `REFUSE_` codes and the
kernel codes (`TYPE_MISMATCH`, `PATH_END` and others). Of the thirteen
codes of section 7, it gives only `REFUSE_PARTIAL`, `REFUSE_BOUND`,
`REFUSE_FLOOR` and `REFUSE_LAW`. `langc check` has no `--json` and
`langc` has no `fmt`. tranche-lang (2b14b52) has both
(`src/front/fmt.c`, `src/front/json.c`, a comment list in the lexer).

Q-S8-1 The code map. (a) `REFUSE_READ` on `Amount`, `Height` or
`Window` gives `REFUSE_DIV` (a `Window` is two heights). On `Token`,
`Nullifier`, `Key`, `Sig`, `Commitment` or `Root` it gives
`REFUSE_UNSEAL` (a read of an opaque value). The kernel codes with the
cause of a code of section 7 map too: `REFUSE_CELL` to
`REFUSE_FORMER`, `REFUSE_TIME` (`now`, `clock`, `timestamp`) to
`REFUSE_CLOCK`, `REFUSE_REC` to `REFUSE_PARTIAL`, and `REFUSE_DATA` on
a program family or cofamily to `REFUSE_BASE`. `REFUSE_LAW` on a sealed
eliminator gives `REFUSE_UNSEAL`, and on `open` `REFUSE_OPEN`
(Q-S4-1 (a)). The lexer gives `REFUSE_CKKS` on a decimal literal such
as `1.5` (now `LEX_CHAR`). `REFUSE_RETRO` has no cause: an amendment
applies from its height + 1 by construction (`gsCur`, G2), and section
7 says so. The other kernel codes stay. (Recommended) (b) Only the map
of section 7, with `REFUSE_UNSEAL` for the six id types.
`REFUSE_BASE`, `REFUSE_CLOCK`, `REFUSE_RETRO` and `REFUSE_CKKS` wait
for a later slice. (c) As (b), but `REFUSE_READ` on the six id types
stays, as a fourteenth code. RULED (a).

Q-S8-2 Where the map shows. (a) In both outputs. The text line
`langc: CODE: ...` gives the code of section 7 and ends with
`(kernel REFUSE_READ)` when the kernel code is different. The JSON
object has the field `kernel`. The rows of `test/check/expect.txt` with
a mapped code change to the new code (about 20 rows), and a gate row
checks the kernel suffix. (Recommended) (b) Only in `check --json`; the
text output and the 198 rows stay. (c) In both outputs, with no kernel
code. RULED (a).

Q-S8-3 The JSON shape. (a) One line on stdout:
`{"diagnostics":[...],"progress":{"parsed":N,"typed":N,"laws_discharged":N,"laws_total":N}}`,
the key order of tranche-lang without its `bounds`, `fails` and
`tables`. The checker stops at the first refusal, thus the list has
zero or one object, with the fields `code`, `kernel`, `file`, `line`,
`col`, `def`, `message` and `hint`. The hint is one fixed sentence for
each code, from a table in `src/front/codes.c`. Exit 0 (ok), 1
(refused: the JSON on stdout, no text on stderr) or 2 (usage, IO or
OOM: no JSON). (Recommended) (b) The same, without `progress`. (c) The
same, and `check --json` also lists each code of section 7 with its
hint. RULED (a).

Q-S8-4 `langc fmt`. (a) Port the tranche-lang printer: the lexer keeps
the `--` comments and the parser records the end of each declaration.
`langc fmt PROG` prints the canonical text, and `langc fmt --check
PROG` exits 1 when PROG is not canonical. Gate rows: for each file of
`examples/` and for the domain, the canonical text of the canonical
text is the same, and a C regression in `test/fronttool.c` shows the
same declarations before and after. S8 does not rewrite the examples.
(Recommended) (b) As (a), and S8 rewrites `examples/` and
`domain/domain.lang` to the canonical text, so that `fmt --check`
passes on each file. (c) As (a), but `fmt` drops the comments. RULED (a).

### 1.11 Questions for the USER (S8b)

S8b is the crypto prelude part 1 (section 12). The sources are gavel-lang
904d899 (`Word`, `Fr` and `Fp`, the C oracle), the gavel-lang S8a
rulings (the curve, Poseidon and Schnorr; not committed in gavel) and
quorum-lang 8d1a113 `src/crypto`. tranche-lang `U256` is checked
256-bit arithmetic with division, thus it is not a source for `Word`.

Q-S8b-1 The `Word` port. (a) Port gavel 904d899: `CORE_WORD` and
`VAL_WORD` (uint32, wrapping, O(1)), `Word` and the 14 operations
`wAdd` to `wEq` (`wLt` and `wEq` give `Sum Unit Unit`), the literals
`31w` and `0x1fw` with `LEX_WORD_RANGE`, `IR_SCALAR_WORD` lowered to
Wasm i64 with a 32-bit mask, a `TERM_WORD` case in `langc fmt`, and
`REFUSE_WORD` by name when the program is a guest program (`guest()`,
the gavel `word_refused`). (Recommended) (b) As (a), but `REFUSE_WORD`
by origin: a guest call to a prelude def that has `Word` in its type is
also refused. RULED (a).

Q-S8b-2 The name `Word`. The domain has `family Word : Size -> Type 0`
(the orbit words, `actW`). (a) Rename the family to `SwapWord`, as gavel
Q-S8-2 (a); the machine type is `Word`, as sections 4 and 7 say.
(Recommended) (b) Keep the family; the machine type is `Word32`, and
sections 4 and 7 change. RULED (a).

Q-S8b-3 The field. (a) Copy the gavel field defs into a prelude section
at the end of `domain/domain.lang`: `Fe` is 8 Words, least significant
first, Montgomery form inside (CIOS), canonical at each boundary; `Fr`
and `Fp` are `Fe`. (Recommended) (b) As (a), with the canonical form
only (schoolbook product and reduction): more steps, no Montgomery
constants. RULED (a).

Q-S8b-4 The run cost of the curve. A G1 scalar product with a 256-bit
scalar is about 83M steps under the evaluator (from the gavel S8a
measure of 5.19M steps for a 16-bit scalar); the fuel is 20M. (a) As
gavel Q-S8a-4 (a) and Q-S8a-5 (a): a native field product `feMulC` (C
CIOS in `eval.c`, visible as a `Word` operation, a fixed charge of 64
steps); the guest `feMul` stays the specification, oracle rows compare
the two, and the Wasm lowering calls the guest `feMul`.
`ENTRY_PARAMS_MAX` goes from 32 to 64. (Recommended) (b) Guest terms
only: curve and signature rows use small scalars under the evaluator,
and full scalars run in the Wasm module only. RULED (a).

Q-S8b-5 Poseidon and `Hash`. (a) circomlib Poseidon on `Fr` (t = 3,
alpha 5, R_F 8, R_P 57), the Grain constants of quorum `poseidon.c`
written once as 204 `Fe` literals in Montgomery form by a C generator
under `gen/`. `Hash` carries an `Fr`. A message word is
poseidon2(tag, poseidon2(x, y)). (Recommended) (b) As (a), with t = 5
for the intent tuple; quorum has t = 3 only, thus no oracle. RULED (a).

Q-S8b-6 The signature scheme (OI-17). (a) Schnorr on BN254 G1 with a
keccak-256 challenge, as gavel Q-S8-6 (a) and ratify-lang: s*G = R +
e*P, e = keccak256(R.x, R.y, P.x, P.y, m) mod r. `Key` holds a `Pt1`,
`Sig` holds (R : `Pt1`, s : `Fr`). ASSUMED rows: Poseidon collision
resistance, keccak as a random oracle, Schnorr EUF-CMA. (Recommended)
(b) As (a), with a Poseidon challenge: no keccak, and cheaper in a Noir
relation at T2. (c) FROST on secp256k1 with SHA-256, as quorum
`frost.c`: a second field and SHA-256. RULED (a).

Q-S8b-7 The C oracle. (a) A byte copy of quorum 8d1a113
`src/crypto/{u256,bn254,keccak,poseidon}.{c,h}` in `src/crypto/`;
`test/cryptotool.c` writes the rows; `gate.sh` evaluates each row with
`langc --kit eval` and prints `crypto oracle: N rows, M mismatches`; the
field and curve rows are in a kit file `test/crypto/crypto.lang` outside
the Wasm set; `langc` does not link `src/crypto`. (Recommended) (b)
Compile from a sibling `../quorum-lang` checkout at 8d1a113, no copy; a
fresh clone of barter-lang cannot run the gate. RULED (a).

Q-S8b-8 The cut and the stand-ins. (a) Two commits, as gavel Q-S8-1 (a).
S8b: `Word`, `REFUSE_WORD`, the rename, `Fr` and `Fp`, the oracle.
S8b2: the native field product, G1, Poseidon, keccak-256, Schnorr; in
`csHas` the `sgVrf` stand-in becomes the Schnorr check. The settle proof
check keeps a stand-in until the S8c Noir verifier, and `badShare` comes
with the S8c share check. (Recommended) (b) One commit with all of (a). RULED (a).

### 1.12 Questions for the USER (S8b2)

S8b2 is the crypto prelude part 1, second commit (section 12). Q-S8b-4,
5, 6 and 8 rule the native field product, Poseidon, Schnorr and the cut.
gavel-lang has no S8a commit, thus the sources are these rulings and
quorum-lang 8d1a113 `src/crypto` (USER ruling at the S8b2 start). The
step counts below are the gavel S8a measures; the evaluator kernel is
the same.

Q-S8b2-1 The run cost of the Schnorr check. With `feMulC` only, one
check is 6.35M steps and 519 MiB. The arena is 1 GiB, thus one eval
holds about two checks, and a certificate with two or more signatures
does not fit. (a) A native G1 scalar product `ptMulC md k p`, as
`feMulC`: C code in `eval.c` that does the guest `ptMul` field operation
by field operation, a fixed charge, the guest `ptMul` stays the
specification, oracle rows compare the two (k = 0, 1, a 16-bit k, a
32-bit k, the point at infinity, a 254-bit k, 2^256 - 1), and the Wasm
lowering calls the guest `ptMul`. One check is then 0.83M steps and 80
MiB. (Recommended) (b) `feMulC` only: eval rows have at most one
signature, and the Wasm rows carry the certificates. RULED (a).

Q-S8b2-2 The owner check in `settle`. `sgVrf (itOwner i) (itSig i)` is
the S6 stand-in of the proof check (Q-S6-6 (a)), with the reason
`badProof`. When `Key` holds a `Pt1` and `Sig` holds (R, s), the id
match of `sgVrf` has no ids. (a) The owner check becomes the Schnorr
check of `itSig` by `itOwner` on the intent message (Q-S8b2-3), with
the reason `badProof`. At S8c the Noir proof check comes after it, with
the same reason. The laws `s1Accept`, `s1Unfilled` and `s1BadProof` keep
their shape. (Recommended) (b) A stand-in with no cryptography: yes when
the R point of the signature is the key point. S8c replaces it. RULED
(a).

Q-S8b2-3 The messages. `csHas` checks a signature with no message, thus
a signature is not bound to its statement. A Schnorr check needs a
message m : `Fr`. A message word (Q-S8b-5 (a)) is poseidon2(tag,
poseidon2(x, y)); `natToFr` maps a `Nat` id or a unary value to `Fr`.
(a) `smFill` gives the word with tag 0 on (nf, h); `smAmend` tag 1 on
(root, h); `smWithdraw` tag 2 on (kh, poseidon2(tok, poseidon2(amt,
h))), with kh = poseidon2(x mod r, y mod r) of the key point. The intent
message has tag 3 on (nf, c), with c a poseidon2 chain of the public
intent fields: the two tokens, the start amount, the window and the
deadline. The S8c proof binds the sealed fields. `ctCheck` gives the
message of its statement to `csHas`. A settle is then about 7M steps at
t = 3. (Recommended) (b) As (a), but the intent message is the word
with tag 3 on (nf, 0): the nullifier names the intent, and the S8c proof
binds the other fields. Two poseidon2 in place of about eight. RULED
(a).

Q-S8b2-4 Keys and signatures in the examples and the rows. `key n` and
`sig n` literals are in `examples/params.lang` (17), `examples/spend.lang`
(11) and `test/eval/expect.txt` (6). (a) Fixtures in the domain file:
`fxKey1` to `fxKeyN` (k G for k = 1 to N) and one signature for each
signed message of the examples, printed by a `cryptotool fixtures` mode
with a fixed nonce. A gate row checks that the domain text is equal to
the print. All users change to the fixtures. (Recommended) (b) As (a),
but the fixtures are in the example files and the eval rows, not in the
domain file. RULED (a).

Q-S8b2-5 `Hash` and the id types. (a) Add `family Hash := hash (hsVal :
Fr)` for the message words. `Nullifier`, `Root` and `Commitment` keep
their `Nat` ids until a slice needs a hash value (S8c). (Recommended) (b)
The three types carry a `Hash` now, and all their literals change.
RULED (a).

Q-S8b2-6 The checks on the inputs of the Schnorr check. (a) The check
says no when P or R is not on the curve, when P is the point at
infinity, or when s is not below r. BN254 G1 has cofactor 1, thus the
curve check is also the subgroup check. (Recommended) (b) No input
checks: the fixtures are valid points. RULED (a).

Q-S8b2-7 The place of the crypto block. `Key` and `Sig` (domain.lang
487, 488) will need `Pt1` and `Fr`, and a def comes after the defs that
it uses (rule R3). The S8b field section is at the end of the file
(1040 to 1229). (a) Move the field section and the new crypto defs above
`Token` (474). `sAnd`, `sOr` and `sNot` move up with them if the block
uses them. (Recommended) (b) A second prelude file
`domain/crypto.lang`, embedded before `domain.lang` by `gen/embed.c`.
RULED (a).

### 1.13 Questions for the USER (S8c)

S8c is the crypto prelude part 2 (section 12). The S8c survey measured
these facts. quorum-lang 8d1a113 `src/crypto` has no pairing code and no
verifier for a Noir back end: its proofs are Nova, Spartan and IPA. This
plan and the design name no proof system for the Noir proofs. The tools
`nargo` and `bb` are not on the build machine. The step counts below are
estimates from the tower formulas and are not measured.

Q-S8c-1 The S8c commits. Row S8c holds the pairing, the Noir verifier
and the OI-15 run time, and the real Noir relations come at S12. (a) Two
commits. S8c is the fields Fp2, Fp6 and Fp12, G2, the pairing product
check (the C oracle, the guest specification, the rows) and the OI-15
measure of the pairing. S8c2 is the Noir verifier, the fixture proofs,
the settle proof check and `badShare`, after its own survey.
(Recommended) (b) One commit with all of S8c. RULED (a).

Q-S8c-2 The C oracle for the pairing. Section 4 names quorum-lang
`src/crypto` as the reference (Q-S1-5 (a)), and it has no pairing.
Algebra rows alone do not pin the result on public inputs. (a) New C in
`src/crypto` in the style of `bn254.c`, with rows for bilinearity, for
e(P, Q) e(-P, Q) = 1 and for the refusals, and the public EIP-197
pairing check vectors as an independent source. (Recommended) (b) New C
with algebra rows only. (c) A port of a public implementation, with a
license note. RULED (a).

Q-S8c-3 The form of the pairing in the prelude. One pairing is about
21000 Fp products and 70000 Fp additions. Guest code only is about 233M
steps, more than 11 times the 20M fuel. A guest tower on the native
`feMulC` is about 42M steps. A native operation with a fixed charge in
the `feMulC` unit is about 1.9M steps for one pairing and 2.6M steps for
a check of 2 pairs. (a) One native operation `pairingCheckC` for the
product check of a list of pairs, with the guest `pairingCheck` as the
specification (the S8b2 pattern). (Recommended) (b) Two native
operations, the Miller loop and the final exponentiation, on Fp12
values. (c) Guest code only, with a higher fuel. RULED (a).

Q-S8c-4 The proof system of the Noir verifier. Q-S0-14 (a) rules only
that T2 exports Noir. The default Noir back end makes UltraHonk proofs
(not checked against a source at S8c): its verifier has a sumcheck,
about 70 G1 scalar products and one check of 2 pairs, and 70 scalar
products at the `ptMulC` charge are about 25M steps, above the fuel.
Groth16 is about 5.6M steps with 4 public inputs, and no official Noir
back end makes Groth16 proofs. (a) No ruling at S8c. S8c2 starts with a
survey of the verifier at a pinned version, then asks. (Recommended)
(b) UltraHonk. (c) Groth16 on BN254. RULED (a).

Q-S8c-5 The gate test of the guest specification. The whole guest
`pairingCheck` is about 233M steps and about 14 times the arena by
estimate: it cannot run in a row with the 20M fuel. One Fp12 value is
96 Words and one pair is 48 Words, and a row has at most 64 argument
Words. RULED (a) "Step rows on fixture states (Recommended)": the
specification is a chain of small defs. `cryptotool` prints fixture
defs (real states of an oracle run on the EIP-197 pairs) into
test/crypto/pairing.lang between markers, and a gate row compares the
print with the text. Each def of the chain has at least 1 row against
the oracle. Whole rows compare `pairingCheckC` with the oracle. Limit:
the whole guest `pairingCheck` does not run in the gate.

Q-S8c-6 The G2 subgroup check method. The plain check r Q = infinity
is about 9000 to 11000 Fp products for each Q by estimate. The
endomorphism form is about 2200 to 3000. RULED (b) "Endomorphism
check" (not the recommended option): the check compares psi(Q) with a
product of Q by a multiple of x, where psi(x, y) = (conj(x) gx,
conj(y) gy), gx = xi^((p - 1) / 3), gy = xi^((p - 1) / 2). The exact
formula was not from a checked source at the ruling. It has an oracle
self check: the oracle tests the formula against r Q = infinity on
subgroup points and on twist points outside the subgroup. The charge
estimate is about 3.3M steps for 2 pairs and about 12.0M for 10 pairs
(the plain check: about 4.7M and about 18.8M).

Q-S8c-7 The form of the specification. RULED (a) "Plain loop, x chain
(Recommended)": the Miller loop uses the binary bits of 6x + 2 as a
constant list (64 doubles, 36 adds), one loop for each pair, and plain
Fp12 squares. The hard part of the final power uses the standard chain
of 3 powers by x (about 11900 Fp products by estimate; a plain power
is about 47900). The oracle tests the chain result against the plain
power by the exact exponent of the chain.

Q-S8c-8 The limit on the pair count. RULED (a) "No limit, the fuel
stops (Recommended)": no constant and no new refusal. A list above the
fuel gives `EVAL_FUEL`. One row shows `EVAL_FUEL` for a long list of
infinity pairs.

### 1.14 Questions for the USER (S9)

S9 lowers T1 to one Wasm module with the prelude (section 12). The S9
survey checked the current lowering against the host requirements and
against two earlier host ports. All four survey questions and all four
S9a design questions were ruled (a) on 2026-12-02. All four S9b design
questions are also ruled (a).

Q-S9-1 Lowering of the native crypto operations. `settle` reaches
`ptMulC`, `poseidon2C`, `schnorrCheckC` and `pairingCheckC`, which
`langc ir` refused in S8b2 to S9a with `REFUSE_LOWER` (`HOST-LIMIT`),
and inlined guest definitions exceed local and heap limits. RULED (a)
"Kernels + helpers (Recommended)": each native operation (`feMulC`,
`ptMulC`, `poseidon2C`, `schnorrCheckC` with an inner keccak-f,
`pairingCheckC`) is a hand-written Wasm kernel emitted by `wasm.c`
(`IR_STMT_KERNEL`); the C builtin stays and the guest def stays the
specification. IR CALL helpers (sealed defs, one module function per
def) handle large guest defs such as the Honk verifier. This changes
Q-S8b2-10 (a), Q-S8b2-30 (a), Q-S8b2-36 (a) and Q-S8c-3 (a) in S9b;
the 4 HOST-LIMIT `ir refusals` rows retire in S9b (Q-S9b-2 (a)).

Q-S9-2 The S9 commits. RULED (a) "S9a to S9d (Recommended)": split S9
into four commits. S9a is the host-form ABI and kernel lowering
(run-time elim, bounded walk, memory export, slots, status and the Seed
slot), with no crypto. S9b is the crypto kernels, the IR CALL helpers
and the `gsAmend` entry with the certificate check. S9c is `settle`
with the Honk share check. S9d is replay in step form. Each slice is one
commit with its own plan.

Q-S9-3 The host-form ABI. RULED (a) "Slots, 24 out words (Recommended)":
exported linear memory; 24 out words at bytes 0 to 191; host region at
byte 192; one fixed slot for each parameter in binder order (a record is
its leaf words; a list is a count word and B cells of k words); list
bounds per family (16 for `Members` and `Sigs`, 1024 for the rest);
status 0 = ok, 1 = a bound or tag guard fails, 2 = a law fails; replay
runs one call per `Log` entry and the host keeps `GovState`.

Q-S9-4 The `Seed` entry input. RULED (a) "Fixed slot in S9a
(Recommended)": a wrapper that takes a `Seed` puts it as its first
parameter, so its 8 words (one i64 each, low 32 bits kept) are the first
slot at byte 192. S9a adds the kit T1 entry `sdExpandT1` (`Seed`, block
index, tag -> 16 out words) with differential rows against `langc eval`
and golden rows of the RFC 8439 answers. This left OI-25 open at S9a.
The WRK consumers closed it at S14b.

Q-S9a-1 Result encoding for `Verdict A` and `Sum Unit R`. RULED (a)
(Recommended): for `Verdict A`, `accept a` returns status 0 with the out
words of `A` at `out 0..` (no tag word); `reject why` returns status 2
and writes `out 0 = why` (`Reason` tag 0 to 9, rest 0). For
`Sum Unit R`, `inr r` returns status 0 with `R` at `out 0..`; `inl unit`
returns status 2 with no out words. `langc eval` prints `2 <why>` for a
`Verdict` reject and `2` for `Sum Unit R` `inl`; `test/run-wasm.mjs`
reads `out 0` on status 2 when `err:1` is set.

Q-S9a-2 Batch evaluation mode for `langc eval`. RULED (a) (Recommended):
add `langc [--kit] eval PROG -` (stdin batch mode that checks
`domain/domain.lang` and `PROG` once and resets fuel and depth per line)
in `src/main.c` and `src/front/check.c`, and use it in `test/gate.sh`
for S9a `hostrows` D rows and the per-module `differential` loop.

Q-S9a-3 Module size limit, Node flags and `ENTRY_PARAMS`. RULED (a)
(Recommended): raise `test/notraptool.c` `MODULE_MAX` to 64 MiB
(`1 << 26`), pass `--liftoff-only --wasm-lazy-compilation` to `node` for
all `test/run-wasm.mjs` calls in `test/gate.sh`, keep
`ENTRY_PARAMS_MAX = 512` (Q-S8c-15 (a): `test/crypto/pairing.lang`
`prPcc10` has 480 `Word` params) and add the `ENTRY_PARAMS` refusal
above 512 (with a `src/front/codes.c` hint and
`test/ir/entryparams.lang`).

Q-S9a-4 List bounds, `Height` guard and record/sum slots. RULED (a)
(Recommended): set `LIST_BOUNDS` to `Members`: 16, `Sigs`: 16, `Spent`:
1024, `Pairs`: 1024 and `Accts`: 1024, and defer the `Share` wire list
and `L` bound (OI-24) to S9c; guard `Height` slot inputs with `w < 2^32`
(status 1 if `>= 2^32`); allow fixed-width tagged sums (such as
`Statement`, 20 words) in input slots and omit the redundant 0 tag word
on 1-ctor record outputs (`CcSt` is 16 out words for `sdExpandT1` per
Q-S9-4 (a)).

Q-S9b-1 Signature and output of `gsAmendT1` in `domain/t1.lang`. RULED
(a) (Recommended): add a book-free 6-arg wrapper `gsAmendT1 : Params ->
Params -> Height -> Amendment -> Certificate -> Height -> Verdict
Height` (7597 slot words, 1 out word `prT (ssNext s')`, `err 1`). It
checks `htLe tMin` (`belowTMin`) and `pcIn` (`badPrice`) on both `cur`
and `next`, then calls `gsAmend (govState cur next at bkZero) a c h`.
It adds no new family to `domain/domain.lang`.

Q-S9b-2 Retired HOST-LIMIT files and kernel test layout. RULED (a)
(Recommended): retire the 4 HOST-LIMIT `ir refusals` rows in
`test/gate.sh` (14 to 10), move `test/ir/ptmulc.lang`, `p2c.lang`,
`scc.lang` and `pcc.lang` to positive `ir lowerings`, `wasm-validate`
and `notraptool` rows, and add two `hostrows` modules:
`test/ir/kernel.lang` (4 KiB scratch, 4 non-pairing kernels and
helpers) and `test/ir/pairing.lang` (64 KiB scratch, `pairingCheckC`).

Q-S9b-3 IR CALL helper scope and status-1 boundary. RULED (a)
(Recommended): set `SEAL_MAX` to 32, `HELPERS_MAX` to 64 and
`HELPER_ARGS_MAX` to 8; lower `amToFr`, `htToFr` and `natToFr`
directly via `word_to_fr`; add pure S9b `HELPER_DEFS` (`keyEq`,
`smEq`, `smMsg`, `pcIn`, `feAdd`, `feSub`) with `FLAG_DEFS` (`keyEq`,
`smEq`, `pcIn`) heap restore and closed-modulus `mask = 6`; refuse
`word_bound` and host-bounded `elim_walk` when `in_helper` is set
(keeping 1 Wasm global); defer `IR_STMT_PUT` loop-accumulator helpers
to S9c.

Q-S9b-4 `pairingCheckC` G2 subgroup check and `poseidon2C` constants.
RULED (a) (Recommended): include `front/poseidon_c.h` and
`front/pairing_c.h` directly in `src/wasm.c`; emit the 63-bit
Frobenius G2 subgroup check (`pr_c_x`, `pr_c_frob`) and unroll the 65
rounds of `poseidon2C` over a 192 B scratch buffer with `ps_pow5` and
`ps_mix`; use 4 KiB non-pairing and 64 KiB pairing scratch tiers, no
Data section, and zero new opcodes in `src/wasmop.h`.

Q-S9c-1 Slice size for S9c. RULED (a) (Recommended): split S9c into
two commits. S9c1 builds one-level bounded nested list slots, the loop
form port with accumulator-passing elims, IR CALL helpers and the
`test/ir/honk.lang` piece module. S9c2 builds `settleT1`, full `zkVrf`
lowering, `t1` rows, mutants and docs.

Q-S9c-2 `Share` host slot form and `L` bound. RULED (a) (Recommended):
allow one level of bounded nested list in input slots, where each
inner list cell takes `1 + B_inner * k` fixed words and an inner count
above `B_inner` gives status 1; add `WL` 64 and `WLL` 44 to
`LIST_BOUNDS` (covers `n <= 22`, the FB bound of OI-24; `Share` is
5723 slot words); reject `shN > 22` as `badShare` before the verifier.

Q-S9c-3 Function-motive elims in the verifier. RULED (a)
(Recommended): port the loop form (`IR_STMT_PUT`, `LOOP_DEFS`, step
helpers and accumulator slots) in `src/front/lower.c` and extend it to
accumulator-passing elims (`A -> B` motive whose body is a tail call
of `ih`) over host lists, closed spines and run-time lists, with zero
changes to `domain/domain.lang`.

Q-S9c-4 Lowering of keccak-f in the Honk transcript. RULED (a)
(Recommended): lower keccak-f as an IR CALL helper (one body of about
91 KB), with no new C builtin or Wasm kernel.

Q-S9c-5 Output type of `settleT1`. RULED (a) (Recommended): return
`Verdict (Sum Unit Unit)`, where `out 0` is 1 for settled and 0 for
unfilled and `err 1` gives `Reason` on status 2; the host computes the
two `Transfer` values from the intent and quote (`settleOut`).

Q-S9c-6 Untrusted `Params` law fields in `settleT1`. RULED (a)
(Recommended): re-check `htLe tMin (prT p)` (`belowTMin`) and `pcIn
(prPrices p)` (`badPrice`) on `p` first, as `gsAmendT1` does.

Q-S9c-7 Module for `settleT1`. RULED (a) (Recommended): place
`settleT1` in `domain/t1.lang` so T1 stays one Wasm module (`t1.wasm`
uses the 64 KiB scratch tier and 8 or more pages).

Q-S9c-8 Oracle for full-verify rows. RULED (a) (Recommended): use D
rows against `langc --kit eval` only where eval stays cheap (rejects
before or at decode and `test/ir/honk.lang` pieces), and use G rows
(Node only) for full-verify paths with expected answers from the S8c2
eval facts (FA accept and `zkShareRow` `badShare`).

Q-S9c-3r Non-tail function-motive elims in the verifier. RULED (a)
(Recommended): keep zero changes to `domain/domain.lang` and add two
loop shapes in `src/front/lower.c`. Shape T extends the pontoon loop
form with k accumulators (`L -> A1 -> .. -> Ak -> B`, slot holds the
accumulators at fixed offsets up to `ACC_SLOT_WORDS_MAX`), early exit
(done word and result in the slot, `cont := 0`) and a per-step heap
mark reset; this covers `kcPutWl`, `kcPutWll`, `hkPtAt`, `hkMsmL` and
`hkSrGo`. Shape N adds a two-pass up-walk: pass 1 walks down and pushes
fixed-size frames (the down accumulators and cons fields) to a heap
stack, and pass 2 pops from the end and runs the cons arm with `ih`
bound to the previous result, with no pass-2 heap reset and a static
heap bound (list bound times step bound); this covers `wlFesOn`,
`wllFes`, `hkPtSeg`, `hkPtApp`, `hkNtGo`, `hkBInvOn`, `hkShFoldOn` and
`hkMonts`. Unit U3 splits into U3a (loop port, shape T, `IR_STMT_PUT`,
sealing and honk T rows) and U3b (shape N and honk N rows). Correctness
stays checked by D rows against `langc --kit eval` of the original defs.

Q-S9c-u3b-1 Budget for `LOWER_SEALED_DEFS`. RULED (a) (Recommended): raise
`SEAL_MAX` from 32 to 64 in `src/front/core.h`. The full `zkVrf` reach adds
9 unsealed shape T defs and 13 shape N defs on top of the 25 existing sealed
defs (47 total), and raising `SEAL_MAX` to 64 keeps all open-list loop defs
in `LOWER_SEALED_DEFS` with headroom for U4 helpers.

Q-S9c-u3b-2 Static loop bounds for `FeL` and `PtL`. RULED (a) (Recommended):
add a separate `LOOP_BOUNDS` table in `src/front/lower.c` (`FeL` 512, `PtL`
128) and a `loop_bound` helper that falls back to `family_bound`. Read
`loop_bound` only in loop drivers and in `elim_walk` when the result is not
a single word (list builders); overflow returns status 1 (reject). Keep
`LIST_BOUNDS` in `src/front/check.c`, the host slot ABI and helper rules
unchanged.

Q-S9d-1 Step entry shape. RULED (a) (Recommended): add ONE host-form step
entry `govStepT1 : GovState -> Entry -> Verdict StepOut` (slot 31558) in
`domain/t1.lang`, leaving `gsAmendT1` and `settleT1` unchanged as sub-step
entries. Dispatch, `gsCur`, and the `Entry` tag guard live in Wasm under a
single `barterd` ABI.

Q-S9d-2 Output words of `govStepT1`. RULED (a) (Recommended): return 2 out
words `StepOut` (`soNext` for `h > ssAt`, `soPaid` for a settled fill). The
host checks `soNext` against `h > ssAt` and uses Wasm's `soPaid` after
verifying that it is 0 or 1 and that only a fill can return 1.

Q-S9d-3 `Book` slot bound in `govStepT1`. RULED (a) (Recommended): keep
`Accts` 1024 and `Spent` 1024 in `LIST_BOUNDS`. `govStepT1` returns status 1
if either input count exceeds 1024. The host checks both counts in the
updated Book and halts with a bound error if either exceeds 1024.

Q-S9d-4 Multi-step lockstep check. RULED (a) (Recommended): add a guest-
language lockstep host model (`HParams`, `HState`, `hpForget`, `hsForget`,
`hsApply`, `lsGo`) in `domain/domain.lang` with `Path` laws and eval rows in
`examples/params.lang` and `examples/spend.lang` verifying the host rules
against `govReplay`, with no new non-guest harness.

Q-S9d-5 Placement of the step core. RULED (a) (Recommended): place `StepOut`,
`stNext`, `stPaid` and `govStepOut` in `domain/domain.lang` section 7 so the
lockstep model calls the exact T1 function; `govStepT1` in `domain/t1.lang`
is a one-line wrapper.

Q-S9d-U5-1 Gate-form coverage of `govStepT1` D rows and `m1c`. RULED (a)
(Recommended): update `test/gate.sh` `hostrows` to also check a D row against
its want when the want is non-empty, populate the 23 `govStepT1` D-row wants
from design wants (older D rows keep an empty want), and add `fiNext` (G row
`0 1 1`, fill above `ssAt` whose certificate is valid only under `ssNext`,
90 to 91 rows), killing `m1c`, `m2`, `m3` and `m7` in gate form.

Q-S9d-U5-2 Full gate run with the 11 pre-S9d over-cap `spend` eval rows.
RULED (a) (Recommended): grant running the full `test/gate.sh` sequentially
with all 193 `test/eval/expect.txt` rows (one process at a time, bounded by
the 5 GiB eval arena), matching S9c close practice.

### 1.15 Questions for the USER (S10)

S10 builds `barterd` in replay mode (section 12): a C99 WebAssembly
interpreter with zero crypto code (Q-S0-17 (b), Q-S0-19 (a)), log
replay of `govStepT1`, and the loopback price server for `langc serve`
(Q-S1-7 (a)). All seven S10 design questions and all three gate and close
questions were ruled (a) on 2026-12-06.

Q-S10-1 Interpreter source. RULED (a) (Recommended): port `wasm_interp.{h,c}`
from the committed `5fec518` pontoon-lang blob into `src/barterd/`: exact
37-opcode subset of `src/wasmop.h`, decode once, step limit, bounds checks,
and the u64 host API.

Q-S10-2 Log format. RULED (a) (Recommended): ASCII LF-terminated text logs
with header `barter-log 1 <ABI>`, `genesis`, and `fill|amend|deposit|withdraw`
records carrying sparse `OFF:W,W,...` slot-image groups so C needs no
domain field knowledge.

Q-S10-3 Price link between `langc serve` and `barterd`. RULED (a)
(Recommended): `barterd serve --port P` on `127.0.0.1` only (one `price` +
LF request per connection, 64-byte max, 2 s timeout, stateful append-only log
polling), sharing its implementation with one-shot `barterd price`.

Q-S10-4 Content of the price answer. RULED (a) (Recommended): `price H AT
C0 C1 C2 N0 N1 N2` (last accepted height, `ssAt`, `ssCur` prices and
`ssNext` prices) or latched `error CODE`, so S16 can rule OI-18 without
changing `barterd`.

Q-S10-5 Genesis `Params` source. RULED (a) (Recommended): line 2 (`genesis`)
of the log file, judged by the all-zero deposit probe at height 0.

Q-S10-6 Slot constants of the host. RULED (a) (Recommended): hand-written
`src/barterd/layout.h` pinning `LAYOUT_ABI_LINE`, checked by `test/gate.sh`
against `langc --kit abi domain/t1.lang` with zero compiler edits.

Q-S10-7 Gate coverage of `barterd call` differential rows. RULED (a)
(Recommended): run ALL 297 D and G host rows and ALL 1846 grid differential
rows under `barterd call` in `test/gate.sh` because measured added wall is
about 90 s (below the 1800 s threshold).

Q-S10-U5-1 (D-U5-1) Replay `--dump` verification in `test/gate.sh`. RULED (a)
(Recommended): keep the 497 pinned nonzero `cell` lines across 3 `0:25105`
dumps in `test/barterd/expect.txt` (`replayRow.log`, `replaySame.log`,
`stepFresh.log`), verified against live guest lockstep eval and
`test/eval/expect.txt`.

Q-S10-U5-2 (D-U5-2) Slice and ruling tags in new gate and review comments.
RULED (a) (Recommended): keep `S10`, `Q-S10-6 (a)`, `Q-S10-7 (a)` and
`Q-S0-17 (b)` in the new comments of `test/gate.sh` and `test/review.sh`,
matching existing `S9a` to `S9d` comments.

Q-S10-U6-1 Full gate run with the 11 pre-S9d over-cap `spend` eval rows.
RULED (a) (Recommended): run full sequential `make check` (`test/gate.sh`
with all 193 `test/eval/expect.txt` rows, one process at a time, bounded by
the 5 GiB eval arena), matching S9d close practice Q-S9d-U5-2.

### 1.16 Questions for the USER (S14)

S14 builds the T4 Bristol Fashion circuit export (section 12): a pure
addition with zero edits to `domain/domain.lang`, `t1.wasm`, `src/barterd/`,
`noir/` and the T3 files. All seven S14 questions were ruled (a) on
2026-12-08.

Q-S14-1 CLI. RULED (a) (Recommended):
`langc [--kit] bristol PROG [--amt A] [--ht H]` checks `PROG` and writes one
strict Bristol Fashion circuit (`cross`) to stdout. The text does not depend
on the content of `PROG`; a refused program gets no export.

Q-S14-2 Amendment tally. RULED (a) (Recommended): S14 exports `cross`
(`decayTest`) only. The amendment check counts public signatures and has no
secret input, so OI-29 is extended to name T4.

Q-S14-3 Input layout. RULED (a) (Recommended): header `6 A A H H H A` with
the values `o`, `m`, `wl`, `s`, `hc`, `so` in the T3 order, least
significant bit first. Public values are input wires too. S14b fixes which
member feeds each value.

Q-S14-4 Builder. RULED (a) (Recommended): new fixed C code in
`src/front/bristol.{h,c}` with one AND for each full-adder bit (24676 AND
gates and 73535 gates at `64 / 32`). `src/front/tfhe.{h,c}` stays frozen.

Q-S14-5 Refusal code. RULED (a) (Recommended): no new code. A gate cap
overflow, an output that is not the last wire and an AND count above the
static bound are `INTERNAL`. Section 7 stays at fifteen codes and
`src/front/codes.c` has zero edits.

Q-S14-6 Full-width golden. RULED (a) (Recommended): commit
`test/bristol/full.txt` (1830391 bytes) and compare bytes in the gate.

Q-S14-7 Memory cap. RULED (a) (Recommended): an 8 GiB physical RSS cap
(sampler on, peaks logged) for the `sh test/gate.sh` step of the S14 close
only. All other runs stay at 4 GiB.

## 2. The reading of R0: no runtime error

R0 says that langc accepts no program that can lead to a runtime error.
The reading ports permit-lang, ratify-lang and gavel-lang: every function is
total, and every failure in the domain is a value.

- A failed proof check, a bad decryption share, an expired intent, a reused
  nullifier, a wrong token pair, a quote below the floor, a bad certificate,
  an amendment below t_min, an amendment with a price outside its range
  and a withdrawal above the balance are each a `reject Reason` of
  `Verdict`. A fill with a leg above the balance of its payer is
  `accept Outcome unfilled` (Q-S7-5 (a)). None is a trap.
- Reasons (Q-S0-1 (a), Q-S1-6 (a), Q-S7-5 (a)), ten: `bad_proof`,
  `bad_share`, `expired`, `reused`, `bad_pair`, `below_floor`,
  `bad_cert`, `below_t_min`, `bad_price`, `no_funds`. The domain names
  are `badProof`, `badShare`, `expired`, `reused`, `badPair`,
  `belowFloor`, `badCert`, `belowTMin`, `badPrice` and `noFunds`.
- The crypto is in the module (Q-S0-17 (b)): guest terms over the total
  `Word` type of section 4. A proof, a share, a signature or an MPC output
  that does not check is a `reject`, never a trap.
- Arithmetic on `Amount` and `Height` is total (Q-S0-2). No division and no
  subtraction. Each add and each product by a public scalar has a static
  bound obligation that the checker discharges (OI-7). The S2 port has
  the total Nat words of gavel-lang 86c2f30: the src tree of gavel-lang
  86c2f30 is equal to the src tree of this port, so S3 ports no C code.
  Q-S3-1 (a): the Nat words stay kernel words, and S5 gives `Amount`
  and `Height` their own words (section 4).
- Host input that does not decode is a `reject`, never a trap (permit-lang
  `test/notraptool.c` precedent).
- S3 changed the kit row "a trap is equal to a trap" (Q-S0-33 (a)): a
  `trap` line on either side of the differential is a FAIL
  (`test/gate.sh`).

## 3. The reading of R1

R1 admits only cell monads and their duals, as Cubical TT represents them.
S4 ports the gavel-lang section 3 table (gavel 310e708 `docs/PLAN.md`
lines 88 to 119) where the words are the same (Q-S0-3).

- `Enc` (the design's `Enc A`) is the identity cell monad with a sealed
  eliminator. Its carrier is `Sealed A`. A user program cannot eliminate
  it.
- `open` is a law-only monad morphism `Enc -> Id`. Its meaning is the
  design's `decrypt`, and law S6 states that it is a homomorphism. Only
  `settle` and the tally call it, after a certificate.
- `Verdict` and `Outcome` are sums, not formers.
- A former outside the R1 table gives `REFUSE_FORMER`.

S4 (2026-11-06) builds `Enc` and `open` in `domain/domain.lang` over rule
O7 of the kernel: `sealed family Sealed (A : Type 0) := seal (sealOf : A)`,
`Enc A` is `Sealed A`, `encBind` and `encMap` are the bind and the map,
`open` is a `law def`, and the laws `openSeal` and `openBind` are paths. A
program def that eliminates `Sealed` or names `open` and is not a law
gives `REFUSE_LAW` (Q-S4-1). The rows: `examples/enc.lang`,
`test/check/unseal-wrong.lang`, `test/check/open-wrong.lang` and two eval
rows.

S6 (2026-11-07) builds the swap of design sec 4 at the end of
`domain/domain.lang`. The records are `Intent`, `Quote`, `Transfer` and
`Fill`; each field name has the prefix of its record (`it`, `qt`, `tr`,
`fl`). `amtIn` and `minOut` of an intent and the quote output are
`Sealed Amount`, and `startOut` is public. The decoy index is a
`Sealed Height` (OI-6). The sums:

- `Verdict A` is `accept (vdVal : A) | reject (vdWhy : Reason)`. The
  value field is `vdVal`, because `vdOk` is the name of a law.
- `Outcome` is `settled (stIn : Transfer) (stOut : Transfer) |
  unfilled`. `unfilled` comes with the replay of S7. The DAO slot
  `Outcome` of the kit is now `DaoOutcome` (Q-S4-2 (a)).
- `Reason` has nine reasons. S6 uses `reused`, `expired`, `badPair`,
  `badProof` and `belowFloor`. `badCert`, `belowTMin` and `badPrice`
  come with S7, and `badShare` comes with S8c2 (`zkShare`, Q-S8c-1 (a))
  and enters `settle` at S8d (Q-S8d-3 (b), OI-23).
- `Spent` is a list of nullifiers, a stand-in for the ledger of S7
  (Q-S6-6 (a)).

The words: `vdCheck A s w v` is `v` when the flag `s` says yes, else
`reject A w`. `spHas n l` says yes when the nullifier `n` is in `l`.
`sgVrf` is a stand-in for the S8b proof check. `encMap2` maps a word of
two arguments over two sealed values (Q-S6-3 (a)). `wClamp` clamps a
height into a window. `decayTest` is the decay floor of design sec 4
with no subtraction and no division; each side is below 2^98, in the
word. `decayAt` applies it to an intent at a height, and `cross` is its
sealed form over the quote output and `minOut`. `settleOut` gives the
two transfers of a fill.

`settle l i q h` is a chain of five checks, with the first check
outermost: `reused` (`spHas`), `expired` (the deadline), `badPair`
(equal tokens), `badProof` (`sgVrf`) and `belowFloor` (the open of
`cross`). Each tail of the chain is a named def: `settleRest` (checks 2
to 5), `settlePair` (checks 3 to 5), `settleProof` (checks 4 and 5) and
`settleFloor` (check 5). When all checks pass, the verdict is
`accept Outcome (settleOut i q)`. In S6, `settle` opens with the plain
`open`; S7 puts a certificate before the open (Q-S6-6 (a)).

S7 (2026-11-07) builds the governance of design sec 5 at the end of
`domain/domain.lang`, after `bkHas`: a domain word goes after each type
and word that it names. The records and sums:

- `Params` is `params` of `prMembers` (a `Members` list of `Key`),
  `prT` (the threshold), `prQuorum` (the count of signatures for an
  amendment), `prPairs` (a `Pairs` list of `Pair`), `prPrices` and the
  two proof fields `prFloor` (`htLe tMin (prT p)` is yes; `tMin` is 2)
  and `prRange` (`pcIn (prPrices p)` is yes). `Prices` is `prices` of
  the three tiers `pcLow`, `pcBuild` and `pcExport` in cents; `pcTier`
  says yes for 1 to `pcMax` (20). The `Pair` constructor is
  `tradePair`, because `pair` is a kit word.
- `Statement` is `smFill` (a nullifier and a height), `smAmend` (a
  `Root` digest and a height) or `smWithdraw` (a key, a token, an
  amount and a height; USER, S7 session 5). `Certificate` is
  `certificate` of a statement and `Sigs` (a list of `Key` and `Sig`).
  `ctCheck m k s c` says yes when the statement of `c` is `s` (`smEq`)
  and `ctCount` finds at least `k` distinct members of `m` with a
  signature (`sgVrf` stays the S8b stand-in). `certOpen` gives
  `reject badCert` or `accept` of `open`.
- `Amendment` holds the new members, t, quorum, pairs and prices
  without proofs, and the `Root` digest `adRoot`.
- `Entry` is `enFill` (an intent, a quote, a certificate, a height and
  `efShare : Share`; Q-S8d-u4-1 (a)), `enAmend` (an amendment, a
  certificate and a height), `enDeposit` (a key, a token, an amount and
  a height) or `enWithdraw` (a key, a token, an amount, a certificate
  and a height). `Log` is a list of entries.
- `Book` is `book` of `Accts` (a journal of `acct k t credit debit`
  rows) and `Spent` (the spent nullifiers). `bkCredit` and `bkDebit`
  add a row, and `acIn` and `acOut` add the credits and the debits of
  one key and one token. `bkCan k t x b` says yes when `acOut` + x <=
  `acIn`, with no subtraction (Q-S7-4 (a)). `bkSpend` and `bkHas` add
  and find a nullifier.
- `GovState` is `govState` of `ssCur` (the `Params` in force), `ssNext`
  (the next `Params`), `ssAt` (the height of the last amendment) and
  `ssBook` (USER, S7 session 3).
- `Reason` gets a tenth reason, `noFunds` (Q-S7-5 (a)).

The compare words of S7 use `amLeLin`, a case on `amCase` (about x * y
eval steps). The eval of `amLe` computes each recursive value first, so
its nested elim costs about C(x + y, x) steps (`amLe 20 20` is above
the arena limit). `amLe` stays for its laws.

`govAmend p a c h` (Q-S7-2 (a)) is a chain of three checks: `badCert`
(`ctCheck` at `prQuorum p` on `smAmend (adRoot a) h`), `belowTMin` and
`badPrice`. When all pass, it gives `accept` of the new `Params`, and
`vdWith` gives the two proof fields from the paths of the passed
checks.

`settle p b i q c h z e` is a chain of seven checks, with the first
check outermost: `reused` (`bkHas` on the `Book`), `expired`, `badPair`
(`paOk`: the token pair of the intent is in `prPairs p`), `badProof`
(one flag: `sAnd` of `sgVrf` and `feEq z (itStmt i)`), `badCert`
(`ctCheck` at `prT p` on `smFill (itNf i) h`), `badShare` (`zkVrf
(shN e) shareVk (shPub e) (shPrf e)`, Q-S8d-3 (b), Q-S8d-u1-3 (a)) and
`belowFloor` (the open of `cross`). The tails are `settleRest`,
`settlePair`, `settleProof`, `settleCert`, `settleShare` and
`settleFloor`. When all checks pass, `settleFunds b i q` gives
`settleOut i q` when each leg is in the balance of its payer (`fdFlag`,
two `bkCan`), else `unfilled` (Q-S7-5 (a)). The guest-call bound check
of the checker (`bound_domain` in `src/front/check.c`) guards
`settleCert`, `settleShare` and `settleFunds` (Q-S8d-u4-2 (a));
`test/check/bound-settle-share.lang` checks the `settleShare` refusal.

`z : Fe` is the intent statement input (Q-S8c2-5, Q-S8c2-u8-2 (a)), and
`itStmt i` is `itMsg i` (Q-S8c2-u8-1 (a)). Host obligation (H1): the
proof check is its own eval call (Q-S8c2-3). The check call `zkCheck`
gives `accept Fe d`, with d the public input of the proof. The host
carries d to the settle call as `z`. When `z` is not `itStmt i`, check 4
gives `badProof`. S8d adds `Share` (`share (shN : Word) (shPub : WLL)
(shPrf : WLL)`) as the last input `e : Share` of `settle` and of its
tails through `settleShare` (Q-S8d-u1-2 (a)). `settleShare` checks `e`
against the stand-in key `shareVk` (Q-S8d-u1-1 (a)) and rejects with
`badShare`; S8d does not bind `shPub` to the intent (OI-24).

The S7 staged review also guards `gsFill`, including its use as a
function value. An `Entry` constructor checks its base fields and the
bounded fields of its nested records before a fill can enter a `Log`.
Thus `govStep`, `rpGo` and `govReplay` cannot hide a widened sealed quote
or intent payload from settlement. Seven refusal fixtures cover these
paths, the fill helper as a value and an entry height above its width;
all seven were accepted by the original staged checker. The forwarding
and construction examples in `examples/swap.lang` retain valid input
widths.

The replay (Q-S7-6 (a)): `vdThen` binds a `Verdict`. `gsCur s h` is
`ssCur s` when h <= `ssAt s`, else `ssNext s`. `govStep` checks each
`Entry` with the `Params` in force at its height: `gsFill` (takes
`e : Share` from `enFill` and runs `settle` with `itStmt i` and `e`,
Q-S8d-u4-1 (a); on `settled` the `Book` pays the two legs and spends
the nullifier, on `unfilled` the `Book` does not change), `gsAmend`
(`govAmend`; the result is the next `Params`, in force above the height
of the entry), `gsDeposit` (a credit) and `gsWithdraw` (`badCert` on
`smWithdraw` at `prT`, then `noFunds`, then a debit). `rpGo` folds a
log with `govStep` and `vdThen`: the first `reject` rejects the replay.
`govReplay p l` starts at `govState p p htZero bkZero`. `lgAmends`
keeps the amendment entries of a log, and `amendFold p l` folds the
amendment step (`afStep`, `afGo`) over the log and gives the next
`Params` of the last state. The names are `govAmend`, `govStep` and
`govReplay`, not `amend`, `step` and `replay`, because those are guest
names in `examples/` and `test/` (rule R4; USER, S7 sessions 4 and 5).

## 4. The minimal base signature (R2)

R2 admits what the swap and its governance need: the base types of design
sec 3 and the operations of design sec 4 (Q-S0-5). The role map is design
sec 2 (Q-S0-4). A base type outside that list gives `REFUSE_BASE`.

The crypto prelude (Q-S0-17 (b)) is barter-lang guest terms in the Wasm
module, checked by the kernel and lowered by langc. It is over a new total
type `Word`: wrapping 32-bit add, sub, mul, mulhi, and, or, xor, not,
shifts, rotates and compare, with no division (gavel d71bd96:69). Only the
prelude names `Word`; a user program that names it gets `REFUSE_WORD`.
The prelude gives the BN254 field and curve, Poseidon for `Hash`
(Q-S0-13 (a)), the certificate and intent signature check (OI-17), the
BN254 pairing and the Noir verifier (Q-S0-6 (a), Q-S0-14 (a)), the TFHE
share check with a Noir proof for each share (Q-S1-1 (a)), the MPC output
check, the WRK rounds of one member (Q-S1-2 (a)) and ChaCha20 over the
run seed (Q-S1-4 (a)). quorum-lang `src/crypto` is the reference and a C
oracle in the gate (Q-S1-5 (a)). quorum-lang has no pairing code, thus
the pairing oracle is new C in `src/crypto`, and the public EIP-197
vectors are its independent source (Q-S8c-2 (a)). `barterd` has no
crypto code.

S8b (2026-11-08) builds the first part of the prelude. `Word` is a
kernel type (`CORE_WORD`, `VAL_WORD`; Q-S8b-1 (a)): a uint32 that
wraps. Its 14 operations are `wAdd`, `wSub`, `wMul`, `wMulHi`, `wAnd`,
`wOr`, `wXor`, `wNot`, `wShl`, `wShr`, `wRotl`, `wRotr`, `wLt` and
`wEq`. A compare gives `Sum Unit Unit`: `inr tt` when the test holds.
A literal is `31w` or `0x1fw`; a literal above 0xffffffff gives
`LEX_WORD_RANGE`. The Wasm form is an i64 with a 32-bit mask, and the
entry keeps the low 32 bits of a `Word` argument. The domain family
`Word` (the orbit words) is now `SwapWord` (Q-S8b-2 (a)). The prelude
section at the end of `domain/domain.lang` (Q-S8b-3 (a)) gives `Fe`: 8
`Word`s, the least significant first, in Montgomery form (CIOS) inside
and canonical at each boundary. `FeMod` holds a modulus. `Fr` and `Fp`
are `Fe` with the moduli `frMod` and `fpMod` of BN254. `feAdd`,
`feSub`, `feMul`, `fePow` and `feInv` are the field operations. The
native field product `feMulC`, G1, Poseidon, keccak-256 and the Schnorr
check come with S8b2 (Q-S8b-8 (a)).

S8b2 (2026-11-11) builds the second part. Four native operations are
`VIS_WORD` builtins of `eval.c`: `feMulC` (Q-S8b-4 (a)), `ptMulC`
(Q-S8b2-1 (a)), `poseidon2C` (Q-S8b2-29 (b)) and `schnorrCheckC`
(Q-S8b2-33 (a), Q-S8b2-36 (a)). Each one has a fixed charge, and a
guest def is its specification: `feMul`, `ptMul`, `poseidon2` and
`schnorrCheck`. In S8b2 and S9a, `langc ir` refused `ptMulC`,
`poseidon2C` and `schnorrCheckC` with `REFUSE_LOWER` (Q-S8b2-10 (a),
Q-S8b2-30 (a), Q-S8b2-36 (a)); in S9b they lower to `IR_STMT_KERNEL`
(Q-S9-1 (a), Q-S9b-2 (a)). G1 is `Pt1`: an affine point, with (0, 0) as
the point at infinity. keccak-256 has no native operation
(Q-S8b2-12 (a));
`kcChallenge` gives the challenge mod r (Q-S8b2-13 (a)). Poseidon is
the circomlib form with t = 3 (Q-S8b-5 (a)). `Hash` holds an `Fr`
(Q-S8b2-5 (a)). `Key` holds a `Pt1`, and `Sig` holds R and s
(Q-S8b-6 (a)). `sgVrf` calls `schnorrCheckC`. `ctCheck` gives the
message word of the statement to `csHas` (Q-S8b2-3 (a)), and the owner
check of `settle` is the Schnorr check of `itSig` by `itOwner` on the
intent message (Q-S8b2-2 (a)). The message words `smMsg` and `itMsg`
are opaque defs (Q-S8b2-38 (a)). The 6 keys and the 13 signatures of
the examples are fixtures in the domain file (Q-S8b2-4 (a)).

S8c (2026-11-14) builds the pairing (Q-S8c-1 (a)). The prelude gives
the tower `Fp2`, `Fp6` and `Fp12` over `Fp`, G2 as `Pt2` (an affine
point on the twist) and `Jac2` (a point in Jacobian form), and
`PairList`, a list of pairs of a `Pt1` and a `Pt2`. The native
operation `pairingCheckC` (Q-S8c-3 (a)) is a `VIS_WORD` builtin: it
gives yes when the product of e(Pi, Qi) is 1, and no for a point off
its curve or for a G2 point outside the subgroup of order r. Its charge
is fixed: n x 2769416 + 3262176 steps for n pairs (Q-S8c-18 (a)). In S8c
and S9a, `langc ir` refused it with `REFUSE_LOWER`; in S9b it lowers to
`IR_STMT_KERNEL` (Q-S9-1 (a), Q-S9b-2 (a)). The guest def `pairingCheck`
is its specification: a chain of small defs with step rows on fixture
states (Q-S8c-5 (a)). The Miller loop uses the bits of 6x + 2 and plain
`Fp12` squares, and the hard part of the final power uses 3 powers by x
(Q-S8c-7 (a)). The G2 subgroup check `p2InSub` compares psi(Q) with a
product of Q by a multiple of x (Q-S8c-6 (b)). The guards `milBitsOf`,
`finXBitsOf`, `p2XBitsOf` and `pairExpOf` stop the load of the domain
text at an elim (Q-S8c-10 (a), Q-S8c-13 (a)). The pair count has no
limit: a list above the fuel gives `EVAL_FUEL` (Q-S8c-8 (a)).
`ENTRY_PARAMS_MAX` is 512 (Q-S8c-9 (a), Q-S8c-11 (a), Q-S8c-15 (a)),
the arena limit of `langc` is 5 GiB, and the fuel is 160000000 steps
(Q-S8c-12 (a), then S8c2 u4 and S8c2 u6). The checker does not evaluate
an argument that the type after it does not use (Q-S8c-14 (a)).

S5 (2026-11-06) builds the base types of design sec 3 at the end of
`domain/domain.lang` (Q-S5-4 (a)). `Amount` and `Height` are unary
families (zero and successor). The words of `Amount` are `amLe`,
`amSelect`, `amMax`, `amMin`, `amAdd` and `amScale`; the words of
`Height` are `htLe`, `htSelect`, `htAdd` and `htScale`. The scalar of a
product is a public `Height` (Q-S5-2 (a)). No word subtracts or divides.
`Window` has a start and a length above 0 (`wStart`, `wLen`, the law
`wLenPos`). `Token` and `Nullifier` have a decidable equality (`tkEq`,
`nfEq`). `Key`, `Sig`, `Commitment` and `Root` are opaque. The laws of
the words are paths by elim. The test block family of the port is now
`Shutter` (Q-S5-8 (a)). The QIIT test family of Q-S2-4 (a) stays as
kernel test data.

The checker has three S5 rules. Each applies to a guest program only:

- The read rule (Q-S5-5 (a)). A program reads a base type only through
  its words. An elim, a fold or a projection of a base family, or
  `amSucc` or `htSucc` on a term that is not a literal, gives
  `REFUSE_READ`.
- The `Sealed` rule (Q-S4-4 (a), Q-S5-3 (a)). `Sealed X`, `Enc X`,
  `seal X`, `encBind` and `encMap` need X in `Amount`, `Height`, `Token`
  and `Sum Unit Unit`. Another X gives `REFUSE_CELL`.
- The interval rule (OI-7; Q-S5-1, Q-S5-6 and Q-S5-7 (a)). The widths
  are 2^64 - 1 for `Amount` and 2^32 - 1 for `Height`; the target word
  is 2^128 - 1. The checker gives each `Amount` or `Height` term of a
  program def an upper bound: a parameter of the def its width, another
  binder (a lambda binder in the body, a case binder such as `ih`) the
  word, a literal its value, an add the sum, a product the product,
  `amMax`, `amMin` and a select the larger bound. A bound above the word
  gives `REFUSE_BOUND`. A program def that gives an `Amount` or a
  `Height` keeps its bound in a table, and a call with all its arguments
  takes that bound. At a call, an `Amount` or `Height` argument with a
  bound above the width of its parameter gives `REFUSE_BOUND`. A word
  operation (`amAdd`, `htAdd`, `amScale`, `htScale`, `wLen`) or a program def
  with an `Amount`, `Height` or `Window` parameter that is used as a value, not in
  a call with all its arguments, gives `REFUSE_BOUND` (Q-S5-9 (a)). A
  law has no run time, so the interval rule does not apply to a law. For
  example, `wLen w` of a `Window` parameter `w` has the bound 2^32, above
  the `Height` width, so it gives `REFUSE_BOUND` as a `Height` argument of
  a program def.

S5 review checks the assumptions behind Window bounds at calls: a Window
argument must have a start and a length predecessor within 32 bits.
Closed Window definitions are followed to their constructors; an unknown
field gets the word bound. The implicit successor in `wLen` is checked
against the word, including in loops. `Enc`, `encBind` and `encMap` must
receive their base type arguments before they can be passed as values,
so a higher-order call cannot instantiate `Enc` at an unsupported type.

The rows: `examples/base.lang`, `examples/enc.lang` (now at `Amount`),
the `test/check` files `read-amount`, `read-height` and `read-token`
(`REFUSE_READ`), `bound-chain`, `bound-helper`, `bound-arg`,
`bound-loop`, `bound-value` and `bound-word` (`REFUSE_BOUND`), `enc-size`
(`REFUSE_CELL`), and 18 eval rows of `base`. Review regressions add
`bound-window-{arg,length,loop,unknown,value,word}` (`REFUSE_BOUND`) and
`enc-type-value` (`REFUSE_CELL`), plus valid Window helper evaluations.

S6 adds two field rules to the interval rule (Q-S6-1 (a), Q-S6-2 (a)).
A projection of an `Amount` or `Height` field of a record that is a
parameter of the def has the width of the field. A projection of a
`Window` field of a parameter record has the widths of a `Window`
parameter (start 2^32 - 1, length 2^32). A field of a record that is
not a parameter (for example a case binder) has the word bound. The
rows: `examples/swap.lang` (the fields of an `Intent` parameter) and the
`test/check` files `bound-field-binder` and `bound-field-window`
(`REFUSE_BOUND`).

At a call to a program def with a record parameter, its direct `Amount`,
`Height` and `Window` fields must retain these input widths. A parameter
record can be forwarded; a constructor (including a closed program def)
is checked field by field. A computed record has no field-bound summary
and is refused at such a call. A program def with a bounded record
parameter cannot escape as a value or a partial application. These checks
prevent a record from hiding a widened value and narrowing its bound at
the next projection. The `bound-record-{amount,height,window,call,value}`
refusals cover these cases; `examples/swap.lang` also checks forwarding
and reconstruction at the input widths. Fields beyond the first 64
parameters use the word bound, matching the bound table's capacity.

The guest calls to `wClamp`, `decayTest`, `decayAt`, `cross` and the settle
chain also check the bounds used by their domain arithmetic. `decayTest`
admits a length up to 2^32 and a clamped height up to 2^33 - 1; its start
and amount arguments retain their input widths. Direct sealed `Amount`
and `Height` fields and program parameters retain their payload widths
at calls. A literal seal is checked at its payload; a computed sealed
value has no payload-bound summary and is refused at these calls.
The `bound-decay-{args,value}`, `bound-cross-sealed`,
`bound-settle-sealed` and `bound-sealed-arg` refusals prevent the hidden
products from exceeding the word. `inputCross` and `inputSettle` in
`examples/swap.lang` check calls on external inputs.

## 5. Time

Progress is log height (Q-S0-8). A decay `Window` starts at a height and
has a length in heights. An intent expires at its deadline height. There
is no wall clock; a program that names one gives `REFUSE_CLOCK`.

## 6. Laws and obligations

The laws are design sec 6. Buckets (Q-S0-31):

| Bucket | Laws | Count |
|---|---|---|
| DISCHARGED (the checker proves it) | S1, S2, S3, S5, G1, G2, G3, N1 | 8 |
| ASSUMED (a crypto assumption, stated) | G4 (signature unforgeability), Z1 (soundness of the Noir proofs, with the TFHE share proof; Q-S1-1 (a)), M1 (WRK security: malicious, up to n - 1 corrupt members, abort possible; Q-S0-16 (a)), M3 (the OS seed is uniform and fresh for each run; Q-S1-4 (a)), and the three prelude assumptions of Q-S8b-6 (a): Poseidon collision resistance, keccak-256 as a random oracle, and Schnorr EUF-CMA on BN254 G1 | 7 |
| AT TARGET (the target shows it; differential tests) | S6 (`open` is a homomorphism at T3 and T4) | 1 |
| EXTERNAL (outside langc) | S4 (privacy as indistinguishability), M2 (private, authenticated member links: the TLS proxy of each member; Q-S1-3 (a)) | 2 |

Z1, M1, M2 and M3 come from the S1 rulings. The three prelude
assumptions come from Q-S8b-6 (a) and have no law id; G4 rests on the
Schnorr assumption. These seven rows are obligations, not laws of design
sec 6. Total: 18 rows.

Proof notes. S2: the affine test is equal to the decay path at each height
(Hedberg, then arithmetic). S5: both legs are in one log entry, so
atomicity is refl. G1: by induction on the log. G2 and G3: by the type of
`Params` and the height order. N1: by the replay of the nullifier set.

S6 (2026-11-07) discharges S1, S2, S3, S5 and N1. Each law is a
`law def` in `domain/domain.lang`, and the kernel checks each proof. Two
steps carry the S1 proofs: `vdOk` (a check with the flag yes gives the
rest of the chain) and `vdBad` (a check with the flag no gives `reject`
with its reason). Each step is one `cong` on the flag path. The kernel
unfolds the named tails of `settle`, thus a `trans` goes down the chain
one check at a time.

S8b2 (2026-11-10) adds `opaque def` (Q-S8b2-38 (a)), a second domain-only
modifier. The check does not unfold an opaque def: each call stays stuck,
with open or closed arguments. Two calls are equal when the def is the
same and the arguments are equal. Evaluation, the entry run and the
lowering unfold the body. A program that declares an opaque def gets
`REFUSE_DATA`. `opaque law def` is not a form: `def` comes after `opaque`.
The domain has four opaque defs: `itMsg`, `smMsg`, `zkVrf` and
`shareVk` (Q-S8d-u4-3 (a)). The check does not unfold `zkVrfF` (which
hit `EVAL_FUEL` in `s1Accept`) and does not walk `shareVk`. No law uses
the body of any of the four defs: each law uses the call or constant as
one value. A closed example row that needs a Schnorr or `zkVrf` result
has no refl def (Q-S8b2-41 (a)): the eval rows of `test/eval/expect.txt`
carry each such fact.

| Law | Defs | Statement | Proof |
|---|---|---|---|
| S1 | `s1Accept` | The five flags at yes give `settle l i q h` = `accept Outcome (settleOut i q)`. | A `trans` chain of five `vdOk`. |
| S1 | `s1Expired`, `s1BadPair`, `s1BadProof`, `s1BelowFloor` | The flags before a check at yes and the flag of the check at no give `reject Outcome` with the reason of the check. | A `vdOk` prefix, then `vdBad`. |
| N1 | `n1Reused` | `spHas (itNf i) l` at yes gives `reject Outcome reused` (N1a, Q-S6-4 (a)). | One `cong`. |
| S2 | `openMap2`, `s2Cross` | The open of `encMap2 A B C g m n` is `g` of the open values. The open of `cross i q h` is `decayAt` of the open quote output and the open `minOut` (Q-S6-5 (a)). | Elim on `m`, then on `n`, then `refl`. `s2Cross` is `openMap2` at `Amount`, `Amount` and `Sum Unit Unit`. |
| S3 | `s3Quote` | Two quotes from one solver with equal open outputs give the same `settle`. | Elim on the two sealed outputs, with a motive that is a function of the path, then `cong`. |
| S5 | `s5Fill` | `fillOutcome f` is `settled` of the two legs of the fill `f`. | `refl`. |

N1 in the replay form is DONE at S7 (Q-S6-4 (a)). The arithmetic reading
of S2 (the floor is `startOut` before the start of the window and
`minOut` after the end) has closed rows. The rows:

- `examples/swap.lang`: the fields of an `Intent` parameter and
  `vdCheck`; 3 eval rows (`notYes`, `vdKeep`, `vdStop`).
- `examples/decay.lang`: a window with start 1 and length 2, `startOut`
  4 and `minOut` 2. 9 eval rows of `wClamp` (below, in and above the
  window) and `decayTest` (pass and fail at the start, the middle and the
  end), and 5 closed `refl` laws (`clampMidRefl`, `floorStartRefl`,
  `floorMidRefl`, `floorMidFailRefl`, `floorEndRefl`).
- `examples/spend.lang` (kit mode): real nullifiers (`nullifier 1`,
  `nullifier 2`), an intent and two quotes at the height 2 (floor 3).
  The `spHas` rows and the `settle` rows (`reused`, accept with the two
  transfers, `belowFloor`), each with a `refl` law; 5 eval rows.

S7 (2026-11-07) discharges G1, G2, G3 and N1 in the replay form, and
states S1, N1a and S3 again on the `settle` of S7 (the S6 forms of
these laws are gone). The S1 proofs use `vdOk` and `vdBad` as in S6.
The kernel takes `cong (fun (f : Sum Unit Unit) => accept Outcome
(fdPick f i q)) p` as the path from `accept Outcome (settleFunds b i
q)` to the outcome of the funds flag.

| Law | Defs | Statement | Proof |
|---|---|---|---|
| S1 | `s1Accept` | The seven flags and the funds flag at yes give `settle p b i q c h z e` = `accept Outcome (settleOut i q)`. | A `trans` chain of seven `vdOk`, then a `cong` on the funds flag. |
| S1 | `s1Unfilled` | The seven flags at yes and the funds flag at no give `accept Outcome unfilled` (Q-S7-5 (a)). | The same chain, then a `cong` on the funds flag. |
| S1 | `s1Expired`, `s1BadPair`, `s1BadProof`, `s1BadCert`, `s1BadShare`, `s1BelowFloor` | The flags before a check at yes and the flag of the check at no give `reject Outcome` with the reason of the check. | A `vdOk` prefix, then `vdBad`. |
| N1 | `n1Reused` | `bkHas (itNf i) b` at yes gives `reject Outcome reused` (N1a, on `settle p b i q c h z e`). | One `cong`. |
| S3 | `s3Quote` | Two quotes from one solver with equal open outputs give the same `settle p b i q c h z e`. | As in S6. |
| G1 | `g1Go`, `g1Fix` | `g1Go l s`: `rpGo (lgAmends l) s` = `afGo l s` (the `enFill` arm takes the five fields including `sh : Share`). `g1Fix p l`: `vdThen GovState Params (govReplay p (lgAmends l)) (fun s => accept Params (ssNext s))` = `amendFold p l`. | `g1Go` by induction on the log; on an amendment entry, an elim on the verdict of `gsAmend`. `g1Fix` is one `cong` of `g1Go` at `govState p p htZero bkZero`. |
| G2 | `g2Cur`, `g2Same` | `g2Cur s`: `gsCur s (ssAt s)` = `ssCur s`. `g2Same s i q c e`: `govStep s (enFill i q c (ssAt s) e)` is the fill with `ssCur s`, the `Params` before the amendment at that height. | `g2Cur` is a `cong` on the flag with `htLeRefl`; `g2Same` uses `g2Cur`. |
| G3 | `g3Floor` | Each `Params` p has `htLe tMin (prT p)` at yes. | `prFloor p` (by the type). |
| N1 | `n1Replay` | At a step of the replay, a fill whose nullifier is in the spent set of the `Book` gives `govStep s (enFill i q c h e)` = `reject GovState reused` (Q-S7-7 (a), Q-S8d-u4-1 (a)). | One `cong` on `n1Reused`. |

Four mutants, one wrong law body at a time, are each refused by the
kernel (`TYPE_MISMATCH` in `langc --kit check` of
`examples/spend.lang`): `g3Floor` with `prRange`, `g2Cur` with the two
branches swapped, `g1Go` with `accept ih s`, and `n1Replay` with
`ssCur`. The spend direction of N1 (after a settled fill, the nullifier
is in the spent set) has closed `refl` rows, because `nfEq n n` does
not reduce for a variable `n` (Q-S7-7 (a)). The rows:

- `examples/params.lang` (kit mode, new): `genesisParams` (the members
  `key 1` to `key 3`, t 2 and the prices 1, 5 and 20); the closed laws
  `floorRow`, `tierRow`, `certRow`, `dupRow` and `canRow`; 24 eval rows
  for the price and floor flags, `ctCheck` and `certOpen`, the `Book`
  (`bkCan`, `bkHas` and `noFunds`), `govAmend` (accept, `belowTMin`,
  `badPrice` and `badCert`), `govReplay` (`replayRow`, `replayLate`,
  `replaySame` and `replayPoor`) and `foldRow` (`amendFold`, equal to
  `amendRow`).
- `examples/spend.lang` (kit mode): the `settle` rows on the S7
  signature (the outputs of `reusedRow`, `freshRow` and `lowRow` do not
  change), `badCertRow`, `poorRow` (`unfilled`) and `pairRow`; the
  replay rows `stepFresh`, `stepReused`, `stepReusedRefl`,
  `stepReusedN1` (`n1Replay` on literals), `spentAfter` and
  `spentAfterRefl` (the spend direction); 6 eval rows.
- `examples/swap.lang` (`inputSettle`) and
  `test/check/bound-settle-sealed.lang` take the S7 signature of
  `settle`.

## 7. Refusals

Fifteen codes (Q-S0-32 (a); Q-S0-17 (b) adds `REFUSE_WORD`; Q-S12-1 (a)
adds `REFUSE_NOIR`; T3 TFHE export adds `REFUSE_DEPTH`). `langc check --json`
gives each with a fix hint.

| Code | Cause |
|---|---|
| `REFUSE_PARTIAL` | A function that is not total. |
| `REFUSE_FORMER` | A former outside the R1 table. |
| `REFUSE_BASE` | A base type outside design sec 3. |
| `REFUSE_DIV` | Division or subtraction on `Amount` or `Height`. |
| `REFUSE_BOUND` | An arithmetic bound obligation that is not discharged. |
| `REFUSE_OPEN` | `open` outside `settle` or the tally. |
| `REFUSE_UNSEAL` | A sealed eliminator in a user program. |
| `REFUSE_CLOCK` | A wall clock. |
| `REFUSE_RETRO` | An amendment that applies at or before its own height. |
| `REFUSE_FLOOR` | A `Params` value outside a static bound of its type: t below t_min, or a price outside $0.01 to $0.20 (Q-S1-6 (a)). |
| `REFUSE_CKKS` | Approximate arithmetic. |
| `REFUSE_LAW` | A stated DISCHARGED law that the checker cannot prove. |
| `REFUSE_WORD` | A user program that names `Word` or a `Word` operation (Q-S0-17 (b)). |
| `REFUSE_NOIR` | A closed `Params` definition in `langc noir` whose Noir name clashes with an earlier `Params` definition or whose count exceeds the `u32` range (Q-S12-1 (a)). |
| `REFUSE_DEPTH` | A closed `Params` definition in `langc tfhe` whose member count exceeds the TFHE share limit 1024, or a TFHE circuit that exceeds the gate limit `FHE_GATE_MAX` (131072). |

Kernel codes. The checker of the port also gives codes that are not in
this table. S8 (2026-11-08, Q-S8-1 (a)) maps them:

| Kernel code | Code | Cause |
|---|---|---|
| `REFUSE_CELL` | `REFUSE_FORMER` | Each site. |
| `REFUSE_TIME` | `REFUSE_CLOCK` | Each site (`now`, `clock`, `timestamp`). |
| `REFUSE_REC` | `REFUSE_PARTIAL` | A forward name, or a `def rec`. |
| `REFUSE_DATA` | `REFUSE_BASE` | A program family or cofamily. On a program law def it stays `REFUSE_DATA`. |
| `REFUSE_LAW` | `REFUSE_UNSEAL` | A sealed eliminator, fold or projection, `decrypt` or `observe` (Q-S4-1 (a)). |
| `REFUSE_LAW` | `REFUSE_OPEN` | `open` (Q-S4-1 (a)). On a law def name that is not one of these it stays `REFUSE_LAW`. |
| `REFUSE_READ` | `REFUSE_DIV` | A read of `Amount`, `Height` or `Window` (Q-S5-5 (a)). |
| `REFUSE_READ` | `REFUSE_UNSEAL` | A read of `Token`, `Nullifier`, `Key`, `Sig`, `Commitment` or `Root`. |

The lexer gives `REFUSE_CKKS` on a decimal literal (digits, `.`, a
digit). `REFUSE_RETRO` has no cause in the checker: an amendment applies
from its height + 1 (`gsCur`, G2), so no program can state an amendment
that applies at or before its own height. S8b (2026-11-08) builds
`REFUSE_WORD` (Q-S8b-1 (a)): a user program that names `Word`, a `Word`
operation or a `Word` literal gets it. `domain/domain.lang` and a kit
file with `--kit` can use them. The lexer gives `LEX_WORD_RANGE` on a
`Word` literal above 0xffffffff. The other kernel codes stay.

The text line is `langc: CODE: MESSAGE (kernel K)` when the kernel code
K is different from CODE, else `langc: CODE: MESSAGE` (Q-S8-2 (a)).
`langc check --json PROG` writes one line on stdout (Q-S8-3 (a)):
`{"diagnostics":[...],"progress":{"parsed":N,"typed":N,"laws_discharged":N,"laws_total":N}}`.
The list has zero or one diagnostic, with the keys `code`, `kernel`,
`file`, `line`, `col`, `def`, `message` and `hint` in this order.
`kernel` is null when K is CODE, and `def` is null when there is no def.
The hint is one fixed sentence for each code, from the table in
`src/front/codes.c`. The exit status is 0 (accepted), 1 (refused: the
JSON on stdout, nothing on stderr) or 2 (usage, IO or memory: no JSON,
the text line on stderr). On a parse error the progress counts are all
zero.

S7 (2026-11-07) builds `REFUSE_FLOOR` (Q-S7-1 (a)): the checker
(`law_field` in `src/front/check.c`) refuses a `Params` term with a
proof field `prFloor` or `prRange` that the kernel cannot check. The
rows: `test/check/floor-params.lang` (t 1, below `tMin` 2, with `refl`
for `prFloor`) and `test/check/floor-range.lang` (a price tier 0, with
`refl` for `prRange`), each `REFUSE_FLOOR` in `test/check/expect.txt`.

S12 (2026-12-07) builds `REFUSE_NOIR` (Q-S12-1 (a)): `report_noir` in
`src/front/noir.c` checks all closed `Params` definitions before writing
any output byte and refuses a duplicate Noir name or a count above `u32`
with exit status 1, empty stdout, and a diagnostic on stderr (hint in
`src/front/codes.c`; refusal fixture `test/noir/refuse/clash.lang`).

The T3 TFHE exporter builds `REFUSE_DEPTH`: `report_tfhe` in
`src/front/tfhe.c` checks all closed `Params` definitions and builds the
full `cross` gate list before writing any output byte, refusing a
committee size above 1024 shares or a gate count above `FHE_GATE_MAX`
(131072) with exit status 1, empty stdout, and a diagnostic on stderr
(hint in `src/front/codes.c`; refusal fixture `test/tfhe/refuse/big.lang`).

## 8. Route

### 8.1 Kernel

S2 ports the ratify-lang Cubical TT kernel at a2322ef (Q-S0-18 (a)) onto
the tcc-wasm kit. Survey first: SAME, CHANGED, SOURCE-ONLY. S3 makes
arithmetic total (Q-S0-2) and changes the trap row (Q-S0-33).

S2 (DONE) took the change of ratify-lang 55310c5..71f2c22 on the kernel
paths: the kernel, R0 and the no-trap Wasm writer (Q-S2-1). The gate keeps
the kit row "a trap is equal to a trap". The host crypto ABI and
`src/crypto` of ratify-lang are not in the port (Q-S0-17 (b)).

### 8.2 The five targets

- T1: one Wasm module (the kit writer) for settle, amend and replay, run
  by `barterd` on its own C99 interpreter (Q-S0-19 (a)). The crypto is in
  the module: the prelude of section 4 (Q-S0-17 (b), Q-S1-1 (a)).
  `barterd` has no crypto code and no crypto import. In member mode the
  module also runs the WRK rounds of one member (Q-S1-2 (a)).
- T2: a ZK relation export in Noir (Q-S0-6 (a), Q-S0-14 (a), Q-S12-1 to
  Q-S12-8 (a)): `langc [--kit] noir PROG` (`src/front/noir.{h,c}`,
  `src/front/poseidon_nr.h`) emits the `barter` library
  (`noir/barter/src/lib.nr`) with circomlib Poseidon constants, `Params`
  globals, and four relations (`r_intent` well-formedness and commitment
  openings, `r_cross` clamped decay crossing, `r_elig` depth-8 Merkle
  ballot eligibility, and `r_share` generic LWE partial decryption;
  Q-S1-1 (a)), paired with four packages `noir/{intent,cross,elig,share}`
  and offline runner `noir/make.sh` (`docs/NOIR-RELATIONS.md`). Each
  relation has one public `Field` input `d` (`public_inputs` = 32 bytes,
  key header count 9; Q-S12-3 (a)). The Noir verifier in the module
  checks each proof (Z1), and the host carries the statement word to
  `settle` (H1). The module binds the public inputs: `zkCheck` accepts
  only when `pub` is the one field element `d` (`pubOne`), and `zkShare`
  accepts only when `pub` is `[it, d]` (`pubShare`). `settleShare` calls
  `zkShare` with the real `shareVk` and `itStmt i` through `vdThen`, and
  the laws `s1Accept`, `s1Unfilled`, `s1BadShare`, and `s1BelowFloor` hold
  for this form (Q-S12-2 (a), OI-14, OI-24, OI-27, OI-28). `r_share` has
  two public inputs `[it, d]` (`public_inputs` = 64 bytes, key header
  count 10). `sh noir/make.sh lists OUT` prints the `shareVk`,
  `sharePubA`, and `sharePrfA` Word lists from the proof of record.
- T3: a TFHE Boolean circuit export with a static depth bound
  (Q-S0-15 (a)): `langc [--kit] tfhe PROG [--amt A] [--ht H]`
  (`src/front/tfhe.{h,c}`, `REFUSE_DEPTH`, `docs/TFHE-CIRCUIT.md`) emits
  RFC 8785 JSON Lines (`program`, `circuit` `"cross"`, and one `committee`
  line per closed `Params` definition) for the exact crossing relation
  `wl*so + hc*m + s*so <= wl*o + hc*so + s*m` (`decayTest`), with depth
  rule F1 and static bound `2 * (amt + ht + 2) + 2 * clog2(ht) + 1`
  (434 gates, depth 22, bound 23 at `4 / 3`; 74041 gates, depth 206,
  bound 207 at `64 / 32`), checked by `build/tfhetool` (`test/tfhetool.c`)
  for exhaustive/sampled oracle equivalence and guest parity. The module
  checks each decryption share by its Noir proof (Q-S1-1 (a)): the packed
  `r_share` at the fixed TFHE profile (`n = 20`), with the real `shareVk`
  bound in `settleShare`.
- T4: Bristol Fashion circuits for intent matching and the amendment
  tally, for the WRK protocol (Q-S0-16 (a), M1). The module runs the
  rounds of one member (Q-S1-2 (a)): base OT, OT extension, the
  authenticated preprocessing, the garbling and the evaluation (OI-13).
  `langc [--kit] bristol PROG [--amt A] [--ht H]`
  (`src/front/bristol.{h,c}`) checks `PROG` and writes the `cross` circuit
  (`decayTest`) as strict Bristol Fashion text: header `6 A A H H H A`
  (`o`, `m`, `wl`, `s`, `hc`, `so`, least significant bit first), `XOR`,
  `AND` and `INV` only, full adders with 1 AND (24676 AND gates and 73535
  gates at `64 / 32`), output on the last wire. `build/bristoltool`
  (`test/bristoltool.c`) is the independent simulator and guest-parity
  tool. The amendment tally circuit waits for a domain tally word (OI-29).
  See `docs/BRISTOL-CIRCUIT.md` and `docs/WRK-PARTY.md`.
- T5: a JSON report with two single-line buffered producers (Q-S11-1 to
  Q-S11-9 (a)): `langc [--kit] report PROG` (`src/front/report.{h,c}`,
  schema `barter-t5-static-v1`) reports check diagnostics, progress
  counts, domain and program law counts (24 domain `law def` across 5
  groups plus `unclassified` and the 4 section 6 buckets), static swap
  and governance facts (`Reason` and `Entry` constructors, `Book` cap
  1024, `price_count` 3, program definition counts), entry ABI lines,
  and the fixed OI-12 `liveness` object with `"protocol":"WRK"`;
  `barterd replay --json MODULE.wasm LOG` (`src/barterd/report.{h,c}`,
  schema `barter-t5-replay-v1`) reports the ABI pin, overall verdict and
  exit code (0, 1 or 3), reason and halt object, stop stage/step/height,
  accepted swap and governance counts, final `GovState` image facts on
  accept only, the fixed OI-12 `liveness` object, and one `verdicts` row
  for each judged entry (guest words as decimal strings, host counts as
  numbers).

### 8.3 Four C programs

`langc`, `langc mcp`, `langc serve` and `barterd`, as design sec 7. Keep
them separate: `langc mcp` and `langc serve` are for agents that WRITE
barter-lang; `barterd` runs a compiled module.

`barterd` has two modes. Replay mode reads a log, the intents, the quotes
and the certificates, runs the module and prints the verdicts. It holds
no secret. It also gives a local `langc serve` the price list in `Params`
at the log head, with that height (Q-S1-7 (a)). Member mode (Q-S1-2 (a))
carries the WRK messages of one member. It opens TCP links to the other
members, with TLS by a proxy (Q-S1-3 (a), M2). It reads 32 bytes from the
OS (getentropy) for each run and gives them to the module as the seed
(Q-S1-4 (a), M3). The seed and the member state stay in memory for the
run only.

### 8.4 The x402 route

`langc serve` gives the `langc mcp` tools over HTTP (Q-S0-20 (a)) on the
network of Q-S0-22 (a). The price list is a field of `Params` (Q-S0-11
(b)); its genesis value is the Q-S0-21 (a) list. `langc serve` asks a
local `barterd` for the price list at the log head (Q-S1-7 (a)). Use
the current triple at H <= AT and the next triple at H > AT. Check all
six prices in 1 to 20 cents. Only the low tier applies to `check`, `fmt`,
`explain`, `list-base` and `show-law`. An unavailable price prevents an
offer or settlement. Never reuse a previous price.

For a valid unpaid direct call, return the price and head in the HTTP
402 body and the same challenge in `PAYMENT-REQUIRED`. On `/mcp` return an
HTTP 200 tool error with the challenge in `structuredContent` and matching
JSON text. Use `params._meta["x402/payment"]` and
`result._meta["x402/payment-response"]` there (Q-S16-2). Keep the two
carriers separate. The local price extension remains a proposal.

`langc serve` calls the facilitator verify and settle routes through
libcurl. The USER supplies the facilitator URL and the payTo address.
Both are required at startup (OI-5). Verify before evaluation. Only a
complete billable outcome (Q-S16-3) may advance to the final price check
(OI-18). Submit at most once. Separate confirmation from delivery.
See mandate-lang `docs/VALIDATION.md` "The x402 route (S8)" for the
precedent and OI-1 for the x402 v2 field references.

### 8.5 The demo

Two owners sign intents on one pair. Two solvers quote. The crossing check
runs at T3. One fill settles at height h; the other intent expires. Then a
t-of-n amendment raises t, and the next fill needs the new t. `barterd`
replays the log and gives the same `Params` as the fold of `amend` (G1).

Run the [local demo](DEMO.md) with `make -j 1 demo` after preparing
the pinned modules. The next fill is tested at the certificate boundary.
The committed log ends at the amendment.

## 9. Agent adoption

Each item of the pasted block (design sec 9.2) maps to a slice. USER marks
an outward step that the USER does.

| Pasted item | Where |
|---|---|
| One canonical form per operation, `langc fmt` | S8, built (2026-11-08): `langc fmt PROG`, `langc fmt --check PROG` |
| `langc check --json`, fix hints, progress counts (parsed, typed, laws discharged) | S8, built (2026-11-08): section 7 |
| `SKILL.md` with 3 to 5 graded examples | S15 |
| An MCP server in TinyCC (`langc mcp`) | S15 |
| `AGENTS.md` and a README table on when to use the language | [Agent instructions](../AGENTS.md) and [selection guide](../README.md#when-to-reach-for-barter-lang) |
| Token-count comparison against Python and Rust | [S19](TOKEN-BASELINE.md) awaits trusted counts (Q-S0-30). [Offline comparison](TOKEN-OFFLINE.md) is separate. |
| MCP server entry in the public registries | S17 `server.json` (Q-S0-23); submission USER |
| An OpenAPI description | S17 `openapi.yaml` (Q-S0-24) |
| The price in the 402 response | S16 (Q-S0-21 (a) genesis list, Q-S1-7 (a)) |
| Sec 1: MCP tools and x402 endpoints, price $0.01 to $0.20 | S15, S16; the range in `Params` at S7 (Q-S1-6 (a)) |
| Sec 1: Agent Skills | S15 |
| Sec 2: FUNDING.yml, funding.json, llms.txt, ai-donate.json | S17 (Q-S0-25) |
| Sec 2: AGENTS.md or Skills in the repo | S15, S20 |
| Sec 3: AgentFund milestones | S20 candidates (Q-S0-27); campaign USER |
| Sec 3: human channels (GitHub Sponsors) | Sponsor flag at the seed; channels USER |
| Sec 4: frame the value in agent terms | S20 (Q-S0-28) |
| Start 1: funding metadata | S17 |
| Start 2: one capability as MCP tool or x402 endpoint | S15, S16 |
| Start 3: a short Skill | S15 |
| Start 4: list the tool in discovery surfaces | S17 files; listing USER |
| Start 5: measure agent traffic and payments | S16 count log (Q-S0-26) and [local report](USAGE.md). The USER controls real data. |

S8b (2026-11-08) adds two kit files: `examples/crypto.lang` (one def for
each `Word` operation, in `examples/kit.txt`) and
`test/crypto/crypto.lang` (the field rows, outside the Wasm set). The
gate line `crypto oracle: N rows, M mismatches` tells an agent if a
prelude change still agrees with the C oracle (section 10). The
`check --json` hints of `REFUSE_WORD` and `LEX_WORD_RANGE` are in
`src/front/codes.c`.

USER steps: each deploy, which runs both `barterd` and `langc serve`
(Q-S1-7 (a)); the TLS proxy of `langc serve` and the TLS proxy of the
member links (Q-S1-3 (a)); each registry submission, the payTo wallet,
the facilitator account, the test-network inputs of the S18 row (Q-S0-29
(a)), any AgentFund campaign, and the public flip of the repo.

### Candidate milestones

GitHub Sponsors remains the primary channel. These proposals give the
owner concrete options for AgentFund or a similar campaign if recorded
demand justifies it. No campaign, vote or escrow is active here.

| Candidate | Deliverable | Acceptance evidence |
|---|---|---|
| Price changes at an amendment boundary | A typed law and a fixture for a price change at height h, with direct HTTP and both MCP profiles reading the same price head | Show the old terms at h and the new terms at h + 1. Replay the fixture, compare all three challenges and reject a stale quote before submission in the offline tests. |
| Crossing at the exact floor | A reusable law and matching T3 and T4 circuit vectors for the last height of the window | Check the endpoint in the guest and both simulators for amounts immediately below, at and above a positive floor. Include a changed expected bit that fails the comparison. |
| Two successive committee amendments | Extend the G1 demo with an overlapping committee and two threshold changes | Compare the complete next `Params` after each amendment with `amendFold`, and show which certificates fail or pass on both sides of each boundary. |

For any future proposal, publish a reproducible fixture, review criteria,
budget and voting rules before accepting commitments. Identify who
reviews the evidence and how disputed results are handled. Tie any
escrow release to the agreed checks. The USER chooses the platform,
funding terms and publication. Keep raw logs and payment details local.

## 10. Tests

The dev-language rule (USER ruling 2026-10-09) holds. Unit and integration
tests are in C (host) and in barter-lang (guest). No new node, Python or
shell harness. The kit's node differential stays. `make check` is the
gate; logs that are kept come from a serial run.

- x402: a C client against a local `langc serve`, a local `barterd` and a
  stub facilitator in C (Q-S0-29 (a)).
- x402 on the test network (Q-S0-29 (a)): from S18 the gate runs a C
  client against a local `langc serve` that calls a public base-sepolia
  facilitator. The client signs the EIP-3009 authorization in C99 under
  `test/` (gavel d71bd96:68). The gate fails when the network or a test
  input is absent (OI-21).
- Price rows (Q-S0-11 (b), Q-S1-6 (a), Q-S1-7 (a)): an amendment with a
  price outside $0.01 to $0.20 gives `reject bad_price`; a new price
  applies from h + 1; the 402 body names the height of its price.
- Prelude rows (Q-S1-5 (a)): each prelude operation against quorum-lang
  `src/crypto` as a C oracle on fixed vectors. S8b (Q-S8b-7 (a)):
  `src/crypto/{u256,bn254,keccak,poseidon}.{c,h}` are byte copies of
  quorum-lang 8d1a113, and `langc` does not link them.
  `build/cryptotool` (`test/cryptotool.c`) writes 424 rows `FILE NAME
  ARGS => RESULT`: 360 on `examples/crypto.lang` and 64 on
  `test/crypto/crypto.lang`. The gate row `crypto oracle` runs each row
  with `langc --kit eval` and gives 424 rows, 0 mismatches.
  `langc --kit ir test/crypto/crypto.lang` refuses with `EVAL_DEPTH` at
  `frInv` (the lowering nests deeper than 2000 levels), so the field
  file is outside the Wasm set.
- Prelude rows (S8b2): `build/cryptotool` writes 506 rows: 360 on
  `examples/crypto.lang`, 102 on `test/crypto/crypto.lang`, 10 on
  `test/crypto/keccak.lang`, 15 on `test/crypto/poseidon.lang` and 19
  on `test/crypto/schnorr.lang`. A twin row compares a native operation
  with its guest def. One `schnorrCheckC` twin row has R = the point at
  infinity (Q-S8b2-43 (a)): the native check and the guest check both
  accept it. The gate rows `poseidon constants`, `poseidon2C table` and
  `fixtures` compare a generator print with its text in the repository.
  The gate row `ir refusals` (9 files) had `test/ir/ptmulc.lang`,
  `p2c.lang` and `scc.lang` for the three native operations that
  `langc ir` refused in S8b2 and S9a (changed in S9b by Q-S9-1 (a) and
  Q-S9b-2 (a): positive lowered and Wasm rows). `docs/host/README.md`
  has one table row for each gate line (Q-S8b2-42 (a)).
- Pairing rows (S8c): `build/cryptotool` writes 600 rows: 360 on
  `examples/crypto.lang`, 102 on `test/crypto/crypto.lang`, 10 on
  `test/crypto/keccak.lang`, 94 on `test/crypto/pairing.lang`, 15 on
  `test/crypto/poseidon.lang` and 19 on `test/crypto/schnorr.lang`.
  `test/eip197.h` has the EIP-197 pairing vectors of go-ethereum v1.14.0
  for the C oracle `src/crypto/pairing.c` (Q-S8c-2 (a)). One `prPcc1`
  row has a G2 point that is not on the twist, made by hand in
  `test/cryptotool.c` (Q-S8c-16 (a)). The gate row `pairing fuel` gives
  `EVAL_FUEL` for `prPccFuel` (57 pairs) and for `prF3And`, and the
  value 0 for `prF3All`. The gate rows `pairing
  constants` (9 lines), `pairingCheckC table` (28 lines) and `pairing
  fixtures` (35 lines) compare a generator print with its text in the
  repository. The gate row `ir refusals` (10 files) added
  `test/ir/pcc.lang` (changed in S9b by Q-S9-1 (a) and Q-S9b-2 (a):
  positive lowered and Wasm row), and `test/check/pc-c.lang` gives
  `REFUSE_WORD`.
- Word rows (S8b): 35 eval rows in `test/eval/expect.txt`;
  `test/check/word-type.lang` and `test/check/word-op.lang` give
  `REFUSE_WORD`; `test/parse/word-range.lang` gives `LEX_WORD_RANGE`.
  `examples/crypto.lang` is a `fmt idempotent` row and a differential
  module: a `Word` parameter takes 0w, 1w, 7w, 31w, 32w, 33w,
  0x80000000w and 0xffffffffw. A gate row runs `weq 4294967297 1` on
  the Wasm module and wants 1 (the entry keeps the low 32 bits). C rows
  in `test/fronttool.c`: the domain file can use `Word`, its literals
  and a `Word` `hcomp`; a guest `31w` gives `REFUSE_WORD`.
- WRK rows (Q-S1-2 (a), Q-S1-3 (a)): n `barterd` members in member mode on
  local TCP links. The outputs equal the clear evaluation of the same
  circuit.
- Refusal rows (S8): `test/check/expect.txt` has the mapped codes;
  `test/parse/ckks-decimal.lang` gives `REFUSE_CKKS`; the gate row
  `kernel suffix` checks the ` (kernel REFUSE_READ)` suffix on one
  `REFUSE_DIV` row.
- JSON rows (S8): the gate rows `json refusals` and `json lines` run
  `langc check --json`; a C row in `test/fronttool.c` checks the JSON
  quote.
- fmt rows (S8): `fmt idempotent` (each `examples/*.lang` and
  `domain/domain.lang`): fmt of the fmt text is the same text, and
  `langc fmt --check` of the fmt text exits 0. `fmt not canonical`:
  `langc fmt --check test/fmt/check.lang` exits 1 with
  `test/fmt/check.lang:3: not canonical`. `fmt usage`: a bad option
  exits 2. Both argument orders are accepted: `langc fmt --check PROG`
  and `langc fmt PROG --check`. C rows in `test/fronttool.c`: the decl
  dump of a file and of its fmt text are the same, and fmt refuses a
  canonical text that crosses a limit (`PARSE_DEPTH`, `FMT_SIZE`).
- Noir rows (S12, Q-S12-8 (a)): `test/gate.sh` checks bytes only (no
  `nargo` and no `bb`): `poseidon_nr table` (223 lines matching
  `build/poseidongen nrh`), `noir rows` (`test/noir/{gov,none}.{lang,nr}`),
  `noir refusals` (`test/noir/refuse/clash.lang`, `REFUSE_NOIR` and empty
  stdout), `noir package` (`noir/barter/src/lib.nr`), `noir constants`
  (`@PSCONST@` block matching `build/poseidongen nr`), `noir io` (closed
  stdout exit 2 with `IO`), `noir kat` (8 files matching
  `build/cryptotool noirkat`), `noir guest parity` (4 rows of
  `test/noir/kat.lang` matching `build/cryptotool noirguest`), and
  `langc noir` usage exit 2. Offline checks run through
  `sh noir/make.sh test|info|prove OUT|lists OUT` with pinned `nargo 1.0.0`
  (`NARGO`), pinned `bb 6.0.0` (`BB`), and optional local `CRS=DIR`
  (Q-S12-U5-1 (a)): 39 `#[test]` cases across `intent` (6), `cross` (10),
  `elig` (7), and `share` (16), zero warnings (`--deny-warnings`).
- TFHE rows: `test/gate.sh` checks `langc tfhe` and `build/tfhetool` with
  zero external FHE tools: `tfhe rows` (3 goldens
  `test/tfhe/{gov,none,small}.jsonl`), `tfhe refusals` (1:
  `test/tfhe/refuse/big.lang` with 1025 members giving `REFUSE_DEPTH` and
  empty stdout), `tfhe io` (closed stdout exit 2 with `IO`), `tfhe sim`
  (3 pinned `build/tfhetool sim` summaries: 2,097,152 exhaustive vectors at
  `4 / 3` and 1099 fixed vectors at `64 / 32`, plus wire-class and F1 depth
  recount), `tfhe guest parity` (10 `langc --kit eval test/tfhe/parity.lang`
  rows matching `build/tfhetool guest` on `small.jsonl` and `gov.jsonl`),
  and 6 `langc tfhe` usage checks (bare, `--amt 0`, `--amt 65`, `--ht 0`,
  `--ht 33`, `--unknown`, each exit 2).
- Bristol rows: `test/gate.sh` checks `langc bristol` and
  `build/bristoltool` with zero external MPC tools: `bristol rows` (4:
  `test/bristol/{tiny,small,full}.txt`, with `full.txt` for two programs),
  `bristol refusals` (1: `test/bristol/refuse/read-amount.lang` giving
  `REFUSE_DIV` and empty stdout), `bristol io` (1: closed stdout exit 2
  with `IO`), `bristol sim` (3 pinned `build/bristoltool sim` summaries: 64
  and 2,097,152 exhaustive vectors at `1 / 1` and `4 / 3`, 1099 fixed
  vectors at `64 / 32`, plus the dead-wire check and the AND recount),
  `bristol tool rejects` (5 files of `test/bristol/bad/`, each with its
  exact reason line), `bristol guest parity` (10
  `langc --kit eval test/tfhe/parity.lang` rows matching
  `build/bristoltool guest` on `small.txt` and `full.txt`), and 6
  `langc bristol` usage checks (bare, `--amt 0`, `--amt 65`, `--ht 0`,
  `--ht 33`, `--unknown`, each exit 2).

## 11. Port sources

| Source | What |
|---|---|
| intent-lang 67445ae | The swap design, the Hedberg decay reading, `Enc` as a sealed cell monad. |
| orbit-lang 2162fb2 | Self-reference as a fixed point (law G1). |
| ratify-lang a2322ef | Self-amendment by height, the kernel (Q-S0-18 (a)). Not its host-import crypto ABI (Q-S0-17 (b)). |
| gavel-lang 310e708, d71bd96, 86c2f30 | The S0 shape, the S1 rulings, total arithmetic, the crypto prelude slices. |
| quorum-lang 8d1a113 | `src/crypto`: the reference of the crypto prelude and a C oracle in the gate (Q-S1-5 (a)); the FHE and MPC tally. |
| Wang, Ranellucci, Katz (CCS 2017) | WRK authenticated garbling (Q-S0-16 (a)). No sibling source. |
| permit-lang | The R0 no-trap reading, `REFUSE_PARTIAL`, `test/notraptool.c`, `langc mcp`, `check --json`, `SKILL.md`, the token comparison. |
| mandate-lang | The x402 shape. |

## 12. Slices

| Slice | Work | State |
|---|---|---|
| S0 | Seed from the kit, design, this plan, README and AGENTS drafts | DONE |
| S1 | The USER rules sections 1.2 and 1.3; the rulings are in section 1.1 | DONE (2026-11-06) |
| S2 | Port the ratify-lang kernel at a2322ef (Q-S0-18 (a)); survey first | DONE (2026-11-06) |
| S3 | Total arithmetic, the trap row (Q-S0-2, Q-S0-33) | DONE (2026-11-06) |
| S4 | R1 formers, `Enc` and `open` (Q-S0-3) | DONE (2026-11-06) |
| S5 | Base types of design sec 3 | DONE (2026-11-06) |
| S6 | Swap operations and laws S1, S2, S3, S5, N1 | DONE (2026-11-07) |
| S7 | Governance: `Params` with the price list and its range (Q-S0-11 (b), Q-S1-6 (a)), `amend`, `replay`, `bad_price`, laws G1 to G3; the ledger and the certified `open` in `settle` (Q-S6-6 (a)), N1 in the replay form (Q-S6-4 (a)), OI-8 | DONE (2026-11-07) |
| S8 | Refusal codes, `check --json`, `langc fmt` | DONE (2026-11-08) |
| S8b | The crypto prelude part 1 (Q-S0-17 (b)): `Word` and `REFUSE_WORD` (Q-S8b-1 (a)), the family rename to `SwapWord` (Q-S8b-2 (a)), the BN254 field `Fr` and `Fp` (Q-S8b-3 (a)), the C oracle rows (Q-S1-5 (a), Q-S8b-7 (a)) | DONE (2026-11-08) |
| S8b2 | The crypto prelude part 1, second commit (Q-S8b-8 (a)): the native field product `feMulC` (Q-S8b-4 (a)), BN254 G1, Poseidon (Q-S0-13 (a), Q-S8b-5 (a)), keccak-256, the Schnorr check (OI-17, Q-S8b-6 (a)) in `csHas` | DONE (2026-11-11) |
| S8c | The crypto prelude part 2 (Q-S1-1 (a)), first commit (Q-S8c-1 (a)): the fields Fp2, Fp6 and Fp12, BN254 G2, the pairing product check `pairingCheckC` with its guest specification (Q-S8c-3 (a)), the C oracle with the EIP-197 vectors (Q-S8c-2 (a)); the run time of the pairing (OI-15) | DONE (2026-11-14) |
| S8c2 | The crypto prelude part 2, second commit (Q-S8c-1 (a)): the survey and the ruling of the proof system (Q-S8c-4 (a)), the Noir verifier (the T2 relations, the TFHE share proof), the fixture proofs, the settle proof check, `badShare`; the run time of the verifier (OI-15) | DONE (2026-12-01) |
| S8d | The crypto prelude part 3 (Q-S8d-4 (a)): ChaCha20 and the `Seed` expander `sdExpand` (Q-S1-4 (a), Q-S8d-1 (a)), the n-of-n MPC output check `mpcAtt` (Q-S8d-2 (a), Q-S8d-u1-4 (a)), and `zkShare` wired into `settle` (`Share`, `settleShare`, `badShare`, closing OI-23; Q-S8d-3 (b), Q-S8d-u1-1 to 3 (a), Q-S8d-u4-1 to 3 (a)) | DONE (2026-12-02) |
| S9a | T1 lowering part 1 (Q-S9-2 (a)): host-form ABI, kernel lowering (run-time elim, bounded walk, memory export, fixed slots, status, the `Seed` slot and `sdExpandT1`), local reuse and per-step heap reset; no crypto | DONE (2026-12-03) |
| S9b | T1 lowering part 2 (Q-S9-1 (a), Q-S9-2 (a), Q-S9b-1 to Q-S9b-4 (a)): hand-written Wasm crypto kernels (`feMulC`, `ptMulC`, `poseidon2C`, `schnorrCheckC`, `pairingCheckC`), 4 KiB / 64 KiB scratch, IR CALL helpers (`keyEq`, `smEq`, `smMsg`, `pcIn`, `feAdd`, `feSub`), `word_to_fr`, and `gsAmendT1` (`t1.wasm` 153855 B / 7 pages, `kernel.wasm` 213111 B / 1 page, `pairing.wasm` 142502 B / 2 pages; gate: 10 IR refusals, 11 IR lowerings, 49 valid Wasm modules, 1846 differential, 35 t1 / 82 slot / 67 kernel / 23 pairing rows, 13/13 mutants killed) | DONE (2026-12-03) |
| S9c1 | T1 lowering part 3a (Q-S9-2 (a), Q-S9c-1 to Q-S9c-8 (a), Q-S9c-3r (a), Q-S9c-u3b-1 (a), Q-S9c-u3b-2 (a)): one-level bounded nested list slots (`WL` 64, `WLL` 44, `Share` slot 5723 words / `L` bound 22, OI-24), two loop shapes in `lower.c` (`IR_STMT_PUT`, shape T tail folds in `LOOP_DEFS`, shape N two-pass up-walk folds in `LOOP_N_DEFS`, `SEAL_MAX` 64 with 52/64 used, `LOOP_BOUNDS` `FeL` 512 / `PtL` 128), shared `IR_STMT_CALL` helpers (`feMul`, `ptMadd`, `ptDbl`, `keccakF`), and `test/ir/honk.lang` (`honk.wasm` 1407161 B / 129 pages, 25 entries, 36/64 helpers; 706405 B / 50 pages before `hScGo` vs 6148247 B before U4 helpers; `slot.wasm` 66263 B / 9 pages; `kernel.wasm` 213136 B / 1 page; gate: 10 IR refusals, 12 IR lowerings, 50 valid Wasm modules, 1846 differential, 35 t1 / 96 slot / 67 kernel / 23 pairing / 157 honk rows, 4/4 mutants killed and 2 negative refusal proofs passed) | DONE (2026-12-04) |
| S9c2 | T1 lowering part 3b (Q-S9-2 (a), Q-S9c-1 (a), Q-S9c-2 (a), Q-S9c-5 to Q-S9c-8 (a)): `settleT1` in `domain/t1.lang` (`slot 29253 out 1 err 1`, 9668 Wasm locals, 1358032 B body, 64 KiB scratch tier) and full `zkVrf` lowering (`t1.wasm` 2438226 B / 1524 pages / 42/64 helpers / 83 funcs; gate: 57 t1 rows (29 D, 15 G, 3 E, 7 I, 3 L, 0 mismatches), 0 failures; 8/8 S9c2 mutants killed (7 row kills + `m4` check kill), 12/12 total S9c mutants killed across S9c1 and S9c2) | DONE (2026-12-04) |
| S9d | T1 lowering part 4 (Q-S9-2 (a), Q-S9-3 (a), Q-S9d-1 to Q-S9d-5 (a), Q-S9d-U5-1 (a), Q-S9d-U5-2 (a)): `StepOut`, `stNext`, `stPaid`, `govStepOut`, `vdMap` and lockstep host model (`HParams`, `HState`, `hpForget`, `hsForget`, `hsApply`, `lsGo`) in `domain/domain.lang`; `govStepT1` in `domain/t1.lang` (`slot 31558 out 2 err 1`, 9671 Wasm locals, 1379064 B body; `t1.wasm` 3817310 B / 1526 pages / 42/64 helpers / 52/64 sealed defs / 84 funcs; zero compiler C changes and zero new opcodes in `src/wasmop.h`); `test/gate.sh` `hostrows` checks non-empty D-row wants; 91 `t1` rows (52 D with 23 pinned `govStepT1` wants, 22 G including `fiNext`, 4 E, 9 I, 4 L, 0 mismatches), 193 `expect.txt` evals (+9 lockstep rows in `examples/params.lang` and `examples/spend.lang`), `gate: 0 failures`; all mutants `m1`..`m10` (including `m1a`, `m1b`, `m1c`) killed in both design and gate forms (`m0` PASS) | DONE (2026-12-05) |
| S10 | `barterd` replay mode (Q-S0-17 (b), Q-S0-19 (a), Q-S1-7 (a), Q-S10-1 to Q-S10-7 (a), Q-S10-U5-1 (a), Q-S10-U5-2 (a), Q-S10-U6-1 (a)): C99 37-opcode Wasm interpreter and replay host `build/barterd` (`src/barterd/`: `check`, `call`, `replay`, `price`, loopback `serve`), zero crypto code and zero edits to `src/wasmop.h`, `src/wasm.c`, `src/front/*`; `test/barterdtool.c` (56/56 pass), `test/pricetool.c` (Mode A 30/30, Mode B 27/27 pass), `test/barterd/` (6 replay logs, 5 price logs, `expect.txt` with 497 pinned nonzero cells across 3 `0:25105` dumps); gate checks 50 `barterd check` modules, 1846 `barterd differential` cases, 297 `barterd` host rows, ABI pin, 6 replay logs, 5 lockstep verdicts, `--limit 1000` halt and static no-crypto isolation (`gate: 0 failures`); all 13 mutants `m1`..`m13` killed on named rows (`m0` PASS) | DONE (2026-12-06) |
| S11 | T5 JSON report (Q-S11-1 to Q-S11-9 (a), Q-S11-U6-1 (a)): two single-line buffered JSON producers (`langc [--kit] report PROG` in `src/front/report.{h,c}`, schema `barter-t5-static-v1`, and `barterd replay --json MODULE.wasm LOG` in `src/barterd/report.{h,c}`, schema `barter-t5-replay-v1`), guest words as decimal strings and host counts as numbers, fixed OI-12 `liveness` object in both reports (`"protocol":"WRK"` in static only), `--json --dump` refused (exit 2), empty stdout on IO/usage/bad-module/ABI failures; `test/barterdtool.c` (71/71 pass, +15 JSON report rows), `test/reporttool.c` (Mode R 22/22 on 7 replay goldens in `test/barterd/json/`, Mode S 11/11 on 5 static goldens and `report-expect.txt` in `test/json/`), expanded no-crypto isolation (5 paths, `BARTERD_*`/`PRICE_*`/`REPORT_*` Makefile lists, `#include` checks in `src/barterd` and `test/reporttool.c`), zero edits to `src/wasmop.h`, `src/wasm.c` and existing `src/front/*` (`gate: 0 failures`); all 20 mutants (`m1`..`m13`, `m14a`, `m14b`, `m15a`, `m15b`, `m16`, `m16h`, `m17`) killed (`m0` PASS) | DONE (2026-12-07) |
| S12 | T2 Noir relation export and TFHE share relation (Q-S0-6 (a), Q-S0-14 (a), Q-S1-1 (a), Q-S12-1 to Q-S12-8 (a), Q-S12-U5-1 (a), Q-S12-U5-2 (a)): `langc [--kit] noir PROG` (`src/front/noir.{h,c}`, `src/front/poseidon_nr.h`, `REFUSE_NOIR`, `gen/poseidon.c` `nrh`), `barter` library (`noir/barter/src/lib.nr`: circomlib Poseidon, `Params` globals, `r_intent`, `r_cross`, `r_elig`, generic `r_share` ported from gavel-lang), four packages `noir/{intent,cross,elig,share}` (one public `Field` `d`, 39 offline `#[test]` cases), offline runner `noir/make.sh` (`NARGO`, `BB`, `CRS=DIR`), `test/cryptotool.c` (`noirkat`, `noirguest`), `test/noir/` fixtures, 8 bytes-only Noir gate rows plus usage in `test/gate.sh`, zero edits to `domain/domain.lang` code / `t1.wasm` / `src/barterd/` / `src/wasmop.h`, 11/11 C mutants and 26/27 Noir mutants killed (`a11` NOT TESTABLE), test-profile `bb prove -t evm --write_vk --verify` run of record (`intent` 13944 / n=14, `cross` 19677 / n=15, `elig` 24094 / n=15, `share` 42104 / n=16), candidate TFHE `r_share` ladder (`N = 16, 64, 128, 256` at `q = 2^64`, `bnd = 2^46`) and extrapolated fit at `N = 918` (`circuit_size = 3443229`, `n = 22`), `docs/NOIR-RELATIONS.md`, `docs/VALIDATION.md` | DONE (2026-12-07) |
| S13a | T3 TFHE Boolean circuit export (pure addition; Q-S0-15 (a), Q-S13-1 to Q-S13-5 (a), Q-S13-10 (a), Q-S13-11 (a)): `langc [--kit] tfhe PROG [--amt A] [--ht H]` (`src/front/tfhe.{h,c}`, `REFUSE_DEPTH` in `src/front/codes.c`), RFC 8785 JSON Lines (`program`, `circuit` `"cross"` for `decayTest`, `committee`), fixed OI-14 TFHE profile (`LWE_N = 918`, `q = 2^64`, share noise `2^46`, cap 1024, keygen EXTERNAL), F1 depth rule and static bound `2 * (amt + ht + 2) + 2 * clog2(ht) + 1` (434 gates / depth 22 / bound 23 at `4 / 3`; 74041 gates / depth 206 / bound 207 at `64 / 32`; 2048 width pairs swept), independent C simulator `build/tfhetool` (`test/tfhetool.c`: `sim` exhaustive 2,097,152 vectors at `4 / 3` and 1099 fixed vectors at `64 / 32`; `guest` 10 parity vectors), `test/tfhe/` fixtures, 5 T3 gate rows (`rows` 3, `refusals` 1, `io` 1, `sim` 3, `guest parity` 10) plus 6 usage checks in `test/gate.sh`, zero edits to `domain/domain.lang` / `t1.wasm` / `src/barterd/` / `src/wasmop.h`, mutants `m0` PASS with 11 killed + 1 equivalent (`t1`, NOT costs 1; extra depth-rule mutant `t1b` killed), `docs/TFHE-CIRCUIT.md`, `docs/VALIDATION.md` | DONE (2026-12-07) |
| S13b | Packed `r_share` at fixed OI-14 profile (words mod `q`, lever 1 plus one-permutation chain step; lever 2 not applicable), real `shareVk` and offline proof of record under 4 GiB cap, two public inputs `[it, d]`, `zkCheck` `pubOne` and `settleShare` `it` bind (`itStmt` stays `itMsg`, no layout change; Q-S1-1 (a), Q-S12-2 (a), Q-S13-1 (a), Q-S13-5 to Q-S13-9 (a), Q-S13-12 to Q-S13-14 (a), OI-14, OI-24, OI-27, OI-28): `noir/share` at `N = 918` has 210016 ACIR opcodes, `circuit_size = 615790`, `n = 20` (compile peak 2122.4 MiB); proof of record `verified=1/1` (`vk` 1888 bytes with header `[20, 10, 5]`, `public_inputs` 64 bytes, proof 10304 bytes); `sh noir/make.sh lists OUT`; domain bind `pubOne`, `zkCheck`, `pubShare`, `zkShare`, and `settleShare` (`vdThen`, `itStmt i`) with `s1Accept`, `s1Unfilled`, `s1BadShare`, and `s1BelowFloor` restated and checked; `test/crypto/share.lang` (5 rows), `crypto oracle` 1001 rows, `noir guest parity` 4 rows, `test/ir/t1-rows.txt` regenerated (`L|settleT1|9670`, `L|govStepT1|9673`), `stepFresh.log` and `stepReused.log` regenerated; 43 offline Noir tests, 6 of 6 offline Noir mutants and 10 of 10 bind mutants killed; `docs/NOIR-RELATIONS.md`, `docs/VALIDATION.md` | DONE (2026-12-08) |
| S14 | T4 Bristol Fashion circuit export for WRK (pure addition; Q-S0-16 (a), Q-S14-1 to Q-S14-7 (a)): `langc [--kit] bristol PROG [--amt A] [--ht H]` writes the `cross` circuit as strict Bristol Fashion text (full adders with 1 AND; 24676 AND gates and 73535 gates at `64 / 32`); independent `build/bristoltool`; 6 gate rows and 6 usage checks; 16 of 16 mutants killed | DONE |
| S14b | T4 WRK party program (Q-S1-2 (a)). S14b1 to S14b3 built the wide ABI, OT and authenticated preprocessing in `wrk.wasm`. S14b4 adds garbling, evaluation, attestation and `settleT4` in `wrkon.wasm` (Plan B). The in-process `wrktool` exercises `cross` through 64/32. See [WRK party program](WRK-PARTY.md). Amendment remains open (OI-26, OI-29). | DONE |
| S14c | `barterd` member mode: the TCP links (Q-S1-3 (a)), the OS seed (Q-S1-4 (a)), the WRK rows (OI-16). `barterd member` runs one WRK member per process over loopback TCP; `barterd verify-t4` rechecks the opt-in public BTR1 record (Q-S14c-8 (b)). Member rows G01..G12 and V01..V03 and the separate opt-out run completed. The full gate did not run as one assertion: 742 oracle positions and the t1, wrk and wrkon host labels were not observed and are recorded so by the 2026-12-16 user ruling (section 1.1). See [validation](VALIDATION.md#s14c-u6-member-mode-close). | CLOSED PARTIAL |
| S15 | `langc mcp` and `SKILL.md` | IMPLEMENTED (local authoring and stdio MCP via `check-authoring`; full gate open) |
| S16 | `langc serve` and x402 with the C stub facilitator; the price from a local `barterd` at the log head (Q-S1-7 (a), OI-18) | IMPLEMENTED (`langc serve`, offline x402 tests in `test/serve/BUILD.md`, local usage reader `docs/USAGE.md`; full gate open) |
| S17 | `server.json`, `openapi.yaml`, `llms.txt`, `funding.json`, `.github/FUNDING.yml`; the price text (OI-19, OI-20) | PREPARED (`funding.json` uses blank owner email; external publication and listing are owner steps) |
| S18 | The public test-network row (Q-S0-29 (a), OI-21) | OPEN (prior Base Sepolia attempt has unknown settlement and delivery; operator reconciliation required) |
| S19 | Token comparison against Python and Rust | OPEN / PENDING (offline output parity and Qwen2 counts in `docs/TOKEN-OFFLINE.md`; `docs/TOKEN-BASELINE.md` and `test/tokens/counts.tsv` await six trusted Claude `count_tokens` observations) |
| S20 | README and AGENTS final, the demo, candidate milestones | IMPLEMENTED (local docs, offline demo `docs/DEMO.md`, candidate milestones; full gate, S18 and S19 remain open) |
| S21 | Close | OPEN |

Order: the `langc serve` x402 slices (S16 to S18) need S10, because
`langc serve` asks `barterd` for the price (Q-S1-7 (a)). S14c needs S10
and S14b. S9 needs S8b to S8d.

## 13. Open items

- OI-1 Field review completed in S16 U1 (2026-12-18). See the x402
  [v2 core, sections 5 to 7 and 9](https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md),
  [HTTP](https://github.com/x402-foundation/x402/blob/main/specs/transports-v2/http.md),
  [MCP](https://github.com/x402-foundation/x402/blob/main/specs/transports-v2/mcp.md)
  and [exact EVM, section 1](https://github.com/x402-foundation/x402/blob/main/specs/schemes/exact/scheme_exact_evm.md).
  `PaymentRequired` carries `x402Version` 2, `resource` and `accepts`.
  One `PaymentRequirements` has `scheme`, `network`, `asset`, `amount`,
  `payTo`, `maxTimeoutSeconds` and `extra` with `name`, `version`,
  `assetTransferMethod` and `paymentFlow`. Direct retries and receipts
  use `PAYMENT-SIGNATURE` and `PAYMENT-RESPONSE`. Both `/verify` and
  `/settle` take `x402Version`, `paymentPayload` and server-derived
  `paymentRequirements`. Check `isValid` for verification and `success`,
  `transaction` and `network` for settlement. Recheck and pin the primary
  texts before wire fixtures. See section 8.4 for the carrier ruling.
- OI-2 The `server.json` schema of the MCP Registry. Check it in S17.
- OI-3 The `funding.json` schema. Check it in S17.
- OI-4 The kit row "a trap is equal to a trap" (Q-S0-33). Closed at S3
  (section 2).
- OI-5 The facilitator URL and the payTo address are USER inputs. No
  default address in the repo.
- OI-6 The decoy bundle: its size and the meaning of the sealed decoy
  index (design line 65 of `design/intent-swap-design.md`).
- OI-7 The bit width of `Amount` and `Height`, so that the products of the
  affine test have a static bound. Q-S5-1 (a) rules it (section
  1.7). S5 builds the interval rule (section 4).
- OI-8 Deposits and withdrawals: the design escrows on chain. Off chain,
  the ledger needs deposit and withdraw entries in the log. Their shape is
  a question for S7 (the `Log` and `replay`). S6 does not need it: a
  `Transfer` is a token, an amount and two keys, and no S6 reason reads a
  balance. Closed at S7 by Q-S7-4 (a): the `enDeposit` and `enWithdraw`
  entries of the `Log`, and the `Book` (section 3).
- OI-9 Committee key generation (DKG): EXTERNAL or a USER step.
- OI-10 Solver choice: the first valid quote or an auction among solvers
  (`design/intent-swap-design.md` line 103).
- OI-11 `doc-check.pl` was not run at S0 (gavel and ratify S0 precedent).
- OI-12 WRK has no guaranteed output: one corrupt member can abort a T4
  run (Q-S0-16 (a)). An aborted run is a loss of liveness, not of safety.
  T5 states it (Q-S11-6 (a)): both T5 JSON reports print the fixed
  `liveness` object
  `"liveness":{"guaranteed_output":false,"aborted_run":"liveness_loss","safety":"kept","item":"OI-12"}`,
  with `"protocol":"WRK"` in the static report (`barter-t5-static-v1`)
  only.
- OI-13 DONE at S14b. The WRK port uses BDDMN17 `Pi_OT` over FIPS 203
  ML-KEM-768 K-PKE for base OT and OOS17 active binary correlated OT
  extension (128 base OTs per directed pair). HSS17 Multi-Party TinyOT
  supplies authenticated material for Free-XOR BMR (Q-S14b-17 to -19 (a)).
  The garbling hash `wkHash ku kv g j` implements the two-key PRF with
  words 0 to 3 of ChaCha20 keyed by `ku || kv`, counter `g`, nonce
  `(j, 0, 0)`. Tagged `sdExpand` streams use the same block primitive
  (Q-S14b-3 (a)). These choices assume the required correlation robustness.
- OI-14 The TFHE parameters, the noise bound of a share and the threshold
  key generation are fixed by Q-S13-5 (a): the gavel-lang parameter set
  `V1_4_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128` (`LWE_N = 918`,
  `glwe_k = 1`, `poly_n = 2048`, `q = 2^64 = 18446744073709551616`, share
  noise bound `2^46`, committee cap `1024`, keygen `EXTERNAL` per OI-9).
  The dimension-918 LWE decryption claim is carried from gavel-lang as an
  external assumption and is not checked against an FHE library here. S13a
  exports this profile in `langc tfhe` and enforces the 1024-share limit
  with `REFUSE_DEPTH`; S13b packed `r_share` and built the real `shareVk`
  at this profile (`n = 20`, DONE).
- OI-15 The run time of the Noir verifier in the prelude under the C99
  interpreter is not known. S8c2 measures it (Q-S8c-1 (a)). S8c measured
  the pairing (Q-S8c-17 (a)): a `pairingCheckC` row of n pairs uses
  n x 2769416 + 3262176 steps and the guest steps (3338 for 10 pairs),
  and the kit check of `test/crypto/pairing.lang` uses 2169939 steps.
  With the fuel limit raised for the measure, the median wall time is
  0.38 s for 0 pairs, 0.92 s for 10 pairs and 1.07 s for 14 pairs
  (42034539 steps), at a host load of 12 to 16. The max RSS is about
  294 MB on each row, also with 0 pairs, thus the pairing does not set it.
  S8c2 measured the verifier (Q-S8c2-9): the FA accept row `zkFaV 0w`
  (L = 11) gives 1 in 3.91 s to 6.65 s (two part runs) at a peak
  footprint of about 6.7 GB, with `EVAL_FUEL_STEPS` = 160000000
  (Q-S8c2-u6-4 (a)) and the 5 GiB arena (Q-S8c2-u6-7 (a)). The FB accept
  row `zkFbV 0w` (L = 22) also gives 1 (Q-S8c2-u7-3). Thus the largest L
  that the build measures in the fuel is 22 (the plan estimate is
  L = 20). No constant caps L (Q-S8c2-4). A relation above the limit is
  split into several proofs, one eval call each. Closed at S8c2
  (`docs/VALIDATION.md`).
- OI-16 The reason for a lost link, a late message or a bad message in
  member mode is fixed at S14c. DONE at S14c (Q-S14c-9). `barterd member`
  prints one success line `member ok me=I n=N profile=A/H bit=B signed=1
  settle=OUTCOME` on stdout after the last barrier and cleanup (with
  `--stats` one more line `member stats calls=C steps=S sent=TX
  received=RX` on stderr). For a failure before success output with
  working streams, stdout is empty and stderr has exactly one line
  `member error reason=NAME detail=DETAIL stage=S peer=P slot=K tag=T`
  (hyphen for an unknown field). The first decisive local cause is
  latched. A member never reports a remote diagnosis.

  | Exit | NAME | DETAIL |
  |---:|---|---|
  | 0 | success | completed, including verified `belowFloor` |
  | 1 | guest_reject | guest status 2, DETAIL is the `LAYOUT_REASON_NAMES` spelling of tag 0..9 |
  | 2 | bad_config | `usage`, `map`, `file`, `public`, `private`, `circuit`, `listen` |
  | 3 | host_halt | `entropy`, `memory`, `module`, `abi`, `trap`, `limit`, `system`, `output` |
  | 4 | lost_link | `refused`, `connect`, `eof`, `reset`, `pipe`, `io` |
  | 5 | late_message | `read`, `write`, `round` |
  | 6 | bad_message | `length`, `count`, `magic`, `version`, `kind`, `session`, `sender`, `recipient`, `origin`, `stage`, `order`, `slot`, `batch`, `chunk`, `truncated`, `trailing`, `context`, `echo`, `value`, `check` |
  | 130, 143 | interrupted | `int` (SIGINT), `term` (SIGTERM) after controlled shutdown |

  Controlled abort (OI-12) gives no guaranteed output. Peers may see
  only link loss. A failure before DONE writes no success line, no
  stats and no public record. A late I/O failure can leave bytes
  already written or prevent delivery of the diagnostic. Check the
  exit status and discard any record on failure. See
  [member mode](host/README.md#member-mode-s14c) and
  [WRK roles](WRK-PARTY.md#member-mode-s14c).
- OI-17 The signature scheme of `Sig` and of the certificates is not
  ruled. gavel-lang uses Schnorr on BN254 G1 with a keccak-256 challenge
  (gavel d71bd96:66). It is a question at S8b. RULED by Q-S8b-6 (a):
  Schnorr on BN254 G1 with a keccak-256 challenge, built at S8b2. Closed
  at S8b2 (2026-11-11): `csHas` and `settle` run the Schnorr check.
- OI-18 Ruled in Q-S16-1 (2026-12-18, section 1.2). Compare tool,
  canonical resource, scheme, network, asset, recipient, exact amount,
  transfer method, flow, token domain and timeout at both observations.
  One cent is 10,000 atomic USDC units. Encode amount and height as
  decimal strings. An echoed height cannot select a price. Changes to
  AT or unused tiers alone do not change terms. A mismatch stops the
  attempt and requires a fresh challenge at the new terms. The last
  observation governs submission without locking the log.
- OI-19 `openapi.yaml` lists the genesis price only (Q-S0-24 (a)) and says
  that the 402 body carries the current price.
- OI-20 The price text in `server.json` and `llms.txt` likewise gives the
  genesis price and says that the 402 body carries the current price.
- OI-21 From S18 each gate run needs the network and the USER test inputs
  (Q-S0-29 (a)). A sandboxed session needs the facilitator host on its
  network allowlist.
- OI-22 The decay window bounds and the deadlines stay in the intent,
  not in `Params` (Q-S7-1 (a)). A `Params` limit on them, set by an
  amendment, is a question for a later slice.
- OI-23 The share check call `zkShare` (`test/crypto/honk.lang`, the row
  `zkShareRow`, the result `reject Fe badShare`) has no consumer yet in
  `settle`, in the amendment or in the replay (Q-S8c2-u8-5 (b),
  Q-S8c2-u8-7 (a)). A later slice connects it. Closed at S8d: `zkShare`
  moves to `domain/domain.lang` (Q-S8d-u1-1 (a), Q-S8d-u4-3 (a)), and
  the settle check `settleShare` checks the last input `e : Share` after
  `badCert` (Q-S8d-3 (b), Q-S8d-u1-2 (a), Q-S8d-u1-3 (a)).
- OI-24 The TFHE share relation can be larger than the largest relation
  that the build measures (`L = 22`, the FB proof). A relation above the
  limit must split into several proofs, one eval call each (Q-S8c2-9,
  Q-S8c2-u9-3 (a)). S9c1 fixes the host slot bound for `Share` at `WLL`
  44 by `WL` 64 (5723 words, covering `L <= 22`, Q-S9c-2 (a)). S12
  measured `r_share` (`docs/VALIDATION.md`): at the test profile
  (`LWE_N = 8`, `LWE_Q = 2^32`, `LWE_B = 2^10`), `share` has 13336 ACIR
  opcodes, 8 Brillig opcodes, `circuit_size = 42104`, and `n = 16`
  (`2^16 = 65536`), proved and verified with `bb 6.0.0`. At the candidate
  TFHE profile (`N = 918`, `q = 2^64`, `bnd = 2^46`), the measured ladder
  (`N = 16, 64, 128, 256`) gives the exact linear fit
  `ACIR = 1272 N + 3160` and `circuit_size = 3737.5 N + 12204` (zero
  residual at `N = 128` and `256`); direct compilation at `N = 918`
  exceeds 4 GiB of memory with `nargo 1.0.0`, so per Q-S12-U5-2 (a) the
  fit is the S12 measure (no direct run). Extrapolated at `N = 918`:
  `ACIR = 1170856`, `Brillig = 8`, `circuit_size = 3443229`, `n = 22`
  (`2^22 = 4194304`, about 18 percent free inside `L = 22`, fitting
  without splitting). Two packing levers remain for S13: (1) pack 3 words
  of 64 bits into one BN254 field element (about one-third of chain
  steps), and (2) for a binary key, pack 248 bits into one field element
  (key chain drops from 918 steps to 4). Per Q-S13-6 (a), threshold key
  shares are words mod `q` (not binary), so lever 2 is recorded as not
  applicable; S13b used lever 1 plus a one-permutation chain step and
  measured `r_share` at the fixed OI-14 profile under the 4 GiB cap
  (Q-S13-5 (a), Q-S13-9 (a)): 210016 ACIR opcodes, `circuit_size` 615790,
  `n = 20`, compile peak 2122.4 MiB, proof of record `verified=1/1`. Per
  Q-S12-2 (a) and Q-S13-1 (a), S13b also bound `shPub` to the intent and
  replaced the FA stand-in `shareVk` (Q-S8d-u1-1 (a), Q-S8d-u1-2 (a)).
  DONE at S13b; the remaining share bind is OI-28.
- OI-25 The consumer of `sdExpand` (the ChaCha20 seed expander on
  `Seed`) does not exist at S8d (Q-S8d-3 (b)). S9a adds the fixed `Seed`
  slot at byte 192 and the kit entry `sdExpandT1` (Q-S9-4 (a)).
  DONE at S14b (OI-13, Q-S8d-1 (a)). Direct WRK consumers include
  `mkBotR1One` and `mkBotSendPrg` for base OT, `cotRDel` for the party
  offset, the wire-key and pair-mask streams (WK, ZS, ZX) and `atSk`
  for signing (ATSK). OS seed acquisition belongs to S14c. DONE at S14c
  (Q-S1-4 (a), Q-S14c-7). After checking the public files and module
  images, `barterd member` calls `getentropy(raw, 32)` once, before
  the seeded circuit check and private pipe read. It passes the seed
  as eight little-endian words. Failure exits 3 `host_halt` with
  DETAIL `entropy` (`src/barterd/member_io.c`).
  There is no fallback source and no persistent seed.
- OI-26 The consumer of `mpcAtt` (the n-of-n MPC output check,
  Q-S8d-2 (a), Q-S8d-u1-4 (a)) does not exist at S8d (Q-S8d-3 (b)).
  Settlement DONE at S14b (Q-S14b-7 (a)). The separate `settleT4` path
  reaches `settle4Att`, which checks `mpcAtt (prMembers p) r d sigs`
  on the fill round and a digest of the statement, circuit, public
  inputs, quote (solver key and bound output amount) and bit. This
  requires every member in addition to the usual certificate threshold.
  Amendment stays OPEN with OI-29. The existing `settle` and `govAmend`
  paths are unchanged.
- OI-27 Guest form and T1 statement bind for the T2 Noir relations
  (Q-S12-2 (a), Q-S12-5 (a)). First, `domain/domain.lang` has no public
  form yet for the sealed-amount commitments of `r_intent` and `r_cross`
  and no member Merkle tree for `r_elig`, so `itStmt` stays `itMsg` until
  the layout break of OI-28. Second, before the S13b bind, in
  `domain/domain.lang`, `zkCheck n vk pub prf d` (and
  `zkShare n vk pub prf d`) calls `zkVrf n vk pub prf` and returns
  `accept Fe d` on `inr unit` without comparing `d` to `pub`: `zkVrf`
  decodes `pub : WLL` via `wllFes` into canonical (non-Montgomery) 256-bit
  `Fe` values (8 Words each, top Word first, checked `< r` by `zkPubOk`
  and counted by `zkHdr` header word 1 = `8 + |pub|`), while `zkCheck`
  never inspects that decoded list against its `d` argument. Each S12
  relation has one public field `d` (`public_inputs` = 32 bytes,
  big-endian, key header count 9), and the S12 prove run confirmed
  `public_inputs` equals the `d` of each `Prover.toml`. The S13b bind
  (Q-S13-7 (a), Q-S13-8 (a)) is DONE: `zkCheck` decodes `pub` via `wllFes` and
  checks one canonical `Fe` equal to `d`, `r_share` takes two public inputs
  `[it, d]`, and `settleShare` checks `it` against `itStmt i` without a
  layout break; `itStmt` stays `itMsg` at S13b, and moving `itStmt` to the
  real commitment statement word moves with OI-28 to one later layout break.
- OI-28 Full threshold share bind and real `itStmt` statement word
  (Q-S13-7 (a), Q-S13-8 (a)). S13b bound each share proof to `it`
  (`itStmt i`) without changing slot layout (DONE), leaving member index,
  registered member key commitments, ciphertext commitment, share value,
  and a share list unbound inside `d'`, and keeping `itStmt` equal to
  `itMsg`. Closing both requires new slot fields (public commitment words
  in `Intent` and `Quote`, plus threshold share-set fields in `Share`) and
  moves together to one later layout break.
- OI-29 T3 and T4 amendment tally circuits (Q-S13-4 (a), Q-S14-2 (a)). S13a
  and S14 export the `cross` circuit (`decayTest`) only; `domain/domain.lang`
  has no amendment tally definition yet (the amendment check counts public
  signatures and has no secret input), so the T3 and T4 tally circuits wait
  until a tally word exists in the domain.
- OI-30 Persistent T4 replay (S14c, Q-S14c-8 (b)). S14c adds the
  opt-in public record BTR1 and the offline reader `barterd verify-t4`,
  which rechecks one fixed public example (fixture ID 1) against an
  independent roster and the exact BPC1 context. The offline recheck
  leaves the v1 log, its four entry kinds, the T5 JSON report,
  `govStepT1` and the governance state unchanged. No T4 result
  reaches a state transition. A persistent T4 replay format stays OPEN.
- OI-31 S14c full-gate coverage (2026-12-16 user ruling). The original
  1508-row oracle assertion and the combined gate exit were not formed.
  Oracle positions 614..953 (including the isolated row 948), 1002..1112
  and 1218..1508 (742 positions) and the t1, wrk and wrkon host labels
  (512 fixtures, 306 calls) are "not observed, held by user ruling". Each
  remains without an outcome. An independent whole-group memory bound
  could inform a future admission decision. Only a separately authorized
  complete observation with the required engines and assertions could
  supply a result. All holds and the 4 GiB cap remain in force. See
  [validation](VALIDATION.md#s14c-u6-member-mode-close).
