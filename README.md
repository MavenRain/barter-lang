# barter-lang

barter-lang is a Cubical TT language for a private intent swap off chain,
under an off-chain threshold authority that amends itself. Sealed intents,
a decay floor by log height, a sealed crossing check (FHE or MPC), t-of-n
certified fills and t-of-n amendments. The checker refuses any program that
can have a runtime error. It comes from lang-template with the tcc-wasm
host.

Status: kernel, crypto prelude, T1 Wasm target (`domain/t1.lang`),
replay host (`build/barterd`), T5 JSON reports (`langc [--kit] report`
and `barterd replay --json`), T2 Noir relation export
(`langc [--kit] noir` and `noir/`), T3 TFHE Boolean circuit export
(`langc [--kit] tfhe` and `build/tfhetool`), and T4 Bristol Fashion
circuit export (`langc [--kit] bristol` and `build/bristoltool`) are in
place. The plan is `docs/PLAN.md`.

## When to reach for barter-lang (DRAFT)

| Use barter-lang when | Use something else when |
|---|---|
| You write the rules of a private swap of intents that runs off chain. | The swap settles on chain (EVM): use intent-lang. |
| The amounts and floors must stay sealed until a fill settles. | You need governance only, with no swap: use ratify-lang. |
| A t-of-n committee certifies fills and amends the rules. | You run sealed-bid auctions: use gavel-lang. |
| You need a host to replay the log and check each certificate. | You need approximate (CKKS) arithmetic: barter-lang refuses it. |

S20 makes this table final.

## Files

- `SPEC.md`: the specification. Fill each section.
- `design/DESIGN.md`: the domain design. It is the only source of the core
  types and the core operations.
- `design/intent-swap-design.md`: the swap design, verbatim.
- `docs/PLAN.md`: the readings, the route, the slices and the questions.
- `AGENTS.md`: notes for coding agents (DRAFT).
- `formers/FORMERS.md`: the type formers. `formers/tcc-wasm.md` gives their
  status on the tcc-wasm host.
- `probe/CAPABILITY.md`: the host probe.
- `docs/STATUS.md` and `docs/VALIDATION.md`: the status and the gate results.
- `docs/host/README.md`: how to build and test the host kit, the replay
  host (`build/barterd`), the T5 JSON reports (`langc [--kit] report` and
  `barterd replay --json`), and how to replace the sample domain in
  `domain/`.
- `src/barterd/` and `src/front/report.{h,c}`: the C99 replay host and
  the T5 JSON report writers (`barter-t5-replay-v1` and
  `barter-t5-static-v1`).
- `test/barterd/json/` and `test/json/`: golden JSON records for the
  replay and static T5 reports.
- `docs/NOIR-RELATIONS.md`, `noir/`, `src/front/noir.{h,c}` and
  `test/noir/`: the T2 Noir library exporter (`langc [--kit] noir`), the
  `barter` Noir library, the four relation packages (`intent`, `cross`,
  `elig`, `share`), the offline runner (`noir/make.sh`) and the byte
  compare and guest-parity fixtures. The `share` package is the packed
  share relation at the fixed TFHE profile (`N = 918`, `n = 20`). Its real
  key and proof of record are bound in `settleShare`, and
  `test/crypto/share.lang` holds the oracle rows.
- `docs/TFHE-CIRCUIT.md`, `src/front/tfhe.{h,c}`, `test/tfhe/` and
  `test/tfhetool.c`: the T3 TFHE Boolean circuit exporter
  (`langc [--kit] tfhe`), the RFC 8785 JSON Lines fixtures, the
  `REFUSE_DEPTH` refusal fixture, and the independent C simulator and
  guest-parity tool (`build/tfhetool`).
- `docs/BRISTOL-CIRCUIT.md`, `src/front/bristol.{h,c}`, `test/bristol/`
  and `test/bristoltool.c`: the T4 Bristol Fashion circuit exporter
  (`langc [--kit] bristol`), the strict Bristol Fashion goldens, the
  refusal fixture, the 5 malformed circuit files, and the independent C
  simulator and guest-parity tool (`build/bristoltool`).

## License

MIT OR Apache-2.0.
