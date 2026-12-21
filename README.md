# barter-lang

Barter is a Cubical Type Theory language for private, off-chain intent
swaps. Owners specify a minimum price that can decay with log height.
Solvers quote against sealed intents. A committee certifies fills and can
amend its own rules. The local checker and five MCP tools are free to use.

## When to reach for barter-lang

| Your task | Where to start |
| --- | --- |
| Check a swap rule, including whether a sealed quote crosses a floor at a given height | Use `cross`, `decayAt` and the [crossing law](test/skill/cross.lang). |
| Prove a property of a fill or a committee amendment | Look up a law with `show-law`, then check a `Path` over the domain types. |
| Replay deposits, fills and amendments and inspect the resulting parameters | Run the [offline demo](docs/DEMO.md) with `barterd`. |
| Export a relation or an exact Boolean circuit | See [Noir](docs/NOIR-RELATIONS.md), [TFHE](docs/TFHE-CIRCUIT.md) and [Bristol Fashion](docs/BRISTOL-CIRCUIT.md). Barter refuses approximate CKKS arithmetic. |
| Settle on the EVM, govern without swaps, or run a sealed-bid auction | The respective sibling projects are intent-lang, ratify-lang and gavel-lang. |

## What an agent gets

A small edit can be checked before generating a circuit or replaying a
log. The checker locates a refused definition and suggests how to repair
it. The same source and diagnostics work in a terminal and over MCP.
For example, a direct read of an `Amount` fails. Using `amLe` expresses
the zero test through the domain interface and passes.

With Make, TinyCC (`tcc`) and libcurl, run these commands from the checkout.

```text
make -j 1 build/langc
build/langc fmt test/skill/literal.lang
build/langc check --json test/skill/cross.lang
```

The formatter prints `def lot : Amount := amSucc amZero`. The checker
reports one discharged law for `cross.lang`.

```json
{"diagnostics":[],"progress":{"parsed":1,"typed":1,"laws_discharged":1,"laws_total":1}}
```

To try a repair, run `build/langc check --json test/skill/read.lang`.
Expect exit 1, `REFUSE_DIV` and the kernel cause `REFUSE_READ`. Compare
[the repair](test/skill/zero.lang) and check it with
`build/langc check --json test/skill/zero.lang`. Read the exit status and
diagnostics even when every law counted so far has passed. Use `fmt --check`
for canonical spelling and recheck the formatted bytes for type errors.

The [offline token comparison](docs/TOKEN-OFFLINE.md) found that Barter
used more source tokens on two equal-output tasks (1,020 versus 376 in
Python and 522 in Rust, Qwen2 vocabulary). The separate
[Claude benchmark](docs/TOKEN-BASELINE.md) awaits six trusted counts.

## Connect an agent

Keep `build/langc-author` beside `build/langc`. In an MCP client that uses
`mcpServers`, replace the example path with the absolute checkout path.

```json
{"mcpServers":{"barter":{"command":"/path/to/barter-lang/build/langc","args":["mcp"]}}}
```

Start with the [four graded exercises](SKILL.md). Call `list-base` for
signatures, `show-law` for a statement, `check` and `fmt` on guest source,
and `explain` for a public refusal code. Keep private inputs out of tool
calls. These tools never execute a swap. See [llms.txt](llms.txt) for
request shapes and [AGENTS.md](AGENTS.md) for focused tests and limits.

## Hosted use and support

The HTTP service starts at **US$0.01 in USDC per offered tool call**.
Governance can change the price from 1 to 20 cents. Check the live quote
before authorizing a payment. Direct calls return the terms in HTTP 402.
Native MCP calls return them in the HTTP 200 tool error. A complete
guest refusal can be billable. Never resubmit an uncertain payment.

[OpenAPI](openapi.yaml) describes the interface. The [registry file](server.json)
is prepared locally for an owner release. It advertises no downloadable
bundle or live endpoint. See [project status](docs/STATUS.md) before deployment.

[GitHub Sponsors](https://github.com/sponsors/MavenRain) is the primary
way to support the project. [Funding metadata](funding.json) lists one-time
and monthly options. Sponsorship is voluntary and separate from API fees.
Operators can [summarize local usage](docs/USAGE.md) before considering
the [candidate milestones](docs/PLAN.md#candidate-milestones).

## Files

- `SPEC.md` is an unfinished template. Use the domain design for the rules.
- `design/DESIGN.md`: the domain design. It is the only source of the core
  types and the core operations.
- `design/intent-swap-design.md`: the swap design, verbatim.
- `docs/PLAN.md`: the readings, the route, the slices and the questions.
- `AGENTS.md` gives coding agents local commands and the validation limits.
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
