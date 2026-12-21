# Working in barter-lang

## What this repo is

barter-lang is a language for a private intent swap off chain, governed by
a t-of-n threshold authority that amends itself. `langc` refuses any
program that can have a runtime error. See `README.md` for when to use it.

| Reach for Barter when the task involves | Start with |
| --- | --- |
| Sealed intents, price floors or threshold governance for an off-chain swap | [SKILL.md](SKILL.md) and `build/langc check --json FILE` |
| A typed statement or a refusal that needs repair | `list-base`, `show-law` and `explain` in `build/langc mcp` |
| The effect of a committee change on a fill | [The offline demo](docs/DEMO.md) and `barterd replay` |
| A client for the optional paid interface | [llms.txt](llms.txt) and [openapi.yaml](openapi.yaml) |

Keep EVM settlement, generic scripts and approximate CKKS arithmetic
outside Barter guest programs. See [README.md](README.md) for scope.

## Status

In place: the kernel, crypto prelude, T1 Wasm target (`domain/t1.lang`
with `govStepT1`), the C99 replay host `build/barterd`, the T5 JSON
reports (`langc [--kit] report PROG` and `barterd replay --json`), the
T2 Noir relation export (`langc [--kit] noir PROG`, `noir/barter` and the
four packages `noir/{intent,cross,elig,share}`), the T3 TFHE Boolean
circuit export (`langc [--kit] tfhe PROG [--amt A] [--ht H]` and
`build/tfhetool`), and the T4 Bristol Fashion circuit export
(`langc [--kit] bristol PROG [--amt A] [--ht H]` and `build/bristoltool`),
and S14c member mode (`barterd member`, one WRK member per process over
loopback TCP, and the offline public record reader `barterd verify-t4`).
See `docs/WRK-PARTY.md` and `docs/host/README.md`. S14c U6 closes with
D-12 explicitly partial under the 2026-12-16 ruling. The 742 oracle
positions and the t1, wrk and wrkon host labels remain held. See
`docs/VALIDATION.md` and OI-31. Do not describe the full gate as passing.
Read `docs/PLAN.md` section 12 for the slice table.

Local authoring, MCP over stdio and the HTTP implementation are available.
The prior public x402 attempt still needs reconciliation. Its settlement
and delivery are unknown. Leave its inputs and approval untouched. Never
run `make check`, `check-x402` or `check-x402-public` as a local smoke
test. See [status and release boundaries](docs/STATUS.md).

## Build and test

- `make -j 1 build` builds `build/langc`, its sibling `build/langc-author`,
  `build/barterd`, `build/barter-usage` and the C test tools
  (`build/fronttool`, `build/pathtool`, `build/notraptool`,
  `build/barterdtool`, `build/pricetool`, `build/reporttool`,
  `build/cryptotool`, `build/tfhetool`, `build/bristoltool`,
  `build/poseidongen`, `build/pairinggen`, `build/wrktool`,
  `build/wrkparamtool`) with TinyCC. TinyCC also builds `membertool`,
  `memberpins`, `hostcheck`, `filloracle` and `fillvectors` in `build/`.
  `CC` (Apple clang) builds `membertool-clang`, `memberlive`, `membergate`,
  `fillparity` and `fillsettle`. The host needs the pinned `wrk.wasm`,
  `wrkon.wasm` and `wrkfill.wasm`. `build/memberpins` embeds their bytes
  in `build/member_pins.c`. The `member-pins` prerequisite checks both
  SHA-256 lists under `test/wrkfill/` before linking.
- `make -j 1 check-clang` syntax-checks the core compiler, `barterd` host,
  member, circuit/crypto, `serve`/`author`, `usage`, `demo`, `mcp-skill`
  and `tokens` C sources with `cc -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only`.
  The remaining MCP test drivers and x402 drivers have standalone targets
  (`check-mcp-clang`, `check-mcp-guest-clang`, `check-mcp-integrated-clang`,
  `check-x402-offline` and `check-x402-public`).
- `make check` depends on `require-x402-inputs`, `build` and `check-clang`,
  and runs `test/gate.sh`, `test/review.sh`, `build/fronttool`,
  `build/pathtool`, `build/wrkparamtool`, `$(MAKE) -j 1 check-usage` and
  `$(MAKE) -j 1 check-x402` (which requires `BARTER_X402_DIR` and chains
  into `check-x402-public`). It includes held work and the public x402
  check. Do not run it unchanged. Both scripts check the D-10 host boundary. The gate
  also accepts `--host-boundary` alone and `--member-rows DIR METER
  LOGDIR LABEL` for G01..G12 then V01..V03.
- S14c heavy work requires serial supervision with the tested meter.
  Require whole-group RSS and physical footprint each strictly below
  3758096384 B for admission, a 4294967296 B hard cap through reap and
  sample gaps at most 100 ms. Preserve the holds and wall budgets in
  `docs/VALIDATION.md`. Never call a subset a full gate.
- Tests are in C (host) and in barter-lang (guest). Do not add a node,
  Python or shell test harness.

## Replay host paths and tools

- `src/barterd/`: C99 37-opcode Wasm interpreter and replay host
  (`wasm_interp.{h,c}`, `layout.h`, `log.{h,c}`, `replay.{h,c}`,
  `report.{h,c}`, `price.{h,c}`, `main.c`).
- `src/front/report.{h,c}`: static T5 JSON report writer for
  `langc [--kit] report PROG` (schema `barter-t5-static-v1`).
- `test/barterd/`: text replay logs (`*.log`), price fixture logs
  (`price/*.log`), replay JSON goldens (`test/barterd/json/*.json`) and
  `expect.txt`.
- `test/json/`: `check --json` goldens (`expect.txt`), plus static T5
  JSON report goldens (`report-expect.txt` and `report-*.json`).
- `test/barterdtool.c` -> `build/barterdtool`: 71 C tests for bad Wasm
  modules, host replay rules, log reader refusals and replay JSON reports.
- `test/pricetool.c` -> `build/pricetool`: 31 stub tests with no
  arguments (Mode A) and 28 live `t1.wasm` CLI and `127.0.0.1` loopback
  `serve` tests when invoked as
  `build/pricetool build/barterd T1.wasm test/barterd/price` (Mode B).
- `test/reporttool.c` -> `build/reporttool`: 23 Mode R replay JSON tests
  (golden, strict RFC 8259 grammar, text parity and CLI errors) when invoked as
  `build/reporttool build/barterd T1.wasm test/barterd`, and 11 Mode S
  static JSON tests (golden and grammar on `test/json/report-expect.txt`
  and `test/json/report-*.json`) when invoked as
  `build/reporttool build/langc test/json`.
- `build/barterd`: CLI subcommands `check`, `call`, `replay` (text and
  `--json`, schema `barter-t5-replay-v1`), `price` and `serve`. See
  `docs/host/README.md` for flags, log grammar and exit codes (0/1/2/3).

## Noir relations (T2)

- `src/front/noir.{h,c}` and `src/front/poseidon_nr.h`: T2 Noir library
  exporter for `langc [--kit] noir PROG` (`REFUSE_NOIR` on `Params` name
  clashes or counts above `u32`).
- `noir/`: `barter` library (`noir/barter/src/lib.nr`), four binary
  relation packages (`noir/{intent,cross,elig,share}/` with `Prover.toml`,
  `src/kat.nr`, `src/main.nr`), and offline runner `noir/make.sh`.
- `test/noir/`: emitter goldens (`{gov,none}.{lang,nr}`), refusal fixture
  (`refuse/clash.lang`) and guest parity inputs (`kat.lang`).
- Gate: `test/gate.sh` checks bytes only (8 Noir rows plus `langc noir`
  usage; no `nargo` and no `bb`).
- Offline Noir checks: `sh noir/make.sh test|info|prove OUT|lists OUT`
  (pinned `nargo 1.0.0` and `bb 6.0.0`, optional `NARGO`, `BB` and local
  `CRS=DIR`; 43 `#[test]` cases across the 4 packages). `lists OUT` prints
  the `shareVk`, `sharePubA` and `sharePrfA` Word lists and runs no tool.
  See `docs/NOIR-RELATIONS.md`.
- Share relation bind: `noir/share` is `r_share` at the fixed profile
  (`N = 918`, `q = 2^64`, `bnd = 2^46`, `n = 20`, two public inputs
  `[it, d]`). `shareVk` in `domain/domain.lang` is its real key, and
  `settleShare` verifies the share proof with `zkShare` and `itStmt i`.
  `test/crypto/share.lang` holds the `n = 20` oracle rows (5 of the 1001
  `crypto oracle` rows). `noir guest parity` has 4 rows.

## TFHE circuit export (T3)

- `src/front/tfhe.{h,c}`: T3 TFHE Boolean circuit exporter for
  `langc [--kit] tfhe PROG [--amt A] [--ht H]` (RFC 8785 JSON Lines for
  `"cross"` / `decayTest`, depth rule F1 with static bound
  `2 * (amt + ht + 2) + 2 * clog2(ht) + 1`, `REFUSE_DEPTH` above 1024
  committee shares or 131072 gates).
- `test/tfhetool.c` -> `build/tfhetool`: independent C simulator (`sim`:
  shape, wire class, F1 depth recount, bound, 2,097,152 exhaustive vectors
  at `4 / 3`, 1099 fixed vectors at `64 / 32`; `guest`: 10 parity vectors).
- `test/tfhe/`: goldens (`{gov,none,small}.{lang,jsonl}`), refusal fixture
  (`refuse/big.lang`), and guest parity inputs (`parity.lang`).
- Gate: `test/gate.sh` checks 5 TFHE rows (`rows` 3, `refusals` 1, `io` 1,
  `sim` 3, `guest parity` 10) plus 6 usage checks with zero external FHE
  tools. See `docs/TFHE-CIRCUIT.md`.

## Bristol circuit export (T4)

- `src/front/bristol.{h,c}`: T4 Bristol Fashion circuit exporter for
  `langc [--kit] bristol PROG [--amt A] [--ht H]` (strict Bristol Fashion
  text for `cross` / `decayTest`, operations `XOR`, `AND` and `INV` only,
  full adders with 1 AND, static AND bound `12*A*H - A + 5*H + 4`, output
  on the last wire). The text does not depend on the content of `PROG`.
- `test/bristoltool.c` -> `build/bristoltool`: independent C simulator
  (`sim`: strict parse, dead-wire check, AND recount, bound, 64 exhaustive
  vectors at `1 / 1`, 2,097,152 exhaustive vectors at `4 / 3`, 1099 fixed
  vectors at `64 / 32`; `guest`: 10 parity vectors).
- `test/bristol/`: goldens (`{tiny,small,full}.txt`), refusal fixture
  (`refuse/read-amount.lang`), and 5 malformed circuit files (`bad/`). The
  programs and the parity inputs are the files of `test/tfhe/`.
- Gate: `test/gate.sh` checks 6 Bristol rows (`rows` 4, `refusals` 1,
  `io` 1, `sim` 3, `tool rejects` 5, `guest parity` 10) plus 6 usage
  checks with zero external MPC tools. See `docs/BRISTOL-CIRCUIT.md`.
- Boundary: the T4 export is a pure addition. Do not edit
  `domain/domain.lang`, `src/barterd/`, `noir/`, `src/front/tfhe.{h,c}`,
  `test/tfhetool.c`, `test/tfhe/` or `src/front/codes.c` for a T4 change.

### `test/barterd/expect.txt` grammar

ASCII text with LF line endings:

- `# ...` or blank line: ignored.
- `row LOG RC`: start a row for `test/barterd/LOG` with expected exit
  status `RC`.
- `line TEXT`: append `TEXT` and LF to the expected stdout of the open
  row.
- `dump W:N`: run with `--dump W:N` (`N` decimal words of final
  `GovState` starting at word `W`).
- `cell I V`: require word `I` of the dump to equal `V`; every unlisted
  word must be `0`.
- `end`: close the open row.

## Rules for changes

- `design/DESIGN.md` section 9 and `design/intent-swap-design.md` are
  verbatim. Do not edit them.
- Do not add a core type or a core operation that `design/DESIGN.md` does
  not give.
- Keep `src/barterd/`, `test/barterdtool.c`, `test/pricetool.c`,
  `test/reporttool.c` and `test/barterd/` free of crypto code and crypto
  references, keep `src/barterd/` and `test/reporttool.c` free of
  `#include "front/` and `#include "crypto/`, and keep `BARTERD_*`,
  `PRICE_*` and `REPORT_*` Makefile lists free of `src/crypto` and
  `src/front`.
- A question that is not ruled stays open in `docs/PLAN.md` section 1.2.
- Do not put a wallet address, a facilitator URL or a deploy secret in the
  repo.

## Authoring loop

1. Run `make -j 1 build/langc` in the checkout. Keep `build/langc-author`
   beside it. Use this project's binary for Barter files.
2. Start in guest mode. Express related obligations as a single outer
   `Path` over precise domain types when the assumptions agree. Check a
   change with `build/langc check --json FILE`. Inspect the exit status,
   `diagnostics[0]` when present, and `progress`. A refusal can still have
   `laws_discharged == laws_total` for the definitions reached so far.
3. Use the public `code` to request a fix hint, keeping the `kernel` cause
   and the one-based byte location. Check again after a repair. Run
   `build/langc fmt FILE`, review stdout and recheck those bytes.
   `build/langc fmt --check FILE` checks canonical form only.
4. For MCP, launch `build/langc mcp` over stdio. Use the request shapes
   in [llms.txt](llms.txt) and the exercises in [SKILL.md](SKILL.md).
   Send guest source up to 1 MiB. Keep secrets, private payloads and
   member state out of calls. A busy worker or timeout gives no proof
   result. Reserve `--kit` for trusted repository fixtures.

## Focused local tests

These targets run independently of the public payment row. Use the
serial supervision and limits above for resource-intensive runs.

- `make -j 1 check-authoring` checks all five Skill snippets, reference
  calls, ten source cases and nine formatted cases against the CLI and
  both stdio profiles. A decimal literal fails before formatting.
  `make -j 1 skill-references` checks the examples and reference calls.
  `make -j 1 skill-source-cross skill-canon-cross` isolates one proof.
  Inspect `build/skill-*.json` and `build/skill-*.jsonl` for evidence.
  Even a short `check` loads the embedded domain. On the reference
  Mac a worker can hit its 30-second deadline under load. Keep the
  timeout visible and rerun the affected local target when resources
  permit. A timeout is neither a guest refusal nor a passing check.
- `make -j 1 check-usage` checks a read-only report against synthetic
  events. Never use private logs in a test.
- `make -j 1 demo` checks the trusted [fixture](docs/DEMO.md). Read the
  module and resource requirements first.
- For offline x402 tests, follow [the build guide](test/serve/BUILD.md)
  with a prepared host. Use only `check-x402-offline` for this purpose.

## Discovery and funding

Use [server.json](server.json) for the local MCP identity and
[openapi.yaml](openapi.yaml) for the HTTP contract. Local checks are
free. A completed guest refusal over paid HTTP may incur a fee. Only
the owner configures deployment, payments and public listings. Never
infer permission to spend from a price or from funding metadata.

[GitHub Sponsors](https://github.com/sponsors/MavenRain) is the primary
voluntary channel. See [.github/FUNDING.yml](.github/FUNDING.yml),
[funding.json](funding.json) and the [local usage report](docs/USAGE.md).
Campaign ideas in the plan are proposals only.
