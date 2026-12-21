# Two quotes and a threshold change

Run `make -j 1 demo` in a prepared checkout with the verified member
modules and C toolchain. Check `make -n -j 1 demo` first. Building
`barterd` can rebuild the three member modules and must verify both
`test/wrkfill/*.sha256` lists. Follow [the local resource limits](../AGENTS.md)
and [validation instructions](VALIDATION.md) for any heavy builds and the
demo itself. This target has no network or wallet dependency.

The inputs are public test fixtures. The target uses `--kit` to assemble
and run only these trusted definitions. It does not run a solver service,
handle real funds or perform a live encrypted computation.

## Read the trace

| Height | What to inspect | Expected observation |
| ---: | --- | --- |
| 0 | `build/demo.log` | A committee of four starts with threshold 2 and quorum 2. Two deposits fund the first trade. |
| 2 | `build/demo.eval` and `build/demo.quotes` | Both owners' signatures verify for token 1 to token 2. The two solvers offer 3 and 2. The first quote crosses the floor and the second misses. |
| 2 | `build/demo.replay` | Members 3 and 4 certify the fill. One nullifier is spent and the fixture records one paid fill. |
| 3 | `build/demo.eval` | The other intent had deadline 2. Settlement now returns `reject Outcome expired`. The failed attempt stays out of the committed log. |
| 3 | `build/demo.replay`, `demoAt` in `build/demo.eval` and `build/demo.log` | Members 1 and 2 approve the new committee of three with threshold 3 (`step 4 h 3 amend accept`). The old threshold still applies at height 3 (`demoAt`). |
| 4 | `demoShort` and `demoEnough` in `build/demo.eval` | Two signatures fail the new certificate check. Adding the third succeeds on the same fill statement. |

The last check isolates the threshold. It evaluates `ctCheck` against the
rules selected by `gsCur` for the two heights. It never commits a second
fill. The four committed entries end at height 3.

## What the checks cover

- [Guest definitions](../test/demo/scenario.lang) use the signed fill in
  [spend.lang](../examples/spend.lang), a second signed intent and a
  certified amendment. The [case list](../test/demo/cases.txt) gives
  the line order of `build/demo.eval`. To inspect proof progress after
  assembly, run `build/langc --kit check --json build/demo.lang`.
- The T3 exporter emits a Boolean circuit with four amount bits and three
  height bits in `build/demo.jsonl`. `tfhetool sim` checks all 2,097,152
  input combinations against the C arithmetic model. `tfhetool quotes`
  runs the two solver quotes through the gates on clear inputs and
  prints the output bits for comparison with `cross`.
- The [replay client](../test/demo/replay.c) combines two existing signed
  fixtures, runs through the [demo recipe](../test/demo/Rules.mk) and
  checks the host trace. `barterd` executes `domain/t1.lang` as Wasm.
  Its `--dump 2311:2311` selects the **next** `Params`, including the
  amended threshold. The client checks the guest `amendFold` and the host
  against the same expected keys, threshold, quorum, pair and prices.
  It checks all 2,311 words, including zero padding. Proof fields are
  erased in the Wasm representation.

This is a concrete instance of G1. `demoG1` applies `g1Fix` to this log.
A certificate with the wrong threshold, a flipped quote or a changed
replay word makes the demo fail.
