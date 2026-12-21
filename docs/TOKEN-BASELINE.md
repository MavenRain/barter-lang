# Barter, Python and Rust on two small tasks

The unit of comparison is one complete program that produces a fixed
sequence of observations. Pricing exercises Barter's built-in arithmetic.
Voting exercises state updates written by the program author. Neither
program opens a sealed value, contacts a service or moves funds.

## Results

On 2026-12-20 UTC all three languages matched all 12 expected lines
byte for byte, including the final LF. The two Barter files passed
guest checking (12 and 29 declarations) and canonical formatting.
This validation was offline. A pending cell means no trusted
measurement has been supplied. It does not represent zero.

<!-- s19 results begin -->
Raw `input_tokens` for `claude-sonnet-5-5` using API version `2026-10-21`. All six measurements are pending. Q-S0-30 (a) remains open.

| Task | Barter | Python | Rust | Python/Barter | Rust/Barter |
| --- | ---: | ---: | ---: | ---: | ---: |
| decay | pending | pending | pending | pending | pending |
| oneuse | pending | pending | pending | pending | pending |
| Total | pending | pending | pending | pending | pending |
<!-- s19 results end -->

## What the programs compute

Both tasks use closed fixtures. Each output row is a single line in
Barter constructor notation, terminated by one LF. The expected bytes
and the ordered names sent to `langc eval` are in
[check.c](../test/tokens/check.c). Each language must independently
match these bytes, exit successfully and write nothing to stderr.

### Decay

[Barter](../test/tokens/decay.lang) · [Python](../test/tokens/decay.py) · [Rust](../test/tokens/decay.rs)

Clamp the input height to the inclusive interval [1, 3]. Call the
clamped value `c`. The minimum acceptable offer falls linearly from
5 to 2. Compare `2 * offer >= (3 - c) * 5 + (c - 1) * 2`. This keeps
the comparison exact. At height 2 the threshold is 3.5, so 3 fails.

| Height | Offers in order | Clamped | Decisions in order |
| ---: | --- | ---: | --- |
| 0 | 4, 5 | 1 | fail, pass |
| 1 | 5, 6 | 1 | pass, pass |
| 2 | 3, 4 | 2 | fail, pass |
| 3 | 2, 1 | 3 | pass, fail |
| 4 | 0, 2 | 3 | fail, pass |

The outer pair contains the height and a pair of decisions. For this
task `inr unit` means pass. The first line is

```text
pair (htSucc htZero) (pair (inl unit) (inr unit))
```

### One use per poll

[Barter](../test/tokens/oneuse.lang) · [Python](../test/tokens/oneuse.py) · [Rust](../test/tokens/oneuse.rs)

Each poll starts with no used identifiers and two zero tallies.
A fresh identifier is marked and its choice gains one vote. A repeated
identifier leaves the entire ledger unchanged, even if the choice
differs. Both tallies are observable after each attempt.

| Poll | Identifier | Choice | Decision | Yes | No |
| ---: | --- | --- | --- | ---: | ---: |
| 1 | A | yes | accept | 1 | 0 |
| 1 | A | no | reject | 1 | 0 |
| 1 | B | yes | accept | 2 | 0 |
| 1 | B | yes | reject | 2 | 0 |
| 2 | B | no | accept | 0 | 1 |
| 2 | B | no | reject | 0 | 1 |
| 2 | A | yes | accept | 1 | 1 |

Here `inl unit` means accept, as in [oneuse.lang](../examples/oneuse.lang).
The first line is

```text
pair (inl unit) (pair (szS sz0) sz0)
```

### Scope and guarantees

The shared input domain is exactly the rows above. Heights range from
0 to 4 and offers from 0 to 6. All products and totals fit the Barter
word bounds. Rust widens the price arithmetic to `u128`. Python uses
integers. There are two identifiers, two choices and at most two
accepted votes per poll. There is no parsing of user input, overflow
case or invalid identifier in this experiment.

These are small guest programs derived from
[decay](../examples/decay.lang) and [oneuse](../examples/oneuse.lang).
Barter checks the guest restrictions and uses the embedded window,
amount and decay operations. The voting ledger is explicit. The
benchmark files contain no proof declarations. The original examples'
laws and unrelated governance definitions are outside this comparison.
Python and Rust implement the rules directly. The fixed outputs give
no proof of agreement on other inputs, safety for general inputs,
authentication, privacy or equivalence of the three type systems.

## Counting protocol

The [manifest](../test/tokens/counts.tsv) binds each exact UTF-8 file
and its request body by SHA-256. Include the entire source through its
final LF, including any comments, imports, data, output formatting and
entry point. No trimming or concatenation. Barter's guest evaluator
supplies the constructor printer. Python and Rust include code to print
the same representation. Both Python files include a required local
`# [allow-script]` comment. It counts in full. The eval driver supplies
only output names.
No task-specific helper libraries are omitted. Exclude compiler and
standard library implementations, Barter's embedded domain, the host
checker, independent expected answers, build commands and this report.

Use one [count_tokens request](https://platform.claude.com/docs/en/api/messages/count_tokens)
per file at `https://api.anthropic.com/v1/messages/count_tokens`.
Use `Content-Type: application/json`, `anthropic-version: 2026-10-21`
and the [model ID](https://platform.claude.com/docs/en/models/overview)
`claude-sonnet-5-5`. The exact body shape is

```json
{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"<full source>"}]}
```

The exporter escapes the source as a JSON string, with no newline
after the JSON object. There is no system message or tool definition.
Use the raw `input_tokens` with no frame subtraction. Each total
includes two message frames. Anthropic's
[counting guide](https://platform.claude.com/docs/en/build-with-claude/token-counting)
describes the result as an estimate of message input usage that may
include system-added tokens. This measures the six requests under
one model. It cannot predict project size, cost or proof effort.

Divide each Python or Rust count by its corresponding Barter count.
For the last row, divide the language totals. Round once to two
decimal places, with ties rounded up. A ratio under 1 means the
other language used fewer tokens.

## Reproduce offline

Use a verified `build/langc` for this checkout. The 2026-12-20 UTC
environment used Barter `f23e1a7` with compiler SHA-256
`0029e7883d3309a14dd1c549ecb752f6b4a3487a8e9d0352556f3f8d355902e1`,
Apple Clang 21.0.0 on arm64 macOS, Python 3.15.2,
rustc 1.96.0-nightly (cf7da0b72 2026-03-30, edition 2021)
and shasum 6.02. Rust needs no Cargo packages.

Here `R` is the absolute checkout path. Use the verified serial
`METER` and the limits in [VALIDATION.md](VALIDATION.md#resource-limits-and-charges).
Run the following commands from an empty working directory outside
the checkout with private sibling directories `../logs` and `../tmp`.
Preview the build and confirm the compiler is current. The last
two commands write separate receipts under `../logs`. Use a fresh
label on every run. Require a complete meter result and exit zero.

```text
make -C "$R" -n -j 1 build/langc
cc -### -std=c99 -Wall -Wextra -Wswitch-enum -Werror -o tokencheck "$R/test/tokens/check.c"
"$METER" 120 3584 tokens-cc nice -n 10 env MallocMediumZone=0 cc -std=c99 -Wall -Wextra -Wswitch-enum -Werror -o tokencheck "$R/test/tokens/check.c"
"$METER" 300 3584 tokens-check nice -n 10 env -C "$R" MallocMediumZone=0 "$PWD/tokencheck"
```

The C99 checker runs `python3 -I -B -S` on the two Python files and
builds each Rust file with `rustc --edition=2021 -Dwarnings`. It
checks each guest with `build/langc fmt --check` and
`build/langc check --json`, then runs `build/langc eval FILE -`.
The two ordered batches contain five and seven names. It also
verifies both hashes per file and rebuilds the marked table from
the manifest. A pending table can pass these checks without any
live measurements.

For the following modes append the arguments to the last command
above and change its meter label. No mode performs a network request.

* `--outputs barter`, `--outputs python` or `--outputs rust` checks
  both outputs for one language and prints the two source hashes.
  This diagnostic skips the saved table and cannot export requests.
* `--requests ABSOLUTE_NEW_DIR` checks the current report, reruns the
  programs, then writes six JSON bodies and a pending `counts.tsv`
  outside the checkout. Each body is named after its source with
  `.json` appended. Keep the directory and any raw replies private.
* With trusted results, retain the header, order, paths and both
  hashes for every row. Fill the UTC date as `YYYY-MM-DD` and all six
  final fields with the matching positive integer `input_tokens` values.
  Use one UTC date for a complete run. The checker verifies consistency.
  Only the trusted counter can attest to where the numbers came from.
* `--table ABSOLUTE_TSV` verifies the supplied records and reruns
  the programs before printing the results block. Review the receipt
  and replace the manifest and the marked block together. Run the
  default check again. A changed model, message shape or source
  requires new matching evidence.
* For an intentional program revision, `--template` emits a fresh
  pending manifest only after output agreement. Use it with `--table`
  to reset the report to pending before requesting new measurements.

For a negative check in a disposable copy, change `>=` to `>` in
`decay.rs`. The default check rejects the stale source hash.
`--template` independently rejects the result at byte offset 41
because the offer equal to 5 at height 0 must pass. Neither check
should produce new counts.
