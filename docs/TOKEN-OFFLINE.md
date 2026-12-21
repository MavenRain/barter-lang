# Offline source token counts

Barter used **1,020 tokens**, Python **376** and Rust **522** on the two
small tasks below, using the Qwen2 vocabulary on 2026-12-20 UTC. Each
language produced the same 12 output lines. The
[Claude benchmark](TOKEN-BASELINE.md) measures framed requests separately.
Its six `input_tokens` cells remain pending.

| Task | Output lines | Barter | Python | Rust |
| --- | ---: | ---: | ---: | ---: |
| Decaying price floor | 5 | [401](../test/tokens/decay.lang) | [196](../test/tokens/decay.py) | [275](../test/tokens/decay.rs) |
| One use per poll | 7 | [619](../test/tokens/oneuse.lang) | [180](../test/tokens/oneuse.py) | [247](../test/tokens/oneuse.rs) |
| Sum of separate files | 12 | 1,020 | 376 | 522 |

On this sample Barter took 2.71 times as many source tokens as Python
and 1.95 times as many as Rust. The larger difference occurs in the
voting task. Barter spells out the ledger, updates and seven named
observations. Python and Rust use standard collections and loops. The
pricing task uses explicit `Height` and `Amount` constructors in Barter.
Its evaluator supplies the output printer, while the other two programs
print the same constructor notation themselves.

For an agent, the reason to use Barter here is the feedback it gives
on a proposed rule. For example, the checker identifies an illegal
read of an `Amount` before any replay. These two fixtures measure
source length only. They give no estimate of repair turns, verification
time, billed tokens or the cost of a larger project.

## Reproduce

1. Verify the six files against the `source_sha256` column of the
   [manifest](../test/tokens/counts.tsv) and run the
   [output parity check](TOKEN-BASELINE.md#reproduce-offline). Use the
   files exactly as stored, including comments and the final LF.
2. Use `llama-tokenize` from llama.cpp 1.1.0 (build 12774, commit
   `171527522`) and the pinned
   [Qwen2 vocabulary](https://raw.githubusercontent.com/ggml-org/llama.cpp/3b72f5d9390999bf31b2484505f71a2c08d704c5/models/ggml-vocab-qwen2.gguf).
   Its 5,928,681 bytes have SHA-256
   `44c2f46b715f585c6ab513970e8a006bfa5badd6108560054921cf598d154d8c`.
   Set `VOCAB` to the path of that file. No model weights, inference
   server or credentials are needed.
3. From the checkout, use this command once per source linked in the
   table, replacing the input filename. Count the integer IDs in the
   first line and check that the second line reports the same number.

```text
llama-tokenize --offline -m "$VOCAB" --no-bos --no-escape --no-parse-special --ids --show-count --log-disable --stdin < test/tokens/decay.lang
```

The measurement also used `-f FILE` in place of `--stdin < FILE`.
Both paths agreed for all six files. The byte lengths in table order
are 1,210, 507 and 730 for pricing, then 2,035, 545 and 840 for voting.
Add each column after tokenization. No chat template, message framing,
tool descriptions, file names or tokenizer output enter the counts.
