# Read local HTTP usage

Use `barter-usage` to summarize a complete snapshot of the `langc serve`
count log. It reads standard input, writes one JSON object to standard
output and uses fixed memory. It has no wallet, log writer or network
client. The local CLI and stdio MCP server do not feed this log.

## Try a synthetic snapshot

```text
make -j 1 build/barter-usage
build/barter-usage < test/usage.b1
```

The [sample](../test/usage.b1) has nine records. An unpaid direct `check`
receives a challenge, then an authorized request gets a complete guest
refusal. It illustrates a billable answer. Both responses are delivered.

| JSON field | Expected value |
| --- | ---: |
| `records` | 9 |
| `events.received` | 2 |
| `events.challenge` | 1 |
| `events.guest-refused` | 1 |
| `events.confirmed` | 1 |
| `events.delivered` | 2 |
| `confirmed_cents` | 1 |
| `by_tool.check.confirmed_cents` | 1 |
| `by_transport.direct.events.confirmed` | 1 |

Run `make -j 1 check-usage` for the C tests, including this example.
These are test data. No traffic or revenue is claimed for a deployment.

## Interpret the result

Use only a complete, private, offline copy supplied by the operator.
Keep it outside the repository. The reader requires B1 records starting
at sequence 1, with contiguous numbers and a final LF on every record.
It shares the server's [record rules](../src/serve/count_record.h).
A disposition must match the preceding submission's transport, tool,
height and cents. Only `confirmed` adds to `confirmed_cents`.

The schema is `barter-usage-v1`. `events` contains all event counters.
Each entry in `by_tool` and `by_transport` repeats the same counters and
confirmed amount for that slice. The two breakdowns describe the same
records. Never add them together. `none` and `unknown` keep events that
could not be assigned to a tool or transport. Preserve 64-bit integers
when reading large counts.

| Exit | State | Meaning |
| ---: | --- | --- |
| 0 | `ready` | No submission is open in this snapshot. An empty file gives zero counts. |
| 1 | No usable report | Bad record, invalid transition or I/O failure. Discard output. Invalid input produces no partial totals. |
| 2 | No report | Unexpected command-line arguments. |
| 3 | `submitted` or `held` | The log ends with a submission or an explicit unresolved outcome. The report includes only earlier confirmations. Stop and reconcile independently. |

The reader validates structure. It cannot authenticate a file, detect
a missing suffix of whole records, prove settlement on a network or
establish that the client received a reply. A failed delivery can
follow a confirmation. Never use these counts to clear a hold, approve
a payment or retry a submission.

## Decide what to improve

Compare two complete snapshots of the same append-only log, recording
their capture times separately. Subtract matching cumulative counters.
Look at `received` and `challenge` by tool for demand, `complete` and
`guest-refused` for answer mix, and `confirmed`, `declined` and
`unresolved` for recorded payment outcomes. Investigate delivery failures
separately. Review demand and unresolved outcomes before proposing a
[campaign](PLAN.md#candidate-milestones).

One request can produce several events. The records contain no client
identity, source, timestamps or request ID. They cannot distinguish bots
from people, measure unique agents, link a challenge to a later payment
or show a per-client conversion rate. Keep the raw log local.
