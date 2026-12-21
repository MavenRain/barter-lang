# Barter project status

The free local authoring workflow is usable from a checkout. The
[README](../README.md) covers setup and the [Skill](../SKILL.md) gives
four exercises. The public payment check and the full validation gate
remain open. No release, deployment or campaign is implied by these files.

## Local checks

| What you can check | How to check it |
| --- | --- |
| Canonical formatting, hints and proof progress | `make -j 1 check-authoring` compares CLI observations with both stdio MCP profiles for ten original and nine formatted inputs. |
| Signed intents, sealed crossing, expiry and an amendment | The [offline demo](DEMO.md) checks T3 with clear inputs and compares the complete next `Params` from T1 replay with the guest fold. |
| Challenge terms and HTTP responses | The [offline x402 tests](../test/serve/BUILD.md) exercise the service over loopback with synthetic inputs. |
| Request and payment counters | `make -j 1 check-usage` exercises the [local reader](USAGE.md) without an operator log. |
| Equal outputs and source length | The [offline comparison](TOKEN-OFFLINE.md) uses Qwen2 on six source files. All three languages emit the same twelve rows. |

Run heavy checks serially under the limits in [AGENTS.md](../AGENTS.md).
[S20 closed locally](VALIDATION.md#s20-local-closeout) with the README,
agent instructions, offline demo and [candidate milestones](PLAN.md#candidate-milestones).
The cause of intermittent authoring timeouts remains open.

## Open checks

- **S14c, D-12.** The 742 held oracle positions and the `t1`, `wrk` and
  `wrkon` host labels remain unobserved. A focused demo or host-boundary
  check does not complete those rows.
- **S18, OI-21.** The previous public Base Sepolia attempt has unknown
  settlement and delivery. Keep its approval consumed. Do not reset,
  sign again or resubmit. The operator must reconcile it independently.
  Never use the combined `make check` or `check-x402` for offline testing.
- **S19.** Six trusted Claude `count_tokens` observations are still
  required for the [official comparison](TOKEN-BASELINE.md). Keep
  [the manifest](../test/tokens/counts.tsv) pending until the matching
  data are verified. Offline counts use a different tokenizer and input.
- **Closeout.** The local authoring and demo work leaves those checks
  open. Report focused results by name. The full gate has no passing
  result here.

## Discovery and owner release

The repository supplies [llms.txt](../llms.txt), [OpenAPI](../openapi.yaml),
[server.json](../server.json), the [GitHub funding file](../.github/FUNDING.yml)
and [funding.json](../funding.json). The latter uses a blank email pending
an owner-supplied public contact. GitHub Sponsors is separate from tool
charges. See [candidate milestones](PLAN.md#candidate-milestones).

1. For the stdio release, bundle `langc` with its matching `langc-author`.
   Check the bundle on the intended platform, publish the release asset
   and verify its SHA-256. Only then add its MCPB URL, `fileSha256` and
   `stdio` transport to `packages`.
2. For a hosted release, the owner controls the wallet, facilitator,
   `barterd`, `langc serve` and TLS. Keep configuration and private logs
   off the public site. Check the five direct challenge responses and
   the native MCP tool error against OpenAPI. Add a `streamable-http`
   remote only for a verified public HTTPS `/mcp` URL. Serve the discovery
   files with their relative links intact.
3. Revalidate the final files and follow the
   [MCP Registry publishing guide](https://modelcontextprotocol.io/registry/quickstart)
   as the owner of `io.github.MavenRain/barter-lang`. Verify the returned
   version and installation instructions before linking a listing. Share
   the tested demo and the actual terms with any additional directories.
   Track confirmed outcomes locally before funding more work.

This checkout advertises no installable release or public payment URL.
The owner handles external publication and any funding campaign.
