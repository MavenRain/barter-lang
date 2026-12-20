# HTTP tests

## Compiling a single test program

The optional Rules.mk file contains compile targets only. Load it after the project Makefile, in a prepared tree with its own empty build directory. Select one `serve-test-NAME` goal. For example, the arguments `-j 1 -f Makefile -f test/serve/Rules.mk serve-test-frame` select the frame driver. The single output is `build/serve-frame`. Use a separate tree and the arguments `S16_COMPILER=clang CC=clang` for strict Clang. Set TCC or CC to the reviewed compiler as appropriate. No compile target in that file starts a service or grants permission to execute a test. The supervised acceptance commands keep their individually frozen paths, products and options.

Both fixture sets use the relative path `test/fixtures/disposable.h`. Keep the component and integration directories separate. The integration peer understands an additional delayed reply mode. Keep `test/b01` beside these directories at the project test root so the entry observer includes the actual main file.

| Group | NAME | Notes |
|---|---|---|
| Terms and syntax | contracts, config, direct, driver-entry, entry, compat, syntax, profile | Direct requires a fresh, separately reviewed b01_attempt.h under S16_BIND, default inputs/b01. The two inert entry binaries form a pair. |
| Storage | parents, writer, ledger | The I/O observer includes the writer. The ledger also uses the sequence logic. |
| HTTP and payment | frame, field, routing, invoice, receipts, reservations, sequence, response, nonce | Nonce uses the integration model. Other payment examples use the component fixtures. |
| Transport | head, runtime, outbound, post, start, listeners, loop | Runtime checks the linked library identity. Outbound observes option setup without a transfer. Loop checks refusal before accepting clients. |
| Independent peers | model, facilitator, peer, observer | Match facilitator with peer. Match observer with client, trials, retention or media. |
| Procedures | client, trials, retention, media | Retention holds one payment while a second client presents the same nonce. Media tests the content type of a settlement reply after synthetic consumption. |
| Offline checks | examples-proof, replay-proof, outcome-proof | Use fresh, verified synthetic output copies from the matching compiler. Outcome checks 54 settlement trials and the three additional media cases. |
| Additional offline checks | pretransfer-proof, lifetime-proof, durability-proof, identity-proof | Check activity before transfer, worker lifetime, count durability and identity reuse separately. Durability links the matching test catalogue. |
| Controls and pressure | public-proof | Check the 16 public cases including request limits, lifecycle controls, mutations, ordinary startup, timed reads, rate limits and capacity. |
| Transfer journal | post-proof | Check the 48 records from one complete post run. Give this reader one private copy of post.bin in a separate proof directory. It links no service or libcurl code. |
| Authoring | author, channel, fixture, isolation, descriptors, passthrough | Channel simulates only the wait result. Fixture uses controlled worker outcomes. Descriptors and passthrough require the pinned embedded domain C file supplied at S16_DOMAIN, default inputs/domain.c. |
| Observed service | watch, bounded, short-writes, rooms-exact, rooms-short, loss, rate, age, slots, expiry, no-marker, lost-final | Each variation is its own test image. The final two interpose count writes and the others retain the real writer. |

## Keeping the images separate

The eight service readers together cover 242 client cases per compiler. Each reader compares a different set of observations and performs its own changes to a private copy in memory. Keep the client assertions, journal bytes, full streams and original measurements intact. The separate transfer reader requires one complete journal per compiler, including both operations. A 503 response received in full counts only as a completed transport exchange. It cannot establish a successful payment.

Preserve each compiler output and its digest. A supervised test owner needs fresh private copies under the exact names it expects. The usual test pair is a client and a facilitator. The front end expects a sibling named langc-author. For tests of the production path, use only the real compiler and the real sibling. A private observer build takes its assignment on an inherited local descriptor. Only private fixtures may replace the peer, service or companion in their designated tests. Never install an instrumented image as a compiler. Retain both compiler runs, all parent and child streams through EOF, observations, expected and actual results, resource traces and cleanup for each case.

The observation protocol includes native C data. Keep each evidence reader with the exact compiler, target ABI, headers and producer that created its input. Verify the full directory inventory, identities, permissions and sealed file hashes before and after reading. End-to-end evidence includes actual listener, peer and worker behavior and the independent client. Offline agreement cannot establish the monitor trace, absence of traffic or absence of sensitive data in files or diagnostics it never reads.

## Required x402 checks

The project Makefile loads `test/serve/x402/Rules.mk` directly. These targets **run services**. Keep the S14 holds and resource limits in `AGENTS.md` in force. Run only the isolated targets until the full gate is released.

| Command | Scope |
|---|---|
| `make -j 1 check-x402-offline` | Independent C stub model, signer and input checks, production 402 and signed synthetic loopback cases. No public payment. |
| `make -j 1 check-x402-public` | One authorized Base Sepolia payment attempt. Run only after the offline checks pass. |
| `make -j 1 check-x402` | Both in order. The normal `check` recipe requires this target. Missing inputs or unavailable network fail the gate. |

Use a trusted prepared build with the pinned host modules, `langc`, its real `langc-author` sibling and `barterd`. The row builds `build/x402-t1.wasm` from `domain/t1.lang`. Supervise heavy builds separately as described in `AGENTS.md`. The C99 drivers use Clang and `pkg-config` for libcurl with TLS and asynchronous DNS, OpenSSL libcrypto with `KECCAK-256`, and Bitcoin Core libsecp256k1 with recovery enabled. These signing dependencies belong to the tests. The offline driver creates private temporary directories under `BARTER_X402_WORK` or, by default, `HOME`. Use a trusted user-owned directory outside the checkout, with no symlinks or group or world writable ancestors and only `[A-Za-z0-9._~/-]` path characters.

### Before a public run

Confirm the provider, recipient, dedicated funded **test-only** payer, current approval for one transfer and sandbox host allowlist. Use a trusted machine with loopback, DNS, direct outbound HTTPS, trusted certificates and a synchronized clock. Confirm the account allows x402 v2 exact EVM USDC via EIP-3009 on `eip155:84532`. Discovery alone cannot confirm account permissions or funds. There is no default provider, credential handler, proxy, redirect or public fallback.

The driver checks an unsigned `GET /supported` for a JSON v2 exact kind and an HTTP Date within five seconds. Only `langc serve` posts to `/verify` and `/settle`. Each needs a direct HTTP/1.1 connection within one second and a response within at most three seconds. Check the provider can return bounded JSON with Content-Length and no transfer or content encoding. Stop before signing if either POST requires authentication, different timing or incompatible framing.

Set only the directory path in `BARTER_X402_DIR`. Use a fresh absolute path outside the checkout, subject to the same parent restrictions as the offline directory. The directory must be owned by the caller with mode 0700. Supply single-link regular files owned by the caller with mode 0600, one printable ASCII line each with optional final LF. Keep all contents private.

| File | Required value |
|---|---|
| `facilitator` | Public HTTPS base with a lowercase DNS host and optional port and routing path. Omit operation suffixes, trailing slash, user information, credentials, query and fragment. |
| `pay-to` | Approved test recipient address. |
| `payer` | Expected address of the dedicated test payer, distinct from the recipient. |
| `payer.key` | Dedicated local test signing key as 64 hex digits with optional `0x` prefix. Never use a seed, shared key or funded mainnet account. |
| `approval` | Exactly `eip155:84532 exact USDC 10000 1 POST /explain REFUSE_DIV` after explicit approval. |

Use nonzero `0x` addresses with 40 hex digits. Mixed case requires a valid checksum. The service CLI receives the public routing base and payTo as arguments visible to local processes. Keep secrets out of those values, command lines and logs. The private key stays in the signing process.

### Outcome and recovery

Each run starts local `barterd` on a fresh genesis log and local `langc serve` with private counts. The client requires the full head price, a matching HTTP 402 body and decoded PAYMENT-REQUIRED, and the exact one-cent quote for direct `POST /explain` with `REFUSE_DIV`. Any change outside that approval stops the run. The server verifies before evaluation and rechecks effective terms before settlement. Success requires the complete tool answer, confirmed PAYMENT-RESPONSE on Base Sepolia with a nonzero transaction, and the expected journal through delivery.

The driver exclusively creates and syncs `attempt` before signing. It stores `nonce` before sending and `transaction` upon confirmation, privately alongside the inputs. A preexisting record blocks reuse. Keep these files even on failure. After a claim, **stop and reconcile privately** on any error, interruption, requote or lost reply. A missing reply or transaction file does not establish that settlement failed. Check the payer, nonce and available transaction with the provider and test network. Never resubmit the authorization. A separate transfer needs fresh approval.
