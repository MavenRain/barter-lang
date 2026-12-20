# Compiling a single HTTP test program

The optional Rules.mk file contains compile targets only. Load it after the project Makefile, in a prepared tree with its own empty build directory. Select one `serve-test-NAME` goal. For example, the arguments `-j 1 -f Makefile -f test/serve/Rules.mk serve-test-frame` select the frame driver. The single output is `build/serve-frame`. Use a separate tree and the arguments `S16_COMPILER=clang CC=clang` for strict Clang. Set TCC or CC to the reviewed compiler as appropriate. No command here starts a service or grants permission to execute a test. The supervised acceptance commands keep their individually frozen paths, products and options.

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
