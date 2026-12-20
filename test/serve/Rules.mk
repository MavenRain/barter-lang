# Optional, compile-only test programs. From a prepared private tree use
# -f Makefile -f test/serve/Rules.mk and one serve-test-NAME goal.
# Keep a separate empty build directory for each compiler.
s16_unit := test/serve/component/test
s16_integration := test/serve/integration/test
s16_http := $(s16_unit)/http/payment.c
s16_service := $(s16_integration)/service
s16_watch := $(s16_integration)/watch
s16_rpc := src/mcp/rpc.c src/mcp/json.c
s16_invoice_code := src/serve/invoice.c src/serve/contracts.c src/mcp/json.c
s16_sequence_code := src/serve/sequence.c src/serve/reservations.c $(s16_invoice_code)
s16_profiles := src/serve/profiles.c src/serve/profile_reference.c

# Current attempt header and generated domain are supplied privately.
# Neither is a recipe to generate or reuse an old binding.
S16_BIND ?= inputs/b01
S16_DOMAIN ?= inputs/domain.c
S16_COMPILER ?= tcc
ifeq ($(S16_COMPILER),clang)
s16_driver := $(CC) -std=c99 -Wall -Wextra -Wswitch-enum -Werror -Isrc
else ifeq ($(S16_COMPILER),tcc)
s16_driver := $(TCC) -std=c99 -Wall -Werror -Isrc
else
$(error Unknown S16_COMPILER)
endif

s16_contracts := test/serve-contracts.c src/serve/contracts.c
s16_config := test/serve-config.c src/serve/config.c
s16_direct := test/b01/client.c test/b01/origin/subject.c test/b01/origin/scanner.c \
              test/b01/origin/collector.c test/b01/origin/config.c
s16_flags_direct = -I$(S16_BIND)
s16_driver-entry := test/b01/driver.c
s16_entry := test/b01/subject.c test/b01/observe.c test/b01/process-offer.c \
             test/b01/process-reference.c test/b01/process-watch.c \
             src/front/base.c src/serve/config.c
s16_compat := $(s16_unit)/compat/driver.c
s16_syntax := $(s16_service)/client.c $(s16_service)/syntax.c
s16_profile := $(s16_unit)/profile/cases.c src/serve/entry.c src/serve/arguments.c \
               src/serve/config.c $(s16_profiles)

s16_parents := $(s16_unit)/counts/parents.c src/serve/counts.c
s16_writer := $(s16_unit)/counts/driver.c $(s16_unit)/counts/io.c
s16_ledger := $(s16_unit)/ledger/paired.c $(s16_unit)/counts/io.c $(s16_sequence_code)
s16_frame := $(s16_unit)/transport/driver.c src/serve/frame.c
s16_field := $(s16_unit)/transport/field.c src/serve/field.c
s16_routing := $(s16_unit)/routing/cases.c $(s16_http) src/serve/routing.c \
               src/serve/field.c src/serve/invoice.c src/serve/contracts.c $(s16_rpc)
s16_invoice := $(s16_unit)/invoice/cases.c $(s16_http) $(s16_invoice_code)
s16_receipts := $(s16_unit)/receipts/cases.c src/serve/receipts.c src/mcp/json.c
s16_reservations := $(s16_unit)/reservations/cases.c src/serve/reservations.c
s16_sequence := $(s16_unit)/sequence/cases.c $(s16_sequence_code)
s16_response := $(s16_unit)/responses/cases.c $(s16_http) $(s16_unit)/paid/examples.c \
                $(s16_unit)/paid/catalog.c src/serve/evaluation.c src/serve/response.c \
                src/serve/contracts.c src/serve/field.c src/serve/invoice.c src/mcp/json.c
s16_head := $(s16_unit)/head/cases.c src/serve/contracts.c src/serve/head.c
s16_runtime := $(s16_unit)/outbound/runtime.c
s16_outbound := $(s16_unit)/outbound/cases.c src/serve/config.c
s16_post := $(s16_unit)/post/run.c $(s16_unit)/post/cases.c src/serve/post.c \
            src/serve/remote_options.c src/serve/config.c
s16_admission := $(s16_unit)/start/observe.c $(s16_unit)/start/real_option.c \
                 src/serve/config.c src/serve/counts.c
s16_start := $(s16_unit)/start/cases.c $(s16_admission)
s16_listeners := $(s16_unit)/start/listeners.c $(s16_admission)
s16_loop := $(s16_unit)/loop/before.c $(SERVE_SRC) $(s16_rpc)

# Original peer and model use the component fixture limit.
s16_model := $(s16_unit)/facilitator/model-test.c $(s16_http) \
             $(s16_unit)/facilitator/validate.c $(s16_unit)/facilitator/decide.c
s16_facilitator := $(s16_unit)/facilitator/transport.c \
                   $(s16_unit)/facilitator/decide.c $(s16_unit)/facilitator/validate.c
s16_peer := $(s16_unit)/http/peer-test.c $(s16_http)

# Integrated clients and their peer use the extended fixture header.
s16_observer := $(s16_integration)/observer/transport.c \
                $(s16_integration)/observer/decide.c $(s16_integration)/observer/validate.c
s16_nonce := $(s16_integration)/nonce/cases.c $(s16_integration)/nonce/model_check.c \
             $(s16_integration)/observer/decide.c $(s16_integration)/observer/validate.c \
             $(s16_integration)/http/payment.c src/serve/routing.c src/serve/sequence.c \
             src/serve/reservations.c src/serve/receipts.c src/serve/invoice.c \
             src/serve/field.c src/serve/contracts.c $(s16_rpc)
s16_calls := $(s16_service)/facilitator.c $(s16_service)/ledger.c
s16_wire := $(s16_service)/stack.c $(s16_service)/wire.c $(s16_integration)/http/payment.c \
            $(s16_integration)/paid/catalog.c $(s16_integration)/paid/examples.c
s16_client := $(s16_service)/cases.c $(s16_service)/client.c $(s16_service)/controlled.c \
              $(s16_service)/examples.c $(s16_calls) $(s16_service)/replay.c $(s16_wire)
s16_retention := $(s16_service)/retention.c $(s16_service)/client.c \
                 $(s16_service)/controlled.c $(s16_calls) $(s16_wire)
s16_media := $(s16_service)/media.c $(s16_service)/client.c $(s16_service)/controlled.c \
             $(s16_service)/edge_settle.c $(s16_service)/edge_verify.c $(s16_calls) $(s16_wire)
s16_trials := $(addprefix $(s16_integration)/trials/,dispatch.c bounds.c controls.c \
              delivery.c edges.c internal.c late.c lifecycle.c mutations.c ordinary.c pressure.c) \
              $(s16_service)/client.c $(s16_service)/controlled.c \
              $(s16_service)/edge_settle.c $(s16_service)/edge_verify.c $(s16_calls) $(s16_wire)
s16_examples-proof := $(s16_integration)/evidence/reconcile.c
s16_replay-proof := $(s16_integration)/evidence/replay_proof.c
s16_outcome-proof := $(s16_integration)/evidence/outcome.c
s16_pretransfer-proof := $(s16_integration)/evidence/pretransfer.c
s16_lifetime-proof := $(s16_integration)/evidence/lifetime.c
s16_durability-proof := $(s16_integration)/evidence/durability.c $(s16_integration)/paid/catalog.c
s16_identity-proof := $(s16_integration)/evidence/identity_proof.c
s16_public-proof := $(s16_integration)/evidence/public_proof.c
s16_post-proof := $(s16_unit)/post/post_proof.c

# Test companions include worker.c and author_process.c through observer.c.
# The descriptor check also needs the real guest dispatcher and catalogue.
s16_author := $(s16_unit)/author/cases.c src/serve/author.c
s16_channel := $(s16_unit)/author/channel.c
s16_isolation := $(s16_unit)/isolation/case.c src/serve/author.c
s16_fixture := $(s16_unit)/author/observer.c $(s16_unit)/author/fixture.c
s16_flags_fixture := -DBARTER_MCP_WORKER_TEST
s16_descriptors := $(s16_unit)/isolation/companion.c \
                   $(filter-out src/serve/author_main.c src/serve/author_process.c \
                     src/mcp/worker.c,$(AUTHOR_SRC)) $(S16_DOMAIN)
s16_passthrough := $(s16_descriptors)
s16_flags_passthrough := -DISOLATION_PASSTHROUGH

# The private owner passes its one assigned port on fd 3. Its entry,
# readiness check, startup and loop observers have no production links.
s16_observed := $(s16_watch)/entry.c $(s16_watch)/admission.c $(s16_watch)/loop.c \
                $(filter-out src/serve/entry.c src/serve/announce.c src/serve/service.c \
                  src/serve/loop.c,$(SERVE_SRC)) $(s16_rpc)
s16_fault := $(filter-out src/serve/counts.c,$(s16_observed)) $(s16_watch)/count_fault.c
s16_watches := watch bounded short-writes rooms-exact rooms-short loss rate age slots expiry
s16_flags_bounded := -DTEST_BOUNDARY_STREAM
s16_flags_short-writes := -DTEST_SHORT_WRITES
s16_flags_rooms-exact := -DTEST_ROOM_EXACT
s16_flags_rooms-short := -DTEST_ROOM_SHORT
s16_flags_loss := -DTEST_PARENT_LOSS
s16_flags_rate := -DTEST_RATE
s16_flags_age := -DTEST_SESSION_AGE
s16_flags_slots := -DTEST_SLOTS
s16_flags_expiry := -DTEST_FINAL_EXPIRY
s16_flags_no-marker := -DTEST_SUBMIT_SPACE
s16_flags_lost-final := -DTEST_CONFIRM_SPACE
s16_faults := no-marker lost-final
s16_link_curl := runtime outbound post start listeners loop $(s16_watches) $(s16_faults)
s16_programs := contracts config direct driver-entry entry compat syntax profile \
                parents writer ledger frame field routing invoice receipts reservations \
                sequence response head runtime outbound post start listeners loop model \
                facilitator peer observer nonce client trials retention media \
                examples-proof replay-proof outcome-proof pretransfer-proof \
                lifetime-proof durability-proof identity-proof public-proof post-proof \
                author channel isolation fixture descriptors passthrough $(s16_watches) $(s16_faults)
s16_goals := $(addprefix serve-test-,$(s16_programs))

# No aggregate run or rebuild. Each requested phony goal compiles one
# complete unit list, so changes to included C files cannot go stale.
ifneq ($(words $(MAKECMDGOALS)),1)
$(error Specify one test program)
endif
ifeq ($(filter $(s16_goals),$(MAKECMDGOALS)),)
$(error Expected a serve-test-NAME goal)
endif
ifeq ($(strip $(SERVE_SRC)),)
$(error Load the project Makefile first)
endif
s16_sources = $(if $(filter $*,$(s16_watches)),$(s16_observed),\
              $(if $(filter $*,$(s16_faults)),$(s16_fault),$(s16_$*)))
.PHONY: $(s16_goals)
$(s16_goals): serve-test-%:
	$(s16_driver) $(s16_flags_$*) -o build/serve-$* $(s16_sources) $(if $(filter $*,$(s16_link_curl)),-lcurl)
