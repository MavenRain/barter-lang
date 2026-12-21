# Builds the barter-lang kernel on the tcc-wasm host with TinyCC. S2 ports
# the kernel of ratify-lang a2322ef (from permit-lang 3d47120 and 18deea2).
# See README.md.
TCC ?= tcc
CC ?= cc
CFLAGS = -std=c99 -Wall -Werror -Isrc
CLANG_FLAGS = -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only -Isrc
FRONT = src/front/base.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/lower.c src/front/json.c src/front/codes.c src/front/fmt.c src/front/report.c src/front/noir.c src/front/tfhe.c src/front/bristol.c
TARGET = src/wasm.c
SRC = src/main.c $(FRONT) $(TARGET)
# Only dedicated test builds link a fixture or enable worker controls.
MCP_SRC = src/mcp/json.c src/mcp/rpc.c src/mcp/stdio.c src/mcp/worker.c
MCP_HDR = src/mcp/json.h src/mcp/mcp.h src/mcp/rpc.h src/mcp/worker.h
MCP_TEST = $(MCP_SRC) test/mcp-dispatch.c
MCP_SERVER = $(MCP_SRC) src/mcp/tools.c src/mcp/catalog.c
MCP_GUEST = $(MCP_SERVER) test/mcp-worker.c
MCP_GUEST_FLAGS = -DBARTER_MCP_WORKER_TEST
# The HTTP parent owns network and payment state. Its sibling receives
# only a validated tool call on a private channel.
SERVE_ENTRY_HDR = src/serve/entry.h src/serve/arguments.h src/serve/config.h src/serve/contracts.h
SERVE_HDR = $(wildcard src/serve/*.h)
SERVE_SRC = src/serve/arguments.c src/serve/config.c src/serve/contracts.c src/serve/entry.c \
            src/serve/profiles.c src/serve/profile_reference.c src/serve/counts.c \
            src/serve/frame.c src/serve/field.c src/serve/routing.c \
            src/serve/evaluation.c src/serve/response.c \
            src/serve/invoice.c src/serve/receipts.c src/serve/reservations.c src/serve/sequence.c \
            src/serve/head.c src/serve/post.c src/serve/remote_options.c src/serve/author.c \
            src/serve/service.c src/serve/loop.c src/serve/announce.c
AUTHOR_SRC = src/serve/author_main.c src/serve/author_process.c \
             src/mcp/json.c src/mcp/worker.c src/mcp/tools.c src/mcp/catalog.c \
             src/front/base.c src/front/lexer.c src/front/parser.c src/front/front.c \
             src/front/eval.c src/front/check.c src/front/json.c src/front/codes.c \
             src/front/fmt.c src/front/report.c
AUTHOR_HDR = src/serve/author.h src/serve/author_wire.h src/serve/author_child.h \
             src/mcp/json.h src/mcp/mcp.h \
             src/mcp/rpc.h src/mcp/worker.h src/mcp/tools.h $(wildcard src/front/*.h)
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c src/front/lower.c,$(FRONT))
PATH_TOOL = test/pathtool.c $(filter-out src/front/front.c src/front/lower.c,$(FRONT))
NOTRAP_TOOL = test/notraptool.c
BARTERD_SRC = src/barterd/wasm_interp.c src/barterd/log.c src/barterd/replay.c src/barterd/report.c src/barterd/price.c src/barterd/main.c
BARTERD_TOOL = test/barterdtool.c src/barterd/wasm_interp.c src/barterd/log.c src/barterd/replay.c src/barterd/report.c
WRK_TOOL = test/wrktool.c src/barterd/wasm_interp.c
WRK_PARAM_TOOL = test/wrkparamtool.c src/barterd/wasm_interp.c
MEMBER_SRC = src/barterd/member.c src/barterd/member_io.c src/barterd/member_circuit.c src/barterd/member_plan.c src/barterd/member_wire.c src/barterd/member_guest.c src/barterd/member_record.c
MEMBER_SRC += src/barterd/member_prep.c src/barterd/member_online.c
BARTERD_MEMBER = $(MEMBER_SRC)
BARTERD_SRC += $(BARTERD_MEMBER)
MEMBER_TOOL = test/membertool.c test/membervm.c test/memberio.c $(filter-out src/barterd/member_io.c src/barterd/member_wire.c,$(MEMBER_SRC))
MEMBER_LIVE = test/memberlive.c src/barterd/wasm_interp.c $(MEMBER_SRC)
MEMBER_HDR = $(BARTERD_HDR) src/barterd/member.h src/barterd/member_data.h src/barterd/member_io.c src/barterd/member_wire.c src/barterd/wasm_interp.c $(wildcard test/member-*.h)
PRICE_TOOL = test/pricetool.c src/barterd/price.c src/barterd/log.c src/barterd/replay.c
REPORT_TOOL = test/reporttool.c
# The T3 simulator: test/tfhetool.c has no code of the emitter and no
# crypto code. test/gate.sh runs it on the goldens of test/tfhe.
TFHE_TOOL = test/tfhetool.c
# The T4 checker: test/bristoltool.c has no code of the emitter. It reads
# the circuit text of `langc bristol` and runs it against an exact oracle.
BRISTOL_TOOL = test/bristoltool.c
BARTERD_HDR = src/wasmop.h $(wildcard src/barterd/*.h)
# The crypto layer (S8b): the C oracle of test/cryptotool.c. langc does not
# link it; only build/cryptotool does. test/eip197.h holds the EIP-197
# pairing vectors of the oracle (S8c).
CRYPTO = src/crypto/u256.c src/crypto/bn254.c src/crypto/keccak.c src/crypto/poseidon.c src/crypto/pairing.c
CRYPTO_TOOL = test/cryptotool.c $(CRYPTO)
CRYPTO_DATA = test/eip197.h test/mlkem_acvp.h
HEADERS = $(wildcard src/*.h src/front/*.h src/crypto/*.h src/barterd/*.h)

.PHONY: build check check-clang clean host-inputs

build: build/langc build/fronttool build/pathtool build/notraptool build/barterd build/barterdtool build/wrktool build/wrkparamtool build/pricetool build/reporttool build/tfhetool build/bristoltool build/cryptotool build/poseidongen build/pairinggen
build: build/membertool build/membertool-clang build/memberlive build/filloracle build/fillvectors build/hostcheck build/membergate
build: build/fillparity build/fillsettle build/barter-usage

# Report the actual lists, including references through other variables.
# Produce data with make itself, without evaluating the paths as commands.
host-inputs:
	@$(foreach v,$(filter BARTERD_% WRK_% PRICE_% REPORT_% MEMBER_%,$(.VARIABLES)),$(info $(v) $($(v))))

build/domain.c: domain/domain.lang gen/embed.c
	mkdir -p build
	$(TCC) -run gen/embed.c domain/domain.lang build/domain.c

build/langc-author: $(AUTHOR_SRC) $(AUTHOR_HDR) build/domain.c
	$(TCC) $(CFLAGS) -o $@ $(AUTHOR_SRC) build/domain.c

build/langc: $(SRC) $(HEADERS) $(MCP_SERVER) $(MCP_HDR) src/mcp/tools.h build/domain.c $(SERVE_SRC) $(SERVE_HDR) build/langc-author
	$(TCC) $(CFLAGS) -o $@ $(SRC) $(MCP_SERVER) $(SERVE_SRC) build/domain.c -lcurl

build/langc-mcp-test: $(SRC) $(HEADERS) $(MCP_TEST) $(MCP_HDR) build/domain.c $(SERVE_ENTRY_HDR) test/mcp-no-http.c
	$(TCC) $(CFLAGS) -o $@ $(SRC) $(MCP_TEST) build/domain.c test/mcp-no-http.c

build/langc-mcp-guest: $(SRC) $(HEADERS) $(MCP_GUEST) $(MCP_HDR) src/mcp/tools.h build/domain.c $(SERVE_ENTRY_HDR) test/mcp-no-http.c
	$(TCC) $(CFLAGS) $(MCP_GUEST_FLAGS) -o $@ $(SRC) $(MCP_GUEST) build/domain.c test/mcp-no-http.c

build/mcptool: test/mcptool.c test/mcp-client.h
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/mcptool.c

MCP_CLIENT_HDR = test/mcp-client.h test/mcp-lifecycle.h test/mcp-limits.h
build/mcpguest: test/mcp-guest.c $(MCP_CLIENT_HDR) src/mcp/json.c src/mcp/rpc.c $(MCP_HDR)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/mcp-guest.c src/mcp/json.c src/mcp/rpc.c

# The skill client talks to the ordinary compiler over pipes.
MCP_SKILL = test/mcp-skill.c src/mcp/json.c
build/mcpskill: $(MCP_SKILL) test/mcp-client.h $(MCP_HDR)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(MCP_SKILL)

.PHONY: check-mcp-skill-clang
check-mcp-skill-clang: $(MCP_SKILL) test/mcp-client.h $(MCP_HDR)
	$(CC) $(CLANG_FLAGS) $(MCP_SKILL)

# Local agent walkthrough. Always regenerate the CLI observations from
# the same bytes the two stdio clients send. A decimal fails before fmt.
SKILL_CASES = literal read zero scale cross boundary prefix decimal law open
SKILL_ORIGINAL = $(addprefix skill-source-,$(SKILL_CASES))
SKILL_CANONICAL = $(addprefix skill-canon-,$(filter-out decimal,$(SKILL_CASES)))
SKILL_CLIENT = build/mcpskill build/langc

.PHONY: check-authoring skill-references $(SKILL_ORIGINAL) $(SKILL_CANONICAL)
check-authoring: check-mcp-skill-clang skill-references $(SKILL_ORIGINAL) $(SKILL_CANONICAL)
	@echo "Authoring passed for the Skill, CLI and both stdio profiles."

skill-references: build/mcpskill build/langc SKILL.md
	$(SKILL_CLIENT) fences
	$(SKILL_CLIENT) references

$(SKILL_ORIGINAL): skill-source-%: test/skill/%.lang build/mcpskill build/langc
	@echo "Checking $<"
	@$(SKILL_CLIENT) cli $* > build/$@.json
	@$(SKILL_CLIENT) modern $* build/$@.json > build/$@.modern.jsonl
	@$(SKILL_CLIENT) legacy $* build/$@.json > build/$@.legacy.jsonl

$(SKILL_CANONICAL): skill-canon-%: test/skill/%.lang build/mcpskill build/langc
	@echo "Formatting and rechecking $<"
	@$(SKILL_CLIENT) fmt $* > build/$@.lang
	@$(SKILL_CLIENT) cli $* build/$@.lang > build/$@.json
	@$(SKILL_CLIENT) modern $* build/$@.json build/$@.lang > build/$@.modern.jsonl
	@$(SKILL_CLIENT) legacy $* build/$@.json build/$@.lang > build/$@.legacy.jsonl

# The reference client has its own domain parser and guest check. It
# includes the hint table, but links no catalogue or server handlers.
MCP_REF = test/mcp-reference.c src/mcp/json.c src/front/base.c src/front/lexer.c \
          src/front/parser.c src/front/front.c src/front/eval.c src/front/check.c src/front/fmt.c
MCP_REF_HDR = test/mcp-client.h test/mcp-inventory.h src/mcp/json.h src/front/codes.c $(wildcard src/front/*.h)
build/mcpref: $(MCP_REF) $(MCP_REF_HDR) build/domain.c
	$(TCC) $(CFLAGS) -o $@ $(MCP_REF) build/domain.c

.PHONY: check-mcp-clang check-mcp-guest-clang
check-mcp-clang: src/main.c $(MCP_TEST) $(MCP_HDR) test/mcptool.c test/mcp-client.h
	$(CC) $(CLANG_FLAGS) src/main.c $(MCP_TEST) test/mcptool.c

check-mcp-guest-clang: $(MCP_HDR) src/mcp/tools.h $(MCP_CLIENT_HDR)
	$(CC) $(CLANG_FLAGS) $(MCP_GUEST_FLAGS) src/main.c src/front/json.c src/front/fmt.c $(MCP_GUEST) test/mcp-guest.c test/mcptool.c

.PHONY: check-mcp-integrated-clang
check-mcp-integrated-clang: $(MCP_HDR) src/mcp/tools.h $(MCP_REF_HDR) $(MCP_CLIENT_HDR)
	$(CC) $(CLANG_FLAGS) src/main.c $(MCP_SERVER) src/front/fmt.c src/front/report.c test/mcp-reference.c
	$(CC) $(CLANG_FLAGS) $(MCP_GUEST_FLAGS) src/mcp/worker.c src/mcp/tools.c test/mcp-worker.c test/mcp-guest.c

build/fronttool: $(FRONT_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/fronttool $(FRONT_TOOL)

build/pathtool: $(PATH_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/pathtool $(PATH_TOOL)

build/notraptool: $(NOTRAP_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/notraptool $(NOTRAP_TOOL)

build/barterd: $(BARTERD_SRC) $(BARTERD_HDR) build/member_pins.c | member-pins
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/barterd $(BARTERD_SRC) build/member_pins.c

build/barterdtool: $(BARTERD_TOOL) $(BARTERD_HDR)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/barterdtool $(BARTERD_TOOL)

build/wrktool: $(WRK_TOOL) $(BARTERD_HDR)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/wrktool $(WRK_TOOL)

build/wrkparamtool: $(WRK_PARAM_TOOL) test/wrktool.c $(BARTERD_HDR)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/wrkparamtool $(WRK_PARAM_TOOL)

build/pricetool: $(PRICE_TOOL) $(BARTERD_HDR)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/pricetool $(PRICE_TOOL)

build/reporttool: $(REPORT_TOOL)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/reporttool $(REPORT_TOOL)

build/tfhetool: $(TFHE_TOOL)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/tfhetool $(TFHE_TOOL)

build/bristoltool: $(BRISTOL_TOOL)
	@mkdir -p build
	$(TCC) $(CFLAGS) -o build/bristoltool $(BRISTOL_TOOL)

build/cryptotool: $(CRYPTO_TOOL) $(CRYPTO_DATA) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/cryptotool $(CRYPTO_TOOL)

# The Poseidon constants of domain/domain.lang (S8b2, Q-S8b2-17 (a)):
# test/gate.sh compares the print with the domain text.
build/poseidongen: gen/poseidon.c $(CRYPTO) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/poseidongen gen/poseidon.c $(CRYPTO)

# The pairing constants of domain/domain.lang (S8c, Q-S8c-2 (a)):
# test/gate.sh compares the print with the domain text.
build/pairinggen: gen/pairing.c $(CRYPTO) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/pairinggen gen/pairing.c $(CRYPTO)

# S14b1 (Q-S14b-4 (a)): the WRK party module with wide-out entries.
build/wrk.wasm: build/langc domain/wrk.lang
	env MallocMediumZone=0 build/langc --kit build domain/wrk.lang -o build/wrk.wasm

# S14b4 (Q-S14b4-1 (a)): the WRK online module with wide-out entries.
build/wrkon.wasm: build/langc domain/wrkon.lang
	env MallocMediumZone=0 build/langc --kit build domain/wrkon.lang -o build/wrkon.wasm

# S14c. Check the embedded public modules before linking barterd.
build/wrkfill.wasm: build/langc domain/wrkfill.lang
	env MallocMediumZone=0 build/langc --kit build domain/wrkfill.lang -o $@

build/filloracle: test/wrkfill/oracle.c $(CRYPTO_TOOL) $(CRYPTO_DATA) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/wrkfill/oracle.c $(CRYPTO)

build/fillvectors: test/wrkfill/vectors.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/fillparity: test/memberfill.c
	mkdir -p build
	$(CC) $(filter-out -fsyntax-only,$(CLANG_FLAGS)) -O2 -o $@ $<

build/fillsettle: test/memberfill-settle.c test/memberfill-old.h src/barterd/member_data.h src/barterd/wasm_interp.c $(BARTERD_HDR)
	mkdir -p build
	$(CC) $(filter-out -fsyntax-only,$(CLANG_FLAGS)) -O2 -o $@ $<

build/hostcheck: test/hostcheck.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/membergate: test/membergate.c
	mkdir -p build
	$(CC) $(filter-out -fsyntax-only,$(CLANG_FLAGS)) -O2 -o $@ $<

build/memberpins: test/memberpins.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/member_pins.c: build/memberpins build/wrk.wasm build/wrkon.wasm build/wrkfill.wasm
	build/memberpins > $@.tmp
	mv $@.tmp $@

.PHONY: member-pins
member-pins: build/member_pins.c
	shasum -a 256 -c test/wrkfill/pins.sha256
	shasum -a 256 -c test/wrkfill/resource.sha256

build/memberlive: $(MEMBER_LIVE) $(MEMBER_HDR) build/member_pins.c | member-pins
	$(CC) $(filter-out -fsyntax-only,$(CLANG_FLAGS)) -O2 -o $@ $(MEMBER_LIVE) build/member_pins.c

build/membertool: $(MEMBER_TOOL) $(MEMBER_HDR) build/member_pins.c | member-pins
	$(TCC) $(CFLAGS) -o $@ $(MEMBER_TOOL) build/member_pins.c

build/membertool-clang: $(MEMBER_TOOL) $(MEMBER_HDR) build/member_pins.c | member-pins
	$(CC) $(filter-out -fsyntax-only,$(CLANG_FLAGS)) -O2 -o $@ $(MEMBER_TOOL) build/member_pins.c

.PHONY: check-serve-clang
check-serve-clang: $(SERVE_SRC) $(SERVE_HDR) $(AUTHOR_SRC) $(AUTHOR_HDR) test/mcp-no-http.c
	$(CC) $(CLANG_FLAGS) $(SERVE_SRC) $(AUTHOR_SRC) test/mcp-no-http.c

check-clang: build/domain.c check-serve-clang check-usage-clang check-mcp-skill-clang check-demo-clang check-tokens-clang
	$(CC) $(CLANG_FLAGS) $(SRC) $(MCP_SERVER) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)
	$(CC) $(CLANG_FLAGS) $(PATH_TOOL)
	$(CC) $(CLANG_FLAGS) $(NOTRAP_TOOL)
	$(CC) $(CLANG_FLAGS) $(BARTERD_SRC)
	$(CC) $(CLANG_FLAGS) $(BARTERD_TOOL)
	$(CC) $(CLANG_FLAGS) $(WRK_TOOL)
	$(CC) $(CLANG_FLAGS) $(WRK_PARAM_TOOL)
	$(CC) $(CLANG_FLAGS) $(MEMBER_TOOL) src/barterd/member_io.c src/barterd/member_wire.c test/memberpins.c test/wrkfill/vectors.c test/wrkfill/oracle.c
	$(CC) $(CLANG_FLAGS) test/memberlive.c test/hostcheck.c test/membergate.c test/memberfill.c test/memberfill-settle.c
	$(CC) $(CLANG_FLAGS) $(PRICE_TOOL)
	$(CC) $(CLANG_FLAGS) $(REPORT_TOOL)
	$(CC) $(CLANG_FLAGS) $(TFHE_TOOL)
	$(CC) $(CLANG_FLAGS) $(BRISTOL_TOOL)
	$(CC) $(CLANG_FLAGS) $(CRYPTO_TOOL)

build/barter-usage: src/usage.c $(SERVE_HDR) $(MCP_HDR)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/usagetest: test/usage.c src/mcp/json.c src/mcp/json.h
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ test/usage.c src/mcp/json.c

.PHONY: check-usage-clang check-usage check-tokens-clang
check-usage-clang: src/usage.c test/usage.c $(SERVE_HDR) $(MCP_HDR)
	$(CC) $(CLANG_FLAGS) src/usage.c test/usage.c

check-usage: build/barter-usage build/usagetest check-usage-clang
	build/usagetest

check-tokens-clang: test/tokens/check.c
	$(CC) $(CLANG_FLAGS) test/tokens/check.c

include test/demo/Rules.mk
include test/serve/x402/Rules.mk

check: require-x402-inputs build check-clang
	sh test/gate.sh
	sh test/review.sh
	build/fronttool
	build/pathtool
	build/wrkparamtool
	$(MAKE) -j 1 check-usage
	$(MAKE) -j 1 check-x402

clean:
	rm -rf build
