# Required x402 checks. Keep the S16 compile-only driver rules independent.
X18 = test/serve/x402
X18_I = test/serve/integration/test
X18_C = test/serve/component/test
X18_FLAGS = $(filter-out -fsyntax-only,$(CLANG_FLAGS))
X18_LIBS = $(shell pkg-config --cflags --libs libsecp256k1 libcrypto libcurl)
X18_SRC = $(addprefix $(X18)/,inputs.c local.c sign.c supported.c wire.c) \
          $(X18_I)/http/payment.c src/mcp/json.c src/serve/arguments.c \
          src/serve/config.c src/serve/profiles.c src/serve/profile_reference.c
X18_HDR = $(wildcard $(X18)/*.h) $(SERVE_HDR) $(MCP_HDR) \
          $(X18_I)/http/payment.h $(X18_I)/fixtures/disposable.h
X18_LOCAL = $(filter-out src/serve/entry.c,$(SERVE_SRC)) src/mcp/json.c src/mcp/rpc.c
X18_OFFLINE = $(X18)/offline.c $(X18)/peer.c $(X18_I)/observer/validate.c

build/x402-t1.wasm: build/langc domain/t1.lang
	env MallocMediumZone=0 build/langc --kit build domain/t1.lang -o $@

build/x402-public: $(X18)/public.c $(X18_SRC) $(X18_HDR)
	mkdir -p build
	pkg-config --exists --print-errors libsecp256k1 libcrypto libcurl
	$(CC) $(X18_FLAGS) -o $@ $(X18)/public.c $(X18_SRC) $(X18_LIBS)

build/x402-loopback: $(X18)/loopback.c $(X18_LOCAL) $(SERVE_HDR) $(MCP_HDR)
	mkdir -p build
	$(CC) $(X18_FLAGS) -o $@ $(X18)/loopback.c $(X18_LOCAL) -lcurl

build/x402-offline: $(X18_OFFLINE) $(X18_SRC) $(X18_HDR) $(X18_I)/observer/stub.h $(X18_I)/observer/read.inc
	mkdir -p build
	pkg-config --exists --print-errors libsecp256k1 libcrypto libcurl
	$(CC) $(X18_FLAGS) -DX402_SELF_TEST -o $@ $(X18_OFFLINE) $(X18_SRC) $(X18_LIBS)

build/x402-model: $(X18_C)/facilitator/model-test.c $(X18_C)/facilitator/validate.c \
                  $(X18_C)/facilitator/decide.c $(X18_C)/http/payment.c \
                  $(wildcard $(X18_C)/facilitator/*.inc $(X18_C)/facilitator/*.h) \
                  $(X18_C)/fixtures/disposable.h $(X18_C)/http/payment.h
	mkdir -p build
	$(CC) $(X18_FLAGS) -o $@ $(filter %.c,$^)

.PHONY: check-x402 check-x402-offline check-x402-public require-x402-inputs
require-x402-inputs:
ifeq ($(strip $(value BARTER_X402_DIR)),)
	@echo "x402 public FAIL: missing BARTER_X402_DIR (see test/serve/BUILD.md)" >&2
	@false
endif

X18_HOSTS = build/langc build/barterd build/x402-t1.wasm
check-x402-offline: build/x402-model build/x402-loopback build/x402-offline build/x402-public $(X18_HOSTS)
	build/x402-model
	build/x402-offline

check-x402-public: require-x402-inputs build/x402-public $(X18_HOSTS)
	build/x402-public

# Even a parallel caller must finish all offline checks before a paid run.
check-x402: check-x402-offline
	$(MAKE) -j 1 check-x402-public
