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
FRONT_TOOL = test/fronttool.c $(filter-out src/front/front.c src/front/lower.c,$(FRONT))
PATH_TOOL = test/pathtool.c $(filter-out src/front/front.c src/front/lower.c,$(FRONT))
NOTRAP_TOOL = test/notraptool.c
BARTERD_SRC = src/barterd/wasm_interp.c src/barterd/log.c src/barterd/replay.c src/barterd/report.c src/barterd/price.c src/barterd/main.c
BARTERD_TOOL = test/barterdtool.c src/barterd/wasm_interp.c src/barterd/log.c src/barterd/replay.c src/barterd/report.c
WRK_TOOL = test/wrktool.c src/barterd/wasm_interp.c
WRK_PARAM_TOOL = test/wrkparamtool.c src/barterd/wasm_interp.c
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

.PHONY: build check check-clang clean

build: build/langc build/fronttool build/pathtool build/notraptool build/barterd build/barterdtool build/wrktool build/wrkparamtool build/pricetool build/reporttool build/tfhetool build/bristoltool build/cryptotool build/poseidongen build/pairinggen

build/domain.c: domain/domain.lang gen/embed.c
	mkdir -p build
	$(TCC) -run gen/embed.c domain/domain.lang build/domain.c

build/langc: $(SRC) $(HEADERS) build/domain.c
	$(TCC) $(CFLAGS) -o build/langc $(SRC) build/domain.c

build/fronttool: $(FRONT_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/fronttool $(FRONT_TOOL)

build/pathtool: $(PATH_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/pathtool $(PATH_TOOL)

build/notraptool: $(NOTRAP_TOOL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/notraptool $(NOTRAP_TOOL)

build/barterd: $(BARTERD_SRC) $(BARTERD_HDR)
	mkdir -p build
	$(TCC) $(CFLAGS) -o build/barterd $(BARTERD_SRC)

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
	build/langc --kit build domain/wrk.lang -o build/wrk.wasm

# S14b4 (Q-S14b4-1 (a)): the WRK online module with wide-out entries.
build/wrkon.wasm: build/langc domain/wrkon.lang
	build/langc --kit build domain/wrkon.lang -o build/wrkon.wasm

check-clang: build/domain.c
	$(CC) $(CLANG_FLAGS) $(SRC) build/domain.c
	$(CC) $(CLANG_FLAGS) $(FRONT_TOOL)
	$(CC) $(CLANG_FLAGS) $(PATH_TOOL)
	$(CC) $(CLANG_FLAGS) $(NOTRAP_TOOL)
	$(CC) $(CLANG_FLAGS) $(BARTERD_SRC)
	$(CC) $(CLANG_FLAGS) $(BARTERD_TOOL)
	$(CC) $(CLANG_FLAGS) $(WRK_TOOL)
	$(CC) $(CLANG_FLAGS) $(WRK_PARAM_TOOL)
	$(CC) $(CLANG_FLAGS) $(PRICE_TOOL)
	$(CC) $(CLANG_FLAGS) $(REPORT_TOOL)
	$(CC) $(CLANG_FLAGS) $(TFHE_TOOL)
	$(CC) $(CLANG_FLAGS) $(BRISTOL_TOOL)
	$(CC) $(CLANG_FLAGS) $(CRYPTO_TOOL)

check: build/langc build/fronttool build/pathtool build/notraptool build/barterd build/barterdtool build/wrktool build/wrkparamtool build/pricetool build/reporttool build/tfhetool build/bristoltool build/cryptotool build/poseidongen build/pairinggen check-clang
	sh test/gate.sh
	sh test/review.sh
	build/fronttool
	build/pathtool
	build/wrkparamtool

clean:
	rm -rf build
