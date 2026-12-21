# Local walkthrough with fixed public inputs. No server or payment calls.
DEMO_SRC = test/demo/replay.c src/barterd/log.c
DEMO_HDR = src/barterd/log.h src/barterd/layout.h

build/demotool: $(DEMO_SRC) $(DEMO_HDR)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(DEMO_SRC)

.PHONY: check-demo-clang
check-demo-clang: $(DEMO_SRC) $(DEMO_HDR) $(TFHE_TOOL) $(CRYPTO_TOOL)
	$(CC) $(CLANG_FLAGS) $(DEMO_SRC) $(TFHE_TOOL) $(CRYPTO_TOOL)

build/demo-t1.wasm: build/langc domain/t1.lang
	env MallocMediumZone=0 build/langc --kit build domain/t1.lang -o build/demo-t1.tmp.wasm
	mv build/demo-t1.tmp.wasm $@

build/demo.lang: build/cryptotool test/demo/params.lang examples/spend.lang test/demo/scenario.lang
	build/cryptotool demo-fixtures > build/demo-signatures.lang
	cat test/demo/params.lang examples/spend.lang build/demo-signatures.lang test/demo/scenario.lang > $@.tmp
	mv $@.tmp $@

.PHONY: demo
demo: check-demo-clang build/langc build/demo.lang build/demotool build/tfhetool build/barterd build/demo-t1.wasm
	build/langc --kit eval build/demo.lang - < test/demo/cases.txt > build/demo.eval
	build/langc --kit tfhe test/demo/params.lang --amt 4 --ht 3 > build/demo.jsonl
	build/tfhetool sim build/demo.jsonl
	build/tfhetool quotes build/demo.jsonl > build/demo.quotes
	build/demotool log > build/demo.log
	build/barterd replay --dump 2311:2311 build/demo-t1.wasm build/demo.log > build/demo.replay
	build/demotool check
