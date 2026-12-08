CC      ?= gcc
CSTD    := -std=c99 -D_POSIX_C_SOURCE=200809L
WARN    := -Wall -Wextra
CFLAGS  ?= -O3
CFLAGS  += $(CSTD) $(WARN) -pthread -Iinclude -MMD -MP
LDFLAGS += -pthread

CORE_SRC := src/ring_buffer.c src/aho_corasick.c src/hash_table.c \
            src/canonicalizer.c src/entropy.c src/mcp_parser.c src/server.c \
            src/rules.c src/telemetry.c src/fsm.c src/allowlist.c src/caps.c
CORE_OBJ := $(CORE_SRC:src/%.c=build/%.o)
TESTS    := test_phase1 test_phase2 test_phase3 test_phase4 test_rules test_evasion test_ac_trie test_phase7_fsm test_allowlist test_caps

DBG := $(CSTD) $(WARN) -pthread -Iinclude

.PHONY: all test asan tsan valgrind strict clean cli-test cli-test-san bench paper-eval cache-experiment fidelity adaptive datasets

all: the_cage

# The proxy binary (run it from the project root so ./rules is found, or pass --rules)
the_cage: $(CORE_OBJ) build/main.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

# End-to-end test that drives the real binary over stdio and TCP
cli-test: the_cage
	python3 -I tests/test_cli.py ./the_cage
	python3 -I tests/test_ui.py ./the_cage
	python3 -I tests/test_cli_phase7_9.py ./the_cage

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c $< -o $@

build:
	mkdir -p build

build/test_%: tests/test_%.c $(CORE_OBJ)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

build/benchmark_%: tests/benchmark_%.c $(CORE_OBJ)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test: $(TESTS:%=build/%)
	@set -e; for t in $(TESTS); do ./build/$$t; done

# AddressSanitizer + UBSan (leaks included on Linux)
asan: | build
	@set -e; for t in $(TESTS); do \
	    $(CC) $(DBG) -DLATE_TOL_MS=25 -DBENCH_SLOWDOWN=30 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
	        tests/$$t.c $(CORE_SRC) -o build/$${t}_asan; \
	    ./build/$${t}_asan; \
	done

# ThreadSanitizer
tsan: | build
	@set -e; for t in $(TESTS); do \
	    $(CC) $(DBG) -DLATE_TOL_MS=40 -DBENCH_SLOWDOWN=30 -g -O2 -fsanitize=thread tests/$$t.c $(CORE_SRC) -o build/$${t}_tsan; \
	    ./build/$${t}_tsan; \
	done

valgrind: | build
	@set -e; for t in $(TESTS); do \
	    $(CC) $(DBG) -DLATE_TOL_MS=250 -DBENCH_SLOWDOWN=400 -DN_RULES=2000 -g -O1 tests/$$t.c $(CORE_SRC) -o build/$${t}_vg; \
	    valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./build/$${t}_vg; \
	done; \
	$(CC) $(DBG) -DBENCH_SLOWDOWN=400 -DBENCH_ROUNDS=200 -g -O1 tests/benchmark_latency.c $(CORE_SRC) -o build/bench_vg; \
	valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./build/bench_vg

# Pedantic compile of the library sources only
strict:
	@set -e; for f in $(CORE_SRC) src/main.c; do \
	    $(CC) $(CSTD) -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Iinclude -c $$f -o /dev/null; \
	done; echo "strict: clean"

# Run the end-to-end suites against sanitizer-built binaries of the proxy itself
cli-test-san: | build
	@set -e; \
	$(CC) $(DBG) -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer src/*.c -o build/the_cage_asan; \
	python3 -I tests/test_cli.py ./build/the_cage_asan; python3 -I tests/test_ui.py ./build/the_cage_asan; python3 -I tests/test_cli_phase7_9.py ./build/the_cage_asan; \
	$(CC) $(DBG) -g -O2 -fsanitize=thread src/*.c -o build/the_cage_tsan; \
	python3 -I tests/test_cli.py ./build/the_cage_tsan; python3 -I tests/test_ui.py ./build/the_cage_tsan; python3 -I tests/test_cli_phase7_9.py ./build/the_cage_tsan

-include $(wildcard build/*.d)

clean:
	rm -rf build the_cage

# Benchmarks (not part of `make test`: they measure, and take a few seconds)
bench: build/test_ac_trie build/benchmark_latency
	./build/test_ac_trie
	./build/benchmark_latency

# Ablation study + baseline comparison for the paper (results land in bench/results/)
paper-eval: build/benchmark_ablation the_cage
	./build/benchmark_ablation --out bench/results
	./build/benchmark_ablation --dump-corpus build/corpus.jsonl
	python3 -I bench/compare_baselines.py --binary ./the_cage --rules rules --out bench/results --corpus build/corpus.jsonl
	python3 -I bench/session_bench.py --binary ./the_cage --rules rules --out bench/results

# Phase 8 experiment: exact-match verdict cache vs uncached inspection (not shipped)
cache-experiment: $(CORE_OBJ) | build
	$(CC) $(CFLAGS) bench/experiment_digest_cache.c $(CORE_OBJ) -o build/experiment_digest_cache $(LDFLAGS)
	./build/experiment_digest_cache

# Fidelity: does the canonicalizer reveal what real bash would execute? (needs bash; runs variants in a restricted sandbox)
fidelity: the_cage
	python3 -I bench/obfuscate.py --seed 1 --out build/obfuscated.jsonl
	python3 -I tests/fidelity/run_fidelity.py --binary ./the_cage --rules rules --out bench/results --jobs 8

# Adaptive black-box evasion: default vs --strict-dynamic vs hybrid (needs bash; same sandbox as `fidelity`)
adaptive: the_cage
	python3 -I bench/adaptive_attack.py --binary ./the_cage --rules rules --seed 1 --budget 2000
	python3 -I bench/adaptive_attack.py --binary ./the_cage --rules rules --seed 1 --budget 2000 --tag _strict "--flags=--strict-dynamic"
	python3 -I bench/adaptive_attack.py --binary ./the_cage --rules rules --seed 1 --budget 2000 --tag _hybrid "--flags=--mode hybrid --allowlist bench/allowlist_benign.txt"

# Public datasets (NL2Bash, GTFOBins, Atomic Red Team): pinned clone, family-disjoint dev/test split, dev evaluation.
# The test split is a ONE-SHOT run: `python3 -I bench/eval_datasets.py --split test` after the rules are frozen.
datasets: the_cage
	python3 bench/datasets.py fetch --cache build/datasets
	python3 bench/datasets.py build --cache build/datasets
	python3 -I bench/eval_datasets.py --binary ./the_cage --rules rules --split dev
