CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -pedantic
LDLIBS ?= -lm
ITERATIONS ?= 500
SAMPLES ?= 7

.PHONY: all test benchmark clean
all: target/c-oracle

target/c-oracle: tests/c_oracle.c upstream/toml.c upstream/toml.h
	@mkdir -p target
	$(CC) $(CPPFLAGS) $(CFLAGS) -Iupstream tests/c_oracle.c upstream/toml.c -o $@ $(LDFLAGS) $(LDLIBS)

test: all
	cargo test -j 2

benches/c_bench: benches/c_bench.c upstream/toml.c upstream/toml.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -Iupstream benches/c_bench.c upstream/toml.c -o $@ $(LDFLAGS) $(LDLIBS)

benchmark: benches/c_bench
	cargo build --release -j 2 --example toml_bench
	./benches/c_bench benches/workload.toml $(ITERATIONS) $(SAMPLES) > benches/results.txt
	./target/release/examples/toml_bench benches/workload.toml $(ITERATIONS) $(SAMPLES) >> benches/results.txt
	@cat benches/results.txt

clean:
	cargo clean
	rm -f benches/c_bench
