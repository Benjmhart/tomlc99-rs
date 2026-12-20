# tomlc99-rs differential fuzz target

Run the C-oracle differential target on the checked-in seed corpus and dictionary:
cargo +nightly fuzz run differential ../../../corpora/tomlc99-rs/seeds -- -dict=../../../corpora/tomlc99-rs/tomlc99-rs.dict

Run it from this `fuzz/` directory. The seed corpus and dictionary are not in this repository: the paths above assume
a `corpora/tomlc99-rs/` checkout three levels up; point them at wherever yours lives, or drop them to start from an empty corpus.
