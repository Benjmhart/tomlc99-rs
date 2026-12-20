# tomlc99-rs differential fuzz target

Run the C-oracle differential target on the checked-in seed corpus and dictionary:
cargo +nightly fuzz run differential ../../../corpora/tomlc99-rs/seeds -- -dict=../../../corpora/tomlc99-rs/tomlc99-rs.dict
