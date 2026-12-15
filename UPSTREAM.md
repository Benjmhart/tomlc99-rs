# Upstream source

- Requested project: tomlc99 (MIT)
- Canonical public repository: [cktan/tomlc99](https://github.com/cktan/tomlc99) (the request's `cktang` owner spelling returns GitHub 404)
- Pinned commit: `62ce93ceb713dc49909d0fef1411f9d37bef83f2` (`master` at retrieval)
- Retrieved: 2026-12-15 from `https://github.com/cktan/tomlc99/archive/62ce93ceb713dc49909d0fef1411f9d37bef83f2.tar.gz`
- License: MIT; the original `upstream/LICENSE` and crate-root `LICENSE` are retained verbatim.

The upstream repository has **no tags and no GitHub releases**, so pinning a tagged
release is not possible. The exact commit archive is used instead. Upstream now
marks tomlc99 obsolete in favor of tomlc17; this port intentionally targets the
requested historical tomlc99 API and behavior at the commit above.

The `upstream/` directory is the unmodified commit archive with its top-level
directory removed. It is used for the behavioral reference, C differential
oracle, standard example corpus, and benchmarks. The Rust library does not link
to or include the C implementation.
