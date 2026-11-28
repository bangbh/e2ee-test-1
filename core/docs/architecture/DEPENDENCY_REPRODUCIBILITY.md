# Dependency reproducibility

The current SafeMeet Core E2EE crate declares `vodozemac` as a sibling path dependency (`../vodozemac`) and records version 0.10.0 in `Cargo.lock`.

A source release is therefore reproducible only when the exact sibling `vodozemac` source used by that release is supplied or pinned separately. Before an external build/review, the release owner should provide one of the following:

1. the exact sibling `vodozemac` source archive plus SHA-256; or
2. a repository URL and immutable commit/revision that reproduces the same dependency; or
3. an approved vendored dependency tree generated from that immutable source.

The project MUST NOT imply that the core ZIP alone is self-contained while `Cargo.toml` still points to `../vodozemac`.
Any local patches to `vodozemac` must be documented with the release evidence.
