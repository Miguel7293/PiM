# Rust (crates.io) fixture

A minimal Cargo project with a hand-written `Cargo.lock` (format version 3).
`regex` 1.5.4 and `smallvec` 1.6.0 are versions with known advisories;
`mini-git` comes from a git source and must surface as a gap, never as a
crates.io match.

`osv.json` is a mini OSV mirror for the `crates.io` ecosystem: the two
advisories are transcribed from the public RustSec/OSV records, with only
the fields PiM reads. `PIM-FIXTURE-CARGO-GIT` is fictitious and exists to
prove git dependencies are not matched against crates.io.
