# Contributing to ferrilint

Bug reports with a minimal `.spec`, CPIO, ELF, or RPM reproduction are
especially valuable. Please remove secrets and proprietary package contents
before attaching test files.

ferrilint's design constraints are pure-Rust parsing, zero FFI, parallel
scanning, machine-readable JSON/SARIF reporting, and meaningful CI exit codes.

Before submitting a change, run:

```sh
cargo test --locked
cargo build --release --locked
./target/release/ferrilint lint-spec ferrilint.spec
./target/release/ferrilint elf target/release/ferrilint
```

Note the distribution restriction in `LICENSE` and the explanation in
`LICENSING.md` before proposing packaging work.
