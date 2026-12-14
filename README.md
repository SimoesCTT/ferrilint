# ferrilint

`ferrilint` is a native RPM linter, spec auditor, CPIO walker, and ELF
security audit suite written in pure Rust with zero FFI and Rayon parallel
concurrency. It is intended for individual packagers, security reviewers, and
CI pipelines.

## Features

- **Parallel inspection:** Rayon-based scanning of multiple targets.
- **Spec auditing (`lint-spec`):** checks RPM spec files for hardened-build
  macros and related build practices.
- **Package inspection (`lint`):** inspects `.spec`, source RPM, and binary
  RPM targets.
- **ELF security policy (`policy`):** audits binaries and shared libraries
  for PIE, RELRO, NX, RPATH, and RUNPATH properties.
- **Reporting:** JSON and SARIF 2.1.0 export for CI and security dashboards.

## Installation

FerriLint is not distributed through Linux distributions. Build it from
source:

```bash
git clone https://github.com/SimoesCTT/ferrilint.git
cd ferrilint
cargo build --release
```

The resulting binary is `target/release/ferrilint`.

## Usage

Audit an RPM spec file:

```bash
ferrilint lint-spec ferrilint.spec
```

Inspect a spec file, RPM package, or directory:

```bash
ferrilint lint path/to/package-or-directory
```

Run an ELF security policy audit:

```bash
ferrilint policy /usr/bin/ls --config ferrilint.toml
```

Expand RPM macros in a spec file:

```bash
ferrilint spec ferrilint.spec
```

Walk a CPIO archive:

```bash
ferrilint cpio archive.cpio
```

Audit one ELF binary:

```bash
ferrilint elf /usr/bin/ls
```

## Configuration

`ferrilint.toml` defines the ELF hardening and path policies:

```toml
[policy]
name = "fedora-strict-security"
version = "1.0"

[rules.elf_hardening]
severity = "error"
require_pie = true
require_full_relro = true
require_nx = true

[rules.path_policies]
severity = "warning"
forbid_rpath = true
forbidden_runpath_prefixes = ["/usr/local/lib", "/opt"]
```

## Licence

FerriLint is **source-available**, not open source. It is distributed under
the FerriLint Source-Available Licence 1.0 in `LICENSE`.

Individuals may use, modify, and redistribute FerriLint, including building
and running it on Linux. Linux distributions may not package, bundle, or
redistribute FerriLint or derivative works without the copyright holder's
prior written permission. This includes Fedora and Copr.

See [`LICENSING.md`](LICENSING.md) for the reason for this restriction and
its scope, including the treatment of earlier MIT-licensed copies.
