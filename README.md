
<!-- payhip-funnel -->
> **▶ Get Linux ferrilint ready to use:** [Buy on Payhip — instant download](https://payhip.com/b/UzBgk?utm_source=github&utm_medium=readme&utm_campaign=ferrilint) · Support: amexsimoes@gmail.com
> Prefer building from source? This repo has you covered — see the install/build docs below.
<!-- /payhip-funnel -->

<p align="center"><img src="assets/banner.svg" alt="ferrilint — RPM and ELF security auditing in Rust" width="100%"></p>

<p align="center">
  <a href="https://github.com/SimoesCTT/ferrilint/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SimoesCTT/ferrilint/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Pure Rust" src="https://img.shields.io/badge/Rust-pure-dea584">
  <img alt="Zero FFI" src="https://img.shields.io/badge/FFI-zero-brightgreen">
  <img alt="SARIF" src="https://img.shields.io/badge/reporting-JSON%20%2B%20SARIF-blue">
</p>

> **Audit RPM spec files and ELF hardening without linking C libraries.**
> ferrilint parses specs, expands macros, walks CPIO archives, and checks
> PIE, RELRO, NX, stack-canary, executable-stack, RPATH, and RUNPATH properties in parallel.

# ferrilint

`ferrilint` is a native RPM linter, spec auditor, CPIO walker, and ELF
security audit suite written in pure Rust with zero FFI and Rayon parallel
concurrency. It is intended for individual packagers, security reviewers, and
CI pipelines.

## Features

- **Parallel inspection:** Rayon-based scanning of multiple targets.
- **Spec auditing (`lint-spec`):** checks RPM spec files for hardened-build
  macros and related build practices.
- **Package targets (`lint`):** scans `.spec` files and RPM packages in
  parallel; RPM targets get a real lead + signature/main header parse
  (NEVRA, payload compressor) and malformed packages fail the lint.
- **RPM headers (`rpm`):** bounds-checked parsing of the RPM lead,
  signature header, and main header, with payload offset and
  compression detection (gzip/bzip2/xz/lzma/zstd/lz4/uncompressed cpio).
  Signatures are counted, not verified.
- **gzip and LZ4 payloads:** `policy` decompresses gzip- and
  LZ4-compressed RPM payloads with pure-Rust, std-only decoders
  (gzip: multi-member streams, header extra/name/comment/CRC fields,
  CRC-32 + ISIZE verification; LZ4: frame format with linked or
  independent blocks, skippable/concatenated frames, header/block/
  content xxHash-32 checksum verification; both capped at 256 MiB
  output) and walks the CPIO archive inside, so ELF hardening is
  audited in compressed payloads exactly as in uncompressed ones.
  xz/zstd/bzip2/lzma payloads are detected but not yet decompressed,
  and are reported as skipped rather than passed over silently.
- **ELF security policy (`policy`):** audits binaries and shared libraries
  for PIE, RELRO, NX, stack canary (`__stack_chk_fail`/`__stack_chk_guard`
  dynamic-symbol evidence; fully static binaries have no dynamic symbols
  to check), RPATH, and RUNPATH properties.
- **Spec-vs-binary comparison (`compare`):** checks a binary RPM against
  the spec it supposedly came from — a binary name matching neither the
  spec `Name:` nor any `%package` subpackage (renamed package,
  `ferrilint.spec-binary.name-mismatch`), and `%changelog` entries that
  differ from the binary header's changelog (regenerated spec,
  `ferrilint.spec-binary.changelog-mismatch`). Findings carry the same
  stable rule IDs, SARIF fingerprints, and baseline support as policy
  findings.
- **Reporting:** JSON and SARIF 2.1.0 export for CI and security dashboards.
  Each check has a stable rule ID (e.g. `ferrilint.elf.missing-pie`, declared
  in the SARIF `driver.rules` catalogue), and every SARIF result carries a
  `partialFingerprints` entry (`ferrilint/v1`) derived from the rule ID,
  artifact path, and stable finding detail — so code-scanning dashboards can
  track the same finding across runs.
- **Baselines:** record known findings once with `--write-baseline`, then
  gate CI on new findings only with `--baseline`. The baseline is a sorted,
  deduplicated, versioned JSON file meant to be committed and reviewed.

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

Export SARIF for a code-scanning dashboard, and adopt ferrilint on an
existing tree without fixing every known finding first:

```bash
# Record today's findings as the known set (exits 0), commit the file.
ferrilint policy ./build --config ferrilint.toml --write-baseline baseline.json

# Later runs report and fail on new findings only; SARIF contains just those.
ferrilint policy ./build --config ferrilint.toml --baseline baseline.json --sarif ferrilint.sarif
```

Scan with a relative path (as above) so artifact paths — and therefore
fingerprints and baselines — are identical on every machine. A finding's
fingerprint ignores severity and message wording, so re-grading a policy
does not resurrect baselined findings; a changed RELRO status or RUNPATH
value is a new finding. Baselines also record a loose key (rule, detail,
and content hash, no path), so renaming an artifact with identical
content — or regenerating it with only build host/date changed — keeps
its known findings suppressed; genuinely changed content surfaces.
Re-run `--write-baseline` to refresh the known set.

Expand RPM macros in a spec file:

```bash
ferrilint spec ferrilint.spec
```

Parse an RPM package header:

```bash
ferrilint rpm package.rpm
```

Compare a spec against a binary RPM (exit 1 on divergence; `--sarif`,
`--baseline`, and `--write-baseline` work as with `policy`):

```bash
ferrilint compare widget.spec widget-1.2.3-1.x86_64.rpm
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
require_stack_canary = true

[rules.path_policies]
severity = "warning"
forbid_rpath = true
forbidden_runpath_prefixes = ["/usr/local/lib", "/opt"]
```

## Project status and roadmap

ferrilint is an actively developed 0.1.x tool. The spec, macro, CPIO, and ELF
auditing paths are usable today, and CI now verifies a fresh-clone build,
tests, and CLI smoke checks. Current limitations are stated plainly:

- RPM headers are parsed for real and gzip/LZ4 payloads are
  decompressed and walked; xz/zstd/bzip2/lzma payload decompression
  and signature verification are next.
- Spec auditing currently concentrates on hardened-build macros; broader
  packaging rules are planned.
- Findings return a non-zero exit status, making the tool suitable for CI
  gates, but rule coverage is still growing.

## More from SimoesCTT

- **[UniC](https://github.com/SimoesCTT/UniC)** — a pure-Rust, std-only
  compiler with seven whole-language back ends.
- **[ferrifirm](https://github.com/SimoesCTT/ferrifirm)** — experimental
  bare-metal x86-64 firmware in Rust.

## Licence

FerriLint is **source-available**, not open source. It is distributed under
the FerriLint Source-Available Licence 1.0 in `LICENSE`.

Individuals may use, modify, and redistribute FerriLint, including building
and running it on Linux. Linux distributions may not package, bundle, or
redistribute FerriLint or derivative works without the copyright holder's
prior written permission. This includes Fedora and Copr.

See [`LICENSING.md`](LICENSING.md) for the reason for this restriction and
its scope, including the treatment of earlier MIT-licensed copies.
