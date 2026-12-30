# Changelog

## 0.2.0 - 2026-12-30

- LZ4 payload decompression: `policy` now also decompresses
  LZ4-compressed RPM payloads and audits the ELF binaries in the
  CPIO archive inside. The decoder (`src/lz4.rs`) is pure Rust,
  std-only — no new dependency and no FFI — and fail-closed: frame
  header/block/content xxHash-32 checksums verified when present,
  linked and independent blocks (match offsets may not reach before
  the frame, or before the block for independent blocks), skippable
  and concatenated frames, declared block/content sizes enforced,
  dictionary frames refused, and a 256 MiB output cap. A payload
  that fails to decompress is reported and skipped, never silently
  passed. xz/zstd/bzip2/lzma payloads are still detected-only.

- gzip payload decompression: `policy` now decompresses
  gzip-compressed RPM payloads and audits the ELF binaries in the
  CPIO archive inside, instead of skipping them. The decoder
  (`src/gzip.rs`) is pure Rust, std-only — no new dependency and no
  FFI — and fail-closed: stored/fixed/dynamic DEFLATE blocks,
  multi-member streams, FEXTRA/FNAME/FCOMMENT/FHCRC header fields,
  CRC-32 and ISIZE trailer verification, distances reaching before
  the member start rejected, and a 256 MiB output cap against
  decompression bombs. A payload that fails to decompress is
  reported and skipped, never silently passed.

- Stack-canary detection: the ELF audit now scans the dynamic symbol
  table for `__stack_chk_fail`/`__stack_chk_guard` (symbol count from
  DT_HASH `nchain` or derived from DT_GNU_HASH; DT_STRTAB/DT_SYMTAB
  virtual addresses translated through PT_LOAD, so non-PIE layouts
  read correctly — RUNPATH reading uses the same translation). New
  policy rule `ferrilint.elf.missing-stack-canary`, gated by
  `require_stack_canary` (defaults to false; older policy files load
  unchanged), and `ferrilint elf` prints the canary status. Fully
  static/stripped binaries have no dynamic symbols and report no
  canary evidence. Also fixed full-RELRO detection to read the real
  DT_FLAGS/DT_FLAGS_1 bind-now bits (it previously tested unrelated
  dynamic tags).

- Baseline loose keys: `--write-baseline` now also records a
  `looseFingerprint` per finding (rule ID + volatile-normalised detail +
  artifact content hash, no path). `--baseline` suppresses a finding
  when either the strict fingerprint matches or the loose key does, so
  renaming an artifact with identical content — or regenerating it with
  only build host/date changed — no longer resurrects known findings,
  while genuinely changed content still surfaces. Baselines written
  before loose keys load unchanged and match strictly only.


- Spec-vs-binary comparison (`ferrilint compare <spec> <rpm>`): reports a
  renamed package when the binary RPM name matches neither the spec
  `Name:` nor any `%package` subpackage
  (`ferrilint.spec-binary.name-mismatch`), and a regenerated spec when
  `%changelog` entries differ from the binary header's
  `CHANGELOGNAME`/`CHANGELOGTEXT` entries
  (`ferrilint.spec-binary.changelog-mismatch`). The RPM parser now reads
  the changelog tags; macro-valued names and `%autochangelog` are skipped
  rather than guessed. Findings use the same SARIF `ruleId`/
  `partialFingerprints` and `--baseline`/`--write-baseline` machinery as
  policy findings.

- SARIF results now carry stable per-check rule IDs
  (`ferrilint.elf.missing-pie`, `ferrilint.elf.inadequate-relro`,
  `ferrilint.elf.missing-nx`, `ferrilint.path.deprecated-rpath`,
  `ferrilint.path.forbidden-runpath`), declared in `driver.rules` with
  `ruleIndex`, plus `partialFingerprints` (`ferrilint/v1`) derived from the
  rule ID, normalised artifact path, and stable finding detail. Added
  baseline files: `policy --write-baseline baseline.json` records current
  findings (sorted, deduplicated, versioned JSON) and exits 0;
  `policy --baseline baseline.json` suppresses known findings so reports
  and the exit code reflect new findings only.

- Real RPM header parsing (`src/rpm.rs`, `ferrilint rpm`): bounds-checked
  lead, signature-header, and main-header parsing with NEVRA, payload
  offset, and payload-compression detection. `lint` now fails malformed
  `.rpm` targets instead of claiming unverified "integrity", and
  `policy` walks the payload at its true offset. Signatures are counted,
  not verified; compressed-payload decompression is still to come.

- Relicensed from MIT to the FerriLint Source-Available Licence 1.0,
  prohibiting Linux-distribution packaging or redistribution without prior
  written permission. Earlier MIT-licensed copies retain their MIT rights.
- Added `LICENSING.md` explaining the Fedora/Copr dispute behind the change.
- Fixed fresh-clone builds by no longer forcing Cargo to use an incomplete
  committed vendor tree; offline RPM builds now generate vendored-source
  configuration during `%prep`.
- Added GitHub Actions CI, project banner, contribution guide, and issue
  templates.
- Findings and audit errors now return non-zero exit codes for CI use.
- README now states current RPM-parsing limitations and roadmap plainly.

## 0.1.0

- Initial pure-Rust RPM spec auditor, macro expander, CPIO walker, ELF
  hardening auditor, TOML policy engine, Rayon parallelism, and JSON/SARIF
  reporting.
