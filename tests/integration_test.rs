use ferrilint::{audit_elf, audit_spec, CpioReader, MacroContext};

#[test]
fn test_macro_expansion_basic() {
    let mut ctx = MacroContext::new();
    ctx.define("name", "ferrilint");
    ctx.define("version", "0.1.0");

    let input = "Name: %{name}\nVersion: %{version}";
    let expanded = ctx.expand(input).unwrap();
    assert!(expanded.contains("Name: ferrilint"));
    assert!(expanded.contains("Version: 0.1.0"));
}

#[test]
fn test_macro_conditionals() {
    let mut ctx = MacroContext::new();
    let input = "%if 0%{?fedora} >= 40\nFeature: enabled\n%else\nFeature: disabled\n%endif";
    let expanded = ctx.expand(input).unwrap();
    assert!(expanded.contains("Feature: enabled"));
    assert!(!expanded.contains("Feature: disabled"));
}

#[test]
fn test_cpio_reader_invalid_magic() {
    let dummy_data = vec![0u8; 110];
    let mut reader = CpioReader::new(&dummy_data);
    let result = reader.next();
    assert!(result.is_some());
    assert!(result.unwrap().is_err());
}

#[test]
fn test_elf_audit_mock() {
    let mut elf_data = vec![0u8; 128];
    // ELF magic
    elf_data[0..4].copy_from_slice(b"\x7fELF");
    // Class 64-bit (2)
    elf_data[4] = 2;
    // e_type = ET_DYN (3)
    elf_data[16] = 3;
    elf_data[17] = 0;

    let audit = audit_elf(&elf_data).unwrap();
    assert!(audit.is_pie);
}

#[test]
fn test_spec_linter() {
    let spec_content = r#"
        Name: test-pkg
        Version: 1.0.0
        %undefine _hardened_build
        %build
        ./configure
    "#;

    let report = audit_spec(spec_content);
    assert!(report.has_undefine_hardened_build);
    assert!(!report.warnings.is_empty());

    let hardened_spec = r#"
        Name: test-pkg
        Version: 1.0.0
        %build
        %cmake
    "#;
    let report_hardened = audit_spec(hardened_spec);
    assert!(!report_hardened.has_undefine_hardened_build);
    assert!(report_hardened.uses_hardened_macros);
}

// --- RPM header parsing -------------------------------------------------

use ferrilint::{parse_rpm, PayloadCompression, RpmError};

fn rpm_header(entries: &[(u32, u32, &[u8])]) -> Vec<u8> {
    // entries: (tag, type, raw store bytes incl. NUL for strings)
    let mut store = Vec::new();
    let mut index = Vec::new();
    for (tag, ty, bytes) in entries {
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&ty.to_be_bytes());
        index.extend_from_slice(&(store.len() as u32).to_be_bytes());
        index.extend_from_slice(&1u32.to_be_bytes());
        store.extend_from_slice(bytes);
    }
    let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    out.extend_from_slice(&index);
    out.extend_from_slice(&store);
    out
}

fn synthetic_rpm(payload: &[u8]) -> Vec<u8> {
    let mut lead = vec![0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1];
    lead.resize(96, 0);
    lead[10..19].copy_from_slice(b"ferrilint");
    let sig = rpm_header(&[(273, 6, b"deadbeef\0")]);
    let main = rpm_header(&[
        (1000, 6, b"ferrilint\0"),
        (1001, 6, b"0.1.0\0"),
        (1002, 6, b"1\0"),
        (1003, 4, &2u32.to_be_bytes()),
        (1004, 9, b"RPM and ELF auditing\0"),
        (1014, 6, b"LicenseRef-FerriLint-Source-Available-1.0\0"),
        (1022, 6, b"x86_64\0"),
        (1124, 6, b"cpio\0"),
        (1125, 6, b"xz\0"),
    ]);
    let mut rpm = lead;
    rpm.extend_from_slice(&sig);
    while rpm.len() % 8 != 0 {
        rpm.push(0);
    }
    rpm.extend_from_slice(&main);
    rpm.extend_from_slice(payload);
    rpm
}

#[test]
fn test_rpm_header_parse_xz_payload() {
    let rpm = synthetic_rpm(&[0xfd, b'7', b'z', b'X', b'Z', 0x00, 1, 2, 3]);
    let pkg = parse_rpm(&rpm).unwrap();
    assert_eq!(pkg.name, "ferrilint");
    assert_eq!(pkg.nevra(), "ferrilint-2:0.1.0-1.x86_64");
    assert_eq!(pkg.payload_compressor.as_deref(), Some("xz"));
    assert_eq!(pkg.payload_compression, PayloadCompression::Xz);
    assert_eq!(pkg.signature_entries, 1);
    assert!(!pkg.is_source);
    assert_eq!(&rpm[pkg.payload_offset..pkg.payload_offset + 6], &[0xfd, b'7', b'z', b'X', b'Z', 0x00]);
}

#[test]
fn test_rpm_uncompressed_cpio_payload() {
    let rpm = synthetic_rpm(b"070701trailer");
    let pkg = parse_rpm(&rpm).unwrap();
    assert_eq!(pkg.payload_compression, PayloadCompression::UncompressedCpio);
}

#[test]
fn test_rpm_gzip_payload_decompresses() {
    // gzip member (Python zlib, mtime=0) of a repeated greeting; the
    // policy path decompresses exactly this payload slice, then walks
    // it as CPIO.
    let payload: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 200, 64, 144, 58, 10, 105,
        169, 69, 69, 153, 57, 153, 121, 37, 10, 233, 85, 153, 5, 10, 5, 137, 149, 57, 249, 137, 41,
        138, 92, 25, 52, 81, 10, 0, 38, 197, 224, 48, 129, 0, 0, 0,
    ];
    let rpm = synthetic_rpm(payload);
    let pkg = parse_rpm(&rpm).unwrap();
    assert_eq!(pkg.payload_compression, PayloadCompression::Gzip);
    let decompressed = ferrilint::decompress_gzip(&rpm[pkg.payload_offset..]).unwrap();
    assert_eq!(
        decompressed,
        b"hello hello hello, ferrilint gzip payload!\n".repeat(3)
    );
}

#[test]
fn test_rpm_lz4_payload_decompresses() {
    // LZ4 frame (python-lz4/liblz4, content checksum on) of a
    // repeated greeting; the policy path decompresses exactly this
    // payload slice, then walks it as CPIO.
    let hex = "04224d186c407e0000000000000077330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210a000000003ba74b2f";
    let payload: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let rpm = synthetic_rpm(&payload);
    let pkg = parse_rpm(&rpm).unwrap();
    assert_eq!(pkg.payload_compression, PayloadCompression::Lz4);
    let decompressed = ferrilint::decompress_lz4(&rpm[pkg.payload_offset..]).unwrap();
    assert_eq!(
        decompressed,
        b"hello hello hello, ferrilint lz4 payload!\n".repeat(3)
    );
}

#[test]
fn test_rpm_rejects_bad_magic_and_truncation() {
    let mut rpm = synthetic_rpm(b"070701");
    rpm[0] = 0;
    assert_eq!(parse_rpm(&rpm), Err(RpmError::InvalidLeadMagic));
    assert_eq!(parse_rpm(&rpm[..50]), Err(RpmError::TruncatedLead));
    let good = synthetic_rpm(b"070701");
    // Cut inside the main header store.
    assert!(matches!(parse_rpm(&good[..good.len() - 20]), Err(RpmError::TruncatedHeader(_))));
}

#[test]
fn test_rpm_rejects_out_of_bounds_entry_and_missing_name() {
    let mut rpm = synthetic_rpm(b"070701");
    // Corrupt the main header's first entry store offset. Main header
    // starts after lead + padded signature header; locate its magic.
    let main_at = rpm.windows(3).rposition(|w| w == [0x8e, 0xad, 0xe8]).unwrap();
    let off_at = main_at + 16 + 8;
    rpm[off_at..off_at + 4].copy_from_slice(&999_999u32.to_be_bytes());
    assert_eq!(parse_rpm(&rpm), Err(RpmError::EntryOutOfBounds(1000)));

    let mut lead = vec![0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 1, 0, 1];
    lead.resize(96, 0);
    let sig = rpm_header(&[]);
    let main = rpm_header(&[(1001, 6, b"1.0\0"), (1002, 6, b"1\0")]);
    let mut rpm = lead;
    rpm.extend_from_slice(&sig);
    while rpm.len() % 8 != 0 {
        rpm.push(0);
    }
    rpm.extend_from_slice(&main);
    assert_eq!(parse_rpm(&rpm), Err(RpmError::MissingTag("name")));
}

// --- Spec-vs-binary comparison (renamed package / regenerated spec) ------

use ferrilint::rules::{
    compare_spec_binary, export_sarif, Baseline, RULE_SPEC_BINARY_CHANGELOG_MISMATCH,
    RULE_SPEC_BINARY_NAME_MISMATCH,
};

fn rpm_header_counted(entries: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
    // entries: (tag, type, count, raw store bytes)
    let mut store = Vec::new();
    let mut index = Vec::new();
    for (tag, ty, count, bytes) in entries {
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&ty.to_be_bytes());
        index.extend_from_slice(&(store.len() as u32).to_be_bytes());
        index.extend_from_slice(&count.to_be_bytes());
        store.extend_from_slice(bytes);
    }
    let mut out = vec![0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    out.extend_from_slice(&(store.len() as u32).to_be_bytes());
    out.extend_from_slice(&index);
    out.extend_from_slice(&store);
    out
}

fn string_array(values: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in values {
        out.extend_from_slice(value.as_bytes());
        out.push(0);
    }
    out
}

/// Synthetic binary RPM fixture with a chosen name and changelog, as in
/// the fixture pair for a renamed package / regenerated spec.
fn synthetic_binary_rpm(name: &str, changelog: &[(&str, &str)]) -> Vec<u8> {
    let mut lead = vec![0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1];
    lead.resize(96, 0);
    let sig = rpm_header(&[]);
    let name_bytes = string_array(&[name]);
    let times: Vec<u8> = changelog
        .iter()
        .enumerate()
        .flat_map(|(i, _)| (1_765_000_000u32 - i as u32 * 86_400).to_be_bytes())
        .collect();
    let names = string_array(&changelog.iter().map(|(n, _)| *n).collect::<Vec<_>>());
    let texts = string_array(&changelog.iter().map(|(_, t)| *t).collect::<Vec<_>>());
    let count = changelog.len() as u32;
    let main = rpm_header_counted(&[
        (1000, 6, 1, &name_bytes),
        (1001, 6, 1, b"1.2.3\0"),
        (1002, 6, 1, b"1\0"),
        (1022, 6, 1, b"x86_64\0"),
        (1080, 4, count, &times),
        (1081, 8, count, &names),
        (1082, 8, count, &texts),
    ]);
    let mut rpm = lead;
    rpm.extend_from_slice(&sig);
    while rpm.len() % 8 != 0 {
        rpm.push(0);
    }
    rpm.extend_from_slice(&main);
    rpm.extend_from_slice(b"070701trailer");
    rpm
}

const WIDGET_SPEC: &str = "\
Name:           widget
Version:        1.2.3
Release:        1
Summary:        A widget
License:        MIT

%package devel
Summary:        Development files

%description
A widget.

%changelog
* Tue Dec 16 2025 A U Thor <a@example.com> - 1.2.3-1
- Fix the sprocket
- Update docs
* Mon Dec 01 2025 A U Thor <a@example.com> - 1.2.2-1
- Initial release
";

const WIDGET_CHANGELOG: &[(&str, &str)] = &[
    (
        "A U Thor <a@example.com> - 1.2.3-1",
        "- Fix the sprocket\n- Update docs",
    ),
    ("A U Thor <a@example.com> - 1.2.2-1", "- Initial release"),
];

#[test]
fn test_rpm_changelog_tags_parse() {
    let pkg = parse_rpm(&synthetic_binary_rpm("widget", WIDGET_CHANGELOG)).unwrap();
    assert_eq!(pkg.changelog.len(), 2);
    assert_eq!(pkg.changelog[0].name, "A U Thor <a@example.com> - 1.2.3-1");
    assert_eq!(pkg.changelog[0].text, "- Fix the sprocket\n- Update docs");
    assert_eq!(pkg.changelog[0].time, Some(1_765_000_000));
    assert_eq!(pkg.changelog[1].time, Some(1_765_000_000 - 86_400));
}

#[test]
fn test_compare_matching_spec_and_binary_is_clean() {
    // Header text without bullets must still match the spec's bullets.
    let changelog = [
        ("A U Thor <a@example.com> - 1.2.3-1", "Fix the sprocket\nUpdate docs"),
        ("A U Thor <a@example.com> - 1.2.2-1", "Initial release"),
    ];
    let pkg = parse_rpm(&synthetic_binary_rpm("widget", &changelog)).unwrap();
    assert!(compare_spec_binary(WIDGET_SPEC, &pkg, "warning").is_empty());
}

#[test]
fn test_compare_renamed_package_flagged() {
    // Spec says `widget`; the binary was built after a rename to
    // `widget-ng`. Changelog is identical, so only the name diverges.
    let pkg = parse_rpm(&synthetic_binary_rpm("widget-ng", WIDGET_CHANGELOG)).unwrap();
    let findings = compare_spec_binary(WIDGET_SPEC, &pkg, "warning");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, RULE_SPEC_BINARY_NAME_MISMATCH);
    assert_eq!(findings[0].detail, "spec=widget rpm=widget-ng");
    assert!(findings[0].message.contains("widget-ng"));

    // The finding flows through SARIF and baselines like any other.
    let violations = vec![("widget-ng.rpm".to_string(), findings)];
    let sarif: serde_json::Value =
        serde_json::from_str(&export_sarif(&violations)).unwrap();
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["ruleId"], RULE_SPEC_BINARY_NAME_MISMATCH);
    assert_eq!(
        result["partialFingerprints"]["ferrilint/v1"].as_str().unwrap().len(),
        32
    );
    let baseline = Baseline::from_violations(&violations);
    let (remaining, suppressed) = baseline.apply(&violations);
    assert!(remaining.is_empty());
    assert_eq!(suppressed, 1);
}

#[test]
fn test_compare_subpackage_binary_is_not_a_rename() {
    let pkg = parse_rpm(&synthetic_binary_rpm("widget-devel", WIDGET_CHANGELOG)).unwrap();
    assert!(compare_spec_binary(WIDGET_SPEC, &pkg, "warning").is_empty());
}

#[test]
fn test_compare_regenerated_spec_changelog_flagged() {
    // Same name, but the spec was regenerated after the build: its
    // newest entry was rewritten and an older entry dropped.
    let regenerated = WIDGET_SPEC.replace(
        "- Fix the sprocket\n- Update docs",
        "- Regenerated changelog entry",
    );
    let regenerated = regenerated.replace(
        "* Mon Dec 01 2025 A U Thor <a@example.com> - 1.2.2-1\n- Initial release\n",
        "",
    );
    let pkg = parse_rpm(&synthetic_binary_rpm("widget", WIDGET_CHANGELOG)).unwrap();
    let findings = compare_spec_binary(&regenerated, &pkg, "warning");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, RULE_SPEC_BINARY_CHANGELOG_MISMATCH);
    assert!(findings[0].detail.starts_with("spec_entries=1 rpm_entries=2 diff="));
    assert!(findings[0].message.contains("spec-only"));
    assert!(findings[0].message.contains("binary-only"));
}

#[test]
fn test_compare_skips_macro_name_and_autochangelog() {
    // Nothing here is comparable, so nothing may be flagged: the name
    // is an unexpanded macro and the changelog is generated.
    let spec = "Name: %{name}\nVersion: 1.2.3\n%changelog\n%autochangelog\n";
    let pkg = parse_rpm(&synthetic_binary_rpm("widget-ng", WIDGET_CHANGELOG)).unwrap();
    assert!(compare_spec_binary(spec, &pkg, "warning").is_empty());
}
