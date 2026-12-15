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
