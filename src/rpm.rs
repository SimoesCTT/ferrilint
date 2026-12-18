//! Minimal, bounds-checked RPM package header parser.
//!
//! An RPM file is: a 96-byte lead, a signature header (padded to an
//! 8-byte boundary), a main header, then the payload (usually a
//! compressed CPIO archive). This module parses the lead and both
//! headers, extracts the identifying main-header tags, and reports
//! where the payload starts and how it is compressed. It does not
//! decompress the payload or verify signatures yet; callers must not
//! treat a successful parse as cryptographic verification.

use std::collections::HashMap;
use std::fmt;

const LEAD_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const HEADER_MAGIC: [u8; 3] = [0x8e, 0xad, 0xe8];
const LEAD_LEN: usize = 96;
const HEADER_PREAMBLE_LEN: usize = 16;
const INDEX_ENTRY_LEN: usize = 16;
/// Sanity caps so a corrupt header cannot claim absurd sizes.
const MAX_INDEX_ENTRIES: usize = 100_000;
const MAX_STORE_LEN: usize = 256 * 1024 * 1024;

// Main-header tags (rpm.org RPMTAG_*).
const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_SUMMARY: u32 = 1004;
const TAG_BUILD_HOST: u32 = 1007;
const TAG_LICENSE: u32 = 1014;
const TAG_OS: u32 = 1021;
const TAG_ARCH: u32 = 1022;
const TAG_SOURCE_RPM: u32 = 1044;
const TAG_CHANGELOG_TIME: u32 = 1080;
const TAG_CHANGELOG_NAME: u32 = 1081;
const TAG_CHANGELOG_TEXT: u32 = 1082;
const TAG_PAYLOAD_FORMAT: u32 = 1124;
const TAG_PAYLOAD_COMPRESSOR: u32 = 1125;
const TAG_PAYLOAD_FLAGS: u32 = 1126;

// Header entry types.
const TYPE_INT32: u32 = 4;
const TYPE_INT64: u32 = 5;
const TYPE_STRING: u32 = 6;
const TYPE_STRING_ARRAY: u32 = 8;
const TYPE_I18N_STRING: u32 = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmError {
    TruncatedLead,
    InvalidLeadMagic,
    UnsupportedLeadVersion(u8),
    TruncatedHeader(&'static str),
    InvalidHeaderMagic(&'static str),
    UnsupportedHeaderVersion(&'static str, u8),
    HeaderTooLarge(&'static str),
    EntryOutOfBounds(u32),
    UnterminatedString(u32),
    MissingTag(&'static str),
}

impl fmt::Display for RpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpmError::TruncatedLead => write!(f, "truncated RPM lead"),
            RpmError::InvalidLeadMagic => write!(f, "invalid RPM lead magic"),
            RpmError::UnsupportedLeadVersion(v) => write!(f, "unsupported RPM lead version {v}"),
            RpmError::TruncatedHeader(w) => write!(f, "truncated RPM {w} header"),
            RpmError::InvalidHeaderMagic(w) => write!(f, "invalid RPM {w} header magic"),
            RpmError::UnsupportedHeaderVersion(w, v) => {
                write!(f, "unsupported RPM {w} header version {v}")
            }
            RpmError::HeaderTooLarge(w) => write!(f, "RPM {w} header claims an implausible size"),
            RpmError::EntryOutOfBounds(tag) => {
                write!(f, "RPM header entry for tag {tag} points outside the store")
            }
            RpmError::UnterminatedString(tag) => {
                write!(f, "RPM header string for tag {tag} is not NUL-terminated in the store")
            }
            RpmError::MissingTag(name) => write!(f, "RPM main header is missing the {name} tag"),
        }
    }
}

impl std::error::Error for RpmError {}

/// Compression of the payload, detected from its magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadCompression {
    UncompressedCpio,
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
    Lz4,
    Unknown,
}

impl PayloadCompression {
    pub fn as_str(&self) -> &'static str {
        match self {
            PayloadCompression::UncompressedCpio => "none (cpio)",
            PayloadCompression::Gzip => "gzip",
            PayloadCompression::Bzip2 => "bzip2",
            PayloadCompression::Xz => "xz",
            PayloadCompression::Lzma => "lzma",
            PayloadCompression::Zstd => "zstd",
            PayloadCompression::Lz4 => "lz4",
            PayloadCompression::Unknown => "unknown",
        }
    }

    fn detect(payload: &[u8]) -> Self {
        if payload.starts_with(b"070701") || payload.starts_with(b"070702") {
            PayloadCompression::UncompressedCpio
        } else if payload.starts_with(&[0x1f, 0x8b]) {
            PayloadCompression::Gzip
        } else if payload.starts_with(b"BZh") {
            PayloadCompression::Bzip2
        } else if payload.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
            PayloadCompression::Xz
        } else if payload.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            PayloadCompression::Zstd
        } else if payload.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
            PayloadCompression::Lz4
        } else if payload.len() >= 6 && payload[0] == 0x5d && payload[1..5] == [0, 0, 0x80, 0x00] {
            // Legacy LZMA-Alone has no magic; the common RPM encoder
            // header is 5d 00 00 80 00. Heuristic only.
            PayloadCompression::Lzma
        } else {
            PayloadCompression::Unknown
        }
    }
}

/// One changelog entry from the main header, zipped from the parallel
/// `CHANGELOGTIME` / `CHANGELOGNAME` / `CHANGELOGTEXT` arrays. Fields are
/// empty/`None` when the corresponding array is shorter than the others,
/// so a malformed package still parses and the divergence is visible to
/// the spec-vs-binary comparison instead of hiding behind a parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmChangelogEntry {
    /// Unix timestamp from `CHANGELOGTIME`, when present.
    pub time: Option<u32>,
    /// Author line from `CHANGELOGNAME`, e.g. `A U Thor <a@example.com> - 1.0-1`.
    pub name: String,
    /// Entry body from `CHANGELOGTEXT`, usually `- bullet` lines.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackage {
    /// Package name from the main header (authoritative; the lead name
    /// is truncated to 66 bytes).
    pub name: String,
    pub version: String,
    pub release: String,
    pub epoch: Option<String>,
    pub arch: Option<String>,
    pub os: Option<String>,
    pub license: Option<String>,
    pub summary: Option<String>,
    pub build_host: Option<String>,
    pub source_rpm: Option<String>,
    /// Changelog entries in header order (newest first in a well-formed
    /// package); empty when the package carries no changelog tags.
    pub changelog: Vec<RpmChangelogEntry>,
    pub payload_format: Option<String>,
    /// Compressor named by the header tag, e.g. "xz" or "zstd".
    pub payload_compressor: Option<String>,
    pub payload_flags: Option<String>,
    /// True for a source RPM (lead type 1).
    pub is_source: bool,
    /// Number of index entries in the signature header. Signatures
    /// are counted, not verified.
    pub signature_entries: usize,
    /// Byte offset where the payload begins.
    pub payload_offset: usize,
    /// Compression detected from the payload's magic bytes.
    pub payload_compression: PayloadCompression,
}

impl RpmPackage {
    /// `name-[epoch:]version-release.arch`, omitting absent parts.
    pub fn nevra(&self) -> String {
        let mut out = self.name.clone();
        out.push('-');
        if let Some(epoch) = &self.epoch {
            out.push_str(epoch);
            out.push(':');
        }
        out.push_str(&self.version);
        out.push('-');
        out.push_str(&self.release);
        if let Some(arch) = &self.arch {
            out.push('.');
            out.push_str(arch);
        }
        out
    }
}

struct Header<'a> {
    entries: HashMap<u32, (u32, usize, u32)>, // tag -> (type, store offset, count)
    store: &'a [u8],
    /// Total bytes consumed by preamble + index + store.
    total_len: usize,
}

fn be_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

fn parse_header<'a>(buf: &'a [u8], offset: usize, which: &'static str) -> Result<Header<'a>, RpmError> {
    let rest = buf.get(offset..).ok_or(RpmError::TruncatedHeader(which))?;
    if rest.len() < HEADER_PREAMBLE_LEN {
        return Err(RpmError::TruncatedHeader(which));
    }
    if rest[0..3] != HEADER_MAGIC {
        return Err(RpmError::InvalidHeaderMagic(which));
    }
    if rest[3] != 1 {
        return Err(RpmError::UnsupportedHeaderVersion(which, rest[3]));
    }
    let nindex = be_u32(rest, 8) as usize;
    let hsize = be_u32(rest, 12) as usize;
    if nindex > MAX_INDEX_ENTRIES || hsize > MAX_STORE_LEN {
        return Err(RpmError::HeaderTooLarge(which));
    }
    let index_len = nindex
        .checked_mul(INDEX_ENTRY_LEN)
        .ok_or(RpmError::HeaderTooLarge(which))?;
    let total_len = HEADER_PREAMBLE_LEN
        .checked_add(index_len)
        .and_then(|n| n.checked_add(hsize))
        .ok_or(RpmError::HeaderTooLarge(which))?;
    if rest.len() < total_len {
        return Err(RpmError::TruncatedHeader(which));
    }
    let store_start = HEADER_PREAMBLE_LEN + index_len;
    let store = &rest[store_start..total_len];
    let mut entries = HashMap::with_capacity(nindex);
    for i in 0..nindex {
        let at = HEADER_PREAMBLE_LEN + i * INDEX_ENTRY_LEN;
        let tag = be_u32(rest, at);
        let ty = be_u32(rest, at + 4);
        let off = be_u32(rest, at + 8) as usize;
        let count = be_u32(rest, at + 12);
        if off > store.len() {
            return Err(RpmError::EntryOutOfBounds(tag));
        }
        entries.insert(tag, (ty, off, count));
    }
    Ok(Header { entries, store, total_len })
}

impl Header<'_> {
    fn string(&self, tag: u32) -> Result<Option<String>, RpmError> {
        let Some(&(ty, off, _count)) = self.entries.get(&tag) else {
            return Ok(None);
        };
        match ty {
            TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18N_STRING => {
                let bytes = &self.store[off..];
                let end = bytes
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(RpmError::UnterminatedString(tag))?;
                Ok(Some(String::from_utf8_lossy(&bytes[..end]).into_owned()))
            }
            TYPE_INT32 => {
                let bytes = self
                    .store
                    .get(off..off + 4)
                    .ok_or(RpmError::EntryOutOfBounds(tag))?;
                Ok(Some(be_u32(bytes, 0).to_string()))
            }
            TYPE_INT64 => {
                let bytes = self
                    .store
                    .get(off..off + 8)
                    .ok_or(RpmError::EntryOutOfBounds(tag))?;
                let mut raw = [0u8; 8];
                raw.copy_from_slice(bytes);
                Ok(Some(u64::from_be_bytes(raw).to_string()))
            }
            _ => Ok(None),
        }
    }

    fn required(&self, tag: u32, name: &'static str) -> Result<String, RpmError> {
        self.string(tag)?.ok_or(RpmError::MissingTag(name))
    }

    /// All strings of a `STRING_ARRAY`/`I18N_STRING` entry, in store
    /// order. A plain `STRING` entry yields a one-element vector. The
    /// declared count is honoured but every string must be
    /// NUL-terminated inside the store, so a corrupt count cannot read
    /// past the header.
    fn string_array(&self, tag: u32) -> Result<Vec<String>, RpmError> {
        let Some(&(ty, off, count)) = self.entries.get(&tag) else {
            return Ok(Vec::new());
        };
        match ty {
            TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18N_STRING => {
                let mut values = Vec::new();
                let mut at = off;
                for _ in 0..count.max(1) {
                    let bytes = self
                        .store
                        .get(at..)
                        .ok_or(RpmError::EntryOutOfBounds(tag))?;
                    let end = bytes
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or(RpmError::UnterminatedString(tag))?;
                    values.push(String::from_utf8_lossy(&bytes[..end]).into_owned());
                    at += end + 1;
                }
                Ok(values)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// All values of an `INT32` array entry (e.g. `CHANGELOGTIME`).
    fn int32_array(&self, tag: u32) -> Result<Vec<u32>, RpmError> {
        let Some(&(ty, off, count)) = self.entries.get(&tag) else {
            return Ok(Vec::new());
        };
        if ty != TYPE_INT32 {
            return Ok(Vec::new());
        }
        let mut values = Vec::new();
        for i in 0..count as usize {
            let at = off + i * 4;
            let bytes = self
                .store
                .get(at..at + 4)
                .ok_or(RpmError::EntryOutOfBounds(tag))?;
            values.push(be_u32(bytes, 0));
        }
        Ok(values)
    }

    fn changelog(&self) -> Result<Vec<RpmChangelogEntry>, RpmError> {
        let times = self.int32_array(TAG_CHANGELOG_TIME)?;
        let names = self.string_array(TAG_CHANGELOG_NAME)?;
        let texts = self.string_array(TAG_CHANGELOG_TEXT)?;
        let len = times.len().max(names.len()).max(texts.len());
        Ok((0..len)
            .map(|i| RpmChangelogEntry {
                time: times.get(i).copied(),
                name: names.get(i).cloned().unwrap_or_default(),
                text: texts.get(i).cloned().unwrap_or_default(),
            })
            .collect())
    }
}

/// Parse the lead, signature header, and main header of an RPM file.
pub fn parse_rpm(buf: &[u8]) -> Result<RpmPackage, RpmError> {
    if buf.len() < LEAD_LEN {
        return Err(RpmError::TruncatedLead);
    }
    if buf[0..4] != LEAD_MAGIC {
        return Err(RpmError::InvalidLeadMagic);
    }
    if buf[4] != 3 && buf[4] != 4 {
        return Err(RpmError::UnsupportedLeadVersion(buf[4]));
    }
    let lead_type = u16::from_be_bytes([buf[6], buf[7]]);

    let sig = parse_header(buf, LEAD_LEN, "signature")?;
    // The signature header is padded to an 8-byte boundary.
    let sig_end = LEAD_LEN + sig.total_len;
    let main_offset = (sig_end + 7) & !7;
    let main = parse_header(buf, main_offset, "main")?;
    let payload_offset = main_offset + main.total_len;
    let payload = buf.get(payload_offset..).unwrap_or(&[]);

    Ok(RpmPackage {
        name: main.required(TAG_NAME, "name")?,
        version: main.required(TAG_VERSION, "version")?,
        release: main.required(TAG_RELEASE, "release")?,
        epoch: main.string(TAG_EPOCH)?,
        arch: main.string(TAG_ARCH)?,
        os: main.string(TAG_OS)?,
        license: main.string(TAG_LICENSE)?,
        summary: main.string(TAG_SUMMARY)?,
        build_host: main.string(TAG_BUILD_HOST)?,
        source_rpm: main.string(TAG_SOURCE_RPM)?,
        changelog: main.changelog()?,
        payload_format: main.string(TAG_PAYLOAD_FORMAT)?,
        payload_compressor: main.string(TAG_PAYLOAD_COMPRESSOR)?,
        payload_flags: main.string(TAG_PAYLOAD_FLAGS)?,
        is_source: lead_type == 1,
        signature_entries: sig.entries.len(),
        payload_offset,
        payload_compression: PayloadCompression::detect(payload),
    })
}
