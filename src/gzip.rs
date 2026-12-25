//! Pure-Rust, std-only gzip (RFC 1952) / DEFLATE (RFC 1951) decoding.
//!
//! ferrilint audits RPM payloads, and gzip is one of the payload
//! compressors RPM has used. Decoding it here — instead of linking a
//! C zlib or adding a compression crate — keeps the zero-FFI,
//! no-new-dependency property of the rest of the tool. Only decoding
//! is implemented; ferrilint never needs to produce gzip data.
//!
//! The decoder is bounds-checked throughout and fail-closed: bad
//! magic/method/flags, oversubscribed or (except for the single-code
//! case DEFLATE permits) incomplete Huffman codes, distances reaching
//! before the start of the current member, a CRC-32 or ISIZE mismatch,
//! trailing garbage after the last member, and output beyond the
//! caller's limit are all errors, never partial output. Multi-member
//! streams are decoded member by member, each with its own window,
//! CRC, and size check, as RFC 1952 requires.

use std::fmt;

/// Default cap on decompressed size: large enough for real RPM
/// payloads, small enough that a hostile package cannot exhaust
/// memory with a decompression bomb before the audit even starts.
pub const MAX_GZIP_OUTPUT: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GzipError {
    Truncated,
    InvalidMagic,
    UnsupportedMethod(u8),
    ReservedFlags(u8),
    HeaderCrcMismatch,
    InvalidBlockType(u32),
    InvalidStoredLength,
    InvalidHuffmanCode(&'static str),
    InvalidLengthSymbol(u16),
    InvalidDistanceSymbol(u16),
    DistanceTooFar { distance: usize, produced: usize },
    CrcMismatch { expected: u32, actual: u32 },
    SizeMismatch { expected: u32, actual: u32 },
    OutputTooLarge { limit: usize },
    TrailingData,
}

impl fmt::Display for GzipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GzipError::Truncated => write!(f, "truncated gzip stream"),
            GzipError::InvalidMagic => write!(f, "invalid gzip magic"),
            GzipError::UnsupportedMethod(m) => {
                write!(f, "unsupported gzip compression method {m} (only DEFLATE=8)")
            }
            GzipError::ReservedFlags(flg) => {
                write!(f, "gzip header sets reserved flag bits ({flg:#04x})")
            }
            GzipError::HeaderCrcMismatch => write!(f, "gzip header CRC16 mismatch"),
            GzipError::InvalidBlockType(t) => write!(f, "invalid DEFLATE block type {t}"),
            GzipError::InvalidStoredLength => {
                write!(f, "stored DEFLATE block LEN/NLEN are not complements")
            }
            GzipError::InvalidHuffmanCode(which) => {
                write!(f, "invalid {which} Huffman code in DEFLATE stream")
            }
            GzipError::InvalidLengthSymbol(s) => {
                write!(f, "invalid DEFLATE length symbol {s}")
            }
            GzipError::InvalidDistanceSymbol(s) => {
                write!(f, "invalid DEFLATE distance symbol {s}")
            }
            GzipError::DistanceTooFar { distance, produced } => write!(
                f,
                "DEFLATE distance {distance} reaches before start of member ({produced} bytes produced)"
            ),
            GzipError::CrcMismatch { expected, actual } => write!(
                f,
                "gzip CRC-32 mismatch: trailer {expected:#010x}, computed {actual:#010x}"
            ),
            GzipError::SizeMismatch { expected, actual } => write!(
                f,
                "gzip ISIZE mismatch: trailer {expected}, computed {actual} (mod 2^32)"
            ),
            GzipError::OutputTooLarge { limit } => {
                write!(f, "gzip output exceeds the {limit}-byte limit")
            }
            GzipError::TrailingData => {
                write!(f, "trailing data after final gzip member")
            }
        }
    }
}

impl std::error::Error for GzipError {}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = CRC_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

/// LSB-first bit reader over one member's DEFLATE stream. `pos` is the
/// next unread byte; `bitbuf`/`bitcnt` hold bits already pulled from
/// the bytes before `pos` but not yet consumed.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos, bitbuf: 0, bitcnt: 0 }
    }

    fn bits(&mut self, count: u32) -> Result<u32, GzipError> {
        while self.bitcnt < count {
            let byte = *self.data.get(self.pos).ok_or(GzipError::Truncated)?;
            self.pos += 1;
            self.bitbuf |= u32::from(byte) << self.bitcnt;
            self.bitcnt += 8;
        }
        let value = if count == 0 {
            0
        } else {
            self.bitbuf & ((1u32 << count) - 1)
        };
        self.bitbuf >>= count;
        self.bitcnt -= count;
        Ok(value)
    }

    /// Discard bits up to the next byte boundary and return the byte
    /// offset there, rewinding whole bytes that were pulled into the
    /// bit buffer but never consumed.
    fn align_to_byte(&mut self) -> usize {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
        let whole = (self.bitcnt / 8) as usize;
        self.pos -= whole;
        self.bitbuf = 0;
        self.bitcnt = 0;
        self.pos
    }
}

/// A canonical Huffman code: counts per code length plus symbols in
/// canonical order, decoded one bit at a time (the `puff` algorithm).
/// Payloads here are audit inputs, not a hot path, so clarity and
/// bounds-checking win over table-driven speed.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8], which: &'static str) -> Result<Self, GzipError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(GzipError::InvalidHuffmanCode(which));
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        // Oversubscribed codes are always invalid. Incomplete codes are
        // invalid too, except the single-symbol case DEFLATE encoders
        // legitimately emit (e.g. one distance code for a block that
        // uses a single distance).
        let total: u32 = counts.iter().map(|&c| u32::from(c)).sum();
        let mut left: i32 = 1;
        for len in 1..=15 {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 {
                return Err(GzipError::InvalidHuffmanCode(which));
            }
        }
        if left > 0 && total != 1 {
            return Err(GzipError::InvalidHuffmanCode(which));
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; total as usize];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>, which: &'static str) -> Result<u16, GzipError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= reader.bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(GzipError::InvalidHuffmanCode(which))
    }
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_tables() -> Result<(Huffman, Huffman), GzipError> {
    let mut lit_lengths = [0u8; 288];
    lit_lengths[0..144].fill(8);
    lit_lengths[144..256].fill(9);
    lit_lengths[256..280].fill(7);
    lit_lengths[280..288].fill(8);
    // Fixed distance code is 32 five-bit codes; 30/31 exist in the
    // code but are invalid symbols, rejected when decoded.
    let dist_lengths = [5u8; 32];
    Ok((
        Huffman::new(&lit_lengths, "literal/length")?,
        Huffman::new(&dist_lengths, "distance")?,
    ))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), GzipError> {
    let hlit = reader.bits(5)? as usize + 257;
    let hdist = reader.bits(5)? as usize + 1;
    let hclen = reader.bits(4)? as usize + 4;
    let mut code_lengths = [0u8; 19];
    for &at in &CODE_LENGTH_ORDER[..hclen] {
        code_lengths[at] = reader.bits(3)? as u8;
    }
    let code_code = Huffman::new(&code_lengths, "code-length")?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut at = 0;
    while at < total {
        let symbol = code_code.decode(reader, "code-length")?;
        match symbol {
            0..=15 => {
                lengths[at] = symbol as u8;
                at += 1;
            }
            16 => {
                if at == 0 {
                    return Err(GzipError::InvalidHuffmanCode("code-length"));
                }
                let previous = lengths[at - 1];
                let repeat = reader.bits(2)? as usize + 3;
                if at + repeat > total {
                    return Err(GzipError::InvalidHuffmanCode("code-length"));
                }
                lengths[at..at + repeat].fill(previous);
                at += repeat;
            }
            17 => {
                let repeat = reader.bits(3)? as usize + 3;
                if at + repeat > total {
                    return Err(GzipError::InvalidHuffmanCode("code-length"));
                }
                at += repeat; // lengths are already zero
            }
            18 => {
                let repeat = reader.bits(7)? as usize + 11;
                if at + repeat > total {
                    return Err(GzipError::InvalidHuffmanCode("code-length"));
                }
                at += repeat;
            }
            _ => return Err(GzipError::InvalidHuffmanCode("code-length")),
        }
    }
    if lengths[256] == 0 {
        // No end-of-block code: the block could never terminate.
        return Err(GzipError::InvalidHuffmanCode("literal/length"));
    }
    Ok((
        Huffman::new(&lengths[..hlit], "literal/length")?,
        Huffman::new(&lengths[hlit..], "distance")?,
    ))
}

fn inflate_block(
    reader: &mut BitReader<'_>,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    member_start: usize,
    limit: usize,
) -> Result<(), GzipError> {
    loop {
        let symbol = lit.decode(reader, "literal/length")?;
        match symbol {
            0..=255 => {
                if out.len() >= limit {
                    return Err(GzipError::OutputTooLarge { limit });
                }
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let index = (symbol - 257) as usize;
                let length = LENGTH_BASE[index] + reader.bits(LENGTH_EXTRA[index])? as usize;
                let dist_symbol = dist.decode(reader, "distance")?;
                if dist_symbol > 29 {
                    return Err(GzipError::InvalidDistanceSymbol(dist_symbol));
                }
                let distance = DIST_BASE[dist_symbol as usize]
                    + reader.bits(DIST_EXTRA[dist_symbol as usize])? as usize;
                let produced = out.len() - member_start;
                if distance > produced {
                    return Err(GzipError::DistanceTooFar { distance, produced });
                }
                if out.len() + length > limit {
                    return Err(GzipError::OutputTooLarge { limit });
                }
                // Byte-at-a-time so overlapping copies (distance <
                // length, the run-length case) repeat correctly.
                let start = out.len() - distance;
                for i in 0..length {
                    let byte = out[start + i];
                    out.push(byte);
                }
            }
            _ => return Err(GzipError::InvalidLengthSymbol(symbol)),
        }
    }
}

/// Decode one gzip member starting at `start`, appending to `out`.
/// Returns the offset just past the member's trailer.
fn decode_member(
    data: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, GzipError> {
    let member_start = out.len();
    let header = data.get(start..).ok_or(GzipError::Truncated)?;
    if header.len() < 10 {
        return Err(GzipError::Truncated);
    }
    if header[0] != 0x1f || header[1] != 0x8b {
        return Err(GzipError::InvalidMagic);
    }
    if header[2] != 8 {
        return Err(GzipError::UnsupportedMethod(header[2]));
    }
    let flags = header[3];
    if flags & 0xe0 != 0 {
        return Err(GzipError::ReservedFlags(flags));
    }
    // MTIME (4), XFL (1), OS (1) carry no decoding meaning.
    let mut pos = start + 10;
    if flags & 0x04 != 0 {
        // FEXTRA: 2-byte little-endian length, then that many bytes.
        let len_bytes = data.get(pos..pos + 2).ok_or(GzipError::Truncated)?;
        let xlen = usize::from(u16::from_le_bytes([len_bytes[0], len_bytes[1]]));
        pos += 2;
        if data.get(pos..pos + xlen).is_none() {
            return Err(GzipError::Truncated);
        }
        pos += xlen;
    }
    for flag in [0x08u8, 0x10] {
        // FNAME, then FCOMMENT: NUL-terminated strings.
        if flags & flag != 0 {
            let rest = data.get(pos..).ok_or(GzipError::Truncated)?;
            let end = rest.iter().position(|&b| b == 0).ok_or(GzipError::Truncated)?;
            pos += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        // FHCRC: low 16 bits of the CRC-32 of the header so far.
        let crc_bytes = data.get(pos..pos + 2).ok_or(GzipError::Truncated)?;
        let stored = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
        if stored != (crc32(&data[start..pos]) & 0xffff) as u16 {
            return Err(GzipError::HeaderCrcMismatch);
        }
        pos += 2;
    }

    let mut reader = BitReader::new(data, pos);
    loop {
        let is_final = reader.bits(1)? == 1;
        match reader.bits(2)? {
            0 => {
                let at = reader.align_to_byte();
                let fields = data.get(at..at + 4).ok_or(GzipError::Truncated)?;
                let len = u16::from_le_bytes([fields[0], fields[1]]);
                let nlen = u16::from_le_bytes([fields[2], fields[3]]);
                if len != !nlen {
                    return Err(GzipError::InvalidStoredLength);
                }
                let bytes = data
                    .get(at + 4..at + 4 + usize::from(len))
                    .ok_or(GzipError::Truncated)?;
                if out.len() + bytes.len() > limit {
                    return Err(GzipError::OutputTooLarge { limit });
                }
                out.extend_from_slice(bytes);
                reader.pos = at + 4 + usize::from(len);
            }
            1 => {
                let (lit, dist) = fixed_tables()?;
                inflate_block(&mut reader, &lit, &dist, out, member_start, limit)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &lit, &dist, out, member_start, limit)?;
            }
            other => return Err(GzipError::InvalidBlockType(other)),
        }
        if is_final {
            break;
        }
    }

    let trailer_at = reader.align_to_byte();
    let trailer = data.get(trailer_at..trailer_at + 8).ok_or(GzipError::Truncated)?;
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let produced = &out[member_start..];
    let actual_crc = crc32(produced);
    if actual_crc != expected_crc {
        return Err(GzipError::CrcMismatch { expected: expected_crc, actual: actual_crc });
    }
    let actual_size = (produced.len() as u64 & 0xffff_ffff) as u32;
    if actual_size != expected_size {
        return Err(GzipError::SizeMismatch { expected: expected_size, actual: actual_size });
    }
    Ok(trailer_at + 8)
}

/// Decompress a complete gzip stream (one or more members), refusing
/// output beyond `limit` bytes.
pub fn decompress_gzip_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, GzipError> {
    if data.is_empty() {
        return Err(GzipError::Truncated);
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data.len() - pos < 10 {
            // Too short for another member header: garbage, unless it
            // is the very first member, which is simply truncated.
            return Err(if pos == 0 {
                GzipError::Truncated
            } else {
                GzipError::TrailingData
            });
        }
        pos = decode_member(data, pos, &mut out, limit)?;
    }
    Ok(out)
}

/// Decompress a complete gzip stream with the [`MAX_GZIP_OUTPUT`] cap.
pub fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>, GzipError> {
    decompress_gzip_with_limit(data, MAX_GZIP_OUTPUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors produced with Python's gzip module (zlib), mtime=0.
    const HELLO: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 200, 64, 144, 58, 10, 105,
        169, 69, 69, 153, 57, 153, 121, 37, 10, 233, 85, 153, 5, 10, 5, 137, 149, 57, 249, 137, 41,
        138, 92, 25, 52, 81, 10, 0, 38, 197, 224, 48, 129, 0, 0, 0,
    ];
    const STORED: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 1, 23, 0, 232, 255, 115, 116, 111, 114, 101, 100, 32,
        98, 108, 111, 99, 107, 32, 100, 97, 116, 97, 32, 49, 50, 51, 52, 53, 221, 185, 219, 155,
        23, 0, 0, 0,
    ];
    const EMPTY: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    // Dynamic-Huffman block: bytes (i*7+3)%256 for i in 0..1000,
    // repeated 40 times (40,000 bytes, distances crossing the window).
    const WINDOW_HEX: &str = "1f8b08000000000002ffedd363db10060085e1eacdb6cdc565db6e2ddbb6dd966dbb966dbb65dbb66dff85be77ff84fb3ae709081d296682e46933e72a58e2af2ab51bb5ecd0bdcfe0511367cc5bba66f3ae03c7cf5dbdf3f8d5c71fc1c3458d933865fa6c798b94ae50bd5ed3369d7bf51f3676caec852bd66ffbfff0a98b37ee3f7bfb2548a88831e2274b93296781e2e52ad76ad8a27db77f078d9c307dee92d59b76ee3f76f6caed472f3f7c0f16364aec447ffc99354fe1527f57abdba475a79efd868e993c6bc1f2755bf71c3a79e1fabda76f3e070e19217abca4a933e6c85fac6ca59a0d9ab7ebfacfc011e3a7fdb778d5c61dfb8e9eb97cebe18bf7df8286891c2b618a745972172a59be6a9dc6ad3af6e83b64f4a499f397adddb2fbe089f3d7ee3e79fd295088f0d1e2264995217bbea2652ad6a8dfac6d97de03868f9b3a67d1ca0ddbf71e397de9e683e7efbe06f0f3ff067e3bf3f3ebdccefcfc3ab7333fbfceedcccfaf733bf3f3ebdccefcfc3ab7333fbfceedcccfaf737e7e9ddb999f5fe776e6e7d7b99df9f9756e677e7e9ddb999f5fe776e6e7d7b99df9f975eee7fc3ab7333fbfceedcccfaf733bf3f3ebdccefcfc3ab7333fbfceedcccfaf733bf3f3ebdccff9756e677e7e9ddb999f5fe776e6e7d7b99df9f9756e677e7e9ddb999f5fe776e6e7d7b99ff3ebdccefcfc3ab7333fbfceedcccfaf733bf3f3ebdccefcfc3ab7333fffaffb7f022d87eb86409c0000";

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn decodes_fixed_stored_and_empty_members() {
        assert_eq!(
            decompress_gzip(HELLO).unwrap(),
            b"hello hello hello, ferrilint gzip payload!\n".repeat(3)
        );
        assert_eq!(decompress_gzip(STORED).unwrap(), b"stored block data 12345");
        assert_eq!(decompress_gzip(EMPTY).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn decodes_dynamic_huffman_across_window() {
        let expected: Vec<u8> = (0..1000u32)
            .map(|i| ((i * 7 + 3) % 256) as u8)
            .collect::<Vec<_>>()
            .repeat(40);
        assert_eq!(decompress_gzip(&from_hex(WINDOW_HEX)).unwrap(), expected);
    }

    #[test]
    fn decodes_multi_member_and_optional_header_fields() {
        let mut both = HELLO.to_vec();
        both.extend_from_slice(STORED);
        let mut expected = b"hello hello hello, ferrilint gzip payload!\n".repeat(3);
        expected.extend_from_slice(b"stored block data 12345");
        assert_eq!(decompress_gzip(&both).unwrap(), expected);

        // Same DEFLATE body, header carrying FEXTRA+FNAME+FCOMMENT+FHCRC.
        let mut member = HELLO[..10].to_vec();
        member[3] = 0x04 | 0x08 | 0x10 | 0x02;
        member.extend_from_slice(&3u16.to_le_bytes());
        member.extend_from_slice(b"abc");
        member.extend_from_slice(b"payload.cpio\0");
        member.extend_from_slice(b"a comment\0");
        let header_crc = (crc32(&member) & 0xffff) as u16;
        member.extend_from_slice(&header_crc.to_le_bytes());
        member.extend_from_slice(&HELLO[10..]);
        assert_eq!(
            decompress_gzip(&member).unwrap(),
            b"hello hello hello, ferrilint gzip payload!\n".repeat(3)
        );
        // A wrong header CRC is rejected, not ignored.
        let mut bad = member.clone();
        bad[10 + 2 + 3 + 13 + 10] ^= 0xff;
        assert_eq!(decompress_gzip(&bad), Err(GzipError::HeaderCrcMismatch));
    }

    #[test]
    fn rejects_corrupt_and_truncated_streams() {
        assert_eq!(decompress_gzip(&[]), Err(GzipError::Truncated));
        assert_eq!(decompress_gzip(&HELLO[..20]), Err(GzipError::Truncated));
        let mut bad_magic = HELLO.to_vec();
        bad_magic[0] = 0;
        assert_eq!(decompress_gzip(&bad_magic), Err(GzipError::InvalidMagic));
        let mut bad_method = HELLO.to_vec();
        bad_method[2] = 7;
        assert_eq!(decompress_gzip(&bad_method), Err(GzipError::UnsupportedMethod(7)));
        let mut reserved = HELLO.to_vec();
        reserved[3] = 0x80;
        assert_eq!(decompress_gzip(&reserved), Err(GzipError::ReservedFlags(0x80)));
        let mut bad_crc = HELLO.to_vec();
        let at = bad_crc.len() - 8;
        bad_crc[at] ^= 0xff;
        assert!(matches!(decompress_gzip(&bad_crc), Err(GzipError::CrcMismatch { .. })));
        let mut bad_size = HELLO.to_vec();
        let at = bad_size.len() - 4;
        bad_size[at] ^= 0xff;
        assert!(matches!(decompress_gzip(&bad_size), Err(GzipError::SizeMismatch { .. })));
        let mut trailing = HELLO.to_vec();
        trailing.extend_from_slice(b"junk");
        assert_eq!(decompress_gzip(&trailing), Err(GzipError::TrailingData));
        let mut bad_stored = STORED.to_vec();
        bad_stored[13] ^= 0xff; // NLEN no longer complements LEN
        assert_eq!(decompress_gzip(&bad_stored), Err(GzipError::InvalidStoredLength));
    }

    #[test]
    fn output_limit_is_enforced() {
        assert_eq!(
            decompress_gzip_with_limit(HELLO, 10),
            Err(GzipError::OutputTooLarge { limit: 10 })
        );
        assert_eq!(decompress_gzip_with_limit(HELLO, 129).unwrap().len(), 129);
        assert_eq!(
            decompress_gzip_with_limit(STORED, 22),
            Err(GzipError::OutputTooLarge { limit: 22 })
        );
    }
}
