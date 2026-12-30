//! Pure-Rust, std-only LZ4 frame format decoding.
//!
//! ferrilint audits RPM payloads, and LZ4 is one of the payload
//! compressors RPM supports (`PayloadCompressor: lz4`, frame format).
//! Decoding it here keeps the tool dependency- and FFI-free: no new
//! crate and no system liblz4. Only decoding is implemented;
//! ferrilint never needs to produce LZ4 data.
//!
//! The decoder is fail-closed: header, block and content checksums
//! (xxHash-32, implemented below) are verified when present, match
//! offsets reaching before the frame (or, for independent blocks,
//! before the block) are rejected, declared block/content sizes are
//! enforced, and total output is capped so a crafted payload cannot
//! expand without bound. Frames carrying a dictionary ID are
//! rejected: ferrilint has no dictionary to decode them with, and
//! guessing would silently produce wrong bytes.

use std::fmt;

/// Hard cap on decompressed output, matching the gzip decoder: a
/// payload expanding past this is treated as hostile or corrupt.
pub const MAX_LZ4_OUTPUT: usize = 256 * 1024 * 1024;

const FRAME_MAGIC: u32 = 0x184D_2204;
const SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lz4Error {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u8),
    ReservedHeaderBits,
    InvalidBlockMaxSize(u8),
    HeaderChecksumMismatch,
    DictionaryNotSupported,
    BlockTooLarge { size: usize, max: usize },
    BlockChecksumMismatch,
    ContentChecksumMismatch,
    ContentSizeMismatch { declared: u64, actual: u64 },
    InvalidOffset { offset: usize, available: usize },
    OutputTooLarge { limit: usize },
    TrailingData,
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lz4Error::Truncated => write!(f, "truncated LZ4 frame"),
            Lz4Error::InvalidMagic => write!(f, "invalid LZ4 frame magic"),
            Lz4Error::UnsupportedVersion(v) => {
                write!(f, "unsupported LZ4 frame version {v} (only 1)")
            }
            Lz4Error::ReservedHeaderBits => {
                write!(f, "LZ4 frame header sets reserved bits")
            }
            Lz4Error::InvalidBlockMaxSize(code) => {
                write!(f, "invalid LZ4 block maximum size code {code}")
            }
            Lz4Error::HeaderChecksumMismatch => {
                write!(f, "LZ4 frame header checksum mismatch")
            }
            Lz4Error::DictionaryNotSupported => {
                write!(f, "LZ4 frame uses a dictionary, which ferrilint cannot decode")
            }
            Lz4Error::BlockTooLarge { size, max } => {
                write!(f, "LZ4 block of {size} bytes exceeds the declared {max}-byte maximum")
            }
            Lz4Error::BlockChecksumMismatch => write!(f, "LZ4 block checksum mismatch"),
            Lz4Error::ContentChecksumMismatch => {
                write!(f, "LZ4 content checksum mismatch")
            }
            Lz4Error::ContentSizeMismatch { declared, actual } => write!(
                f,
                "LZ4 content size mismatch: header declares {declared}, decoded {actual}"
            ),
            Lz4Error::InvalidOffset { offset, available } => write!(
                f,
                "LZ4 match offset {offset} reaches before the {available} bytes available"
            ),
            Lz4Error::OutputTooLarge { limit } => {
                write!(f, "LZ4 output exceeds the {limit}-byte limit")
            }
            Lz4Error::TrailingData => write!(f, "trailing data after final LZ4 frame"),
        }
    }
}

impl std::error::Error for Lz4Error {}

/// xxHash-32 with seed 0, as used by every LZ4 frame checksum.
fn xxh32(data: &[u8]) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;

    let len = data.len();
    let mut pos = 0usize;
    let mut hash: u32;
    if len >= 16 {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u32;
        let mut v4 = 0u32.wrapping_sub(P1);
        while pos + 16 <= len {
            for v in [&mut v1, &mut v2, &mut v3, &mut v4] {
                let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                *v = v
                    .wrapping_add(lane.wrapping_mul(P2))
                    .rotate_left(13)
                    .wrapping_mul(P1);
                pos += 4;
            }
        }
        hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
    } else {
        hash = P5;
    }
    hash = hash.wrapping_add(len as u32);
    while pos + 4 <= len {
        let lane = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
        hash = hash
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        pos += 4;
    }
    while pos < len {
        hash = hash
            .wrapping_add((data[pos] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        pos += 1;
    }
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(P2);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(P3);
    hash ^= hash >> 16;
    hash
}

fn read_u32(data: &[u8], pos: usize) -> Result<u32, Lz4Error> {
    let bytes = data.get(pos..pos + 4).ok_or(Lz4Error::Truncated)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// Decode one LZ4 block (the raw sequence format) appending to `out`.
/// `history_floor` is the index in `out` before which match offsets
/// may not reach: the frame start for linked blocks, the block start
/// for independent ones. `block_max` caps this block's output.
fn decode_block(
    block: &[u8],
    out: &mut Vec<u8>,
    history_floor: usize,
    block_max: usize,
    limit: usize,
) -> Result<(), Lz4Error> {
    let block_start = out.len();
    let mut pos = 0usize;
    while pos < block.len() {
        let token = block[pos];
        pos += 1;

        // Literal run.
        let mut literal_len = (token >> 4) as usize;
        if literal_len == 15 {
            loop {
                let extra = *block.get(pos).ok_or(Lz4Error::Truncated)?;
                pos += 1;
                literal_len += extra as usize;
                if extra != 255 {
                    break;
                }
            }
        }
        let literals = block
            .get(pos..pos + literal_len)
            .ok_or(Lz4Error::Truncated)?;
        if out.len() + literal_len > limit {
            return Err(Lz4Error::OutputTooLarge { limit });
        }
        out.extend_from_slice(literals);
        pos += literal_len;
        if out.len() - block_start > block_max {
            return Err(Lz4Error::BlockTooLarge {
                size: out.len() - block_start,
                max: block_max,
            });
        }
        if pos == block.len() {
            // Last sequence of the block: literals only, no match.
            break;
        }

        // Match copy.
        let offset_bytes = block.get(pos..pos + 2).ok_or(Lz4Error::Truncated)?;
        let offset = u16::from_le_bytes(offset_bytes.try_into().unwrap()) as usize;
        pos += 2;
        let available = out.len() - history_floor;
        if offset == 0 || offset > available {
            return Err(Lz4Error::InvalidOffset { offset, available });
        }
        let mut match_len = (token & 0x0f) as usize + 4;
        if (token & 0x0f) == 15 {
            loop {
                let extra = *block.get(pos).ok_or(Lz4Error::Truncated)?;
                pos += 1;
                match_len += extra as usize;
                if extra != 255 {
                    break;
                }
            }
        }
        if out.len() + match_len > limit {
            return Err(Lz4Error::OutputTooLarge { limit });
        }
        // Byte-by-byte so overlapping matches repeat as specified.
        let mut src = out.len() - offset;
        for _ in 0..match_len {
            let byte = out[src];
            out.push(byte);
            src += 1;
        }
        if out.len() - block_start > block_max {
            return Err(Lz4Error::BlockTooLarge {
                size: out.len() - block_start,
                max: block_max,
            });
        }
    }
    Ok(())
}

/// Decode one frame starting at `start`, appending to `out`.
/// Returns the offset just past the frame.
fn decode_frame(
    data: &[u8],
    start: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, Lz4Error> {
    let frame_start = out.len();
    let mut pos = start + 4; // magic already checked by caller
    let flg = *data.get(pos).ok_or(Lz4Error::Truncated)?;
    let bd = *data.get(pos + 1).ok_or(Lz4Error::Truncated)?;
    let version = flg >> 6;
    if version != 1 {
        return Err(Lz4Error::UnsupportedVersion(version));
    }
    let block_independent = flg & 0x20 != 0;
    let block_checksum = flg & 0x10 != 0;
    let has_content_size = flg & 0x08 != 0;
    let content_checksum = flg & 0x04 != 0;
    let has_dict_id = flg & 0x01 != 0;
    if flg & 0x02 != 0 || bd & 0x8f != 0 {
        return Err(Lz4Error::ReservedHeaderBits);
    }
    let block_max = match (bd >> 4) & 0x07 {
        4 => 64 * 1024,
        5 => 256 * 1024,
        6 => 1024 * 1024,
        7 => 4 * 1024 * 1024,
        code => return Err(Lz4Error::InvalidBlockMaxSize(code)),
    };
    pos += 2;

    let mut declared_size: Option<u64> = None;
    if has_content_size {
        let bytes = data.get(pos..pos + 8).ok_or(Lz4Error::Truncated)?;
        declared_size = Some(u64::from_le_bytes(bytes.try_into().unwrap()));
        pos += 8;
    }
    if has_dict_id {
        // Skip nothing: without the dictionary the blocks cannot be
        // decoded faithfully, so refuse the whole frame.
        return Err(Lz4Error::DictionaryNotSupported);
    }
    let header_checksum = *data.get(pos).ok_or(Lz4Error::Truncated)?;
    if header_checksum != ((xxh32(&data[start + 4..pos]) >> 8) & 0xff) as u8 {
        return Err(Lz4Error::HeaderChecksumMismatch);
    }
    pos += 1;

    if let Some(declared) = declared_size {
        if declared > (limit - frame_start.min(limit)) as u64 {
            return Err(Lz4Error::OutputTooLarge { limit });
        }
    }

    loop {
        let size_field = read_u32(data, pos)?;
        pos += 4;
        if size_field == 0 {
            break; // EndMark
        }
        let uncompressed = size_field & 0x8000_0000 != 0;
        let block_len = (size_field & 0x7fff_ffff) as usize;
        if block_len > block_max {
            return Err(Lz4Error::BlockTooLarge {
                size: block_len,
                max: block_max,
            });
        }
        let block = data.get(pos..pos + block_len).ok_or(Lz4Error::Truncated)?;
        pos += block_len;
        if block_checksum {
            let stored = read_u32(data, pos)?;
            pos += 4;
            if stored != xxh32(block) {
                return Err(Lz4Error::BlockChecksumMismatch);
            }
        }
        if uncompressed {
            if out.len() + block_len > limit {
                return Err(Lz4Error::OutputTooLarge { limit });
            }
            out.extend_from_slice(block);
        } else {
            let history_floor = if block_independent {
                out.len()
            } else {
                frame_start
            };
            decode_block(block, out, history_floor, block_max, limit)?;
        }
    }

    if content_checksum {
        let stored = read_u32(data, pos)?;
        pos += 4;
        if stored != xxh32(&out[frame_start..]) {
            return Err(Lz4Error::ContentChecksumMismatch);
        }
    }
    if let Some(declared) = declared_size {
        let actual = (out.len() - frame_start) as u64;
        if declared != actual {
            return Err(Lz4Error::ContentSizeMismatch { declared, actual });
        }
    }
    Ok(pos)
}

/// Decompress a complete LZ4 stream (one or more frames, skippable
/// frames allowed between them), refusing output over `limit` bytes.
pub fn decompress_lz4_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, Lz4Error> {
    if data.is_empty() {
        return Err(Lz4Error::Truncated);
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_frame = false;
    while pos < data.len() {
        let magic = read_u32(data, pos).map_err(|_| {
            if saw_frame {
                Lz4Error::TrailingData
            } else {
                Lz4Error::Truncated
            }
        })?;
        if magic == FRAME_MAGIC {
            pos = decode_frame(data, pos, &mut out, limit)?;
            saw_frame = true;
        } else if (SKIPPABLE_MAGIC_MIN..=SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let skip = read_u32(data, pos + 4)? as usize;
            pos += 8;
            if pos + skip > data.len() {
                return Err(Lz4Error::Truncated);
            }
            pos += skip;
        } else if saw_frame {
            return Err(Lz4Error::TrailingData);
        } else {
            return Err(Lz4Error::InvalidMagic);
        }
    }
    if !saw_frame {
        // Only skippable frames: no payload at all.
        return Err(Lz4Error::InvalidMagic);
    }
    Ok(out)
}

/// Decompress a complete LZ4 stream with the [`MAX_LZ4_OUTPUT`] cap.
pub fn decompress_lz4(data: &[u8]) -> Result<Vec<u8>, Lz4Error> {
    decompress_lz4_with_limit(data, MAX_LZ4_OUTPUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const GREETING: &[u8] = b"hello hello hello, ferrilint lz4 payload!\n";

    #[test]
    fn xxh32_known_values() {
        assert_eq!(xxh32(b""), 0x02cc_5d05);
        assert_eq!(xxh32(b"abc"), 0x32d1_53ff);
    }

    #[test]
    fn decodes_python_lz4_vectors() {
        // Vectors produced with python-lz4 (liblz4), greeting x3:
        // plain, content checksum, block checksum, no stored size.
        let expected = GREETING.repeat(3);
        for hex in [
            "04224d1868407e0000000000000027330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210a00000000",
            "04224d186c407e0000000000000077330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210a000000003ba74b2f",
            "04224d1878407e00000000000000ab330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210af88dc87600000000",
            "04224d18604082330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210a00000000",
        ] {
            assert_eq!(decompress_lz4(&unhex(hex)).unwrap(), expected, "{hex}");
        }
        // Empty content frame.
        assert_eq!(
            decompress_lz4(&unhex("04224d1860408200000000")).unwrap(),
            Vec::<u8>::new()
        );
    }

    /// Hand-build a frame around raw blocks so tests can reach cases
    /// an encoder would never emit. `flg` low bits are taken as given
    /// (version + independence set by caller); checksums computed.
    fn frame(flg: u8, blocks: &[(bool, &[u8])]) -> Vec<u8> {
        let mut out = FRAME_MAGIC.to_le_bytes().to_vec();
        out.push(flg);
        out.push(0x40); // BD: 64 KiB block max
        let hc = ((xxh32(&out[4..]) >> 8) & 0xff) as u8;
        out.push(hc);
        for (uncompressed, block) in blocks {
            let mut size = block.len() as u32;
            if *uncompressed {
                size |= 0x8000_0000;
            }
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    #[test]
    fn linked_blocks_may_reference_earlier_block_independent_may_not() {
        // Block 1: literals "abcd". Block 2: match offset 4, len 8.
        let b1: &[u8] = &[0x40, b'a', b'b', b'c', b'd'];
        let b2: &[u8] = &[0x04, 4, 0];
        // FLG 0x40: version 1, linked blocks.
        let linked = frame(0x40, &[(false, b1), (false, b2)]);
        assert_eq!(decompress_lz4(&linked).unwrap(), b"abcdabcdabcd");
        // FLG 0x60: version 1, independent blocks — same bytes refuse.
        let independent = frame(0x60, &[(false, b1), (false, b2)]);
        assert_eq!(
            decompress_lz4(&independent),
            Err(Lz4Error::InvalidOffset {
                offset: 4,
                available: 0
            })
        );
    }

    #[test]
    fn uncompressed_blocks_skippable_and_concatenated_frames() {
        let mut stream = Vec::new();
        // Skippable frame carrying junk.
        stream.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        stream.extend_from_slice(&3u32.to_le_bytes());
        stream.extend_from_slice(b"xyz");
        stream.extend_from_slice(&frame(0x60, &[(true, b"raw!")]));
        stream.extend_from_slice(&frame(0x60, &[(true, b"more")]));
        assert_eq!(decompress_lz4(&stream).unwrap(), b"raw!more");
    }

    #[test]
    fn rejects_corrupt_and_hostile_streams() {
        assert_eq!(decompress_lz4(b""), Err(Lz4Error::Truncated));
        assert_eq!(decompress_lz4(b"not lz4 at all"), Err(Lz4Error::InvalidMagic));
        // Only a skippable frame is not a payload.
        let mut skip_only = 0x184D_2A5Fu32.to_le_bytes().to_vec();
        skip_only.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(decompress_lz4(&skip_only), Err(Lz4Error::InvalidMagic));

        let good = frame(0x60, &[(true, b"raw!")]);
        // Header checksum flipped.
        let mut bad = good.clone();
        bad[6] ^= 0xff;
        assert_eq!(decompress_lz4(&bad), Err(Lz4Error::HeaderChecksumMismatch));
        // Truncated inside the block.
        assert_eq!(decompress_lz4(&good[..good.len() - 6]), Err(Lz4Error::Truncated));
        // Trailing junk after a complete frame.
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"junk");
        assert_eq!(decompress_lz4(&trailing), Err(Lz4Error::TrailingData));
        // Dictionary ID flag (FLG 0x61) refused before header checksum.
        let dict = frame(0x61, &[(true, b"raw!")]);
        assert_eq!(decompress_lz4(&dict), Err(Lz4Error::DictionaryNotSupported));
        // Match offset 0 and offset past produced bytes.
        let zero = frame(0x60, &[(false, &[0x00, 0, 0])]);
        assert_eq!(
            decompress_lz4(&zero),
            Err(Lz4Error::InvalidOffset {
                offset: 0,
                available: 0
            })
        );
        // Output cap enforced.
        assert_eq!(
            decompress_lz4_with_limit(&good, 3),
            Err(Lz4Error::OutputTooLarge { limit: 3 })
        );
    }

    #[test]
    fn checksum_and_size_mismatches_are_caught() {
        // Content-checksum vector with the checksum byte flipped.
        let mut bad = unhex("04224d186c407e0000000000000077330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210a000000003ba74b2f");
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert_eq!(decompress_lz4(&bad), Err(Lz4Error::ContentChecksumMismatch));
        // Block-checksum vector with a block byte flipped: the block
        // checksum (over stored bytes) fires before decoding.
        let mut bad = unhex("04224d1878407e00000000000000ab330000006768656c6c6f200600f70a2c2066657272696c696e74206c7a34207061796c6f6164210a24000230000f2a002b506f6164210af88dc87600000000");
        bad[20] ^= 0xff;
        assert_eq!(decompress_lz4(&bad), Err(Lz4Error::BlockChecksumMismatch));
    }
}
