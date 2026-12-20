#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelroStatus {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfAudit {
    pub is_pie: bool,
    pub relro: RelroStatus,
    pub stack_executable: bool,
    pub has_nx: bool,
    /// A stack-canary symbol (`__stack_chk_fail` or `__stack_chk_guard`)
    /// is present in the dynamic symbol table. This is evidence the
    /// binary was built with `-fstack-protector` (or similar); a fully
    /// static/stripped binary with no dynamic symbols reports `false`
    /// because there is no symbol evidence either way.
    pub has_stack_canary: bool,
    pub has_rpath: bool,
    pub runpath: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    InvalidMagic,
    UnsupportedClass,
    TruncatedHeader,
    TruncatedProgramHeaders,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_RPATH: i64 = 15;
const DT_BIND_NOW: i64 = 24;
const DT_RUNPATH: i64 = 29;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DT_GNU_HASH: i64 = 0x6fff_fef5;

const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

/// Symbols a stack-protector build references. `__stack_chk_fail` is the
/// failure handler called when a canary mismatch is detected;
/// `__stack_chk_guard` is the guard value itself (seen in some static
/// and freestanding linkages).
const CANARY_SYMBOLS: [&str; 2] = ["__stack_chk_fail", "__stack_chk_guard"];

fn read_cstr(buf: &[u8], start: usize) -> Option<String> {
    if start >= buf.len() {
        return None;
    }
    let mut end = start;
    while end < buf.len() && buf[end] != 0 {
        end += 1;
    }
    std::str::from_utf8(&buf[start..end]).ok().map(|s| s.to_string())
}

fn u16_at(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8).map(|b| {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

/// One PT_LOAD segment, for translating the virtual addresses stored in
/// DT_STRTAB/DT_SYMTAB/DT_HASH into file offsets. The two are equal in
/// many PIEs but differ in non-PIE executables (vaddr base 0x400000),
/// where treating a vaddr as an offset reads the wrong bytes.
#[derive(Clone, Copy)]
struct LoadSegment {
    offset: usize,
    vaddr: u64,
    filesz: u64,
}

fn vaddr_to_offset(loads: &[LoadSegment], vaddr: u64) -> Option<usize> {
    for seg in loads {
        if vaddr >= seg.vaddr && vaddr < seg.vaddr.saturating_add(seg.filesz) {
            return seg.offset.checked_add((vaddr - seg.vaddr) as usize);
        }
    }
    // No PT_LOAD covers it (some hand-made or packed ELFs). Fall back to
    // the historical assumption vaddr == offset, bounded by the caller.
    usize::try_from(vaddr).ok()
}

/// Number of dynamic symbols, from DT_HASH (`nchain`) when present,
/// otherwise derived from DT_GNU_HASH. `None` when neither table is
/// present or parseable; the caller then bounds the scan by the string
/// table position instead of guessing a count.
fn dynsym_count(buf: &[u8], loads: &[LoadSegment], hash: Option<u64>, gnu_hash: Option<u64>) -> Option<usize> {
    if let Some(hash_vaddr) = hash {
        let off = vaddr_to_offset(loads, hash_vaddr)?;
        // Elf64 hash header: nbucket, nchain; nchain is the symbol count.
        if let Some(nchain) = u32_at(buf, off + 4) {
            return Some(nchain as usize);
        }
    }
    let gnu_off = vaddr_to_offset(loads, gnu_hash?)?;
    let nbuckets = u32_at(buf, gnu_off)? as usize;
    let symoffset = u32_at(buf, gnu_off + 4)? as usize;
    let bloom_size = u32_at(buf, gnu_off + 8)? as usize;
    // Header (16) + bloom filter (8 bytes/entry on ELF64) + buckets.
    let buckets_off = gnu_off.checked_add(16)?.checked_add(bloom_size.checked_mul(8)?)?;
    let chain_off = buckets_off.checked_add(nbuckets.checked_mul(4)?)?;
    let mut highest = 0usize;
    for i in 0..nbuckets {
        let bucket = u32_at(buf, buckets_off + i * 4)? as usize;
        if bucket < symoffset {
            continue;
        }
        // Walk this bucket's chain until the stop bit (LSB) is set.
        let mut index = bucket;
        loop {
            let entry = u32_at(buf, chain_off + (index - symoffset) * 4)?;
            highest = highest.max(index);
            index += 1;
            if entry & 1 != 0 {
                break;
            }
            // A corrupt chain must not walk the whole file.
            if index > bucket + 1_000_000 {
                return None;
            }
        }
    }
    if highest == 0 {
        return Some(symoffset);
    }
    Some(highest + 1)
}

/// Scan the dynamic symbol table for a stack-canary symbol. Every read
/// is bounds-checked; any truncation or inconsistency yields `false`
/// (no canary claimed without symbol evidence).
fn detect_stack_canary(
    buf: &[u8],
    loads: &[LoadSegment],
    symtab: Option<u64>,
    strtab: Option<u64>,
    strsz: Option<u64>,
    syment: u64,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
) -> bool {
    let (Some(symtab_vaddr), Some(strtab_vaddr)) = (symtab, strtab) else {
        return false;
    };
    let (Some(symtab_off), Some(strtab_off)) = (
        vaddr_to_offset(loads, symtab_vaddr),
        vaddr_to_offset(loads, strtab_vaddr),
    ) else {
        return false;
    };
    if symtab_off >= buf.len() || strtab_off >= buf.len() {
        return false;
    }
    let syment = if syment == 0 { 24 } else { syment as usize };
    if syment < 4 {
        return false;
    }
    let count = match dynsym_count(buf, loads, hash, gnu_hash) {
        Some(count) => count,
        // No hash table: in the usual layout .dynsym directly precedes
        // .dynstr, so bound the scan by the string table. Any other
        // layout yields no scan rather than a guessed one.
        None if strtab_off > symtab_off => (strtab_off - symtab_off) / syment,
        None => return false,
    };
    let strtab_end = match strsz {
        Some(size) => strtab_off.saturating_add(size as usize).min(buf.len()),
        None => buf.len(),
    };
    for i in 0..count {
        let Some(entry_off) = symtab_off.checked_add(i.saturating_mul(syment)) else {
            return false;
        };
        // Elf64_Sym starts with st_name (u32 offset into .dynstr).
        let Some(name_off) = u32_at(buf, entry_off) else {
            return false;
        };
        if name_off == 0 {
            continue;
        }
        let Some(name_start) = strtab_off.checked_add(name_off as usize) else {
            continue;
        };
        if name_start >= strtab_end {
            continue;
        }
        if let Some(name) = read_cstr(&buf[..strtab_end], name_start) {
            if CANARY_SYMBOLS.contains(&name.as_str()) {
                return true;
            }
        }
    }
    false
}

pub fn audit_elf(buf: &[u8]) -> Result<ElfAudit, ElfError> {
    if buf.len() < 64 {
        return Err(ElfError::TruncatedHeader);
    }

    if &buf[0..4] != b"\x7fELF" {
        return Err(ElfError::InvalidMagic);
    }

    let class = buf[4];
    if class != 2 {
        return Err(ElfError::UnsupportedClass);
    }

    let e_type = u16::from_le_bytes([buf[16], buf[17]]);
    let is_pie = e_type == 3;

    let e_phoff = u64_at(buf, 32).unwrap_or(0) as usize;
    let e_phentsize = u16_at(buf, 54).unwrap_or(0) as usize;
    let e_phnum = u16_at(buf, 56).unwrap_or(0) as usize;

    let ph_end = e_phoff.saturating_add(e_phnum.saturating_mul(e_phentsize));
    if ph_end > buf.len() {
        return Err(ElfError::TruncatedProgramHeaders);
    }

    let mut has_relro = false;
    let mut has_bind_now = false;
    let mut stack_executable = false;
    let mut has_nx = false;
    let mut has_rpath = false;
    let mut runpath_off: Option<u64> = None;
    let mut loads: Vec<LoadSegment> = Vec::new();
    let mut dyn_entries: Vec<(i64, u64)> = Vec::new();

    for i in 0..e_phnum {
        let entry_off = e_phoff + i * e_phentsize;
        if entry_off + 56 > buf.len() {
            break;
        }

        let p_type = u32_at(buf, entry_off).unwrap_or(0);
        let p_flags = u32_at(buf, entry_off + 4).unwrap_or(0);
        let p_offset = u64_at(buf, entry_off + 8).unwrap_or(0);
        let p_vaddr = u64_at(buf, entry_off + 16).unwrap_or(0);
        let p_filesz = u64_at(buf, entry_off + 32).unwrap_or(0);

        match p_type {
            PT_LOAD => loads.push(LoadSegment {
                offset: p_offset as usize,
                vaddr: p_vaddr,
                filesz: p_filesz,
            }),
            PT_GNU_RELRO => has_relro = true,
            PT_GNU_STACK => {
                has_nx = (p_flags & 1) == 0;
                stack_executable = (p_flags & 1) != 0;
            }
            PT_DYNAMIC => {
                let dyn_start = p_offset as usize;
                let dyn_end = dyn_start.saturating_add(p_filesz as usize);
                if dyn_end <= buf.len() {
                    let mut d_off = dyn_start;
                    while d_off + 16 <= dyn_end {
                        let d_tag = u64_at(buf, d_off).unwrap_or(0) as i64;
                        let d_val = u64_at(buf, d_off + 8).unwrap_or(0);
                        if d_tag == DT_NULL {
                            break;
                        }
                        dyn_entries.push((d_tag, d_val));
                        d_off += 16;
                    }
                }
            }
            _ => {}
        }
    }

    let dyn_get = |tag: i64| {
        dyn_entries
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| *v)
    };

    for (d_tag, d_val) in &dyn_entries {
        match *d_tag {
            DT_BIND_NOW => has_bind_now = true,
            DT_FLAGS if d_val & DF_BIND_NOW != 0 => has_bind_now = true,
            DT_FLAGS_1 if d_val & DF_1_NOW != 0 => has_bind_now = true,
            DT_RPATH => has_rpath = true,
            DT_RUNPATH => runpath_off = Some(*d_val),
            _ => {}
        }
    }

    let runpath = match (dyn_get(DT_STRTAB), runpath_off) {
        (Some(strtab_vaddr), Some(name_off)) => vaddr_to_offset(&loads, strtab_vaddr)
            .and_then(|strtab_off| strtab_off.checked_add(name_off as usize))
            .and_then(|start| read_cstr(buf, start)),
        _ => None,
    };

    let has_stack_canary = detect_stack_canary(
        buf,
        &loads,
        dyn_get(DT_SYMTAB),
        dyn_get(DT_STRTAB),
        dyn_get(DT_STRSZ),
        dyn_get(DT_SYMENT).unwrap_or(24),
        dyn_get(DT_HASH),
        dyn_get(DT_GNU_HASH),
    );

    let relro = match (has_relro, has_bind_now) {
        (true, true) => RelroStatus::Full,
        (true, false) => RelroStatus::Partial,
        (false, _) => RelroStatus::None,
    };

    Ok(ElfAudit {
        is_pie,
        relro,
        stack_executable,
        has_nx,
        has_stack_canary,
        has_rpath,
        runpath,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ELF64 with one PT_LOAD (vaddr `base`, offset 0)
    /// and a PT_DYNAMIC whose symtab/strtab hold `symbols` (index 0 is
    /// the null symbol). `gnu_hash` selects DT_GNU_HASH instead of
    /// DT_HASH for the symbol count.
    fn synthetic_elf(base: u64, symbols: &[&str], gnu_hash: bool) -> Vec<u8> {
        // String table: leading NUL, then each symbol name.
        let mut strtab = vec![0u8];
        let mut name_offsets = vec![0u32];
        for name in symbols {
            name_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        let nsyms = symbols.len() + 1;

        // Layout: ehdr(64) phdrs(2*56) dynamic(6*16) hash symtab strtab
        let phoff = 64usize;
        let dyn_off = phoff + 2 * 56;
        let hash_off = dyn_off + 6 * 16;
        let hash_len = if gnu_hash {
            // header + bloom(1) + buckets(1) + chain(nsyms-1)
            16 + 8 + 4 + (nsyms - 1) * 4
        } else {
            // nbucket, nchain, bucket[1], chain[nsyms]
            8 + 4 + nsyms * 4
        };
        let symtab_off = hash_off + hash_len;
        let strtab_off = symtab_off + nsyms * 24;
        let total = strtab_off + strtab.len();

        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let mut phdr = |buf: &mut [u8], idx: usize, p_type: u32, offset: usize, filesz: usize| {
            let off = phoff + idx * 56;
            buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&5u32.to_le_bytes()); // R+X
            buf[off + 8..off + 16].copy_from_slice(&(offset as u64).to_le_bytes());
            buf[off + 16..off + 24].copy_from_slice(&(base + offset as u64).to_le_bytes());
            buf[off + 32..off + 40].copy_from_slice(&(filesz as u64).to_le_bytes());
        };
        phdr(&mut buf, 0, PT_LOAD, 0, total);
        phdr(&mut buf, 1, PT_DYNAMIC, dyn_off, 6 * 16);

        let hash_tag = if gnu_hash { DT_GNU_HASH } else { DT_HASH };
        let dyn_entries: [(i64, u64); 6] = [
            (DT_STRTAB, base + strtab_off as u64),
            (DT_SYMTAB, base + symtab_off as u64),
            (hash_tag, base + hash_off as u64),
            (DT_STRSZ, strtab.len() as u64),
            (DT_SYMENT, 24),
            (DT_NULL, 0),
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let off = dyn_off + i * 16;
            buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        if gnu_hash {
            // nbuckets=1, symoffset=1, bloom_size=1, bloom_shift=0
            buf[hash_off..hash_off + 4].copy_from_slice(&1u32.to_le_bytes());
            buf[hash_off + 4..hash_off + 8].copy_from_slice(&1u32.to_le_bytes());
            buf[hash_off + 8..hash_off + 12].copy_from_slice(&1u32.to_le_bytes());
            // bloom word left zero; bucket[0] = first symbol index 1
            let bucket_off = hash_off + 16 + 8;
            buf[bucket_off..bucket_off + 4].copy_from_slice(&1u32.to_le_bytes());
            // chain: stop bit set on the last symbol only
            for i in 0..nsyms - 1 {
                let off = bucket_off + 4 + i * 4;
                let stop = if i == nsyms - 2 { 1u32 } else { 0 };
                buf[off..off + 4].copy_from_slice(&stop.to_le_bytes());
            }
        } else {
            buf[hash_off..hash_off + 4].copy_from_slice(&1u32.to_le_bytes()); // nbucket
            buf[hash_off + 4..hash_off + 8]
                .copy_from_slice(&(nsyms as u32).to_le_bytes()); // nchain
        }

        for (i, name_off) in name_offsets.iter().enumerate() {
            let off = symtab_off + i * 24;
            buf[off..off + 4].copy_from_slice(&name_off.to_le_bytes());
        }
        buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
        buf
    }

    #[test]
    fn canary_detected_via_dt_hash() {
        let elf = synthetic_elf(0, &["printf", "__stack_chk_fail"], false);
        assert!(audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn canary_guard_symbol_also_counts() {
        let elf = synthetic_elf(0, &["__stack_chk_guard"], false);
        assert!(audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn no_canary_symbol_reports_false() {
        let elf = synthetic_elf(0, &["printf", "malloc", "__stack_chk"], false);
        assert!(!audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn canary_detected_via_gnu_hash_only() {
        let elf = synthetic_elf(0, &["printf", "read", "__stack_chk_fail"], true);
        assert!(audit_elf(&elf).unwrap().has_stack_canary);
        let elf = synthetic_elf(0, &["printf", "read"], true);
        assert!(!audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn canary_detected_when_vaddr_differs_from_offset() {
        // Non-PIE layout: PT_LOAD vaddr base 0x400000, file offset 0.
        // DT_SYMTAB/DT_STRTAB carry vaddrs, not offsets.
        let elf = synthetic_elf(0x40_0000, &["printf", "__stack_chk_fail"], false);
        assert!(audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn truncated_symtab_claims_no_canary() {
        let mut elf = synthetic_elf(0, &["printf", "__stack_chk_fail"], false);
        // Claim far more symbols than the file holds via DT_HASH nchain;
        // the scan must stop at EOF, not panic or invent a canary past it.
        let hash_off = 64 + 2 * 56 + 6 * 16;
        elf[hash_off + 4..hash_off + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        // Canary symbol is inside the file, so it is still found first.
        assert!(audit_elf(&elf).unwrap().has_stack_canary);

        // Same lie, but no canary in the real symbols: must not read
        // past EOF hunting for one.
        let mut elf = synthetic_elf(0, &["printf", "malloc"], false);
        elf[hash_off + 4..hash_off + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!audit_elf(&elf).unwrap().has_stack_canary);
    }

    #[test]
    fn elf_without_dynamic_symbols_claims_no_canary() {
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[16] = 3;
        let audit = audit_elf(&elf).unwrap();
        assert!(audit.is_pie);
        assert!(!audit.has_stack_canary);
    }
}
