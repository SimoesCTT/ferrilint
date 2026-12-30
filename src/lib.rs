mod macro_ctx;
mod cpio;
mod elf;
mod gzip;
mod lz4;
mod rpm;
mod spec;

pub use macro_ctx::{MacroContext, MacroError};
pub use cpio::{CpioReader, CpioEntry, CpioError};
pub use elf::{audit_elf, ElfAudit, ElfError, RelroStatus};
pub use gzip::{decompress_gzip, decompress_gzip_with_limit, GzipError, MAX_GZIP_OUTPUT};
pub use lz4::{decompress_lz4, decompress_lz4_with_limit, Lz4Error, MAX_LZ4_OUTPUT};
pub use rpm::{parse_rpm, PayloadCompression, RpmChangelogEntry, RpmError, RpmPackage};
pub use spec::{audit_spec, parse_spec_metadata, SpecAuditReport, SpecChangelogEntry, SpecMetadata};
pub mod rules;
