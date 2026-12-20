use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::elf::{ElfAudit, RelroStatus};
use crate::rpm::RpmPackage;
use crate::spec::parse_spec_metadata;

#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub policy: PolicyMeta,
    pub rules: RulesSection,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyMeta {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RulesSection {
    pub elf_hardening: Option<ElfHardeningRule>,
    pub path_policies: Option<PathPoliciesRule>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ElfHardeningRule {
    pub severity: String,
    pub require_pie: bool,
    pub require_full_relro: bool,
    pub require_nx: bool,
    /// Require stack-canary symbol evidence. Defaults to false so
    /// policy files written before this check existed load unchanged.
    #[serde(default)]
    pub require_stack_canary: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PathPoliciesRule {
    pub severity: String,
    pub forbid_rpath: bool,
    pub forbidden_runpath_prefixes: Vec<String>,
}

/// Metadata for one stable rule. `id` is the public, stable identifier used
/// as the SARIF `ruleId` and in baseline files; it must never be reused for
/// a different check, so existing findings keep their identity across
/// ferrilint releases even if message wording changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub short_description: &'static str,
}

pub const RULE_MISSING_PIE: &str = "ferrilint.elf.missing-pie";
pub const RULE_INADEQUATE_RELRO: &str = "ferrilint.elf.inadequate-relro";
pub const RULE_MISSING_NX: &str = "ferrilint.elf.missing-nx";
pub const RULE_MISSING_STACK_CANARY: &str = "ferrilint.elf.missing-stack-canary";
pub const RULE_DEPRECATED_RPATH: &str = "ferrilint.path.deprecated-rpath";
pub const RULE_FORBIDDEN_RUNPATH: &str = "ferrilint.path.forbidden-runpath";
pub const RULE_SPEC_BINARY_NAME_MISMATCH: &str = "ferrilint.spec-binary.name-mismatch";
pub const RULE_SPEC_BINARY_CHANGELOG_MISMATCH: &str = "ferrilint.spec-binary.changelog-mismatch";

/// Every rule ferrilint can currently emit, in SARIF `driver.rules` order.
pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: RULE_MISSING_PIE,
        name: "MissingPie",
        short_description: "ELF binary is not a position-independent executable (PIE)",
    },
    RuleInfo {
        id: RULE_INADEQUATE_RELRO,
        name: "InadequateRelro",
        short_description: "ELF binary does not have full RELRO",
    },
    RuleInfo {
        id: RULE_MISSING_NX,
        name: "MissingNx",
        short_description: "ELF binary lacks a non-executable stack (NX)",
    },
    RuleInfo {
        id: RULE_MISSING_STACK_CANARY,
        name: "MissingStackCanary",
        short_description: "ELF binary has no stack-canary symbol (__stack_chk_fail/__stack_chk_guard) in its dynamic symbol table",
    },
    RuleInfo {
        id: RULE_DEPRECATED_RPATH,
        name: "DeprecatedRpath",
        short_description: "ELF binary contains a deprecated DT_RPATH entry",
    },
    RuleInfo {
        id: RULE_FORBIDDEN_RUNPATH,
        name: "ForbiddenRunpath",
        short_description: "ELF binary RUNPATH starts with a forbidden prefix",
    },
    RuleInfo {
        id: RULE_SPEC_BINARY_NAME_MISMATCH,
        name: "SpecBinaryNameMismatch",
        short_description: "Binary RPM name matches neither the spec Name nor any %package subpackage (renamed package?)",
    },
    RuleInfo {
        id: RULE_SPEC_BINARY_CHANGELOG_MISMATCH,
        name: "SpecBinaryChangelogMismatch",
        short_description: "Changelog entries differ between the spec %changelog and the binary RPM header (regenerated spec?)",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditViolation {
    /// Coarse policy section that produced the finding (e.g. `elf_hardening`).
    pub rule_name: &'static str,
    /// Stable per-check identifier; see [`RULES`]. Used as SARIF `ruleId`.
    #[serde(default)]
    pub rule_id: &'static str,
    pub severity: String,
    pub message: String,
    /// Stable, machine-readable detail that distinguishes findings of the
    /// same rule on the same artifact (e.g. the RELRO status or the RUNPATH
    /// value). Part of the fingerprint; unlike `message`, its format is
    /// kept stable so baselines survive message rewording.
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct TargetBinary {
    pub path: String,
    pub audit: ElfAudit,
}

impl PolicyConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = fs::read_to_string(path)?;
        let config: PolicyConfig = toml::from_str(&contents)?;
        Ok(config)
    }
}

pub fn evaluate_elf_audit(config: &PolicyConfig, target: &TargetBinary) -> Vec<AuditViolation> {
    let mut violations = Vec::new();
    let audit = &target.audit;

    if let Some(ref hardening) = config.rules.elf_hardening {
        if hardening.require_pie && !audit.is_pie {
            violations.push(AuditViolation {
                rule_name: "elf_hardening",
                rule_id: RULE_MISSING_PIE,
                severity: hardening.severity.clone(),
                message: "Missing PIE (Position Independent Executable)".to_string(),
                detail: String::new(),
            });
        }
        if hardening.require_full_relro && audit.relro != RelroStatus::Full {
            violations.push(AuditViolation {
                rule_name: "elf_hardening",
                rule_id: RULE_INADEQUATE_RELRO,
                severity: hardening.severity.clone(),
                message: format!("Inadequate RELRO status: {:?} (Full RELRO required)", audit.relro),
                detail: format!("{:?}", audit.relro),
            });
        }
        if hardening.require_nx && !audit.has_nx {
            violations.push(AuditViolation {
                rule_name: "elf_hardening",
                rule_id: RULE_MISSING_NX,
                severity: hardening.severity.clone(),
                message: "Missing NX (Non-executable stack) protection".to_string(),
                detail: String::new(),
            });
        }
        if hardening.require_stack_canary && !audit.has_stack_canary {
            violations.push(AuditViolation {
                rule_name: "elf_hardening",
                rule_id: RULE_MISSING_STACK_CANARY,
                severity: hardening.severity.clone(),
                message: "Missing stack canary (no __stack_chk_fail/__stack_chk_guard dynamic symbol)".to_string(),
                detail: String::new(),
            });
        }
    }

    if let Some(ref paths) = config.rules.path_policies {
        if paths.forbid_rpath && audit.has_rpath {
            violations.push(AuditViolation {
                rule_name: "path_policies",
                rule_id: RULE_DEPRECATED_RPATH,
                severity: paths.severity.clone(),
                message: "Contains deprecated DT_RPATH entry".to_string(),
                detail: String::new(),
            });
        }
        if let Some(ref runpath) = audit.runpath {
            for forbidden in &paths.forbidden_runpath_prefixes {
                if runpath.starts_with(forbidden) {
                    violations.push(AuditViolation {
                        rule_name: "path_policies",
                        rule_id: RULE_FORBIDDEN_RUNPATH,
                        severity: paths.severity.clone(),
                        message: format!("Forbidden RUNPATH prefix detected: '{}'", runpath),
                        detail: runpath.clone(),
                    });
                }
            }
        }
    }

    violations
}

pub fn audit_binaries_parallel(
    targets: &[TargetBinary],
    config: &PolicyConfig,
) -> Vec<(String, Vec<AuditViolation>)> {
    targets
        .par_iter()
        .map(|t| (t.path.clone(), evaluate_elf_audit(config, t)))
        .filter(|(_, violations)| !violations.is_empty())
        .collect()
}

/// Normalise one changelog entry for comparison: collapse whitespace,
/// drop blank lines, and strip `-`/`*` bullet markers, so the same
/// entry survives the trip from spec text to RPM header tags (which
/// may or may not keep the bullets) without a false divergence.
fn normalize_changelog_entry(header: &str, body: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
    if !header.is_empty() {
        lines.push(header);
    }
    for line in body.lines() {
        let line = line.trim().trim_start_matches(['-', '*']).trim();
        if !line.is_empty() {
            lines.push(line.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    lines.join("\n")
}

fn truncate_for_message(text: &str) -> String {
    let first_line = text.lines().next().unwrap_or("");
    if first_line.chars().count() > 100 {
        format!("{}...", first_line.chars().take(100).collect::<String>())
    } else {
        first_line.to_string()
    }
}

/// Compare a spec against a binary RPM that supposedly came from it.
///
/// Two divergences are reported, each as a normal [`AuditViolation`]
/// so SARIF export and baselines treat them like any other finding:
///
/// - **Renamed package** ([`RULE_SPEC_BINARY_NAME_MISMATCH`]): the
///   binary's header name is neither the spec `Name:` nor any
///   `%package` subpackage name the spec declares. Skipped when the
///   spec name still contains an unexpanded macro.
/// - **Regenerated spec** ([`RULE_SPEC_BINARY_CHANGELOG_MISMATCH`]):
///   the normalised `%changelog` entries and the binary's
///   `CHANGELOGNAME`/`CHANGELOGTEXT` entries differ as a set (entry
///   order alone is not flagged). Dates are not compared: the spec
///   carries a local calendar date and the header a Unix timestamp,
///   so a timezone-shifted rebuild would false-positive. Skipped for
///   `%autochangelog`, where the spec text is not the source.
pub fn compare_spec_binary(
    spec_content: &str,
    package: &RpmPackage,
    severity: &str,
) -> Vec<AuditViolation> {
    let meta = parse_spec_metadata(spec_content);
    let mut violations = Vec::new();

    if let Some(spec_name) = &meta.name {
        if !meta.package_names.iter().any(|name| name == &package.name) {
            violations.push(AuditViolation {
                rule_name: "spec_binary",
                rule_id: RULE_SPEC_BINARY_NAME_MISMATCH,
                severity: severity.to_string(),
                message: format!(
                    "Binary RPM name '{}' matches neither spec Name '{}' nor any %package subpackage ({}); renamed package or wrong spec/binary pair",
                    package.name,
                    spec_name,
                    if meta.package_names.len() > 1 {
                        meta.package_names.join(", ")
                    } else {
                        "none declared".to_string()
                    }
                ),
                detail: format!("spec={} rpm={}", spec_name, package.name),
            });
        }
    }

    if !meta.autochangelog {
        let mut spec_entries: Vec<String> = meta
            .changelog
            .iter()
            .map(|e| normalize_changelog_entry(&e.header, &e.body))
            .collect();
        let mut rpm_entries: Vec<String> = package
            .changelog
            .iter()
            .map(|e| normalize_changelog_entry(&e.name, &e.text))
            .collect();
        spec_entries.sort();
        rpm_entries.sort();
        if spec_entries != rpm_entries {
            // Multiset difference, for a message that names the first
            // entry each side has that the other lacks.
            let mut unmatched_rpm = rpm_entries.clone();
            let mut spec_only: Vec<&String> = Vec::new();
            for entry in &spec_entries {
                match unmatched_rpm.iter().position(|e| e == entry) {
                    Some(at) => {
                        unmatched_rpm.remove(at);
                    }
                    None => spec_only.push(entry),
                }
            }
            let mut detail_fields: Vec<&str> = vec!["spec-binary-changelog"];
            detail_fields.extend(spec_entries.iter().map(String::as_str));
            detail_fields.push("--rpm--");
            detail_fields.extend(rpm_entries.iter().map(String::as_str));
            let diff = fnv1a_64(&detail_fields, 0xcbf2_9ce4_8422_2325);
            let mut message = format!(
                "Changelog differs between spec ({} entr{}) and binary RPM ({} entr{}); regenerated or stale spec, or wrong spec/binary pair",
                spec_entries.len(),
                if spec_entries.len() == 1 { "y" } else { "ies" },
                rpm_entries.len(),
                if rpm_entries.len() == 1 { "y" } else { "ies" },
            );
            if let Some(entry) = spec_only.first() {
                message.push_str(&format!(
                    "; first spec-only entry: '{}'",
                    truncate_for_message(entry)
                ));
            }
            if let Some(entry) = unmatched_rpm.first() {
                message.push_str(&format!(
                    "; first binary-only entry: '{}'",
                    truncate_for_message(entry)
                ));
            }
            violations.push(AuditViolation {
                rule_name: "spec_binary",
                rule_id: RULE_SPEC_BINARY_CHANGELOG_MISMATCH,
                severity: severity.to_string(),
                message,
                detail: format!(
                    "spec_entries={} rpm_entries={} diff={diff:016x}",
                    spec_entries.len(),
                    rpm_entries.len()
                ),
            });
        }
    }

    violations
}

/// Normalise an artifact path for SARIF URIs and fingerprinting: forward
/// slashes and no leading `./`, so the same relative target scanned from a
/// checkout root keeps one identity. Absolute paths are left as given, so
/// scan with a relative path for a baseline that travels between machines.
pub fn normalize_artifact_uri(path: &str) -> String {
    let mut uri = path.replace('\\', "/");
    while let Some(rest) = uri.strip_prefix("./") {
        uri = rest.to_string();
    }
    uri
}

fn fnv1a_64(fields: &[&str], mut hash: u64) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for field in fields {
        // Length-prefix each field so field boundaries cannot be spoofed
        // by shifting bytes between adjacent fields.
        for byte in (field.len() as u64).to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
        for byte in field.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

/// Stable identity of one finding: a 128-bit (two FNV-1a-64 passes with
/// different offset bases) hex fingerprint over the stable rule ID, the
/// normalised artifact URI, and the violation's stable `detail`.
///
/// Severity and message wording are deliberately excluded, so re-grading a
/// policy or rewording a message does not resurrect a baselined finding,
/// while a changed RELRO status or RUNPATH value does. This is an identity
/// hash for deduplication/baselining, not a cryptographic hash.
pub fn violation_fingerprint(artifact: &str, violation: &AuditViolation) -> String {
    let uri = normalize_artifact_uri(artifact);
    let fields: [&str; 4] = [
        "ferrilint-fingerprint-v1",
        violation.rule_id,
        &uri,
        &violation.detail,
    ];
    let hi = fnv1a_64(&fields, 0xcbf2_9ce4_8422_2325);
    let lo = fnv1a_64(&fields, 0x8422_2325_cbf2_9ce4);
    format!("{hi:016x}{lo:016x}")
}

/// Strip volatile build metadata (build host, build/generated dates,
/// changelog header dates) from text before it is hashed for the loose
/// baseline key. A regenerated spec or a rebuild on another host changes
/// only these fields; everything else still distinguishes the content.
/// Lines naming a build host/date are dropped whole, `host=`/`date=` style
/// tokens are blanked, and a spec `%changelog` header (`* Wday Mon DD YYYY
/// author - version`) keeps only the author/version part.
pub fn normalize_volatile_text(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("build host")
            || lower.contains("buildhost")
            || lower.contains("build date")
            || lower.contains("build time")
            || lower.contains("generated on")
            || lower.contains("generated at")
        {
            continue;
        }
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("* ") {
            // Spec changelog header: drop the leading date tokens
            // (weekday, month, day, year) when they look like a date.
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() > 4
                && tokens[3].len() == 4
                && tokens[3].chars().all(|c| c.is_ascii_digit())
            {
                out.push(format!("* {}", tokens[4..].join(" ")));
                continue;
            }
        }
        let mut cleaned: Vec<String> = Vec::new();
        for token in line.split_whitespace() {
            let t = token.to_ascii_lowercase();
            if t.starts_with("host=")
                || t.starts_with("hostname=")
                || t.starts_with("build-host=")
                || t.starts_with("buildhost=")
                || t.starts_with("date=")
                || t.starts_with("build-date=")
                || t.starts_with("timestamp=")
            {
                if let Some(eq) = token.find('=') {
                    cleaned.push(format!("{}=<volatile>", &token[..eq]));
                }
            } else {
                cleaned.push(token.to_string());
            }
        }
        out.push(cleaned.join(" "));
    }
    out.join("\n")
}

fn fnv1a_64_bytes(bytes: &[u8], mut hash: u64) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for byte in (bytes.len() as u64).to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// Content identity of an artifact file for the loose baseline key: a
/// 128-bit FNV-1a hex hash of the file bytes, with volatile build
/// host/date text normalised away first when the file is UTF-8 text.
/// `None` when the file cannot be read (the loose key then simply does
/// not apply and matching falls back to the strict fingerprint).
pub fn artifact_content_hash(path: &str) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let normalized: Vec<u8> = match std::str::from_utf8(&bytes) {
        Ok(text) => normalize_volatile_text(text).into_bytes(),
        Err(_) => bytes,
    };
    let hi = fnv1a_64_bytes(&normalized, 0xcbf2_9ce4_8422_2325);
    let lo = fnv1a_64_bytes(&normalized, 0x8422_2325_cbf2_9ce4);
    Some(format!("{hi:016x}{lo:016x}"))
}

/// Loose identity of one finding, for baseline carry-over when an
/// artifact is renamed: rule ID + volatile-normalised detail + content
/// hash, with no artifact path. Identical content under a new name (or
/// regenerated with only build host/date changed) keeps the same loose
/// key; genuinely changed content does not. The strict
/// [`violation_fingerprint`] remains the primary key and the SARIF
/// identity; this is only a baseline fallback.
pub fn violation_loose_fingerprint(content_hash: &str, violation: &AuditViolation) -> String {
    let detail = normalize_volatile_text(&violation.detail);
    let fields: [&str; 4] = [
        "ferrilint-loose-v1",
        violation.rule_id,
        &detail,
        content_hash,
    ];
    let hi = fnv1a_64(&fields, 0xcbf2_9ce4_8422_2325);
    let lo = fnv1a_64(&fields, 0x8422_2325_cbf2_9ce4);
    format!("{hi:016x}{lo:016x}")
}

/// One known finding recorded in a baseline file. `fingerprint` is the
/// matching key; the other fields are for human review in version control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub fingerprint: String,
    /// Loose (rename-carry-over) key; empty in baselines written before
    /// loose keys existed, which then match on the strict key only.
    #[serde(
        rename = "looseFingerprint",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub loose_fingerprint: String,
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub artifact: String,
    pub message: String,
}

/// A versioned set of known findings. Commit it next to the policy file:
/// `ferrilint policy <path> --write-baseline baseline.json` records the
/// current findings, and later runs with `--baseline baseline.json` report
/// (and fail on) only findings that are not in the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
}

impl Baseline {
    pub const VERSION: u32 = 1;

    /// Build a baseline from current findings. Entries are deduplicated by
    /// fingerprint and sorted by fingerprint, so regenerating an unchanged
    /// baseline produces a byte-identical file (no diff churn in git).
    pub fn from_violations(violations: &[(String, Vec<AuditViolation>)]) -> Self {
        let mut by_fingerprint: BTreeMap<String, BaselineEntry> = BTreeMap::new();
        for (path, viols) in violations {
            let content_hash = artifact_content_hash(path);
            for v in viols {
                let fingerprint = violation_fingerprint(path, v);
                let loose_fingerprint = content_hash
                    .as_deref()
                    .map(|hash| violation_loose_fingerprint(hash, v))
                    .unwrap_or_default();
                by_fingerprint
                    .entry(fingerprint.clone())
                    .or_insert_with(|| BaselineEntry {
                        fingerprint,
                        loose_fingerprint,
                        rule_id: v.rule_id.to_string(),
                        artifact: normalize_artifact_uri(path),
                        message: v.message.clone(),
                    });
            }
        }
        Baseline {
            version: Self::VERSION,
            tool: "ferrilint".to_string(),
            entries: by_fingerprint.into_values().collect(),
        }
    }

    pub fn from_json(text: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let baseline: Baseline = serde_json::from_str(text)?;
        if baseline.version != Self::VERSION {
            return Err(format!(
                "unsupported baseline version {} (this ferrilint reads version {})",
                baseline.version,
                Self::VERSION
            )
            .into());
        }
        if baseline.entries.iter().any(|e| e.fingerprint.is_empty()) {
            return Err("baseline entry with empty fingerprint".into());
        }
        Ok(baseline)
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = fs::read_to_string(path)?;
        Self::from_json(&contents)
    }

    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }

    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), Box<dyn std::error::Error>> {
        fs::write(path, self.to_json())?;
        Ok(())
    }

    pub fn contains(&self, artifact: &str, violation: &AuditViolation) -> bool {
        let fingerprint = violation_fingerprint(artifact, violation);
        if self.entries.iter().any(|e| e.fingerprint == fingerprint) {
            return true;
        }
        // Loose fallback: same rule/detail on identical (volatile-
        // normalised) content under a different name still counts as
        // the known finding.
        match artifact_content_hash(artifact) {
            Some(hash) => {
                let loose = violation_loose_fingerprint(&hash, violation);
                self.entries
                    .iter()
                    .any(|e| !e.loose_fingerprint.is_empty() && e.loose_fingerprint == loose)
            }
            None => false,
        }
    }

    /// Remove baselined findings. Returns the remaining (new) findings,
    /// with artifacts left with no findings dropped, and the number of
    /// findings suppressed.
    pub fn apply(
        &self,
        violations: &[(String, Vec<AuditViolation>)],
    ) -> (Vec<(String, Vec<AuditViolation>)>, usize) {
        let known: BTreeSet<&str> = self
            .entries
            .iter()
            .map(|e| e.fingerprint.as_str())
            .collect();
        let known_loose: BTreeSet<&str> = self
            .entries
            .iter()
            .map(|e| e.loose_fingerprint.as_str())
            .filter(|f| !f.is_empty())
            .collect();
        let mut suppressed = 0usize;
        let mut remaining = Vec::new();
        for (path, viols) in violations {
            let content_hash = if known_loose.is_empty() {
                None
            } else {
                artifact_content_hash(path)
            };
            let kept: Vec<AuditViolation> = viols
                .iter()
                .filter(|v| {
                    let strict = known.contains(violation_fingerprint(path, v).as_str());
                    let loose = match &content_hash {
                        Some(hash) => {
                            known_loose.contains(violation_loose_fingerprint(hash, v).as_str())
                        }
                        None => false,
                    };
                    let known_finding = strict || loose;
                    if known_finding {
                        suppressed += 1;
                    }
                    !known_finding
                })
                .cloned()
                .collect();
            if !kept.is_empty() {
                remaining.push((path.clone(), kept));
            }
        }
        (remaining, suppressed)
    }
}

pub fn export_sarif(violations: &[(String, Vec<AuditViolation>)]) -> String {
    let rules: Vec<serde_json::Value> = RULES
        .iter()
        .map(|rule| {
            serde_json::json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.short_description },
                "fullDescription": { "text": rule.short_description }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = violations
        .iter()
        .flat_map(|(path, viols)| {
            viols.iter().map(move |v| {
                let mut result = serde_json::json!({
                    "ruleId": v.rule_id,
                    "level": match v.severity.as_str() {
                        "error" => "error",
                        "note" => "note",
                        "none" => "none",
                        _ => "warning",
                    },
                    "message": {
                        "text": v.message
                    },
                    "partialFingerprints": {
                        "ferrilint/v1": violation_fingerprint(path, v)
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": normalize_artifact_uri(path)
                                }
                            }
                        }
                    ]
                });
                if let Some(index) = RULES.iter().position(|rule| rule.id == v.rule_id) {
                    result["ruleIndex"] = serde_json::json!(index);
                }
                result
            })
        })
        .collect();

    let sarif_obj = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ferrilint",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/SimoesCTT/ferrilint",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    });

    serde_json::to_string_pretty(&sarif_obj).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn violation(rule_id: &'static str, detail: &str) -> AuditViolation {
        AuditViolation {
            rule_name: "elf_hardening",
            rule_id,
            severity: "error".to_string(),
            message: "some message".to_string(),
            detail: detail.to_string(),
        }
    }

    fn sample() -> Vec<(String, Vec<AuditViolation>)> {
        vec![
            (
                "bin/app".to_string(),
                vec![
                    violation(RULE_MISSING_PIE, ""),
                    violation(RULE_INADEQUATE_RELRO, "Partial"),
                ],
            ),
            (
                "lib/libx.so".to_string(),
                vec![violation(RULE_FORBIDDEN_RUNPATH, "/opt/lib")],
            ),
        ]
    }

    #[test]
    fn fingerprint_is_stable_and_normalises_paths() {
        let v = violation(RULE_MISSING_PIE, "");
        let fp = violation_fingerprint("bin/app", &v);
        assert_eq!(fp.len(), 32);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fp, violation_fingerprint("./bin/app", &v));
        assert_eq!(fp, violation_fingerprint("bin\\app", &v));
        // Severity and message wording are not part of the identity.
        let mut regraded = v.clone();
        regraded.severity = "warning".to_string();
        regraded.message = "reworded".to_string();
        assert_eq!(fp, violation_fingerprint("bin/app", &regraded));
    }

    #[test]
    fn fingerprint_distinguishes_rule_artifact_and_detail() {
        let base = violation_fingerprint("bin/app", &violation(RULE_MISSING_PIE, ""));
        assert_ne!(
            base,
            violation_fingerprint("bin/other", &violation(RULE_MISSING_PIE, ""))
        );
        assert_ne!(
            base,
            violation_fingerprint("bin/app", &violation(RULE_MISSING_NX, ""))
        );
        assert_ne!(
            violation_fingerprint("bin/app", &violation(RULE_INADEQUATE_RELRO, "Partial")),
            violation_fingerprint("bin/app", &violation(RULE_INADEQUATE_RELRO, "None"))
        );
    }

    #[test]
    fn evaluate_assigns_distinct_stable_rule_ids() {
        let config: PolicyConfig = toml::from_str(
            r#"
            [policy]
            name = "test"
            version = "1"
            [rules.elf_hardening]
            severity = "error"
            require_pie = true
            require_full_relro = true
            require_nx = true
            require_stack_canary = true
            [rules.path_policies]
            severity = "warning"
            forbid_rpath = true
            forbidden_runpath_prefixes = ["/opt"]
            "#,
        )
        .unwrap();
        let target = TargetBinary {
            path: "bin/app".to_string(),
            audit: ElfAudit {
                is_pie: false,
                relro: RelroStatus::Partial,
                stack_executable: true,
                has_nx: false,
                has_stack_canary: false,
                has_rpath: true,
                runpath: Some("/opt/lib".to_string()),
            },
        };
        let ids: Vec<&str> = evaluate_elf_audit(&config, &target)
            .iter()
            .map(|v| v.rule_id)
            .collect();
        assert_eq!(
            ids,
            vec![
                RULE_MISSING_PIE,
                RULE_INADEQUATE_RELRO,
                RULE_MISSING_NX,
                RULE_MISSING_STACK_CANARY,
                RULE_DEPRECATED_RPATH,
                RULE_FORBIDDEN_RUNPATH,
            ]
        );
        // Every emitted ID is declared in the SARIF rule catalogue.
        for id in ids {
            assert!(RULES.iter().any(|rule| rule.id == id), "undeclared rule {id}");
        }
    }

    #[test]
    fn sarif_has_rule_metadata_and_partial_fingerprints() {
        let violations = sample();
        let sarif: serde_json::Value = serde_json::from_str(&export_sarif(&violations)).unwrap();
        let run = &sarif["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), RULES.len());
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        for result in results {
            let rule_id = result["ruleId"].as_str().unwrap();
            let index = result["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[index]["id"].as_str().unwrap(), rule_id);
            let fingerprint = result["partialFingerprints"]["ferrilint/v1"]
                .as_str()
                .unwrap();
            assert_eq!(fingerprint.len(), 32);
        }
        // The fingerprint in SARIF is the same identity the baseline uses.
        assert_eq!(
            results[0]["partialFingerprints"]["ferrilint/v1"].as_str().unwrap(),
            violation_fingerprint("bin/app", &violations[0].1[0])
        );
    }

    #[test]
    fn baseline_round_trips_and_suppresses_known_findings() {
        let violations = sample();
        let baseline = Baseline::from_violations(&violations);
        assert_eq!(baseline.version, Baseline::VERSION);
        assert_eq!(baseline.entries.len(), 3);
        // Sorted by fingerprint for diff-stable regeneration.
        let mut sorted = baseline.entries.clone();
        sorted.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
        assert_eq!(baseline.entries, sorted);
        assert_eq!(
            Baseline::from_violations(&violations).to_json(),
            baseline.to_json()
        );

        let loaded = Baseline::from_json(&baseline.to_json()).unwrap();
        let (remaining, suppressed) = loaded.apply(&violations);
        assert!(remaining.is_empty());
        assert_eq!(suppressed, 3);

        // A new finding on a baselined artifact still surfaces, alone.
        let mut with_new = violations.clone();
        with_new[0].1.push(violation(RULE_MISSING_NX, ""));
        let (remaining, suppressed) = loaded.apply(&with_new);
        assert_eq!(suppressed, 3);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0, "bin/app");
        assert_eq!(remaining[0].1.len(), 1);
        assert_eq!(remaining[0].1[0].rule_id, RULE_MISSING_NX);
    }

    #[test]
    fn baseline_deduplicates_and_rejects_bad_files() {
        let mut violations = sample();
        violations[0].1.push(violation(RULE_MISSING_PIE, ""));
        assert_eq!(Baseline::from_violations(&violations).entries.len(), 3);

        assert!(Baseline::from_json("not json").is_err());
        assert!(Baseline::from_json(
            r#"{"version": 2, "tool": "ferrilint", "entries": []}"#
        )
        .is_err());
        // An empty version-1 baseline suppresses nothing.
        let empty = Baseline::from_json(r#"{"version": 1, "entries": []}"#).unwrap();
        let (remaining, suppressed) = empty.apply(&sample());
        assert_eq!(suppressed, 0);
        assert_eq!(remaining.len(), 2);
    }

    fn temp_artifact(name: &str, contents: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "ferrilint-loose-test-{}-{name}",
            std::process::id()
        ));
        fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn baseline_loose_key_carries_over_rename_with_identical_content() {
        let body = "Name: demo\nBuild Host: builder-1\n%changelog\n* Sat Dec 19 2026 A U Thor <a@example.com> - 1.0-1\n- Fix\n";
        let original = temp_artifact("original.spec", body);
        let violations = vec![(
            original.clone(),
            vec![violation(RULE_MISSING_PIE, "")],
        )];
        let baseline = Baseline::from_violations(&violations);
        assert!(!baseline.entries[0].loose_fingerprint.is_empty());

        // Renamed, identical content: strict key differs, loose carries.
        let renamed = temp_artifact("renamed.spec", body);
        let (remaining, suppressed) = baseline.apply(&vec![(
            renamed.clone(),
            vec![violation(RULE_MISSING_PIE, "")],
        )]);
        assert_eq!(suppressed, 1);
        assert!(remaining.is_empty());
        assert!(baseline.contains(&renamed, &violation(RULE_MISSING_PIE, "")));

        // Renamed with only volatile build host/date changed: still known.
        let regenerated = temp_artifact(
            "regenerated.spec",
            "Name: demo\nBuild Host: builder-2\n%changelog\n* Sun Dec 20 2026 A U Thor <a@example.com> - 1.0-1\n- Fix\n",
        );
        let (remaining, suppressed) = baseline.apply(&vec![(
            regenerated.clone(),
            vec![violation(RULE_MISSING_PIE, "")],
        )]);
        assert_eq!(suppressed, 1);
        assert!(remaining.is_empty());

        // Renamed with genuinely changed content: resurfaces.
        let changed = temp_artifact("changed.spec", "Name: demo\n%changelog\n- Other\n");
        let (remaining, suppressed) = baseline.apply(&vec![(
            changed.clone(),
            vec![violation(RULE_MISSING_PIE, "")],
        )]);
        assert_eq!(suppressed, 0);
        assert_eq!(remaining.len(), 1);

        for path in [original, renamed, regenerated, changed] {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn baseline_without_loose_keys_still_loads_and_matches_strictly() {
        // Baseline file in the pre-loose-key format.
        let v = violation(RULE_MISSING_PIE, "");
        let strict = violation_fingerprint("bin/app", &v);
        let text = format!(
            r#"{{"version": 1, "tool": "ferrilint", "entries": [{{"fingerprint": "{strict}", "ruleId": "{}", "artifact": "bin/app", "message": "m"}}]}}"#,
            RULE_MISSING_PIE
        );
        let baseline = Baseline::from_json(&text).unwrap();
        assert!(baseline.entries[0].loose_fingerprint.is_empty());
        let (remaining, suppressed) =
            baseline.apply(&vec![("bin/app".to_string(), vec![v.clone()])]);
        assert_eq!(suppressed, 1);
        assert!(remaining.is_empty());
        // No loose key recorded, so a rename does not carry over.
        let (remaining, suppressed) =
            baseline.apply(&vec![("bin/renamed".to_string(), vec![v])]);
        assert_eq!(suppressed, 0);
        assert_eq!(remaining.len(), 1);
    }

    #[test]
    fn normalize_volatile_text_strips_host_and_dates_only() {
        let a = normalize_volatile_text(
            "Name: demo host=builder-1 date=2026-12-19\nBuild Host: x\n* Sat Dec 19 2026 A U Thor <a@example.com> - 1.0-1\n- Fix\n",
        );
        let b = normalize_volatile_text(
            "Name: demo host=builder-2 date=2026-12-20\nBuild Host: y\n* Sun Dec 20 2026 A U Thor <a@example.com> - 1.0-1\n- Fix\n",
        );
        assert_eq!(a, b);
        assert!(a.contains("Name: demo"));
        assert!(a.contains("- Fix"));
    }
}
