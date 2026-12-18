//! Spec-file auditing and the metadata needed to compare a spec against
//! the binary RPM built (or supposedly built) from it.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecAuditReport {
    pub has_undefine_hardened_build: bool,
    pub uses_hardened_macros: bool,
    pub warnings: Vec<String>,
}

/// One `%changelog` entry: the author/version part of the
/// `* <date> <author> - <version-release>` header line (the date is
/// dropped; see `rules::compare_spec_binary` for why) and the body lines
/// that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecChangelogEntry {
    pub header: String,
    pub body: String,
}

/// Identity metadata extracted from a spec for spec-vs-binary comparison.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpecMetadata {
    /// Literal `Name:` value. `None` when absent or when the value still
    /// contains an unexpanded macro (`%{...}`), in which case no name
    /// comparison is possible and none must be guessed at.
    pub name: Option<String>,
    /// Every binary package name this spec can produce: the main `Name:`
    /// plus each `%package` subpackage (`%package foo` produces
    /// `<name>-foo`; `%package -n foo` produces `foo`). A binary whose
    /// name is in this set is not a rename divergence.
    pub package_names: Vec<String>,
    /// `%changelog` entries in file order (newest first by convention).
    pub changelog: Vec<SpecChangelogEntry>,
    /// True when the changelog is generated (`%autochangelog`), so the
    /// spec text alone cannot be compared against the binary.
    pub autochangelog: bool,
}

/// A value is comparable only when it is a plain literal: macro
/// references would need full expansion with the build environment,
/// and guessing would manufacture false rename findings.
fn literal(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.contains('%') {
        None
    } else {
        Some(value.to_string())
    }
}

/// Split a changelog header line into its author/version part by
/// dropping the leading `*` and the date. Spec dates look like
/// `Tue Dec 16 2025` (weekday, month, day, year); anything that does
/// not match that shape keeps the whole remainder, so an unusual
/// header still compares as itself rather than being mangled.
fn changelog_header(line: &str) -> String {
    let rest = line.trim().trim_start_matches('*').trim();
    let mut parts = rest.splitn(5, char::is_whitespace);
    let fields: Vec<&str> = parts.by_ref().take(4).collect();
    let is_weekday = fields
        .first()
        .is_some_and(|d| ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(d));
    let is_year = fields
        .get(3)
        .is_some_and(|y| y.len() == 4 && y.chars().all(|c| c.is_ascii_digit()));
    if is_weekday && is_year {
        parts.next().unwrap_or("").trim().to_string()
    } else {
        rest.to_string()
    }
}

pub fn parse_spec_metadata(content: &str) -> SpecMetadata {
    let mut meta = SpecMetadata::default();
    let mut subpackages: Vec<String> = Vec::new();
    let mut in_changelog = false;
    let mut current: Option<SpecChangelogEntry> = None;

    for line in content.lines() {
        let trimmed = line.trim();

        if in_changelog {
            if trimmed.starts_with('*') {
                if let Some(entry) = current.take() {
                    meta.changelog.push(entry);
                }
                current = Some(SpecChangelogEntry {
                    header: changelog_header(trimmed),
                    body: String::new(),
                });
                continue;
            }
            if trimmed.starts_with('%') && !trimmed.starts_with("%%") {
                // A new section ends the changelog.
                in_changelog = false;
                if let Some(entry) = current.take() {
                    meta.changelog.push(entry);
                }
                // Fall through so the section line itself is examined.
            } else {
                if trimmed == "%autochangelog" {
                    meta.autochangelog = true;
                }
                if let Some(entry) = current.as_mut() {
                    if !entry.body.is_empty() {
                        entry.body.push('\n');
                    }
                    entry.body.push_str(trimmed);
                }
                continue;
            }
        }

        if trimmed == "%changelog" || trimmed.starts_with("%changelog ") {
            in_changelog = true;
            continue;
        }
        if trimmed == "%autochangelog" {
            meta.autochangelog = true;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("%package") {
            // `%package foo`, `%package -n foo`, or a bare `%package`
            // (the main package again). Options other than `-n` are not
            // expected here; an unrecognised shape is ignored rather
            // than guessed.
            let mut tokens = rest.split_whitespace();
            match (tokens.next(), tokens.next()) {
                (Some("-n"), Some(name)) => {
                    if let Some(name) = literal(name) {
                        subpackages.push(name);
                    }
                }
                (Some(suffix), None) if !suffix.starts_with('-') => {
                    if let Some(suffix) = literal(suffix) {
                        subpackages.push(format!("\u{1}{suffix}"));
                    }
                }
                _ => {}
            }
            continue;
        }
        // `Name:` only counts in the preamble: the first literal one
        // wins, and later `Name:`-like lines (e.g. inside %description
        // prose) must not replace it.
        if meta.name.is_none() {
            if let Some((tag, value)) = trimmed.split_once(':') {
                if tag.trim().eq_ignore_ascii_case("name") {
                    meta.name = literal(value);
                }
            }
        }
    }
    if let Some(entry) = current.take() {
        meta.changelog.push(entry);
    }

    if let Some(name) = &meta.name {
        meta.package_names.push(name.clone());
        for sub in subpackages {
            // Suffix subpackages were stored with a marker because the
            // main name may be declared after the %package line.
            match sub.strip_prefix('\u{1}') {
                Some(suffix) => meta.package_names.push(format!("{name}-{suffix}")),
                None => meta.package_names.push(sub),
            }
        }
    }
    meta
}

pub fn audit_spec(content: &str) -> SpecAuditReport {
    let mut has_undefine_hardened_build = false;
    let mut uses_hardened_macros = false;
    let mut warnings = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with("%undefine") && trimmed.contains("_hardened_build") {
            has_undefine_hardened_build = true;
        }

        if trimmed.contains("%cmake") || trimmed.contains("%configure") || trimmed.contains("%cargo_build") || trimmed.contains("%set_build_flags") {
            uses_hardened_macros = true;
        }
    }

    if has_undefine_hardened_build {
        warnings.push("Security warning: _hardened_build is explicitly undefined in this spec file.".to_string());
    }

    if !uses_hardened_macros {
        warnings.push("Best practice warning: Standard build macro (%cmake, %configure, %cargo_build, %set_build_flags) not detected.".to_string());
    }

    SpecAuditReport {
        has_undefine_hardened_build,
        uses_hardened_macros,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_extracts_name_subpackages_and_changelog() {
        let meta = parse_spec_metadata(
            "Name:           widget\n\
             Version:        1.2.3\n\
             %package devel\n\
             Summary: dev files\n\
             %package -n libwidget\n\
             Summary: library\n\
             %changelog\n\
             * Tue Dec 16 2025 A U Thor <a@example.com> - 1.2.3-1\n\
             - Fix the sprocket\n\
             - Update docs\n\
             * Mon Dec 01 2025 A U Thor <a@example.com> - 1.2.2-1\n\
             - Initial release\n",
        );
        assert_eq!(meta.name.as_deref(), Some("widget"));
        assert_eq!(meta.package_names, ["widget", "widget-devel", "libwidget"]);
        assert_eq!(meta.changelog.len(), 2);
        assert_eq!(meta.changelog[0].header, "A U Thor <a@example.com> - 1.2.3-1");
        assert_eq!(meta.changelog[0].body, "- Fix the sprocket\n- Update docs");
        assert_eq!(meta.changelog[1].header, "A U Thor <a@example.com> - 1.2.2-1");
        assert!(!meta.autochangelog);
    }

    #[test]
    fn metadata_refuses_macro_names_and_detects_autochangelog() {
        let meta = parse_spec_metadata("Name: %{name}\n%changelog\n%autochangelog\n");
        assert_eq!(meta.name, None);
        assert!(meta.package_names.is_empty());
        assert!(meta.autochangelog);
        assert!(meta.changelog.is_empty());
    }
}
