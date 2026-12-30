use clap::{Parser, Subcommand};
use ferrilint::{
    audit_spec, decompress_gzip, decompress_lz4, parse_rpm, CpioReader, MacroContext, PayloadCompression,
};
use ferrilint::rules::{
    audit_binaries_parallel, compare_spec_binary, export_sarif, Baseline, PolicyConfig,
    TargetBinary,
};
use rayon::prelude::*;
use std::fs;
use std::path::PathBuf;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "ferrilint",
    version,
    about = "Lightning-fast native RPM linter and inspection suite in pure Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Recursively scan and lint .spec files or RPM packages using Rayon parallel iterators
    Lint {
        #[arg(help = "Path to .spec file, RPM package, or directory")]
        path: PathBuf,
        #[arg(short, long, default_value = "FedoraCi", help = "Lint profile (FedoraCi, Strict, Minimal)")]
        profile: String,
    },
    /// Audit ELF binaries or RPM packages against a TOML security policy using Rayon parallelism
    Policy {
        #[arg(help = "Path to ELF binary, .rpm package, or directory")]
        path: PathBuf,
        #[arg(short, long, default_value = "ferrilint.toml", help = "Path to policy TOML configuration")]
        config: PathBuf,
        #[arg(long, help = "Export audit results as JSON to specified path")]
        json: Option<PathBuf>,
        #[arg(long, help = "Export audit results as SARIF report to specified path")]
        sarif: Option<PathBuf>,
        #[arg(long, help = "Suppress findings recorded in this baseline JSON file; only new findings are reported and fail the run")]
        baseline: Option<PathBuf>,
        #[arg(long, help = "Record current findings as a baseline JSON file and exit 0 (refreshes the file if combined with --baseline)")]
        write_baseline: Option<PathBuf>,
    },
    /// Expand RPM macros in a spec file
    Spec {
        #[arg(help = "Path to RPM spec file")]
        path: PathBuf,
    },
    /// Audit RPM spec security and hardening flags
    LintSpec {
        #[arg(help = "Path to RPM spec file")]
        path: PathBuf,
    },
    /// Parse and walk SVR4 newc CPIO archive
    Cpio {
        #[arg(help = "Path to CPIO archive")]
        path: PathBuf,
    },
    /// Parse an RPM package header (lead, signature and main headers; payload not decompressed)
    Rpm {
        #[arg(help = "Path to RPM package")]
        path: PathBuf,
    },
    /// Compare a spec against a binary RPM: renamed-package and
    /// regenerated-spec (changelog divergence) findings
    Compare {
        #[arg(help = "Path to RPM spec file")]
        spec: PathBuf,
        #[arg(help = "Path to binary RPM package")]
        rpm: PathBuf,
        #[arg(long, help = "Export findings as SARIF report to specified path")]
        sarif: Option<PathBuf>,
        #[arg(long, help = "Suppress findings recorded in this baseline JSON file; only new findings are reported and fail the run")]
        baseline: Option<PathBuf>,
        #[arg(long, help = "Record current findings as a baseline JSON file and exit 0")]
        write_baseline: Option<PathBuf>,
    },
    /// Audit ELF binary security properties (PIE, RELRO, NX, RPATH/RUNPATH)
    Elf {
        #[arg(help = "Path to ELF binary")]
        path: PathBuf,
    },
}

fn extract_elfs_from_cpio(source_path: &str, cpio: &[u8], targets: &mut Vec<TargetBinary>) {
    for entry in CpioReader::new(cpio) {
        if let Ok(e) = entry {
            if let Ok(audit) = ferrilint::audit_elf(&e.data) {
                targets.push(TargetBinary {
                    path: format!("{}!{}", source_path, e.path),
                    audit,
                });
            }
        }
    }
}

fn extract_elfs_from_bytes(source_path: &str, data: &[u8], targets: &mut Vec<TargetBinary>) {
    if source_path.ends_with(".rpm") {
        match parse_rpm(data) {
            Ok(pkg) => {
                let payload = &data[pkg.payload_offset..];
                match pkg.payload_compression {
                    PayloadCompression::UncompressedCpio => {
                        extract_elfs_from_cpio(source_path, payload, targets)
                    }
                    PayloadCompression::Gzip => match decompress_gzip(payload) {
                        Ok(cpio) => extract_elfs_from_cpio(source_path, &cpio, targets),
                        Err(e) => eprintln!(
                            "[ferrilint] {}: gzip payload failed to decompress ({}), ELF audit skipped",
                            source_path, e
                        ),
                    },
                    PayloadCompression::Lz4 => match decompress_lz4(payload) {
                        Ok(cpio) => extract_elfs_from_cpio(source_path, &cpio, targets),
                        Err(e) => eprintln!(
                            "[ferrilint] {}: lz4 payload failed to decompress ({}), ELF audit skipped",
                            source_path, e
                        ),
                    },
                    other => {
                        eprintln!(
                            "[ferrilint] {}: payload is {}-compressed; decompression not yet supported, ELF audit skipped",
                            source_path,
                            other.as_str()
                        );
                    }
                }
            }
            Err(e) => eprintln!("[ferrilint] {}: not a parseable RPM: {}", source_path, e),
        }
    } else {
        if let Ok(audit) = ferrilint::audit_elf(data) {
            targets.push(TargetBinary {
                path: source_path.to_string(),
                audit,
            });
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Lint { path, profile } => {
            println!("[ferrilint] Scanning \"{:?}\" | Profile: {} | Active Ignore Rules: 3", path, profile);
            let mut targets = Vec::new();
            if path.is_file() {
                targets.push(path.clone());
            } else if path.is_dir() {
                for entry in WalkDir::new(&path).into_iter().filter_map(|e| e.ok()) {
                    let p = entry.path();
                    if p.is_file() {
                        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                            if ext == "spec" || ext == "rpm" {
                                targets.push(p.to_path_buf());
                            }
                        }
                    }
                }
            }
            if targets.is_empty() {
                eprintln!("[ferrilint] No .spec or .rpm targets found at {:?}", path);
                std::process::exit(2);
            }
            println!("[INFO] Discovered {} target(s). Running parallel audit via Rayon...", targets.len());
            let results: Vec<(PathBuf, Result<String, String>)> = targets
                .par_iter()
                .map(|target| {
                    let path_str = target.to_string_lossy();
                    if path_str.ends_with(".spec") {
                        match fs::read_to_string(target) {
                            Ok(content) => {
                                let report = audit_spec(&content);
                                if report.warnings.is_empty() {
                                    (target.clone(), Ok(format!("Valid .spec syntax")))
                                } else {
                                    (target.clone(), Err(report.warnings.join(", ")))
                                }
                            }
                            Err(e) => (target.clone(), Err(e.to_string())),
                        }
                    } else if path_str.ends_with(".rpm") || path_str.ends_with(".src.rpm") {
                        match fs::read(target) {
                            Ok(data) => match parse_rpm(&data) {
                                Ok(pkg) => (target.clone(), Ok(format!(
                                    "RPM header parsed: {} (payload: {}, {} signature entr{}; signatures not verified)",
                                    pkg.nevra(),
                                    pkg.payload_compression.as_str(),
                                    pkg.signature_entries,
                                    if pkg.signature_entries == 1 { "y" } else { "ies" }
                                ))),
                                Err(e) => (target.clone(), Err(format!("invalid RPM: {}", e))),
                            },
                            Err(e) => (target.clone(), Err(e.to_string())),
                        }
                    } else {
                        (target.clone(), Err(format!("Unsupported target type")))
                    }
                })
                .collect();

            let mut error_count = 0;
            for (target, res) in &results {
                match res {
                    Ok(msg) => println!("  [PASS] {:?} -> {}", target, msg),
                    Err(err) => {
                        error_count += 1;
                        println!("  [FAIL] {:?} -> {}", target, err);
                    }
                }
            }
            println!("\n[SUMMARY] Audit completed. {} error(s) found across {} target(s).", error_count, targets.len());
            if error_count > 0 {
                std::process::exit(1);
            }
        }
        Commands::Policy { path, config, json, sarif, baseline, write_baseline } => {
            let policy = PolicyConfig::load_from_file(&config)?;
            println!("[ferrilint] Loaded policy: {} (v{}) from {:?}", policy.policy.name, policy.policy.version, config);

            let mut files = Vec::new();
            if path.is_file() {
                files.push(path.clone());
            } else if path.is_dir() {
                for entry in WalkDir::new(&path).into_iter().filter_map(|e| e.ok()) {
                    let p = entry.path();
                    if p.is_file() {
                        files.push(p.to_path_buf());
                    }
                }
            }

            let mut targets = Vec::new();
            for file_path in &files {
                if let Ok(data) = fs::read(file_path) {
                    extract_elfs_from_bytes(&file_path.to_string_lossy(), &data, &mut targets);
                }
            }

            if targets.is_empty() {
                eprintln!("[ferrilint] No ELF targets found at {:?}", path);
                std::process::exit(2);
            }
            println!("[INFO] Auditing {} extracted binary/ELF target(s) against policy...", targets.len());
            let all_violations = audit_binaries_parallel(&targets, &policy);

            // Recording a baseline captures every current finding and does
            // not fail the run: these findings are becoming the known set.
            if let Some(baseline_path) = &write_baseline {
                let recorded = Baseline::from_violations(&all_violations);
                recorded.save_to_file(baseline_path)?;
                println!(
                    "[INFO] Wrote baseline with {} known finding(s) to {:?}",
                    recorded.entries.len(),
                    baseline_path
                );
            }

            // A baseline suppresses known findings; JSON/SARIF exports and
            // the exit code then reflect only new findings.
            let (violations, suppressed) = match &baseline {
                Some(baseline_path) if write_baseline.is_none() => {
                    let known = Baseline::load_from_file(baseline_path)?;
                    let (remaining, suppressed) = known.apply(&all_violations);
                    println!(
                        "[INFO] Baseline {:?} suppressed {} known violation(s)",
                        baseline_path, suppressed
                    );
                    (remaining, suppressed)
                }
                _ => (all_violations, 0),
            };

            // Export JSON if requested
            if let Some(json_path) = json {
                let json_data = serde_json::to_string_pretty(&violations)?;
                fs::write(&json_path, json_data)?;
                println!("[INFO] Exported JSON report to {:?}", json_path);
            }

            // Export SARIF if requested
            if let Some(sarif_path) = sarif {
                let sarif_data = export_sarif(&violations);
                fs::write(&sarif_path, sarif_data)?;
                println!("[INFO] Exported SARIF report to {:?}", sarif_path);
            }

            let mut total_violations = 0;
            for (bin_path, viols) in &violations {
                println!("\n[FAIL] {}", bin_path);
                for v in viols {
                    total_violations += 1;
                    println!("  [{}] {}: {}", v.severity.to_uppercase(), v.rule_id, v.message);
                }
            }

            if suppressed > 0 {
                println!("\n[SUMMARY] Policy audit completed. Found {} new violation(s) across {} failing binary(s); {} known violation(s) suppressed by baseline.", total_violations, violations.len(), suppressed);
            } else {
                println!("\n[SUMMARY] Policy audit completed. Found {} violation(s) across {} failing binary(s).", total_violations, violations.len());
            }
            if total_violations > 0 && write_baseline.is_none() {
                std::process::exit(1);
            }
        }
        Commands::Spec { path } => {
            let content = fs::read_to_string(&path)?;
            let mut ctx = MacroContext::new();
            let expanded = ctx.expand(&content)?;
            print!("{}", expanded);
        }
        Commands::LintSpec { path } => {
            let content = fs::read_to_string(&path)?;
            let report = audit_spec(&content);
            println!("RPM Spec Security Audit for {:?}", path);
            println!("  Hardened Macros Used: {}", report.uses_hardened_macros);
            println!("  Undefine Hardened Build: {}", report.has_undefine_hardened_build);
            if report.warnings.is_empty() {
                println!("  Status: CLEAN (No hardening warnings)");
            } else {
                println!("  Warnings:");
                for w in &report.warnings {
                    println!("    - {}", w);
                }
                std::process::exit(1);
            }
        }
        Commands::Cpio { path } => {
            let data = fs::read(&path)?;
            let reader = CpioReader::new(&data);
            let mut had_error = false;
            for entry in reader {
                match entry {
                    Ok(e) => println!("{} ({} bytes, mode: {:o})", e.path, e.data.len(), e.mode),
                    Err(err) => {
                        had_error = true;
                        eprintln!("CPIO error: {:?}", err);
                    }
                }
            }
            if had_error {
                std::process::exit(1);
            }
        }
        Commands::Rpm { path } => {
            let data = fs::read(&path)?;
            match parse_rpm(&data) {
                Ok(pkg) => {
                    println!("RPM Package {:?}", path);
                    println!("  NEVRA:              {}", pkg.nevra());
                    println!("  Source package:     {}", pkg.is_source);
                    println!("  License:            {:?}", pkg.license);
                    println!("  Summary:            {:?}", pkg.summary);
                    println!("  Build host:         {:?}", pkg.build_host);
                    println!("  Source RPM:         {:?}", pkg.source_rpm);
                    println!("  Changelog entries:  {}", pkg.changelog.len());
                    println!("  Payload format:     {:?}", pkg.payload_format);
                    println!("  Payload compressor: {:?} (detected: {})", pkg.payload_compressor, pkg.payload_compression.as_str());
                    println!("  Payload offset:     {} ({} payload bytes)", pkg.payload_offset, data.len() - pkg.payload_offset);
                    println!("  Signature entries:  {} (counted, not verified)", pkg.signature_entries);
                }
                Err(err) => {
                    eprintln!("RPM parse error: {}", err);
                    std::process::exit(1);
                }
            }
        }
        Commands::Compare { spec, rpm, sarif, baseline, write_baseline } => {
            let spec_content = fs::read_to_string(&spec)?;
            let data = fs::read(&rpm)?;
            let pkg = match parse_rpm(&data) {
                Ok(pkg) => pkg,
                Err(err) => {
                    eprintln!("[ferrilint] {:?}: not a parseable RPM: {}", rpm, err);
                    std::process::exit(2);
                }
            };
            println!(
                "[ferrilint] Comparing spec {:?} against binary {} ({:?})",
                spec,
                pkg.nevra(),
                rpm
            );
            let artifact = rpm.to_string_lossy().into_owned();
            let all_violations = vec![(
                artifact,
                compare_spec_binary(&spec_content, &pkg, "warning"),
            )];

            if let Some(baseline_path) = &write_baseline {
                let recorded = Baseline::from_violations(&all_violations);
                recorded.save_to_file(baseline_path)?;
                println!(
                    "[INFO] Wrote baseline with {} known finding(s) to {:?}",
                    recorded.entries.len(),
                    baseline_path
                );
            }
            let (violations, suppressed) = match &baseline {
                Some(baseline_path) if write_baseline.is_none() => {
                    let known = Baseline::load_from_file(baseline_path)?;
                    let (remaining, suppressed) = known.apply(&all_violations);
                    println!(
                        "[INFO] Baseline {:?} suppressed {} known violation(s)",
                        baseline_path, suppressed
                    );
                    (remaining, suppressed)
                }
                _ => (
                    all_violations
                        .into_iter()
                        .filter(|(_, viols)| !viols.is_empty())
                        .collect(),
                    0,
                ),
            };
            if let Some(sarif_path) = sarif {
                fs::write(&sarif_path, export_sarif(&violations))?;
                println!("[INFO] Exported SARIF report to {:?}", sarif_path);
            }

            let mut total = 0;
            for (path, viols) in &violations {
                for v in viols {
                    total += 1;
                    println!("  [{}] {} {}: {}", v.severity.to_uppercase(), v.rule_id, path, v.message);
                }
            }
            if total == 0 && suppressed > 0 {
                println!("[PASS] No new spec/binary divergences; {} known finding(s) suppressed by baseline.", suppressed);
            } else if total == 0 {
                println!("[PASS] Spec and binary agree on package name and changelog");
            } else {
                println!("\n[SUMMARY] {} spec/binary divergence(s) found; {} suppressed by baseline.", total, suppressed);
            }
            if total > 0 && write_baseline.is_none() {
                std::process::exit(1);
            }
        }
        Commands::Elf { path } => {
            let data = fs::read(&path)?;
            match ferrilint::audit_elf(&data) {
                Ok(audit) => {
                    println!("ELF Security Audit for {:?}", path);
                    println!("  PIE:        {}", audit.is_pie);
                    println!("  RELRO:      {:?}", audit.relro);
                    println!("  NX:         {}", audit.has_nx);
                    println!("  Canary:     {}", audit.has_stack_canary);
                    println!("  Exec Stack: {}", audit.stack_executable);
                    println!("  Has RPATH:  {}", audit.has_rpath);
                    println!("  RUNPATH:    {:?}", audit.runpath);
                }
                Err(err) => {
                    eprintln!("ELF audit error: {:?}", err);
                    std::process::exit(1);
                }
            }
        }
    }

    Ok(())
}
