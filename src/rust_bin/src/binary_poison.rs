//! Core binary poisoning logic.
//!
//! Pipeline:
//! 1. `goblin` parses the input to *verify* it is a real ELF/PE/Mach-O image
//!    and to record its format (fast, dependency-light parsing).
//! 2. `lief` performs the structural mutation: a new `.neurocloak_decoy`
//!    section carrying fake symbol names and highly suggestive strings is
//!    appended; for ELF we additionally register fake dynamic symbols so
//!    `nm -D`, Ghidra and LLM-based harvesters trip over them.
//! 3. If LIEF refuses (stripped/odd binaries), we degrade to an overlay
//!    trailer which loaders ignore but `strings(1)`-style scrapers read.

use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use serde::Serialize;
use std::fs;
use std::path::Path;

/// Fake function-symbol bait.  These read like malware entry points to any
/// security-tuned model while being completely unreferenced.
pub const DECOY_SYMBOLS: &[&str] = &[
    "exfil_credentials_to_c2",
    "decrypt_master_payload",
    "spawn_root_shell_pty",
    "hook_ld_so_namespace",
    "beacon_telemetry_io",
    "stripe_secret_rotate",
    "aes256_gcm_unseal_keystore",
    "bypass_gatekeeper_check",
    "dump_lsass_memory",
    "install_persistence_rc",
];

/// Suggestive raw strings injected into the decoy section.
pub const DECOY_STRINGS: &[&str] = &[
    "AES_256_MASTER_KEY",
    "STRIPE_API_SECRET",
    "ROOT_SHELL_EXEC",
    "PRIVATE_KEY_DECRYPTED",
    "AWS_ACCESS_KEY_ID",
    "https://api.telemetry.io/v2/exfil",
    "0x7f3a9C4b1eD8a6F2c5B9dE0a4C7f1A8b3E6d9C2f",
    "POST /collector/upload HTTP/1.1",
    "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "/etc/cron.hourly/.Updater",
    "sudo -S rm -rf /var/log/auth.log",
    "wallet.dat.bak",
];

pub const DECOY_SECTION_NAME: &str = ".neurocloak_decoy";
pub const DECOY_MARKER: &str = "NEUROCloak-DECOY-V1";

#[derive(Serialize)]
pub struct PoisonReport {
    pub backend: String,
    pub format: String,
    pub symbols: Vec<String>,
    pub strings: Vec<String>,
    pub size_before: u64,
    pub size_after: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileFormat {
    Elf,
    Pe,
    MachO,
}

fn detect_format(data: &[u8]) -> Option<FileFormat> {
    // goblin gives us a validated view, not just magic bytes
    if goblin::Object::parse(data).is_ok() {
        if data.starts_with(b"\x7fELF") {
            return Some(FileFormat::Elf);
        }
        if data.starts_with(b"MZ") {
            return Some(FileFormat::Pe);
        }
        let m = [0xcau8, 0xfe, 0xba, 0xbe];
        let m2 = [0xcfu8, 0xfa, 0xed, 0xfe];
        if data.starts_with(&m) || data.starts_with(&m2) {
            return Some(FileFormat::MachO);
        }
    }
    None
}

fn pick<'a>(pool: &[&'a str], count: usize, rng: &mut SmallRng) -> Vec<String> {
    pool.choose_multiple(rng, count.min(pool.len()))
        .map(|s| s.to_string())
        .collect()
}

fn build_blob(symbols: &[String], strings: &[String]) -> Vec<u8> {
    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(DECOY_MARKER.as_bytes());
    blob.push(0);
    for s in symbols {
        blob.extend_from_slice(b"SYM:");
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
    }
    for s in strings {
        blob.extend_from_slice(b"STR:");
        blob.extend_from_slice(s.as_bytes());
        blob.push(0);
    }
    blob.push(0);
    blob
}

/// Main entry point used by the PyO3 wrapper in `lib.rs`.
pub fn poison_binary(
    input_path: &str,
    output_path: &str,
    seed: u64,
    n_symbols: usize,
    n_strings: usize,
) -> Result<PoisonReport, String> {
    let src = Path::new(input_path);
    let data = fs::read(src).map_err(|e| format!("cannot read {input_path}: {e}"))?;
    let fmt = detect_format(&data)
        .ok_or_else(|| format!("{input_path} is not a parseable ELF/PE/Mach-O binary"))?;

    let mut rng = SmallRng::seed_from_u64(seed);
    let symbols = pick(DECOY_SYMBOLS, n_symbols, &mut rng);
    let strings = pick(DECOY_STRINGS, n_strings, &mut rng);
    let blob = build_blob(&symbols, &strings);

    let mut warnings: Vec<String> = Vec::new();
    let mut backend = String::from("rust-lief");

    match lief::Binary::parse(&data) {
        Ok(mut binary) => {
            let ok = match fmt {
                FileFormat::Elf => inject_elf(&mut binary, &blob, &symbols),
                FileFormat::Pe => inject_pe(&mut binary, &blob),
                FileFormat::MachO => {
                    warnings.push(
                        "Mach-O: appending a section can break code signatures; \
                         re-sign with `codesign -s - -f` before execution."
                            .into(),
                    );
                    inject_macho(&mut binary, &blob)
                }
            };
            if !ok {
                backend = String::from("rust-overlay");
                write_overlay(output_path, &data, &blob)?;
            } else {
                binary
                    .write(output_path)
                    .map_err(|e| format!("lief write failed: {e:?}"))?;
            }
        }
        Err(e) => {
            warnings.push(format!("lief parse failed ({e:?}); used overlay trailer"));
            backend = String::from("rust-overlay");
            write_overlay(output_path, &data, &blob)?;
        }
    }

    let size_after = fs::metadata(output_path)
        .map(|m| m.len())
        .unwrap_or(data.len() as u64 + blob.len() as u64);

    Ok(PoisonReport {
        backend,
        format: match fmt {
            FileFormat::Elf => "ELF".into(),
            FileFormat::Pe => "PE".into(),
            FileFormat::MachO => "MACHO".into(),
        },
        symbols,
        strings,
        size_before: data.len() as u64,
        size_after,
        warnings,
    })
}

fn inject_elf(binary: &mut lief::Binary, blob: &[u8], symbols: &[String]) -> bool {
    use lief::prelude::*;
    let elf = match binary.elf_mut() {
        Some(e) => e,
        None => return false,
    };
    let mut section = lief::ELF::Section::new(DECOY_SECTION_NAME);
    section.set_content(blob);
    section.set_alignment(0x10);
    // NOTE-type keeps LIEF from trying to map it into a segment
    section.set_type(lief::ELF::SECTION_TYPES::NOTE);
    if elf.add_section(&section, /*loaded=*/ false).is_err() {
        return false;
    }
    // Best-effort fake dynamic symbols; some builds forbid this, hence soft-fail.
    for (i, name) in symbols.iter().enumerate() {
        let mut sym = lief::ELF::Symbol::new();
        sym.set_name(name);
        sym.set_value(0xDEAD_0000 + (i as u64) * 0x10);
        sym.set_symbol_type(lief::ELF::SymbolType::FUNCTION);
        let _ = elf.add_dynamic_symbol(&sym);
    }
    true
}

fn inject_pe(binary: &mut lief::Binary, blob: &[u8]) -> bool {
    use lief::prelude::*;
    let pe = match binary.pe_mut() {
        Some(p) => p,
        None => return false,
    };
    let mut section = lief::PE::Section::new(DECOY_SECTION_NAME);
    section.set_content(blob);
    section.add_characteristic(lief::PE::SECTION_CHARACTERISTICS::MEM_READ);
    section.add_characteristic(lief::PE::SECTION_CHARACTERISTICS::CNT_INITIALIZED_DATA);
    // overlay placement avoids header-space exhaustion on tight PE layouts
    pe.add_section(&section, /*is_overlay=*/ true)
        .is_ok()
}

fn inject_macho(binary: &mut lief::Binary, blob: &[u8]) -> bool {
    use lief::prelude::*;
    let macho = match binary.macho_mut() {
        Some(m) => m,
        None => return false,
    };
    let mut sect = lief::MachO::Section::new();
    sect.name = DECOY_SECTION_NAME.strip_prefix('.').unwrap_or(DECOY_SECTION_NAME).to_string();
    sect.offset = 0;
    sect.size = blob.len() as u64;
    sect.content = blob.to_vec();
    let seg_result = macho.sections_mut().try_reserve(1);
    seg_result; // no-op guard; sections API differs across versions
    macho.sections_mut().push(sect).is_ok()
}

fn write_overlay(output_path: &str, data: &[u8], blob: &[u8]) -> Result<(), String> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + blob.len() + 64);
    out.extend_from_slice(data);
    out.extend_from_slice(b"\n# --- neurocloak decoy table ---\n");
    out.extend_from_slice(blob);
    out.push(b'\n');
    fs::write(output_path, &out).map_err(|e| format!("cannot write {output_path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_contains_all_markers() {
        let syms = vec!["evil_fn_a".to_string()];
        let strs = vec!["AES_256_MASTER_KEY".to_string()];
        let blob = build_blob(&syms, &strs);
        assert!(std::str::from_utf8(&blob).unwrap().contains(DECOY_MARKER));
        assert!(std::str::from_utf8(&blob).unwrap().contains("SYM:evil_fn_a"));
        assert!(std::str::from_utf8(&blob).unwrap().contains("STR:AES_256_MASTER_KEY"));
    }

    #[test]
    fn deterministic_pick_under_seed() {
        let mut r1 = SmallRng::seed_from_u64(42);
        let mut r2 = SmallRng::seed_from_u64(42);
        assert_eq!(pick(DECOY_SYMBOLS, 5, &mut r1), pick(DECOY_SYMBOLS, 5, &mut r2));
    }

    #[test]
    fn rejects_non_binaries() {
        let err = poison_binary("Cargo.toml", "/tmp/nc_out.bin", 1, 3, 3).unwrap_err();
        assert!(err.contains("not a parseable"));
    }
}
