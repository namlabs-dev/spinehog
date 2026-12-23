//! Embeds the YARA rule set and the translations into the binary in XOR-encoded form.
//! Embedded as plain text, Spinehog's own binary would contain the malware signature
//! strings and be misdetected by itself (and by other AVs).

use std::{env, fs, path::PathBuf};

const KEY: &[u8] = b"spinehog-rules-v1";

fn main() {
    let rules_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("rules");
    println!("cargo:rerun-if-changed={}", rules_dir.display());

    let mut entries: Vec<_> = fs::read_dir(&rules_dir)
        .expect("missing rules/ directory")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "yar").unwrap_or(false))
        .collect();
    entries.sort();

    let mut bundle = String::new();
    for path in &entries {
        println!("cargo:rerun-if-changed={}", path.display());
        bundle.push_str(&format!("// ---- {} ----\n", path.file_name().unwrap().to_string_lossy()));
        bundle.push_str(&fs::read_to_string(path).unwrap());
        bundle.push('\n');
    }

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out.join("rules.bin"), encode(bundle.as_bytes())).unwrap();

    // The translations describe the threats, with the same tell-tale strings.
    let locales = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("locales");
    println!("cargo:rerun-if-changed={}", locales.display());
    for lang in ["en", "vi", "ja"] {
        let path = locales.join(format!("{lang}.json"));
        println!("cargo:rerun-if-changed={}", path.display());
        fs::write(out.join(format!("{lang}.bin")), encode(&fs::read(&path).unwrap())).unwrap();
    }
}

/// Decoded by `src/embedded.rs`, which holds the same key.
fn encode(data: &[u8]) -> Vec<u8> {
    data.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()]).collect()
}
