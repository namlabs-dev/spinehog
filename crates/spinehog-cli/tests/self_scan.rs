//! Spinehog must never report its own binary: its rules and texts are full of malware strings.

use spinehog_core::paths::AppPaths;
use spinehog_core::scanner::Engine;
use spinehog_core::Verdict;

#[test]
fn own_binary_is_clean() {
    let data = tempfile::tempdir().unwrap();
    let engine = Engine::load(AppPaths::at(data.path().join("data")).unwrap());
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_spinehog"));
    let report = engine.scan_file(&mut engine.new_scanner(), exe, false).expect("scannable");
    assert_eq!(report.verdict, Verdict::Clean, "{:#?}", report.findings);
    assert!(!report.findings.iter().any(|f| f.engine == "yara"), "{:#?}", report.findings);
}
