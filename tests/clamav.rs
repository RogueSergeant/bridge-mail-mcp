//! Real ClamAV tests. Run with: cargo test --test clamav -- --include-ignored

use bridge_mail_mcp::safety::{ClamScan, ScanVerdict, Scanner};

/// The EICAR test file: harmless, but every antivirus flags it.
const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn scanner() -> ClamScan {
    ClamScan::locate(None).expect("clamscan not found: brew install clamav")
}

#[test]
#[ignore = "needs ClamAV installed"]
fn eicar_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eicar.com");
    std::fs::write(&path, EICAR).unwrap();
    match scanner().scan(&path).unwrap() {
        ScanVerdict::Infected(sig) => assert!(sig.to_lowercase().contains("eicar"), "{sig}"),
        other => panic!("EICAR not detected: {other:?}"),
    }
}

#[test]
#[ignore = "needs ClamAV installed"]
fn ordinary_file_is_clean() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("note.txt");
    std::fs::write(&path, "just a note").unwrap();
    assert_eq!(scanner().scan(&path).unwrap(), ScanVerdict::Clean);
}
