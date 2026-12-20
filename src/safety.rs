//! Saving attachments safely. Each step can stop the next:
//!   1. write the file to a private temp folder;
//!   2. scan it with ClamAV, deleting it if infected;
//!   3. ask you in a macOS dialog, which Claude can't see or click, unless you already chose
//!      "Save All from Sender" for this verified sender since Claude started;
//!   4. if you click Save, copy it to Downloads, not executable, marked as downloaded.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::message::{AttachmentInfo, strip_deceptive};

pub const MAX_ATTACHMENT_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum ScanVerdict {
    Clean,
    Infected(String),
}

pub trait Scanner: Send + Sync {
    fn scan(&self, path: &Path) -> Result<ScanVerdict, String>;
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision {
    Approved,
    /// Save this, and later attachments from the same verified sender, until Claude restarts.
    ApprovedSender,
    Denied,
    TimedOut,
}

/// What the dialog shows you.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub sender: String,
    pub subject: String,
    pub filename: String,
    pub content_type: String,
    pub size: String,
    pub scan: String,
    /// Set when "Save All from Sender" may be offered: the sender Proton verified.
    pub verified_sender: Option<String>,
}

pub trait Approver: Send + Sync {
    fn ask(&self, req: &ApprovalRequest) -> Result<Decision, String>;
}

pub struct ClamScan {
    pub binary: PathBuf,
}

impl ClamScan {
    /// Checks Homebrew's folders too, because Claude Desktop runs servers with a short PATH.
    pub fn locate(configured: Option<&Path>) -> Option<Self> {
        let candidates = configured
            .map(Path::to_path_buf)
            .into_iter()
            .chain(["/opt/homebrew/bin/clamscan", "/usr/local/bin/clamscan"].map(PathBuf::from))
            .chain(std::env::var_os("PATH").into_iter().flat_map(|p| {
                std::env::split_paths(&p).map(|d| d.join("clamscan")).collect::<Vec<_>>()
            }));
        candidates.into_iter().find(|p| p.is_file()).map(|binary| Self { binary })
    }
}

/// clamscan exit codes: 0 clean, 1 infected, anything else an error.
pub fn interpret_clamscan(code: Option<i32>, stdout: &str, stderr: &str) -> Result<ScanVerdict, String> {
    match code {
        Some(0) => Ok(ScanVerdict::Clean),
        Some(1) => {
            let signature = stdout
                .lines()
                .find_map(|l| l.strip_suffix(" FOUND"))
                .and_then(|l| l.rsplit(": ").next())
                .unwrap_or("unknown signature");
            Ok(ScanVerdict::Infected(signature.to_string()))
        }
        _ => Err(format!("ClamAV could not scan the file: {}", stderr.trim())),
    }
}

impl Scanner for ClamScan {
    fn scan(&self, path: &Path) -> Result<ScanVerdict, String> {
        let out = Command::new(&self.binary)
            .args(["--no-summary", "--infected", "--stdout", "--"])
            .arg(path)
            .output()
            .map_err(|e| format!("could not run {}: {e}", self.binary.display()))?;
        interpret_clamscan(out.status.code(), &String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr))
    }
}

/// Email text is passed as arguments, never inserted into the script, so it can't inject code.
const DIALOG_SCRIPT: &str = r#"on run argv
    set msg to "Claude wants to save an email attachment to your Downloads folder." & return & return & ¬
        "From: " & item 1 of argv & return & ¬
        "Subject: " & item 2 of argv & return & return & ¬
        "File: " & item 3 of argv & return & ¬
        "Type: " & item 4 of argv & return & ¬
        "Size: " & item 5 of argv & return & ¬
        "Virus scan: " & item 6 of argv & return & return & ¬
        "Only save it if you expected this file from this sender."
    set choices to {"Don't Save", "Save"}
    if item 7 of argv is not "" then
        set msg to msg & return & return & "Proton verified this email really came from " & item 7 of argv & ¬
            ". \"Save All from Sender\" also saves their later attachments without asking, until Claude restarts. Each is still virus-scanned."
        set choices to {"Don't Save", "Save", "Save All from Sender"}
    end if
    try
        set r to display dialog msg with title "Bridge Mail MCP" buttons choices ¬
            default button "Don't Save" cancel button "Don't Save" with icon caution giving up after 120
        if gave up of r then return "timeout"
        return button returned of r
    on error number -128
        return "Don't Save"
    end try
end run"#;

pub struct DialogApprover;

/// One line, limited length, so a long subject can't push other details off-screen.
pub fn dialog_field(value: &str, max: usize) -> String {
    let flat: String = strip_deceptive(value, false).chars().take(max).collect();
    if value.chars().count() > max { format!("{flat}…") } else { flat }
}

pub fn dialog_args(req: &ApprovalRequest) -> Vec<String> {
    vec![
        dialog_field(&req.sender, 120),
        dialog_field(&req.subject, 120),
        dialog_field(&req.filename, 120),
        dialog_field(&req.content_type, 80),
        dialog_field(&req.size, 40),
        dialog_field(&req.scan, 120),
        dialog_field(req.verified_sender.as_deref().unwrap_or(""), 120),
    ]
}

pub fn interpret_dialog(stdout: &str) -> Decision {
    match stdout.trim() {
        "Save" => Decision::Approved,
        "Save All from Sender" => Decision::ApprovedSender,
        "timeout" => Decision::TimedOut,
        _ => Decision::Denied,
    }
}

impl Approver for DialogApprover {
    fn ask(&self, req: &ApprovalRequest) -> Result<Decision, String> {
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(DIALOG_SCRIPT)
            .args(dialog_args(req))
            .output()
            .map_err(|e| format!("could not show the approval dialog: {e}"))?;
        if !out.status.success() {
            return Err(format!("the approval dialog failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(interpret_dialog(&String::from_utf8_lossy(&out.stdout)))
    }
}

/// A safe filename: no folders, no leading dot, no disguising characters, sensible length.
pub fn safe_filename(name: &str) -> String {
    let cleaned: String = strip_deceptive(name, false)
        .chars()
        .map(|c| if matches!(c, '/' | '\\' | ':') { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let name = if trimmed.is_empty() { "attachment" } else { trimmed };
    if name.chars().count() <= 150 {
        return name.to_string();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if e.chars().count() <= 10 => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    format!("{}{ext}", stem.chars().take(150 - ext.chars().count()).collect::<String>())
}

/// A path that doesn't exist yet, adding ` (1)`, ` (2)`... if needed.
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .expect("an unused name exists")
}

pub fn human_size(bytes: usize) -> String {
    match bytes {
        b if b >= 1024 * 1024 => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
        b if b >= 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{b} bytes"),
    }
}

fn mark_quarantined(path: &Path) {
    let value = format!("0081;{:x};Bridge Mail MCP;", chrono::Utc::now().timestamp());
    // Best effort: failing only skips macOS's "downloaded file" warning.
    let _ = Command::new("/usr/bin/xattr").args(["-w", "com.apple.quarantine", &value]).arg(path).status();
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// `remember_sender`: you chose "Save All from Sender". `auto`: saved without asking,
    /// because you already chose that for this sender.
    Saved { path: PathBuf, scan: String, remember_sender: bool, auto: bool },
    Denied,
    TimedOut,
    Infected { signature: String },
}

pub struct SaveContext<'a> {
    pub sender: &'a str,
    pub subject: &'a str,
    pub download_dir: &'a Path,
    pub scanner: Option<&'a dyn Scanner>,
    pub allow_unscanned: bool,
    pub approver: &'a dyn Approver,
    /// The sender, if Proton verified it (DMARC).
    pub verified_sender: Option<&'a str>,
    /// You already chose "Save All from Sender" for this verified sender.
    pub sender_approved: bool,
}

pub fn process_attachment(info: &AttachmentInfo, bytes: &[u8], ctx: &SaveContext<'_>) -> Result<Outcome, String> {
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err(format!("attachment is {}, over the {} limit", human_size(bytes.len()), human_size(MAX_ATTACHMENT_BYTES)));
    }
    if ctx.scanner.is_none() && !ctx.allow_unscanned {
        return Err("ClamAV is not installed, so attachments cannot be scanned and will not be saved. \
                    Install it with: brew install clamav (then run `bridge-mail-mcp check` for the remaining steps)."
            .into());
    }

    let name = safe_filename(&info.filename);
    let quarantine = tempfile::Builder::new().prefix("bridge-mail-mcp-").tempdir().map_err(|e| e.to_string())?;
    let staged = quarantine.path().join(&name);
    fs::write(&staged, bytes).map_err(|e| e.to_string())?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;

    let scan = match ctx.scanner {
        Some(s) => match s.scan(&staged)? {
            ScanVerdict::Infected(signature) => return Ok(Outcome::Infected { signature }),
            ScanVerdict::Clean => "ClamAV: no threats found".to_string(),
        },
        None => "NOT SCANNED (ClamAV not installed)".to_string(),
    };

    // Sender-wide approval needs both a verified sender and a real scan.
    let verified = ctx.verified_sender.filter(|_| ctx.scanner.is_some());
    let auto = ctx.sender_approved && verified.is_some();
    let mut remember_sender = false;
    if !auto {
        let request = ApprovalRequest {
            sender: ctx.sender.to_string(),
            subject: ctx.subject.to_string(),
            filename: name.clone(),
            content_type: info.content_type.clone(),
            size: human_size(bytes.len()),
            scan: scan.clone(),
            verified_sender: verified.map(str::to_string),
        };
        match ctx.approver.ask(&request)? {
            Decision::Denied => return Ok(Outcome::Denied),
            Decision::TimedOut => return Ok(Outcome::TimedOut),
            Decision::Approved => {}
            Decision::ApprovedSender => remember_sender = verified.is_some(),
        }
    }

    fs::create_dir_all(ctx.download_dir).map_err(|e| e.to_string())?;
    let dest = unique_path(ctx.download_dir, &name);
    // Copy rather than move: the temp folder may be on another disk.
    fs::copy(&staged, &dest).map_err(|e| e.to_string())?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    mark_quarantined(&dest);
    Ok(Outcome::Saved { path: dest, scan, remember_sender, auto })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FixedScanner(Result<ScanVerdict, String>);
    impl Scanner for FixedScanner {
        fn scan(&self, path: &Path) -> Result<ScanVerdict, String> {
            assert!(path.exists(), "the file is staged before scanning");
            self.0.clone()
        }
    }

    struct RecordingApprover {
        decision: Decision,
        seen: Mutex<Vec<ApprovalRequest>>,
    }
    impl RecordingApprover {
        fn new(decision: Decision) -> Self {
            Self { decision, seen: Mutex::new(vec![]) }
        }
    }
    impl Approver for RecordingApprover {
        fn ask(&self, req: &ApprovalRequest) -> Result<Decision, String> {
            self.seen.lock().unwrap().push(req.clone());
            Ok(self.decision)
        }
    }

    fn info(name: &str) -> AttachmentInfo {
        AttachmentInfo { index: 0, filename: name.into(), content_type: "application/pdf".into(), size: 3 }
    }

    fn ctx<'a>(dir: &'a Path, scanner: Option<&'a dyn Scanner>, approver: &'a dyn Approver) -> SaveContext<'a> {
        SaveContext {
            sender: "Ada <ada@example.com>",
            subject: "Report",
            download_dir: dir,
            scanner,
            allow_unscanned: false,
            approver,
            verified_sender: None,
            sender_approved: false,
        }
    }

    #[test]
    fn clean_and_approved_file_is_saved_non_executable_and_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = FixedScanner(Ok(ScanVerdict::Clean));
        let approver = RecordingApprover::new(Decision::Approved);
        let out = process_attachment(&info("r.pdf"), b"pdf", &ctx(dir.path(), Some(&scanner), &approver)).unwrap();
        let Outcome::Saved { path, scan, remember_sender, auto } = out else { panic!("expected Saved, got {out:?}") };
        assert!(!remember_sender && !auto);
        assert_eq!(path, dir.path().join("r.pdf"));
        assert_eq!(fs::read(&path).unwrap(), b"pdf");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(scan.contains("no threats"));
        let xattr = Command::new("/usr/bin/xattr").args(["-p", "com.apple.quarantine"]).arg(&path).output().unwrap();
        assert!(String::from_utf8_lossy(&xattr.stdout).contains("Bridge Mail MCP"));

        let seen = approver.seen.lock().unwrap();
        assert_eq!(seen[0].sender, "Ada <ada@example.com>");
        assert_eq!(seen[0].filename, "r.pdf");
        assert_eq!(seen[0].size, "3 bytes");
        assert_eq!(seen[0].verified_sender, None, "no sender-wide option for unverified senders");
    }

    #[test]
    fn verified_sender_is_offered_save_all_and_it_is_remembered() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = FixedScanner(Ok(ScanVerdict::Clean));
        let approver = RecordingApprover::new(Decision::ApprovedSender);
        let mut c = ctx(dir.path(), Some(&scanner), &approver);
        c.verified_sender = Some("ada@example.com");
        let out = process_attachment(&info("r.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Saved { remember_sender: true, auto: false, .. }), "{out:?}");
        assert_eq!(approver.seen.lock().unwrap()[0].verified_sender.as_deref(), Some("ada@example.com"));
    }

    #[test]
    fn approved_verified_sender_skips_the_dialog_but_not_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        let approver = RecordingApprover::new(Decision::Denied);
        let clean = FixedScanner(Ok(ScanVerdict::Clean));
        let mut c = ctx(dir.path(), Some(&clean), &approver);
        c.verified_sender = Some("ada@example.com");
        c.sender_approved = true;
        let out = process_attachment(&info("r.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Saved { auto: true, .. }), "{out:?}");
        assert!(approver.seen.lock().unwrap().is_empty());

        let infected = FixedScanner(Ok(ScanVerdict::Infected("Eicar".into())));
        c.scanner = Some(&infected);
        let out = process_attachment(&info("r2.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Infected { .. }));
        assert!(!dir.path().join("r2.pdf").exists());
    }

    #[test]
    fn sender_wide_approval_needs_verification_and_a_scanner() {
        let dir = tempfile::tempdir().unwrap();
        let approver = RecordingApprover::new(Decision::ApprovedSender);
        let scanner = FixedScanner(Ok(ScanVerdict::Clean));

        // Previously approved but this email isn't verified: ask, and don't remember.
        let mut c = ctx(dir.path(), Some(&scanner), &approver);
        c.sender_approved = true;
        let out = process_attachment(&info("a.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Saved { remember_sender: false, auto: false, .. }), "{out:?}");

        // Verified but unscanned: never offered, never automatic.
        let mut c = ctx(dir.path(), None, &approver);
        c.allow_unscanned = true;
        c.verified_sender = Some("ada@example.com");
        c.sender_approved = true;
        let out = process_attachment(&info("b.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Saved { remember_sender: false, auto: false, .. }), "{out:?}");
        let seen = approver.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|r| r.verified_sender.is_none()));
    }

    #[test]
    fn denied_or_timed_out_saves_nothing() {
        for decision in [Decision::Denied, Decision::TimedOut] {
            let dir = tempfile::tempdir().unwrap();
            let scanner = FixedScanner(Ok(ScanVerdict::Clean));
            let approver = RecordingApprover::new(decision);
            let out = process_attachment(&info("r.pdf"), b"pdf", &ctx(dir.path(), Some(&scanner), &approver)).unwrap();
            assert!(matches!(out, Outcome::Denied | Outcome::TimedOut));
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn infected_file_is_never_offered_to_the_person() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = FixedScanner(Ok(ScanVerdict::Infected("Eicar-Signature".into())));
        let approver = RecordingApprover::new(Decision::Approved);
        let out = process_attachment(&info("r.pdf"), b"pdf", &ctx(dir.path(), Some(&scanner), &approver)).unwrap();
        assert_eq!(out, Outcome::Infected { signature: "Eicar-Signature".into() });
        assert!(approver.seen.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn scanner_error_stops_the_save() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = FixedScanner(Err("db missing".into()));
        let approver = RecordingApprover::new(Decision::Approved);
        assert!(process_attachment(&info("r.pdf"), b"pdf", &ctx(dir.path(), Some(&scanner), &approver)).is_err());
        assert!(approver.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn missing_scanner_refuses_unless_explicitly_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let approver = RecordingApprover::new(Decision::Approved);
        let err = process_attachment(&info("r.pdf"), b"pdf", &ctx(dir.path(), None, &approver)).unwrap_err();
        assert!(err.contains("brew install clamav"));

        let mut c = ctx(dir.path(), None, &approver);
        c.allow_unscanned = true;
        let out = process_attachment(&info("r.pdf"), b"pdf", &c).unwrap();
        assert!(matches!(out, Outcome::Saved { .. }));
        assert!(approver.seen.lock().unwrap()[0].scan.contains("NOT SCANNED"));
    }

    #[test]
    fn oversized_attachments_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let approver = RecordingApprover::new(Decision::Approved);
        let big = vec![0u8; MAX_ATTACHMENT_BYTES + 1];
        assert!(process_attachment(&info("big.bin"), &big, &ctx(dir.path(), None, &approver)).is_err());
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("r.pdf"), b"old").unwrap();
        fs::write(dir.path().join("r (1).pdf"), b"old").unwrap();
        assert_eq!(unique_path(dir.path(), "r.pdf"), dir.path().join("r (2).pdf"));
        assert_eq!(unique_path(dir.path(), "README"), dir.path().join("README"));
    }

    #[test]
    fn filenames_cannot_escape_or_hide() {
        assert_eq!(safe_filename("../../.ssh/authorized_keys"), "_.._.ssh_authorized_keys");
        assert_eq!(safe_filename(".bashrc"), "bashrc");
        assert_eq!(safe_filename("a:b\\c"), "a_b_c");
        assert_eq!(safe_filename("   "), "attachment");
        assert_eq!(safe_filename("invoice\u{202E}fdp.exe"), "invoicefdp.exe");
        let long = format!("{}.pdf", "x".repeat(400));
        let s = safe_filename(&long);
        assert_eq!(s.chars().count(), 150);
        assert!(s.ends_with(".pdf"));
    }

    #[test]
    fn clamscan_exit_codes_are_interpreted() {
        assert_eq!(interpret_clamscan(Some(0), "", "").unwrap(), ScanVerdict::Clean);
        assert_eq!(
            interpret_clamscan(Some(1), "/tmp/x/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n", "").unwrap(),
            ScanVerdict::Infected("Win.Test.EICAR_HDB-1".into())
        );
        assert!(interpret_clamscan(Some(2), "", "no database").is_err());
        assert!(interpret_clamscan(None, "", "killed").is_err());
    }

    #[test]
    fn dialog_answers_are_interpreted_conservatively() {
        assert_eq!(interpret_dialog("Save\n"), Decision::Approved);
        assert_eq!(interpret_dialog("timeout"), Decision::TimedOut);
        assert_eq!(interpret_dialog("Save All from Sender\n"), Decision::ApprovedSender);
        for other in ["Don't Save", "", "save", "Save please", "save all from sender"] {
            assert_eq!(interpret_dialog(other), Decision::Denied, "{other:?}");
        }
    }

    #[test]
    fn dialog_fields_are_single_line_and_bounded() {
        let req = ApprovalRequest {
            sender: "Bank\n\nFile: totally-safe.pdf".into(),
            subject: "x".repeat(500),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: "1 KB".into(),
            scan: "clean".into(),
            verified_sender: None,
        };
        let args = dialog_args(&req);
        assert_eq!(args.len(), 7);
        assert_eq!(args[6], "");
        assert!(!args[0].contains('\n'));
        assert_eq!(args[1].chars().count(), 121);
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(human_size(10), "10 bytes");
        assert_eq!(human_size(2048), "2.0 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
    }
}
