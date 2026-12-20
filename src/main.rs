use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Result, bail};
use rmcp::ServiceExt;

use bridge_mail_mcp::config::{self, AttachmentConfig, BridgeConfig, Config, MailConfig};
use bridge_mail_mcp::imap::{self, ImapSettings, ImapStore, Security};
use bridge_mail_mcp::policy;
use bridge_mail_mcp::safety::{ClamScan, DialogApprover, Scanner};
use bridge_mail_mcp::server::{ProtonServer, Settings};
use bridge_mail_mcp::message;
use bridge_mail_mcp::store::{MailStore, SearchQuery};

const USAGE: &str = "usage: bridge-mail-mcp [serve|setup|connect-claude|check]
  serve           run the MCP server (Claude Desktop starts this)
  setup           connect to Proton Mail Bridge and save the password in the Keychain
  connect-claude  add this server to Claude Desktop
  check           check the setup, the Bridge connection and ClamAV";

#[tokio::main]
async fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    let result = match cmd.as_str() {
        "serve" => serve().await,
        "setup" => setup().await,
        "connect-claude" => connect_claude(),
        "check" => check().await,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bridge-mail-mcp: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn store_from(config: &Config) -> Result<ImapStore> {
    Ok(ImapStore::new(ImapSettings {
        host: config.bridge.host.clone(),
        port: config.bridge.port,
        security: config.bridge.security,
        username: config.bridge.username.clone(),
        password: config::keychain_get(&config.bridge.username)?,
        cert_sha256: config.bridge.cert_sha256.clone(),
    }))
}

fn scanner_from(config: &Config) -> Option<ClamScan> {
    ClamScan::locate(config.attachments.clamscan_path.as_deref().map(Path::new))
}

async fn serve() -> Result<()> {
    let config = Config::load(&config::config_path())?;
    let store = Arc::new(store_from(&config)?);
    let scanner = scanner_from(&config).map(|s| Arc::new(s) as Arc<dyn Scanner>);
    if scanner.is_none() {
        eprintln!("bridge-mail-mcp: ClamAV not found; attachments cannot be saved until it is installed");
    }
    let settings = Settings {
        from_addresses: config.mail.from_addresses.clone(),
        download_dir: config.download_dir(),
        allow_unscanned: config.attachments.allow_unscanned,
    };
    let server = ProtonServer::new(store.clone(), settings, scanner, Arc::new(DialogApprover));
    server.serve(rmcp::transport::stdio()).await?.waiting().await?;
    store.logout().await;
    Ok(())
}

fn connect_claude() -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let path = bridge_mail_mcp::claude_desktop::config_path();
    bridge_mail_mcp::claude_desktop::register(&path, &exe)?;
    println!("Added \"{}\" to {}.", bridge_mail_mcp::claude_desktop::SERVER_NAME, path.display());
    println!("Restart Claude Desktop to use it.");
    Ok(())
}

fn prompt(question: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) => print!("{question} [{d}]: "),
        None => print!("{question}: "),
    }
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let answer = line.trim().to_string();
    Ok(if answer.is_empty() { default.unwrap_or_default().to_string() } else { answer })
}

async fn setup() -> Result<()> {
    println!("Bridge Mail MCP setup. Open Proton Mail Bridge, choose your account, and use the");
    println!("IMAP details under \"Mailbox details\" / \"Configure email client\".\n");

    let username = prompt("IMAP username (your Proton address)", None)?;
    bridge_mail_mcp::draft::validate_address(&username).map_err(anyhow::Error::msg)?;
    let password = rpassword::prompt_password("IMAP password (the Bridge password, NOT your Proton password): ")?;
    if password.is_empty() {
        bail!("no password entered");
    }
    let port: u16 = prompt("IMAP port", Some("1143"))?.parse()?;
    let security = match prompt("Security, starttls or ssl", Some("starttls"))?.to_lowercase().as_str() {
        "starttls" => Security::Starttls,
        "ssl" => Security::Ssl,
        other => bail!("unknown security mode {other}"),
    };
    let host = "127.0.0.1".to_string();

    println!("\nConnecting to Bridge at {host}:{port}...");
    let fp = imap::probe_fingerprint(&host, port, security).await?;
    println!("Bridge presented a certificate with SHA-256 fingerprint:\n  {fp}");
    println!("This is Bridge's own self-signed certificate. It will be pinned, and any other certificate refused.");
    if !prompt("Trust it? (yes/no)", Some("no"))?.eq_ignore_ascii_case("yes") {
        bail!("certificate not trusted; nothing was saved");
    }

    let store = ImapStore::new(ImapSettings {
        host: host.clone(),
        port,
        security,
        username: username.clone(),
        password: password.clone(),
        cert_sha256: fp.clone(),
    });
    let boxes = store.list_mailboxes(false).await?;
    let readable = boxes.iter().filter(|b| policy::is_allowed(&b.name, &b.attributes)).count();
    println!("Logged in. {} mailboxes, {readable} readable by Claude.", boxes.len());
    store.logout().await;

    let extra = prompt("Other addresses of yours that drafts may be written from (comma-separated, optional)", Some(""))?;
    let mut from_addresses = vec![username.clone()];
    for a in extra.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        bridge_mail_mcp::draft::validate_address(a).map_err(anyhow::Error::msg)?;
        from_addresses.push(a.to_string());
    }

    let config = Config {
        bridge: BridgeConfig { host, port, security, username: username.clone(), cert_sha256: fp },
        mail: MailConfig { from_addresses },
        attachments: AttachmentConfig::default(),
    };
    config.validate()?;
    config::keychain_set(&username, &password)?;
    let path = config::config_path();
    config.save(&path)?;
    println!("\nPassword stored in the macOS Keychain (service \"{}\").", config::KEYCHAIN_SERVICE);
    println!("Config written to {}.", path.display());
    println!("\nRun `bridge-mail-mcp check` to verify everything, including ClamAV.");
    Ok(())
}

/// Check the safeguards work with this Bridge. Prints no email content.
async fn live_checks(store: &ImapStore, report: &mut impl FnMut(bool, &str)) {
    // Keeping Spam/Trash out of labels needs Bridge to search by Message-ID.
    match store.list_messages("INBOX", 1, 0, false).await {
        Ok(l) => match l.items.first().and_then(|s| s.message_id.clone()) {
            Some(id) => {
                let found = store.present_message_ids("INBOX", std::slice::from_ref(&id)).await;
                report(
                    matches!(&found, Ok(set) if set.contains(&id)),
                    "Bridge supports Message-ID search (keeps Spam/Trash out of labels and Starred)",
                );
            }
            None => println!("skip Message-ID search check: INBOX is empty"),
        },
        Err(e) => report(false, &format!("listing INBOX: {e:#}")),
    }

    if let Ok(l) = store.list_messages("INBOX", 1, 0, false).await
        && let Some(id) = l.items.first().and_then(|s| s.message_id.clone())
    {
        let q = SearchQuery { thread_ids: vec![id.clone()], ..Default::default() };
        let found = store.search_index("INBOX", &q).await;
        report(
            matches!(&found, Ok(i) if i.entries.iter().any(|e| e.message_id.as_deref() == Some(id.as_str()))),
            "Bridge supports conversation search (get_thread)",
        );
    }

    match store.search_index("INBOX", &SearchQuery::default()).await {
        Ok(i) => report(true, &format!("search over all of INBOX works ({} emails)", i.entries.len())),
        Err(e) => report(false, &format!("search over all of INBOX: {e}")),
    }

    let attachments = store.search_index("INBOX", &SearchQuery { has_attachment: Some(true), ..Default::default() }).await;
    match &attachments {
        Ok(_) => report(true, "Bridge supports the has_attachment search filter"),
        Err(e) => report(false, &format!("has_attachment search filter: {e}")),
    }

    // How often the has_attachment filter agrees with a full parse. Counts only.
    if let Ok(l) = store.list_messages("INBOX", 100, 0, false).await {
        let with = store
            .search_index("INBOX", &SearchQuery { has_attachment: Some(true), ..Default::default() })
            .await
            .map(|i| i.entries.into_iter().map(|e| e.uid).collect::<std::collections::HashSet<_>>())
            .unwrap_or_default();
        let (mut agree, mut missed, mut extra) = (0, 0, 0);
        for s in &l.items {
            let Ok(raw) = store.fetch_raw("INBOX", l.uid_validity, s.uid).await else { continue };
            let real = message::has_marked_attachment(&raw);
            match (real, with.contains(&s.uid)) {
                (a, b) if a == b => agree += 1,
                (true, false) => missed += 1,
                _ => extra += 1,
            }
        }
        println!("info has_attachment matches the attachments marked in {agree} of {} recent emails ({missed} missed, {extra} wrongly included)", l.items.len());
    }

    // Count only: which recent senders Proton verified. Prints no content.
    if let Ok(l) = store.list_messages("INBOX", 10, 0, false).await {
        let mut verified = 0;
        let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
        for s in &l.items {
            if let Ok(raw) = store.fetch_raw("INBOX", l.uid_validity, s.uid).await {
                if message::parse(&raw).is_ok_and(|e| e.verified_sender.is_some()) {
                    verified += 1;
                }
                *kinds.entry(message::auth_summary(&raw)).or_default() += 1;
            }
        }
        for (kind, n) in &kinds {
            println!("     {n} x {kind}");
        }
        println!(
            "info {verified} of the last {} INBOX emails have a Proton-verified sender (these can offer \"Save All from Sender\")",
            l.items.len()
        );
    }

    match store.list_messages("INBOX", 1, 0, true).await {
        Ok(l) => match l.items.first() {
            Some(s) => {
                let read = store.fetch_raw("INBOX", l.uid_validity, s.uid).await.is_ok();
                let after = store.list_messages("INBOX", 50, 0, true).await;
                let still_unread = matches!(&after, Ok(a) if a.items.iter().any(|x| x.uid == s.uid));
                report(read && still_unread, "reading a message leaves it unread");
            }
            None => println!("skip unread check: no unread mail in INBOX"),
        },
        Err(e) => report(false, &format!("listing unread INBOX: {e:#}")),
    }
}

async fn check() -> Result<()> {
    let mut problems = 0;
    let mut report = |ok: bool, what: &str| {
        println!("{} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            problems += 1;
        }
    };

    let path = config::config_path();
    let config = match Config::load(&path) {
        Ok(c) => {
            report(true, &format!("config {}", path.display()));
            c
        }
        Err(e) => {
            report(false, &format!("{e:#}"));
            bail!("fix the config first");
        }
    };

    match store_from(&config) {
        Ok(store) => {
            report(true, "Bridge password found in the Keychain");
            match store.list_mailboxes(true).await {
                Ok(boxes) => {
                    let readable: Vec<_> = boxes.iter().filter(|b| policy::is_allowed(&b.name, &b.attributes)).map(|b| b.name.as_str()).collect();
                    report(true, &format!("connected to Bridge (certificate pin matches); readable: {}", readable.join(", ")));
                    let blocked: Vec<_> = boxes.iter().filter(|b| !policy::is_allowed(&b.name, &b.attributes)).map(|b| b.name.as_str()).collect();
                    println!("      never read: {}", blocked.join(", "));
                    live_checks(&store, &mut report).await;
                }
                Err(e) => report(false, &format!("Bridge: {e:#}")),
            }
            store.logout().await;
        }
        Err(e) => report(false, &format!("{e:#}")),
    }

    match scanner_from(&config) {
        Some(s) => {
            let version = std::process::Command::new(&s.binary).arg("--version").output();
            let text = version.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
            // Without a virus database, the version has no "/<db version>/" part.
            let has_db = text.matches('/').count() >= 2;
            report(has_db, &format!("ClamAV at {} ({text})", s.binary.display()));
            if !has_db {
                println!("      the virus database is missing: run `freshclam` (see README)");
            }
        }
        None if config.attachments.allow_unscanned => report(true, "ClamAV not installed (allow_unscanned = true)"),
        None => report(false, "ClamAV not installed: brew install clamav, then see README"),
    }
    println!("     attachments save to {}", config.download_dir().display());

    if problems > 0 {
        bail!("{problems} problem(s) found");
    }
    println!("\nAll good.");
    Ok(())
}
