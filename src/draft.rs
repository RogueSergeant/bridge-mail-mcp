//! Builds drafts. Drafts are only saved to the Drafts folder; nothing here sends mail.

use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_parser::MessageParser;

use crate::message::{self, ParsedEmail, Person, attachment_filename, attachment_parts};

pub const MAX_RECIPIENTS: usize = 50;
pub const MAX_SUBJECT: usize = 900;
pub const MAX_BODY: usize = 1_000_000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct DraftSummary {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub attachments: Vec<String>,
}

pub struct Draft {
    pub bytes: Vec<u8>,
    pub summary: DraftSummary,
}

/// Strict address check. Anything unusual is refused.
pub fn validate_address(addr: &str) -> Result<(), String> {
    let bad = || format!("\"{addr}\" is not a valid email address");
    if addr.len() > 254 || addr.chars().any(|c| c.is_whitespace() || c.is_control() || "<>,;:\"()[]\\".contains(c)) {
        return Err(bad());
    }
    let (local, domain) = addr.split_once('@').ok_or_else(bad)?;
    if local.is_empty() || domain.contains('@') || !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err(bad());
    }
    Ok(())
}

fn validate_text(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.contains(['\r', '\n']) && field != "body" {
        return Err(format!("{field} must not contain line breaks"));
    }
    if value.chars().count() > max {
        return Err(format!("{field} is longer than {max} characters"));
    }
    Ok(())
}

fn validate_recipients(to: &[String], cc: &[String], bcc: &[String]) -> Result<(), String> {
    if to.is_empty() {
        return Err("a draft needs at least one \"to\" recipient".into());
    }
    if to.len() + cc.len() + bcc.len() > MAX_RECIPIENTS {
        return Err(format!("at most {MAX_RECIPIENTS} recipients per draft"));
    }
    to.iter().chain(cc).chain(bcc).try_for_each(|a| validate_address(a))
}

/// The From address must be one of your own.
pub fn resolve_from(requested: Option<&str>, own: &[String]) -> Result<String, String> {
    let first = own.first().ok_or("no sending address is configured")?;
    match requested {
        None => Ok(first.clone()),
        Some(r) => own
            .iter()
            .find(|a| a.eq_ignore_ascii_case(r))
            .cloned()
            .ok_or_else(|| format!("\"{r}\" is not one of your configured addresses ({})", own.join(", "))),
    }
}

fn address_list(addrs: &[String]) -> Address<'static> {
    Address::new_list(addrs.iter().map(|a| Address::from(a.clone())).collect())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn finish(builder: MessageBuilder<'_>, summary: DraftSummary) -> Result<Draft, String> {
    let bytes = builder.date(now()).write_to_vec().map_err(|e| e.to_string())?;
    Ok(Draft { bytes, summary })
}

pub fn build_new(from: &str, to: &[String], cc: &[String], bcc: &[String], subject: &str, body: &str) -> Result<Draft, String> {
    validate_recipients(to, cc, bcc)?;
    validate_text("subject", subject, MAX_SUBJECT)?;
    validate_text("body", body, MAX_BODY)?;

    let mut b = MessageBuilder::new()
        .from(from.to_string())
        .to(address_list(to))
        .subject(subject.to_string())
        .text_body(body.to_string());
    if !cc.is_empty() {
        b = b.cc(address_list(cc));
    }
    if !bcc.is_empty() {
        b = b.bcc(address_list(bcc));
    }
    finish(b, DraftSummary {
        from: from.into(),
        to: to.to_vec(),
        cc: cc.to_vec(),
        bcc: bcc.to_vec(),
        subject: subject.into(),
        attachments: vec![],
    })
}

fn prefixed(prefix: &str, subject: &str) -> String {
    let lower = subject.trim_start().to_lowercase();
    if lower.starts_with(&format!("{}:", prefix.to_lowercase())) {
        subject.to_string()
    } else {
        format!("{prefix}: {subject}")
    }
}

fn quote(original: &ParsedEmail) -> String {
    let who = message::join_people(&original.from);
    let when = original.date.as_deref().unwrap_or("an unknown date");
    let quoted: Vec<String> = original.body.lines().map(|l| format!("> {l}")).collect();
    format!("On {when}, {who} wrote:\n{}", quoted.join("\n"))
}

fn dedupe_excluding(people: impl Iterator<Item = String>, exclude: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in people {
        let seen = out.iter().chain(exclude).any(|x| x.eq_ignore_ascii_case(&p));
        if !seen {
            out.push(p);
        }
    }
    out
}

pub fn build_reply(original_raw: &[u8], from: &str, body: &str, reply_all: bool, own: &[String]) -> Result<Draft, String> {
    validate_text("body", body, MAX_BODY)?;
    let original = message::parse(original_raw)?;

    let primary: Vec<&Person> = if original.reply_to.is_empty() { original.from.iter().collect() } else { original.reply_to.iter().collect() };
    let to = dedupe_excluding(primary.iter().map(|p| p.address.clone()), own);
    let cc = if reply_all {
        let others = original.to.iter().chain(&original.cc).map(|p| p.address.clone());
        let exclude: Vec<String> = own.iter().chain(&to).cloned().collect();
        dedupe_excluding(others, &exclude)
    } else {
        vec![]
    };
    // Replying to your own sent mail goes to its original recipients.
    let to = if to.is_empty() { dedupe_excluding(original.to.iter().map(|p| p.address.clone()), own) } else { to };
    validate_recipients(&to, &cc, &[])?;

    let subject = prefixed("Re", &original.subject);
    let refs: Vec<String> = match &original.message_id {
        Some(id) => original.references.iter().cloned().chain([id.clone()]).collect(),
        None => vec![],
    };
    let full_body = format!("{body}\n\n{}", quote(&original));

    let mut b = MessageBuilder::new()
        .from(from.to_string())
        .to(address_list(&to))
        .subject(subject.clone())
        .text_body(full_body);
    if !cc.is_empty() {
        b = b.cc(address_list(&cc));
    }
    if let Some(id) = &original.message_id {
        b = b.in_reply_to(id.clone()).references(refs.as_slice());
    }
    finish(b, DraftSummary { from: from.into(), to, cc, bcc: vec![], subject, attachments: vec![] })
}

pub fn build_forward(
    original_raw: &[u8],
    from: &str,
    to: &[String],
    cc: &[String],
    body: &str,
    include_attachments: bool,
) -> Result<Draft, String> {
    validate_recipients(to, cc, &[])?;
    validate_text("body", body, MAX_BODY)?;
    let original = message::parse(original_raw)?;

    let subject = prefixed("Fwd", &original.subject);
    let header = format!(
        "---------- Forwarded message ----------\nFrom: {}\nDate: {}\nSubject: {}\nTo: {}\n",
        message::join_people(&original.from),
        original.date.as_deref().unwrap_or("unknown"),
        original.subject,
        message::join_people(&original.to),
    );
    let full_body = format!("{body}\n\n{header}\n{}", original.body);

    let mut b = MessageBuilder::new()
        .from(from.to_string())
        .to(address_list(to))
        .subject(subject.clone())
        .text_body(full_body);
    if !cc.is_empty() {
        b = b.cc(address_list(cc));
    }

    let mut names = vec![];
    if include_attachments {
        let msg = MessageParser::default().parse(original_raw).ok_or("the message could not be parsed")?;
        for (i, part) in attachment_parts(&msg).iter().enumerate() {
            let name = attachment_filename(part, i);
            let ct = if part.is_message() { "message/rfc822".to_string() } else { original.attachments[i].content_type.clone() };
            let bytes = if part.is_message() { part.raw_body().to_vec() } else { part.decoded().into_owned() };
            b = b.attachment(ct, name.clone(), bytes);
            names.push(name);
        }
    }
    finish(b, DraftSummary { from: from.into(), to: to.to_vec(), cc: cc.to_vec(), bcc: vec![], subject, attachments: names })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "me@proton.me";

    fn own() -> Vec<String> {
        vec![ME.to_string(), "alias@pm.me".to_string()]
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    const ORIGINAL: &[u8] = b"From: Ada <ada@example.com>\r\nTo: me@proton.me, bob@example.com\r\n\
Cc: carol@example.com, ALIAS@pm.me\r\nSubject: Project\r\nMessage-ID: <orig@example.com>\r\n\
References: <root@example.com>\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\n\r\nLine one\r\nLine two\r\n";

    fn reparse(bytes: &[u8]) -> ParsedEmail {
        message::parse(bytes).unwrap()
    }

    #[test]
    fn address_validation_accepts_normal_and_rejects_injection() {
        for ok in ["a@b.co", "first.last+tag@sub.example.org"] {
            assert!(validate_address(ok).is_ok(), "{ok}");
        }
        for bad in ["", "nobody", "a@b", "a@@b.com", "a b@c.com", "a@b.com\r\nBcc: x@evil.test", "<a@b.com>", "a@b.com,c@d.com", "@b.com", "a@.com", "a@b.com."] {
            assert!(validate_address(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn from_must_be_one_of_your_addresses() {
        assert_eq!(resolve_from(None, &own()).unwrap(), ME);
        assert_eq!(resolve_from(Some("ALIAS@PM.ME"), &own()).unwrap(), "alias@pm.me");
        assert!(resolve_from(Some("ceo@bank.example"), &own()).is_err());
        assert!(resolve_from(None, &[]).is_err());
    }

    #[test]
    fn new_draft_round_trips() {
        let d = build_new(ME, &v(&["x@example.com"]), &v(&["y@example.com"]), &v(&["z@example.com"]), "Hi ☕", "Body\nline 2").unwrap();
        let e = reparse(&d.bytes);
        assert_eq!(e.subject, "Hi ☕");
        assert_eq!(e.from[0].address, ME);
        assert_eq!(e.to[0].address, "x@example.com");
        assert_eq!(e.cc[0].address, "y@example.com");
        assert!(e.body.contains("line 2"));
        let raw = String::from_utf8_lossy(&d.bytes);
        assert!(raw.contains("Bcc:"), "bcc is kept on the draft so it is sent when you send");
    }

    #[test]
    fn new_draft_rejects_header_injection_and_empty_recipients() {
        assert!(build_new(ME, &[], &[], &[], "s", "b").is_err());
        assert!(build_new(ME, &v(&["x@example.com"]), &[], &[], "s\r\nBcc: a@evil.test", "b").is_err());
        let many: Vec<String> = (0..51).map(|i| format!("u{i}@example.com")).collect();
        assert!(build_new(ME, &many, &[], &[], "s", "b").is_err());
    }

    #[test]
    fn reply_threads_and_quotes() {
        let d = build_reply(ORIGINAL, ME, "Sounds good.", false, &own()).unwrap();
        assert_eq!(d.summary.to, v(&["ada@example.com"]));
        assert!(d.summary.cc.is_empty());
        assert_eq!(d.summary.subject, "Re: Project");
        let raw = String::from_utf8_lossy(&d.bytes).to_string();
        assert!(raw.contains("In-Reply-To: <orig@example.com>"));
        assert!(raw.contains("<root@example.com>") && raw.contains("References:"));
        let e = reparse(&d.bytes);
        assert!(e.body.starts_with("Sounds good."));
        assert!(e.body.contains("> Line one"));
        assert!(e.body.contains("Ada <ada@example.com> wrote:"));
    }

    #[test]
    fn reply_all_excludes_your_own_addresses_case_insensitively() {
        let d = build_reply(ORIGINAL, ME, "ok", true, &own()).unwrap();
        assert_eq!(d.summary.to, v(&["ada@example.com"]));
        assert_eq!(d.summary.cc, v(&["bob@example.com", "carol@example.com"]));
    }

    #[test]
    fn reply_honours_reply_to() {
        let raw = b"From: a@example.com\r\nReply-To: list@example.com\r\nTo: me@proton.me\r\nSubject: S\r\n\r\nb\r\n";
        let d = build_reply(raw, ME, "ok", false, &own()).unwrap();
        assert_eq!(d.summary.to, v(&["list@example.com"]));
    }

    #[test]
    fn replying_to_your_own_sent_mail_goes_to_its_recipients() {
        let raw = b"From: me@proton.me\r\nTo: friend@example.com\r\nSubject: S\r\n\r\nb\r\n";
        let d = build_reply(raw, ME, "follow-up", false, &own()).unwrap();
        assert_eq!(d.summary.to, v(&["friend@example.com"]));
    }

    #[test]
    fn subject_prefix_is_not_doubled() {
        assert_eq!(prefixed("Re", "RE: x"), "RE: x");
        assert_eq!(prefixed("Re", "x"), "Re: x");
        assert_eq!(prefixed("Fwd", "fwd: x"), "fwd: x");
    }

    #[test]
    fn forward_carries_body_header_and_attachments() {
        let original = b"From: a@example.com\r\nTo: me@proton.me\r\nSubject: Report\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"M\"\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nSee file.\r\n\
--M\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--M--\r\n";
        let d = build_forward(original, ME, &v(&["boss@example.com"]), &[], "FYI", true).unwrap();
        assert_eq!(d.summary.subject, "Fwd: Report");
        assert_eq!(d.summary.attachments, v(&["r.pdf"]));
        let e = reparse(&d.bytes);
        assert!(e.body.starts_with("FYI"));
        assert!(e.body.contains("Forwarded message"));
        assert!(e.body.contains("See file."));
        let (_, bytes) = message::attachment_bytes(&d.bytes, 0).unwrap();
        assert_eq!(bytes, b"%PDF-1.4\n");

        let without = build_forward(original, ME, &v(&["boss@example.com"]), &[], "FYI", false).unwrap();
        assert!(reparse(&without.bytes).attachments.is_empty());
    }

    #[test]
    fn forward_requires_valid_recipients() {
        assert!(build_forward(ORIGINAL, ME, &[], &[], "x", false).is_err());
        assert!(build_forward(ORIGINAL, ME, &v(&["not-an-address"]), &[], "x", false).is_err());
    }
}
