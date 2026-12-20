//! Everything the server can do to a mailbox. There is no delete, move or flag, so no tool
//! can do those. It's a trait so tests can use an in-memory mailbox.

use std::collections::HashSet;
use std::future::Future;

use anyhow::{Result, bail};
use chrono::NaiveDate;
use mail_parser::MessageParser;

use crate::message::{Person, strip_deceptive};

#[derive(Debug, Clone, serde::Serialize)]
pub struct MailboxInfo {
    pub name: String,
    #[serde(skip)]
    pub attributes: Vec<String>,
    pub messages: Option<u32>,
    pub unread: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Summary {
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<String>,
    pub seen: bool,
    pub flagged: bool,
    pub size: u32,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Listing {
    pub uid_validity: u32,
    pub total: u32,
    pub items: Vec<Summary>,
}

#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub bcc: Option<String>,
    pub subject: Option<String>,
    pub text: Option<String>,
    pub since: Option<NaiveDate>,
    pub before: Option<NaiveDate>,
    pub unread_only: bool,
    /// Only messages with (true) or without (false) attachments.
    pub has_attachment: Option<bool>,
    /// Messages whose Message-ID, References or In-Reply-To mention any of these ids.
    pub thread_ids: Vec<String>,
}

/// One search match: enough to sort, dedupe and page before fetching details.
#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub uid: u32,
    /// Arrival time, seconds since 1970.
    pub arrived: i64,
    pub message_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SearchIndex {
    pub uid_validity: u32,
    pub entries: Vec<IndexEntry>,
}

pub trait MailStore: Send + Sync + 'static {
    fn list_mailboxes(&self, with_counts: bool) -> impl Future<Output = Result<Vec<MailboxInfo>>> + Send;
    /// Newest first. Doesn't mark anything read.
    fn list_messages(&self, mailbox: &str, limit: u32, offset: u32, unread_only: bool) -> impl Future<Output = Result<Listing>> + Send;
    /// Every match in a mailbox, in no particular order. Doesn't mark anything read.
    fn search_index(&self, mailbox: &str, query: &SearchQuery) -> impl Future<Output = Result<SearchIndex>> + Send;
    /// Summaries of these messages. Fails if the ids are stale.
    fn summaries(&self, mailbox: &str, uid_validity: u32, uids: &[u32]) -> impl Future<Output = Result<Vec<Summary>>> + Send;
    /// The full message. Fails if the id is stale.
    fn fetch_raw(&self, mailbox: &str, uid_validity: u32, uid: u32) -> impl Future<Output = Result<Vec<u8>>> + Send;
    /// Which of these Message-IDs are in `mailbox`. Used to spot Spam/Trash mail in labels.
    fn present_message_ids(&self, mailbox: &str, ids: &[String]) -> impl Future<Output = Result<HashSet<String>>> + Send;
    /// Save a draft. The only change this server ever makes.
    fn append_draft(&self, bytes: &[u8]) -> impl Future<Output = Result<()>> + Send;
}

/// A message summary from its headers.
pub fn summary_from_headers(uid: u32, header: &[u8], seen: bool, flagged: bool, size: u32) -> Summary {
    let parsed = MessageParser::default().parse_headers(header);
    let first = |list: Option<mail_parser::AddressList<'_>>| -> String {
        list.and_then(|l| l.first())
            .and_then(|m| {
                let address = m.address()?;
                Some(Person { name: m.name().map(|n| strip_deceptive(n, false)), address: strip_deceptive(address, false) }.display())
            })
            .unwrap_or_default()
    };
    match parsed {
        Some(m) => Summary {
            uid,
            from: first(m.from()),
            to: first(m.to()),
            subject: strip_deceptive(m.subject().unwrap_or("(no subject)"), false),
            date: m.date().map(|d| d.to_rfc3339()),
            seen,
            flagged,
            size,
            message_id: m.message_id().map(str::to_string),
        },
        None => Summary { uid, from: String::new(), to: String::new(), subject: "(unparseable headers)".into(), date: None, seen, flagged, size, message_id: None },
    }
}

/// Whether a message has attachments, from its top-level Content-Type. Bridge builds every
/// message's MIME itself and puts real attachments in multipart/mixed; `check` compares this
/// with a full parse of recent mail.
pub fn header_has_attachment(header: &[u8]) -> bool {
    let Some(h) = MessageParser::default().parse_headers(header) else { return false };
    match h.content_type() {
        Some(ct) => {
            let ty = ct.ctype().to_ascii_lowercase();
            let sub = ct.subtype().unwrap_or("").to_ascii_lowercase();
            (ty == "multipart" && sub == "mixed") || !(ty == "multipart" || ty == "text")
        }
        None => false,
    }
}

/// Quote a search term. Line breaks are refused, since they could inject IMAP commands.
pub fn imap_quote(value: &str) -> Result<String> {
    if value.contains(['\r', '\n', '\0']) {
        bail!("search terms must not contain line breaks");
    }
    Ok(format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")))
}

pub fn imap_date(date: NaiveDate) -> String {
    date.format("%d-%b-%Y").to_string()
}

/// Turn a search into an IMAP SEARCH command.
pub fn search_criteria(q: &SearchQuery) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    for (key, value) in
        [("FROM", &q.from), ("TO", &q.to), ("CC", &q.cc), ("BCC", &q.bcc), ("SUBJECT", &q.subject), ("TEXT", &q.text)]
    {
        if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
            parts.push(format!("{key} {}", imap_quote(v)?));
        }
    }
    if let Some(d) = q.since {
        parts.push(format!("SINCE {}", imap_date(d)));
    }
    if let Some(d) = q.before {
        parts.push(format!("BEFORE {}", imap_date(d)));
    }
    if q.unread_only {
        parts.push("UNSEEN".into());
    }
    if !q.thread_ids.is_empty() {
        let mut terms = Vec::new();
        for id in &q.thread_ids {
            let id = imap_quote(id.trim_matches(['<', '>']))?;
            for header in ["Message-ID", "References", "In-Reply-To"] {
                terms.push(format!("HEADER {header} {id}"));
            }
        }
        parts.push(format!("({})", any_of(&terms)));
    }
    let criteria = if parts.is_empty() { "ALL".to_string() } else { parts.join(" ") };
    let non_ascii = !criteria.is_ascii();
    Ok(if non_ascii { format!("CHARSET UTF-8 {criteria}") } else { criteria })
}

/// IMAP's OR takes two terms, so nest it: `OR a OR b c`.
pub fn any_of(terms: &[String]) -> String {
    match terms {
        [] => "ALL".into(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("OR {first} {}", any_of(rest)),
    }
}

/// Sort newest first, then take one page.
pub fn window(mut uids: Vec<u32>, offset: u32, limit: u32) -> Vec<u32> {
    uids.sort_unstable_by(|a, b| b.cmp(a));
    uids.into_iter().skip(offset as usize).take(limit as usize).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_escapes_and_refuses_line_breaks() {
        assert_eq!(imap_quote(r#"say "hi" \o/"#).unwrap(), r#""say \"hi\" \\o/""#);
        assert!(imap_quote("x\r\nA1 DELETE INBOX").is_err());
        assert!(imap_quote("x\0").is_err());
    }

    #[test]
    fn criteria_are_built_from_every_field() {
        let q = SearchQuery {
            from: Some("ada@example.com".into()),
            subject: Some("invoice".into()),
            since: NaiveDate::from_ymd_opt(2026, 12, 1),
            before: NaiveDate::from_ymd_opt(2026, 12, 20),
            unread_only: true,
            ..Default::default()
        };
        assert_eq!(
            search_criteria(&q).unwrap(),
            r#"FROM "ada@example.com" SUBJECT "invoice" SINCE 01-Dec-2026 BEFORE 20-Dec-2026 UNSEEN"#
        );
    }

    #[test]
    fn empty_query_matches_all_and_blank_fields_are_ignored() {
        assert_eq!(search_criteria(&SearchQuery::default()).unwrap(), "ALL");
        let q = SearchQuery { from: Some("  ".into()), ..Default::default() };
        assert_eq!(search_criteria(&q).unwrap(), "ALL");
    }

    #[test]
    fn non_ascii_terms_declare_utf8() {
        let q = SearchQuery { subject: Some("café".into()), ..Default::default() };
        assert_eq!(search_criteria(&q).unwrap(), r#"CHARSET UTF-8 SUBJECT "café""#);
    }

    #[test]
    fn injection_through_a_search_field_is_refused() {
        let q = SearchQuery { text: Some("a\"\r\nA2 APPEND Drafts".into()), ..Default::default() };
        assert!(search_criteria(&q).is_err());
    }

    #[test]
    fn cc_and_bcc_are_searchable() {
        let q = SearchQuery { cc: Some("a@x.com".into()), bcc: Some("b@x.com".into()), ..Default::default() };
        assert_eq!(search_criteria(&q).unwrap(), r#"CC "a@x.com" BCC "b@x.com""#);
    }

    #[test]
    fn thread_ids_match_any_linking_header() {
        let q = SearchQuery { thread_ids: vec!["<a@x>".into(), "b@x".into()], ..Default::default() };
        assert_eq!(
            search_criteria(&q).unwrap(),
            r#"(OR HEADER Message-ID "a@x" OR HEADER References "a@x" OR HEADER In-Reply-To "a@x" OR HEADER Message-ID "b@x" OR HEADER References "b@x" HEADER In-Reply-To "b@x")"#
        );
        let bad = SearchQuery { thread_ids: vec!["a\r\nA1 LOGOUT".into()], ..Default::default() };
        assert!(search_criteria(&bad).is_err());
    }

    #[test]
    fn any_of_nests_or() {
        assert_eq!(any_of(&["a".into()]), "a");
        assert_eq!(any_of(&["a".into(), "b".into(), "c".into()]), "OR a OR b c");
    }

    #[test]
    fn attachments_are_judged_by_the_top_level_type() {
        for (ct, want) in [
            ("multipart/mixed; boundary=x", true),
            ("application/pdf", true),
            ("multipart/alternative; boundary=x", false),
            ("multipart/related; boundary=x", false),
            ("text/html", false),
        ] {
            assert_eq!(header_has_attachment(format!("Content-Type: {ct}\r\n\r\n").as_bytes()), want, "{ct}");
        }
        assert!(!header_has_attachment(b"Subject: x\r\n\r\n"));
    }

    #[test]
    fn window_is_newest_first() {
        assert_eq!(window(vec![3, 10, 7, 1], 0, 2), vec![10, 7]);
        assert_eq!(window(vec![3, 10, 7, 1], 2, 5), vec![3, 1]);
        assert!(window(vec![1], 5, 5).is_empty());
    }

    #[test]
    fn summary_reads_headers() {
        let h = b"From: \"Ada\" <ada@example.com>\r\nTo: me@proton.me\r\nSubject: Hi\r\nMessage-ID: <x@y>\r\nDate: Mon, 14 Dec 2026 10:00:00 +0000\r\n\r\n";
        let s = summary_from_headers(5, h, true, false, 100);
        assert_eq!(s.from, "Ada <ada@example.com>");
        assert_eq!(s.subject, "Hi");
        assert_eq!(s.message_id.as_deref(), Some("x@y"));
        assert!(s.seen && !s.flagged);
    }
}
