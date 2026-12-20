//! Tests against a real IMAP server (Dovecot in Docker). Run with `scripts/test-imap.sh`.
//! Each test uses its own user, so each gets its own mailboxes.

mod common;

use std::sync::Arc;

use futures::TryStreamExt;
use serde_json::json;

use bridge_mail_mcp::imap::{self, ImapSettings, ImapStore, Security};
use bridge_mail_mcp::message;
use bridge_mail_mcp::safety::{Decision, ScanVerdict};
use bridge_mail_mcp::store::{MailStore, SearchQuery, Summary};

const PASSWORD: &str = "testpass";

fn port() -> u16 {
    std::env::var("BRIDGE_MAIL_MCP_TEST_IMAP_PORT")
        .expect("run these via scripts/test-imap.sh (needs Docker)")
        .parse()
        .unwrap()
}

async fn settings(user: &str) -> ImapSettings {
    let pin = imap::probe_fingerprint("127.0.0.1", port(), Security::Starttls).await.unwrap();
    ImapSettings {
        host: "127.0.0.1".into(),
        port: port(),
        security: Security::Starttls,
        username: format!("{user}@test.local"),
        password: PASSWORD.into(),
        cert_sha256: pin,
    }
}

/// Sets up mailboxes for `user`, including a Spam message that also has a label.
async fn seeded(user: &str) -> ImapStore {
    let store = ImapStore::new(settings(user).await);
    let mut s = store.raw_session().await.unwrap();
    for name in ["Sent", "Drafts", "Archive", "Spam", "Trash", "Folders/Work", "Labels/Promo"] {
        s.create(name).await.unwrap();
    }
    let spam = common::plain("spam1@evil.test", "Prize <win@evil.test>", "You won", "Mon, 14 Dec 2026 08:00:00 +0000", "Claim now");
    let mail: Vec<(&str, Vec<u8>)> = vec![
        ("INBOX", common::plain("lunch@example.com", "Ada <ada@example.com>", "Lunch", "Mon, 14 Dec 2026 10:00:00 +0000", "Lunch on Friday?")),
        ("INBOX", common::with_pdf("inv42@vendor.example")),
        ("INBOX", common::plain("cafe@example.com", "Zoë <zoe@example.com>", "Café plans ☕", "Wed, 16 Dec 2026 10:00:00 +0000", "Meet at the café")),
        ("Spam", spam.clone()),
        ("Labels/Promo", spam),
        ("Labels/Promo", common::plain("promo-ok@shop.example", "Shop <deals@shop.example>", "Sale", "Fri, 18 Dec 2026 09:00:00 +0000", "50% off")),
        ("Folders/Work", common::plain("work@example.com", "Boss <boss@example.com>", "Work report", "Thu, 17 Dec 2026 09:00:00 +0000", "Report due")),
        ("Sent", common::reply("r1@proton.me", "me@proton.me", "Re: Lunch", "Mon, 14 Dec 2026 11:00:00 +0000", "<lunch@example.com>", "<lunch@example.com>", "carol@example.com", "Friday is good.")),
        ("Archive", common::reply("r2@example.com", "Ada <ada@example.com>", "Re: Lunch", "Mon, 14 Dec 2026 12:00:00 +0000", "<r1@proton.me>", "<lunch@example.com> <r1@proton.me>", "", "Great, see you then.")),
    ];
    for (mailbox, raw) in mail {
        // Date searches use arrival time, so set it to match the Date header.
        let date = message::parse(&raw).unwrap().date.unwrap();
        let arrival = chrono::DateTime::parse_from_rfc3339(&date).unwrap().format("\"%d-%b-%Y %H:%M:%S %z\"").to_string();
        s.append(mailbox, None, Some(&arrival), &raw).await.unwrap();
    }
    s.logout().await.unwrap();
    store
}

async fn flags_of(store: &ImapStore, mailbox: &str) -> Vec<String> {
    let mut s = store.raw_session().await.unwrap();
    s.examine(mailbox).await.unwrap();
    let fetches: Vec<_> = s.fetch("1:*", "FLAGS").await.unwrap().try_collect().await.unwrap();
    let flags = fetches.iter().flat_map(|f| f.flags().map(|fl| format!("{fl:?}"))).collect();
    s.logout().await.unwrap();
    flags
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn pinned_certificate_is_accepted_and_any_other_refused() {
    let good = ImapStore::new(settings("pin").await);
    assert!(good.list_mailboxes(false).await.is_ok());

    let mut wrong = settings("pin").await;
    wrong.cert_sha256 = "0".repeat(64);
    let err = ImapStore::new(wrong).list_mailboxes(false).await.unwrap_err();
    assert!(format!("{err:#}").contains("does not match the pinned"), "{err:#}");
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn wrong_password_is_rejected_with_guidance() {
    let mut s = settings("badpw").await;
    s.password = "nope".into();
    let err = ImapStore::new(s).list_mailboxes(false).await.unwrap_err();
    assert!(format!("{err:#}").contains("rejected the login"));
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn mailboxes_are_listed_with_counts_only_for_readable_ones() {
    let store = seeded("boxes").await;
    let boxes = store.list_mailboxes(true).await.unwrap();
    let get = |n: &str| boxes.iter().find(|b| b.name == n).unwrap_or_else(|| panic!("{n} missing"));
    assert_eq!(get("INBOX").messages, Some(3));
    assert_eq!(get("INBOX").unread, Some(3));
    assert_eq!(get("Folders/Work").messages, Some(1));
    assert_eq!(get("Spam").messages, None, "no STATUS is issued for Spam");
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn listing_is_newest_first_pages_and_never_sets_seen() {
    let store = seeded("list").await;
    let page = store.list_messages("INBOX", 2, 0, false).await.unwrap();
    assert_eq!(page.total, 3);
    let subjects: Vec<_> = page.items.iter().map(|s| s.subject.as_str()).collect();
    assert_eq!(subjects, ["Café plans ☕", "Invoice 42"]);
    let next = store.list_messages("INBOX", 2, 2, false).await.unwrap();
    assert_eq!(next.items[0].subject, "Lunch");

    let raw = store.fetch_raw("INBOX", page.uid_validity, page.items[0].uid).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("Meet at the caf"));
    assert!(!flags_of(&store, "INBOX").await.iter().any(|f| f == "Seen"), "reading must not mark mail as read");
    assert_eq!(store.list_messages("INBOX", 10, 0, true).await.unwrap().total, 3);
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn search_criteria_work_against_a_real_server() {
    let store = seeded("search").await;
    async fn find(store: &ImapStore, mailbox: &str, f: fn(&mut SearchQuery)) -> Vec<Summary> {
        let mut q = SearchQuery::default();
        f(&mut q);
        let index = store.search_index(mailbox, &q).await.unwrap();
        let uids: Vec<u32> = index.entries.iter().map(|e| e.uid).collect();
        store.summaries(mailbox, index.uid_validity, &uids).await.unwrap()
    }
    let by_from = find(&store, "INBOX", |q| q.from = Some("ada@example.com".into())).await;
    assert_eq!(by_from.len(), 1);
    assert_eq!(by_from[0].subject, "Lunch");

    assert_eq!(find(&store, "INBOX", |q| q.subject = Some("invoice".into())).await[0].subject, "Invoice 42");
    assert_eq!(find(&store, "INBOX", |q| q.subject = Some("Café".into())).await.len(), 1, "UTF-8 search terms");
    assert_eq!(find(&store, "INBOX", |q| q.since = chrono::NaiveDate::from_ymd_opt(2026, 12, 15)).await.len(), 2);
    assert!(find(&store, "INBOX", |q| q.text = Some("a \"quoted\" \\ term".into())).await.is_empty(), "escaped, not a syntax error");
    assert_eq!(find(&store, "Sent", |q| q.cc = Some("carol@".into())).await.len(), 1);
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn index_has_arrival_dates_ids_and_attachment_filtering() {
    let store = seeded("index").await;
    let all = store.search_index("INBOX", &SearchQuery::default()).await.unwrap();
    assert_eq!(all.entries.len(), 3);
    let lunch = all.entries.iter().find(|e| e.message_id.as_deref() == Some("lunch@example.com")).expect("Message-ID without brackets");
    assert_eq!(lunch.arrived, chrono::DateTime::parse_from_rfc2822("Mon, 14 Dec 2026 10:00:00 +0000").unwrap().timestamp());

    let with = store.search_index("INBOX", &SearchQuery { has_attachment: Some(true), ..Default::default() }).await.unwrap();
    let ids: Vec<_> = with.entries.iter().filter_map(|e| e.message_id.clone()).collect();
    assert_eq!(ids, ["inv42@vendor.example"]);
    let without = store.search_index("INBOX", &SearchQuery { has_attachment: Some(false), ..Default::default() }).await.unwrap();
    assert_eq!(without.entries.len(), 2);

    let err = store.summaries("INBOX", all.uid_validity + 1, &[1]).await.unwrap_err();
    assert!(err.to_string().contains("renumbered"));
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn thread_links_are_found_through_references_and_in_reply_to() {
    let store = seeded("thread").await;
    let q = SearchQuery { thread_ids: vec!["lunch@example.com".into()], ..Default::default() };
    for (mailbox, expected) in [("INBOX", "lunch@example.com"), ("Sent", "r1@proton.me"), ("Archive", "r2@example.com")] {
        let found = store.search_index(mailbox, &q).await.unwrap();
        let ids: Vec<_> = found.entries.iter().filter_map(|e| e.message_id.clone()).collect();
        assert_eq!(ids, [expected], "{mailbox}");
    }
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn message_id_checks_are_exact_and_batched() {
    let store = seeded("present").await;
    let mut ids: Vec<String> = (0..45).map(|i| format!("nothing-{i}@x")).collect();
    ids.push("spam1@evil.test".into());
    ids.push("spam1@evil".into());
    let present = store.present_message_ids("Spam", &ids).await.unwrap();
    assert_eq!(present.into_iter().collect::<Vec<_>>(), ["spam1@evil.test"], "a substring of an id is not a match");
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn stale_uidvalidity_is_rejected() {
    let store = seeded("stale").await;
    let page = store.list_messages("INBOX", 1, 0, false).await.unwrap();
    let err = store.fetch_raw("INBOX", page.uid_validity.wrapping_add(1), page.items[0].uid).await.unwrap_err();
    assert!(err.to_string().contains("stale"));
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn message_id_presence_is_detected_in_spam() {
    let store = seeded("presence").await;
    let ids = vec!["spam1@evil.test".to_string(), "promo-ok@shop.example".to_string()];
    let present = store.present_message_ids("Spam", &ids).await.unwrap();
    assert!(present.contains("spam1@evil.test"));
    assert!(!present.contains("promo-ok@shop.example"));
    assert!(store.present_message_ids("Trash", &ids).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn drafts_are_appended_with_the_draft_flag() {
    let store = seeded("append").await;
    let d = bridge_mail_mcp::draft::build_new(common::ME, &["bob@example.com".into()], &[], &[], "Hi", "Body").unwrap();
    store.append_draft(&d.bytes).await.unwrap();
    let listing = store.list_messages("Drafts", 10, 0, false).await.unwrap();
    assert_eq!(listing.items.len(), 1);
    assert_eq!(listing.items[0].subject, "Hi");
    assert!(flags_of(&store, "Drafts").await.iter().any(|f| f == "Draft"));
}

#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn store_reconnects_after_the_connection_drops() {
    let store = seeded("reconnect").await;
    store.list_mailboxes(false).await.unwrap();
    // Drop the connection, as a Bridge restart would.
    store.logout().await;
    assert!(store.list_messages("INBOX", 1, 0, false).await.is_ok());
}

/// Everything together: MCP client, server, real IMAP.
#[tokio::test]
#[ignore = "needs Docker: scripts/test-imap.sh"]
async fn full_pipeline_over_real_imap() {
    let store = Arc::new(seeded("pipeline").await);
    let h = common::start(store.clone(), Some(ScanVerdict::Clean), Decision::Approved).await;

    let boxes = h.call("list_mailboxes", json!({})).await;
    assert!(!boxes.text.contains("\"Spam\"") && boxes.text.contains("\"Folders/Work\""));

    let list = h.call("list_messages", json!({ "mailbox": "INBOX" })).await;
    assert!(!list.is_error, "{}", list.text);
    let id = list.text.lines().rev().find_map(|l| l.trim().strip_prefix("- id: ")).unwrap().to_string();

    let read = h.call("read_message", json!({ "id": id })).await;
    assert!(read.text.contains("Lunch on Friday?"), "{}", read.text);

    let promo = h.call("list_messages", json!({ "mailbox": "Labels/Promo" })).await;
    assert!(promo.text.contains("Sale") && !promo.text.contains("You won"), "{}", promo.text);

    let spam = h.call("list_messages", json!({ "mailbox": "Spam" })).await;
    assert!(spam.is_error);

    let reply = h.call("create_reply_draft", json!({ "id": id, "body": "Friday works." })).await;
    assert!(!reply.is_error, "{}", reply.text);
    let drafts = store.list_messages("Drafts", 10, 0, false).await.unwrap();
    assert_eq!(drafts.items[0].subject, "Re: Lunch");
    let raw = store.fetch_raw("Drafts", drafts.uid_validity, drafts.items[0].uid).await.unwrap();
    assert!(message::parse(&raw).unwrap().body.contains("> Lunch on Friday?"));

    let invoice = store.search_index("INBOX", &SearchQuery { subject: Some("Invoice".into()), ..Default::default() }).await.unwrap();
    let inv_id = format!("{}.{}@INBOX", invoice.uid_validity, invoice.entries[0].uid);
    let saved = h.call("save_attachment", json!({ "id": inv_id, "index": 0 })).await;
    assert!(!saved.is_error, "{}", saved.text);
    assert_eq!(std::fs::read(h.downloads.path().join("invoice-42.pdf")).unwrap(), b"%PDF-1.4\n");

    let found = h.call("search_messages", json!({ "has_attachment": true })).await;
    assert!(found.text.contains("1 match(es)") && found.text.contains("Invoice 42"), "{}", found.text);

    let thread = h.call("get_thread", json!({ "id": id })).await;
    assert!(!thread.is_error, "{}", thread.text);
    assert!(thread.text.contains("Conversation: 4 message(s)"), "the reply draft made above is part of it too:\n{}", thread.text);
    let order: Vec<usize> = ["Lunch on Friday?", "Friday is good.", "Great, see you then.", "Friday works."]
        .iter()
        .map(|t| thread.text.find(t).unwrap_or_else(|| panic!("{t} missing: {}", thread.text)))
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "oldest first");
}
