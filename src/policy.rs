//! Which mailboxes can be read, and message ids.
//!
//! Only your own mail is readable: INBOX, Sent, Drafts, Archive, Starred, Folders/* and Labels/*.
//! Spam, Trash and All Mail are blocked by name and by their IMAP flags.
//!
//! A message in Spam or Trash can still have a label or a star, so messages seen through
//! labels or Starred are checked against Spam and Trash too.

use std::fmt;

pub const DRAFTS: &str = "Drafts";
pub const SPAM: &str = "Spam";
pub const TRASH: &str = "Trash";

const ALLOWED_SYSTEM: &[&str] = &["INBOX", "Sent", "Drafts", "Archive", "Starred"];
const ALLOWED_PREFIXES: &[&str] = &["Folders/", "Labels/"];
const BLOCKED_ATTRIBUTES: &[&str] = &["\\junk", "\\trash", "\\all"];

/// Mailboxes searched when none is given, as well as Folders/* and Labels/*.
const SEARCHABLE_SYSTEM: &[&str] = &["INBOX", "Archive", "Sent", "Drafts", "Starred"];

/// Names that mean junk or deleted mail, e.g. imported `Folders/[INBOX]Junk`.
const BLOCKED_LEAF_NAMES: &[&str] = &[
    "junk", "junk mail", "junk e-mail", "junk email", "spam", "bulk mail", "trash", "bin",
    "deleted", "deleted items", "deleted messages",
];

/// The last part of a mailbox path, without any `[...]` prefix.
fn leaf_name(name: &str) -> String {
    let last = name.rsplit('/').next().unwrap_or(name);
    let last = match (last.starts_with('['), last.find(']')) {
        (true, Some(end)) => &last[end + 1..],
        _ => last,
    };
    last.trim().to_lowercase()
}

pub fn is_allowed(name: &str, attributes: &[String]) -> bool {
    if attributes
        .iter()
        .any(|a| BLOCKED_ATTRIBUTES.contains(&a.to_lowercase().as_str()))
    {
        return false;
    }
    if BLOCKED_LEAF_NAMES.contains(&leaf_name(name).as_str()) {
        return false;
    }
    ALLOWED_SYSTEM.iter().any(|s| s.eq_ignore_ascii_case(name) && *s == canonical(name))
        || ALLOWED_PREFIXES.iter().any(|p| name.starts_with(p) && name.len() > p.len())
}

/// INBOX is case-insensitive; other names are exact.
fn canonical(name: &str) -> &str {
    if name.eq_ignore_ascii_case("INBOX") { "INBOX" } else { name }
}

/// Views that may show messages actually in Spam or Trash.
pub fn needs_location_check(name: &str) -> bool {
    name == "Starred" || name.starts_with("Labels/")
}

/// Whether a mailbox is searched when none is given.
pub fn is_default_search_target(name: &str) -> bool {
    SEARCHABLE_SYSTEM.contains(&canonical(name)) || name.starts_with("Folders/") || name.starts_with("Labels/")
}

pub fn refusal(name: &str) -> String {
    format!(
        "Access to \"{name}\" is not permitted. This server never reads Spam, Trash or All Mail, \
         and only reads INBOX, Sent, Drafts, Archive, Starred, Folders/* and Labels/*."
    )
}

/// Points to one message. Includes the mailbox's UIDVALIDITY so an id goes stale, instead of
/// pointing at the wrong message, if the server renumbers the mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRef {
    pub mailbox: String,
    pub uid_validity: u32,
    pub uid: u32,
}

impl fmt::Display for MessageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}@{}", self.uid_validity, self.uid, self.mailbox)
    }
}

impl MessageRef {
    /// Parse `<uidvalidity>.<uid>@<mailbox>`. The mailbox comes last so it can contain anything.
    pub fn parse(id: &str) -> Result<Self, String> {
        let bad = || format!("\"{id}\" is not a message id; use an id from list_messages or search_messages");
        let (nums, mailbox) = id.split_once('@').ok_or_else(bad)?;
        let (validity, uid) = nums.split_once('.').ok_or_else(bad)?;
        if mailbox.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            mailbox: mailbox.to_string(),
            uid_validity: validity.parse().map_err(|_| bad())?,
            uid: uid.parse().map_err(|_| bad())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Vec<String> {
        vec![]
    }

    #[test]
    fn own_mail_is_allowed() {
        for name in ["INBOX", "inbox", "Sent", "Drafts", "Archive", "Starred", "Folders/Work", "Labels/Tax"] {
            assert!(is_allowed(name, &none()), "{name} should be allowed");
        }
    }

    #[test]
    fn spam_trash_all_mail_are_refused_by_name() {
        for name in ["Spam", "Trash", "All Mail", "Junk", "Bin", "spam", "Deleted Items"] {
            assert!(!is_allowed(name, &none()), "{name} should be refused");
        }
    }

    #[test]
    fn special_use_attributes_refuse_any_name() {
        for attr in ["\\Junk", "\\Trash", "\\All", "\\JUNK"] {
            assert!(!is_allowed("Folders/Innocent", &[attr.to_string()]), "{attr}");
        }
        assert!(is_allowed("Sent", &["\\Sent".to_string()]));
    }

    #[test]
    fn imported_junk_and_trash_folders_are_refused_wherever_they_sit() {
        for name in [
            "Folders/[INBOX]Junk", "Folders/[Gmail]/Spam", "Folders/Old/Trash", "Labels/Junk E-mail",
            "Folders/Deleted Items", "Folders/[INBOX]Bin", "Labels/spam",
        ] {
            assert!(!is_allowed(name, &none()), "{name} should be refused");
        }
        for name in ["Folders/[INBOX]Newsletters", "Folders/Junkyard Band", "Labels/Spammers I reported"] {
            assert!(is_allowed(name, &none()), "{name} should be allowed");
        }
    }

    #[test]
    fn system_names_are_case_exact_except_inbox() {
        assert!(!is_allowed("sent", &none()));
        assert!(!is_allowed("ARCHIVE", &none()));
    }

    #[test]
    fn bare_prefixes_and_unknown_roots_are_refused() {
        assert!(!is_allowed("Folders/", &none()));
        assert!(!is_allowed("Labels/", &none()));
        assert!(!is_allowed("Other/Spam", &none()));
        assert!(!is_allowed("", &none()));
    }

    #[test]
    fn labels_and_starred_need_a_location_check() {
        assert!(needs_location_check("Starred"));
        assert!(needs_location_check("Labels/Receipts"));
        assert!(!needs_location_check("INBOX"));
        assert!(!needs_location_check("Folders/Work"));
    }

    #[test]
    fn default_search_covers_folders_and_labels() {
        for name in ["INBOX", "Archive", "Sent", "Drafts", "Starred", "Folders/Work", "Labels/Tax"] {
            assert!(is_default_search_target(name));
        }
        for name in ["Spam", "Trash", "All Mail", "Scheduled"] {
            assert!(!is_default_search_target(name));
        }
    }

    #[test]
    fn message_ref_round_trips_with_awkward_mailbox_names() {
        for mailbox in ["INBOX", "Folders/a.b@c", "Labels/x y"] {
            let r = MessageRef { mailbox: mailbox.into(), uid_validity: 7, uid: 42 };
            assert_eq!(MessageRef::parse(&r.to_string()).unwrap(), r);
        }
    }

    #[test]
    fn malformed_message_refs_are_rejected() {
        for id in ["", "42", "7.42", "7.42@", "x.42@INBOX", "7.y@INBOX", "742@INBOX", "-1.2@INBOX"] {
            assert!(MessageRef::parse(id).is_err(), "{id} should be rejected");
        }
    }
}
