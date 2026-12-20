//! Talks to Proton Mail Bridge over IMAP.
//!
//! - Only connects to this Mac, over TLS, and only accepts Bridge's own certificate.
//! - Opens mailboxes read-only, so reading never changes anything, not even unread status.
//! - The only change it makes is saving drafts.

use std::collections::HashSet;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_imap::imap_proto::NameAttribute;
use async_imap::types::Flag;
use async_imap::{Client, Session};
use futures::TryStreamExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::policy::{self, DRAFTS};
use crate::store::{
    IndexEntry, Listing, MailStore, MailboxInfo, SearchIndex, SearchQuery, Summary, any_of, header_has_attachment,
    imap_quote, search_criteria, summary_from_headers, window,
};

type ImapSession = Session<TlsStream<TcpStream>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const OP_TIMEOUT: Duration = Duration::from_secs(120);
const SUMMARY_QUERY: &str = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER])";
/// UIDs per FETCH, to keep command lines short.
const FETCH_CHUNK: usize = 500;

fn header_message_id(header: &[u8]) -> Option<String> {
    let id = mail_parser::MessageParser::default().parse_headers(header)?.message_id()?.trim().to_string();
    (!id.is_empty()).then_some(id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    Starttls,
    Ssl,
}

#[derive(Debug, Clone)]
pub struct ImapSettings {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: String,
    pub password: String,
    pub cert_sha256: String,
}

pub fn fingerprint(cert: &[u8]) -> String {
    hex::encode(Sha256::digest(cert))
}

// ring has no post-quantum support, which doesn't matter for a local connection.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Accepts only the pinned certificate. During setup (no pin yet) it accepts any and records
/// its fingerprint. Signatures are always checked.
#[derive(Debug)]
struct PinnedVerifier {
    pin: Option<String>,
    seen: StdMutex<Option<String>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedVerifier {
    fn new(pin: Option<String>) -> Self {
        Self { pin, seen: StdMutex::new(None), algorithms: provider().signature_verification_algorithms }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = fingerprint(end_entity.as_ref());
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.pin {
            None => Ok(ServerCertVerified::assertion()),
            Some(pin) if pin.eq_ignore_ascii_case(&fp) => Ok(ServerCertVerified::assertion()),
            Some(pin) => Err(rustls::Error::General(format!(
                "Bridge certificate fingerprint {fp} does not match the pinned {pin}. If you reinstalled \
                 Bridge or regenerated its certificate, run `bridge-mail-mcp setup` again."
            ))),
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

async fn tls_connect(host: &str, port: u16, security: Security, verifier: Arc<PinnedVerifier>) -> Result<Client<TlsStream<TcpStream>>> {
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_string()).map_err(|e| anyhow!("bad host {host}: {e}"))?;

    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("timed out connecting to {host}:{port}"))?
        .with_context(|| format!("could not connect to Proton Mail Bridge at {host}:{port}. Is Bridge running?"))?;

    let tcp = match security {
        Security::Ssl => tcp,
        Security::Starttls => {
            let mut plain = Client::new(tcp);
            plain.read_response().await?.ok_or_else(|| anyhow!("Bridge closed the connection before greeting"))?;
            plain.run_command_and_check_ok("STARTTLS", None).await.context("STARTTLS was refused")?;
            plain.into_inner()
        }
    };
    let tls = connector.connect(server_name, tcp).await.context("TLS handshake with Bridge failed")?;
    let mut client = Client::new(tls);
    if security == Security::Ssl {
        client.read_response().await?.ok_or_else(|| anyhow!("Bridge closed the connection before greeting"))?;
    }
    Ok(client)
}

/// Get Bridge's certificate fingerprint, for `setup`.
pub async fn probe_fingerprint(host: &str, port: u16, security: Security) -> Result<String> {
    let verifier = Arc::new(PinnedVerifier::new(None));
    let _client = tls_connect(host, port, security, verifier.clone()).await?;
    let seen = verifier.seen.lock().unwrap().clone();
    seen.ok_or_else(|| anyhow!("the server presented no certificate"))
}

fn attribute_name(a: &NameAttribute<'_>) -> String {
    match a {
        NameAttribute::NoInferiors => "\\Noinferiors".into(),
        NameAttribute::NoSelect => "\\Noselect".into(),
        NameAttribute::Marked => "\\Marked".into(),
        NameAttribute::Unmarked => "\\Unmarked".into(),
        NameAttribute::All => "\\All".into(),
        NameAttribute::Archive => "\\Archive".into(),
        NameAttribute::Drafts => "\\Drafts".into(),
        NameAttribute::Flagged => "\\Flagged".into(),
        NameAttribute::Junk => "\\Junk".into(),
        NameAttribute::Sent => "\\Sent".into(),
        NameAttribute::Trash => "\\Trash".into(),
        NameAttribute::Extension(s) => s.to_string(),
        other => format!("{other:?}"),
    }
}

pub struct ImapStore {
    settings: ImapSettings,
    session: Mutex<Option<ImapSession>>,
}

/// Run `$body` with a connection, reconnecting once if it dropped (e.g. after sleep).
macro_rules! with_session {
    ($self:ident, |$s:ident| $body:expr) => {{
        let mut guard = $self.session.lock().await;
        let mut attempt = 0;
        loop {
            if guard.is_none() {
                *guard = Some($self.connect().await?);
            }
            let $s = guard.as_mut().unwrap();
            let result: Result<_> = match timeout(OP_TIMEOUT, async { $body }).await {
                Ok(r) => r,
                Err(_) => Err(anyhow!("Bridge did not answer within {} seconds", OP_TIMEOUT.as_secs())),
            };
            match result {
                Err(e) if attempt == 0 && is_connection_error(&e) => {
                    *guard = None;
                    attempt += 1;
                }
                Err(e) => {
                    if is_connection_error(&e) {
                        *guard = None;
                    }
                    break Err(tidy(e));
                }
                ok => break ok,
            }
        }
    }};
}

/// Library errors can quote the raw server response, which contains email data. Never
/// pass that on.
fn tidy(e: anyhow::Error) -> anyhow::Error {
    let text = format!("{e:#}");
    if text.contains("during parsing") || text.contains("input: [") || text.len() > 400 {
        anyhow!("Bridge sent a response this server could not read")
    } else {
        e
    }
}

fn is_connection_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<async_imap::error::Error>(),
            Some(async_imap::error::Error::Io(_) | async_imap::error::Error::ConnectionLost)
        ) || c.downcast_ref::<std::io::Error>().is_some()
            || c.to_string().contains("did not answer")
    })
}

impl ImapStore {
    pub fn new(settings: ImapSettings) -> Self {
        Self { settings, session: Mutex::new(None) }
    }

    async fn connect(&self) -> Result<ImapSession> {
        let s = &self.settings;
        let verifier = Arc::new(PinnedVerifier::new(Some(s.cert_sha256.clone())));
        let client = tls_connect(&s.host, s.port, s.security, verifier).await?;
        client
            .login(&s.username, &s.password)
            .await
            .map_err(|(e, _)| anyhow!("Bridge rejected the login ({e}). Check the Bridge IMAP password with `bridge-mail-mcp setup`."))
    }

    /// Message summaries, newest first.
    async fn fetch_summaries(s: &mut ImapSession, set: &str, by_uid: bool) -> Result<Vec<Summary>> {
        let mut out = Vec::new();
        {
            let fetches: Vec<_> = if by_uid {
                s.uid_fetch(set, SUMMARY_QUERY).await?.try_collect().await?
            } else {
                s.fetch(set, SUMMARY_QUERY).await?.try_collect().await?
            };
            for f in fetches {
                let Some(uid) = f.uid else { continue };
                let seen = f.flags().any(|fl| matches!(fl, Flag::Seen));
                let flagged = f.flags().any(|fl| matches!(fl, Flag::Flagged));
                out.push(summary_from_headers(uid, f.header().unwrap_or_default(), seen, flagged, f.size.unwrap_or(0)));
            }
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.uid));
        Ok(out)
    }

    fn uid_set(uids: &[u32]) -> String {
        uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
    }

    /// A raw connection, used by tests to set up mailboxes. No tool can reach it.
    #[doc(hidden)]
    pub async fn raw_session(&self) -> Result<ImapSession> {
        self.connect().await
    }

    pub async fn logout(&self) {
        if let Some(mut s) = self.session.lock().await.take() {
            let _ = s.logout().await;
        }
    }
}

impl MailStore for ImapStore {
    async fn list_mailboxes(&self, with_counts: bool) -> Result<Vec<MailboxInfo>> {
        with_session!(self, |s| {
            let names: Vec<(String, Vec<String>)> = {
                let stream = s.list(Some(""), Some("*")).await?;
                let names: Vec<_> = stream.try_collect().await?;
                names
                    .iter()
                    .map(|n| (n.name().to_string(), n.attributes().iter().map(attribute_name).collect()))
                    .collect()
            };
            let mut out = Vec::new();
            for (name, attributes) in names {
                let selectable = !attributes.iter().any(|a| a.eq_ignore_ascii_case("\\Noselect"));
                let (messages, unread) = if with_counts && selectable && policy::is_allowed(&name, &attributes) {
                    match s.status(&name, "(MESSAGES UNSEEN)").await {
                        Ok(m) => (Some(m.exists), m.unseen),
                        Err(_) => (None, None),
                    }
                } else {
                    (None, None)
                };
                out.push(MailboxInfo { name, attributes, messages, unread });
            }
            Ok(out)
        })
    }

    async fn list_messages(&self, mailbox: &str, limit: u32, offset: u32, unread_only: bool) -> Result<Listing> {
        with_session!(self, |s| {
            let mbox = s.examine(mailbox).await?;
            let uid_validity = mbox.uid_validity.unwrap_or(0);
            if unread_only {
                let found: Vec<u32> = s.uid_search("UNSEEN").await?.into_iter().collect();
                let total = found.len() as u32;
                let uids = window(found, offset, limit);
                let items = if uids.is_empty() { vec![] } else { Self::fetch_summaries(s, &Self::uid_set(&uids), true).await? };
                return Ok(Listing { uid_validity, total, items });
            }
            let total = mbox.exists;
            if total == 0 || offset >= total {
                return Ok(Listing { uid_validity, total, items: vec![] });
            }
            let end = total - offset;
            let start = end.saturating_sub(limit.saturating_sub(1)).max(1);
            let items = Self::fetch_summaries(s, &format!("{start}:{end}"), false).await?;
            Ok(Listing { uid_validity, total, items })
        })
    }

    async fn search_index(&self, mailbox: &str, query: &SearchQuery) -> Result<SearchIndex> {
        let criteria = search_criteria(query)?;
        // Plain header lines, not ENVELOPE or BODYSTRUCTURE: the IMAP library can't parse
        // some of Bridge's versions of those.
        let items = "(UID INTERNALDATE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID CONTENT-TYPE)])";
        with_session!(self, |s| {
            let mbox = s.examine(mailbox).await?;
            let uid_validity = mbox.uid_validity.unwrap_or(0);
            let found: Vec<u32> = s.uid_search(&criteria).await?.into_iter().collect();
            let mut entries = Vec::with_capacity(found.len());
            for chunk in found.chunks(FETCH_CHUNK) {
                let fetches: Vec<_> = s.uid_fetch(Self::uid_set(chunk), items).await?.try_collect().await?;
                for f in fetches {
                    let Some(uid) = f.uid else { continue };
                    let header = f.header().unwrap_or_default();
                    if let Some(want) = query.has_attachment
                        && header_has_attachment(header) != want
                    {
                        continue;
                    }
                    entries.push(IndexEntry {
                        uid,
                        arrived: f.internal_date().map(|d| d.timestamp()).unwrap_or(0),
                        message_id: header_message_id(header),
                    });
                }
            }
            Ok(SearchIndex { uid_validity, entries })
        })
    }

    async fn summaries(&self, mailbox: &str, uid_validity: u32, uids: &[u32]) -> Result<Vec<Summary>> {
        with_session!(self, |s| {
            let mbox = s.examine(mailbox).await?;
            if mbox.uid_validity.unwrap_or(0) != uid_validity {
                bail!("{mailbox} was renumbered by the server during the search. Search again.");
            }
            let mut out = Vec::new();
            for chunk in uids.chunks(FETCH_CHUNK) {
                out.extend(Self::fetch_summaries(s, &Self::uid_set(chunk), true).await?);
            }
            Ok(out)
        })
    }

    async fn fetch_raw(&self, mailbox: &str, uid_validity: u32, uid: u32) -> Result<Vec<u8>> {
        with_session!(self, |s| {
            let mbox = s.examine(mailbox).await?;
            if mbox.uid_validity.unwrap_or(0) != uid_validity {
                bail!("this message id is stale: {mailbox} was renumbered by the server. List or search again for a fresh id.");
            }
            let fetches: Vec<_> = s.uid_fetch(uid.to_string(), "(UID BODY.PEEK[])").await?.try_collect().await?;
            fetches
                .iter()
                .find(|f| f.uid == Some(uid))
                .and_then(|f| f.body().map(<[u8]>::to_vec))
                .ok_or_else(|| anyhow!("no message with that id in {mailbox}; it may have been moved"))
        })
    }

    async fn present_message_ids(&self, mailbox: &str, ids: &[String]) -> Result<HashSet<String>> {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        with_session!(self, |s| {
            let mut present = HashSet::new();
            let mbox = s.examine(mailbox).await?;
            if mbox.exists == 0 {
                return Ok(present);
            }
            for batch in ids.chunks(20) {
                let terms: Result<Vec<String>> =
                    batch.iter().map(|id| Ok(format!("HEADER Message-ID {}", imap_quote(id)?))).collect();
                let found: Vec<u32> = s.uid_search(any_of(&terms?)).await?.into_iter().collect();
                if found.is_empty() {
                    continue;
                }
                // SEARCH matches substrings, so confirm exact ids.
                let fetches: Vec<_> =
                    s.uid_fetch(Self::uid_set(&found), "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])").await?.try_collect().await?;
                for f in fetches {
                    let id = header_message_id(f.header().unwrap_or_default());
                    if let Some(id) = id.filter(|id| wanted.contains(id.as_str())) {
                        present.insert(id);
                    }
                }
            }
            Ok(present)
        })
    }

    async fn append_draft(&self, bytes: &[u8]) -> Result<()> {
        with_session!(self, |s| {
            s.append(DRAFTS, Some("(\\Draft \\Seen)"), None, bytes).await?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_lowercase_sha256_hex() {
        assert_eq!(fingerprint(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn errors_never_carry_raw_server_data() {
        let raw = anyhow!("io: Error {{ input: [42, 32] }} during parsing of \"* 1 FETCH (ENVELOPE (\"secret\"))\"");
        assert_eq!(tidy(raw).to_string(), "Bridge sent a response this server could not read");
        assert_eq!(tidy(anyhow!("NO mailbox missing")).to_string(), "NO mailbox missing");
    }

    #[test]
    fn message_ids_come_from_the_header_without_brackets() {
        assert_eq!(header_message_id(b"Message-ID: <a@b>\r\n\r\n").as_deref(), Some("a@b"));
        assert_eq!(header_message_id(b"Message-Id:\r\n <a@b>\r\n\r\n").as_deref(), Some("a@b"), "folded");
        assert_eq!(header_message_id(b"Subject: x\r\n\r\n"), None);
    }

    #[test]
    fn connection_errors_are_recognised_and_protocol_errors_are_not() {
        let io = anyhow::Error::from(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "x"));
        assert!(is_connection_error(&io));
        assert!(is_connection_error(&anyhow::Error::from(async_imap::error::Error::ConnectionLost)));
        assert!(!is_connection_error(&anyhow!("NO mailbox does not exist")));
    }
}
