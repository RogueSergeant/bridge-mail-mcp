//! Settings in `~/.config/bridge-mail-mcp/config.toml`. The password is kept in the Keychain.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::imap::Security;

pub const KEYCHAIN_SERVICE: &str = "bridge-mail-mcp";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Config {
    pub bridge: BridgeConfig,
    pub mail: MailConfig,
    #[serde(default)]
    pub attachments: AttachmentConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BridgeConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_security")]
    pub security: Security,
    pub username: String,
    /// Fingerprint of Bridge's certificate, saved by `setup`.
    pub cert_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MailConfig {
    /// Addresses drafts can come from. The first is the default.
    pub from_addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttachmentConfig {
    #[serde(default = "default_download_dir")]
    pub download_dir: String,
    #[serde(default)]
    pub clamscan_path: Option<String>,
    /// Allow saving without ClamAV. The dialog then says NOT SCANNED.
    #[serde(default)]
    pub allow_unscanned: bool,
}

impl Default for AttachmentConfig {
    fn default() -> Self {
        Self { download_dir: default_download_dir(), clamscan_path: None, allow_unscanned: false }
    }
}

fn default_host() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    1143
}
fn default_security() -> Security {
    Security::Starttls
}
fn default_download_dir() -> String {
    "~/Downloads/Bridge Mail MCP".into()
}

pub fn home() -> PathBuf {
    dirs::home_dir().expect("a home directory")
}

pub fn config_path() -> PathBuf {
    std::env::var_os("BRIDGE_MAIL_MCP_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config/bridge-mail-mcp/config.toml"))
}

pub fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None if path == "~" => home.to_path_buf(),
        None => PathBuf::from(path),
    }
}

/// Bridge only runs on this Mac, so any other host is refused. A tampered config can't send
/// your password elsewhere.
pub fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if !is_loopback(&self.bridge.host) {
            bail!("bridge.host must be 127.0.0.1, ::1 or localhost (got \"{}\")", self.bridge.host);
        }
        if self.bridge.cert_sha256.len() != 64 || !self.bridge.cert_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("bridge.cert_sha256 must be a 64-character hex SHA-256; run `bridge-mail-mcp setup`");
        }
        if self.mail.from_addresses.is_empty() {
            bail!("mail.from_addresses must list at least one of your addresses");
        }
        for a in &self.mail.from_addresses {
            crate::draft::validate_address(a).map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }

    pub fn download_dir(&self) -> PathBuf {
        expand_tilde(&self.attachments.download_dir, &home())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("no config at {}; run `bridge-mail-mcp setup` first", path.display()))?;
        let config: Config = toml::from_str(&text).with_context(|| format!("{} is not valid", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        // Only you can read it: it has your email address in it.
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(())
    }
}

pub fn keychain_get(username: &str) -> Result<String> {
    let bytes = security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, username)
        .with_context(|| format!("no Bridge password in the Keychain for {username}; run `bridge-mail-mcp setup`"))?;
    String::from_utf8(bytes).context("the Keychain entry is not valid UTF-8")
}

pub fn keychain_set(username: &str, password: &str) -> Result<()> {
    security_framework::passwords::set_generic_password(KEYCHAIN_SERVICE, username, password.as_bytes())
        .context("could not write to the Keychain")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
[bridge]
username = "me@proton.me"
cert_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

[mail]
from_addresses = ["me@proton.me"]
"#;

    #[test]
    fn minimal_config_gets_safe_defaults() {
        let c: Config = toml::from_str(GOOD).unwrap();
        c.validate().unwrap();
        assert_eq!(c.bridge.host, "127.0.0.1");
        assert_eq!(c.bridge.port, 1143);
        assert_eq!(c.bridge.security, Security::Starttls);
        assert_eq!(c.attachments.download_dir, "~/Downloads/Bridge Mail MCP");
        assert!(!c.attachments.allow_unscanned);
    }

    #[test]
    fn non_loopback_hosts_are_refused() {
        for host in ["imap.proton.me", "192.168.1.5", "0.0.0.0", "127.0.0.1.evil.test"] {
            let mut c: Config = toml::from_str(GOOD).unwrap();
            c.bridge.host = host.into();
            assert!(c.validate().is_err(), "{host}");
        }
    }

    #[test]
    fn bad_pin_and_bad_addresses_are_refused() {
        let mut c: Config = toml::from_str(GOOD).unwrap();
        c.bridge.cert_sha256 = "abc".into();
        assert!(c.validate().is_err());

        let mut c: Config = toml::from_str(GOOD).unwrap();
        c.mail.from_addresses = vec![];
        assert!(c.validate().is_err());

        let mut c: Config = toml::from_str(GOOD).unwrap();
        c.mail.from_addresses = vec!["not an address".into()];
        assert!(c.validate().is_err());
    }

    #[test]
    fn tilde_expands_to_home() {
        let home = Path::new("/Users/x");
        assert_eq!(expand_tilde("~/Downloads/Bridge Mail MCP", home), PathBuf::from("/Users/x/Downloads/Bridge Mail MCP"));
        assert_eq!(expand_tilde("/abs", home), PathBuf::from("/abs"));
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/config.toml");
        let c: Config = toml::from_str(GOOD).unwrap();
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
    }

    #[test]
    fn saved_config_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        toml::from_str::<Config>(GOOD).unwrap().save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
