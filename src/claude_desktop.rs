//! Adds this server to Claude Desktop's config, keeping everything else in it.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

/// The name Claude sees. "Proton Mail" in it helps Claude pick these tools.
pub const SERVER_NAME: &str = "proton-mail";

pub fn config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("BRIDGE_MAIL_MCP_CLAUDE_CONFIG") {
        return PathBuf::from(p);
    }
    dirs::home_dir()
        .unwrap_or_default()
        .join("Library/Application Support/Claude/claude_desktop_config.json")
}

/// The config text with our server added or updated. Refuses a file that isn't a JSON
/// object, rather than overwrite something we don't understand.
pub fn with_server(existing: Option<&str>, command: &Path) -> Result<String> {
    let mut root = match existing.map(str::trim) {
        None | Some("") => Value::Object(Map::new()),
        Some(text) => serde_json::from_str(text).context("Claude Desktop's config is not valid JSON")?,
    };
    let Some(obj) = root.as_object_mut() else {
        bail!("Claude Desktop's config is not a JSON object");
    };
    let servers = obj.entry("mcpServers").or_insert_with(|| Value::Object(Map::new()));
    let Some(servers) = servers.as_object_mut() else {
        bail!("\"mcpServers\" in Claude Desktop's config is not a JSON object");
    };
    servers.insert(
        SERVER_NAME.into(),
        json!({ "command": command.to_string_lossy(), "args": ["serve"] }),
    );
    Ok(serde_json::to_string_pretty(&root)? + "\n")
}

/// Write our entry into the config at `path`, backing up the old file first.
pub fn register(path: &Path, command: &Path) -> Result<()> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let updated = with_server(existing.as_deref(), command)?;
    if let Some(old) = &existing {
        std::fs::write(path.with_extension("json.bak"), old)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, updated).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(text: &str) -> Value {
        serde_json::from_str::<Value>(text).unwrap()["mcpServers"][SERVER_NAME].clone()
    }

    #[test]
    fn creates_a_config_from_nothing() {
        let out = with_server(None, Path::new("/bin/x")).unwrap();
        assert_eq!(entry(&out), json!({"command": "/bin/x", "args": ["serve"]}));
    }

    #[test]
    fn keeps_other_settings_and_servers() {
        let old = r#"{"preferences":{"a":1},"mcpServers":{"other":{"command":"o"}}}"#;
        let out: Value = serde_json::from_str(&with_server(Some(old), Path::new("/bin/x")).unwrap()).unwrap();
        assert_eq!(out["preferences"]["a"], 1);
        assert_eq!(out["mcpServers"]["other"]["command"], "o");
        assert_eq!(out["mcpServers"][SERVER_NAME]["command"], "/bin/x");
    }

    #[test]
    fn updates_an_existing_entry() {
        let old = format!(r#"{{"mcpServers":{{"{SERVER_NAME}":{{"command":"/old"}}}}}}"#);
        let out = with_server(Some(&old), Path::new("/new")).unwrap();
        assert_eq!(entry(&out)["command"], "/new");
    }

    #[test]
    fn refuses_files_it_does_not_understand() {
        assert!(with_server(Some("{not json"), Path::new("/x")).is_err());
        assert!(with_server(Some("[1]"), Path::new("/x")).is_err());
        assert!(with_server(Some(r#"{"mcpServers":[]}"#), Path::new("/x")).is_err());
    }

    #[test]
    fn register_backs_up_and_leaves_bad_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claude_desktop_config.json");

        std::fs::write(&path, r#"{"keep":true}"#).unwrap();
        register(&path, Path::new("/bin/x")).unwrap();
        assert_eq!(std::fs::read_to_string(path.with_extension("json.bak")).unwrap(), r#"{"keep":true}"#);
        assert_eq!(entry(&std::fs::read_to_string(&path).unwrap())["command"], "/bin/x");

        std::fs::write(&path, "{broken").unwrap();
        assert!(register(&path, Path::new("/bin/x")).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{broken");
    }

    #[test]
    fn register_creates_missing_folders() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Claude/claude_desktop_config.json");
        register(&path, Path::new("/bin/x")).unwrap();
        assert!(!path.with_extension("json.bak").exists());
        assert_eq!(entry(&std::fs::read_to_string(&path).unwrap())["command"], "/bin/x");
    }
}
