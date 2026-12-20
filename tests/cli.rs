//! The command-line program: usage and refusing bad configs.

use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bridge-mail-mcp"))
}

fn run_with_config(args: &[&str], config: &std::path::Path) -> (i32, String) {
    let out = bin().args(args).env("BRIDGE_MAIL_MCP_CONFIG", config).stdin(Stdio::null()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn unknown_command_prints_usage() {
    let out = bin().arg("send").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: bridge-mail-mcp"));
}

#[test]
fn serve_without_config_explains_how_to_set_up() {
    let dir = tempfile::tempdir().unwrap();
    let (code, err) = run_with_config(&["serve"], &dir.path().join("missing.toml"));
    assert_eq!(code, 1);
    assert!(err.contains("bridge-mail-mcp setup"), "{err}");
}

#[test]
fn serve_refuses_a_non_loopback_bridge_host() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        r#"[bridge]
host = "mail.attacker.example"
username = "me@proton.me"
cert_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
[mail]
from_addresses = ["me@proton.me"]
"#,
    )
    .unwrap();
    let (code, err) = run_with_config(&["serve"], &path);
    assert_eq!(code, 1);
    assert!(err.contains("bridge.host must be"), "{err}");
}

#[test]
fn connect_claude_adds_this_binary_and_keeps_other_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claude_desktop_config.json");
    std::fs::write(&path, r#"{"mcpServers":{"other":{"command":"o"}}}"#).unwrap();
    let out = bin().arg("connect-claude").env("BRIDGE_MAIL_MCP_CLAUDE_CONFIG", &path).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let config: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let exe = std::fs::canonicalize(env!("CARGO_BIN_EXE_bridge-mail-mcp")).unwrap();
    assert_eq!(config["mcpServers"]["proton-mail"]["command"], exe.to_string_lossy().as_ref());
    assert_eq!(config["mcpServers"]["proton-mail"]["args"][0], "serve");
    assert_eq!(config["mcpServers"]["other"]["command"], "o");
}
