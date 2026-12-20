#!/usr/bin/env bash
# Runs the IMAP tests against a temporary Dovecot container.
set -euo pipefail
cd "$(dirname "$0")/.."

NAME="bridge-mail-mcp-test-dovecot-$$"
docker run -d --rm --name "$NAME" -e USER_PASSWORD=testpass -p 127.0.0.1::31143 dovecot/dovecot:latest >/dev/null
trap 'docker stop "$NAME" >/dev/null 2>&1 || true' EXIT

PORT="$(docker port "$NAME" 31143 | head -1 | cut -d: -f2)"
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break
  sleep 0.2
done

BRIDGE_MAIL_MCP_TEST_IMAP_PORT="$PORT" cargo test --test imap_dovecot -- --include-ignored "$@"
