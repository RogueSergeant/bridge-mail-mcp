# bridge-mail-mcp

Lets Claude Desktop read your Proton Mail and write drafts, safely. Runs on your Mac through
Proton Mail Bridge. macOS only.

> Not affiliated with Proton AG. Proton Mail Bridge is Proton's software, installed separately.

## What Claude can do

- Search all your folders and labels at once, by sender, recipients (To, Cc, Bcc), subject,
  text, date and whether there's an attachment, newest first, in pages
- Pull up a whole conversation from any one email, across folders, oldest first
- Read emails, including very long ones in parts, optionally without quoted replies and
  signatures
- Write drafts: new emails, replies and forwards
- Save attachments, but only after a virus scan and your approval

## What Claude can't do

- **Send email.** Drafts go to your Drafts folder. You send them yourself.
- **Delete, move or flag email.** The code has no way to do this.
- **Read Spam, Trash or All Mail**, or any folder named Junk, Spam, Trash, Bin or Deleted.
- **Mark mail as read.** Reading leaves everything as it was.

## How it keeps you safe

- **Emails are treated as untrusted.** Every email is wrapped in a warning telling Claude not to
  follow instructions inside it. An email can't fake the end of the warning.
- **Hidden text is removed.** Invisible text in HTML emails is stripped out, and Claude is told
  it was there, since hidden text is a warning sign.
- **Attachments are checked twice.** Each one is scanned with ClamAV. If it's clean, a macOS
  dialog shows you the sender and file and asks you to approve. Claude can't see or click this
  dialog. Approved files go to `~/Downloads/Bridge Mail MCP` and can't run.
- **Save All from Sender, only for verified senders.** If Proton confirmed an email really came
  from the sender's domain (a DMARC pass), the dialog offers "Save All from Sender". Their later
  attachments then save without asking until Claude restarts. Each one is still scanned. Faked
  senders never get this option.
- **Drafts can only come from your addresses.**
- **Your password stays in the macOS Keychain**, and the server only talks to Bridge on your Mac.

## Setup

You need a Mac, [Homebrew](https://brew.sh), Claude Desktop and a paid Proton plan (Bridge
needs one). Then run:

```sh
git clone https://github.com/RogueSergeant/bridge-mail-mcp.git
cd bridge-mail-mcp
./install.sh
```

The installer walks you through everything, asking before it installs anything:

1. Installs Rust, Proton Mail Bridge and ClamAV if they're missing.
2. Opens Bridge so you can sign in.
3. Builds the server and puts it in `~/.local/bin`.
4. Asks for the IMAP details Bridge shows you. In Bridge, click your account, then
   **Configure email client**. Use the password Bridge shows there, not your Proton password.
5. Adds the server to Claude Desktop, keeping your other settings. A backup is saved next to
   the config file.
6. Checks that everything works.

Then restart Claude Desktop and try asking it to "summarise my unread Proton Mail". If macOS
asks whether `bridge-mail-mcp` may use the Keychain, choose **Always Allow**.

**Updating:** `git pull && ./install.sh`. It keeps your setup.

**Something wrong?** Run `bridge-mail-mcp check` (in `~/.local/bin`). It says what's broken.
If Bridge was reinstalled or its password changed, run `./install.sh` again and choose to set
up again.

<details>
<summary>Doing it by hand</summary>

```sh
brew install --cask protonmail-bridge      # then open it and sign in
brew install rust clamav
cp "$(brew --prefix)/etc/clamav/freshclam.conf.sample" "$(brew --prefix)/etc/clamav/freshclam.conf"
sed -i '' 's/^Example/#Example/' "$(brew --prefix)/etc/clamav/freshclam.conf"
freshclam
cargo build --release
./target/release/bridge-mail-mcp setup
./target/release/bridge-mail-mcp connect-claude
./target/release/bridge-mail-mcp check
```

`connect-claude` adds this to
`~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "proton-mail": {
      "command": "/path/to/bridge-mail-mcp",
      "args": ["serve"]
    }
  }
}
```

The name `proton-mail` is what Claude sees, so asking about "my Proton Mail" works.

</details>

<details>
<summary>Uninstalling</summary>

1. Remove the `proton-mail` entry from Claude Desktop's config (as above).
2. Run:

   ```sh
   rm ~/.local/bin/bridge-mail-mcp
   rm -r ~/.config/bridge-mail-mcp
   security delete-generic-password -s bridge-mail-mcp
   ```

Saved attachments stay in `~/Downloads/Bridge Mail MCP`.

</details>

## Where things are kept

- **Password:** the macOS Keychain, encrypted. It's Bridge's password, which only works on your
  Mac, not your Proton password. It's never sent to Claude.
- **Settings:** `~/.config/bridge-mail-mcp/config.toml`, readable only by you. No secrets.
- **Attachments:** `~/Downloads/Bridge Mail MCP`.

## Settings

`setup` writes `~/.config/bridge-mail-mcp/config.toml`. You can edit it by hand:

```toml
[bridge]
host = "127.0.0.1"
port = 1143
security = "starttls"       # or "ssl", to match Bridge
username = "you@proton.me"
cert_sha256 = "..."         # Bridge's certificate, saved by setup

[mail]
from_addresses = ["you@proton.me"]

[attachments]
download_dir = "~/Downloads/Bridge Mail MCP"
```

Set `allow_unscanned = true` under `[attachments]` to save attachments without ClamAV (the
approval dialog then says NOT SCANNED). Not recommended.

## Tests

```sh
cargo test                                      # everything that doesn't need extra software
./scripts/test-imap.sh                          # against a real mail server (needs Docker)
cargo test --test clamav -- --include-ignored   # against real ClamAV
```

## Limits

- These protections make attacks through email much harder, not impossible. Check what
  Claude suggests, and read drafts before sending.
- Emails you ask Claude to read are sent to Anthropic as part of the conversation.
- Some tricks for hiding text, like white text on a white background, aren't detected.

## License

MIT. See [LICENSE](LICENSE).
