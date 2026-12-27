# localvault

A local, encrypted secrets vault where your AI coding agent can **use** secrets but is **never shown** the hidden ones.

The agent lists entries by name, runs commands with them injected as environment variables, and sees output with hidden values masked. You get one simple local screen to view and manage everything. No account, no cloud, nothing leaves your machine.

## Quickstart (60 seconds)

Requires Node.js 22 or newer. On Linux, a Secret Service (GNOME Keyring or KWallet) must be running; headless servers and containers without one are not supported. localvault is used daily on Windows; macOS and Linux are covered by CI.

```sh
npm i -g @naveenprajapati/localvault   # gives you `localvault` and `lv`
lv init                      # creates the vault, prints a RECOVERY CODE. Save it now.
lv project create myapp
lv env create -p myapp dev
lv set -p myapp -e dev API_URL=https://api.example.com          # visible entry
lv request -p myapp -e dev DB_PASSWORD                          # you type the value, hidden input
lv run -p myapp -e dev -- node scripts/check.js                 # entries injected, output masked
lv ui                                                           # one-screen web UI
```

> **Save the recovery code.** It is shown once and never stored. An OS keychain is required in v1. If the keychain key is lost (new machine, reinstall), `lv recover` with this code is the way back into your vault. The optional passphrase is a second CLI unlock for the same case: set `LOCALVAULT_PASSPHRASE` when running `lv init` to add it.

## How it works

Entries live in **project -> environment -> entry**. An environment can `extends` another (a child overrides any parent entry). Each entry is either:

- **visible**: URLs, tenant ids, DB names. Agents may read them.
- **hidden** (the default): passwords, keys, connection strings. Agents never receive the value. `lv ls` shows `<hidden>`, or `<pending>` while waiting for you to fill it in.

There is no `get`, `reveal` or `export` command and no MCP tool that returns a hidden value. The only reveal path is the web UI, for you.

When a command runs, every hidden value (raw, URL-encoded and base64) in its output is replaced with `<NAME:masked>`, including values split across output chunks.

## Agent setup

**Claude Code:**

```sh
lv setup claude            # prints the MCP command and the deny rules
lv setup claude --apply    # you, at a terminal: registers the MCP server and merges the deny rules
```

`--apply` writes `~/.claude/settings.json.bak` first and refuses to touch a settings file it cannot parse. Nothing is applied unless you run it. The deny rules block owner-only operations (`lv recover`, `lv import`) and OS keychain readers. They are best-effort prefix matches: indirect forms such as `npx lv recover` or `bash -c "lv recover"` can slip past them. The real gate is that those commands are owner-only (they refuse to run without a real terminal). `--apply` re-serialises `settings.json` with 2-space indentation and refuses a file with comments (JSONC); the first run's backup is kept and never overwritten.

**Codex, Cursor, other MCP clients:** add an MCP server that runs `lv mcp` over stdio, for example:

```json
{ "mcpServers": { "localvault": { "command": "lv", "args": ["mcp"] } } }
```

MCP tools: `list_projects`, `list_envs`, `list_entries`, `run_command`, `set_visible`, `request_secret`, `create_project`, `create_env`.

### How an agent gets a hidden value

It can only **request** one. The entry is created as `<pending>`, and `run` refuses to use it until you fill it in. You fill it from the pending list in the UI or with `lv request NAME` in your own terminal. The agent polls `ls` until it flips to `<hidden>`.

## Commands

Most commands take `-p <project>` and `-e <env>`.

| Command | Does |
|---|---|
| `lv init` | Create the vault and print the recovery code (owner only) |
| `lv projects` / `lv envs -p P` | List projects / environments |
| `lv ls -p P -e E` | List entries; visible values shown, hidden as `<hidden>` / `<pending>`; flags values too short to mask |
| `lv run -p P -e E [-t secs] -- cmd...` | Run a command with entries injected, output masked. Timeout default 120 s, max 600 s; output capped at 200 KB per stream |
| `lv set -p P -e E NAME=value ...` | Create or update entries. Owners may add `--hidden` / `--visible`; agents always create visible entries and cannot overwrite a hidden one |
| `lv request -p P -e E NAME [--note]` | Agent: ask for a hidden value. You: prompts for it with hidden input |
| `lv rm -p P -e E NAME [--yes]` | Delete an entry (owner only; asks y/N unless `--yes`; `lv env rm` likewise) |
| `lv env create / extends / rm / rename` | Manage environments |
| `lv project create NAME` | Create a project |
| `lv import doppler -p P` / `lv import dotenv FILE -p P -e E` | Import from Doppler or a `.env` file (owner only) |
| `lv recover` | Restore keychain access from the recovery code (owner only) |
| `lv ui [--no-open]` | Open the local web UI |
| `lv mcp` | Run the MCP server on stdio |
| `lv setup claude [--apply]` | Claude Code MCP entry + deny rules |
| `lv --version` | Print the installed version |

"Owner only" means a real terminal (stdin and stdout are TTYs). Anything else is treated as an agent.

## The web UI

`lv ui` serves one page on `127.0.0.1` only and opens your browser with a one-time link that expires after 10 seconds. The session lives only in that tab; to reopen it, run `lv ui` again. If another program used the link before your browser did, the page warns you and revokes that session. The server shuts down after 30 minutes idle. In the UI you can add, edit, delete and copy entries, reveal hidden values and fill pending requests.

## Threat model: please read

localvault protects against **accidental exposure**, not a malicious agent.

- **What it gives you:** the agent has no interface that returns a hidden value, and accidental leaks (an error message or log that echoes a connection string) are masked in `run` output.
- **What it does not give you:** an agent running as your user and able to execute commands can always transform a value (for example `echo $X | rev`) or read the OS keychain. `run` is deliberately not limited to an allowlist of commands, because that would break everyday use (`curl`, database shells, dev servers) and still would not be a guarantee.
- **Defence in depth:** no reveal API, output masking, and the deny rules from `lv setup claude`.
- **Pseudo-terminals:** an agent with a shell can spawn a pseudo-terminal and look like a human to the CLI. That gives it no way to print hidden values, since no CLI command does, but it could tamper with the vault (delete or overwrite entries). That is within this threat model.
- Data is encrypted at rest with AES-256-GCM. The key lives in your OS keychain, which is required. An optional passphrase (set `LOCALVAULT_PASSPHRASE` when running `lv init`) is a second CLI unlock if the keychain entry is lost; otherwise use `lv recover`.

This is the same promise as tools like 1Password's `op run`. If you need to defend against a hostile agent, run it somewhere that does not have your user account or keychain.

## Limitations

- Hidden values **shorter than 6 characters are not masked** in `run` output (masking them would corrupt unrelated text). `lv ls` flags such entries.
- Masking catches raw, URL-encoded and base64 forms only. A value reformatted by the command is not caught.
- Single user, single machine. No sync, sharing, audit log, rotation or version history.
- Windows: `run` needs Git for Windows installed (auto-detected; override with `LOCALVAULT_SHELL`). With `cmd.exe` only a single quoted string is accepted. Output from programs that write non-UTF-8 (for example some PowerShell output) may not be masked.
- Windows: when `run` times out it stops the whole process tree, but a program whose parent process has already exited may keep running.
- No key rotation or passphrase change in v1.
- A vault written by a newer localvault is refused, not modified.
- Linux needs a running Secret Service (GNOME Keyring, KWallet); headless servers and containers without one are not supported.

## Data location

`%APPDATA%\localvault` (Windows), `~/Library/Application Support/localvault` (macOS), `$XDG_DATA_HOME/localvault` or `~/.local/share/localvault` (Linux). Set `LOCALVAULT_HOME` to override. The vault is one file, `vault.enc`.

## Contributing

```sh
git clone https://github.com/Naveen1422github/localvault.git && cd localvault
npm install
npm test            # vitest (Node 22+)
npm run build       # tsc + copies the UI page into dist/
```

Issues and pull requests are welcome. Please include tests.

## License

MIT
