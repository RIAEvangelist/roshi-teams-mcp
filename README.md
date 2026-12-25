<!-- mcp-name: io.github.RIAEvangelist/roshi-teams-mcp -->

<p align="center">
  <a href="site/index.html">
    <img src="assets/roshi-teams-mcp-header.png" alt="Roshi's Teams MCP — Microsoft Teams, Channels, Chats, Transcripts & FTS5 Vault" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Teams MCP</h1>

<p align="center">
  <strong>100% Local-First Microsoft Teams MCP — Teams &amp; Channels, 1:1 &amp; Group Chats, Meeting Transcripts &amp; Shared Files</strong><br/>
  TWiN's Bridge Live Sessions · DPAPI-Encrypted Microsoft Graph API · Offline Export &amp; WebVTT Importer · SHA-256 SQLite FTS5 Vault · Dry-Run-Safe Studio
</p>

<p align="center">
  <a href="site/index.html"><strong>Docs Source</strong></a> ·
  <a href="site/modes.html">Connection Modes</a> ·
  <a href="site/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="site/security.html">Privacy &amp; Safety</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> ·
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> ·
  <a href="https://github.com/RIAEvangelist/roshi-teams-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-teams-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-teams-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-teams-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-teams-mcp">Glama Directory</a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-teams-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-teams-mcp/badge" alt="Roshi's Teams MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-teams-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All encrypted Microsoft Graph API tokens, SQLite FTS5 vaults, meeting transcripts, watch rules, and SHA-256 export bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\teams\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/teams/` on macOS, `~/.local/share/TWiN/Roshi-MCP/teams/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in with Bearer authentication and offline QR pairing.

---

## Microsoft Teams Coverage

| Surface | Live Web (TWiN's Bridge) | Official Microsoft Graph API | Offline Export / WebVTT Importer | Dry-Run-Safe Outbound |
|---|---|---|---|---|
| **Teams & Channels** | Work/School & Personal Teams Web sync | `/me/joinedTeams`, `/teams/{id}/channels`, messages & replies | M365 / Teams export JSON & channel threads | Dry-run staged channel posts, replies & channel creation |
| **1:1 & Group Chats** | Live Teams Web chat inbox sync | `/me/chats`, `/chats/{id}/messages` | `messages.json` privacy export (`export.teams.live.com`) | Dry-run-gated live chat sends |
| **Meeting Transcripts** | Active meeting/caption context capture | `/me/onlineMeetings/{id}/transcripts` (WebVTT fetch) | `.vtt` (`<v Speaker>`), `.srt`, & JSON transcript import | Read-only local FTS5 indexing |
| **Shared Files** | Channel & chat attachment metadata | `/channels/{id}/filesFolder` DriveItem sync | File metadata & local SHA-256 checksums | Read-only SHA-256 archive bundles |

---

## Key Capabilities

- **First-Class Multi-AI & Open-Source Support**: Built for **Hermes, OpenClaw, goose, Cline, Continue, Ollama/local agents, VS Code / GitHub Copilot, Antigravity, Claude Code, and Codex** via standard MCP (`stdio` + Streamable HTTP), standalone `roshi-teams-cli`, and a local REST API (`https://roshi.teams.local/`).
- **TWiN's Bridge First (Zero CDP Prompts, Zero Browser Freeze)**: Uses **TWiN's Bridge MV3** extension first to connect your signed-in Chrome/Edge Microsoft Teams session without triggering remote-debugging banners or freezing your browser.
- **DPAPI / Authenticated Encrypted Graph Token Vault**: Microsoft Graph API access/refresh tokens and client secrets are encrypted at rest via Windows DPAPI (or `0600` PBKDF2-HMAC-SHA256 on macOS/Linux) and scrubbed from all logs and HTTP errors.
- **Offline Teams/M365 & WebVTT Transcript Importer**: Import Teams privacy export ZIPs (`messages.json`), Graph JSON dumps, or `.vtt`/`.srt` meeting transcripts into SQLite FTS5 with full speaker-segment extraction.
- **Dry-Run-Gated Mutations & CLI-Locked Privacy Policy**: Every outbound channel post, reply, chat send, or channel creation defaults to `dry_run=True` preview and requires explicit `dry_run=False, confirm=True`. Lock ignore lists, redaction rules, or strict `read_only_mode` from the CLI (`roshi-teams-cli policy lock`).
- **Smart App Control / Avast Safe**: Zero runtime PE `.exe` patching (`process_identity.py` uses signed Python binaries and in-process titles cleanly).
- **Roshi's Teams Studio Dashboard (`https://roshi.teams.local/`)**: Resizable/collapsible rails, Theater (`T`) and Fullscreen (`F`) modes, Zen Mokugyo loader, offline QR Intranet sharing, and native chromeless desktop app launch (`open_dashboard`).

---

## Quick Start

### 1. Install via `pip` or Zero-Touch `bootstrap_mcp.py`

```bash
git clone https://github.com/RIAEvangelist/roshi-teams-mcp.git
cd roshi-teams-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, VS Code, OpenClaw)

```json
{
  "mcpServers": {
    "roshi-teams-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-teams-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard

```bash
roshi-teams-cli doctor
roshi-teams-cli import ~/Downloads/teams-export.zip
roshi-teams-cli search "sprint planning"
roshi-teams-cli hosting open-dashboard
roshi-teams-cli policy lock
```

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/i18n.js`](site/i18n.js)) and the local Teams Studio & Intranet sign-in experience ([`teams_mcp/dashboard.py`](teams_mcp/dashboard.py), [`teams_mcp/hosting.py`](teams_mcp/hosting.py), [`teams_mcp/lan_share.py`](teams_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/live status regions, responsive mobile navigation, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, and `hi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Teams MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & enterprise communication archive ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.teams.local/` Studio)

---

## License

MIT © [RIAEvangelist (Roshi)](https://github.com/RIAEvangelist) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
