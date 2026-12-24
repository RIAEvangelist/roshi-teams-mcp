---
name: roshi-teams-mcp
description: >-
  100% local Microsoft Teams MCP covering Teams & Channels, 1:1 & Group Chats, Meeting
  Transcripts/Captions, Shared Files, and Watch Rules — with TWiN's Bridge live sessions,
  DPAPI-encrypted Microsoft Graph API, offline Teams/M365 & WebVTT (.vtt/.srt) importer,
  SHA-256 SQLite FTS5 vault, and dry-run-safe Studio dashboard (`https://roshi.teams.local/`).
  Use when connecting, syncing, searching, archiving, transcribing, or safely messaging across Microsoft Teams.
---

# Roshi's Teams MCP

Roshi's Teams MCP connects **Hermes, OpenClaw, goose, Cline, Continue, Antigravity, Claude Code, Codex, VS Code / Copilot, and local CLI scripts** to Microsoft Teams while keeping 100% of your messages, meeting transcripts, tokens, and SHA-256 archives strictly on hardware you control.

## Core Workflows
1. **Health & Diagnostics**: Call `teams_doctor()` to inspect TWiN's Bridge readiness, vault counts, privacy policy, and Roshi ecosystem status.
2. **Connect via TWiN's Bridge First**: Call `connect_teams_browser()` (or `personal_teams=True` for `teams.live.com`) — uses TWiN's Bridge MV3 with zero CDP prompts.
3. **Optional Official Microsoft Graph API**: Call `store_teams_api_credentials_tool(...)` (DPAPI/PBKDF2 encrypted locally) and `verify_teams_api_account(account_id=...)`.
4. **Sync & Import**: Call `sync_teams(mode="browser"|"graph_api", ...)` for live updates or `import_teams_data_export(source_path=...)` to ingest Microsoft Teams privacy export ZIPs/JSON or `.vtt`/`.srt` meeting transcripts.
5. **Search & Browse**: Call `search_teams_vault(query=...)` for FTS5 search, or `list_teams`, `list_channels`, `list_chats`, `get_messages`, `list_meeting_transcripts`, `list_files`.
6. **Dry-Run-Gated Outbound Sends**: Always call `send_channel_message`, `send_chat_message`, or `create_team_channel` with `dry_run=True` first to stage a preview draft, confirm exact target/text with the user, and only then pass `dry_run=False, confirm=True`.
7. **Studio Dashboard**: Call `open_dashboard()` to open `https://roshi.teams.local/` in a chromeless desktop app window (with resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).
