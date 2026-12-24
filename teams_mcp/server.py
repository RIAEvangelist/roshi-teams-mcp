"""Roshi's Teams MCP — FastMCP Server (stdio & Streamable HTTP).

Unified 100% local Microsoft Teams integration covering Teams & Channels, 1:1 & Group Chats,
Meeting Transcripts/Captions, Shared Files, Watch Rules, and SHA-256 SQLite FTS5 Vault.
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_SCOPES, __version__
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .graph_api import TeamsGraphClient, store_teams_api_credentials
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_teams_export
from .live_browser import TeamsBrowserController, get_browser_diagnostics
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import (
    ensure_service_started_via_server_manager,
    get_ecosystem_status,
    register_with_server_manager,
)
from .vault import TeamsVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Teams MCP — 100% local Microsoft Teams integration covering Teams, Channels, "
        "1:1 & Group Chats, Meeting Transcripts/Captions, Shared Files, and SHA-256 FTS5 Vault. "
        "Always preview outbound channel posts, replies, chat messages, or channel creations with "
        "dry_run=True first, and confirm exact target and text with the user before passing "
        "dry_run=False, confirm=True. Never leak tokens, secrets, or session cookies."
    ),
)

_VAULT = TeamsVault()
_GRAPH = TeamsGraphClient(vault=_VAULT)
_BROWSER = TeamsBrowserController(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def teams_doctor() -> str:
    """Inspect Roshi's Teams MCP health, storage paths, TWiN's Bridge readiness, vault counts, policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_scopes": list(SUPPORTED_SCOPES),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "browser": get_browser_diagnostics(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts() -> str:
    """List connected Microsoft Teams accounts (TWiN's Bridge Web and Microsoft Graph API)."""
    return _json({"accounts": _VAULT.list_accounts()})


@mcp.tool()
def connect_teams_browser(
    personal_teams: bool = False,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    account_hint: str | None = None,
) -> str:
    """Connect to Microsoft Teams Web (teams.microsoft.com or teams.live.com) via TWiN's Bridge first."""
    return _json(
        _BROWSER.connect_session(
            personal_teams=personal_teams,
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
    )


@mcp.tool()
def store_teams_api_credentials_tool(
    account_id: str,
    access_token: str,
    refresh_token: str = "",
    tenant_id: str = "common",
    client_id: str = "",
    client_secret: str = "",
    email: str = "",
    display_name: str = "",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store Microsoft Graph API credentials locally."""
    return _json(
        store_teams_api_credentials(
            account_id=account_id,
            access_token=access_token,
            refresh_token=refresh_token,
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            email=email,
            display_name=display_name,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_teams_api_account(account_id: str) -> str:
    """Verify stored Microsoft Graph API credentials and inspect joined Microsoft Teams."""
    return _json(_GRAPH.verify_account(account_id))


@mcp.tool()
def sync_teams(
    mode: str = "browser",
    account_id: str = "",
    limit: int = 25,
    include_transcripts: bool = True,
    include_files: bool = True,
) -> str:
    """Sync Teams, channels, chats, messages, meeting transcripts, and files into the local SHA-256 FTS5 vault."""
    if mode.strip().lower() == "graph_api":
        if not account_id:
            raise ValueError("account_id is required for mode='graph_api'.")
        return _json(
            _GRAPH.sync_graph_account(
                account_id,
                limit=limit,
                include_transcripts=include_transcripts,
                include_files=include_files,
            )
        )
    return _json(_BROWSER.sync_browser(limit=limit, account_hint=account_id or None))


@mcp.tool()
def search_teams_vault(
    query: str,
    scope: str | None = None,
    item_type: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted Teams messages, channels, meeting transcripts, and files."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(query, scope=scope, item_type=item_type, limit=limit),
        }
    )


@mcp.tool()
def list_teams(account_id: str | None = None, limit: int = 100) -> str:
    """List vaulted Microsoft Teams."""
    return _json({"teams": _VAULT.list_teams(account_id=account_id, limit=limit)})


@mcp.tool()
def list_channels(team_id: str | None = None, limit: int = 100) -> str:
    """List vaulted Microsoft Teams channels."""
    return _json({"channels": _VAULT.list_channels(team_id=team_id, limit=limit)})


@mcp.tool()
def list_chats(chat_type: str | None = None, account_id: str | None = None, limit: int = 50) -> str:
    """List vaulted 1:1, group, and meeting chats."""
    return _json({"chats": _VAULT.list_chats(chat_type=chat_type, account_id=account_id, limit=limit)})


@mcp.tool()
def get_messages(chat_id: str | None = None, channel_id: str | None = None, limit: int = 100) -> str:
    """Read messages inside a vaulted Teams channel or 1:1/group chat (policy & redaction enforced)."""
    return _json({"messages": _VAULT.get_messages(chat_id=chat_id, channel_id=channel_id, limit=limit)})


@mcp.tool()
def list_meeting_transcripts(chat_id: str | None = None, limit: int = 50) -> str:
    """List vaulted Microsoft Teams meeting transcripts and WebVTT captions."""
    return _json({"transcripts": _VAULT.list_transcripts(chat_id=chat_id, limit=limit)})


@mcp.tool()
def list_files(team_id: str | None = None, channel_id: str | None = None, chat_id: str | None = None, limit: int = 100) -> str:
    """List vaulted Microsoft Teams shared files."""
    return _json({"files": _VAULT.list_files(team_id=team_id, channel_id=channel_id, chat_id=chat_id, limit=limit)})


@mcp.tool()
def send_channel_message(
    team_id: str,
    channel_id: str,
    body: str,
    account_id: str = "",
    subject: str = "",
    parent_message_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send or reply to a Teams channel message via Graph API. ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True."""
    return _json(
        _GRAPH.send_channel_message(
            account_id=account_id,
            team_id=team_id,
            channel_id=channel_id,
            body=body,
            subject=subject,
            parent_message_id=parent_message_id,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def send_chat_message(
    target: str,
    body: str,
    mode: str = "auto",
    account_id: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send a 1:1 or group Teams chat message via Graph API or TWiN's Bridge browser. ALWAYS defaults to dry_run=True preview."""
    eff_mode = (mode or "auto").strip().lower()
    use_graph = eff_mode == "graph_api" or (eff_mode == "auto" and bool(account_id))
    if use_graph:
        return _json(
            _GRAPH.send_chat_message(
                account_id=account_id,
                chat_id=target,
                body=body,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _BROWSER.send_browser_message(
            target=target,
            body=body,
            scope="chats",
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def create_team_channel(
    account_id: str,
    team_id: str,
    display_name: str,
    description: str = "",
    membership_type: str = "standard",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Create a Microsoft Teams channel via Graph API. ALWAYS defaults to dry_run=True preview."""
    return _json(
        _GRAPH.create_team_channel(
            account_id=account_id,
            team_id=team_id,
            display_name=display_name,
            description=description,
            membership_type=membership_type,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_drafts(
    action: str = "list",
    scope: str | None = None,
    draft_id: str | None = None,
    kind: str = "chat_message",
    body: str = "",
    target_label: str = "",
) -> str:
    """Manage local staged Teams drafts (action='list' | 'save' | 'delete')."""
    act = action.strip().lower()
    if act == "save":
        return _json(
            {
                "draft": _VAULT.save_draft(
                    scope=scope or "chats",
                    kind=kind,
                    body=body,
                    target_label=target_label,
                    draft_id=draft_id,
                )
            }
        )
    if act == "delete":
        if not draft_id:
            raise ValueError("draft_id is required for action='delete'.")
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"drafts": _VAULT.list_drafts(scope=scope)})


@mcp.tool()
def import_teams_data_export(source_path: str, account_id: str = "") -> str:
    """Import an offline Microsoft Teams/M365 ZIP/folder/JSON export or WebVTT (.vtt/.srt) meeting transcript into the FTS5 vault."""
    return _json(import_teams_export(_VAULT, source_path, account_id=account_id))


@mcp.tool()
def export_teams_archive(scope: str | None = None, label: str = "teams-archive") -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/teams/exports/`."""
    return _json(_VAULT.export_archive_bundle(scope=scope, label=label))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    scope: str = "all",
    keyword: str = "",
    sender_filter: str = "",
    enabled: bool = True,
) -> str:
    """Manage local watch rules for Teams messages, channels & meeting transcripts (action='list' | 'add' | 'toggle' | 'delete')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or sender_filter}",
                    scope=scope,
                    keyword=keyword,
                    sender_filter=sender_filter,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    allowed_scopes: list[str] | None = None,
    add_ignored_team: str = "",
    add_ignored_channel: str = "",
    add_ignored_contact: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Teams privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if allowed_scopes is not None:
            pol.allowed_scopes = [str(s) for s in allowed_scopes]
        if add_ignored_team and add_ignored_team not in pol.ignored_teams:
            pol.ignored_teams.append(add_ignored_team)
        if add_ignored_channel and add_ignored_channel not in pol.ignored_channels:
            pol.ignored_channels.append(add_ignored_channel)
        if add_ignored_contact and add_ignored_contact not in pol.ignored_contacts:
            pol.ignored_contacts.append(add_ignored_contact)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Teams Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Teams Studio daemon (via Server Manager when online) and open `https://roshi.teams.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, expected_exposure="local_only")
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
