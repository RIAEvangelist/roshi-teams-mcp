"""Roshi's Teams MCP — 100% Local-First Microsoft Teams Integration (TWiN's Bridge + Graph API + Offline Exports)."""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-teams-mcp"
SERVICE_NAME = "Roshi's Teams MCP"
CANONICAL_HOSTNAME = "roshi.teams.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8825
DEFAULT_MCP_HTTP_PORT = 8925

SUPPORTED_SCOPES: tuple[str, ...] = (
    "teams",
    "chats",
    "meetings",
    "files",
)

SCOPE_META: dict[str, dict[str, str]] = {
    "teams": {
        "label": "Teams & Channels",
        "web_url": "https://teams.microsoft.com/",
        "domain": "teams.microsoft.com",
        "accent": "#7b83eb",
    },
    "chats": {
        "label": "1:1 & Group Chats",
        "web_url": "https://teams.microsoft.com/",
        "domain": "teams.microsoft.com",
        "accent": "#38bdf8",
    },
    "meetings": {
        "label": "Meeting Transcripts",
        "web_url": "https://teams.microsoft.com/",
        "domain": "teams.microsoft.com",
        "accent": "#d4a853",
    },
    "files": {
        "label": "Shared Files",
        "web_url": "https://teams.microsoft.com/",
        "domain": "teams.microsoft.com",
        "accent": "#34d399",
    },
}
