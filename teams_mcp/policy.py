"""CLI-lockable privacy, scope, ignore lists, redaction & outbound-mutation safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/teams/state/policy.json`.

Security invariants:
  - Outbound mutations (sending channel posts, replying to threads, sending 1:1/group chat
    messages, creating channels) ALWAYS default to `dry_run=True` and require explicit
    `dry_run=False, confirm=True` — AND are completely blocked if `read_only_mode=True`.
  - When locked from the CLI (`roshi-teams-cli policy lock`), no AI agent can weaken
    ignore lists, redaction rules, `read_only_mode`, or allowed scopes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SUPPORTED_SCOPES
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Teams privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Teams safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "ms_graph_jwt", "pattern": r"\beyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{8,}\b", "replacement": "[REDACTED-JWT]"},
    {"name": "ms_refresh_token", "pattern": r"\bM\.R3_[A-Za-z0-9_\-\.]{16,}\b", "replacement": "[REDACTED-MS-TOKEN]"},
    {"name": "otp_code", "pattern": r"(?i)\b(?:confirmation|verification|security|login|mfa)\s+code(?:\s+is)?[:\s]+(\d{4,8})\b", "replacement": "[REDACTED-2FA-CODE]"},
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class TeamsPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 10
    allowed_scopes: list[str] = field(default_factory=lambda: list(SUPPORTED_SCOPES))
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_teams: list[str] = field(default_factory=list)
    ignored_channels: list[str] = field(default_factory=list)
    ignored_chats: list[str] = field(default_factory=list)
    ignored_contacts: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, self.max_batch_mutations)),
            "allowed_scopes": [s for s in self.allowed_scopes if s in SUPPORTED_SCOPES] or list(SUPPORTED_SCOPES),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_teams": list(self.ignored_teams),
            "ignored_channels": list(self.ignored_channels),
            "ignored_chats": list(self.ignored_chats),
            "ignored_contacts": list(self.ignored_contacts),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_scope_allowed(self, scope: str) -> bool:
        s = str(scope or "").strip().lower()
        if not s:
            return True
        return s in {x.strip().lower() for x in self.allowed_scopes}

    def assert_scope_allowed(self, scope: str) -> None:
        if scope and not self.is_scope_allowed(scope):
            raise PolicyViolationError(
                f"Scope {scope!r} is disabled in Roshi's Teams MCP privacy policy."
            )

    def is_ignored(
        self,
        *,
        account_id: str = "",
        team_name: str = "",
        channel_name: str = "",
        chat_id: str = "",
        contact: str = "",
        text: str = "",
    ) -> bool:
        if account_id and account_id.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if team_name:
            low_tm = team_name.strip().lower()
            for pat in self.ignored_teams:
                clean = pat.strip().lower()
                if clean and clean in low_tm:
                    return True
        if channel_name:
            low_ch = channel_name.strip().lower()
            for pat in self.ignored_channels:
                clean = pat.strip().lower()
                if clean and clean in low_ch:
                    return True
        if chat_id and chat_id.strip().lower() in {c.strip().lower() for c in self.ignored_chats}:
            return True
        if contact:
            low_c = contact.strip().lower()
            for pat in self.ignored_contacts:
                clean = pat.strip().lower()
                if clean and clean in low_c:
                    return True
        if text:
            low_t = text.lower()
            for kw in self.ignored_keywords:
                clean = kw.strip().lower()
                if clean and clean in low_t:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        scope: str = "",
        account_id: str = "",
        team_name: str = "",
        channel_name: str = "",
        chat_id: str = "",
        contact: str = "",
        text: str = "",
    ) -> None:
        if scope:
            self.assert_scope_allowed(scope)
        if self.is_ignored(
            account_id=account_id,
            team_name=team_name,
            channel_name=channel_name,
            chat_id=chat_id,
            contact=contact,
            text=text,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Teams MCP privacy/ignore policy."
            )

    def assert_mutation_allowed(
        self,
        operation: str,
        *,
        scope: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        account_id: str = "",
        team_name: str = "",
        channel_name: str = "",
        chat_id: str = "",
        contact: str = "",
    ) -> None:
        self.assert_allowed(
            scope=scope,
            account_id=account_id,
            team_name=team_name,
            channel_name=channel_name,
            chat_id=chat_id,
            contact=contact,
        )
        if not dry_run:
            if self.read_only_mode:
                raise PolicyViolationError(
                    f"Mutation {operation!r} blocked: Roshi's Teams MCP is currently in read_only_mode."
                )
            if self.require_dry_run_confirmation and not confirm:
                raise PolicyViolationError(
                    f"Mutation {operation!r} requires explicit confirmation (dry_run=False, confirm=True) "
                    "after reviewing a dry_run preview."
                )

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> TeamsPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return TeamsPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return TeamsPolicy()
        allowed = [
            str(s).strip().lower()
            for s in raw.get("allowed_scopes", list(SUPPORTED_SCOPES))
            if str(s).strip().lower() in SUPPORTED_SCOPES
        ]
        return TeamsPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_dry_run_confirmation=bool(raw.get("require_dry_run_confirmation", True)),
            max_batch_mutations=int(max(1, raw.get("max_batch_mutations", 10))),
            allowed_scopes=allowed or list(SUPPORTED_SCOPES),
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_teams=[str(x) for x in raw.get("ignored_teams", []) if str(x).strip()],
            ignored_channels=[str(x) for x in raw.get("ignored_channels", []) if str(x).strip()],
            ignored_chats=[str(x) for x in raw.get("ignored_chats", []) if str(x).strip()],
            ignored_contacts=[str(x) for x in raw.get("ignored_contacts", []) if str(x).strip()],
            ignored_keywords=[str(x) for x in raw.get("ignored_keywords", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return TeamsPolicy()


def save_policy(policy: TeamsPolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> TeamsPolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Teams privacy policy is locked via CLI. Unlock it explicitly from `roshi-teams-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)
