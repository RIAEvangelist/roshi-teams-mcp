"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Teams MCP.

Stores accounts, teams, channels, 1:1 & group chats, messages, meeting transcripts,
shared files, staged drafts, watch rules, and immutable audit logs under
`<TWiN/Roshi-MCP>/teams/vault/teams_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages or transcripts if edited or deleted remotely;
    preserves `original_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `TeamsPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import SUPPORTED_SCOPES
from .config import ensure_private_dir, get_default_exports_dir, get_default_vault_dir, mask_secret
from .policy import TeamsPolicy, load_policy


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class TeamsVault:
    """SQLite FTS5 vault spanning Microsoft Teams, Channels, Chats, Meeting Transcripts, and Files."""

    def __init__(self, db_path: Path | None = None, *, config_dir: Path | None = None) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "teams_vault.db")).resolve()
        self.config_dir = config_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    tenant_id TEXT DEFAULT '',
                    user_id TEXT DEFAULT '',
                    email TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    account_type TEXT DEFAULT 'work',
                    connection_mode TEXT DEFAULT 'twin_bridge',
                    profile_directory TEXT DEFAULT '',
                    browser_id TEXT DEFAULT 'chrome',
                    token_configured INTEGER DEFAULT 0,
                    token_preview TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS teams (
                    team_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    external_team_id TEXT DEFAULT '',
                    display_name TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    visibility TEXT DEFAULT 'private',
                    web_url TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS channels (
                    channel_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    external_channel_id TEXT DEFAULT '',
                    display_name TEXT NOT NULL,
                    membership_type TEXT DEFAULT 'standard',
                    description TEXT DEFAULT '',
                    web_url TEXT DEFAULT '',
                    last_activity_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS chats (
                    chat_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    external_chat_id TEXT DEFAULT '',
                    chat_type TEXT DEFAULT 'oneOnOne',
                    topic TEXT DEFAULT '',
                    participants_json TEXT DEFAULT '[]',
                    web_url TEXT DEFAULT '',
                    unread_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL DEFAULT 'chats',
                    team_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    chat_id TEXT DEFAULT '',
                    parent_message_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_message_id TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    sender_id TEXT DEFAULT '',
                    subject TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    original_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    attachments_json TEXT DEFAULT '[]',
                    reactions_json TEXT DEFAULT '[]',
                    sent_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transcripts (
                    transcript_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    meeting_id TEXT DEFAULT '',
                    chat_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    external_transcript_id TEXT DEFAULT '',
                    title TEXT NOT NULL,
                    organizer TEXT DEFAULT '',
                    meeting_date TEXT DEFAULT '',
                    participants_json TEXT DEFAULT '[]',
                    segments_json TEXT DEFAULT '[]',
                    full_text TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    sha256 TEXT NOT NULL,
                    raw_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS files (
                    file_id TEXT PRIMARY KEY,
                    scope TEXT DEFAULT 'files',
                    team_id TEXT DEFAULT '',
                    channel_id TEXT DEFAULT '',
                    chat_id TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    external_item_id TEXT DEFAULT '',
                    name TEXT NOT NULL,
                    mime_type TEXT DEFAULT '',
                    size_bytes INTEGER DEFAULT 0,
                    web_url TEXT DEFAULT '',
                    local_path TEXT DEFAULT '',
                    uploaded_by TEXT DEFAULT '',
                    modified_at TEXT DEFAULT '',
                    sha256 TEXT NOT NULL,
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    kind TEXT NOT NULL,
                    target_id TEXT DEFAULT '',
                    target_label TEXT DEFAULT '',
                    subject TEXT DEFAULT '',
                    body TEXT DEFAULT '',
                    attachments_json TEXT DEFAULT '[]',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    published_external_id TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    scope TEXT DEFAULT 'all',
                    keyword TEXT DEFAULT '',
                    sender_filter TEXT DEFAULT '',
                    team_or_channel TEXT DEFAULT '',
                    action TEXT DEFAULT 'notify_agent_board',
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    scope TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    scope,
                    account_id UNINDEXED,
                    author,
                    title,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_channels_team ON channels(team_id);
                CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel_id, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_scope ON messages(scope, sent_at DESC);
                CREATE INDEX IF NOT EXISTS idx_transcripts_date ON transcripts(meeting_date DESC);
                CREATE INDEX IF NOT EXISTS idx_files_scope ON files(team_id, channel_id, chat_id);
                """
            )

    def _policy(self, policy: TeamsPolicy | None = None) -> TeamsPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        scope: str,
        account_id: str,
        author: str,
        title: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute("DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?", (item_type, item_id))
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, scope, account_id, author, title, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, scope, account_id, author, title, body, timestamp),
        )

    # ── Accounts ─────────────────────────────────────────────────────────────

    def upsert_account(
        self,
        *,
        account_id: str | None = None,
        tenant_id: str = "",
        user_id: str = "",
        email: str = "",
        display_name: str = "",
        account_type: str = "work",
        connection_mode: str = "twin_bridge",
        profile_directory: str = "",
        browser_id: str = "chrome",
        token_configured: bool | None = None,
        token_preview: str = "",
        status: str = "connected",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        aid = account_id or f"teams:{email or display_name or 'default'}".lower().replace(" ", "_")
        preview = mask_secret(token_preview) if token_preview else ""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if row:
                cur_meta = json.loads(row["metadata_json"] or "{}")
                if metadata:
                    cur_meta.update(metadata)
                tok_cfg = int(token_configured) if token_configured is not None else int(row["token_configured"])
                tok_prev = preview or row["token_preview"]
                conn.execute(
                    """
                    UPDATE accounts SET
                        tenant_id = COALESCE(NULLIF(?, ''), tenant_id),
                        user_id = COALESCE(NULLIF(?, ''), user_id),
                        email = COALESCE(NULLIF(?, ''), email),
                        display_name = COALESCE(NULLIF(?, ''), display_name),
                        account_type = ?,
                        connection_mode = ?,
                        profile_directory = COALESCE(NULLIF(?, ''), profile_directory),
                        browser_id = COALESCE(NULLIF(?, ''), browser_id),
                        token_configured = ?,
                        token_preview = ?,
                        status = ?,
                        last_synced_at = ?,
                        metadata_json = ?,
                        updated_at = ?
                    WHERE account_id = ?
                    """,
                    (
                        tenant_id,
                        user_id,
                        email,
                        display_name,
                        account_type,
                        connection_mode,
                        profile_directory,
                        browser_id,
                        tok_cfg,
                        tok_prev,
                        status,
                        now,
                        json.dumps(cur_meta),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, tenant_id, user_id, email, display_name, account_type,
                        connection_mode, profile_directory, browser_id, token_configured,
                        token_preview, status, last_synced_at, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        tenant_id,
                        user_id,
                        email,
                        display_name or email or aid,
                        account_type,
                        connection_mode,
                        profile_directory,
                        browser_id,
                        int(bool(token_configured)),
                        preview,
                        status,
                        now,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
        return self.get_account(aid) or {"account_id": aid}

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            return self._row_to_account(row) if row else None

    def list_accounts(self) -> list[dict[str, Any]]:
        pol = self._policy()
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM accounts ORDER BY updated_at DESC").fetchall()
        return [
            self._row_to_account(r)
            for r in rows
            if not pol.is_ignored(account_id=r["account_id"])
        ]

    @staticmethod
    def _row_to_account(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["token_configured"] = bool(d.get("token_configured"))
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    # ── Teams, Channels & Chats ──────────────────────────────────────────────

    def upsert_team(
        self,
        *,
        display_name: str,
        account_id: str = "",
        external_team_id: str = "",
        team_id: str | None = None,
        description: str = "",
        visibility: str = "private",
        web_url: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        tid = team_id or (
            f"tm_{_sha256_text(f'{account_id}|{external_team_id or display_name}')[:16]}"
        )
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO teams (
                    team_id, account_id, external_team_id, display_name,
                    description, visibility, web_url, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(team_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    description = COALESCE(NULLIF(excluded.description, ''), teams.description),
                    visibility = excluded.visibility,
                    web_url = COALESCE(NULLIF(excluded.web_url, ''), teams.web_url),
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    tid,
                    account_id,
                    external_team_id,
                    display_name,
                    description,
                    visibility,
                    web_url,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM teams WHERE team_id = ?", (tid,)).fetchone()
        return self._row_to_team(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_team(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def list_teams(self, *, account_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        pol = self._policy()
        pol.assert_scope_allowed("teams")
        clauses: list[str] = []
        params: list[Any] = []
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM teams {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], team_name=r["display_name"]):
                continue
            item = self._row_to_team(r)
            item["display_name"] = pol.redact_text(item["display_name"])
            item["description"] = pol.redact_text(item["description"])
            out.append(item)
        return out

    def upsert_channel(
        self,
        *,
        team_id: str,
        display_name: str,
        account_id: str = "",
        external_channel_id: str = "",
        channel_id: str | None = None,
        membership_type: str = "standard",
        description: str = "",
        web_url: str = "",
        last_activity_at: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cid = channel_id or (
            f"ch_{_sha256_text(f'{team_id}|{external_channel_id or display_name}')[:16]}"
        )
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO channels (
                    channel_id, team_id, account_id, external_channel_id, display_name,
                    membership_type, description, web_url, last_activity_at, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(channel_id) DO UPDATE SET
                    display_name = excluded.display_name,
                    membership_type = excluded.membership_type,
                    description = COALESCE(NULLIF(excluded.description, ''), channels.description),
                    web_url = COALESCE(NULLIF(excluded.web_url, ''), channels.web_url),
                    last_activity_at = COALESCE(NULLIF(excluded.last_activity_at, ''), channels.last_activity_at),
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    team_id,
                    account_id,
                    external_channel_id,
                    display_name,
                    membership_type,
                    description,
                    web_url,
                    last_activity_at or now,
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                item_type="channel",
                item_id=cid,
                scope="teams",
                account_id=account_id,
                author=team_id,
                title=display_name,
                body=description or display_name,
                timestamp=last_activity_at or now,
            )
            row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
        return self._row_to_channel(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_channel(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def list_channels(self, *, team_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        pol = self._policy()
        pol.assert_scope_allowed("teams")
        clauses: list[str] = []
        params: list[Any] = []
        if team_id:
            clauses.append("c.team_id = ?")
            params.append(team_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT c.*, COALESCE(t.display_name, '') AS team_name
                FROM channels c
                LEFT JOIN teams t ON t.team_id = c.team_id
                {where}
                ORDER BY c.last_activity_at DESC, c.updated_at DESC LIMIT ?
                """,
                (*params, limit),
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                team_name=r["team_name"],
                channel_name=r["display_name"],
            ):
                continue
            item = self._row_to_channel(r)
            item["display_name"] = pol.redact_text(item["display_name"])
            item["description"] = pol.redact_text(item["description"])
            out.append(item)
        return out

    def upsert_chat(
        self,
        *,
        chat_type: str = "oneOnOne",
        topic: str = "",
        account_id: str = "",
        external_chat_id: str = "",
        chat_id: str | None = None,
        participants: list[str] | None = None,
        web_url: str = "",
        unread_count: int = 0,
        last_message_at: str = "",
        last_snippet: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        parts = list(participants or [])
        key_seed = external_chat_id or topic or "|".join(sorted(parts)) or str(uuid.uuid4())
        cid = chat_id or f"chat_{_sha256_text(f'{account_id}|{key_seed}')[:16]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO chats (
                    chat_id, account_id, external_chat_id, chat_type, topic,
                    participants_json, web_url, unread_count, last_message_at,
                    last_snippet, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                    topic = COALESCE(NULLIF(excluded.topic, ''), chats.topic),
                    participants_json = excluded.participants_json,
                    web_url = COALESCE(NULLIF(excluded.web_url, ''), chats.web_url),
                    unread_count = excluded.unread_count,
                    last_message_at = COALESCE(NULLIF(excluded.last_message_at, ''), chats.last_message_at),
                    last_snippet = COALESCE(NULLIF(excluded.last_snippet, ''), chats.last_snippet),
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cid,
                    account_id,
                    external_chat_id,
                    chat_type,
                    topic or (", ".join(parts[:3]) if parts else cid),
                    json.dumps(parts),
                    web_url,
                    int(unread_count),
                    last_message_at or now,
                    last_snippet[:240],
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (cid,)).fetchone()
        return self._row_to_chat(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_chat(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["participants"] = json.loads(d.pop("participants_json", "[]") or "[]")
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def list_chats(self, *, chat_type: str | None = None, account_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        pol = self._policy()
        pol.assert_scope_allowed("chats")
        clauses: list[str] = []
        params: list[Any] = []
        if chat_type:
            clauses.append("chat_type = ?")
            params.append(chat_type)
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM chats {where} ORDER BY last_message_at DESC, updated_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], chat_id=r["chat_id"], contact=r["topic"], text=r["last_snippet"]):
                continue
            item = self._row_to_chat(r)
            item["topic"] = pol.redact_text(item["topic"])
            item["last_snippet"] = pol.redact_text(item["last_snippet"])
            out.append(item)
        return out

    # ── Messages (Channel Posts + Replies + 1:1/Group Chat Messages) ─────────

    def upsert_message(
        self,
        *,
        scope: str = "chats",
        team_id: str = "",
        channel_id: str = "",
        chat_id: str = "",
        parent_message_id: str = "",
        account_id: str = "",
        external_message_id: str = "",
        sender_name: str = "",
        sender_id: str = "",
        subject: str = "",
        body: str = "",
        attachments: list[dict[str, Any]] | None = None,
        reactions: list[dict[str, Any]] | None = None,
        sent_at: str = "",
        deleted_remotely_at: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        eff_sent = sent_at or now
        mid = (
            f"msg_{_sha256_text(f'{scope}|{channel_id}|{chat_id}|{external_message_id}')[:16]}"
            if external_message_id
            else f"msg_{_sha256_text(f'{scope}|{channel_id}|{chat_id}|{sender_name}|{eff_sent}|{body[:64]}')[:16]}"
        )
        digest = _sha256_text(f"{scope}|{channel_id}|{chat_id}|{sender_name}|{eff_sent}|{subject}|{body}")
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                old_body = existing["body"] or ""
                edits = json.loads(existing["edit_history_json"] or "[]")
                if body and body != old_body:
                    edits.append({"previous_body": old_body, "captured_at": now})
                eff_body = body or old_body
                conn.execute(
                    """
                    UPDATE messages SET
                        subject = COALESCE(NULLIF(?, ''), subject),
                        body = ?,
                        edit_history_json = ?,
                        attachments_json = ?,
                        reactions_json = ?,
                        deleted_remotely_at = COALESCE(NULLIF(?, ''), deleted_remotely_at),
                        sha256 = ?,
                        raw_json = ?,
                        updated_at = ?
                    WHERE message_id = ?
                    """,
                    (
                        subject,
                        eff_body,
                        json.dumps(edits),
                        json.dumps(attachments or []),
                        json.dumps(reactions or []),
                        deleted_remotely_at,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, scope, team_id, channel_id, chat_id, parent_message_id,
                        account_id, external_message_id, sender_name, sender_id, subject,
                        body, original_text, edit_history_json, attachments_json, reactions_json,
                        sent_at, deleted_remotely_at, source, sha256, raw_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        scope,
                        team_id,
                        channel_id,
                        chat_id,
                        parent_message_id,
                        account_id,
                        external_message_id,
                        sender_name,
                        sender_id,
                        subject,
                        body,
                        body,
                        json.dumps(attachments or []),
                        json.dumps(reactions or []),
                        eff_sent,
                        deleted_remotely_at,
                        source,
                        digest,
                        json.dumps(raw or {}),
                        now,
                        now,
                    ),
                )
            if chat_id:
                conn.execute(
                    "UPDATE chats SET last_message_at = ?, last_snippet = ?, updated_at = ? WHERE chat_id = ?",
                    (eff_sent, body[:240], now, chat_id),
                )
            if channel_id:
                conn.execute(
                    "UPDATE channels SET last_activity_at = ?, updated_at = ? WHERE channel_id = ?",
                    (eff_sent, now, channel_id),
                )
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                scope=scope,
                account_id=account_id,
                author=sender_name or sender_id,
                title=subject,
                body=body,
                timestamp=eff_sent,
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(scope=scope, sender=sender_name, text=f"{subject}\n{body}")
        return self._row_to_message(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["edit_history"] = json.loads(d.pop("edit_history_json", "[]") or "[]")
        d["attachments"] = json.loads(d.pop("attachments_json", "[]") or "[]")
        d["reactions"] = json.loads(d.pop("reactions_json", "[]") or "[]")
        d.pop("raw_json", None)
        return d

    def get_messages(
        self,
        *,
        chat_id: str | None = None,
        channel_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        clauses: list[str] = []
        params: list[Any] = []
        if chat_id:
            pol.assert_allowed(scope="chats", chat_id=chat_id)
            clauses.append("chat_id = ?")
            params.append(chat_id)
        if channel_id:
            pol.assert_allowed(scope="teams")
            clauses.append("channel_id = ?")
            params.append(channel_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM messages {where} ORDER BY sent_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_ignored(
                account_id=r["account_id"],
                chat_id=r["chat_id"],
                contact=r["sender_name"],
                text=r["body"],
            ):
                continue
            item = self._row_to_message(r)
            item["subject"] = pol.redact_text(item["subject"])
            item["body"] = pol.redact_text(item["body"])
            item["original_text"] = pol.redact_text(item["original_text"])
            out.append(item)
        return out

    # ── Meeting Transcripts & Captions ───────────────────────────────────────

    def upsert_transcript(
        self,
        *,
        title: str,
        account_id: str = "",
        meeting_id: str = "",
        chat_id: str = "",
        channel_id: str = "",
        external_transcript_id: str = "",
        organizer: str = "",
        meeting_date: str = "",
        participants: list[str] | None = None,
        segments: list[dict[str, Any]] | None = None,
        full_text: str = "",
        source: str = "live_sync",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        eff_date = meeting_date or now
        segs = list(segments or [])
        text_body = full_text or "\n".join(
            f"[{s.get('start', '')}] {s.get('speaker', 'Speaker')}: {s.get('text', '')}".strip()
            for s in segs
            if s.get("text")
        )
        key_seed = external_transcript_id or meeting_id or f"{title}|{eff_date}"
        tid = f"tr_{_sha256_text(f'{account_id}|{key_seed}')[:16]}"
        digest = _sha256_text(f"{title}|{organizer}|{eff_date}|{text_body}")
        parts = list(participants or [])
        if not parts and segs:
            seen: list[str] = []
            for s in segs:
                sp = str(s.get("speaker") or "").strip()
                if sp and sp not in seen:
                    seen.append(sp)
            parts = seen
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO transcripts (
                    transcript_id, account_id, meeting_id, chat_id, channel_id,
                    external_transcript_id, title, organizer, meeting_date,
                    participants_json, segments_json, full_text, source, sha256,
                    raw_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(transcript_id) DO UPDATE SET
                    title = excluded.title,
                    organizer = COALESCE(NULLIF(excluded.organizer, ''), transcripts.organizer),
                    participants_json = excluded.participants_json,
                    segments_json = excluded.segments_json,
                    full_text = excluded.full_text,
                    sha256 = excluded.sha256,
                    raw_json = excluded.raw_json,
                    updated_at = excluded.updated_at
                """,
                (
                    tid,
                    account_id,
                    meeting_id,
                    chat_id,
                    channel_id,
                    external_transcript_id,
                    title,
                    organizer,
                    eff_date,
                    json.dumps(parts),
                    json.dumps(segs),
                    text_body,
                    source,
                    digest,
                    json.dumps(raw or {}),
                    now,
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                item_type="transcript",
                item_id=tid,
                scope="meetings",
                account_id=account_id,
                author=organizer or ", ".join(parts[:3]),
                title=title,
                body=text_body,
                timestamp=eff_date,
            )
            row = conn.execute("SELECT * FROM transcripts WHERE transcript_id = ?", (tid,)).fetchone()
        self._evaluate_watch_rules(scope="meetings", sender=organizer, text=f"{title}\n{text_body}")
        return self._row_to_transcript(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_transcript(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["participants"] = json.loads(d.pop("participants_json", "[]") or "[]")
        d["segments"] = json.loads(d.pop("segments_json", "[]") or "[]")
        d.pop("raw_json", None)
        return d

    def list_transcripts(self, *, chat_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        pol = self._policy()
        pol.assert_scope_allowed("meetings")
        clauses: list[str] = []
        params: list[Any] = []
        if chat_id:
            clauses.append("chat_id = ?")
            params.append(chat_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM transcripts {where} ORDER BY meeting_date DESC, updated_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        out = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], chat_id=r["chat_id"], contact=r["organizer"], text=r["full_text"]):
                continue
            item = self._row_to_transcript(r)
            item["title"] = pol.redact_text(item["title"])
            item["full_text"] = pol.redact_text(item["full_text"])
            out.append(item)
        return out

    # ── Shared Files ─────────────────────────────────────────────────────────

    def upsert_file(
        self,
        *,
        name: str,
        account_id: str = "",
        team_id: str = "",
        channel_id: str = "",
        chat_id: str = "",
        external_item_id: str = "",
        mime_type: str = "",
        size_bytes: int = 0,
        web_url: str = "",
        local_path: str = "",
        uploaded_by: str = "",
        modified_at: str = "",
        sha256: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        eff_mod = modified_at or now
        fid = f"fil_{_sha256_text(f'{account_id}|{team_id}|{channel_id}|{chat_id}|{external_item_id or name}')[:16]}"
        digest = sha256 or (
            _sha256_file(Path(local_path)) if local_path and Path(local_path).is_file() else _sha256_text(f"{name}|{web_url}|{size_bytes}")
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO files (
                    file_id, scope, team_id, channel_id, chat_id, account_id,
                    external_item_id, name, mime_type, size_bytes, web_url, local_path,
                    uploaded_by, modified_at, sha256, metadata_json, created_at, updated_at
                ) VALUES (?, 'files', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_id) DO UPDATE SET
                    name = excluded.name,
                    mime_type = COALESCE(NULLIF(excluded.mime_type, ''), files.mime_type),
                    size_bytes = excluded.size_bytes,
                    web_url = COALESCE(NULLIF(excluded.web_url, ''), files.web_url),
                    local_path = COALESCE(NULLIF(excluded.local_path, ''), files.local_path),
                    uploaded_by = COALESCE(NULLIF(excluded.uploaded_by, ''), files.uploaded_by),
                    modified_at = excluded.modified_at,
                    sha256 = excluded.sha256,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    fid,
                    team_id,
                    channel_id,
                    chat_id,
                    account_id,
                    external_item_id,
                    name,
                    mime_type,
                    int(size_bytes),
                    web_url,
                    local_path,
                    uploaded_by,
                    eff_mod,
                    digest,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                item_type="file",
                item_id=fid,
                scope="files",
                account_id=account_id,
                author=uploaded_by,
                title=name,
                body=f"{name} {mime_type} {web_url}".strip(),
                timestamp=eff_mod,
            )
            row = conn.execute("SELECT * FROM files WHERE file_id = ?", (fid,)).fetchone()
        return self._row_to_file(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_file(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def list_files(
        self,
        *,
        team_id: str | None = None,
        channel_id: str | None = None,
        chat_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        pol.assert_scope_allowed("files")
        clauses: list[str] = []
        params: list[Any] = []
        if team_id:
            clauses.append("team_id = ?")
            params.append(team_id)
        if channel_id:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        if chat_id:
            clauses.append("chat_id = ?")
            params.append(chat_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM files {where} ORDER BY modified_at DESC, updated_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [
            self._row_to_file(r)
            for r in rows
            if not pol.is_ignored(account_id=r["account_id"], contact=r["uploaded_by"], text=r["name"])
        ]

    # ── FTS5 Search ──────────────────────────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        scope: str | None = None,
        item_type: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        if scope:
            pol.assert_scope_allowed(scope)
        clean_q = " ".join(
            tok for tok in "".join(ch if ch.isalnum() or ch in " _-" else " " for ch in str(query or "")).split() if tok
        )
        if not clean_q:
            return []
        fts_query = " ".join(f'"{tok}"*' for tok in clean_q.split())
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [fts_query]
        if scope and scope in SUPPORTED_SCOPES:
            clauses.append("scope = ?")
            params.append(scope)
        if item_type:
            clauses.append("item_type = ?")
            params.append(item_type)
        where = " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT item_type, item_id, scope, account_id, author, title,
                       snippet(vault_fts, 6, '[', ']', '...', 18) AS snippet,
                       body, timestamp
                FROM vault_fts
                WHERE {where}
                ORDER BY rank
                LIMIT ?
                """,
                (*params, int(max(1, min(limit, 200)))),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_scope_allowed(r["scope"]):
                continue
            if pol.is_ignored(account_id=r["account_id"], contact=r["author"], text=r["body"]):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "scope": r["scope"],
                    "author": pol.redact_text(r["author"]),
                    "title": pol.redact_text(r["title"]),
                    "snippet": pol.redact_text(r["snippet"]),
                    "timestamp": r["timestamp"],
                }
            )
        return results

    # ── Drafts, Watch Rules, Audit Log & Archive Export ──────────────────────

    def save_draft(
        self,
        *,
        scope: str,
        kind: str,
        body: str,
        account_id: str = "",
        target_id: str = "",
        target_label: str = "",
        subject: str = "",
        attachments: list[str] | None = None,
        status: str = "dry_run_preview",
        draft_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        did = draft_id or f"drf_{uuid.uuid4().hex[:12]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO drafts (
                    draft_id, scope, account_id, kind, target_id, target_label,
                    subject, body, attachments_json, status, last_preview_at,
                    metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(draft_id) DO UPDATE SET
                    target_id = excluded.target_id,
                    target_label = excluded.target_label,
                    subject = excluded.subject,
                    body = excluded.body,
                    attachments_json = excluded.attachments_json,
                    status = excluded.status,
                    last_preview_at = excluded.last_preview_at,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    did,
                    scope,
                    account_id,
                    kind,
                    target_id,
                    target_label,
                    subject,
                    body,
                    json.dumps(attachments or []),
                    status,
                    now,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._row_to_draft(row)  # type: ignore[arg-type]

    @staticmethod
    def _row_to_draft(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["attachments"] = json.loads(d.pop("attachments_json", "[]") or "[]")
        d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
        return d

    def list_drafts(self, *, scope: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if scope:
            clauses.append("scope = ?")
            params.append(scope)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM drafts {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [self._row_to_draft(r) for r in rows]

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def add_watch_rule(
        self,
        *,
        name: str,
        scope: str = "all",
        keyword: str = "",
        sender_filter: str = "",
        team_or_channel: str = "",
        action: str = "notify_agent_board",
    ) -> dict[str, Any]:
        rid = f"wr_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (
                    rule_id, name, scope, keyword, sender_filter, team_or_channel, action, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (rid, name, scope, keyword, sender_filter, team_or_channel, action, now),
            )
            row = conn.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rid,)).fetchone()
        return dict(row)  # type: ignore[arg-type]

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled = ? WHERE rule_id = ?", (int(bool(enabled)), rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _evaluate_watch_rules(self, *, scope: str, sender: str, text: str) -> None:
        low_t = (text or "").lower()
        low_s = (sender or "").lower()
        now = _utc_now()
        with self._connect() as conn:
            rules = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            for r in rules:
                r_scope = str(r["scope"] or "all").lower()
                if r_scope not in ("all", scope.lower()):
                    continue
                kw = str(r["keyword"] or "").strip().lower()
                sf = str(r["sender_filter"] or "").strip().lower()
                if kw and kw not in low_t:
                    continue
                if sf and sf not in low_s:
                    continue
                if not kw and not sf:
                    continue
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, r["rule_id"]),
                )

    def record_audit(
        self,
        *,
        action: str,
        scope: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"aud_{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        payload_str = json.dumps(details or {}, sort_keys=True)
        digest = _sha256_text(f"{action}|{scope}|{account_id}|{summary}|{payload_str}|{now}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (
                    audit_id, action, scope, account_id, dry_run, status, summary, sha256, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, scope, account_id, int(bool(dry_run)), status, summary, digest, payload_str, now),
            )
            row = conn.execute("SELECT * FROM audit_log WHERE audit_id = ?", (aid,)).fetchone()
        return dict(row)  # type: ignore[arg-type]

    def list_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["dry_run"] = bool(d.get("dry_run"))
            d["details"] = json.loads(d.pop("details_json", "{}") or "{}")
            out.append(d)
        return out

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            counts = {
                "accounts": conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "teams": conn.execute("SELECT COUNT(*) FROM teams").fetchone()[0],
                "channels": conn.execute("SELECT COUNT(*) FROM channels").fetchone()[0],
                "chats": conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0],
                "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "transcripts": conn.execute("SELECT COUNT(*) FROM transcripts").fetchone()[0],
                "files": conn.execute("SELECT COUNT(*) FROM files").fetchone()[0],
                "drafts": conn.execute("SELECT COUNT(*) FROM drafts").fetchone()[0],
                "watch_rules": conn.execute("SELECT COUNT(*) FROM watch_rules").fetchone()[0],
            }
            by_scope = {
                "teams": {"teams": counts["teams"], "channels": counts["channels"]},
                "chats": {"chats": counts["chats"], "messages": counts["messages"]},
                "meetings": {"transcripts": counts["transcripts"]},
                "files": {"files": counts["files"]},
            }
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "by_scope": by_scope,
        }

    def export_archive_bundle(
        self,
        *,
        scope: str | None = None,
        output_dir: Path | None = None,
        label: str = "teams-archive",
    ) -> dict[str, Any]:
        pol = self._policy()
        if scope:
            pol.assert_scope_allowed(scope)
        base_dir = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bundle_dir = ensure_private_dir(base_dir / f"{label}_{stamp}")

        teams_list = self.list_teams(limit=500) if not scope or scope == "teams" else []
        channels_list = self.list_channels(limit=1000) if not scope or scope == "teams" else []
        chats_list = self.list_chats(limit=500) if not scope or scope == "chats" else []
        messages_list = self.get_messages(limit=5000) if not scope or scope in ("teams", "chats") else []
        if scope in ("teams", "chats"):
            messages_list = [m for m in messages_list if m.get("scope") == scope]
        transcripts_list = self.list_transcripts(limit=500) if not scope or scope == "meetings" else []
        files_list = self.list_files(limit=1000) if not scope or scope == "files" else []

        (bundle_dir / "teams_and_channels.json").write_text(
            json.dumps({"teams": teams_list, "channels": channels_list}, indent=2), encoding="utf-8"
        )
        (bundle_dir / "messages.json").write_text(json.dumps(messages_list, indent=2), encoding="utf-8")
        (bundle_dir / "transcripts.json").write_text(json.dumps(transcripts_list, indent=2), encoding="utf-8")
        (bundle_dir / "files.json").write_text(json.dumps(files_list, indent=2), encoding="utf-8")

        with (bundle_dir / "vault.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["item_type", "scope", "author", "title", "body", "timestamp", "sha256"])
            for m in messages_list:
                w.writerow(["message", m["scope"], m["sender_name"], m["subject"], m["body"], m["sent_at"], m["sha256"]])
            for t in transcripts_list:
                w.writerow(["transcript", "meetings", t["organizer"], t["title"], t["full_text"], t["meeting_date"], t["sha256"]])

        md_lines = [
            "# Roshi's Teams MCP — Verified Local Archive",
            f"- Exported (UTC): `{_utc_now()}`",
            f"- Scope: `{scope or 'all'}`",
            f"- Teams: `{len(teams_list)}` · Channels: `{len(channels_list)}` · Chats: `{len(chats_list)}`",
            f"- Messages: `{len(messages_list)}` · Transcripts: `{len(transcripts_list)}` · Files: `{len(files_list)}`",
            "",
            "## Messages",
        ]
        for m in messages_list[:200]:
            md_lines.append(f"- **[{m['scope']}] {m['sender_name']}** ({m['sent_at']}): {m['body']}")
        md_lines.append("\n## Meeting Transcripts")
        for t in transcripts_list[:50]:
            md_lines.append(f"### {t['title']} ({t['meeting_date']})\n{t['full_text'][:1000]}")
        (bundle_dir / "summary.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        manifest_files = []
        for fname in ("teams_and_channels.json", "messages.json", "transcripts.json", "files.json", "vault.csv", "summary.md"):
            fp = bundle_dir / fname
            manifest_files.append({"name": fname, "size_bytes": fp.stat().st_size, "sha256": _sha256_file(fp)})

        manifest = {
            "service": "roshi-teams-mcp",
            "exported_at": _utc_now(),
            "scope": scope or "all",
            "counts": {
                "teams": len(teams_list),
                "channels": len(channels_list),
                "chats": len(chats_list),
                "messages": len(messages_list),
                "transcripts": len(transcripts_list),
                "files": len(files_list),
            },
            "files": manifest_files,
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(manifest_path)

        self.record_audit(
            action="export_archive_bundle",
            scope=scope or "all",
            dry_run=False,
            summary=f"Exported {len(messages_list)} messages & {len(transcripts_list)} transcripts",
            details={"bundle_dir": str(bundle_dir), "manifest_sha256": manifest_sha},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest_sha,
            "counts": manifest["counts"],
        }
