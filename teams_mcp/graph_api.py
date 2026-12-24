"""Microsoft Graph API client for Microsoft Teams, Channels, Chats, Meeting Transcripts & Files.

Supports:
  - Encrypted per-account OAuth2 / Bearer token storage under
    `<TWiN/Roshi-MCP>/teams/state/tokens/<slug>.enc.json` (Windows DPAPI / POSIX PBKDF2-HMAC-SHA256).
  - Teams & Channels (`/me/joinedTeams`, `/teams/{team_id}/channels`, channel messages + replies).
  - 1:1 & Group Chats (`/me/chats`, `/chats/{chat_id}/messages`).
  - Online Meeting Transcripts (`/me/onlineMeetings/{meeting_id}/transcripts` + WebVTT content parsing).
  - Shared Files (`/drives/{drive_id}/items` or channel filesFolder).

Safety Invariants:
  - NEVER logs or returns raw access tokens, refresh tokens, or client secrets; scrubs tokens
    from HTTP error messages.
  - All outbound mutations (`send_channel_message`, `reply_to_channel_message`, `send_chat_message`,
    `create_team_channel`) default to `dry_run=True` preview and require `dry_run=False, confirm=True`
    while enforcing `TeamsPolicy` (`read_only_mode`, `allowed_scopes`, ignore lists).
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

import httpx

from .config import TEAMS_GRAPH_BASE_URL, ensure_private_dir, get_default_config_dir, mask_secret
from .crypto import read_encrypted_json, write_encrypted_json
from .importers import parse_webvtt_transcript, strip_teams_html
from .policy import TeamsPolicy, load_policy
from .vault import TeamsVault

_TOKEN_SCRUB_RE = re.compile(
    r"(?:Bearer\s+|access_token=|refresh_token=|client_secret=)[^\s&\"]+|\beyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{6,}\b|\bM\.R3_[A-Za-z0-9_\-\.]{12,}\b"
)


def _scrub_tokens(text: str) -> str:
    return _TOKEN_SCRUB_RE.sub("[REDACTED-TOKEN]", str(text or ""))


def _slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in (value or "default").strip().lower())[:64]


def _token_path(account_id: str, config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    return base / f"{_slug(account_id)}.enc.json"


def store_teams_api_credentials(
    *,
    account_id: str,
    access_token: str,
    refresh_token: str = "",
    tenant_id: str = "common",
    client_id: str = "",
    client_secret: str = "",
    user_id: str = "",
    email: str = "",
    display_name: str = "",
    vault: TeamsVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt and store Microsoft Graph API credentials locally."""
    tok = str(access_token or "").strip()
    if not tok:
        raise ValueError("access_token is required.")
    payload = {
        "account_id": account_id,
        "access_token": tok,
        "refresh_token": str(refresh_token or "").strip(),
        "tenant_id": str(tenant_id or "common").strip(),
        "client_id": str(client_id or "").strip(),
        "client_secret": str(client_secret or "").strip(),
        "user_id": str(user_id or "").strip(),
        "email": str(email or "").strip(),
        "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    path = _token_path(account_id, config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)

    if vault is not None:
        vault.upsert_account(
            account_id=account_id,
            tenant_id=tenant_id,
            user_id=user_id,
            email=email,
            display_name=display_name or email or account_id,
            account_type="work",
            connection_mode="graph_api",
            token_configured=True,
            token_preview=tok,
            status="connected",
            metadata={"tenant_id": tenant_id, "has_refresh_token": bool(refresh_token)},
        )
    return {
        "status": "stored_encrypted",
        "account_id": account_id,
        "token_configured": True,
        "token_preview": mask_secret(tok),
        "storage_path": str(path),
    }


def load_teams_api_credentials(account_id: str, config_dir: Path | None = None) -> dict[str, Any]:
    path = _token_path(account_id, config_dir)
    if not path.is_file():
        raise FileNotFoundError(f"No encrypted Teams Graph API credentials found for account {account_id!r}.")
    return read_encrypted_json(path, config_dir=config_dir)


def has_teams_api_credentials(account_id: str, config_dir: Path | None = None) -> bool:
    return _token_path(account_id, config_dir).is_file()


class TeamsGraphClient:
    """HTTP client for Microsoft Graph Teams, Channels, Chats, Transcripts, and Files APIs."""

    def __init__(
        self,
        *,
        vault: TeamsVault | None = None,
        config_dir: Path | None = None,
        policy: TeamsPolicy | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or TeamsVault(config_dir=config_dir)
        self._policy_override = policy
        self.timeout = float(timeout)

    def _policy(self) -> TeamsPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _request(
        self,
        method: str,
        url: str,
        *,
        access_token: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        expect_text: bool = False,
    ) -> Any:
        headers = {"Authorization": f"Bearer {access_token}"}
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.request(method, url, params=params, json=json_body, headers=headers)
            if resp.status_code >= 400:
                err_detail = resp.text
                try:
                    j = resp.json()
                    err_detail = str((j.get("error") or {}).get("message") or resp.text)
                except Exception:
                    pass
                raise RuntimeError(f"Microsoft Graph API error ({resp.status_code}): {_scrub_tokens(err_detail)}")
            if expect_text:
                return resp.text
            return resp.json() if resp.content else {}
        except httpx.HTTPError as exc:
            raise RuntimeError(f"Microsoft Graph request failed: {_scrub_tokens(str(exc))}") from exc

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = load_teams_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        me = self._request("GET", f"{TEAMS_GRAPH_BASE_URL}/me", access_token=tok)
        teams_res = self._request("GET", f"{TEAMS_GRAPH_BASE_URL}/me/joinedTeams", access_token=tok)
        joined = teams_res.get("value") or []
        self.vault.upsert_account(
            account_id=account_id,
            user_id=str(me.get("id") or ""),
            email=str(me.get("mail") or me.get("userPrincipalName") or ""),
            display_name=str(me.get("displayName") or ""),
            connection_mode="graph_api",
            status="connected",
            metadata={"joined_teams_count": len(joined)},
        )
        return {
            "status": "verified",
            "account_id": account_id,
            "profile": {
                "id": me.get("id"),
                "displayName": me.get("displayName"),
                "mail": me.get("mail") or me.get("userPrincipalName"),
            },
            "joined_teams_count": len(joined),
        }

    def sync_graph_account(
        self,
        account_id: str,
        *,
        limit: int = 25,
        include_transcripts: bool = True,
        include_files: bool = True,
    ) -> dict[str, Any]:
        creds = load_teams_api_credentials(account_id, self.config_dir)
        pol = self._policy()
        pol.assert_allowed(account_id=account_id)
        tok = str(creds["access_token"])
        synced = {"teams": 0, "channels": 0, "chats": 0, "messages": 0, "transcripts": 0, "files": 0}

        if pol.is_scope_allowed("teams"):
            teams_res = self._request("GET", f"{TEAMS_GRAPH_BASE_URL}/me/joinedTeams", access_token=tok)
            for tm in (teams_res.get("value") or [])[:limit]:
                ext_tid = str(tm.get("id") or "")
                t_name = str(tm.get("displayName") or ext_tid)
                if pol.is_ignored(account_id=account_id, team_name=t_name):
                    continue
                t_rec = self.vault.upsert_team(
                    display_name=t_name,
                    account_id=account_id,
                    external_team_id=ext_tid,
                    description=str(tm.get("description") or ""),
                    visibility=str(tm.get("visibility") or "private"),
                    web_url=str(tm.get("webUrl") or ""),
                )
                synced["teams"] += 1

                ch_res = self._request("GET", f"{TEAMS_GRAPH_BASE_URL}/teams/{ext_tid}/channels", access_token=tok)
                for ch in (ch_res.get("value") or [])[:limit]:
                    ext_cid = str(ch.get("id") or "")
                    c_name = str(ch.get("displayName") or ext_cid)
                    if pol.is_ignored(account_id=account_id, team_name=t_name, channel_name=c_name):
                        continue
                    c_rec = self.vault.upsert_channel(
                        team_id=t_rec["team_id"],
                        display_name=c_name,
                        account_id=account_id,
                        external_channel_id=ext_cid,
                        membership_type=str(ch.get("membershipType") or "standard"),
                        description=str(ch.get("description") or ""),
                        web_url=str(ch.get("webUrl") or ""),
                    )
                    synced["channels"] += 1

                    msg_res = self._request(
                        "GET",
                        f"{TEAMS_GRAPH_BASE_URL}/teams/{ext_tid}/channels/{ext_cid}/messages",
                        access_token=tok,
                        params={"$top": min(limit, 50)},
                    )
                    for m in msg_res.get("value") or []:
                        body_txt = strip_teams_html(str((m.get("body") or {}).get("content") or ""))
                        if not body_txt:
                            continue
                        sender = str((((m.get("from") or {}).get("user") or {}).get("displayName")) or "")
                        self.vault.upsert_message(
                            scope="teams",
                            team_id=t_rec["team_id"],
                            channel_id=c_rec["channel_id"],
                            account_id=account_id,
                            external_message_id=str(m.get("id") or ""),
                            sender_name=sender,
                            subject=str(m.get("subject") or ""),
                            body=body_txt,
                            attachments=list(m.get("attachments") or []),
                            reactions=list(m.get("reactions") or []),
                            sent_at=str(m.get("createdDateTime") or ""),
                            source="graph_api",
                            raw=m,
                        )
                        synced["messages"] += 1

                    if include_files and pol.is_scope_allowed("files"):
                        try:
                            ff = self._request(
                                "GET",
                                f"{TEAMS_GRAPH_BASE_URL}/teams/{ext_tid}/channels/{ext_cid}/filesFolder",
                                access_token=tok,
                            )
                            drive_id = str((ff.get("parentReference") or {}).get("driveId") or "")
                            item_id = str(ff.get("id") or "")
                            if drive_id and item_id:
                                children = self._request(
                                    "GET",
                                    f"{TEAMS_GRAPH_BASE_URL}/drives/{drive_id}/items/{item_id}/children",
                                    access_token=tok,
                                )
                                for f_item in (children.get("value") or [])[:limit]:
                                    if "file" not in f_item:
                                        continue
                                    self.vault.upsert_file(
                                        name=str(f_item.get("name") or "file"),
                                        account_id=account_id,
                                        team_id=t_rec["team_id"],
                                        channel_id=c_rec["channel_id"],
                                        external_item_id=str(f_item.get("id") or ""),
                                        mime_type=str((f_item.get("file") or {}).get("mimeType") or ""),
                                        size_bytes=int(f_item.get("size") or 0),
                                        web_url=str(f_item.get("webUrl") or ""),
                                        uploaded_by=str((((f_item.get("lastModifiedBy") or {}).get("user") or {}).get("displayName")) or ""),
                                        modified_at=str(f_item.get("lastModifiedDateTime") or ""),
                                    )
                                    synced["files"] += 1
                        except Exception:
                            pass

        if pol.is_scope_allowed("chats"):
            chats_res = self._request(
                "GET",
                f"{TEAMS_GRAPH_BASE_URL}/me/chats",
                access_token=tok,
                params={"$top": min(limit, 50)},
            )
            for ch in chats_res.get("value") or []:
                ext_chat_id = str(ch.get("id") or "")
                topic = str(ch.get("topic") or "")
                c_rec = self.vault.upsert_chat(
                    chat_type=str(ch.get("chatType") or "oneOnOne"),
                    topic=topic,
                    account_id=account_id,
                    external_chat_id=ext_chat_id,
                    web_url=str(ch.get("webUrl") or ""),
                )
                synced["chats"] += 1

                msg_res = self._request(
                    "GET",
                    f"{TEAMS_GRAPH_BASE_URL}/chats/{ext_chat_id}/messages",
                    access_token=tok,
                    params={"$top": min(limit, 50)},
                )
                for m in msg_res.get("value") or []:
                    body_txt = strip_teams_html(str((m.get("body") or {}).get("content") or ""))
                    if not body_txt:
                        continue
                    sender = str((((m.get("from") or {}).get("user") or {}).get("displayName")) or "")
                    self.vault.upsert_message(
                        scope="chats",
                        chat_id=c_rec["chat_id"],
                        account_id=account_id,
                        external_message_id=str(m.get("id") or ""),
                        sender_name=sender,
                        body=body_txt,
                        attachments=list(m.get("attachments") or []),
                        reactions=list(m.get("reactions") or []),
                        sent_at=str(m.get("createdDateTime") or ""),
                        source="graph_api",
                        raw=m,
                    )
                    synced["messages"] += 1

                if include_transcripts and pol.is_scope_allowed("meetings"):
                    meeting_info = ch.get("onlineMeetingInfo") or {}
                    join_url = str(meeting_info.get("joinWebUrl") or "")
                    if join_url:
                        try:
                            om_res = self._request(
                                "GET",
                                f"{TEAMS_GRAPH_BASE_URL}/me/onlineMeetings",
                                access_token=tok,
                                params={"$filter": f"JoinWebUrl eq '{join_url}'"},
                            )
                            for om in om_res.get("value") or []:
                                om_id = str(om.get("id") or "")
                                if not om_id:
                                    continue
                                tr_res = self._request(
                                    "GET",
                                    f"{TEAMS_GRAPH_BASE_URL}/me/onlineMeetings/{om_id}/transcripts",
                                    access_token=tok,
                                )
                                for tr in tr_res.get("value") or []:
                                    tr_id = str(tr.get("id") or "")
                                    vtt_txt = self._request(
                                        "GET",
                                        f"{TEAMS_GRAPH_BASE_URL}/me/onlineMeetings/{om_id}/transcripts/{tr_id}/content",
                                        access_token=tok,
                                        params={"$format": "text/vtt"},
                                        expect_text=True,
                                    )
                                    segs = parse_webvtt_transcript(str(vtt_txt))
                                    self.vault.upsert_transcript(
                                        title=str(om.get("subject") or topic or "Teams Meeting"),
                                        account_id=account_id,
                                        meeting_id=om_id,
                                        chat_id=c_rec["chat_id"],
                                        external_transcript_id=tr_id,
                                        meeting_date=str(tr.get("createdDateTime") or ""),
                                        segments=segs,
                                        source="graph_api",
                                    )
                                    synced["transcripts"] += 1
                        except Exception:
                            pass

        self.vault.record_audit(
            action="sync_graph_account",
            scope="all",
            account_id=account_id,
            dry_run=False,
            summary=f"Synced {synced['teams']} teams, {synced['channels']} channels, {synced['chats']} chats, {synced['messages']} messages",
            details=synced,
        )
        return {"status": "synced", "account_id": account_id, "synced": synced}

    def send_channel_message(
        self,
        *,
        account_id: str,
        team_id: str,
        channel_id: str,
        body: str,
        subject: str = "",
        parent_message_id: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_channel_message",
            scope="teams",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            team_name=team_id,
            channel_name=channel_id,
        )
        if dry_run:
            draft = self.vault.save_draft(
                scope="teams",
                kind="channel_reply" if parent_message_id else "channel_post",
                account_id=account_id,
                target_id=f"{team_id}/{channel_id}",
                target_label=parent_message_id or channel_id,
                subject=subject,
                body=body,
            )
            self.vault.record_audit(
                action="send_channel_message",
                scope="teams",
                account_id=account_id,
                dry_run=True,
                summary=f"Dry-run preview staged ({draft['draft_id']})",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {
                    "team_id": team_id,
                    "channel_id": channel_id,
                    "parent_message_id": parent_message_id,
                    "subject": subject,
                    "body": body,
                },
                "confirm_hint": "Review target team/channel and text, then call again with dry_run=False, confirm=True.",
            }

        creds = load_teams_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        url = (
            f"{TEAMS_GRAPH_BASE_URL}/teams/{team_id}/channels/{channel_id}/messages/{parent_message_id}/replies"
            if parent_message_id
            else f"{TEAMS_GRAPH_BASE_URL}/teams/{team_id}/channels/{channel_id}/messages"
        )
        payload: dict[str, Any] = {"body": {"contentType": "text", "content": body}}
        if subject and not parent_message_id:
            payload["subject"] = subject
        res = self._request("POST", url, access_token=tok, json_body=payload)
        self.vault.record_audit(
            action="send_channel_message",
            scope="teams",
            account_id=account_id,
            dry_run=False,
            summary=f"Sent channel message to {team_id}/{channel_id}",
            details={"external_id": res.get("id")},
        )
        return {"status": "sent", "team_id": team_id, "channel_id": channel_id, "response": res}

    def send_chat_message(
        self,
        *,
        account_id: str,
        chat_id: str,
        body: str,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_chat_message",
            scope="chats",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            chat_id=chat_id,
        )
        if dry_run:
            draft = self.vault.save_draft(
                scope="chats",
                kind="chat_message",
                account_id=account_id,
                target_id=chat_id,
                target_label=chat_id,
                body=body,
            )
            self.vault.record_audit(
                action="send_chat_message",
                scope="chats",
                account_id=account_id,
                dry_run=True,
                summary=f"Dry-run preview staged ({draft['draft_id']})",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"chat_id": chat_id, "body": body},
                "confirm_hint": "Review chat_id and text, then call again with dry_run=False, confirm=True.",
            }

        creds = load_teams_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        res = self._request(
            "POST",
            f"{TEAMS_GRAPH_BASE_URL}/chats/{chat_id}/messages",
            access_token=tok,
            json_body={"body": {"contentType": "text", "content": body}},
        )
        self.vault.record_audit(
            action="send_chat_message",
            scope="chats",
            account_id=account_id,
            dry_run=False,
            summary=f"Sent chat message to {chat_id}",
            details={"external_id": res.get("id")},
        )
        return {"status": "sent", "chat_id": chat_id, "response": res}

    def create_team_channel(
        self,
        *,
        account_id: str,
        team_id: str,
        display_name: str,
        description: str = "",
        membership_type: str = "standard",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "create_team_channel",
            scope="teams",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            team_name=team_id,
            channel_name=display_name,
        )
        if dry_run:
            draft = self.vault.save_draft(
                scope="teams",
                kind="create_channel",
                account_id=account_id,
                target_id=team_id,
                target_label=display_name,
                body=description,
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {
                    "team_id": team_id,
                    "display_name": display_name,
                    "description": description,
                    "membership_type": membership_type,
                },
            }

        creds = load_teams_api_credentials(account_id, self.config_dir)
        tok = str(creds["access_token"])
        res = self._request(
            "POST",
            f"{TEAMS_GRAPH_BASE_URL}/teams/{team_id}/channels",
            access_token=tok,
            json_body={
                "displayName": display_name,
                "description": description,
                "membershipType": membership_type,
            },
        )
        self.vault.upsert_channel(
            team_id=team_id,
            display_name=str(res.get("displayName") or display_name),
            account_id=account_id,
            external_channel_id=str(res.get("id") or ""),
            description=description,
            membership_type=membership_type,
        )
        return {"status": "created", "channel": res}
