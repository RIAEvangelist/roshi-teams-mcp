"""Offline Microsoft Teams & M365 Export Importer (ZIP, Folder, JSON, WebVTT `.vtt`, `.srt`).

Supports:
  - Microsoft Teams personal/work privacy exports (`messages.json` from `export.teams.live.com`)
  - Microsoft Graph / M365 eDiscovery JSON dumps (`teams`, `channels`, `chats`, `messages`, `value` arrays)
  - Teams Meeting Transcripts in WebVTT (`.vtt`) with `<v Speaker Name>Text</v>` tags, `.srt`, and `.txt`
  - Shared file metadata manifests
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .vault import TeamsVault

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_VTT_VOICE_RE = re.compile(r"<v\s+([^>]+)>(.*?)(?:</v>|$)", re.IGNORECASE | re.DOTALL)
_VTT_TIME_RE = re.compile(
    r"^(?P<start>\d{1,2}:\d{2}:\d{2}[.,]\d{3}|\d{1,2}:\d{2}[.,]\d{3})\s*-->\s*(?P<end>\d{1,2}:\d{2}:\d{2}[.,]\d{3}|\d{1,2}:\d{2}[.,]\d{3})"
)


def strip_teams_html(raw: str) -> str:
    """Strip Teams HTML markup into clean plain text while preserving line breaks."""
    txt = str(raw or "")
    if not txt:
        return ""
    txt = re.sub(r"</?(?:p|div|br|li|tr)\b[^>]*>", "\n", txt, flags=re.IGNORECASE)
    txt = _HTML_TAG_RE.sub("", txt)
    txt = html.unescape(txt).replace("\xa0", " ")
    lines = [ln.strip() for ln in txt.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()


def parse_webvtt_transcript(vtt_text: str) -> list[dict[str, str]]:
    """Parse a Microsoft Teams WebVTT (`.vtt`) or `.srt` transcript into speaker segments."""
    segments: list[dict[str, str]] = []
    lines = [ln.rstrip("\r") for ln in str(vtt_text or "").lstrip("\ufeff").splitlines()]
    i = 0
    while i < len(lines):
        ln = lines[i].strip()
        m = _VTT_TIME_RE.match(ln)
        if m:
            start = m.group("start").replace(",", ".")
            end = m.group("end").replace(",", ".")
            i += 1
            cue_lines: list[str] = []
            while i < len(lines) and lines[i].strip():
                cue_lines.append(lines[i].strip())
                i += 1
            raw_cue = " ".join(cue_lines).strip()
            vm = _VTT_VOICE_RE.search(raw_cue)
            if vm:
                speaker = vm.group(1).strip()
                spoken = strip_teams_html(vm.group(2))
            else:
                if ":" in raw_cue and len(raw_cue.split(":", 1)[0]) <= 48:
                    cand_sp, cand_txt = raw_cue.split(":", 1)
                    speaker = cand_sp.strip()
                    spoken = strip_teams_html(cand_txt)
                else:
                    speaker = "Speaker"
                    spoken = strip_teams_html(raw_cue)
            if spoken:
                segments.append({"start": start, "end": end, "speaker": speaker, "text": spoken})
        i += 1
    return segments


def _iso_or_now(raw: Any) -> str:
    if isinstance(raw, (int, float)) and raw > 0:
        val = float(raw) / (1000.0 if raw > 10_000_000_000 else 1.0)
        return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc).isoformat()
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _import_vtt_file(
    vault: TeamsVault,
    text: str,
    *,
    source_name: str,
    account_id: str,
) -> dict[str, int]:
    segs = parse_webvtt_transcript(text)
    if not segs:
        return {"teams": 0, "channels": 0, "chats": 0, "messages": 0, "transcripts": 0, "files": 0}
    title = Path(source_name).stem.replace("_", " ").strip() or "Teams Meeting Transcript"
    vault.upsert_transcript(
        title=title,
        account_id=account_id,
        segments=segs,
        source="offline_export",
    )
    return {"teams": 0, "channels": 0, "chats": 0, "messages": 0, "transcripts": 1, "files": 0}


def _import_json_payload(
    vault: TeamsVault,
    rel_path: str,
    obj: Any,
    *,
    account_id: str = "",
) -> dict[str, int]:
    counts = {"teams": 0, "channels": 0, "chats": 0, "messages": 0, "transcripts": 0, "files": 0}

    # 1. Teams Personal/Work privacy export (`messages.json`: {"userId": ..., "conversations": [...]})
    if isinstance(obj, dict) and isinstance(obj.get("conversations"), list):
        acct = account_id or str(obj.get("userId") or "teams:export")
        for conv in obj["conversations"]:
            if not isinstance(conv, dict):
                continue
            ext_id = str(conv.get("id") or "")
            thread_props = conv.get("threadProperties") or {}
            topic = str(conv.get("displayName") or thread_props.get("topic") or ext_id or "Teams Chat").strip()
            is_channel = "@thread.tacv2" in ext_id and bool(thread_props.get("threadType") == "topic")
            if is_channel:
                tm = vault.upsert_team(display_name=str(thread_props.get("spaceId") or "Imported Team"), account_id=acct)
                ch = vault.upsert_channel(
                    team_id=tm["team_id"],
                    display_name=topic,
                    account_id=acct,
                    external_channel_id=ext_id,
                )
                counts["teams"] += 1
                counts["channels"] += 1
                target_kw = {"scope": "teams", "team_id": tm["team_id"], "channel_id": ch["channel_id"]}
            else:
                chat = vault.upsert_chat(
                    chat_type="group" if len(conv.get("MessageList") or []) > 1 and thread_props.get("topic") else "oneOnOne",
                    topic=topic,
                    account_id=acct,
                    external_chat_id=ext_id,
                )
                counts["chats"] += 1
                target_kw = {"scope": "chats", "chat_id": chat["chat_id"]}

            for msg in conv.get("MessageList") or []:
                if not isinstance(msg, dict):
                    continue
                content = strip_teams_html(str(msg.get("content") or ""))
                if not content:
                    continue
                sender = str(msg.get("displayName") or msg.get("from") or "").strip()
                sent_at = _iso_or_now(msg.get("originalarrivaltime") or msg.get("composetime"))
                vault.upsert_message(
                    account_id=acct,
                    external_message_id=str(msg.get("id") or ""),
                    sender_name=sender,
                    body=content,
                    sent_at=sent_at,
                    source="offline_export",
                    raw=msg,
                    **target_kw,
                )
                counts["messages"] += 1
        return counts

    # 2. Graph API dump or array of messages/teams/transcripts
    items: list[Any] = []
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        for k in ("teams", "channels", "chats", "messages", "transcripts", "files", "value"):
            if isinstance(obj.get(k), list):
                items.extend(obj[k])

    default_chat_id = ""
    for entry in items:
        if not isinstance(entry, dict):
            continue
        if "meetingId" in entry or "segments" in entry or "full_text" in entry:
            vault.upsert_transcript(
                title=str(entry.get("title") or Path(rel_path).stem or "Meeting Transcript"),
                account_id=account_id,
                meeting_id=str(entry.get("meetingId") or ""),
                organizer=str(entry.get("organizer") or ""),
                meeting_date=_iso_or_now(entry.get("createdDateTime") or entry.get("meeting_date")),
                segments=list(entry.get("segments") or []),
                full_text=str(entry.get("full_text") or ""),
                source="offline_export",
            )
            counts["transcripts"] += 1
        elif "body" in entry or "content" in entry:
            body_obj = entry.get("body")
            raw_text = body_obj.get("content") if isinstance(body_obj, dict) else (body_obj or entry.get("content") or "")
            clean_text = strip_teams_html(str(raw_text))
            if not clean_text:
                continue
            if not default_chat_id:
                ch = vault.upsert_chat(
                    chat_type="group",
                    topic=Path(rel_path).stem,
                    account_id=account_id,
                    external_chat_id=hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:16],
                )
                default_chat_id = ch["chat_id"]
                counts["chats"] += 1
            frm = entry.get("from") or {}
            user_info = frm.get("user") if isinstance(frm, dict) else {}
            sender = str(
                (user_info or {}).get("displayName")
                or entry.get("sender_name")
                or entry.get("sender")
                or ""
            ).strip()
            vault.upsert_message(
                scope="chats",
                chat_id=default_chat_id,
                account_id=account_id,
                external_message_id=str(entry.get("id") or ""),
                sender_name=sender,
                subject=str(entry.get("subject") or ""),
                body=clean_text,
                sent_at=_iso_or_now(entry.get("createdDateTime") or entry.get("sent_at")),
                source="offline_export",
            )
            counts["messages"] += 1
        elif "displayName" in entry and ("visibility" in entry or "internalId" in entry):
            vault.upsert_team(
                display_name=str(entry["displayName"]),
                account_id=account_id,
                external_team_id=str(entry.get("id") or ""),
                description=str(entry.get("description") or ""),
                visibility=str(entry.get("visibility") or "private"),
            )
            counts["teams"] += 1

    return counts


def import_teams_export(
    vault: TeamsVault,
    source_path: str | Path,
    *,
    account_id: str = "",
) -> dict[str, Any]:
    """Import an offline Microsoft Teams / M365 export ZIP archive, folder, JSON, or `.vtt`/`.srt` transcript."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Export source not found: {src}")

    totals = {
        "files_processed": 0,
        "teams": 0,
        "channels": 0,
        "chats": 0,
        "messages": 0,
        "transcripts": 0,
        "files": 0,
    }
    errors: list[str] = []

    def _merge(c: dict[str, int]) -> None:
        for k in ("teams", "channels", "chats", "messages", "transcripts", "files"):
            totals[k] += int(c.get(k, 0))

    def _handle_blob(rel_name: str, data: bytes) -> None:
        low = rel_name.lower()
        if low.endswith(".json"):
            parsed = json.loads(data.decode("utf-8-sig"))
            totals["files_processed"] += 1
            _merge(_import_json_payload(vault, rel_name, parsed, account_id=account_id))
        elif low.endswith((".vtt", ".srt")):
            totals["files_processed"] += 1
            _merge(_import_vtt_file(vault, data.decode("utf-8-sig", errors="replace"), source_name=rel_name, account_id=account_id))

    if src.is_file() and src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if info.filename.lower().endswith((".json", ".vtt", ".srt")):
                    try:
                        _handle_blob(info.filename, zf.read(info.filename))
                    except Exception as exc:
                        errors.append(f"{info.filename}: {exc}")
    elif src.is_file():
        _handle_blob(src.name, src.read_bytes())
    elif src.is_dir():
        for fp in sorted(src.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in (".json", ".vtt", ".srt"):
                try:
                    _handle_blob(str(fp.relative_to(src)), fp.read_bytes())
                except Exception as exc:
                    errors.append(f"{fp.name}: {exc}")

    vault.record_audit(
        action="import_teams_export",
        scope="all",
        account_id=account_id,
        dry_run=False,
        summary=f"Imported {totals['messages']} messages and {totals['transcripts']} transcripts from {src.name}",
        details={"source_path": str(src), "totals": totals, "errors": errors[:10]},
    )
    return {
        "status": "imported",
        "source_path": str(src),
        "totals": totals,
        "errors": errors,
    }
