"""Live Browser Controller for Microsoft Teams Web (`teams.microsoft.com` / `teams.live.com`) — TWiN's Bridge MV3 first.

Follows Roshi's `twin-bridge-first.md` & `mcp-auth-attention.md` standards:
  1. Always tries **TWiN's Bridge MV3 extension** (`ensure_twin_bridge_session(..., raise_if_installed=True)`)
     first so there are ZERO "Allow remote debugging?" prompts and ZERO browser freezes.
  2. Falls back to live Chrome / Edge CDP (`DevToolsActivePort`) only when TWiN's Bridge is not
     installed for the target profile, with anti-freeze idle auto-detach (`ROSHI_CDP_IDLE_DETACH_SEC`).
  3. Injects Roshi's "Under Agent Control" visual tab indicator while driving a tab and cleans up on exit.
  4. Never collects passwords or bypasses MFA/2FA — reports honest `needs_user_login` status.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from pathlib import Path
from typing import Any

from . import SERVICE_ID, SERVICE_NAME
from .browser_profiles import discover_browser_profiles, find_browser_executable, resolve_profile_for_account
from .config import TEAMS_PERSONAL_WEB_URL, TEAMS_WEB_URL, ensure_private_dir, get_default_config_dir, get_shared_dir
from .policy import TeamsPolicy, load_policy
from .roshi_ecosystem import notify_speech
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import TeamsVault

AUTH_PREFS_FILENAME = "auth_preferences.json"
_TEAMS_PREFIXES = [
    "https://teams.microsoft.com/",
    "https://teams.live.com/",
    "https://teams.cloud.microsoft/",
]
_LOGIN_HINTS = ("login.microsoftonline.com", "login.live.com", "/oauth2/", "/signin")


def _norm_text(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def _is_http_url(value: str) -> bool:
    return str(value or "").strip().lower().startswith(("https://", "http://"))


def _is_allowed_teams_url(url: str) -> bool:
    low = str(url or "").strip().lower()
    return any(low.startswith(prefix) for prefix in _TEAMS_PREFIXES)


def _urls_match(current_url: str, target_url: str) -> bool:
    cur = urllib.parse.urlparse(str(current_url or "").strip())
    tgt = urllib.parse.urlparse(str(target_url or "").strip())
    if not cur.scheme or not cur.netloc or cur.netloc.lower() != tgt.netloc.lower():
        return False
    cur_path = cur.path.rstrip("/") or "/"
    tgt_path = tgt.path.rstrip("/") or "/"
    if tgt_path not in ("/", "/v2") and cur_path != tgt_path and tgt_path not in cur_path:
        return False
    if tgt.query:
        cur_qs = urllib.parse.parse_qs(cur.query, keep_blank_values=True)
        tgt_qs = urllib.parse.parse_qs(tgt.query, keep_blank_values=True)
        for k, vals in tgt_qs.items():
            if cur_qs.get(k) != vals:
                return False
    return True


def _header_matches_target(header_text: str, target: str) -> bool:
    tgt = _norm_text(target)
    raw = str(header_text or "")
    if not tgt or not _norm_text(raw):
        return False
    candidates: list[str] = [_norm_text(raw)]
    for line in raw.splitlines():
        norm_line = _norm_text(line)
        if norm_line:
            candidates.append(norm_line)
        for seg in re.split(r"[|·]", line):
            norm_seg = _norm_text(seg)
            if norm_seg:
                candidates.append(norm_seg)
    for cand in candidates:
        if cand == tgt:
            return True
        if cand.startswith(tgt) and len(cand) > len(tgt) and not cand[len(tgt)].isalnum():
            return True
        if len(tgt) >= 3 and re.search(rf"(?<!\w){re.escape(tgt)}(?!\w)", cand):
            return True
    return False


def _deterministic_web_message_id(
    idx: int,
    text: str,
    attachments: list[dict[str, Any]],
    dom_id: str = "",
) -> str:
    payload = json.dumps(
        {"dom_id": dom_id, "text": text, "attachments": attachments},
        sort_keys=True,
        ensure_ascii=False,
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"web_{idx}_{digest}"


def get_preferred_browser(config_dir: Path | None = None) -> dict[str, Any]:
    for base in (Path(config_dir or get_default_config_dir()), get_shared_dir()):
        p = base / AUTH_PREFS_FILENAME
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
            except Exception:
                pass
    return {"preferred_browser": "chrome", "profile_directory": ""}


def set_preferred_browser(
    browser_id: str,
    *,
    profile_directory: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    data = get_preferred_browser(config_dir)
    data["preferred_browser"] = str(browser_id or "chrome").strip().lower()
    if profile_directory:
        data["profile_directory"] = profile_directory
    path = ensure_private_dir(Path(config_dir or get_default_config_dir())) / AUTH_PREFS_FILENAME
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def get_browser_diagnostics(
    *,
    browser_id: str | None = None,
    profile_directory: str | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    prefs = get_preferred_browser(config_dir)
    eff_browser = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
    eff_profile = (profile_directory or prefs.get("profile_directory") or "").strip()
    browsers = [
        {"id": bid, "name": label, "installed": bool(find_browser_executable(bid))}
        for bid, label in (("chrome", "Google Chrome"), ("msedge", "Microsoft Edge"), ("brave", "Brave"), ("chromium", "Chromium"))
        if find_browser_executable(bid)
    ] or [{"id": "chrome", "name": "Google Chrome", "installed": False}]
    profiles = discover_browser_profiles(eff_browser)
    bridge = get_twin_bridge_status(
        browser_id=eff_browser,
        profile_directory=eff_profile or None,
        mcp_id=SERVICE_ID,
    )
    return {
        "preferred_browser": eff_browser,
        "preferred_profile": eff_profile,
        "installed_browsers": browsers,
        "profiles": profiles,
        "twin_bridge": {
            "server_manager_online": bool(bridge.get("server_manager_online")),
            "extension_installed": bool(bridge.get("extension_installed")),
            "connected": bool(bridge.get("connected")),
            "active_session_count": int(bridge.get("active_session_count") or 0),
        },
        "cdp_idle_detach_sec": int(os.environ.get("ROSHI_CDP_IDLE_DETACH_SEC") or 20),
    }


class TeamsBrowserController:
    """Live browser session manager for Microsoft Teams Web via TWiN's Bridge MV3 first."""

    def __init__(
        self,
        *,
        vault: TeamsVault | None = None,
        config_dir: Path | None = None,
        policy: TeamsPolicy | None = None,
    ) -> None:
        self.config_dir = config_dir
        self.vault = vault or TeamsVault(config_dir=config_dir)
        self._policy_override = policy

    def _policy(self) -> TeamsPolicy:
        return self._policy_override if self._policy_override is not None else load_policy(self.config_dir)

    def _resolve_target(
        self,
        *,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> tuple[str, str]:
        prefs = get_preferred_browser(self.config_dir)
        bid = (browser_id or prefs.get("preferred_browser") or "chrome").strip().lower()
        pdir = (profile_directory or prefs.get("profile_directory") or "").strip()
        if not pdir and account_hint:
            resolved = resolve_profile_for_account(browser_id=bid, account_hint=account_hint, mcp_id=SERVICE_ID)
            if isinstance(resolved, dict) and resolved.get("profile_directory"):
                pdir = str(resolved["profile_directory"])
        return bid, pdir

    def _open_bridge_page(
        self,
        *,
        target_url: str = TEAMS_WEB_URL,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
        status_text: str = "Syncing Teams…",
        activate: bool = False,
    ) -> tuple[TwinBridgeClient, Any, dict[str, Any]]:
        bid, pdir = self._resolve_target(
            browser_id=browser_id,
            profile_directory=profile_directory,
            account_hint=account_hint,
        )
        session = ensure_twin_bridge_session(
            target_url,
            browser_id=bid,
            profile_directory=pdir or None,
            account_hint=account_hint,
            mcp_id=SERVICE_ID,
            wait_seconds=18.0,
            wake_if_closed=True,
            raise_if_installed=True,
        )
        if session is None:
            raise RuntimeError("TWiN's Bridge session is not active for this browser profile.")
        client = TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=str(session.get("session_id") or ""),
            browser_id=str(session.get("browser") or bid),
            profile_directory=str(session.get("profile_directory") or pdir),
            account_hint=account_hint or "",
        )
        _ctx, page, opened_new = client.open_context_and_page(
            target_url,
            match_prefixes=_TEAMS_PREFIXES,
            activate=activate,
            service_name=SERVICE_NAME,
            status_text=status_text,
        )
        return client, page, {
            "session": session,
            "opened_new": opened_new,
            "browser_id": bid,
            "profile_directory": pdir,
        }

    def connect_session(
        self,
        *,
        personal_teams: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        target_url = TEAMS_PERSONAL_WEB_URL if personal_teams else TEAMS_WEB_URL
        page: Any = None
        try:
            _client, page, meta = self._open_bridge_page(
                target_url=target_url,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Checking Teams Session…",
                activate=True,
            )
            cur_url = page.url
            needs_login = any(h in cur_url.lower() for h in _LOGIN_HINTS)
            if needs_login:
                notify_speech(
                    "Roshi, Teams MCP needs you to finish Microsoft sign-in in your browser.",
                    priority="normal",
                )
                return {
                    "status": "needs_user_login",
                    "url": cur_url,
                    "browser_id": meta["browser_id"],
                    "profile_directory": meta["profile_directory"],
                    "message": "Microsoft sign-in / MFA required in the opened browser tab.",
                }
            acct_id = f"teams:{account_hint or meta['profile_directory'] or 'web'}".lower()
            acct = self.vault.upsert_account(
                account_id=acct_id,
                email=account_hint or "",
                display_name=account_hint or f"Teams Web ({meta['profile_directory'] or 'Default'})",
                account_type="personal" if personal_teams else "work",
                connection_mode="twin_bridge",
                profile_directory=meta["profile_directory"],
                browser_id=meta["browser_id"],
                status="connected",
            )
            return {
                "status": "connected",
                "mode": "twin_bridge",
                "url": cur_url,
                "account": acct,
            }
        except TwinBridgeInstalledButUnavailableError as exc:
            return {"status": "twin_bridge_unavailable", "error": str(exc)}
        except Exception as exc:
            return {"status": "browser_not_ready", "error": str(exc)}
        finally:
            if page is not None:
                try:
                    page.clear_indicator()
                except Exception:
                    pass

    def sync_browser(
        self,
        *,
        limit: int = 25,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_allowed(account_id=account_hint or "")
        page: Any = None
        try:
            _client, page, meta = self._open_bridge_page(
                target_url=TEAMS_WEB_URL,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text="Syncing Teams Web…",
            )
            if any(h in page.url.lower() for h in _LOGIN_HINTS):
                return {"status": "needs_user_login", "url": page.url}

            extract_js = """
            (() => {
              const items = [];
              const rows = document.querySelectorAll('[data-tid*="chat-list-item"], [data-tid*="channel-list-item"], [role="treeitem"], [role="listitem"]');
              for (const el of Array.from(rows).slice(0, 40)) {
                const txt = (el.innerText || '').trim();
                if (txt) items.push(txt.slice(0, 400));
              }
              const msgs = [];
              const mNodes = document.querySelectorAll('[data-tid="chat-pane-message"], [data-tid="messageBodyContent"], [role="article"]');
              for (const m of Array.from(mNodes).slice(-30)) {
                const txt = (m.innerText || '').trim().slice(0, 1200);
                const domId = (m.getAttribute('data-mid') || m.getAttribute('data-message-id') || m.id || '').slice(0, 120);
                const senderEl = m.querySelector('[data-tid="message-author-name"], [data-tid*="author"]');
                const sender = (senderEl ? (senderEl.innerText || senderEl.textContent || '') : '').trim().slice(0, 120);
                const attachments = [];
                for (const img of Array.from(m.querySelectorAll('img[src]'))) {
                  const cls = String(img.className || '');
                  const tid = String(img.getAttribute('data-tid') || '');
                  if (img.closest('[data-tid*="avatar"]') || (/avatar|emoji/i.test(cls) && !/image|attachment|media/i.test(tid))) {
                    continue;
                  }
                  const src = (img.getAttribute('src') || '').trim();
                  if (src) {
                    attachments.push({ kind: 'image', src: src.slice(0, 500), alt: (img.getAttribute('alt') || '').slice(0, 200) });
                  }
                }
                for (const media of Array.from(m.querySelectorAll('video, audio'))) {
                  const src = (media.getAttribute('src') || media.currentSrc || '').trim();
                  attachments.push({ kind: media.tagName.toLowerCase(), src: src.slice(0, 500) });
                }
                for (const att of Array.from(m.querySelectorAll('[data-tid*="attachment"], [data-tid*="file"], a[download], a[href*="sharepoint.com"], a[href*="/files/"]'))) {
                  const name = (att.innerText || att.getAttribute('aria-label') || att.getAttribute('title') || '').trim().slice(0, 200);
                  const href = (att.getAttribute('href') || '').trim().slice(0, 500);
                  if (name || href) {
                    attachments.push({ kind: 'attachment', name, href });
                  }
                }
                if (txt || attachments.length > 0) {
                  msgs.push({ text: txt, attachments, sender, dom_id: domId });
                }
              }
              return { title: document.title, url: location.href, items, msgs };
            })()
            """
            res = page.client.dispatch(
                "scripting.action",
                {"tabId": page.tab_id, "action": "evaluate", "args": {"expression": extract_js}},
                timeout=15.0,
            )
            data = (res or {}).get("result") or {}
            synced_msgs = 0
            acct_id = f"teams:{account_hint or meta['profile_directory'] or 'web'}".lower()
            chat = self.vault.upsert_chat(
                chat_type="group",
                topic=str(data.get("title") or "Teams Web Active Thread"),
                account_id=acct_id,
                external_chat_id="teams_web_active",
                web_url=str(data.get("url") or TEAMS_WEB_URL),
            )
            for idx, item in enumerate((data.get("msgs") or [])[:limit]):
                if isinstance(item, dict):
                    mtxt = str(item.get("text") or "").strip()
                    attachments = [a for a in (item.get("attachments") or []) if isinstance(a, dict)]
                    sender_name = str(item.get("sender") or "").strip() or "Teams Web"
                    dom_id = str(item.get("dom_id") or "").strip()
                else:
                    mtxt = str(item or "").strip()
                    attachments = []
                    sender_name = "Teams Web"
                    dom_id = ""
                if not mtxt and not attachments:
                    continue
                self.vault.upsert_message(
                    scope="chats",
                    chat_id=chat["chat_id"],
                    account_id=acct_id,
                    external_message_id=_deterministic_web_message_id(idx, mtxt, attachments, dom_id=dom_id),
                    sender_name=sender_name,
                    body=mtxt,
                    attachments=attachments,
                    source="twin_bridge",
                )
                synced_msgs += 1
            return {
                "status": "synced",
                "mode": "twin_bridge",
                "url": data.get("url") or page.url,
                "synced": {"sidebar_items": len(data.get("items") or []), "messages": synced_msgs},
            }
        except TwinBridgeInstalledButUnavailableError as exc:
            return {"status": "twin_bridge_unavailable", "error": str(exc)}
        except Exception as exc:
            return {"status": "browser_sync_error", "error": str(exc)}
        finally:
            if page is not None:
                try:
                    page.clear_indicator()
                except Exception:
                    pass

    def _read_active_thread_header(self, page: Any) -> str:
        header_js = """
        (() => {
          const sels = [
            '[data-tid="chat-title"]',
            '[data-tid="channel-header-title"]',
            '[data-tid="thread-header-title"]',
            '[data-tid="header-title"]',
            '[role="main"] header h1',
            '[role="main"] header h2',
            '[role="main"] [role="heading"]',
            'header h1',
            'header h2'
          ];
          for (const sel of sels) {
            const el = document.querySelector(sel);
            if (el) {
              const t = (el.innerText || el.textContent || '').trim();
              if (t) return t.slice(0, 240);
            }
          }
          return '';
        })()
        """
        res = page.client.dispatch(
            "scripting.action",
            {"tabId": page.tab_id, "action": "evaluate", "args": {"expression": header_js}},
            timeout=10.0,
        )
        raw = (res or {}).get("result")
        if isinstance(raw, dict):
            return str(raw.get("header") or raw.get("title") or "").strip()
        return str(raw or "").strip()

    def _click_sidebar_target(self, page: Any, target: str) -> bool:
        target_json = json.dumps(_norm_text(target))
        click_js = f"""
        (() => {{
          const tgt = {target_json};
          if (!tgt) return false;
          const norm = (s) => String(s || '').replace(/\\s+/g, ' ').trim().toLowerCase();
          const rows = document.querySelectorAll(
            '[data-tid*="chat-list-item"], [data-tid*="channel-list-item"], [role="treeitem"], [role="listitem"]'
          );
          for (const el of Array.from(rows)) {{
            const label = norm(el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '');
            if (!label) continue;
            const lines = String(el.innerText || '').split(/\\r?\\n/).map(norm).filter(Boolean);
            const matched = label === tgt || lines.includes(tgt) || (
              label.startsWith(tgt) && label.length > tgt.length && !/[a-z0-9]/.test(label[tgt.length])
            );
            if (matched) {{
              el.click();
              return true;
            }}
          }}
          return false;
        }})()
        """
        res = page.client.dispatch(
            "scripting.action",
            {"tabId": page.tab_id, "action": "evaluate", "args": {"expression": click_js}},
            timeout=10.0,
        )
        return bool((res or {}).get("result"))

    def send_browser_message(
        self,
        *,
        target: str,
        body: str,
        scope: str = "chats",
        dry_run: bool = True,
        confirm: bool = False,
        browser_id: str | None = None,
        profile_directory: str | None = None,
        account_hint: str | None = None,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_browser_message",
            scope=scope,
            dry_run=dry_run,
            confirm=confirm,
            contact=target,
            chat_id=target,
        )
        if dry_run:
            draft = self.vault.save_draft(
                scope=scope,
                kind="browser_message",
                target_id=target,
                target_label=target,
                body=body,
            )
            self.vault.record_audit(
                action="send_browser_message",
                scope=scope,
                dry_run=True,
                summary=f"Dry-run preview staged ({draft['draft_id']})",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft_id": draft["draft_id"],
                "preview": {"scope": scope, "target": target, "body": body},
                "confirm_hint": "Review target and message text, then pass dry_run=False, confirm=True.",
            }

        target_clean = str(target or "").strip()
        if not target_clean:
            return {"status": "send_error", "target": target, "error": "Target chat, channel, or Teams URL is required."}

        is_url_target = _is_http_url(target_clean)
        if is_url_target and not _is_allowed_teams_url(target_clean):
            return {
                "status": "send_error",
                "target": target,
                "error": f"Refusing to navigate/send: target URL {target_clean!r} is outside allowed Teams origins.",
            }

        page: Any = None
        try:
            _client, page, _meta = self._open_bridge_page(
                target_url=target_clean if is_url_target else TEAMS_WEB_URL,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text=f"Sending to {target}…",
                activate=True,
            )
            if any(h in page.url.lower() for h in _LOGIN_HINTS):
                return {"status": "needs_user_login", "url": page.url}

            active_header = ""
            if is_url_target:
                if not _urls_match(page.url, target_clean):
                    page.goto(target_clean)
                    page.wait_for_timeout(1200)
                if any(h in page.url.lower() for h in _LOGIN_HINTS):
                    return {"status": "needs_user_login", "url": page.url}
                if not _urls_match(page.url, target_clean):
                    return {
                        "status": "target_mismatch",
                        "mode": "twin_bridge",
                        "target": target,
                        "active_url": page.url,
                        "error": f"Refusing to send: active URL {page.url!r} does not match target URL {target_clean!r}.",
                    }
                active_header = self._read_active_thread_header(page)
            else:
                active_header = self._read_active_thread_header(page)
                if not _header_matches_target(active_header, target_clean):
                    if self._click_sidebar_target(page, target_clean):
                        page.wait_for_timeout(1000)
                        active_header = self._read_active_thread_header(page)
                if not _header_matches_target(active_header, target_clean):
                    return {
                        "status": "target_mismatch",
                        "mode": "twin_bridge",
                        "target": target,
                        "active_header": active_header,
                        "active_url": page.url,
                        "error": (
                            f"Refusing to send: active Teams thread header {active_header!r} "
                            f"does not match target {target_clean!r}."
                        ),
                    }

            box = page.locator('[contenteditable="true"][role="textbox"], div[data-tid="ckeditor"]').first
            box.wait_for(state="visible", timeout=10_000)
            box.fill(body)
            page.keyboard.press("Enter")
            self.vault.record_audit(
                action="send_browser_message",
                scope=scope,
                dry_run=False,
                summary=f"Sent browser Teams message to {target}",
            )
            return {
                "status": "sent",
                "mode": "twin_bridge",
                "target": target,
                "verified_header": active_header,
                "url": page.url,
            }
        except Exception as exc:
            return {"status": "send_error", "error": str(exc)}
        finally:
            if page is not None:
                try:
                    page.clear_indicator()
                except Exception:
                    pass
