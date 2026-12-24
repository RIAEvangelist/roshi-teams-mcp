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

import json
import os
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
                const txt = (m.innerText || '').trim();
                if (txt) msgs.push(txt.slice(0, 1200));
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
            for idx, mtxt in enumerate((data.get("msgs") or [])[:limit]):
                self.vault.upsert_message(
                    scope="chats",
                    chat_id=chat["chat_id"],
                    account_id=acct_id,
                    external_message_id=f"web_{idx}_{hash(mtxt) & 0xFFFF}",
                    sender_name="Teams Web",
                    body=str(mtxt),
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

        try:
            _client, page, _meta = self._open_bridge_page(
                target_url=TEAMS_WEB_URL,
                browser_id=browser_id,
                profile_directory=profile_directory,
                account_hint=account_hint,
                status_text=f"Sending to {target}…",
                activate=True,
            )
            if any(h in page.url.lower() for h in _LOGIN_HINTS):
                return {"status": "needs_user_login", "url": page.url}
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
            return {"status": "sent", "mode": "twin_bridge", "target": target}
        except Exception as exc:
            return {"status": "send_error", "error": str(exc)}
