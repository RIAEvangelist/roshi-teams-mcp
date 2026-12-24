"""Comprehensive test suite for Roshi's Teams MCP (100% synthetic fixtures, zero PII)."""

from __future__ import annotations

import hashlib
import json
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from teams_mcp import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, SERVICE_ID
from teams_mcp.cli import build_parser, main as cli_main
from teams_mcp.crypto import read_encrypted_json, write_encrypted_json
from teams_mcp.dashboard import serve_dashboard
from teams_mcp.desktop_app import build_web_manifest
from teams_mcp.graph_api import TeamsGraphClient, _scrub_tokens, load_teams_api_credentials, store_teams_api_credentials
from teams_mcp.hosting import authorize_request, disable_intranet, enable_intranet, get_hosting_status, rotate_token
from teams_mcp.importers import import_teams_export, parse_webvtt_transcript, strip_teams_html
from teams_mcp.live_browser import TeamsBrowserController
from teams_mcp.policy import PolicyLockedError, PolicyViolationError, TeamsPolicy, load_policy, save_policy
from teams_mcp.process_identity import apply_current_process_identity, ensure_branded_launcher
from teams_mcp.roshi_ecosystem import register_with_server_manager
from teams_mcp.server import mcp as teams_mcp_server
from teams_mcp.vault import TeamsVault


def test_mcp_server_import_and_metadata() -> None:
    import asyncio

    assert teams_mcp_server is not None
    assert SERVICE_ID == "roshi-teams-mcp"
    assert CANONICAL_HOSTNAME == "roshi.teams.local"
    assert DEFAULT_DASHBOARD_PORT == 8825
    tools = asyncio.run(teams_mcp_server.list_tools())
    tool_names = {t.name for t in tools}
    assert {
        "teams_doctor",
        "connect_teams_browser",
        "store_teams_api_credentials_tool",
        "verify_teams_api_account",
        "sync_teams",
        "search_teams_vault",
        "list_teams",
        "list_channels",
        "list_chats",
        "get_messages",
        "list_meeting_transcripts",
        "list_files",
        "send_channel_message",
        "send_chat_message",
        "create_team_channel",
        "manage_drafts",
        "import_teams_data_export",
        "export_teams_archive",
        "manage_watch_rules",
        "manage_privacy_policy",
        "manage_hosting",
        "open_dashboard",
    }.issubset(tool_names)


def test_encrypted_token_roundtrip_and_scrubbing(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=cfg)
    fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLXVzZXIifQ.synthetic_sig_123456"
    fake_refresh = "M.R3_BAY.synthetic_refresh_token_abcdefghijklmnopqrstuvwxyz"
    res = store_teams_api_credentials(
        account_id="teams:demo_work",
        access_token=fake_jwt,
        refresh_token=fake_refresh,
        tenant_id="00000000-0000-0000-0000-000000000001",
        email="alex.rivera@example.com",
        display_name="Alex Rivera",
        vault=vault,
        config_dir=cfg,
    )
    assert res["token_configured"] is True
    assert fake_jwt not in json.dumps(res)
    assert fake_refresh not in json.dumps(res)
    raw_disk = Path(res["storage_path"]).read_text(encoding="utf-8")
    assert fake_jwt not in raw_disk
    assert fake_refresh not in raw_disk

    loaded = load_teams_api_credentials("teams:demo_work", cfg)
    assert loaded["access_token"] == fake_jwt
    assert loaded["refresh_token"] == fake_refresh

    scrubbed = _scrub_tokens(f"Bearer {fake_jwt} refresh_token={fake_refresh} ok")
    assert fake_jwt not in scrubbed
    assert fake_refresh not in scrubbed


def test_encrypted_json_helper(tmp_path: Path) -> None:
    p = tmp_path / "secret.enc.json"
    write_encrypted_json(p, {"client_secret": "synthetic_secret_abc", "num": 7}, config_dir=tmp_path)
    assert "synthetic_secret_abc" not in p.read_text(encoding="utf-8")
    assert read_encrypted_json(p, config_dir=tmp_path) == {"client_secret": "synthetic_secret_abc", "num": 7}


def test_policy_lock_redaction_and_mutation_guards(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    pol = TeamsPolicy(
        locked=True,
        read_only_mode=False,
        require_dry_run_confirmation=True,
        ignored_teams=["Confidential Board"],
        ignored_channels=["Private Finance"],
        ignored_contacts=["Secret Contact"],
        ignored_keywords=["restricted_kw"],
    )
    save_policy(pol, cfg, from_cli=True)

    loaded = load_policy(cfg)
    assert loaded.locked is True
    with pytest.raises(PolicyLockedError):
        save_policy(TeamsPolicy(locked=False), cfg, from_cli=False)

    loaded.assert_mutation_allowed("send_chat_message", scope="chats", dry_run=True, confirm=False)
    with pytest.raises(PolicyViolationError):
        loaded.assert_mutation_allowed("send_chat_message", scope="chats", dry_run=False, confirm=False)
    loaded.assert_mutation_allowed("send_chat_message", scope="chats", dry_run=False, confirm=True)

    with pytest.raises(PolicyViolationError):
        loaded.assert_allowed(scope="teams", team_name="Confidential Board")

    fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vIn0.signature12345"
    sample = f"Your MFA code is 482910 and token {fake_jwt}"
    redacted = loaded.redact_text(sample)
    assert "482910" not in redacted
    assert fake_jwt not in redacted


def test_vault_crud_fts5_watch_rules_and_export(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=cfg)

    vault.upsert_account(account_id="teams:demo", email="sam@example.com", display_name="Sam Lee")
    vault.add_watch_rule(name="Launch alert", scope="all", keyword="launch")

    tm = vault.upsert_team(display_name="Engineering", account_id="teams:demo", external_team_id="t_1")
    ch = vault.upsert_channel(team_id=tm["team_id"], display_name="General", account_id="teams:demo", external_channel_id="c_1")
    chat = vault.upsert_chat(
        chat_type="oneOnOne",
        topic="Jane Doe",
        account_id="teams:demo",
        external_chat_id="chat_101",
        participants=["Jane Doe", "Sam Lee"],
    )

    m1 = vault.upsert_message(
        scope="chats",
        chat_id=chat["chat_id"],
        account_id="teams:demo",
        external_message_id="m_1",
        sender_name="Jane Doe",
        body="First draft of the product launch checklist",
        sent_at="2026-01-10T10:00:00Z",
    )
    m2 = vault.upsert_message(
        scope="chats",
        chat_id=chat["chat_id"],
        account_id="teams:demo",
        external_message_id="m_1",
        sender_name="Jane Doe",
        body="Updated product launch checklist with QA signoff",
        sent_at="2026-01-10T10:00:00Z",
    )
    assert m1["message_id"] == m2["message_id"]
    assert m2["original_text"] == "First draft of the product launch checklist"
    assert len(m2["edit_history"]) == 1

    vault.upsert_message(
        scope="teams",
        team_id=tm["team_id"],
        channel_id=ch["channel_id"],
        account_id="teams:demo",
        sender_name="Sam Lee",
        subject="Sprint Kickoff",
        body="Channel launch milestone ready for review",
        sent_at="2026-01-11T09:00:00Z",
    )
    vault.upsert_transcript(
        title="Weekly Launch Sync",
        account_id="teams:demo",
        organizer="Sam Lee",
        meeting_date="2026-01-11T14:00:00Z",
        segments=[{"start": "00:00:01.000", "end": "00:00:04.000", "speaker": "Sam Lee", "text": "Reviewing launch metrics."}],
    )
    vault.upsert_file(
        name="launch_plan.pdf",
        account_id="teams:demo",
        team_id=tm["team_id"],
        channel_id=ch["channel_id"],
        mime_type="application/pdf",
        size_bytes=2048,
        uploaded_by="Jane Doe",
    )

    hits = vault.search("launch")
    assert len(hits) >= 4
    assert {"message", "transcript", "file"}.issubset({h["item_type"] for h in hits})

    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] >= 3

    bundle = vault.export_archive_bundle(output_dir=tmp_path / "exports", label="unit-test")
    assert bundle["status"] == "exported"
    manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
    assert manifest["counts"]["messages"] == 2
    assert manifest["counts"]["transcripts"] == 1
    assert manifest["counts"]["files"] == 1
    for fentry in manifest["files"]:
        fp = Path(bundle["bundle_dir"]) / fentry["name"]
        assert hashlib.sha256(fp.read_bytes()).hexdigest() == fentry["sha256"]


def test_offline_teams_export_and_webvtt_importer(tmp_path: Path) -> None:
    vtt = """WEBVTT

00:00:01.200 --> 00:00:04.500
<v Alex Rivera>Welcome to the architecture review.</v>

00:00:05.000 --> 00:00:08.100
<v Jordan Kim>All local FTS5 checks are green.</v>
"""
    segs = parse_webvtt_transcript(vtt)
    assert len(segs) == 2
    assert segs[0]["speaker"] == "Alex Rivera"
    assert segs[1]["text"] == "All local FTS5 checks are green."
    assert strip_teams_html("<p>Hello <b>Teams</b>&nbsp;world!</p>") == "Hello Teams world!"

    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=tmp_path / "state")
    zip_path = tmp_path / "teams_export.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "messages.json",
            json.dumps(
                {
                    "userId": "user_001",
                    "conversations": [
                        {
                            "id": "19:abc@thread.tacv2",
                            "displayName": "Engineering Sync",
                            "threadProperties": {"threadType": "topic", "spaceId": "TWiN Core"},
                            "MessageList": [
                                {
                                    "id": "msg_100",
                                    "displayName": "Alex Rivera",
                                    "originalarrivaltime": "2026-01-12T10:00:00Z",
                                    "content": "<p>Sprint 29 build verified.</p>",
                                }
                            ],
                        },
                        {
                            "id": "19:dm_001@unq.gbl.spaces",
                            "displayName": "Jordan Kim",
                            "MessageList": [
                                {
                                    "id": "msg_101",
                                    "displayName": "Jordan Kim",
                                    "originalarrivaltime": "2026-01-12T10:05:00Z",
                                    "content": "See you at standup!",
                                }
                            ],
                        },
                    ],
                }
            ),
        )
        zf.writestr("meetings/architecture_review.vtt", vtt)

    res = import_teams_export(vault, zip_path)
    assert res["status"] == "imported"
    assert res["totals"]["teams"] == 1
    assert res["totals"]["channels"] == 1
    assert res["totals"]["chats"] == 1
    assert res["totals"]["messages"] == 2
    assert res["totals"]["transcripts"] == 1
    assert len(vault.search("architecture")) == 1
    assert len(vault.search("standup")) == 1


def test_graph_api_sync_and_dry_run_safety(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=cfg)
    fake_tok = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig"
    store_teams_api_credentials(account_id="teams:work", access_token=fake_tok, vault=vault, config_dir=cfg)
    graph = TeamsGraphClient(vault=vault, config_dir=cfg)

    def fake_request(method: str, url: str, **kwargs: object) -> object:
        if url.endswith("/me"):
            return {"id": "u1", "displayName": "Alex Rivera", "mail": "alex@example.com"}
        if url.endswith("/me/joinedTeams"):
            return {"value": [{"id": "tm_ext_1", "displayName": "Product Eng", "visibility": "private"}]}
        if url.endswith("/teams/tm_ext_1/channels"):
            return {"value": [{"id": "ch_ext_1", "displayName": "Releases", "membershipType": "standard"}]}
        if url.endswith("/teams/tm_ext_1/channels/ch_ext_1/messages"):
            return {"value": [{"id": "cm_1", "subject": "v0.1.0", "body": {"content": "Release candidate ready"}, "from": {"user": {"displayName": "Alex Rivera"}}, "createdDateTime": "2026-01-14T12:00:00Z"}]}
        if url.endswith("/filesFolder"):
            return {"id": "folder_1", "parentReference": {"driveId": "drv_1"}}
        if url.endswith("/drives/drv_1/items/folder_1/children"):
            return {"value": [{"id": "fi_1", "name": "release_notes.md", "size": 512, "file": {"mimeType": "text/markdown"}, "lastModifiedDateTime": "2026-01-14T12:05:00Z"}]}
        if url.endswith("/me/chats"):
            return {"value": [{"id": "chat_ext_1", "chatType": "oneOnOne", "topic": "Jordan Kim", "onlineMeetingInfo": {"joinWebUrl": "https://teams.microsoft.com/l/meetup-join/demo"}}]}
        if url.endswith("/chats/chat_ext_1/messages"):
            return {"value": [{"id": "dm_1", "body": {"content": "Peer QA checklist uploaded"}, "from": {"user": {"displayName": "Jordan Kim"}}, "createdDateTime": "2026-01-14T12:10:00Z"}]}
        if "/me/onlineMeetings" in url and url.endswith("/me/onlineMeetings"):
            return {"value": [{"id": "om_1", "subject": "QA Sync"}]}
        if url.endswith("/me/onlineMeetings/om_1/transcripts"):
            return {"value": [{"id": "tr_1", "createdDateTime": "2026-01-14T13:00:00Z"}]}
        if url.endswith("/content"):
            return "WEBVTT\n\n00:00:00.000 --> 00:00:03.000\n<v Alex Rivera>All checks verified.</v>\n"
        return {}

    with patch.object(graph, "_request", side_effect=fake_request):
        ver = graph.verify_account("teams:work")
        assert ver["status"] == "verified"
        sync = graph.sync_graph_account("teams:work")
        assert sync["synced"]["teams"] == 1
        assert sync["synced"]["channels"] == 1
        assert sync["synced"]["chats"] == 1
        assert sync["synced"]["messages"] == 2
        assert sync["synced"]["files"] == 1
        assert sync["synced"]["transcripts"] == 1

    # Dry-run safety across Graph and Browser controllers
    preview = graph.send_channel_message(
        account_id="teams:work",
        team_id="tm_ext_1",
        channel_id="ch_ext_1",
        body="Hello Releases channel!",
        dry_run=True,
    )
    assert preview["status"] == "dry_run_preview"
    assert preview["draft_id"].startswith("drf_")

    with pytest.raises(PolicyViolationError):
        graph.send_channel_message(
            account_id="teams:work",
            team_id="tm_ext_1",
            channel_id="ch_ext_1",
            body="Unconfirmed send",
            dry_run=False,
            confirm=False,
        )

    browser = TeamsBrowserController(vault=vault, config_dir=cfg)
    dm_prev = browser.send_browser_message(target="Jordan Kim", body="Checking in!", dry_run=True)
    assert dm_prev["status"] == "dry_run_preview"

    save_policy(TeamsPolicy(read_only_mode=True), cfg, from_cli=True)
    with pytest.raises(PolicyViolationError):
        browser.send_browser_message(target="Jordan Kim", body="Blocked", dry_run=False, confirm=True)


def test_hosting_and_live_dashboard_endpoints(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    st = get_hosting_status(cfg)
    assert st["mode"] == "local_only"
    assert st["port"] == 8825
    assert st["canonical_hostname"] == "roshi.teams.local"

    lan = enable_intranet(cfg)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    ok_lan, _ = authorize_request("192.168.1.50", {}, cfg)
    assert ok_lan is False

    rot = rotate_token(cfg)
    assert rot["token_preview"] != lan["token_preview"]
    off = disable_intranet(cfg)
    assert off["mode"] == "local_only"

    httpd, actual_port = serve_dashboard(
        port=0,
        state_dir=cfg,
        vault_path=tmp_path / "vault" / "teams.db",
        blocking=False,
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/health", timeout=3) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["service"] == "roshi-teams-mcp"

        with opener.open(f"http://127.0.0.1:{actual_port}/api/v1/status", timeout=8) as resp:
            status = json.loads(resp.read().decode("utf-8"))
            assert status["scopes"] == ["teams", "chats", "meetings", "files"]

        with opener.open(f"http://127.0.0.1:{actual_port}/manifest.webmanifest", timeout=3) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))
            assert manifest["name"] == "Roshi's Teams Studio"
            assert build_web_manifest()["short_name"] == "Roshi Teams"

        for asset_name in ("logo.png", "mokugyo.png", "mokugyo-mallet.png", "roshi-teams-mcp-header.png"):
            with opener.open(f"http://127.0.0.1:{actual_port}/assets/{asset_name}", timeout=3) as resp:
                assert resp.status == 200
                assert len(resp.read()) > 1000
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_server_manager_registration_payload_auto_start_false() -> None:
    captured: list[dict[str, object]] = []

    def fake_http_json(method: str, url: str, payload: dict[str, object] | None = None, timeout: float = 0.7) -> dict[str, object]:
        if payload is not None:
            captured.append(payload)
        return {"status": "ok"}

    with patch("teams_mcp.roshi_ecosystem.is_server_manager_running", return_value=True), patch(
        "teams_mcp.roshi_ecosystem._http_json", side_effect=fake_http_json
    ):
        res = register_with_server_manager()
        assert res["registered"] is True
        assert res["auto_start"] is False
        assert captured[0]["port"] == 8825
        assert captured[0]["local_hostname"] == "roshi.teams.local"
        assert captured[0]["auto_start"] is False


def test_process_identity_smart_app_control_safe(tmp_path: Path) -> None:
    # Verify zero PE .exe resource patching symbols exist in process_identity.py
    src = Path(__file__).resolve().parent.parent / "teams_mcp" / "process_identity.py"
    text = src.read_text(encoding="utf-8")
    for forbidden in ("BeginUpdateResource", "UpdateResource", "EndUpdateResource"):
        assert forbidden not in text

    ident = apply_current_process_identity(SERVICE_ID, "Roshi's Teams MCP")
    assert ident["pe_patching"] is False

    exe, _env = ensure_branded_launcher(
        plugin_id=SERVICE_ID,
        display_name="Roshi's Teams MCP",
        venv_dir=tmp_path,
    )
    assert exe.exists()


def test_cli_parser_and_policy_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ROSHI_TEAMS_HOME", str(tmp_path / "teams_home"))
    parser = build_parser()
    assert parser is not None

    # Re-test policy show/lock/unlock via CLI
    assert cli_main(["policy", "show"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "locked" in out
    assert cli_main(["hosting", "status"]) == 0
    host_out = json.loads(capsys.readouterr().out)
    assert host_out["port"] == 8825
    assert host_out["mode"] == "local_only"


def test_live_browser_target_verification_fail_closed_and_clear_indicator(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=cfg)
    browser = TeamsBrowserController(vault=vault, config_dir=cfg)

    class FakeBox:
        def __init__(self, fills: list[str]) -> None:
            self._fills = fills

        @property
        def first(self) -> "FakeBox":
            return self

        def wait_for(self, *, state: str = "visible", timeout: float = 10_000) -> None:
            return None

        def fill(self, value: str) -> None:
            self._fills.append(value)

    class FakeKeyboard:
        def __init__(self, keys: list[str]) -> None:
            self._keys = keys

        def press(self, key: str) -> None:
            self._keys.append(key)

    class FakeClient:
        def __init__(self, handler: Any) -> None:
            self._handler = handler

        def dispatch(self, action: str, params: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
            return self._handler(action, params)

    class FakePage:
        def __init__(self, url: str, handler: Any) -> None:
            self.url = url
            self.tab_id = 42
            self.client = FakeClient(handler)
            self.fills: list[str] = []
            self.keys: list[str] = []
            self.gotos: list[str] = []
            self.cleared = 0
            self.locator_calls = 0
            self.keyboard = FakeKeyboard(self.keys)

        def goto(self, url: str) -> None:
            self.gotos.append(url)
            if "follow-redirect" in url or "19:jordan" in url:
                self.url = url

        def wait_for_timeout(self, ms: float) -> None:
            return None

        def locator(self, selector: str) -> FakeBox:
            self.locator_calls += 1
            return FakeBox(self.fills)

        def clear_indicator(self) -> None:
            self.cleared += 1

    # 1. Non-Teams HTTP target fails closed before opening or typing
    bad_origin = browser.send_browser_message(
        target="https://evil.example.com/chat",
        body="Should never send",
        dry_run=False,
        confirm=True,
    )
    assert bad_origin["status"] == "send_error"

    # 2. Mismatched active header + sidebar miss -> fail closed BEFORE touching composer, clear_indicator called
    wrong_page = FakePage(
        "https://teams.microsoft.com/v2/",
        lambda action, params: {"result": "Finance Channel"}
        if "querySelector(sel)" in params["args"]["expression"]
        else {"result": False},
    )
    with patch.object(browser, "_open_bridge_page", return_value=(wrong_page.client, wrong_page, {})):
        res_mismatch = browser.send_browser_message(
            target="Jordan Kim",
            body="Should not type into Finance Channel",
            dry_run=False,
            confirm=True,
        )
    assert res_mismatch["status"] == "target_mismatch"
    assert wrong_page.locator_calls == 0
    assert wrong_page.fills == []
    assert wrong_page.keys == []
    assert wrong_page.cleared == 1

    # 3. Sidebar click switches active thread header to target -> sends message and clears indicator
    state = {"header": "Finance Channel"}

    def switch_handler(action: str, params: dict[str, Any]) -> dict[str, Any]:
        expr = params["args"]["expression"]
        if "el.click()" in expr:
            state["header"] = "Jordan Kim"
            return {"result": True}
        return {"result": state["header"]}

    switch_page = FakePage("https://teams.microsoft.com/v2/", switch_handler)
    with patch.object(browser, "_open_bridge_page", return_value=(switch_page.client, switch_page, {})):
        res_ok = browser.send_browser_message(
            target="Jordan Kim",
            body="Hello Jordan!",
            dry_run=False,
            confirm=True,
        )
    assert res_ok["status"] == "sent"
    assert res_ok["verified_header"] == "Jordan Kim"
    assert switch_page.fills == ["Hello Jordan!"]
    assert switch_page.keys == ["Enter"]
    assert switch_page.cleared == 1

    # 4. URL target: if page.goto fails to land on target URL, fail closed without typing; if it lands, send cleanly
    stuck_page = FakePage(
        "https://teams.microsoft.com/v2/",
        lambda action, params: {"result": ""},
    )
    with patch.object(browser, "_open_bridge_page", return_value=(stuck_page.client, stuck_page, {})):
        res_url_fail = browser.send_browser_message(
            target="https://teams.microsoft.com/l/chat/19:other@unq.gbl.spaces/0",
            body="Should not send when URL stays on /v2/",
            dry_run=False,
            confirm=True,
        )
    assert res_url_fail["status"] == "target_mismatch"
    assert stuck_page.gotos == ["https://teams.microsoft.com/l/chat/19:other@unq.gbl.spaces/0"]
    assert stuck_page.fills == []
    assert stuck_page.cleared == 1

    url_ok_page = FakePage(
        "https://teams.microsoft.com/v2/",
        lambda action, params: {"result": "Jordan Kim"},
    )
    target_chat_url = "https://teams.microsoft.com/l/chat/19:jordan@unq.gbl.spaces/0"
    with patch.object(browser, "_open_bridge_page", return_value=(url_ok_page.client, url_ok_page, {})):
        res_url_ok = browser.send_browser_message(
            target=target_chat_url,
            body="Direct URL send",
            dry_run=False,
            confirm=True,
        )
    assert res_url_ok["status"] == "sent"
    assert url_ok_page.gotos == [target_chat_url]
    assert url_ok_page.fills == ["Direct URL send"]
    assert url_ok_page.keys == ["Enter"]
    assert url_ok_page.cleared == 1


def test_live_browser_sync_sha256_media_only_and_clear_indicator(tmp_path: Path) -> None:
    cfg = tmp_path / "state"
    vault = TeamsVault(db_path=tmp_path / "vault" / "teams.db", config_dir=cfg)
    browser = TeamsBrowserController(vault=vault, config_dir=cfg)

    media_att = {"kind": "image", "src": "https://teams.microsoft.com/media/chart.png", "alt": "Q1 Chart"}
    dom_payload = {
        "title": "Teams Web | QA Thread",
        "url": "https://teams.microsoft.com/l/chat/19:qa@thread/0",
        "items": ["QA Thread"],
        "msgs": [
            {"text": "", "attachments": [media_att], "sender": "Jordan Kim", "dom_id": "mid_img_1"},
            {"text": "See chart above", "attachments": [], "sender": "Alex Rivera", "dom_id": "mid_txt_2"},
        ],
    }

    class FakeSyncClient:
        def __init__(self, fail: bool = False) -> None:
            self.fail = fail

        def dispatch(self, action: str, params: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
            if self.fail:
                raise RuntimeError("bridge timeout")
            return {"result": dom_payload}

    class FakeSyncPage:
        def __init__(self, fail: bool = False) -> None:
            self.url = "https://teams.microsoft.com/l/chat/19:qa@thread/0"
            self.tab_id = 77
            self.client = FakeSyncClient(fail=fail)
            self.cleared = 0

        def clear_indicator(self) -> None:
            self.cleared += 1

    page1 = FakeSyncPage(fail=False)
    with patch.object(
        browser,
        "_open_bridge_page",
        return_value=(page1.client, page1, {"profile_directory": "Default"}),
    ):
        sync1 = browser.sync_browser(limit=25)
    assert sync1["status"] == "synced"
    assert sync1["synced"]["messages"] == 2
    assert page1.cleared == 1

    # Syncing same messages again must yield identical deterministic SHA-256 external_message_ids (no duplicates)
    page2 = FakeSyncPage(fail=False)
    with patch.object(
        browser,
        "_open_bridge_page",
        return_value=(page2.client, page2, {"profile_directory": "Default"}),
    ):
        sync2 = browser.sync_browser(limit=25)
    assert sync2["status"] == "synced"
    assert page2.cleared == 1

    msgs = vault.get_messages()
    assert len(msgs) == 2
    media_msgs = [m for m in msgs if m["attachments"]]
    assert len(media_msgs) == 1
    assert media_msgs[0]["body"] == ""
    assert media_msgs[0]["attachments"] == [media_att]
    expected_seed = json.dumps(
        {"dom_id": "mid_img_1", "text": "", "attachments": [media_att]},
        sort_keys=True,
        ensure_ascii=False,
    )
    expected_ext_id = f"web_0_{hashlib.sha256(expected_seed.encode('utf-8')).hexdigest()[:16]}"
    assert media_msgs[0]["external_message_id"] == expected_ext_id

    # Exception during sync still calls clear_indicator() in finally
    err_page = FakeSyncPage(fail=True)
    with patch.object(
        browser,
        "_open_bridge_page",
        return_value=(err_page.client, err_page, {"profile_directory": "Default"}),
    ):
        sync_err = browser.sync_browser(limit=25)
    assert sync_err["status"] == "browser_sync_error"
    assert err_page.cleared == 1

    # connect_session also clears indicator in finally
    conn_page = FakeSyncPage(fail=False)
    with patch.object(
        browser,
        "_open_bridge_page",
        return_value=(
            conn_page.client,
            conn_page,
            {"browser_id": "chrome", "profile_directory": "Default"},
        ),
    ):
        conn_res = browser.connect_session()
    assert conn_res["status"] == "connected"
    assert conn_page.cleared == 1
