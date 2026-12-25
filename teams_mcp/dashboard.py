"""Roshi's Teams Studio — Multi-column local web dashboard & REST API (`https://roshi.teams.local/`).

Features:
  - Resizable & independently collapsible Left Scope/Nav Rail and Right Inspector/Composer Rail
    (`localStorage` persisted, double-click to reset) + Theater Mode (`T`) + Immersive Fullscreen (`F`).
  - Zen Mokugyo & Mallet animated loader (`/assets/mokugyo.png` + `/assets/mokugyo-mallet.png`).
  - Local-Only default + opt-in Intranet (LAN) Bearer-auth & offline QR pairing via `lan_share.py`.
  - PWA manifest (`/manifest.webmanifest`), passthrough `/sw.js`, and canonical HTTPS origin-guarded
    Local Desktop App install modal.
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SCOPE_META, SERVICE_ID, SERVICE_NAME, SUPPORTED_SCOPES, __version__
from .config import get_default_config_dir
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .graph_api import TeamsGraphClient, store_teams_api_credentials
from .hosting import (
    DEFAULT_PORT,
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
)
from .importers import import_teams_export
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .live_browser import TeamsBrowserController, get_browser_diagnostics, set_preferred_browser
from .policy import PolicyLockedError, PolicyViolationError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import TeamsVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _render_dashboard_html() -> str:
    scopes_json = json.dumps(SCOPE_META)
    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#08101c" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" type="image/png" href="/assets/logo.png" />
<title>Roshi's Teams Studio</title>
<style>
:root {{
  --bg: #08101c;
  --panel: #0e192c;
  --panel-2: #122138;
  --border: rgba(212, 168, 83, 0.22);
  --border-soft: rgba(148, 163, 184, 0.16);
  --gold: #d4a853;
  --gold-bright: #f5d27b;
  --cyan: #38bdf8;
  --indigo: #7b83eb;
  --green: #34d399;
  --rose: #fb7185;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --left-w: 260px;
  --right-w: 350px;
}}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0; padding: 0; height: 100%; overflow: hidden;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  font-size: 13.5px;
}}
.sr-only {{
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}}
.skip-link {{
  position: fixed; inset-inline-start: 12px; top: -120px; z-index: 9999;
  background: var(--gold-bright); color: #08101c; font-weight: 700;
  padding: 8px 14px; border-radius: 8px; text-decoration: none;
}}
.skip-link:focus {{ top: 8px; }}
:focus-visible {{ outline: 2px solid var(--gold-bright); outline-offset: 2px; }}
.brand h1 {{ margin: 0; font-size: 14px; font-weight: 700; color: var(--text); }}
.lang-select {{
  width: auto; min-width: 62px; padding: 5px 8px; font-size: 12px; font-weight: 600;
  background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px;
}}
a {{ color: var(--cyan); text-decoration: none; }}
button, input, textarea, select {{
  font: inherit; color: var(--text); background: var(--panel-2);
  border: 1px solid var(--border-soft); border-radius: 8px;
}}
button {{
  cursor: pointer; padding: 6px 11px; transition: border-color .15s, background .15s, transform .08s;
}}
button:hover {{ border-color: var(--gold); background: #182b47; }}
button.primary {{
  background: linear-gradient(135deg, #c6953b, #e3bc6b); color: #08101c; font-weight: 600; border: none;
}}
button.primary:hover {{ filter: brightness(1.06); }}
button.cyan-btn {{
  background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.45); color: #bae6fd;
}}
button.danger {{
  background: rgba(251, 113, 133, 0.14); border-color: rgba(251, 113, 133, 0.45); color: #fecdd3;
}}
input, textarea, select {{ padding: 7px 10px; width: 100%; }}
textarea {{ resize: vertical; min-height: 76px; }}

/* Top Bar */
.topbar {{
  height: 54px; display: flex; align-items: center; justify-content: space-between;
  padding: 0 14px; gap: 10px;
  background: linear-gradient(180deg, #0d182b, #091220);
  border-bottom: 1px solid var(--border);
}}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .2px; }}
.brand img {{ width: 32px; height: 32px; object-fit: contain; }}
.brand .sub {{ font-size: 11px; color: var(--muted); font-weight: 500; }}
.top-controls {{ display: flex; align-items: center; gap: 7px; flex-wrap: nowrap; }}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border-soft); background: rgba(18, 33, 56, 0.9);
}}
.pill.local {{ border-color: rgba(52, 211, 153, 0.45); color: #6ee7b7; }}
.pill.lan {{ border-color: rgba(56, 189, 248, 0.55); color: #7dd3fc; }}
.search-wrap {{ flex: 1; max-width: 380px; display: flex; gap: 6px; }}
.search-wrap input {{ height: 34px; }}

/* Studio 3-Column Shell */
.studio {{
  display: flex; height: calc(100vh - 54px); width: 100vw; overflow: hidden;
}}
body.theater .left-rail, body.theater .right-rail,
body.theater .splitter {{ display: none !important; }}
.left-rail {{
  width: var(--left-w); min-width: 190px; max-width: 420px;
  background: var(--panel); border-right: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 10px;
}}
.left-rail.collapsed, .right-rail.collapsed {{ display: none !important; }}
.right-rail {{
  width: var(--right-w); min-width: 240px; max-width: 560px;
  background: var(--panel); border-left: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 12px;
}}
.splitter {{
  width: 5px; cursor: col-resize; background: transparent; flex-shrink: 0;
  transition: background .15s;
}}
.splitter:hover, .splitter.active {{ background: rgba(212, 168, 83, 0.45); }}
.main-pane {{
  flex: 1; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
}}
.tabs {{
  display: flex; gap: 4px; padding: 8px 14px 0; border-bottom: 1px solid var(--border-soft);
  background: #0a1424; overflow-x: auto; flex-shrink: 0;
}}
.tab {{
  padding: 8px 13px; border-radius: 8px 8px 0 0; border: 1px solid transparent;
  border-bottom: none; background: transparent; color: var(--muted); font-weight: 600; white-space: nowrap;
}}
.tab.active {{
  color: var(--gold-bright); background: var(--bg);
  border-color: var(--border);
}}
.content {{
  flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px;
}}

/* Cards & Lists */
.card {{
  background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px;
}}
.card h3 {{ margin: 0 0 8px; font-size: 14px; color: var(--gold-bright); display: flex; align-items: center; justify-content: space-between; }}
.stats-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px;
}}
.stat {{
  background: var(--panel-2); border: 1px solid var(--border-soft); border-radius: 10px; padding: 11px;
}}
.stat .num {{ font-size: 22px; font-weight: 700; color: var(--cyan); }}
.stat .lbl {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}

.scope-btn {{
  display: flex; align-items: center; justify-content: space-between; width: 100%;
  padding: 8px 10px; border-radius: 9px; text-align: left; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 5px;
}}
.scope-btn.active {{ border-color: var(--gold); background: rgba(212, 168, 83, 0.12); }}
.dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 7px; }}

.item-row {{
  padding: 10px 12px; border-radius: 9px; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 8px;
}}
.item-row:hover {{ border-color: rgba(56, 189, 248, 0.45); }}
.meta-line {{ font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 4px; }}
.badge {{
  padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600;
  background: rgba(56, 189, 248, 0.14); color: #7dd3fc;
}}
.badge.gold {{ background: rgba(212, 168, 83, 0.18); color: var(--gold-bright); }}
.badge.green {{ background: rgba(52, 211, 153, 0.16); color: #6ee7b7; }}
.badge.indigo {{ background: rgba(123, 131, 235, 0.2); color: #c7d2fe; }}

.browser-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 10px; }}
.browser-card {{
  padding: 10px; border-radius: 10px; border: 1px solid var(--border-soft);
  background: var(--panel-2); cursor: pointer; display: flex; flex-direction: column; gap: 4px;
}}
.browser-card.selected {{ border-color: var(--gold); box-shadow: 0 0 0 1px var(--gold); background: rgba(212,168,83,.1); }}

/* Zen Mokugyo Loader */
.mokugyo-overlay {{
  position: fixed; inset: 0; background: rgba(8, 16, 28, 0.72); backdrop-filter: blur(4px);
  display: none; align-items: center; justify-content: center; z-index: 9999;
}}
.mokugyo-overlay.show {{ display: flex; }}
.mokugyo-card {{
  background: var(--panel); border: 1px solid var(--gold); border-radius: 16px;
  padding: 22px 28px; text-align: center; box-shadow: 0 18px 48px rgba(0,0,0,.55);
}}
.mokugyo-stage {{ position: relative; width: 116px; height: 96px; margin: 0 auto 10px; }}
.mokugyo-body {{
  position: absolute; bottom: 4px; left: 16px; width: 82px; height: 64px; object-fit: contain;
  animation: mokPulse 1.05s ease-in-out infinite;
}}
.mokugyo-mallet {{
  position: absolute; top: 0; right: 2px; width: 68px; height: 52px; object-fit: contain;
  transform-origin: 85% 78%; animation: malletTap 1.05s ease-in-out infinite;
}}
.mokugyo-ripple {{
  position: absolute; top: 28px; left: 40px; width: 34px; height: 34px; border-radius: 50%;
  border: 2px solid var(--gold); opacity: 0; animation: rippleOut 1.05s ease-out infinite;
}}
@keyframes malletTap {{
  0%, 100% {{ transform: rotate(16deg); }}
  40% {{ transform: rotate(-18deg); }}
  52% {{ transform: rotate(10deg); }}
}}
@keyframes mokPulse {{
  0%, 38%, 100% {{ transform: scale(1); }}
  44% {{ transform: scale(1.04, 0.96); }}
}}
@keyframes rippleOut {{
  0%, 38% {{ transform: scale(0.5); opacity: 0; }}
  44% {{ transform: scale(0.8); opacity: 0.85; border-color: var(--gold); }}
  95% {{ transform: scale(2.1); opacity: 0; border-color: var(--cyan); }}
}}

.modal-bg {{
  position: fixed; inset: 0; background: rgba(4, 10, 20, 0.78);
  display: none; align-items: center; justify-content: center; z-index: 9000;
}}
.modal-bg.show {{ display: flex; }}
.modal {{
  width: min(520px, 92vw); background: var(--panel); border: 1px solid var(--gold);
  border-radius: 14px; padding: 18px 20px;
}}
.fullscreen-exit {{
  display: none; position: fixed; top: 10px; right: 14px; z-index: 9500;
}}
:fullscreen .fullscreen-exit {{ display: inline-flex; }}
.form-row {{ margin-bottom: 10px; }}
.form-row label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
.toast {{
  position: fixed; bottom: 16px; right: 16px; background: #10243d;
  border: 1px solid var(--gold); color: var(--text); padding: 10px 14px;
  border-radius: 10px; z-index: 9900; display: none; max-width: 420px;
}}
@media (max-width: 960px) {{
  html, body {{ height: auto; min-height: 100%; overflow-y: auto; overflow-x: hidden; }}
  .topbar {{ height: auto; flex-wrap: wrap; padding: 8px 10px; }}
  .search-wrap {{ order: 3; max-width: 100%; width: 100%; flex-basis: 100%; }}
  .top-controls {{ flex-wrap: wrap; gap: 5px; }}
  .studio {{ flex-direction: column; height: auto; width: 100%; overflow: visible; }}
  .left-rail, .right-rail {{ width: 100% !important; max-width: 100%; min-width: 0; border-right: none; border-left: none; border-bottom: 1px solid var(--border-soft); }}
  .splitter {{ display: none !important; }}
  .main-pane {{ overflow: visible; }}
  .tabs {{ padding: 6px 8px 0; }}
  .content {{ overflow: visible; padding: 12px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#mainPane">Skip to main content</a>
<div id="studioLiveStatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
<button class="fullscreen-exit primary" onclick="toggleFullscreen()">Exit Fullscreen (Esc)</button>

<header class="topbar" role="banner">
  <div class="brand">
    <img src="/assets/logo.png" alt="Roshi Teams" />
    <div>
      <h1>Roshi's Teams Studio</h1>
      <div class="sub">Teams &amp; Channels · 1:1 &amp; Group Chats · Transcripts · Files · FTS5 Vault</div>
    </div>
  </div>
  <div class="search-wrap" role="search">
    <label class="sr-only" for="globalSearch">Search Teams vault</label>
    <input id="globalSearch" placeholder="FTS5 search across Teams messages, transcripts & files..." onkeydown="if(event.key==='Enter') runSearch()" />
    <button type="button" class="cyan-btn" onclick="runSearch()">Search</button>
  </div>
  <div class="top-controls">
    <label class="sr-only" for="studioLangSelect">Language</label>
    <select id="studioLangSelect" class="lang-select" aria-label="Language selector">
      <option value="en">EN</option><option value="es">ES</option><option value="fr">FR</option>
      <option value="de">DE</option><option value="ja">JA</option><option value="ko">KO</option>
      <option value="zh">ZH</option><option value="ar">AR</option><option value="pt">PT</option><option value="hi">HI</option>
    </select>
    <span id="hostingBadge" class="pill local">LOCAL ONLY</span>
    <button id="installAppBtn" type="button" class="cyan-btn" style="display:none" onclick="openInstallModal()">Install App</button>
    <button id="toggleLeftBtn" type="button" title="Toggle Left Rail" aria-label="Toggle Left Rail" aria-expanded="true" aria-controls="leftRail" onclick="toggleRail('left')">◧</button>
    <button id="toggleRightBtn" type="button" title="Toggle Right Inspector" aria-label="Toggle Right Inspector" aria-expanded="true" aria-controls="rightRail" onclick="toggleRail('right')">◨</button>
    <button type="button" title="Theater Mode (T)" onclick="toggleTheater()">Theater</button>
    <button type="button" title="Fullscreen (F)" aria-label="Toggle Fullscreen" onclick="toggleFullscreen()">⛶</button>
  </div>
</header>

<div class="studio">
  <aside id="leftRail" class="left-rail" aria-label="Teams scopes and accounts">
    <div style="font-size:11.5px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.6px">Teams Scopes</div>
    <div id="scopeList"></div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--gold-bright);margin-bottom:6px">Connected Accounts</div>
      <div id="accountMiniList" style="font-size:12px;color:var(--muted)">Loading…</div>
    </div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--cyan);margin-bottom:6px">Quick Actions</div>
      <button type="button" class="primary" style="width:100%;margin-bottom:6px" onclick="syncTeamsWeb()">Sync Teams Web</button>
      <button type="button" style="width:100%" onclick="exportBundle()">Export SHA-256 Archive</button>
    </div>
  </aside>

  <div id="leftSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize left rail" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <main id="mainPane" class="main-pane" tabindex="-1">
    <nav id="studioTabs" class="tabs" role="tablist" aria-label="Teams Studio sections">
      <button id="tab-btn-overview" type="button" role="tab" aria-selected="true" aria-controls="tabContent" tabindex="0" class="tab active" data-tab="overview" onclick="switchTab('overview')">Overview</button>
      <button id="tab-btn-chats" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="chats" onclick="switchTab('chats')">Chats &amp; DMs</button>
      <button id="tab-btn-teams" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="teams" onclick="switchTab('teams')">Teams &amp; Channels</button>
      <button id="tab-btn-transcripts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="transcripts" onclick="switchTab('transcripts')">Transcripts</button>
      <button id="tab-btn-files" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="files" onclick="switchTab('files')">Files</button>
      <button id="tab-btn-drafts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="drafts" onclick="switchTab('drafts')">Drafts</button>
      <button id="tab-btn-connect" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="connect" onclick="switchTab('connect')">Connect &amp; Import</button>
      <button id="tab-btn-privacy" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="privacy" onclick="switchTab('privacy')">Privacy &amp; Watch</button>
      <button id="tab-btn-hosting" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="hosting" onclick="switchTab('hosting')">Hosting &amp; LAN QR</button>
    </nav>
    <section id="tabContent" class="content" role="tabpanel" aria-labelledby="tab-btn-overview" tabindex="0"></section>
  </main>

  <div id="rightSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize right rail" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <aside id="rightRail" class="right-rail" aria-label="Composer and ecosystem">
    <div class="card">
      <h3>Dry-Run Safe Composer</h3>
      <div class="form-row">
        <label for="compScope">Scope</label>
        <select id="compScope">
          <option value="chats">1:1 / Group Chat</option>
          <option value="teams">Team Channel Post</option>
        </select>
      </div>
      <div class="form-row">
        <label for="compTarget">Target Chat ID or Team/Channel</label>
        <input id="compTarget" placeholder="e.g. chat_... or team_id/channel_id" />
      </div>
      <div class="form-row">
        <label for="compBody">Message Text</label>
        <textarea id="compBody" placeholder="Draft your Teams message or channel post..."></textarea>
      </div>
      <button type="button" class="primary" style="width:100%" onclick="stageDraftPreview()">Stage Dry-Run Preview</button>
      <div style="font-size:11px;color:var(--muted);margin-top:6px">
        All sends &amp; channel mutations default strictly to <strong>dry-run preview</strong> before live confirmation.
      </div>
    </div>

    <div class="card">
      <h3>Ecosystem Health</h3>
      <div id="ecoBox" style="font-size:12px;color:var(--muted);line-height:1.6">Checking Roshi ecosystem…</div>
    </div>

    <div class="card">
      <h3>Recent Audit Trail</h3>
      <div id="auditMini" style="font-size:11.5px;color:var(--muted)">No events yet.</div>
    </div>
  </aside>
</div>

<div id="mokugyoLoader" class="mokugyo-overlay" role="status" aria-live="polite" aria-hidden="true">
  <div class="mokugyo-card">
    <div class="mokugyo-stage">
      <div class="mokugyo-ripple"></div>
      <img class="mokugyo-body" src="/assets/mokugyo.png" alt="" aria-hidden="true" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="" aria-hidden="true" />
    </div>
    <div id="mokugyoText" style="color:var(--gold-bright);font-weight:600">Working…</div>
  </div>
</div>

<div id="installModal" class="modal-bg" role="dialog" aria-modal="true" aria-labelledby="installModalTitle" hidden>
  <div class="modal">
    <h3 id="installModalTitle" style="margin-top:0;color:var(--gold-bright)">Install Roshi's Teams Studio as a Local Desktop App</h3>
    <p style="color:var(--muted);line-height:1.5">
      Run Roshi's Teams Studio in its own dedicated chromeless window directly on <strong>https://{CANONICAL_HOSTNAME}/</strong>.
    </p>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
      <button type="button" onclick="dismissInstallModal()">Not now</button>
      <button type="button" class="primary" onclick="triggerPwaInstall()">Install Local App</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
const SCOPES = {scopes_json};
let state = {{
  activeScope: 'all',
  activeTab: 'overview',
  selectedBrowser: 'chrome',
  status: null,
  deferredInstallPrompt: null,
}};

function showLoader(msg) {{
  document.getElementById('mokugyoText').textContent = msg || 'Working…';
  const l = document.getElementById('mokugyoLoader');
  l.classList.add('show');
  l.setAttribute('aria-hidden', 'false');
}}
function hideLoader() {{
  const l = document.getElementById('mokugyoLoader');
  l.classList.remove('show');
  l.setAttribute('aria-hidden', 'true');
}}
function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastT);
  window._toastT = setTimeout(() => el.style.display = 'none', 3600);
}}
async function api(path, opts) {{
  const res = await fetch(path, Object.assign({{ headers: {{ 'Content-Type': 'application/json' }} }}, opts || {{}}));
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}}
function esc(s) {{
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function initLayoutControls() {{
  const lw = localStorage.getItem('roshi_teams_left_w');
  const rw = localStorage.getItem('roshi_teams_right_w');
  if (lw) document.documentElement.style.setProperty('--left-w', lw + 'px');
  if (rw) document.documentElement.style.setProperty('--right-w', rw + 'px');
  if (localStorage.getItem('roshi_teams_left_col') === '1') document.getElementById('leftRail').classList.add('collapsed');
  if (localStorage.getItem('roshi_teams_right_col') === '1') document.getElementById('rightRail').classList.add('collapsed');

  function bindSplitter(id, side, defW) {{
    const sp = document.getElementById(id);
    sp.addEventListener('dblclick', () => {{
      document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', defW + 'px');
      localStorage.setItem('roshi_teams_' + side + '_w', String(defW));
    }});
    sp.addEventListener('mousedown', (e) => {{
      e.preventDefault();
      sp.classList.add('active');
      const onMove = (ev) => {{
        const w = side === 'left' ? Math.max(190, Math.min(420, ev.clientX)) : Math.max(240, Math.min(560, window.innerWidth - ev.clientX));
        document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', w + 'px');
        localStorage.setItem('roshi_teams_' + side + '_w', String(w));
      }};
      const onUp = () => {{
        sp.classList.remove('active');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      }};
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    }});
  }}
  bindSplitter('leftSplitter', 'left', 260);
  bindSplitter('rightSplitter', 'right', 350);

  document.addEventListener('keydown', (e) => {{
    if (e.key === 'Escape') {{
      const modal = document.getElementById('installModal');
      if (modal && modal.classList.contains('show')) {{
        dismissInstallModal();
        return;
      }}
    }}
    const tag = (e.target && e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable)) return;
    if (e.key === 't' || e.key === 'T') toggleTheater();
    if (e.key === 'f' || e.key === 'F') toggleFullscreen();
  }});
}}
function toggleRail(side) {{
  const el = document.getElementById(side === 'left' ? 'leftRail' : 'rightRail');
  el.classList.toggle('collapsed');
  const collapsed = el.classList.contains('collapsed');
  localStorage.setItem('roshi_teams_' + side + '_col', collapsed ? '1' : '0');
  const btn = document.getElementById(side === 'left' ? 'toggleLeftBtn' : 'toggleRightBtn');
  if (btn) btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
}}
function toggleTheater() {{ document.body.classList.toggle('theater'); }}
function toggleFullscreen() {{
  if (!document.fullscreenElement) {{
    document.body.classList.add('theater');
    document.documentElement.requestFullscreen().catch(() => {{}});
  }} else {{
    document.exitFullscreen().catch(() => {{}});
  }}
}}
document.addEventListener('fullscreenchange', () => {{
  if (!document.fullscreenElement) document.body.classList.remove('theater');
}});

function isCanonicalOrigin() {{
  return window.location.protocol === 'https:' && window.location.hostname.toLowerCase() === '{CANONICAL_HOSTNAME}';
}}
window.addEventListener('beforeinstallprompt', (e) => {{
  if (!isCanonicalOrigin()) return;
  e.preventDefault();
  state.deferredInstallPrompt = e;
  document.getElementById('installAppBtn').style.display = 'inline-flex';
}});
function openInstallModal() {{
  if (!isCanonicalOrigin()) return;
  const m = document.getElementById('installModal');
  m.hidden = false;
  m.classList.add('show');
}}
async function dismissInstallModal() {{
  const m = document.getElementById('installModal');
  m.classList.remove('show');
  m.hidden = true;
  await api('/api/v1/app/dismiss-install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
}}
async function triggerPwaInstall() {{
  if (state.deferredInstallPrompt) {{
    state.deferredInstallPrompt.prompt();
    await state.deferredInstallPrompt.userChoice;
  }}
  await api('/api/v1/app/install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
  const m = document.getElementById('installModal');
  m.classList.remove('show');
  m.hidden = true;
  document.getElementById('installAppBtn').style.display = 'none';
  toast('Roshi Teams Studio registered as local desktop app.');
}}

function renderScopeRail() {{
  const el = document.getElementById('scopeList');
  const counts = state.status?.vault?.counts || {{}};
  const mapCounts = {{
    teams: (counts.teams || 0) + (counts.channels || 0),
    chats: counts.chats || 0,
    meetings: counts.transcripts || 0,
    files: counts.files || 0,
  }};
  let html = `<button class="scope-btn ${{state.activeScope==='all'?'active':''}}" onclick="selectScope('all')">
    <span><span class="dot" style="background:var(--gold)"></span>All Teams Data</span>
    <span class="badge gold">${{(counts.messages||0)+(counts.transcripts||0)}}</span>
  </button>`;
  for (const [k, info] of Object.entries(SCOPES)) {{
    html += `<button class="scope-btn ${{state.activeScope===k?'active':''}}" onclick="selectScope('${{k}}')">
      <span><span class="dot" style="background:${{info.accent}}"></span>${{esc(info.label)}}</span>
      <span class="badge">${{mapCounts[k]||0}}</span>
    </button>`;
  }}
  el.innerHTML = html;
}}

function selectScope(s) {{
  state.activeScope = s;
  if (s === 'teams') switchTab('teams');
  else if (s === 'chats') switchTab('chats');
  else if (s === 'meetings') switchTab('transcripts');
  else if (s === 'files') switchTab('files');
  else renderTab();
  renderScopeRail();
}}
function switchTab(t, moveFocus) {{
  state.activeTab = t;
  document.querySelectorAll('#studioTabs [role="tab"]').forEach(b => {{
    const on = b.dataset.tab === t;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    b.setAttribute('tabindex', on ? '0' : '-1');
    if (on) {{
      const panel = document.getElementById('tabContent');
      if (panel && b.id) panel.setAttribute('aria-labelledby', b.id);
      if (moveFocus) b.focus();
    }}
  }});
  renderTab();
}}
function initStudioTabsKeyboard() {{
  const bar = document.getElementById('studioTabs');
  if (!bar) return;
  bar.addEventListener('keydown', (e) => {{
    const tabs = Array.from(bar.querySelectorAll('[role="tab"]'));
    const cur = tabs.indexOf(document.activeElement);
    if (cur === -1) return;
    const isRtl = document.documentElement.dir === 'rtl';
    let next = -1;
    if (e.key === 'ArrowRight') next = isRtl ? (cur - 1 + tabs.length) % tabs.length : (cur + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = isRtl ? (cur + 1) % tabs.length : (cur - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next !== -1) {{
      e.preventDefault();
      switchTab(tabs[next].dataset.tab, true);
    }}
  }});
}}

async function refreshStatus() {{
  state.status = await api('/api/v1/status');
  const h = state.status.hosting || {{}};
  const badge = document.getElementById('hostingBadge');
  badge.textContent = h.mode === 'intranet' ? 'INTRANET (LAN)' : 'LOCAL ONLY';
  badge.className = 'pill ' + (h.mode === 'intranet' ? 'lan' : 'local');

  renderScopeRail();
  const eco = state.status.ecosystem || {{}};
  const tb = state.status.browser?.twin_bridge || {{}};
  document.getElementById('ecoBox').innerHTML = `
    <div>Server Manager: <strong style="color:${{eco.server_manager_online?'var(--green)':'var(--muted)'}}">${{eco.server_manager_online?'Online':'Offline'}}</strong></div>
    <div>TWiN's Bridge: <strong style="color:${{tb.connected?'var(--green)':'var(--gold)'}}">${{tb.connected?'Connected':'Standby'}}</strong></div>
    <div>Model Manager: <strong>${{eco.model_manager_online?'Online':'Offline'}}</strong></div>
    <div>Agent Board: <strong>${{eco.agent_board_online?'Online':'Offline'}}</strong></div>
    <div>Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></div>
  `;

  const accs = await api('/api/v1/accounts');
  document.getElementById('accountMiniList').innerHTML = (accs.accounts || []).length
    ? accs.accounts.map(a => `<div style="margin-bottom:5px"><strong>${{esc(a.display_name || a.account_id)}}</strong><br/><span style="font-size:11px">${{esc(a.connection_mode)}} · ${{esc(a.status)}}</span></div>`).join('')
    : 'No accounts connected yet. Open <b>Connect &amp; Import</b>.';

  const aud = await api('/api/v1/audit?limit=6');
  document.getElementById('auditMini').innerHTML = (aud.entries || []).length
    ? aud.entries.map(e => `<div style="margin-bottom:6px;border-bottom:1px solid var(--border-soft);padding-bottom:4px">
        <span class="badge ${{e.dry_run?'gold':'green'}}">${{e.dry_run?'DRY-RUN':esc(e.status)}}</span>
        <span>${{esc(e.action)}}</span><br/><span>${{esc(e.summary)}}</span>
      </div>`).join('')
    : 'No audit entries yet.';

  if (isCanonicalOrigin() && state.status.app_install && !state.status.app_install.installed) {{
    document.getElementById('installAppBtn').style.display = 'inline-flex';
  }}
}}

async function renderTab() {{
  const box = document.getElementById('tabContent');
  if (state.activeTab === 'overview') {{
    const c = state.status?.vault?.counts || {{}};
    box.innerHTML = `
      <div class="card">
        <h3>Microsoft Teams Local FTS5 Vault <span class="badge gold">v{__version__}</span></h3>
        <div class="stats-grid">
          <div class="stat"><div class="num">${{c.accounts||0}}</div><div class="lbl">Accounts</div></div>
          <div class="stat"><div class="num">${{c.teams||0}}</div><div class="lbl">Teams</div></div>
          <div class="stat"><div class="num">${{c.channels||0}}</div><div class="lbl">Channels</div></div>
          <div class="stat"><div class="num">${{c.chats||0}}</div><div class="lbl">1:1 &amp; Group Chats</div></div>
          <div class="stat"><div class="num">${{c.messages||0}}</div><div class="lbl">Messages</div></div>
          <div class="stat"><div class="num">${{c.transcripts||0}}</div><div class="lbl">Transcripts</div></div>
          <div class="stat"><div class="num">${{c.files||0}}</div><div class="lbl">Shared Files</div></div>
          <div class="stat"><div class="num">${{c.drafts||0}}</div><div class="lbl">Staged Drafts</div></div>
        </div>
      </div>
      <div class="card">
        <h3>Hybrid Teams Architecture</h3>
        <p style="color:var(--muted);margin:0;line-height:1.6">
          Unifies <strong>Microsoft Teams Web (TWiN's Bridge MV3)</strong>, <strong>Microsoft Graph API</strong> (DPAPI-encrypted tokens),
          and an <strong>Offline Teams/M365 &amp; WebVTT Transcript Importer</strong> into one local SHA-256 SQLite FTS5 vault.
        </p>
      </div>`;
  }} else if (state.activeTab === 'chats') {{
    const data = await api('/api/v1/chats');
    const items = data.chats || [];
    box.innerHTML = `<div class="card"><h3>1:1 &amp; Group Chats</h3>
      ${{items.length ? items.map(c => `<div class="item-row" onclick="loadMessages('chat_id','${{esc(c.chat_id)}}')" style="cursor:pointer">
        <div class="meta-line"><span class="badge">${{esc(c.chat_type)}}</span><span>${{esc(c.last_message_at)}}</span></div>
        <div style="font-weight:600">${{esc(c.topic || c.chat_id)}}</div>
        <div style="color:var(--muted);margin-top:3px">${{esc(c.last_snippet)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No vaulted chats yet.</p>'}}
      <div id="threadMessages"></div>
    </div>`;
  }} else if (state.activeTab === 'teams') {{
    const [tData, cData] = await Promise.all([api('/api/v1/teams'), api('/api/v1/channels')]);
    const teams = tData.teams || [];
    const channels = cData.channels || [];
    box.innerHTML = `<div class="card"><h3>Teams (${{teams.length}}) &amp; Channels (${{channels.length}})</h3>
      ${{channels.length ? channels.map(ch => `<div class="item-row" onclick="loadMessages('channel_id','${{esc(ch.channel_id)}}')" style="cursor:pointer">
        <div class="meta-line"><span class="badge indigo">${{esc(ch.team_name || ch.team_id)}}</span><span class="badge">${{esc(ch.membership_type)}}</span><span>${{esc(ch.last_activity_at)}}</span></div>
        <div style="font-weight:600"># ${{esc(ch.display_name)}}</div>
        <div style="color:var(--muted);margin-top:3px">${{esc(ch.description)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No teams or channels synced yet.</p>'}}
      <div id="threadMessages"></div>
    </div>`;
  }} else if (state.activeTab === 'transcripts') {{
    const data = await api('/api/v1/transcripts');
    const items = data.transcripts || [];
    box.innerHTML = `<div class="card"><h3>Meeting Transcripts &amp; Captions</h3>
      ${{items.length ? items.map(t => `<div class="item-row">
        <div class="meta-line"><span class="badge gold">Transcript</span><span>${{esc(t.meeting_date)}}</span><span>Organizer: ${{esc(t.organizer || 'Unknown')}}</span><span>SHA-256: ${{esc((t.sha256||'').slice(0,12))}}</span></div>
        <div style="font-weight:600;margin-bottom:4px">${{esc(t.title)}}</div>
        <div style="white-space:pre-wrap;color:var(--muted);max-height:180px;overflow-y:auto">${{esc(t.full_text)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No meeting transcripts yet. Sync via Graph API or import a .vtt / .srt transcript.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'files') {{
    const data = await api('/api/v1/files');
    const items = data.files || [];
    box.innerHTML = `<div class="card"><h3>Shared Teams &amp; Chat Files</h3>
      ${{items.length ? items.map(f => `<div class="item-row">
        <div class="meta-line"><span class="badge green">${{esc(f.mime_type || 'file')}}</span><span>${{f.size_bytes}} bytes</span><span>${{esc(f.modified_at)}}</span></div>
        <div style="font-weight:600">${{esc(f.name)}}</div>
        <div class="meta-line" style="margin-top:4px"><span>By: ${{esc(f.uploaded_by)}}</span><span>SHA-256: ${{esc((f.sha256||'').slice(0,12))}}</span></div>
      </div>`).join('') : '<p style="color:var(--muted)">No shared files indexed yet.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'drafts') {{
    const data = await api('/api/v1/drafts');
    const items = data.drafts || [];
    box.innerHTML = `<div class="card"><h3>Staged Dry-Run Drafts</h3>
      ${{items.length ? items.map(d => `<div class="item-row">
        <div class="meta-line"><span class="badge gold">${{esc(d.scope)}}</span><span class="badge">${{esc(d.kind)}}</span><span>Target: ${{esc(d.target_label || d.target_id)}}</span></div>
        <div style="white-space:pre-wrap">${{esc(d.body)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No staged drafts. Use the Dry-Run Safe Composer on the right rail.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'connect') {{
    const browsers = state.status?.browser?.installed_browsers || [{{ id: 'chrome', name: 'Google Chrome' }}];
    box.innerHTML = `
      <div class="card">
        <h3>1. Live Teams Web Session (TWiN's Bridge MV3 First)</h3>
        <div class="browser-grid">
          ${{browsers.map(b => `<button type="button" class="browser-card ${{state.selectedBrowser===b.id?'selected':''}}" aria-pressed="${{state.selectedBrowser===b.id?'true':'false'}}" onclick="pickBrowser('${{esc(b.id)}}')">
            <strong>${{esc(b.name)}}</strong>
            <span style="font-size:11px;color:var(--green)">${{state.selectedBrowser===b.id?'✓ Active':'Click to select'}}</span>
          </button>`).join('')}}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="cyan-btn" onclick="connectTeamsWeb(false)">Connect Work/School Teams</button>
          <button type="button" class="cyan-btn" onclick="connectTeamsWeb(true)">Connect Personal Teams (teams.live.com)</button>
        </div>
      </div>
      <div class="card">
        <h3>2. Official Microsoft Graph API Credentials</h3>
        <div class="form-row"><label for="tokAcc">Account Label / ID</label><input id="tokAcc" placeholder="e.g. teams:work" /></div>
        <div class="form-row"><label for="tokTenant">Tenant ID</label><input id="tokTenant" placeholder="common or your tenant UUID" value="common" /></div>
        <div class="form-row"><label for="tokVal">Access Token (Stored DPAPI-Encrypted Locally)</label><input id="tokVal" type="password" placeholder="Paste Microsoft Graph Bearer token" /></div>
        <button type="button" class="primary" onclick="saveApiToken()">Encrypt &amp; Save Graph Token</button>
      </div>
      <div class="card">
        <h3>3. Offline Teams / M365 Export &amp; WebVTT Transcript Importer</h3>
        <div class="form-row"><label for="impPath">Local Path to Teams Export ZIP, Folder, JSON, or .vtt/.srt Transcript</label><input id="impPath" placeholder="e.g. ~/Downloads/teams-export.zip" /></div>
        <button type="button" class="primary" onclick="runImport()">Import Into Local FTS5 Vault</button>
      </div>`;
  }} else if (state.activeTab === 'privacy') {{
    const pol = await api('/api/v1/policy');
    const wr = await api('/api/v1/watch-rules');
    box.innerHTML = `
      <div class="card">
        <h3>Privacy Policy &amp; Safety Guardrails <span class="badge ${{pol.locked?'gold':'green'}}">${{pol.locked?'CLI-LOCKED':'Editable'}}</span></h3>
        <div style="color:var(--muted);margin-bottom:8px">Read-Only Mode: <strong>${{pol.read_only_mode?'ENABLED':'OFF (Dry-Run Gated)'}}</strong> · Require Confirmation: <strong>${{pol.require_dry_run_confirmation?'YES':'NO'}}</strong></div>
        <button onclick="toggleReadOnly(${{!pol.read_only_mode}})">${{pol.read_only_mode?'Disable Read-Only Mode':'Enable Strict Read-Only Mode'}}</button>
      </div>
      <div class="card">
        <h3>Watch Rules</h3>
        <div style="display:flex;gap:6px;margin-bottom:10px">
          <input id="wrName" placeholder="Rule name" /><input id="wrKw" placeholder="Keyword to watch" />
          <button class="primary" onclick="addWatchRule()">Add</button>
        </div>
        ${{(wr.rules||[]).map(r => `<div class="item-row"><strong>${{esc(r.name)}}</strong> · ${{esc(r.scope)}} · keyword: <code>${{esc(r.keyword)}}</code> · hits: ${{r.hits_count}}</div>`).join('') || '<p style="color:var(--muted)">No watch rules yet.</p>'}}
      </div>`;
  }} else if (state.activeTab === 'hosting') {{
    const h = state.status?.hosting || {{}};
    let shareHtml = '';
    if (h.mode === 'intranet') {{
      const sh = await api('/api/v1/hosting/share').catch(() => null);
      if (sh && sh.qr_svg) {{
        shareHtml = `<div style="margin-top:12px;display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:8px;border-radius:10px;width:170px">${{sh.qr_svg}}</div>
          <div style="font-size:12px;color:var(--muted)">Scan on phone/tablet on the same Wi-Fi.<br/>mDNS URL: <code>${{esc(sh.mdns_share_url || sh.share_url || '')}}</code></div>
        </div>`;
      }}
    }}
    box.innerHTML = `<div class="card">
      <h3>Local-Only &amp; Opt-In Intranet (LAN) Hosting</h3>
      <p style="color:var(--muted)">Current Mode: <strong>${{esc(h.mode)}}</strong> · Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></p>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="primary" onclick="toggleIntranet(${{h.mode!=='intranet'}})">${{h.mode==='intranet'?'Switch to Local-Only':'Enable Intranet (LAN) + QR'}}</button>
        <button onclick="rotateLanToken()">Rotate Bearer Token</button>
      </div>
      ${{shareHtml}}
    </div>`;
  }}
}}

function pickBrowser(id) {{
  state.selectedBrowser = id;
  document.querySelectorAll('.browser-card').forEach(c => c.classList.remove('selected'));
  event.currentTarget.classList.add('selected');
  api('/api/v1/browser/prefer', {{ method: 'POST', body: JSON.stringify({{ browser_id: id }}) }}).catch(() => {{}});
}}
async function connectTeamsWeb(personal) {{
  showLoader('Connecting Microsoft Teams via TWiN&#39;s Bridge…');
  try {{
    const r = await api('/api/v1/accounts/connect-browser', {{ method: 'POST', body: JSON.stringify({{ personal_teams: personal, browser_id: state.selectedBrowser }}) }});
    toast(r.status === 'connected' ? 'Connected Microsoft Teams!' : (r.message || r.error || r.status));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function syncTeamsWeb() {{
  showLoader('Syncing Teams Web…');
  try {{
    const r = await api('/api/v1/sync', {{ method: 'POST', body: JSON.stringify({{ mode: 'browser' }}) }});
    toast('Sync complete: ' + JSON.stringify(r.synced || r.status));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function loadMessages(key, val) {{
  const res = await api('/api/v1/messages?' + encodeURIComponent(key) + '=' + encodeURIComponent(val));
  document.getElementById('threadMessages').innerHTML = '<h4 style="color:var(--gold-bright)">Messages</h4>' +
    (res.messages || []).map(m => `<div class="item-row"><strong>${{esc(m.sender_name)}}</strong> <span style="color:var(--muted);font-size:11px">${{esc(m.sent_at)}}</span><div>${{esc(m.body)}}</div></div>`).join('');
}}
async function runSearch() {{
  const q = document.getElementById('globalSearch').value.trim();
  if (!q) return;
  showLoader('Searching Teams FTS5 vault…');
  try {{
    const data = await api('/api/v1/search?q=' + encodeURIComponent(q));
    const box = document.getElementById('tabContent');
    box.innerHTML = `<div class="card"><h3>Search Results for "${{esc(q)}}" (${{(data.results||[]).length}})</h3>
      ${{(data.results||[]).map(r => `<div class="item-row"><div class="meta-line"><span class="badge">${{esc(r.scope)}}</span><span class="badge gold">${{esc(r.item_type)}}</span><span>${{esc(r.author)}}</span><span>${{esc(r.timestamp)}}</span></div><div>${{esc(r.snippet)}}</div></div>`).join('') || '<p style="color:var(--muted)">No matches found.</p>'}}
    </div>`;
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function stageDraftPreview() {{
  const scope = document.getElementById('compScope').value;
  const target = document.getElementById('compTarget').value.trim();
  const body = document.getElementById('compBody').value.trim();
  if (!body) return toast('Enter text first.');
  const r = await api('/api/v1/drafts', {{ method: 'POST', body: JSON.stringify({{ scope, target_label: target, body, kind: scope==='teams'?'channel_post':'chat_message' }}) }});
  toast('Staged dry-run draft ' + r.draft.draft_id);
  document.getElementById('compBody').value = '';
  await refreshStatus(); renderTab();
}}
async function saveApiToken() {{
  const account_id = document.getElementById('tokAcc').value.trim() || 'teams:graph';
  const tenant_id = document.getElementById('tokTenant').value.trim() || 'common';
  const access_token = document.getElementById('tokVal').value.trim();
  if (!access_token) return toast('Paste an access token first.');
  await api('/api/v1/accounts/api-token', {{ method: 'POST', body: JSON.stringify({{ account_id, tenant_id, access_token }}) }});
  document.getElementById('tokVal').value = '';
  toast('Graph token encrypted and stored safely.');
  await refreshStatus();
}}
async function runImport() {{
  const path = document.getElementById('impPath').value.trim();
  if (!path) return toast('Enter a local file or folder path.');
  showLoader('Importing Teams export into FTS5 vault…');
  try {{
    const r = await api('/api/v1/import', {{ method: 'POST', body: JSON.stringify({{ source_path: path }}) }});
    toast('Imported: ' + JSON.stringify(r.totals));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function exportBundle() {{
  showLoader('Generating SHA-256 verified archive bundle…');
  try {{
    const r = await api('/api/v1/export', {{ method: 'POST', body: JSON.stringify({{ scope: state.activeScope==='all'?null:state.activeScope }}) }});
    toast('Exported bundle (' + r.manifest_sha256.slice(0,12) + ')');
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function toggleReadOnly(val) {{
  try {{
    await api('/api/v1/policy', {{ method: 'POST', body: JSON.stringify({{ read_only_mode: val }}) }});
    toast('Policy updated.');
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }}
}}
async function addWatchRule() {{
  const name = document.getElementById('wrName').value.trim();
  const keyword = document.getElementById('wrKw').value.trim();
  if (!name) return toast('Enter rule name.');
  await api('/api/v1/watch-rules', {{ method: 'POST', body: JSON.stringify({{ name, keyword, scope: state.activeScope }}) }});
  toast('Watch rule added.');
  renderTab();
}}
async function toggleIntranet(enable) {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: enable?'enable_intranet':'disable_intranet' }}) }});
  toast(enable ? 'Intranet (LAN) mode enabled.' : 'Switched back to Local-Only.');
  await refreshStatus(); renderTab();
}}
async function rotateLanToken() {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: 'rotate_token' }}) }});
  toast('Rotated Bearer token (previous LAN sessions revoked).');
  await refreshStatus(); renderTab();
}}

function initStudioLocale() {{
  const SUPPORTED = ['en','es','fr','de','ja','ko','zh','ar','pt','hi'];
  function normLoc(t) {{
    if (!t) return '';
    const r = String(t).trim().replace(/_/g, '-');
    try {{
      if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {{
        const l = new Intl.Locale(r).language.toLowerCase();
        if (SUPPORTED.indexOf(l) !== -1) return l;
      }}
    }} catch (_) {{}}
    const b = r.split('-')[0].toLowerCase();
    return SUPPORTED.indexOf(b) !== -1 ? b : '';
  }}
  function detectLoc() {{
    try {{ const q = normLoc(new URLSearchParams(window.location.search || '').get('lang')); if (q) return q; }} catch (_) {{}}
    try {{ const s = normLoc(localStorage.getItem('roshi_locale')); if (s) return s; }} catch (_) {{}}
    const ls = [].concat(Array.isArray(navigator.languages) ? navigator.languages : [], navigator.language ? [navigator.language] : []);
    for (let i = 0; i < ls.length; i++) {{ const h = normLoc(ls[i]); if (h) return h; }}
    return 'en';
  }}
  function applyLoc(code, announce) {{
    const loc = normLoc(code) || 'en';
    document.documentElement.lang = loc;
    document.documentElement.dir = loc === 'ar' ? 'rtl' : 'ltr';
    const sel = document.getElementById('studioLangSelect');
    if (sel) sel.value = loc;
    if (announce) {{
      const live = document.getElementById('studioLiveStatus');
      if (live) live.textContent = 'Language: ' + loc;
    }}
  }}
  applyLoc(detectLoc(), false);
  const sel = document.getElementById('studioLangSelect');
  if (sel) {{
    sel.addEventListener('change', () => {{
      applyLoc(sel.value, true);
      try {{ localStorage.setItem('roshi_locale', sel.value); }} catch (_) {{}}
    }});
  }}
}}

if ('serviceWorker' in navigator && isCanonicalOrigin()) {{
  navigator.serviceWorker.register('/sw.js').catch(() => {{}});
}}
initStudioLocale();
initStudioTabsKeyboard();
initLayoutControls();
refreshStatus().then(renderTab);
</script>
</body>
</html>
"""


def create_dashboard_handler(
    *,
    vault: TeamsVault,
    state_dir: Path | None = None,
    port: int = DEFAULT_PORT,
) -> type[BaseHTTPRequestHandler]:
    cfg_dir = state_dir or get_default_config_dir()
    graph = TeamsGraphClient(vault=vault, config_dir=cfg_dir)
    browser = TeamsBrowserController(vault=vault, config_dir=cfg_dir)

    class TeamsDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _client_ip(self) -> str:
            return str((self.client_address or ("127.0.0.1", 0))[0])

        def _is_loopback(self) -> bool:
            return is_loopback_request(self._client_ip(), self.headers)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, data: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def _check_auth(self) -> bool:
            ok, reason = authorize_request(self._client_ip(), self.headers, cfg_dir)
            if not ok:
                self._send_json(403 if "local_only" in reason else 401, {"error": reason})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                    },
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(
                    200,
                    json.dumps(build_web_manifest()).encode("utf-8"),
                    "application/manifest+json; charset=utf-8",
                )
                return

            if path == "/sw.js":
                self._send_bytes(200, SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                name = Path(path[len("/assets/") :]).name
                fp = (ASSETS_DIR / name).resolve()
                if fp.is_file() and fp.parent == ASSETS_DIR.resolve():
                    ctype, _ = mimetypes.guess_type(str(fp))
                    self._send_bytes(200, fp.read_bytes(), ctype or "application/octet-stream")
                else:
                    self._send_json(404, {"error": "Asset not found"})
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(200, _render_dashboard_html().encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/v1/status":
                self._send_json(
                    200,
                    {
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "scopes": list(SUPPORTED_SCOPES),
                        "vault": vault.get_stats(),
                        "hosting": get_hosting_status(cfg_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                        "browser": get_browser_diagnostics(config_dir=cfg_dir),
                        "app_install": get_app_install_status(cfg_dir),
                    },
                )
                return

            if path == "/api/v1/accounts":
                self._send_json(200, {"accounts": vault.list_accounts()})
                return

            if path == "/api/v1/teams":
                self._send_json(200, {"teams": vault.list_teams(limit=100)})
                return

            if path == "/api/v1/channels":
                tid = (qs.get("team_id") or [""])[0] or None
                self._send_json(200, {"channels": vault.list_channels(team_id=tid, limit=200)})
                return

            if path == "/api/v1/chats":
                ct = (qs.get("chat_type") or [""])[0] or None
                self._send_json(200, {"chats": vault.list_chats(chat_type=ct, limit=100)})
                return

            if path == "/api/v1/messages":
                chat_id = (qs.get("chat_id") or [""])[0] or None
                channel_id = (qs.get("channel_id") or [""])[0] or None
                try:
                    self._send_json(200, {"messages": vault.get_messages(chat_id=chat_id, channel_id=channel_id, limit=200)})
                except PolicyViolationError as exc:
                    self._send_json(403, {"error": str(exc)})
                return

            if path == "/api/v1/transcripts":
                chat_id = (qs.get("chat_id") or [""])[0] or None
                self._send_json(200, {"transcripts": vault.list_transcripts(chat_id=chat_id, limit=100)})
                return

            if path == "/api/v1/files":
                tid = (qs.get("team_id") or [""])[0] or None
                cid = (qs.get("channel_id") or [""])[0] or None
                self._send_json(200, {"files": vault.list_files(team_id=tid, channel_id=cid, limit=100)})
                return

            if path == "/api/v1/drafts":
                sc = (qs.get("scope") or [""])[0] or None
                self._send_json(200, {"drafts": vault.list_drafts(scope=sc, limit=100)})
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                sc = (qs.get("scope") or [""])[0] or None
                self._send_json(200, {"query": q, "results": vault.search(q, scope=sc, limit=50)})
                return

            if path == "/api/v1/policy":
                self._send_json(200, load_policy(cfg_dir).to_dict())
                return

            if path == "/api/v1/watch-rules":
                self._send_json(200, {"rules": vault.list_watch_rules()})
                return

            if path == "/api/v1/audit":
                lim = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"entries": vault.list_audit_log(limit=lim)})
                return

            if path == "/api/v1/hosting":
                self._send_json(200, get_hosting_status(cfg_dir, port=port))
                return

            if path == "/api/v1/app/status":
                self._send_json(200, get_app_install_status(cfg_dir))
                return

            self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._check_auth():
                return

            if not self._is_loopback():
                self._send_json(403, {"error": "Mutating actions are host-only and blocked from LAN clients."})
                return

            try:
                body = self._read_json()

                if path == "/api/v1/browser/prefer":
                    res = set_preferred_browser(
                        str(body.get("browser_id") or "chrome"),
                        profile_directory=str(body.get("profile_directory") or ""),
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/connect-browser":
                    res = browser.connect_session(
                        personal_teams=bool(body.get("personal_teams", False)),
                        browser_id=body.get("browser_id"),
                        profile_directory=body.get("profile_directory"),
                        account_hint=body.get("account_hint"),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/api-token":
                    res = store_teams_api_credentials(
                        account_id=str(body.get("account_id") or "teams:graph"),
                        access_token=str(body.get("access_token") or ""),
                        refresh_token=str(body.get("refresh_token") or ""),
                        tenant_id=str(body.get("tenant_id") or "common"),
                        client_id=str(body.get("client_id") or ""),
                        client_secret=str(body.get("client_secret") or ""),
                        display_name=str(body.get("display_name") or ""),
                        email=str(body.get("email") or ""),
                        vault=vault,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/sync":
                    mode = str(body.get("mode") or "browser").lower()
                    acc_id = str(body.get("account_id") or "")
                    if mode == "graph_api" and acc_id:
                        res = graph.sync_graph_account(acc_id, limit=int(body.get("limit") or 25))
                    else:
                        res = browser.sync_browser(limit=int(body.get("limit") or 25))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/drafts":
                    draft = vault.save_draft(
                        scope=str(body.get("scope") or "chats"),
                        kind=str(body.get("kind") or "chat_message"),
                        body=str(body.get("body") or ""),
                        account_id=str(body.get("account_id") or ""),
                        target_id=str(body.get("target_id") or ""),
                        target_label=str(body.get("target_label") or ""),
                        subject=str(body.get("subject") or ""),
                    )
                    self._send_json(200, {"status": "saved", "draft": draft})
                    return

                if path == "/api/v1/import":
                    res = import_teams_export(
                        vault,
                        str(body.get("source_path") or ""),
                        account_id=str(body.get("account_id") or ""),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/export":
                    res = vault.export_archive_bundle(scope=body.get("scope"))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/watch-rules":
                    rule = vault.add_watch_rule(
                        name=str(body.get("name") or "Watch Rule"),
                        scope=str(body.get("scope") or "all"),
                        keyword=str(body.get("keyword") or ""),
                        sender_filter=str(body.get("sender_filter") or ""),
                        action=str(body.get("action") or "notify_agent_board"),
                    )
                    self._send_json(200, {"status": "created", "rule": rule})
                    return

                if path == "/api/v1/policy":
                    cur = load_policy(cfg_dir)
                    if "read_only_mode" in body:
                        cur.read_only_mode = bool(body["read_only_mode"])
                    if "require_dry_run_confirmation" in body:
                        cur.require_dry_run_confirmation = bool(body["require_dry_run_confirmation"])
                    if "allowed_scopes" in body and isinstance(body["allowed_scopes"], list):
                        cur.allowed_scopes = [str(x) for x in body["allowed_scopes"]]
                    saved = save_policy(cur, cfg_dir, from_cli=False)
                    self._send_json(200, saved.to_dict())
                    return

                if path == "/api/v1/hosting":
                    act = str(body.get("action") or "status").lower()
                    if act == "enable_intranet":
                        self._send_json(200, enable_intranet(cfg_dir, port=port))
                    elif act == "disable_intranet":
                        self._send_json(200, disable_intranet(cfg_dir, port=port))
                    elif act == "rotate_token":
                        self._send_json(200, rotate_token(cfg_dir, port=port))
                    else:
                        self._send_json(200, get_hosting_status(cfg_dir, port=port))
                    return

                if path == "/api/v1/app/install":
                    self._send_json(200, mark_app_install_state(installed=True, dismissed=False, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/dismiss-install":
                    self._send_json(200, mark_app_install_state(dismissed=True, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/open":
                    self._send_json(200, open_dashboard_window(port=port))
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (PolicyLockedError, PolicyViolationError) as exc:
                self._send_json(403, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    def _get_lan_state(handler: Any) -> dict[str, Any]:
        hcfg = load_hosting_config(cfg_dir)
        actual_p = port
        try:
            actual_p = int(handler.server.server_address[1])
        except Exception:
            pass
        return {
            "intranet_enabled": hcfg.get("mode") == "intranet",
            "require_auth": bool(hcfg.get("require_auth", True)),
            "bearer_token": str(hcfg.get("bearer_token") or ""),
            "port": actual_p,
        }

    return wrap_handler_with_lan_share(
        TeamsDashboardHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def serve_dashboard(
    *,
    port: int = DEFAULT_PORT,
    state_dir: Path | None = None,
    vault_path: Path | None = None,
    blocking: bool = True,
) -> tuple[Any, int]:
    cfg_dir = state_dir or get_default_config_dir()
    vault = TeamsVault(db_path=vault_path, config_dir=cfg_dir)
    hcfg = load_hosting_config(cfg_dir)
    bind_host = "0.0.0.0" if hcfg.get("mode") == "intranet" else "127.0.0.1"
    handler_cls = create_dashboard_handler(vault=vault, state_dir=cfg_dir, port=port)
    httpd, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer, bind_host, int(port), handler_cls
    )
    if port != 0:
        register_with_server_manager(
            port=actual_port,
            expected_exposure="intranet" if hcfg.get("mode") == "intranet" else "local_only",
        )
    if blocking:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
    else:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
    return httpd, actual_port
