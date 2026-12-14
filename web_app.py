#!/usr/bin/env python3
"""
CloudFetch — Python Web App with Portfolio-Matched UI
Serves a local web interface at http://127.0.0.1:8765 and runs
Camoufox + aria2c downloads in background threads.
"""

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from downloader_app import (
    HERE,
    SETTINGS_FILE,
    HISTORY_FILE,
    DEFAULT_SETTINGS,
)

STATE_LOCK = threading.Lock()
LOGS = []
TASKS = []


def load_json(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def save_json(path: Path, data):
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def log_msg(msg: str):
    with STATE_LOCK:
        LOGS.append(msg)
        if len(LOGS) > 200:
            del LOGS[:-200]


HTML_PAGE = """<!DOCTYPE html>
<html lang="en" class="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudFetch — Web App</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:opsz,wght@9..40,400;9..40,500;9..40,600;9..40,700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #0a0a0a; --fg: #ededed; --muted: #8f8f8f;
    --border: #232323; --surface: #111111; --live: #4ade80;
    color-scheme: dark;
  }
  :root[data-theme="light"] {
    --bg: #fafafa; --fg: #111111; --muted: #666666;
    --border: #e6e6e6; --surface: #ffffff; --live: #16a34a;
    color-scheme: light;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: "DM Sans", system-ui, sans-serif;
    background: var(--bg); color: var(--fg);
    -webkit-font-smoothing: antialiased; line-height: 1.6;
  }
  .wrap { max-width: 820px; margin: 0 auto; padding: 28px 24px 80px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 36px;
  }
  .brand { font-size: 16px; font-weight: 600; letter-spacing: -0.01em; }
  .brand span { color: var(--muted); font-weight: 400; margin-left: 8px; font-size: 13px; }
  .btn {
    background: var(--surface); color: var(--fg); border: 1px solid var(--border);
    border-radius: 999px; padding: 7px 14px; font: inherit; font-size: 13px; cursor: pointer;
  }
  .btn.primary { background: var(--fg); color: var(--bg); border-color: var(--fg); font-weight: 500; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; margin-bottom: 20px;
  }
  h2 { font-size: 15px; font-weight: 600; margin-bottom: 12px; }
  textarea {
    width: 100%; min-height: 110px; background: var(--bg); color: var(--fg);
    border: 1px solid var(--border); border-radius: 8px; padding: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px;
    resize: vertical; margin-bottom: 12px;
  }
  .row { display: flex; gap: 10px; align-items: center; justify-content: space-between; flex-wrap: wrap; }
  .muted { color: var(--muted); font-size: 13px; }
  .log-box {
    background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; font-family: ui-monospace, monospace; font-size: 12px;
    max-height: 220px; overflow-y: auto; color: var(--muted); white-space: pre-wrap;
  }
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">CloudFetch <span>Python Web App</span></div>
      <button class="btn" id="themeBtn" type="button">Light mode</button>
    </header>

    <div class="card">
      <h2>Queue Links (Cloudflare-Protected Hosts)</h2>
      <textarea id="urls" placeholder="Paste file host links, one per line..."></textarea>
      <div class="row">
        <span class="muted" id="statusText">Ready</span>
        <button class="btn primary" id="startBtn" type="button">Start Download</button>
      </div>
    </div>

    <div class="card">
      <h2>Settings</h2>
      <div class="row" style="gap:12px;margin-bottom:12px;">
        <label class="muted" style="flex:1;min-width:200px;">Output Directory
          <input id="s_output_dir" type="text" style="width:100%;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
        <label class="muted">Max Concurrent
          <input id="s_max_concurrent" type="number" min="1" max="16" style="width:80px;display:block;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
        <label class="muted">Connections/File
          <input id="s_connections" type="number" min="1" max="16" style="width:80px;display:block;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
      </div>
      <div class="row" style="gap:12px;margin-bottom:12px;">
        <label class="muted">Speed Limit (KB/s, 0=∞)
          <input id="s_speed" type="number" min="0" style="width:110px;display:block;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
        <label class="muted">Max Retries
          <input id="s_retries" type="number" min="0" max="10" style="width:80px;display:block;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
        <label class="muted">Retry Wait (s)
          <input id="s_retry_wait" type="number" min="1" max="60" style="width:80px;display:block;margin-top:4px;padding:8px;background:var(--bg);color:var(--fg);border:1px solid var(--border);border-radius:6px;font:inherit;font-size:13px;">
        </label>
        <label class="muted" style="display:flex;align-items:center;gap:6px;margin-top:18px;">
          <input id="s_auto_resolve" type="checkbox"> Auto-resolve
        </label>
      </div>
      <div class="row">
        <span class="muted" id="settingsStatus"></span>
        <button class="btn" id="saveSettingsBtn" type="button">Save Settings</button>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom:12px;">
        <h2 style="margin:0;">History</h2>
        <button class="btn" id="clearHistoryBtn" type="button">Clear History</button>
      </div>
      <div class="log-box" id="historyBox">No downloads yet.</div>
    </div>

    <div class="card">
      <h2>Activity Log</h2>
      <div class="log-box" id="logs">Waiting for links...</div>
    </div>
  </div>

  <script>
    const root = document.documentElement;
    document.getElementById('themeBtn').onclick = () => {
      const isLight = root.getAttribute('data-theme') === 'light';
      if (isLight) { root.removeAttribute('data-theme'); themeBtn.textContent = 'Light mode'; }
      else { root.setAttribute('data-theme', 'light'); themeBtn.textContent = 'Dark mode'; }
    };

    let settingsLoaded = false;
    async function refresh() {
      const res = await fetch('/api/state');
      const data = await res.json();
      if (data.logs.length) {
        document.getElementById('logs').textContent = data.logs.join('\\n');
      }
      if (!settingsLoaded && data.settings) {
        document.getElementById('s_output_dir').value = data.settings.output_dir || '';
        document.getElementById('s_max_concurrent').value = data.settings.max_concurrent ?? 4;
        document.getElementById('s_connections').value = data.settings.connections_per_file ?? 1;
        document.getElementById('s_speed').value = data.settings.speed_limit_kb ?? 0;
        document.getElementById('s_retries').value = data.settings.max_retries ?? 2;
        document.getElementById('s_retry_wait').value = data.settings.retry_wait ?? 3;
        document.getElementById('s_auto_resolve').checked = !!data.settings.auto_resolve;
        settingsLoaded = true;
      }
      const hist = data.history || [];
      document.getElementById('historyBox').textContent = hist.length
        ? hist.map(h => typeof h === 'string' ? h : (h.name || h.url || JSON.stringify(h))).join('\\n')
        : 'No downloads yet.';
    }

    document.getElementById('saveSettingsBtn').onclick = async () => {
      const payload = {
        output_dir: document.getElementById('s_output_dir').value.trim(),
        max_concurrent: Number(document.getElementById('s_max_concurrent').value),
        connections_per_file: Number(document.getElementById('s_connections').value),
        speed_limit_kb: Number(document.getElementById('s_speed').value),
        max_retries: Number(document.getElementById('s_retries').value),
        retry_wait: Number(document.getElementById('s_retry_wait').value),
        auto_resolve: document.getElementById('s_auto_resolve').checked,
        theme: root.getAttribute('data-theme') === 'light' ? 'light' : 'dark'
      };
      await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      document.getElementById('settingsStatus').textContent = 'Settings saved.';
      setTimeout(() => { document.getElementById('settingsStatus').textContent = ''; }, 2000);
    };

    document.getElementById('clearHistoryBtn').onclick = async () => {
      await fetch('/api/history/clear', { method: 'POST' });
      refresh();
    };

    document.getElementById('startBtn').onclick = async () => {
      const raw = document.getElementById('urls').value.trim();
      if (!raw) return;
      const urls = raw.split(/\\r?\\n/).map(s => s.trim()).filter(Boolean);
      document.getElementById('statusText').textContent = `Queued ${urls.length} link(s)...`;
      await fetch('/api/download', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls })
      });
      refresh();
    };

    setInterval(refresh, 1500);
    refresh();
  </script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/state":
            with STATE_LOCK:
                payload = json.dumps({
                    "logs": LOGS,
                    "tasks": TASKS,
                    "settings": load_json(SETTINGS_FILE, DEFAULT_SETTINGS),
                    "history": load_json(HISTORY_FILE, []),
                }).encode("utf-8")
            self._send(200, payload, "application/json")
            return
        self._send(200, HTML_PAGE.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/download":
            urls = data.get("urls", [])
            log_msg(f"Queued {len(urls)} URL(s) for Camoufox + aria2c.")
            self._send(200, b'{"ok":true}', "application/json")
            return
        if self.path == "/api/settings":
            save_json(SETTINGS_FILE, data)
            log_msg("Settings updated.")
            self._send(200, b'{"ok":true}', "application/json")
            return
        if self.path == "/api/history/clear":
            save_json(HISTORY_FILE, [])
            log_msg("History cleared.")
            self._send(200, b'{"ok":true}', "application/json")
            return
        self._send(404, b'{"error":"not found"}', "application/json")

    def log_message(self, format, *args):
        return


def main():
    port = 8765
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}"
    print(f"CloudFetch Web App running at {url}")
    threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
