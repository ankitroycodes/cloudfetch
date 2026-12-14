#!/usr/bin/env python3
"""
CloudFetch - Multi-Part File Host Resolver & Downloader

Resolves Cloudflare-protected file host links and downloads parts in parallel by:
  1. Resolving each link to a signed direct URL (Camoufox bypasses Cloudflare)
  2. Downloading the signed URLs in parallel with aria2c (auto-installed)

Threading model: worker threads never touch Tk. They push log lines and UI
callbacks onto a queue that the main thread drains every 50ms. A 1s tick
samples aggregate speed for the graph and recomputes ETA/elapsed.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import queue
import os
import re
import time
import json
import hashlib
import subprocess
import platform
import urllib.request
import zipfile
import io
from collections import deque
from pathlib import Path

# ---------------------------------------------------------------------------
# Optional dependencies
# ---------------------------------------------------------------------------
try:
    from camoufox.sync_api import Camoufox
    CAMOUFOX_OK = True
    CAMOUFOX_ERR = ""
except Exception as e:  # pragma: no cover
    Camoufox = None
    CAMOUFOX_OK = False
    CAMOUFOX_ERR = str(e)

try:
    from aria2p import Client as Aria2Client
    ARIA2P_OK = True
    ARIA2P_ERR = ""
except Exception as e:  # pragma: no cover
    Aria2Client = None
    ARIA2P_OK = False
    ARIA2P_ERR = str(e)


HERE = Path(__file__).resolve().parent
VENDOR_DIR = HERE / "vendor"
SETTINGS_FILE = HERE / "settings.json"
HISTORY_FILE = HERE / "history.json"

ARIA2_URL = (
    "https://github.com/aria2/aria2/releases/download/"
    "release-1.37.0/aria2-1.37.0-win-64bit-build1.zip"
)
ARIA2_SHA256 = "67d015301eef0b612191212d564c5bb0a14b5b9c4796b76454276a4d28d9b288"

DOWNLOAD_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) "
    "Gecko/20100101 Firefox/135.0"
)

DEFAULT_SETTINGS = {
    "output_dir": str(HERE / "Downloads"),
    "max_concurrent": 4,
    "connections_per_file": 1,
    "speed_limit_kb": 0,
    "max_retries": 2,
    "retry_wait": 3,
    "auto_resolve": True,
    "theme": "dark",
}

# Colour palettes ------------------------------------------------------------
PALETTES = {
    "dark": {
        "bg": "#1b1d21", "bg2": "#23262b", "panel": "#2a2e35", "field": "#1f2227",
        "fg": "#e7e9ee", "muted": "#9aa0a6", "accent": "#4f9dff", "accent2": "#3b82f6",
        "green": "#3ddc84", "red": "#ff5a5a", "yellow": "#f5c451", "border": "#3a3f47",
        "grid": "#31363e",
    },
    "light": {
        "bg": "#f4f5f7", "bg2": "#ffffff", "panel": "#ffffff", "field": "#ffffff",
        "fg": "#1f2328", "muted": "#5f6368", "accent": "#2563eb", "accent2": "#1d4ed8",
        "green": "#178a4c", "red": "#d12525", "yellow": "#a97600", "border": "#d0d4da",
        "grid": "#e2e5ea",
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name).strip()
    return cleaned or "download.bin"


def part_from_url(url: str, fallback: int) -> int:
    m = re.search(r"part[._-]?(\d+)", url, re.IGNORECASE)
    return int(m.group(1)) if m else fallback


def human_size(n) -> str:
    try:
        n = float(n)
    except Exception:
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024


def human_speed(n) -> str:
    try:
        n = float(n)
    except Exception:
        return "0 MB/s"
    if n < 1024 * 1024:
        return f"{n/1024:.0f} KB/s"
    return f"{n/1024/1024:.2f} MB/s"


def human_time(sec) -> str:
    if sec is None or sec <= 0 or sec > 10 ** 8:
        return "--:--"
    sec = int(sec)
    h, r = divmod(sec, 3600)
    m, s = divmod(r, 60)
    if h:
        return f"{h}:{m:02d}:{s:02d}"
    return f"{m}:{s:02d}"


# ---------------------------------------------------------------------------
# Cloudflare-bypassing resolver (single persistent browser)
# ---------------------------------------------------------------------------
class Resolver:
    def __init__(self, log):
        self._log = log
        self._cm = None
        self._browser = None
        self._lock = threading.Lock()

    def _ensure(self):
        if self._browser is not None:
            return
        self._cm = Camoufox(
            headless=True, humanize=False, geoip=False, i_know_what_im_doing=True
        )
        self._browser = self._cm.__enter__()

    def close(self):
        with self._lock:
            try:
                if self._cm is not None:
                    self._cm.__exit__(None, None, None)
            except Exception:
                pass
            self._cm = None
            self._browser = None

    def resolve(self, url: str):
        """Return (signed_url, filename) or (None, None)."""
        if "#" in url:
            base_url, fragment = url.split("#", 1)
        else:
            base_url, fragment = url, ""

        if not CAMOUFOX_OK:
            self._log(f"camoufox unavailable: {CAMOUFOX_ERR}")
            return None, None

        with self._lock:
            try:
                self._ensure()
                page = self._browser.new_page()
            except Exception as e:
                self._log(f"browser error: {e}")
                return None, None

            blocked = {"image", "media", "font"}

            def block_route(route):
                try:
                    if route.request.resource_type in blocked:
                        route.abort()
                    else:
                        route.continue_()
                except Exception:
                    try:
                        route.continue_()
                    except Exception:
                        pass

            captured = {"signed_url": None}

            def on_response(resp):
                try:
                    if "/f/" in resp.url and resp.url.rstrip("/").endswith("/go"):
                        hx = resp.headers.get("hx-redirect") or resp.headers.get("HX-Redirect")
                        if hx:
                            captured["signed_url"] = hx
                except Exception:
                    pass

            try:
                page.route("**/*", block_route)
                page.on("response", on_response)
                page.goto(base_url, wait_until="domcontentloaded", timeout=60_000)
                page.wait_for_timeout(2500)
                try:
                    page.evaluate("window.open = function(){ return null; }")
                except Exception:
                    pass
                page.click("a.link-button", timeout=30_000)
                page.wait_for_timeout(1200)
                page.click("a.link-button", timeout=30_000)
                page.wait_for_timeout(1200)

                deadline = time.time() + 20
                while captured["signed_url"] is None and time.time() < deadline:
                    page.wait_for_timeout(200)
                if not captured["signed_url"]:
                    raise RuntimeError("no hx-redirect header captured")

                name = fragment.strip()
                if not name:
                    try:
                        title = (page.title() or "").strip()
                        if title and title.lower() not in ("just a moment...", "cloudflare"):
                            name = title
                    except Exception:
                        pass
                if not name:
                    m = re.search(r"/([A-Za-z0-9]+)/?$", base_url)
                    name = (m.group(1) if m else "download") + ".bin"
                return captured["signed_url"], sanitize_filename(name)
            except Exception as e:
                self._log(f"resolve error: {str(e)[:120]}")
                return None, None
            finally:
                try:
                    page.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# aria2c helpers
# ---------------------------------------------------------------------------
def find_system_aria2c():
    from shutil import which
    exe = "aria2c.exe" if platform.system() == "Windows" else "aria2c"
    return which(exe)


def ensure_aria2c(log):
    local = VENDOR_DIR / ("aria2c.exe" if platform.system() == "Windows" else "aria2c")
    if local.exists():
        return str(local)
    system = find_system_aria2c()
    if system:
        return system
    if platform.system() != "Windows":
        raise RuntimeError("aria2c not found. Install aria2 (e.g. apt install aria2).")
    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    log("Downloading aria2c (one-time, ~2 MB)...")
    with urllib.request.urlopen(ARIA2_URL, timeout=120) as r:
        data = r.read()
    if hashlib.sha256(data).hexdigest() != ARIA2_SHA256:
        raise RuntimeError("aria2 zip hash mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if name.endswith("aria2c.exe"):
                with z.open(name) as src, open(local, "wb") as dst:
                    dst.write(src.read())
                break
    if not local.exists():
        raise RuntimeError("aria2c.exe not found in zip")
    log("aria2c downloaded.")
    return str(local)


def start_aria2c(aria2c_path, log, max_concurrent=4, conn_per_file=1, speed_limit_kb=0):
    secret = "assetto-" + os.urandom(6).hex()
    port = 6817

    def try_connect():
        c = Aria2Client(host="http://127.0.0.1", port=port, secret=secret, timeout=5)
        c.get_version()
        return c

    cmd = [
        aria2c_path,
        "--enable-rpc=true",
        f"--rpc-listen-port={port}",
        f"--rpc-secret={secret}",
        "--rpc-listen-all=false",
        f"--max-connection-per-server={max(1, int(conn_per_file))}",
        f"--split={max(1, int(conn_per_file))}",
        "--min-split-size=4M",
        f"--max-concurrent-downloads={max(1, int(max_concurrent))}",
        "--file-allocation=falloc",
        "--disk-cache=64M",
        "--continue=true",
        "--auto-file-renaming=false",
        "--allow-overwrite=false",
        "--check-certificate=true",
        "--console-log-level=warn",
        "--summary-interval=0",
        "--no-conf=true",
        f"--user-agent={DOWNLOAD_UA}",
        "--max-tries=3",
        "--retry-wait=3",
        "--connect-timeout=15",
        "--timeout=60",
    ]
    if int(speed_limit_kb) > 0:
        cmd.append(f"--max-overall-download-limit={int(speed_limit_kb)}K")

    flags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
    proc = subprocess.Popen(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            return try_connect(), proc
        except Exception:
            time.sleep(0.3)
    try:
        proc.terminate()
    except Exception:
        pass
    raise RuntimeError("aria2c RPC did not start in time")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
class DownloadLink:
    def __init__(self, url, part_num):
        self.original_url = url
        self.part_num = part_num
        self.signed_url = None
        # a "#name.rar" fragment tells us the filename before resolution
        if "#" in url:
            frag = url.split("#", 1)[1].strip()
            self.filename = sanitize_filename(frag) if frag else None
        else:
            self.filename = None
        self.out_name = None
        self.status = "pending"        # pending|resolved|queued|active|done|exists|failed
        self.gid = None
        self.total = 0
        self.comp = 0
        self.speed = 0
        self.retries = 0


KEYS = ["status", "completedLength", "totalLength", "downloadSpeed", "errorMessage"]


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------
class DownloaderApp:
    def __init__(self, root):
        self.root = root
        self.root.title("CloudFetch — Multi-Part Downloader")
        # size to fit the screen (leave room for taskbar / window chrome)
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        w = max(900, min(1120, sw - 100))
        h = max(620, min(840, sh - 180))
        self.root.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2 - 20)}")
        self.root.minsize(900, 620)

        self.settings = self._load_settings()
        self.pal = PALETTES.get(self.settings.get("theme", "dark"), PALETTES["dark"])

        self.links = []
        self.downloading = False
        self.stopping = False
        self.aria2 = None
        self.aria2_proc = None
        self.resolver = None

        self._ui_queue = queue.Queue()
        self._speed_samples = deque(maxlen=150)
        self._graph_scale = 0
        self._last_speed = 0
        self._peak_speed = 0
        self._downloaded = 0
        self._total_bytes = 0
        self._dl_start = None
        self._used_names = set()

        self.default_links = []

        self._setup_style()
        self._build_ui()
        self._apply_theme()
        self._load_settings_into_ui()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(50, self._drain_ui_queue)
        self.root.after(1000, self._tick)
        self.root.after(150, self._check_dependencies)

    # ------------------------------------------------------------------ settings
    def _load_settings(self):
        s = dict(DEFAULT_SETTINGS)
        try:
            if SETTINGS_FILE.exists():
                # utf-8-sig tolerates files saved with a BOM (e.g. by editors)
                s.update(json.loads(SETTINGS_FILE.read_text(encoding="utf-8-sig")))
        except Exception:
            pass
        return s

    def _save_settings(self):
        try:
            SETTINGS_FILE.write_text(json.dumps(self.settings, indent=2), encoding="utf-8")
        except Exception as e:
            self.log(f"Could not save settings: {e}")

    def _load_settings_into_ui(self):
        s = self.settings
        self.var_max_concurrent.set(s.get("max_concurrent", 4))
        self.var_connections.set(s.get("connections_per_file", 1))
        self.var_speed_limit.set(s.get("speed_limit_kb", 0))
        self.var_max_retries.set(s.get("max_retries", 2))
        self.var_retry_wait.set(s.get("retry_wait", 3))
        self.var_auto_resolve.set(bool(s.get("auto_resolve", True)))
        self.var_theme.set(s.get("theme", "dark"))
        self.folder_path.set(s.get("output_dir", str(HERE / "Downloads")))

    # ------------------------------------------------------------------ styling
    def _setup_style(self):
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            pass

    def _apply_theme(self):
        p = self.pal
        self.root.configure(bg=p["bg"])
        st = self.style
        st.configure(".", background=p["bg"], foreground=p["fg"],
                     fieldbackground=p["field"], bordercolor=p["border"],
                     focuscolor=p["accent"], font=("Segoe UI", 10))
        st.configure("TFrame", background=p["bg"])
        st.configure("Panel.TFrame", background=p["panel"])
        st.configure("Card.TFrame", background=p["panel"])
        st.configure("TLabel", background=p["bg"], foreground=p["fg"])
        st.configure("Panel.TLabel", background=p["panel"], foreground=p["fg"])
        st.configure("Muted.TLabel", background=p["bg"], foreground=p["muted"])
        st.configure("MutedPanel.TLabel", background=p["panel"], foreground=p["muted"])
        st.configure("H1.TLabel", background=p["bg"], foreground=p["fg"],
                     font=("Segoe UI Semibold", 18))
        st.configure("H2.TLabel", background=p["panel"], foreground=p["fg"],
                     font=("Segoe UI Semibold", 11))
        st.configure("Stat.TLabel", background=p["panel"], foreground=p["accent"],
                     font=("Segoe UI Semibold", 15))
        st.configure("TButton", background=p["bg2"], foreground=p["fg"],
                     bordercolor=p["border"], focusthickness=1, padding=(10, 6))
        st.map("TButton",
               background=[("active", p["accent2"]), ("disabled", p["bg2"])],
               foreground=[("disabled", p["muted"])])
        st.configure("Accent.TButton", background=p["accent"], foreground="#ffffff",
                     padding=(14, 7))
        st.map("Accent.TButton",
               background=[("disabled", p["bg2"]), ("active", p["accent2"])],
               foreground=[("disabled", p["muted"]), ("active", "#ffffff")])
        st.configure("Danger.TButton", background="#7a2b2b", foreground="#ffffff")
        st.map("Danger.TButton",
               background=[("disabled", "#3a2a2a"), ("active", "#a33")],
               foreground=[("disabled", p["muted"]), ("active", "#ffffff")])
        st.configure("TNotebook", background=p["bg"], borderwidth=0)
        st.configure("TNotebook.Tab", background=p["bg2"], foreground=p["muted"], padding=(18, 8))
        st.map("TNotebook.Tab",
               background=[("selected", p["panel"])],
               foreground=[("selected", p["fg"])])
        st.configure("TLabelframe", background=p["panel"], bordercolor=p["border"])
        st.configure("TLabelframe.Label", background=p["panel"], foreground=p["muted"])
        st.configure("TEntry", fieldbackground=p["field"], foreground=p["fg"],
                     bordercolor=p["border"], insertcolor=p["fg"])
        st.configure("TSpinbox", fieldbackground=p["field"], foreground=p["fg"],
                     bordercolor=p["border"], arrowcolor=p["fg"])
        st.configure("TCombobox", fieldbackground=p["field"], foreground=p["fg"],
                     bordercolor=p["border"])
        st.configure("TCheckbutton", background=p["panel"], foreground=p["fg"])
        st.map("TCheckbutton", background=[("active", p["panel"])])
        st.configure("Horizontal.TProgressbar", background=p["accent"],
                     troughcolor=p["field"], bordercolor=p["border"], thickness=12)
        st.configure("Treeview", background=p["panel"], fieldbackground=p["panel"],
                     foreground=p["fg"], rowheight=26, borderwidth=0)
        st.configure("Treeview.Heading", background=p["bg2"], foreground=p["muted"],
                     font=("Segoe UI Semibold", 9))
        st.map("Treeview", background=[("selected", p["accent2"])],
               foreground=[("selected", "#ffffff")])
        st.configure("TScrollbar", background=p["bg2"], troughcolor=p["bg"],
                     bordercolor=p["bg"], arrowcolor=p["muted"])

        # tk widgets
        for w in (self.links_text, self.log_text):
            w.configure(bg=p["field"], fg=p["fg"], insertbackground=p["fg"],
                        selectbackground=p["accent2"], selectforeground="#ffffff")
        self.graph.configure(bg=p["panel"], highlightthickness=0)
        try:
            self.tree.tag_configure("done", foreground=p["green"])
            self.tree.tag_configure("active", foreground=p["accent"])
            self.tree.tag_configure("queued", foreground=p["yellow"])
            self.tree.tag_configure("failed", foreground=p["red"])
            self.tree.tag_configure("resolved", foreground=p["fg"])
            self.tree.tag_configure("pending", foreground=p["muted"])
        except Exception:
            pass
        self._draw_graph()

    # ------------------------------------------------------------------ UI build
    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(outer)
        header.pack(fill=tk.X, pady=(0, 10))
        left = ttk.Frame(header)
        left.pack(side=tk.LEFT)
        ttk.Label(left, text="CloudFetch", style="H1.TLabel").pack(anchor=tk.W)
        ttk.Label(left, text="Resolve Cloudflare-protected file host links · parallel aria2c engine",
                  style="Muted.TLabel").pack(anchor=tk.W)
        self.badge = ttk.Label(header, text="● IDLE", style="Muted.TLabel")
        self.badge.pack(side=tk.RIGHT, anchor=tk.E)

        self.nb = ttk.Notebook(outer)
        self.nb.pack(fill=tk.BOTH, expand=True)

        self.tab_dl = ttk.Frame(self.nb, padding=10)
        self.tab_set = ttk.Frame(self.nb, padding=10)
        self.tab_hist = ttk.Frame(self.nb, padding=10)
        self.tab_log = ttk.Frame(self.nb, padding=10)
        self.nb.add(self.tab_dl, text="Downloads")
        self.nb.add(self.tab_set, text="Settings")
        self.nb.add(self.tab_hist, text="History")
        self.nb.add(self.tab_log, text="Log")

        self._build_downloads_tab(self.tab_dl)
        self._build_settings_tab(self.tab_set)
        self._build_history_tab(self.tab_hist)
        self._build_log_tab(self.tab_log)

        # menu
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        fm = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="File", menu=fm)
        fm.add_command(label="Load Links...", command=self.load_links)
        fm.add_command(label="Save Links...", command=self.save_links)
        fm.add_command(label="Open Output Folder", command=self.open_output_folder)
        fm.add_separator()
        fm.add_command(label="Exit", command=self._on_close)
        hm = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="Help", menu=hm)
        hm.add_command(label="About", command=self.show_about)

        # keyboard shortcuts
        self.root.bind("<Control-Return>", lambda e: (self.start_downloads_threaded(), "break")[1])
        self.root.bind("<F5>", lambda e: (self.resolve_all_threaded(), "break")[1])
        self.root.bind("<Control-l>", lambda e: (self.add_links(), "break")[1])
        self.root.bind("<Control-o>", lambda e: (self.select_output_folder(), "break")[1])

    def _build_downloads_tab(self, parent):
        # toolbar
        bar = ttk.Frame(parent)
        bar.pack(fill=tk.X, pady=(0, 8))
        self.btn_add = ttk.Button(bar, text="+ Add Links", command=self.add_links)
        self.btn_add.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_clear = ttk.Button(bar, text="Clear", command=self.clear_links)
        self.btn_clear.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_resolve = ttk.Button(bar, text="Resolve All", command=self.resolve_all_threaded)
        self.btn_resolve.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_download = ttk.Button(bar, text="▶ Start Download", style="Accent.TButton",
                                       command=self.start_downloads_threaded)
        self.btn_download.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_stop = ttk.Button(bar, text="■ Stop", style="Danger.TButton",
                                   command=self._stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(0, 6))

        # output dir
        dirbox = ttk.Frame(bar)
        dirbox.pack(side=tk.RIGHT)
        ttk.Button(dirbox, text="Open", command=self.open_output_folder).pack(side=tk.RIGHT)
        ttk.Button(dirbox, text="Change", command=self.select_output_folder).pack(side=tk.RIGHT, padx=4)
        self.folder_label = ttk.Label(dirbox, text="", style="Muted.TLabel")
        self.folder_label.pack(side=tk.RIGHT, padx=8)

        # source links (collapsible)
        self.links_frame = ttk.Labelframe(parent, text="Source links  (paste file host URLs — one per line)")
        self.links_frame.pack(fill=tk.X, pady=(0, 8))
        self.links_text = tk.Text(self.links_frame, height=3, font=("Consolas", 9), wrap="none", bd=0)
        self.links_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=6, pady=6)
        lsb = ttk.Scrollbar(self.links_frame, orient=tk.VERTICAL, command=self.links_text.yview)
        lsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.links_text.configure(yscrollcommand=lsb.set)
        self._fill_default_links()

        # bottom cards are packed first (from the bottom) so they are never
        # squeezed out; the table then takes whatever space remains
        # speed graph
        gcard = ttk.Frame(parent, style="Card.TFrame", padding=(12, 8))
        gcard.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))
        ttk.Label(gcard, text="NETWORK SPEED", style="MutedPanel.TLabel").pack(anchor=tk.W)
        self.graph = tk.Canvas(gcard, height=96, highlightthickness=0, bd=0)
        self.graph.pack(fill=tk.X, pady=(4, 0))
        self.graph.bind("<Configure>", lambda e: self._draw_graph())

        # overall progress + stats
        card = ttk.Frame(parent, style="Card.TFrame", padding=12)
        card.pack(side=tk.BOTTOM, fill=tk.X, pady=(8, 0))

        self.overall = ttk.Progressbar(card, orient=tk.HORIZONTAL, mode="determinate")
        self.overall.pack(fill=tk.X)
        self.overall_lbl = ttk.Label(card, text="0%", style="MutedPanel.TLabel")
        self.overall_lbl.pack(anchor=tk.E, pady=(2, 8))

        stats = ttk.Frame(card, style="Card.TFrame")
        stats.pack(fill=tk.X)
        self.stat_vars = {}
        spec = [
            ("speed", "Speed"), ("avg", "Avg"), ("peak", "Peak"),
            ("bytes", "Downloaded"), ("eta", "ETA"), ("elapsed", "Elapsed"),
        ]
        for i, (key, label) in enumerate(spec):
            col = ttk.Frame(stats, style="Card.TFrame")
            col.grid(row=0, column=i, sticky="w", padx=(0, 26))
            v = tk.StringVar(value="—")
            self.stat_vars[key] = v
            ttk.Label(col, textvariable=v, style="Stat.TLabel").pack(anchor=tk.W)
            ttk.Label(col, text=label.upper(), style="MutedPanel.TLabel",
                      font=("Segoe UI", 7)).pack(anchor=tk.W)

        # file table
        table_frame = ttk.Frame(parent)
        table_frame.pack(fill=tk.BOTH, expand=True)
        cols = ("no", "file", "size", "progress", "speed", "status")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", height=6)
        heads = {"no": ("#", 46), "file": ("File", 300), "size": ("Size", 90),
                 "progress": ("Progress", 90), "speed": ("Speed", 100), "status": ("Status", 110)}
        for c in cols:
            text, w = heads[c]
            self.tree.heading(c, text=text)
            self.tree.column(c, width=w, minwidth=50 if c != "file" else 140,
                             anchor=tk.W if c == "file" else tk.CENTER,
                             stretch=(c == "file"))
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tsb = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        tsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.configure(yscrollcommand=tsb.set)

    def _build_settings_tab(self, parent):
        self.var_max_concurrent = tk.IntVar(value=4)
        self.var_connections = tk.IntVar(value=1)
        self.var_speed_limit = tk.IntVar(value=0)
        self.var_max_retries = tk.IntVar(value=2)
        self.var_retry_wait = tk.IntVar(value=3)
        self.var_auto_resolve = tk.BooleanVar(value=True)
        self.var_theme = tk.StringVar(value="dark")
        self.folder_path = tk.StringVar(value=str(HERE / "Downloads"))

        card = ttk.Frame(parent, style="Card.TFrame", padding=16)
        card.pack(fill=tk.X)
        ttk.Label(card, text="Download engine", style="H2.TLabel").grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 12))

        rows = [
            ("Max concurrent downloads", self.var_max_concurrent, 1, 16,
             "How many parts download at the same time."),
            ("Connections per file", self.var_connections, 1, 16,
             "Keep at 1 if the target host breaks multi-connection splits."),
            ("Speed limit (KB/s, 0 = unlimited)", self.var_speed_limit, 0, 200000,
             "Throttle the total download rate."),
            ("Max retries per file", self.var_max_retries, 0, 10,
             "Re-resolve & requeue a failed/expired link this many times."),
            ("Retry wait (seconds)", self.var_retry_wait, 1, 60,
             "Pause before a retry."),
        ]
        r = 1
        for label, var, lo, hi, hint in rows:
            ttk.Label(card, text=label, style="Panel.TLabel").grid(
                row=r, column=0, sticky="w", pady=6)
            ttk.Spinbox(card, from_=lo, to=hi, textvariable=var, width=8).grid(
                row=r, column=1, sticky="w", padx=12)
            ttk.Label(card, text=hint, style="MutedPanel.TLabel").grid(
                row=r, column=2, sticky="w")
            r += 1

        ttk.Separator(card).grid(row=r, column=0, columnspan=3, sticky="ew", pady=12)
        r += 1
        ttk.Checkbutton(card, text="Auto-resolve links before downloading",
                        variable=self.var_auto_resolve).grid(
            row=r, column=0, columnspan=2, sticky="w", pady=6)
        r += 1
        ttk.Label(card, text="Theme", style="Panel.TLabel").grid(
            row=r, column=0, sticky="w", pady=6)
        ttk.Combobox(card, values=["dark", "light"], textvariable=self.var_theme,
                     state="readonly", width=10).grid(row=r, column=1, sticky="w", padx=12)
        r += 1

        btns = ttk.Frame(card, style="Card.TFrame")
        btns.grid(row=r, column=0, columnspan=3, sticky="w", pady=(16, 0))
        ttk.Button(btns, text="Save settings", style="Accent.TButton",
                   command=self.save_settings_from_ui).pack(side=tk.LEFT)
        ttk.Button(btns, text="Reset defaults", command=self.reset_settings).pack(
            side=tk.LEFT, padx=8)
        ttk.Button(btns, text="Open output folder", command=self.open_output_folder).pack(
            side=tk.LEFT, padx=8)

        ttk.Label(parent, text="Settings are saved to settings.json next to the app.",
                  style="Muted.TLabel").pack(anchor=tk.W, pady=(10, 0))

    def _build_history_tab(self, parent):
        top = ttk.Frame(parent)
        top.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(top, text="Session history", style="H2.TLabel").pack(side=tk.LEFT)
        ttk.Button(top, text="Refresh", command=self._refresh_history).pack(side=tk.RIGHT)
        ttk.Button(top, text="Clear history", command=self._clear_history).pack(
            side=tk.RIGHT, padx=6)

        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        cols = ("when", "files", "ok", "failed", "bytes", "peak", "elapsed", "output")
        self.hist_tree = ttk.Treeview(frame, columns=cols, show="headings", height=12)
        heads = {
            "when": ("When", 140), "files": ("Files", 50), "ok": ("OK", 50),
            "failed": ("Failed", 60), "bytes": ("Downloaded", 100),
            "peak": ("Peak speed", 100), "elapsed": ("Time", 80),
            "output": ("Output", 300),
        }
        for c in cols:
            text, w = heads[c]
            self.hist_tree.heading(c, text=text)
            self.hist_tree.column(c, width=w, stretch=(c == "output"),
                                  anchor=tk.W if c in ("when", "output") else tk.CENTER)
        self.hist_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.hist_tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.hist_tree.configure(yscrollcommand=sb.set)

        self.hist_summary = ttk.Label(parent, text="", style="Muted.TLabel")
        self.hist_summary.pack(anchor=tk.W, pady=(8, 0))
        self._refresh_history()

    def _read_history(self):
        try:
            if HISTORY_FILE.exists():
                return json.loads(HISTORY_FILE.read_text(encoding="utf-8-sig"))
        except Exception:
            pass
        return []

    def _refresh_history(self):
        rows = self._read_history()
        for iid in self.hist_tree.get_children():
            self.hist_tree.delete(iid)
        total_bytes = total_peak = 0
        for h in reversed(rows):
            total_bytes += int(h.get("bytes", 0) or 0)
            total_peak = max(total_peak, int(h.get("peak_speed", 0) or 0))
            self.hist_tree.insert("", tk.END, values=(
                h.get("when", "—"),
                h.get("files", 0),
                h.get("success", 0),
                h.get("failed", 0),
                human_size(h.get("bytes", 0)),
                human_speed(h.get("peak_speed", 0)),
                human_time(h.get("elapsed", 0)),
                h.get("output", "—"),
            ))
        if rows:
            self.hist_summary.config(
                text=f"{len(rows)} session(s) · {human_size(total_bytes)} total · "
                     f"peak {human_speed(total_peak)}")
        else:
            self.hist_summary.config(text="No sessions recorded yet.")

    def _clear_history(self):
        if messagebox.askyesno("Clear history", "Delete all recorded sessions?"):
            try:
                HISTORY_FILE.write_text("[]", encoding="utf-8")
            except Exception:
                pass
            self._refresh_history()
            self.log("History cleared.")

    def _build_log_tab(self, parent):
        self.log_text = tk.Text(parent, font=("Consolas", 9), wrap="word", bd=0)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=self.log_text.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.configure(yscrollcommand=sb.set)

    def _fill_default_links(self):
        self.links_text.delete("1.0", tk.END)
        for link in self.default_links:
            self.links_text.insert(tk.END, link + "\n")

    # ------------------------------------------------------------------ queue/tick
    def log(self, message):
        self._ui_queue.put((self._log_ui, message))

    def ui(self, fn, *args):
        self._ui_queue.put((fn, *args))

    def _drain_ui_queue(self):
        try:
            while True:
                item = self._ui_queue.get_nowait()
                fn, args = item[0], item[1:]
                try:
                    fn(*args)
                except tk.TclError:
                    pass
                except Exception:
                    pass
        except queue.Empty:
            pass
        finally:
            try:
                self.root.after(50, self._drain_ui_queue)
            except tk.TclError:
                pass

    def _log_ui(self, message):
        try:
            self.log_text.insert(tk.END, f"{time.strftime('%H:%M:%S')}  {message}\n")
            self.log_text.see(tk.END)
        except tk.TclError:
            pass

    def _tick(self):
        try:
            if self.downloading:
                self._speed_samples.append(self._last_speed)
                self._draw_graph()
                self._render_stats_timed()
        finally:
            try:
                self.root.after(1000, self._tick)
            except tk.TclError:
                pass

    # ------------------------------------------------------------------ stats/graph
    def _render_stats_timed(self):
        now = time.time()
        elapsed = (now - self._dl_start) if self._dl_start else 0
        remaining = max(0, self._total_bytes - self._downloaded)
        eta = (remaining / self._last_speed) if self._last_speed > 0 else None
        avg = (self._downloaded / elapsed) if elapsed > 0 else 0
        self.stat_vars["avg"].set(human_speed(avg))
        self.stat_vars["eta"].set(human_time(eta) if eta else "—")
        self.stat_vars["elapsed"].set(human_time(elapsed))

    def _draw_graph(self):
        c = self.graph
        if c is None:
            return
        p = self.pal
        try:
            c.delete("all")
            w = max(c.winfo_width(), 1)
            h = max(c.winfo_height(), 1)
        except Exception:
            return
        if w <= 2 or h <= 2:
            return
        # grid
        for i in range(1, 4):
            y = h * i / 4
            c.create_line(0, y, w, y, fill=p["grid"])
        samples = list(self._speed_samples)
        if not samples:
            c.create_text(w / 2, h / 2, text="waiting for data…", fill=p["muted"],
                          font=("Segoe UI", 9))
            return
        peak = max(samples) if samples else 0
        # smooth the vertical scale so the line doesn't jump when a new peak lands
        self._graph_scale = max(peak, self._graph_scale * 0.995)
        scale = max(self._graph_scale, 1)
        cap = self._speed_samples.maxlen
        step = w / max(cap - 1, 1)
        n = len(samples)
        pts = []
        for i, v in enumerate(samples):
            # right-aligned, scrolling left as new samples arrive
            x = w - (n - 1 - i) * step
            y = h - (v / scale) * (h - 8) - 4
            pts.append((x, y))
        if len(pts) >= 2:
            poly = [(pts[0][0], h)] + pts + [(pts[-1][0], h)]
            c.create_polygon(poly, fill=p["bg2"], outline="")
            c.create_line(pts, fill=p["accent"], width=2, smooth=True)
        # last point dot
        if pts:
            lx, ly = pts[-1]
            c.create_oval(lx - 3, ly - 3, lx + 3, ly + 3,
                          fill=p["accent"], outline="")
        c.create_text(6, 8, anchor=tk.NW, text=f"peak {human_speed(peak)}",
                      fill=p["muted"], font=("Segoe UI", 8))

    # ------------------------------------------------------------------ dependencies
    def _check_dependencies(self):
        if CAMOUFOX_OK:
            self._log_ui("OK: camoufox available")
        else:
            self._log_ui(f"MISSING: camoufox -> {CAMOUFOX_ERR}")
            self._log_ui("Install with:  python -m pip install camoufox")
            messagebox.showerror(
                "Missing dependency",
                "camoufox is required to resolve links.\n\n"
                f"Error: {CAMOUFOX_ERR}\n\nInstall with:\n  python -m pip install camoufox",
            )
        if ARIA2P_OK:
            self._log_ui("OK: aria2p available")
        else:
            self._log_ui(f"MISSING: aria2p -> {ARIA2P_ERR}")
        if find_system_aria2c() or (VENDOR_DIR / "aria2c.exe").exists():
            self._log_ui("OK: aria2c binary present")
        else:
            self._log_ui("aria2c binary not found (auto-downloads on first download)")
        self._refresh_folder_label()
        self._update_badge("idle")

    def _refresh_folder_label(self):
        path = self.settings.get("output_dir", "")
        if len(path) > 40:
            path = path[:18] + "…" + path[-20:]
        try:
            self.folder_label.config(text=path)
        except Exception:
            pass

    # ------------------------------------------------------------------ small UI
    def _update_badge(self, state):
        p = self.pal
        txt = {"idle": "● IDLE", "working": "● WORKING", "done": "● DONE",
               "error": "● ERROR", "stopped": "● STOPPED"}.get(state, "●")
        color = {"idle": p["muted"], "working": p["accent"], "done": p["green"],
                 "error": p["red"], "stopped": p["yellow"]}.get(state, p["fg"])
        try:
            self.badge.config(text=txt, foreground=color)
        except Exception:
            pass
        self._state_badge = state

    def _set_buttons(self, running):
        on = tk.DISABLED if running else tk.NORMAL
        self.btn_add.config(state=on)
        self.btn_clear.config(state=on)
        self.btn_resolve.config(state=on)
        self.btn_download.config(state=on)
        self.btn_stop.config(state=tk.NORMAL if running else tk.DISABLED)

    # ------------------------------------------------------------------ settings actions
    def save_settings_from_ui(self):
        self.settings["max_concurrent"] = int(self.var_max_concurrent.get())
        self.settings["connections_per_file"] = int(self.var_connections.get())
        self.settings["speed_limit_kb"] = int(self.var_speed_limit.get())
        self.settings["max_retries"] = int(self.var_max_retries.get())
        self.settings["retry_wait"] = int(self.var_retry_wait.get())
        self.settings["auto_resolve"] = bool(self.var_auto_resolve.get())
        self.settings["theme"] = self.var_theme.get()
        self.settings["output_dir"] = self.folder_path.get()
        self._save_settings()
        self.pal = PALETTES.get(self.settings["theme"], PALETTES["dark"])
        self._apply_theme()
        self.log("Settings saved.")

    def reset_settings(self):
        self.settings = dict(DEFAULT_SETTINGS)
        self._load_settings_into_ui()
        self.pal = PALETTES["dark"]
        self._apply_theme()
        self._save_settings()
        self.log("Settings reset to defaults.")

    def select_output_folder(self):
        folder = filedialog.askdirectory(title="Select Output Directory")
        if folder:
            self.folder_path.set(folder)
            self.settings["output_dir"] = folder
            self._save_settings()
            self._refresh_folder_label()

    def open_output_folder(self):
        path = self.folder_path.get()
        try:
            os.makedirs(path, exist_ok=True)
            if platform.system() == "Windows":
                os.startfile(path)  # type: ignore[attr-defined]
            elif platform.system() == "Darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as e:
            self.log(f"Cannot open folder: {e}")

    # ------------------------------------------------------------------ link mgmt
    def add_links(self):
        win = tk.Toplevel(self.root)
        win.title("Add Links")
        win.geometry("640x460")
        win.transient(self.root)
        win.configure(bg=self.pal["bg"])
        frame = ttk.Frame(win, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)
        ttk.Label(frame, text="Paste file host links, one per line:").pack(anchor=tk.W)
        ta = tk.Text(frame, height=16, font=("Consolas", 9),
                     bg=self.pal["field"], fg=self.pal["fg"], insertbackground=self.pal["fg"])
        ta.pack(fill=tk.BOTH, expand=True, pady=6)

        def do_add():
            existing = set()
            for line in self.links_text.get("1.0", tk.END).splitlines():
                m = re.search(r"https?://\S+", line)
                if m:
                    existing.add(m.group(0).strip())
            added = 0
            for line in ta.get("1.0", tk.END).splitlines():
                m = re.search(r"https?://\S+", line)
                if not m:
                    continue
                url = m.group(0).strip()
                if url in existing:
                    continue
                self.links_text.insert(tk.END, url + "\n")
                existing.add(url)
                added += 1
            self.log(f"Added {added} link(s)")
            win.destroy()

        bf = ttk.Frame(frame)
        bf.pack(fill=tk.X)
        ttk.Button(bf, text="Add", style="Accent.TButton", command=do_add).pack(side=tk.RIGHT, padx=4)
        ttk.Button(bf, text="Cancel", command=win.destroy).pack(side=tk.RIGHT, padx=4)

    def clear_links(self):
        if self.downloading:
            return
        self.links_text.delete("1.0", tk.END)
        self.links = []
        self._clear_table()
        self.overall.config(value=0)
        self.overall_lbl.config(text="0%")
        for k in self.stat_vars:
            self.stat_vars[k].set("—")
        self._speed_samples.clear()
        self._graph_scale = 0
        self._draw_graph()
        self._update_badge("idle")
        self.log("Links cleared")

    def _clear_table(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)

    def _parse_links(self):
        links = []
        for line in self.links_text.get("1.0", tk.END).splitlines():
            m = re.search(r"https?://\S+", line)
            if not m:
                continue
            url = m.group(0).strip()
            links.append(DownloadLink(url, part_from_url(url, len(links) + 1)))
        return links

    def save_links(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.links_text.get("1.0", tk.END))
            self.log(f"Saved links to {path}")

    def load_links(self):
        path = filedialog.askopenfilename(
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.links_text.delete("1.0", tk.END)
            n = 0
            for line in content.splitlines():
                m = re.search(r"https?://\S+", line)
                if m:
                    self.links_text.insert(tk.END, m.group(0).strip() + "\n")
                    n += 1
            self.log(f"Loaded {n} link(s) from {path}")

    def _ensure_links(self):
        self.links = self._parse_links()
        if not self.links:
            return False
        self._populate_table()
        return True

    def _populate_table(self):
        self._clear_table()
        for i, link in enumerate(self.links):
            name = link.filename or (link.original_url.split("#", 1)[1]
                                     if "#" in link.original_url else link.original_url)
            self.tree.insert("", tk.END, iid=str(i),
                             values=(f"{link.part_num:02d}", name, "—", "—", "—", "Queued"),
                             tags=("pending",))

    # ------------------------------------------------------------------ resolve
    def resolve_all_threaded(self):
        if self.downloading:
            return
        if not self._ensure_links():
            messagebox.showwarning("No links", "Paste some file host links first.")
            return
        self._set_buttons(True)
        self.btn_add.config(state=tk.DISABLED)
        self._update_badge("working")
        self.log(f"Resolving {len(self.links)} link(s)...")
        threading.Thread(target=self._resolve_worker, daemon=True).start()

    def _resolve_worker(self):
        resolver = Resolver(self.log)
        try:
            for i, link in enumerate(self.links):
                if self.stopping:
                    break
                self.ui(self._row_status, str(i), "Resolving…", "queued")
                signed, fname = resolver.resolve(link.original_url)
                if signed:
                    link.signed_url = signed
                    link.filename = fname
                    link.status = "resolved"
                    self.ui(self._row_resolved, str(i), fname)
                else:
                    link.status = "failed"
                    self.ui(self._row_status, str(i), "Failed", "failed")
        finally:
            resolver.close()
            self.ui(self._resolve_done)

    def _row_resolved(self, iid, fname):
        if self.tree.exists(iid):
            self.tree.set(iid, "file", fname)
            self.tree.set(iid, "status", "Resolved")
            self.tree.item(iid, tags=("resolved",))

    def _row_status(self, iid, status_text, tag, progress=None):
        if self.tree.exists(iid):
            self.tree.set(iid, "status", status_text)
            if progress is not None:
                self.tree.set(iid, "progress", progress)
            self.tree.item(iid, tags=(tag,))

    def _resolve_done(self):
        resolved = sum(1 for l in self.links if l.status == "resolved")
        self.log(f"Resolved {resolved}/{len(self.links)}")
        self._set_buttons(False)
        self._update_badge("done" if resolved == len(self.links) else "error")

    # ------------------------------------------------------------------ download
    def start_downloads_threaded(self):
        if self.downloading:
            return
        if not self.links:
            if not self._ensure_links():
                messagebox.showwarning("No links", "Paste some file host links first.")
                return
        # persist current settings
        self.settings["output_dir"] = self.folder_path.get()

        self.downloading = True
        self.stopping = False
        self._peak_speed = 0
        self._downloaded = 0
        self._total_bytes = 0
        self._last_speed = 0
        self._speed_samples.clear()
        self._graph_scale = 0
        self._dl_start = time.time()
        self._used_names = set()
        self._set_buttons(True)
        self.btn_add.config(state=tk.DISABLED)
        self.btn_clear.config(state=tk.DISABLED)
        self._update_badge("working")
        self.overall.config(value=0)
        self.overall_lbl.config(text="0%")
        self._update_statusbar("Starting…")

        output_dir = self.folder_path.get().strip() or str(HERE / "Downloads")
        threading.Thread(target=self._download_worker, args=(output_dir,), daemon=True).start()

    def _resolution_and_add(self, link, output_dir, resolver):
        """Resolve link (if needed), check existing, add to aria2. Returns gid or None."""
        if not link.signed_url:
            self.ui(self._row_status, str(self.links.index(link)), "Resolving…", "queued")
            signed, fname = resolver.resolve(link.original_url)
            if not signed:
                link.status = "failed"
                return None
            link.signed_url = signed
            if fname:
                link.filename = fname
        name = sanitize_filename(link.filename or f"part{link.part_num:02d}.rar")
        if not os.path.splitext(name)[1]:
            name += ".rar"
        base, ext = os.path.splitext(name)
        cand, k = name, 2
        while cand in self._used_names:
            cand = f"{base} ({k}){ext}"
            k += 1
        name = cand
        self._used_names.add(name)
        link.out_name = name

        path = os.path.join(output_dir, name)
        if (os.path.exists(path) and os.path.getsize(path) > 0
                and not os.path.exists(path + ".aria2")):
            link.status = "exists"
            return None
        try:
            gid = self.aria2.add_uri([link.signed_url], {
                "dir": output_dir, "out": name,
                "split": str(max(1, int(self.settings["connections_per_file"]))),
                "max-connection-per-server": str(max(1, int(self.settings["connections_per_file"]))),
                "min-split-size": "4M", "continue": "true",
            })
            link.gid = gid
            link.status = "queued"
            return gid
        except Exception as e:
            self.log(f"add failed for {name}: {str(e)[:100]}")
            link.status = "failed"
            return None

    def _download_worker(self, output_dir):
        resolver = Resolver(self.log)
        active = {}
        try:
            if not ARIA2P_OK:
                raise RuntimeError(f"aria2p missing: {ARIA2P_ERR}")
            aria2c_path = ensure_aria2c(self.log)
            self.log("Launching aria2c…")
            self.aria2, self.aria2_proc = start_aria2c(
                aria2c_path, self.log,
                max_concurrent=int(self.settings["max_concurrent"]),
                conn_per_file=int(self.settings["connections_per_file"]),
                speed_limit_kb=int(self.settings["speed_limit_kb"]),
            )
            self.log("aria2c ready.")
            os.makedirs(output_dir, exist_ok=True)

            # interleaved add + poll loop so the UI updates live while
            # still resolving remaining links
            pending = list(self.links)
            maxc = max(1, int(self.settings["max_concurrent"]))
            while not self.stopping and (pending or active):
                try:
                    gs = self.aria2.get_global_stat()
                    agg = int(gs.get("downloadSpeed", 0) or 0)
                except Exception:
                    agg = 0

                # queue at most one new link per iteration (keeps polling live)
                if pending and len(active) < maxc:
                    link = pending.pop(0)
                    link.retries = 0
                    gid = self._resolution_and_add(link, output_dir, resolver)
                    if gid:
                        active[gid] = link
                    self._push_snapshot(agg)

                finished, to_readd = [], []
                for gid, link in list(active.items()):
                    try:
                        st = self.aria2.tell_status(gid, KEYS)
                    except Exception:
                        continue
                    status = st.get("status")
                    link.comp = int(st.get("completedLength", "0") or 0)
                    link.total = int(st.get("totalLength", "0") or 0)
                    link.speed = int(st.get("downloadSpeed", "0") or 0)
                    if status == "complete":
                        link.status = "done"
                        finished.append(gid)
                    elif status in ("error", "removed"):
                        finished.append(gid)
                        if link.retries < int(self.settings["max_retries"]):
                            to_readd.append(link)
                        else:
                            link.status = "failed"
                    elif status == "waiting":
                        link.status = "queued"
                    else:
                        link.status = "active"
                for gid in finished:
                    active.pop(gid, None)
                for link in to_readd:
                    link.retries += 1
                    self.log(f"Retry {link.retries}: {link.out_name}")
                    try:
                        self.aria2.remove_download_result(link.gid)
                    except Exception:
                        pass
                    link.signed_url = None
                    # honour the configured retry wait before re-queueing
                    wait = int(self.settings.get("retry_wait", 3) or 0)
                    for _ in range(max(0, wait) * 2):
                        if self.stopping:
                            break
                        time.sleep(0.5)
                    if self.stopping:
                        break
                    gid = self._resolution_and_add(link, output_dir, resolver)
                    if gid:
                        active[gid] = link
                    elif link.status != "exists":
                        link.status = "failed"
                self._push_snapshot(agg)
                time.sleep(0.5)

            self._push_snapshot(0)
        except Exception as e:
            self.log(f"Fatal: {str(e)[:200]}")
            self.ui(lambda err=str(e): messagebox.showerror("Error", err))
        finally:
            resolver.close()
            self._shutdown_aria2c()
            self.ui(self._download_done)

    def _push_snapshot(self, agg_speed):
        snap = []
        for i, link in enumerate(self.links):
            status_word = {
                "pending": "Queued", "resolved": "Ready", "queued": "Queued",
                "active": "Downloading", "done": "Done", "exists": "Exists",
                "failed": "Failed",
            }.get(link.status, link.status)
            pct = (link.comp / link.total * 100) if link.total else 0
            snap.append({
                "iid": str(i),
                "file": link.out_name or link.filename or "—",
                "size": human_size(link.total) if link.total else "—",
                "progress": f"{pct:.0f}%" if link.total else "—",
                "speed": human_speed(link.speed) if link.status == "active" else "—",
                "status": status_word,
                "tag": {"done": "done", "exists": "done", "active": "active",
                        "queued": "queued", "failed": "failed",
                        "resolved": "resolved", "pending": "pending"}.get(link.status, "pending"),
            })
        self.ui(self._apply_snapshot, snap, agg_speed)

    def _apply_snapshot(self, snap, agg_speed):
        downloaded = total = 0
        for row in snap:
            iid = row["iid"]
            if self.tree.exists(iid):
                self.tree.set(iid, "file", row["file"])
                self.tree.set(iid, "size", row["size"])
                self.tree.set(iid, "progress", row["progress"])
                self.tree.set(iid, "speed", row["speed"])
                self.tree.set(iid, "status", row["status"])
                try:
                    self.tree.item(iid, tags=(row["tag"],))
                except Exception:
                    pass
        for link in self.links:
            downloaded += link.comp
            total += link.total
        self._downloaded = downloaded
        self._total_bytes = max(total, self._total_bytes)
        self._last_speed = agg_speed
        self._peak_speed = max(self._peak_speed, agg_speed)

        if self._total_bytes > 0:
            pct = min(100, downloaded / self._total_bytes * 100)
            self.overall.config(value=pct)
            self.overall_lbl.config(text=f"{pct:.0f}%   {human_size(downloaded)} / {human_size(self._total_bytes)}")
        self.stat_vars["speed"].set(human_speed(agg_speed))
        self.stat_vars["peak"].set(human_speed(self._peak_speed))
        self.stat_vars["bytes"].set(human_size(downloaded))
        self._render_stats_timed()

    def _update_statusbar(self, text):
        try:
            self.stat_vars["eta"].set(text if text else "—")
        except Exception:
            pass

    def _download_done(self):
        self.downloading = False
        self._set_buttons(False)
        success = sum(1 for l in self.links if l.status in ("done", "exists"))
        failed = sum(1 for l in self.links if l.status == "failed")
        self._update_badge("done" if failed == 0 else "error")
        self.stat_vars["speed"].set(human_speed(0))
        msg = f"Finished — {success} ok, {failed} failed."
        self.log(msg + f"  Output: {self.folder_path.get()}")
        self._write_history(success, failed)
        self._show_summary(success, failed)

    def _show_summary(self, success, failed):
        messagebox.showinfo(
            "Download complete",
            f"Completed: {success}\nFailed: {failed}\n"
            f"Total downloaded: {human_size(self._downloaded)}\n"
            f"Peak speed: {human_speed(self._peak_speed)}\n\n"
            f"Saved to:\n{self.folder_path.get()}",
        )

    def _write_history(self, success, failed):
        try:
            hist = []
            if HISTORY_FILE.exists():
                hist = json.loads(HISTORY_FILE.read_text(encoding="utf-8-sig"))
            hist.append({
                "when": time.strftime("%Y-%m-%d %H:%M:%S"),
                "files": len(self.links),
                "success": success,
                "failed": failed,
                "bytes": self._downloaded,
                "peak_speed": self._peak_speed,
                "elapsed": round((time.time() - self._dl_start) if self._dl_start else 0, 1),
                "output": self.folder_path.get(),
            })
            HISTORY_FILE.write_text(json.dumps(hist[-50:], indent=2), encoding="utf-8")
            self._refresh_history()
        except Exception:
            pass

    def _stop(self):
        self.stopping = True
        self._update_badge("stopped")
        self.log("Stop requested…")
        try:
            if self.aria2:
                self.aria2.pause_all()
        except Exception:
            pass

    def _shutdown_aria2c(self):
        try:
            if self.aria2:
                self.aria2.call("aria2.shutdown")
        except Exception:
            pass
        try:
            if self.aria2_proc:
                self.aria2_proc.wait(timeout=5)
        except Exception:
            try:
                if self.aria2_proc:
                    self.aria2_proc.kill()
            except Exception:
                pass
        self.aria2 = None
        self.aria2_proc = None

    # ------------------------------------------------------------------ misc
    def _on_close(self):
        self.stopping = True
        try:
            if self.resolver:
                self.resolver.close()
        except Exception:
            pass
        self._save_settings()
        self._shutdown_aria2c()
        try:
            self.root.destroy()
        except Exception:
            pass

    def show_about(self):
        messagebox.showinfo(
            "About",
            "CloudFetch — Multi-Part File Host Resolver & Downloader\n\n"
            "Paste any supported file host links.\n"
            "Signed URLs are obtained by bypassing Cloudflare with Camoufox,\n"
            "then downloaded in parallel via aria2c.\n\n"
            "If resolution fails, update camoufox:\n"
            "  python -m pip install -U camoufox",
        )


def main():
    root = tk.Tk()
    try:
        root.call("tk", "scaling", 1.2)
    except Exception:
        pass
    DownloaderApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
