# CloudFetch

A Python-powered multi-part file host resolver and parallel `aria2c` download manager with pluggable resolver modules for Cloudflare-protected links. It uses **Camoufox** to bypass Cloudflare and resolve signed direct URLs, then downloads parts in parallel with **aria2c**.

Includes both a **portfolio-matched Web UI** (`web_app.py`) and a **Tkinter Desktop GUI** (`downloader_app.py`).

## Features

- **Cloudflare Bypass:** Resolves Cloudflare-protected file host links to signed direct URLs using Camoufox.
- **Parallel Downloads:** Auto-installs and SHA-256 verifies `aria2c`, running concurrent multi-connection downloads.
- **Web UI (`web_app.py`):** Minimal dark/light browser interface at `http://127.0.0.1:8765` with live logs, settings, and download history.
- **Desktop GUI (`downloader_app.py`):** Thread-safe Tkinter interface with a 1s-sampled aggregate speed graph, ETA, and themes.
- **Auto-Setup:** Verifies required Python packages on launch.

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/cloudfetch.git
cd cloudfetch
pip install -r requirements.txt
```

### Run the Web App
```bash
python web_app.py
```
Opens automatically at `http://127.0.0.1:8765`.

### Run the Desktop GUI
```bash
python downloader_app.py
```

## Configuration

Settings are saved in `settings.json` (output directory, max concurrent downloads, connections per file, speed limit, retries, retry wait, auto-resolve, and theme). Download records are stored in `history.json`.
