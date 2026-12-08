"""Renders a crisp 128x128 PNG extension icon for VibePreflight VS Code Extension."""

from __future__ import annotations

import struct
from pathlib import Path
from playwright.sync_api import sync_playwright

HTML = """<!doctype html>
<html>
<head><meta charset="utf-8" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 128px; height: 128px; overflow: hidden;
    background: linear-gradient(135deg, #064e3b 0%, #0f172a 55%, #020617 100%);
    display: flex; align-items: center; justify-content: center;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }
  .shield {
    width: 96px; height: 96px; border-radius: 22px;
    border: 3px solid #34d399;
    background: rgba(16, 185, 129, 0.14);
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    box-shadow: 0 0 24px rgba(52, 211, 153, 0.35);
  }
  .vp { color: #f8fafc; font-size: 36px; font-weight: 900; letter-spacing: -1.5px; line-height: 1; }
  .check { color: #34d399; font-size: 13px; font-weight: 800; letter-spacing: 1.5px; margin-top: 6px; }
</style>
</head>
<body>
  <div class="shield">
    <div class="vp">VP</div>
    <div class="check">RLS OK</div>
  </div>
</body>
</html>"""


def main() -> None:
    out_path = Path(__file__).parent / "icon.png"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 128, "height": 128}, device_scale_factor=1)
        page.set_content(HTML, wait_until="load")
        page.screenshot(path=str(out_path), type="png")
        browser.close()
    data = out_path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    w, h = struct.unpack(">II", data[16:24])
    assert (w, h) == (128, 128)
    print(f"Verified {out_path.name}: {w}x{h} ({len(data):,} bytes)")


if __name__ == "__main__":
    main()
