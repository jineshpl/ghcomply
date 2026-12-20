"""Record docs/demo.mp4 and docs/demo.gif.

Plays back a real, captured `ghcomply` run in a terminal-styled page, then scrolls
through the HTML report it produced. Needs Playwright, Chrome and ffmpeg.

    python scripts/make_demo_repo.py demo-work/acme-api
    (cd demo-work && FORCE_COLOR=1 ghcomply scan-path acme-api --history --no-osv > scan.ansi)
    python scripts/record_demo.py demo-work docs
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

W, H = 1280, 800
COMMAND = "ghcomply scan-path acme-api --history --no-osv"
SGR = {
    "1": "font-weight:700", "2": "opacity:.6", "31": "color:#ff6b6b", "32": "color:#51cf66",
    "33": "color:#fcc419", "36": "color:#66d9e8", "90": "color:#868e96",
}  # fmt: skip


def ansi_to_html(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        out, open_spans = [], 0
        for part in re.split(r"(\x1b\[[0-9;]*m)", raw):
            m = re.fullmatch(r"\x1b\[([0-9;]*)m", part)
            if not m:
                out.append(html.escape(part))
                continue
            codes = m.group(1).split(";")
            if codes == ["0"] or codes == [""]:
                out.append("</span>" * open_spans)
                open_spans = 0
            else:
                style = ";".join(SGR[c] for c in codes if c in SGR)
                out.append(f'<span style="{style}">')
                open_spans += 1
        out.append("</span>" * open_spans)
        lines.append("".join(out) or "&nbsp;")
    return lines


TERMINAL = """<!DOCTYPE html><html><head><meta charset="utf-8"><style>
body{margin:0;background:#1f2430;height:100vh;display:flex;align-items:center;justify-content:center}
.win{width:1200px;height:740px;background:#0d1117;border-radius:10px;box-shadow:0 20px 60px #0008;overflow:hidden}
.bar{height:34px;background:#161b22;display:flex;align-items:center;padding:0 14px;gap:8px}
.dot{width:12px;height:12px;border-radius:50%}
.title{color:#8b949e;font:13px system-ui;margin-left:12px}
pre{margin:0;padding:16px 20px;color:#e6edf3;font:13.5px/1.42 "JetBrains Mono","DejaVu Sans Mono",monospace;
height:690px;overflow:hidden;white-space:pre;font-variant-ligatures:none}
.p{color:#7ee787}.cur{background:#e6edf3;color:#0d1117}
</style></head><body><div class="win"><div class="bar">
<span class="dot" style="background:#ff5f56"></span><span class="dot" style="background:#ffbd2e"></span>
<span class="dot" style="background:#27c93f"></span><span class="title">~/demo — ghcomply</span></div>
<pre id="t"></pre></div><script>
const LINES = __LINES__;
const t = document.getElementById('t');
const prompt = '<span class="p">~/demo $</span> ';
// Draws one frame: the first command typed up to n1 chars, n output lines, then command 2.
window.frame = (cmds, n1, nLines, n2, cursor) => {
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  let h = '<div>' + prompt + esc(cmds[0].slice(0, n1)) + (cursor === 1 ? '<span class="cur"> </span>' : '') + '</div>';
  for (const l of LINES.slice(0, nLines)) h += '<div>' + l + '</div>';
  if (n2 >= 0) h += '<div>' + prompt + esc(cmds[1].slice(0, n2)) + (cursor === 2 ? '<span class="cur"> </span>' : '') + '</div>';
  t.innerHTML = h; t.scrollTop = t.scrollHeight;
};
</script></body></html>"""


def main(work: Path, docs: Path) -> None:
    lines = ansi_to_html((work / "scan.ansi").read_text())
    page_html = TERMINAL.replace("__LINES__", json.dumps(lines)).replace(
        "__CMDS__", json.dumps([COMMAND, "open ghcomply-report/report.html"])
    )
    term = work / "terminal.html"
    term.write_text(page_html)
    report = (work / "ghcomply-report" / "report.html").resolve()

    cmds = [COMMAND, "open ghcomply-report/report.html"]
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        frames: list[tuple[Path, float]] = []
        browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": W, "height": H})

        def snap(seconds: float) -> None:
            path = Path(tmp) / f"f{len(frames):05d}.png"
            page.screenshot(path=str(path))
            frames.append((path, seconds))

        def draw(n1: int, n_lines: int, n2: int, cursor: int) -> None:
            page.evaluate("a => window.frame(...a)", [cmds, n1, n_lines, n2, cursor])

        page.goto(term.resolve().as_uri())
        draw(0, 0, -1, 1)
        snap(0.8)
        for i in range(1, len(cmds[0]) + 1):
            draw(i, 0, -1, 1)
            snap(0.045)
        snap(0.7)
        for n in range(1, len(lines) + 1):
            draw(len(cmds[0]), n, -1, 0)
            snap(0.22 if "critical" in lines[n - 1] else 0.09)
        snap(2.5)
        for i in range(0, len(cmds[1]) + 1):
            draw(len(cmds[0]), len(lines), i, 2)
            snap(0.045)
        snap(0.6)

        page.goto(report.resolve().as_uri())
        page.wait_for_timeout(300)
        snap(2.5)
        total = page.evaluate("document.body.scrollHeight") - H
        stops = {s for s in (420, 1000, 1500) if s < total}
        for y in range(0, total + 1, 14):
            page.evaluate(f"window.scrollTo(0, {y})")
            snap(0.04)
            if any(abs(y - s) < 7 for s in stops):
                snap(1.6)
        page.evaluate(f"window.scrollTo(0, {total})")
        snap(3.0)
        browser.close()

        concat = Path(tmp) / "frames.txt"
        body = "".join(f"file '{f}'\nduration {d}\n" for f, d in frames)
        concat.write_text(body + f"file '{frames[-1][0]}'\n")
        docs.mkdir(parents=True, exist_ok=True)
        mp4, gif = docs / "demo.mp4", docs / "demo.gif"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0",
                        "-i", str(concat), "-vf", "fps=25,format=yuv420p", "-c:v", "libx264",
                        "-crf", "24", "-preset", "slow", "-movflags", "+faststart", str(mp4)],
                       check=True)  # fmt: skip
        palette = Path(tmp) / "palette.png"
        filters = "fps=8,scale=880:-1:flags=lanczos"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(mp4), "-vf",
                        f"{filters},palettegen=max_colors=96:stats_mode=diff", str(palette)], check=True)  # fmt: skip
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(mp4), "-i", str(palette),
                        "-lavfi", f"{filters} [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=4",
                        str(gif)], check=True)  # fmt: skip
        shutil.copy(report, docs / "sample-report.html")
    print(f"wrote {mp4} and {gif}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
