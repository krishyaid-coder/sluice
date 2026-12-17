#!/usr/bin/env python3
"""Record a dashboard tour as per-page clips, then crossfade into one MP4.

Needs a live `sluice serve` on :4444 and ffmpeg on PATH.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets" / "product-tour.mp4"
BASE = "http://127.0.0.1:4444/_sluice"
FADE = 0.42
W, H, FPS = 1280, 720, 30

STOPS: tuple[tuple[str, float], ...] = (
    ("/", 3.2),
    ("/workmap", 4.6),
    ("/traffic", 3.2),
    ("/events", 3.4),
    ("/sessions", 2.6),
    ("/features", 3.0),
)


def _ffprobe_duration(path: Path) -> float:
    raw = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "json",
            str(path),
        ],
        text=True,
    )
    return float(json.loads(raw)["format"]["duration"])


def _to_mp4(src: Path, dest: Path) -> None:
    subprocess.check_call(
        [
            "ffmpeg",
            "-y",
            "-i",
            str(src),
            "-an",
            "-vf",
            f"scale={W}:{H}:force_original_aspect_ratio=decrease,"
            f"pad={W}:{H}:(ow-iw)/2:(oh-ih)/2,fps={FPS},format=yuv420p",
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "18",
            "-movflags",
            "+faststart",
            str(dest),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _stitch(clips: list[Path], dest: Path) -> None:
    if len(clips) == 1:
        shutil.copyfile(clips[0], dest)
        return
    durs = [_ffprobe_duration(c) for c in clips]
    args: list[str] = ["ffmpeg", "-y"]
    for c in clips:
        args += ["-i", str(c)]
    parts: list[str] = []
    acc = durs[0]
    last = "[0:v]"
    for i in range(1, len(clips)):
        offset = acc - FADE
        tag = f"v{i}"
        parts.append(
            f"{last}[{i}:v]xfade=transition=fade:duration={FADE}:offset={offset:.3f}[{tag}]"
        )
        last = f"[{tag}]"
        acc = acc + durs[i] - FADE
    filter_complex = ";".join(parts)
    args += [
        "-filter_complex",
        filter_complex,
        "-map",
        last,
        "-an",
        "-pix_fmt",
        "yuv420p",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "18",
        "-movflags",
        "+faststart",
        str(dest),
    ]
    subprocess.check_call(args)


def _record_clip(browser, storage: Path | None, url: str, dwell_ms: int, webm: Path) -> None:
    clip_dir = webm.parent / webm.stem
    if clip_dir.exists():
        shutil.rmtree(clip_dir)
    clip_dir.mkdir(parents=True)
    kwargs: dict = {
        "viewport": {"width": W, "height": H},
        "record_video_dir": str(clip_dir),
        "record_video_size": {"width": W, "height": H},
    }
    if storage is not None:
        kwargs["storage_state"] = str(storage)
    context = browser.new_context(**kwargs)
    page = context.new_page()
    page.goto(url, wait_until="networkidle")
    page.wait_for_timeout(550)
    if "/workmap" in url or "/events" in url or "/features" in url:
        page.evaluate(
            """() => {
              const y = Math.min(420, Math.max(0, document.body.scrollHeight - innerHeight));
              window.scrollTo({ top: y, behavior: 'smooth' });
            }"""
        )
    page.wait_for_timeout(dwell_ms)
    page.evaluate("window.scrollTo({ top: 0, behavior: 'smooth' })")
    page.wait_for_timeout(400)
    context.close()
    found = next(clip_dir.glob("*.webm"), None)
    if found is None:
        raise SystemExit(f"no webm for {url}")
    shutil.move(str(found), webm)
    shutil.rmtree(clip_dir, ignore_errors=True)


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sluice-tour-") as tmp_s:
        tmp = Path(tmp_s)
        state = tmp / "state.json"
        webms: list[Path] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            login = browser.new_context(viewport={"width": W, "height": H})
            page = login.new_page()
            page.goto(f"{BASE}/signin", wait_until="networkidle")
            page.fill("#email", "demo@sluice.local")
            page.click("button[type=submit]")
            page.wait_for_url("**/verify**", timeout=8000)
            page.wait_for_timeout(200)
            page.click("button[type=submit]")
            page.wait_for_url(f"{BASE}/", timeout=8000)
            login.storage_state(path=str(state))
            login.close()

            signin_webm = tmp / "00-signin.webm"
            _record_clip(
                browser,
                None,
                f"{BASE}/signin",
                1600,
                signin_webm,
            )
            webms.append(signin_webm)
            for i, (path, dwell) in enumerate(STOPS, start=1):
                dest = tmp / f"{i:02d}.webm"
                _record_clip(browser, state, f"{BASE}{path}", int(dwell * 1000), dest)
                webms.append(dest)
            browser.close()

        mp4s: list[Path] = []
        for w in webms:
            mp4 = tmp / (w.stem + ".mp4")
            _to_mp4(w, mp4)
            mp4s.append(mp4)
        _stitch(mp4s, OUT)
    print(OUT, "bytes", OUT.stat().st_size)


if __name__ == "__main__":
    main()
