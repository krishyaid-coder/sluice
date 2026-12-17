# Recording the Sluice demo

Two artifacts: the CLI GIF (`docs/assets/demo.gif`) and the dashboard tour (`docs/assets/product-tour.mp4`).

## CLI (~30 seconds)

After `bash scripts/demo.sh` works:

1. Kap or QuickTime, capture the terminal at 1280px wide, 30 fps.
2. Show Part 1 (secret on an outbound call) and Part 2 (`read_file` then `send_email` as `taint_leak`).
3. Export H.264 MP4, then:

```bash
gifski -o docs/assets/demo.gif -W 720 --fps 15 --quality 90 source.mp4
```

## Dashboard tour

Needs `sluice serve` on `127.0.0.1:4444`, Playwright Chromium, and `ffmpeg`.

```bash
python3 scripts/seed_live_stories.py
python3 scripts/record_product_tour.py
```

The recorder writes one clip per screen, then stitches them with `xfade` (0.42s fade). Pages also fade in via CSS (`.page`). That is why hard cuts between `page.goto` calls looked abrupt in the first pass: Playwright records the navigation flash as one continuous WebM.

Output: `docs/assets/product-tour.mp4` (1280x720, H.264).

## README

GitHub README renders GIF inline. MP4 is linked for GitHub, LinkedIn, and X.
