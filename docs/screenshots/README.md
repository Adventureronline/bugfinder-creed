# Screenshots — status: not captured in this environment

No screenshots are committed yet. They were **not** faked or generated
from mockups.

## Exact blocker (2026-12-22)

- The only browser binary in this sandbox is `/opt/meta-chromium/chrome`.
  Headless capture fails immediately, even for `about:blank`:

  ```
  [ERROR:chrome/app/chrome_main_delegate.cc:1292]
  Hatch WebGL domain policy is required for browser startup
  ```

  Tried: `--headless` and `--headless=new`, with
  `--disable-gpu --no-sandbox --hide-scrollbars
  --window-size=1440,1000 --virtual-time-budget=15000
  --screenshot=home.png https://bugfinder-creed.vercel.app/`.
  No PNG was produced.
- `playwright` / `puppeteer` are not installed (no `node_modules` entry,
  no `~/.cache/ms-playwright`, no Python `playwright` module), and no
  other browser (`chromium`, `google-chrome`, `firefox`) is on PATH.
- Installing a browser was out of scope for this docs-only task.

## How to capture (on a machine with Chrome)

```bash
cd docs/screenshots
for page in "" "eval" "tier2" "lab" "models" "method"; do
  name=${page:-home}
  google-chrome --headless=new --disable-gpu --hide-scrollbars \
    --window-size=1440,1000 --virtual-time-budget=15000 \
    --screenshot="$name.png" "https://bugfinder-creed.vercel.app/$page"
done
```

For a scan-report screenshot, first run a Tier 1 scan of a site you own
(or `https://example.com`) from the home page, then screenshot the
resulting `/scan/<id>` URL as `scan-report.png`. Do not screenshot
reports containing sensitive targets — report links are
private-by-unguessable-link, and a screenshot publishes the content.

Suggested set: `home.png`, `scan-report.png`, `eval.png`, `tier2.png`,
`lab.png`. After capturing, reference them from the top of `README.md`
and delete this status note's "not captured" heading.
