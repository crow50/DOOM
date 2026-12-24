# Review screenshots

*For: whoever changes DOOM's screens, or asks a reviewer (a person or Gemini) to look at them. Read first: the README's preview section. Covers: taking the same fixed set of phone and desktop pictures every time, and how close two runs are.*

`tools/screenshots.py` drives a throwaway `make preview` with a real browser and writes fifteen pages at a phone
and a desktop size. A reviewer can read the whole folder in one call, and a before and an after can be compared.
Nothing here touches the live stack: the preview is its own compose project, with its own port and its data in memory.

## Run it

```bash
pip install --require-hashes -r smoke/requirements.txt       # Playwright, the version the smoke test pins
python -m playwright install chromium                         # once
PREVIEW_PORT=8444 python tools/screenshots.py --fresh         # make preview-down, make preview, then capture
make preview-down                                             # when done
```

`PREVIEW_PORT=8444` because the live stack's Caddy holds 8443 on a host that runs one. Without `--fresh` it uses a
preview that is already up (`--base-url https://localhost:8444`), which is quicker but not repeatable to the byte: every
run adds a sign-in to the audit trail the Account and Activity pages show. `--label before` writes `screenshots/before/`
instead of `screenshots/latest/`, to keep one set while you change the UI.

It is a script, not a test: pytest does not collect it, CI does not run it, and it adds no Makefile target
(a Makefile change would start the browser smoke job on the PR).

## What it writes

```
screenshots/<label>/            label defaults to "latest"; git-ignored
  manifest.json                 what each file is, whether it is signed in, the viewports, the clock
  phone/NN-<id>.png             390x844 at 2x, touch, full page
  desktop/NN-<id>.png           1280x800 at 1x, full page
```

Hand the folder to a reviewer in one call, for example
`gemini -p "Review these screens" @screenshots/latest/` from the repository root.

## Why two runs match

The phone pictures come out byte for byte the same on a fresh preview. The desktop ones can differ by 1 in 255 on a few
dozen pixels at the rounded corners of form fields (Chromium's software rasteriser, which three tries at
rendering flags did not settle), so compare a before and an after with a small tolerance, for example
`compare -metric AE -fuzz 1%` from ImageMagick. Everything else that varies is pinned:

- **Fixed data.** `flask seed`, which the preview runs, makes the demo account and a fixed warehouse tree (Elm Street
  Yard, Workshop Store, and what is in them). The sign-in password is random per preview, is read from the migrate
  log, and is never written down; the password fields stay empty in the pictures.
- **One sign-in for both sizes**, so the audit trail looks the same in each.
- **Fixed clock.** `page.clock.set_fixed_time` for the browser. The server prints the real time, so each date or time
  on the page is rewritten to the fixed clock (same format, same width) just before the picture; a mask would leave a
  box whose width follows the digits.
- **Rewritten and masked.** The address a sign-in came from (the Docker bridge, which changes with each stack) becomes
  192.0.2.1. The audit chain's head hash and the "About this build" block are painted over (the magenta bars): they
  change with every sign-in and every build.
- **A fixed place menu.** The app lists places in no fixed order, so the first choice in a place menu changes between
  runs; each visible one is set to Workshop Store.
- **Nothing moving.** `animations: "disabled"`, `caret: "hide"`, reduced motion, no service worker, fonts awaited,
  locale `en-US`, light scheme, the same two Chromium text-rendering flags every time.

Not included, on purpose: label pages and the label sheet, whose QR codes come from random share tokens, and the
share link pages that need one. Add a page in `tools/screenshots.py` with `shot(...)`.
