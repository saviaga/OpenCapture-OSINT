# OpenCapture-OSINT

A private, local-only Chrome extension (Manifest V3) for extracting tables, result lists, post feeds and card grids from web pages. Built for OSINT researchers and investigators.

- Plain vanilla JavaScript, HTML and CSS. No frameworks, bundlers, minification, third-party libraries or remote code.
- **The extension makes zero network requests.** Its CSP sets `connect-src 'none'`, and the code never uses `fetch`, `XMLHttpRequest`, `WebSocket` or `sendBeacon`. The browser and the target page still make their own normal requests.
- **Nothing is persisted.** Scraped data lives in the capture window's memory until you export it. There is no `chrome.storage`, `localStorage` or `IndexedDB` use for page data.
- **Provenance built in.** Every row carries `source_url`, `collected_at_utc` and `page`. Every CSV/JSON export is paired with a `<name>.<ext>.log.json` collection log containing the SHA-256 of the exported file.

See [SECURITY.md](SECURITY.md) for the threat model and [LICENSE](LICENSE) (MIT).

## Files

| File | Purpose |
|---|---|
| `manifest.json` | MV3 manifest: permissions, CSP |
| `background.js` | Service worker: opens the window, assists injection/focus, best-effort re-inject after navigation |
| `content.js` | Runs in the page (isolated world): detection, red outline, Next picker, extraction, scrolling |
| `window.html` / `window.js` / `window.css` | The capture window: preview, column controls, crawl control, exports (talks to the tab directly) |
| `fixtures/telegram_channel.html` | Local `t.me/s/…` markup fixture for Telegram mode / graph checks |
| `scripts/verify-telegram-fixture.mjs` | Offline DOM check of the fixture (optional; needs `jsdom`) |
| `icons/` | Toolbar icons |
| `tests/` | Node unit tests for CSV neutralization, dedupe, hashing, log schema |

## Install (unpacked)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose this folder (the one containing `manifest.json`).
4. Optional: pin the extension from the puzzle-piece menu.
5. Open the page you want to capture and click the OpenCapture-OSINT toolbar icon. The capture window opens. Keep the page's browser window visible (not minimized) so lazy loading works.

After editing any file, click the reload icon on the extension's card in `chrome://extensions`.

## Permissions, in plain English

| Permission | Why it is needed | What it does **not** allow |
|---|---|---|
| `activeTab` | When you click the toolbar icon, Chrome grants the extension temporary access to **that one tab** so it can read it. | No access to other tabs or to sites you have not clicked on. |
| `scripting` | Lets the extension inject `content.js` into the tab you activated (or one you granted site access for). | Nothing is injected automatically. There are no `content_scripts` in the manifest. |
| `optional_host_permissions` (`https://*/*`, `http://*/*`) | **Not granted at install.** Only used if you tick "Request access to this site" and start a Next-button crawl. Chrome then asks you to approve **one origin** (for example `https://example.com/*`). This lets the extension re-attach to the page after each full page reload. | No blanket access. The extension asks for one origin at a time and drops any other origin it was previously granted (with a warning if another capture window is open). You can revoke it at any time with **Revoke site access**, or auto-revoke when the crawl finishes (on by default). |

The extension does **not** request `tabs`, `storage`, `downloads`, `clipboardRead`, `webRequest`, `cookies`, `history` or any always-on host access. Exports use a Blob and a normal browser download, so `downloads` is not needed.

`activeTab` alone is enough for same-origin work in the current tab. A full navigation that changes the document can drop that temporary grant; for multi-page Next crawls, grant the optional origin so re-injection keeps working after reloads.

## Using it

1. **Detect.** On open, the extension scores every repeating structure on the page and outlines the best one in **red** (`2px solid red`). Click **Try another table** to cycle through the ranked candidates. The window shows a live preview of that candidate's rows.
2. **Tidy columns.** Rename a column by editing its name box. Delete one with its **Delete** button. Tick **exclude from dedupe** for live counters / relative timestamps. Each column shows its fill rate (% non-empty). All values are displayed as plain text.
3. **Choose pagination.**
   - **Next button**: click **Auto-detect Next**, or **Pick Next button** to choose it yourself (hover highlights blue, click selects, `Esc` cancels).
   - **Infinite scroll down**: scrolls the page (or the scrollable container holding the data) down and waits for new DOM nodes.
   - **Infinite scroll up**: scrolls up, for feeds that load older items at the top such as `t.me/s/<channel>`.
4. **Set crawl controls.** Defaults: random delay 1.5–3.0 s between pages, max 50 pages, stop after 3 consecutive pages with no new rows. Optionally set **Dedupe by** to a single column (for example a permalink). Add a **case note**.
5. **Start crawl** (or **Extract this page only**). Stop at any time with **Stop**. The exact stop reason is recorded.
6. **Export.** CSV (UTF-8 with BOM), JSON, copy to clipboard, or **Export graph** (Gephi Lite). CSV, JSON and graph exports also save a companion `.log.json` with SHA-256 hashes.

### X (Twitter) timelines

On `x.com` / `twitter.com` the extension recognizes posts (`article[data-testid="tweet"]`) and produces fixed columns: `author`, `handle`, `text`, `posted_at`, `post_url`, `post_id`, `quoted_text`, `context`, `links`, `media_urls`, `replies`, `reposts`, `likes`, `views`. Use a profile, search or list page while logged in, choose **Infinite scroll down**, and keep **Scroll style = Screen-sized steps** (selected automatically on X). X removes off-screen posts from the page, so jumping straight to the bottom would skip posts. Engagement counts change between sightings, so they are left out of the dedupe fingerprint (a post is kept once, with the counts from the first sighting). X rate-limits fast scrolling: keep the delay at 1.5 s or more. Using X data is subject to X's terms and your legal context.

### Telegram public channel previews

On `https://t.me/s/<channel>` (or `telegram.me`) the extension recognizes posts (`.tgme_widget_message[data-post]`) and produces fixed columns:

| Column | Contents |
|---|---|
| `channel` | Page channel handle (`@name`) |
| `post_id` | Numeric id from `data-post` |
| `post_url` | Canonical `https://t.me/<channel>/<id>` |
| `posted_at` | `<time datetime>` when present |
| `text` | Post body (emoji `<img alt>` / `<br>` normalized) |
| `forwarded_from` | Source `@handle` and URL when the post is a forward; `(forwarded, source unresolved)` if the header is empty |
| `mentions` | Other `@handles` / `t.me/<handle>` targets (not bots, not the page channel), deduped, separated by `; ` |
| `bots` | Handles ending in `bot`, or `t.me/…?start=` / `?startapp` links |
| `domains` | Registrable host of each external `http(s)` link (not `t.me` / `telegram.me`) |
| `links` | Full external URLs (`http`/`https`/`mailto`/`tel`) |
| `views` | View count when shown (volatile; excluded from dedupe) |

**Infinite scroll up** is selected automatically on these pages (older posts load above). Channel title, description and subscriber count are stored in the collection log as `page_meta` when available. The extension never clicks Join, never follows bots, and never calls Telegram APIs — it only reads the DOM of the tab you opened. Using Telegram data is subject to Telegram's terms and your legal context.

Offline check: open `fixtures/telegram_channel.html` in a tab via a local static server (or run `node scripts/verify-telegram-fixture.mjs` after `npm install jsdom --no-save`).

### Export graph (Gephi Lite)

From rows captured in Telegram mode, **Export graph** builds:

- `<name>_graph_nodes.csv` — `Id`, `Label`, `type` (`telegram_channel` / `telegram_bot` / `telegram_handle` / `domain`), `posts`
- `<name>_graph_edges.csv` — `Source`, `Target`, `Type` (`Directed`), `edge_type` (`forwarded_from` / `mentions` / `links_domain` / `links_bot`), `Weight` (post count), `first_seen`, `last_seen`, `evidence` (sample post URLs)
- `<name>_graph.gexf` — same graph as GEXF 1.3 for tools that prefer a single file
- `<name>_graph.graph.log.json` — provenance log with SHA-256 of **each** exported file

Options:

- **Defang domain labels** — `example.com` → `example[.]com` in the Label column (Ids stay plain for stable joins).
- **Anonymize non-channel handles** — `telegram_handle` nodes become `Account A`, `Account B`, … and a private `<name>_graph_account_key.json` maps aliases back to `@handles`. Channel, bot and domain nodes are unchanged.

**Import into [Gephi Lite](https://gephi.org/gephi-lite/):** File → Import → import `*_nodes.csv` (node list; mark `Id` as id, `Label` as label) then `*_edges.csv` (edge list; `Source` / `Target`; directed). Or open the `.gexf`. Set edge weight to `Weight` and use `edge_type` / `type` for filters or appearance.

### Deduplication

Rows are deduplicated against **earlier pages / scroll steps only**. Identical rows that appear twice on the *same* page are kept. By default the fingerprint covers all non-empty content columns except those marked **exclude from dedupe** (or adapter-marked volatile fields such as X engagement counts). `source_url`, `collected_at_utc` and `page` are never part of the fingerprint. You can instead **Dedupe by** a single column (permalink / id). Re-sightings are counted in the UI and recorded in the collection log.

### CSV safety

Cells whose first character is tab or CR, or whose first non-whitespace character is `=`, `+`, `-` or `@`, get a leading `'` so spreadsheets cannot run them as formulas. Strict plain numbers such as `-5` or `+1,234.5%` are exempt. Leading whitespace before a formula marker and newline-then-`=` values are still neutralized. This also applies to header names and the clipboard copy. Every CSV field is quoted per RFC 4180 and lines end in CRLF. The JSON export keeps raw values. The companion log records `csv_neutralized_cells`.

### Collection log (`<name>.<ext>.log.json`)

Contains `tool_name`, `tool_version`, `start_url`, `case_note`, `crawl_settings` (including dedupe configuration), optional `page_meta` (Telegram channel header), `pages_visited` (URL, row count, new-row count, UTC timestamp for each page), `total_rows_exported`, `stop_reason`, `dedupe` (`rule`, `excluded_columns`, `re_sightings`), `csv_neutralized_cells`, and the SHA-256 of the exact exported file bytes (the CSV hash includes the UTF-8 BOM). Graph exports list a SHA-256 for each artifact in `exported_files`.

Chrome may ask once to "allow multiple downloads" because each export saves two files. Allow it.

### Chain-of-custody verification

1. Hash the export: `shasum -a 256 yourfile.csv` (or `.json`) and compare to `exported_file.sha256` in the companion log.
2. Hash the companion log itself into your case notes (`shasum -a 256 yourfile.csv.log.json`). The log is **not** cryptographically signed.
3. Treat `log_generated_utc` / `collected_at_utc` as **local clock** timestamps from the researcher's machine.
4. JSON is the unmodified capture. CSV may contain leading `'` neutralization; do not expect CSV cell text to byte-match JSON values for formula-like fields.

## OPSEC Boundaries

OpenCapture-OSINT keeps scraped data local to the capture window, but **the target site still sees you**:

- Your IP address, TLS fingerprint and normal browser traffic.
- Cookies, login state and any account you are using on that site.
- DOM mutations from the extension (red/green outlines), `scrollIntoView`, and a regular scroll/click cadence during crawls.

Recommendations:

- Use a **dedicated browser profile** (or sock puppet account) for collection work.
- Use a **VPN or proxy** appropriate to your case and legal context.
- Be aware that **clipboard cloud-sync** (OS or password-manager features) can upload anything you copy from the preview or **Copy to clipboard**.

## Limits to know about

- Closing the capture window **discards all data** that you have not exported. The window warns you first.
- Without site access, Next-button crawling only works while Chrome keeps the temporary `activeTab` grant for that tab. If a full reload drops access, the crawl stops with "Lost access to the page after navigation".
- Opening a second capture window and granting a different origin can revoke the first window's origin (one origin at a time). The UI warns before doing that.
- In scroll modes each step re-extracts the whole list (re-sightings are dropped against earlier steps), so very long feeds get slower as they grow.
- Only `http(s)` pages are supported. Chrome blocks extensions on `chrome://` pages and the Web Store.
- Link and image URLs are limited to `http`, `https`, `mailto` and `tel`. `javascript:` and `data:` URLs are dropped.
- Keep the crawl polite. The delay floor is 0.5 s, and you are responsible for complying with site terms and applicable law.

## Verification

Verified locally (2026-12-25), after merging Telegram capture / graph export from `main`:

- Unit tests in `tests/unit.mjs` cover CSV neutralization (including plain-number exemption), same-page vs cross-page dedupe, canonical JSON fingerprints (no control-char join), C0 stripping in `collapse`, SHA-256 of CSV bytes including UTF-8 BOM, and companion log schema fields (`dedupe`, `re_sightings`, `csv_neutralized_cells`, `<base>.<ext>.log.json` naming).
- Privacy greps: no `fetch` / `XMLHttpRequest` / `WebSocket` / `sendBeacon` in extension JS; no `innerHTML` assignment of scraped data in `window.js`; CSP includes `connect-src 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`.
- Content-script guard uses `=== true` (DOM-clobber resistant). Next auto-detect skips controls inside list *items*, not the whole container. Capture window talks to the tab directly with one retry on channel close for idempotent commands.

Run tests: `node tests/unit.mjs`

Optional Telegram fixture check (needs `jsdom`): `node scripts/verify-telegram-fixture.mjs`

## Troubleshooting

- **"Could not attach to the page"**: reload the target page, then click the icon again.
- **Nothing detected**: the page may render inside an iframe. Open the frame's own URL in a tab and capture that.
- **Downloads blocked**: allow "multiple downloads" for the extension when Chrome asks.
- **Pagination stops after page 1**: use Auto-detect Next again after updating; pagers inside the list container (quotes.toscrape, HN) are supported. Or **Pick Next button**.
- **Too many rows on live feeds**: mark volatile columns with **exclude from dedupe**, or set **Dedupe by** to a stable permalink/id column.
