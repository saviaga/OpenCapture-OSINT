# OpenCapture-OSINT

A private, local-only Chrome extension (Manifest V3) for extracting tables, result lists, post feeds and card grids from web pages. Built for OSINT researchers and investigators as a replacement for Instant Data Scraper.

- Plain vanilla JavaScript, HTML and CSS. No frameworks, bundlers, minification, third-party libraries or remote code.
- **Zero network requests.** The extension CSP forbids them and the code never uses `fetch`, `XMLHttpRequest`, `WebSocket` or `sendBeacon`.
- **Nothing is persisted.** Scraped data lives in the capture window's memory until you export it. There is no `chrome.storage`, `localStorage` or `IndexedDB` use.
- **Provenance built in.** Every row carries `source_url`, `collected_at_utc` and `page`. Every CSV/JSON export is paired with a `_log.json` collection log containing the SHA-256 of the exported file.

See [SECURITY.md](SECURITY.md) for the threat model.

## Files

| File | Purpose |
|---|---|
| `manifest.json` | MV3 manifest: permissions, CSP |
| `background.js` | Service worker: opens the window, relays messages to the tab, re-injects after navigation |
| `content.js` | Runs in the page (isolated world): detection, red outline, Next picker, extraction, scrolling |
| `window.html` / `window.js` / `window.css` | The capture window: preview, column controls, crawl control, exports |
| `fixtures/telegram_channel.html` | Local `t.me/s/…` markup fixture for Telegram mode / graph checks |
| `scripts/verify-telegram-fixture.mjs` | Offline DOM check of the fixture (optional; needs `jsdom`) |
| `icons/` | Toolbar icons |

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
| `activeTab` | When you click the toolbar icon, Chrome grants the extension temporary access to **that one tab** so it can read it. | No access to other tabs or to sites you have not clicked on. Access is dropped when the tab is closed or goes to another origin. |
| `scripting` | Lets the extension inject `content.js` into the tab you activated (or one you granted site access for). | Nothing is injected automatically. There are no `content_scripts` in the manifest. |
| `optional_host_permissions` (`https://*/*`, `http://*/*`) | **Not granted at install.** Only used if you tick "Request access to this site" and start a Next-button crawl. Chrome then asks you to approve **one origin** (for example `https://example.com/*`). This lets the extension re-attach to the page after each full page reload. | No blanket access. The extension asks for one origin at a time and drops any other origin it was previously granted. You can revoke it at any time with **Revoke site access**, or auto-revoke when the crawl finishes. |

The extension does **not** request `tabs`, `storage`, `downloads`, `clipboardRead`, `webRequest`, `cookies`, `history` or any always-on host access. Exports use a Blob and a normal browser download, so `downloads` is not needed.

## Using it

1. **Detect.** On open, the extension scores every repeating structure on the page and outlines the best one in **red** (`2px solid red`). Click **Try another table** to cycle through the ranked candidates. The window shows a live preview of that candidate's rows.
2. **Tidy columns.** Rename a column by editing its name box. Delete one with its **Delete** button. Each column shows its fill rate (% non-empty). All values are displayed as plain text.
3. **Choose pagination.**
   - **Next button**: click **Auto-detect Next**, or **Pick Next button** to choose it yourself (hover highlights blue, click selects, `Esc` cancels).
   - **Infinite scroll down**: scrolls the page (or the scrollable container holding the data) down and waits for new DOM nodes.
   - **Infinite scroll up**: scrolls up, for feeds that load older items at the top such as `t.me/s/<channel>`.
4. **Set crawl controls.** Defaults: random delay 1.5–3.0 s between pages, max 50 pages, stop after 3 consecutive pages with no new rows. Add a **case note**.
5. **Start crawl** (or **Extract this page only**). Stop at any time with **Stop**. The exact stop reason is recorded.
6. **Export.** CSV (UTF-8 with BOM), JSON, copy to clipboard, or **Export graph** (Gephi Lite). CSV, JSON and graph exports also save a `_log.json` with SHA-256 hashes.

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
- `<name>_graph_log.json` — provenance log with SHA-256 of **each** exported file

Options:

- **Defang domain labels** — `example.com` → `example[.]com` in the Label column (Ids stay plain for stable joins).
- **Anonymize non-channel handles** — `telegram_handle` nodes become `Account A`, `Account B`, … and a private `<name>_graph_account_key.json` maps aliases back to `@handles`. Channel, bot and domain nodes are unchanged.

**Import into [Gephi Lite](https://gephi.org/gephi-lite/):** File → Import → import `*_nodes.csv` (node list; mark `Id` as id, `Label` as label) then `*_edges.csv` (edge list; `Source` / `Target`; directed). Or open the `.gexf`. Set edge weight to `Weight` and use `edge_type` / `type` for filters or appearance.

### Deduplication

Rows are deduplicated by a fingerprint of the extracted content columns only. `source_url`, `collected_at_utc` and `page` are excluded, so the same item seen on two pages is kept once (the first sighting wins).

### CSV safety

Cells whose first non-whitespace character is `=`, `+`, `-` or `@`, or that start with a tab or carriage return, get a leading `'` so spreadsheets cannot run them as formulas. This also applies to header names and the clipboard copy. Every CSV field is quoted per RFC 4180 and lines end in CRLF. The JSON export keeps raw values. Note that legitimate negative numbers like `-5` also get the `'` prefix.

### Collection log (`<name>_log.json`)

Contains `tool_name`, `tool_version`, `start_url`, `case_note`, `crawl_settings`, `pages_visited` (URL, row count, new-row count, UTC timestamp for each page), `total_rows_exported`, `stop_reason`, and the SHA-256 of the exact exported file bytes (the CSV hash includes the UTF-8 BOM). To verify: `shasum -a 256 yourfile.csv`.

Chrome may ask once to "allow multiple downloads" because each export saves two files. Allow it.

## Limits to know about

- Closing the capture window **discards all data** that you have not exported. The window warns you first.
- Without site access, Next-button crawling only works while Chrome keeps the `activeTab` grant (same origin, same tab). If the page reloads and access is lost, the crawl stops with the reason "Lost access to the page after navigation".
- In scroll modes each step re-extracts the whole list (duplicates are dropped), so very long feeds get slower as they grow.
- Only `http(s)` pages are supported. Chrome blocks extensions on `chrome://` pages and the Web Store.
- Link and image URLs are limited to `http`, `https`, `mailto` and `tel`. `javascript:` and `data:` URLs are dropped.
- Keep the crawl polite. The delay floor is 0.5 s, and you are responsible for complying with site terms and applicable law.

## Manual test checklist

Load the extension, then work through these. Suggested public test sites are noted. Their layout may change.

**Basics**
- [ ] `chrome://extensions` shows no errors for the extension. The permissions list shows only "activeTab" and "scripting".
- [ ] On `https://quotes.toscrape.com/`, clicking the icon opens the window and outlines a red box on the page.
- [ ] **Try another table** moves the outline to a different structure and the preview changes.
- [ ] On `https://www.w3schools.com/html/html_tables.asp` (or any page with a `<table>`), a table candidate appears and its column names come from the header.
- [ ] Rename a column and delete a column. The preview and the export both reflect the change.
- [ ] Fill-rate percentages appear under each column header.
- [ ] A page with no repeating structure shows "No repeating structure found".

**Mode 1: Next button** (`https://quotes.toscrape.com/` or `https://books.toscrape.com/`)
- [ ] **Auto-detect Next** outlines the "Next →" link in green.
- [ ] **Pick Next button**: hovering shows a blue dashed outline, clicking selects without navigating, `Esc` cancels.
- [ ] Tick "Request access to this site", set max pages to 5, **Start crawl**. Chrome asks for access to one origin. Approve it.
- [ ] The page count rises, the status shows the delay between pages, and rows from 5 pages are collected with `page` = 1..5.
- [ ] Stop reason reads "Max pages reached (5)". Run again with max pages 100 on the last page of results: it stops with "Next control is disabled" or "No Next control found".
- [ ] Deny the access prompt and crawl: it either continues (same origin) or stops with a clear "Lost access" reason. It never hangs.
- [ ] **Revoke site access** greys out. `chrome://extensions` → Details → Site access shows no granted site. Repeat with "Auto-revoke" ticked.

**Mode 2: Infinite scroll down** (`https://quotes.toscrape.com/scroll`)
- [ ] Select "Infinite scroll down", **Start crawl**. The page scrolls, new quotes load, row count grows.
- [ ] It stops after 3 consecutive pages with no new rows. The stop reason says so.
- [ ] Press **Stop** mid-crawl: the stop reason is "Stopped by user".

**Mode 3: Infinite scroll up** (`https://t.me/s/telegram` or any public channel's `t.me/s/<channel>` page)
- [ ] Opening the capture window on a `t.me/s/…` page auto-selects **Infinite scroll up**.
- [ ] Candidate kind shows `tg-timeline`. Columns are the fixed Telegram set (`channel`, `post_id`, `post_url`, `posted_at`, `text`, `forwarded_from`, `mentions`, `bots`, `domains`, `links`, `views`).
- [ ] **Start crawl**. The page scrolls to the top and older posts appear above. Rows grow with older posts; duplicates of the same `post_id` are skipped.
- [ ] A forwarded post fills `forwarded_from`. `@mentions` / `t.me` handles land in `mentions` or `bots`; external hosts in `domains` / `links` (not `t.me`).
- [ ] Export CSV/JSON: `_log.json` includes `page_meta` (title / description / subscribers when present on the page).
- [ ] Optional offline: serve `fixtures/telegram_channel.html` or run `node scripts/verify-telegram-fixture.mjs`.

**Graph export** (after a Telegram capture)
- [ ] **Export graph** downloads `*_nodes.csv`, `*_edges.csv`, `*.gexf` and `*_log.json`. The log lists a SHA-256 for each file; `shasum -a 256` matches.
- [ ] With **Defang domain labels** ticked, domain Labels use `example[.]com` while Ids stay `domain:example.com`.
- [ ] With **Anonymize non-channel handles** ticked, mention nodes show `Account A`… and `*_account_key.json` maps them back. Channel/bot/domain labels stay clear.
- [ ] Gephi Lite imports the node and edge CSVs (or the GEXF) as a directed graph with weights.

**Delays and limits**
- [ ] Set min 1.5 / max 3.0 and watch the status: each wait is a different value in that range.
- [ ] Setting max pages to 1 or using **Extract this page only** collects a single page.

**Exports and provenance**
- [ ] **Export CSV** saves `<name>.csv` and `<name>_log.json`. The CSV opens in a spreadsheet with correct accents (BOM).
- [ ] `shasum -a 256 <name>.csv` equals `exported_file.sha256` in the log. Same for JSON.
- [ ] The log has the case note, crawl settings, `pages_visited` entries, `total_rows_exported` and `stop_reason`.
- [ ] Every row has `source_url`, `collected_at_utc` (ISO-8601 ending in `Z`) and `page` (integer from 1).
- [ ] **Copy to clipboard** pastes as tab-separated columns.
- [ ] Formula test: on a local HTML page containing a cell with `=HYPERLINK("http://x","y")`, the CSV shows `'=HYPERLINK(...)` and Excel/Sheets shows it as text.
- [ ] XSS test: a local page containing `<img src=x onerror=alert(1)>` as cell text shows that literal text in the preview and no alert fires.
- [ ] Closing the window with unexported data shows a warning. Reopening the window shows no old data.

**Network / storage audit**
- [ ] `chrome://extensions` → Inspect views → service worker → Network tab: no requests at all, before, during or after a crawl.
- [ ] Same check in the capture window's DevTools (right-click → Inspect). Application tab shows no Local Storage, IndexedDB or extension storage entries.

## Troubleshooting

- **"Could not attach to the page"**: reload the target page, then click the icon again.
- **Nothing detected**: the page may render inside an iframe. Open the frame's own URL in a tab and capture that.
- **Downloads blocked**: allow "multiple downloads" for the extension when Chrome asks.
