# OpenCapture-OSINT: Security Model

## Goals

1. Scraped data never leaves the machine except through a file or clipboard action the user performs.
2. A hostile web page cannot attack the researcher through the extension.
3. Exports cannot attack the researcher's spreadsheet software.
4. Exports can be verified later (chain of custody).

## Threat model

| Threat | Mitigation |
|---|---|
| The extension (or a compromised dependency) exfiltrates data | No third-party code at all. No `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon` or remote fonts/scripts. The CSP sets `connect-src 'none'`. |
| Hostile page content runs script inside the extension window (XSS) | All scraped values are rendered with `textContent` or `input.value`, never `innerHTML`/`insertAdjacentHTML`. The CSP forbids inline scripts, inline styles and `eval`. There are no inline event handlers. |
| Hostile page script talks to or tampers with the extension | `content.js` runs in the isolated world. Page JavaScript cannot read its variables. The content script ignores any message whose `sender.id` is not this extension. Web pages cannot invoke `chrome.runtime.sendMessage` to this extension. The picker ignores synthetic (`isTrusted === false`) events. The double-injection guard uses `globalThis.__openCaptureOsint === true` so a clobbered DOM id cannot disable the script. |
| Hostile page abuses the extension's access | Access is `activeTab` (one tab, temporary) plus at most one user-approved origin. No always-on host permissions. Nothing is injected without a user action. |
| Malicious links in scraped data | Only `http:`, `https:`, `mailto:` and `tel:` URLs are kept. `javascript:` and `data:` URLs are dropped before they reach a row. The window never turns scraped values into links or navigates to them. |
| CSV formula injection (`=cmd\|...`, `=HYPERLINK(...)`) | See below. |
| Resource exhaustion by a huge or adversarial DOM | Bounded scans (element scan cap, item cap, per-item field cap, per-cell length cap), a delay floor between pages and a max-pages limit. |
| Data left behind on disk | Data is held only in window memory. No `chrome.storage`, `localStorage`, `IndexedDB`, cookies or caches for scraped data. Closing the window discards it. The only disk writes are files the user exports. |
| Tampering with exports after the fact | The companion `.log.json` records the SHA-256 of the exact exported bytes (including the CSV's UTF-8 BOM). The log itself is not signed. Store both under your own evidence procedures; also hash the log into your case notes. |

Out of scope: a compromised browser or OS, malicious browser extensions with broader permissions, and an attacker with local file access to the exported files. Also out of scope: the target site observing the researcher's IP, cookies, account, or crawl cadence (see OPSEC Boundaries in the README).

## Content Security Policy

```
default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

- `script-src 'self'`: only the packaged `window.js` runs. No inline scripts, no `eval`, no remote code.
- `style-src 'self'`: only `window.css`. No inline `style=""` attributes or `<style>` blocks.
- `connect-src 'none'`: the extension pages cannot make fetch/XHR/WebSocket/EventSource connections.
- `img-src 'self' data:`: no remote images (no tracking pixels). Scraped image URLs are shown as text.
- `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-ancestors 'none'`: tighten plugin, base-tag, form, and embedding surfaces.
- `default-src 'self'`: everything else (fonts, frames, media) is same-extension only.

The policy applies to extension pages (`window.html`). `content.js` runs inside web pages, so the page's own CSP governs the page, but `content.js` makes no network calls and injects no elements or scripts into the page. Its only page modifications are an `outline` style on one to three elements (restored afterwards) and a temporary cursor style while picking.

## Zero-network guarantee (extension)

- Source audit: `grep -nE "fetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts|import\(" *.js` returns nothing.
- Runtime audit: the service worker's and the window's DevTools Network tabs stay empty during use.
- Downloads use a `blob:` URL and an `<a download>` click. This is a local save, not a network request, and needs no `downloads` permission.
- The only outward-facing browser feature used is the Chrome permission prompt for one origin. It is initiated by the user and sends nothing.
- The **browser and the target page** still perform normal navigation, image, XHR and other requests. This guarantee is about the extension package only.

## XSS prevention in the window

- Every value from the page passes through `textContent`, `input.value` or an element `title` property.
- Column names (user-editable) are set via `input.value` and written back with `.value`.
- Cell tooltips use the `title` property (never attribute concatenation).
- There is no templating and no HTML string building anywhere in `window.js`.

## CSV formula-injection defense

For every CSV cell (including headers) and every clipboard cell:

- Strict plain numbers matching `/^[+-]?\d+([.,]\d+)*%?$/` are left unchanged.
- Otherwise, if the first character is TAB or CR, the first non-whitespace character is `=`, `+`, `-` or `@`, or the value contains a newline followed by a formula marker, the cell is prefixed with a single quote (`'`).
- Every field is wrapped in double quotes, with embedded `"` doubled. Line breaks inside cells are preserved inside the quotes, and rows end in CRLF (RFC 4180).
- The companion log records `csv_neutralized_cells`.

Known gaps: the defense targets the characters named above; spreadsheets that interpret other leading characters are not covered. The JSON export is raw data by design. Do not paste JSON values into a spreadsheet without the same precautions.

## Permission handling

- Install-time permissions: `activeTab`, `scripting`.
- Optional host permissions are requested at runtime for a single origin pattern (`scheme://host/*`), only from a click on **Start crawl** in Next mode and only when the box is ticked.
- After a grant, any other origin previously granted to the extension is removed (one origin at a time). If another capture window is open, the UI warns before requesting access or revoking other origins.
- **Revoke site access** calls `chrome.permissions.remove`. Auto-revoke after a crawl defaults to on.
- Crawl commands are sent from the capture window directly to the target tab (`chrome.tabs.sendMessage` / `chrome.scripting.executeScript`). The service worker is not required on the hot path, so a worker sleep mid-crawl does not abort collection. The worker may assist with injection and tab focus; it stores no scraped data. Duplicate capture windows for the same tab are avoided by inspecting open popup URLs.

## Provenance and chain of custody

Each export is accompanied by `<name>.<ext>.log.json`, written at the same moment, with the tool name and version, start URL, case note, crawl settings (including dedupe configuration), per-page URL/row counts/UTC timestamps, total rows, exact stop reason, re-sighting counts, CSV neutralization count (when applicable), and the SHA-256 (`crypto.subtle.digest`) of the exported file bytes.

Verify:

1. `shasum -a 256 <file>` must equal `exported_file.sha256` in the log (CSV includes the UTF-8 BOM).
2. Separately hash the unsigned companion log into your case notes.
3. Timestamps reflect the local machine clock.
4. JSON is the unmodified capture; CSV may differ where formula neutralization added a leading `'`.

## Reporting issues

This is a locally built tool with no server. Review the source (it is short and unminified), and fix or report problems through whatever channel your team uses.
