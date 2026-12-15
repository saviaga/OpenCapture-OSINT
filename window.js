/*
 * OpenCapture-OSINT - window.js
 *
 * The capture window. It owns ALL scraped data, strictly in JavaScript memory:
 *   - nothing is written to chrome.storage / localStorage / IndexedDB / cookies
 *   - nothing is sent over the network (the CSP also forbids it)
 *   - closing the window discards everything that was not exported
 *
 * Every scraped value is untrusted (it comes from a hostile page). It is only
 * ever rendered with textContent / element.value, never innerHTML.
 */
'use strict';

const TOOL_NAME = 'OpenCapture-OSINT';
const TOOL_VERSION = chrome.runtime.getManifest().version;
const RESERVED_NAMES = new Set(['source_url', 'collected_at_utc', 'page']);
const PREVIEW_ROWS = 200;

const $ = (id) => document.getElementById(id);
const el = {
  target: $('target'), btnDetect: $('btnDetect'), btnCycle: $('btnCycle'), btnClearOutline: $('btnClearOutline'),
  candInfo: $('candInfo'), btnFindNext: $('btnFindNext'), btnPickNext: $('btnPickNext'), btnUseAuto: $('btnUseAuto'),
  nextInfo: $('nextInfo'), nextControls: $('nextControls'),
  minDelay: $('minDelay'), maxDelay: $('maxDelay'), maxPages: $('maxPages'), emptyStop: $('emptyStop'),
  scrollWait: $('scrollWait'), scrollStyle: $('scrollStyle'), chkAccess: $('chkAccess'), chkAutoRevoke: $('chkAutoRevoke'),
  btnRevoke: $('btnRevoke'), accessInfo: $('accessInfo'), caseNote: $('caseNote'),
  btnOnce: $('btnOnce'), btnStart: $('btnStart'), btnStop: $('btnStop'), status: $('status'),
  statRows: $('statRows'), statPages: $('statPages'), statDupes: $('statDupes'), statStop: $('statStop'),
  fileName: $('fileName'), btnCsv: $('btnCsv'), btnJson: $('btnJson'), btnCopy: $('btnCopy'), btnClear: $('btnClear'),
  btnGraph: $('btnGraph'), chkDefang: $('chkDefang'), chkAnonHandles: $('chkAnonHandles'),
  exportInfo: $('exportInfo'), previewNote: $('previewNote'), previewHead: $('previewHead'), previewBody: $('previewBody'),
};

// =============================================================================
// State (memory only)
// =============================================================================

const state = {
  tabId: NaN,
  pageUrl: '',
  origin: '',
  originPattern: '',
  supported: false,

  columns: [],            // [{key, kind, name}]  user-visible columns, in order
  deletedKeys: new Set(), // keys the user deleted (ignored in later pages)
  kindCounters: {},       // for text_1, link_2 ... naming
  volatileKeys: new Set(),// columns excluded from the dedupe fingerprint (like counts etc.)
  rows: [],               // [{vals:{key:value}, source_url, collected_at_utc, page}]
  seen: new Set(),        // content fingerprints (dedupe)
  dupes: 0,
  pages: [],              // pages_visited for the collection log
  pageCounter: 0,
  startUrl: '',
  stopReason: '',
  isPreview: false,       // true while rows are just the auto-preview of page 1
  dirty: false,           // unexported data exists

  sig: null,              // signature of the chosen repeating structure
  candidateKind: '',
  nextSelector: null,     // picked Next control (CSS selector) or null = auto-detect
  picking: false,

  running: false,
  stopRequested: false,
  lastSettings: null,
  pageMeta: null,         // channel header etc. (Telegram) for the collection log
};

// =============================================================================
// Small utilities
// =============================================================================

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Sleep that wakes early when the user presses Stop. */
async function interruptibleSleep(ms) {
  const end = Date.now() + ms;
  while (Date.now() < end && !state.stopRequested) await sleep(Math.min(100, end - Date.now()));
}

function setStatus(text, isError) {
  el.status.textContent = text;
  el.status.classList.toggle('error', !!isError);
}

/** 106-bit-ish non-cryptographic fingerprint: two seeded cyrb53 hashes. Used only for dedupe. */
function cyrb53(str, seed) {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507);
  h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507);
  h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 4294967296 * (2097151 & h2) + (h1 >>> 0);
}

/**
 * Stable fingerprint of a row's CONTENT columns only (the provenance columns
 * source_url / collected_at_utc / page are never part of `vals`).
 * Returns '' for an empty row.
 */
function fingerprint(vals) {
  const keys = Object.keys(vals).filter((k) => vals[k] !== '' && !state.volatileKeys.has(k)).sort();
  if (!keys.length) return '';
  const canonical = keys.map((k) => k + '\u0001' + vals[k]).join('\u0002');
  return cyrb53(canonical, 0x1a2b).toString(16) + cyrb53(canonical, 0x9c3d).toString(16) + canonical.length.toString(16);
}

// =============================================================================
// Talking to the page (via background.js)
// =============================================================================

/** Send a command to the content script; re-inject once if it is missing. */
async function callTab(payload, opts) {
  const retry = !opts || opts.retry !== false;
  const r = await chrome.runtime.sendMessage({ type: 'relay', tabId: state.tabId, payload });
  if (r && r.ok) {
    if (r.res && r.res.ok === false) throw new Error(r.res.error || 'page reported an error');
    return r.res;
  }
  const msg = (r && r.error) || 'no response';
  if (retry && /Receiving end does not exist|Could not establish connection/i.test(msg)) {
    const e = await chrome.runtime.sendMessage({ type: 'ensure-injected', tabId: state.tabId });
    if (e && e.ok) return callTab(payload, { retry: false });
    throw new Error('Cannot reach the page (no site access?): ' + ((e && e.error) || msg));
  }
  throw new Error(msg);
}

// =============================================================================
// Columns & ingestion
// =============================================================================

function allNames(exceptKey) {
  const s = new Set(RESERVED_NAMES);
  for (const c of state.columns) if (c.key !== exceptKey) s.add(c.name);
  return s;
}

function uniqueName(base) {
  const used = allNames();
  let name = base;
  for (let n = 2; used.has(name); n++) name = base + '_' + n;
  return name;
}

function cleanHint(h) {
  return String(h || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 60);
}

/** Add columns for keys not seen before. Returns true if the column set changed. */
function registerColumns(cols) {
  let changed = false;
  for (const c of cols) {
    if (state.deletedKeys.has(c.key) || state.columns.some((x) => x.key === c.key)) continue;
    if (c.volatile) state.volatileKeys.add(c.key);
    const hint = cleanHint(c.hint);
    let base = hint;
    if (!base) {
      state.kindCounters[c.kind] = (state.kindCounters[c.kind] || 0) + 1;
      base = c.kind + '_' + state.kindCounters[c.kind];
    }
    state.columns.push({ key: c.key, kind: c.kind, name: uniqueName(base) });
    changed = true;
  }
  return changed;
}

/** Add one page of extracted rows. Returns {found, added}. */
function ingest(res, pageNo, timestamp) {
  const changed = registerColumns(res.columns);
  let added = 0;
  for (const vals of res.rows) {
    const fp = fingerprint(vals);
    if (!fp) continue;
    if (state.seen.has(fp)) {
      state.dupes++;
      continue;
    }
    state.seen.add(fp);
    const stored = {};
    for (const k of Object.keys(vals)) if (!state.deletedKeys.has(k)) stored[k] = vals[k];
    state.rows.push({ vals: stored, source_url: res.url, collected_at_utc: timestamp, page: pageNo });
    added++;
  }
  if (changed) renderHead();
  if (added) state.dirty = true;
  return { found: res.rows.length, added };
}

function resetData(keepColumns) {
  state.rows = [];
  state.seen = new Set();
  state.dupes = 0;
  state.pages = [];
  state.pageCounter = 0;
  state.startUrl = '';
  state.stopReason = '';
  state.dirty = false;
  state.pageMeta = null;
  if (!keepColumns) {
    state.columns = [];
    state.deletedKeys = new Set();
    state.kindCounters = {};
    state.volatileKeys = new Set();
  }
  renderHead();
  renderAll();
}

// =============================================================================
// Rendering (textContent only)
// =============================================================================

let renderTimer = null;
function renderSoon() {
  if (renderTimer) return;
  renderTimer = setTimeout(() => {
    renderTimer = null;
    renderAll();
  }, 250);
}

function renderAll() {
  el.statRows.textContent = String(state.rows.length);
  el.statPages.textContent = String(state.pages.length);
  el.statDupes.textContent = String(state.dupes);
  el.statStop.textContent = state.stopReason || '–';
  renderFillRates();
  renderBody();
  el.previewNote.textContent = state.isPreview && state.rows.length
    ? '(auto-preview of this page - not yet collected)'
    : state.rows.length > PREVIEW_ROWS
      ? '(showing first ' + PREVIEW_ROWS + ' of ' + state.rows.length + ' rows)'
      : '';
}

/** Header: one editable name box, fill-rate and delete button per column. */
function renderHead() {
  const tr = document.createElement('tr');
  for (const col of state.columns) {
    const th = document.createElement('th');
    const wrap = document.createElement('div');
    wrap.className = 'colhead';

    const input = document.createElement('input');
    input.type = 'text';
    input.value = col.name;
    input.maxLength = 80;
    input.setAttribute('aria-label', 'Column name');
    input.addEventListener('change', () => renameColumn(col, input));

    const line = document.createElement('div');
    line.className = 'line';
    const fill = document.createElement('span');
    fill.dataset.fillKey = col.key;
    fill.textContent = '';
    const del = document.createElement('button');
    del.type = 'button';
    del.textContent = 'Delete';
    del.title = 'Remove this column from the export';
    del.addEventListener('click', () => deleteColumn(col));
    line.append(fill, del);

    wrap.append(input, line);
    th.appendChild(wrap);
    tr.appendChild(th);
  }
  for (const name of ['source_url', 'collected_at_utc', 'page']) {
    const th = document.createElement('th');
    th.className = 'meta';
    th.textContent = name;
    tr.appendChild(th);
  }
  el.previewHead.replaceChildren(tr);
  renderFillRates();
}

function renderFillRates() {
  const total = state.rows.length;
  for (const span of el.previewHead.querySelectorAll('span[data-fill-key]')) {
    const key = span.dataset.fillKey;
    let filled = 0;
    for (const r of state.rows) if (r.vals[key] !== undefined && r.vals[key] !== '') filled++;
    span.textContent = total ? 'fill ' + Math.round((filled / total) * 100) + '%' : 'fill –';
  }
}

function renderBody() {
  const frag = document.createDocumentFragment();
  const n = Math.min(state.rows.length, PREVIEW_ROWS);
  for (let i = 0; i < n; i++) {
    const r = state.rows[i];
    const tr = document.createElement('tr');
    for (const col of state.columns) {
      const td = document.createElement('td');
      const v = r.vals[col.key] || '';
      td.textContent = v; // never innerHTML
      if (v) td.title = v.slice(0, 500);
      tr.appendChild(td);
    }
    for (const v of [r.source_url, r.collected_at_utc, String(r.page)]) {
      const td = document.createElement('td');
      td.className = 'meta';
      td.textContent = v;
      tr.appendChild(td);
    }
    frag.appendChild(tr);
  }
  el.previewBody.replaceChildren(frag);
}

function renameColumn(col, input) {
  const name = input.value.replace(/[\r\n\t]+/g, ' ').trim();
  if (!name || allNames(col.key).has(name)) {
    input.value = col.name; // revert: empty, duplicate or reserved
    setStatus('Column names must be unique, non-empty, and not source_url / collected_at_utc / page.', true);
    return;
  }
  col.name = name;
  input.value = name;
}

function deleteColumn(col) {
  state.deletedKeys.add(col.key);
  state.columns = state.columns.filter((c) => c !== col);
  for (const r of state.rows) delete r.vals[col.key];
  renderHead();
  renderAll();
}

function setRunning(running) {
  state.running = running;
  for (const b of [el.btnDetect, el.btnCycle, el.btnFindNext, el.btnPickNext, el.btnOnce, el.btnStart,
    el.btnCsv, el.btnJson, el.btnCopy, el.btnClear, el.btnGraph]) {
    b.disabled = running;
  }
  el.btnStop.disabled = !running;
  for (const r of document.querySelectorAll('input[name="mode"]')) r.disabled = running;
  if (!running) refreshAccessUi();
}

// =============================================================================
// Detection / cycling / preview
// =============================================================================

function describeCandidate(s) {
  if (!s || s.count === 0) return 'No repeating structure found on this page.';
  return 'Candidate ' + (s.index + 1) + ' of ' + s.count + ' (' + s.kind + ', ' + s.items + ' items) - outlined in red on the page.';
}

async function detect(opts) {
  try {
    const s = await callTab({ type: 'detect', sig: opts && opts.keepSig ? state.sig : null, scroll: true });
    applyCandidate(s);
    await refreshPreview();
  } catch (err) {
    el.candInfo.textContent = '';
    setStatus('Detect failed: ' + err.message, true);
  }
}

async function cycle() {
  try {
    const s = await callTab({ type: 'cycle' });
    applyCandidate(s);
    await refreshPreview();
  } catch (err) {
    setStatus('Cannot cycle: ' + err.message, true);
  }
}

function applyCandidate(s) {
  const changed = s.sig !== state.sig;
  state.sig = s.sig;
  state.candidateKind = s.kind || '';
  el.candInfo.textContent = describeCandidate(s);
  if (changed && !hasRealData()) resetData(false);
}

/** True once real collected rows exist (as opposed to the auto-preview of page 1). */
function hasRealData() {
  return state.rows.length > 0 && !state.isPreview;
}

/** Show page 1 of the active candidate as a preview (never overrides collected data). */
async function refreshPreview() {
  if (state.running || hasRealData() || !state.sig) return;
  try {
    const res = await callTab({ type: 'extract', sig: state.sig });
    resetData(state.columns.length > 0 && res.matched && state.previewSig === state.sig);
    state.previewSig = state.sig;
    state.isPreview = true;
    if (res.page_meta && typeof res.page_meta === 'object') state.pageMeta = res.page_meta;
    ingest(res, 1, new Date().toISOString());
    state.dirty = false;
    renderAll();
    setStatus('Ready. ' + res.rows.length + ' rows visible on this page.');
  } catch (err) {
    setStatus('Preview failed: ' + err.message, true);
  }
}

// =============================================================================
// Next-button controls
// =============================================================================

async function findNextAuto() {
  try {
    const r = await callTab({ type: 'find-next' });
    if (!r.found) {
      el.nextInfo.textContent = 'No Next control detected. Use "Pick Next button".';
    } else if (r.disabled) {
      el.nextInfo.textContent = 'Found ' + r.label + ' but it looks disabled (last page?).';
    } else {
      el.nextInfo.textContent = 'Auto-detected: ' + r.label + ' (outlined in green).';
    }
  } catch (err) {
    setStatus('Auto-detect failed: ' + err.message, true);
  }
}

async function togglePick() {
  try {
    if (state.picking) {
      await callTab({ type: 'pick-cancel' });
      state.picking = false;
      el.btnPickNext.textContent = 'Pick Next button';
      el.nextInfo.textContent = 'Picking cancelled.';
      return;
    }
    await callTab({ type: 'pick-next' });
    state.picking = true;
    el.btnPickNext.textContent = 'Cancel picking';
    el.nextInfo.textContent = 'Switch to the page, hover the Next control and click it. Esc cancels.';
    chrome.runtime.sendMessage({ type: 'focus-tab', tabId: state.tabId }).catch(() => {});
  } catch (err) {
    setStatus('Cannot start picker: ' + err.message, true);
  }
}

function useAutoNext() {
  state.nextSelector = null;
  el.btnUseAuto.disabled = true;
  el.nextInfo.textContent = 'Auto-detect will be used on every page.';
}

// =============================================================================
// Site access (optional host permission, one origin at a time)
// =============================================================================

async function refreshAccessUi() {
  if (!state.supported) return;
  try {
    const has = await chrome.permissions.contains({ origins: [state.originPattern] });
    el.btnRevoke.disabled = !has || state.running;
    el.accessInfo.textContent = has
      ? 'Site access granted for ' + state.originPattern
      : 'No site access granted (only the one-time "activeTab" grant applies).';
  } catch (_) {
    el.accessInfo.textContent = '';
  }
}

/** Must be called directly from a click handler (needs a user gesture). */
async function requestSiteAccess() {
  const granted = await chrome.permissions.request({ origins: [state.originPattern] });
  if (granted) {
    // Enforce "one origin at a time": drop any other origin we were granted earlier.
    try {
      const all = await chrome.permissions.getAll();
      const others = (all.origins || []).filter((o) => o !== state.originPattern);
      if (others.length) await chrome.permissions.remove({ origins: others });
    } catch (_) { /* best effort */ }
  }
  return granted;
}

async function revokeSiteAccess() {
  try {
    await chrome.permissions.remove({ origins: [state.originPattern] });
  } catch (_) { /* nothing to revoke */ }
  await refreshAccessUi();
}

// =============================================================================
// Crawl
// =============================================================================

function readSettings(mode) {
  let min = parseFloat(el.minDelay.value);
  let max = parseFloat(el.maxDelay.value);
  if (!(min >= 0.5)) min = 1.5;
  if (!(max >= min)) max = Math.max(min, 3.0);
  const maxPages = Math.max(1, Math.min(100000, parseInt(el.maxPages.value, 10) || 50));
  const emptyStop = Math.max(1, Math.min(1000, parseInt(el.emptyStop.value, 10) || 3));
  const scrollWait = Math.max(1, Math.min(60, parseFloat(el.scrollWait.value) || 6));
  el.minDelay.value = String(min);
  el.maxDelay.value = String(max);
  return {
    mode,
    delay_min_seconds: min,
    delay_max_seconds: max,
    max_pages: maxPages,
    stop_after_empty_pages: emptyStop,
    scroll_wait_seconds: scrollWait,
    scroll_style: el.scrollStyle.value,
    next_selector: mode === 'next' ? state.nextSelector : null,
    site_access_requested: mode === 'next' && el.chkAccess.checked,
    auto_revoke_after_crawl: el.chkAutoRevoke.checked,
    candidate_signature: state.sig,
    candidate_kind: state.candidateKind,
  };
}

/** Extract the current page into memory. Returns {found, added, mismatch}. */
async function extractPage() {
  const res = await callTab({ type: 'extract', sig: state.sig });
  if (!res.matched) return { found: 0, added: 0, mismatch: true };
  const pageNo = ++state.pageCounter;
  const ts = new Date().toISOString();
  if (!state.startUrl) state.startUrl = res.url;
  if (res.page_meta && typeof res.page_meta === 'object') state.pageMeta = res.page_meta;
  const { found, added } = ingest(res, pageNo, ts);
  state.pages.push({ page: pageNo, url: res.url, rows: found, new_rows: added, timestamp_utc: ts });
  renderSoon();
  return { found, added, mismatch: false };
}

/** After clicking Next, wait until the page content changes (SPA update or full reload). */
async function waitForPageChange(before, timeoutMs) {
  const t0 = Date.now();
  let unreachable = false;
  let lastEnsure = 0;
  while (Date.now() - t0 < timeoutMs) {
    if (state.stopRequested) return { changed: false };
    await sleep(500);
    let st;
    try {
      st = await callTab({ type: 'status' }, { retry: false });
    } catch (_) {
      unreachable = true;
      if (Date.now() - lastEnsure > 2000) {
        lastEnsure = Date.now();
        chrome.runtime.sendMessage({ type: 'ensure-injected', tabId: state.tabId }).catch(() => {});
      }
      continue;
    }
    unreachable = false;
    if (st.readyState === 'loading') continue;
    if (st.instanceId !== before.instanceId || st.href !== before.href || st.fp !== before.fp) {
      await sleep(700); // let late-rendering content settle
      return { changed: true };
    }
  }
  return { changed: false, unreachable };
}

/** Advance one page. Returns {ok:true} or {ok:false, reason}. */
async function advance(settings) {
  if (settings.mode === 'next') {
    const before = await callTab({ type: 'status' });
    const click = await callTab({ type: 'click-next', selector: settings.next_selector });
    if (!click.clicked) {
      const reasons = {
        no_next_control_found: 'No "Next" control found',
        next_control_disabled: 'Next control is disabled (last page reached)',
        next_link_opens_new_tab: 'Next link opens a new tab (not supported)',
      };
      return { ok: false, reason: reasons[click.reason] || click.reason };
    }
    const w = await waitForPageChange(before, 20000);
    if (state.stopRequested) return { ok: false, reason: 'Stopped by user' };
    if (!w.changed) {
      return {
        ok: false,
        reason: w.unreachable
          ? 'Lost access to the page after navigation (grant site access to survive reloads)'
          : 'Next click had no visible effect after 20 s',
      };
    }
    return { ok: true };
  }
  const r = await callTab({
    type: 'scroll-step',
    direction: settings.mode === 'up' ? 'up' : 'down',
    sig: state.sig,
    style: settings.scroll_style,
    waitMs: settings.scroll_wait_seconds * 1000,
  });
  return { ok: true, grew: r.grew, atEdge: r.atEdge };
}

async function runCrawl(singlePage) {
  if (state.running || !state.supported) return;
  const mode = document.querySelector('input[name="mode"]:checked').value;
  const settings = readSettings(mode);
  state.lastSettings = settings;

  if (!state.sig) {
    setStatus('No data structure selected. Click "Re-detect" first.', true);
    return;
  }
  setRunning(true); // synchronous: blocks double-clicks, keeps the click's user gesture alive

  // chrome.permissions.request needs the user gesture of the button click.
  let accessNote = '';
  if (!singlePage && settings.site_access_requested) {
    try {
      const ok = await requestSiteAccess();
      accessNote = ok ? '' : ' (site access declined: crawl will stop if the page reloads)';
    } catch (err) {
      accessNote = ' (site access request failed)';
    }
  }

  if (state.isPreview) {
    resetData(true); // keep renamed / deleted columns, drop the preview rows
    state.isPreview = false;
  }

  state.stopRequested = false;
  state.stopReason = '';
  chrome.runtime.sendMessage({ type: 'track', tabId: state.tabId, on: !singlePage && mode === 'next' }).catch(() => {});

  let reason = '';
  let emptyStreak = 0;
  try {
    for (let n = 1; ; n++) {
      setStatus('Extracting page ' + n + '...' + accessNote);
      const r = await extractPage();
      if (r.mismatch) {
        reason = 'Selected data structure not found on the page';
        break;
      }
      setStatus('Page ' + n + ': ' + r.found + ' rows, ' + r.added + ' new.' + accessNote);
      emptyStreak = r.added === 0 ? emptyStreak + 1 : 0;

      if (singlePage) { reason = 'Single page extract'; break; }
      if (state.stopRequested) { reason = 'Stopped by user'; break; }
      if (emptyStreak >= settings.stop_after_empty_pages) {
        reason = 'No new rows for ' + settings.stop_after_empty_pages + ' consecutive pages';
        break;
      }
      if (n >= settings.max_pages) { reason = 'Max pages reached (' + settings.max_pages + ')'; break; }

      const delay = settings.delay_min_seconds + Math.random() * (settings.delay_max_seconds - settings.delay_min_seconds);
      setStatus('Page ' + n + ' done (' + r.added + ' new). Waiting ' + delay.toFixed(1) + ' s...');
      await interruptibleSleep(delay * 1000);
      if (state.stopRequested) { reason = 'Stopped by user'; break; }

      const a = await advance(settings);
      if (!a.ok) { reason = a.reason; break; }
    }
  } catch (err) {
    reason = 'Error: ' + err.message;
  }

  state.stopReason = reason;
  chrome.runtime.sendMessage({ type: 'track', tabId: state.tabId, on: false }).catch(() => {});
  if (settings.auto_revoke_after_crawl && !singlePage) await revokeSiteAccess();
  setRunning(false);
  renderAll();
  setStatus('Finished: ' + reason + '. ' + state.rows.length + ' rows collected.', /^Error|Lost access/.test(reason));
}

// =============================================================================
// Export (CSV / JSON / clipboard) + collection log
// =============================================================================

/**
 * CSV formula-injection defense: if the first non-whitespace character is
 * = + - @ (or the cell starts with TAB / CR), prefix a single quote so
 * spreadsheet software treats the cell as text.
 */
function neutralizeFormula(value) {
  const s = String(value == null ? '' : value);
  if (/^[\t\r]/.test(s) || /^\s*[=+\-@]/.test(s)) return "'" + s;
  return s;
}

/** RFC 4180 field: always quoted, embedded quotes doubled. */
function csvField(value) {
  return '"' + neutralizeFormula(value).replace(/"/g, '""') + '"';
}

function exportColumns() {
  return state.columns.map((c) => c.name).concat(['source_url', 'collected_at_utc', 'page']);
}

function rowCells(r) {
  return state.columns.map((c) => r.vals[c.key] || '').concat([r.source_url, r.collected_at_utc, String(r.page)]);
}

function buildCsv() {
  const lines = [exportColumns().map(csvField).join(',')];
  for (const r of state.rows) lines.push(rowCells(r).map(csvField).join(','));
  return lines.join('\r\n') + '\r\n'; // RFC 4180: CRLF line endings
}

function buildJson() {
  const names = exportColumns();
  const records = state.rows.map((r) => {
    const obj = {};
    rowCells(r).forEach((v, i) => { obj[names[i]] = i === names.length - 1 ? r.page : v; });
    return obj;
  });
  return JSON.stringify(records, null, 2) + '\n';
}

function buildTsv() {
  const clean = (v) => neutralizeFormula(v).replace(/[\t\r\n]+/g, ' ');
  const lines = [exportColumns().map(clean).join('\t')];
  for (const r of state.rows) lines.push(rowCells(r).map(clean).join('\t'));
  return lines.join('\n');
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function utcStamp() {
  return new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function baseFileName() {
  let name = el.fileName.value.trim().replace(/\.(csv|json)$/i, '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '');
  if (!name) {
    let host = 'page';
    try { host = new URL(state.pageUrl).hostname.replace(/[^A-Za-z0-9.-]/g, '_'); } catch (_) { /* keep default */ }
    name = 'opencapture_' + host + '_' + utcStamp();
  }
  return name.slice(0, 100);
}

/** Save bytes through a Blob URL + <a download>: no "downloads" permission needed. */
function saveBytes(bytes, filename, mime) {
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

async function exportFile(format) {
  if (state.running) return;
  if (!state.rows.length) {
    el.exportInfo.textContent = 'Nothing to export yet.';
    return;
  }
  if (state.isPreview) {
    state.isPreview = false; // exporting the preview = a single-page extract
    state.stopReason = state.stopReason || 'Single page extract';
    if (!state.lastSettings) state.lastSettings = readSettings(document.querySelector('input[name="mode"]:checked').value);
  }
  const base = baseFileName();
  const enc = new TextEncoder();
  let bytes;
  let ext;
  let mime;
  if (format === 'csv') {
    const body = enc.encode(buildCsv());
    bytes = new Uint8Array(3 + body.length);
    bytes.set([0xef, 0xbb, 0xbf], 0); // UTF-8 BOM, included in the hash
    bytes.set(body, 3);
    ext = 'csv';
    mime = 'text/csv;charset=utf-8';
  } else {
    bytes = enc.encode(buildJson());
    ext = 'json';
    mime = 'application/json';
  }

  const filename = base + '.' + ext;
  const hash = await sha256Hex(bytes);
  const log = {
    tool_name: TOOL_NAME,
    tool_version: TOOL_VERSION,
    log_generated_utc: new Date().toISOString(),
    start_url: state.startUrl || state.pageUrl,
    case_note: el.caseNote.value,
    crawl_settings: state.lastSettings,
    page_meta: state.pageMeta,
    pages_visited: state.pages,
    total_rows_exported: state.rows.length,
    stop_reason: state.stopReason || 'Not crawled (single page)',
    columns_exported: exportColumns(),
    exported_file: {
      file_name: filename,
      format: format,
      size_bytes: bytes.length,
      sha256: hash,
      sha256_covers: format === 'csv'
        ? 'exact file bytes, including the 3-byte UTF-8 BOM'
        : 'exact file bytes',
    },
  };

  saveBytes(bytes, filename, mime);
  await sleep(500); // avoid Chrome coalescing the two downloads
  saveBytes(enc.encode(JSON.stringify(log, null, 2) + '\n'), base + '_log.json', 'application/json');

  state.dirty = false;
  el.exportInfo.textContent = 'Saved ' + filename + ' and ' + base + '_log.json (SHA-256 ' + hash.slice(0, 16) + '...).';
}

async function copyToClipboard() {
  if (!state.rows.length) {
    el.exportInfo.textContent = 'Nothing to copy yet.';
    return;
  }
  try {
    await navigator.clipboard.writeText(buildTsv());
    state.dirty = false;
    el.exportInfo.textContent = 'Copied ' + state.rows.length + ' rows (tab-separated) to the clipboard.';
  } catch (err) {
    el.exportInfo.textContent = 'Clipboard copy failed: ' + err.message;
  }
}

// =============================================================================
// Graph export (Gephi Lite: nodes.csv + edges.csv + optional .gexf)
// =============================================================================

function rowVal(r, key) {
  return (r.vals && r.vals[key]) || '';
}

function splitMulti(value) {
  return String(value || '')
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
}

function defangDomain(host) {
  return String(host || '').replace(/\./g, '[.]');
}

function normalizeHandleToken(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  const m = s.match(/@?([A-Za-z][A-Za-z0-9_]{3,})/);
  if (!m) return null;
  return { id: m[1].toLowerCase(), label: '@' + m[1], handle: m[1] };
}

function parseForwardedFrom(raw) {
  const s = String(raw || '').trim();
  if (!s || /^\(forwarded/i.test(s)) return null;
  const urlMatch = s.match(/https?:\/\/(?:t\.me|telegram\.me)\/([A-Za-z][A-Za-z0-9_]{3,})/i);
  if (urlMatch) {
    return { id: urlMatch[1].toLowerCase(), label: '@' + urlMatch[1], handle: urlMatch[1] };
  }
  return normalizeHandleToken(s);
}

function xmlEscape(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Build directed graph from captured Telegram (or compatible) rows.
 * Node Id values are stable lowercase handles / registrable hosts.
 */
function buildGraph(opts) {
  const defang = !!(opts && opts.defang);
  const anonymize = !!(opts && opts.anonymize);

  const nodes = new Map(); // id -> {id, label, type, posts}
  const edges = new Map(); // key -> edge
  const accountKey = []; // [{alias, handle, id}] when anonymizing
  const anonMap = new Map(); // handle id -> Account X
  let anonCount = 0;

  function ensureNode(id, label, type) {
    let n = nodes.get(id);
    if (!n) {
      n = { id, label, type, posts: 0 };
      nodes.set(id, n);
    } else {
      if (type === 'telegram_channel' && n.type === 'telegram_handle') n.type = 'telegram_channel';
      if (type === 'telegram_bot' && n.type !== 'telegram_bot') n.type = 'telegram_bot';
      if (!n.label && label) n.label = label;
    }
    return n;
  }

  function bumpNode(id) {
    const n = nodes.get(id);
    if (n) n.posts++;
  }

  function aliasForHandle(id, label) {
    if (!anonymize) return label;
    if (anonMap.has(id)) return anonMap.get(id);
    const letter = anonCount < 26
      ? String.fromCharCode(65 + anonCount)
      : String(anonCount + 1);
    anonCount++;
    const alias = 'Account ' + letter;
    anonMap.set(id, alias);
    accountKey.push({ alias, handle: label, id });
    return alias;
  }

  function addEdge(source, target, edgeType, when, evidenceUrl) {
    if (!source || !target || source === target) return;
    const key = source + '\u0001' + target + '\u0001' + edgeType;
    let e = edges.get(key);
    if (!e) {
      e = {
        Source: source,
        Target: target,
        Type: 'Directed',
        edge_type: edgeType,
        Weight: 0,
        first_seen: when || '',
        last_seen: when || '',
        evidence: [],
      };
      edges.set(key, e);
    }
    e.Weight++;
    if (when) {
      if (!e.first_seen || when < e.first_seen) e.first_seen = when;
      if (!e.last_seen || when > e.last_seen) e.last_seen = when;
    }
    if (evidenceUrl && e.evidence.length < 5 && !e.evidence.includes(evidenceUrl)) {
      e.evidence.push(evidenceUrl);
    }
  }

  for (const r of state.rows) {
    const channelRaw = rowVal(r, 'tg:channel');
    const channel = normalizeHandleToken(channelRaw);
    if (!channel) continue;
    ensureNode(channel.id, channel.label, 'telegram_channel');
    bumpNode(channel.id);

    const when = rowVal(r, 'tg:posted_at') || r.collected_at_utc || '';
    const evidence = rowVal(r, 'tg:post_url') || '';

    const fwd = parseForwardedFrom(rowVal(r, 'tg:forwarded_from'));
    if (fwd) {
      ensureNode(fwd.id, fwd.label, 'telegram_channel');
      bumpNode(fwd.id);
      addEdge(channel.id, fwd.id, 'forwarded_from', when, evidence);
    }

    for (const m of splitMulti(rowVal(r, 'tg:mentions'))) {
      const h = normalizeHandleToken(m);
      if (!h || h.id === channel.id) continue;
      ensureNode(h.id, h.label, 'telegram_handle');
      bumpNode(h.id);
      addEdge(channel.id, h.id, 'mentions', when, evidence);
    }

    for (const b of splitMulti(rowVal(r, 'tg:bots'))) {
      const h = normalizeHandleToken(b);
      if (!h) continue;
      ensureNode(h.id, h.label, 'telegram_bot');
      bumpNode(h.id);
      addEdge(channel.id, h.id, 'links_bot', when, evidence);
    }

    for (const d of splitMulti(rowVal(r, 'tg:domains'))) {
      const host = String(d).toLowerCase().trim();
      if (!host) continue;
      const id = 'domain:' + host;
      const label = defang ? defangDomain(host) : host;
      ensureNode(id, label, 'domain');
      bumpNode(id);
      addEdge(channel.id, id, 'links_domain', when, evidence);
    }
  }

  // Apply anonymization to telegram_handle labels (and edge endpoints stay as ids).
  const nodeRows = [];
  for (const n of nodes.values()) {
    let label = n.label;
    if (n.type === 'telegram_handle') label = aliasForHandle(n.id, n.label);
    nodeRows.push({
      Id: n.id,
      Label: label,
      type: n.type,
      posts: n.posts,
    });
  }
  nodeRows.sort((a, b) => a.Id.localeCompare(b.Id));

  const edgeRows = Array.from(edges.values()).map((e) => ({
    Source: e.Source,
    Target: e.Target,
    Type: e.Type,
    edge_type: e.edge_type,
    Weight: e.Weight,
    first_seen: e.first_seen,
    last_seen: e.last_seen,
    evidence: e.evidence.join(' '),
  }));
  edgeRows.sort((a, b) =>
    a.Source.localeCompare(b.Source) ||
    a.Target.localeCompare(b.Target) ||
    a.edge_type.localeCompare(b.edge_type)
  );

  return { nodeRows, edgeRows, accountKey };
}

function buildCsvFromObjects(rows, columns) {
  const lines = [columns.map(csvField).join(',')];
  for (const r of rows) {
    lines.push(columns.map((c) => csvField(r[c] == null ? '' : r[c])).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}

function buildGexf(nodeRows, edgeRows) {
  const lines = [];
  lines.push('<?xml version="1.0" encoding="UTF-8"?>');
  lines.push('<gexf xmlns="http://gexf.net/1.3" version="1.3">');
  lines.push('  <meta lastmodifieddate="' + xmlEscape(new Date().toISOString().slice(0, 10)) + '">');
  lines.push('    <creator>' + xmlEscape(TOOL_NAME) + '</creator>');
  lines.push('    <description>OpenCapture-OSINT graph export</description>');
  lines.push('  </meta>');
  lines.push('  <graph mode="static" defaultedgetype="directed">');
  lines.push('    <attributes class="node">');
  lines.push('      <attribute id="0" title="type" type="string"/>');
  lines.push('      <attribute id="1" title="posts" type="integer"/>');
  lines.push('    </attributes>');
  lines.push('    <attributes class="edge">');
  lines.push('      <attribute id="0" title="edge_type" type="string"/>');
  lines.push('      <attribute id="1" title="first_seen" type="string"/>');
  lines.push('      <attribute id="2" title="last_seen" type="string"/>');
  lines.push('      <attribute id="3" title="evidence" type="string"/>');
  lines.push('    </attributes>');
  lines.push('    <nodes>');
  for (const n of nodeRows) {
    lines.push(
      '      <node id="' + xmlEscape(n.Id) + '" label="' + xmlEscape(n.Label) + '">' +
      '<attvalues>' +
      '<attvalue for="0" value="' + xmlEscape(n.type) + '"/>' +
      '<attvalue for="1" value="' + xmlEscape(String(n.posts)) + '"/>' +
      '</attvalues></node>'
    );
  }
  lines.push('    </nodes>');
  lines.push('    <edges>');
  edgeRows.forEach((e, i) => {
    lines.push(
      '      <edge id="' + i + '" source="' + xmlEscape(e.Source) + '" target="' + xmlEscape(e.Target) +
      '" weight="' + xmlEscape(String(e.Weight)) + '">' +
      '<attvalues>' +
      '<attvalue for="0" value="' + xmlEscape(e.edge_type) + '"/>' +
      '<attvalue for="1" value="' + xmlEscape(e.first_seen) + '"/>' +
      '<attvalue for="2" value="' + xmlEscape(e.last_seen) + '"/>' +
      '<attvalue for="3" value="' + xmlEscape(e.evidence) + '"/>' +
      '</attvalues></edge>'
    );
  });
  lines.push('    </edges>');
  lines.push('  </graph>');
  lines.push('</gexf>');
  lines.push('');
  return lines.join('\n');
}

function utf8BomCsvBytes(csvText) {
  const enc = new TextEncoder();
  const body = enc.encode(csvText);
  const bytes = new Uint8Array(3 + body.length);
  bytes.set([0xef, 0xbb, 0xbf], 0);
  bytes.set(body, 3);
  return bytes;
}

async function exportGraph() {
  if (state.running) return;
  if (!state.rows.length) {
    el.exportInfo.textContent = 'Nothing to export yet.';
    return;
  }
  const hasTg = state.rows.some((r) => rowVal(r, 'tg:channel'));
  if (!hasTg) {
    el.exportInfo.textContent = 'Graph export needs Telegram-mode rows (tg:channel column). Capture a t.me/s/… page first.';
    return;
  }
  if (state.isPreview) {
    state.isPreview = false;
    state.stopReason = state.stopReason || 'Single page extract';
    if (!state.lastSettings) state.lastSettings = readSettings(document.querySelector('input[name="mode"]:checked').value);
  }

  const defang = el.chkDefang.checked;
  const anonymize = el.chkAnonHandles.checked;
  const { nodeRows, edgeRows, accountKey } = buildGraph({ defang, anonymize });
  if (!nodeRows.length) {
    el.exportInfo.textContent = 'No graph nodes could be built from the captured rows.';
    return;
  }

  const base = baseFileName() + '_graph';
  const enc = new TextEncoder();
  const nodeCols = ['Id', 'Label', 'type', 'posts'];
  const edgeCols = ['Source', 'Target', 'Type', 'edge_type', 'Weight', 'first_seen', 'last_seen', 'evidence'];
  const nodesBytes = utf8BomCsvBytes(buildCsvFromObjects(nodeRows, nodeCols));
  const edgesBytes = utf8BomCsvBytes(buildCsvFromObjects(edgeRows, edgeCols));
  const gexfText = buildGexf(nodeRows, edgeRows);
  const gexfBytes = enc.encode(gexfText);

  const files = [
    { file_name: base + '_nodes.csv', format: 'csv', bytes: nodesBytes, sha256_covers: 'exact file bytes, including the 3-byte UTF-8 BOM' },
    { file_name: base + '_edges.csv', format: 'csv', bytes: edgesBytes, sha256_covers: 'exact file bytes, including the 3-byte UTF-8 BOM' },
    { file_name: base + '.gexf', format: 'gexf', bytes: gexfBytes, sha256_covers: 'exact file bytes' },
  ];

  let keyBytes = null;
  if (anonymize && accountKey.length) {
    keyBytes = enc.encode(JSON.stringify({
      note: 'PRIVATE mapping of anonymized Account labels back to Telegram handles. Keep offline.',
      generated_utc: new Date().toISOString(),
      accounts: accountKey,
    }, null, 2) + '\n');
    files.push({
      file_name: base + '_account_key.json',
      format: 'json',
      bytes: keyBytes,
      sha256_covers: 'exact file bytes',
      private: true,
    });
  }

  const exported = [];
  for (const f of files) {
    exported.push({
      file_name: f.file_name,
      format: f.format,
      size_bytes: f.bytes.length,
      sha256: await sha256Hex(f.bytes),
      sha256_covers: f.sha256_covers,
      private: !!f.private,
    });
  }

  const log = {
    tool_name: TOOL_NAME,
    tool_version: TOOL_VERSION,
    log_generated_utc: new Date().toISOString(),
    start_url: state.startUrl || state.pageUrl,
    case_note: el.caseNote.value,
    crawl_settings: state.lastSettings,
    page_meta: state.pageMeta,
    pages_visited: state.pages,
    total_rows_exported: state.rows.length,
    stop_reason: state.stopReason || 'Not crawled (single page)',
    export_kind: 'graph',
    graph_options: {
      defang_domains: defang,
      anonymize_non_channel_handles: anonymize,
      node_count: nodeRows.length,
      edge_count: edgeRows.length,
    },
    exported_files: exported,
  };

  // Stagger downloads so Chrome does not coalesce them.
  const mimeFor = (fmt) =>
    fmt === 'csv' ? 'text/csv;charset=utf-8'
      : fmt === 'gexf' ? 'application/xml'
        : 'application/json';
  for (let i = 0; i < files.length; i++) {
    if (i) await sleep(450);
    saveBytes(files[i].bytes, files[i].file_name, mimeFor(files[i].format));
  }
  await sleep(450);
  saveBytes(enc.encode(JSON.stringify(log, null, 2) + '\n'), base + '_log.json', 'application/json');

  state.dirty = false;
  el.exportInfo.textContent =
    'Saved graph: ' + nodeRows.length + ' nodes, ' + edgeRows.length + ' edges (' +
    files.map((f) => f.file_name).join(', ') + ', ' + base + '_log.json).';
}

// =============================================================================
// Wiring
// =============================================================================

function currentMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

function onModeChange() {
  el.nextControls.hidden = currentMode() !== 'next';
}

function init() {
  const params = new URLSearchParams(location.search);
  state.tabId = parseInt(params.get('tabId'), 10);
  state.pageUrl = params.get('url') || '';
  const injectError = params.get('injectError') || '';

  try {
    const u = new URL(state.pageUrl);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      state.supported = true;
      state.origin = u.origin;
      state.originPattern = u.protocol + '//' + u.hostname + '/*';
    }
  } catch (_) { /* unsupported */ }

  el.target.textContent = state.pageUrl.slice(0, 120);
  // Site-specific crawl defaults.
  try {
    const u = new URL(state.pageUrl);
    if (/(^|\.)(x|twitter)\.com$/i.test(u.hostname)) {
      // Virtualized feeds need screen-sized scroll steps, or posts get skipped.
      el.scrollStyle.value = 'viewport';
      document.querySelector('input[name="mode"][value="down"]').checked = true;
    } else if (/(^|\.)(t\.me|telegram\.me)$/i.test(u.hostname) && /^\/s\//i.test(u.pathname)) {
      // Public channel previews load older posts above the fold.
      document.querySelector('input[name="mode"][value="up"]').checked = true;
    }
  } catch (_) { /* unsupported URL, handled below */ }

  if (!state.supported || Number.isNaN(state.tabId)) {
    setStatus('This page cannot be captured (only http/https pages are supported).', true);
    for (const b of document.querySelectorAll('button')) b.disabled = true;
    return;
  }
  if (injectError) {
    setStatus('Could not attach to the page: ' + injectError, true);
  }

  el.btnDetect.addEventListener('click', () => detect());
  el.btnCycle.addEventListener('click', cycle);
  el.btnClearOutline.addEventListener('click', () => callTab({ type: 'clear-highlight' }).catch(() => {}));
  el.btnFindNext.addEventListener('click', findNextAuto);
  el.btnPickNext.addEventListener('click', togglePick);
  el.btnUseAuto.addEventListener('click', useAutoNext);
  el.btnRevoke.addEventListener('click', revokeSiteAccess);
  el.btnOnce.addEventListener('click', () => runCrawl(true));
  el.btnStart.addEventListener('click', () => runCrawl(false));
  el.btnStop.addEventListener('click', () => {
    state.stopRequested = true;
    setStatus('Stopping...');
  });
  el.btnCsv.addEventListener('click', () => exportFile('csv'));
  el.btnJson.addEventListener('click', () => exportFile('json'));
  el.btnGraph.addEventListener('click', () => exportGraph());
  el.btnCopy.addEventListener('click', copyToClipboard);
  el.btnClear.addEventListener('click', () => {
    if (!state.rows.length || confirm('Discard all collected rows? This cannot be undone.')) {
      state.isPreview = false;
      resetData(false);
      detect();
    }
  });
  for (const r of document.querySelectorAll('input[name="mode"]')) r.addEventListener('change', onModeChange);
  onModeChange();

  // Messages pushed by the content script (picker results, new page contexts).
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== chrome.runtime.id || !sender.tab || sender.tab.id !== state.tabId || !msg) return;
    if (msg.type === 'next-picked') {
      state.picking = false;
      state.nextSelector = String(msg.selector || '');
      el.btnPickNext.textContent = 'Pick Next button';
      el.btnUseAuto.disabled = false;
      el.nextInfo.textContent = 'Picked: ' + String(msg.label || '').slice(0, 80);
      chrome.windows.getCurrent().then((w) => chrome.windows.update(w.id, { focused: true })).catch(() => {});
    } else if (msg.type === 'pick-cancelled') {
      state.picking = false;
      el.btnPickNext.textContent = 'Pick Next button';
      el.nextInfo.textContent = 'Picking cancelled.';
    }
  });

  // Warn before closing with unexported data; tidy the page outline on exit.
  window.addEventListener('beforeunload', (e) => {
    if (state.dirty && state.rows.length) {
      e.preventDefault();
      e.returnValue = '';
    }
  });
  window.addEventListener('pagehide', () => {
    chrome.runtime.sendMessage({ type: 'relay', tabId: state.tabId, payload: { type: 'clear-highlight' } }).catch(() => {});
    chrome.runtime.sendMessage({ type: 'track', tabId: state.tabId, on: false }).catch(() => {});
  });

  renderHead();
  renderAll();
  refreshAccessUi();
  detect();
}

init();
