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
 *
 * Crawl commands go directly to the target tab via chrome.tabs.sendMessage
 * (and chrome.scripting.executeScript for re-injection). The background worker
 * is not on the hot path, so a service-worker sleep mid-crawl cannot abort it.
 */
'use strict';

const TOOL_NAME = 'OpenCapture-OSINT';
const TOOL_VERSION = chrome.runtime.getManifest().version;
const RESERVED_NAMES = new Set(['source_url', 'collected_at_utc', 'page']);
const PREVIEW_ROWS = 200;
const IDEMPOTENT_COMMANDS = new Set(['status', 'extract', 'scroll-step']);
const CHANNEL_CLOSED_RE =
  /Receiving end does not exist|Could not establish connection|message channel closed|The message port closed/i;

const $ = (id) => document.getElementById(id);
const el = {
  target: $('target'), btnDetect: $('btnDetect'), btnCycle: $('btnCycle'), btnClearOutline: $('btnClearOutline'),
  candInfo: $('candInfo'), btnFindNext: $('btnFindNext'), btnPickNext: $('btnPickNext'), btnUseAuto: $('btnUseAuto'),
  nextInfo: $('nextInfo'), nextControls: $('nextControls'),
  minDelay: $('minDelay'), maxDelay: $('maxDelay'), maxPages: $('maxPages'), emptyStop: $('emptyStop'),
  scrollWait: $('scrollWait'), scrollStyle: $('scrollStyle'), chkAccess: $('chkAccess'), chkAutoRevoke: $('chkAutoRevoke'),
  btnRevoke: $('btnRevoke'), accessInfo: $('accessInfo'), caseNote: $('caseNote'), dedupeBy: $('dedupeBy'),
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
  volatileKeys: new Set(),// columns excluded from the dedupe fingerprint (live counters)
  dedupeByKey: '',        // when set, fingerprint uses only this column
  rows: [],               // [{vals:{key:value}, source_url, collected_at_utc, page}]
  seen: new Set(),        // content fingerprints from earlier pages/steps (dedupe)
  dupes: 0,               // re-sightings skipped against earlier pages/steps
  pages: [],              // pages_visited for the collection log
  pageCounter: 0,
  startUrl: '',
  stopReason: '',
  isPreview: false,       // true while rows are just the auto-preview of page 1
  dirty: false,           // unexported data exists
  csvNeutralizedCells: 0, // cells that received a leading ' on the last CSV/TSV build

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

/**
 * Stable fingerprint of a row's CONTENT columns only (the provenance columns
 * source_url / collected_at_utc / page are never part of `vals`).
 * Canonical JSON is stored directly in a Set (no control-char join / hash).
 * Returns '' for an empty row.
 */
function fingerprint(vals) {
  if (state.dedupeByKey) {
    const v = vals[state.dedupeByKey];
    if (v === '' || v == null) return '';
    return JSON.stringify({ [state.dedupeByKey]: v });
  }
  const keys = Object.keys(vals)
    .filter((k) => vals[k] !== '' && !state.volatileKeys.has(k))
    .sort();
  if (!keys.length) return '';
  const obj = {};
  for (const k of keys) obj[k] = vals[k];
  return JSON.stringify(obj);
}

function dedupeExcludedColumns() {
  return state.columns
    .filter((c) => state.volatileKeys.has(c.key))
    .map((c) => c.name);
}

function dedupeRule() {
  if (state.dedupeByKey) {
    const col = state.columns.find((c) => c.key === state.dedupeByKey);
    return {
      mode: 'column',
      column_key: state.dedupeByKey,
      column_name: col ? col.name : state.dedupeByKey,
      scope: 'against_earlier_pages_only',
    };
  }
  return {
    mode: 'all_stable_columns',
    excluded_columns: dedupeExcludedColumns(),
    scope: 'against_earlier_pages_only',
  };
}

// =============================================================================
// Talking to the page (direct tab messaging; background only for assist)
// =============================================================================

async function injectIntoTab() {
  try {
    await chrome.scripting.executeScript({
      target: { tabId: state.tabId },
      files: ['content.js'],
    });
    return { ok: true };
  } catch (err) {
    // Fall back to the background worker (same API; useful if the gesture path differs).
    try {
      const e = await chrome.runtime.sendMessage({ type: 'ensure-injected', tabId: state.tabId });
      if (e && e.ok) return { ok: true };
      return { ok: false, error: (e && e.error) || String((err && err.message) || err) };
    } catch (err2) {
      return { ok: false, error: String((err2 && err2.message) || err2 || err.message || err) };
    }
  }
}

/**
 * Send a command to the content script.
 * - Re-injects once if the content script is missing.
 * - Retries idempotent commands (status / extract / scroll-step) once on channel close.
 */
async function callTab(payload, opts) {
  const options = opts || {};
  const allowInjectRetry = options.retry !== false;
  const allowChannelRetry = options.channelRetried !== true && IDEMPOTENT_COMMANDS.has(payload.type);

  try {
    const res = await chrome.tabs.sendMessage(state.tabId, payload);
    if (res && res.ok === false) throw new Error(res.error || 'page reported an error');
    return res;
  } catch (err) {
    const msg = String((err && err.message) || err);
    if (CHANNEL_CLOSED_RE.test(msg)) {
      if (allowInjectRetry) {
        const inj = await injectIntoTab();
        if (inj.ok) return callTab(payload, { retry: false, channelRetried: options.channelRetried });
        throw new Error('Cannot reach the page (no site access?): ' + (inj.error || msg));
      }
      if (allowChannelRetry) {
        await sleep(50);
        return callTab(payload, { retry: false, channelRetried: true });
      }
    }
    throw new Error(msg);
  }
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

/**
 * Add one page of extracted rows.
 * Identical rows on the *same* page/step are kept; only fingerprints from
 * earlier pages/scroll steps cause a re-sighting skip.
 */
function ingest(res, pageNo, timestamp) {
  const changed = registerColumns(res.columns);
  let added = 0;
  const pageFingerprints = new Set();
  for (const vals of res.rows) {
    const fp = fingerprint(vals);
    if (!fp) continue;
    if (state.seen.has(fp)) {
      state.dupes++;
      continue;
    }
    pageFingerprints.add(fp);
    const stored = {};
    for (const k of Object.keys(vals)) if (!state.deletedKeys.has(k)) stored[k] = vals[k];
    state.rows.push({ vals: stored, source_url: res.url, collected_at_utc: timestamp, page: pageNo });
    added++;
  }
  for (const fp of pageFingerprints) state.seen.add(fp);
  if (changed) {
    renderHead();
    refreshDedupeByOptions();
  }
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
  state.csvNeutralizedCells = 0;
  state.pageMeta = null;
  if (!keepColumns) {
    state.columns = [];
    state.deletedKeys = new Set();
    state.kindCounters = {};
    state.volatileKeys = new Set();
    state.dedupeByKey = '';
  }
  renderHead();
  refreshDedupeByOptions();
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

/** Header: editable name, fill-rate, exclude-from-dedupe toggle, delete. */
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

    const volLabel = document.createElement('label');
    volLabel.className = 'vol';
    volLabel.title = 'Exclude this column from the dedupe fingerprint (for live counters / relative times)';
    const vol = document.createElement('input');
    vol.type = 'checkbox';
    vol.checked = state.volatileKeys.has(col.key);
    vol.setAttribute('aria-label', 'Exclude from dedupe');
    vol.addEventListener('change', () => {
      if (vol.checked) state.volatileKeys.add(col.key);
      else state.volatileKeys.delete(col.key);
    });
    const volText = document.createElement('span');
    volText.textContent = 'exclude from dedupe';
    volLabel.append(vol, volText);

    const del = document.createElement('button');
    del.type = 'button';
    del.textContent = 'Delete';
    del.title = 'Remove this column from the export';
    del.addEventListener('click', () => deleteColumn(col));
    line.append(fill, volLabel, del);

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

function refreshDedupeByOptions() {
  const prev = state.dedupeByKey || el.dedupeBy.value || '';
  const frag = document.createDocumentFragment();
  const opt0 = document.createElement('option');
  opt0.value = '';
  opt0.textContent = 'All stable columns (exclude toggled)';
  frag.appendChild(opt0);
  for (const col of state.columns) {
    const opt = document.createElement('option');
    opt.value = col.key;
    opt.textContent = col.name + ' only';
    frag.appendChild(opt);
  }
  el.dedupeBy.replaceChildren(frag);
  if (prev && state.columns.some((c) => c.key === prev)) {
    el.dedupeBy.value = prev;
    state.dedupeByKey = prev;
  } else {
    el.dedupeBy.value = '';
    state.dedupeByKey = '';
  }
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
  refreshDedupeByOptions();
}

function deleteColumn(col) {
  state.deletedKeys.add(col.key);
  state.columns = state.columns.filter((c) => c !== col);
  state.volatileKeys.delete(col.key);
  if (state.dedupeByKey === col.key) state.dedupeByKey = '';
  for (const r of state.rows) delete r.vals[col.key];
  renderHead();
  refreshDedupeByOptions();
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
  el.dedupeBy.disabled = running;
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
    const ts = new Date().toISOString();
    const { found, added } = ingest(res, 1, ts);
    // Keep pages_visited ready so a preview export has accurate metadata.
    state.pages = [{ page: 1, url: res.url, rows: found, new_rows: added, timestamp_utc: ts }];
    state.pageCounter = 1;
    state.startUrl = res.url;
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

async function otherCaptureWindowCount() {
  try {
    const r = await chrome.runtime.sendMessage({ type: 'other-capture-windows', tabId: state.tabId });
    return (r && r.ok && r.count) || 0;
  } catch (_) {
    return 0;
  }
}

/** Must be called directly from a click handler (needs a user gesture). */
async function requestSiteAccess() {
  const others = await otherCaptureWindowCount();
  if (others > 0) {
    const ok = confirm(
      'Another OpenCapture window is open. Granting access for this origin removes any other ' +
        'origin this extension was granted, which can interrupt a crawl in the other window.\n\n' +
        'Continue and request access for ' + state.originPattern + '?'
    );
    if (!ok) return false;
  }

  const granted = await chrome.permissions.request({ origins: [state.originPattern] });
  if (granted) {
    // Enforce "one origin at a time": drop any other origin we were granted earlier.
    try {
      const all = await chrome.permissions.getAll();
      const drop = (all.origins || []).filter((o) => o !== state.originPattern);
      if (drop.length) {
        if (others > 0) {
          const ok = confirm(
            'This will revoke site access for: ' + drop.join(', ') +
              '\n\nThat may stop a crawl in another capture window. Revoke those origins?'
          );
          if (ok) await chrome.permissions.remove({ origins: drop });
        } else {
          await chrome.permissions.remove({ origins: drop });
        }
      }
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
  state.dedupeByKey = el.dedupeBy.value || '';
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
    dedupe: dedupeRule(),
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
        injectIntoTab().catch(() => {});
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
 * CSV formula-injection defense.
 * Neutralize when the first char is TAB/CR, the first non-whitespace char is
 * = + - @, the value has leading whitespace before a formula marker, or it
 * contains a newline-then-= smuggle. Strict plain numbers like -5 or +1.5%
 * are left alone. Returns { text, neutralized }.
 */
function neutralizeFormula(value) {
  const s = String(value == null ? '' : value);
  if (/^[+-]?\d+([.,]\d+)*%?$/.test(s)) return { text: s, neutralized: false };
  if (/^[\t\r]/.test(s) || /^\s*[=+\-@]/.test(s) || /\n\s*[=+\-@]/.test(s)) {
    return { text: "'" + s, neutralized: true };
  }
  return { text: s, neutralized: false };
}

/** RFC 4180 field: always quoted, embedded quotes doubled. */
function csvField(value, counter) {
  const n = neutralizeFormula(value);
  if (n.neutralized && counter && typeof counter === 'object') counter.count++;
  return '"' + n.text.replace(/"/g, '""') + '"';
}

function exportColumns() {
  return state.columns.map((c) => c.name).concat(['source_url', 'collected_at_utc', 'page']);
}

function rowCells(r) {
  return state.columns.map((c) => r.vals[c.key] || '').concat([r.source_url, r.collected_at_utc, String(r.page)]);
}

function buildCsv() {
  const counter = { count: 0 };
  const lines = [exportColumns().map((v) => csvField(v, counter)).join(',')];
  for (const r of state.rows) lines.push(rowCells(r).map((v) => csvField(v, counter)).join(','));
  state.csvNeutralizedCells = counter.count;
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
  const counter = { count: 0 };
  const clean = (v) => {
    const n = neutralizeFormula(v);
    if (n.neutralized) counter.count++;
    return n.text.replace(/[\t\r\n]+/g, ' ');
  };
  const lines = [exportColumns().map(clean).join('\t')];
  for (const r of state.rows) lines.push(rowCells(r).map(clean).join('\t'));
  state.csvNeutralizedCells = counter.count;
  return lines.join('\n');
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function utcStamp() {
  return new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

/**
 * Base file name (no extension). Custom names get a UTC timestamp suffix so
 * CSV and JSON exports in the same second cannot collide on the companion log.
 */
function baseFileName() {
  let custom = el.fileName.value.trim().replace(/\.(csv|json)$/i, '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '');
  if (custom) return (custom + '_' + utcStamp()).slice(0, 120);
  let host = 'page';
  try { host = new URL(state.pageUrl).hostname.replace(/[^A-Za-z0-9.-]/g, '_'); } catch (_) { /* keep default */ }
  return ('opencapture_' + host + '_' + utcStamp()).slice(0, 120);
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

function preparePreviewExport() {
  if (!state.isPreview) return;
  state.isPreview = false;
  state.stopReason = 'Single page extract (preview export)';
  state.lastSettings = {
    mode: 'preview-export',
    delay_min_seconds: null,
    delay_max_seconds: null,
    max_pages: 1,
    stop_after_empty_pages: null,
    scroll_wait_seconds: null,
    scroll_style: null,
    next_selector: null,
    site_access_requested: false,
    auto_revoke_after_crawl: el.chkAutoRevoke.checked,
    candidate_signature: state.sig,
    candidate_kind: state.candidateKind,
    dedupe: dedupeRule(),
  };
  if (!state.pages.length && state.rows.length) {
    const first = state.rows[0];
    state.pages = [{
      page: 1,
      url: first.source_url,
      rows: state.rows.length,
      new_rows: state.rows.length,
      timestamp_utc: first.collected_at_utc,
    }];
    state.startUrl = state.startUrl || first.source_url;
    state.pageCounter = 1;
  }
}

async function exportFile(format) {
  if (state.running) return;
  if (!state.rows.length) {
    el.exportInfo.textContent = 'Nothing to export yet.';
    return;
  }
  preparePreviewExport();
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
    state.csvNeutralizedCells = 0;
    bytes = enc.encode(buildJson());
    ext = 'json';
    mime = 'application/json';
  }

  const filename = base + '.' + ext;
  const logName = base + '.' + ext + '.log.json';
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
    dedupe: {
      rule: dedupeRule(),
      excluded_columns: dedupeExcludedColumns(),
      re_sightings: state.dupes,
      duplicates_skipped: state.dupes, // alias kept for older readers
    },
    csv_neutralized_cells: format === 'csv' ? state.csvNeutralizedCells : 0,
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
  saveBytes(enc.encode(JSON.stringify(log, null, 2) + '\n'), logName, 'application/json');

  state.dirty = false;
  el.exportInfo.textContent = 'Saved ' + filename + ' and ' + logName + ' (SHA-256 ' + hash.slice(0, 16) + '...).';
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

function buildCsvFromObjects(rows, columns, counter) {
  const lines = [columns.map((c) => csvField(c, counter)).join(',')];
  for (const r of rows) {
    lines.push(columns.map((c) => csvField(r[c] == null ? '' : r[c], counter)).join(','));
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
  preparePreviewExport();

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
  const graphNeutralized = { count: 0 };
  const nodesBytes = utf8BomCsvBytes(buildCsvFromObjects(nodeRows, nodeCols, graphNeutralized));
  const edgesBytes = utf8BomCsvBytes(buildCsvFromObjects(edgeRows, edgeCols, graphNeutralized));
  state.csvNeutralizedCells = graphNeutralized.count;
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
    dedupe: {
      rule: dedupeRule(),
      excluded_columns: dedupeExcludedColumns(),
      re_sightings: state.dupes,
      duplicates_skipped: state.dupes,
    },
    csv_neutralized_cells: state.csvNeutralizedCells,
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
  const logName = base + '.graph.log.json';
  saveBytes(enc.encode(JSON.stringify(log, null, 2) + '\n'), logName, 'application/json');

  state.dirty = false;
  el.exportInfo.textContent =
    'Saved graph: ' + nodeRows.length + ' nodes, ' + edgeRows.length + ' edges (' +
    files.map((f) => f.file_name).join(', ') + ', ' + logName + ').';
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
  el.dedupeBy.addEventListener('change', () => {
    state.dedupeByKey = el.dedupeBy.value || '';
  });
  for (const r of document.querySelectorAll('input[name="mode"]')) r.addEventListener('change', onModeChange);
  onModeChange();

  // Messages pushed by the content script (picker results).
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

  // Re-inject after navigations from this window so a sleeping service worker
  // cannot drop Next-mode re-attachment mid-crawl.
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (tabId !== state.tabId || changeInfo.status !== 'complete') return;
    if (!state.running) return;
    const mode = document.querySelector('input[name="mode"]:checked');
    if (!mode || mode.value !== 'next') return;
    injectIntoTab().catch(() => {});
  });

  // Warn before closing with unexported data; tidy the page outline on exit.
  window.addEventListener('beforeunload', (e) => {
    if (state.dirty && state.rows.length) {
      e.preventDefault();
      e.returnValue = '';
    }
  });
  window.addEventListener('pagehide', () => {
    chrome.tabs.sendMessage(state.tabId, { type: 'clear-highlight' }).catch(() => {});
    chrome.runtime.sendMessage({ type: 'track', tabId: state.tabId, on: false }).catch(() => {});
  });

  renderHead();
  refreshDedupeByOptions();
  renderAll();
  refreshAccessUi();
  detect();
}

init();
