#!/usr/bin/env node
/**
 * Unit tests for OpenCapture-OSINT pure logic.
 * Mirrors implementations in window.js / content.js — keep in sync when changing those.
 *
 * Run: node tests/unit.mjs
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('ok  -', name);
  } catch (err) {
    console.error('FAIL -', name);
    console.error(err);
    process.exitCode = 1;
  }
}

// ---------------------------------------------------------------------------
// Mirrors of production helpers
// ---------------------------------------------------------------------------

const collapse = (s) =>
  String(s == null ? '' : s)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim();

function neutralizeFormula(value) {
  const s = String(value == null ? '' : value);
  if (/^[+-]?\d+([.,]\d+)*%?$/.test(s)) return { text: s, neutralized: false };
  if (/^[\t\r]/.test(s) || /^\s*[=+\-@]/.test(s) || /\n\s*[=+\-@]/.test(s)) {
    return { text: "'" + s, neutralized: true };
  }
  return { text: s, neutralized: false };
}

function fingerprint(vals, { volatileKeys = new Set(), dedupeByKey = '' } = {}) {
  if (dedupeByKey) {
    const v = vals[dedupeByKey];
    if (v === '' || v == null) return '';
    return JSON.stringify({ [dedupeByKey]: v });
  }
  const keys = Object.keys(vals)
    .filter((k) => vals[k] !== '' && !volatileKeys.has(k))
    .sort();
  if (!keys.length) return '';
  const obj = {};
  for (const k of keys) obj[k] = vals[k];
  return JSON.stringify(obj);
}

function ingestPages(pages, opts = {}) {
  const seen = new Set();
  let dupes = 0;
  const rows = [];
  for (let pageNo = 0; pageNo < pages.length; pageNo++) {
    const pageFingerprints = new Set();
    for (const vals of pages[pageNo]) {
      const fp = fingerprint(vals, opts);
      if (!fp) continue;
      if (seen.has(fp)) {
        dupes++;
        continue;
      }
      pageFingerprints.add(fp);
      rows.push({ vals, page: pageNo + 1 });
    }
    for (const fp of pageFingerprints) seen.add(fp);
  }
  return { rows, dupes };
}

function withKindSuffix(hint, suffix) {
  const h = String(hint || '').trim();
  if (!h) return '';
  if (new RegExp('(?:^|\\s)' + suffix + '$', 'i').test(h)) return h;
  return h + ' ' + suffix;
}

function logFileName(base, ext) {
  return base + '.' + ext + '.log.json';
}

function baseFileName(custom, utcStamp) {
  let name = String(custom || '')
    .trim()
    .replace(/\.(csv|json)$/i, '')
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^\.+/, '');
  if (name) return (name + '_' + utcStamp).slice(0, 120);
  return ('opencapture_page_' + utcStamp).slice(0, 120);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test('collapse strips C0 controls except tab/newline (which become spaces)', () => {
  assert.equal(collapse('a\u0000b\u0007c'), 'abc');
  assert.equal(collapse('a\tb\nc'), 'a b c');
  assert.equal(collapse('  hello\u001f  world  '), 'hello world');
});

test('CSV neutralization exempts plain numbers', () => {
  for (const v of ['-5', '+1', '42', '1,234.5', '3.14%', '+1.5%', '0']) {
    const r = neutralizeFormula(v);
    assert.equal(r.neutralized, false, v);
    assert.equal(r.text, v, v);
  }
});

test('CSV neutralization still catches formulas and markers', () => {
  const cases = [
    '=HYPERLINK("http://x","y")',
    '+cmd|calc',
    '-1+1',
    '@SUM(A1)',
    '\t=1+1',
    '\r=1',
    '  =1+1',
    'hello\n=CMD()',
  ];
  for (const v of cases) {
    const r = neutralizeFormula(v);
    assert.equal(r.neutralized, true, JSON.stringify(v));
    assert.equal(r.text[0], "'", JSON.stringify(v));
  }
  assert.equal(neutralizeFormula('plain text').neutralized, false);
});

test('dedupe keeps same-page duplicates, drops cross-page re-sightings', () => {
  const page1 = [
    { title: 'A', views: '1' },
    { title: 'A', views: '1' }, // legitimate same-page duplicate
    { title: 'B', views: '2' },
  ];
  const page2 = [
    { title: 'A', views: '9' }, // re-sighting if views excluded
    { title: 'C', views: '3' },
  ];
  const volatileKeys = new Set(['views']);
  const { rows, dupes } = ingestPages([page1, page2], { volatileKeys });
  assert.equal(rows.length, 4); // A, A, B on p1 + C on p2
  assert.equal(dupes, 1); // A re-sighted on p2
  assert.equal(rows.filter((r) => r.vals.title === 'A').length, 2);
});

test('dedupe-by-column ignores other fields', () => {
  const pages = [
    [{ id: '1', text: 'hello', views: '1' }],
    [{ id: '1', text: 'HELLO EDITED', views: '99' }],
    [{ id: '2', text: 'other', views: '1' }],
  ];
  const { rows, dupes } = ingestPages(pages, { dedupeByKey: 'id' });
  assert.equal(rows.length, 2);
  assert.equal(dupes, 1);
  assert.equal(rows[0].vals.text, 'hello');
});

test('fingerprint uses canonical JSON (no control-char join collisions)', () => {
  // Previously k\u0001v\u0002 joined strings could collide across key/value boundaries.
  const a = fingerprint({ 'a\u0001b': 'c' });
  const b = fingerprint({ a: 'b\u0001c' });
  assert.notEqual(a, b);
  assert.equal(a, JSON.stringify({ 'a\u0001b': 'c' }));
  // Volatile keys excluded
  const v = fingerprint(
    { id: '1', views: '10' },
    { volatileKeys: new Set(['views']) }
  );
  assert.equal(v, JSON.stringify({ id: '1' }));
});

test('SHA-256 covers CSV bytes including UTF-8 BOM', () => {
  const enc = new TextEncoder();
  const body = enc.encode('"a","b"\r\n"1","2"\r\n');
  const bytes = new Uint8Array(3 + body.length);
  bytes.set([0xef, 0xbb, 0xbf], 0);
  bytes.set(body, 3);
  const hash = createHash('sha256').update(Buffer.from(bytes)).digest('hex');
  assert.equal(hash.length, 64);
  // Without BOM must differ
  const noBom = createHash('sha256').update(Buffer.from(body)).digest('hex');
  assert.notEqual(hash, noBom);
  assert.equal(bytes[0], 0xef);
  assert.equal(bytes[1], 0xbb);
  assert.equal(bytes[2], 0xbf);
});

test('log filename is <base>.<ext>.log.json; custom names get UTC stamp', () => {
  assert.equal(logFileName('opencapture_x_20260101T000000Z', 'csv'), 'opencapture_x_20260101T000000Z.csv.log.json');
  assert.equal(logFileName('opencapture_x_20260101T000000Z', 'json'), 'opencapture_x_20260101T000000Z.json.log.json');
  const stamped = baseFileName('mycase', '20261211T224400Z');
  assert.equal(stamped, 'mycase_20261211T224400Z');
  // CSV and JSON with same custom name get distinct log paths via extension infix
  assert.notEqual(logFileName(stamped, 'csv'), logFileName(stamped, 'json'));
});

test('withKindSuffix avoids doubled column names', () => {
  assert.equal(withKindSuffix('Product', 'link'), 'Product link');
  assert.equal(withKindSuffix('link', 'link'), 'link');
  assert.equal(withKindSuffix('Product link', 'link'), 'Product link');
  assert.equal(withKindSuffix('', 'link'), '');
});

test('log schema fields present in window.js export builder', () => {
  const src = readFileSync(join(root, 'window.js'), 'utf8');
  for (const needle of [
    're_sightings',
    'csv_neutralized_cells',
    'excluded_columns',
    "'.' + ext + '.log.json'",
    'against_earlier_pages_only',
    'preparePreviewExport',
  ]) {
    assert.ok(src.includes(needle), 'window.js missing ' + needle);
  }
});

test('content.js uses clobber-proof guard and row-scoped Next skip', () => {
  const src = readFileSync(join(root, 'content.js'), 'utf8');
  assert.ok(src.includes('globalThis.__openCaptureOsint === true'));
  assert.ok(src.includes('active.items.some'));
  assert.ok(!src.includes("active.container.contains(el)"));
  assert.ok(!src.includes("type: 'content-ready'"));
  assert.ok(src.includes('function visibleText'));
});

test('manifest CSP and description tightened', () => {
  const man = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));
  const csp = man.content_security_policy.extension_pages;
  for (const part of ["object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'", "connect-src 'none'"]) {
    assert.ok(csp.includes(part), part);
  }
  assert.match(man.description, /No extension network access/);
  assert.match(man.description, /SHA-256/);
});

test('privacy: no network APIs in extension JS', () => {
  for (const file of ['window.js', 'content.js', 'background.js']) {
    const src = readFileSync(join(root, file), 'utf8');
    assert.equal(src.match(/\bfetch\s*\(/g), null, file + ' fetch');
    assert.equal(src.match(/XMLHttpRequest/g), null, file + ' XHR');
    assert.equal(src.match(/\bWebSocket\b/g), null, file + ' WS');
    assert.equal(src.match(/sendBeacon/g), null, file + ' beacon');
  }
  const win = readFileSync(join(root, 'window.js'), 'utf8');
  assert.equal(win.match(/\.innerHTML\s*=/g), null, 'window.js innerHTML assignment');
});

test('window.js callTab talks to tabs directly with idempotent retry', () => {
  const src = readFileSync(join(root, 'window.js'), 'utf8');
  assert.ok(src.includes('chrome.tabs.sendMessage'));
  assert.ok(src.includes('chrome.scripting.executeScript'));
  assert.ok(src.includes("IDEMPOTENT_COMMANDS"));
  assert.ok(!src.includes("type: 'relay'"));
});

test('background avoids duplicate windows via URL inspection', () => {
  const src = readFileSync(join(root, 'background.js'), 'utf8');
  assert.ok(src.includes('findCaptureWindowForTab'));
  assert.ok(src.includes('other-capture-windows'));
  assert.ok(!src.includes("case 'relay'"));
});

test('auto-revoke defaults to on in window.html', () => {
  const html = readFileSync(join(root, 'window.html'), 'utf8');
  assert.ok(/id="chkAutoRevoke"[^>]*checked/.test(html) || /checked[^>]*id="chkAutoRevoke"/.test(html));
  assert.ok(html.includes('Re-sightings'));
  assert.ok(html.includes('id="dedupeBy"'));
});

test('LICENSE and docs exist', () => {
  assert.ok(readFileSync(join(root, 'LICENSE'), 'utf8').includes('MIT License'));
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  assert.ok(readme.includes('OPSEC Boundaries'));
  assert.ok(readme.includes('Verification'));
  assert.ok(!readme.includes('replacement for Instant Data Scraper'));
  assert.ok(!readme.includes('## Manual test checklist'));
  const sec = readFileSync(join(root, 'SECURITY.md'), 'utf8');
  assert.ok(sec.includes('object-src'));
  assert.ok(sec.includes('clobbered DOM id'));
});

test('merge keeps Telegram adapter and graph log naming', () => {
  const content = readFileSync(join(root, 'content.js'), 'utf8');
  assert.ok(content.includes('IS_TG_PREVIEW'));
  assert.ok(content.includes('extractTelegramPost'));
  const win = readFileSync(join(root, 'window.js'), 'utf8');
  assert.ok(win.includes("base + '.graph.log.json'"));
  assert.ok(win.includes('page_meta: state.pageMeta'));
});

console.log('\n' + passed + ' tests passed');
if (process.exitCode) {
  console.error('Some tests failed');
  process.exit(1);
}
