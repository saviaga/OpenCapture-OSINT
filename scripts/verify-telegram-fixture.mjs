#!/usr/bin/env node
/**
 * Offline check that fixtures/telegram_channel.html matches the selectors and
 * field rules used by content.js's Telegram adapter. Run from repo root:
 *   node scripts/verify-telegram-fixture.mjs
 * Requires jsdom (dev-only; not shipped with the extension):
 *   npm install jsdom --no-save
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const root = join(dirname(fileURLToPath(import.meta.url)), '..');

let JSDOM;
try {
  ({ JSDOM } = require(join('/tmp/node_modules/jsdom')));
} catch (_) {
  try {
    ({ JSDOM } = require('jsdom'));
  } catch (err) {
    console.error('Install jsdom first: npm install jsdom --no-save');
    process.exit(1);
  }
}

const html = readFileSync(join(root, 'fixtures/telegram_channel.html'), 'utf8');
const dom = new JSDOM(html, { url: 'https://t.me/s/fixture_channel' });
const { window } = dom;
const { document, location } = window;

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

assert(/(^|\.)(t\.me)$/i.test(location.hostname), 'fixture URL host');
assert(/^\/s\/fixture_channel/i.test(location.pathname), 'fixture URL path');

const posts = [...document.querySelectorAll('.tgme_widget_message.js-widget_message[data-post]')];
assert(posts.length === 3, 'expected 3 data-post messages, got ' + posts.length);

const title = document.querySelector('.tgme_channel_info_header_title');
assert(title && /Fixture Channel/.test(title.textContent), 'channel title');
const subs = [...document.querySelectorAll('.tgme_channel_info_counter')]
  .find((c) => /subscriber/i.test((c.querySelector('.counter_type') || {}).textContent || ''));
assert(subs && /12\.3K/.test(subs.textContent), 'subscriber count');

// --- Minimal mirror of adapter field rules (keep in sync with content.js) ---
const collapse = (s) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
const ALLOWED = new Set(['http:', 'https:', 'mailto:', 'tel:']);
function safeUrl(raw) {
  try {
    const u = new URL(raw, location.href);
    return ALLOWED.has(u.protocol) ? u.href : '';
  } catch (_) {
    return '';
  }
}
function registrableHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  return parts.slice(-2).join('.');
}
function parseTelegramHref(href) {
  const u = safeUrl(href);
  if (!u) return null;
  const url = new URL(u);
  if (!/(^|\.)(t\.me|telegram\.me)$/i.test(url.hostname)) return null;
  const parts = url.pathname.split('/').filter(Boolean);
  if (!parts.length) return null;
  const head = parts[0].toLowerCase();
  if (/^(s|joinchat|addstickers|share|proxy|socks|iv|login|setlanguage|c)$/.test(head)) return null;
  if (!/^[A-Za-z][A-Za-z0-9_]{3,}$/.test(parts[0])) return null;
  return {
    handle: parts[0],
    handleKey: parts[0].toLowerCase(),
    postId: parts[1] && /^\d+$/.test(parts[1]) ? parts[1] : '',
    isBot: /bot$/i.test(parts[0]) || url.searchParams.has('start') || url.searchParams.has('startapp'),
  };
}

function extract(msgEl) {
  const dataPost = msgEl.getAttribute('data-post') || '';
  const [channel, postId] = dataPost.split('/');
  const dateA = msgEl.querySelector('a.tgme_widget_message_date[href]');
  const timeEl = dateA && dateA.querySelector('time');
  let textEl = null;
  for (const t of msgEl.querySelectorAll('.tgme_widget_message_text.js-message_text')) {
    if (t.classList.contains('js-message_reply_text') || t.closest('.tgme_widget_message_reply')) continue;
    textEl = t;
    break;
  }
  const text = textEl ? collapse(textEl.textContent) : '';
  const fwdName = msgEl.querySelector('.tgme_widget_message_forwarded_from_name');
  let forwarded = '';
  if (fwdName) {
    const fwdUrl = safeUrl(fwdName.href);
    const parsed = fwdUrl ? parseTelegramHref(fwdUrl) : null;
    forwarded = parsed ? '@' + parsed.handle + ' ' + fwdUrl.split('?')[0] : collapse(fwdName.textContent);
  }
  const mentions = [];
  const bots = [];
  const domains = [];
  const links = [];
  const mentionSeen = new Set();
  const botSeen = new Set();
  const domainSeen = new Set();
  const linkSeen = new Set();
  const consider = (handle, isBot) => {
    const key = handle.toLowerCase();
    if (!key || key === channel.toLowerCase()) return;
    if (isBot || /bot$/i.test(handle)) {
      if (!botSeen.has(key)) { botSeen.add(key); bots.push('@' + handle); }
      return;
    }
    if (!mentionSeen.has(key)) { mentionSeen.add(key); mentions.push('@' + handle); }
  };
  const bubble = msgEl.querySelector('.tgme_widget_message_bubble') || msgEl;
  for (const a of bubble.querySelectorAll('a[href]')) {
    if (a.closest('.tgme_widget_message_footer, .tgme_widget_message_user, .tgme_widget_message_author, .tgme_widget_message_forwarded_from, .tgme_widget_message_reply, .tgme_widget_message_date')) continue;
    const href = safeUrl(a.href);
    if (!href) continue;
    const url = new URL(href);
    if (/(^|\.)(t\.me|telegram\.me)$/i.test(url.hostname)) {
      const parsed = parseTelegramHref(href);
      if (!parsed) continue;
      if (parsed.handleKey === channel.toLowerCase() && parsed.postId) continue;
      consider(parsed.handle, parsed.isBot);
      continue;
    }
    if (url.protocol === 'http:' || url.protocol === 'https:') {
      if (!linkSeen.has(href)) { linkSeen.add(href); links.push(href); }
      const host = registrableHost(url.hostname);
      if (host && !domainSeen.has(host)) { domainSeen.add(host); domains.push(host); }
    } else if (url.protocol === 'mailto:' || url.protocol === 'tel:') {
      if (!linkSeen.has(href)) { linkSeen.add(href); links.push(href); }
    }
  }
  const views = collapse((msgEl.querySelector('.tgme_widget_message_views') || {}).textContent || '');
  return {
    channel: '@' + channel,
    post_id: postId,
    post_url: dateA ? safeUrl(dateA.href) : '',
    posted_at: timeEl ? collapse(timeEl.getAttribute('datetime') || '') : '',
    text,
    forwarded_from: forwarded,
    mentions: mentions.join('; '),
    bots: bots.join('; '),
    domains: domains.join('; '),
    links: links.join('; '),
    views,
  };
}

const rows = posts.map(extract);

assert(rows[0].post_id === '101', 'post 101 id');
assert(rows[0].mentions.includes('@allied_news') && rows[0].mentions.includes('@side_group') && rows[0].mentions.includes('@alice_osint'), 'post 101 mentions: ' + rows[0].mentions);
assert(rows[0].bots.includes('@ArchiveHelperBot'), 'post 101 bot');
assert(rows[0].domains.includes('example.com'), 'post 101 domain, got ' + rows[0].domains);
assert(!rows[0].mentions.includes('@fixture_channel'), 'self handle not in mentions');
assert(!rows[0].domains.includes('t.me'), 't.me not in domains');

assert(rows[1].forwarded_from.includes('@source_channel'), 'forwarded_from: ' + rows[1].forwarded_from);
assert(rows[1].bots.includes('@AlertBot'), 'forwarded post bot');
assert(rows[1].domains.includes('example.org'), 'forwarded post domain');

assert(rows[2].links.includes('mailto:tips@example.com'), 'mailto kept in links');
assert(!rows[2].mentions, 'no spurious mentions on post 103: ' + rows[2].mentions);

// Graph-shaped expectations (mirrors window.js buildGraph rules)
const nodes = new Set();
const edges = [];
for (const r of rows) {
  const ch = r.channel.slice(1).toLowerCase();
  nodes.add('ch:' + ch);
  if (r.forwarded_from) {
    const m = r.forwarded_from.match(/@([A-Za-z0-9_]+)/);
    if (m) { nodes.add('ch:' + m[1].toLowerCase()); edges.push(['forwarded_from', m[1].toLowerCase()]); }
  }
  for (const x of r.mentions.split('; ').filter(Boolean)) {
    nodes.add('h:' + x.slice(1).toLowerCase());
    edges.push(['mentions', x.slice(1).toLowerCase()]);
  }
  for (const x of r.bots.split('; ').filter(Boolean)) {
    nodes.add('b:' + x.slice(1).toLowerCase());
    edges.push(['links_bot', x.slice(1).toLowerCase()]);
  }
  for (const x of r.domains.split('; ').filter(Boolean)) {
    nodes.add('d:' + x);
    edges.push(['links_domain', x]);
  }
}
assert(edges.some((e) => e[0] === 'forwarded_from' && e[1] === 'source_channel'), 'graph forward edge');
assert(edges.some((e) => e[0] === 'links_bot' && e[1] === 'archivehelperbot'), 'graph bot edge');
assert(edges.some((e) => e[0] === 'links_domain' && e[1] === 'example.com'), 'graph domain edge');
assert(edges.some((e) => e[0] === 'mentions' && e[1] === 'alice_osint'), 'graph mention edge');

console.log('OK: Telegram fixture extracted ' + rows.length + ' posts; ' +
  nodes.size + ' graph node keys, ' + edges.length + ' edges.');
console.log(JSON.stringify(rows.map((r) => ({
  post_id: r.post_id,
  forwarded_from: r.forwarded_from,
  mentions: r.mentions,
  bots: r.bots,
  domains: r.domains,
})), null, 2));
