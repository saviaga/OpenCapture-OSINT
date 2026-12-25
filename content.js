/*
 * OpenCapture-OSINT - content.js
 *
 * Injected on demand (never declared in the manifest). Runs in Chrome's
 * ISOLATED world: page scripts cannot see or modify anything in here.
 *
 * It only READS the page (plus: sets an outline style on a couple of elements,
 * scrolls, and clicks the "Next" control when told to). It never sends page
 * data anywhere except back to the OpenCapture-OSINT window via
 * chrome.runtime messaging. No network APIs are used.
 *
 * Commands (sent by the capture window via chrome.tabs.sendMessage):
 *   detect {sig, scroll}   find candidates, highlight best / the one matching sig
 *   cycle  {scroll}        highlight the next-ranked candidate
 *   extract {sig}          extract all rows of the active candidate
 *   status                 cheap fingerprint used to notice "page changed"
 *   find-next              auto-detect and outline the Next control
 *   pick-next / pick-cancel interactive picker
 *   click-next {selector}  click the picked / auto-detected Next control
 *   scroll-step {direction, sig, waitMs}
 *   clear-highlight
 */
(() => {
  'use strict';

  // Guard against double injection (background re-injects after navigations,
  // and the window may ask for injection "just in case").
  // Use strict === true so a page-clobbered id (e.g. <a id="__openCaptureOsint">)
  // which is truthy but not boolean true cannot disable the content script.
  if (globalThis.__openCaptureOsint === true) return;
  globalThis.__openCaptureOsint = true;

  // ===========================================================================
  // Constants and small helpers
  // ===========================================================================

  const INSTANCE_ID = Math.random().toString(36).slice(2);
  const MAX_ELEMENTS_SCANNED = 30000; // bound work on hostile / gigantic pages
  const MAX_ITEMS = 20000;
  const MAX_FIELDS_PER_ITEM = 80;
  const MAX_CELL_LENGTH = 5000;
  const MAX_CANDIDATES = 8;
  const OUTLINE_CANDIDATE = '2px solid red';
  const OUTLINE_NEXT = '2px dashed #0a8a4a';
  const OUTLINE_HOVER = '2px dashed #1a73e8';

  const SKIP_TAGS = new Set([
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD', 'META', 'LINK', 'IFRAME',
    'OBJECT', 'EMBED', 'CANVAS', 'SELECT', 'OPTION', 'DATALIST', 'TEXTAREA',
  ]);
  // Elements that may sit inside a "text unit" without breaking it into columns.
  const FORMAT_TAGS = new Set([
    'A', 'B', 'I', 'EM', 'STRONG', 'U', 'S', 'MARK', 'BR', 'CODE', 'SUB', 'SUP',
    'WBR', 'SMALL',
  ]);
  const IGNORED_CLASS_TOKENS = new Set([
    'odd', 'even', 'first', 'last', 'active', 'selected', 'current', 'hover',
    'focus', 'open', 'show', 'hidden', 'visible', 'loading', 'loaded',
  ]);
  const ALLOWED_URL_PROTOCOLS = new Set(['http:', 'https:', 'mailto:', 'tel:']);

  // Site adapters are selected from the open tab's location only (no network).
  const IS_X_SITE = /(^|\.)(x|twitter)\.com$/i.test(location.hostname);
  const IS_TG_HOST = /(^|\.)(t\.me|telegram\.me)$/i.test(location.hostname);
  const IS_TG_PREVIEW = IS_TG_HOST && /^\/s\/[^/]+/i.test(location.pathname);

  /** Normalize whitespace and strip C0 controls except tab/newline (those collapse to space). */
  const collapse = (s) =>
    String(s == null ? '' : s)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  const clip = (s) => (s.length > MAX_CELL_LENGTH ? s.slice(0, MAX_CELL_LENGTH) : s);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /**
   * Visible text only: skips script/style/hidden nodes, treats <br> as a space
   * (textContent would glue "of<br>world" into "ofworld").
   */
  function visibleText(root) {
    if (!root) return '';
    let out = '';
    const walk = (node) => {
      if (node.nodeType === 3) {
        out += node.nodeValue;
        return;
      }
      if (node.nodeType !== 1) return;
      if (SKIP_TAGS.has(node.tagName) || node instanceof SVGElement) return;
      if (node !== root && !isRendered(node)) return;
      if (node.tagName === 'BR') {
        out += ' ';
        return;
      }
      for (const child of node.childNodes) walk(child);
    };
    walk(root);
    return collapse(out);
  }

  /** Avoid doubled names like "link link" when appending a kind suffix to a hint. */
  function withKindSuffix(hint, suffix) {
    const h = String(hint || '').trim();
    if (!h) return '';
    if (new RegExp('(?:^|\\s)' + suffix + '$', 'i').test(h)) return h;
    return h + ' ' + suffix;
  }

  /** Return an absolute URL only for harmless schemes (drops javascript:, data:, ...). */
  function safeUrl(raw) {
    if (!raw) return '';
    try {
      const u = new URL(raw, location.href);
      return ALLOWED_URL_PROTOCOLS.has(u.protocol) ? u.href : '';
    } catch (_) {
      return '';
    }
  }

  /** True if an element is rendered (not display:none / visibility:hidden etc.). */
  function isRendered(el) {
    if (typeof el.checkVisibility === 'function') {
      return el.checkVisibility({ visibilityProperty: true, opacityProperty: false });
    }
    return !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  }

  function classTokens(el) {
    const raw = el.getAttribute('class') || '';
    return raw.split(/\s+/).filter((c) => c && !/\d/.test(c) && !IGNORED_CLASS_TOKENS.has(c.toLowerCase()));
  }

  /** Signature of a candidate's container (path of up to 4 ancestors) + item shape. */
  function candidateSig(container, itemSig) {
    const parts = [];
    let cur = container;
    for (let i = 0; i < 4 && cur && cur !== document.body; i++) {
      parts.push(cur.tagName + '.' + classTokens(cur).slice(0, 2).join('.'));
      cur = cur.parentElement;
    }
    return parts.join('<') + '|' + itemSig;
  }

  function sendToWindow(msg) {
    try {
      chrome.runtime.sendMessage(msg).catch(() => {});
    } catch (_) {
      /* extension context invalidated (extension reloaded) - nothing to do */
    }
  }

  // ===========================================================================
  // Outline markers (the only visible change we make to the page)
  // ===========================================================================

  const markers = { cand: null, next: null, hover: null };

  function mark(slot, el, css) {
    unmark(slot);
    if (!el) return;
    markers[slot] = {
      el,
      value: el.style.getPropertyValue('outline'),
      priority: el.style.getPropertyPriority('outline'),
    };
    el.style.setProperty('outline', css, 'important');
  }

  function unmark(slot) {
    const m = markers[slot];
    if (!m) return;
    if (m.value) m.el.style.setProperty('outline', m.value, m.priority);
    else m.el.style.removeProperty('outline');
    markers[slot] = null;
  }

  function clearAllMarks() {
    unmark('cand');
    unmark('next');
    unmark('hover');
  }

  // ===========================================================================
  // Candidate detection
  // ===========================================================================

  const state = {
    candidates: [],
    active: 0,
    sig: null,
  };

  /** Rows of a <table> that contain at least one <td>. */
  function tableRows(table) {
    return Array.from(table.rows).filter(
      (tr) => tr.cells.length > 0 && Array.from(tr.cells).some((c) => c.tagName === 'TD')
    );
  }

  /** Header labels for a table, indexed by cell position. */
  function tableHints(table) {
    let headerRow = null;
    if (table.tHead && table.tHead.rows.length) {
      headerRow = table.tHead.rows[table.tHead.rows.length - 1];
    } else {
      headerRow = Array.from(table.rows).find(
        (tr) => tr.cells.length > 0 && Array.from(tr.cells).every((c) => c.tagName === 'TH')
      );
    }
    if (!headerRow) return [];
    return Array.from(headerRow.cells).map((c) => visibleText(c).slice(0, 60));
  }

  function mean(a) {
    return a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
  }

  function sampleItems(items, n) {
    if (items.length <= n) return items;
    const out = [];
    for (let i = 0; i < n; i++) out.push(items[Math.floor((i * items.length) / n)]);
    return out;
  }

  /**
   * Scoring heuristic. Higher = more likely the "main" repeating structure.
   *
   *   score = 10 * log2(items + 1)         more items -> better (diminishing)
   *              * uniformity              share of the container's children that are items
   *              * similarity              items have a similar number of descendants
   *              * contentFactor           items carry text (or at least links / images)
   *              * filled                  share of sampled items that are non-empty
   *              * linkFactor              +15% when items contain links
   *              * navPenalty              x0.5 for link-only short items (menus)
   *              * landmarkPenalty         x0.5 inside nav / header / footer / aside
   *              * areaFactor              big on-screen structures beat tiny ones
   */
  function scoreCandidate(c, childCount) {
    const rect = c.container.getBoundingClientRect();
    if (rect.width < 20 || rect.height < 20) return 0;

    const sample = sampleItems(c.items, 20);
    let textSum = 0;
    let linkSum = 0;
    let imgSum = 0;
    let linkChars = 0;
    let filledCount = 0;
    const descendantCounts = [];

    for (const it of sample) {
      const t = collapse(it.textContent);
      textSum += t.length;
      const links = it.querySelectorAll('a[href]');
      const imgs = it.querySelectorAll('img[src]');
      linkSum += links.length;
      imgSum += imgs.length;
      for (const a of links) linkChars += collapse(a.textContent).length;
      if (t.length >= 2 || links.length || imgs.length) filledCount++;
      descendantCounts.push(it.getElementsByTagName('*').length);
    }

    const m = sample.length;
    const avgText = textSum / m;
    const avgLinks = linkSum / m;
    const avgImgs = imgSum / m;
    const filled = filledCount / m;

    const mu = mean(descendantCounts);
    const sd = Math.sqrt(mean(descendantCounts.map((x) => (x - mu) * (x - mu))));
    const similarity = 1 / (1 + (mu ? sd / mu : 1));

    let contentFactor = Math.min(1, Math.log2(1 + avgText) / Math.log2(61));
    if (avgLinks >= 1 || avgImgs >= 1) contentFactor = Math.max(contentFactor, 0.3);

    const linkDensity = textSum ? linkChars / textSum : 0;
    const navPenalty = linkDensity > 0.9 && avgText < 30 ? 0.5 : 1;
    const landmarkPenalty =
      c.container.closest('nav, header, footer, aside, [role="navigation"], [role="menu"], [role="menubar"]')
        ? 0.5
        : 1;
    const uniformity = c.items.length / Math.max(childCount, c.items.length);
    const viewportArea = Math.max(1, innerWidth * innerHeight);
    const areaFactor = 0.6 + 0.4 * Math.min(1, (rect.width * rect.height) / (viewportArea * 0.25));
    const linkFactor = avgLinks >= 1 ? 1.15 : 1;
    const tableBonus =
      c.kind === 'table' ? 1.2
        : c.kind === 'x-timeline' || c.kind === 'tg-timeline' ? 4
          : 1;

    return (
      10 * Math.log2(c.items.length + 1) * uniformity * similarity * contentFactor *
      filled * linkFactor * navPenalty * landmarkPenalty * areaFactor * tableBonus
    );
  }

  /** Find, score and rank all repeating structures in the page. */
  function findCandidates() {
    const found = [];
    const body = document.body;
    if (!body) return found;

    // --- HTML tables -------------------------------------------------------
    for (const table of body.querySelectorAll('table')) {
      const rows = tableRows(table);
      if (rows.length < 2) continue;
      found.push({
        container: table,
        items: rows,
        kind: 'table',
        itemSig: 'TR',
        childCount: table.rows.length,
        hints: tableHints(table),
      });
    }

    // --- Generic lists / feeds / card grids -------------------------------
    // For every element with >= 3 element children, find the largest group of
    // children that share the same tag + class signature.
    const all = body.querySelectorAll('*');
    const limit = Math.min(all.length, MAX_ELEMENTS_SCANNED);
    for (let i = 0; i < limit; i++) {
      const el = all[i];
      const tag = el.tagName;
      if (SKIP_TAGS.has(tag) || el instanceof SVGElement) continue;
      if (tag === 'TABLE' || tag === 'TBODY' || tag === 'THEAD' || tag === 'TFOOT' || tag === 'TR') continue;
      const kids = el.children;
      if (kids.length < 3) continue;

      // Class names that only some siblings carry (e.g. Telegram's "date_visible")
      // must not split one list into two groups, so only classes shared by at
      // least 60% of the siblings count towards the signature.
      const freq = new Map();
      for (const kid of kids) for (const t of new Set(classTokens(kid))) freq.set(t, (freq.get(t) || 0) + 1);
      const minShare = kids.length * 0.6;

      const groups = new Map();
      for (const kid of kids) {
        if (SKIP_TAGS.has(kid.tagName) || kid instanceof SVGElement) continue;
        const s = kid.tagName + '.' + classTokens(kid).filter((t) => freq.get(t) >= minShare).sort().join('.');
        const g = groups.get(s);
        if (g) g.push(kid);
        else groups.set(s, [kid]);
      }
      let bestSig = null;
      let best = null;
      for (const [s, g] of groups) {
        if (!best || g.length > best.length) {
          best = g;
          bestSig = s;
        }
      }
      if (!best || best.length < 3 || best.length / kids.length < 0.4) continue;
      found.push({
        container: el,
        items: best.length > MAX_ITEMS ? best.slice(0, MAX_ITEMS) : best,
        kind: 'list',
        itemSig: bestSig,
        childCount: kids.length,
        hints: [],
      });
    }

    // --- Grids of linked images (Instagram profiles, galleries, Pinterest ...) ---
    // Posts are often laid out in rows of 3-4 cells, so the rows (not the posts)
    // would be detected as the repeating item. Instead, group the image-links
    // themselves by class signature + first path segment of the URL.
    {
      const linkGroups = new Map();
      const seenAnchors = new Set();
      for (const img of body.querySelectorAll('a[href] img')) {
        const a = img.closest('a[href]');
        if (!a || seenAnchors.has(a)) continue;
        seenAnchors.add(a);
        let seg = '';
        try {
          seg = new URL(a.href, location.href).pathname.split('/')[1] || '';
        } catch (_) { /* ignore unparsable href */ }
        const key = 'A.' + classTokens(a).sort().join('.') + '|/' + seg + '/';
        const g = linkGroups.get(key);
        if (g) g.push(a);
        else linkGroups.set(key, [a]);
        if (seenAnchors.size > MAX_ITEMS) break;
      }
      for (const [key, anchors] of linkGroups) {
        if (anchors.length < 4) continue;
        let container = anchors[0].parentElement;
        while (container && container !== body && !anchors.every((x) => container.contains(x))) {
          container = container.parentElement;
        }
        if (!container) continue;
        found.push({ container, items: anchors, kind: 'list', itemSig: key, childCount: anchors.length, hints: [] });
      }
    }

    // --- X / Twitter timelines ---------------------------------------------
    if (IS_X_SITE) {
      const cells = [];
      const seenCells = new Set();
      for (const art of body.querySelectorAll('article[data-testid="tweet"]')) {
        const cell = art.closest('[data-testid="cellInnerDiv"]') || art;
        if (!seenCells.has(cell)) {
          seenCells.add(cell);
          cells.push(cell);
        }
      }
      if (cells.length >= 1 && cells[0].parentElement) {
        found.push({
          container: cells[0].parentElement,
          items: cells,
          kind: 'x-timeline',
          itemSig: 'X_POST',
          childCount: cells.length,
          hints: [],
        });
      }
    }

    // --- Telegram public channel previews (t.me/s/<channel>) ----------------
    if (IS_TG_PREVIEW) {
      const posts = Array.from(body.querySelectorAll('.tgme_widget_message.js-widget_message[data-post]'));
      if (posts.length >= 1) {
        const container =
          body.querySelector('.tgme_channel_history.js-message_history') ||
          posts[0].closest('.tgme_channel_history') ||
          posts[0].parentElement;
        if (container) {
          found.push({
            container,
            items: posts.length > MAX_ITEMS ? posts.slice(0, MAX_ITEMS) : posts,
            kind: 'tg-timeline',
            itemSig: 'TG_POST',
            childCount: posts.length,
            hints: [],
          });
        }
      }
    }

    // --- Score, de-duplicate by signature, rank ---------------------------
    const bySig = new Map();
    for (const c of found) {
      c.score = scoreCandidate(c, c.childCount);
      if (c.score <= 0) continue;
      c.sig = candidateSig(c.container, c.itemSig);
      const prev = bySig.get(c.sig);
      if (!prev || c.score > prev.score) bySig.set(c.sig, c);
    }
    return Array.from(bySig.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, MAX_CANDIDATES);
  }

  /**
   * Re-detect and pick the candidate matching `sig` (exact first, then "loose":
   * same item shape). Without a sig, keep the current index.
   * Returns { cand, index, matched }.
   */
  function resolveCandidate(sig) {
    state.candidates = findCandidates();
    const list = state.candidates;
    if (!list.length) return { cand: null, index: -1, matched: false };
    if (sig) {
      let idx = list.findIndex((c) => c.sig === sig);
      if (idx < 0) {
        const itemSig = sig.split('|').pop();
        idx = list.findIndex((c) => c.itemSig === itemSig);
      }
      if (idx >= 0) {
        state.active = idx;
        state.sig = list[idx].sig;
        return { cand: list[idx], index: idx, matched: true };
      }
      return { cand: list[0], index: 0, matched: false };
    }
    state.active = Math.min(state.active, list.length - 1);
    state.sig = list[state.active].sig;
    return { cand: list[state.active], index: state.active, matched: true };
  }

  function highlightActive(scrollIntoView) {
    const c = state.candidates[state.active];
    if (!c) {
      unmark('cand');
      return;
    }
    mark('cand', c.container, OUTLINE_CANDIDATE);
    if (scrollIntoView) c.container.scrollIntoView({ block: 'center', inline: 'nearest' });
  }

  function summary(extra) {
    const c = state.candidates[state.active];
    return Object.assign(
      {
        ok: true,
        instanceId: INSTANCE_ID,
        href: location.href,
        count: state.candidates.length,
        index: c ? state.active : -1,
        items: c ? c.items.length : 0,
        kind: c ? c.kind : null,
        sig: c ? c.sig : null,
      },
      extra || {}
    );
  }

  // ===========================================================================
  // Row extraction
  // ===========================================================================

  /** Collector for one item: ordered values + column metadata. */
  function makeCollector() {
    return { vals: {}, meta: [], count: 0 };
  }

  // `volatile` columns (like / view counts) change between sightings of the same
  // item, so the window leaves them out of the dedupe fingerprint.
  // Pass force=true to register a fixed-schema empty cell (Telegram / X adapters).
  function put(col, key, kind, value, hint, volatile, force) {
    if (col.count >= MAX_FIELDS_PER_ITEM) return;
    if (!force && (value === '' || value == null)) return;
    col.vals[key] = clip(value == null ? '' : value);
    col.meta.push({ key, kind, hint: hint || '', volatile: !!volatile });
    col.count++;
  }

  /** Table row: one text column per cell, plus first link / image in each cell. */
  function extractTableRow(tr, hints) {
    const col = makeCollector();
    Array.from(tr.cells).forEach((cell, i) => {
      const hint = hints[i] || '';
      put(col, 'c' + i, 'text', visibleText(cell), hint);
      const a = cell.querySelector('a[href]');
      if (a) put(col, 'c' + i + '@href', 'link', safeUrl(a.href), withKindSuffix(hint, 'link'));
      const img = cell.querySelector('img[src]');
      if (img) {
        put(
          col,
          'c' + i + '@src',
          'image',
          safeUrl(img.currentSrc || img.src),
          withKindSuffix(hint, 'image')
        );
      }
    });
    return col;
  }

  /** True if every descendant is an inline-formatting tag (so the element is one text field). */
  function isTextUnit(el) {
    for (const d of el.getElementsByTagName('*')) {
      if (!FORMAT_TAGS.has(d.tagName)) return false;
    }
    return true;
  }

  /** Generic item: walk the subtree, emit text / link / image / datetime fields keyed by path. */
  function walk(el, path, col, depth) {
    if (depth > 14 || col.count >= MAX_FIELDS_PER_ITEM) return;
    const tag = el.tagName;
    if (SKIP_TAGS.has(tag) || el instanceof SVGElement) return;
    if (!isRendered(el)) return;

    if (tag === 'IMG') {
      put(col, path + '@src', 'image', safeUrl(el.currentSrc || el.src), '');
      put(col, path + '@alt', 'text', collapse(el.getAttribute('alt')), 'image alt');
      return;
    }

    if (tag === 'A' && el.hasAttribute('href')) {
      put(col, path + '@href', 'link', safeUrl(el.href), '');
    }
    if (tag === 'TIME' && el.getAttribute('datetime')) {
      put(col, path + '@datetime', 'text', collapse(el.getAttribute('datetime')), 'datetime');
    }

    if (isTextUnit(el)) {
      put(col, path, 'text', collapse(el.textContent), '');
      // Links nested inside a text paragraph become their own columns.
      if (tag !== 'A') {
        let n = 0;
        for (const a of el.querySelectorAll('a[href]')) {
          put(col, path + '/a' + n + '@href', 'link', safeUrl(a.href), '');
          if (++n >= 3) break;
        }
      }
      return;
    }

    // Mixed content: stray text nodes directly inside this element, then recurse.
    let own = '';
    for (const node of el.childNodes) if (node.nodeType === 3) own += ' ' + node.nodeValue;
    put(col, path + '#t', 'text', collapse(own), '');

    const counters = {};
    for (const kid of el.children) {
      const idx = (counters[kid.tagName] = (counters[kid.tagName] || 0) + 1) - 1;
      walk(kid, path + '/' + kid.tagName.toLowerCase() + idx, col, depth + 1);
    }
  }

  function extractGenericItem(item) {
    const col = makeCollector();
    walk(item, item.tagName.toLowerCase(), col, 0);
    return col;
  }

  // ---------------------------------------------------------------------------
  // X / Twitter adapter. X's markup is obfuscated and its timeline is virtualized
  // (posts leave the DOM when scrolled away), so we read the stable data-testid
  // attributes instead of structural paths.
  // ---------------------------------------------------------------------------

  /** Text of an element with emoji <img alt> restored and <br> as a space. */
  function textWithAlt(root) {
    let out = '';
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (n.nodeType === 3) out += n.nodeValue;
      else if (n.tagName === 'IMG') out += n.getAttribute('alt') || '';
      else if (n.tagName === 'BR') out += ' ';
    }
    return collapse(out);
  }

  function extractTweet(cell) {
    const col = makeCollector();
    const art = cell.matches('article') ? cell : cell.querySelector('article[data-testid="tweet"]');
    if (!art) return col;

    const timeEl = art.querySelector('time');
    const link = timeEl ? timeEl.closest('a[href]') : null;
    const url = link ? safeUrl(link.href) : '';
    const m = url.match(/^https?:\/\/[^/]+\/([^/]+)\/status\/(\d+)/);

    const nameBox = art.querySelector('[data-testid="User-Name"]');
    const nameLink = nameBox ? nameBox.querySelector('a[href]') : null;
    put(col, 'x:author', 'text', nameLink ? textWithAlt(nameLink) : '', 'author');
    put(col, 'x:handle', 'text', m ? '@' + m[1] : '', 'handle');
    put(col, 'x:text', 'text', (() => {
      const t = art.querySelector('[data-testid="tweetText"]');
      return t ? textWithAlt(t) : '';
    })(), 'text');
    put(col, 'x:datetime', 'text', timeEl ? collapse(timeEl.getAttribute('datetime')) : '', 'posted_at');
    put(col, 'x:url', 'link', url, 'post_url');
    put(col, 'x:id', 'text', m ? m[2] : '', 'post_id');

    const tweetTexts = art.querySelectorAll('[data-testid="tweetText"]');
    if (tweetTexts.length > 1) put(col, 'x:quoted', 'text', textWithAlt(tweetTexts[1]), 'quoted_text');
    const ctx = art.querySelector('[data-testid="socialContext"]');
    put(col, 'x:context', 'text', ctx ? textWithAlt(ctx) : '', 'context');

    // Outbound links in the post body (t.co wrappers), without @mentions / #hashtags.
    const first = tweetTexts[0];
    if (first) {
      const urls = [];
      for (const a of first.querySelectorAll('a[href]')) {
        const u = safeUrl(a.href);
        if (u && !/^https?:\/\/(x|twitter)\.com\/(hashtag|search|[^/]+\/?$)/i.test(u)) urls.push(u);
      }
      put(col, 'x:links', 'link', urls.join(' '), 'links');
    }
    const media = [];
    for (const img of art.querySelectorAll('[data-testid="tweetPhoto"] img, [data-testid="videoPlayer"] video[poster]')) {
      const u = safeUrl(img.tagName === 'VIDEO' ? img.getAttribute('poster') : img.currentSrc || img.src);
      if (u) media.push(u);
    }
    put(col, 'x:media', 'image', media.join(' '), 'media_urls');

    const count = (...ids) => {
      for (const id of ids) {
        const b = art.querySelector('[data-testid="' + id + '"]');
        if (b) return collapse(b.textContent);
      }
      return '';
    };
    put(col, 'x:replies', 'text', count('reply'), 'replies', true);
    put(col, 'x:reposts', 'text', count('retweet', 'unretweet'), 'reposts', true);
    put(col, 'x:likes', 'text', count('like', 'unlike'), 'likes', true);
    const views = art.querySelector('a[href*="/analytics"]');
    put(col, 'x:views', 'text', views ? collapse(views.textContent) : '', 'views', true);
    return col;
  }

  // ---------------------------------------------------------------------------
  // Telegram public channel preview adapter (https://t.me/s/<channel>).
  // Reads only the open DOM. Never joins, clicks Join, or loads older pages
  // except via the user-driven Infinite scroll up crawl.
  // ---------------------------------------------------------------------------

  /** Channel handle for the open /s/<channel> page (lowercased, no @). */
  function telegramPageHandle() {
    const m = location.pathname.match(/^\/s\/([A-Za-z0-9_]+)/i);
    if (m) return m[1].toLowerCase();
    const fromMain = document.querySelector('.tgme_main[data-url]');
    if (fromMain) {
      const u = (fromMain.getAttribute('data-url') || '').replace(/^\/+/, '');
      if (/^[A-Za-z0-9_]+$/.test(u)) return u.toLowerCase();
    }
    return '';
  }

  /** Channel header metadata for the collection log (not per-row). */
  function telegramChannelMeta() {
    const handle = telegramPageHandle();
    const titleEl = document.querySelector('.tgme_channel_info_header_title') ||
      document.querySelector('.tgme_header_title');
    const descEl = document.querySelector('.tgme_channel_info_description');
    let subscribers = '';
    for (const c of document.querySelectorAll('.tgme_channel_info_counter')) {
      const type = collapse((c.querySelector('.counter_type') || {}).textContent || '');
      if (/subscriber/i.test(type)) {
        subscribers = collapse((c.querySelector('.counter_value') || {}).textContent || '');
        break;
      }
    }
    if (!subscribers) {
      const hdr = document.querySelector('.tgme_header_counter');
      if (hdr) {
        const t = collapse(hdr.textContent);
        const m = t.match(/^(.+?)\s+subscribers?/i);
        if (m) subscribers = m[1];
      }
    }
    const out = {};
    if (handle) out.channel = handle;
    if (titleEl) out.title = collapse(titleEl.textContent);
    if (descEl) out.description = collapse(descEl.textContent);
    if (subscribers) out.subscribers = subscribers;
    return out;
  }

  /**
   * Parse a t.me / telegram.me URL into { handle, postId, isBot, isStart }.
   * Returns null for joinchat/addstickers/share/login/etc. and for post-only
   * links back to the same channel when only a numeric path segment is present
   * without a handle (should not happen with absolute URLs).
   */
  function parseTelegramHref(href) {
    const u = safeUrl(href);
    if (!u) return null;
    let url;
    try { url = new URL(u); } catch (_) { return null; }
    if (!/(^|\.)(t\.me|telegram\.me)$/i.test(url.hostname)) return null;
    const parts = url.pathname.split('/').filter(Boolean);
    if (!parts.length) return null;
    const head = parts[0].toLowerCase();
    // Skip non-username first path segments (preview pages, invite links, etc.).
    if (/^(s|joinchat|addstickers|share|proxy|socks|iv|login|setlanguage|c)$/.test(head)) return null;
    // Usernames: letter + 3+ letter/digit/_ (Telegram's public minimum is usually 5 chars).
    if (!/^[A-Za-z][A-Za-z0-9_]{3,}$/.test(parts[0])) return null;
    const handle = parts[0];
    const postId = parts.length >= 2 && /^\d+$/.test(parts[1]) ? parts[1] : '';
    const isBot = /bot$/i.test(handle) || url.searchParams.has('start') || url.searchParams.has('startapp');
    return { handle, handleKey: handle.toLowerCase(), postId, isBot, url: u };
  }

  /** Rough registrable host: strip leading www., keep last 2 labels (3 for known multi-part TLDs). */
  function registrableHost(hostname) {
    const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
    if (!host || host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
    const parts = host.split('.').filter(Boolean);
    if (parts.length <= 2) return host;
    const multi = new Set([
      'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'co.jp', 'com.au', 'net.au', 'org.au',
      'co.nz', 'com.br', 'com.mx', 'co.in', 'com.tr', 'com.cn', 'com.tw', 'co.kr',
    ]);
    const last2 = parts.slice(-2).join('.');
    if (multi.has(last2) && parts.length >= 3) return parts.slice(-3).join('.');
    return last2;
  }

  function joinUnique(list) {
    return list.join('; ');
  }

  function extractTelegramPost(msgEl) {
    const col = makeCollector();
    const pageHandle = telegramPageHandle();
    const dataPost = msgEl.getAttribute('data-post') || '';
    const postParts = dataPost.split('/');
    const channel = (postParts[0] || pageHandle || '').toLowerCase();
    const postId = postParts[1] || '';

    const dateA = msgEl.querySelector('a.tgme_widget_message_date[href]');
    const timeEl = dateA ? dateA.querySelector('time') : msgEl.querySelector('time[datetime]');
    const postUrl = dateA ? safeUrl(dateA.href) : (channel && postId ? 'https://t.me/' + channel + '/' + postId : '');

    // Message body: prefer .js-message_text that is not a reply quote.
    let textEl = null;
    for (const t of msgEl.querySelectorAll('.tgme_widget_message_text.js-message_text')) {
      if (t.classList.contains('js-message_reply_text')) continue;
      if (t.closest('.tgme_widget_message_reply')) continue;
      textEl = t;
      break;
    }
    if (!textEl) textEl = msgEl.querySelector('.media_supported_cont .tgme_widget_message_text');

    const text = textEl ? textWithAlt(textEl) : '';

    // Forwarded-from header
    let forwarded = '';
    const fwdName = msgEl.querySelector('.tgme_widget_message_forwarded_from_name');
    if (fwdName) {
      const fwdUrl = fwdName.getAttribute('href') ? safeUrl(fwdName.href) : '';
      const fwdText = collapse(fwdName.textContent);
      const parsed = fwdUrl ? parseTelegramHref(fwdUrl) : null;
      if (parsed) {
        forwarded = '@' + parsed.handle + (fwdUrl ? ' ' + fwdUrl.split('?')[0] : '');
      } else if (fwdText || fwdUrl) {
        forwarded = [fwdText, fwdUrl].filter(Boolean).join(' ');
      } else {
        forwarded = '(forwarded, source unresolved)';
      }
    } else if (msgEl.querySelector('.tgme_widget_message_forwarded_from')) {
      forwarded = '(forwarded, source unresolved)';
    }

    const mentions = [];
    const mentionSeen = new Set();
    const bots = [];
    const botSeen = new Set();
    const domains = [];
    const domainSeen = new Set();
    const links = [];
    const linkSeen = new Set();

    const considerHandle = (handle, isBot) => {
      const key = handle.toLowerCase();
      if (!key || key === channel) return;
      if (isBot || /bot$/i.test(handle)) {
        if (!botSeen.has(key)) {
          botSeen.add(key);
          bots.push('@' + handle);
        }
        return;
      }
      if (!mentionSeen.has(key)) {
        mentionSeen.add(key);
        mentions.push('@' + handle);
      }
    };

    // Scan the bubble (text + link previews), not chrome / reply quotes / date links.
    const bubble = msgEl.querySelector('.tgme_widget_message_bubble') || msgEl;
    for (const a of bubble.querySelectorAll('a[href]')) {
      if (a.closest(
        '.tgme_widget_message_footer, .tgme_widget_message_user, .tgme_widget_message_author, ' +
        '.tgme_widget_message_forwarded_from, .tgme_widget_message_reply, .tgme_widget_message_date'
      )) continue;
      const href = safeUrl(a.href);
      if (!href) continue;
      let url;
      try { url = new URL(href); } catch (_) { continue; }

      if (/(^|\.)(t\.me|telegram\.me)$/i.test(url.hostname)) {
        const parsed = parseTelegramHref(href);
        if (!parsed) continue;
        // Same-channel post deep links are not "mentions" of another entity.
        if (parsed.handleKey === channel && parsed.postId) continue;
        considerHandle(parsed.handle, parsed.isBot);
        continue;
      }

      if (url.protocol === 'http:' || url.protocol === 'https:') {
        if (!linkSeen.has(href)) {
          linkSeen.add(href);
          links.push(href);
        }
        const host = registrableHost(url.hostname);
        if (host && !domainSeen.has(host)) {
          domainSeen.add(host);
          domains.push(host);
        }
      } else if (url.protocol === 'mailto:' || url.protocol === 'tel:') {
        if (!linkSeen.has(href)) {
          linkSeen.add(href);
          links.push(href);
        }
      }
    }

    // Bare @handles in text (emoji <b> wrappers already expanded by textWithAlt)
    const bare = text.match(/@([A-Za-z][A-Za-z0-9_]{3,})/g) || [];
    for (const raw of bare) {
      const handle = raw.slice(1);
      considerHandle(handle, /bot$/i.test(handle));
    }

    const viewsEl = msgEl.querySelector('.tgme_widget_message_views');
    const views = viewsEl ? collapse(viewsEl.textContent) : '';

    put(col, 'tg:channel', 'text', channel ? '@' + channel : '', 'channel', false, true);
    put(col, 'tg:post_id', 'text', postId, 'post_id', false, true);
    put(col, 'tg:post_url', 'link', postUrl, 'post_url', false, true);
    put(col, 'tg:posted_at', 'text', timeEl ? collapse(timeEl.getAttribute('datetime') || '') : '', 'posted_at', false, true);
    put(col, 'tg:text', 'text', text, 'text', false, true);
    put(col, 'tg:forwarded_from', 'text', forwarded, 'forwarded_from', false, true);
    put(col, 'tg:mentions', 'text', joinUnique(mentions), 'mentions', false, true);
    put(col, 'tg:bots', 'text', joinUnique(bots), 'bots', false, true);
    put(col, 'tg:domains', 'text', joinUnique(domains), 'domains', false, true);
    put(col, 'tg:links', 'link', joinUnique(links), 'links', false, true);
    put(col, 'tg:views', 'text', views, 'views', true, true);
    return col;
  }

  function handleExtract(msg) {
    const { cand, index, matched } = resolveCandidate(msg.sig || state.sig);
    if (!cand) {
      return {
        ok: true,
        matched: false,
        reason: 'no repeating structure found',
        rows: [],
        columns: [],
        page_meta: IS_TG_PREVIEW ? telegramChannelMeta() : null,
      };
    }
    highlightActive(false);

    const columns = new Map(); // key -> {key, kind, hint}  (insertion order = column order)
    const rows = [];
    for (const item of cand.items) {
      if (!item.isConnected) continue;
      // Telegram preview posts stay in the DOM (unlike X). Skip the visibility
      // check so a CSS-less local fixture still extracts; still require layout
      // for generic/X candidates so hidden chrome is ignored.
      if (cand.kind !== 'tg-timeline' && !isRendered(item)) continue;
      const col = cand.kind === 'table'
        ? extractTableRow(item, cand.hints)
        : cand.kind === 'x-timeline'
          ? extractTweet(item)
          : cand.kind === 'tg-timeline'
            ? extractTelegramPost(item)
            : extractGenericItem(item);
      if (!col.meta.length) continue;
      for (const m of col.meta) if (!columns.has(m.key)) columns.set(m.key, m);
      rows.push(col.vals);
    }
    return {
      ok: true,
      matched,
      sig: cand.sig,
      candidateIndex: index,
      url: location.href,
      itemCount: cand.items.length,
      columns: Array.from(columns.values()),
      rows,
      page_meta: cand.kind === 'tg-timeline' || IS_TG_PREVIEW ? telegramChannelMeta() : null,
    };
  }

  // ===========================================================================
  // "Next" button detection
  // ===========================================================================

  // Words are stored lower-case with accents removed (see normalize()).
  const NEXT_WORDS = new Set([
    // English
    'next', 'next page', 'older', 'older posts', 'older entries', 'load more', 'show more', 'more results', 'forward',
    // Spanish
    'siguiente', 'proximo', 'proxima', 'pagina siguiente', 'pagina proxima', 'mas resultados', 'cargar mas', 'ver mas',
    // French
    'suivant', 'suivante', 'page suivante', 'charger plus', 'voir plus',
    // German
    'weiter', 'nachste', 'nachste seite', 'naechste', 'naechste seite', 'mehr laden',
    // Portuguese
    'seguinte', 'proxima pagina', 'proximo', 'avancar', 'carregar mais', 'ver mais',
    // Russian
    'далее', 'следующая', 'следующий', 'следующая страница', 'вперед', 'дальше', 'еще', 'показать еще',
    // Arabic
    'التالي', 'التالى', 'التالية', 'الصفحة التالية', 'المزيد', 'عرض المزيد',
    // Extra CJK / Korean (cheap to include)
    '下一页', '下一頁', '次へ', '次のページ', '다음',
  ]);
  const PREV_WORDS = new Set([
    'previous', 'prev', 'previous page', 'back', 'newer', 'anterior', 'pagina anterior', 'precedent', 'precedente',
    'page precedente', 'zuruck', 'zurueck', 'vorherige', 'vorherige seite', 'назад', 'предыдущая', 'предыдущий',
    'السابق', 'السابقة', 'الصفحة السابقة', '上一页', '上一頁', '前へ', '이전',
  ]);
  const FORWARD_SYMBOLS = /[›»→>▶❯⟩➜⇒➤➔]/;
  const BACKWARD_SYMBOLS = /[‹«←<◀❮⟨]/;

  function normalize(s) {
    return String(s || '')
      .normalize('NFD')
      .replace(/\p{M}+/gu, '') // strip accents and Arabic diacritics
      .toLowerCase()
      .replace(/[\s ]+/g, ' ')
      .trim();
  }

  /** Remove arrows / punctuation around a label ("Next ›" -> "next"). */
  function stripDecor(s) {
    return normalize(s)
      .replace(/[›»→>▶❯⟩➜⇒➤➔‹«←<◀❮⟨…\.:,\-–—|()\[\]]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function isDisabled(el) {
    const cls = (el.getAttribute('class') || '') + ' ' + ((el.parentElement && el.parentElement.getAttribute('class')) || '');
    return (
      el.disabled === true ||
      el.getAttribute('aria-disabled') === 'true' ||
      /(^|[\s_-])(disabled|inactive|is-disabled)($|[\s_-])/i.test(cls)
    );
  }

  /** Score one clickable element as a "Next" control. 0 = not a Next control. */
  function scoreNext(el) {
    const rel = (el.getAttribute('rel') || '').toLowerCase().split(/\s+/);
    const labels = [
      el.getAttribute('aria-label'),
      el.getAttribute('title'),
      el.tagName === 'INPUT' ? el.value : '',
      collapse(el.textContent).slice(0, 60),
    ].filter(Boolean);

    // Never treat "previous" style controls as Next.
    for (const l of labels) {
      if (PREV_WORDS.has(stripDecor(l))) return 0;
    }

    let score = 0;
    if (rel.includes('next')) score = Math.max(score, 100);

    for (const l of labels) {
      const stripped = stripDecor(l);
      if (stripped && NEXT_WORDS.has(stripped)) score = Math.max(score, 80);
      if (!stripped && FORWARD_SYMBOLS.test(l) && !BACKWARD_SYMBOLS.test(l)) score = Math.max(score, 70);
      // "Next page 3", "Siguiente »" ... longer labels containing a next word.
      if (stripped && stripped.length <= 30) {
        for (const w of NEXT_WORDS) {
          if (w.length >= 4 && stripped.includes(w)) {
            score = Math.max(score, 50);
            break;
          }
        }
      }
    }

    const cls = (el.getAttribute('class') || '') + ' ' + (el.id || '') + ' ' +
      ((el.parentElement && el.parentElement.getAttribute('class')) || '');
    if (/(^|[\s_-])next($|[\s_-])/i.test(cls)) score = Math.max(score, 40);

    if (score && el.closest('.pagination, [class*="pagin" i], nav[aria-label*="pag" i], [role="navigation"]')) score += 5;
    return score;
  }

  /** Find the best Next control. Returns { el, disabled, score } or null. */
  function findNext() {
    const active = state.candidates[state.active];
    const clickables = document.querySelectorAll(
      'a, button, [role="button"], input[type="button"], input[type="submit"]'
    );
    let best = null;
    let bestDisabled = null;
    let n = 0;
    for (const el of clickables) {
      if (++n > 5000) break;
      if (!isRendered(el)) continue;
      // Skip controls inside an individual list/table row, but allow pagers that
      // sit in the same container (quotes.toscrape, HN "More"). Keep rel=next
      // even when nested in a row.
      const inRow = active && active.items.some((it) => it.contains(el));
      if (
        inRow &&
        !(el.getAttribute('rel') || '')
          .toLowerCase()
          .split(/\s+/)
          .includes('next')
      ) {
        continue;
      }
      const score = scoreNext(el);
      if (score < 40) continue;
      const disabled = isDisabled(el);
      if (disabled) {
        if (!bestDisabled || score > bestDisabled.score) bestDisabled = { el, disabled: true, score };
      } else if (!best || score > best.score) {
        best = { el, disabled: false, score };
      }
    }
    return best || bestDisabled;
  }

  function describeEl(el) {
    const label = collapse(el.getAttribute('aria-label') || el.textContent || el.value || el.getAttribute('title') || '');
    return '<' + el.tagName.toLowerCase() + '> ' + label.slice(0, 60);
  }

  /** Build a CSS selector that identifies `el` (id if unique, else nth-of-type path). */
  function cssPath(el) {
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && cur !== document.documentElement) {
      if (cur.id && !/\d{3,}/.test(cur.id)) {
        const sel = '#' + CSS.escape(cur.id);
        if (document.querySelectorAll(sel).length === 1) {
          parts.unshift(sel);
          break;
        }
      }
      let part = cur.tagName.toLowerCase();
      const parent = cur.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (same.length > 1) part += ':nth-of-type(' + (same.indexOf(cur) + 1) + ')';
      }
      parts.unshift(part);
      cur = parent;
    }
    return parts.join(' > ');
  }

  function handleFindNext() {
    const found = findNext();
    if (!found) {
      unmark('next');
      return { ok: true, found: false };
    }
    mark('next', found.el, OUTLINE_NEXT);
    found.el.scrollIntoView({ block: 'center', inline: 'nearest' });
    return {
      ok: true,
      found: true,
      disabled: found.disabled,
      label: describeEl(found.el),
      selector: cssPath(found.el),
    };
  }

  function handleClickNext(msg) {
    let el = null;
    let how = 'auto';
    if (msg.selector) {
      try {
        el = document.querySelector(msg.selector);
      } catch (_) {
        el = null;
      }
      if (el) how = 'picked';
    }
    if (!el) {
      // Candidate must be up to date so that controls inside rows are excluded.
      resolveCandidate(state.sig);
      const found = findNext();
      if (found) {
        el = found.el;
        if (found.disabled) return { ok: true, clicked: false, reason: 'next_control_disabled' };
      }
    }
    if (!el) return { ok: true, clicked: false, reason: 'no_next_control_found' };
    if (isDisabled(el)) return { ok: true, clicked: false, reason: 'next_control_disabled' };
    if (el.tagName === 'A' && (el.getAttribute('target') || '').toLowerCase() === '_blank') {
      return { ok: true, clicked: false, reason: 'next_link_opens_new_tab' };
    }
    mark('next', el, OUTLINE_NEXT);
    el.scrollIntoView({ block: 'center', inline: 'nearest' });
    // Click after replying: if the click navigates away, the reply is already sent.
    setTimeout(() => el.click(), 40);
    return { ok: true, clicked: true, how, label: describeEl(el) };
  }

  // ===========================================================================
  // "Pick Next button" interactive mode
  // ===========================================================================

  let picker = null;

  function clickableAncestor(el) {
    return el.closest('a, button, [role="button"], input[type="button"], input[type="submit"]') || el;
  }

  function startPick() {
    stopPick(false);
    const swallow = (e) => {
      if (!e.isTrusted) return; // ignore synthetic events fired by page scripts
      e.preventDefault();
      e.stopImmediatePropagation();
    };
    const onOver = (e) => {
      if (!e.isTrusted) return;
      mark('hover', clickableAncestor(e.target), OUTLINE_HOVER);
    };
    const onClick = (e) => {
      if (!e.isTrusted) return;
      swallow(e);
      const el = clickableAncestor(e.target);
      stopPick(false);
      mark('next', el, OUTLINE_NEXT);
      sendToWindow({
        type: 'next-picked',
        selector: cssPath(el),
        label: describeEl(el),
        instanceId: INSTANCE_ID,
      });
    };
    const onKey = (e) => {
      if (!e.isTrusted || e.key !== 'Escape') return;
      swallow(e);
      stopPick(true);
    };
    const blocked = ['mousedown', 'mouseup', 'pointerdown', 'pointerup', 'auxclick', 'dblclick', 'contextmenu'];
    window.addEventListener('mouseover', onOver, true);
    window.addEventListener('click', onClick, true);
    window.addEventListener('keydown', onKey, true);
    for (const t of blocked) window.addEventListener(t, swallow, true);
    picker = { onOver, onClick, onKey, swallow, blocked };
    document.documentElement.style.setProperty('cursor', 'crosshair', 'important');
  }

  function stopPick(cancelled) {
    if (!picker) return;
    window.removeEventListener('mouseover', picker.onOver, true);
    window.removeEventListener('click', picker.onClick, true);
    window.removeEventListener('keydown', picker.onKey, true);
    for (const t of picker.blocked) window.removeEventListener(t, picker.swallow, true);
    picker = null;
    unmark('hover');
    document.documentElement.style.removeProperty('cursor');
    if (cancelled) sendToWindow({ type: 'pick-cancelled', instanceId: INSTANCE_ID });
  }

  // ===========================================================================
  // Infinite scroll (down / up)
  // ===========================================================================

  /** Nearest scrollable ancestor of the candidate (or the page itself). */
  function findScroller(el) {
    for (let cur = el; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {
      const oy = getComputedStyle(cur).overflowY;
      if (/(auto|scroll|overlay)/.test(oy) && cur.scrollHeight > cur.clientHeight + 20) return cur;
    }
    return document.scrollingElement || document.documentElement;
  }

  /**
   * Scroll once and wait (up to waitMs) for new DOM nodes / growth.
   * Returns { grew, atEdge }.
   */
  async function handleScrollStep(msg) {
    const direction = msg.direction === 'up' ? 'up' : 'down';
    const waitMs = Math.max(1000, Math.min(60000, Number(msg.waitMs) || 6000));
    const { cand } = resolveCandidate(msg.sig || state.sig);
    const container = cand ? cand.container : document.body;
    const scroller = findScroller(container);

    const beforeHeight = scroller.scrollHeight;
    const beforeKids = container.children.length;
    let added = 0;
    const observer = new MutationObserver((records) => {
      for (const r of records) for (const n of r.addedNodes) if (n.nodeType === 1) added++;
    });
    observer.observe(document.body || document.documentElement, { childList: true, subtree: true });

    // "viewport" steps scroll ~85% of a screen at a time. Needed for virtualized
    // feeds (X) that only render what is near the viewport: jumping to the end
    // would skip posts that never got rendered.
    const viewportSteps = msg.style === 'viewport';
    const nudge = () => {
      if (viewportSteps) {
        const d = Math.round(scroller.clientHeight * 0.85) * (direction === 'down' ? 1 : -1);
        scroller.scrollTop += d;
      } else {
        scroller.scrollTop = direction === 'down' ? scroller.scrollHeight : 0;
      }
    };

    let grew = false;
    try {
      nudge();
      const t0 = Date.now();
      let lastNudge = t0;
      while (Date.now() - t0 < waitMs) {
        await sleep(250);
        if (added > 0 || container.children.length !== beforeKids || scroller.scrollHeight !== beforeHeight) {
          await sleep(600); // let the batch finish rendering
          grew = true;
          break;
        }
        if (Date.now() - lastNudge > (viewportSteps ? 2500 : 1000)) {
          nudge(); // some sites need repeated scroll events to trigger loading
          lastNudge = Date.now();
        }
      }
    } finally {
      observer.disconnect();
    }

    const atEdge =
      direction === 'down'
        ? scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2
        : scroller.scrollTop <= 1;
    return { ok: true, grew, added, atEdge, url: location.href };
  }

  // ===========================================================================
  // Page-change fingerprint (used while waiting for "Next" to take effect)
  // ===========================================================================

  function handleStatus() {
    const c = state.candidates[state.active];
    let fp = '';
    if (c && c.container.isConnected) {
      const kids = c.container.children;
      const first = kids[0] ? collapse(kids[0].textContent).slice(0, 80) : '';
      const last = kids[kids.length - 1] ? collapse(kids[kids.length - 1].textContent).slice(0, 80) : '';
      fp = kids.length + '|' + first + '|' + last;
    } else {
      const r = resolveCandidate(state.sig);
      if (r.cand) {
        const kids = r.cand.container.children;
        const first = kids[0] ? collapse(kids[0].textContent).slice(0, 80) : '';
        const last = kids[kids.length - 1] ? collapse(kids[kids.length - 1].textContent).slice(0, 80) : '';
        fp = kids.length + '|' + first + '|' + last;
      }
    }
    return { ok: true, instanceId: INSTANCE_ID, href: location.href, readyState: document.readyState, fp };
  }

  // ===========================================================================
  // Message dispatch
  // ===========================================================================

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Only accept messages from this extension (never from web pages).
    if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== 'string') return false;

    const reply = (fn) => {
      Promise.resolve()
        .then(fn)
        .then(sendResponse)
        .catch((err) => sendResponse({ ok: false, error: String((err && err.message) || err) }));
      return true; // async response
    };

    switch (msg.type) {
      case 'detect':
        return reply(() => {
          if (!msg.sig) state.active = 0; // fresh detect = start from the best-ranked candidate
          resolveCandidate(msg.sig || null);
          highlightActive(!!msg.scroll);
          return summary();
        });
      case 'cycle':
        return reply(() => {
          state.candidates = findCandidates();
          if (state.candidates.length) {
            state.active = (state.active + 1) % state.candidates.length;
            state.sig = state.candidates[state.active].sig;
          }
          highlightActive(true);
          return summary();
        });
      case 'extract':
        return reply(() => handleExtract(msg));
      case 'status':
        return reply(handleStatus);
      case 'find-next':
        return reply(handleFindNext);
      case 'pick-next':
        return reply(() => {
          startPick();
          return { ok: true };
        });
      case 'pick-cancel':
        return reply(() => {
          stopPick(false);
          return { ok: true };
        });
      case 'click-next':
        return reply(() => handleClickNext(msg));
      case 'scroll-step':
        return reply(() => handleScrollStep(msg));
      case 'clear-highlight':
        return reply(() => {
          clearAllMarks();
          return { ok: true };
        });
      default:
        return false;
    }
  });
})();
