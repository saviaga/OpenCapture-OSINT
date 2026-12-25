/*
 * OpenCapture-OSINT - background.js (MV3 service worker)
 *
 * Responsibilities:
 *   1. Toolbar click  -> inject content.js into the active tab (allowed by the
 *                        temporary "activeTab" grant) and open the capture window.
 *   2. Assist the capture window with injection / tab focus when asked.
 *                        Crawl commands go directly from window.js to the tab
 *                        (chrome.tabs.sendMessage), so a service-worker sleep
 *                        mid-crawl does not abort the message channel.
 *   3. Re-injection   -> best-effort when a tracked tab finishes loading. The
 *                        capture window also listens for navigations itself, so
 *                        a worker restart does not abort an active crawl.
 *
 * Duplicate capture windows are avoided by inspecting open popup URLs for the
 * same tabId (no scraped data is stored; only the window URL is inspected).
 *
 * This file makes NO network requests and stores NO scraped data.
 */
'use strict';

/** Tabs whose navigations we should re-inject into (in-memory hint only). */
const trackedTabs = new Set();

/** Inject content.js into a tab. Throws if Chrome refuses (no permission). */
async function injectContent(tabId) {
  await chrome.scripting.executeScript({
    target: { tabId },
    files: ['content.js'],
  });
}

/** List open capture-window tabs (our own extension pages; no scraped data). */
async function listCaptureTabs() {
  const prefix = chrome.runtime.getURL('window.html');
  try {
    const tabs = await chrome.tabs.query({ url: prefix + '*' });
    return tabs.filter((t) => t.url && t.url.startsWith(prefix));
  } catch (_) {
    // Fallback when url filters are restricted: scan and keep only our pages.
    try {
      const tabs = await chrome.tabs.query({});
      return tabs.filter((t) => t.url && t.url.startsWith(prefix));
    } catch (_) {
      return [];
    }
  }
}

/**
 * Find an existing capture window for this tab by inspecting popup URLs.
 * Survives service-worker restarts without storing scraped data.
 */
async function findCaptureWindowForTab(tabId) {
  for (const t of await listCaptureTabs()) {
    try {
      const u = new URL(t.url);
      if (u.searchParams.get('tabId') === String(tabId)) return t.windowId;
    } catch (_) {
      /* ignore malformed */
    }
  }
  return null;
}

/** Count other live capture windows (used to warn about origin revocation). */
async function countOtherCaptureWindows(exceptTabId) {
  let n = 0;
  for (const t of await listCaptureTabs()) {
    try {
      const u = new URL(t.url);
      if (u.searchParams.get('tabId') !== String(exceptTabId)) n++;
    } catch (_) {
      /* ignore */
    }
  }
  return n;
}

// ---------------------------------------------------------------------------
// 1. Toolbar click
// ---------------------------------------------------------------------------
chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || tab.id == null) return;

  const existing = await findCaptureWindowForTab(tab.id);
  if (existing != null) {
    try {
      await chrome.windows.update(existing, { focused: true });
      return;
    } catch (_) {
      /* window was closed between lookup and update */
    }
  }

  let injectError = '';
  try {
    await injectContent(tab.id);
  } catch (err) {
    injectError = String((err && err.message) || err);
  }

  // The page URL is only passed to our own window via its query string.
  const params = new URLSearchParams({
    tabId: String(tab.id),
    url: tab.url || '',
    injectError,
  });
  await chrome.windows.create({
    url: chrome.runtime.getURL('window.html?' + params.toString()),
    type: 'popup',
    width: 1200,
    height: 860,
  });
});

// ---------------------------------------------------------------------------
// 2. Messages from the capture window (extension pages only)
// ---------------------------------------------------------------------------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Accept messages only from our own extension pages (the capture window).
  // Note: the window lives in a popup, which Chrome reports with a `sender.tab`,
  // so we identify it by its URL. Content scripts report the WEB PAGE's URL.
  if (sender.id !== chrome.runtime.id) return false;
  if (!sender.url || !sender.url.startsWith(chrome.runtime.getURL(''))) return false;
  if (!msg || typeof msg.type !== 'string') return false;

  (async () => {
    switch (msg.type) {
      case 'ensure-injected': {
        try {
          await injectContent(msg.tabId);
          sendResponse({ ok: true });
        } catch (err) {
          sendResponse({ ok: false, error: String((err && err.message) || err) });
        }
        break;
      }
      case 'track': {
        if (msg.on) trackedTabs.add(msg.tabId);
        else trackedTabs.delete(msg.tabId);
        sendResponse({ ok: true });
        break;
      }
      case 'focus-tab': {
        try {
          const tab = await chrome.tabs.get(msg.tabId);
          await chrome.tabs.update(msg.tabId, { active: true });
          await chrome.windows.update(tab.windowId, { focused: true });
          sendResponse({ ok: true });
        } catch (err) {
          sendResponse({ ok: false, error: String((err && err.message) || err) });
        }
        break;
      }
      case 'other-capture-windows': {
        try {
          const count = await countOtherCaptureWindows(msg.tabId);
          sendResponse({ ok: true, count });
        } catch (err) {
          sendResponse({ ok: false, error: String((err && err.message) || err), count: 0 });
        }
        break;
      }
      default:
        sendResponse({ ok: false, error: 'unknown message type' });
    }
  })();
  return true; // keep the channel open for the async response
});

// ---------------------------------------------------------------------------
// 3. Re-injection after page navigation (best-effort; window.js also listens)
// ---------------------------------------------------------------------------
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (changeInfo.status !== 'complete' || !trackedTabs.has(tabId)) return;
  try {
    await injectContent(tabId); // content.js guards against double-injection
  } catch (_) {
    // No host permission for this origin: the capture window notices the
    // content script is unreachable and reports it. Nothing else to do here.
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  trackedTabs.delete(tabId);
});
