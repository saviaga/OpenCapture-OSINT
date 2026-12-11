/*
 * OpenCapture-OSINT - background.js (MV3 service worker)
 *
 * Responsibilities:
 *   1. Toolbar click  -> inject content.js into the active tab (allowed by the
 *                        temporary "activeTab" grant) and open the capture window.
 *   2. Message relay  -> the capture window asks us to talk to the target tab.
 *                        The target tab id travels with every request, so this
 *                        worker holds NO required state: Chrome may stop and
 *                        restart it at any time and nothing is lost.
 *   3. Re-injection   -> when a tracked tab finishes loading a new page (e.g.
 *                        after clicking "Next"), re-inject content.js. This only
 *                        succeeds if the user granted site access for that origin.
 *
 * This file makes NO network requests and stores NO scraped data.
 */
'use strict';

/** Tabs whose navigations we should re-inject into (in-memory hint only). */
const trackedTabs = new Set();

/** targetTabId -> capture window id, so a second click focuses the existing window. */
const openWindows = new Map();

/** Inject content.js into a tab. Throws if Chrome refuses (no permission). */
async function injectContent(tabId) {
  await chrome.scripting.executeScript({
    target: { tabId },
    files: ['content.js'],
  });
}

// ---------------------------------------------------------------------------
// 1. Toolbar click
// ---------------------------------------------------------------------------
chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || tab.id == null) return;

  // Re-use an existing window for this tab if there is one.
  const existing = openWindows.get(tab.id);
  if (existing != null) {
    try {
      await chrome.windows.update(existing, { focused: true });
      return;
    } catch (_) {
      openWindows.delete(tab.id); // window was closed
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
  const win = await chrome.windows.create({
    url: chrome.runtime.getURL('window.html?' + params.toString()),
    type: 'popup',
    width: 1200,
    height: 860,
  });
  if (win && win.id != null) openWindows.set(tab.id, win.id);
});

chrome.windows.onRemoved.addListener((windowId) => {
  for (const [tabId, id] of openWindows) {
    if (id === windowId) openWindows.delete(tabId);
  }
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
      case 'relay': {
        // Forward a command to the content script and return its reply.
        try {
          const res = await chrome.tabs.sendMessage(msg.tabId, msg.payload);
          sendResponse({ ok: true, res });
        } catch (err) {
          sendResponse({ ok: false, error: String((err && err.message) || err) });
        }
        break;
      }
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
        // Bring the target tab forward (used by the "Pick Next button" mode).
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
      default:
        sendResponse({ ok: false, error: 'unknown message type' });
    }
  })();
  return true; // keep the channel open for the async response
});

// ---------------------------------------------------------------------------
// 3. Re-injection after page navigation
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
  openWindows.delete(tabId);
});
