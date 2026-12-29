import { scanPageSnapshot } from './scanner.js';

const DEFAULT_GATEWAY_URL = 'http://127.0.0.1:7433';

chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.local.get(['gatewayUrl']);
  if (!existing.gatewayUrl) {
    await chrome.storage.local.set({ gatewayUrl: DEFAULT_GATEWAY_URL });
  }
});

function collectDomSnapshot() {
  const scripts = Array.from(document.querySelectorAll('script:not([src])')).map(
    (el) => el.textContent || '',
  );
  const links = Array.from(document.querySelectorAll('a[href], form[action]')).map(
    (el) => el.getAttribute('href') || el.getAttribute('action') || '',
  );
  return {
    url: window.location.href,
    title: document.title,
    text: (document.body?.innerText || '').slice(0, 200_000),
    scripts,
    links,
  };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !message || typeof message.type !== 'string') {
    return false;
  }

  if (message.type === 'SCAN_ACTIVE_TAB') {
    (async () => {
      try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab?.id) {
          sendResponse({ ok: false, error: 'No active tab found' });
          return;
        }
        const results = await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: collectDomSnapshot,
        });
        const snapshot = results?.[0]?.result;
        if (!snapshot) {
          sendResponse({ ok: false, error: 'Cannot access this page (restricted browser URL)' });
          return;
        }
        sendResponse({ ok: true, result: scanPageSnapshot(snapshot) });
      } catch (err) {
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
      }
    })();
    return true;
  }

  if (message.type === 'PING_GATEWAY') {
    (async () => {
      try {
        const { gatewayUrl } = await chrome.storage.local.get(['gatewayUrl']);
        const base = String(gatewayUrl || DEFAULT_GATEWAY_URL).replace(/\/+$/, '');
        const res = await fetch(`${base}/healthz`);
        const data = await res.json();
        sendResponse({ ok: res.ok, status: res.status, data });
      } catch (err) {
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
      }
    })();
    return true;
  }

  if (message.type === 'EVALUATE_CALL') {
    (async () => {
      try {
        const { gatewayUrl, bearerToken } = await chrome.storage.local.get(['gatewayUrl', 'bearerToken']);
        const base = String(gatewayUrl || DEFAULT_GATEWAY_URL).replace(/\/+$/, '');
        const headers = { 'Content-Type': 'application/json' };
        if (bearerToken) {
          headers['Authorization'] = `Bearer ${bearerToken}`;
        }
        const res = await fetch(`${base}/v1/evaluate`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            tool: String(message.tool || ''),
            args: message.args || {},
          }),
        });
        const data = await res.json();
        sendResponse({ ok: res.ok, status: res.status, data });
      } catch (err) {
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
      }
    })();
    return true;
  }

  return false;
});
