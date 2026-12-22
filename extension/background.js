const DEFAULT_API_BASE = 'http://localhost:5037';
const pendingRequests = new Map();

function headersArrayToMap(headers) {
  const map = {};
  if (!Array.isArray(headers)) return map;
  for (const h of headers) {
    if (h.name && h.value !== undefined) {
      map[h.name] = h.value;
    }
  }
  return map;
}

function isLocalAppTraffic(url, apiBase) {
  return (
    url.startsWith(apiBase) ||
    url.startsWith('http://localhost:4200') ||
    url.startsWith('http://127.0.0.1:4200') ||
    url.startsWith('chrome://') ||
    url.startsWith('chrome-extension://')
  );
}

chrome.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    if (details.requestId) {
      pendingRequests.set(details.requestId, {
        requestHeaders: headersArrayToMap(details.requestHeaders),
        ts: Date.now()
      });
    }
  },
  { urls: ['<all_urls>'], types: ['xmlhttprequest', 'main_frame', 'sub_frame', 'script'] },
  ['requestHeaders', 'extraHeaders']
);

chrome.webRequest.onCompleted.addListener(
  async (details) => {
    const reqInfo = pendingRequests.get(details.requestId);
    pendingRequests.delete(details.requestId);

    const cfg = await chrome.storage.local.get([
      'enabled',
      'projectId',
      'sessionKind',
      'apiBase',
      'capturedCount',
      'skippedCount'
    ]);

    if (!cfg.enabled || !cfg.projectId) {
      return;
    }

    const apiBase = (cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
    if (isLocalAppTraffic(details.url, apiBase)) {
      return;
    }

    const payload = {
      projectId: cfg.projectId,
      method: details.method || 'GET',
      url: details.url,
      statusCode: details.statusCode || 0,
      sessionKind: cfg.sessionKind || 'AccountA',
      requestHeaders: reqInfo?.requestHeaders || {},
      responseHeaders: headersArrayToMap(details.responseHeaders),
      requestBody: null,
      responseBody: null
    };

    try {
      const resp = await fetch(`${apiBase}/api/capture/extension`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (resp.ok) {
        await chrome.storage.local.set({ capturedCount: (cfg.capturedCount || 0) + 1 });
      } else if (resp.status === 400) {
        await chrome.storage.local.set({ skippedCount: (cfg.skippedCount || 0) + 1 });
      }
    } catch {
      // Backend offline; ignore silently
    }
  },
  { urls: ['<all_urls>'], types: ['xmlhttprequest', 'main_frame', 'sub_frame', 'script'] },
  ['responseHeaders', 'extraHeaders']
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    pendingRequests.delete(details.requestId);
  },
  { urls: ['<all_urls>'] }
);
