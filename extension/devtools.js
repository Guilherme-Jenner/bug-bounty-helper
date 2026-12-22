const SKIPPED_EXT = /\.(?:png|jpe?g|gif|webp|svg|ico|css|woff2?|ttf|eot|mp4|mp3|webm)(?:[?#]|$)/i;

// Estado local da sessão do DevTools (nunca modifica o window da página alvo)
const telemetry = {
  lastUrl: '',
  capturedCount: 0,
  outOfScopeCount: 0,
  apiErrorCount: 0,
  lastApiError: '',
  domFindings: [],
  reflectedParams: [],
};

let panelWindow = null;

function notifyPanel() {
  if (panelWindow && typeof panelWindow.renderScopeGuard === 'function') {
    panelWindow.renderScopeGuard(telemetry);
  }
}

function resetCounters() {
  telemetry.capturedCount = 0;
  telemetry.outOfScopeCount = 0;
  telemetry.apiErrorCount = 0;
  telemetry.lastApiError = '';
  notifyPanel();
}

function packHeaders(harHeaders) {
  const map = {};
  for (const h of harHeaders || []) {
    if (!h?.name || h.name.startsWith(':') || typeof h.value !== 'string') continue;
    const key = h.name;
    const existingKey = Object.keys(map).find((k) => k.toLowerCase() === key.toLowerCase());
    if (existingKey) {
      const sep = existingKey.toLowerCase() === 'set-cookie' ? '\n' : ', ';
      map[existingKey] = `${map[existingKey]}${sep}${h.value}`;
    } else {
      map[key] = h.value;
    }
  }
  return map;
}

/**
 * Executada via inspectedWindow.eval de forma 100% read-only (zero escrita em window/document).
 * Foca no que só o DOM vivo da SPA mostra: reflexão pós-renderização (search + hash routing + fragmento)
 * e elementos/atributos sensíveis montados dinamicamente no DOM.
 */
function inspectRenderedDom() {
  const url = location.href;
  const root = document.documentElement;
  const html = root ? root.innerHTML : '';
  const scriptTexts = Array.from(document.querySelectorAll('script:not([src])'))
    .map((s) => s.textContent || '')
    .join('\n');

  const candidates = [];
  if (location.search.length > 1) {
    for (const [k, v] of new URLSearchParams(location.search.slice(1)).entries()) {
      candidates.push({ source: `query:${k}`, value: v });
    }
  }

  if (location.hash.length > 1) {
    const rawHash = location.hash.slice(1);
    const qIdx = rawHash.indexOf('?');
    if (qIdx >= 0 && qIdx + 1 < rawHash.length) {
      for (const [k, v] of new URLSearchParams(rawHash.slice(qIdx + 1)).entries()) {
        candidates.push({ source: `hash-query:${k}`, value: v });
      }
    } else if (rawHash.includes('=') && !rawHash.startsWith('/')) {
      for (const [k, v] of new URLSearchParams(rawHash).entries()) {
        candidates.push({ source: `hash:${k}`, value: v });
      }
    } else {
      try {
        const decoded = decodeURIComponent(rawHash);
        if (decoded.length >= 5) {
          candidates.push({ source: 'location.hash', value: decoded });
        }
      } catch {
        // hash com % inválido
      }
    }
  }

  const reflected = [];
  const seenSources = new Set();
  for (const c of candidates) {
    if (!c.value || c.value.length < 5 || seenSources.has(c.source)) continue;
    if (scriptTexts && scriptTexts.includes(c.value)) {
      seenSources.add(c.source);
      reflected.push({ level: 'med', text: `${c.source} refletido dentro de <script> no DOM` });
    } else if (html.includes(c.value)) {
      seenSources.add(c.source);
      reflected.push({ level: 'low', text: `${c.source} refletido no DOM renderizado` });
    }
  }

  const domFindings = [];
  const srcdocCount = document.querySelectorAll('iframe[srcdoc]').length;
  if (srcdocCount > 0) {
    domFindings.push({ level: 'low', text: `${srcdocCount} <iframe srcdoc> presente(s) no DOM` });
  }

  const jsLinks = document.querySelectorAll('a[href^="javascript:" i]').length;
  if (jsLinks > 0) {
    domFindings.push({ level: 'med', text: `${jsLinks} link(s) com href="javascript:..." no DOM` });
  }

  const baseEl = document.querySelector('base[href]');
  if (baseEl) {
    domFindings.push({ level: 'low', text: `Tag <base href> ativa no documento (${baseEl.getAttribute('href')})` });
  }

  return {
    url,
    reflectedParams: reflected.slice(0, 12),
    domFindings,
  };
}

const PASSIVE_EVAL_EXPRESSION = `(${inspectRenderedDom.toString()})()`;

function runPassiveInspect() {
  chrome.devtools.inspectedWindow.eval(PASSIVE_EVAL_EXPRESSION, (result, isException) => {
    if (isException || !result) return;
    telemetry.lastUrl = result.url || '';
    telemetry.reflectedParams = result.reflectedParams || [];
    telemetry.domFindings = result.domFindings || [];
    notifyPanel();
  });
}

chrome.devtools.panels.create('ScopeGuard', '', 'panel.html', (panel) => {
  panel.onShown.addListener((win) => {
    panelWindow = win;
    if (typeof win.setScopeGuardActions === 'function') {
      win.setScopeGuardActions({ inspectNow: runPassiveInspect, resetCounters });
    }
    runPassiveInspect();
    notifyPanel();
  });
  panel.onHidden.addListener(() => {
    panelWindow = null;
  });
});

chrome.devtools.network.onNavigated.addListener(() => {
  setTimeout(runPassiveInspect, 450);
});

chrome.devtools.network.onRequestFinished.addListener((entry) => {
  const url = entry?.request?.url || '';
  if (!/^https?:\/\//i.test(url) || SKIPPED_EXT.test(url)) return;

  chrome.storage.local.get(['apiBase', 'projectId', 'token', 'sessionKind', 'enabled'], (cfg) => {
    if (!cfg.enabled || !cfg.projectId || !cfg.token || cfg.token.length < 16) return;
    const apiBase = (cfg.apiBase || 'http://localhost:5037').replace(/\/+$/, '');
    if (url.startsWith(apiBase)) return;

    entry.getContent((responseBody, encoding) => {
      const textBody = encoding === 'base64' ? null : (responseBody || null);
      fetch(`${apiBase}/api/capture/extension`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-ScopeGuard-Token': cfg.token,
        },
        body: JSON.stringify({
          projectId: cfg.projectId,
          method: entry.request.method || 'GET',
          url,
          statusCode: entry.response?.status || 0,
          sessionKind: cfg.sessionKind || 'Unauthenticated',
          requestHeaders: packHeaders(entry.request.headers),
          responseHeaders: packHeaders(entry.response?.headers),
          requestBody: entry.request.postData?.text || null,
          responseBody: textBody,
        }),
      })
        .then((res) => {
          if (res.ok) {
            telemetry.capturedCount++;
            telemetry.lastApiError = '';
          } else if (res.status === 400) {
            telemetry.outOfScopeCount++;
          } else {
            telemetry.apiErrorCount++;
            telemetry.lastApiError = res.status === 401
              ? '401 Token inválido ou captura desativada na API.'
              : res.status === 403
                ? '403 Origem da extensão não está em ScopeGuard:AllowedOrigins.'
                : `HTTP ${res.status} ao enviar captura.`;
          }
          notifyPanel();
        })
        .catch(() => {
          telemetry.apiErrorCount++;
          telemetry.lastApiError = 'Sem conexão com a API local (verifique se está rodando e AllowedOrigins).';
          notifyPanel();
        });
    });
  });
});
