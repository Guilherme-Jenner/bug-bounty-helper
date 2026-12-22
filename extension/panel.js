let actions = { inspectNow: () => {}, resetCounters: () => {} };

window.setScopeGuardActions = (nextActions) => {
  actions = nextActions || actions;
};

document.getElementById('refreshBtn').addEventListener('click', () => {
  actions.inspectNow();
});

document.getElementById('resetBtn').addEventListener('click', () => {
  actions.resetCounters();
});

function renderList(containerId, items, emptyText) {
  const el = document.getElementById(containerId);
  el.textContent = '';
  if (!items || items.length === 0) {
    el.className = 'empty';
    el.textContent = emptyText;
    return;
  }
  el.className = '';
  for (const item of items) {
    const div = document.createElement('div');
    div.className = `item ${item.level || ''}`.trim();
    div.textContent = item.text;
    el.appendChild(div);
  }
}

window.renderScopeGuard = (t) => {
  document.getElementById('url').textContent = t.lastUrl || 'Nenhuma aba inspecionada ainda.';
  document.getElementById('captured').textContent = `Capturadas: ${t.capturedCount || 0}`;
  document.getElementById('outOfScope').textContent = `Fora do escopo: ${t.outOfScopeCount || 0}`;
  document.getElementById('apiErrors').textContent = `Erros API/Auth: ${t.apiErrorCount || 0}`;

  const alertEl = document.getElementById('apiAlert');
  if (t.lastApiError) {
    alertEl.style.display = 'block';
    alertEl.textContent = t.lastApiError;
  } else {
    alertEl.style.display = 'none';
    alertEl.textContent = '';
  }

  renderList('reflected', t.reflectedParams, 'Nenhum parâmetro ou hash refletido no DOM atual.');
  renderList('domFindings', t.domFindings, 'Nenhum elemento sensível (iframe[srcdoc], javascript:, base[href]).');
};
