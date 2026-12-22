const fields = ['apiBase', 'projectId', 'token', 'sessionKind', 'enabled'];
const statusEl = document.getElementById('status');
const projectSelect = document.getElementById('projectId');
const apiBaseInput = document.getElementById('apiBase');
const tokenInput = document.getElementById('token');
const sessionSelect = document.getElementById('sessionKind');
const enabledInput = document.getElementById('enabled');
const extOrigin = `chrome-extension://${chrome.runtime.id}`;

document.getElementById('extOrigin').textContent = extOrigin;

document.getElementById('copyOriginBtn').addEventListener('click', async () => {
  await navigator.clipboard.writeText(extOrigin);
  statusEl.textContent = 'Origem copiada. Adicione em ScopeGuard:AllowedOrigins e reinicie a API.';
});

function getApiBase() {
  return (apiBaseInput.value || 'http://localhost:5037').trim().replace(/\/+$/, '');
}

async function loadProjects(preferredId) {
  const apiBase = getApiBase();
  projectSelect.textContent = '';

  const setPlaceholder = (text) => {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = text;
    projectSelect.appendChild(opt);
  };

  try {
    const res = await fetch(`${apiBase}/api/projects`);
    if (res.status === 403) {
      setPlaceholder('Origem não autorizada (403)');
      statusEl.textContent = `403: inclua ${extOrigin} em ScopeGuard:AllowedOrigins e reinicie a API.`;
      return false;
    }
    if (!res.ok) {
      setPlaceholder(`Erro HTTP ${res.status}`);
      statusEl.textContent = `Erro ao listar projetos: HTTP ${res.status}.`;
      return false;
    }

    const projects = await res.json();
    if (!Array.isArray(projects) || projects.length === 0) {
      setPlaceholder('Nenhum projeto criado');
      statusEl.textContent = 'Crie um projeto no ScopeGuard primeiro.';
      return true;
    }

    for (const p of projects) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.name || p.id;
      projectSelect.appendChild(opt);
    }

    const match = preferredId && projects.some((p) => p.id === preferredId);
    projectSelect.value = match ? preferredId : projects[0].id;
    return true;
  } catch {
    setPlaceholder('API offline ou bloqueada');
    statusEl.textContent = `Sem conexão com ${apiBase}. Verifique se a API está rodando e se AllowedOrigins inclui esta extensão.`;
    return false;
  }
}

chrome.storage.local.get(fields, async (saved) => {
  if (saved.apiBase) apiBaseInput.value = saved.apiBase;
  if (saved.token) tokenInput.value = saved.token;
  if (saved.sessionKind) sessionSelect.value = saved.sessionKind;
  enabledInput.checked = Boolean(saved.enabled);

  const ok = await loadProjects(saved.projectId);
  if (ok && projectSelect.value) {
    chrome.storage.local.set({ projectId: projectSelect.value });
  }
});

document.getElementById('reloadProjectsBtn').addEventListener('click', async () => {
  statusEl.textContent = 'Atualizando projetos…';
  const ok = await loadProjects(projectSelect.value);
  if (ok && projectSelect.value) {
    statusEl.textContent = 'Lista de projetos atualizada.';
  }
});

projectSelect.addEventListener('change', () => {
  chrome.storage.local.set({ projectId: projectSelect.value });
});

document.getElementById('saveBtn').addEventListener('click', async () => {
  const apiBase = getApiBase();
  const token = tokenInput.value.trim();
  const sessionKind = sessionSelect.value;
  const enabled = enabledInput.checked;

  if (token && token.length < 16) {
    statusEl.textContent = 'O token precisa ter pelo menos 16 caracteres.';
    return;
  }

  const ok = await loadProjects(projectSelect.value);
  if (!ok) return;

  const projectId = projectSelect.value;
  await chrome.storage.local.set({ apiBase, projectId, token, sessionKind, enabled });

  if (!projectId) {
    statusEl.textContent = 'Crie e selecione um projeto antes de capturar.';
    return;
  }

  statusEl.textContent = enabled
    ? 'Configuração salva. Abra o DevTools (F12) na aba do alvo para capturar.'
    : 'Configuração salva (captura pausada).';
});
