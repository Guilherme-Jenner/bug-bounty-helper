export type Theme = 'light' | 'dark';

const KEY = 'sg.theme';
const isTheme = (value: unknown): value is Theme => value === 'light' || value === 'dark';

/** Só devolve 'light' ou 'dark'. Qualquer outro valor salvo é apagado. */
export function storedTheme(): Theme | null {
  try {
    const value = localStorage.getItem(KEY);
    if (isTheme(value)) return value;
    if (value !== null) localStorage.removeItem(KEY);
  } catch { /* armazenamento bloqueado: segue o tema do sistema */ }
  return null;
}

/** Chamado antes do bootstrap. Sem escolha salva, vale o tema do sistema. */
export function applyStoredTheme() {
  const theme = storedTheme();
  if (theme) document.documentElement.dataset['theme'] = theme;
}

export function toggleTheme() {
  const root = document.documentElement;
  const current = root.dataset['theme'];
  const dark = isTheme(current) ? current === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  const next: Theme = dark ? 'light' : 'dark';
  root.dataset['theme'] = next;
  try { localStorage.setItem(KEY, next); } catch { /* vale só até recarregar */ }
}
