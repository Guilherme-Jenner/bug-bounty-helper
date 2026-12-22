export interface JsonLine { text: string; path: string }

/** Achata o JSON em linhas com o mesmo formato de caminho usado pelo backend (`user.roles[0]`). */
export function toLines(value: unknown, path = '', indent = 0, key: string | null = null, last = true): JsonLine[] {
  const pad = '  '.repeat(indent) + (key === null ? '' : `${JSON.stringify(key)}: `);
  const comma = last ? '' : ',';
  if (value === null || typeof value !== 'object') return [{ path, text: pad + JSON.stringify(value) + comma }];

  const isArray = Array.isArray(value);
  const entries = Object.entries(value);
  const [open, close] = isArray ? ['[', ']'] : ['{', '}'];
  if (!entries.length) return [{ path, text: pad + open + close + comma }];

  return [
    { path, text: pad + open },
    ...entries.flatMap(([k, v], i) => toLines(
      v, isArray ? `${path}[${k}]` : path ? `${path}.${k}` : k,
      indent + 1, isArray ? null : k, i === entries.length - 1)),
    { path, text: '  '.repeat(indent) + close + comma },
  ];
}

/** Corpo que não é JSON aparece como texto puro, sem caminhos para destacar. */
export function bodyLines(body: string): JsonLine[] {
  if (!body) return [{ path: '', text: '(sem corpo)' }];
  try { return toLines(JSON.parse(body)); }
  catch { return body.split('\n').map(text => ({ path: '', text })); }
}

/** Formata JSON com recuo de 2 espaços; se não for JSON válido, devolve o texto original. */
export function formatJson(body: string): string {
  if (!body?.trim()) return body;
  try { return JSON.stringify(JSON.parse(body), null, 2); }
  catch { return body; }
}
