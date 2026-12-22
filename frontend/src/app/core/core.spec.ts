import { bodyLines, formatJson } from './json-lines';
import { toRouteRow } from './routes-tree';
import { isValidRule } from './scope-rule';

describe('toLines', () => {
  it('gera os mesmos caminhos que o backend', () => {
    const paths = bodyLines('{"user":{"roles":["a"]}}').map(l => l.path);
    expect(paths).toContain('user.roles[0]');
  });

  it('não quebra com corpo que não é JSON', () => {
    expect(bodyLines('<html>')[0].text).toBe('<html>');
  });
});

describe('formatJson', () => {
  it('indenta JSON válido com 2 espaços', () => {
    expect(formatJson('{"a":1,"b":{"c":[2,3]}}')).toBe('{\n  "a": 1,\n  "b": {\n    "c": [\n      2,\n      3\n    ]\n  }\n}');
  });

  it('mantém texto que não é JSON intacto', () => {
    expect(formatJson('a=1&b=2')).toBe('a=1&b=2');
    expect(formatJson('')).toBe('');
  });
});

describe('toRouteRow', () => {
  it('identifica stack e parâmetros de risco', () => {
    const row = toRouteRow({
      id: '1', method: 'GET', statusCode: 200, session: 'AccountA',
      url: 'https://blog.alvo.com/wp-json/wp/v2/posts?user_id=1&page=2',
    });
    expect(row.stack).toBe('WordPress');
    expect(row.params).toEqual([{ name: 'user_id', risky: true }, { name: 'page', risky: false }]);
  });
});

describe('isValidRule', () => {
  it('recusa curingas que liberariam demais', () => {
    expect(isValidRule('*', true)).toBe(false);
    expect(isValidRule('*.com', true)).toBe(false);
    expect(isValidRule('*.alvo.com', true)).toBe(true);
    expect(isValidRule('/admin', true)).toBe(false);
    expect(isValidRule('/admin', false)).toBe(true);
  });

  it('aceita porta, caminho e esquema na allowlist', () => {
    expect(isValidRule('api.alvo.com:8443', true)).toBe(true);
    expect(isValidRule('api.alvo.com/v2', true)).toBe(true);
    expect(isValidRule('https://*.alvo.com', true)).toBe(true);
    expect(isValidRule('/api', true)).toBe(false);
  });
});
