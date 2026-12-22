import { chainingHints, isHardening, linkedEndpoints, shortTarget, validationTip } from './finding-insights';
import { Endpoint, Finding } from './models';

const finding = (over: Partial<Finding>): Finding => ({
  id: '1', investigatorId: 'A02-TransportAndHeaders', category: 'A02CryptographicAndTransport', title: '',
  targetUrl: 'https://alvo.test', severity: 'Low', confidence: 'High', summary: '', sanitizedEvidence: '',
  remediation: '', triageStatus: 'New', notes: '', ...over,
});
const endpoint = (over: Partial<Endpoint>): Endpoint =>
  ({ id: 'e', method: 'GET', url: 'https://alvo.test/api/me', statusCode: 200, session: 'AccountA', ...over });

describe('isHardening', () => {
  it('não esconde CORS nem erro de SQL', () => {
    expect(isHardening(finding({ title: 'CORS Arbitrary Origin Reflection', severity: 'High' }))).toBe(false);
    expect(isHardening(finding({ title: 'Verbose Stack Trace / Error Disclosed (SQL Error)', severity: 'High' }))).toBe(false);
    expect(isHardening(finding({ title: 'Missing Security Headers on https://alvo.test (X)' }))).toBe(true);
    expect(isHardening(finding({ title: 'Qualquer', severity: 'Info' }))).toBe(true);
  });
});

describe('linkedEndpoints', () => {
  it('usa a rota de exemplo nos achados por origem', () => {
    const f = finding({ sanitizedEvidence: 'Example: https://alvo.test/api/me\nCSP: x' });
    expect(linkedEndpoints(f, [endpoint({ id: 'a' })]).map(e => e.id)).toEqual(['a']);
  });

  it('oferece uma rota por método e prefere a sessão da evidência', () => {
    const f = finding({ targetUrl: 'https://alvo.test/api/me', sanitizedEvidence: 'Session: AccountB\nCache-Control: public' });
    const ids = linkedEndpoints(f, [
      endpoint({ id: 'a' }), endpoint({ id: 'b', session: 'AccountB' }),
      endpoint({ id: 'p', method: 'POST' }), endpoint({ id: 'x', url: 'https://alvo.test/outra' }),
    ]).map(e => e.id);
    expect(ids).toEqual(['b', 'p']);
  });
});

describe('chainingHints', () => {
  const csp = finding({ id: '2', title: 'Weak Content-Security-Policy Directives', summary: "'unsafe-eval'; 'unsafe-inline'" });

  it('mostra todas as fraquezas da CSP da mesma origem', () => {
    expect(chainingHints(finding({}), [csp]).length).toBe(2);
    expect(chainingHints(finding({ targetUrl: 'https://outro.test' }), [csp])).toEqual([]);
  });

  it('ignora achados descartados', () => {
    expect(chainingHints(finding({}), [{ ...csp, triageStatus: 'FalsePositive' }])).toEqual([]);
  });
});

describe('shortTarget', () => {
  it('mostra host e caminho, sem query', () => {
    expect(shortTarget('https://alvo.test/api/me?x=1')).toBe('alvo.test/api/me');
    expect(shortTarget('https://alvo.test/')).toBe('alvo.test');
    expect(shortTarget('invalida')).toBe('invalida');
  });
});

describe('validationTip do API1', () => {
  const api1 = (title: string) => validationTip(finding({ investigatorId: 'API1-AuthDiff', title }));

  it('não assume que a conta A é a dona do recurso', () => {
    expect(api1('Cross-Account Data Access via Read-Only Replay (Account B vs Account A)')).not.toContain('Conta A');
  });

  it('pede envio sem auth no achado anônimo', () => {
    expect(api1('Authenticated Data Returned Without Credentials via Read-Only Replay')).toContain('Sem auth');
  });
});
