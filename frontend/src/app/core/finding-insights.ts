import { Endpoint, Finding } from './models';

const HARDENING_TITLES = ['Missing Security Headers', 'Weak Content-Security-Policy', 'Missing Clickjacking Protection'];

/** Pelo tipo de achado, não pelo investigador: o de transporte também acha CORS, e o de fingerprinting, erro de SQL. */
export const isHardening = (f: Finding) =>
  f.severity === 'Info' || HARDENING_TITLES.some(t => f.title.startsWith(t));

/** Uma rota por método: o achado não guarda o método, então a escolha fica com quem analisa. */
export function linkedEndpoints(f: Finding, endpoints: Endpoint[]): Endpoint[] {
  // achados por origem citam na evidência a rota de exemplo
  const url = /^Example: (\S+)/m.exec(f.sanitizedEvidence)?.[1] ?? f.targetUrl;
  const session = /^Session: (\w+)/m.exec(f.sanitizedEvidence)?.[1];
  const base = (u: string) => u.split('?')[0].replace(/\/$/, '');
  const score = (e: Endpoint) => (e.url === url ? 2 : 0) + (e.session === session ? 1 : 0);

  const byMethod = new Map<string, Endpoint>();
  for (const e of endpoints) {
    if (base(e.url) !== base(url)) continue;
    const current = byMethod.get(e.method);
    if (!current || score(e) > score(current)) byMethod.set(e.method, e);
  }
  return [...byMethod.values()];
}

/** Outros achados da mesma origem, ainda não descartados, que mudam o impacto deste. */
export function chainingHints(f: Finding, all: Finding[]): string[] {
  const origin = originOf(f.targetUrl);
  if (!origin) return [];
  const hints = new Set<string>();
  for (const other of all) {
    if (other.id === f.id || originOf(other.targetUrl) !== origin) continue;
    if (other.triageStatus === 'FalsePositive' || other.triageStatus === 'Ignored') continue;
    if (other.title.startsWith('Weak Content-Security-Policy')) {
      if (other.summary.includes('unsafe-eval')) {
        hints.add("CSP desta origem permite 'unsafe-eval' (facilita exploração de XSS via eval/new Function).");
      }
      if (other.summary.includes('unsafe-inline')) hints.add("CSP desta origem permite 'unsafe-inline' em scripts.");
    } else if (other.title.startsWith('Missing Security Headers')) {
      if (other.title.includes('X-Content-Type-Options')) {
        hints.add('Origem sem X-Content-Type-Options: nosniff (verifique MIME sniffing em rotas de upload/download).');
      }
      if (other.title.includes('Strict-Transport-Security')) {
        hints.add('Origem sem HSTS (verifique se HTTP puro responde sem redirecionar para HTTPS).');
      }
    } else if (other.title.startsWith('Missing Clickjacking Protection')) {
      hints.add('Origem sem frame-ancestors / X-Frame-Options (possível clickjacking se houver ações sensíveis).');
    }
  }
  return [...hints];
}

const TIPS: Record<string, string> = {
  'API1-AuthDiff': 'Use duas contas de teste suas: no Repetidor, envie a requisição da conta dona com a sessão da outra e confira em "Iguais" se os dados sensíveis da dona retornam.',
  'API2-JwtAndSession': 'Decodifique apenas o payload do JWT localmente para checar escopo/claims. Se não houver IDOR nem persistência após logout, falta de exp isolada tende a ser informativa.',
  'API3-ExcessiveDataExposure': 'Confira no Inspector se o valor é realmente um segredo privado (secret, access token) ou apenas um identificador público enviado pelo próprio cliente.',
  'A05-CacheControl': 'Confirme que a rota devolve dados da conta e que X-Cache/CF-Cache-Status indica HIT. Extensão .css/.js com corpo JSON ou HTML sugere Web Cache Deception.',
  'A02-CspAndFraming': 'Hardening isolado raramente paga bounty. Guarde como contexto caso encontre XSS ou reflexão na mesma origem.',
  'A02-TransportAndHeaders': 'Para CORS, teste com Origin forjado e verifique se Access-Control-Allow-Credentials: true acompanha a reflexão. Headers ausentes isolados são hardening.',
  'A08-ClientSource': 'Verifique no DevTools se o sink/reflexão recebe entrada controlada pelo usuário e cruze com a CSP desta origem.',
};

const ANONYMOUS_TIP = 'No Repetidor, envie a requisição com a sessão "Sem auth" e confira em "Iguais" se os dados sensíveis da conta dona retornam.';

export const validationTip = (f: Finding) =>
  f.title.includes('Without Credentials') ? ANONYMOUS_TIP :
  TIPS[f.investigatorId] ?? 'Abra a requisição no Inspector para revisar headers, payload e resposta antes de reportar.';

/** Host e caminho, sem esquema nem query. O corte visual é do CSS. */
export function shortTarget(url: string): string {
  if (!URL.canParse(url)) return url;
  const u = new URL(url);
  return u.host + (u.pathname === '/' ? '' : u.pathname);
}

const originOf = (url: string) => URL.canParse(url) ? new URL(url).origin : '';
