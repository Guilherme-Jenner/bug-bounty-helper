import { Endpoint } from './models';

export type Stack = 'WordPress' | 'REST' | 'GraphQL';
export interface RouteRow extends Endpoint {
  host: string;
  path: string;
  stack: Stack;
  params: { name: string; risky: boolean }[];
}

const RISKY = /^(id|.*_id|userid|role|admin|file|path|url|uri|next|redirect|return|callback|cmd)$/i;

/** Deriva host, stack e parâmetros a partir da URL capturada. */
export function toRouteRow(e: Endpoint): RouteRow {
  let url: URL;
  try { url = new URL(e.url); }
  catch { return { ...e, host: '(URL inválida)', path: e.url, stack: 'REST', params: [] }; }

  const path = url.pathname;
  const stack: Stack = /\/wp-(json|admin|content|includes|login)/i.test(path) ? 'WordPress'
    : /\/graphql\b/i.test(path) ? 'GraphQL' : 'REST';
  const params = [...new Set(url.searchParams.keys())].map(name => ({ name, risky: RISKY.test(name) }));
  return { ...e, host: url.host, path, stack, params };
}
