import { SessionKind } from './models';

export const METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];

export interface RepeaterTab {
  id: string; name: string; method: string; url: string;
  headers: Record<string, string>; body: string; session: SessionKind;
}
export interface RepeaterExchange {
  id: string; method: string; url: string;
  requestHeaders: Record<string, string>; requestBody: string; session: SessionKind;
  statusCode: number; responseHeaders: Record<string, string>; responseBody: string;
  durationMs: number; sentAtUtc: string;
  matches: { session: SessionKind; same: string[]; different: string[] }[];
}
export interface RepeaterAttachment {
  fieldName: string; fileName: string; contentType: string; base64: string; size?: number;
}
/** O que está na tela: os headers ficam como texto para poderem ser editados livremente. */
export interface RepeaterDraft { method: string; url: string; headers: string; body: string; session: SessionKind }

export const formatHeaders = (headers: Record<string, string>) =>
  Object.entries(headers).map(([name, value]) => `${name}: ${value}`).join('\n');

export function parseHeaders(text: string): { headers: Record<string, string>; invalid: string[] } {
  const headers: Record<string, string> = {};
  const invalid: string[] = [];
  for (const line of text.split('\n').map(l => l.trim()).filter(Boolean)) {
    const colon = line.indexOf(':');
    if (colon < 1) { invalid.push(line); continue; }
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    headers[name] = name in headers ? `${headers[name]}, ${value}` : value;
  }
  return { headers, invalid };
}

export const isHtml = (headers: Record<string, string>) =>
  Object.entries(headers).some(([name, value]) => name.toLowerCase() === 'content-type' && value.includes('text/html'));

const CSP = `default-src 'none'; style-src 'unsafe-inline'; img-src data:`;

/**
 * Documento do Preview. A CSP barra scripts e recursos externos, mas não um clique em link nem um preconnect:
 * o que faria o navegador falar com o alvo por fora do Scope Gate é removido aqui.
 */
export function previewDocument(html: string): string {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  // template entra na lista porque um shadow root declarativo esconderia links dele
  doc.querySelectorAll('script, link, base, meta[http-equiv], iframe, frame, object, embed, template, set, animate')
    .forEach(node => node.remove());
  for (const node of doc.querySelectorAll('*')) {
    for (const name of ['href', 'xlink:href', 'action', 'formaction', 'ping', 'target']) node.removeAttribute(name);
  }
  const meta = doc.createElement('meta');
  meta.setAttribute('http-equiv', 'Content-Security-Policy');
  meta.setAttribute('content', CSP);
  doc.head.prepend(meta);
  return '<!DOCTYPE html>' + doc.documentElement.outerHTML;
}
