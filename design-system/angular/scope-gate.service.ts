import { Injectable, signal } from '@angular/core';
import { ScopeRules } from './models';

export type Verdict = { ok: boolean; reason: string };

/**
 * Prévia do Scope Gate para a UI. A decisão que bloqueia o tráfego precisa
 * ser repetida no backend: o cliente nunca é a barreira.
 */
@Injectable({ providedIn: 'root' })
export class ScopeGateService {
  readonly rules = signal<ScopeRules>({
    allow: ['*.alvo.com'],
    deny: ['/logout', '/checkout'],
    ratePerHost: {},
    defaultRate: 5,
  });

  evaluate(raw: string): Verdict {
    let url: URL;
    try { url = new URL(raw); } catch { return { ok: false, reason: 'URL inválida' }; }
    if (!/^https?:$/.test(url.protocol)) return { ok: false, reason: 'Só http e https' };

    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    const { allow, deny } = this.rules();
    const allowed = allow.find(p => {
      const rule = p.toLowerCase();
      // '*.alvo.com' cobre subdomínios, não o apex nem 'alvo.com.outro.net'
      return rule.startsWith('*.') ? host.endsWith(rule.slice(1)) : host === rule;
    });
    if (!allowed) return { ok: false, reason: 'Host fora da allowlist' };

    let path = url.pathname;
    try { path = decodeURIComponent(path); } catch { return { ok: false, reason: 'Caminho mal codificado' }; }
    path = path.toLowerCase().replace(/\/{2,}/g, '/');
    const blocked = deny.find(d => {
      const rule = d.toLowerCase().replace(/\/+$/, '');
      return rule !== '' && (path === rule || path.startsWith(rule + '/'));
    });
    // denylist sempre vence a allowlist
    if (blocked) return { ok: false, reason: `Rota protegida por ${blocked}` };

    const rate = this.rules().ratePerHost[host] ?? this.rules().defaultRate;
    return { ok: true, reason: `Permitida por ${allowed}, até ${rate} req/s` };
  }
}
