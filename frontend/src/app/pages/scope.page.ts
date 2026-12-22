import { httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { ProjectStore } from '../core/project.store';
import { isValidRule } from '../core/scope-rule';

@Component({
  template: `
    <div class="page">
      <h1 class="text-xl font-semibold">Escopo</h1>
      <p class="text-ink-2">A denylist vence a allowlist. Fora da allowlist, nada é enviado.
        <code class="font-mono">*.alvo.com</code> cobre só os subdomínios: libere <code class="font-mono">alvo.com</code> à parte.
        Sem porta na regra, só a porta padrão (80/443) é liberada.</p>
      <p role="alert" class="text-crit">{{ error() }}</p>

      @for (section of sections; track section.title) {
        <h2 class="section-title">{{ section.title }}</h2>
        @for (rule of rules(section.allow); track rule.id) {
          <div class="flex min-h-8 items-center gap-2 border-b border-line hover:bg-hover">
            <span class="tag" [class]="section.allow ? 'bg-ok-bg text-ok' : 'bg-crit-bg text-crit'">{{ section.verb }}</span>
            <code class="flex-1 font-mono break-all">{{ rule.pattern }}</code>
            <button type="button" class="cursor-pointer text-sm text-ink-3" [attr.aria-label]="'Remover ' + rule.pattern"
              (click)="remove(rule.id)">Remover</button>
          </div>
        }
        @if (!section.allow) {
          @for (locked of store.lockedDeny(); track locked) {
            <div class="flex min-h-8 items-center gap-2 border-b border-line">
              <span class="tag bg-crit-bg text-crit">bloquear</span>
              <code class="flex-1 font-mono">{{ locked }}</code>
              <span class="text-sm text-ink-3">fixo no backend</span>
            </div>
          }
        }
        <form class="flex items-center gap-2 border-b border-line" (submit)="$event.preventDefault(); add(section.allow, box)">
          <input #box class="h-8 min-w-0 flex-1 bg-transparent font-mono outline-none focus:bg-hover" autocomplete="off"
            [attr.aria-label]="'Nova regra: ' + section.title" [placeholder]="section.hint">
          <button type="submit" class="btn py-0.5 text-sm" [disabled]="saving()">Adicionar</button>
        </form>
      }

      <h2 class="section-title">Rate limit do projeto</h2>
      <label class="flex items-center justify-between py-2">Requisições por segundo, somando todos os hosts (1 a 30)
        <input #rate type="number" min="1" max="30" class="field w-20 text-right font-mono"
          [value]="store.project()?.maxRequestsPerSecondPerHost" (change)="setRate(rate.valueAsNumber)">
      </label>

      <h2 class="section-title">Testar uma URL</h2>
      <p class="text-ink-2">A resposta vem do mesmo Scope Gate que libera o tráfego.</p>
      <input #url class="field mt-2 w-full font-mono" aria-label="URL para testar" placeholder="https://api.alvo.com/v1/users"
        [value]="probe()" (input)="probe.set(url.value)">
      @if (verdict(); as v) {
        <p class="mt-2 rounded-md px-2 py-1" role="status" [class]="v.isAllowed ? 'bg-ok-bg text-ok' : 'bg-crit-bg text-crit'">
          {{ v.isAllowed ? 'Em escopo' : 'Bloqueada' }}: <span class="font-mono text-sm">{{ v.reason }}</span>
        </p>
      }
    </div>`,
})
export class ScopePage {
  protected readonly store = inject(ProjectStore);
  protected readonly error = signal('');
  protected readonly probe = signal('');
  protected readonly saving = signal(false);
  protected readonly sections = [
    { allow: true, title: 'Allowlist', verb: 'permitir', hint: '+ *.alvo.com, api.alvo.com:8443 ou api.alvo.com/v2 e Enter' },
    { allow: false, title: 'Denylist (rotas protegidas)', verb: 'bloquear', hint: '+ /admin e Enter' },
  ];

  private readonly check = httpResource<{ isAllowed: boolean; reason: string }>(() => {
    const id = this.store.projectId(), url = this.probe().trim();
    // as regras entram na dependência: mudou uma regra, o veredito é pedido de novo
    this.store.project();
    return id && url ? { url: `/api/scope/${id}/check`, params: { url } } : undefined;
  });
  protected readonly verdict = computed(() => this.check.hasValue() ? this.check.value() : undefined);

  protected rules(allow: boolean) {
    return this.store.project()?.scopeRules.filter(r => r.isAllowlist === allow) ?? [];
  }

  protected async add(allow: boolean, box: HTMLInputElement) {
    const value = box.value.trim().toLowerCase();
    if (!value) return;
    if (!isValidRule(value, allow)) {
      this.error.set(allow
        ? 'Use um host como api.alvo.com, *.alvo.com, api.alvo.com:8443 ou api.alvo.com/v2.'
        : 'Use um caminho como /admin ou um host como interno.alvo.com.');
      return;
    }
    await this.run(async () => { await this.store.addRule(value, allow); box.value = ''; });
  }

  protected remove(id: string) { return this.run(() => this.store.removeRule(id)); }

  protected async setRate(n: number) {
    if (!Number.isInteger(n) || n < 1 || n > 30) {
      this.error.set('O limite vai de 1 a 30 requisições por segundo.');
      return;
    }
    await this.run(() => this.store.setRate(n));
  }

  private async run(action: () => Promise<unknown>) {
    this.error.set('');
    this.saving.set(true);
    try { await action(); }
    catch (err: unknown) {
      // a API explica a recusa (regra larga demais, caminho sozinho na allowlist...)
      const reason = (err as { error?: { error?: string } })?.error?.error;
      this.error.set(reason ?? 'A API recusou a mudança. Tente de novo.');
    } finally {
      this.saving.set(false);
    }
  }
}
