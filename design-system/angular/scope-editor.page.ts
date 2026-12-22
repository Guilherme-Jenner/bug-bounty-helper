import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { ScopeGateService } from './scope-gate.service';

@Component({
  selector: 'sg-scope-editor',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="mx-auto max-w-2xl p-6">
      <h1 class="text-xl font-semibold">Escopo</h1>
      <p class="text-ink-2">A denylist vence a allowlist. Fora da allowlist, nada é enviado.</p>

      <p role="alert" class="text-crit">{{ error() }}</p>

      @for (section of sections; track section.key) {
        <h2 class="mt-6 border-b border-line-strong pb-1 font-medium">{{ section.title }}</h2>
        @for (rule of rules()[section.key]; track rule) {
          <div class="flex h-8 items-center justify-between border-b border-line hover:bg-hover">
            <code class="font-mono">{{ rule }}</code>
            <button type="button" class="text-sm text-ink-3" [attr.aria-label]="'Remover ' + rule" (click)="remove(section.key, rule)">Remover</button>
          </div>
        }
        <form (submit)="$event.preventDefault(); add(section.key, box.value) && (box.value = '')">
          <input #box [attr.aria-label]="'Nova regra em ' + section.title" [placeholder]="section.hint"
            class="h-8 w-full bg-transparent font-mono outline-none focus:bg-hover" />
        </form>
      }

      <h2 class="mt-6 border-b border-line-strong pb-1 font-medium">Rate limit por host</h2>
      <label class="flex items-center justify-between py-2">
        Padrão (req/s)
        <input #rate type="number" min="1" max="50" [value]="rules().defaultRate" (change)="setRate(rate.valueAsNumber)"
          class="w-20 rounded-md border border-line bg-canvas px-2 py-1 text-right font-mono" />
      </label>

      <h2 class="mt-6 border-b border-line-strong pb-1 font-medium">Testar uma URL</h2>
      <input #url [value]="probe()" (input)="probe.set(url.value)" aria-label="URL para testar"
        class="mt-2 w-full rounded-md border border-line bg-canvas px-2 py-1.5 font-mono" />
      <p class="mt-2 rounded-md px-2 py-1" role="status" [class]="verdict().ok ? 'bg-ok-bg text-ok' : 'bg-crit-bg text-crit'">
        {{ verdict().ok ? 'Em escopo' : 'Bloqueada' }}: {{ verdict().reason }}
      </p>
    </div>`,
})
export class ScopeEditorPage {
  private readonly gate = inject(ScopeGateService);
  protected readonly rules = this.gate.rules;
  protected readonly error = signal('');
  protected readonly probe = signal('https://api.alvo.com/v1/users');
  protected readonly verdict = computed(() => this.gate.evaluate(this.probe()));
  protected readonly sections = [
    { key: 'allow', title: 'Allowlist', hint: '+ *.alvo.com' },
    { key: 'deny', title: 'Denylist (rotas protegidas)', hint: '+ /logout' },
  ] as const;

  protected add(key: 'allow' | 'deny', raw: string): boolean {
    const value = raw.trim().toLowerCase();
    // '*' sozinho ou '*.com' liberariam a internet inteira
    const valid = key === 'deny' ? /^\/[^\s?#]+$/.test(value) : /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/.test(value);
    this.error.set(valid ? '' : key === 'deny'
      ? 'A rota precisa começar com / e não ter espaços, ? ou #.'
      : 'Use um host como api.alvo.com ou *.alvo.com.');
    if (!valid) return false;
    this.rules.update(r => ({ ...r, [key]: [...new Set([...r[key], value])] }));
    return true;
  }

  protected remove(key: 'allow' | 'deny', value: string) {
    this.rules.update(r => ({ ...r, [key]: r[key].filter(v => v !== value) }));
  }

  protected setRate(n: number) {
    if (Number.isFinite(n)) this.rules.update(r => ({ ...r, defaultRate: Math.min(50, Math.max(1, Math.round(n))) }));
  }
}
