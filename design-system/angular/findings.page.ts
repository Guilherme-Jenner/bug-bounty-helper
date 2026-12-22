import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { ConfidenceBadge, SeverityBadge } from './badges';
import { Finding } from './models';

export function toMarkdown(f: Finding): string {
  const fence = '```';
  return [
    `## ${f.title}`,
    '',
    `**Categoria:** ${f.category}  `,
    `**Severidade sugerida:** ${f.severity}  `,
    `**Endpoint:** \`${f.method} ${f.url}\``,
    '',
    '### Passos para reproduzir',
    ...f.steps.map((s, i) => `${i + 1}. ${s}`),
    '',
    '### Evidência (sanitizada)',
    fence, f.evidence, fence,
    '',
    '### Impacto',
    f.impact,
  ].join('\n');
}

@Component({
  selector: 'sg-findings-page',
  imports: [SeverityBadge, ConfidenceBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(document:keydown.escape)': 'selected.set(null)', class: 'flex h-full' },
  template: `
    <section class="min-w-0 flex-1 overflow-auto p-6">
      <h1 class="mb-4 text-xl font-semibold">Findings</h1>
      @for (g of groups(); track g[0]) {
        <h2 class="mt-4 border-b border-line-strong py-1 font-medium">{{ g[0] }} <span class="text-ink-3">{{ g[1].length }}</span></h2>
        @for (f of g[1]; track f.id) {
          <button type="button" (click)="open(f)" [class.bg-accent-soft]="selected()?.id === f.id"
            class="flex w-full items-center gap-3 border-b border-line px-2 py-2 text-left hover:bg-hover">
            <sg-severity class="w-16" [level]="f.severity" />
            <span class="min-w-0 flex-1 truncate">{{ f.title }}</span>
            <sg-confidence class="w-28" [value]="f.confidence" />
          </button>
        }
      } @empty { <p class="text-ink-3">Nenhum achado ainda. Rode o recon ou importe um .har.</p> }
    </section>

    @if (selected(); as f) {
      <aside class="w-[min(440px,100%)] overflow-auto border-l border-line bg-raised p-4" aria-label="Detalhe do achado">
        <button type="button" class="float-right text-ink-3" (click)="selected.set(null)">Fechar</button>
        <h2 class="text-lg font-semibold">{{ f.title }}</h2>
        <p class="my-2 font-mono text-xs break-all text-ink-2">{{ f.method }} {{ f.url }}</p>
        <pre class="overflow-x-auto rounded-md border border-line bg-bg p-3 font-mono text-sm">{{ f.evidence }}</pre>
        <p class="my-3">{{ f.impact }}</p>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="rounded-md border border-line px-3 py-1.5" (click)="retest.emit(f.id)">Re-testar investigador</button>
          <button type="button" class="rounded-md bg-accent-solid px-3 py-1.5 text-white" (click)="copy(f)">Copiar Markdown (HackerOne/Bugcrowd)</button>
        </div>
        <p class="mt-2 text-sm text-ink-3" role="status">{{ notice() }}</p>
      </aside>
    }`,
})
export class FindingsPage {
  readonly findings = input<Finding[]>([]);
  readonly retest = output<string>();
  protected readonly selected = signal<Finding | null>(null);
  protected readonly notice = signal('');
  protected readonly groups = computed(() => {
    const by = new Map<string, Finding[]>();
    for (const f of this.findings()) by.set(f.category, [...(by.get(f.category) ?? []), f]);
    return [...by].sort(([a], [b]) => a.localeCompare(b));
  });

  protected open(f: Finding) { this.notice.set(''); this.selected.set(f); }

  protected async copy(f: Finding) {
    try {
      await navigator.clipboard.writeText(toMarkdown(f));
      this.notice.set('Markdown copiado.');
    } catch {
      this.notice.set('O navegador bloqueou a cópia. Permita o acesso à área de transferência.');
    }
  }
}
