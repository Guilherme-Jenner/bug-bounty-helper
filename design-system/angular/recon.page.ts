import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { MethodBadge } from './badges';
import { HttpMethod, RouteNode, Stack } from './models';
import { ReconStream } from './recon-stream.service';

const toggle = <T>(set: ReadonlySet<T>, v: T) => {
  const next = new Set(set);
  next.has(v) ? next.delete(v) : next.add(v);
  return next;
};

@Component({
  selector: 'sg-recon-page',
  imports: [MethodBadge, RouterLink],
  providers: [ReconStream],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="sticky top-0 border-b border-line bg-canvas px-6 py-3">
      <div class="flex items-center justify-between gap-4">
        <h1 class="text-xl font-semibold">Recon &amp; Rotas</h1>
        <span class="text-sm text-ink-3" role="status">{{ stream.progress().done }} / {{ stream.progress().total }} requisições</span>
        <button type="button" class="rounded-md border border-line px-3 py-1.5"
          (click)="stream.state() === 'running' ? stream.stop() : stream.start(projectId())">
          {{ stream.state() === 'running' ? 'Pausar' : 'Iniciar recon' }}
        </button>
      </div>
      <div class="mt-2 h-0.5 bg-line"><div class="h-full bg-accent" [style.width.%]="percent()"></div></div>
      <div class="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Filtros">
        @for (m of allMethods; track m) {
          <button type="button" class="chip" [attr.aria-pressed]="methods().has(m)" (click)="flipMethod(m)">{{ m }}</button>
        }
        @for (s of allStacks; track s) {
          <button type="button" class="chip" [attr.aria-pressed]="stacks().has(s)" (click)="flipStack(s)">{{ s }}</button>
        }
        <button type="button" class="chip" [attr.aria-pressed]="riskOnly()" (click)="riskOnly.update(v => !v)">Parâmetro de risco</button>
      </div>
    </header>

    @for (group of groups(); track group[0]) {
      <section>
        <button type="button" class="flex w-full gap-2 border-b border-line px-6 py-1.5 font-mono font-medium hover:bg-hover"
          [attr.aria-expanded]="!closed().has(group[0])" (click)="flipHost(group[0])">
          <span aria-hidden="true">{{ closed().has(group[0]) ? '▸' : '▾' }}</span>
          {{ group[0] }} <span class="text-ink-3">{{ group[1].length }}</span>
        </button>
        @if (!closed().has(group[0])) {
          @for (r of group[1]; track r.id) {
            <a [routerLink]="['/rotas', r.id]" class="flex h-8 items-center gap-3 border-b border-line pr-6 pl-12 hover:bg-hover">
              <sg-method [method]="r.method" />
              <span class="min-w-0 flex-1 truncate font-mono text-sm">{{ r.path }}</span>
              @for (p of r.params; track p.name) {
                <code class="rounded-sm px-1 text-xs" [class]="p.risky ? 'bg-high-bg text-high' : 'bg-low-bg text-low'">{{ p.name }}</code>
              }
              <span class="w-20 text-sm text-ink-3">{{ r.stack }}</span>
              <span class="w-8 text-right font-mono text-sm">{{ r.status }}</span>
            </a>
            @for (pl of r.plugins ?? []; track pl.slug) {
              <div class="border-b border-line py-1 pl-28 font-mono text-xs text-ink-2">
                {{ pl.slug }} {{ pl.version }} @if (pl.advisory) { <span class="text-med">{{ pl.advisory }}</span> }
              </div>
            }
          }
        }
      </section>
    } @empty {
      <p class="p-8 text-ink-3">Nenhuma rota com esses filtros. Remova um filtro ou inicie o recon.</p>
    }`,
  styles: `.chip { border: 1px solid var(--line); border-radius: 6px; padding: 2px 8px; font-size: var(--fs-sm); color: var(--text-2); }
    .chip[aria-pressed="true"] { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }`,
})
export class ReconPage {
  readonly projectId = input('demo');
  protected readonly stream = inject(ReconStream);
  protected readonly allMethods: HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
  protected readonly allStacks: Stack[] = ['WordPress', 'REST', 'GraphQL'];
  protected readonly methods = signal<ReadonlySet<HttpMethod>>(new Set());
  protected readonly stacks = signal<ReadonlySet<Stack>>(new Set());
  protected readonly closed = signal<ReadonlySet<string>>(new Set());
  protected readonly riskOnly = signal(false);

  protected readonly percent = computed(() => {
    const { done, total } = this.stream.progress();
    return total ? (done / total) * 100 : 0;
  });
  protected readonly groups = computed(() => {
    const m = this.methods(), s = this.stacks(), risk = this.riskOnly();
    const by = new Map<string, RouteNode[]>();
    for (const r of this.stream.routes()) {
      if (m.size && !m.has(r.method)) continue;
      if (s.size && !s.has(r.stack)) continue;
      if (risk && !r.params.some(p => p.risky)) continue;
      by.set(r.host, [...(by.get(r.host) ?? []), r]);
    }
    return [...by];
  });

  protected flipMethod(m: HttpMethod) { this.methods.update(s => toggle(s, m)); }
  protected flipStack(v: Stack) { this.stacks.update(s => toggle(s, v)); }
  protected flipHost(h: string) { this.closed.update(s => toggle(s, h)); }
}
