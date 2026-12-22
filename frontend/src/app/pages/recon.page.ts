import { DatePipe } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SESSION_LABEL } from '../core/models';
import { ProjectStore } from '../core/project.store';
import { RouteRow, Stack, toRouteRow } from '../core/routes-tree';
import { ScanService } from '../core/scan.service';
import { MethodBadge } from '../shared/badges';

const toggle = <T>(set: ReadonlySet<T>, v: T) => {
  const next = new Set(set);
  if (!next.delete(v)) next.add(v);
  return next;
};

@Component({
  imports: [DatePipe, MethodBadge, RouterLink],
  template: `
    <header class="sticky top-0 border-b border-line bg-canvas px-6 py-3">
      <div class="flex flex-wrap items-center gap-3">
        <h1 class="flex-1 text-xl font-semibold">Recon &amp; Rotas</h1>
        <span class="font-mono text-sm text-ink-3" role="status">
          @if (scan.progress(); as p) { {{ p.processed }} / {{ p.total }} rotas, {{ p.findingsCount }} achados }
          @else if (reconInfo()) { {{ reconInfo() }} }
        </span>
        <button type="button" class="btn" [disabled]="reconRunning() || scan.running()" (click)="discover()">
          {{ reconRunning() ? 'Descobrindo…' : 'Descobrir rotas (Recon)' }}
        </button>
        <button type="button" class="btn" [disabled]="!scan.running() && !rows().length"
          (click)="scan.running() ? scan.stop() : scan.start()">
          {{ scan.running() ? 'Cancelar análise' : 'Rodar análise' }}
        </button>
      </div>
      <p class="text-sm text-ink-3">A análise pode repetir requisições GET, HEAD e OPTIONS contra o alvo em escopo.</p>
      <p role="alert" class="text-crit">{{ scan.error() }}</p>
      <div class="h-0.5 bg-line"><div class="h-full bg-accent" [style.width.%]="scan.percent()"></div></div>
      <div class="mt-2 flex flex-wrap gap-1.5" role="group" aria-label="Filtros">
        @for (m of allMethods(); track m) {
          <button type="button" class="chip" [attr.aria-pressed]="methods().has(m)" (click)="flipMethod(m)">{{ m }}</button>
        }
        @for (s of allStacks; track s) {
          <button type="button" class="chip" [attr.aria-pressed]="stacks().has(s)" (click)="flipStack(s)">{{ s }}</button>
        }
        <button type="button" class="chip" [attr.aria-pressed]="riskOnly()" (click)="riskOnly.set(!riskOnly())">Parâmetro de risco</button>
        <span class="ml-auto flex items-center gap-1.5">
          <span class="text-xs text-ink-3">Ordenar:</span>
          <button type="button" class="chip" [attr.aria-pressed]="sortField() === 'name'" (click)="setSort('name')">
            Nome {{ sortField() === 'name' ? (sortDir() === 'asc' ? '↑' : '↓') : '' }}
          </button>
          <button type="button" class="chip" [attr.aria-pressed]="sortField() === 'time'" (click)="setSort('time')">
            Tempo {{ sortField() === 'time' ? (sortDir() === 'asc' ? '↑' : '↓') : '' }}
          </button>
        </span>
      </div>
    </header>

    @for (group of groups(); track group[0]) {
      <section>
        <button type="button" class="flex w-full cursor-pointer gap-2 border-b border-line px-6 py-1.5 font-mono font-semibold hover:bg-hover"
          [attr.aria-expanded]="!closed().has(group[0])" (click)="flipHost(group[0])">
          <span aria-hidden="true" class="text-ink-3">{{ closed().has(group[0]) ? '▸' : '▾' }}</span>
          <span class="flex-1 text-left">{{ group[0] }}</span>
          <span class="font-normal text-ink-3">{{ group[1].length }}</span>
        </button>
        @if (!closed().has(group[0])) {
          @for (r of group[1]; track r.id) {
            <a [routerLink]="['/rotas', r.id]" class="flex min-h-8 items-center gap-3 border-b border-line pr-6 pl-12 hover:bg-hover">
              <sg-method [method]="r.method" />
              <span class="min-w-0 flex-1 truncate font-mono text-sm">{{ r.path }}</span>
              @for (p of r.params; track p.name) {
                <code class="tag font-mono" [class]="p.risky ? 'bg-high-bg text-high' : 'bg-low-bg text-low'">{{ p.name }}</code>
              }
              <span class="w-16 text-sm text-ink-3">{{ sessionLabel[r.session] }}</span>
              <span class="w-20 text-sm text-ink-3">{{ r.stack }}</span>
              @if (r.discoveredAtUtc) {
                <span class="w-16 text-right font-mono text-xs text-ink-3">{{ r.discoveredAtUtc | date: 'HH:mm:ss' }}</span>
              }
              <span class="w-8 text-right font-mono text-sm">{{ r.statusCode }}</span>
            </a>
          }
        }
      </section>
    } @empty {
      <p class="p-8 text-ink-3">
        @if (rows().length) {
          Nenhuma rota com esses filtros. Desmarque um filtro para ver mais.
        } @else {
          Nenhuma rota ainda. Defina o <a class="text-accent underline" routerLink="/escopo">escopo</a> e
          <a class="text-accent underline" routerLink="/sessoes">importe um .har</a>.
        }
      </p>
    }`,
})
export class ReconPage {
  private readonly store = inject(ProjectStore);
  protected readonly scan = inject(ScanService);
  protected readonly sessionLabel = SESSION_LABEL;
  protected readonly allStacks: Stack[] = ['WordPress', 'REST', 'GraphQL'];
  protected readonly methods = signal<ReadonlySet<string>>(new Set());
  protected readonly stacks = signal<ReadonlySet<Stack>>(new Set());
  protected readonly closed = signal<ReadonlySet<string>>(new Set());
  protected readonly riskOnly = signal(false);
  protected readonly sortField = signal<'name' | 'time'>('name');
  protected readonly sortDir = signal<'asc' | 'desc'>('asc');
  protected readonly reconRunning = signal(false);
  protected readonly reconInfo = signal('');

  protected readonly rows = computed(() => this.store.endpoints().map(toRouteRow));
  protected readonly allMethods = computed(() => [...new Set(this.rows().map(r => r.method))].sort());
  protected readonly groups = computed(() => {
    const m = this.methods(), s = this.stacks(), risk = this.riskOnly();
    const field = this.sortField(), dir = this.sortDir() === 'asc' ? 1 : -1;
    const by = new Map<string, RouteRow[]>();
    for (const r of this.rows()) {
      if ((m.size && !m.has(r.method)) || (s.size && !s.has(r.stack))) continue;
      if (risk && !r.params.some(p => p.risky)) continue;
      by.set(r.host, [...(by.get(r.host) ?? []), r]);
    }
    const compare = (a: RouteRow, b: RouteRow) => {
      if (field === 'time') {
        const ta = a.discoveredAtUtc ? Date.parse(a.discoveredAtUtc) : 0;
        const tb = b.discoveredAtUtc ? Date.parse(b.discoveredAtUtc) : 0;
        return (ta - tb) * dir || a.path.localeCompare(b.path);
      }
      return a.path.localeCompare(b.path) * dir;
    };
    return [...by].map(([host, items]): [string, RouteRow[]] => [host, [...items].sort(compare)]);
  });

  protected setSort(field: 'name' | 'time') {
    if (this.sortField() === field) {
      this.sortDir.update(d => d === 'asc' ? 'desc' : 'asc');
    } else {
      this.sortField.set(field);
      this.sortDir.set(field === 'time' ? 'desc' : 'asc');
    }
  }

  protected flipMethod(m: string) { this.methods.update(s => toggle(s, m)); }
  protected flipStack(v: Stack) { this.stacks.update(s => toggle(s, v)); }
  protected flipHost(h: string) { this.closed.update(s => toggle(s, h)); }

  protected async discover() {
    this.reconRunning.set(true);
    this.reconInfo.set('');
    try {
      const res = await this.store.runRecon();
      this.reconInfo.set(`+${res.discoveredCount} rotas (${res.toolsUsed.join(', ')})`);
    } catch (err: unknown) {
      const msg = (err as { error?: { error?: string } })?.error?.error ?? 'Falha ao rodar recon (confira o escopo).';
      this.reconInfo.set(msg);
    } finally {
      this.reconRunning.set(false);
    }
  }
}
