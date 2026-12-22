import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { CommandPalette } from './command-palette.component';
import { ScopeGateService } from './scope-gate.service';

@Component({
  selector: 'sg-shell',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, CommandPalette],
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(document:keydown)': 'shortcut($event)', class: 'flex h-dvh' },
  template: `
    <aside class="flex shrink-0 flex-col gap-3 border-r border-line bg-sidebar p-2 transition-[width] motion-reduce:transition-none"
      [class]="collapsed() ? 'w-14' : 'w-60'">
      <label class="block">
        <span class="sr-only">Projeto</span>
        <select class="w-full rounded-md bg-transparent px-2 py-1.5 font-medium hover:bg-hover">
          @for (p of projects; track p) { <option>{{ p }}</option> }
        </select>
      </label>

      <button type="button" (click)="palette.set(true)"
        class="flex justify-between rounded-md border border-line bg-canvas px-2 py-1.5 text-ink-3">
        @if (!collapsed()) { <span>Buscar</span> } <kbd class="font-mono text-xs">⌘K</kbd>
      </button>

      <nav class="flex flex-col gap-0.5" aria-label="Principal">
        @for (item of nav; track item.url) {
          <a [routerLink]="item.url" routerLinkActive="bg-hover font-medium !text-ink" [title]="item.label"
            class="rounded-md px-2 py-1.5 text-ink-2 hover:bg-hover">
            {{ collapsed() ? item.label[0] : item.label }}
          </a>
        }
      </nav>

      <a routerLink="/escopo" class="mt-auto rounded-md border border-line bg-canvas p-2" aria-label="Scope Gate ativo">
        <span class="flex items-center gap-2 font-medium">
          <span class="size-2 rounded-full bg-ok" aria-hidden="true"></span>
          @if (!collapsed()) { Scope Gate }
        </span>
        @if (!collapsed()) {
          <span class="block truncate font-mono text-xs text-ink-2">{{ hosts() }}</span>
          <span class="block font-mono text-xs text-ink-3">até {{ rate() }} req/s por host</span>
        }
      </a>

      <button type="button" (click)="collapsed.update(v => !v)" [attr.aria-expanded]="!collapsed()"
        class="rounded-md px-2 py-1 text-left text-sm text-ink-3 hover:bg-hover">
        {{ collapsed() ? '»' : '« Recolher  [' }}
      </button>
    </aside>

    <main class="min-w-0 flex-1 overflow-auto bg-canvas"><router-outlet /></main>
    <sg-command-palette [(open)]="palette" />`,
})
export class Shell {
  private readonly gate = inject(ScopeGateService);
  protected readonly collapsed = signal(false);
  protected readonly palette = signal(false);
  protected readonly hosts = computed(() => this.gate.rules().allow.join(', ') || 'nada liberado');
  protected readonly rate = computed(() => this.gate.rules().defaultRate);
  protected readonly projects = ['Programa Alvo (exemplo)', 'Lab local'];
  protected readonly nav = [
    { label: 'Overview', url: '/overview' },
    { label: 'Recon & Rotas', url: '/recon' },
    { label: 'Sessões & Import (.har)', url: '/sessoes' },
    { label: 'Findings', url: '/findings' },
    { label: 'Baseline (Diff)', url: '/baseline' },
    { label: 'Configurações de Escopo', url: '/escopo' },
  ];

  protected shortcut(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); this.palette.update(v => !v); return; }
    const typing = (e.target as HTMLElement).closest('input, textarea, select, [contenteditable]');
    if (e.key === '[' && !typing) this.collapsed.update(v => !v);
  }
}
