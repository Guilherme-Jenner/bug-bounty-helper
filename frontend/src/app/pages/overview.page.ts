import { Component, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ProjectStore } from '../core/project.store';
import { ConfidenceBadge, SeverityBadge } from '../shared/badges';

@Component({
  imports: [RouterLink, SeverityBadge, ConfidenceBadge],
  template: `
    <div class="page">
      <h1 class="text-xl font-semibold">Overview</h1>
      <p class="text-ink-2">{{ store.project()?.name }}</p>
      <h2 class="section-title">Precisa de você</h2>
      @for (f of top(); track f.id) {
        <a routerLink="/findings" [queryParams]="{ id: f.id }" class="flex items-center gap-3 border-b border-line px-2 py-2 hover:bg-hover">
          <sg-severity class="w-16" [level]="f.severity" />
          <span class="min-w-0 flex-1 truncate">{{ f.title }}</span>
          <sg-confidence class="w-28" [value]="f.confidence" />
        </a>
      } @empty { <p class="py-3 text-ink-3">Nenhum achado ainda.</p> }
      <h2 class="section-title">Cobertura</h2>
      <div class="flex justify-between border-b border-line py-1"><span>Rotas capturadas</span><span class="font-mono">{{ store.endpoints().length }}</span></div>
      <div class="flex justify-between border-b border-line py-1"><span>Achados</span><span class="font-mono">{{ store.findings().length }}</span></div>
    </div>`,
})
export class OverviewPage {
  protected readonly store = inject(ProjectStore);
  // a API já devolve ordenado por severidade
  protected readonly top = computed(() => this.store.findings().slice(0, 5));
}
