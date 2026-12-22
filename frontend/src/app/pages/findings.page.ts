import { HttpClient } from '@angular/common/http';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { chainingHints, isHardening, linkedEndpoints, shortTarget, validationTip } from '../core/finding-insights';
import { CATEGORY_LABEL, Finding, Severity, TRIAGE_LABEL, TriageStatus } from '../core/models';
import { ProjectStore } from '../core/project.store';
import { ScanService } from '../core/scan.service';
import { ConfidenceBadge, SeverityBadge } from '../shared/badges';

@Component({
  imports: [SeverityBadge, ConfidenceBadge, RouterLink],
  host: { class: 'flex h-full flex-col lg:flex-row', '(document:keydown.escape)': 'selectedId.set("")' },
  template: `
    <section class="min-w-0 flex-1 overflow-auto p-6">
      <div class="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <h1 class="text-xl font-semibold">Findings</h1>
          <p class="text-ink-2">A cor indica severidade e o círculo indica confiança.</p>
        </div>
        <span class="font-mono text-xs text-ink-3">{{ filtered().length }} de {{ totalCount() }} achados</span>
      </div>

      <div class="mt-4 flex flex-wrap items-center gap-2 border-b border-line pb-3">
        <input #q type="search" class="field min-w-52 flex-1" placeholder="Buscar por título, URL ou resumo…"
          aria-label="Buscar achados" [value]="search()" (input)="search.set(q.value)">
        <select #sev class="field" aria-label="Filtrar por severidade" [value]="severityFilter()" (change)="severityFilter.set(sev.value)">
          <option value="">Todas severidades</option>
          @for (s of severities; track s) { <option [value]="s">{{ s }}</option> }
        </select>
        <select #tri class="field" aria-label="Filtrar por status de triagem" [value]="triageFilter()" (change)="triageFilter.set(tri.value)">
          <option value="">Todos os status</option>
          @for (t of triageStatuses; track t) { <option [value]="t">{{ triageLabels[t] }}</option> }
        </select>
        <select #inv class="field" aria-label="Filtrar por investigador" [value]="investigatorFilter()" (change)="investigatorFilter.set(inv.value)">
          <option value="">Todos investigadores</option>
          @for (id of investigators(); track id) { <option [value]="id">{{ id }}</option> }
        </select>
        <button type="button" class="chip" [attr.aria-pressed]="hideHardening()" (click)="hideHardening.set(!hideHardening())">
          Só candidatos
        </button>
        <button type="button" class="chip" [attr.aria-pressed]="hideDismissed()" (click)="hideDismissed.set(!hideDismissed())">
          Ocultar descartados
        </button>
      </div>

      @for (g of groups(); track g[0]) {
        <h2 class="mt-6 border-b border-line-strong pb-1 font-semibold">{{ g[0] }} <span class="font-normal text-ink-3">{{ g[1].length }}</span></h2>
        @for (f of g[1]; track f.id) {
          <button type="button" (click)="selectedId.set(f.id)" [class.bg-accent-soft]="selectedId() === f.id"
            [attr.aria-current]="selectedId() === f.id"
            class="flex min-h-8 w-full cursor-pointer items-center gap-3 border-b border-line px-2 py-2 text-left hover:bg-hover">
            <sg-severity class="w-16 shrink-0" [level]="f.severity" />
            <span class="min-w-0 flex-1">
              <span class="block truncate">{{ f.title }}</span>
              <span class="block truncate font-mono text-xs text-ink-3">{{ shortTarget(f.targetUrl) }}</span>
            </span>
            <span class="tag shrink-0" [class]="triageTagClass(f.triageStatus)">{{ triageLabels[f.triageStatus] ?? f.triageStatus }}</span>
            <sg-confidence class="w-28 shrink-0" [value]="f.confidence" />
          </button>
        }
      } @empty {
        <p class="mt-4 text-ink-3">
          {{ totalCount() ? 'Nenhum achado corresponde aos filtros atuais.' : 'Nenhum achado ainda. Importe um .har e rode a análise no Recon.' }}
        </p>
      }
    </section>

    @if (selected(); as f) {
      <aside class="w-full overflow-auto border-l border-line bg-raised p-4 lg:w-[440px]" aria-label="Detalhe do achado">
        <div class="flex items-center gap-3">
          <sg-severity [level]="f.severity" />
          <sg-confidence [value]="f.confidence" />
          <button type="button" class="btn ml-auto" (click)="selectedId.set('')">Fechar</button>
        </div>
        <h2 class="mt-3 text-lg font-semibold">{{ f.title }}</h2>
        <p class="my-2 font-mono text-xs break-all text-ink-2">{{ f.targetUrl }}</p>

        @for (e of linked(); track e.id) {
          <a class="btn mr-2 mb-3 text-xs" [routerLink]="['/rotas', e.id]">Abrir {{ e.method }} no Inspector</a>
        }

        <p>{{ f.summary }}</p>
        <pre class="my-3 overflow-x-auto rounded-md border border-line bg-bg p-3 font-mono text-sm" tabindex="0">{{ f.sanitizedEvidence }}</pre>
        <p class="text-sm text-ink-2">{{ f.remediation }}</p>

        @if (hints().length) {
          <div class="mt-4 rounded-md border border-line bg-med-bg/60 p-3">
            <h3 class="text-sm font-semibold text-med">Contexto desta origem (encadeamento)</h3>
            <ul class="mt-1 list-disc space-y-1 pl-4 text-xs text-ink-2">
              @for (hint of hints(); track hint) { <li>{{ hint }}</li> }
            </ul>
          </div>
        }

        <div class="mt-4 rounded-md border border-line bg-bg p-3">
          <h3 class="text-sm font-semibold">Como validar</h3>
          <p class="mt-1 text-xs text-ink-2">{{ validationTip(f) }}</p>
        </div>

        <div class="mt-4 space-y-2 border-t border-line pt-3">
          <label class="block text-sm font-medium">Status de triagem
            <select #st class="field mt-1 w-full" [value]="draftStatus()" (change)="setDraftStatus(st.value)">
              @for (t of triageStatuses; track t) { <option [value]="t">{{ triageLabels[t] }}</option> }
            </select>
          </label>
          <label class="block text-sm font-medium">Anotações
            <textarea #nt class="field mt-1 min-h-20 w-full font-mono text-xs" placeholder="Hipótese, passos manuais, link do report…"
              [value]="draftNotes()" (input)="draftNotes.set(nt.value)"></textarea>
          </label>
          <button type="button" class="btn" [disabled]="savingTriage()" (click)="saveTriage(f)">
            {{ savingTriage() ? 'Salvando…' : 'Salvar triagem' }}
          </button>
        </div>

        <div class="mt-4 flex flex-wrap gap-2 border-t border-line pt-3">
          <button type="button" class="btn" [disabled]="scan.running()" (click)="scan.start({ investigatorId: f.investigatorId })">
            {{ scan.running() ? 'Analisando…' : 'Re-testar investigador' }}</button>
          <button type="button" class="btn btn-primary" (click)="copy(f)">Copiar Markdown (HackerOne/Bugcrowd)</button>
        </div>
        <p class="mt-2 text-sm text-ink-3">O re-teste executa apenas {{ f.investigatorId }} e preserva status, ID e anotações.</p>
        <p class="text-sm text-ink-3" role="status">{{ notice() }}</p>
        @if (fallback()) { <pre class="mt-2 overflow-x-auto rounded-md border border-line bg-bg p-3 font-mono text-xs" tabindex="0">{{ fallback() }}</pre> }
      </aside>
    }`,
})
export class FindingsPage {
  /** vem de ?id= pela ligação de rota */
  readonly id = input<string>();
  private readonly http = inject(HttpClient);
  private readonly store = inject(ProjectStore);
  protected readonly scan = inject(ScanService);
  protected readonly severities: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  protected readonly triageStatuses: TriageStatus[] = ['New', 'Investigating', 'Confirmed', 'Reported', 'FalsePositive', 'Ignored'];
  protected readonly triageLabels = TRIAGE_LABEL;

  protected readonly search = signal('');
  protected readonly severityFilter = signal('');
  protected readonly triageFilter = signal('');
  protected readonly investigatorFilter = signal('');
  protected readonly hideDismissed = signal(false);
  protected readonly hideHardening = signal(false);
  protected readonly savingTriage = signal(false);

  protected readonly selectedId = linkedSignal(() => this.id() ?? '');
  protected readonly selected = computed(() => this.store.findings().find(f => f.id === this.selectedId()));
  protected readonly draftStatus = linkedSignal<TriageStatus>(() => this.selected()?.triageStatus ?? 'New');
  protected readonly draftNotes = linkedSignal<string>(() => this.selected()?.notes ?? '');
  protected readonly notice = linkedSignal(() => { this.selectedId(); return ''; });
  protected readonly fallback = linkedSignal(() => { this.selectedId(); return ''; });
  protected readonly totalCount = computed(() => this.store.findings().length);

  protected readonly investigators = computed(() =>
    [...new Set(this.store.findings().map(f => f.investigatorId).filter(Boolean))].sort());

  protected readonly linked = computed(() => {
    const f = this.selected();
    return f ? linkedEndpoints(f, this.store.endpoints()) : [];
  });
  protected readonly hints = computed(() => {
    const f = this.selected();
    return f ? chainingHints(f, this.store.findings()) : [];
  });
  protected readonly shortTarget = shortTarget;
  protected readonly validationTip = validationTip;

  protected readonly filtered = computed(() => {
    const q = this.search().trim().toLowerCase();
    const sev = this.severityFilter();
    const tri = this.triageFilter();
    const inv = this.investigatorFilter();
    const hide = this.hideDismissed();
    const onlyCandidates = this.hideHardening();
    return this.store.findings().filter(f => {
      if (hide && (f.triageStatus === 'FalsePositive' || f.triageStatus === 'Ignored')) return false;
      if (onlyCandidates && isHardening(f)) return false;
      if (sev && f.severity !== sev) return false;
      if (tri && f.triageStatus !== tri) return false;
      if (inv && f.investigatorId !== inv) return false;
      if (q && !`${f.title} ${f.targetUrl} ${f.summary} ${f.notes ?? ''}`.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  protected readonly groups = computed(() => {
    const by = new Map<string, Finding[]>();
    for (const f of this.filtered()) {
      const key = CATEGORY_LABEL[f.category] ?? f.category;
      by.set(key, [...(by.get(key) ?? []), f]);
    }
    return [...by].sort(([a], [b]) => a.localeCompare(b));
  });

  protected setDraftStatus(value: string) {
    if ((this.triageStatuses as readonly string[]).includes(value)) {
      this.draftStatus.set(value as TriageStatus);
    }
  }

  protected triageTagClass(status: TriageStatus): string {
    if (status === 'Confirmed' || status === 'Reported') return 'bg-ok-bg text-ok';
    if (status === 'Investigating') return 'bg-med-bg text-med';
    return 'bg-low-bg text-low';
  }

  protected async saveTriage(f: Finding) {
    this.savingTriage.set(true);
    try {
      await firstValueFrom(this.http.put(`/api/findings/${f.id}/triage`, {
        triageStatus: this.draftStatus(),
        notes: this.draftNotes(),
      }));
      this.notice.set('Triagem salva (credenciais em anotações são mascaradas automaticamente).');
      this.store.reload();
    } catch {
      this.notice.set('Não foi possível salvar a triagem.');
    } finally {
      this.savingTriage.set(false);
    }
  }

  protected async copy(f: Finding) {
    let markdown = '';
    try {
      markdown = await firstValueFrom(this.http.get(`/api/findings/${f.id}/export`, { responseType: 'text' }));
      await navigator.clipboard.writeText(markdown);
      this.notice.set('Markdown copiado (com cURL sanitizado e CWE).');
    } catch {
      this.notice.set(markdown ? 'Cópia bloqueada. Selecione o texto abaixo.' : 'Não foi possível exportar este achado.');
      this.fallback.set(markdown);
    }
  }
}
