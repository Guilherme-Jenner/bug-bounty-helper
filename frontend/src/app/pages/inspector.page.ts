import { HttpClient, httpResource } from '@angular/common/http';
import { Component, computed, inject, input, signal } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { bodyLines } from '../core/json-lines';
import { Comparison, SESSION_LABEL, SessionKind } from '../core/models';
import { ProjectStore } from '../core/project.store';
import { MethodBadge, SeverityBadge } from '../shared/badges';

@Component({
  imports: [MethodBadge, SeverityBadge, RouterLink],
  template: `
    @if (comparison(); as c) {
      <div class="flex min-h-full flex-col lg:flex-row">
        <section class="min-w-0 flex-1">
          <header class="flex items-center gap-3 border-b border-line px-6 py-3">
            <a class="btn" routerLink="/recon">Voltar</a>
            <sg-method [method]="c.method" />
            <h1 class="min-w-0 truncate font-mono text-lg font-semibold">{{ c.url }}</h1>
            <button type="button" class="btn ml-auto shrink-0" (click)="sendToRepeater()">Enviar ao Repetidor</button>
          </header>
          <p role="alert" class="px-6 text-crit">{{ repeaterError() }}</p>
          <div class="flex flex-wrap items-center gap-2 px-6 py-3">
            @if (c.leaked.length) { <span class="tag bg-crit-bg text-crit">{{ c.leaked.length }} campos sensíveis repetidos entre contas</span> }
            @if (c.changed.length) { <span class="tag bg-med-bg text-med">{{ c.changed.length }} campos diferentes</span> }
            @if (c.ignored.length) {
              <button type="button" class="tag cursor-pointer bg-low-bg text-low" [attr.aria-expanded]="showIgnored()"
                (click)="showIgnored.set(!showIgnored())">{{ c.ignored.length }} campos voláteis ignorados</button>
              @if (showIgnored()) { <span class="font-mono text-xs text-ink-3">{{ c.ignored.join(', ') }}</span> }
            }
          </div>
          <div class="grid gap-px border-y border-line bg-line" [class.md:grid-cols-2]="columns().length === 2"
            [class.md:grid-cols-3]="columns().length === 3">
            @for (col of columns(); track col.session) {
              <article class="min-w-0 bg-canvas">
                <h2 class="flex justify-between border-b border-line px-3 py-2 font-semibold">
                  {{ col.label }} <span class="font-mono font-normal text-ink-3">{{ col.statusCode }}</span>
                </h2>

                @if (col.requestBody) {
                  <details class="border-b border-line" open>
                    <summary class="cursor-pointer bg-bg px-3 py-1.5 text-xs font-medium text-ink-2">Payload (Request Body)</summary>
                    <pre tabindex="0" class="overflow-x-auto bg-bg px-3 py-2 font-mono text-xs leading-5">{{ col.payloadText }}</pre>
                  </details>
                }

                @if (col.reqHeaderEntries.length) {
                  <details class="border-b border-line">
                    <summary class="cursor-pointer bg-bg px-3 py-1.5 text-xs font-medium text-ink-2">
                      Request Headers ({{ col.reqHeaderEntries.length }})
                    </summary>
                    <div class="max-h-56 overflow-auto bg-bg px-3 py-2 font-mono text-xs leading-5">
                      @for (h of col.reqHeaderEntries; track h[0]) {
                        <div class="break-all"><span class="text-ink-3">{{ h[0] }}:</span> {{ h[1] }}</div>
                      }
                    </div>
                  </details>
                }

                @if (col.resHeaderEntries.length) {
                  <details class="border-b border-line">
                    <summary class="cursor-pointer bg-bg px-3 py-1.5 text-xs font-medium text-ink-2">
                      Response Headers ({{ col.resHeaderEntries.length }})
                    </summary>
                    <div class="max-h-56 overflow-auto bg-bg px-3 py-2 font-mono text-xs leading-5">
                      @for (h of col.resHeaderEntries; track h[0]) {
                        <div class="break-all"><span class="text-ink-3">{{ h[0] }}:</span> {{ h[1] }}</div>
                      }
                    </div>
                  </details>
                }

                <div class="border-b border-line bg-bg px-3 py-1 text-xs font-medium text-ink-2">Response Body</div>
                <pre tabindex="0" class="overflow-x-auto py-2 font-mono text-sm leading-6">@for (l of col.lines; track $index) {<span
                  class="block w-max min-w-full border-l-2 px-3"
                  [class]="mark(col.session, l.path)">{{ l.text }}</span>}</pre>
              </article>
            }
          </div>
          @if (columns().length < 2) {
            <p class="px-6 py-3 text-ink-3">Só há captura de uma sessão para esta rota. Importe o .har ou capture com a extensão em outra conta para comparar.</p>
          }
        </section>

        <aside class="w-full border-l border-line p-4 lg:w-80">
          <h2 class="mb-2 font-semibold">Achados desta rota</h2>
          @for (f of related(); track f.id) {
            <a routerLink="/findings" [queryParams]="{ id: f.id }" class="block border-t border-line py-2 hover:bg-hover">
              <sg-severity [level]="f.severity" />
              <span class="mt-1 block">{{ f.title }}</span>
            </a>
          } @empty {
            <p class="text-ink-3">Nenhum achado. Rode a análise na tela de Recon.</p>
          }
        </aside>
      </div>
    } @else if (resource.error()) {
      <p class="p-8 text-ink-3">Rota não encontrada. <a class="text-accent underline" routerLink="/recon">Voltar ao recon</a></p>
    } @else {
      <p class="p-8 text-ink-3" role="status">Carregando respostas…</p>
    }`,
})
export class InspectorPage {
  readonly endpointId = input.required<string>();
  private readonly store = inject(ProjectStore);
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);
  protected readonly repeaterError = signal('');
  protected readonly resource = httpResource<Comparison>(() => `/api/endpoints/${encodeURIComponent(this.endpointId())}/comparison`);
  protected readonly comparison = computed(() => this.resource.hasValue() ? this.resource.value() : undefined);
  protected readonly showIgnored = signal(false);
  protected readonly columns = computed(() => this.comparison()?.responses.map(r => ({
    ...r,
    label: SESSION_LABEL[r.session],
    lines: bodyLines(r.body),
    payloadText: r.requestBody ? bodyLines(r.requestBody).map(l => l.text).join('\n') : '',
    reqHeaderEntries: Object.entries(r.requestHeaders).sort(([a], [b]) => a.localeCompare(b)),
    resHeaderEntries: Object.entries(r.responseHeaders).sort(([a], [b]) => a.localeCompare(b)),
  })) ?? []);
  protected readonly related = computed(() => {
    const path = (u: string) => u.split('?')[0];
    const url = this.comparison()?.url;
    return url ? this.store.findings().filter(f => path(f.targetUrl) === path(url)) : [];
  });

  protected async sendToRepeater() {
    this.repeaterError.set('');
    try {
      const tab = await firstValueFrom(this.http.post<{ id: string }>(
        `/api/projects/${this.store.projectId()}/repeater`, { endpointId: this.endpointId() }));
      await this.router.navigate(['/repetidor'], { queryParams: { tab: tab.id } });
    } catch {
      this.repeaterError.set('Não foi possível abrir no Repetidor.');
    }
  }

  protected mark(session: SessionKind, path: string) {
    const c = this.comparison()!;
    if (session !== 'AccountA' && c.leaked.includes(path)) return 'border-crit bg-crit-bg';
    if (c.changed.includes(path)) return 'border-med bg-med-bg';
    return 'border-transparent';
  }
}
