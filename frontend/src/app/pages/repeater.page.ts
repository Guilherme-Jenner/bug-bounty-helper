import { DatePipe } from '@angular/common';
import { HttpClient, HttpErrorResponse, httpResource } from '@angular/common/http';
import { Component, ElementRef, computed, inject, input, linkedSignal, signal, viewChild } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import { firstValueFrom } from 'rxjs';
import { bodyLines, formatJson } from '../core/json-lines';
import { SESSION_LABEL, SessionKind } from '../core/models';
import { ProjectStore } from '../core/project.store';
import {
  METHODS, RepeaterAttachment, RepeaterDraft, RepeaterExchange, RepeaterTab,
  formatHeaders, isHtml, parseHeaders, previewDocument,
} from '../core/repeater';

type Pending =
  | { kind: 'send'; tabId: string; draft: RepeaterDraft; reason: string }
  | { kind: 'close'; tabId: string; name: string };

const toDraft = (from: {
  method: string; url: string; headers: Record<string, string>; body: string; session: SessionKind;
}): RepeaterDraft => ({
  method: from.method, url: from.url, headers: formatHeaders(from.headers), body: formatJson(from.body), session: from.session,
});

@Component({
  imports: [DatePipe],
  template: `
    @if (tabs().length) {
      <div class="flex min-h-full flex-col">
        <div role="tablist" aria-label="Abas do Repetidor" class="flex overflow-x-auto border-b border-line bg-bg">
          @for (t of tabs(); track t.id; let i = $index) {
            <div class="flex shrink-0 items-center border-r border-line" [class.bg-canvas]="t.id === active()?.id">
              <button type="button" role="tab" [id]="'tab-' + t.id" aria-controls="repeater-panel"
                [attr.aria-selected]="t.id === active()?.id" [tabindex]="t.id === active()?.id ? 0 : -1"
                class="max-w-56 cursor-pointer truncate px-3 py-2 font-mono text-xs" (click)="selected.set(t.id)"
                (keydown)="moveTab($event, i)">{{ t.name }}</button>
              <button type="button" class="cursor-pointer px-2 py-2 text-ink-3 hover:text-ink"
                [attr.aria-label]="'Fechar aba ' + t.name" (click)="askClose(t)">×</button>
            </div>
          }
        </div>

        @if (draft(); as d) {
          <div id="repeater-panel" role="tabpanel" [attr.aria-labelledby]="'tab-' + active()!.id"
            class="grid min-w-0 flex-1 gap-px bg-line xl:grid-cols-2">
            <section class="flex min-w-0 flex-col gap-3 bg-canvas p-4" aria-label="Requisição">
              <div class="flex flex-wrap gap-2">
                <select #method class="field font-mono text-sm" aria-label="Método" (change)="edit({ method: method.value })">
                  @for (m of methods; track m) { <option [value]="m" [selected]="m === d.method">{{ m }}</option> }
                </select>
                <input #url class="field min-w-0 flex-1 basis-48 font-mono text-sm" aria-label="URL" spellcheck="false"
                  [value]="d.url" (change)="edit({ url: url.value })" />
                <button type="button" class="btn btn-primary" [disabled]="busy()" (click)="send()">
                  {{ busy() ? 'Enviando…' : 'Enviar' }}
                </button>
              </div>
              @if (blocked(); as reason) { <p class="rounded-md bg-crit-bg px-2 py-1 text-sm text-crit">Fora do escopo: {{ reason }}</p> }
              <p role="alert" class="text-sm text-crit">{{ error() }}</p>

              <label class="flex flex-wrap items-center gap-2 text-sm">Sessão
                <select #session class="field" (change)="edit({ session: asSession(session.value) })">
                  @for (s of sessions; track s) { <option [value]="s" [selected]="s === d.session">{{ labels[s] }}</option> }
                </select>
              </label>
              <label class="flex flex-col gap-1 text-sm">Headers (um por linha; credenciais vêm da sessão)
                <textarea #headers class="field min-h-28 font-mono text-xs leading-5" spellcheck="false"
                  [value]="d.headers" (change)="edit({ headers: headers.value })"></textarea>
              </label>
              <div class="flex flex-1 flex-col gap-1 text-sm">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <label for="repeater-body">Corpo</label>
                  <div class="flex items-center gap-1.5">
                    <input #fileInput type="file" class="hidden" (change)="attachFile(fileInput)" />
                    @if (attachment(); as a) {
                      <span class="chip inline-flex items-center gap-1 font-mono text-xs" title="Anexo enviado no multipart/form-data">
                        <span class="max-w-40 truncate">{{ a.fileName }}</span>
                        <span class="text-ink-3">({{ formatSize(a.size) }})</span>
                        <button type="button" class="cursor-pointer pl-1 text-ink-3 hover:text-ink"
                          aria-label="Remover anexo" (click)="clearAttachment()">×</button>
                      </span>
                    } @else {
                      <button type="button" class="chip text-xs" (click)="fileInput.click()">Anexar arquivo</button>
                    }
                    <button type="button" class="chip text-xs" (click)="prettifyBody()">Formatar JSON</button>
                  </div>
                </div>
                <textarea id="repeater-body" #body class="field min-h-40 flex-1 font-mono text-xs leading-5" spellcheck="false"
                  [value]="d.body" (change)="edit({ body: body.value })"></textarea>
              </div>

              <details>
                <summary class="cursor-pointer text-sm font-medium text-ink-2">Histórico ({{ history().length }})</summary>
                <ul class="mt-1 max-h-60 overflow-auto">
                  @for (h of history(); track h.id) {
                    <li>
                      <button type="button" (click)="reopen(h)" [attr.aria-current]="h.id === shown()?.id"
                        class="flex w-full cursor-pointer gap-3 border-b border-line px-1 py-1 text-left font-mono text-xs hover:bg-hover aria-[current=true]:bg-accent-soft">
                        <span>{{ h.sentAtUtc | date: 'dd/MM HH:mm:ss' }}</span>
                        <span>{{ h.method }}</span>
                        <span>{{ h.statusCode || 'sem resposta' }}</span>
                        <span class="min-w-0 truncate text-ink-3">{{ h.url }}</span>
                      </button>
                    </li>
                  }
                </ul>
              </details>
            </section>

            <section class="flex min-w-0 flex-col gap-2 bg-canvas p-4" aria-label="Resposta">
              @if (shown(); as r) {
                <div class="flex flex-wrap items-center gap-3" role="status">
                  <span class="font-mono font-semibold">{{ r.statusCode || 'Sem resposta' }}</span>
                  <span class="font-mono text-xs text-ink-3">{{ r.durationMs }} ms</span>
                  @if (html()) {
                    <span class="ml-auto flex gap-1">
                      <button type="button" class="chip" [attr.aria-pressed]="!preview()" (click)="wantsPreview.set(false)">Raw</button>
                      <button type="button" class="chip" [attr.aria-pressed]="preview()" (click)="wantsPreview.set(true)">Preview</button>
                    </span>
                  }
                </div>
                @if (r.matches.length) {
                  <ul class="rounded-md border border-line p-2 text-sm" aria-label="Comparação com a captura">
                    @for (m of r.matches; track m.session) {
                      <li>
                        <span class="font-medium">Captura da {{ labels[m.session] }}</span>
                        <span class="block font-mono text-xs break-all">Iguais: {{ m.same.join(', ') || 'nenhum' }}</span>
                        <span class="block font-mono text-xs break-all text-ink-3">Diferentes: {{ m.different.join(', ') || 'nenhum' }}</span>
                      </li>
                    }
                  </ul>
                }
                @if (!r.statusCode) {
                  <p class="text-ink-2">Erro de conexão, tempo esgotado ou corpo acima de 5 MB.</p>
                } @else if (preview()) {
                  <iframe sandbox="" title="Preview da resposta" [srcdoc]="previewHtml()"
                    class="min-h-96 w-full flex-1 rounded-md border border-line bg-white"></iframe>
                } @else {
                  <details>
                    <summary class="cursor-pointer text-xs font-medium text-ink-2">Headers da resposta</summary>
                    <pre tabindex="0" class="overflow-x-auto bg-bg p-2 font-mono text-xs leading-5">{{ responseHeaders() }}</pre>
                  </details>
                  <pre tabindex="0" class="min-w-0 flex-1 overflow-auto font-mono text-sm leading-6">{{ raw() }}</pre>
                }
              } @else {
                <p class="text-ink-3">Nenhum envio nesta aba. Cada clique em Enviar faz uma requisição.</p>
              }
            </section>
          </div>
        }
      </div>
    } @else {
      <div class="page">
        <h1 class="text-xl font-semibold">Repetidor</h1>
        <p class="mt-1 text-ink-2">Nenhuma aba aberta. Abra uma rota em Recon &amp; Rotas e use "Enviar ao Repetidor".</p>
      </div>
    }

    <dialog #dialog (close)="pending.set(null)"
      class="m-auto w-[min(520px,92vw)] rounded-lg border border-line bg-raised p-5 text-ink shadow-pop backdrop:bg-black/30">
      @if (pending(); as p) {
        @if (p.kind === 'send') {
          <h2 class="text-lg font-semibold">Confirmar envio</h2>
          <p class="mt-1 text-sm text-ink-2">{{ p.reason }}</p>
          <p class="mt-2 font-mono text-sm break-all">{{ p.draft.method }} {{ p.draft.url }}</p>
          <p class="text-sm text-ink-2">Sessão: {{ labels[p.draft.session] }}</p>
        } @else {
          <h2 class="text-lg font-semibold">Fechar aba</h2>
          <p class="mt-1 text-sm text-ink-2">A aba <span class="font-mono">{{ p.name }}</span> e o histórico de envios dela serão apagados.</p>
        }
        <div class="mt-4 flex justify-end gap-2">
          <button type="button" class="btn" autofocus (click)="dialog.close()">Cancelar</button>
          <button type="button" class="btn bg-crit-bg text-crit" (click)="confirm(p)">
            {{ p.kind === 'send' ? 'Enviar mesmo assim' : 'Apagar aba' }}
          </button>
        </div>
      }
    </dialog>`,
})
export class RepeaterPage {
  /** ?tab= vindo do botão "Enviar ao Repetidor". */
  readonly tab = input<string>();

  private readonly http = inject(HttpClient);
  private readonly store = inject(ProjectStore);
  private readonly sanitizer = inject(DomSanitizer);
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  protected readonly methods = METHODS;
  protected readonly sessions: SessionKind[] = ['AccountA', 'AccountB', 'Unauthenticated'];
  protected readonly labels = SESSION_LABEL;

  private readonly tabsRes = httpResource<RepeaterTab[]>(() =>
    this.store.projectId() ? `/api/projects/${this.store.projectId()}/repeater` : undefined);
  protected readonly tabs = computed(() => this.tabsRes.hasValue() ? this.tabsRes.value() : []);
  protected readonly selected = linkedSignal(() => this.tab() ?? '');
  protected readonly active = computed(() => this.tabs().find(t => t.id === this.selected()) ?? this.tabs()[0]);

  // o rascunho vive só na tela: o que o servidor devolve vem mascarado e não pode apagar o que foi digitado
  private readonly drafts = signal<Record<string, RepeaterDraft>>({});
  private readonly attachments = signal<Record<string, RepeaterAttachment | undefined>>({});
  protected readonly draft = computed(() => {
    const t = this.active();
    return t ? this.drafts()[t.id] ?? toDraft(t) : undefined;
  });
  protected readonly attachment = computed(() => {
    const t = this.active();
    return t ? this.attachments()[t.id] : undefined;
  });

  private readonly historyRes = httpResource<RepeaterExchange[]>(() =>
    this.active() ? `/api/repeater/${this.active()!.id}/history` : undefined);
  protected readonly history = computed(() => this.historyRes.hasValue() ? this.historyRes.value() : []);
  private readonly picked = signal<Record<string, RepeaterExchange>>({});
  protected readonly shown = computed(() => this.picked()[this.active()?.id ?? ''] ?? this.history()[0]);

  private readonly scopeRes = httpResource<{ isAllowed: boolean; reason: string }>(() => {
    const url = this.draft()?.url;
    return url ? { url: `/api/scope/${this.store.projectId()}/check`, params: { url } } : undefined;
  });
  protected readonly blocked = computed(() =>
    this.scopeRes.hasValue() && !this.scopeRes.value().isAllowed ? this.scopeRes.value().reason : '');

  protected readonly busy = signal(false);
  protected readonly pending = signal<Pending | null>(null);
  protected readonly error = linkedSignal({ source: () => this.active()?.id, computation: () => '' });
  protected readonly wantsPreview = signal(false);
  protected readonly html = computed(() => isHtml(this.shown()?.responseHeaders ?? {}));
  protected readonly preview = computed(() => this.wantsPreview() && this.html());
  // seguro porque o iframe tem sandbox vazio e o documento passou por previewDocument
  protected readonly previewHtml = computed(() =>
    this.sanitizer.bypassSecurityTrustHtml(previewDocument(this.shown()?.responseBody ?? '')));
  protected readonly raw = computed(() => bodyLines(this.shown()?.responseBody ?? '').map(l => l.text).join('\n'));
  protected readonly responseHeaders = computed(() => formatHeaders(this.shown()?.responseHeaders ?? {}));

  protected asSession(value: string) { return value as SessionKind; }

  protected edit(change: Partial<RepeaterDraft>) {
    const id = this.active()!.id;
    const draft = { ...this.draft()!, ...change };
    this.drafts.update(all => ({ ...all, [id]: draft }));
    void this.save(id, draft);
  }

  protected prettifyBody() {
    const current = this.draft();
    if (!current) return;
    const formatted = formatJson(current.body);
    if (formatted !== current.body) this.edit({ body: formatted });
  }

  protected formatSize(bytes?: number) {
    if (!bytes) return '0 B';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  protected async attachFile(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = '';
    const active = this.active();
    if (!file || !active) return;
    if (file.size > 20 * 1024 * 1024) {
      this.error.set('O anexo ultrapassa o limite de 20 MB.');
      return;
    }
    const base64 = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result ?? '');
        const comma = result.indexOf(',');
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
    const body = this.draft()?.body ?? '';
    const fieldMatch = /Content-Disposition:\s*form-data;\s*name="([^"]+)"[^\r\n]*filename=/i.exec(body);
    this.attachments.update(all => ({
      ...all,
      [active.id]: {
        fieldName: fieldMatch?.[1] || 'file',
        fileName: file.name,
        contentType: file.type || 'application/octet-stream',
        base64,
        size: file.size,
      },
    }));
    this.error.set('');
  }

  protected clearAttachment() {
    const active = this.active();
    if (!active) return;
    this.attachments.update(all => ({ ...all, [active.id]: undefined }));
  }

  private async save(id: string, draft: RepeaterDraft) {
    const { headers, invalid } = parseHeaders(draft.headers);
    if (invalid.length) return;
    try {
      await firstValueFrom(this.http.put(`/api/repeater/${id}`, { ...draft, headers }));
      this.tabsRes.reload();
    } catch {
      this.error.set('Não foi possível salvar a aba.');
    }
  }

  protected send() {
    void this.dispatch(this.active()!.id, this.draft()!, false);
  }

  private async dispatch(tabId: string, draft: RepeaterDraft, confirmed: boolean) {
    const { headers, invalid } = parseHeaders(draft.headers);
    if (invalid.length) return this.error.set(`Header sem "nome: valor": ${invalid[0]}`);
    this.busy.set(true);
    this.error.set('');
    try {
      const attachment = this.attachments()[tabId];
      const payload = attachment
        ? {
            ...draft,
            headers,
            confirmed,
            attachment: {
              fieldName: attachment.fieldName,
              fileName: attachment.fileName,
              contentType: attachment.contentType,
              base64: attachment.base64,
            },
          }
        : { ...draft, headers, confirmed };
      const result = await firstValueFrom(this.http.post<RepeaterExchange>(
        `/api/repeater/${tabId}/send`, payload));
      this.picked.update(all => ({ ...all, [tabId]: result }));
      this.historyRes.reload();
      this.tabsRes.reload();
    } catch (err) {
      const body = err instanceof HttpErrorResponse ? err.error : undefined;
      if (body?.needsConfirmation) {
        this.pending.set({ kind: 'send', tabId, draft, reason: body.error });
        this.dialog().nativeElement.showModal();
      } else {
        this.error.set(body?.error ?? 'Não foi possível enviar. Confira se a API está no ar.');
      }
    } finally {
      this.busy.set(false);
    }
  }

  /** Mostra a resposta de um envio anterior e traz a requisição dele (mascarada) para o editor. */
  protected reopen(exchange: RepeaterExchange) {
    const id = this.active()!.id;
    this.picked.update(all => ({ ...all, [id]: exchange }));
    this.edit(toDraft({ ...exchange, headers: exchange.requestHeaders, body: exchange.requestBody }));
  }

  protected askClose(tab: RepeaterTab) {
    this.pending.set({ kind: 'close', tabId: tab.id, name: tab.name });
    this.dialog().nativeElement.showModal();
  }

  protected async confirm(pending: Pending) {
    this.pending.set(null);
    this.dialog().nativeElement.close();
    if (pending.kind === 'send') return this.dispatch(pending.tabId, pending.draft, true);
    try {
      await firstValueFrom(this.http.delete(`/api/repeater/${pending.tabId}`));
      this.tabsRes.reload();
    } catch {
      this.error.set('Não foi possível fechar a aba.');
    }
  }

  protected moveTab(event: KeyboardEvent, index: number) {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const count = this.tabs().length;
    const next = this.tabs()[(index + step + count) % count];
    this.selected.set(next.id);
    (event.target as HTMLElement).closest('[role="tablist"]')!.querySelector<HTMLElement>(`#tab-${next.id}`)?.focus();
  }
}
