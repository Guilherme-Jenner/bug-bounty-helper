import { HttpClient, HttpErrorResponse, httpResource } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { SESSION_LABEL, SessionKind, SessionSummary } from '../core/models';
import { ProjectStore } from '../core/project.store';

@Component({
  template: `
    <div class="page">
      <h1 class="text-xl font-semibold">Sessões &amp; Import</h1>
      <p class="text-ink-2">Use somente contas de teste suas. Rotas fora do escopo são descartadas na importação.</p>
      <p class="mt-2 rounded-md bg-med-bg px-2 py-1 text-med">
        Credenciais da requisição, senhas do corpo e valores de Set-Cookie são mascarados pelo CaptureSanitizer antes de gravar.
        O corpo das respostas fica em claro no scopeguard.db local para permitir comparação entre sessões. Não compartilhe o arquivo.
      </p>

      <h2 class="section-title">Parear extensão do navegador</h2>
      <p class="text-sm text-ink-2">
        Copie o token local para configurar rapidamente outro perfil/sessão na extensão <strong>ScopeGuard Capture</strong>.
      </p>
      <div class="mt-2 flex flex-wrap items-center gap-2">
        @if (captureTokenInfo().enabled) {
          <code class="rounded border border-line bg-bg px-2 py-1 font-mono text-xs">
            {{ showToken() ? captureTokenInfo().token : '••••••••••••••••••••••••' }}
          </code>
          <button type="button" class="btn text-xs" (click)="showToken.set(!showToken())">
            {{ showToken() ? 'Ocultar' : 'Mostrar' }}
          </button>
          <button type="button" class="btn btn-primary text-xs" (click)="copyCaptureToken()">Copiar token</button>
        } @else {
          <span class="text-sm text-ink-3">Captura desativada. Configure <code>ScopeGuard:CaptureToken</code> (16+ chars) no backend.</span>
        }
      </div>

      <h2 class="section-title">Importar .har</h2>
      <div class="flex flex-wrap items-center gap-3 py-3">
        <label class="flex items-center gap-2">Capturado como
          <select #kind class="field">
            @for (k of kinds; track k) { <option [value]="k">{{ labels[k] }}</option> }
          </select>
        </label>
        <input #file type="file" accept=".har,application/json" aria-label="Arquivo .har" [disabled]="busy()"
          (change)="importHar(file, kind.value)">
      </div>
      <p role="status">{{ notice() }}</p>

      <h2 class="section-title">Credenciais de sessão (por origem)</h2>
      <p class="text-sm text-ink-2">
        Usadas pelo replay só-leitura da análise (entre as contas) e pelo Repetidor. A origem precisa estar autorizada no escopo; novos headers da mesma sessão e origem são mesclados aos existentes.
      </p>
      <form class="mt-3 flex flex-wrap items-end gap-2" (submit)="$event.preventDefault(); saveSession(sKind.value, sOrigin.value, sHeaderName.value, sHeaderValue)">
        <label class="text-sm">Sessão
          <select #sKind class="field mt-1 block">
            <option value="AccountA">Sessão A</option>
            <option value="AccountB">Sessão B</option>
          </select>
        </label>
        <label class="min-w-48 flex-1 text-sm">Origem
          <input #sOrigin class="field mt-1 w-full font-mono text-xs" placeholder="https://alvo.test" required>
        </label>
        <label class="text-sm">Header
          <select #sHeaderName class="field mt-1 block font-mono text-xs">
            <option value="Authorization">Authorization</option>
            <option value="Cookie">Cookie</option>
            <option value="X-Auth-Token">X-Auth-Token</option>
            <option value="X-Api-Key">X-Api-Key</option>
            <option value="X-CSRF-Token">X-CSRF-Token</option>
          </select>
        </label>
        <label class="min-w-52 flex-1 text-sm">Valor
          <input #sHeaderValue type="password" class="field mt-1 w-full font-mono text-xs" placeholder="Bearer … ou sid=…" required>
        </label>
        <button type="submit" class="btn btn-primary" [disabled]="busy()">Salvar sessão</button>
      </form>

      <div class="mt-3">
        @for (s of sessions(); track s.id) {
          <div class="flex min-h-8 items-center justify-between gap-3 border-b border-line py-1 text-sm">
            <span class="font-medium">{{ labels[s.kind] }}</span>
            <span class="min-w-0 flex-1 truncate font-mono text-xs text-ink-2">{{ s.origin || '(sem origem)' }}</span>
            <span class="font-mono text-xs text-ink-3">{{ s.headerNames.join(', ') }}</span>
            <button type="button" class="btn text-xs" (click)="deleteSession(s.id)">Remover</button>
          </div>
        } @empty {
          <p class="py-2 text-sm text-ink-3">Nenhuma credencial de sessão cadastrada neste projeto.</p>
        }
      </div>

      <h2 class="section-title">Capturas por sessão</h2>
      @for (row of counts(); track row.label) {
        <div class="flex min-h-8 items-center justify-between border-b border-line">
          <span>{{ row.label }}</span><span class="font-mono">{{ row.count }} rotas</span>
        </div>
      }
    </div>`,
})
export class SessionsPage {
  private readonly http = inject(HttpClient);
  private readonly store = inject(ProjectStore);
  protected readonly kinds: SessionKind[] = ['AccountA', 'AccountB', 'Unauthenticated'];
  protected readonly labels = SESSION_LABEL;
  protected readonly busy = signal(false);
  protected readonly notice = signal('');
  protected readonly showToken = signal(false);
  protected readonly counts = computed(() => this.kinds.map(k =>
    ({ label: SESSION_LABEL[k], count: this.store.endpoints().filter(e => e.session === k).length })));

  private readonly captureTokenRes = httpResource<{ enabled: boolean; token: string }>(() => '/api/capture/token');
  protected readonly captureTokenInfo = computed(() =>
    this.captureTokenRes.hasValue() ? this.captureTokenRes.value() : { enabled: false, token: '' });

  private readonly sessionsRes = httpResource<SessionSummary[]>(() =>
    this.store.projectId() ? `/api/projects/${this.store.projectId()}/sessions` : undefined);
  protected readonly sessions = computed(() => this.sessionsRes.hasValue() ? this.sessionsRes.value() : []);

  protected async copyCaptureToken() {
    const token = this.captureTokenInfo().token;
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      this.notice.set('Token da extensão copiado.');
    } catch {
      this.showToken.set(true);
      this.notice.set('Cópia bloqueada. Copie o token exibido acima.');
    }
  }

  protected async saveSession(kind: string, origin: string, headerName: string, valueInput: HTMLInputElement) {
    const projectId = this.store.projectId();
    const headerValue = valueInput.value.trim();
    if (!projectId || !origin.trim() || !headerValue) return;
    this.busy.set(true);
    try {
      await firstValueFrom(this.http.post(`/api/projects/${projectId}/sessions`, {
        kind,
        origin: origin.trim(),
        headers: { [headerName]: headerValue },
      }));
      valueInput.value = '';
      this.notice.set('Credencial de sessão salva para a origem.');
      this.sessionsRes.reload();
    } catch (err) {
      const apiMsg = err instanceof HttpErrorResponse && typeof err.error?.error === 'string'
        ? err.error.error
        : 'Não foi possível salvar a sessão. Confira se a origem está autorizada no escopo.';
      this.notice.set(apiMsg);
    } finally {
      this.busy.set(false);
    }
  }

  protected async deleteSession(sessionId: string) {
    const projectId = this.store.projectId();
    if (!projectId) return;
    try {
      await firstValueFrom(this.http.delete(`/api/projects/${projectId}/sessions/${sessionId}`));
      this.notice.set('Sessão removida.');
      this.sessionsRes.reload();
    } catch {
      this.notice.set('Não foi possível remover a sessão.');
    }
  }

  protected async importHar(input: HTMLInputElement, sessionKind: string) {
    const file = input.files?.[0];
    if (!file) return;
    this.busy.set(true);
    this.notice.set('Importando…');
    try {
      const harJson = await file.text();
      const result = await firstValueFrom(this.http.post<{ importedCount: number; skippedOutOfScopeCount: number }>(
        '/api/import/har', { projectId: this.store.projectId(), harJson, sessionKind }));
      this.notice.set(`${result.importedCount} rotas importadas, ${result.skippedOutOfScopeCount} fora do escopo.`);
      this.store.reload();
    } catch {
      this.notice.set('Falha ao importar. Confira se o arquivo é um .har válido e se não passa de 30 MB.');
    } finally {
      this.busy.set(false);
      input.value = '';
    }
  }
}
