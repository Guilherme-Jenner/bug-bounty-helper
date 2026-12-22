import { Injectable, computed, inject, signal } from '@angular/core';
import { ScanProgress } from './models';
import { ProjectStore } from './project.store';

/** Acompanha a análise por SSE. Os eventos do backend têm o nome da fase. */
@Injectable({ providedIn: 'root' })
export class ScanService {
  private readonly store = inject(ProjectStore);
  private source?: EventSource;
  readonly progress = signal<ScanProgress | null>(null);
  readonly running = signal(false);
  readonly error = signal('');
  readonly percent = computed(() => {
    const p = this.progress();
    if (!p) return 0;
    return p.phase === 'Completed' ? 100 : p.total ? (p.processed / p.total) * 100 : 0;
  });

  start(options?: { investigatorId?: string }) {
    const id = this.store.projectId();
    if (!id || this.running()) return;
    this.error.set('');
    this.progress.set(null);
    this.running.set(true);
    const params = new URLSearchParams({ projectId: id });
    if (options?.investigatorId) params.set('investigatorId', options.investigatorId);
    this.source = new EventSource(`/api/scan/stream?${params.toString()}`);

    const onEvent = (e: MessageEvent<string>) => {
      const progress = JSON.parse(e.data) as ScanProgress;
      if (progress.phase === 'Failed') {
        // no evento Failed, currentTarget traz o motivo
        this.error.set(`A análise falhou: ${progress.currentTarget}`);
        this.finish();
        return;
      }
      this.progress.set(progress);
      if (progress.phase === 'Completed') {
        if (progress.errors) {
          this.error.set(`Análise concluída, mas ${progress.errors} verificação(ões) falharam. Confira o log da API.`);
        }
        this.finish();
      }
    };
    for (const phase of ['Starting', 'Investigating', 'Completed', 'Failed']) this.source.addEventListener(phase, onEvent);

    // fechar aqui impede a reconexão automática, que dispararia outra análise no alvo.
    // Um 409 (análise já em andamento neste projeto) também cai aqui.
    this.source.onerror = () => {
      this.error.set('A análise foi interrompida ou já há outra em andamento. Confira o log da API antes de rodar de novo.');
      this.finish();
    };
  }

  /** Fechar a conexão cancela a análise no servidor. */
  stop() { this.finish(); }

  private finish() {
    if (!this.source) return;
    this.source.close();
    this.source = undefined;
    this.running.set(false);
    this.store.reload();
  }
}
