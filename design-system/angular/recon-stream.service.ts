import { DestroyRef, Injectable, inject, signal } from '@angular/core';
import { RouteNode } from './models';

type ReconEvent =
  | { type: 'progress'; done: number; total: number }
  | { type: 'route'; route: RouteNode }
  | { type: 'end' };

/** Ponte entre o SSE do backend e signals. Forneça no componente da página. */
@Injectable()
export class ReconStream {
  readonly routes = signal<RouteNode[]>([]);
  readonly progress = signal({ done: 0, total: 0 });
  readonly state = signal<'idle' | 'running' | 'done' | 'error'>('idle');
  private source?: EventSource;

  constructor() { inject(DestroyRef).onDestroy(() => this.stop()); }

  start(projectId: string) {
    this.stop();
    this.routes.set([]);
    this.state.set('running');
    this.source = new EventSource(`/api/projects/${encodeURIComponent(projectId)}/recon/stream`);
    this.source.onmessage = ({ data }) => {
      const ev = JSON.parse(data) as ReconEvent;
      if (ev.type === 'progress') this.progress.set(ev);
      if (ev.type === 'route') this.routes.update(list => [...list.filter(r => r.id !== ev.route.id), ev.route]);
      if (ev.type === 'end') { this.stop(); this.state.set('done'); }
    };
    this.source.onerror = () => {
      // o EventSource reconecta sozinho; só é erro quando ele desiste
      if (this.source?.readyState === EventSource.CLOSED) this.state.set('error');
    };
  }

  stop() {
    this.source?.close();
    this.source = undefined;
    if (this.state() === 'running') this.state.set('idle');
  }
}
