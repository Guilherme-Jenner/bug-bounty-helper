import { httpResource } from '@angular/common/http';
import { Component, computed, inject, linkedSignal } from '@angular/core';
import { Severity } from '../core/models';
import { ProjectStore } from '../core/project.store';
import { SeverityBadge } from '../shared/badges';

interface SnapshotSummary {
  id: string;
  startedAtUtc: string;
  completedAtUtc: string | null;
  endpointsEvaluated: number;
  findingsCount: number;
  status: string;
}

interface SnapshotFindingRef {
  key: string;
  investigatorId: string;
  title: string;
  targetUrl: string;
  severity: Severity;
}

interface BaselineDiffResult {
  baseSnapshotId: string;
  targetSnapshotId: string;
  added: SnapshotFindingRef[];
  resolved: SnapshotFindingRef[];
  persistent: SnapshotFindingRef[];
}

@Component({
  imports: [SeverityBadge],
  template: `
    <div class="page">
      <h1 class="text-xl font-semibold">Baseline (Diff entre Análises)</h1>
      <p class="text-ink-2">Compare dois snapshots do projeto para identificar achados novos, resolvidos e persistentes.</p>

      @if (snapshots().length < 2) {
        <p class="mt-4 text-ink-3">
          Rode pelo menos <strong>2 análises</strong> neste projeto para comparar a evolução dos achados
          ({{ snapshots().length }} snapshot registrado).
        </p>
      } @else {
        <div class="mt-4 flex flex-wrap items-center gap-3">
          <label class="flex items-center gap-2 text-sm">
            Baseline (anterior):
            <select class="field font-mono text-xs" #b (change)="baseId.set(b.value)">
              @for (s of snapshots(); track s.id) {
                <option [value]="s.id" [selected]="s.id === baseId()">
                  {{ formatDate(s.startedAtUtc) }} · {{ s.findingsCount }} achados
                </option>
              }
            </select>
          </label>
          <span class="text-ink-3">→</span>
          <label class="flex items-center gap-2 text-sm">
            Atual (alvo):
            <select class="field font-mono text-xs" #t (change)="targetId.set(t.value)">
              @for (s of snapshots(); track s.id) {
                <option [value]="s.id" [selected]="s.id === targetId()">
                  {{ formatDate(s.startedAtUtc) }} · {{ s.findingsCount }} achados
                </option>
              }
            </select>
          </label>
        </div>

        @if (diff(); as d) {
          <div class="mt-4 grid grid-cols-3 gap-3">
            <div class="rounded-md border border-line p-3">
              <div class="text-xs text-ink-3">Novos</div>
              <div class="font-mono text-xl font-semibold text-crit">+{{ d.added.length }}</div>
            </div>
            <div class="rounded-md border border-line p-3">
              <div class="text-xs text-ink-3">Resolvidos</div>
              <div class="font-mono text-xl font-semibold text-ok">-{{ d.resolved.length }}</div>
            </div>
            <div class="rounded-md border border-line p-3">
              <div class="text-xs text-ink-3">Persistentes</div>
              <div class="font-mono text-xl font-semibold">{{ d.persistent.length }}</div>
            </div>
          </div>

          <h2 class="section-title">Novos achados ({{ d.added.length }})</h2>
          @for (f of d.added; track f.key) {
            <div class="flex items-center gap-3 border-b border-line py-2">
              <sg-severity class="w-16" [level]="f.severity" />
              <span class="min-w-0 flex-1 truncate font-medium">{{ f.title }}</span>
              <code class="max-w-xs truncate font-mono text-xs text-ink-3">{{ f.targetUrl }}</code>
            </div>
          } @empty { <p class="py-2 text-ink-3">Nenhum achado novo.</p> }

          <h2 class="section-title">Resolvidos ({{ d.resolved.length }})</h2>
          @for (f of d.resolved; track f.key) {
            <div class="flex items-center gap-3 border-b border-line py-2 opacity-80">
              <sg-severity class="w-16" [level]="f.severity" />
              <span class="min-w-0 flex-1 truncate line-through">{{ f.title }}</span>
              <code class="max-w-xs truncate font-mono text-xs text-ink-3">{{ f.targetUrl }}</code>
            </div>
          } @empty { <p class="py-2 text-ink-3">Nenhum achado resolvido.</p> }

          <h2 class="section-title">Persistentes ({{ d.persistent.length }})</h2>
          @for (f of d.persistent; track f.key) {
            <div class="flex items-center gap-3 border-b border-line py-2">
              <sg-severity class="w-16" [level]="f.severity" />
              <span class="min-w-0 flex-1 truncate">{{ f.title }}</span>
              <code class="max-w-xs truncate font-mono text-xs text-ink-3">{{ f.targetUrl }}</code>
            </div>
          } @empty { <p class="py-2 text-ink-3">Nenhum achado persistente.</p> }
        }
      }
    </div>`,
})
export class BaselinePage {
  private readonly store = inject(ProjectStore);

  private readonly snapshotsRes = httpResource<SnapshotSummary[]>(() =>
    this.store.projectId() ? `/api/projects/${this.store.projectId()}/snapshots` : undefined
  );
  protected readonly snapshots = computed(() => (this.snapshotsRes.hasValue() ? this.snapshotsRes.value() : []));

  protected readonly targetId = linkedSignal(() => this.snapshots()[0]?.id ?? '');
  protected readonly baseId = linkedSignal(() => this.snapshots()[1]?.id ?? this.snapshots()[0]?.id ?? '');

  private readonly diffRes = httpResource<BaselineDiffResult>(() => {
    const pid = this.store.projectId();
    const b = this.baseId();
    const t = this.targetId();
    return pid && b && t ? `/api/projects/${pid}/baseline/diff?baseId=${b}&targetId=${t}` : undefined;
  });
  protected readonly diff = computed(() => (this.diffRes.hasValue() ? this.diffRes.value() : undefined));

  protected formatDate(iso: string): string {
    return iso.replace('T', ' ').slice(0, 16);
  }
}
