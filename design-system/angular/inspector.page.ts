import { ChangeDetectionStrategy, Component, computed, input, signal } from '@angular/core';

export interface SessionResponse {
  label: 'Sessão A' | 'Sessão B' | 'Sem auth';
  status: number;
  body: unknown;
}
export interface AuthDiff {
  responses: SessionResponse[];
  /** JSON paths calculados no backend, ex.: '$.user.email' */
  leaked: string[];
  changed: string[];
  ignored: string[];
}
type Line = { text: string; path: string };

/** Achata o JSON em linhas, cada uma com seu path, para destacar sem innerHTML. */
function toLines(value: unknown, path = '$', indent = 0, key = '', last = true): Line[] {
  const pad = '  '.repeat(indent) + (key && `${JSON.stringify(key)}: `);
  const comma = last ? '' : ',';
  if (value === null || typeof value !== 'object') return [{ path, text: pad + JSON.stringify(value) + comma }];
  const isArray = Array.isArray(value);
  const entries = Object.entries(value);
  return [
    { path, text: pad + (isArray ? '[' : '{') },
    ...entries.flatMap(([k, v], i) =>
      toLines(v, isArray ? `${path}[${k}]` : `${path}.${k}`, indent + 1, isArray ? '' : k, i === entries.length - 1)),
    { path, text: '  '.repeat(indent) + (isArray ? ']' : '}') + comma },
  ];
}

@Component({
  selector: 'sg-inspector-page',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="flex h-full flex-col lg:flex-row">
      <section class="min-w-0 flex-1">
        @if (diff().ignored.length) {
          <button type="button" class="m-3 rounded-sm bg-low-bg px-2 py-0.5 text-xs text-low"
            [attr.aria-expanded]="showIgnored()" (click)="showIgnored.update(v => !v)">
            {{ diff().ignored.length }} campos voláteis ignorados
          </button>
          @if (showIgnored()) { <p class="px-3 font-mono text-xs text-ink-3">{{ diff().ignored.join('  ') }}</p> }
        }
        <div class="grid gap-px bg-line md:grid-cols-3">
          @for (col of columns(); track col.label) {
            <article class="min-w-0 bg-canvas">
              <h2 class="flex justify-between border-b border-line px-3 py-2 font-medium">
                {{ col.label }} <span class="font-mono text-ink-3">{{ col.status }}</span>
              </h2>
              <pre class="overflow-x-auto py-2 font-mono text-sm leading-6">@for (l of col.lines; track $index) {<span
                class="block border-l-2 border-transparent px-3"
                [class]="diff().leaked.includes(l.path) && col.label !== 'Sessão A' ? '!border-crit bg-crit-bg'
                  : diff().changed.includes(l.path) ? '!border-med bg-med-bg' : ''">{{ l.text }}</span>}</pre>
            </article>
          }
        </div>
      </section>

      <aside class="w-full border-l border-line p-4 lg:w-80">
        <h2 class="mb-2 font-medium">Client Source &amp; WordPress</h2>
        @for (note of clientNotes(); track note.title) {
          <div class="border-t border-line py-2">
            <p class="font-medium">{{ note.title }}</p>
            <p class="font-mono text-xs break-words text-ink-2">{{ note.detail }}</p>
          </div>
        } @empty {
          <p class="text-ink-3">Nada encontrado no código do cliente desta rota.</p>
        }
      </aside>
    </div>`,
})
export class InspectorPage {
  readonly diff = input<AuthDiff>({ responses: [], leaked: [], changed: [], ignored: [] });
  readonly clientNotes = input<{ title: string; detail: string }[]>([]);
  protected readonly showIgnored = signal(false);
  protected readonly columns = computed(() =>
    this.diff().responses.map(r => ({ ...r, lines: toLines(r.body) })));
}
