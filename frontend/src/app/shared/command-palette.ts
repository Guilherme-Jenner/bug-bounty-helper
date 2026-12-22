import { Component, ElementRef, computed, effect, inject, model, signal, viewChild } from '@angular/core';
import { Router } from '@angular/router';
import { NAV } from './nav';

/** <dialog> nativo: foco preso, Esc e retorno de foco vêm do navegador. */
@Component({
  selector: 'sg-command-palette',
  template: `
    <dialog #dlg (close)="open.set(false)" (click)="$event.target === dlg && open.set(false)"
      class="m-auto mt-[12vh] w-[min(540px,92vw)] rounded-lg border border-line bg-raised p-0 text-ink shadow-pop backdrop:bg-black/30">
      <input #box autofocus [value]="query()" (input)="query.set(box.value); index.set(0)" (keydown)="key($event)"
        aria-label="Buscar comando" placeholder="Buscar tela"
        class="w-full border-b border-line bg-transparent px-4 py-3 text-lg outline-none" />
      <ul class="max-h-72 overflow-auto p-1">
        @for (c of results(); track c.url; let i = $index) {
          <li>
            <button type="button" (click)="run(c.url)" (mouseenter)="index.set(i)"
              class="w-full rounded-md px-3 py-2 text-left" [class.bg-hover]="i === index()">Ir para {{ c.label }}</button>
          </li>
        } @empty {
          <li class="px-3 py-4 text-ink-3">Nenhuma tela. Tente "escopo".</li>
        }
      </ul>
    </dialog>`,
})
export class CommandPalette {
  readonly open = model(false);
  private readonly router = inject(Router);
  private readonly dlg = viewChild.required<ElementRef<HTMLDialogElement>>('dlg');
  protected readonly query = signal('');
  protected readonly index = signal(0);
  protected readonly results = computed(() =>
    NAV.filter(c => c.label.toLowerCase().includes(this.query().toLowerCase())));

  constructor() {
    effect(() => {
      const el = this.dlg().nativeElement;
      if (this.open() && !el.open) { this.query.set(''); this.index.set(0); el.showModal(); }
      else if (!this.open() && el.open) el.close();
    });
  }

  protected key(e: KeyboardEvent) {
    const n = this.results().length;
    if (!n) return;
    if (e.key === 'ArrowDown') { e.preventDefault(); this.index.update(i => (i + 1) % n); }
    if (e.key === 'ArrowUp') { e.preventDefault(); this.index.update(i => (i - 1 + n) % n); }
    if (e.key === 'Enter') { e.preventDefault(); this.run(this.results()[this.index()].url); }
  }

  protected run(url: string) { this.open.set(false); this.router.navigateByUrl(url); }
}
