import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { Confidence, HttpMethod, Severity } from './models';

@Component({
  selector: 'sg-severity',
  host: { class: 'inline-block shrink-0' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span class="inline-flex rounded-sm px-1.5 py-0.5 text-xs font-medium" [class]="style().cls">{{ style().label }}</span>`,
})
export class SeverityBadge {
  readonly level = input.required<Severity>();
  private readonly map = {
    critical: { label: 'Crítico', cls: 'bg-crit-bg text-crit' },
    high:     { label: 'Alto',    cls: 'bg-high-bg text-high' },
    medium:   { label: 'Médio',   cls: 'bg-med-bg text-med' },
    low:      { label: 'Baixo',   cls: 'bg-low-bg text-low' },
  } as const;
  protected readonly style = computed(() => this.map[this.level()]);
}

/** Confiança usa forma (cheio, meio, vazio), não cor: não compete com a severidade. */
@Component({
  selector: 'sg-confidence',
  host: { class: 'inline-block shrink-0' },
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span class="inline-flex items-center gap-1.5 text-sm text-ink-2">
      <span aria-hidden="true" class="size-2 rounded-full border border-current" [class]="style().dot"></span>
      {{ style().label }}
    </span>`,
})
export class ConfidenceBadge {
  readonly value = input.required<Confidence>();
  private readonly map = {
    confirmed: { label: 'Confirmado', dot: 'bg-current' },
    likely:    { label: 'Provável',   dot: 'bg-[linear-gradient(90deg,currentColor_50%,transparent_50%)]' },
    info:      { label: 'Informativo', dot: '' },
  } as const;
  protected readonly style = computed(() => this.map[this.value()]);
}

@Component({
  selector: 'sg-method',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span class="inline-block w-12 font-mono text-xs font-semibold" [class]="color()">{{ method() }}</span>`,
})
export class MethodBadge {
  readonly method = input.required<HttpMethod>();
  private readonly map: Record<HttpMethod, string> = {
    GET: 'text-accent', POST: 'text-ok', PUT: 'text-med', PATCH: 'text-med', DELETE: 'text-crit',
  };
  protected readonly color = computed(() => this.map[this.method()]);
}
