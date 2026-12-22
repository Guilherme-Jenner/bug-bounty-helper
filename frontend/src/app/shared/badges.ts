import { Component, computed, input } from '@angular/core';
import { ConfidenceLevel, Severity } from '../core/models';

@Component({
  selector: 'sg-severity',
  host: { class: 'inline-block shrink-0' },
  template: `<span class="tag" [class]="style().cls">{{ style().label }}</span>`,
})
export class SeverityBadge {
  readonly level = input.required<Severity>();
  private readonly map: Record<Severity, { label: string; cls: string }> = {
    Critical: { label: 'Crítico', cls: 'bg-crit-bg text-crit' },
    High: { label: 'Alto', cls: 'bg-high-bg text-high' },
    Medium: { label: 'Médio', cls: 'bg-med-bg text-med' },
    Low: { label: 'Baixo', cls: 'bg-low-bg text-low' },
    Info: { label: 'Info', cls: 'bg-low-bg text-low' },
  };
  protected readonly style = computed(() => this.map[this.level()]);
}

/** Confiança usa forma, não cor, para não competir com a severidade. */
@Component({
  selector: 'sg-confidence',
  host: { class: 'inline-block shrink-0' },
  template: `
    <span class="inline-flex items-center gap-1.5 text-sm text-ink-2">
      <span aria-hidden="true" class="size-2 rounded-full border border-current" [class]="style().dot"></span>
      {{ style().label }}
    </span>`,
})
export class ConfidenceBadge {
  readonly value = input.required<ConfidenceLevel>();
  private readonly half = 'bg-[linear-gradient(90deg,currentColor_50%,transparent_50%)]';
  private readonly map: Record<ConfidenceLevel, { label: string; dot: string }> = {
    Confirmed: { label: 'Confirmado', dot: 'bg-current' },
    High: { label: 'Provável', dot: this.half },
    Medium: { label: 'Provável', dot: this.half },
    Low: { label: 'Informativo', dot: '' },
  };
  protected readonly style = computed(() => this.map[this.value()]);
}

@Component({
  selector: 'sg-method',
  host: { class: 'inline-block w-14 shrink-0' },
  template: `<span class="font-mono text-xs font-semibold" [class]="color()">{{ method() }}</span>`,
})
export class MethodBadge {
  readonly method = input.required<string>();
  private readonly map: Record<string, string> = {
    GET: 'text-accent', POST: 'text-ok', PUT: 'text-med', PATCH: 'text-med', DELETE: 'text-crit',
  };
  protected readonly color = computed(() => this.map[this.method()] ?? 'text-ink-2');
}
