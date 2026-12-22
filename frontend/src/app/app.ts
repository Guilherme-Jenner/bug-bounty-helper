import { Component, computed, inject, signal } from '@angular/core';
import { Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { ProjectStore } from './core/project.store';
import { ScanService } from './core/scan.service';
import { toggleTheme } from './core/theme';
import { CommandPalette } from './shared/command-palette';
import { NAV } from './shared/nav';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, CommandPalette],
  templateUrl: './app.html',
  host: { class: 'flex h-dvh', '(document:keydown)': 'shortcut($event)' },
})
export class App {
  protected readonly store = inject(ProjectStore);
  private readonly scan = inject(ScanService);
  private readonly router = inject(Router);
  protected readonly nav = NAV;
  protected readonly collapsed = signal(false);
  protected readonly palette = signal(false);
  protected readonly creating = signal(false);
  protected readonly editing = signal(false);
  protected readonly deleting = signal(false);
  protected readonly formError = signal('');
  protected readonly editError = signal('');
  protected readonly allow = computed(() =>
    this.store.project()?.scopeRules.filter(r => r.isAllowlist).map(r => r.pattern) ?? []);
  protected readonly needsProject = computed(() =>
    this.creating() || (!this.store.loading() && !this.store.offline() && !this.store.projects().length));

  protected async create(name: string, url: string) {
    if (!name.trim()) return this.formError.set('Dê um nome ao projeto.');
    try {
      await this.store.createProject(name, url);
      this.creating.set(false);
      this.formError.set('');
      await this.router.navigateByUrl('/escopo');
    } catch {
      this.formError.set('Não foi possível criar. Confira se a API está no ar.');
    }
  }

  protected openEdit() {
    this.editError.set('');
    this.editing.set(true);
  }

  protected async saveEdit(name: string, url: string, rate: number) {
    const proj = this.store.project();
    if (!proj) return;
    if (!name.trim()) return this.editError.set('O nome do projeto não pode ficar vazio.');
    try {
      await this.store.updateProject(proj.id, name, url, Number.isFinite(rate) ? rate : proj.maxRequestsPerSecondPerHost);
      this.editing.set(false);
      this.editError.set('');
    } catch {
      this.editError.set('Não foi possível salvar as alterações.');
    }
  }

  protected async confirmDelete() {
    const proj = this.store.project();
    if (!proj) return;
    this.scan.stop();
    this.scan.progress.set(null);
    await this.store.deleteProject(proj.id);
    this.deleting.set(false);
    if (this.router.url.startsWith('/rotas/')) {
      await this.router.navigateByUrl('/recon');
    }
  }

  protected select(id: string) {
    this.scan.stop();
    this.scan.progress.set(null);
    this.store.select(id);
    if (this.router.url.startsWith('/rotas/')) this.router.navigateByUrl('/recon');
  }

  protected readonly toggleTheme = toggleTheme;

  protected shortcut(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      this.palette.update(v => !v);
      return;
    }
    if (e.key === '[' && !(e.target as HTMLElement).closest('input, textarea, select')) {
      this.collapsed.update(v => !v);
    }
  }
}
