import { HttpClient, httpResource } from '@angular/common/http';
import { Injectable, computed, inject, linkedSignal, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Endpoint, Finding, Project } from './models';

const KEY = 'sg.project';
const remembered = () => { try { return localStorage.getItem(KEY) ?? ''; } catch { return ''; } };

/** Estado do projeto selecionado. Todas as telas leem daqui. */
@Injectable({ providedIn: 'root' })
export class ProjectStore {
  private readonly http = inject(HttpClient);
  private readonly chosen = signal(remembered());

  private readonly projectsRes = httpResource<Project[]>(() => '/api/projects');
  private readonly defaultsRes = httpResource<string[]>(() => '/api/scope/defaults');
  readonly projects = computed(() => this.projectsRes.hasValue() ? this.projectsRes.value() : []);
  readonly loading = this.projectsRes.isLoading;
  readonly offline = computed(() => !!this.projectsRes.error());
  readonly lockedDeny = computed(() => this.defaultsRes.hasValue() ? this.defaultsRes.value() : []);

  readonly projectId = linkedSignal(() => {
    const list = this.projects();
    return (list.find(p => p.id === this.chosen()) ?? list[0])?.id ?? '';
  });
  readonly project = computed(() => this.projects().find(p => p.id === this.projectId()));

  private readonly endpointsRes = httpResource<Endpoint[]>(() =>
    this.projectId() ? `/api/projects/${this.projectId()}/endpoints` : undefined);
  private readonly findingsRes = httpResource<Finding[]>(() =>
    this.projectId() ? `/api/findings?projectId=${this.projectId()}` : undefined);
  readonly endpoints = computed(() => this.endpointsRes.hasValue() ? this.endpointsRes.value() : []);
  readonly findings = computed(() => this.findingsRes.hasValue() ? this.findingsRes.value() : []);

  select(id: string) {
    this.chosen.set(id);
    try { localStorage.setItem(KEY, id); } catch { /* modo privado: só não lembra */ }
  }

  reload() {
    this.projectsRes.reload();
    this.defaultsRes.reload();
    this.endpointsRes.reload();
    this.findingsRes.reload();
  }

  async createProject(name: string, programUrl: string) {
    const created = await firstValueFrom(this.http.post<Project>('/api/projects', { name, programUrl }));
    this.select(created.id);
    this.projectsRes.reload();
  }

  async updateProject(id: string, name: string, programUrl: string, maxRequestsPerSecondPerHost: number) {
    await firstValueFrom(
      this.http.put<Project>(`/api/projects/${id}`, { name, programUrl, maxRequestsPerSecondPerHost })
    );
    this.projectsRes.reload();
  }

  async deleteProject(id: string) {
    await firstValueFrom(this.http.delete(`/api/projects/${id}`));
    if (this.chosen() === id) {
      this.select('');
    }
    this.projectsRes.reload();
  }

  async addRule(pattern: string, isAllowlist: boolean) {
    await firstValueFrom(this.http.post('/api/scope', { projectId: this.projectId(), pattern, isAllowlist }));
    this.projectsRes.reload();
  }

  async removeRule(ruleId: string) {
    await firstValueFrom(this.http.delete(`/api/scope/${this.projectId()}/rules/${ruleId}`));
    this.projectsRes.reload();
  }

  async setRate(maxRequestsPerSecondPerHost: number) {
    await firstValueFrom(this.http.put(`/api/projects/${this.projectId()}/rate`, { maxRequestsPerSecondPerHost }));
    this.projectsRes.reload();
  }

  async runRecon(seedUrl?: string) {
    const res = await firstValueFrom(
      this.http.post<{ discoveredCount: number; skippedOutOfScopeCount: number; toolsUsed: string[] }>(
        `/api/projects/${this.projectId()}/recon`,
        { seedUrl: seedUrl?.trim() || null, useSubfinder: true, crawl: true }
      )
    );
    this.endpointsRes.reload();
    return res;
  }
}
