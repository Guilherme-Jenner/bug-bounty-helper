import { Routes } from '@angular/router';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'recon' },
  { path: 'overview', title: 'Overview · ScopeGuard', loadComponent: () => import('./pages/overview.page').then(m => m.OverviewPage) },
  { path: 'recon', title: 'Recon & Rotas · ScopeGuard', loadComponent: () => import('./pages/recon.page').then(m => m.ReconPage) },
  { path: 'rotas/:endpointId', title: 'Auth Diff · ScopeGuard', loadComponent: () => import('./pages/inspector.page').then(m => m.InspectorPage) },
  { path: 'sessoes', title: 'Sessões & Import · ScopeGuard', loadComponent: () => import('./pages/sessions.page').then(m => m.SessionsPage) },
  { path: 'repetidor', title: 'Repetidor · ScopeGuard', loadComponent: () => import('./pages/repeater.page').then(m => m.RepeaterPage) },
  { path: 'findings', title: 'Findings · ScopeGuard', loadComponent: () => import('./pages/findings.page').then(m => m.FindingsPage) },
  { path: 'baseline', title: 'Baseline · ScopeGuard', loadComponent: () => import('./pages/baseline.page').then(m => m.BaselinePage) },
  { path: 'escopo', title: 'Escopo · ScopeGuard', loadComponent: () => import('./pages/scope.page').then(m => m.ScopePage) },
  { path: '**', redirectTo: 'recon' },
];
