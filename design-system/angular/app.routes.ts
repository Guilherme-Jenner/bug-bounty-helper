import { Routes } from '@angular/router';
import { Shell } from './shell.component';

// Ative withComponentInputBinding() no provideRouter para os inputs de rota.
export const routes: Routes = [
  {
    path: '',
    component: Shell,
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'recon' },
      { path: 'recon', loadComponent: () => import('./recon.page').then(m => m.ReconPage) },
      { path: 'rotas/:routeId', loadComponent: () => import('./inspector.page').then(m => m.InspectorPage) },
      { path: 'findings', loadComponent: () => import('./findings.page').then(m => m.FindingsPage) },
      { path: 'escopo', loadComponent: () => import('./scope-editor.page').then(m => m.ScopeEditorPage) },
      // overview, sessoes e baseline ainda não têm componente
      { path: '**', redirectTo: 'recon' },
    ],
  },
];
