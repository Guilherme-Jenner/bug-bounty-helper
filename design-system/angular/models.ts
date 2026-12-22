export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
/** Eixo separado da severidade: o quanto a evidência sustenta o achado. */
export type Confidence = 'confirmed' | 'likely' | 'info';
export type Stack = 'WordPress' | 'REST' | 'GraphQL';

export interface RouteNode {
  id: string;
  host: string;
  method: HttpMethod;
  path: string;
  status: number;
  stack: Stack;
  params: { name: string; risky: boolean }[];
  plugins?: { slug: string; version: string; advisory?: string }[];
}

export interface Finding {
  id: string;
  title: string;
  category: string;          // ex.: 'API1:2023', 'A05:2021'
  severity: Severity;
  confidence: Confidence;
  method: HttpMethod;
  url: string;
  steps: string[];
  impact: string;
  evidence: string;          // já sanitizada pelo backend
}

export interface ScopeRules {
  allow: string[];           // 'api.alvo.com' ou '*.alvo.com'
  deny: string[];            // prefixos de caminho: '/logout'
  ratePerHost: Record<string, number>;
  defaultRate: number;
}
