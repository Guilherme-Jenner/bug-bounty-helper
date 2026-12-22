export type Severity = 'Info' | 'Low' | 'Medium' | 'High' | 'Critical';
export type ConfidenceLevel = 'Low' | 'Medium' | 'High' | 'Confirmed';
export type SessionKind = 'Unauthenticated' | 'AccountA' | 'AccountB';
export type TriageStatus = 'New' | 'Investigating' | 'Confirmed' | 'FalsePositive' | 'Reported' | 'Ignored';
export type Category =
  | 'Api1BrokenObjectLevelAuth' | 'Api2BrokenAuthentication' | 'Api3BrokenObjectPropertyAuth'
  | 'A02CryptographicAndTransport' | 'A03InjectionSurface' | 'A05SecurityMisconfiguration'
  | 'A06VulnerableComponents' | 'A08ClientSourceExposure';

export interface ScopeRule { id: string; projectId: string; pattern: string; isAllowlist: boolean }
export interface Project {
  id: string; name: string; programUrl: string;
  maxRequestsPerSecondPerHost: number; scopeRules: ScopeRule[];
}
export interface Endpoint {
  id: string; method: string; url: string; statusCode: number; session: SessionKind; discoveredAtUtc?: string;
}
export interface Comparison {
  method: string; url: string;
  responses: {
    session: SessionKind;
    statusCode: number;
    body: string;
    requestHeaders: Record<string, string>;
    responseHeaders: Record<string, string>;
    requestBody: string;
  }[];
  leaked: string[]; changed: string[]; ignored: string[];
}
export interface Finding {
  id: string; investigatorId: string; category: Category; title: string; targetUrl: string; severity: Severity;
  confidence: ConfidenceLevel; summary: string; sanitizedEvidence: string; remediation: string;
  triageStatus: TriageStatus; notes: string; triagedAtUtc?: string | null;
}
export interface SessionSummary {
  id: string; projectId: string; name: string; kind: SessionKind; origin: string;
  headerNames: string[]; updatedAtUtc: string;
}
export interface ScanProgress {
  phase: 'Starting' | 'Investigating' | 'Completed' | 'Failed';
  processed: number; total: number; currentTarget: string; findingsCount: number; errors: number;
}

/** Anos da edição em que cada código foi definido. */
export const CATEGORY_LABEL: Record<Category, string> = {
  Api1BrokenObjectLevelAuth: 'API1:2023 Broken Object Level Authorization',
  Api2BrokenAuthentication: 'API2:2023 Broken Authentication',
  Api3BrokenObjectPropertyAuth: 'API3:2023 Broken Object Property Level Authorization',
  A02CryptographicAndTransport: 'A02:2021 Cryptographic Failures e transporte',
  A03InjectionSurface: 'A03:2021 Superfície de injeção',
  A05SecurityMisconfiguration: 'A05:2021 Security Misconfiguration',
  A06VulnerableComponents: 'A06:2021 Vulnerable and Outdated Components',
  A08ClientSourceExposure: 'A08:2021 Exposição no código do cliente',
};
export const SESSION_LABEL: Record<SessionKind, string> = {
  AccountA: 'Sessão A', AccountB: 'Sessão B', Unauthenticated: 'Sem auth',
};
export const TRIAGE_LABEL: Record<TriageStatus, string> = {
  New: 'Novo',
  Investigating: 'Investigando',
  Confirmed: 'Confirmado',
  FalsePositive: 'Falso positivo',
  Reported: 'Reportado',
  Ignored: 'Ignorado',
};
