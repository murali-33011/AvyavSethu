export type SethuMode = 'live' | 'mock' | 'record' | 'replay';

export interface SethuCallMeta {
  method: string;
  path: string;
  status: number;
  latencyMs: number;
  rateLimitRemaining?: number;
}

export interface SethuResponse<T> {
  data: T;
  call: SethuCallMeta;
}

export interface SethuClientOptions {
  baseUrl: string;
  apiKey: string;
  mode?: SethuMode;
  fetchImpl?: typeof fetch;
  onCall?: (call: SethuCallMeta) => void;
  now?: () => number;
}

export interface IdentityConfig {
  sethuApiBase: string;
  dids: Record<string, { did: string; entity: string; role: string; subjectType: string }>;
  institutions?: Record<string, { issuer: string; holder: string }>;
  schemas: Record<string, { schemaId: string; issuer: string; status: string }>;
  issuerApprovals: Array<{ issuer: string; schema: string; status: string }>;
}

export interface PreflightCheck {
  id: string;
  label: string;
  status: 'pass' | 'fail' | 'blocked';
  detail: string;
}

export interface PreflightReport {
  mode: SethuMode;
  startedAt: string;
  completedAt: string;
  checks: PreflightCheck[];
  ready: boolean;
}
