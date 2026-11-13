export type Level = 'FATAL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG' | 'TRACE';

export interface Cluster {
  id: string; template: string; level: Level; count: number; levels: Record<string, number>;
  sources: Record<string, number>; firstLine: number; lastLine: number; firstSeen: string | null; lastSeen: string | null;
  samples: { line: number; message: string; ts: string | null }[]; trace: string[] | null; perMinute: Record<string, number>;
}
export interface Signal { key: string; label: string; count: number; clusters: string[]; firstLine: number }
export interface Spike { t: string; until: string; peak: string; errors: number; z: number; baseline: number }
export interface Point { t: string; error: number; warn: number; info: number }
export interface Finding { severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; title: string; detail: string; clusters: string[]; line: number | null }
export interface Digest {
  file: { name: string; bytes: number; lines: number; events: number; formats: Record<string, number> };
  window: { start: string | null; end: string | null; seconds: number | null };
  levels: Record<Level, number>; errorRate: number; health: 'healthy' | 'degraded' | 'critical' | 'empty';
  firstError: { line: number; message: string; ts: string | null; cluster: string } | null;
  clusters: Cluster[]; signals: Signal[]; spikes: Spike[];
  timeline: { bucket: number | null; points: Point[] };
  sources: { name: string; count: number }[]; stackTraces: number;
  slowOps: { line: number; seconds: number; message: string; cluster: string; occurrences: number }[];
  http: null | { total: number; status: Record<string, number>; top5xx: { route: string; count: number }[]; slow: { line: number; path: string; seconds: number }[] };
  findings: Finding[];
}
export interface RootCause { title: string; explanation: string; clusters: string[]; confidence: 'high' | 'medium' | 'low'; grounded: boolean }
export interface Explanation {
  source: 'llm' | 'rules'; provider: string; model: string | null; latencyMs: number; summary: string;
  rootCauses: RootCause[]; warnings: string[]; recommendations: string[]; note?: string;
}
export interface Summary { id: string; name: string; created_at: string; bytes: number; events: number; errors: number; warnings: number; health: Digest['health'] }
export interface Analysis extends Summary { digest: Digest; explanation: Explanation | null }
export interface LogEvent { line: number; level: Level; ts: string | null; source: string | null; message: string; format: string; trace: string[]; cluster: string; fields: Record<string, unknown> }
export interface Health { status: string; maxMb: number; llm: { provider: string; available: boolean; model: string | null; hint?: string | null } }
export interface Sample { name: string; description: string; bytes: number }

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status} ${r.statusText}`;
    try { const j = await r.json(); if (j.detail) msg = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail); } catch { /* not json */ }
    throw new Error(msg);
  }
  return r.json();
}

export const api = {
  health: () => req<Health>('/api/health'),
  samples: () => req<Sample[]>('/api/samples'),
  analyzeSample: (name: string) => req<Analysis>(`/api/samples/${encodeURIComponent(name)}/analyze`, { method: 'POST' }),
  analyzeFile: (file: File, explain = true) => {
    const f = new FormData(); f.append('file', file); f.append('explain', String(explain));
    return req<Analysis>('/api/analyze', { method: 'POST', body: f });
  },
  analyzeText: (text: string, name: string | undefined, explain = true) => {
    const f = new FormData(); f.append('text', text); if (name) f.append('name', name); f.append('explain', String(explain));
    return req<Analysis>('/api/analyze', { method: 'POST', body: f });
  },
  list: () => req<Summary[]>('/api/analyses'),
  get: (id: string) => req<Analysis>(`/api/analyses/${id}`),
  explain: (id: string) => req<Explanation>(`/api/analyses/${id}/explain`, { method: 'POST' }),
  remove: (id: string) => req<{ deleted: string }>(`/api/analyses/${id}`, { method: 'DELETE' }),
  events: (id: string, p: { level?: string; cluster?: string; q?: string; offset?: number; limit?: number }) => {
    const qs = new URLSearchParams();
    Object.entries(p).forEach(([k, v]) => { if (v !== undefined && v !== '') qs.set(k, String(v)); });
    return req<{ total: number; offset: number; events: LogEvent[] }>(`/api/analyses/${id}/events?${qs}`);
  },
  reportUrl: (id: string) => `/api/analyses/${id}/report.md`,
};

export const fmtBytes = (n: number) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
export const fmtNum = (n: number) => n.toLocaleString('en-IN');
export const fmtTime = (iso: string | null) => iso ? iso.replace('T', ' ').replace(/\.\d+/, '').replace(/\+00:00$|Z$/, '') : '—';
export function fmtSpan(s: number | null) {
  if (!s) return '—';
  if (s < 120) return `${s}s`;
  if (s < 7200) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${(s / 3600).toFixed(1)} h`;
  return `${Math.round(s / 86400)} days`;
}
export function ago(iso: string) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}
