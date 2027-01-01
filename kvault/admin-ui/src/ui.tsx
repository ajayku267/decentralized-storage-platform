import { useCallback, useEffect, useState } from 'react';
import { ApiError } from './api';
import type { AdminMe } from './types';

export type Toast = { kind: 'success' | 'error'; text: string };
export type ConfirmRequest = {
  title: string;
  description: string;
  phrase?: string;
  danger?: boolean;
  action: () => Promise<string>;
};

export function can(me: AdminMe, permission: string): boolean {
  return me.permissions.includes(permission);
}

export function formatBytes(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[index]}`;
}

export function formatTime(ts: number | null | undefined): string {
  if (ts === null || ts === undefined) return '—';
  return new Date(ts).toLocaleString();
}

export function shortId(id: string | null | undefined): string {
  if (!id) return '—';
  return id.length > 16 ? `${id.slice(0, 10)}…${id.slice(-4)}` : id;
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  return error instanceof Error ? error.message : 'Request failed';
}

export function useResource<T>(loader: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion(v => v + 1), []);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    loader().then(result => {
      if (active) { setData(result); setLoading(false); }
    }).catch(err => {
      if (active) { setError(errorMessage(err)); setLoading(false); }
    });
    return () => { active = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, version]);
  return { data, error, loading, reload };
}

export function Stat({ label, value, foot }: { label: string; value: React.ReactNode; foot?: string }) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {foot && <div className="stat-foot">{foot}</div>}
    </div>
  );
}

export function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return <div className="card"><h3>{title}</h3>{children}</div>;
}

export function Loading({ error }: { error?: string }) {
  if (error) return <div className="empty">Unable to load live data: {error}</div>;
  return <div className="center-screen"><div className="spinner" /></div>;
}

export function Badge({ kind, children }: { kind: 'ok' | 'warn' | 'bad' | 'neutral'; children: React.ReactNode }) {
  return <span className={`badge ${kind === 'neutral' ? '' : kind}`}>{children}</span>;
}
