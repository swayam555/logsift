import { useEffect, useState } from 'react';
import { ago, api, fmtBytes, fmtNum, type Summary } from '../lib/api';
import { HealthBadge } from '../components/ui';

export function History() {
  const [rows, setRows] = useState<Summary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = () => api.list().then(setRows).catch(e => setError(e.message));
  useEffect(() => { load(); }, []);
  const del = async (r: Summary) => {
    try { await api.remove(r.id); setRows(rs => rs?.filter(x => x.id !== r.id) ?? null); }
    catch (e) { setError((e as Error).message); }
  };
  return (
    <div className="stack">
      <div className="row"><h1 className="grow">History</h1><a className="btn primary" href="#/">New analysis</a></div>
      {error && <div className="err" role="alert">{error}</div>}
      <div className="panel">
        {rows === null ? <div className="empty">Loading…</div> : !rows.length ? (
          <div className="empty">No analyses yet. <a className="link" href="#/">Analyze a log</a></div>
        ) : (
          <table>
            <thead><tr><th>Log</th><th>Health</th><th className="hide-m" style={{ textAlign: 'right' }}>Events</th><th style={{ textAlign: 'right' }}>Errors</th><th className="hide-m" style={{ textAlign: 'right' }}>Warnings</th><th className="hide-m" style={{ textAlign: 'right' }}>Size</th><th className="hide-m">When</th><th /></tr></thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.id} className="click" onClick={() => { location.hash = `#/a/${r.id}`; }}>
                  <td><a href={`#/a/${r.id}`} className="name" onClick={e => e.stopPropagation()}>{r.name}</a></td>
                  <td><HealthBadge h={r.health} /></td>
                  <td className="num hide-m">{fmtNum(r.events)}</td>
                  <td className="num" style={{ color: r.errors ? 'var(--red)' : undefined }}>{fmtNum(r.errors)}</td>
                  <td className="num hide-m">{fmtNum(r.warnings)}</td>
                  <td className="num hide-m">{fmtBytes(r.bytes)}</td>
                  <td className="muted hide-m" style={{ whiteSpace: 'nowrap' }}>{ago(r.created_at)}</td>
                  <td style={{ textAlign: 'right' }}><button className="btn sm danger" aria-label={`Delete ${r.name}`} onClick={e => { e.stopPropagation(); del(r); }}>Delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
