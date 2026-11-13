import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, fmtBytes, fmtNum, fmtSpan, fmtTime, type Analysis, type Cluster, type LogEvent } from '../lib/api';
import { HealthBadge, Lv, Section, Tpl } from '../components/ui';
import { Spark, Timeline } from '../components/Timeline';

const LEVELS = ['FATAL', 'ERROR', 'WARN', 'INFO', 'DEBUG'] as const;
const PAGE = 100;

export function Report({ id, go }: { id: string; go: (p: string) => void }) {
  const [a, setA] = useState<Analysis | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [explaining, setExplaining] = useState(false);
  const [openCluster, setOpenCluster] = useState<string | null>(null);
  const [filter, setFilter] = useState<{ levels: string[]; cluster: string; q: string }>({ levels: [], cluster: '', q: '' });
  const eventsRef = useRef<HTMLDivElement>(null);

  useEffect(() => { setA(null); setError(null); api.get(id).then(setA).catch(e => setError(e.message)); }, [id]);
  const byId = useMemo(() => new Map((a?.digest.clusters ?? []).map(c => [c.id, c])), [a]);

  const showCluster = useCallback((cid: string) => {
    setFilter({ levels: [], cluster: cid, q: '' });
    setOpenCluster(cid);
    setTimeout(() => eventsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
  }, []);

  if (error) return <div className="stack"><div className="err" role="alert">{error}</div><a className="btn" href="#/">Back</a></div>;
  if (!a) return <div className="busy"><div className="spin" />Loading analysis…</div>;
  const d = a.digest, x = a.explanation, lv = d.levels;

  const reexplain = async () => {
    setExplaining(true);
    try { const nx = await api.explain(a.id); setA({ ...a, explanation: nx }); }
    catch (e) { setError((e as Error).message); }
    finally { setExplaining(false); }
  };
  const del = async () => { await api.remove(a.id); go('/history'); };
  const ClusterChip = ({ cid }: { cid: string }) => {
    const c = byId.get(cid);
    return <button className="chip" title={c?.template} onClick={() => showCluster(cid)}>{cid}{c && <span className="muted">· {fmtNum(c.count)}×</span>}</button>;
  };

  return (
    <div className="stack">
      <div className="rhead">
        <div className="grow">
          <div className="row wrap"><h1>{a.name}</h1><HealthBadge h={d.health} /></div>
          <div className="meta">
            <span>{fmtNum(d.file.events)} events from {fmtNum(d.file.lines)} lines</span>
            <span>{fmtBytes(a.bytes)}</span>
            {d.window.start && <span>{fmtTime(d.window.start)} → {fmtTime(d.window.end)} ({fmtSpan(d.window.seconds)})</span>}
            <span>{Object.entries(d.file.formats).map(([k, v]) => `${k} ${fmtNum(v)}`).join(' · ')}</span>
          </div>
        </div>
        <div className="row wrap">
          <a className="btn" href={api.reportUrl(a.id)} download>Download report (.md)</a>
          <button className="btn" onClick={reexplain} disabled={explaining}>{explaining ? 'Explaining…' : 'Explain again'}</button>
          <button className="btn danger" onClick={del}>Delete</button>
        </div>
      </div>

      <div className="tiles">
        <div className="panel tile e"><div className="k">Errors</div><div className="v">{fmtNum(lv.ERROR + lv.FATAL)}</div><div className="muted small">{(d.errorRate * 100).toFixed(1)}% of events{lv.FATAL ? ` · ${lv.FATAL} fatal` : ''}</div></div>
        <div className="panel tile w"><div className="k">Warnings</div><div className="v">{fmtNum(lv.WARN)}</div></div>
        <div className="panel tile"><div className="k">Message groups</div><div className="v">{fmtNum(d.clusters.length)}</div><div className="muted small">from {fmtNum(d.file.events)} events</div></div>
        <div className="panel tile"><div className="k">Stack traces</div><div className="v">{fmtNum(d.stackTraces)}</div></div>
        <div className="panel tile"><div className="k">First error</div><div className="v" style={{ fontSize: 18, paddingTop: 5 }}>{d.firstError ? (d.firstError.ts ? fmtTime(d.firstError.ts).slice(11, 19) : `line ${d.firstError.line}`) : '—'}</div>{d.firstError && <div className="muted small">line {fmtNum(d.firstError.line)}</div>}</div>
      </div>

      <div className="grid2">
        <Section title="What happened" hint={x && (x.source === 'llm' ? `${x.provider} · ${x.model} · ${(x.latencyMs / 1000).toFixed(1)}s` : 'rule-based')}>
          {!x ? <div className="muted">No explanation yet.</div> : (
            <div className="stack">
              {x.note && <div className="note">{x.note}</div>}
              <p className="summary" style={{ margin: 0 }}>{x.summary}</p>
              {x.rootCauses.length > 0 && (
                <div>
                  <h2 style={{ marginBottom: 8 }}>Likely causes</h2>
                  {x.rootCauses.map((rc, i) => (
                    <div className="cause" key={i}>
                      <div className="row wrap"><h3 className="grow">{rc.title}</h3><span className={`badge conf-${rc.confidence}`}>{rc.confidence} confidence</span></div>
                      {rc.explanation && <div className="muted" style={{ marginTop: 3 }}>{rc.explanation}</div>}
                      <div className="row wrap" style={{ marginTop: 7, gap: 6 }}>
                        {rc.clusters.length ? <><span className="small muted">Evidence:</span>{rc.clusters.map(c => <ClusterChip key={c} cid={c} />)}</> : <span className="small muted">No matching message group cited, so treat this one as a guess.</span>}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {x.recommendations.length > 0 && (<div><h2 style={{ marginBottom: 8 }}>Next steps</h2><ol className="recs">{x.recommendations.map((r, i) => <li key={i}>{r}</li>)}</ol></div>)}
              {x.warnings.length > 0 && <div className="small muted">{x.warnings.join(' ')}</div>}
            </div>
          )}
        </Section>
        <Section title="Findings" hint="computed from the log itself">
          {d.findings.length ? d.findings.map((f, i) => (
            <div className="finding" key={i}>
              <span className={`sev sev-${f.severity}`} title={f.severity} />
              <div className="grow">
                <div style={{ fontWeight: 600 }}>{f.title}</div>
                <div className="muted small" style={{ wordBreak: 'break-word' }}>{f.detail}</div>
                {f.clusters.length > 0 && <div className="row wrap" style={{ gap: 6, marginTop: 5 }}>{f.clusters.slice(0, 3).map(c => <ClusterChip key={c} cid={c} />)}</div>}
              </div>
            </div>
          )) : <div className="muted">Nothing stands out.</div>}
          {d.signals.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <div className="small muted" style={{ marginBottom: 6 }}>Signals</div>
              <div className="row wrap" style={{ gap: 6 }}>{d.signals.map(s => <span key={s.key} className="chip">{s.label} <b>{fmtNum(s.count)}</b></span>)}</div>
            </div>
          )}
        </Section>
      </div>

      <Section title="Timeline" hint={d.timeline.bucket ? `${d.timeline.bucket}-minute buckets` : undefined}
        right={<div className="legend"><span><i style={{ background: '#c2362b' }} />errors</span><span><i style={{ background: '#e08a3c' }} />warnings</span><span><i style={{ background: '#b9c3cc' }} />other</span>{d.spikes.length > 0 && <span><i style={{ background: '#c2362b', opacity: .25 }} />spike</span>}</div>}>
        <Timeline points={d.timeline.points} spikes={d.spikes} bucket={d.timeline.bucket} />
        {d.spikes.length > 0 && (
          <div className="small" style={{ marginTop: 8 }}>
            {d.spikes.map(s => <div key={s.t}><b>Error spike {fmtTime(s.t).slice(11)}{s.until !== s.t && `–${fmtTime(s.until).slice(11)}`}</b> <span className="muted">· peak {s.errors} errors/bucket vs a baseline of {s.baseline}</span></div>)}
          </div>
        )}
      </Section>

      <Section title="Message groups" hint={`${d.clusters.length} templates · click one for samples and stack trace`}>
        <div style={{ overflowX: 'auto' }}>
          <table>
            <thead><tr><th>Level</th><th>Template</th><th style={{ textAlign: 'right' }}>Count</th><th className="hide-m">Trend</th><th className="hide-m">First seen</th></tr></thead>
            <tbody>
              {d.clusters.slice(0, 60).map(c => (
                <Fragment key={c.id}>
                  <tr className={`click${openCluster === c.id ? ' sel' : ''}`} onClick={() => setOpenCluster(openCluster === c.id ? null : c.id)}>
                    <td><Lv l={c.level} /></td>
                    <td><Tpl t={c.template} /><div className="muted small mono">{c.id}{Object.keys(c.sources).length > 0 && ` · ${Object.keys(c.sources).slice(0, 3).join(', ')}`}</div></td>
                    <td className="num"><b>{fmtNum(c.count)}</b></td>
                    <td className="hide-m"><Spark data={series(c, d.timeline.points.map(p => p.t))} /></td>
                    <td className="muted hide-m" style={{ whiteSpace: 'nowrap' }}>{c.firstSeen ? fmtTime(c.firstSeen).slice(11, 19) : ''} <span className="small">line {fmtNum(c.firstLine)}</span></td>
                  </tr>
                  {openCluster === c.id && (
                    <tr><td colSpan={5} className="detail"><ClusterDetail c={c} onEvents={() => showCluster(c.id)} /></td></tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        {d.clusters.length > 60 && <div className="muted small" style={{ marginTop: 8 }}>Showing the top 60 of {d.clusters.length}.</div>}
      </Section>

      {d.http && (
        <div className="grid2">
          <Section title="HTTP status" hint={`${fmtNum(d.http.total)} requests`}>
            <div className="tiles">{Object.entries(d.http.status).map(([k, v]) => <div key={k} className={`panel tile${k === '5xx' ? ' e' : k === '4xx' ? ' w' : ''}`}><div className="k">{k}</div><div className="v">{fmtNum(v)}</div></div>)}</div>
          </Section>
          <Section title="Routes returning 5xx">
            {d.http.top5xx.length ? <table><tbody>{d.http.top5xx.map(r => <tr key={r.route}><td className="mono">{r.route}</td><td className="num">{fmtNum(r.count)}</td></tr>)}</tbody></table> : <div className="muted">None.</div>}
          </Section>
        </div>
      )}

      {d.slowOps.length > 0 && (
        <Section title="Slow operations" hint="durations of 1 s or more found in messages">
          <table><tbody>{d.slowOps.map(s => <tr key={s.line}><td className="num" style={{ width: 80 }}><b>{s.seconds}s</b>{s.occurrences > 1 && <div className="muted small">{fmtNum(s.occurrences)}× ≥1s</div>}</td><td className="mono small" style={{ wordBreak: 'break-word' }}>{s.message}</td><td className="muted small num">line {s.line}</td></tr>)}</tbody></table>
        </Section>
      )}

      <div ref={eventsRef} style={{ scrollMarginTop: 70 }}>
        <Events id={a.id} filter={filter} setFilter={setFilter} byId={byId} />
      </div>
    </div>
  );
}

function series(c: Cluster, ts: string[]) {
  if (!ts.length) return [];
  const step = Math.max(1, Math.ceil(ts.length / 40));
  const out: number[] = [];
  const pm = c.perMinute;
  // perMinute is keyed by minute; bucket into the timeline's buckets
  const keys = Object.keys(pm);
  for (let i = 0; i < ts.length; i += step) {
    const a = ts[i], b = ts[i + step] ?? '9999';
    out.push(keys.reduce((s, k) => (k >= a && k < b ? s + pm[k] : s), 0));
  }
  return out;
}

function ClusterDetail({ c, onEvents }: { c: Cluster; onEvents: () => void }) {
  return (
    <div className="stack">
      <div className="row wrap" style={{ gap: 14 }}>
        <span className="small">{Object.entries(c.levels).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(' · ')}</span>
        <span className="small muted">lines {fmtNum(c.firstLine)}–{fmtNum(c.lastLine)}</span>
        {c.firstSeen && <span className="small muted">{fmtTime(c.firstSeen)} → {fmtTime(c.lastSeen)}</span>}
        <span className="grow" />
        <button className="btn sm" onClick={onEvents}>Show all {fmtNum(c.count)} events</button>
      </div>
      <div>
        <div className="small muted" style={{ marginBottom: 4 }}>Samples</div>
        {c.samples.map(s => <pre key={s.line}><span className="muted">{String(s.line).padStart(6)}  </span>{s.message}</pre>)}
      </div>
      {c.trace && <div><div className="small muted" style={{ marginBottom: 4 }}>Stack trace (first occurrence)</div><pre className="trace">{c.trace.join('\n')}</pre></div>}
    </div>
  );
}

function Events({ id, filter, setFilter, byId }: { id: string; filter: { levels: string[]; cluster: string; q: string }; setFilter: (f: { levels: string[]; cluster: string; q: string }) => void; byId: Map<string, Cluster> }) {
  const [data, setData] = useState<{ total: number; events: LogEvent[] } | null>(null);
  const [offset, setOffset] = useState(0);
  const [q, setQ] = useState(filter.q);
  const [open, setOpen] = useState<number | null>(null);

  useEffect(() => { setOffset(0); setQ(filter.q); }, [filter]);
  useEffect(() => {
    let live = true;
    api.events(id, { level: filter.levels.join(','), cluster: filter.cluster, q: filter.q, offset, limit: PAGE }).then(r => live && setData(r)).catch(() => {});
    return () => { live = false; };
  }, [id, filter, offset]);
  useEffect(() => {
    const t = setTimeout(() => { if (q !== filter.q) setFilter({ ...filter, q }); }, 300);
    return () => clearTimeout(t);
  }, [q]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (l: string) => setFilter({ ...filter, levels: filter.levels.includes(l) ? filter.levels.filter(x => x !== l) : [...filter.levels, l] });
  const cl = filter.cluster ? byId.get(filter.cluster) : null;
  return (
    <Section title="Events" hint={data ? `${fmtNum(data.total)} matching` : undefined}>
      <div className="filters">
        {LEVELS.map(l => <button key={l} className={`lvbtn${filter.levels.includes(l) ? ' on' : ''}`} aria-pressed={filter.levels.includes(l)} onClick={() => toggle(l)}>{l}</button>)}
        <input type="search" aria-label="Search messages" placeholder="Search messages" value={q} onChange={e => setQ(e.target.value)} style={{ flex: '1 1 200px' }} />
        {cl && <span className="chip">group {cl.id} <button className="link" aria-label="Clear group filter" onClick={() => setFilter({ ...filter, cluster: '' })}>✕</button></span>}
        {(filter.levels.length > 0 || filter.cluster || filter.q) && <button className="link small" onClick={() => { setQ(''); setFilter({ levels: [], cluster: '', q: '' }); }}>Clear filters</button>}
      </div>
      {cl && <div className="small" style={{ marginBottom: 10 }}><Tpl t={cl.template} /></div>}
      {!data ? <div className="empty">Loading…</div> : !data.events.length ? <div className="empty">No events match these filters.</div> : (
        <div style={{ overflowX: 'auto' }}>
          <table>
            <thead><tr><th style={{ textAlign: 'right' }}>Line</th><th className="hide-m">Time</th><th>Level</th><th>Message</th></tr></thead>
            <tbody>
              {data.events.map(e => (
                <Fragment key={e.line}>
                  <tr className={`evrow${e.trace.length ? ' click' : ''}`} onClick={() => e.trace.length && setOpen(open === e.line ? null : e.line)}>
                    <td className="num muted mono">{e.line}</td>
                    <td className="muted mono hide-m" style={{ whiteSpace: 'nowrap' }}>{e.ts ? fmtTime(e.ts).slice(11, 23) : ''}</td>
                    <td><Lv l={e.level} /></td>
                    <td className="msg">{e.source && !e.message.includes(e.source) && <span className="muted">{e.source} · </span>}{e.message}{e.trace.length > 0 && <span className="chip" style={{ marginLeft: 6 }}>{open === e.line ? 'hide' : `+${e.trace.length} trace lines`}</span>}</td>
                  </tr>
                  {open === e.line && <tr><td colSpan={4} className="detail"><pre className="trace">{e.trace.join('\n')}</pre></td></tr>}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.total > PAGE && (
        <div className="pager">
          <button className="btn sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>← Previous</button>
          <span className="muted small">{fmtNum(offset + 1)}–{fmtNum(Math.min(offset + PAGE, data.total))} of {fmtNum(data.total)}</span>
          <button className="btn sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next →</button>
        </div>
      )}
    </Section>
  );
}
