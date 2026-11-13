import { useEffect, useRef, useState } from 'react';
import { ago, api, fmtBytes, fmtNum, type Health, type Sample, type Summary } from '../lib/api';
import { HealthBadge } from '../components/ui';

export function Analyze({ health, go }: { health: Health | null; go: (path: string) => void }) {
  const [tab, setTab] = useState<'file' | 'paste'>('file');
  const [over, setOver] = useState(false);
  const [text, setText] = useState('');
  const [name, setName] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [recent, setRecent] = useState<Summary[]>([]);
  const [useModel, setUseModel] = useState(true);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api.samples().then(setSamples).catch(() => {});
    api.list().then(r => setRecent(r.slice(0, 6))).catch(() => {});
  }, []);

  const llmOn = !!health?.llm.available;
  const run = async (label: string, fn: () => Promise<{ id: string }>) => {
    setError(null); setBusy(label);
    try { const a = await fn(); go(`/a/${a.id}`); }
    catch (e) { setError((e as Error).message); setBusy(null); }
  };
  const onFile = (f: File | undefined) => {
    if (!f) return;
    if (health && f.size > health.maxMb * 1048576) { setError(`${f.name} is ${fmtBytes(f.size)}; the limit is ${health.maxMb} MB.`); return; }
    run(`Reading ${f.name} (${fmtBytes(f.size)})`, () => api.analyzeFile(f, useModel));
  };
  const waiting = busy && (useModel && llmOn ? `${busy}, then asking ${health?.llm.model}…` : `${busy}…`);

  return (
    <>
      <div className="hero">
        <div className="stack">
          <div>
            <h1>What happened in this log?</h1>
            <p className="muted" style={{ margin: '4px 0 0' }}>Drop a log file and get the errors grouped, the timeline, the spikes and a plain-language explanation of the likely cause.</p>
          </div>
          <div className="panel pad">
            <div className="tabs" role="tablist">
              <button role="tab" aria-selected={tab === 'file'} className={tab === 'file' ? 'on' : ''} onClick={() => setTab('file')}>Upload a file</button>
              <button role="tab" aria-selected={tab === 'paste'} className={tab === 'paste' ? 'on' : ''} onClick={() => setTab('paste')}>Paste text</button>
            </div>
            {busy ? (
              <div className="busy"><div className="spin" /><div><b>Analysing</b><div className="muted small">{waiting}</div></div></div>
            ) : tab === 'file' ? (
              <div className={`drop${over ? ' over' : ''}`}
                onDragOver={e => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
                onDrop={e => { e.preventDefault(); setOver(false); onFile(e.dataTransfer.files[0]); }}>
                <h2>Drop a log file here</h2>
                <p className="muted small" style={{ margin: '0 0 14px' }}>.log, .txt, .jsonl, .gz · up to {health?.maxMb ?? 50} MB · app logs, JSON lines, nginx/Apache access, syslog, logfmt, logcat</p>
                <button className="btn primary" onClick={() => input.current?.click()}>Choose file</button>
                <input ref={input} type="file" hidden aria-label="Log file" onChange={e => { onFile(e.target.files?.[0]); e.target.value = ''; }} />
              </div>
            ) : (
              <div className="stack">
                <textarea aria-label="Log text" placeholder={'2026-11-12 09:17:00,762 ERROR [exec-1] OrderRepository - Failed to persist order 613127\norg.postgresql.util.PSQLException: ERROR: could not extend file: No space left on device\n\tat ...'} value={text} onChange={e => setText(e.target.value)} />
                <div className="row wrap">
                  <input type="text" aria-label="Name (optional)" placeholder="Name (optional)" value={name} onChange={e => setName(e.target.value)} style={{ width: 220 }} />
                  <span className="grow" />
                  <span className="muted small">{fmtNum(text ? text.split('\n').length : 0)} lines</span>
                  <button className="btn primary" disabled={!text.trim()} onClick={() => run('Reading pasted text', () => api.analyzeText(text, name.trim() || undefined, useModel))}>Analyse</button>
                </div>
              </div>
            )}
            {!busy && (
              <label className="small muted" style={{ display: 'block', marginTop: 14 }}>
                <input type="checkbox" checked={useModel} onChange={e => setUseModel(e.target.checked)} style={{ marginRight: 7, verticalAlign: -2 }} />
                Explain with the model {health && (llmOn ? <span>({health.llm.provider} · {health.llm.model})</span> : <span>(not available, the rule-based summary is used instead)</span>)}
              </label>
            )}
            {error && <div className="err" style={{ marginTop: 14 }} role="alert">{error}</div>}
          </div>
          <div className="how">
            <div className="panel"><b>1. Parse</b><span className="muted small">Each line becomes an event with time, level and source. Stack traces stay attached to the line that threw.</span></div>
            <div className="panel"><b>2. Group</b><span className="muted small">IDs, numbers, IPs and paths are masked, so 10,000 lines become a handful of message templates.</span></div>
            <div className="panel"><b>3. Explain</b><span className="muted small">Only the digest goes to the model, and each cause it gives must point at real message groups.</span></div>
          </div>
        </div>
        <aside className="stack">
          <div className="panel pad">
            <div className="sec-h"><h2>Try a sample</h2></div>
            {samples.map(s => (
              <button key={s.name} className="sample" disabled={!!busy} onClick={() => run(`Reading ${s.name}`, () => api.analyzeSample(s.name))}>
                <div className="row"><b className="mono grow">{s.name}</b><span className="muted small">{fmtBytes(s.bytes)}</span></div>
                <div className="muted small">{s.description}</div>
              </button>
            ))}
            {!samples.length && <div className="muted small">No samples bundled.</div>}
          </div>
          <div className="panel pad recent">
            <div className="sec-h"><h2>Recent</h2><span className="grow" /><a className="link small" href="#/history">All</a></div>
            {recent.map(r => (
              <a key={r.id} href={`#/a/${r.id}`}>
                <div className="grow"><div className="name">{r.name}</div><div className="muted small">{fmtNum(r.events)} events · {ago(r.created_at)}</div></div>
                <HealthBadge h={r.health} />
              </a>
            ))}
            {!recent.length && <div className="muted small">Nothing analysed yet.</div>}
          </div>
        </aside>
      </div>
    </>
  );
}
