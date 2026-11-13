import { useMemo, useState } from 'react';
import type { Point, Spike } from '../lib/api';

const H = 200, PAD = { l: 44, r: 12, t: 22, b: 28 };

/** Stacked bars per time bucket (errors on the bottom so they're easy to compare), spike bands behind. */
export function Timeline({ points, spikes, bucket }: { points: Point[]; spikes: Spike[]; bucket: number | null }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 1000;
  const { max, ticks } = useMemo(() => {
    const m = Math.max(1, ...points.map(p => p.error + p.warn + p.info));
    const step = niceStep(m / 4);
    const top = Math.ceil(m / step) * step;
    return { max: top, ticks: Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step) };
  }, [points]);
  if (!points.length) return <div className="empty">No timestamps found, so there's no timeline for this log.</div>;
  const iw = W - PAD.l - PAD.r, ih = H - PAD.t - PAD.b;
  const bw = iw / points.length;
  const y = (v: number) => PAD.t + ih - (v / max) * ih;
  const idx = (t: string) => points.findIndex(p => p.t === t);
  const labelEvery = Math.max(1, Math.ceil(points.length / 8));
  const hp = hover !== null ? points[hover] : null;
  return (
    <div style={{ position: 'relative' }}>
      <svg className="chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Events over time by level" onMouseLeave={() => setHover(null)}>
        {ticks.map(t => (
          <g key={t}>
            <line x1={PAD.l} x2={W - PAD.r} y1={y(t)} y2={y(t)} stroke="#e3dfd4" strokeDasharray={t ? '3 3' : undefined} />
            <text x={PAD.l - 8} y={y(t) + 4} textAnchor="end" fontSize="11" fill="#6b6f74">{t.toLocaleString()}</text>
          </g>
        ))}
        {points.map((p, i) => {
          const x = PAD.l + i * bw + Math.min(1, bw * 0.15);
          const w = Math.max(1, bw - Math.min(2, bw * 0.3));
          const e = y(0) - y(p.error), wv = y(0) - y(p.warn), inf = y(0) - y(p.info);
          return (
            <g key={p.t} onMouseEnter={() => setHover(i)} opacity={hover === null || hover === i ? 1 : 0.55}>
              <rect x={PAD.l + i * bw} y={PAD.t} width={bw} height={ih} fill="transparent" />
              <rect x={x} y={y(0) - e} width={w} height={e} fill="#c2362b" />
              <rect x={x} y={y(0) - e - wv} width={w} height={wv} fill="#e08a3c" />
              <rect x={x} y={y(0) - e - wv - inf} width={w} height={inf} fill="#b9c3cc" />
            </g>
          );
        })}
        {spikes.map(s => {
          const a = idx(s.t), b = idx(s.until);
          if (a < 0) return null;
          const x = PAD.l + a * bw, w = ((b < 0 ? a : b) - a + 1) * bw;
          return (
            <g key={s.t} pointerEvents="none">
              <rect x={x} y={PAD.t} width={w} height={ih} fill="#c2362b" opacity={0.1} />
              <path d={`M${x + w / 2 - 6},${PAD.t - 12} h12 l-6,9 z`} fill="#c2362b" />
            </g>
          );
        })}
        {points.map((p, i) => i % labelEvery === 0 && (
          <text key={p.t} x={PAD.l + i * bw + bw / 2} y={H - 8} textAnchor="middle" fontSize="11" fill="#6b6f74">{p.t.slice(11, 16)}</text>
        ))}
      </svg>
      {hp && (
        <div style={{ position: 'absolute', top: 0, left: `${Math.min(80, ((PAD.l + hover! * bw) / W) * 100)}%`, background: '#161a1d', color: '#fff', borderRadius: 7, padding: '7px 10px', fontSize: 12, pointerEvents: 'none', whiteSpace: 'nowrap' }}>
          <b>{hp.t.replace('T', ' ')}</b>{bucket && bucket > 1 ? ` (+${bucket} min)` : ''}<br />
          <span style={{ color: '#ff9c90' }}>{hp.error} errors</span> · <span style={{ color: '#f3b77a' }}>{hp.warn} warn</span> · {hp.info} info
        </div>
      )}
    </div>
  );
}

function niceStep(x: number) {
  const p = Math.pow(10, Math.floor(Math.log10(Math.max(1, x))));
  const n = x / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

export function Spark({ data, width = 120, height = 26 }: { data: number[]; width?: number; height?: number }) {
  if (data.length < 2) return null;
  const m = Math.max(1, ...data);
  const pts = data.map((v, i) => `${(i / (data.length - 1)) * width},${height - 2 - (v / m) * (height - 4)}`).join(' ');
  return <svg className="spark" width={width} height={height} aria-hidden><polyline points={pts} fill="none" stroke="#c98a12" strokeWidth="1.5" /></svg>;
}
