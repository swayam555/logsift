import type { ReactNode } from 'react';

export const Lv = ({ l }: { l: string }) => <span className={`badge lv-${l}`}>{l}</span>;
export const HealthBadge = ({ h }: { h: string }) => <span className={`badge h-${h}`}>{h}</span>;

/** Template with masked parts highlighted. */
export function Tpl({ t }: { t: string }) {
  const parts = t.split(/(<[A-Z*]+>)/g);
  return <span className="tpl">{parts.map((p, i) => /^<[A-Z*]+>$/.test(p) ? <span key={i} className="v">{p}</span> : p)}</span>;
}

export function Section({ title, hint, right, children }: { title: string; hint?: ReactNode; right?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel pad">
      <div className="sec-h"><h2>{title}</h2>{hint && <span className="muted">{hint}</span>}<span className="grow" />{right}</div>
      {children}
    </section>
  );
}

export const Logo = () => (
  <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden><rect width="32" height="32" rx="7" fill="#2a3035" /><path d="M8 10h16M8 16h10M8 22h13" stroke="#f2b33d" strokeWidth="3" strokeLinecap="round" /></svg>
);
