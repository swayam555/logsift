import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';
import { api, type Health } from './lib/api';
import { Logo } from './components/ui';
import { Analyze } from './pages/Analyze';
import { Report } from './pages/Report';
import { History } from './pages/History';

const route = () => location.hash.replace(/^#/, '') || '/';

function App() {
  const [path, setPath] = useState(route());
  const [health, setHealth] = useState<Health | null>(null);
  useEffect(() => {
    const on = () => { setPath(route()); window.scrollTo(0, 0); };
    addEventListener('hashchange', on);
    api.health().then(setHealth).catch(() => {});
    return () => removeEventListener('hashchange', on);
  }, []);
  const go = (p: string) => { location.hash = '#' + p; };
  const m = path.match(/^\/a\/([\w-]+)/);
  useEffect(() => { document.title = m ? 'Report · Logsift' : path === '/history' ? 'History · Logsift' : 'Logsift'; }, [path]); // eslint-disable-line react-hooks/exhaustive-deps

  const llm = health?.llm;
  return (
    <>
      <header className="top">
        <a className="brand" href="#/"><Logo />Logsift</a>
        <nav>
          <a href="#/" className={path === '/' ? 'on' : ''}>Analyze</a>
          <a href="#/history" className={path === '/history' ? 'on' : ''}>History</a>
        </nav>
        <span className="spacer" />
        {llm && (
          <span className="pill" title={llm.hint ?? undefined}>
            <span className={`dot ${llm.available ? 'ok' : 'off'}`} />
            <span className="t">{llm.available ? `${llm.provider} · ${llm.model}` : llm.provider === 'none' ? 'rule-based only' : `${llm.provider} offline`}</span>
          </span>
        )}
      </header>
      <main>
        {m ? <Report id={m[1]} go={go} /> : path === '/history' ? <History /> : <Analyze health={health} go={go} />}
      </main>
    </>
  );
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
