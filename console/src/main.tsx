// Entry point. The OIDC and SAML sign-in ends with a redirect to /console/#token=cts_...: take the token out of the
// fragment first (and remove it from the address bar and history), then render.
import { Component, StrictMode, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import '../../src/renderer/ui/tokens.css';
import '../../src/renderer/ui/components.css';
import '../../src/renderer/ui/evidence.css';
import '../../src/renderer/ui/evidence.css';
import './console.css';
import { App } from './App.tsx';
import { applyTheme, storedTheme } from './app-context.tsx';
import { setToken } from './api.ts';
import { tokenFromHash } from './vm/token.ts';
import { ct } from './strings.ts';

const t = tokenFromHash(location.hash);
if (t) setToken(t);
if (location.hash) history.replaceState(null, '', location.pathname + location.search);
applyTheme(storedTheme());

class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch(error: unknown) { console.error('console render error', error); }
  render() {
    return this.state.failed
      ? <div className="boot"><div className="state state-error" role="alert"><p className="state-title">{ct('state.error.title')}</p><button className="btn primary" onClick={() => location.reload()}>{ct('state.reload')}</button></div></div>
      : this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(<StrictMode><Boundary><App /></Boundary></StrictMode>);
