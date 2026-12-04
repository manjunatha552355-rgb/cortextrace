import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import { checkDocument } from './ui/a11y.ts';
import './ui/tokens.css';
import './ui/components.css';
import './ui/screens.css';
import './styles.css';

createRoot(document.getElementById('root')!).render(<App />);

// item 59: e2e runs the WCAG checks on every page through this hook
(window as unknown as { __cortexA11y: () => unknown }).__cortexA11y = () => checkDocument();
