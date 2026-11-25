import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import './ui/tokens.css';
import './ui/components.css';
import './styles.css';

createRoot(document.getElementById('root')!).render(<App />);
