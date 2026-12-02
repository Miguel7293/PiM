import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App } from './App';
import { captureToken } from './api/session';
import './design/fonts';
import './design/tokens.css';
import './design/global.css';
import './design/components.css';
import './layout/layout.css';

// Before the router reads the location, so the token never reaches it.
captureToken();

const root = document.getElementById('root');
if (root) {
  createRoot(root).render(
    <StrictMode>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </StrictMode>,
  );
}
