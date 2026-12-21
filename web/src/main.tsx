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

// useTransitions is off because the findings search is an input controlled by
// the URL: a deferred navigation makes the caret jump while typing.
const root = document.getElementById('root');
if (root) {
  createRoot(root).render(
    <StrictMode>
      <BrowserRouter useTransitions={false}>
        <App />
      </BrowserRouter>
    </StrictMode>,
  );
}
