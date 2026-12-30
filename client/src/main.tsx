import React from 'react';
import ReactDOM from 'react-dom/client';
import { ErrorBoundary, ThemeProvider, ToastProvider } from '@nexuswan/ui';
import { App } from './App';
import './index.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <ThemeProvider defaultTheme="dark">
        <ToastProvider>
          <App />
        </ToastProvider>
      </ThemeProvider>
    </ErrorBoundary>
  </React.StrictMode>,
);
