// Sets <html data-theme="light|dark"> before the page paints, so there is no flash of the other theme.
// The choice (system / light / dark) is a per-browser convenience in localStorage; "system" follows
// prefers-color-scheme. A separate file, not inline: the Content-Security-Policy allows 'self' scripts only.
'use strict';

window.LspTheme = (() => {
  const KEY = 'logpriority.theme';
  const media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
  const listeners = [];
  let memory = null; // the choice for this page when storage is blocked

  const choice = () => {
    if (memory) return memory;
    try { return localStorage.getItem(KEY) || 'system'; } catch { return 'system'; }
  };
  const resolve = value => (value === 'light' || value === 'dark' ? value : media && media.matches ? 'light' : 'dark');

  function apply() {
    const theme = resolve(choice());
    if (document.documentElement.dataset.theme !== theme) {
      document.documentElement.dataset.theme = theme;
      listeners.forEach(fn => fn(theme));
    }
    return theme;
  }

  function set(value) {
    memory = value;
    try { localStorage.setItem(KEY, value); } catch { /* storage blocked: this page only */ }
    apply();
  }

  media?.addEventListener?.('change', apply);
  apply();
  return { choice, set, apply, current: () => document.documentElement.dataset.theme, onChange: fn => listeners.push(fn) };
})();
