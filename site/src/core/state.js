/**
 * Estado central reativo com sincronização de rota via hash e query params na URL.
 * Compatível com navegador e Node.js (acessos a window protegidos).
 */

export const VALID_TABS = Object.freeze(['simulador', 'tabletop', 'acervo']);
export const DEFAULT_TAB = 'simulador';

export function parseRouteFromHash(hash = '') {
  const cleaned = String(hash || '').replace(/^#\/?/, '').trim();
  if (!cleaned) {
    return { tab: DEFAULT_TAB, params: {} };
  }

  const [rawTab, rawQuery = ''] = cleaned.split('?');
  const normalizedTab = rawTab.trim().toLowerCase();
  const tab = VALID_TABS.includes(normalizedTab) ? normalizedTab : DEFAULT_TAB;

  const params = {};
  if (rawQuery) {
    const searchParams = new URLSearchParams(rawQuery);
    for (const [key, value] of searchParams.entries()) {
      if (key) {
        params[key] = value;
      }
    }
  }

  return { tab, params };
}

export function formatRouteHash(tab = DEFAULT_TAB, params = {}) {
  const safeTab = VALID_TABS.includes(tab) ? tab : DEFAULT_TAB;
  const searchParams = new URLSearchParams();

  if (params && typeof params === 'object') {
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null && String(value) !== '') {
        searchParams.set(key, String(value));
      }
    }
  }

  const query = searchParams.toString();
  return query ? `#${safeTab}?${query}` : `#${safeTab}`;
}

export function createStore(initialState = {}) {
  let state = {
    activeTab: DEFAULT_TAB,
    routeParams: {},
    theme: 'light',
    ...initialState,
  };

  const listeners = new Set();

  function getState() {
    return {
      ...state,
      routeParams: { ...state.routeParams },
    };
  }

  function notify() {
    const snapshot = getState();
    for (const listener of listeners) {
      listener(snapshot);
    }
  }

  function setState(patch) {
    const partial = typeof patch === 'function' ? patch(getState()) : patch;
    if (!partial || typeof partial !== 'object') {
      return getState();
    }

    const nextTab = partial.activeTab !== undefined
      ? (VALID_TABS.includes(partial.activeTab) ? partial.activeTab : DEFAULT_TAB)
      : state.activeTab;

    const nextParams = partial.routeParams !== undefined
      ? { ...partial.routeParams }
      : { ...state.routeParams };

    state = {
      ...state,
      ...partial,
      activeTab: nextTab,
      routeParams: nextParams,
    };

    notify();
    return getState();
  }

  function subscribe(listener) {
    if (typeof listener !== 'function') {
      return () => {};
    }
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }

  function syncToLocation() {
    const win = globalThis.window;
    if (!win || !win.location) {
      return false;
    }
    const targetHash = formatRouteHash(state.activeTab, state.routeParams);
    if (win.location.hash !== targetHash) {
      try {
        if (win.history && typeof win.history.replaceState === 'function') {
          win.history.replaceState(null, '', targetHash);
        } else {
          win.location.hash = targetHash;
        }
      } catch {
        win.location.hash = targetHash;
      }
    }
    return true;
  }

  function syncFromLocation() {
    const win = globalThis.window;
    if (!win || !win.location) {
      return getState();
    }
    const { tab, params } = parseRouteFromHash(win.location.hash);
    return setState({ activeTab: tab, routeParams: params });
  }

  function setTab(tab, params = null, { updateUrl = true } = {}) {
    const safeTab = VALID_TABS.includes(tab) ? tab : DEFAULT_TAB;
    const nextParams = params === null ? {} : { ...params };
    const snapshot = setState({ activeTab: safeTab, routeParams: nextParams });
    if (updateUrl) {
      syncToLocation();
    }
    return snapshot;
  }

  return {
    getState,
    setState,
    subscribe,
    setTab,
    syncFromLocation,
    syncToLocation,
  };
}
