/**
 * Estado central reativo com sincronização de rota via hash/query na URL
 * e validação estrita por allowlist.
 * Compatível com navegador e Node.js (acessos a window protegidos).
 */

export const VALID_TABS = Object.freeze(['inicio', 'simulador', 'tabletop', 'acervo']);
export const DEFAULT_TAB = 'inicio';

export const VALID_MODOS = Object.freeze(['tabletop', 'quiz', 'pareamento']);
export const DEFAULT_MODO = 'tabletop';

export const VALID_ESCOPOS = Object.freeze(['caso', 'geral']);
export const DEFAULT_ESCOPO = 'caso';

export const VALID_ORIGENS = Object.freeze(['caso', 'cenario']);
export const VALID_PORTES = Object.freeze(['geral', 'epp']);
export const VALID_ETAPAS = Object.freeze([1, 2, 3, 4, 5]);
export const DEFAULT_ETAPA = 3;
export const DEFAULT_PORTE = 'geral';

const SAFE_ID_RE = /^[a-z0-9_-]{1,80}$/i;

function toIdSet(collection) {
  if (!collection) {
    return null;
  }
  if (collection instanceof Set) {
    return collection;
  }
  if (Array.isArray(collection)) {
    return new Set(collection.map((item) => String(item)));
  }
  return null;
}

/**
 * Valida parâmetros lidos da URL contra allowlists explícitas.
 * Chaves extras ou valores inválidos/malformados são descartados silenciosamente.
 */
export function validarParametrosRota(rawParams = {}, allowlists = {}) {
  if (!rawParams || typeof rawParams !== 'object') {
    return {};
  }

  const validados = {};
  const origemRaw = rawParams.origem !== undefined ? String(rawParams.origem).trim().toLowerCase() : '';
  if (VALID_ORIGENS.includes(origemRaw)) {
    validados.origem = origemRaw;
  }

  if (rawParams.id !== undefined) {
    const idRaw = String(rawParams.id).trim();
    if (SAFE_ID_RE.test(idRaw)) {
      const validIdsSet = toIdSet(allowlists.validIds);
      const validCasoIdsSet = toIdSet(allowlists.validCasoIds);
      const validCenarioIdsSet = toIdSet(allowlists.validCenarioIds);

      let permitido = true;
      if (validados.origem === 'caso' && validCasoIdsSet) {
        permitido = validCasoIdsSet.has(idRaw);
      } else if (validados.origem === 'cenario' && validCenarioIdsSet) {
        permitido = validCenarioIdsSet.has(idRaw);
      } else if (validIdsSet) {
        permitido = validIdsSet.has(idRaw);
      } else if (validCasoIdsSet || validCenarioIdsSet) {
        permitido = Boolean(validCasoIdsSet?.has(idRaw) || validCenarioIdsSet?.has(idRaw));
      }

      if (permitido) {
        validados.id = idRaw;
      }
    }
  }

  if (rawParams.etapa !== undefined) {
    const etapaRaw = String(rawParams.etapa).trim();
    if (/^[1-5]$/.test(etapaRaw)) {
      const etapaNum = Number(etapaRaw);
      if (VALID_ETAPAS.includes(etapaNum)) {
        validados.etapa = String(etapaNum);
      }
    }
  }

  if (rawParams.porte !== undefined) {
    const porteRaw = String(rawParams.porte).trim().toLowerCase();
    if (VALID_PORTES.includes(porteRaw)) {
      validados.porte = porteRaw;
    }
  }

  if (rawParams.modo !== undefined) {
    const modoRaw = String(rawParams.modo).trim().toLowerCase();
    if (VALID_MODOS.includes(modoRaw)) {
      validados.modo = modoRaw;
    }
  }

  if (rawParams.escopo !== undefined) {
    const escopoRaw = String(rawParams.escopo).trim().toLowerCase();
    if (VALID_ESCOPOS.includes(escopoRaw)) {
      validados.escopo = escopoRaw;
    }
  }

  return validados;
}

function extrairQueryParams(rawQuery = '') {
  const params = {};
  if (!rawQuery) {
    return params;
  }
  const searchParams = new URLSearchParams(String(rawQuery).replace(/^\?/, ''));
  for (const [key, value] of searchParams.entries()) {
    if (key) {
      params[key] = value;
    }
  }
  return params;
}

export function parseRouteFromHash(hash = '', allowlists = {}) {
  const cleaned = String(hash || '').replace(/^#\/?/, '').trim();
  if (!cleaned) {
    return { tab: DEFAULT_TAB, params: {} };
  }

  const [rawTab, rawQuery = ''] = cleaned.split('?');
  const normalizedTab = rawTab.trim().toLowerCase();
  const tab = VALID_TABS.includes(normalizedTab) ? normalizedTab : DEFAULT_TAB;
  const rawParams = extrairQueryParams(rawQuery);
  const params = validarParametrosRota(rawParams, allowlists);

  return { tab, params };
}

export function parseRouteFromLocation(locationObj, allowlists = {}) {
  if (!locationObj) {
    return { tab: DEFAULT_TAB, params: {} };
  }
  const hash = typeof locationObj.hash === 'string' ? locationObj.hash : '';
  const search = typeof locationObj.search === 'string' ? locationObj.search : '';

  if (hash && hash.replace(/^#\/?/, '').trim()) {
    const parsedHash = parseRouteFromHash(hash, allowlists);
    if (Object.keys(parsedHash.params).length > 0 || !search) {
      return parsedHash;
    }
    const searchParams = validarParametrosRota(extrairQueryParams(search), allowlists);
    return { tab: parsedHash.tab, params: searchParams };
  }

  const searchParams = validarParametrosRota(extrairQueryParams(search), allowlists);
  return { tab: DEFAULT_TAB, params: searchParams };
}

export function formatRouteHash(tab = DEFAULT_TAB, params = {}, allowlists = {}) {
  const safeTab = VALID_TABS.includes(tab) ? tab : DEFAULT_TAB;
  const safeParams = validarParametrosRota(params, allowlists);
  const searchParams = new URLSearchParams();

  for (const [key, value] of Object.entries(safeParams)) {
    if (value !== undefined && value !== null && String(value) !== '') {
      searchParams.set(key, String(value));
    }
  }

  const query = searchParams.toString();
  return query ? `#${safeTab}?${query}` : `#${safeTab}`;
}

export function createStore(initialState = {}) {
  let allowlists = initialState.allowlists ? { ...initialState.allowlists } : {};
  let state = {
    activeTab: DEFAULT_TAB,
    routeParams: {},
    activeCasoId: null,
    theme: 'light',
    ...initialState,
  };
  delete state.allowlists;
  state.routeParams = validarParametrosRota(state.routeParams, allowlists);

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

  function setAllowlists(novasAllowlists = {}) {
    allowlists = { ...allowlists, ...novasAllowlists };
    state = {
      ...state,
      routeParams: validarParametrosRota(state.routeParams, allowlists),
    };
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
      ? validarParametrosRota(partial.routeParams, allowlists)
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
    const targetHash = formatRouteHash(state.activeTab, state.routeParams, allowlists);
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

  function syncFromLocation(overrideAllowlists) {
    if (overrideAllowlists && typeof overrideAllowlists === 'object') {
      allowlists = { ...allowlists, ...overrideAllowlists };
    }
    const win = globalThis.window;
    if (!win || !win.location) {
      return getState();
    }
    const { tab, params } = parseRouteFromLocation(win.location, allowlists);
    return setState({ activeTab: tab, routeParams: params });
  }

  function setTab(tab, params = null, { updateUrl = true } = {}) {
    const safeTab = VALID_TABS.includes(tab) ? tab : DEFAULT_TAB;
    const nextParams = params === null
      ? {}
      : validarParametrosRota(params, allowlists);
    const snapshot = setState({ activeTab: safeTab, routeParams: nextParams });
    if (updateUrl) {
      syncToLocation();
    }
    return snapshot;
  }

  return {
    getState,
    setState,
    setAllowlists,
    subscribe,
    setTab,
    syncFromLocation,
    syncToLocation,
  };
}
