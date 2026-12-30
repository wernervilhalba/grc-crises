/**
 * Wrapper seguro de localStorage com tratamento de falhas (modo privado, quota excedida ou ambiente sem DOM).
 */

function resolverStorage(storage) {
  if (storage !== undefined) {
    return storage;
  }
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

export function isStorageAvailable(storage) {
  const target = resolverStorage(storage);
  if (!target) {
    return false;
  }
  const probeKey = '__grc_storage_probe__';
  try {
    target.setItem(probeKey, '1');
    target.removeItem(probeKey);
    return true;
  } catch {
    return false;
  }
}

export function getItem(key, fallback = null, storage) {
  const target = resolverStorage(storage);
  if (!target || typeof key !== 'string') {
    return fallback;
  }
  try {
    const value = target.getItem(key);
    return value === null ? fallback : value;
  } catch {
    return fallback;
  }
}

export function setItem(key, value, storage) {
  const target = resolverStorage(storage);
  if (!target || typeof key !== 'string') {
    return false;
  }
  try {
    target.setItem(key, String(value));
    return true;
  } catch {
    return false;
  }
}

export function removeItem(key, storage) {
  const target = resolverStorage(storage);
  if (!target || typeof key !== 'string') {
    return false;
  }
  try {
    target.removeItem(key);
    return true;
  } catch {
    return false;
  }
}

export function getJSON(key, fallback = null, storage) {
  const raw = getItem(key, null, storage);
  if (raw === null) {
    return fallback;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

export function setJSON(key, value, storage) {
  try {
    const serialized = JSON.stringify(value);
    return setItem(key, serialized, storage);
  } catch {
    return false;
  }
}
