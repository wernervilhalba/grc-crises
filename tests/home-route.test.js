import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_TAB,
  VALID_TABS,
  createStore,
  formatRouteHash,
  parseRouteFromHash,
  parseRouteFromLocation,
} from '../site/src/core/state.js';

test('VALID_TABS inclui "inicio" e DEFAULT_TAB é "inicio"', () => {
  assert.ok(VALID_TABS.includes('inicio'));
  assert.equal(DEFAULT_TAB, 'inicio');
  assert.deepEqual([...VALID_TABS], ['inicio', 'simulador', 'tabletop', 'acervo']);
});

test('raiz sem hash ou hash inválido faz fallback seguro para "inicio"', () => {
  assert.deepEqual(parseRouteFromHash(''), { tab: 'inicio', params: {} });
  assert.deepEqual(parseRouteFromHash('#'), { tab: 'inicio', params: {} });
  assert.deepEqual(parseRouteFromHash('#/'), { tab: 'inicio', params: {} });
  assert.deepEqual(parseRouteFromHash('#rota-desconhecida'), { tab: 'inicio', params: {} });

  assert.deepEqual(
    parseRouteFromLocation({ hash: '', search: '' }),
    { tab: 'inicio', params: {} }
  );
  assert.equal(formatRouteHash('inicio'), '#inicio');
  assert.equal(formatRouteHash('invalida'), '#inicio');
});

test('links diretos válidos (#simulador, #tabletop, #acervo) são preservados', () => {
  const sim = parseRouteFromHash('#simulador?origem=caso&etapa=4&porte=epp');
  assert.equal(sim.tab, 'simulador');
  assert.deepEqual(sim.params, { origem: 'caso', etapa: '4', porte: 'epp' });

  const tab = parseRouteFromHash('#tabletop?modo=quiz&escopo=geral');
  assert.equal(tab.tab, 'tabletop');
  assert.deepEqual(tab.params, { modo: 'quiz', escopo: 'geral' });

  const ace = parseRouteFromHash('#acervo');
  assert.equal(ace.tab, 'acervo');
  assert.deepEqual(ace.params, {});
});

test('createStore inicia em "inicio" e rejeita abas fora da allowlist', () => {
  const store = createStore();
  assert.equal(store.getState().activeTab, 'inicio');

  store.setTab('simulador', { etapa: '2' }, { updateUrl: false });
  assert.equal(store.getState().activeTab, 'simulador');
  assert.deepEqual(store.getState().routeParams, { etapa: '2' });

  store.setTab('inicio', null, { updateUrl: false });
  assert.equal(store.getState().activeTab, 'inicio');
  assert.deepEqual(store.getState().routeParams, {});

  store.setTab('nao-existe', null, { updateUrl: false });
  assert.equal(store.getState().activeTab, 'inicio');
});
