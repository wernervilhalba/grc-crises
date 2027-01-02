/**
 * Bootstrap da v2 do Observatório CTI & GRC.
 * Gerencia tema salvo em localStorage, roteamento validado por allowlist,
 * verificação SHA-256 da cadeia de auditoria e montagem das Abas 1, 2, 3 e Drawers.
 * Atualiza DOM exclusivamente por createElement / textContent / setAttribute / hidden.
 */

import { createStore } from './core/state.js';
import { getItem, setItem } from './core/storage.js';
import { verificarCadeiaAudit } from './core/crypto.js';
import { DATA_BASE_NORMATIVA } from './domain/lgpd-engine.js';
import { montarHome } from './ui/home.js';
import { montarSimulador } from './ui/warroom.js';
import { montarTabletop } from './ui/tabletop.js';
import { montarAcervo } from './ui/acervo.js';
import { criarDrawersController } from './ui/drawers.js';
import { criarModalDAG } from './ui/node-graph.js';

const THEME_STORAGE_KEY = 'grc_crises_theme';
const HEADER_TABS = Object.freeze(['simulador', 'tabletop', 'acervo']);

function resolverTemaInicial() {
  const salvo = getItem(THEME_STORAGE_KEY, null);
  if (salvo === 'dark' || salvo === 'light') {
    return salvo;
  }
  return 'light';
}

function aplicarTema(tema, toggleButton, toggleLabel) {
  const temaSeguro = tema === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', temaSeguro);
  if (toggleButton) {
    toggleButton.setAttribute('aria-pressed', temaSeguro === 'dark' ? 'true' : 'false');
    toggleButton.setAttribute(
      'title',
      temaSeguro === 'dark' ? 'Mudar para tema claro' : 'Mudar para tema escuro'
    );
  }
  if (toggleLabel) {
    toggleLabel.textContent = temaSeguro === 'dark' ? 'Tema: Escuro' : 'Tema: Claro';
  }
}

function renderizarAbaAtiva(activeTab, tabButtons, tabPanels) {
  const hasActiveHeaderTab = HEADER_TABS.includes(activeTab);
  tabButtons.forEach((button, index) => {
    const isActive = button.getAttribute('data-tab') === activeTab;
    button.setAttribute('aria-selected', isActive ? 'true' : 'false');
    button.setAttribute('tabindex', isActive || (!hasActiveHeaderTab && index === 0) ? '0' : '-1');
  });
  for (const panel of tabPanels) {
    const isActive = panel.getAttribute('data-panel') === activeTab;
    panel.hidden = !isActive;
  }
}

function obterUltimaDataFormatada(casos, auditLog) {
  const datas = [];
  if (Array.isArray(casos)) {
    for (const c of casos) {
      if (typeof c?.data === 'string' && /^\d{4}-\d{2}-\d{2}/.test(c.data)) {
        datas.push(c.data.slice(0, 10));
      }
    }
  }
  if (Array.isArray(auditLog?.blocos)) {
    for (const b of auditLog.blocos) {
      if (typeof b?.timestamp === 'string' && /^\d{4}-\d{2}-\d{2}/.test(b.timestamp)) {
        datas.push(b.timestamp.slice(0, 10));
      }
    }
  }
  if (datas.length === 0) {
    return DATA_BASE_NORMATIVA;
  }
  datas.sort();
  const maisRecente = datas[datas.length - 1];
  const [ano, mes, dia] = maisRecente.split('-');
  return `${dia}/${mes}/${ano}`;
}

function atualizarCabecalhoERodape({ resultado, ultimaData }) {
  const headerPill = document.getElementById('header-last-update');
  const footerAudit = document.getElementById('footer-audit-status');

  if (headerPill) {
    headerPill.textContent = ultimaData ? `Última Atualização: ${ultimaData} ✓` : `Base: ${DATA_BASE_NORMATIVA}`;
  }

  if (footerAudit) {
    const statusTexto = resultado.valida
      ? `Auditoria SHA-256 ✓ Cadeia íntegra (${resultado.totalBlocos} blocos)`
      : `Auditoria SHA-256 ⚠ Falha na verificação (${resultado.erros.length})`;
    footerAudit.textContent = ultimaData
      ? `${statusTexto} • Última atualização: ${ultimaData}`
      : statusTexto;
  }
}

async function carregarDadosEMontar(store, drawersCtrl) {
  const simuladorRoot = document.getElementById('simulador-root');
  const tabletopRoot = document.getElementById('tabletop-root');
  const acervoRoot = document.getElementById('acervo-root');
  const printSheet = document.getElementById('print-ata-sheet');
  const footerAudit = document.getElementById('footer-audit-status');

  try {
    const [casosResp, cenariosResp, auditResp, mapaResp] = await Promise.all([
      fetch('./data/casos.json'),
      fetch('./data/warroom_cenarios.json'),
      fetch('./data/audit_log.json'),
      fetch('./data/mapa_paises.json'),
    ]);

    const casos = casosResp.ok ? await casosResp.json() : [];
    const cenarios = cenariosResp.ok ? await cenariosResp.json() : [];
    const auditLog = auditResp.ok ? await auditResp.json() : null;
    const mapaDados = mapaResp.ok ? await mapaResp.json() : null;

    const casosArr = Array.isArray(casos) ? casos : [];
    const cenariosArr = Array.isArray(cenarios) ? cenarios : [];

    const validCasoIds = new Set(casosArr.map((c) => c.id));
    const validCenarioIds = new Set(cenariosArr.map((c) => c.id));
    const validIds = new Set([...validCasoIds, ...validCenarioIds]);

    store.setAllowlists({ validCasoIds, validCenarioIds, validIds });
    store.syncFromLocation();

    const resultado = auditLog
      ? await verificarCadeiaAudit(auditLog, casosArr)
      : { valida: false, totalBlocos: 0, erros: ['audit_log.json indisponível.'] };
    const ultimaData = obterUltimaDataFormatada(casosArr, auditLog);

    if (drawersCtrl) {
      drawersCtrl.atualizarAuditoria(resultado, auditLog);
    }
    atualizarCabecalhoERodape({ resultado, ultimaData });

    const modalDAG = criarModalDAG();

    const simuladorCtrl = montarSimulador({
      root: simuladorRoot,
      printContainer: printSheet,
      store,
      casos: casosArr,
      cenarios: cenariosArr,
      auditoria: {
        valida: resultado.valida,
        totalBlocos: resultado.totalBlocos,
        ultimaAtualizacao: ultimaData,
      },
    });

    const tabletopCtrl = montarTabletop({
      root: tabletopRoot,
      store,
      cenarios: cenariosArr,
      casos: casosArr,
    });

    montarAcervo({
      root: acervoRoot,
      store,
      casos: casosArr,
      mapaDados,
      modalDAG,
    });

    return { simuladorCtrl, tabletopCtrl };
  } catch {
    if (footerAudit) {
      footerAudit.textContent = 'Auditoria SHA-256 • Sirva via HTTP local para carregar a base.';
    }
    if (simuladorRoot) {
      simuladorRoot.replaceChildren();
      const card = document.createElement('article');
      card.className = 'card';
      const p = document.createElement('p');
      p.className = 'card-body';
      p.textContent = 'Não foi possível carregar site/data/*.json. Execute o site via servidor HTTP local.';
      card.appendChild(p);
      simuladorRoot.appendChild(card);
    }
    return null;
  }
}

function inicializar() {
  const toggleButton = document.getElementById('theme-toggle');
  const toggleLabel = document.getElementById('theme-toggle-label');
  const brandHomeLink = document.getElementById('brand-home-link');
  const homeRoot = document.getElementById('inicio-root');
  const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
  const tabPanels = Array.from(document.querySelectorAll('[data-panel]'));

  const temaInicial = resolverTemaInicial();
  const store = createStore({ theme: temaInicial });
  const drawersCtrl = criarDrawersController();
  let simuladorCtrl = null;
  let tabletopCtrl = null;

  montarHome({
    root: homeRoot,
    store,
    onOpenMetodologia: (trigger) => drawersCtrl.abrir('metodologia', trigger),
  });

  if (brandHomeLink) {
    brandHomeLink.addEventListener('click', (event) => {
      event.preventDefault();
      store.setTab('inicio');
      const heroTitle = document.getElementById('home-hero-title');
      if (heroTitle) {
        heroTitle.setAttribute('tabindex', '-1');
        heroTitle.focus({ preventScroll: true });
      }
    });
  }

  aplicarTema(temaInicial, toggleButton, toggleLabel);
  store.syncFromLocation();
  renderizarAbaAtiva(store.getState().activeTab, tabButtons, tabPanels);

  store.subscribe((snapshot) => {
    aplicarTema(snapshot.theme, toggleButton, toggleLabel);
    renderizarAbaAtiva(snapshot.activeTab, tabButtons, tabPanels);
    if (simuladorCtrl && snapshot.activeTab === 'simulador') {
      simuladorCtrl.atualizarEstadoDaRota(snapshot.routeParams);
    }
    if (tabletopCtrl && snapshot.activeTab === 'tabletop') {
      tabletopCtrl.atualizarEstadoDaRota(snapshot.routeParams);
    }
  });

  if (toggleButton) {
    toggleButton.addEventListener('click', () => {
      const nextTheme = store.getState().theme === 'dark' ? 'light' : 'dark';
      setItem(THEME_STORAGE_KEY, nextTheme);
      store.setState({ theme: nextTheme });
    });
  }

  for (const button of tabButtons) {
    button.addEventListener('click', () => {
      const tab = button.getAttribute('data-tab');
      if (tab) {
        store.setTab(tab);
      }
    });

    button.addEventListener('keydown', (event) => {
      const currentTab = button.getAttribute('data-tab');
      const currentIndex = HEADER_TABS.indexOf(currentTab);
      if (currentIndex === -1) {
        return;
      }

      let targetIndex = -1;
      if (event.key === 'ArrowRight') {
        targetIndex = (currentIndex + 1) % HEADER_TABS.length;
      } else if (event.key === 'ArrowLeft') {
        targetIndex = (currentIndex - 1 + HEADER_TABS.length) % HEADER_TABS.length;
      }

      if (targetIndex !== -1) {
        event.preventDefault();
        const nextTab = HEADER_TABS[targetIndex];
        store.setTab(nextTab);
        const nextBtn = tabButtons.find((b) => b.getAttribute('data-tab') === nextTab);
        if (nextBtn) {
          nextBtn.focus();
        }
      }
    });
  }

  window.addEventListener('hashchange', () => {
    store.syncFromLocation();
  });

  void carregarDadosEMontar(store, drawersCtrl).then((ctrls) => {
    if (ctrls) {
      simuladorCtrl = ctrls.simuladorCtrl;
      tabletopCtrl = ctrls.tabletopCtrl;
    }
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', inicializar);
} else {
  inicializar();
}
