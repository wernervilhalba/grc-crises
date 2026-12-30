/**
 * Bootstrap da v2 do Observatório CTI & GRC.
 * Gerencia tema salvo em localStorage, roteamento validado por allowlist,
 * verificação SHA-256 da cadeia de auditoria e montagem do Simulador de Crise.
 * Atualiza DOM exclusivamente por createElement / textContent / setAttribute / hidden.
 */

import { createStore, VALID_TABS } from './core/state.js';
import { getItem, setItem } from './core/storage.js';
import { verificarCadeiaAudit } from './core/crypto.js';
import { DATA_BASE_NORMATIVA } from './domain/lgpd-engine.js';
import { montarSimulador } from './ui/warroom.js';

const THEME_STORAGE_KEY = 'grc_crises_theme';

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
  for (const button of tabButtons) {
    const isActive = button.getAttribute('data-tab') === activeTab;
    button.setAttribute('aria-selected', isActive ? 'true' : 'false');
    button.setAttribute('tabindex', isActive ? '0' : '-1');
  }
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
  const auditEl = document.getElementById('metric-audit');
  const auditTextEl = document.getElementById('audit-status-text');
  const auditBadgeEl = document.getElementById('audit-badge');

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

  if (auditEl) {
    auditEl.textContent = resultado.valida ? `${resultado.totalBlocos} blocos` : 'Falha';
  }
  if (auditTextEl) {
    auditTextEl.textContent = resultado.valida
      ? 'Integridade SHA-256 confirmada entre casos.json e audit_log.json.'
      : `Divergências detectadas: ${resultado.erros.length}.`;
  }
  if (auditBadgeEl) {
    auditBadgeEl.textContent = resultado.valida ? 'Íntegro' : 'Adulterado';
    auditBadgeEl.className = resultado.valida
      ? 'badge-criticidade badge-criticidade--baixa'
      : 'badge-criticidade badge-criticidade--critica';
  }
}

async function carregarDadosEMontar(store) {
  const casosEl = document.getElementById('metric-casos');
  const cenariosEl = document.getElementById('metric-cenarios');
  const simuladorRoot = document.getElementById('simulador-root');
  const printSheet = document.getElementById('print-ata-sheet');
  const footerAudit = document.getElementById('footer-audit-status');
  const auditTextEl = document.getElementById('audit-status-text');

  try {
    const [casosResp, cenariosResp, auditResp] = await Promise.all([
      fetch('./data/casos.json'),
      fetch('./data/warroom_cenarios.json'),
      fetch('./data/audit_log.json'),
    ]);

    const casos = casosResp.ok ? await casosResp.json() : [];
    const cenarios = cenariosResp.ok ? await cenariosResp.json() : [];
    const auditLog = auditResp.ok ? await auditResp.json() : null;

    if (casosEl) {
      casosEl.textContent = String(Array.isArray(casos) ? casos.length : 0);
    }
    if (cenariosEl) {
      cenariosEl.textContent = String(Array.isArray(cenarios) ? cenarios.length : 0);
    }

    const validCasoIds = new Set(Array.isArray(casos) ? casos.map((c) => c.id) : []);
    const validCenarioIds = new Set(Array.isArray(cenarios) ? cenarios.map((c) => c.id) : []);
    const validIds = new Set([...validCasoIds, ...validCenarioIds]);

    store.setAllowlists({ validCasoIds, validCenarioIds, validIds });
    store.syncFromLocation();

    const resultado = auditLog
      ? await verificarCadeiaAudit(auditLog, casos)
      : { valida: false, totalBlocos: 0, erros: ['audit_log.json indisponível.'] };
    const ultimaData = obterUltimaDataFormatada(casos, auditLog);

    atualizarCabecalhoERodape({ resultado, ultimaData });

    const simuladorCtrl = montarSimulador({
      root: simuladorRoot,
      printContainer: printSheet,
      store,
      casos: Array.isArray(casos) ? casos : [],
      cenarios: Array.isArray(cenarios) ? cenarios : [],
      auditoria: {
        valida: resultado.valida,
        totalBlocos: resultado.totalBlocos,
        ultimaAtualizacao: ultimaData,
      },
    });

    return simuladorCtrl;
  } catch {
    if (footerAudit) {
      footerAudit.textContent = 'Auditoria SHA-256 • Sirva via HTTP local para carregar a base.';
    }
    if (auditTextEl) {
      auditTextEl.textContent = 'Sirva via HTTP local ou Cloudflare Pages para validar JSONs.';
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

function inicializarDrawersPlaceholder() {
  const notice = document.getElementById('drawer-notice');
  const botoes = Array.from(document.querySelectorAll('[data-drawer]'));
  const nomes = {
    glossario: 'Glossário Integrado',
    metodologia: 'Metodologia GRC',
    prd: 'Documentação PRD',
  };

  for (const btn of botoes) {
    btn.addEventListener('click', () => {
      const drawer = btn.getAttribute('data-drawer');
      window.dispatchEvent(new CustomEvent('grc:open-drawer', { detail: { drawer } }));
      if (notice && nomes[drawer]) {
        notice.textContent = `${nomes[drawer]} disponível no painel lateral da Etapa 3.`;
      }
    });
  }
}

function inicializar() {
  const toggleButton = document.getElementById('theme-toggle');
  const toggleLabel = document.getElementById('theme-toggle-label');
  const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
  const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  const temaInicial = resolverTemaInicial();
  const store = createStore({ theme: temaInicial });
  let simuladorCtrl = null;

  aplicarTema(temaInicial, toggleButton, toggleLabel);
  store.syncFromLocation();
  renderizarAbaAtiva(store.getState().activeTab, tabButtons, tabPanels);

  store.subscribe((snapshot) => {
    aplicarTema(snapshot.theme, toggleButton, toggleLabel);
    renderizarAbaAtiva(snapshot.activeTab, tabButtons, tabPanels);
    if (simuladorCtrl && snapshot.activeTab === 'simulador') {
      simuladorCtrl.atualizarEstadoDaRota(snapshot.routeParams);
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
      const currentIndex = VALID_TABS.indexOf(currentTab);
      if (currentIndex === -1) {
        return;
      }

      let targetIndex = -1;
      if (event.key === 'ArrowRight') {
        targetIndex = (currentIndex + 1) % VALID_TABS.length;
      } else if (event.key === 'ArrowLeft') {
        targetIndex = (currentIndex - 1 + VALID_TABS.length) % VALID_TABS.length;
      }

      if (targetIndex !== -1) {
        event.preventDefault();
        const nextTab = VALID_TABS[targetIndex];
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

  inicializarDrawersPlaceholder();

  void carregarDadosEMontar(store).then((ctrl) => {
    simuladorCtrl = ctrl;
  });
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', inicializar);
} else {
  inicializar();
}
