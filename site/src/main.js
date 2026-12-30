/**
 * Bootstrap da v2 do Observatório CTI & GRC.
 * Gerencia tema salvo em localStorage, roteamento por hash das 3 abas e estado da fundação.
 * Atualiza DOM exclusivamente por propriedades seguras (textContent, setAttribute, hidden).
 */

import { createStore, VALID_TABS } from './core/state.js';
import { getItem, setItem } from './core/storage.js';
import { verificarCadeiaAudit } from './core/crypto.js';
import { DATA_BASE_NORMATIVA } from './domain/lgpd-engine.js';

const THEME_STORAGE_KEY = 'grc_crises_theme';

function resolverTemaInicial() {
  const salvo = getItem(THEME_STORAGE_KEY, null);
  if (salvo === 'dark' || salvo === 'light') {
    return salvo;
  }
  return 'light';
}

function aplicarTema(tema, toggleButton) {
  const temaSeguro = tema === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', temaSeguro);
  if (toggleButton) {
    toggleButton.textContent = temaSeguro === 'dark' ? 'Tema: Escuro' : 'Tema: Claro';
    toggleButton.setAttribute('aria-pressed', temaSeguro === 'dark' ? 'true' : 'false');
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

async function carregarResumoFundacao() {
  const casosEl = document.getElementById('metric-casos');
  const cenariosEl = document.getElementById('metric-cenarios');
  const auditEl = document.getElementById('metric-audit');
  const auditTextEl = document.getElementById('audit-status-text');
  const auditBadgeEl = document.getElementById('audit-badge');
  const normaEl = document.getElementById('metric-norma');

  if (normaEl) {
    normaEl.textContent = `Res. 15/2024 (${DATA_BASE_NORMATIVA})`;
  }

  try {
    const [casosResp, cenariosResp, auditResp] = await Promise.all([
      fetch('./data/casos.json'),
      fetch('./data/warroom_cenarios.json'),
      fetch('./data/audit_log.json'),
    ]);

    if (cenariosResp.ok && cenariosEl) {
      const cenarios = await cenariosResp.json();
      cenariosEl.textContent = String(Array.isArray(cenarios) ? cenarios.length : 0);
    }

    if (casosResp.ok && auditResp.ok) {
      const [casos, auditLog] = await Promise.all([casosResp.json(), auditResp.json()]);
      if (casosEl) {
        casosEl.textContent = String(Array.isArray(casos) ? casos.length : 0);
      }

      const resultado = await verificarCadeiaAudit(auditLog, casos);
      if (auditEl) {
        auditEl.textContent = resultado.valida
          ? `${resultado.totalBlocos} blocos`
          : 'Falha';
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
  } catch {
    if (auditTextEl) {
      auditTextEl.textContent = 'Sirva via HTTP local ou Cloudflare Pages para validar JSONs.';
    }
  }
}

function inicializar() {
  const toggleButton = document.getElementById('theme-toggle');
  const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
  const tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  const temaInicial = resolverTemaInicial();
  const store = createStore({ theme: temaInicial });

  aplicarTema(temaInicial, toggleButton);
  store.syncFromLocation();
  renderizarAbaAtiva(store.getState().activeTab, tabButtons, tabPanels);

  store.subscribe((snapshot) => {
    aplicarTema(snapshot.theme, toggleButton);
    renderizarAbaAtiva(snapshot.activeTab, tabButtons, tabPanels);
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

  void carregarResumoFundacao();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', inicializar);
} else {
  inicializar();
}
