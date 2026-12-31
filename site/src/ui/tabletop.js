/**
 * Interface da Aba 2 ("2. Desafio Tabletop").
 * Conecta warroom_cenarios.json, tabletop-score.js e storage.js com alocação
 * 100% acessível por clique e teclado, Modo Crise opcional (03:00), até 3 pistas GRC
 * e painel de avaliação com feedback objetivo por etapa.
 */

import { avaliarTabletop, gerarPistasGRC } from '../domain/tabletop-score.js';
import { getJSON, setJSON } from '../core/storage.js';
import { DEFAULT_ESCOPO, DEFAULT_MODO, VALID_ESCOPOS, VALID_MODOS } from '../core/state.js';
import { montarPareamentoFrameworks, montarQuizSituacional } from './games.js';

const PROGRESS_STORAGE_KEY = 'grc_crises_tabletop_progress';
const TEMPO_MODO_CRISE_SEG = 180;

function formatarRelogio(segundos) {
  const s = Math.max(0, Math.floor(segundos));
  const min = Math.floor(s / 60);
  const seg = s % 60;
  return `${String(min).padStart(2, '0')}:${String(seg).padStart(2, '0')}`;
}

function embaralharCopia(lista) {
  const copia = Array.isArray(lista) ? [...lista] : [];
  for (let i = copia.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [copia[i], copia[j]] = [copia[j], copia[i]];
  }
  return copia;
}

function rotuloFaixaQualitativa(pontuacao) {
  if (pontuacao >= 80) {
    return { classe: 'baixa', texto: 'Excelente' };
  }
  if (pontuacao >= 50) {
    return { classe: 'media', texto: 'Adequado com ressalvas' };
  }
  return { classe: 'critica', texto: 'Necessita revisão' };
}

function carregarProgresso() {
  const salvo = getJSON(PROGRESS_STORAGE_KEY, {});
  return salvo && typeof salvo === 'object' && !Array.isArray(salvo) ? salvo : {};
}

function salvarMelhorNota(progresso, cenarioId, pontuacao) {
  const atual = progresso[cenarioId];
  const melhorAnterior = typeof atual?.melhorNota === 'number' ? atual.melhorNota : -1;
  const tentativas = (typeof atual?.tentativas === 'number' ? atual.tentativas : 0) + 1;
  const novoRegistro = {
    melhorNota: Math.max(melhorAnterior, pontuacao),
    ultimaNota: pontuacao,
    tentativas,
    atualizadoEm: new Date().toISOString(),
  };
  const proximo = { ...progresso, [cenarioId]: novoRegistro };
  setJSON(PROGRESS_STORAGE_KEY, proximo);
  return proximo;
}

function criarBadgeStatus(status) {
  const span = document.createElement('span');
  if (status === 'correto' || status === 'ramo_inativo_correto') {
    span.className = 'badge-criticidade badge-criticidade--baixa';
    span.textContent = status === 'correto' ? 'Correto' : 'Ramo inativo ✓';
  } else if (status === 'distrator') {
    span.className = 'badge-criticidade badge-criticidade--critica';
    span.textContent = 'Distrator';
  } else if (status === 'ramo_indevido') {
    span.className = 'badge-criticidade badge-criticidade--critica';
    span.textContent = 'Ramo indevido';
  } else if (status === 'ordem_incorreta') {
    span.className = 'badge-criticidade badge-criticidade--alta';
    span.textContent = 'Ordem trocada';
  } else {
    span.className = 'badge-criticidade badge-criticidade--media';
    span.textContent = 'Pendente';
  }
  return span;
}

export function montarTabletop({ root, store, cenarios = [], casos = [] }) {
  if (!root) {
    return null;
  }

  const casosArr = Array.isArray(casos) ? casos : [];
  const routeInicial = store?.getState?.()?.routeParams || {};
  let modoAtivo = VALID_MODOS.includes(routeInicial.modo) ? routeInicial.modo : DEFAULT_MODO;
  let escopoAtivo = VALID_ESCOPOS.includes(routeInicial.escopo) ? routeInicial.escopo : DEFAULT_ESCOPO;
  let ultimoCasoIdNotificado = store?.getState?.()?.activeCasoId || casosArr[0]?.id || null;

  function obterCasoAtivo() {
    const activeId = store?.getState?.()?.activeCasoId;
    if (activeId) {
      const encontrado = casosArr.find((c) => c.id === activeId);
      if (encontrado) {
        return encontrado;
      }
    }
    return casosArr[0] || null;
  }

  function sincronizarRotaAba2() {
    if (!store || store.getState().activeTab !== 'tabletop') {
      return;
    }
    store.setState({
      routeParams: {
        modo: modoAtivo,
        escopo: escopoAtivo,
      },
    });
    store.syncToLocation();
  }

  function setEscopo(novoEscopo) {
    escopoAtivo = VALID_ESCOPOS.includes(novoEscopo) ? novoEscopo : DEFAULT_ESCOPO;
    sincronizarRotaAba2();
  }

  const MODOS_HUB = Object.freeze([
    { id: 'tabletop', rotulo: 'Cenário Tabletop' },
    { id: 'quiz', rotulo: 'Quiz Situacional' },
    { id: 'pareamento', rotulo: 'Pareamento de Frameworks' },
  ]);

  const hubNav = document.createElement('div');
  hubNav.className = 'tabletop-mode-bar';
  hubNav.setAttribute('role', 'tablist');
  hubNav.setAttribute('aria-label', 'Modos de treinamento');

  const tabletopPane = document.createElement('div');
  tabletopPane.id = 'hub-panel-tabletop';
  tabletopPane.className = 'hub-panel';
  tabletopPane.setAttribute('role', 'tabpanel');
  tabletopPane.setAttribute('aria-labelledby', 'hub-tab-tabletop');

  const quizPane = document.createElement('div');
  quizPane.id = 'hub-panel-quiz';
  quizPane.className = 'hub-panel';
  quizPane.setAttribute('role', 'tabpanel');
  quizPane.setAttribute('aria-labelledby', 'hub-tab-quiz');

  const pareamentoPane = document.createElement('div');
  pareamentoPane.id = 'hub-panel-pareamento';
  pareamentoPane.className = 'hub-panel';
  pareamentoPane.setAttribute('role', 'tabpanel');
  pareamentoPane.setAttribute('aria-labelledby', 'hub-tab-pareamento');

  const modeButtons = [];

  function atualizarAbasModo() {
    for (const btn of modeButtons) {
      const ativo = btn.getAttribute('data-mode') === modoAtivo;
      btn.classList.toggle('is-active', ativo);
      btn.setAttribute('aria-selected', ativo ? 'true' : 'false');
      btn.setAttribute('tabindex', ativo ? '0' : '-1');
    }
    tabletopPane.hidden = modoAtivo !== 'tabletop';
    quizPane.hidden = modoAtivo !== 'quiz';
    pareamentoPane.hidden = modoAtivo !== 'pareamento';
  }

  function ativarModo(novoModo, { sync = true } = {}) {
    const seguro = VALID_MODOS.includes(novoModo) ? novoModo : DEFAULT_MODO;
    modoAtivo = seguro;
    atualizarAbasModo();
    if (sync) {
      sincronizarRotaAba2();
    }
  }

  for (const modo of MODOS_HUB) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.id = `hub-tab-${modo.id}`;
    btn.className = 'tabletop-mode-btn';
    btn.setAttribute('role', 'tab');
    btn.setAttribute('data-mode', modo.id);
    btn.setAttribute('aria-controls', `hub-panel-${modo.id}`);
    btn.textContent = modo.rotulo;

    btn.addEventListener('click', () => {
      if (modo.id !== modoAtivo) {
        ativarModo(modo.id);
      }
    });

    btn.addEventListener('keydown', (event) => {
      const idx = VALID_MODOS.indexOf(modo.id);
      if (idx === -1) {
        return;
      }
      let nextIdx = -1;
      if (event.key === 'ArrowRight') {
        nextIdx = (idx + 1) % VALID_MODOS.length;
      } else if (event.key === 'ArrowLeft') {
        nextIdx = (idx - 1 + VALID_MODOS.length) % VALID_MODOS.length;
      }
      if (nextIdx !== -1) {
        event.preventDefault();
        const nextId = VALID_MODOS[nextIdx];
        ativarModo(nextId);
        const nextBtn = modeButtons.find((b) => b.getAttribute('data-mode') === nextId);
        if (nextBtn) {
          nextBtn.focus();
        }
      }
    });

    modeButtons.push(btn);
    hubNav.appendChild(btn);
  }

  root.replaceChildren(hubNav, tabletopPane, quizPane, pareamentoPane);

  const quizCtrl = montarQuizSituacional({
    container: quizPane,
    store,
    casos: casosArr,
    getCasoAtivo: obterCasoAtivo,
    getEscopo: () => escopoAtivo,
    setEscopo,
  });

  const pareamentoCtrl = montarPareamentoFrameworks({
    container: pareamentoPane,
    getCasoAtivo: obterCasoAtivo,
    getEscopo: () => escopoAtivo,
    setEscopo,
  });

  quizCtrl.renderizar();
  pareamentoCtrl.renderizar();
  atualizarAbasModo();

  const unsubscribeStore = store?.subscribe?.((snapshot) => {
    const novoCasoId = snapshot?.activeCasoId || casosArr[0]?.id || null;
    if (novoCasoId !== ultimoCasoIdNotificado) {
      ultimoCasoIdNotificado = novoCasoId;
      quizCtrl.aoAtualizarCasoAtivo();
      pareamentoCtrl.aoAtualizarCasoAtivo();
    }
  });

  if (!Array.isArray(cenarios) || cenarios.length === 0) {
    tabletopPane.replaceChildren();
    const empty = document.createElement('article');
    empty.className = 'card';
    const p = document.createElement('p');
    p.className = 'card-body';
    p.textContent = 'Nenhum cenário Tabletop disponível em site/data/warroom_cenarios.json.';
    empty.appendChild(p);
    tabletopPane.appendChild(empty);
    return {
      atualizarEstadoDaRota(params = {}) {
        if (params.modo && VALID_MODOS.includes(params.modo) && params.modo !== modoAtivo) {
          ativarModo(params.modo, { sync: false });
        }
        if (params.escopo && VALID_ESCOPOS.includes(params.escopo) && params.escopo !== escopoAtivo) {
          escopoAtivo = params.escopo;
          quizCtrl.reiniciar();
          pareamentoCtrl.reiniciar();
        }
      },
      destroy() {
        pareamentoCtrl.destroy();
        if (unsubscribeStore) {
          unsubscribeStore();
        }
      },
    };
  }

  let progresso = carregarProgresso();
  let cenarioAtual = cenarios[0];
  let deckOrdenado = embaralharCopia(cenarioAtual.cards);
  let alocacoes = {};
  let cardSelecionadoId = null;
  let pistasReveladas = 0;
  let pistasCache = [];
  let resultadoAtual = null;

  // Cronômetro opcional (Modo Crise — 3 minutos)
  let modoCriseAtivo = false;
  let cronometroRodando = false;
  let tempoRestante = TEMPO_MODO_CRISE_SEG;
  let timerHandle = null;

  function pararTimer() {
    if (timerHandle !== null) {
      window.clearInterval(timerHandle);
      timerHandle = null;
    }
    cronometroRodando = false;
  }

  function atualizarDisplayTimer() {
    const relogioEl = root.querySelector('[data-tt-clock]');
    const alertaEl = root.querySelector('[data-tt-timer-alert]');
    const timerBox = root.querySelector('[data-tt-timer-box]');
    if (!relogioEl || !timerBox) {
      return;
    }

    relogioEl.textContent = formatarRelogio(tempoRestante);
    timerBox.classList.remove('is-warning', 'is-expired');

    if (tempoRestante <= 0) {
      timerBox.classList.add('is-expired');
      if (alertaEl) {
        alertaEl.textContent = 'Tempo de 03:00 encerrado — continue normalmente sem bloqueio.';
      }
    } else if (tempoRestante <= 30) {
      timerBox.classList.add('is-warning');
      if (alertaEl) {
        alertaEl.textContent = 'Atenção: menos de 30 segundos restantes.';
      }
    } else if (alertaEl) {
      alertaEl.textContent = cronometroRodando ? 'Cronômetro em andamento' : 'Pausado';
    }
  }

  function iniciarTimer() {
    if (cronometroRodando) {
      return;
    }
    if (tempoRestante <= 0) {
      tempoRestante = TEMPO_MODO_CRISE_SEG;
    }
    cronometroRodando = true;
    timerHandle = window.setInterval(() => {
      tempoRestante = Math.max(0, tempoRestante - 1);
      atualizarDisplayTimer();
      if (tempoRestante <= 0) {
        pararTimer();
        atualizarBotoesTimer();
      }
    }, 1000);
    atualizarDisplayTimer();
    atualizarBotoesTimer();
  }

  function pausarTimer() {
    pararTimer();
    atualizarDisplayTimer();
    atualizarBotoesTimer();
  }

  function resetarTimer() {
    pararTimer();
    tempoRestante = TEMPO_MODO_CRISE_SEG;
    atualizarDisplayTimer();
    atualizarBotoesTimer();
  }

  function atualizarBotoesTimer() {
    const btnPause = root.querySelector('[data-tt-pause]');
    if (btnPause) {
      btnPause.textContent = cronometroRodando ? 'Pausar' : 'Retomar';
      btnPause.setAttribute('aria-pressed', cronometroRodando ? 'false' : 'true');
    }
  }

  function obterCardsMap(cenario) {
    const mapa = new Map();
    for (const card of cenario.cards || []) {
      mapa.set(card.id, card);
    }
    return mapa;
  }

  function obterCardsAlocadosIds() {
    return new Set(Object.values(alocacoes).filter(Boolean));
  }

  function reiniciarCenario(novoCenario = null) {
    if (novoCenario) {
      cenarioAtual = novoCenario;
    }
    deckOrdenado = embaralharCopia(cenarioAtual.cards);
    alocacoes = {};
    cardSelecionadoId = null;
    pistasReveladas = 0;
    pistasCache = [];
    resultadoAtual = null;
    if (modoCriseAtivo) {
      resetarTimer();
    }
    renderizar();
  }

  function alocarCardNoSlot(slotId, cardId) {
    if (!cardId) {
      return;
    }
    // Remove o card de qualquer outro slot onde já esteja
    for (const [key, val] of Object.entries(alocacoes)) {
      if (val === cardId) {
        delete alocacoes[key];
      }
    }
    alocacoes[slotId] = cardId;
    cardSelecionadoId = null;
    resultadoAtual = null;
    renderizar();
  }

  function removerCardDoSlot(slotId) {
    if (alocacoes[slotId]) {
      delete alocacoes[slotId];
      resultadoAtual = null;
      renderizar();
    }
  }

  function avaliar() {
    resultadoAtual = avaliarTabletop(cenarioAtual, alocacoes);
    progresso = salvarMelhorNota(progresso, cenarioAtual.id, resultadoAtual.pontuacao);
    renderizar();
    const resPanel = root.querySelector('[data-tt-result]');
    if (resPanel && typeof resPanel.scrollIntoView === 'function') {
      resPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }

  function revelarProximaPista() {
    if (pistasReveladas >= 3) {
      return;
    }
    const pistas = gerarPistasGRC(cenarioAtual, alocacoes, 3);
    pistasCache = pistas;
    pistasReveladas = Math.min(pistas.length, pistasReveladas + 1);
    renderizar();
  }

  function renderizarSeletorCenarios() {
    const section = document.createElement('section');
    section.className = 'card tabletop-selector-card';
    section.setAttribute('aria-label', 'Seleção de cenário Tabletop');

    const header = document.createElement('div');
    header.className = 'tabletop-selector-header';
    const title = document.createElement('h3');
    title.className = 'card-title';
    title.textContent = 'Cenários disponíveis';
    const sub = document.createElement('span');
    sub.className = 'tabletop-selector-hint';
    sub.textContent = 'Progresso salvo localmente no navegador';
    header.appendChild(title);
    header.appendChild(sub);
    section.appendChild(header);

    const grid = document.createElement('div');
    grid.className = 'tabletop-scenario-grid';

    for (const cenario of cenarios) {
      const btn = document.createElement('button');
      btn.type = 'button';
      const ativo = cenario.id === cenarioAtual.id;
      btn.className = `tabletop-scenario-btn${ativo ? ' is-active' : ''}`;
      btn.setAttribute('aria-pressed', ativo ? 'true' : 'false');

      const nome = document.createElement('span');
      nome.className = 'tabletop-scenario-title';
      nome.textContent = cenario.titulo;
      btn.appendChild(nome);

      const meta = document.createElement('span');
      meta.className = 'tabletop-scenario-meta';

      const reg = progresso[cenario.id];
      const badgeNota = document.createElement('span');
      if (reg && typeof reg.melhorNota === 'number') {
        const faixa = rotuloFaixaQualitativa(reg.melhorNota);
        badgeNota.className = `badge-criticidade badge-criticidade--${faixa.classe}`;
        badgeNota.textContent = `Melhor: ${reg.melhorNota}/100`;
      } else {
        badgeNota.className = 'badge-criticidade badge-criticidade--media';
        badgeNota.textContent = 'Não iniciado';
      }
      meta.appendChild(badgeNota);

      const tagVetor = document.createElement('span');
      tagVetor.className = 'badge-framework badge-framework--mitre';
      tagVetor.textContent = cenario.vetor.toUpperCase();
      meta.appendChild(tagVetor);

      btn.appendChild(meta);
      btn.addEventListener('click', () => {
        if (cenario.id !== cenarioAtual.id) {
          reiniciarCenario(cenario);
        }
      });
      grid.appendChild(btn);
    }

    section.appendChild(grid);
    return section;
  }

  function renderizarBarraControles() {
    const bar = document.createElement('div');
    bar.className = 'card tabletop-toolbar';

    const left = document.createElement('div');
    left.className = 'tabletop-toolbar-group';

    const btnCrise = document.createElement('button');
    btnCrise.type = 'button';
    btnCrise.className = `btn ${modoCriseAtivo ? 'btn-primary' : 'btn-secondary'}`;
    btnCrise.setAttribute('aria-pressed', modoCriseAtivo ? 'true' : 'false');
    btnCrise.textContent = modoCriseAtivo ? 'Desativar Modo Crise (3 min)' : 'Modo Crise (3 min)';
    btnCrise.addEventListener('click', () => {
      modoCriseAtivo = !modoCriseAtivo;
      if (modoCriseAtivo) {
        tempoRestante = TEMPO_MODO_CRISE_SEG;
        iniciarTimer();
      } else {
        pararTimer();
        tempoRestante = TEMPO_MODO_CRISE_SEG;
      }
      renderizar();
    });
    left.appendChild(btnCrise);

    if (modoCriseAtivo) {
      const timerBox = document.createElement('div');
      timerBox.className = 'tabletop-timer';
      timerBox.setAttribute('data-tt-timer-box', '');
      if (tempoRestante <= 0) {
        timerBox.classList.add('is-expired');
      } else if (tempoRestante <= 30) {
        timerBox.classList.add('is-warning');
      }

      const clock = document.createElement('span');
      clock.className = 'tabletop-clock';
      clock.setAttribute('data-tt-clock', '');
      clock.setAttribute('aria-live', 'off');
      clock.textContent = formatarRelogio(tempoRestante);
      timerBox.appendChild(clock);

      const btnPause = document.createElement('button');
      btnPause.type = 'button';
      btnPause.className = 'btn btn-secondary btn-sm';
      btnPause.setAttribute('data-tt-pause', '');
      btnPause.textContent = cronometroRodando ? 'Pausar' : 'Retomar';
      btnPause.addEventListener('click', () => {
        if (cronometroRodando) {
          pausarTimer();
        } else {
          iniciarTimer();
        }
      });
      timerBox.appendChild(btnPause);

      const btnResetTimer = document.createElement('button');
      btnResetTimer.type = 'button';
      btnResetTimer.className = 'btn btn-secondary btn-sm';
      btnResetTimer.textContent = 'Zerar';
      btnResetTimer.addEventListener('click', resetarTimer);
      timerBox.appendChild(btnResetTimer);

      const alertText = document.createElement('span');
      alertText.className = 'tabletop-timer-alert';
      alertText.setAttribute('data-tt-timer-alert', '');
      alertText.setAttribute('aria-live', 'polite');
      if (tempoRestante <= 0) {
        alertText.textContent = 'Tempo de 03:00 encerrado — continue normalmente sem bloqueio.';
      } else if (tempoRestante <= 30) {
        alertText.textContent = 'Atenção: menos de 30 segundos restantes.';
      } else {
        alertText.textContent = cronometroRodando ? 'Cronômetro em andamento' : 'Pausado';
      }
      timerBox.appendChild(alertText);

      left.appendChild(timerBox);
    }

    const right = document.createElement('div');
    right.className = 'tabletop-toolbar-group';

    const btnPista = document.createElement('button');
    btnPista.type = 'button';
    btnPista.className = 'btn btn-secondary';
    btnPista.disabled = pistasReveladas >= 3;
    btnPista.textContent = `Pista GRC (${pistasReveladas}/3)`;
    btnPista.addEventListener('click', revelarProximaPista);
    right.appendChild(btnPista);

    const btnAvaliar = document.createElement('button');
    btnAvaliar.type = 'button';
    btnAvaliar.className = 'btn btn-primary';
    btnAvaliar.textContent = 'Avaliar Resposta';
    btnAvaliar.addEventListener('click', avaliar);
    right.appendChild(btnAvaliar);

    const btnReset = document.createElement('button');
    btnReset.type = 'button';
    btnReset.className = 'btn btn-secondary';
    btnReset.textContent = 'Reiniciar Cenário';
    btnReset.addEventListener('click', () => reiniciarCenario());
    right.appendChild(btnReset);

    bar.appendChild(left);
    bar.appendChild(right);
    return bar;
  }

  function renderizarPistas() {
    if (pistasReveladas === 0 || pistasCache.length === 0) {
      return null;
    }
    const box = document.createElement('section');
    box.className = 'card tabletop-hints';
    box.setAttribute('aria-live', 'polite');

    const h3 = document.createElement('h3');
    h3.className = 'card-title';
    h3.textContent = `Pistas GRC (${pistasReveladas} de 3)`;
    box.appendChild(h3);

    const ol = document.createElement('ol');
    ol.className = 'tabletop-hints-list';
    for (let i = 0; i < pistasReveladas && i < pistasCache.length; i += 1) {
      const li = document.createElement('li');
      li.textContent = pistasCache[i];
      ol.appendChild(li);
    }
    box.appendChild(ol);
    return box;
  }

  function renderizarResultado() {
    if (!resultadoAtual) {
      return null;
    }

    const panel = document.createElement('section');
    panel.className = 'card tabletop-result';
    panel.setAttribute('aria-live', 'polite');
    panel.setAttribute('data-tt-result', '');

    const qual = rotuloFaixaQualitativa(resultadoAtual.pontuacao);

    const head = document.createElement('div');
    head.className = 'tabletop-result-header';

    const scoreWrap = document.createElement('div');
    const score = document.createElement('p');
    score.className = 'metric-value tabletop-score-value';
    score.textContent = `${resultadoAtual.pontuacao}/100`;
    scoreWrap.appendChild(score);

    const badge = document.createElement('span');
    badge.className = `badge-criticidade badge-criticidade--${qual.classe}`;
    badge.textContent = qual.texto;
    scoreWrap.appendChild(badge);
    head.appendChild(scoreWrap);

    const summary = document.createElement('div');
    summary.className = 'tabletop-result-summary';
    const pResumo = document.createElement('p');
    pResumo.className = 'card-body';
    pResumo.textContent = resultadoAtual.faixa.resumo;
    summary.appendChild(pResumo);

    const stats = document.createElement('p');
    stats.className = 'tabletop-result-stats';
    stats.textContent = `Acertos: ${resultadoAtual.acertos}/${resultadoAtual.totalEsperados} • Distratores usados: ${resultadoAtual.errosDistratores} • Ramo LGPD indevido: ${resultadoAtual.erroRamoLGPD ? 'Sim' : 'Não'}`;
    summary.appendChild(stats);

    const btnSimulador = document.createElement('button');
    btnSimulador.type = 'button';
    btnSimulador.className = 'btn btn-primary btn-sm';
    btnSimulador.textContent = 'Abrir no Simulador de Crise';
    btnSimulador.addEventListener('click', () => {
      if (store) {
        store.setTab('simulador', { origem: 'cenario', id: cenarioAtual.id });
      }
    });
    summary.appendChild(btnSimulador);

    head.appendChild(summary);
    panel.appendChild(head);

    const list = document.createElement('ul');
    list.className = 'tabletop-feedback-list';

    for (const det of resultadoAtual.detalhes) {
      const li = document.createElement('li');
      li.className = `tabletop-feedback-item ${det.correto ? 'is-ok' : 'is-err'}`;

      const top = document.createElement('div');
      top.className = 'tabletop-feedback-top';
      const strong = document.createElement('strong');
      strong.textContent = det.titulo;
      top.appendChild(strong);
      top.appendChild(criarBadgeStatus(det.status));
      li.appendChild(top);

      const desc = document.createElement('p');
      desc.className = 'tabletop-feedback-desc';
      desc.textContent = det.feedback;
      li.appendChild(desc);

      list.appendChild(li);
    }

    panel.appendChild(list);
    return panel;
  }

  function renderizarAreaAlocacao() {
    const layout = document.createElement('div');
    layout.className = 'tabletop-workspace';

    const cardsMap = obterCardsMap(cenarioAtual);
    const alocadosIds = obterCardsAlocadosIds();
    const cardsDisponiveis = deckOrdenado.filter((c) => !alocadosIds.has(c.id));

    // Coluna 1: Banco de ações (cards)
    const deckCol = document.createElement('section');
    deckCol.className = 'card tabletop-deck';
    deckCol.setAttribute('aria-label', 'Cards de resposta disponíveis');

    const deckTitle = document.createElement('h3');
    deckTitle.className = 'card-title';
    deckTitle.textContent = `Ações disponíveis (${cardsDisponiveis.length})`;
    deckCol.appendChild(deckTitle);

    const deckHint = document.createElement('p');
    deckHint.className = 'tabletop-instruction';
    deckHint.textContent = cardSelecionadoId
      ? 'Ação selecionada! Agora clique ou pressione Enter na etapa desejada ao lado.'
      : 'Selecione uma ação abaixo (clique ou Enter) e depois aloque em uma etapa (1 a 5A/5B). Há distratores no baralho.';
    deckCol.appendChild(deckHint);

    if (cardsDisponiveis.length === 0) {
      const p = document.createElement('p');
      p.className = 'card-body';
      p.textContent = 'Todos os cards foram alocados nas etapas. Você pode avaliar ou remover um card para realocar.';
      deckCol.appendChild(p);
    } else {
      const list = document.createElement('div');
      list.className = 'tabletop-cards-list';
      for (const card of cardsDisponiveis) {
        const btn = document.createElement('button');
        btn.type = 'button';
        const selected = cardSelecionadoId === card.id;
        btn.className = `tabletop-action-card${selected ? ' is-selected' : ''}`;
        btn.setAttribute('aria-pressed', selected ? 'true' : 'false');
        btn.textContent = card.texto;
        btn.addEventListener('click', () => {
          cardSelecionadoId = selected ? null : card.id;
          renderizar();
        });
        list.appendChild(btn);
      }
      deckCol.appendChild(list);
    }

    // Coluna 2: Etapas (slots)
    const slotsCol = document.createElement('section');
    slotsCol.className = 'card tabletop-slots';
    slotsCol.setAttribute('aria-label', 'Etapas do fluxo de crise');

    const slotsTitle = document.createElement('h3');
    slotsTitle.className = 'card-title';
    slotsTitle.textContent = 'Etapas do fluxo (1. Detecção → 5A / 5B)';
    slotsCol.appendChild(slotsTitle);

    const slotsNote = document.createElement('p');
    slotsNote.className = 'tabletop-instruction';
    slotsNote.textContent = `Revisão normativa: ${cenarioAtual.revisao_normativa}. Deixe vazio o ramo LGPD (5A ou 5B) que não se aplicar ao cenário.`;
    slotsCol.appendChild(slotsNote);

    const detalhesMap = new Map();
    if (resultadoAtual) {
      for (const d of resultadoAtual.detalhes) {
        detalhesMap.set(d.slotId, d);
      }
    }

    const slotsList = document.createElement('div');
    slotsList.className = 'tabletop-slots-list';

    for (const slot of cenarioAtual.slots) {
      const isRamo = slot.id === 'n5a' || slot.id === 'n5b';
      const cardId = alocacoes[slot.id] || null;
      const card = cardId ? cardsMap.get(cardId) : null;
      const detalhe = detalhesMap.get(slot.id) || null;

      const box = document.createElement('div');
      box.className = `tabletop-slot${isRamo ? ' is-branch' : ''}${cardSelecionadoId ? ' is-drop-ready' : ''}`;
      if (detalhe) {
        box.classList.add(detalhe.correto ? 'is-eval-ok' : 'is-eval-err');
      }

      const top = document.createElement('div');
      top.className = 'tabletop-slot-header';

      const slotLabelWrap = document.createElement('div');
      const slotTitle = document.createElement('strong');
      slotTitle.className = 'tabletop-slot-title';
      slotTitle.textContent = slot.titulo;
      slotLabelWrap.appendChild(slotTitle);

      const ref = document.createElement('span');
      ref.className = 'tabletop-slot-ref';
      ref.textContent = slot.referencia;
      slotLabelWrap.appendChild(ref);

      top.appendChild(slotLabelWrap);

      if (detalhe) {
        top.appendChild(criarBadgeStatus(detalhe.status));
      } else if (isRamo) {
        const tag = document.createElement('span');
        tag.className = 'badge-framework badge-framework--lgpd';
        tag.textContent = slot.id === 'n5a' ? 'Ramo 5A' : 'Ramo 5B';
        top.appendChild(tag);
      }
      box.appendChild(top);

      const body = document.createElement('div');
      body.className = 'tabletop-slot-body';

      if (card) {
        const assignedText = document.createElement('p');
        assignedText.className = 'tabletop-assigned-text';
        assignedText.textContent = card.texto;
        body.appendChild(assignedText);

        const actions = document.createElement('div');
        actions.className = 'tabletop-slot-actions';

        if (cardSelecionadoId) {
          const btnSwap = document.createElement('button');
          btnSwap.type = 'button';
          btnSwap.className = 'btn btn-primary btn-sm';
          btnSwap.textContent = 'Substituir pela ação selecionada';
          btnSwap.addEventListener('click', () => alocarCardNoSlot(slot.id, cardSelecionadoId));
          actions.appendChild(btnSwap);
        }

        const btnRemove = document.createElement('button');
        btnRemove.type = 'button';
        btnRemove.className = 'btn btn-secondary btn-sm';
        btnRemove.textContent = 'Remover';
        btnRemove.addEventListener('click', () => removerCardDoSlot(slot.id));
        actions.appendChild(btnRemove);

        body.appendChild(actions);
      } else {
        const btnPlace = document.createElement('button');
        btnPlace.type = 'button';
        btnPlace.className = `tabletop-slot-drop${cardSelecionadoId ? ' is-ready' : ''}`;
        btnPlace.disabled = !cardSelecionadoId;
        btnPlace.textContent = cardSelecionadoId
          ? `Alocar ação selecionada em "${slot.titulo}"`
          : 'Nenhuma ação alocada (selecione um card à esquerda)';
        btnPlace.addEventListener('click', () => {
          if (cardSelecionadoId) {
            alocarCardNoSlot(slot.id, cardSelecionadoId);
          }
        });
        body.appendChild(btnPlace);
      }

      box.appendChild(body);
      slotsList.appendChild(box);
    }

    slotsCol.appendChild(slotsList);
    layout.appendChild(deckCol);
    layout.appendChild(slotsCol);
    return layout;
  }

  function renderizar() {
    tabletopPane.replaceChildren();
    tabletopPane.appendChild(renderizarSeletorCenarios());
    tabletopPane.appendChild(renderizarBarraControles());
    const hints = renderizarPistas();
    if (hints) {
      tabletopPane.appendChild(hints);
    }
    const result = renderizarResultado();
    if (result) {
      tabletopPane.appendChild(result);
    }
    tabletopPane.appendChild(renderizarAreaAlocacao());
  }

  renderizar();

  return {
    renderizar,
    selecionarCenarioPorId(id) {
      const encontrado = cenarios.find((c) => c.id === id);
      if (encontrado && encontrado.id !== cenarioAtual.id) {
        reiniciarCenario(encontrado);
      }
    },
    atualizarEstadoDaRota(params = {}) {
      if (params.modo && VALID_MODOS.includes(params.modo) && params.modo !== modoAtivo) {
        ativarModo(params.modo, { sync: false });
      }
      if (params.escopo && VALID_ESCOPOS.includes(params.escopo) && params.escopo !== escopoAtivo) {
        escopoAtivo = params.escopo;
        quizCtrl.reiniciar();
        pareamentoCtrl.reiniciar();
      }
    },
    destroy() {
      pararTimer();
      pareamentoCtrl.destroy();
      if (unsubscribeStore) {
        unsubscribeStore();
      }
    },
  };
}
