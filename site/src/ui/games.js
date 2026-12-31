/**
 * Interface dos novos modos da Aba 2 (v2.1):
 * - Quiz Situacional GRC (múltipla escolha A–D com justificativa imediata e recordes)
 * - Pareamento de Frameworks (Fácil 6 / Médio 8 / Difícil 10 pares com recordes)
 *
 * 100% construído via document.createElement / createElementNS e textContent.
 * Zero manipulação HTML insegura, zero estilos inline, zero dependências externas.
 */

import {
  DIFICULDADES_PAREAMENTO,
  gerarBaralhoPareamento,
  gerarQuiz,
} from '../domain/games-engine.js';
import { getJSON, setJSON } from '../core/storage.js';

const QUIZ_RECORDS_KEY = 'grc_crises_quiz_records';
const PAREAMENTO_RECORDS_KEY = 'grc_crises_pareamento_records';
const SVG_NS = 'http://www.w3.org/2000/svg';
const QUIZ_LIMITE_PADRAO = 5;

function formatarTempo(segundos) {
  const s = Math.max(0, Math.floor(segundos));
  const min = Math.floor(s / 60);
  const seg = s % 60;
  return `${String(min).padStart(2, '0')}:${String(seg).padStart(2, '0')}`;
}

function truncarTexto(texto, limite = 58) {
  const limpo = String(texto || '').trim();
  if (limpo.length <= limite) {
    return limpo;
  }
  return `${limpo.slice(0, limite - 1).trim()}…`;
}

function carregarMapaRecords(key) {
  const salvo = getJSON(key, {});
  return salvo && typeof salvo === 'object' && !Array.isArray(salvo) ? salvo : {};
}

function criarIconeVersoCarta() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 36 36');
  svg.setAttribute('width', '28');
  svg.setAttribute('height', '28');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('pair-card-mark');

  const hex = document.createElementNS(SVG_NS, 'polygon');
  hex.setAttribute('points', '18,4 30,11 30,25 18,32 6,25 6,11');
  hex.setAttribute('fill', 'none');
  hex.setAttribute('stroke', 'currentColor');
  hex.setAttribute('stroke-width', '1.6');
  hex.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(hex);

  const diamond = document.createElementNS(SVG_NS, 'polygon');
  diamond.setAttribute('points', '18,10 25,18 18,26 11,18');
  diamond.setAttribute('fill', 'none');
  diamond.setAttribute('stroke', 'currentColor');
  diamond.setAttribute('stroke-width', '1.2');
  svg.appendChild(diamond);

  const dot = document.createElementNS(SVG_NS, 'circle');
  dot.setAttribute('cx', '18');
  dot.setAttribute('cy', '18');
  dot.setAttribute('r', '2.2');
  dot.setAttribute('fill', 'currentColor');
  svg.appendChild(dot);

  return svg;
}

function resolverPilarBadge(categoria = '') {
  const lower = String(categoria).toLowerCase();
  if (lower.includes('lgpd')) {
    return 'lgpd';
  }
  if (lower.includes('cobit')) {
    return 'cobit';
  }
  if (lower.includes('nist')) {
    return 'nist';
  }
  return 'mitre';
}

function renderizarBarraEscopo({ escopo, casoAtivo, onChangeEscopo }) {
  const bar = document.createElement('div');
  bar.className = 'card games-scope-bar';
  bar.setAttribute('role', 'group');
  bar.setAttribute('aria-label', 'Escopo de treinamento');

  const label = document.createElement('span');
  label.className = 'games-scope-label';
  label.textContent = 'Escopo de Treinamento:';
  bar.appendChild(label);

  const actions = document.createElement('div');
  actions.className = 'games-scope-options';

  const btnCaso = document.createElement('button');
  btnCaso.type = 'button';
  btnCaso.className = `games-scope-btn${escopo === 'caso' ? ' is-active' : ''}`;
  btnCaso.setAttribute('aria-pressed', escopo === 'caso' ? 'true' : 'false');
  const tituloCaso = casoAtivo?.titulo
    ? truncarTexto(casoAtivo.titulo, 54)
    : 'Nenhum caso selecionado';
  btnCaso.textContent = `Caso Atual: ${tituloCaso}`;
  btnCaso.disabled = !casoAtivo;
  btnCaso.addEventListener('click', () => {
    if (casoAtivo && escopo !== 'caso') {
      onChangeEscopo('caso');
    }
  });
  actions.appendChild(btnCaso);

  const btnGeral = document.createElement('button');
  btnGeral.type = 'button';
  btnGeral.className = `games-scope-btn${escopo === 'geral' ? ' is-active' : ''}`;
  btnGeral.setAttribute('aria-pressed', escopo === 'geral' ? 'true' : 'false');
  btnGeral.textContent = 'Acervo Geral (Todos os Casos)';
  btnGeral.addEventListener('click', () => {
    if (escopo !== 'geral') {
      onChangeEscopo('geral');
    }
  });
  actions.appendChild(btnGeral);

  bar.appendChild(actions);
  return bar;
}

/**
 * Monta o controlador do Quiz Situacional GRC.
 */
export function montarQuizSituacional({ container, store, casos = [], getCasoAtivo, getEscopo, setEscopo }) {
  let questoes = [];
  let indiceAtual = 0;
  let respostaSelecionada = null;
  let acertos = 0;
  let finalizado = false;
  let records = carregarMapaRecords(QUIZ_RECORDS_KEY);

  function obterChaveRecord(escopo, casoAtivo) {
    return escopo === 'caso' && casoAtivo?.id ? `caso:${casoAtivo.id}` : 'geral';
  }

  function salvarRecord(escopo, casoAtivo, pontos, total) {
    const chave = obterChaveRecord(escopo, casoAtivo);
    const percentual = total > 0 ? Math.round((pontos / total) * 100) : 0;
    const anterior = records[chave];
    const melhorPct = typeof anterior?.melhorPercentual === 'number' ? anterior.melhorPercentual : -1;
    const proximo = {
      ...records,
      [chave]: {
        melhorAcertos: percentual >= melhorPct ? pontos : anterior.melhorAcertos,
        melhorTotal: percentual >= melhorPct ? total : anterior.melhorTotal,
        melhorPercentual: Math.max(melhorPct, percentual),
        tentativas: (typeof anterior?.tentativas === 'number' ? anterior.tentativas : 0) + 1,
        atualizadoEm: new Date().toISOString(),
      },
    };
    records = proximo;
    setJSON(QUIZ_RECORDS_KEY, proximo);
    return proximo[chave];
  }

  function iniciarRodada() {
    const casoAtivo = getCasoAtivo();
    const escopo = getEscopo();
    questoes = gerarQuiz({
      casos,
      casoAtivo,
      escopo,
      limite: QUIZ_LIMITE_PADRAO,
    });
    indiceAtual = 0;
    respostaSelecionada = null;
    acertos = 0;
    finalizado = false;
    renderizar();
  }

  function responder(letra) {
    if (finalizado || respostaSelecionada !== null) {
      return;
    }
    const q = questoes[indiceAtual];
    if (!q) {
      return;
    }
    respostaSelecionada = letra;
    if (letra === q.correta) {
      acertos += 1;
    }
    renderizar();
  }

  function avancar() {
    if (finalizado) {
      return;
    }
    if (indiceAtual + 1 >= questoes.length) {
      finalizado = true;
      salvarRecord(getEscopo(), getCasoAtivo(), acertos, questoes.length);
    } else {
      indiceAtual += 1;
      respostaSelecionada = null;
    }
    renderizar();
  }

  function renderizarResultadoFinal(escopo, casoAtivo) {
    const total = questoes.length;
    const pct = total > 0 ? Math.round((acertos / total) * 100) : 0;
    const record = records[obterChaveRecord(escopo, casoAtivo)];
    const classeFaixa = pct >= 80 ? 'baixa' : pct >= 50 ? 'media' : 'critica';
    const textoFaixa = pct >= 80
      ? 'Domínio sólido'
      : pct >= 50
        ? 'Bom desempenho — revise os pontos abaixo'
        : 'Recomenda-se revisão normativa e técnica';

    const card = document.createElement('section');
    card.className = 'card quiz-summary-card';
    card.setAttribute('aria-live', 'polite');

    const badge = document.createElement('span');
    badge.className = `badge-criticidade badge-criticidade--${classeFaixa}`;
    badge.textContent = textoFaixa;
    card.appendChild(badge);

    const scoreEl = document.createElement('p');
    scoreEl.className = 'quiz-summary-score';
    scoreEl.textContent = `${acertos}/${total} (${pct}%)`;
    card.appendChild(scoreEl);

    if (record) {
      const recEl = document.createElement('p');
      recEl.className = 'quiz-summary-record';
      recEl.textContent = `Melhor recorde neste escopo: ${record.melhorAcertos}/${record.melhorTotal} (${record.melhorPercentual}%) • ${record.tentativas} tentativa(s)`;
      card.appendChild(recEl);
    }

    const actions = document.createElement('div');
    actions.className = 'quiz-summary-actions';

    const btnNova = document.createElement('button');
    btnNova.type = 'button';
    btnNova.className = 'btn btn-primary';
    btnNova.textContent = 'Nova Rodada';
    btnNova.addEventListener('click', iniciarRodada);
    actions.appendChild(btnNova);

    if (escopo === 'caso' && casoAtivo?.id && store) {
      const btnSim = document.createElement('button');
      btnSim.type = 'button';
      btnSim.className = 'btn btn-secondary';
      btnSim.textContent = 'Abrir Caso no Simulador';
      btnSim.addEventListener('click', () => {
        store.setTab('simulador', { origem: 'caso', id: casoAtivo.id });
      });
      actions.appendChild(btnSim);
    }

    card.appendChild(actions);
    return card;
  }

  function renderizar() {
    container.replaceChildren();
    const escopo = getEscopo();
    const casoAtivo = getCasoAtivo();

    container.appendChild(
      renderizarBarraEscopo({
        escopo,
        casoAtivo,
        onChangeEscopo: (novoEscopo) => {
          setEscopo(novoEscopo);
          iniciarRodada();
        },
      })
    );

    if (questoes.length === 0) {
      questoes = gerarQuiz({
        casos,
        casoAtivo,
        escopo,
        limite: QUIZ_LIMITE_PADRAO,
      });
    }

    if (questoes.length === 0) {
      const empty = document.createElement('article');
      empty.className = 'card';
      const p = document.createElement('p');
      p.className = 'card-body';
      p.textContent = 'Não há dados suficientes para gerar o quiz neste momento.';
      empty.appendChild(p);
      container.appendChild(empty);
      return;
    }

    if (finalizado) {
      container.appendChild(renderizarResultadoFinal(escopo, casoAtivo));
      return;
    }

    const questao = questoes[indiceAtual];
    const respondida = respostaSelecionada !== null;
    const acertou = respondida && respostaSelecionada === questao.correta;

    const card = document.createElement('article');
    card.className = 'card quiz-card';

    const header = document.createElement('div');
    header.className = 'quiz-card-header';

    const catBadge = document.createElement('span');
    catBadge.className = `badge-framework badge-framework--${resolverPilarBadge(questao.categoria)}`;
    catBadge.textContent = questao.categoria;
    header.appendChild(catBadge);

    const progress = document.createElement('span');
    progress.className = 'quiz-progress';
    progress.textContent = `Questão ${indiceAtual + 1} de ${questoes.length}`;
    header.appendChild(progress);

    card.appendChild(header);

    const enunciado = document.createElement('h3');
    enunciado.className = 'quiz-question';
    enunciado.textContent = questao.enunciado;
    card.appendChild(enunciado);

    const optionsList = document.createElement('div');
    optionsList.className = 'quiz-options';
    optionsList.setAttribute('role', 'group');
    optionsList.setAttribute('aria-label', 'Alternativas da questão');

    for (const alt of questao.alternativas) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'quiz-option-btn';
      btn.disabled = respondida;

      const isCorreta = alt.letra === questao.correta;
      const isEscolhida = alt.letra === respostaSelecionada;

      if (respondida) {
        if (isCorreta) {
          btn.classList.add('is-correct');
        } else if (isEscolhida && !isCorreta) {
          btn.classList.add('is-incorrect');
        }
      }

      const letterSpan = document.createElement('span');
      letterSpan.className = 'quiz-option-letter';
      letterSpan.textContent = alt.letra;
      btn.appendChild(letterSpan);

      const textSpan = document.createElement('span');
      textSpan.className = 'quiz-option-text';
      textSpan.textContent = alt.texto;
      btn.appendChild(textSpan);

      if (respondida && (isCorreta || isEscolhida)) {
        const mark = document.createElement('span');
        mark.className = 'quiz-option-mark';
        mark.setAttribute('aria-label', isCorreta ? 'Resposta correta' : 'Resposta incorreta');
        mark.textContent = isCorreta ? '✓ Correta' : '✕ Incorreta';
        btn.appendChild(mark);
      }

      btn.addEventListener('click', () => responder(alt.letra));
      optionsList.appendChild(btn);
    }
    card.appendChild(optionsList);

    const feedbackRegion = document.createElement('div');
    feedbackRegion.className = 'quiz-feedback-wrap';
    feedbackRegion.setAttribute('aria-live', 'polite');

    if (respondida) {
      const fb = document.createElement('div');
      fb.className = `quiz-feedback ${acertou ? 'is-ok' : 'is-err'}`;

      const fbTitle = document.createElement('strong');
      fbTitle.className = 'quiz-feedback-title';
      fbTitle.textContent = acertou
        ? 'Resposta correta!'
        : `Resposta incorreta — alternativa correta: ${questao.correta}.`;
      fb.appendChild(fbTitle);

      const fbText = document.createElement('p');
      fbText.className = 'quiz-feedback-text';
      fbText.textContent = questao.explicacao;
      fb.appendChild(fbText);

      feedbackRegion.appendChild(fb);

      const footerActions = document.createElement('div');
      footerActions.className = 'quiz-footer-actions';

      const btnNext = document.createElement('button');
      btnNext.type = 'button';
      btnNext.className = 'btn btn-primary';
      btnNext.textContent = indiceAtual + 1 >= questoes.length
        ? 'Ver Resultado Final →'
        : 'Próxima Questão →';
      btnNext.addEventListener('click', avancar);
      footerActions.appendChild(btnNext);

      feedbackRegion.appendChild(footerActions);
    }

    card.appendChild(feedbackRegion);
    container.appendChild(card);
  }

  return {
    renderizar,
    reiniciar: iniciarRodada,
    aoAtualizarCasoAtivo() {
      if (getEscopo() === 'caso') {
        iniciarRodada();
      } else {
        renderizar();
      }
    },
  };
}

/**
 * Monta o controlador do Pareamento de Frameworks.
 */
export function montarPareamentoFrameworks({ container, getCasoAtivo, getEscopo, setEscopo }) {
  let dificuldade = 6;
  let baralho = null;
  let abertasIds = [];
  let pareadosIds = new Set();
  let bloqueado = false;
  let movimentos = 0;
  let tempoSegundos = 0;
  let timerHandle = null;
  let mismatchTimeout = null;
  let concluido = false;
  let records = carregarMapaRecords(PAREAMENTO_RECORDS_KEY);

  function pararTimer() {
    if (timerHandle !== null) {
      window.clearInterval(timerHandle);
      timerHandle = null;
    }
  }

  function limparMismatch() {
    if (mismatchTimeout !== null) {
      window.clearTimeout(mismatchTimeout);
      mismatchTimeout = null;
    }
    bloqueado = false;
  }

  function iniciarTimerSeNecessario() {
    if (timerHandle !== null || concluido) {
      return;
    }
    timerHandle = window.setInterval(() => {
      tempoSegundos += 1;
      const el = container.querySelector('[data-pair-time]');
      if (el) {
        el.textContent = formatarTempo(tempoSegundos);
      }
    }, 1000);
  }

  function obterChaveRecord(escopo, casoAtivo, qtdPares) {
    const base = escopo === 'caso' && casoAtivo?.id ? `caso:${casoAtivo.id}` : 'geral';
    return `${base}::${qtdPares}`;
  }

  function salvarRecord(escopo, casoAtivo, qtdPares, tempo, movs) {
    const chave = obterChaveRecord(escopo, casoAtivo, qtdPares);
    const anterior = records[chave];
    const ehMelhor = !anterior
      || movs < anterior.melhorMovimentos
      || (movs === anterior.melhorMovimentos && tempo < anterior.melhorTempo);

    const proximo = {
      ...records,
      [chave]: {
        melhorMovimentos: ehMelhor ? movs : anterior.melhorMovimentos,
        melhorTempo: ehMelhor ? tempo : anterior.melhorTempo,
        partidas: (typeof anterior?.partidas === 'number' ? anterior.partidas : 0) + 1,
        atualizadoEm: new Date().toISOString(),
      },
    };
    records = proximo;
    setJSON(PAREAMENTO_RECORDS_KEY, proximo);
    return proximo[chave];
  }

  function iniciarPartida() {
    pararTimer();
    limparMismatch();
    baralho = gerarBaralhoPareamento({
      casoAtivo: getCasoAtivo(),
      escopo: getEscopo(),
      pares: dificuldade,
    });
    abertasIds = [];
    pareadosIds = new Set();
    movimentos = 0;
    tempoSegundos = 0;
    concluido = false;
    renderizar();
  }

  function clicarCarta(carta) {
    if (bloqueado || concluido) {
      return;
    }
    if (pareadosIds.has(carta.pairId) || abertasIds.includes(carta.id)) {
      return;
    }

    iniciarTimerSeNecessario();
    abertasIds = [...abertasIds, carta.id];

    if (abertasIds.length === 2) {
      movimentos += 1;
      const [id1, id2] = abertasIds;
      const c1 = baralho.cartas.find((c) => c.id === id1);
      const c2 = baralho.cartas.find((c) => c.id === id2);

      if (c1 && c2 && c1.pairId === c2.pairId) {
        pareadosIds.add(c1.pairId);
        abertasIds = [];
        if (pareadosIds.size === baralho.pares) {
          concluido = true;
          pararTimer();
          salvarRecord(getEscopo(), getCasoAtivo(), baralho.pares, tempoSegundos, movimentos);
        }
        renderizar();
      } else {
        bloqueado = true;
        renderizar();
        mismatchTimeout = window.setTimeout(() => {
          abertasIds = [];
          bloqueado = false;
          mismatchTimeout = null;
          renderizar();
        }, 850);
      }
      return;
    }

    renderizar();
  }

  function renderizarControles() {
    const bar = document.createElement('div');
    bar.className = 'card pair-toolbar';

    const diffGroup = document.createElement('div');
    diffGroup.className = 'pair-difficulty-group';
    diffGroup.setAttribute('role', 'group');
    diffGroup.setAttribute('aria-label', 'Dificuldade do pareamento');

    const labels = {
      6: 'Fácil · 6',
      8: 'Médio · 8',
      10: 'Difícil · 10',
    };

    for (const qtd of DIFICULDADES_PAREAMENTO) {
      const btn = document.createElement('button');
      btn.type = 'button';
      const ativo = dificuldade === qtd;
      btn.className = `games-scope-btn${ativo ? ' is-active' : ''}`;
      btn.setAttribute('aria-pressed', ativo ? 'true' : 'false');
      btn.textContent = labels[qtd];
      btn.addEventListener('click', () => {
        if (dificuldade !== qtd) {
          dificuldade = qtd;
          iniciarPartida();
        }
      });
      diffGroup.appendChild(btn);
    }

    const metrics = document.createElement('div');
    metrics.className = 'pair-metrics';

    const mTempo = document.createElement('span');
    mTempo.className = 'pair-metric-item';
    mTempo.appendChild(document.createTextNode('Tempo: '));
    const tVal = document.createElement('strong');
    tVal.setAttribute('data-pair-time', '');
    tVal.textContent = formatarTempo(tempoSegundos);
    mTempo.appendChild(tVal);
    metrics.appendChild(mTempo);

    const mMov = document.createElement('span');
    mMov.className = 'pair-metric-item';
    mMov.appendChild(document.createTextNode('Movimentos: '));
    const mVal = document.createElement('strong');
    mVal.textContent = String(movimentos);
    mMov.appendChild(mVal);
    metrics.appendChild(mMov);

    const mPares = document.createElement('span');
    mPares.className = 'pair-metric-item';
    mPares.appendChild(document.createTextNode('Pares: '));
    const pVal = document.createElement('strong');
    pVal.textContent = `${pareadosIds.size}/${baralho ? baralho.pares : dificuldade}`;
    mPares.appendChild(pVal);
    metrics.appendChild(mPares);

    const btnReset = document.createElement('button');
    btnReset.type = 'button';
    btnReset.className = 'btn btn-secondary btn-sm';
    btnReset.textContent = 'Reiniciar';
    btnReset.addEventListener('click', iniciarPartida);
    metrics.appendChild(btnReset);

    bar.appendChild(diffGroup);
    bar.appendChild(metrics);
    return bar;
  }

  function renderizarResumoConclusao(escopo, casoAtivo) {
    const record = records[obterChaveRecord(escopo, casoAtivo, baralho.pares)];
    const card = document.createElement('section');
    card.className = 'card pair-summary-card';
    card.setAttribute('aria-live', 'polite');

    const title = document.createElement('h3');
    title.className = 'card-title';
    title.textContent = 'Parabéns! Todos os pares foram concluídos.';
    card.appendChild(title);

    const stats = document.createElement('p');
    stats.className = 'pair-summary-stats';
    stats.textContent = `Tempo: ${formatarTempo(tempoSegundos)} • Movimentos: ${movimentos} • Pares: ${baralho.pares}/${baralho.pares}`;
    card.appendChild(stats);

    if (record) {
      const rec = document.createElement('p');
      rec.className = 'quiz-summary-record';
      rec.textContent = `Recorde neste nível: ${record.melhorMovimentos} movimentos em ${formatarTempo(record.melhorTempo)}`;
      card.appendChild(rec);
    }

    const btnAgain = document.createElement('button');
    btnAgain.type = 'button';
    btnAgain.className = 'btn btn-primary';
    btnAgain.textContent = 'Jogar Novamente';
    btnAgain.addEventListener('click', iniciarPartida);
    card.appendChild(btnAgain);

    return card;
  }

  function renderizar() {
    container.replaceChildren();
    const escopo = getEscopo();
    const casoAtivo = getCasoAtivo();

    container.appendChild(
      renderizarBarraEscopo({
        escopo,
        casoAtivo,
        onChangeEscopo: (novoEscopo) => {
          setEscopo(novoEscopo);
          iniciarPartida();
        },
      })
    );

    if (!baralho) {
      baralho = gerarBaralhoPareamento({
        casoAtivo,
        escopo,
        pares: dificuldade,
      });
    }

    container.appendChild(renderizarControles());

    if (concluido) {
      container.appendChild(renderizarResumoConclusao(escopo, casoAtivo));
    }

    const grid = document.createElement('div');
    grid.className = `pair-grid pair-grid--${baralho.pares}`;
    grid.setAttribute('role', 'group');
    grid.setAttribute('aria-label', `Tabuleiro de pareamento com ${baralho.totalCartas} cartas`);

    for (const carta of baralho.cartas) {
      const isMatched = pareadosIds.has(carta.pairId);
      const isFlipped = isMatched || abertasIds.includes(carta.id);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'pair-card';
      if (isFlipped) {
        btn.classList.add('is-flipped', `pair-card--${carta.pilar}`);
      }
      if (isMatched) {
        btn.classList.add('is-matched');
      }
      btn.setAttribute('aria-pressed', isFlipped ? 'true' : 'false');
      btn.setAttribute(
        'aria-label',
        isFlipped
          ? `${carta.pilarLabel} — ${carta.tipo === 'codigo' ? `Código ${carta.conteudo}` : carta.conteudo}${isMatched ? ' (pareado)' : ''}`
          : 'Carta oculta. Clique ou pressione Enter para virar.'
      );
      btn.disabled = isMatched;

      if (isFlipped) {
        const pill = document.createElement('span');
        pill.className = `badge-framework badge-framework--${carta.pilar} pair-card-pill`;
        pill.textContent = isMatched ? `${carta.pilarLabel} ✓` : carta.pilarLabel;
        btn.appendChild(pill);

        const text = document.createElement('span');
        text.className = carta.tipo === 'codigo' ? 'pair-card-code' : 'pair-card-def';
        text.textContent = carta.conteudo;
        btn.appendChild(text);
      } else {
        btn.appendChild(criarIconeVersoCarta());
        const backLabel = document.createElement('span');
        backLabel.className = 'pair-card-back-label';
        backLabel.textContent = 'GRC';
        btn.appendChild(backLabel);
      }

      btn.addEventListener('click', () => clicarCarta(carta));
      grid.appendChild(btn);
    }

    container.appendChild(grid);
  }

  return {
    renderizar,
    reiniciar: iniciarPartida,
    aoAtualizarCasoAtivo() {
      if (getEscopo() === 'caso') {
        iniciarPartida();
      } else {
        renderizar();
      }
    },
    destroy() {
      pararTimer();
      limparMismatch();
    },
  };
}
