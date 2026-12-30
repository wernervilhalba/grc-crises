/**
 * Interface da Aba 3 ("3. Acervo & Correlação").
 * Integra filtro puro (acervo-filter.js), Mapa Mundi SVG (world-map.js),
 * links externos sanitizados (sanitize.js), redirecionamento para o Simulador
 * e abertura direta do modal DAG (node-graph.js).
 */

import {
  agregarCasosPorPais,
  filtrarCasos,
  listarCodigosFrameworks,
} from '../domain/acervo-filter.js';
import { correlacionarCaso } from '../domain/correlation.js';
import { avaliarIncidenteLGPD } from '../domain/lgpd-engine.js';
import { criarLinkExternoSeguro } from '../core/sanitize.js';
import { inferirCriteriosAutomaticos } from './warroom.js';
import { renderizarMapaMundi } from './world-map.js';

function formatarDataCurta(dataIso) {
  if (typeof dataIso === 'string' && /^\d{4}-\d{2}-\d{2}/.test(dataIso)) {
    const [ano, mes, dia] = dataIso.slice(0, 10).split('-');
    return `${dia}/${mes}/${ano}`;
  }
  return 'Data não informada';
}

function criarTagClicavel(texto, classe, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `badge-framework badge-framework--btn ${classe}`;
  btn.textContent = texto;
  btn.title = `Filtrar acervo por ${texto}`;
  btn.addEventListener('click', onClick);
  return btn;
}

export function montarAcervo({ root, store, casos = [], mapaDados = null, modalDAG = null }) {
  if (!root) {
    return null;
  }

  let busca = '';
  let criticidade = '';
  let framework = '';
  let pais = '';

  const contagemPorPais = agregarCasosPorPais(casos);
  const codigos = listarCodigosFrameworks(casos);

  root.replaceChildren();

  const mapContainer = document.createElement('div');
  mapContainer.className = 'acervo-map-slot';
  root.appendChild(mapContainer);

  // Barra de filtros persistente (evita perder foco ao digitar no campo de busca)
  const filterCard = document.createElement('section');
  filterCard.className = 'card acervo-filters';
  filterCard.setAttribute('aria-label', 'Filtros do acervo');

  const controls = document.createElement('div');
  controls.className = 'acervo-controls-grid';

  // Busca textual
  const buscaWrap = document.createElement('label');
  buscaWrap.className = 'acervo-field';
  const buscaLabel = document.createElement('span');
  buscaLabel.className = 'acervo-field-label';
  buscaLabel.textContent = 'Buscar';
  const inputBusca = document.createElement('input');
  inputBusca.type = 'search';
  inputBusca.className = 'acervo-input';
  inputBusca.placeholder = 'Título, CVE, fonte, código MITRE/NIST/COBIT...';
  buscaWrap.appendChild(buscaLabel);
  buscaWrap.appendChild(inputBusca);
  controls.appendChild(buscaWrap);

  // Criticidade
  const critWrap = document.createElement('label');
  critWrap.className = 'acervo-field';
  const critLabel = document.createElement('span');
  critLabel.className = 'acervo-field-label';
  critLabel.textContent = 'Criticidade';
  const selectCrit = document.createElement('select');
  selectCrit.className = 'acervo-select';
  const critOpcoes = [
    { value: '', label: 'Todas' },
    { value: 'critica', label: 'Crítica' },
    { value: 'alta', label: 'Alta' },
    { value: 'media', label: 'Média' },
    { value: 'baixa', label: 'Baixa' },
  ];
  for (const op of critOpcoes) {
    const opt = document.createElement('option');
    opt.value = op.value;
    opt.textContent = op.label;
    selectCrit.appendChild(opt);
  }
  critWrap.appendChild(critLabel);
  critWrap.appendChild(selectCrit);
  controls.appendChild(critWrap);

  // Pilar / Framework
  const fwWrap = document.createElement('label');
  fwWrap.className = 'acervo-field';
  const fwLabel = document.createElement('span');
  fwLabel.className = 'acervo-field-label';
  fwLabel.textContent = 'Framework / Código';
  const selectFw = document.createElement('select');
  selectFw.className = 'acervo-select';

  const optTodos = document.createElement('option');
  optTodos.value = '';
  optTodos.textContent = 'Todos os pilares';
  selectFw.appendChild(optTodos);

  const grpPilares = document.createElement('optgroup');
  grpPilares.label = 'Por Pilar';
  for (const [val, label] of [
    ['mitre', 'MITRE ATT&CK'],
    ['nist', 'NIST CSF 2.0'],
    ['cobit', 'COBIT 2019'],
    ['lgpd', 'LGPD Relevante (Ramo 5B)'],
  ]) {
    const o = document.createElement('option');
    o.value = val;
    o.textContent = label;
    grpPilares.appendChild(o);
  }
  selectFw.appendChild(grpPilares);

  for (const [tituloGrp, lista] of [
    ['MITRE ATT&CK', codigos.mitre],
    ['NIST CSF 2.0', codigos.nist],
    ['COBIT 2019', codigos.cobit],
  ]) {
    if (lista.length === 0) {
      continue;
    }
    const grp = document.createElement('optgroup');
    grp.label = tituloGrp;
    for (const codigo of lista) {
      const o = document.createElement('option');
      o.value = codigo;
      o.textContent = codigo;
      grp.appendChild(o);
    }
    selectFw.appendChild(grp);
  }

  fwWrap.appendChild(fwLabel);
  fwWrap.appendChild(selectFw);
  controls.appendChild(fwWrap);

  filterCard.appendChild(controls);

  const statusBar = document.createElement('div');
  statusBar.className = 'acervo-status-bar';

  const counterEl = document.createElement('p');
  counterEl.className = 'acervo-counter';
  counterEl.setAttribute('aria-live', 'polite');
  statusBar.appendChild(counterEl);

  const activeFiltersWrap = document.createElement('div');
  activeFiltersWrap.className = 'acervo-active-filters';
  statusBar.appendChild(activeFiltersWrap);

  filterCard.appendChild(statusBar);
  root.appendChild(filterCard);

  const gridEl = document.createElement('div');
  gridEl.className = 'acervo-grid';
  root.appendChild(gridEl);

  function aplicarFramework(codigo) {
    framework = framework === codigo ? '' : codigo;
    selectFw.value = framework;
    renderizarListaEMapa();
  }

  function limparTodosFiltros() {
    busca = '';
    criticidade = '';
    framework = '';
    pais = '';
    inputBusca.value = '';
    selectCrit.value = '';
    selectFw.value = '';
    renderizarListaEMapa();
  }

  function renderizarMapa() {
    renderizarMapaMundi(mapContainer, {
      mapaDados,
      contagemPorPais,
      paisSelecionado: pais,
      onSelectPais(iso2) {
        pais = iso2;
        renderizarListaEMapa();
      },
    });
  }

  function renderizarFiltrosAtivos() {
    activeFiltersWrap.replaceChildren();
    const temFiltro = Boolean(busca || criticidade || framework || pais);

    if (pais) {
      const pill = document.createElement('span');
      pill.className = 'acervo-filter-pill';
      pill.textContent = `País: ${pais}`;
      activeFiltersWrap.appendChild(pill);
    }

    if (framework) {
      const pill = document.createElement('span');
      pill.className = 'acervo-filter-pill';
      pill.textContent = `Framework: ${framework.toUpperCase()}`;
      activeFiltersWrap.appendChild(pill);
    }

    if (temFiltro) {
      const btnClear = document.createElement('button');
      btnClear.type = 'button';
      btnClear.className = 'btn btn-secondary btn-sm';
      btnClear.textContent = 'Limpar filtros';
      btnClear.addEventListener('click', limparTodosFiltros);
      activeFiltersWrap.appendChild(btnClear);
    }
  }

  function renderizarCardCaso(caso) {
    const article = document.createElement('article');
    article.className = 'card acervo-case-card';

    const top = document.createElement('div');
    top.className = 'acervo-case-top';

    const critBadge = document.createElement('span');
    const critClasse = ['critica', 'alta', 'media', 'baixa'].includes(caso.criticidade)
      ? caso.criticidade
      : 'media';
    critBadge.className = `badge-criticidade badge-criticidade--${critClasse}`;
    critBadge.textContent = caso.severidade || critClasse;
    top.appendChild(critBadge);

    const meta = document.createElement('span');
    meta.className = 'acervo-case-meta';
    const partesMeta = [formatarDataCurta(caso.data)];
    if (caso.pais_iso) {
      partesMeta.push(String(caso.pais_iso).toUpperCase());
    }
    if (caso.fonte) {
      partesMeta.push(caso.fonte);
    }
    meta.textContent = partesMeta.join(' • ');
    top.appendChild(meta);
    article.appendChild(top);

    const h3 = document.createElement('h3');
    h3.className = 'card-title acervo-case-title';
    h3.textContent = caso.titulo;
    article.appendChild(h3);

    if (caso.resumo) {
      const p = document.createElement('p');
      p.className = 'card-body acervo-case-summary';
      const resumoTexto = String(caso.resumo).trim();
      p.textContent = resumoTexto.length > 210 ? `${resumoTexto.slice(0, 207)}…` : resumoTexto;
      article.appendChild(p);
    }

    // Tags retangulares clicáveis (MITRE, NIST, COBIT, LGPD)
    const tags = document.createElement('div');
    tags.className = 'badge-group acervo-case-tags';
    for (const c of caso.mitre || []) {
      tags.appendChild(criarTagClicavel(c, 'badge-framework--mitre', () => aplicarFramework(c)));
    }
    for (const c of caso.nist || []) {
      tags.appendChild(criarTagClicavel(c, 'badge-framework--nist', () => aplicarFramework(c)));
    }
    for (const c of caso.cobit || []) {
      tags.appendChild(criarTagClicavel(c, 'badge-framework--cobit', () => aplicarFramework(c)));
    }
    if (caso.lgpd_relevante) {
      tags.appendChild(
        criarTagClicavel('LGPD / 5B', 'badge-framework--lgpd', () => aplicarFramework('lgpd'))
      );
    }
    article.appendChild(tags);

    // Link sanitizado da fonte (quando existir URL https válida)
    const linkSeguro = criarLinkExternoSeguro(
      document,
      caso.url,
      `Fonte: ${caso.fonte || 'Referência externa'} ↗`,
      'acervo-source-link'
    );
    if (linkSeguro) {
      article.appendChild(linkSeguro);
    }

    // 2 ações diretas
    const actions = document.createElement('div');
    actions.className = 'acervo-case-actions';

    const btnSim = document.createElement('button');
    btnSim.type = 'button';
    btnSim.className = 'btn btn-primary btn-sm';
    btnSim.textContent = 'Abrir no Simulador';
    btnSim.addEventListener('click', () => {
      if (store) {
        store.setTab('simulador', { origem: 'caso', id: caso.id });
      }
    });
    actions.appendChild(btnSim);

    const btnDag = document.createElement('button');
    btnDag.type = 'button';
    btnDag.className = 'btn btn-secondary btn-sm';
    btnDag.textContent = 'Explodir Nós (DAG)';
    btnDag.addEventListener('click', () => {
      if (!modalDAG) {
        return;
      }
      const correlacao = correlacionarCaso(caso);
      const criterios = inferirCriteriosAutomaticos(caso);
      const avaliacaoLGPD = avaliarIncidenteLGPD({
        envolveDadosPessoais: caso.lgpd_relevante === true,
        afetaInteressesDireitos: caso.lgpd_relevante === true,
        ...criterios,
        porteAgente: 'geral',
      });
      modalDAG.abrir({ item: caso, correlacao, avaliacaoLGPD }, btnDag);
    });
    actions.appendChild(btnDag);

    article.appendChild(actions);
    return article;
  }

  function renderizarListaEMapa() {
    renderizarMapa();
    renderizarFiltrosAtivos();

    const filtrados = filtrarCasos(casos, {
      busca,
      criticidade,
      framework,
      pais,
    });

    counterEl.textContent = `Exibindo ${filtrados.length} de ${casos.length} casos`;
    gridEl.replaceChildren();

    if (filtrados.length === 0) {
      const empty = document.createElement('article');
      empty.className = 'card acervo-empty';
      const p = document.createElement('p');
      p.className = 'card-body';
      p.textContent = 'Nenhum caso encontrado com os filtros atuais. Ajuste ou limpe os filtros.';
      empty.appendChild(p);
      gridEl.appendChild(empty);
      return;
    }

    for (const caso of filtrados) {
      gridEl.appendChild(renderizarCardCaso(caso));
    }
  }

  inputBusca.addEventListener('input', () => {
    busca = inputBusca.value;
    renderizarListaEMapa();
  });

  selectCrit.addEventListener('change', () => {
    criticidade = selectCrit.value;
    renderizarListaEMapa();
  });

  selectFw.addEventListener('change', () => {
    framework = selectFw.value;
    renderizarListaEMapa();
  });

  renderizarListaEMapa();

  return {
    renderizar: renderizarListaEMapa,
    filtrarPorPais(iso2) {
      pais = String(iso2 || '').trim().toUpperCase();
      renderizarListaEMapa();
    },
  };
}
