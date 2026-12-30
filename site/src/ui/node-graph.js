/**
 * Prévia SVG e Modal interativo "Explodir Nós — Grafo de Correlação (DAG)".
 * Constrói todo DOM e SVG exclusivamente via document.createElement / document.createElementNS
 * e textContent. Zero HTML dinâmico inseguro e zero estilos inline.
 */

import { buscarGlossario } from '../domain/correlation.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

const PILAR_ROTULOS = Object.freeze({
  incidente: 'Incidente',
  mitre: 'MITRE ATT&CK',
  nist: 'NIST CSF 2.0',
  cobit: 'COBIT 2019',
  lgpd: 'LGPD / ANPD',
});

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [chave, valor] of Object.entries(attrs)) {
    if (valor !== undefined && valor !== null) {
      el.setAttribute(chave, String(valor));
    }
  }
  return el;
}

function truncarTexto(texto, max = 18) {
  const limpo = String(texto ?? '').trim();
  if (limpo.length <= max) {
    return limpo;
  }
  return `${limpo.slice(0, max - 1)}…`;
}

function criarMarkerSeta(id, classe = 'dag-arrow-head') {
  const marker = svgEl('marker', {
    id,
    viewBox: '0 0 10 10',
    refX: '9',
    refY: '5',
    markerWidth: '6',
    markerHeight: '6',
    orient: 'auto-start-reverse',
  });
  marker.appendChild(svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', class: classe }));
  return marker;
}

function criarLinhasPreview(lista, maxItens = 2) {
  const codigos = (Array.isArray(lista) ? lista : []).map((i) => String(i.codigo ?? '')).filter(Boolean);
  if (codigos.length === 0) {
    return ['—'];
  }
  if (codigos.length <= maxItens) {
    return codigos;
  }
  return [...codigos.slice(0, maxItens), `+${codigos.length - maxItens}`];
}

/**
 * Renderiza a prévia compacta horizontal do DAG na coluna direita.
 * Incidente -> MITRE -> NIST -> COBIT -> LGPD
 */
export function renderizarPreviewDAG(container, { item, correlacao, avaliacaoLGPD, onExpand } = {}) {
  if (!container) {
    return;
  }
  container.replaceChildren();

  const svg = svgEl('svg', {
    class: 'dag-preview-svg',
    viewBox: '0 0 540 132',
    role: 'button',
    tabindex: '0',
    'aria-label': 'Prévia do Grafo de Correlação DAG. Pressione Enter para expandir em tela cheia.',
  });

  const defs = svgEl('defs');
  defs.appendChild(criarMarkerSeta('dag-preview-arrow'));
  svg.appendChild(defs);

  const ramo = avaliacaoLGPD?.ramo === '5B' ? '5B' : '5A';
  const etapas = [
    {
      x: 8,
      y: 34,
      w: 84,
      h: 64,
      classe: 'dag-preview-node--incidente',
      titulo: 'Incidente',
      linhas: [truncarTexto(item?.severidade || 'Ativo', 12)],
    },
    {
      x: 112,
      y: 18,
      w: 88,
      h: 96,
      classe: 'dag-preview-node--mitre',
      titulo: 'MITRE:',
      linhas: criarLinhasPreview(correlacao?.pilares?.mitre, 2),
    },
    {
      x: 220,
      y: 18,
      w: 88,
      h: 96,
      classe: 'dag-preview-node--nist',
      titulo: 'NIST:',
      linhas: criarLinhasPreview(correlacao?.pilares?.nist, 2),
    },
    {
      x: 328,
      y: 18,
      w: 88,
      h: 96,
      classe: 'dag-preview-node--cobit',
      titulo: 'COBIT:',
      linhas: criarLinhasPreview(correlacao?.pilares?.cobit, 2),
    },
    {
      x: 436,
      y: 26,
      w: 96,
      h: 80,
      classe: 'dag-preview-node--lgpd',
      titulo: 'LGPD:',
      linhas: ['Res. 15/2024', `Ramo ${ramo}`],
    },
  ];

  // Arestas horizontais
  for (let i = 0; i < etapas.length - 1; i += 1) {
    const origem = etapas[i];
    const destino = etapas[i + 1];
    const x1 = origem.x + origem.w + 2;
    const x2 = destino.x - 2;
    const yMid = 66;
    svg.appendChild(
      svgEl('line', {
        x1,
        y1: yMid,
        x2,
        y2: yMid,
        class: 'dag-edge',
        'marker-end': 'url(#dag-preview-arrow)',
      })
    );
  }

  // Caixas e rótulos
  for (const no of etapas) {
    const g = svgEl('g', { class: `dag-preview-node ${no.classe}` });
    g.appendChild(
      svgEl('rect', {
        x: no.x,
        y: no.y,
        width: no.w,
        height: no.h,
        rx: '8',
        ry: '8',
        class: 'dag-node-rect',
      })
    );

    const cx = no.x + no.w / 2;
    const totalLinhas = 1 + no.linhas.length;
    const startY = no.y + no.h / 2 - ((totalLinhas - 1) * 16) / 2 + 4;

    const tituloEl = svgEl('text', {
      x: cx,
      y: startY,
      'text-anchor': 'middle',
      'font-size': '12',
      'font-weight': '700',
      class: 'dag-node-text dag-node-title',
    });
    tituloEl.textContent = no.titulo;
    g.appendChild(tituloEl);

    no.linhas.forEach((linha, idx) => {
      const t = svgEl('text', {
        x: cx,
        y: startY + (idx + 1) * 16,
        'text-anchor': 'middle',
        'font-size': '12',
        class: 'dag-node-text dag-node-code',
      });
      t.textContent = linha;
      g.appendChild(t);
    });

    svg.appendChild(g);
  }

  if (typeof onExpand === 'function') {
    svg.addEventListener('click', () => onExpand(svg));
    svg.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        onExpand(svg);
      }
    });
  }

  container.appendChild(svg);
}

/**
 * Monta e gerencia o modal acessível "Explodir Nós — Grafo de Correlação (DAG)".
 */
export function criarModalDAG() {
  let aberto = false;
  let triggerOrigem = null;
  let contextoAtual = null;
  let zoom = 1;
  let baseViewBox = { w: 980, h: 460 };
  let svgRef = null;
  let selectedNodeId = null;
  const nodeElements = new Map();

  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.hidden = true;

  const dialog = document.createElement('div');
  dialog.className = 'dag-modal';
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', 'dag-modal-title');

  // Cabeçalho do modal
  const header = document.createElement('div');
  header.className = 'dag-modal-header';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'dag-modal-title-wrap';

  const titleEl = document.createElement('h2');
  titleEl.id = 'dag-modal-title';
  titleEl.className = 'dag-modal-title';
  titleEl.textContent = 'Explodir Nós — Grafo de Correlação (DAG)';

  const subtitleEl = document.createElement('p');
  subtitleEl.className = 'dag-modal-subtitle';

  titleWrap.appendChild(titleEl);
  titleWrap.appendChild(subtitleEl);

  const controls = document.createElement('div');
  controls.className = 'dag-zoom-controls';

  const btnZoomOut = document.createElement('button');
  btnZoomOut.type = 'button';
  btnZoomOut.className = 'btn btn-secondary btn-icon';
  btnZoomOut.setAttribute('aria-label', 'Reduzir zoom');
  btnZoomOut.textContent = '−';

  const zoomLabel = document.createElement('span');
  zoomLabel.className = 'dag-zoom-label';
  zoomLabel.setAttribute('aria-live', 'polite');
  zoomLabel.textContent = '100%';

  const btnZoomIn = document.createElement('button');
  btnZoomIn.type = 'button';
  btnZoomIn.className = 'btn btn-secondary btn-icon';
  btnZoomIn.setAttribute('aria-label', 'Aumentar zoom');
  btnZoomIn.textContent = '+';

  const btnZoomReset = document.createElement('button');
  btnZoomReset.type = 'button';
  btnZoomReset.className = 'btn btn-secondary btn-sm';
  btnZoomReset.textContent = 'Resetar';

  const btnClose = document.createElement('button');
  btnClose.type = 'button';
  btnClose.className = 'btn btn-secondary btn-icon dag-close-btn';
  btnClose.setAttribute('aria-label', 'Fechar modal');
  btnClose.textContent = '×';

  controls.appendChild(btnZoomOut);
  controls.appendChild(zoomLabel);
  controls.appendChild(btnZoomIn);
  controls.appendChild(btnZoomReset);
  controls.appendChild(btnClose);

  header.appendChild(titleWrap);
  header.appendChild(controls);

  // Corpo do modal: canvas SVG + inspetor lateral
  const body = document.createElement('div');
  body.className = 'dag-modal-body';

  const canvasWrap = document.createElement('div');
  canvasWrap.className = 'dag-canvas-wrap';

  const inspector = document.createElement('aside');
  inspector.className = 'dag-inspector';
  inspector.setAttribute('aria-live', 'polite');
  inspector.setAttribute('aria-label', 'Detalhes do nó selecionado');

  body.appendChild(canvasWrap);
  body.appendChild(inspector);

  dialog.appendChild(header);
  dialog.appendChild(body);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);

  function aplicarZoom() {
    zoomLabel.textContent = `${Math.round(zoom * 100)}%`;
    if (!svgRef) {
      return;
    }
    const viewW = baseViewBox.w / zoom;
    const viewH = baseViewBox.h / zoom;
    const viewX = (baseViewBox.w - viewW) / 2;
    const viewY = (baseViewBox.h - viewH) / 2;
    svgRef.setAttribute('viewBox', `${viewX.toFixed(1)} ${viewY.toFixed(1)} ${viewW.toFixed(1)} ${viewH.toFixed(1)}`);
  }

  function renderizarInspetor(no) {
    inspector.replaceChildren();
    if (!no || !contextoAtual) {
      const p = document.createElement('p');
      p.className = 'dag-inspector-empty';
      p.textContent = 'Selecione qualquer nó no grafo para consultar a definição do glossário e a ação recomendada.';
      inspector.appendChild(p);
      return;
    }

    const badge = document.createElement('span');
    if (no.pilar === 'incidente') {
      badge.className = `badge-criticidade badge-criticidade--${contextoAtual.item?.criticidade || 'alta'}`;
      badge.textContent = contextoAtual.item?.severidade || 'Incidente';
    } else {
      badge.className = `badge-framework badge-framework--${no.pilar}`;
      badge.textContent = PILAR_ROTULOS[no.pilar] || no.pilar;
    }
    inspector.appendChild(badge);

    const codeTitle = document.createElement('h3');
    codeTitle.className = 'dag-inspector-title';
    codeTitle.textContent = no.pilar === 'incidente' ? no.nome : `${no.codigo} — ${no.nome}`;
    inspector.appendChild(codeTitle);

    const desc = document.createElement('p');
    desc.className = 'dag-inspector-desc';
    desc.textContent = no.descricao;
    inspector.appendChild(desc);

    const acao = contextoAtual.correlacao?.acaoRecomendada;
    if (acao) {
      const box = document.createElement('div');
      box.className = 'dag-inspector-action';

      const h4 = document.createElement('h4');
      h4.className = 'dag-inspector-action-title';
      h4.textContent = 'Ação recomendada neste vetor';
      box.appendChild(h4);

      const p1 = document.createElement('p');
      const strong1 = document.createElement('strong');
      strong1.textContent = 'Ação imediata: ';
      p1.appendChild(strong1);
      p1.appendChild(document.createTextNode(acao.acaoImediata));
      box.appendChild(p1);

      const p2 = document.createElement('p');
      const strong2 = document.createElement('strong');
      strong2.textContent = 'Governança: ';
      p2.appendChild(strong2);
      p2.appendChild(document.createTextNode(acao.governanca));
      box.appendChild(p2);

      const p3 = document.createElement('p');
      const strong3 = document.createElement('strong');
      strong3.textContent = 'LGPD / ANPD: ';
      p3.appendChild(strong3);
      p3.appendChild(document.createTextNode(acao.lgpd));
      box.appendChild(p3);

      inspector.appendChild(box);
    }
  }

  function selecionarNo(no) {
    selectedNodeId = no.id;
    for (const [id, el] of nodeElements.entries()) {
      el.classList.toggle('is-selected', id === selectedNodeId);
      el.setAttribute('aria-pressed', id === selectedNodeId ? 'true' : 'false');
    }
    renderizarInspetor(no);
  }

  function construirGrafoModal(contexto) {
    canvasWrap.replaceChildren();
    nodeElements.clear();

    const { item, correlacao, avaliacaoLGPD } = contexto;
    const ramo = avaliacaoLGPD?.ramo === '5B' ? '5B' : '5A';

    const colunas = [
      [
        {
          id: `incidente:${item?.id || 'ativo'}`,
          pilar: 'incidente',
          codigo: item?.severidade || 'Ativo',
          nome: item?.titulo || 'Incidente em Análise',
          descricao: item?.resumo || `Vetor principal: ${correlacao?.vetor || 'vuln'}. Origem: ${item?.fonte || 'Base auditada'}.`,
          subtitulo: `Vetor: ${correlacao?.vetor || 'vuln'}`,
        },
      ],
      (correlacao?.pilares?.mitre || []).map((entry) => {
        const gloss = buscarGlossario(entry.codigo);
        return {
          id: `mitre:${entry.codigo}`,
          pilar: 'mitre',
          codigo: entry.codigo,
          nome: gloss?.nome || entry.nome || entry.codigo,
          descricao: gloss?.descricao || entry.descricao || 'Técnica MITRE ATT&CK mapeada.',
          subtitulo: truncarTexto(gloss?.nome || entry.nome || '', 20),
        };
      }),
      (correlacao?.pilares?.nist || []).map((entry) => {
        const gloss = buscarGlossario(entry.codigo);
        return {
          id: `nist:${entry.codigo}`,
          pilar: 'nist',
          codigo: entry.codigo,
          nome: gloss?.nome || entry.nome || entry.codigo,
          descricao: gloss?.descricao || entry.descricao || 'Categoria NIST CSF 2.0 mapeada.',
          subtitulo: truncarTexto(gloss?.nome || entry.nome || '', 20),
        };
      }),
      (correlacao?.pilares?.cobit || []).map((entry) => {
        const gloss = buscarGlossario(entry.codigo);
        return {
          id: `cobit:${entry.codigo}`,
          pilar: 'cobit',
          codigo: entry.codigo,
          nome: gloss?.nome || entry.nome || entry.codigo,
          descricao: gloss?.descricao || entry.descricao || 'Objetivo COBIT 2019 mapeado.',
          subtitulo: truncarTexto(gloss?.nome || entry.nome || '', 20),
        };
      }),
      (correlacao?.pilares?.lgpd || []).map((entry) => {
        const gloss = buscarGlossario(entry.codigo);
        return {
          id: `lgpd:${entry.codigo}`,
          pilar: 'lgpd',
          codigo: entry.codigo,
          nome: gloss?.nome || entry.nome || entry.codigo,
          descricao: gloss?.descricao || entry.descricao || 'Referência LGPD / ANPD.',
          subtitulo: `Ramo ${ramo} • Res. 15/24`,
        };
      }),
    ];

    const maxNosColuna = Math.max(1, ...colunas.map((col) => col.length));
    const nodeW = 152;
    const nodeH = 56;
    const gapY = 18;
    const topHeader = 54;
    const bottomPad = 28;
    const height = Math.max(380, topHeader + maxNosColuna * nodeH + (maxNosColuna - 1) * gapY + bottomPad);
    const width = 980;
    const colXs = [24, 218, 412, 606, 800];
    const colLabels = ['INCIDENTE', 'MITRE ATT&CK', 'NIST CSF 2.0', 'COBIT 2019', `LGPD (Ramo ${ramo})`];

    baseViewBox = { w: width, h: height };

    const svg = svgEl('svg', {
      class: 'dag-modal-svg',
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': 'Grafo direcionado acíclico correlacionando incidente, MITRE, NIST, COBIT e LGPD',
    });

    const defs = svgEl('defs');
    defs.appendChild(criarMarkerSeta('dag-modal-arrow'));
    svg.appendChild(defs);

    // Títulos das colunas
    colLabels.forEach((label, colIdx) => {
      const text = svgEl('text', {
        x: colXs[colIdx] + nodeW / 2,
        y: 28,
        'text-anchor': 'middle',
        'font-size': '12',
        'font-weight': '700',
        class: 'dag-col-label',
      });
      text.textContent = label;
      svg.appendChild(text);
    });

    // Calcula posições (x, y) de cada nó
    const areaUtil = height - topHeader - bottomPad;
    const posicionados = colunas.map((col, colIdx) => {
      const totalH = col.length * nodeH + Math.max(0, col.length - 1) * gapY;
      const startY = topHeader + (areaUtil - totalH) / 2;
      return col.map((no, rowIdx) => ({
        ...no,
        x: colXs[colIdx],
        y: startY + rowIdx * (nodeH + gapY),
        w: nodeW,
        h: nodeH,
      }));
    });

    // Arestas curvas entre colunas adjacentes
    const edgeLayer = svgEl('g', { class: 'dag-edges-layer' });
    for (let c = 0; c < posicionados.length - 1; c += 1) {
      const origens = posicionados[c];
      const destinos = posicionados[c + 1];
      for (const o of origens) {
        for (const d of destinos) {
          const x1 = o.x + o.w;
          const y1 = o.y + o.h / 2;
          const x2 = d.x - 2;
          const y2 = d.y + d.h / 2;
          const cx = (x1 + x2) / 2;
          edgeLayer.appendChild(
            svgEl('path', {
              d: `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`,
              class: 'dag-edge-curve',
              'marker-end': 'url(#dag-modal-arrow)',
            })
          );
        }
      }
    }
    svg.appendChild(edgeLayer);

    // Nós clicáveis
    const nodeLayer = svgEl('g', { class: 'dag-nodes-layer' });
    for (const col of posicionados) {
      for (const no of col) {
        const g = svgEl('g', {
          class: `dag-node dag-node--${no.pilar}`,
          tabindex: '0',
          role: 'button',
          'aria-label': `${PILAR_ROTULOS[no.pilar] || no.pilar}: ${no.codigo} — ${no.nome}`,
          'aria-pressed': 'false',
        });

        g.appendChild(
          svgEl('rect', {
            x: no.x,
            y: no.y,
            width: no.w,
            height: no.h,
            rx: '8',
            ry: '8',
            class: 'dag-node-rect',
          })
        );

        const titulo = svgEl('text', {
          x: no.x + no.w / 2,
          y: no.y + 24,
          'text-anchor': 'middle',
          'font-size': '13',
          'font-weight': '700',
          class: 'dag-node-text dag-node-code',
        });
        titulo.textContent = no.pilar === 'incidente' ? 'Incidente' : truncarTexto(no.codigo, 17);
        g.appendChild(titulo);

        const sub = svgEl('text', {
          x: no.x + no.w / 2,
          y: no.y + 42,
          'text-anchor': 'middle',
          'font-size': '12',
          class: 'dag-node-text dag-node-sub',
        });
        sub.textContent = no.pilar === 'incidente' ? truncarTexto(no.codigo, 18) : truncarTexto(no.subtitulo, 19);
        g.appendChild(sub);

        g.addEventListener('click', () => selecionarNo(no));
        g.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            selecionarNo(no);
          }
        });

        nodeElements.set(no.id, g);
        nodeLayer.appendChild(g);
      }
    }
    svg.appendChild(nodeLayer);

    svgRef = svg;
    canvasWrap.appendChild(svg);
    aplicarZoom();

    const inicial = posicionados[1]?.[0] || posicionados[0]?.[0] || null;
    if (inicial) {
      selecionarNo(inicial);
    } else {
      renderizarInspetor(null);
    }
  }

  function getFocusableElements() {
    return Array.from(
      dialog.querySelectorAll('button:not([disabled]), [tabindex="0"], a[href]')
    ).filter((el) => !el.hidden);
  }

  function onKeyDownGlobal(event) {
    if (!aberto) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      fechar();
      return;
    }
    if (event.key === 'Tab') {
      const focusables = getFocusableElements();
      if (focusables.length === 0) {
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }

  function abrir(contexto, triggerElement = null) {
    contextoAtual = contexto;
    triggerOrigem = triggerElement || document.activeElement;
    zoom = 1;
    aberto = true;

    subtitleEl.textContent = contexto?.item?.titulo || 'Correlação multidisciplinar CTI & GRC';
    construirGrafoModal(contexto);

    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    document.addEventListener('keydown', onKeyDownGlobal);
    btnClose.focus();
  }

  function fechar() {
    if (!aberto) {
      return;
    }
    aberto = false;
    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    document.removeEventListener('keydown', onKeyDownGlobal);
    if (triggerOrigem && typeof triggerOrigem.focus === 'function') {
      triggerOrigem.focus();
    }
    triggerOrigem = null;
  }

  btnClose.addEventListener('click', fechar);
  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop) {
      fechar();
    }
  });

  btnZoomIn.addEventListener('click', () => {
    zoom = Math.min(1.8, Number((zoom + 0.2).toFixed(2)));
    aplicarZoom();
  });

  btnZoomOut.addEventListener('click', () => {
    zoom = Math.max(0.6, Number((zoom - 0.2).toFixed(2)));
    aplicarZoom();
  });

  btnZoomReset.addEventListener('click', () => {
    zoom = 1;
    aplicarZoom();
  });

  return {
    abrir,
    fechar,
    isOpen: () => aberto,
  };
}
