/**
 * Mapa Mundi SVG acessível baseado em site/data/mapa_paises.json.
 * Constrói 100% do SVG via document.createElementNS e DOM via document.createElement / textContent.
 * Zero HTML dinâmico inseguro e zero estilos inline.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) {
      el.setAttribute(k, String(v));
    }
  }
  return el;
}

function classeIntensidade(total) {
  if (total >= 6) {
    return 'is-level-high';
  }
  if (total >= 3) {
    return 'is-level-med';
  }
  if (total >= 1) {
    return 'is-level-low';
  }
  return 'is-empty';
}

export function renderizarMapaMundi(
  container,
  { mapaDados, contagemPorPais = {}, paisSelecionado = '', onSelectPais } = {}
) {
  if (!container) {
    return;
  }
  container.replaceChildren();

  const card = document.createElement('section');
  card.className = 'card world-map-card';
  card.setAttribute('aria-label', 'Mapa mundi de incidentes registrados');

  const header = document.createElement('div');
  header.className = 'world-map-header';

  const titleWrap = document.createElement('div');
  const title = document.createElement('h3');
  title.className = 'card-title';
  title.textContent = 'Mapa de Incidentes por País';
  titleWrap.appendChild(title);

  const paisesComCasos = Object.keys(contagemPorPais).length;
  const sub = document.createElement('p');
  sub.className = 'world-map-subtitle';
  sub.textContent = `${paisesComCasos} país(es) com incidentes registrados na base auditada. Clique em um país destacado para filtrar.`;
  titleWrap.appendChild(sub);
  header.appendChild(titleWrap);

  if (paisSelecionado) {
    const clearBtn = document.createElement('button');
    clearBtn.type = 'button';
    clearBtn.className = 'btn btn-secondary btn-sm';
    clearBtn.textContent = 'Limpar filtro de país';
    clearBtn.addEventListener('click', () => {
      if (typeof onSelectPais === 'function') {
        onSelectPais('');
      }
    });
    header.appendChild(clearBtn);
  }

  card.appendChild(header);

  const tooltip = document.createElement('div');
  tooltip.className = 'world-map-tooltip';
  tooltip.setAttribute('aria-live', 'polite');

  function atualizarTooltip(paisInfo) {
    if (!paisInfo) {
      if (paisSelecionado && contagemPorPais[paisSelecionado]) {
        const entry = contagemPorPais[paisSelecionado];
        const nomeSel =
          mapaDados?.paises?.find((p) => String(p.iso2).toUpperCase() === paisSelecionado)?.nome ||
          paisSelecionado;
        tooltip.textContent = `Filtro ativo: ${nomeSel} (${paisSelecionado}) — ${entry.total} caso(s) (${entry.critica} crítica, ${entry.alta} alta, ${entry.media} média).`;
      } else {
        tooltip.textContent = 'Passe o mouse ou navegue via teclado sobre um país destacado para ver detalhes.';
      }
      return;
    }

    const total = paisInfo.stats?.total || 0;
    if (total === 0) {
      tooltip.textContent = `${paisInfo.nome} (${paisInfo.iso2}) — Nenhum incidente registrado.`;
      return;
    }
    tooltip.textContent = `${paisInfo.nome} (${paisInfo.iso2}) — ${total} caso(s) • Crítica: ${paisInfo.stats.critica} | Alta: ${paisInfo.stats.alta} | Média: ${paisInfo.stats.media} | LGPD relevante: ${paisInfo.stats.lgpdRelevante}`;
  }

  atualizarTooltip(null);

  if (!mapaDados || !Array.isArray(mapaDados.paises) || mapaDados.paises.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'card-body';
    empty.textContent = 'Base cartográfica (mapa_paises.json) indisponível.';
    card.appendChild(empty);
    container.appendChild(card);
    return;
  }

  const svgWrap = document.createElement('div');
  svgWrap.className = 'world-map-svg-wrap';

  const svg = svgEl('svg', {
    class: 'world-map-svg',
    viewBox: mapaDados.viewBox || '0 0 2000 857',
    role: 'group',
    'aria-label': 'Mapa mundi interativo por país',
  });

  const paisesLayer = svgEl('g', { class: 'world-map-layer' });

  for (const pais of mapaDados.paises) {
    const iso2 = String(pais.iso2 || '').trim().toUpperCase();
    const d = String(pais.d || '').trim();
    if (!iso2 || !d) {
      continue;
    }

    const stats = contagemPorPais[iso2] || null;
    const total = stats ? stats.total : 0;
    const isSelected = paisSelecionado && paisSelecionado.toUpperCase() === iso2;
    const classes = ['world-map-country', classeIntensidade(total)];
    if (isSelected) {
      classes.push('is-selected');
    }

    const attrs = {
      d,
      class: classes.join(' '),
      'data-iso2': iso2,
    };

    if (total > 0) {
      attrs.tabindex = '0';
      attrs.role = 'button';
      attrs['aria-pressed'] = isSelected ? 'true' : 'false';
      attrs['aria-label'] = `${pais.nome} (${iso2}): ${total} caso(s). Pressione Enter para filtrar.`;
    } else {
      attrs['aria-hidden'] = 'true';
    }

    const path = svgEl('path', attrs);

    const titleSvg = svgEl('title');
    titleSvg.textContent = total > 0
      ? `${pais.nome} (${iso2}) — ${total} incidente(s)`
      : `${pais.nome} (${iso2})`;
    path.appendChild(titleSvg);

    const info = { iso2, nome: pais.nome || iso2, stats };

    path.addEventListener('mouseenter', () => atualizarTooltip(info));
    path.addEventListener('mouseleave', () => atualizarTooltip(null));

    if (total > 0) {
      path.addEventListener('focus', () => atualizarTooltip(info));
      path.addEventListener('blur', () => atualizarTooltip(null));

      const acionar = () => {
        if (typeof onSelectPais === 'function') {
          onSelectPais(isSelected ? '' : iso2);
        }
      };

      path.addEventListener('click', acionar);
      path.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          acionar();
        }
      });
    }

    paisesLayer.appendChild(path);
  }

  svg.appendChild(paisesLayer);
  svgWrap.appendChild(svg);
  card.appendChild(svgWrap);

  const footer = document.createElement('div');
  footer.className = 'world-map-footer';
  footer.appendChild(tooltip);

  const legend = document.createElement('div');
  legend.className = 'world-map-legend';
  const itensLegenda = [
    { classe: 'is-empty', rotulo: '0' },
    { classe: 'is-level-low', rotulo: '1–2' },
    { classe: 'is-level-med', rotulo: '3–5' },
    { classe: 'is-level-high', rotulo: '6+' },
  ];
  for (const item of itensLegenda) {
    const span = document.createElement('span');
    span.className = 'world-map-legend-item';
    const swatch = document.createElement('span');
    swatch.className = `world-map-swatch ${item.classe}`;
    swatch.setAttribute('aria-hidden', 'true');
    span.appendChild(swatch);
    span.appendChild(document.createTextNode(item.rotulo));
    legend.appendChild(span);
  }
  footer.appendChild(legend);

  card.appendChild(footer);
  container.appendChild(card);
}
