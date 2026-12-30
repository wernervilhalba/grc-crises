/**
 * Funções puras de filtragem e agregação geográfica para o Acervo CTI & GRC.
 * Compatível com navegador e Node.js (zero dependências de DOM).
 */

function normalizarTexto(valor) {
  return String(valor ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim();
}

function normalizarLista(lista) {
  return Array.isArray(lista)
    ? lista.map((item) => String(item ?? '').trim()).filter(Boolean)
    : [];
}

function correspondeBusca(caso, termoNormalizado) {
  if (!termoNormalizado) {
    return true;
  }

  const camposTexto = [
    caso.id,
    caso.titulo,
    caso.resumo,
    caso.fonte,
    caso.vetor,
    caso.regiao,
    caso.pais_iso,
    caso.severidade,
    caso.criticidade,
    caso.grupo_ransomware,
    ...normalizarLista(caso.cves),
    ...normalizarLista(caso.mitre),
    ...normalizarLista(caso.nist),
    ...normalizarLista(caso.cobit),
  ];

  const termos = termoNormalizado.split(/\s+/).filter(Boolean);
  const textoCombinado = normalizarTexto(camposTexto.join(' '));

  return termos.every((termo) => textoCombinado.includes(termo));
}

function correspondeFramework(caso, frameworkFiltro) {
  const bruto = String(frameworkFiltro ?? '').trim();
  if (!bruto || normalizarTexto(bruto) === 'todos' || normalizarTexto(bruto) === 'todas') {
    return true;
  }

  const norm = normalizarTexto(bruto);
  const mitre = normalizarLista(caso.mitre).map((c) => c.toUpperCase());
  const nist = normalizarLista(caso.nist).map((c) => c.toUpperCase());
  const cobit = normalizarLista(caso.cobit).map((c) => c.toUpperCase());

  if (norm === 'mitre') {
    return mitre.length > 0;
  }
  if (norm === 'nist') {
    return nist.length > 0;
  }
  if (norm === 'cobit') {
    return cobit.length > 0;
  }
  if (norm === 'lgpd') {
    return caso.lgpd_relevante === true;
  }

  const codigo = bruto.toUpperCase();
  if (codigo === 'ART46' || codigo === 'ART48' || codigo.startsWith('RES15_')) {
    return caso.lgpd_relevante === true;
  }

  return mitre.includes(codigo) || nist.includes(codigo) || cobit.includes(codigo);
}

/**
 * Filtra a lista de casos por busca textual livre, criticidade, pilar/código de framework,
 * código ISO2 de país e/ou região.
 */
export function filtrarCasos(casos = [], filtros = {}) {
  if (!Array.isArray(casos)) {
    return [];
  }

  const termoBusca = normalizarTexto(filtros.busca);
  const critFiltro = normalizarTexto(filtros.criticidade);
  const paisFiltro = String(filtros.pais ?? '').trim().toUpperCase();
  const regiaoFiltro = normalizarTexto(filtros.regiao);
  const frameworkFiltro = filtros.framework ?? filtros.pilar ?? '';

  return casos.filter((caso) => {
    if (!caso || typeof caso !== 'object') {
      return false;
    }

    if (critFiltro && critFiltro !== 'todas' && critFiltro !== 'todos') {
      if (normalizarTexto(caso.criticidade) !== critFiltro) {
        return false;
      }
    }

    if (paisFiltro) {
      const isoCaso = String(caso.pais_iso ?? '').trim().toUpperCase();
      if (isoCaso !== paisFiltro) {
        return false;
      }
    }

    if (regiaoFiltro && regiaoFiltro !== 'todas' && regiaoFiltro !== 'todos') {
      if (normalizarTexto(caso.regiao) !== regiaoFiltro) {
        return false;
      }
    }

    if (!correspondeFramework(caso, frameworkFiltro)) {
      return false;
    }

    if (!correspondeBusca(caso, termoBusca)) {
      return false;
    }

    return true;
  });
}

/**
 * Agrega a contagem total e por criticidade de casos para cada código ISO2 de país.
 * Retorna objeto indexado por código ISO2 em maiúsculas (ex.: { BR: { iso2, total, ... } }).
 */
export function agregarCasosPorPais(casos = []) {
  const agregado = {};
  if (!Array.isArray(casos)) {
    return agregado;
  }

  for (const caso of casos) {
    if (!caso || typeof caso !== 'object') {
      continue;
    }
    const iso2 = String(caso.pais_iso ?? '').trim().toUpperCase();
    if (!iso2) {
      continue;
    }

    if (!agregado[iso2]) {
      agregado[iso2] = {
        iso2,
        total: 0,
        critica: 0,
        alta: 0,
        media: 0,
        baixa: 0,
        lgpdRelevante: 0,
      };
    }

    const entry = agregado[iso2];
    entry.total += 1;

    const crit = normalizarTexto(caso.criticidade);
    if (crit === 'critica' || crit === 'alta' || crit === 'media' || crit === 'baixa') {
      entry[crit] += 1;
    }

    if (caso.lgpd_relevante === true) {
      entry.lgpdRelevante += 1;
    }
  }

  return agregado;
}

/**
 * Retorna os códigos únicos de MITRE, NIST e COBIT ordenados para uso nos filtros.
 */
export function listarCodigosFrameworks(casos = []) {
  const mitre = new Set();
  const nist = new Set();
  const cobit = new Set();

  for (const caso of Array.isArray(casos) ? casos : []) {
    for (const c of normalizarLista(caso?.mitre)) mitre.add(c);
    for (const c of normalizarLista(caso?.nist)) nist.add(c);
    for (const c of normalizarLista(caso?.cobit)) cobit.add(c);
  }

  return {
    mitre: [...mitre].sort(),
    nist: [...nist].sort(),
    cobit: [...cobit].sort(),
  };
}
