/**
 * Motor puro compartilhado para validação Zero Trust, assinatura SHA-256 de idempotência
 * e geração de payloads estruturados para Jira Cloud (REST API v3 / ADF v1) e Miro (REST API v2).
 *
 * Reutilizável tanto no navegador (modo Dry-Run) quanto na Cloudflare Pages Function (/api/export-ata).
 * Zero dependências externas; utiliza apenas APIs nativas (Web Crypto, URL, TextEncoder).
 */

import { avaliarIncidenteLGPD } from './lgpd-engine.js';
import { buscarGlossario, correlacionarCaso, ACOES_POR_VETOR } from './correlation.js';
import { construirModeloAta } from './ata-builder.js';
import { canonicalizarJson, sha256Hex } from '../core/crypto.js';

export const PREFIXO_SIMULACAO = '[SIMULAÇÃO GRC]';
export const ETAPA_MINIMA_EXPORTACAO = 5;
export const DESTINOS_VALIDOS = Object.freeze(['jira', 'miro']);
export const PORTES_VALIDOS = Object.freeze(['geral', 'epp']);
export const SEVERIDADES_VALIDAS = Object.freeze(['Crítica', 'Alta', 'Média', 'Baixa']);
export const CRITICIDADES_VALIDAS = Object.freeze(['critica', 'alta', 'media', 'baixa']);

const SAFE_CASE_ID_RE = /^[a-z0-9_-]{1,80}$/i;
const JIRA_PROJECT_KEY_RE = /^[A-Z0-9_]{2,20}$/;
const MIRO_BOARD_ID_RE = /^[a-zA-Z0-9_=+-]{6,64}$/;
const ASSINATURA_ATA_RE = /^ata-[a-f0-9]{12}$/;
const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/;

const SEVERIDADE_PARA_CRITICIDADE = Object.freeze({
  Crítica: 'critica',
  Alta: 'alta',
  Média: 'media',
  Baixa: 'baixa',
});

const CRITICIDADE_PARA_PRIORIDADE_JIRA = Object.freeze({
  critica: 'Highest',
  alta: 'High',
  media: 'Medium',
  baixa: 'Low',
});

const CORES_MIRO_PILARES = Object.freeze({
  incidente: Object.freeze({
    fillColor: '#fef2f2',
    borderColor: '#fca5a5',
    color: '#991b1b',
  }),
  mitre: Object.freeze({
    fillColor: '#f1f5f9',
    borderColor: '#cbd5e1',
    color: '#334155',
  }),
  nist: Object.freeze({
    fillColor: '#eff6ff',
    borderColor: '#bfdbfe',
    color: '#1d4ed8',
  }),
  cobit: Object.freeze({
    fillColor: '#ecfdf5',
    borderColor: '#a7f3d0',
    color: '#047857',
  }),
  lgpd: Object.freeze({
    fillColor: '#f3f0ff',
    borderColor: '#d8cdfd',
    color: '#6d28d9',
  }),
  termometro5b: Object.freeze({
    fillColor: '#f3f0ff',
    borderColor: '#c4b5fd',
    color: '#5b21b6',
  }),
  termometro5a: Object.freeze({
    fillColor: '#ecfdf5',
    borderColor: '#86efac',
    color: '#15803d',
  }),
});

function limparTexto(valor, maxLen = 500) {
  const texto = String(valor ?? '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (texto.length <= maxLen) {
    return texto;
  }
  return `${texto.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
}

function escaparTextoMiro(valor) {
  return String(valor ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function hostPrivadoOuLocal(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    return true;
  }
  if (
    host === 'localhost'
    || host === '0.0.0.0'
    || host === '::1'
    || host.endsWith('.localhost')
    || host.endsWith('.local')
    || host.endsWith('.internal')
  ) {
    return true;
  }
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host)) {
    return true;
  }
  const match172 = host.match(/^172\.(\d{1,3})\./);
  if (match172) {
    const octeto = Number(match172[1]);
    if (octeto >= 16 && octeto <= 31) {
      return true;
    }
  }
  if (/^(fc|fd|fe80)/i.test(host)) {
    return true;
  }
  return false;
}

/**
 * Valida a URL base do Jira Cloud contra SSRF e protocolos inseguros.
 * Aceita apenas esquema HTTPS válido em host público, sem credenciais embutidas, query ou fragmento.
 */
export function validarJiraBaseUrl(url) {
  if (typeof url !== 'string') {
    return null;
  }
  const trimmed = url.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return null;
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      return null;
    }
    if (hostPrivadoOuLocal(parsed.hostname)) {
      return null;
    }
    const caminhoLimpo = parsed.pathname.replace(/\/+$/, '');
    return `${parsed.origin}${caminhoLimpo}`;
  } catch {
    return null;
  }
}

export function validarJiraProjectKey(projectKey) {
  return typeof projectKey === 'string' && JIRA_PROJECT_KEY_RE.test(projectKey.trim());
}

export function validarMiroBoardId(boardId) {
  return typeof boardId === 'string' && MIRO_BOARD_ID_RE.test(boardId.trim());
}

export function validarAssinaturaAta(assinatura) {
  return typeof assinatura === 'string' && ASSINATURA_ATA_RE.test(assinatura.trim());
}

/**
 * Sanitiza um rótulo (label) para o Jira Cloud: minúsculas, sem espaços e apenas [a-z0-9._-].
 */
export function sanitizarLabelJira(texto) {
  const bruto = String(texto ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-_.]+|[-_.]+$/g, '');
  if (!bruto) {
    return null;
  }
  return bruto.slice(0, 80);
}

/**
 * Normaliza uma data ISO para YYYY-MM-DD (UTC).
 */
export function normalizarDataDiaIso(dataIso) {
  if (typeof dataIso === 'string') {
    const match = dataIso.trim().match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (match) {
      const ano = Number(match[1]);
      const mes = Number(match[2]);
      const dia = Number(match[3]);
      const teste = new Date(Date.UTC(ano, mes - 1, dia));
      if (
        teste.getUTCFullYear() === ano
        && teste.getUTCMonth() === mes - 1
        && teste.getUTCDate() === dia
      ) {
        return `${match[1]}-${match[2]}-${match[3]}`;
      }
    }
  }
  return new Date().toISOString().slice(0, 10);
}

/**
 * Soma N dias úteis (pulando sábados e domingos) a partir de uma data ISO (YYYY-MM-DD) em UTC.
 */
export function somarDiasUteis(dataBaseIso, diasUteis) {
  const totalDias = Number(diasUteis);
  if (!Number.isInteger(totalDias) || totalDias < 0) {
    throw new Error('Quantidade de dias úteis inválida.');
  }
  const diaStr = normalizarDataDiaIso(dataBaseIso);
  const [ano, mes, dia] = diaStr.split('-').map(Number);
  const cursor = new Date(Date.UTC(ano, mes - 1, dia));

  let adicionados = 0;
  while (adicionados < totalDias) {
    cursor.setUTCDate(cursor.getUTCDate() + 1);
    const diaSemana = cursor.getUTCDay();
    if (diaSemana !== 0 && diaSemana !== 6) {
      adicionados += 1;
    }
  }

  const y = String(cursor.getUTCFullYear()).padStart(4, '0');
  const m = String(cursor.getUTCMonth() + 1).padStart(2, '0');
  const d = String(cursor.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function normalizarCriteriosLgpd(criterios = {}, porte = 'geral') {
  const src = criterios && typeof criterios === 'object' ? criterios : {};
  return {
    envolveDadosPessoais: src.envolveDadosPessoais !== false,
    afetaInteressesDireitos: src.afetaInteressesDireitos !== false,
    criptografiaEficaz: src.criptografiaEficaz === true,
    indisponibilidadeGrave: src.indisponibilidadeGrave === true,
    dadosSensiveisOuVulneraveis: src.dadosSensiveisOuVulneraveis === true,
    dadosFinanceirosOuSigilo: src.dadosFinanceirosOuSigilo === true,
    dadosAutenticacao: src.dadosAutenticacao === true,
    largaEscala: src.largaEscala === true,
    porteAgente: porte,
  };
}

function validarCodigosPilar(lista, pilarEsperado, erros) {
  if (lista === undefined || lista === null) {
    return [];
  }
  if (!Array.isArray(lista)) {
    erros.push(`Lista de códigos do pilar ${pilarEsperado.toUpperCase()} deve ser um array.`);
    return [];
  }
  const validos = [];
  const vistos = new Set();
  for (const bruto of lista) {
    const codigo = String(bruto ?? '').trim();
    if (!codigo) {
      continue;
    }
    const entrada = buscarGlossario(codigo);
    if (!entrada || entrada.pilar !== pilarEsperado) {
      erros.push(`Código ${pilarEsperado.toUpperCase()} não reconhecido no glossário: "${limparTexto(codigo, 40)}".`);
      continue;
    }
    if (!vistos.has(entrada.codigo)) {
      vistos.add(entrada.codigo);
      validos.push(entrada.codigo);
    }
  }
  return validos;
}

/**
 * Valida uma requisição de exportação de Ata Executiva (frontend Dry-Run e servidor Zero Trust).
 * Recalcula obrigatoriamente o enquadramento LGPD via lgpd-engine.js e valida códigos contra correlation.js.
 */
export function validarRequisicaoExportacao(entrada = {}) {
  const erros = [];

  if (!entrada || typeof entrada !== 'object') {
    return {
      valido: false,
      erros: ['Corpo da requisição de exportação inválido.'],
      dados: null,
    };
  }

  // 1) Trava de maturidade (Etapa 5 obrigatória)
  if (entrada.etapaAtual !== ETAPA_MINIMA_EXPORTACAO) {
    erros.push(
      'Trava de maturidade ativa: conclua a simulação até a Etapa 5 (Decisão ANPD) antes de exportar.'
    );
  }

  // 2) Porte do agente (allowlist estrita)
  const porte = typeof entrada.porte === 'string' ? entrada.porte.trim().toLowerCase() : '';
  if (!PORTES_VALIDOS.includes(porte)) {
    erros.push('Porte do agente inválido: valores permitidos são "geral" ou "epp".');
  }

  // 3) Destinos (allowlist estrita, mínimo 1)
  const destinosValidados = [];
  if (!Array.isArray(entrada.destinos) || entrada.destinos.length === 0) {
    erros.push('Selecione ao menos um destino de integração ("jira" e/ou "miro").');
  } else {
    const vistos = new Set();
    for (const rawDest of entrada.destinos) {
      const dest = typeof rawDest === 'string' ? rawDest.trim().toLowerCase() : '';
      if (!DESTINOS_VALIDOS.includes(dest)) {
        erros.push(`Destino de integração não suportado: "${limparTexto(rawDest, 30)}".`);
        continue;
      }
      if (!vistos.has(dest)) {
        vistos.add(dest);
        destinosValidados.push(dest);
      }
    }
    if (destinosValidados.length === 0) {
      erros.push('Nenhum destino válido informado ("jira" ou "miro").');
    }
  }

  // 4) Validação estrutural do caso
  const caso = entrada.caso;
  let casoSanitizado = null;
  if (!caso || typeof caso !== 'object') {
    erros.push('Objeto "caso" ausente ou inválido.');
  } else {
    const id = typeof caso.id === 'string' ? caso.id.trim() : '';
    if (!SAFE_CASE_ID_RE.test(id)) {
      erros.push('Identificador do caso ("caso.id") ausente ou malformado.');
    }

    const titulo = limparTexto(caso.titulo, 220);
    if (!titulo) {
      erros.push('Título do caso ("caso.titulo") é obrigatório.');
    }

    const severidade = typeof caso.severidade === 'string' ? caso.severidade.trim() : '';
    if (!SEVERIDADES_VALIDAS.includes(severidade)) {
      erros.push(
        `Severidade do caso inválida. Valores permitidos: ${SEVERIDADES_VALIDAS.join(', ')}.`
      );
    }

    const criticidadeInformada = typeof caso.criticidade === 'string'
      ? caso.criticidade.trim().toLowerCase()
      : '';
    const criticidade = CRITICIDADES_VALIDAS.includes(criticidadeInformada)
      ? criticidadeInformada
      : (SEVERIDADE_PARA_CRITICIDADE[severidade] ?? 'media');

    const mitre = validarCodigosPilar(caso.mitre, 'mitre', erros);
    const nist = validarCodigosPilar(caso.nist, 'nist', erros);
    const cobit = validarCodigosPilar(caso.cobit, 'cobit', erros);

    if (mitre.length + nist.length + cobit.length < 1) {
      erros.push('O caso deve possuir ao menos 1 código técnico válido mapeado (MITRE, NIST ou COBIT).');
    }

    const vetorInformado = typeof caso.vetor === 'string' ? caso.vetor.trim().toLowerCase() : '';
    const vetor = ACOES_POR_VETOR[vetorInformado] ? vetorInformado : 'vuln';

    const cves = Array.isArray(caso.cves)
      ? caso.cves
          .map((c) => String(c ?? '').trim().toUpperCase())
          .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
          .slice(0, 15)
      : [];

    casoSanitizado = {
      id,
      titulo,
      fonte: limparTexto(caso.fonte || 'Base auditada', 120),
      data: typeof caso.data === 'string' && /^\d{4}-\d{2}-\d{2}/.test(caso.data.trim())
        ? caso.data.trim().slice(0, 10)
        : '',
      vetor,
      criticidade,
      severidade,
      cves,
      regiao: caso.regiao ? limparTexto(caso.regiao, 60) : null,
      resumo: limparTexto(caso.resumo || '', 1200),
      mitre,
      nist,
      cobit,
      lgpd_relevante: caso.lgpd_relevante === true,
      url: typeof caso.url === 'string' ? caso.url : null,
    };
  }

  if (erros.length > 0 || !casoSanitizado) {
    return { valido: false, erros, dados: null };
  }

  // 5) Recálculo obrigatório do motor LGPD e correlação (Zero Trust: ignora ramo 5A/5B enviado pelo cliente)
  const criteriosNormalizados = normalizarCriteriosLgpd(entrada.criteriosLgpd, porte);
  const avaliacaoLGPD = avaliarIncidenteLGPD(criteriosNormalizados);
  const casoComLgpd = {
    ...casoSanitizado,
    lgpd_relevante: avaliacaoLGPD.ramo === '5B' || casoSanitizado.lgpd_relevante,
  };
  const correlacao = correlacionarCaso(casoComLgpd);

  const dataDiaIso = normalizarDataDiaIso(entrada.dataIso);
  const geradoEm = typeof entrada.dataIso === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(entrada.dataIso.trim())
    ? entrada.dataIso.trim()
    : `${dataDiaIso}T00:00:00.000Z`;

  const origem = entrada.origem === 'cenario' ? 'cenario' : 'caso';

  const ata = construirModeloAta({
    item: casoComLgpd,
    origem,
    correlacao,
    criteriosInput: criteriosNormalizados,
    avaliacaoLGPD,
    etapaAtual: ETAPA_MINIMA_EXPORTACAO,
    acoesEtapas: Array.isArray(entrada.acoesEtapas) ? entrada.acoesEtapas : undefined,
    auditoria: entrada.auditoria && typeof entrada.auditoria === 'object' ? entrada.auditoria : null,
    geradoEm,
  });

  return {
    valido: true,
    erros: [],
    dados: {
      caso: casoComLgpd,
      correlacao,
      criteriosLgpd: criteriosNormalizados,
      avaliacaoLGPD,
      porte,
      destinos: destinosValidados,
      etapaAtual: ETAPA_MINIMA_EXPORTACAO,
      dataIso: dataDiaIso,
      geradoEm,
      ata,
    },
  };
}

/**
 * Calcula assinatura determinística SHA-256 curta no formato "ata-<12hex>" para idempotência.
 */
export async function calcularAssinaturaAta({ casoId, criteriosLgpd, porte, dataIso } = {}) {
  const idLimpo = String(casoId ?? '').trim();
  if (!idLimpo) {
    throw new Error('casoId é obrigatório para calcular a assinatura da Ata.');
  }
  const porteSeguro = PORTES_VALIDOS.includes(String(porte ?? '').trim().toLowerCase())
    ? String(porte).trim().toLowerCase()
    : 'geral';
  const criterios = normalizarCriteriosLgpd(criteriosLgpd, porteSeguro);
  const dataDia = normalizarDataDiaIso(dataIso);

  const canonico = canonicalizarJson({
    casoId: idLimpo,
    criteriosLgpd: criterios,
    porte: porteSeguro,
    dataDia,
  });

  const digestHex = await sha256Hex(canonico);
  return `ata-${digestHex.slice(0, 12)}`;
}

function adfTexto(text, marks = null) {
  const limpo = String(text ?? '').trim() || '—';
  const node = { type: 'text', text: limpo };
  if (Array.isArray(marks) && marks.length > 0) {
    node.marks = marks;
  }
  return node;
}

function adfHeading(level, text) {
  return {
    type: 'heading',
    attrs: { level },
    content: [adfTexto(text)],
  };
}

function adfParagraph(...nodes) {
  const content = nodes.filter(Boolean);
  return {
    type: 'paragraph',
    content: content.length > 0 ? content : [adfTexto('—')],
  };
}

function adfRotuloValor(rotulo, valor) {
  return adfParagraph(
    adfTexto(`${rotulo}: `, [{ type: 'strong' }]),
    adfTexto(valor)
  );
}

function adfBulletList(itens) {
  const validos = (Array.isArray(itens) ? itens : []).filter(Boolean);
  if (validos.length === 0) {
    return adfParagraph(adfTexto('Nenhum item registrado.'));
  }
  return {
    type: 'bulletList',
    content: validos.map((item) => ({
      type: 'listItem',
      content: [
        typeof item === 'string'
          ? adfParagraph(adfTexto(item))
          : adfParagraph(
              adfTexto(`${item.rotulo}: `, [{ type: 'strong' }]),
              adfTexto(item.valor)
            ),
      ],
    })),
  };
}

function formatarPilarLinha(itens) {
  if (!Array.isArray(itens) || itens.length === 0) {
    return 'Nenhum código mapeado';
  }
  return itens.map((i) => `${i.codigo} (${i.nome})`).join('; ');
}

/**
 * Monta payload estruturado para Jira Cloud REST API v3 (POST /rest/api/3/issue)
 * com descrição em Atlassian Document Format (ADF v1), prioridade, due date ANPD e labels sanitizadas.
 */
export function montarPayloadJira({
  ata,
  assinatura,
  projectKey,
  issueType = 'Task',
  dataReferencia = null,
} = {}) {
  if (!ata || typeof ata !== 'object' || !ata.incidente || !ata.decisaoRegulatoria) {
    throw new Error('Modelo de Ata inválido para geração de payload Jira.');
  }
  if (!validarJiraProjectKey(projectKey)) {
    throw new Error('Chave de projeto Jira (projectKey) inválida ou potencialmente insegura.');
  }
  if (!validarAssinaturaAta(assinatura)) {
    throw new Error('Assinatura de idempotência da Ata inválida.');
  }

  const keyLimpa = projectKey.trim();
  const assinaturaLimpa = assinatura.trim();
  const { incidente, decisaoRegulatoria, mapeamento, acaoRecomendada, etapas } = ata;

  const tituloBase = limparTexto(incidente.titulo || 'Incidente GRC', 220);
  const summary = limparTexto(`${PREFIXO_SIMULACAO} ${tituloBase}`, 255);

  const criticidade = String(incidente.criticidade || '').toLowerCase();
  const priorityName = CRITICIDADE_PARA_PRIORIDADE_JIRA[criticidade]
    ?? CRITICIDADE_PARA_PRIORIDADE_JIRA[SEVERIDADE_PARA_CRITICIDADE[incidente.severidade]]
    ?? 'Medium';

  const dataBaseCalculo = normalizarDataDiaIso(dataReferencia || ata.geradoEm);
  const duedate = Number.isInteger(decisaoRegulatoria.prazoDiasUteis) && decisaoRegulatoria.prazoDiasUteis > 0
    ? somarDiasUteis(dataBaseCalculo, decisaoRegulatoria.prazoDiasUteis)
    : undefined;

  const labelSet = new Set();
  const adicionarLabel = (valor) => {
    const limpa = sanitizarLabelJira(valor);
    if (limpa) {
      labelSet.add(limpa);
    }
  };

  adicionarLabel('simulacao-grc');
  adicionarLabel(decisaoRegulatoria.ramo === '5B' ? 'anpd-5b' : 'anpd-5a');
  adicionarLabel(assinaturaLimpa);

  for (const pilar of ['mitre', 'nist', 'cobit', 'lgpd']) {
    const lista = Array.isArray(mapeamento?.[pilar]) ? mapeamento[pilar] : [];
    for (const entry of lista) {
      adicionarLabel(entry.codigo);
    }
  }

  const criteriosMarcados = (decisaoRegulatoria.criteriosAvaliados || [])
    .filter((c) => c.marcado)
    .map((c) => `${c.rotulo} (${c.referencia})`);

  const prazoTexto = decisaoRegulatoria.prazoDiasUteis !== null
    ? `${decisaoRegulatoria.prazoDiasUteis} dias úteis (${decisaoRegulatoria.porteRotulo})${duedate ? ` — vencimento estimado: ${duedate}` : ''}`
    : 'Não aplicável (sem dever de comunicação externa neste enquadramento)';

  const adfContent = [
    adfHeading(2, '1. Resumo Executivo da Simulação'),
    adfBulletList([
      { rotulo: 'Incidente', valor: tituloBase },
      { rotulo: 'ID / Origem', valor: `${incidente.id} (${ata.origem === 'cenario' ? 'Cenário guiado' : 'Caso auditado'})` },
      { rotulo: 'Severidade / Vetor', valor: `${incidente.severidade} • ${incidente.vetor}` },
      { rotulo: 'Fonte', valor: incidente.fonte || 'Base auditada' },
      ...(Array.isArray(incidente.cves) && incidente.cves.length > 0
        ? [{ rotulo: 'CVEs', valor: incidente.cves.join(', ') }]
        : []),
      { rotulo: 'Data-base normativa', valor: ata.dataBaseNormativa || 'Dezembro/2026' },
    ]),

    adfHeading(2, '2. Enquadramento Regulatório — Res. CD/ANPD nº 15/2024'),
    adfBulletList([
      { rotulo: 'Decisão', valor: decisaoRegulatoria.tituloRamo },
      { rotulo: 'Comunicar ANPD / Titulares', valor: `${decisaoRegulatoria.comunicarANPD ? 'Sim' : 'Não'} / ${decisaoRegulatoria.comunicarTitulares ? 'Sim' : 'Não'}` },
      { rotulo: 'Prazo Inicial', valor: prazoTexto },
      {
        rotulo: 'Prazo de Complementação',
        valor: decisaoRegulatoria.prazoComplementacaoDiasUteis !== null
          ? `${decisaoRegulatoria.prazoComplementacaoDiasUteis} dias úteis`
          : 'Não aplicável',
      },
      {
        rotulo: 'Registro Interno Obrigatório',
        valor: `Guarda mínima de ${decisaoRegulatoria.prazoGuardaRegistroAnos} anos (Art. 10 Res. CD/ANPD nº 15/2024)`,
      },
      { rotulo: 'Critério Decisivo', valor: decisaoRegulatoria.criterioDecisivo },
      {
        rotulo: 'Critérios Objetivos Atendidos',
        valor: criteriosMarcados.length > 0 ? criteriosMarcados.join('; ') : 'Nenhum critério objetivo atingido',
      },
    ]),
    adfRotuloValor('Fundamentação', decisaoRegulatoria.explicacao),

    adfHeading(2, '3. Controles Multidisciplinares (MITRE / NIST / COBIT / LGPD)'),
    adfBulletList([
      { rotulo: 'MITRE ATT&CK', valor: formatarPilarLinha(mapeamento?.mitre) },
      { rotulo: 'NIST CSF 2.0', valor: formatarPilarLinha(mapeamento?.nist) },
      { rotulo: 'COBIT 2019', valor: formatarPilarLinha(mapeamento?.cobit) },
      { rotulo: 'LGPD / ANPD', valor: formatarPilarLinha(mapeamento?.lgpd) },
    ]),

    adfHeading(2, '4. Ações Recomendadas e Roteiro de Crise'),
    adfBulletList([
      { rotulo: 'Ação Imediata', valor: acaoRecomendada?.acaoImediata || 'Isolar ativos e preservar evidências.' },
      { rotulo: 'Governança', valor: acaoRecomendada?.governanca || 'Acionar Comitê de Crise.' },
      { rotulo: 'Orientação LGPD', valor: acaoRecomendada?.lgpd || decisaoRegulatoria.notaRegistroInterno },
    ]),
    ...(Array.isArray(etapas) && etapas.length > 0
      ? [
          adfBulletList(
            etapas.map((etapa) => ({
              rotulo: `Etapa ${etapa.numero} (${etapa.titulo})`,
              valor: etapa.descricao,
            }))
          ),
        ]
      : []),

    adfHeading(2, '5. Integridade & Idempotência'),
    adfRotuloValor('Assinatura SHA-256', assinaturaLimpa),
    adfParagraph(adfTexto(ata.avisoEducacional || 'Simulação executiva GRC — uso educacional.')),
  ];

  const fields = {
    project: { key: keyLimpa },
    issuetype: { name: limparTexto(issueType || 'Task', 40) || 'Task' },
    summary,
    priority: { name: priorityName },
    labels: Array.from(labelSet),
    description: {
      type: 'doc',
      version: 1,
      content: adfContent,
    },
  };

  if (duedate) {
    fields.duedate = duedate;
  }

  return { fields };
}

function resumirCodigosMiro(itens, maxItens = 5) {
  const lista = Array.isArray(itens) ? itens : [];
  if (lista.length === 0) {
    return '—';
  }
  const recortado = lista.slice(0, maxItens).map((i) => `${i.codigo}: ${limparTexto(i.nome, 36)}`);
  if (lista.length > maxItens) {
    recortado.push(`+${lista.length - maxItens} item(ns)`);
  }
  return recortado.join('\n');
}

/**
 * Monta especificação estruturada para Miro REST API v2:
 * 1) Frame isolado com prefixo [SIMULAÇÃO GRC] e assinatura SHA-256;
 * 2) Shapes filhos posicionados dentro do Frame (Incidente -> MITRE -> NIST -> COBIT -> LGPD + Termômetro Regulatório);
 * 3) Connectors ligando sequencialmente os nós do DAG (sem IDs órfãos).
 */
export function montarPlanoMiro({ ata, assinatura } = {}) {
  if (!ata || typeof ata !== 'object' || !ata.incidente || !ata.decisaoRegulatoria) {
    throw new Error('Modelo de Ata inválido para geração do plano Miro.');
  }
  if (!validarAssinaturaAta(assinatura)) {
    throw new Error('Assinatura de idempotência da Ata inválida.');
  }

  const assinaturaLimpa = assinatura.trim();
  const { incidente, decisaoRegulatoria, mapeamento } = ata;
  const tituloCurto = limparTexto(incidente.titulo || 'Incidente GRC', 90);
  const frameTitle = `${PREFIXO_SIMULACAO} ${tituloCurto} · ${assinaturaLimpa}`;

  const frameWidth = 1760;
  const frameHeight = 760;

  const frame = {
    data: {
      title: frameTitle,
      format: 'custom',
      type: 'freeform',
    },
    style: {
      fillColor: '#f4f7fb',
    },
    position: { x: 0, y: 0 },
    geometry: { width: frameWidth, height: frameHeight },
  };

  const criarShape = ({ localId, pilar, titulo, corpo, x, y, width, height, paleta }) => ({
    localId,
    pilar,
    payload: {
      data: {
        content: escaparTextoMiro(`${titulo}\n${corpo}`),
        shape: 'round_rectangle',
      },
      style: {
        fillColor: paleta.fillColor,
        borderColor: paleta.borderColor,
        borderWidth: '2',
        color: paleta.color,
        fontSize: '14',
        textAlign: 'left',
        textAlignVertical: 'top',
      },
      position: { x, y },
      geometry: { width, height },
    },
  });

  const ramo = decisaoRegulatoria.ramo === '5B' ? '5B' : '5A';
  const prazoCurto = decisaoRegulatoria.prazoDiasUteis !== null
    ? `${decisaoRegulatoria.prazoDiasUteis} dias úteis (${decisaoRegulatoria.porteAgente.toUpperCase()})`
    : 'Guarda interna: 5 anos (Art. 10)';

  const criteriosMarcados = (decisaoRegulatoria.criteriosAvaliados || [])
    .filter((c) => c.marcado)
    .map((c) => c.codigo);

  const nodes = [
    criarShape({
      localId: 'node-incidente',
      pilar: 'incidente',
      titulo: 'INCIDENTE',
      corpo: `${limparTexto(incidente.titulo, 72)}\nID: ${incidente.id}\nSeveridade: ${incidente.severidade} | Vetor: ${incidente.vetor}`,
      x: 200,
      y: 230,
      width: 280,
      height: 220,
      paleta: CORES_MIRO_PILARES.incidente,
    }),
    criarShape({
      localId: 'node-mitre',
      pilar: 'mitre',
      titulo: 'MITRE ATT&CK',
      corpo: resumirCodigosMiro(mapeamento?.mitre, 4),
      x: 540,
      y: 230,
      width: 280,
      height: 220,
      paleta: CORES_MIRO_PILARES.mitre,
    }),
    criarShape({
      localId: 'node-nist',
      pilar: 'nist',
      titulo: 'NIST CSF 2.0',
      corpo: resumirCodigosMiro(mapeamento?.nist, 4),
      x: 880,
      y: 230,
      width: 280,
      height: 220,
      paleta: CORES_MIRO_PILARES.nist,
    }),
    criarShape({
      localId: 'node-cobit',
      pilar: 'cobit',
      titulo: 'COBIT 2019',
      corpo: resumirCodigosMiro(mapeamento?.cobit, 4),
      x: 1220,
      y: 230,
      width: 280,
      height: 220,
      paleta: CORES_MIRO_PILARES.cobit,
    }),
    criarShape({
      localId: 'node-lgpd',
      pilar: 'lgpd',
      titulo: `LGPD / ANPD (Ramo ${ramo})`,
      corpo: resumirCodigosMiro(mapeamento?.lgpd, 4),
      x: 1560,
      y: 230,
      width: 280,
      height: 220,
      paleta: CORES_MIRO_PILARES.lgpd,
    }),
    criarShape({
      localId: 'node-termometro',
      pilar: 'termometro',
      titulo: `TERMÔMETRO REGULATÓRIO — ${decisaoRegulatoria.tituloRamo}`,
      corpo: [
        `Prazo: ${prazoCurto} | Complementação: ${decisaoRegulatoria.prazoComplementacaoDiasUteis ?? 'N/A'} dias úteis`,
        `Critério decisivo: ${decisaoRegulatoria.criterioDecisivo} | Critérios Art. 5º: ${criteriosMarcados.length > 0 ? criteriosMarcados.join(', ') : 'Nenhum'}`,
        `Registro interno obrigatório: 5 anos (Art. 10 Res. 15/2024) | Assinatura: ${assinaturaLimpa}`,
      ].join('\n'),
      x: 880,
      y: 575,
      width: 1360,
      height: 190,
      paleta: ramo === '5B' ? CORES_MIRO_PILARES.termometro5b : CORES_MIRO_PILARES.termometro5a,
    }),
  ];

  const sequenciaDag = [
    ['node-incidente', 'node-mitre', 'Tática'],
    ['node-mitre', 'node-nist', 'Controle'],
    ['node-nist', 'node-cobit', 'Governança'],
    ['node-cobit', 'node-lgpd', 'Regulação'],
    ['node-lgpd', 'node-termometro', `Ramo ${ramo}`],
  ];

  const connectors = sequenciaDag.map(([fromLocalId, toLocalId, legenda]) => ({
    fromLocalId,
    toLocalId,
    payloadTemplate: {
      shape: 'elbowed',
      style: {
        strokeColor: '#64748b',
        strokeWidth: '2',
        endStrokeCap: 'stealth',
      },
      captions: [
        {
          content: escaparTextoMiro(legenda),
          position: '50%',
        },
      ],
    },
  }));

  return {
    assinatura: assinaturaLimpa,
    frame,
    nodes,
    connectors,
  };
}
