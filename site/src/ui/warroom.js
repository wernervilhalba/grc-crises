/**
 * Interface da Aba 1 ("1. Simulador de Crise").
 * Conecta os motores puros de correlação, decisão LGPD/ANPD, geração de Ata Executiva
 * e o modal interativo DAG, construindo 100% do DOM via createElement + textContent.
 */

import {
  GLOSSARIO,
  buscarGlossario,
  correlacionarCaso,
} from '../domain/correlation.js';
import {
  CRITERIOS_OBJETIVOS,
  DATA_BASE_NORMATIVA,
  avaliarIncidenteLGPD,
} from '../domain/lgpd-engine.js';
import {
  ETAPAS_SIMULADOR,
  construirModeloAta,
  gerarAtaJson,
  gerarAtaMarkdown,
  sugerirNomeArquivoAta,
} from '../domain/ata-builder.js';
import { DEFAULT_ETAPA, DEFAULT_PORTE } from '../core/state.js';
import { criarLinkExternoSeguro } from '../core/sanitize.js';
import { criarModalDAG, renderizarPreviewDAG } from './node-graph.js';
import { criarModalSync } from './export-sync.js';

const FALLBACK_CODIGOS_VETOR = Object.freeze({
  ransomware: {
    mitre: ['T1486', 'T1490', 'T1078'],
    nist: ['DE.CM', 'RS.MI', 'RC.RP', 'GV.RM'],
    cobit: ['DSS02', 'DSS04', 'DSS05', 'EDM03'],
  },
  vuln: {
    mitre: ['T1190', 'T1068'],
    nist: ['ID.RA', 'PR.PS', 'DE.CM', 'RS.MI'],
    cobit: ['BAI06', 'BAI10', 'DSS05', 'APO12'],
  },
  phishing: {
    mitre: ['T1566', 'T1078'],
    nist: ['PR.AA', 'DE.CM', 'RS.MI', 'RS.CO'],
    cobit: ['DSS02', 'DSS05', 'APO13', 'MEA03'],
  },
  vazamento: {
    mitre: ['T1530', 'T1567'],
    nist: ['PR.DS', 'DE.AE', 'RS.MI', 'RS.CO'],
    cobit: ['APO14', 'DSS05', 'MEA02', 'MEA03'],
  },
  supply: {
    mitre: ['T1195', 'T1199'],
    nist: ['GV.SC', 'ID.RA', 'DE.CM', 'RS.MI'],
    cobit: ['APO10', 'APO12', 'BAI06', 'MEA03'],
  },
});

const CODIGOS_GLOSSARIO = Object.keys(GLOSSARIO);

function normalizarCenarioComoItem(cenario) {
  const refsTexto = (cenario.slots || []).map((s) => String(s.referencia || '')).join(' ');
  const mitre = [];
  const nist = [];
  const cobit = [];

  for (const codigo of CODIGOS_GLOSSARIO) {
    if (!refsTexto.includes(codigo)) {
      continue;
    }
    const meta = GLOSSARIO[codigo];
    if (meta.pilar === 'mitre' && !mitre.includes(codigo)) {
      mitre.push(codigo);
    } else if (meta.pilar === 'nist' && !nist.includes(codigo)) {
      nist.push(codigo);
    } else if (meta.pilar === 'cobit' && !cobit.includes(codigo)) {
      cobit.push(codigo);
    }
  }

  const fallback = FALLBACK_CODIGOS_VETOR[cenario.vetor] || FALLBACK_CODIGOS_VETOR.vuln;
  const lgpdRelevante = String(cenario.lgpd_esperado || '').toLowerCase() === '5b';

  return {
    id: cenario.id,
    data: '2026-12-30',
    titulo: cenario.titulo,
    resumo: `Cenário guiado de simulação executiva (${cenario.revisao_normativa || DATA_BASE_NORMATIVA}).`,
    fonte: 'Cenário Guiado GRC',
    vetor: cenario.vetor || 'vuln',
    criticidade: lgpdRelevante ? 'critica' : 'alta',
    severidade: lgpdRelevante ? 'Crítica' : 'Alta',
    cves: [],
    mitre: mitre.length > 0 ? mitre : [...fallback.mitre],
    nist: nist.length > 0 ? nist : [...fallback.nist],
    cobit: cobit.length > 0 ? cobit : [...fallback.cobit],
    lgpd_relevante: lgpdRelevante,
    url: null,
    _cenarioOriginal: cenario,
  };
}

/**
 * Infere recomendação automática dos 4 critérios objetivos da Res. CD/ANPD nº 15/2024
 * a partir dos metadados do incidente/cenário selecionado.
 */
export function inferirCriteriosAutomaticos(item) {
  const base = {
    dadosSensiveisOuVulneraveis: false,
    dadosFinanceirosOuSigilo: false,
    dadosAutenticacao: false,
    largaEscala: false,
  };

  if (!item || item.lgpd_relevante !== true) {
    return base;
  }

  const texto = `${item.titulo || ''} ${item.resumo || ''}`.toLowerCase();
  const mitre = Array.isArray(item.mitre) ? item.mitre : [];

  if (/saude|saúde|hospital|medic|paciente|crian|adolesc|idos|biometr|sens[ií]vel|health|clinic/.test(texto)) {
    base.dadosSensiveisOuVulneraveis = true;
  }
  if (/financ|banc|bank|tax|fiscal|payroll|folha|accounting|cont[aá]b|sigilo|w-2|ssn|routing|invoice|pagamento|fatura|credit/.test(texto)) {
    base.dadosFinanceirosOuSigilo = true;
  }
  if (
    item.vetor === 'phishing'
    || mitre.includes('T1078')
    || mitre.includes('T1110')
    || /credencia|senha|password|token|login|oauth|conta/.test(texto)
  ) {
    base.dadosAutenticacao = true;
  }
  if (
    item.vetor === 'ransomware'
    || item.vetor === 'vazamento'
    || item.vetor === 'phishing'
    || /massa|escala|cliente|milh|gb\b|\d{3},\d{3}|records|archive/.test(texto)
  ) {
    base.largaEscala = true;
  }

  const algumMarcado = Object.values(base).some(Boolean);
  if (!algumMarcado) {
    base.largaEscala = true;
  }
  return base;
}

function montarAcoesEtapas(item, origem, correlacao, avaliacaoLGPD) {
  const cenario = item?._cenarioOriginal;
  if (origem === 'cenario' && cenario && Array.isArray(cenario.slots) && Array.isArray(cenario.cards)) {
    const porId = new Map(cenario.cards.map((c) => [c.id, c]));
    const slotById = new Map(cenario.slots.map((s) => [s.id, s]));
    const textoCard = (slotId) => {
      const slot = slotById.get(slotId);
      const card = slot?.card_correto_id ? porId.get(slot.card_correto_id) : null;
      return {
        descricao: card?.texto || `Executar ações previstas para ${slot?.titulo || slotId}.`,
        referencia: slot?.referencia || '',
      };
    };

    const s1 = textoCard('n1');
    const s2 = textoCard('n2');
    const s3 = textoCard('n3');
    const s4 = textoCard('n4');
    const sd = textoCard('dlgpd');
    const sFinal = avaliacaoLGPD.ramo === '5B' ? textoCard('n5b') : textoCard('n5a');

    return [
      { numero: 1, titulo: 'Detecção', descricao: s1.descricao, referencia: s1.referencia },
      { numero: 2, titulo: 'Contenção', descricao: s2.descricao, referencia: s2.referencia },
      { numero: 3, titulo: 'Análise', descricao: `${s3.descricao} Escopo: confirmar indicadores e impacto técnico.`, referencia: s3.referencia },
      { numero: 4, titulo: 'Governança', descricao: s4.descricao, referencia: s4.referencia },
      {
        numero: 5,
        titulo: 'Decisão ANPD',
        descricao: avaliacaoLGPD.ramo === '5B'
          ? `${sd.descricao} Desfecho atual (${avaliacaoLGPD.ramo}): comunicar ANPD e titulares em até ${avaliacaoLGPD.prazoDiasUteis} dias úteis.`
          : `${sFinal.descricao} Desfecho atual (Ramo 5A): registro interno obrigatório por 5 anos.`,
        referencia: `Art. 48 LGPD • Res. CD/ANPD nº 15/2024 (${avaliacaoLGPD.ramo})`,
      },
    ];
  }

  const cvesTexto = Array.isArray(item?.cves) && item.cves.length > 0
    ? ` Correlacionar ${item.cves.join(', ')} com inventário de ativos.`
    : '';
  const mitreCodigos = (correlacao?.pilares?.mitre || []).map((m) => m.codigo).join(', ') || 'MITRE';
  const nistCodigos = (correlacao?.pilares?.nist || []).map((n) => n.codigo).join(', ') || 'NIST CSF 2.0';
  const cobitCodigos = (correlacao?.pilares?.cobit || []).map((c) => c.codigo).join(', ') || 'COBIT 2019';

  return [
    {
      numero: 1,
      titulo: 'Detecção',
      descricao: `Confirmar alerta originado em ${item?.fonte || 'monitoramento'}, registrar o marco inicial de ciência e coletar IoCs (${mitreCodigos}).${cvesTexto}`,
      referencia: `MITRE: ${mitreCodigos} • NIST DE.CM`,
    },
    {
      numero: 2,
      titulo: 'Contenção',
      descricao: correlacao?.acaoRecomendada?.acaoImediata || 'Isolar ativos afetados e preservar evidências.',
      referencia: `NIST: ${nistCodigos}`,
    },
    {
      numero: 3,
      titulo: 'Análise',
      descricao: `Consolidar escopo forense, validar se houve acesso/exfiltração de dados pessoais e cruzar controles afetados (${cobitCodigos}).`,
      referencia: `COBIT: ${cobitCodigos} • NIST DE.AE`,
    },
    {
      numero: 4,
      titulo: 'Governança',
      descricao: correlacao?.acaoRecomendada?.governanca || 'Acionar Comitê de Crise (TI, Jurídico, DPO e Diretoria).',
      referencia: 'NIST GV.RM • COBIT EDM03 / MEA03',
    },
    {
      numero: 5,
      titulo: 'Decisão ANPD',
      descricao: avaliacaoLGPD.ramo === '5B'
        ? `Ramo 5B ativo: preparar comunicação à ANPD e aos titulares em até ${avaliacaoLGPD.prazoDiasUteis} dias úteis (complementação em até 20 dias úteis) e manter registro interno por 5 anos.`
        : 'Ramo 5A ativo: comunicação externa dispensada neste enquadramento. Formalizar registro interno circunstanciado por no mínimo 5 anos (Art. 10 Res. 15/2024).',
      referencia: `LGPD Art. 48 • Res. 15/2024 (${avaliacaoLGPD.ramo})`,
    },
  ];
}

function dispararDownload(conteudo, mimeType, nomeArquivo) {
  const blob = new Blob([conteudo], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.setAttribute('href', url);
  link.setAttribute('download', nomeArquivo);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function formatarDataCurta(dataIso) {
  if (!dataIso || typeof dataIso !== 'string') {
    return '';
  }
  const match = dataIso.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!match) {
    return dataIso;
  }
  return `${match[3]}/${match[2]}/${match[1]}`;
}

function criarCheckSvg() {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', 'M3.5 8.5L6.5 11.5L12.5 4.5');
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', '2.2');
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(path);
  return svg;
}

function renderizarFolhaImpressao(container, modeloAta) {
  if (!container) {
    return;
  }
  container.replaceChildren();

  const header = document.createElement('header');
  header.className = 'print-ata-header';

  const kicker = document.createElement('p');
  kicker.className = 'print-ata-kicker';
  kicker.textContent = `Observatório CTI & GRC v2 • Data-base normativa: ${modeloAta.dataBaseNormativa}`;
  header.appendChild(kicker);

  const h1 = document.createElement('h1');
  h1.className = 'print-ata-title';
  h1.textContent = `Ata Executiva — ${modeloAta.incidente.titulo}`;
  header.appendChild(h1);

  const meta = document.createElement('p');
  meta.className = 'print-ata-meta';
  meta.textContent = `ID: ${modeloAta.incidente.id} • Fonte: ${modeloAta.incidente.fonte} • Severidade: ${modeloAta.incidente.severidade} • Vetor: ${modeloAta.incidente.vetor} • Gerado em: ${modeloAta.geradoEm}`;
  header.appendChild(meta);
  container.appendChild(header);

  // Bloco 1: Decisão Regulatória
  const sec1 = document.createElement('section');
  sec1.className = 'print-ata-section';
  const h21 = document.createElement('h2');
  h21.textContent = '1. Decisão Regulatória LGPD / ANPD';
  sec1.appendChild(h21);

  const pRamo = document.createElement('p');
  const strongRamo = document.createElement('strong');
  strongRamo.textContent = `${modeloAta.decisaoRegulatoria.tituloRamo} — `;
  pRamo.appendChild(strongRamo);
  pRamo.appendChild(
    document.createTextNode(
      modeloAta.decisaoRegulatoria.prazoDiasUteis !== null
        ? `Prazo inicial: ${modeloAta.decisaoRegulatoria.prazoDiasUteis} dias úteis (${modeloAta.decisaoRegulatoria.porteRotulo}). Complementação: até ${modeloAta.decisaoRegulatoria.prazoComplementacaoDiasUteis} dias úteis.`
        : 'Comunicação externa dispensada neste enquadramento.'
    )
  );
  sec1.appendChild(pRamo);

  const pExp = document.createElement('p');
  pExp.textContent = modeloAta.decisaoRegulatoria.explicacao;
  sec1.appendChild(pExp);

  const pNota = document.createElement('p');
  const emNota = document.createElement('em');
  emNota.textContent = modeloAta.decisaoRegulatoria.notaRegistroInterno;
  pNota.appendChild(emNota);
  sec1.appendChild(pNota);
  container.appendChild(sec1);

  // Bloco 2: Critérios Objetivos
  const sec2 = document.createElement('section');
  sec2.className = 'print-ata-section';
  const h22 = document.createElement('h2');
  h22.textContent = '2. Critérios Objetivos (Res. CD/ANPD nº 15/2024)';
  sec2.appendChild(h22);

  const ulCrit = document.createElement('ul');
  for (const crit of modeloAta.decisaoRegulatoria.criteriosAvaliados) {
    const li = document.createElement('li');
    li.textContent = `[${crit.marcado ? 'X' : ' '}] ${crit.rotulo} (${crit.referencia})`;
    ulCrit.appendChild(li);
  }
  sec2.appendChild(ulCrit);
  container.appendChild(sec2);

  // Bloco 3: Mapeamento Multidisciplinar
  const sec3 = document.createElement('section');
  sec3.className = 'print-ata-section';
  const h23 = document.createElement('h2');
  h23.textContent = '3. Mapeamento Multidisciplinar (MITRE / NIST / COBIT / LGPD)';
  sec3.appendChild(h23);

  const pilaresLista = [
    ['MITRE ATT&CK', modeloAta.mapeamento.mitre],
    ['NIST CSF 2.0', modeloAta.mapeamento.nist],
    ['COBIT 2019', modeloAta.mapeamento.cobit],
    ['LGPD / ANPD', modeloAta.mapeamento.lgpd],
  ];
  for (const [rotulo, itens] of pilaresLista) {
    const p = document.createElement('p');
    const st = document.createElement('strong');
    st.textContent = `${rotulo}: `;
    p.appendChild(st);
    p.appendChild(
      document.createTextNode(
        itens.map((i) => `${i.codigo} (${i.nome})`).join('; ') || 'Nenhum código'
      )
    );
    sec3.appendChild(p);
  }
  container.appendChild(sec3);

  // Bloco 4: Roteiro das 5 Etapas
  const sec4 = document.createElement('section');
  sec4.className = 'print-ata-section';
  const h24 = document.createElement('h2');
  h24.textContent = '4. Roteiro de Resposta (5 Etapas)';
  sec4.appendChild(h24);

  const ol = document.createElement('ol');
  for (const etapa of modeloAta.etapas) {
    const li = document.createElement('li');
    const st = document.createElement('strong');
    st.textContent = `${etapa.titulo}${etapa.numero === modeloAta.etapaAtual ? ' (Etapa atual)' : ''}: `;
    li.appendChild(st);
    li.appendChild(document.createTextNode(etapa.descricao));
    ol.appendChild(li);
  }
  sec4.appendChild(ol);
  container.appendChild(sec4);

  // Rodapé de impressão
  const footer = document.createElement('footer');
  footer.className = 'print-ata-footer';
  if (modeloAta.auditoria) {
    const pAudit = document.createElement('p');
    pAudit.textContent = `Auditoria SHA-256: ${modeloAta.auditoria.valida ? 'Cadeia íntegra' : 'Falha de verificação'} (${modeloAta.auditoria.totalBlocos} blocos).`;
    footer.appendChild(pAudit);
  }
  const pAviso = document.createElement('p');
  pAviso.textContent = modeloAta.avisoEducacional;
  footer.appendChild(pAviso);
  container.appendChild(footer);
}

/**
 * Monta o Simulador de Crise completo em `#simulador-root`.
 */
export function montarSimulador({
  root,
  printContainer,
  store,
  casos = [],
  cenarios = [],
  auditoria = null,
}) {
  if (!root) {
    return null;
  }

  const cenariosNormalizados = cenarios.map(normalizarCenarioComoItem);
  const casosMap = new Map(casos.map((c) => [c.id, c]));
  const cenariosMap = new Map(cenariosNormalizados.map((c) => [c.id, c]));
  const modalDAG = criarModalDAG();
  const modalSync = criarModalSync();

  // Estado inicial validado a partir da URL/store
  const routeParams = store.getState().routeParams || {};
  let origem = routeParams.origem || (casos.length > 0 ? 'caso' : 'cenario');
  let itemId = routeParams.id || null;

  if (origem === 'caso' && !casosMap.has(itemId)) {
    if (cenariosMap.has(itemId)) {
      origem = 'cenario';
    } else if (casos.length > 0) {
      itemId = casos[0].id;
    } else if (cenariosNormalizados.length > 0) {
      origem = 'cenario';
      itemId = cenariosNormalizados[0].id;
    }
  } else if (origem === 'cenario' && !cenariosMap.has(itemId)) {
    if (casosMap.has(itemId)) {
      origem = 'caso';
    } else if (cenariosNormalizados.length > 0) {
      itemId = cenariosNormalizados[0].id;
    } else if (casos.length > 0) {
      origem = 'caso';
      itemId = casos[0].id;
    }
  }

  let etapaAtual = Number(routeParams.etapa);
  if (!Number.isInteger(etapaAtual) || etapaAtual < 1 || etapaAtual > 5) {
    etapaAtual = DEFAULT_ETAPA;
  }

  let porteAgente = routeParams.porte === 'epp' ? 'epp' : DEFAULT_PORTE;
  let tagSelecionada = null;
  let menuExportAberto = false;
  let criteriosManuais = inferirCriteriosAutomaticos(obterItemAtual());

  function obterItemAtual() {
    if (origem === 'cenario') {
      return cenariosMap.get(itemId) || cenariosNormalizados[0] || casos[0] || null;
    }
    return casosMap.get(itemId) || casos[0] || cenariosNormalizados[0] || null;
  }

  function calcularContextoAtual() {
    const item = obterItemAtual();
    if (!item) {
      return null;
    }
    const correlacao = correlacionarCaso(item);
    const criteriosInput = {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      criptografiaEficaz: false,
      indisponibilidadeGrave: false,
      porteAgente,
      ...criteriosManuais,
    };
    const avaliacaoLGPD = avaliarIncidenteLGPD(criteriosInput);
    const acoesEtapas = montarAcoesEtapas(item, origem, correlacao, avaliacaoLGPD);
    return {
      item,
      origem,
      correlacao,
      criteriosInput,
      avaliacaoLGPD,
      etapaAtual,
      acoesEtapas,
      auditoria,
    };
  }

  function sincronizarUrl() {
    const item = obterItemAtual();
    if (!item) {
      return;
    }
    if (origem === 'caso' && store.getState().activeCasoId !== item.id) {
      store.setState({ activeCasoId: item.id });
    }
    if (store.getState().activeTab !== 'simulador') {
      return;
    }
    store.setState({
      activeCasoId: origem === 'caso' ? item.id : store.getState().activeCasoId,
      routeParams: {
        origem,
        id: item.id,
        etapa: String(etapaAtual),
        porte: porteAgente,
      },
    });
    store.syncToLocation();
  }

  // Publica o caso inicial no store para que a Aba 2 (Quiz/Pareamento) reflita o caso ativo
  if (origem === 'caso' && itemId && casosMap.has(itemId)) {
    store.setState({ activeCasoId: itemId });
  } else if (casos.length > 0 && !store.getState().activeCasoId) {
    store.setState({ activeCasoId: casos[0].id });
  }

  // Estrutura fixa do Simulador (preserva foco/acessibilidade ao atualizar partes dinâmicas)
  root.replaceChildren();

  // 1) Barra compacta de controles (Seleção de caso/cenário + porte)
  const controlBar = document.createElement('div');
  controlBar.className = 'warroom-controls card';

  const caseField = document.createElement('div');
  caseField.className = 'control-field control-field--grow';
  const caseLabel = document.createElement('label');
  caseLabel.className = 'control-label';
  caseLabel.setAttribute('for', 'sim-item-select');
  caseLabel.textContent = 'Incidente / Cenário em Simulação';

  const caseSelect = document.createElement('select');
  caseSelect.id = 'sim-item-select';
  caseSelect.className = 'control-select';

  if (casos.length > 0) {
    const ogCasos = document.createElement('optgroup');
    ogCasos.label = `Casos Reais Auditados (${casos.length})`;
    for (const caso of casos) {
      const opt = document.createElement('option');
      opt.value = `caso:${caso.id}`;
      const sev = caso.severidade ? `[${caso.severidade}] ` : '';
      opt.textContent = `${sev}${caso.titulo}`;
      ogCasos.appendChild(opt);
    }
    caseSelect.appendChild(ogCasos);
  }

  if (cenariosNormalizados.length > 0) {
    const ogCen = document.createElement('optgroup');
    ogCen.label = `Cenários Guiados GRC (${cenariosNormalizados.length})`;
    for (const cen of cenariosNormalizados) {
      const opt = document.createElement('option');
      opt.value = `cenario:${cen.id}`;
      const ramo = cen.lgpd_relevante ? 'Ramo 5B' : 'Ramo 5A';
      opt.textContent = `[${ramo}] ${cen.titulo}`;
      ogCen.appendChild(opt);
    }
    caseSelect.appendChild(ogCen);
  }

  caseField.appendChild(caseLabel);
  caseField.appendChild(caseSelect);

  const porteField = document.createElement('div');
  porteField.className = 'control-field control-field--porte';
  const porteLabel = document.createElement('label');
  porteLabel.className = 'control-label';
  porteLabel.setAttribute('for', 'sim-porte-select');
  porteLabel.textContent = 'Porte do Agente (Res. 15/2024)';

  const porteSelect = document.createElement('select');
  porteSelect.id = 'sim-porte-select';
  porteSelect.className = 'control-select';

  const optGeral = document.createElement('option');
  optGeral.value = 'geral';
  optGeral.textContent = 'Regra geral — 3 dias úteis';
  const optEpp = document.createElement('option');
  optEpp.value = 'epp';
  optEpp.textContent = 'Agente de pequeno porte (EPP) — 6 dias úteis';
  porteSelect.appendChild(optGeral);
  porteSelect.appendChild(optEpp);

  porteField.appendChild(porteLabel);
  porteField.appendChild(porteSelect);

  controlBar.appendChild(caseField);
  controlBar.appendChild(porteField);
  root.appendChild(controlBar);

  // 2) Card Horizontal do Stepper de 5 Etapas
  const stepperCard = document.createElement('section');
  stepperCard.className = 'stepper-card card';
  stepperCard.setAttribute('aria-label', 'Progresso da resposta ao incidente');

  const stepperList = document.createElement('div');
  stepperList.className = 'stepper-list';
  stepperList.setAttribute('role', 'list');

  const stepperNav = document.createElement('div');
  stepperNav.className = 'stepper-nav';

  const btnPrev = document.createElement('button');
  btnPrev.type = 'button';
  btnPrev.className = 'btn btn-secondary btn-sm';
  btnPrev.textContent = '← Etapa Anterior';

  const stepStatus = document.createElement('span');
  stepStatus.className = 'stepper-status-label';

  const btnNext = document.createElement('button');
  btnNext.type = 'button';
  btnNext.className = 'btn btn-secondary btn-sm';
  btnNext.textContent = 'Próxima Etapa →';

  stepperNav.appendChild(btnPrev);
  stepperNav.appendChild(stepStatus);
  stepperNav.appendChild(btnNext);

  stepperCard.appendChild(stepperList);
  stepperCard.appendChild(stepperNav);
  root.appendChild(stepperCard);

  // 3) Workspace Principal em 2 Colunas (~65% / ~35%)
  const workspace = document.createElement('div');
  workspace.className = 'warroom-grid';

  // Coluna Esquerda: Card Principal do Incidente
  const mainCard = document.createElement('article');
  mainCard.className = 'card incident-card';

  const incidentHeader = document.createElement('div');
  incidentHeader.className = 'incident-header';

  const incidentTitle = document.createElement('h2');
  incidentTitle.className = 'incident-title';

  const incidentMetaRow = document.createElement('div');
  incidentMetaRow.className = 'incident-meta-row';

  incidentHeader.appendChild(incidentTitle);
  incidentHeader.appendChild(incidentMetaRow);
  mainCard.appendChild(incidentHeader);

  // Seção Mapeamento Multidisciplinar
  const mapSection = document.createElement('section');
  mapSection.className = 'incident-section';

  const mapHeading = document.createElement('h3');
  mapHeading.className = 'section-heading';
  mapHeading.textContent = 'Mapeamento Multidisciplinar de Controles & Vetores';
  mapSection.appendChild(mapHeading);

  const mapRows = document.createElement('div');
  mapRows.className = 'framework-matrix';
  mapSection.appendChild(mapRows);

  const tagContextBox = document.createElement('div');
  tagContextBox.className = 'tag-context-card';
  tagContextBox.hidden = true;
  tagContextBox.setAttribute('aria-live', 'polite');
  mapSection.appendChild(tagContextBox);

  mainCard.appendChild(mapSection);

  // Bloco compacto: Ações da Etapa Atual
  const stageBox = document.createElement('section');
  stageBox.className = 'stage-action-box';
  stageBox.setAttribute('aria-live', 'polite');
  mainCard.appendChild(stageBox);

  // Seção Enquadramento de Risco LGPD / ANPD
  const lgpdSection = document.createElement('section');
  lgpdSection.className = 'incident-section';

  const lgpdHeader = document.createElement('div');
  lgpdHeader.className = 'lgpd-section-header';

  const lgpdTitleWrap = document.createElement('div');
  const lgpdHeading = document.createElement('h3');
  lgpdHeading.className = 'section-heading';
  lgpdHeading.textContent = 'Enquadramento de Risco LGPD / ANPD (Resolução CD/ANPD nº 15/2024)';
  const lgpdSub = document.createElement('p');
  lgpdSub.className = 'section-subtitle';
  lgpdSub.textContent = 'Avaliação objetiva dos critérios de risco relevante sobre direitos e liberdades fundamentais:';
  lgpdTitleWrap.appendChild(lgpdHeading);
  lgpdTitleWrap.appendChild(lgpdSub);

  const btnRestore = document.createElement('button');
  btnRestore.type = 'button';
  btnRestore.className = 'btn-link-subtle';
  btnRestore.textContent = 'Restaurar recomendação automática';

  lgpdHeader.appendChild(lgpdTitleWrap);
  lgpdHeader.appendChild(btnRestore);
  lgpdSection.appendChild(lgpdHeader);

  const checklistWrap = document.createElement('div');
  checklistWrap.className = 'lgpd-checklist';
  const checkboxRefs = new Map();

  for (const criterio of CRITERIOS_OBJETIVOS) {
    const label = document.createElement('label');
    label.className = 'lgpd-check-item';

    const input = document.createElement('input');
    input.type = 'checkbox';
    input.className = 'lgpd-checkbox';
    input.setAttribute('data-criterio', criterio.chave);

    const textWrap = document.createElement('span');
    textWrap.className = 'lgpd-check-text';

    const strong = document.createElement('strong');
    strong.textContent = criterio.rotulo;

    const refSpan = document.createElement('span');
    refSpan.className = 'lgpd-check-ref';
    refSpan.textContent = ` (${criterio.referencia})`;

    textWrap.appendChild(strong);
    textWrap.appendChild(refSpan);

    label.appendChild(input);
    label.appendChild(textWrap);
    checklistWrap.appendChild(label);
    checkboxRefs.set(criterio.chave, input);

    input.addEventListener('change', () => {
      criteriosManuais = {
        ...criteriosManuais,
        [criterio.chave]: input.checked,
      };
      atualizarResultadosDinamicos();
    });
  }

  lgpdSection.appendChild(checklistWrap);
  mainCard.appendChild(lgpdSection);

  // Rodapé do Card Principal
  const cardFooter = document.createElement('div');
  cardFooter.className = 'incident-footer';

  const btnExplodir = document.createElement('button');
  btnExplodir.type = 'button';
  btnExplodir.className = 'btn btn-secondary';
  btnExplodir.textContent = 'Explodir Nós';

  const exportWrap = document.createElement('div');
  exportWrap.className = 'export-menu-wrap';

  const btnExport = document.createElement('button');
  btnExport.type = 'button';
  btnExport.className = 'btn btn-primary';
  btnExport.setAttribute('aria-haspopup', 'menu');
  btnExport.setAttribute('aria-expanded', 'false');
  btnExport.textContent = 'Gerar Ata Executiva (PDF / MD)';

  const exportMenu = document.createElement('div');
  exportMenu.className = 'export-menu';
  exportMenu.setAttribute('role', 'menu');
  exportMenu.hidden = true;

  const optPdf = document.createElement('button');
  optPdf.type = 'button';
  optPdf.className = 'export-menu-item';
  optPdf.setAttribute('role', 'menuitem');
  optPdf.textContent = 'Imprimir / Salvar PDF';

  const optMd = document.createElement('button');
  optMd.type = 'button';
  optMd.className = 'export-menu-item';
  optMd.setAttribute('role', 'menuitem');
  optMd.textContent = 'Exportar Markdown (.md)';

  const optJson = document.createElement('button');
  optJson.type = 'button';
  optJson.className = 'export-menu-item';
  optJson.setAttribute('role', 'menuitem');
  optJson.textContent = 'Exportar JSON (.json)';

  exportMenu.appendChild(optPdf);
  exportMenu.appendChild(optMd);
  exportMenu.appendChild(optJson);

  exportWrap.appendChild(btnExport);
  exportWrap.appendChild(exportMenu);

  const footerActions = document.createElement('div');
  footerActions.className = 'incident-footer-actions';

  const btnSync = document.createElement('button');
  btnSync.type = 'button';
  btnSync.className = 'btn btn-secondary btn-sync-ata';
  btnSync.textContent = 'Sincronizar (Jira / Miro)';
  btnSync.setAttribute('aria-describedby', 'sync-maturity-hint');

  const syncHintSr = document.createElement('span');
  syncHintSr.id = 'sync-maturity-hint';
  syncHintSr.className = 'sr-only';
  syncHintSr.textContent = 'Trava de maturidade: conclua a simulação até a Etapa 5 (Decisão ANPD) para habilitar a sincronização com Jira Cloud e Miro.';

  footerActions.appendChild(btnSync);
  footerActions.appendChild(syncHintSr);
  footerActions.appendChild(exportWrap);

  cardFooter.appendChild(btnExplodir);
  cardFooter.appendChild(footerActions);
  mainCard.appendChild(cardFooter);

  // Mensagem acessível da trava de maturidade (exibida ao tentar sincronizar antes da Etapa 5)
  const syncGateNotice = document.createElement('div');
  syncGateNotice.className = 'sync-gate-notice';
  syncGateNotice.setAttribute('role', 'status');
  syncGateNotice.setAttribute('aria-live', 'polite');
  syncGateNotice.hidden = true;

  const syncGateText = document.createElement('p');
  syncGateText.className = 'sync-gate-text';
  syncGateText.textContent = 'Trava de maturidade ativa: a sincronização com Jira Cloud e Miro exige concluir o roteiro até a Etapa 5 (Decisão ANPD) para consolidar o enquadramento regulatório.';

  const btnIrEtapa5 = document.createElement('button');
  btnIrEtapa5.type = 'button';
  btnIrEtapa5.className = 'btn btn-secondary btn-sm sync-gate-btn';
  btnIrEtapa5.textContent = 'Ir para Etapa 5 (Decisão ANPD) →';

  syncGateNotice.appendChild(syncGateText);
  syncGateNotice.appendChild(btnIrEtapa5);
  mainCard.appendChild(syncGateNotice);

  // Coluna Direita: 2 Cards Empilhados
  const sideCol = document.createElement('div');
  sideCol.className = 'warroom-side';

  // Card 1: Termômetro Regulatório
  const thermoCard = document.createElement('section');
  thermoCard.className = 'card thermo-card';
  thermoCard.setAttribute('aria-live', 'polite');
  thermoCard.setAttribute('aria-atomic', 'true');

  const thermoTitle = document.createElement('h3');
  thermoTitle.className = 'side-card-title';
  thermoTitle.textContent = 'Termômetro Regulatório';

  const thermoBody = document.createElement('div');
  thermoBody.className = 'thermo-body';

  thermoCard.appendChild(thermoTitle);
  thermoCard.appendChild(thermoBody);

  // Card 2: Grafo de Correlação (DAG)
  const dagCard = document.createElement('section');
  dagCard.className = 'card dag-card';

  const dagTitle = document.createElement('h3');
  dagTitle.className = 'side-card-title';
  dagTitle.textContent = 'Grafo de Correlação (DAG)';

  const dagSubtitle = document.createElement('p');
  dagSubtitle.className = 'side-card-subtitle';
  dagSubtitle.textContent = 'Conexões de Governança & CTI';

  const dagPreviewWrap = document.createElement('div');
  dagPreviewWrap.className = 'dag-preview-wrap';

  const btnExpandDag = document.createElement('button');
  btnExpandDag.type = 'button';
  btnExpandDag.className = 'dag-expand-btn';
  btnExpandDag.textContent = 'Clique para expandir em tela cheia ↗';

  dagCard.appendChild(dagTitle);
  dagCard.appendChild(dagSubtitle);
  dagCard.appendChild(dagPreviewWrap);
  dagCard.appendChild(btnExpandDag);

  sideCol.appendChild(thermoCard);
  sideCol.appendChild(dagCard);

  workspace.appendChild(mainCard);
  workspace.appendChild(sideCol);
  root.appendChild(workspace);

  function fecharMenuExport() {
    menuExportAberto = false;
    exportMenu.hidden = true;
    btnExport.setAttribute('aria-expanded', 'false');
  }

  function atualizarBotaoSync() {
    const liberado = etapaAtual === 5;
    btnSync.classList.toggle('is-maturity-locked', !liberado);
    if (liberado) {
      btnSync.removeAttribute('aria-disabled');
      btnSync.setAttribute(
        'title',
        'Sincronizar Ata validada com Jira Cloud e/ou Miro (inclui pré-visualização Dry-Run).'
      );
      syncHintSr.textContent = 'Etapa 5 concluída: sincronização com Jira Cloud e Miro liberada.';
      syncGateNotice.hidden = true;
    } else {
      btnSync.setAttribute('aria-disabled', 'true');
      btnSync.setAttribute(
        'title',
        'Trava de maturidade: conclua até a Etapa 5 (Decisão ANPD) para sincronizar com Jira ou Miro.'
      );
      syncHintSr.textContent = 'Trava de maturidade: conclua a simulação até a Etapa 5 (Decisão ANPD) para habilitar a sincronização com Jira Cloud e Miro.';
    }
  }

  function abrirModalDag(triggerEl) {
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    fecharMenuExport();
    modalDAG.abrir(contexto, triggerEl);
  }

  function abrirModalSync(triggerEl) {
    fecharMenuExport();
    if (etapaAtual !== 5) {
      syncGateNotice.hidden = false;
      btnIrEtapa5.focus();
      return;
    }
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    syncGateNotice.hidden = true;
    modalSync.abrir(contexto, triggerEl);
  }

  function renderizarStepper() {
    stepperList.replaceChildren();
    for (const etapa of ETAPAS_SIMULADOR) {
      const itemWrap = document.createElement('div');
      itemWrap.className = 'stepper-item';
      itemWrap.setAttribute('role', 'listitem');

      const isDone = etapa.numero < etapaAtual;
      const isCurrent = etapa.numero === etapaAtual;
      if (isDone) {
        itemWrap.classList.add('is-done');
      } else if (isCurrent) {
        itemWrap.classList.add('is-current');
      }

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'stepper-btn';
      if (isCurrent) {
        btn.setAttribute('aria-current', 'step');
      }
      btn.setAttribute('aria-label', `${etapa.rotulo}${isCurrent ? ' (Em Andamento)' : isDone ? ' (Concluída)' : ''}`);

      const circle = document.createElement('span');
      circle.className = 'stepper-circle';
      if (isDone) {
        circle.appendChild(criarCheckSvg());
      } else {
        circle.textContent = String(etapa.numero);
      }

      const label = document.createElement('span');
      label.className = 'stepper-label';
      label.textContent = isDone ? `${etapa.rotulo} ✓` : etapa.rotulo;

      btn.appendChild(circle);
      btn.appendChild(label);

      if (isCurrent) {
        const sub = document.createElement('span');
        sub.className = 'stepper-sub';
        sub.textContent = 'Em Andamento';
        btn.appendChild(sub);
      }

      btn.addEventListener('click', () => {
        etapaAtual = etapa.numero;
        renderizarStepper();
        renderizarAcaoEtapa();
        atualizarImpressao();
        sincronizarUrl();
      });

      itemWrap.appendChild(btn);
      stepperList.appendChild(itemWrap);
    }

    btnPrev.disabled = etapaAtual <= 1;
    const hasNextStep = etapaAtual < 5;
    btnNext.disabled = !hasNextStep;
    btnNext.classList.toggle('btn-primary', hasNextStep);
    btnNext.classList.toggle('btn-secondary', !hasNextStep);
    stepStatus.textContent = `Etapa ${etapaAtual} de 5`;
    atualizarBotaoSync();
  }

  function renderizarTagContexto(correlacao) {
    tagContextBox.replaceChildren();
    if (!tagSelecionada) {
      tagContextBox.hidden = true;
      return;
    }

    tagContextBox.hidden = false;
    const header = document.createElement('div');
    header.className = 'tag-context-header';

    const titleWrap = document.createElement('div');
    titleWrap.className = 'tag-context-title-wrap';

    const badge = document.createElement('span');
    badge.className = `badge-framework badge-framework--${tagSelecionada.pilar}`;
    badge.textContent = tagSelecionada.codigo;

    const title = document.createElement('strong');
    title.className = 'tag-context-title';
    title.textContent = tagSelecionada.nome;

    titleWrap.appendChild(badge);
    titleWrap.appendChild(title);

    const btnClose = document.createElement('button');
    btnClose.type = 'button';
    btnClose.className = 'btn-link-subtle';
    btnClose.textContent = 'Fechar';
    btnClose.addEventListener('click', () => {
      tagSelecionada = null;
      renderizarMatrizFrameworks(correlacao);
      renderizarTagContexto(correlacao);
    });

    header.appendChild(titleWrap);
    header.appendChild(btnClose);
    tagContextBox.appendChild(header);

    const desc = document.createElement('p');
    desc.className = 'tag-context-desc';
    desc.textContent = tagSelecionada.descricao;
    tagContextBox.appendChild(desc);

    if (correlacao?.acaoRecomendada) {
      const acaoP = document.createElement('p');
      acaoP.className = 'tag-context-action';
      const st = document.createElement('strong');
      st.textContent = 'Ação recomendada neste vetor: ';
      acaoP.appendChild(st);
      const textoAcao = tagSelecionada.pilar === 'lgpd'
        ? correlacao.acaoRecomendada.lgpd
        : tagSelecionada.pilar === 'cobit'
          ? correlacao.acaoRecomendada.governanca
          : correlacao.acaoRecomendada.acaoImediata;
      acaoP.appendChild(document.createTextNode(textoAcao));
      tagContextBox.appendChild(acaoP);
    }
  }

  function renderizarMatrizFrameworks(correlacao) {
    mapRows.replaceChildren();
    const linhas = [
      { chave: 'mitre', rotulo: 'MITRE ATT&CK', itens: correlacao.pilares.mitre },
      { chave: 'nist', rotulo: 'NIST CSF 2.0', itens: correlacao.pilares.nist },
      { chave: 'cobit', rotulo: 'COBIT 2019', itens: correlacao.pilares.cobit },
      { chave: 'lgpd', rotulo: 'LGPD / ANPD', itens: correlacao.pilares.lgpd },
    ];

    for (const linha of linhas) {
      const row = document.createElement('div');
      row.className = 'framework-row';

      const label = document.createElement('div');
      label.className = 'framework-row-label';
      label.textContent = linha.rotulo;

      const tagsWrap = document.createElement('div');
      tagsWrap.className = 'framework-row-tags';

      for (const entry of linha.itens) {
        const gloss = buscarGlossario(entry.codigo);
        const nomeCompleto = gloss?.nome || entry.nome || entry.codigo;
        const descricao = gloss?.descricao || entry.descricao || '';
        const nomeCurto = gloss?.nomeCurto || entry.nomeCurto || nomeCompleto;
        const labelCompleto = `${entry.codigo} — ${nomeCompleto}`;

        const btn = document.createElement('button');
        btn.type = 'button';
        const isSelected = tagSelecionada
          && tagSelecionada.pilar === linha.chave
          && tagSelecionada.codigo === entry.codigo;
        btn.className = `badge-framework badge-framework--${linha.chave} framework-tag-btn${isSelected ? ' is-selected' : ''}`;
        btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
        btn.setAttribute('title', labelCompleto);
        btn.setAttribute('aria-label', labelCompleto);
        btn.textContent = `${entry.codigo} — ${nomeCurto}`;

        btn.addEventListener('click', () => {
          if (isSelected) {
            tagSelecionada = null;
          } else {
            tagSelecionada = {
              pilar: linha.chave,
              codigo: entry.codigo,
              nome: nomeCompleto,
              descricao,
            };
          }
          renderizarMatrizFrameworks(correlacao);
          renderizarTagContexto(correlacao);
        });

        tagsWrap.appendChild(btn);
      }

      row.appendChild(label);
      row.appendChild(tagsWrap);
      mapRows.appendChild(row);
    }
  }

  function renderizarAcaoEtapa() {
    const contexto = calcularContextoAtual();
    stageBox.replaceChildren();
    if (!contexto) {
      return;
    }
    const acao = contexto.acoesEtapas.find((e) => e.numero === etapaAtual) || contexto.acoesEtapas[0];

    const header = document.createElement('div');
    header.className = 'stage-action-header';

    const title = document.createElement('strong');
    title.className = 'stage-action-title';
    title.textContent = `Ações da Etapa Atual — ${acao.numero}. ${acao.titulo}`;

    header.appendChild(title);
    if (acao.referencia) {
      const ref = document.createElement('span');
      ref.className = 'stage-action-ref';
      ref.textContent = acao.referencia;
      header.appendChild(ref);
    }

    const body = document.createElement('p');
    body.className = 'stage-action-body';
    body.textContent = acao.descricao;

    stageBox.appendChild(header);
    stageBox.appendChild(body);
  }

  function renderizarTermometro(avaliacao) {
    thermoBody.replaceChildren();
    const is5B = avaliacao.ramo === '5B';

    const box = document.createElement('div');
    box.className = `thermo-box ${is5B ? 'thermo-box--5b' : 'thermo-box--5a'}`;

    const ramoTitle = document.createElement('p');
    ramoTitle.className = 'thermo-ramo-title';
    ramoTitle.textContent = is5B
      ? 'Ramo 5B — Comunicação ANPD'
      : 'Ramo 5A — Registro Interno';
    box.appendChild(ramoTitle);

    const ramoSub = document.createElement('p');
    ramoSub.className = 'thermo-ramo-sub';
    ramoSub.textContent = is5B
      ? 'Obrigação legal de comunicação à ANPD e aos titulares'
      : 'Sem dever de comunicação externa neste enquadramento';
    box.appendChild(ramoSub);

    const prazoPill = document.createElement('span');
    prazoPill.className = `thermo-deadline-pill ${is5B ? 'thermo-deadline-pill--5b' : 'thermo-deadline-pill--5a'}`;
    if (is5B) {
      prazoPill.textContent = `Prazo: ${avaliacao.prazoDiasUteis} dias úteis${avaliacao.porteAgente === 'epp' ? ' (EPP)' : ''}`;
    } else {
      prazoPill.textContent = 'Guarda interna: 5 anos (Art. 10)';
    }
    box.appendChild(prazoPill);

    const notaInterna = document.createElement('p');
    notaInterna.className = 'thermo-internal-note';
    notaInterna.textContent = 'Registro interno circunstanciado do incidente obrigatório (mín. 5 anos).';
    box.appendChild(notaInterna);

    thermoBody.appendChild(box);

    const expl = document.createElement('p');
    expl.className = 'thermo-explanation';
    expl.textContent = avaliacao.explicacao;
    thermoBody.appendChild(expl);
  }

  function atualizarImpressao() {
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    renderizarFolhaImpressao(printContainer, construirModeloAta(contexto));
  }

  function atualizarResultadosDinamicos() {
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    for (const criterio of CRITERIOS_OBJETIVOS) {
      const input = checkboxRefs.get(criterio.chave);
      if (input) {
        input.checked = Boolean(criteriosManuais[criterio.chave]);
      }
    }
    renderizarTermometro(contexto.avaliacaoLGPD);
    renderizarAcaoEtapa();
    renderizarPreviewDAG(dagPreviewWrap, {
      item: contexto.item,
      correlacao: contexto.correlacao,
      avaliacaoLGPD: contexto.avaliacaoLGPD,
      onExpand: (el) => abrirModalDag(el),
    });
    atualizarImpressao();
  }

  function renderizarCompleto() {
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    const { item, correlacao } = contexto;

    caseSelect.value = `${origem}:${item.id}`;
    porteSelect.value = porteAgente;

    incidentTitle.textContent = `Incidente em Análise: ${item.titulo}`;

    incidentMetaRow.replaceChildren();
    const critBadge = document.createElement('span');
    critBadge.className = `badge-criticidade badge-criticidade--${item.criticidade || 'media'}`;
    critBadge.textContent = item.severidade || 'Média';
    incidentMetaRow.appendChild(critBadge);

    const metaParts = [item.id, item.fonte, `Vetor: ${correlacao.vetor}`];
    if (Array.isArray(item.cves) && item.cves.length > 0) {
      metaParts.push(item.cves.slice(0, 2).join(', '));
    }
    if (item.data) {
      metaParts.push(formatarDataCurta(item.data));
    }
    const metaSpan = document.createElement('span');
    metaSpan.className = 'incident-meta-text';
    metaSpan.textContent = metaParts.join(' • ');
    incidentMetaRow.appendChild(metaSpan);

    const linkExterno = criarLinkExternoSeguro(document, item.url, 'Fonte original ↗', 'incident-ext-link');
    if (linkExterno) {
      incidentMetaRow.appendChild(linkExterno);
    }

    renderizarStepper();
    renderizarMatrizFrameworks(correlacao);
    renderizarTagContexto(correlacao);
    atualizarResultadosDinamicos();
  }

  // Eventos
  caseSelect.addEventListener('change', () => {
    const [novaOrigem, ...resto] = caseSelect.value.split(':');
    const novoId = resto.join(':');
    if ((novaOrigem === 'caso' && casosMap.has(novoId)) || (novaOrigem === 'cenario' && cenariosMap.has(novoId))) {
      origem = novaOrigem;
      itemId = novoId;
      tagSelecionada = null;
      criteriosManuais = inferirCriteriosAutomaticos(obterItemAtual());
      renderizarCompleto();
      sincronizarUrl();
    }
  });

  porteSelect.addEventListener('change', () => {
    porteAgente = porteSelect.value === 'epp' ? 'epp' : 'geral';
    atualizarResultadosDinamicos();
    sincronizarUrl();
  });

  btnPrev.addEventListener('click', () => {
    if (etapaAtual > 1) {
      etapaAtual -= 1;
      renderizarStepper();
      renderizarAcaoEtapa();
      atualizarImpressao();
      sincronizarUrl();
    }
  });

  btnNext.addEventListener('click', () => {
    if (etapaAtual < 5) {
      etapaAtual += 1;
      renderizarStepper();
      renderizarAcaoEtapa();
      atualizarImpressao();
      sincronizarUrl();
    }
  });

  btnRestore.addEventListener('click', () => {
    criteriosManuais = inferirCriteriosAutomaticos(obterItemAtual());
    atualizarResultadosDinamicos();
  });

  btnExplodir.addEventListener('click', () => abrirModalDag(btnExplodir));
  btnExpandDag.addEventListener('click', () => abrirModalDag(btnExpandDag));
  btnSync.addEventListener('click', () => abrirModalSync(btnSync));
  btnIrEtapa5.addEventListener('click', () => {
    etapaAtual = 5;
    syncGateNotice.hidden = true;
    renderizarStepper();
    renderizarAcaoEtapa();
    atualizarImpressao();
    sincronizarUrl();
    btnSync.focus();
  });

  btnExport.addEventListener('click', (event) => {
    event.stopPropagation();
    menuExportAberto = !menuExportAberto;
    exportMenu.hidden = !menuExportAberto;
    btnExport.setAttribute('aria-expanded', menuExportAberto ? 'true' : 'false');
    if (menuExportAberto) {
      optPdf.focus();
    }
  });

  optPdf.addEventListener('click', () => {
    fecharMenuExport();
    atualizarImpressao();
    window.print();
  });

  optMd.addEventListener('click', () => {
    fecharMenuExport();
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    const md = gerarAtaMarkdown(contexto);
    const nome = sugerirNomeArquivoAta(contexto.item, 'md');
    dispararDownload(md, 'text/markdown;charset=utf-8', nome);
  });

  optJson.addEventListener('click', () => {
    fecharMenuExport();
    const contexto = calcularContextoAtual();
    if (!contexto) {
      return;
    }
    const json = gerarAtaJson(contexto);
    const nome = sugerirNomeArquivoAta(contexto.item, 'json');
    dispararDownload(json, 'application/json;charset=utf-8', nome);
  });

  document.addEventListener('click', (event) => {
    if (menuExportAberto && !exportWrap.contains(event.target)) {
      fecharMenuExport();
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && menuExportAberto) {
      fecharMenuExport();
      btnExport.focus();
    }
  });

  renderizarCompleto();

  return {
    renderizarCompleto,
    atualizarEstadoDaRota(params = {}) {
      let mudou = false;
      if (params.origem === 'caso' && params.id && casosMap.has(params.id)) {
        if (store.getState().activeCasoId !== params.id) {
          store.setState({ activeCasoId: params.id });
        }
        if (origem !== 'caso' || itemId !== params.id) {
          origem = 'caso';
          itemId = params.id;
          criteriosManuais = inferirCriteriosAutomaticos(obterItemAtual());
          tagSelecionada = null;
          mudou = true;
        }
      } else if (params.origem === 'cenario' && params.id && cenariosMap.has(params.id)) {
        if (origem !== 'cenario' || itemId !== params.id) {
          origem = 'cenario';
          itemId = params.id;
          criteriosManuais = inferirCriteriosAutomaticos(obterItemAtual());
          tagSelecionada = null;
          mudou = true;
        }
      }
      if (params.etapa) {
        const e = Number(params.etapa);
        if (Number.isInteger(e) && e >= 1 && e <= 5 && e !== etapaAtual) {
          etapaAtual = e;
          mudou = true;
        }
      }
      if (params.porte && (params.porte === 'geral' || params.porte === 'epp') && params.porte !== porteAgente) {
        porteAgente = params.porte;
        mudou = true;
      }
      if (mudou) {
        renderizarCompleto();
      }
    },
  };
}
