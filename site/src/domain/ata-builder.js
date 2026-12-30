/**
 * Motor puro para geração da Ata Executiva de Decisão de Crise (modelo JSON e Markdown).
 * Reutiliza lgpd-engine.js, correlation.js e sanitize.js sem duplicar regras de negócio.
 */

import {
  avaliarIncidenteLGPD,
  CRITERIOS_OBJETIVOS,
  DATA_BASE_NORMATIVA,
  NORMATIVA_REFERENCIA,
} from './lgpd-engine.js';
import { correlacionarCaso } from './correlation.js';
import { sanitizarNomeArquivo, sanitizarUrlExterna } from '../core/sanitize.js';

export const ETAPAS_SIMULADOR = Object.freeze([
  Object.freeze({ numero: 1, chave: 'deteccao', titulo: 'Detecção', rotulo: '1. Detecção' }),
  Object.freeze({ numero: 2, chave: 'contencao', titulo: 'Contenção', rotulo: '2. Contenção' }),
  Object.freeze({ numero: 3, chave: 'analise', titulo: 'Análise', rotulo: '3. Análise' }),
  Object.freeze({ numero: 4, chave: 'governanca', titulo: 'Governança', rotulo: '4. Governança' }),
  Object.freeze({ numero: 5, chave: 'decisao', titulo: 'Decisão ANPD', rotulo: '5. Decisão ANPD' }),
]);

export const AVISO_EDUCACIONAL =
  'Aviso educacional: documento gerado localmente como apoio à decisão e simulação executiva de crises. Não substitui assessoria jurídica especializada nem constitui protocolo oficial perante a ANPD. Data-base normativa: Dezembro/2026.';

function normalizarEtapa(etapaAtual) {
  const num = Number(etapaAtual);
  if (Number.isInteger(num) && num >= 1 && num <= 5) {
    return num;
  }
  return 3;
}

function sanitizarListaPilares(lista = []) {
  return (Array.isArray(lista) ? lista : []).map((entry) => ({
    codigo: String(entry.codigo ?? ''),
    nome: String(entry.nome ?? entry.codigo ?? ''),
    descricao: String(entry.descricao ?? ''),
  }));
}

function normalizarAcoesEtapas(acoesEtapas = []) {
  if (!Array.isArray(acoesEtapas) || acoesEtapas.length === 0) {
    return ETAPAS_SIMULADOR.map((etapa) => ({
      numero: etapa.numero,
      titulo: etapa.titulo,
      descricao: `Executar atividades de ${etapa.titulo.toLowerCase()} conforme o plano de resposta a incidentes.`,
      referencia: '',
    }));
  }
  return acoesEtapas.map((acao, idx) => ({
    numero: Number(acao.numero ?? idx + 1),
    titulo: String(acao.titulo ?? ETAPAS_SIMULADOR[idx]?.titulo ?? `Etapa ${idx + 1}`),
    descricao: String(acao.descricao ?? ''),
    referencia: String(acao.referencia ?? ''),
  }));
}

/**
 * Constrói o modelo estruturado (JSON-safe) da Ata Executiva.
 */
export function construirModeloAta(contexto = {}) {
  const item = contexto.item ?? {};
  const origem = contexto.origem === 'cenario' ? 'cenario' : 'caso';
  const criteriosInput = contexto.criteriosInput ?? {};
  const correlacao = contexto.correlacao ?? correlacionarCaso(item);
  const avaliacao = contexto.avaliacaoLGPD ?? avaliarIncidenteLGPD(criteriosInput);
  const etapaAtual = normalizarEtapa(contexto.etapaAtual);
  const geradoEm = contexto.geradoEm ?? new Date().toISOString();
  const auditoria = contexto.auditoria ?? null;

  const urlSegura = sanitizarUrlExterna(item.url);
  const porteRotulo = avaliacao.porteAgente === 'epp'
    ? 'Agente de pequeno porte (EPP) — prazo em dobro'
    : 'Regra geral';

  const criteriosAvaliados = CRITERIOS_OBJETIVOS.map((criterio) => ({
    chave: criterio.chave,
    codigo: criterio.codigo,
    rotulo: criterio.rotulo,
    referencia: criterio.referencia,
    marcado: criteriosInput[criterio.chave] === true
      || avaliacao.criteriosAtendidos.some((c) => c.chave === criterio.chave),
  }));

  return {
    versaoDocumento: '2.0',
    tipoDocumento: 'Ata Executiva de Simulação e Decisão de Crise',
    geradoEm,
    dataBaseNormativa: DATA_BASE_NORMATIVA,
    referenciaNormativa: NORMATIVA_REFERENCIA,
    origem,
    etapaAtual,
    incidente: {
      id: String(item.id ?? 'sem-id'),
      titulo: String(item.titulo ?? 'Incidente sem título'),
      fonte: String(item.fonte ?? (origem === 'cenario' ? 'Cenário Guiado GRC' : 'Base auditada')),
      data: String(item.data ?? ''),
      vetor: String(correlacao.vetor ?? item.vetor ?? 'vuln'),
      criticidade: String(item.criticidade ?? 'media'),
      severidade: String(item.severidade ?? 'Média'),
      cves: Array.isArray(item.cves) ? item.cves.map(String) : [],
      regiao: item.regiao ? String(item.regiao) : null,
      resumo: item.resumo ? String(item.resumo) : '',
      urlReferencia: urlSegura,
    },
    decisaoRegulatoria: {
      ramo: avaliacao.ramo,
      tituloRamo: avaliacao.ramo === '5B'
        ? 'Ramo 5B — Comunicação ANPD e Titulares'
        : 'Ramo 5A — Registro Interno',
      comunicarANPD: avaliacao.comunicarANPD,
      comunicarTitulares: avaliacao.comunicarTitulares,
      riscoRelevante: avaliacao.riscoRelevante,
      porteAgente: avaliacao.porteAgente,
      porteRotulo,
      prazoDiasUteis: avaliacao.prazoDiasUteis,
      prazoComplementacaoDiasUteis: avaliacao.prazoComplementacaoDiasUteis,
      registroInternoObrigatorio: avaliacao.registroInternoObrigatorio,
      prazoGuardaRegistroAnos: avaliacao.prazoGuardaRegistroAnos,
      criterioDecisivo: avaliacao.criterioDecisivo,
      notaRegistroInterno: avaliacao.notaRegistroInterno,
      explicacao: avaliacao.explicacao,
      criteriosAvaliados,
    },
    mapeamento: {
      mitre: sanitizarListaPilares(correlacao.pilares?.mitre),
      nist: sanitizarListaPilares(correlacao.pilares?.nist),
      cobit: sanitizarListaPilares(correlacao.pilares?.cobit),
      lgpd: sanitizarListaPilares(correlacao.pilares?.lgpd),
    },
    acaoRecomendada: {
      titulo: String(correlacao.acaoRecomendada?.titulo ?? ''),
      acaoImediata: String(correlacao.acaoRecomendada?.acaoImediata ?? ''),
      governanca: String(correlacao.acaoRecomendada?.governanca ?? ''),
      lgpd: String(correlacao.acaoRecomendada?.lgpd ?? ''),
    },
    etapas: normalizarAcoesEtapas(contexto.acoesEtapas),
    auditoria: auditoria
      ? {
          valida: Boolean(auditoria.valida),
          totalBlocos: Number(auditoria.totalBlocos ?? 0),
          ultimaAtualizacao: String(auditoria.ultimaAtualizacao ?? ''),
        }
      : null,
    avisoEducacional: AVISO_EDUCACIONAL,
  };
}

function formatarListaPilarMd(nomePilar, itens) {
  if (!Array.isArray(itens) || itens.length === 0) {
    return `- **${nomePilar}:** nenhum código mapeado.`;
  }
  const linhas = itens.map((item) => `  - \`${item.codigo}\` — ${item.nome}: ${item.descricao}`);
  return `- **${nomePilar}:**\n${linhas.join('\n')}`;
}

/**
 * Gera a Ata Executiva em formato Markdown estruturado.
 */
export function gerarAtaMarkdown(contexto = {}) {
  const modelo = construirModeloAta(contexto);
  const { incidente, decisaoRegulatoria, mapeamento, acaoRecomendada, etapas, auditoria } = modelo;
  const prazoTexto = decisaoRegulatoria.prazoDiasUteis !== null
    ? `${decisaoRegulatoria.prazoDiasUteis} dias úteis (${decisaoRegulatoria.porteRotulo})`
    : 'Não aplicável (sem dever de comunicação externa neste enquadramento)';

  const complementacaoTexto = decisaoRegulatoria.prazoComplementacaoDiasUteis !== null
    ? `${decisaoRegulatoria.prazoComplementacaoDiasUteis} dias úteis`
    : 'Não aplicável';

  const criteriosMd = decisaoRegulatoria.criteriosAvaliados
    .map((c) => `- [${c.marcado ? 'x' : ' '}] **${c.rotulo}** (${c.referencia})`)
    .join('\n');

  const etapasMd = etapas
    .map((e) => {
      const marcador = e.numero === modelo.etapaAtual ? ' *(etapa atual)*' : '';
      const ref = e.referencia ? ` — _${e.referencia}_` : '';
      return `${e.numero}. **${e.titulo}**${marcador}: ${e.descricao}${ref}`;
    })
    .join('\n');

  const linhas = [
    '# Ata Executiva — Observatório CTI & GRC v2',
    '',
    `> **Incidente:** ${incidente.titulo}`,
    `> **ID:** \`${incidente.id}\` | **Origem:** ${modelo.origem === 'cenario' ? 'Cenário guiado' : 'Caso real auditado'} | **Fonte:** ${incidente.fonte}`,
    `> **Severidade:** ${incidente.severidade} | **Vetor:** ${incidente.vetor} | **Data do registro:** ${incidente.data || 'N/A'}`,
    incidente.cves.length > 0 ? `> **CVEs:** ${incidente.cves.join(', ')}` : null,
    incidente.urlReferencia ? `> **Referência externa:** ${incidente.urlReferencia}` : null,
    `> **Gerado em:** ${modelo.geradoEm} | **Data-base normativa:** ${modelo.dataBaseNormativa}`,
    '',
    '## 1. Decisão Regulatória LGPD / ANPD',
    '',
    `- **Enquadramento:** **${decisaoRegulatoria.tituloRamo}**`,
    `- **Comunicar ANPD:** ${decisaoRegulatoria.comunicarANPD ? 'Sim' : 'Não'}`,
    `- **Comunicar titulares:** ${decisaoRegulatoria.comunicarTitulares ? 'Sim' : 'Não'}`,
    `- **Prazo inicial:** ${prazoTexto}`,
    `- **Prazo de complementação:** ${complementacaoTexto}`,
    `- **Registro interno obrigatório:** Sim — guarda mínima de ${decisaoRegulatoria.prazoGuardaRegistroAnos} anos (Art. 10 Res. CD/ANPD nº 15/2024)`,
    `- **Critério decisivo:** \`${decisaoRegulatoria.criterioDecisivo}\``,
    '',
    `**Fundamentação:** ${decisaoRegulatoria.explicacao}`,
    '',
    `> ${decisaoRegulatoria.notaRegistroInterno}`,
    '',
    '## 2. Critérios Objetivos Avaliados (Res. CD/ANPD nº 15/2024)',
    '',
    criteriosMd,
    '',
    '## 3. Mapeamento Multidisciplinar de Controles & Vetores',
    '',
    formatarListaPilarMd('MITRE ATT&CK', mapeamento.mitre),
    formatarListaPilarMd('NIST CSF 2.0', mapeamento.nist),
    formatarListaPilarMd('COBIT 2019', mapeamento.cobit),
    formatarListaPilarMd('LGPD / ANPD', mapeamento.lgpd),
    '',
    '## 4. Ações Recomendadas por Vetor',
    '',
    `- **Ação imediata:** ${acaoRecomendada.acaoImediata}`,
    `- **Governança:** ${acaoRecomendada.governanca}`,
    `- **Orientação LGPD:** ${acaoRecomendada.lgpd}`,
    '',
    '## 5. Roteiro das 5 Etapas de Crise',
    '',
    etapasMd,
    '',
    '## 6. Integridade da Cadeia de Auditoria SHA-256',
    '',
    auditoria
      ? `- **Status:** ${auditoria.valida ? 'Cadeia íntegra' : 'Falha de integridade'} (${auditoria.totalBlocos} blocos)${auditoria.ultimaAtualizacao ? ` — Última atualização: ${auditoria.ultimaAtualizacao}` : ''}`
      : '- **Status:** Verificação não anexada nesta exportação.',
    '',
    '---',
    '',
    `_${modelo.avisoEducacional}_`,
    '',
  ];

  return linhas.filter((linha) => linha !== null).join('\n');
}

/**
 * Gera a Ata Executiva serializada em JSON formatado.
 */
export function gerarAtaJson(contexto = {}) {
  return JSON.stringify(construirModeloAta(contexto), null, 2);
}

/**
 * Sugere nome seguro para download de arquivo da Ata Executiva.
 */
export function sugerirNomeArquivoAta(item, extensao = 'md') {
  const identificador = item && item.id ? String(item.id) : 'incidente';
  return sanitizarNomeArquivo(`ata-executiva-${identificador}`, extensao);
}
