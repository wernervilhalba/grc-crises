/**
 * Motor puro de decisão regulatória baseado no Art. 48 da LGPD (Lei nº 13.709/2018)
 * e na Resolução CD/ANPD nº 15/2024 (Regulamento de Comunicação de Incidente de Segurança).
 * Data-base normativa: Dezembro/2026.
 */

export const DATA_BASE_NORMATIVA = 'Dezembro/2026';
export const NORMATIVA_REFERENCIA =
  'LGPD Art. 48 e Resolução CD/ANPD nº 15/2024 (Data-base: Dezembro/2026)';

export const PRAZO_REGRA_GERAL_DIAS_UTEIS = 3;
export const PRAZO_EPP_DIAS_UTEIS = 6;
export const PRAZO_COMPLEMENTACAO_DIAS_UTEIS = 20;
export const PRAZO_GUARDA_REGISTRO_ANOS = 5;

export const NOTA_REGISTRO_INTERNO =
  'Registro interno obrigatório por no mínimo 5 anos (Art. 10 da Res. CD/ANPD nº 15/2024), inclusive quando não houver dever de comunicação externa.';

export const CRITERIOS_OBJETIVOS = Object.freeze([
  Object.freeze({
    chave: 'dadosSensiveisOuVulneraveis',
    codigo: 'ART5_I_SENSIVEIS',
    rotulo: 'Dados sensíveis ou de crianças/adolescentes/idosos',
    referencia: 'Art. 5º, I e II — Res. CD/ANPD nº 15/2024',
  }),
  Object.freeze({
    chave: 'dadosFinanceirosOuSigilo',
    codigo: 'ART5_III_FINANCEIROS',
    rotulo: 'Dados financeiros ou protegidos por sigilo legal, judicial ou profissional',
    referencia: 'Art. 5º, III — Res. CD/ANPD nº 15/2024',
  }),
  Object.freeze({
    chave: 'dadosAutenticacao',
    codigo: 'ART5_IV_AUTENTICACAO',
    rotulo: 'Dados de autenticação (credenciais, senhas, tokens, chaves)',
    referencia: 'Art. 5º, IV — Res. CD/ANPD nº 15/2024',
  }),
  Object.freeze({
    chave: 'largaEscala',
    codigo: 'ART5_V_LARGA_ESCALA',
    rotulo: 'Tratamento em larga escala ou volume expressivo de titulares',
    referencia: 'Art. 5º, V — Res. CD/ANPD nº 15/2024',
  }),
]);

function normalizarPorte(entrada) {
  if (entrada.ehEpp === true) {
    return 'epp';
  }
  const porte = String(entrada.porteAgente ?? 'geral').trim().toLowerCase();
  return porte === 'epp' ? 'epp' : 'geral';
}

export function avaliarIncidenteLGPD(entrada = {}) {
  const envolveDadosPessoais = entrada.envolveDadosPessoais !== false;
  const afetaInteressesDireitos = entrada.afetaInteressesDireitos !== false;
  const criptografiaEficaz = entrada.criptografiaEficaz === true;
  const indisponibilidadeGrave = entrada.indisponibilidadeGrave === true;
  const porteAgente = normalizarPorte(entrada);

  const criteriosAtendidos = CRITERIOS_OBJETIVOS.filter((c) => entrada[c.chave] === true).map(
    (c) => ({ ...c })
  );

  const base = {
    dataBaseNormativa: DATA_BASE_NORMATIVA,
    referencia: NORMATIVA_REFERENCIA,
    porteAgente,
    criteriosAtendidos,
    registroInternoObrigatorio: true,
    prazoGuardaRegistroAnos: PRAZO_GUARDA_REGISTRO_ANOS,
    notaRegistroInterno: NOTA_REGISTRO_INTERNO,
    mitigadoPorCriptografia: false,
  };

  if (!envolveDadosPessoais) {
    return {
      ...base,
      ramo: '5A',
      comunicarANPD: false,
      comunicarTitulares: false,
      prazoDiasUteis: null,
      prazoComplementacaoDiasUteis: null,
      riscoRelevante: false,
      criterioDecisivo: 'sem_dados_pessoais',
      explicacao:
        'Não há violação de dados pessoais identificada; afasta-se a comunicação obrigatória do Art. 48 da LGPD, mantendo-se o registro interno por 5 anos (Ramo 5A).',
    };
  }

  if (criptografiaEficaz && !indisponibilidadeGrave) {
    return {
      ...base,
      ramo: '5A',
      comunicarANPD: false,
      comunicarTitulares: false,
      prazoDiasUteis: null,
      prazoComplementacaoDiasUteis: null,
      riscoRelevante: false,
      mitigadoPorCriptografia: true,
      criterioDecisivo: 'criptografia_eficaz',
      explicacao:
        'A criptografia protetiva eficaz mantida pelo controlador (sem indisponibilidade grave) torna os dados ininteligíveis a terceiros não autorizados, mitigando risco relevante e direcionando para o Ramo 5A. Criptografia maliciosa de ransomware não se enquadra nesta mitigação.',
    };
  }

  if (!afetaInteressesDireitos) {
    return {
      ...base,
      ramo: '5A',
      comunicarANPD: false,
      comunicarTitulares: false,
      prazoDiasUteis: null,
      prazoComplementacaoDiasUteis: null,
      riscoRelevante: false,
      criterioDecisivo: 'sem_impacto_significativo',
      explicacao:
        'Não foi caracterizado potencial de afetar significativamente os interesses e direitos fundamentais dos titulares; segue no Ramo 5A com registro interno por 5 anos.',
    };
  }

  if (criteriosAtendidos.length > 0) {
    const prazoDiasUteis =
      porteAgente === 'epp' ? PRAZO_EPP_DIAS_UTEIS : PRAZO_REGRA_GERAL_DIAS_UTEIS;
    const nomesCriterios = criteriosAtendidos.map((c) => c.rotulo).join('; ');
    const etiquetaPorte =
      porteAgente === 'epp'
        ? 'agente de tratamento de pequeno porte (EPP — prazo em dobro)'
        : 'regra geral';

    return {
      ...base,
      ramo: '5B',
      comunicarANPD: true,
      comunicarTitulares: true,
      prazoDiasUteis,
      prazoComplementacaoDiasUteis: PRAZO_COMPLEMENTACAO_DIAS_UTEIS,
      riscoRelevante: true,
      criterioDecisivo: criteriosAtendidos[0].chave,
      explicacao: `Enquadramento no Ramo 5B por risco relevante (${criteriosAtendidos.length} critério(s) objetivo(s) do Art. 5º: ${nomesCriterios}). Comunicar ANPD e titulares em até ${prazoDiasUteis} dias úteis (${etiquetaPorte}), com complementação em até ${PRAZO_COMPLEMENTACAO_DIAS_UTEIS} dias úteis.`,
    };
  }

  return {
    ...base,
    ramo: '5A',
    comunicarANPD: false,
    comunicarTitulares: false,
    prazoDiasUteis: null,
    prazoComplementacaoDiasUteis: null,
    riscoRelevante: false,
    criterioDecisivo: 'nenhum_criterio_objetivo',
    explicacao:
      'Nenhum dos 4 critérios objetivos do Art. 5º da Res. CD/ANPD nº 15/2024 foi atingido. Segue no Ramo 5A com registro interno documentado por no mínimo 5 anos e reavaliação caso surjam novos indícios.',
  };
}
