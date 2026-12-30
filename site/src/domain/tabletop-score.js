/**
 * Motor puro de avaliação e pistas pedagógicas para o Desafio Tabletop GRC.
 * Não revela o texto literal de nenhum card nas pistas geradas.
 */

const PENALIDADE_RAMO_INATIVO = 15;
const PENALIDADE_DISTRATOR = 5;

export function classificarFaixa(pontuacao) {
  const nota = Number.isFinite(pontuacao) ? pontuacao : 0;
  if (nota >= 80) {
    return {
      codigo: 'alta',
      rotulo: 'Prontidão Elevada',
      resumo: 'Sequência de resposta, governança e decisão LGPD alinhadas às boas práticas.',
    };
  }
  if (nota >= 50) {
    return {
      codigo: 'parcial',
      rotulo: 'Prontidão Parcial',
      resumo: 'Há acertos relevantes, mas pontos críticos de ordem, contenção ou enquadramento exigem ajuste.',
    };
  }
  return {
    codigo: 'baixa',
    rotulo: 'Prontidão Crítica',
    resumo: 'Revisar a sequência de resposta a incidentes, controles de contenção e rito regulatório LGPD/ANPD.',
  };
}

function criarMapaCards(cenario) {
  const mapa = new Map();
  for (const card of cenario?.cards ?? []) {
    mapa.set(card.id, card);
  }
  return mapa;
}

export function avaliarTabletop(cenario, alocacoes = {}) {
  if (!cenario || !Array.isArray(cenario.slots) || !Array.isArray(cenario.cards)) {
    throw new Error('Cenário tabletop inválido.');
  }

  const cardsPorId = criarMapaCards(cenario);
  const slotsEsperados = cenario.slots.filter((s) => s.card_correto_id !== null);
  const totalEsperados = slotsEsperados.length;

  let acertos = 0;
  let errosDistratores = 0;
  let erroRamoLGPD = false;
  const detalhes = [];

  for (const slot of cenario.slots) {
    const cardId = alocacoes?.[slot.id] ?? null;
    const card = cardId ? cardsPorId.get(cardId) ?? null : null;

    if (slot.card_correto_id === null) {
      if (card) {
        erroRamoLGPD = true;
        if (card.tipo === 'distrator') {
          errosDistratores += 1;
        }
        detalhes.push({
          slotId: slot.id,
          titulo: slot.titulo,
          status: 'ramo_indevido',
          correto: false,
          cardId: card.id,
          feedback:
            card.porque_nao_condiz ||
            'Este ramo LGPD não se aplica ao cenário selecionado.',
        });
      } else {
        detalhes.push({
          slotId: slot.id,
          titulo: slot.titulo,
          status: 'ramo_inativo_correto',
          correto: true,
          cardId: null,
          feedback: 'Correto: este ramo permanece sem ação para o cenário analisado.',
        });
      }
      continue;
    }

    if (!card) {
      detalhes.push({
        slotId: slot.id,
        titulo: slot.titulo,
        status: 'vazio',
        correto: false,
        cardId: null,
        feedback: `Etapa pendente. Referência recomendada: ${slot.referencia}.`,
      });
      continue;
    }

    if (card.id === slot.card_correto_id) {
      acertos += 1;
      detalhes.push({
        slotId: slot.id,
        titulo: slot.titulo,
        status: 'correto',
        correto: true,
        cardId: card.id,
        feedback: card.justificativa || 'Alocação correta para esta etapa.',
      });
      continue;
    }

    if (card.tipo === 'distrator') {
      errosDistratores += 1;
      detalhes.push({
        slotId: slot.id,
        titulo: slot.titulo,
        status: 'distrator',
        correto: false,
        cardId: card.id,
        feedback: card.justificativa || card.porque_nao_condiz || 'Ação inadequada (distrator).',
      });
      continue;
    }

    detalhes.push({
      slotId: slot.id,
      titulo: slot.titulo,
      status: 'ordem_incorreta',
      correto: false,
      cardId: card.id,
      feedback:
        card.porque_nao_condiz ||
        `Esta ação pertence a outra etapa do fluxo de crise (${slot.titulo}).`,
    });
  }

  const baseScore = totalEsperados > 0 ? (acertos / totalEsperados) * 100 : 0;
  const penalidadeRamo = erroRamoLGPD ? PENALIDADE_RAMO_INATIVO : 0;
  const penalidadeDistrator = errosDistratores * PENALIDADE_DISTRATOR;
  const pontuacaoBruta = Math.round(baseScore - penalidadeRamo - penalidadeDistrator);
  const pontuacao = Math.max(0, Math.min(100, pontuacaoBruta));
  const faixa = classificarFaixa(pontuacao);

  return {
    cenarioId: cenario.id,
    lgpdEsperado: cenario.lgpd_esperado,
    pontuacao,
    faixa,
    acertos,
    totalEsperados,
    errosDistratores,
    erroRamoLGPD,
    detalhes,
  };
}

function sanitizarPista(texto, textosCards) {
  let resultado = String(texto || '');
  for (const literal of textosCards) {
    if (literal && literal.length >= 12 && resultado.includes(literal)) {
      resultado = resultado.replaceAll(literal, '[ação da etapa]');
    }
  }
  return resultado;
}

const DICAS_POR_SLOT = {
  n1: 'Na fase inicial, priorize confirmar indicadores técnicos de comprometimento e formalizar o marco de ciência antes de agir.',
  n2: 'Antes de recuperar serviços, interrompa a propagação ativa e preserve evidências voláteis e trilhas de auditoria.',
  n3: 'Retome a operação somente após validar integridade e isolamento, garantindo alinhamento com RTO/RPO.',
  n4: 'Consolide o impacto entre TI, Jurídico, Encarregado (DPO) e Diretoria antes de qualquer posicionamento externo.',
  dlgpd: 'Aplique os critérios objetivos do Art. 5º da Res. CD/ANPD nº 15/2024 para definir se há risco relevante aos titulares.',
  n5a: 'Sem risco relevante aos titulares, o desfecho permanece no registro interno documentado por no mínimo 5 anos (Art. 10).',
  n5b: 'Com risco relevante confirmado, observe a comunicação à ANPD e aos titulares no prazo legal (3 dias úteis; 6 dias EPP).',
};

export function gerarPistasGRC(cenario, alocacoes = {}, maxPistas = 3) {
  if (!cenario || !Array.isArray(cenario.slots) || !Array.isArray(cenario.cards)) {
    return [];
  }

  const limite = Math.max(0, Math.min(3, Number(maxPistas) || 3));
  if (limite === 0) {
    return [];
  }

  const cardsPorId = criarMapaCards(cenario);
  const textosCards = cenario.cards.map((c) => c.texto);
  const pistas = [];
  const usadas = new Set();

  function adicionar(pista) {
    if (pistas.length >= limite) {
      return;
    }
    const limpa = sanitizarPista(pista, textosCards);
    if (!usadas.has(limpa)) {
      usadas.add(limpa);
      pistas.push(limpa);
    }
  }

  // Prioridade 1: erro de ramo LGPD inativo
  for (const slot of cenario.slots) {
    if (slot.card_correto_id === null && alocacoes?.[slot.id]) {
      const esperado = String(cenario.lgpd_esperado || '').toUpperCase();
      adicionar(
        `Revisão regulatória (${slot.titulo}): verifique os critérios do Art. 5º da Res. 15/2024; apenas o ramo ${esperado} deve receber decisão neste cenário.`
      );
    }
  }

  // Prioridade 2: distratores posicionados
  for (const slot of cenario.slots) {
    const cardId = alocacoes?.[slot.id];
    const card = cardId ? cardsPorId.get(cardId) : null;
    if (card && card.tipo === 'distrator') {
      adicionar(
        `Atenção em "${slot.titulo}" (${slot.referencia}): há uma prática de alto risco que contradiz governança, preservação forense ou obrigação legal.`
      );
    }
  }

  // Prioridade 3: etapas com ordem trocada
  for (const slot of cenario.slots) {
    if (slot.card_correto_id === null) {
      continue;
    }
    const cardId = alocacoes?.[slot.id];
    const card = cardId ? cardsPorId.get(cardId) : null;
    if (card && card.tipo !== 'distrator' && card.id !== slot.card_correto_id) {
      const dica = DICAS_POR_SLOT[slot.id] ?? 'Reavalie a sequência lógica entre detecção, contenção, continuidade e governança.';
      adicionar(`Ordem em "${slot.titulo}" (${slot.referencia}): ${dica}`);
    }
  }

  // Prioridade 4: etapas ainda vazias
  for (const slot of cenario.slots) {
    if (slot.card_correto_id === null || alocacoes?.[slot.id]) {
      continue;
    }
    const dica = DICAS_POR_SLOT[slot.id] ?? 'Consulte os controles de referência desta etapa.';
    adicionar(`Etapa "${slot.titulo}" (${slot.referencia}): ${dica}`);
  }

  // Caso tudo esteja correto, ainda pode retornar orientação de consolidação se houver espaço
  if (pistas.length === 0) {
    adicionar(
      `Fluxo consistente com o ramo ${String(cenario.lgpd_esperado || '').toUpperCase()}. Revise a trilha documental e o registro interno obrigatório de 5 anos (Art. 10 Res. 15/2024).`
    );
  }

  return pistas.slice(0, limite);
}
