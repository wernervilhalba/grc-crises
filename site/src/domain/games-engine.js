/**
 * Motor puro de jogos dinâmicos da Aba 2 (v2.1):
 * - Quiz Situacional GRC (múltipla escolha A–D)
 * - Pareamento de Frameworks (Código ↔ Significado/Descrição curta)
 *
 * Reutiliza integralmente lgpd-engine.js e correlation.js sem duplicar regras
 * e aceita função PRNG opcional (`rng`) para determinismo em testes.
 */

import {
  GLOSSARIO,
  buscarGlossario,
  correlacionarCaso,
} from './correlation.js';
import {
  PRAZO_COMPLEMENTACAO_DIAS_UTEIS,
  PRAZO_EPP_DIAS_UTEIS,
  PRAZO_GUARDA_REGISTRO_ANOS,
  PRAZO_REGRA_GERAL_DIAS_UTEIS,
  avaliarIncidenteLGPD,
} from './lgpd-engine.js';

export const DIFICULDADES_PAREAMENTO = Object.freeze([6, 8, 10]);

export const PILAR_LABELS_JOGO = Object.freeze({
  mitre: 'MITRE',
  nist: 'NIST',
  cobit: 'COBIT',
  lgpd: 'LGPD',
});

const LETRAS = Object.freeze(['A', 'B', 'C', 'D']);

// Mapeamento técnico curado MITRE ATT&CK → controles NIST CSF 2.0 mais aderentes
const MAPA_MITRE_NIST = Object.freeze({
  T1059: ['DE.CM', 'PR.PS', 'RS.MI'],
  T1068: ['PR.PS', 'ID.RA', 'RS.MI'],
  T1078: ['PR.AA', 'DE.CM', 'RS.MI'],
  T1110: ['PR.AA', 'DE.CM', 'PR.IR'],
  T1190: ['PR.PS', 'ID.RA', 'RS.MI'],
  T1195: ['GV.SC', 'ID.RA', 'DE.CM'],
  T1199: ['GV.SC', 'PR.AA', 'DE.CM'],
  T1486: ['RC.RP', 'RS.MI', 'PR.DS'],
  T1490: ['RC.RP', 'PR.DS', 'PR.IR'],
  T1498: ['PR.IR', 'RS.MI', 'DE.CM'],
  T1530: ['PR.DS', 'DE.AE', 'PR.AA'],
  T1566: ['PR.AA', 'DE.CM', 'RS.CO'],
  T1567: ['PR.DS', 'DE.AE', 'RS.MI'],
});

// Relacionamento de governança COBIT 2019 por vetor de incidente
const MAPA_VETOR_COBIT = Object.freeze({
  ransomware: {
    codigo: 'DSS04',
    motivo: 'gerencia planos de continuidade, RTO/RPO e restauração testada via backups íntegros',
  },
  vuln: {
    codigo: 'BAI06',
    motivo: 'controla mudanças emergenciais e aplicação tempestiva de patches críticos',
  },
  vazamento: {
    codigo: 'APO14',
    motivo: 'governa classificação, qualidade e proteção do ciclo de vida dos ativos de dados',
  },
  phishing: {
    codigo: 'DSS05',
    motivo: 'opera controles técnicos de proteção contra acesso indevido, malware e abuso de credenciais',
  },
  supply: {
    codigo: 'APO10',
    motivo: 'governa contratos, SLAs de segurança e avaliação contínua de fornecedores e terceiros',
  },
});

const TODOS_GLOSSARIO = Object.values(GLOSSARIO);

function resolverRng(rng) {
  return typeof rng === 'function' ? rng : Math.random;
}

function embaralhar(lista, rng = Math.random) {
  const random = resolverRng(rng);
  const copia = Array.isArray(lista) ? [...lista] : [];
  for (let i = copia.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [copia[i], copia[j]] = [copia[j], copia[i]];
  }
  return copia;
}

function normalizarEscopo(escopo) {
  return String(escopo || '').trim().toLowerCase() === 'geral' ? 'geral' : 'caso';
}

function normalizarDificuldade(pares) {
  const num = Number(pares);
  return DIFICULDADES_PAREAMENTO.includes(num) ? num : 6;
}

function formatarEntradaCurta(entrada) {
  if (!entrada) {
    return '';
  }
  return `${entrada.codigo} — ${entrada.nome}`;
}

function resumirDefinicao(entrada, limite = 78) {
  if (!entrada) {
    return '';
  }
  const base = String(entrada.nome || '').trim();
  const desc = String(entrada.descricao || '').trim();
  if (!base) {
    return desc.length > limite ? `${desc.slice(0, limite - 1).trim()}…` : desc;
  }
  if (base.length >= 46 || !desc) {
    return base.length > limite ? `${base.slice(0, limite - 1).trim()}…` : base;
  }
  const combinado = `${base}: ${desc}`;
  return combinado.length > limite
    ? `${combinado.slice(0, limite - 1).trim()}…`
    : combinado;
}

function montarQuestao({
  id,
  categoria,
  enunciado,
  textoCorreto,
  distratores,
  explicacao,
  casoId = null,
  rng = Math.random,
}) {
  const unicos = [String(textoCorreto).trim()];
  const vistos = new Set(unicos);

  for (const d of distratores) {
    const txt = String(d || '').trim();
    if (!txt || vistos.has(txt)) {
      continue;
    }
    vistos.add(txt);
    unicos.push(txt);
    if (unicos.length === 4) {
      break;
    }
  }

  if (unicos.length !== 4) {
    return null;
  }

  const embaralhadas = embaralhar(unicos, rng);
  const idxCorreta = embaralhadas.indexOf(String(textoCorreto).trim());
  const alternativas = embaralhadas.map((texto, idx) => ({
    letra: LETRAS[idx],
    texto,
  }));

  return {
    id,
    categoria,
    enunciado,
    alternativas,
    correta: LETRAS[idxCorreta],
    explicacao,
    casoId,
  };
}

function inferirInputLGPDDeCaso(caso) {
  if (!caso || caso.lgpd_relevante !== true) {
    return {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      criptografiaEficaz: false,
      indisponibilidadeGrave: false,
      dadosSensiveisOuVulneraveis: false,
      dadosFinanceirosOuSigilo: false,
      dadosAutenticacao: false,
      largaEscala: false,
      porteAgente: 'geral',
    };
  }
  const texto = `${caso.titulo || ''} ${caso.resumo || ''}`.toLowerCase();
  const mitre = Array.isArray(caso.mitre) ? caso.mitre : [];

  const dadosSensiveisOuVulneraveis =
    /saude|saúde|hospital|medic|paciente|crian|adolesc|idos|biometr|sens[ií]vel|health|clinic/.test(texto);
  const dadosFinanceirosOuSigilo =
    /banco|financ|pix|cart[aã]o|cpf|ssn|tax|payroll|folha|accounting|bank|routing|sigilo|tribut/.test(texto);
  const dadosAutenticacao =
    mitre.includes('T1078') || mitre.includes('T1110') || mitre.includes('T1566')
    || /senha|credencia|token|password|login|auth|vpn|mfa|oauth|key/.test(texto);
  const largaEscala =
    caso.criticidade === 'critica'
    || /milh[oõ]|mil\b|larga escala|mass|412,000|hundreds|thousands|gb\b|tb\b/.test(texto);

  const algumMarcado =
    dadosSensiveisOuVulneraveis || dadosFinanceirosOuSigilo || dadosAutenticacao || largaEscala;

  return {
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    criptografiaEficaz: false,
    indisponibilidadeGrave: caso.vetor === 'ransomware',
    dadosSensiveisOuVulneraveis,
    dadosFinanceirosOuSigilo,
    dadosAutenticacao: algumMarcado ? dadosAutenticacao : true,
    largaEscala,
    porteAgente: 'geral',
  };
}

function gerarQuestaoEnquadramentoLGPD(caso, rng) {
  const input = inferirInputLGPDDeCaso(caso);
  const res = avaliarIncidenteLGPD(input);
  const tituloCurto = caso?.titulo
    ? `"${caso.titulo.length > 90 ? `${caso.titulo.slice(0, 87).trim()}…` : caso.titulo}"`
    : 'um incidente sem critério objetivo de risco relevante';

  const textoRamo5BGeral =
    `Ramo 5B — Comunicar ANPD e titulares em até ${PRAZO_REGRA_GERAL_DIAS_UTEIS} dias úteis (regra geral) e manter registro por ${PRAZO_GUARDA_REGISTRO_ANOS} anos.`;
  const textoRamo5BEpp =
    `Ramo 5B — Comunicar ANPD e titulares em até ${PRAZO_EPP_DIAS_UTEIS} dias úteis (regra geral) e dispensar registro interno.`;
  const textoRamo5A =
    `Ramo 5A — Dispensar comunicação externa à ANPD, mantendo registro interno obrigatório por ${PRAZO_GUARDA_REGISTRO_ANOS} anos.`;
  const textoSemRegistro =
    'Encerrar o incidente imediatamente sem comunicação à ANPD e sem qualquer obrigação de registro interno.';

  const correta = res.ramo === '5B' ? textoRamo5BGeral : textoRamo5A;
  const distratores = res.ramo === '5B'
    ? [textoRamo5A, textoRamo5BEpp, textoSemRegistro]
    : [textoRamo5BGeral, textoRamo5BEpp, textoSemRegistro];

  return montarQuestao({
    id: `lgpd-ramo-${caso?.id || 'geral'}`,
    categoria: 'LGPD / ANPD',
    enunciado: `Considerando o incidente ${tituloCurto} sob a regra geral (não EPP), qual é o enquadramento correto pela Res. CD/ANPD nº 15/2024?`,
    textoCorreto: correta,
    distratores,
    explicacao: res.explicacao,
    casoId: caso?.id || null,
    rng,
  });
}

function gerarQuestaoPrazoEPP(rng, sufixo = 'geral') {
  const avaliacaoEpp = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    dadosAutenticacao: true,
    porteAgente: 'epp',
  });
  const avaliacaoGeral = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    dadosAutenticacao: true,
    porteAgente: 'geral',
  });

  return montarQuestao({
    id: `lgpd-prazo-epp-${sufixo}`,
    categoria: 'LGPD / ANPD',
    enunciado: 'Um agente de tratamento de pequeno porte (EPP) confirma risco relevante (Ramo 5B). Qual é o prazo legal para comunicar a ANPD e os titulares?',
    textoCorreto: `Até ${avaliacaoEpp.prazoDiasUteis} dias úteis (prazo em dobro para EPP), com complementação em até ${PRAZO_COMPLEMENTACAO_DIAS_UTEIS} dias úteis.`,
    distratores: [
      `Até ${avaliacaoGeral.prazoDiasUteis} dias úteis (mesmo prazo da regra geral), sem possibilidade de complementação.`,
      'Até 10 dias corridos após o pagamento de eventual resgate ou restauração total.',
      'Até 30 dias úteis apenas para a ANPD, sem dever de aviso aos titulares.',
    ],
    explicacao: `Pela Res. CD/ANPD nº 15/2024, a regra geral é de ${avaliacaoGeral.prazoDiasUteis} dias úteis; para EPP, aplica-se prazo em dobro (${avaliacaoEpp.prazoDiasUteis} dias úteis), mantendo-se ${PRAZO_COMPLEMENTACAO_DIAS_UTEIS} dias úteis para informações complementares.`,
    casoId: null,
    rng,
  });
}

function gerarQuestaoCriptografiaEficaz(rng) {
  const avaliacao = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    dadosFinanceirosOuSigilo: true,
    criptografiaEficaz: true,
    indisponibilidadeGrave: false,
    porteAgente: 'geral',
  });

  return montarQuestao({
    id: 'lgpd-criptografia-eficaz',
    categoria: 'LGPD / ANPD',
    enunciado: 'Ocorreu acesso não autorizado a um backup protegido por criptografia eficaz sob controle exclusivo da organização, sem indisponibilidade grave. Qual o enquadramento?',
    textoCorreto: `Ramo ${avaliacao.ramo} — Risco relevante mitigado, dispensando comunicação externa, mas mantendo registro interno por ${PRAZO_GUARDA_REGISTRO_ANOS} anos.`,
    distratores: [
      `Ramo 5B — Comunicação obrigatória em ${PRAZO_REGRA_GERAL_DIAS_UTEIS} dias úteis mesmo com dados ininteligíveis.`,
      'Dispensa total tanto de comunicação externa quanto de registro interno (Art. 10).',
      'Comunicação obrigatória exclusivamente aos titulares em 24 horas corridas.',
    ],
    explicacao: avaliacao.explicacao,
    casoId: null,
    rng,
  });
}

function gerarQuestaoMitreParaNist(codigoMitre, caso, rng) {
  const entradaMitre = buscarGlossario(codigoMitre);
  if (!entradaMitre) {
    return null;
  }

  const candidatosNist = MAPA_MITRE_NIST[codigoMitre] || [];
  const nistCaso = Array.isArray(caso?.nist) ? caso.nist : [];
  const alvoNistCodigo =
    candidatosNist.find((c) => nistCaso.includes(c) && buscarGlossario(c))
    || candidatosNist.find((c) => buscarGlossario(c))
    || nistCaso.find((c) => buscarGlossario(c));

  const entradaNist = buscarGlossario(alvoNistCodigo);
  if (!entradaNist) {
    return null;
  }

  const proibidos = new Set([...candidatosNist, alvoNistCodigo]);
  const distratoresPool = TODOS_GLOSSARIO
    .filter((e) => e.pilar === 'nist' && !proibidos.has(e.codigo))
    .map(formatarEntradaCurta);

  return montarQuestao({
    id: `mitre-nist-${codigoMitre}-${caso?.id || 'geral'}`,
    categoria: 'MITRE → NIST CSF 2.0',
    enunciado: `Diante da técnica MITRE ATT&CK ${entradaMitre.codigo} (${entradaMitre.nome}), qual controle do NIST CSF 2.0 é mais diretamente indicado para mitigação ou resposta?`,
    textoCorreto: formatarEntradaCurta(entradaNist),
    distratores: embaralhar(distratoresPool, rng).slice(0, 3),
    explicacao: `${entradaMitre.codigo} envolve "${entradaMitre.descricao}" O controle ${entradaNist.codigo} (${entradaNist.nome}) atua diretamente nisso: ${entradaNist.descricao}`,
    casoId: caso?.id || null,
    rng,
  });
}

function gerarQuestaoCobit(caso, codigoCobitForcado = null, rng = Math.random) {
  const vetor = caso?.vetor || 'ransomware';
  const refVetor = MAPA_VETOR_COBIT[vetor] || MAPA_VETOR_COBIT.ransomware;
  const codigoAlvo = codigoCobitForcado || refVetor.codigo;
  const entradaCobit = buscarGlossario(codigoAlvo);
  if (!entradaCobit) {
    return null;
  }

  const distratoresPool = TODOS_GLOSSARIO
    .filter((e) => e.pilar === 'cobit' && e.codigo !== entradaCobit.codigo)
    .map(formatarEntradaCurta);

  const contextoTexto = caso?.titulo
    ? `no tratamento do incidente "${caso.titulo.length > 82 ? `${caso.titulo.slice(0, 79).trim()}…` : caso.titulo}"`
    : `em incidentes do vetor "${vetor}"`;

  const enunciado = codigoCobitForcado
    ? `Qual objetivo de governança COBIT 2019 corresponde à definição: "${entradaCobit.descricao}"?`
    : `Qual objetivo do COBIT 2019 é prioritário para governança ${contextoTexto}?`;

  const explicacao = codigoCobitForcado
    ? `${entradaCobit.codigo} (${entradaCobit.nome}): ${entradaCobit.descricao}`
    : `${entradaCobit.codigo} (${entradaCobit.nome}) é prioritário porque ${refVetor.motivo}. Definição: ${entradaCobit.descricao}`;

  return montarQuestao({
    id: `cobit-${entradaCobit.codigo}-${caso?.id || 'geral'}`,
    categoria: 'COBIT 2019',
    enunciado,
    textoCorreto: formatarEntradaCurta(entradaCobit),
    distratores: embaralhar(distratoresPool, rng).slice(0, 3),
    explicacao,
    casoId: caso?.id || null,
    rng,
  });
}

function gerarQuestaoDefinicaoMitre(codigoMitre, rng) {
  const entrada = buscarGlossario(codigoMitre);
  if (!entrada) {
    return null;
  }
  const distratoresPool = TODOS_GLOSSARIO
    .filter((e) => e.pilar === 'mitre' && e.codigo !== entrada.codigo)
    .map((e) => e.descricao);

  return montarQuestao({
    id: `mitre-def-${codigoMitre}`,
    categoria: 'MITRE ATT&CK',
    enunciado: `O que caracteriza a técnica ${entrada.codigo} (${entrada.nome}) no recorte MITRE ATT&CK?`,
    textoCorreto: entrada.descricao,
    distratores: embaralhar(distratoresPool, rng).slice(0, 3),
    explicacao: `${entrada.codigo} (${entrada.nome}) refere-se a: ${entrada.descricao}`,
    casoId: null,
    rng,
  });
}

/**
 * Gera um quiz situacional dinâmico de múltipla escolha (A–D).
 *
 * @param {object} options
 * @param {Array} options.casos Lista completa de casos de `casos.json`.
 * @param {object|null} options.casoAtivo Caso selecionado atualmente no estado.
 * @param {'caso'|'geral'} options.escopo Escopo do treinamento.
 * @param {number} options.limite Quantidade de questões desejada (padrão 5).
 * @param {Function} options.rng PRNG opcional para determinismo em testes.
 */
export function gerarQuiz({
  casos = [],
  casoAtivo = null,
  escopo = 'caso',
  limite = 5,
  rng = Math.random,
} = {}) {
  const escopoSeguro = normalizarEscopo(escopo);
  const limiteSeguro = Math.max(1, Math.min(12, Math.floor(Number(limite) || 5)));
  const listaCasos = Array.isArray(casos) ? casos : [];
  const casoRef = casoAtivo || listaCasos[0] || null;

  const candidatas = [];
  const idsUsados = new Set();
  const enunciadosUsados = new Set();

  function adicionar(questao) {
    if (!questao) {
      return false;
    }
    if (idsUsados.has(questao.id) || enunciadosUsados.has(questao.enunciado)) {
      return false;
    }
    idsUsados.add(questao.id);
    enunciadosUsados.add(questao.enunciado);
    candidatas.push(questao);
    return true;
  }

  if (escopoSeguro === 'caso' && casoRef) {
    // 1. Enquadramento LGPD / ANPD do caso ativo
    adicionar(gerarQuestaoEnquadramentoLGPD(casoRef, rng));

    // 2. MITRE → NIST CSF 2.0 das técnicas do caso ativo
    const mitresCaso = embaralhar(
      (Array.isArray(casoRef.mitre) ? casoRef.mitre : []).filter((c) => buscarGlossario(c)),
      rng
    );
    for (const codigo of mitresCaso.slice(0, 2)) {
      adicionar(gerarQuestaoMitreParaNist(codigo, casoRef, rng));
    }

    // 3. Governança COBIT 2019 do caso ativo
    adicionar(gerarQuestaoCobit(casoRef, null, rng));

    // 4. Prazo legal EPP / Ramo 5B (correlato LGPD)
    adicionar(gerarQuestaoPrazoEPP(rng, casoRef.id));

    // Fallback complementar se ainda faltar para atingir limite
    if (candidatas.length < limiteSeguro) {
      adicionar(gerarQuestaoCriptografiaEficaz(rng));
    }
    const cobitsCaso = embaralhar(
      (Array.isArray(casoRef.cobit) ? casoRef.cobit : []).filter((c) => buscarGlossario(c)),
      rng
    );
    for (const codigo of cobitsCaso) {
      if (candidatas.length >= limiteSeguro) {
        break;
      }
      adicionar(gerarQuestaoCobit(casoRef, codigo, rng));
    }
  } else {
    // Escopo 'geral': mistura todo o acervo casos.json
    const casosEmbaralhados = embaralhar(listaCasos, rng);
    const casoLGPD = casosEmbaralhados[0] || null;
    const casoMitre1 = casosEmbaralhados[1] || casosEmbaralhados[0] || null;
    const casoCobit = casosEmbaralhados[2] || casosEmbaralhados[0] || null;
    const casoMitre2 = casosEmbaralhados[3] || casosEmbaralhados[0] || null;

    if (casoLGPD) {
      adicionar(gerarQuestaoEnquadramentoLGPD(casoLGPD, rng));
    }
    if (casoMitre1 && Array.isArray(casoMitre1.mitre) && casoMitre1.mitre.length > 0) {
      const m1 = embaralhar(casoMitre1.mitre, rng)[0];
      adicionar(gerarQuestaoMitreParaNist(m1, casoMitre1, rng));
    }
    if (casoCobit) {
      adicionar(gerarQuestaoCobit(casoCobit, null, rng));
    }
    adicionar(gerarQuestaoPrazoEPP(rng, 'acervo'));
    if (casoMitre2 && Array.isArray(casoMitre2.mitre) && casoMitre2.mitre.length > 0) {
      const m2 = embaralhar(casoMitre2.mitre, rng)[0];
      adicionar(gerarQuestaoMitreParaNist(m2, casoMitre2, rng));
    }
    adicionar(gerarQuestaoCriptografiaEficaz(rng));
  }

  // Fallback universal a partir de correlation.js caso ainda falte questão
  if (candidatas.length < limiteSeguro) {
    const mitresGlossario = embaralhar(
      TODOS_GLOSSARIO.filter((e) => e.pilar === 'mitre').map((e) => e.codigo),
      rng
    );
    for (const codigo of mitresGlossario) {
      if (candidatas.length >= limiteSeguro) {
        break;
      }
      adicionar(gerarQuestaoDefinicaoMitre(codigo, rng));
    }
  }
  if (candidatas.length < limiteSeguro) {
    const cobitsGlossario = embaralhar(
      TODOS_GLOSSARIO.filter((e) => e.pilar === 'cobit').map((e) => e.codigo),
      rng
    );
    for (const codigo of cobitsGlossario) {
      if (candidatas.length >= limiteSeguro) {
        break;
      }
      adicionar(gerarQuestaoCobit(null, codigo, rng));
    }
  }

  return candidatas.slice(0, limiteSeguro);
}

/**
 * Gera um baralho de pareamento Código ↔ Significado/Descrição curta.
 * Retorna exatamente `pares * 2` cartas embaralhadas, garantindo zero duplicação.
 */
export function gerarBaralhoPareamento({
  casoAtivo = null,
  escopo = 'caso',
  pares = 6,
  rng = Math.random,
} = {}) {
  const escopoSeguro = normalizarEscopo(escopo);
  const qtdPares = normalizarDificuldade(pares);

  const escolhidos = [];
  const codigosUsados = new Set();

  function tentarAdicionar(codigo, origemCaso = false) {
    if (escolhidos.length >= qtdPares) {
      return false;
    }
    const chave = String(codigo || '').trim();
    if (!chave || codigosUsados.has(chave)) {
      return false;
    }
    const entry = buscarGlossario(chave);
    if (!entry) {
      return false;
    }
    codigosUsados.add(entry.codigo);
    escolhidos.push({ entry, origemCaso });
    return true;
  }

  if (escopoSeguro === 'caso' && casoAtivo) {
    const corr = correlacionarCaso(casoAtivo);
    const filas = [
      embaralhar(corr.pilares.mitre.map((i) => i.codigo), rng),
      embaralhar(corr.pilares.nist.map((i) => i.codigo), rng),
      embaralhar(corr.pilares.cobit.map((i) => i.codigo), rng),
      embaralhar(corr.pilares.lgpd.map((i) => i.codigo), rng),
    ];

    // Seleção intercalada para equilibrar os 4 pilares do caso ativo
    let adicionou = true;
    while (escolhidos.length < qtdPares && adicionou) {
      adicionou = false;
      for (const fila of filas) {
        if (fila.length > 0 && escolhidos.length < qtdPares) {
          const cod = fila.shift();
          if (tentarAdicionar(cod, true)) {
            adicionou = true;
          }
        }
      }
    }
  }

  // Completa com entradas únicas do glossário em correlation.js (também equilibradas por pilar)
  if (escolhidos.length < qtdPares) {
    const porPilar = {
      mitre: embaralhar(TODOS_GLOSSARIO.filter((e) => e.pilar === 'mitre').map((e) => e.codigo), rng),
      nist: embaralhar(TODOS_GLOSSARIO.filter((e) => e.pilar === 'nist').map((e) => e.codigo), rng),
      cobit: embaralhar(TODOS_GLOSSARIO.filter((e) => e.pilar === 'cobit').map((e) => e.codigo), rng),
      lgpd: embaralhar(TODOS_GLOSSARIO.filter((e) => e.pilar === 'lgpd').map((e) => e.codigo), rng),
    };
    const filasFallback = [porPilar.mitre, porPilar.nist, porPilar.cobit, porPilar.lgpd];
    let adicionou = true;
    while (escolhidos.length < qtdPares && adicionou) {
      adicionou = false;
      for (const fila of filasFallback) {
        if (fila.length > 0 && escolhidos.length < qtdPares) {
          const cod = fila.shift();
          if (tentarAdicionar(cod, false)) {
            adicionou = true;
          }
        }
      }
    }
  }

  const cartas = [];
  for (const { entry, origemCaso } of escolhidos) {
    const pairId = entry.codigo;
    const pilarLabel = PILAR_LABELS_JOGO[entry.pilar] || entry.pilar.toUpperCase();
    const definicaoCurta = resumirDefinicao(entry);

    cartas.push({
      id: `${pairId}::codigo`,
      pairId,
      tipo: 'codigo',
      pilar: entry.pilar,
      pilarLabel,
      codigo: entry.codigo,
      conteudo: entry.codigo,
      origemCaso,
    });
    cartas.push({
      id: `${pairId}::definicao`,
      pairId,
      tipo: 'definicao',
      pilar: entry.pilar,
      pilarLabel,
      codigo: entry.codigo,
      conteudo: definicaoCurta,
      origemCaso,
    });
  }

  return {
    pares: qtdPares,
    escopo: escopoSeguro,
    totalCartas: cartas.length,
    codigosDoCaso: escolhidos.filter((i) => i.origemCaso).map((i) => i.entry.codigo),
    cartas: embaralhar(cartas, rng),
  };
}
