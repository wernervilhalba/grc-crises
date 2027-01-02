/**
 * Correlação genérica Caso -> MITRE ATT&CK -> NIST CSF 2.0 -> COBIT 2019 -> LGPD/ANPD,
 * acompanhada de glossário normativo e ações práticas recomendadas por vetor.
 */

export const GLOSSARIO = Object.freeze({
  // MITRE ATT&CK
  T1059: {
    pilar: 'mitre',
    codigo: 'T1059',
    nome: 'Command and Scripting Interpreter',
    nomeCurto: 'Interpretador de Comandos',
    descricao: 'Execução de comandos ou scripts maliciosos para automação, descoberta e persistência.',
  },
  T1068: {
    pilar: 'mitre',
    codigo: 'T1068',
    nome: 'Exploitation for Privilege Escalation',
    nomeCurto: 'Escalada de Privilégios',
    descricao: 'Exploração de vulnerabilidade de software para obter privilégios elevados no sistema.',
  },
  T1078: {
    pilar: 'mitre',
    codigo: 'T1078',
    nome: 'Valid Accounts',
    nomeCurto: 'Contas Válidas',
    descricao: 'Abuso de credenciais legítimas para acesso inicial, persistência ou evasão de defesa.',
  },
  T1110: {
    pilar: 'mitre',
    codigo: 'T1110',
    nome: 'Brute Force',
    nomeCurto: 'Força Bruta',
    descricao: 'Tentativas repetidas de descoberta de senha ou pulverização de credenciais.',
  },
  T1190: {
    pilar: 'mitre',
    codigo: 'T1190',
    nome: 'Exploit Public-Facing Application',
    nomeCurto: 'Exploração de App Exposto',
    descricao: 'Exploração de falha em serviço ou aplicação exposta na internet (VPN, ERP, APIs).',
  },
  T1195: {
    pilar: 'mitre',
    codigo: 'T1195',
    nome: 'Supply Chain Compromise',
    nomeCurto: 'Cadeia de Suprimentos',
    descricao: 'Adulteração de bibliotecas, dependências ou atualizações de terceiros antes da entrega.',
  },
  T1199: {
    pilar: 'mitre',
    codigo: 'T1199',
    nome: 'Trusted Relationship',
    nomeCurto: 'Relação de Confiança',
    descricao: 'Uso indevido de relação de confiança ou integração com fornecedor/parceiro.',
  },
  T1486: {
    pilar: 'mitre',
    codigo: 'T1486',
    nome: 'Data Encrypted for Impact',
    nomeCurto: 'Criptografia de Dados',
    descricao: 'Criptografia maliciosa de dados para interromper operações e exigir resgate.',
  },
  T1490: {
    pilar: 'mitre',
    codigo: 'T1490',
    nome: 'Inhibit System Recovery',
    nomeCurto: 'Inibição de Recuperação',
    descricao: 'Remoção ou corrupção de backups, snapshots e mecanismos de recuperação.',
  },
  T1498: {
    pilar: 'mitre',
    codigo: 'T1498',
    nome: 'Network Denial of Service',
    nomeCurto: 'Negação de Serviço (DDoS)',
    descricao: 'Saturação de rede ou serviço visando indisponibilidade operacional.',
  },
  T1530: {
    pilar: 'mitre',
    codigo: 'T1530',
    nome: 'Data from Cloud Storage Object',
    nomeCurto: 'Dados em Nuvem',
    descricao: 'Acesso ou coleta indevida de objetos armazenados em buckets ou repositórios em nuvem.',
  },
  T1566: {
    pilar: 'mitre',
    codigo: 'T1566',
    nome: 'Phishing',
    nomeCurto: 'Phishing',
    descricao: 'Engenharia social por e-mail ou mensagens para captura de credenciais ou entrega de carga.',
  },
  T1567: {
    pilar: 'mitre',
    codigo: 'T1567',
    nome: 'Exfiltration Over Web Service',
    nomeCurto: 'Exfiltração via Web',
    descricao: 'Transferência não autorizada de dados para serviços externos na nuvem (dupla extorsão).',
  },

  // NIST CSF 2.0
  'DE.AE': {
    pilar: 'nist',
    codigo: 'DE.AE',
    nome: 'Adverse Event Analysis',
    nomeCurto: 'Análise de Eventos',
    descricao: 'Correlação e análise de eventos adversos para determinar escopo e impacto.',
  },
  'DE.CM': {
    pilar: 'nist',
    codigo: 'DE.CM',
    nome: 'Continuous Monitoring',
    nomeCurto: 'Monitoramento Contínuo',
    descricao: 'Monitoramento contínuo de ativos, redes e identidades para detecção tempestiva.',
  },
  'GV.RM': {
    pilar: 'nist',
    codigo: 'GV.RM',
    nome: 'Risk Management Strategy',
    nomeCurto: 'Estratégia de Riscos',
    descricao: 'Estratégia corporativa de gestão de riscos cibernéticos e governança executiva.',
  },
  'GV.SC': {
    pilar: 'nist',
    codigo: 'GV.SC',
    nome: 'Cybersecurity Supply Chain Risk Management',
    nomeCurto: 'Risco de Fornecedores',
    descricao: 'Gestão de riscos de cibersegurança em fornecedores e cadeia de suprimentos.',
  },
  'ID.RA': {
    pilar: 'nist',
    codigo: 'ID.RA',
    nome: 'Risk Assessment',
    nomeCurto: 'Avaliação de Riscos',
    descricao: 'Identificação e priorização de vulnerabilidades, ameaças e impactos potenciais.',
  },
  'PR.AA': {
    pilar: 'nist',
    codigo: 'PR.AA',
    nome: 'Identity Management, Authentication and Access Control',
    nomeCurto: 'Identidade e Acesso',
    descricao: 'Gestão de identidades, autenticação forte (MFA) e menor privilégio.',
  },
  'PR.DS': {
    pilar: 'nist',
    codigo: 'PR.DS',
    nome: 'Data Security',
    nomeCurto: 'Segurança de Dados',
    descricao: 'Proteção da confidencialidade, integridade e disponibilidade dos dados em trânsito e repouso.',
  },
  'PR.IR': {
    pilar: 'nist',
    codigo: 'PR.IR',
    nome: 'Technology Infrastructure Resilience',
    nomeCurto: 'Resiliência de Infra',
    descricao: 'Resiliência arquitetural, segmentação e redundância de infraestrutura crítica.',
  },
  'PR.PS': {
    pilar: 'nist',
    codigo: 'PR.PS',
    nome: 'Platform Security',
    nomeCurto: 'Segurança de Plataforma',
    descricao: 'Hardening, gestão de patches e configuração segura de plataformas e ativos.',
  },
  'RC.RP': {
    pilar: 'nist',
    codigo: 'RC.RP',
    nome: 'Incident Recovery Plan Execution',
    nomeCurto: 'Recuperação',
    descricao: 'Execução disciplinada do plano de recuperação a partir de backups íntegros.',
  },
  'RS.CO': {
    pilar: 'nist',
    codigo: 'RS.CO',
    nome: 'Incident Response Reporting and Communication',
    nomeCurto: 'Comunicação',
    descricao: 'Comunicação coordenada com partes internas, reguladores (ANPD) e titulares.',
  },
  'RS.MA': {
    pilar: 'nist',
    codigo: 'RS.MA',
    nome: 'Incident Management',
    nomeCurto: 'Gestão de Incidentes',
    descricao: 'Coordenação, triagem e condução estruturada da resposta a incidentes.',
  },
  'RS.MI': {
    pilar: 'nist',
    codigo: 'RS.MI',
    nome: 'Incident Mitigation',
    nomeCurto: 'Mitigação',
    descricao: 'Contenção e mitigação imediata para limitar propagação e danos.',
  },

  // COBIT 2019
  APO10: {
    pilar: 'cobit',
    codigo: 'APO10',
    nome: 'Managed Vendors',
    nomeCurto: 'Gestão de Fornecedores',
    descricao: 'Governança de contratos, SLAs de segurança e avaliação contínua de fornecedores.',
  },
  APO12: {
    pilar: 'cobit',
    codigo: 'APO12',
    nome: 'Managed Risk',
    nomeCurto: 'Gestão de Riscos',
    descricao: 'Identificação, avaliação e manutenção do risco de TI dentro do apetite definido.',
  },
  APO13: {
    pilar: 'cobit',
    codigo: 'APO13',
    nome: 'Managed Security',
    nomeCurto: 'Gestão de Segurança',
    descricao: 'Gestão do sistema de segurança da informação e controles organizacionais.',
  },
  APO14: {
    pilar: 'cobit',
    codigo: 'APO14',
    nome: 'Managed Data',
    nomeCurto: 'Gestão de Dados',
    descricao: 'Classificação, qualidade e proteção do ciclo de vida dos ativos de dados.',
  },
  BAI06: {
    pilar: 'cobit',
    codigo: 'BAI06',
    nome: 'Managed IT Changes',
    nomeCurto: 'Gestão de Mudanças',
    descricao: 'Controle de mudanças normais e emergenciais (patches críticos e mitigações).',
  },
  BAI10: {
    pilar: 'cobit',
    codigo: 'BAI10',
    nome: 'Managed Configuration',
    nomeCurto: 'Gestão de Configuração',
    descricao: 'Inventário de ativos e baseline de configuração para reduzir superfície exposta.',
  },
  DSS02: {
    pilar: 'cobit',
    codigo: 'DSS02',
    nome: 'Managed Service Requests and Incidents',
    nomeCurto: 'Incidentes e Requisições',
    descricao: 'Registro, triagem, escalonamento e encerramento rastreável de incidentes.',
  },
  DSS04: {
    pilar: 'cobit',
    codigo: 'DSS04',
    nome: 'Managed Continuity',
    nomeCurto: 'Continuidade',
    descricao: 'Planos de continuidade de negócio, RTO/RPO e testes periódicos de restauração.',
  },
  DSS05: {
    pilar: 'cobit',
    codigo: 'DSS05',
    nome: 'Managed Security Services',
    nomeCurto: 'Serviços de Segurança',
    descricao: 'Operação de controles técnicos de proteção contra malware, acesso indevido e vazamento.',
  },
  EDM03: {
    pilar: 'cobit',
    codigo: 'EDM03',
    nome: 'Ensured Risk Optimization',
    nomeCurto: 'Otimização de Riscos',
    descricao: 'Supervisão do conselho e da diretoria para otimização de riscos em decisões de crise.',
  },
  MEA02: {
    pilar: 'cobit',
    codigo: 'MEA02',
    nome: 'Managed System of Internal Control',
    nomeCurto: 'Controle Interno',
    descricao: 'Monitoramento contínuo da eficácia dos controles internos e evidências de auditoria.',
  },
  MEA03: {
    pilar: 'cobit',
    codigo: 'MEA03',
    nome: 'Managed Compliance with External Requirements',
    nomeCurto: 'Conformidade Externa',
    descricao: 'Garantia de conformidade regulatória (LGPD, ANPD e exigências setoriais).',
  },

  // LGPD / ANPD
  ART46: {
    pilar: 'lgpd',
    codigo: 'ART46',
    nome: 'LGPD Art. 46 — Medidas de Segurança',
    nomeCurto: 'Medidas de Segurança',
    descricao: 'Dever de adotar medidas técnicas e administrativas aptas a proteger dados pessoais.',
  },
  ART48: {
    pilar: 'lgpd',
    codigo: 'ART48',
    nome: 'LGPD Art. 48 — Comunicação de Incidente',
    nomeCurto: 'Comunicação de Incidente',
    descricao: 'Obrigação de comunicar ANPD e titulares diante de risco ou dano relevante.',
  },
  RES15_ART5: {
    pilar: 'lgpd',
    codigo: 'RES15_ART5',
    nome: 'Res. 15/2024 Art. 5º — Risco Relevante',
    nomeCurto: 'Risco Relevante',
    descricao: 'Critérios objetivos para caracterizar risco ou dano relevante aos titulares.',
  },
  RES15_ART6: {
    pilar: 'lgpd',
    codigo: 'RES15_ART6',
    nome: 'Res. 15/2024 Art. 6º — Prazos à ANPD',
    nomeCurto: 'Prazos à ANPD',
    descricao: 'Comunicação em 3 dias úteis (6 dias EPP) e complementação em até 20 dias úteis.',
  },
  RES15_ART9: {
    pilar: 'lgpd',
    codigo: 'RES15_ART9',
    nome: 'Res. 15/2024 Art. 9º — Aviso aos Titulares',
    nomeCurto: 'Aviso aos Titulares',
    descricao: 'Comunicação clara e acessível orientando titulares sobre medidas de mitigação.',
  },
  RES15_ART10: {
    pilar: 'lgpd',
    codigo: 'RES15_ART10',
    nome: 'Res. 15/2024 Art. 10 — Registro Interno',
    nomeCurto: 'Registro Interno',
    descricao: 'Manutenção obrigatória do registro do incidente por no mínimo 5 anos.',
  },
});

export const ACOES_POR_VETOR = Object.freeze({
  ransomware: {
    titulo: 'Ransomware e Dupla Extorsão',
    acaoImediata: 'Isolar ativos afetados, revogar contas privilegiadas e preservar memória/logs antes de restaurar via backup imutável.',
    governanca: 'Acionar Comitê de Crise (TI, Jurídico, DPO e Diretoria) sob COBIT EDM03/DSS04 e não pagar resgate sem análise legal.',
    lgpd: 'Criptografia maliciosa com indisponibilidade ou exfiltração tende a acionar o Ramo 5B (3 dias úteis / 6 dias EPP).',
    referenciasLGPD: ['ART46', 'ART48', 'RES15_ART5', 'RES15_ART6', 'RES15_ART10'],
  },
  vuln: {
    titulo: 'Exploração de Vulnerabilidade (CVE / KEV)',
    acaoImediata: 'Cruzar o ativo com CISA KEV, aplicar patch emergencial (BAI06) e encerrar sessões suspeitas no perímetro.',
    governanca: 'Confirmar por forense se houve movimentação lateral e atualizar baseline de configuração (BAI10).',
    lgpd: 'Se restrita ao perímetro sem acesso a dados pessoais, seguir Ramo 5A com registro interno obrigatório de 5 anos.',
    referenciasLGPD: ['ART46', 'RES15_ART5', 'RES15_ART10'],
  },
  vazamento: {
    titulo: 'Vazamento ou Exposição de Dados',
    acaoImediata: 'Revogar acesso público (ex.: buckets/APIs), rotacionar chaves expostas e mensurar o volume de registros acessados.',
    governanca: 'Classificar os dados expostos com o DPO (APO14) e preservar trilhas de acesso para perícia e auditoria.',
    lgpd: 'Exposição de dados sensíveis, financeiros ou em larga escala exige avaliação imediata para Ramo 5B (Art. 48 LGPD).',
    referenciasLGPD: ['ART46', 'ART48', 'RES15_ART5', 'RES15_ART6', 'RES15_ART9', 'RES15_ART10'],
  },
  phishing: {
    titulo: 'Phishing e Sequestro de Credenciais',
    acaoImediata: 'Revogar tokens/sessões OAuth, forçar redefinição de senhas, remover regras ocultas de encaminhamento e exigir MFA.',
    governanca: 'Auditar acesso a caixas postais e pastas compartilhadas para delimitar titulares afetados (DSS02/MEA02).',
    lgpd: 'Comprometimento de credenciais em larga escala atende critério objetivo do Art. 5º da Res. 15/2024 (Ramo 5B).',
    referenciasLGPD: ['ART46', 'ART48', 'RES15_ART5', 'RES15_ART6', 'RES15_ART9', 'RES15_ART10'],
  },
  supply: {
    titulo: 'Cadeia de Suprimentos (Supply Chain)',
    acaoImediata: 'Desabilitar ou isolar a dependência/integração comprometida, fixar versões íntegras e inspecionar tráfego de saída.',
    governanca: 'Notificar o fornecedor sob cláusulas de SLA/segurança (APO10 / GV.SC) e validar integridade de builds.',
    lgpd: 'Controlador responde solidariamente pela cadeia: avaliar se dados pessoais foram expostos via operador/terceiro.',
    referenciasLGPD: ['ART46', 'ART48', 'RES15_ART5', 'RES15_ART10'],
  },
});

export function buscarGlossario(codigo) {
  if (!codigo) {
    return null;
  }
  const chave = String(codigo).trim();
  return GLOSSARIO[chave] ?? null;
}

export function correlacionarCaso(caso) {
  if (!caso || typeof caso !== 'object') {
    throw new Error('Caso inválido para correlação GRC.');
  }

  const vetor = ACOES_POR_VETOR[caso.vetor] ? caso.vetor : 'vuln';
  const acaoVetor = ACOES_POR_VETOR[vetor];

  const mitre = (Array.isArray(caso.mitre) ? caso.mitre : []).map((codigo) => ({
    codigo,
    ...(buscarGlossario(codigo) ?? {
      pilar: 'mitre',
      nome: codigo,
      nomeCurto: codigo,
      descricao: 'Técnica MITRE ATT&CK sem descrição detalhada no glossário local.',
    }),
  }));

  const nist = (Array.isArray(caso.nist) ? caso.nist : []).map((codigo) => ({
    codigo,
    ...(buscarGlossario(codigo) ?? {
      pilar: 'nist',
      nome: codigo,
      nomeCurto: codigo,
      descricao: 'Categoria NIST CSF 2.0 sem descrição detalhada no glossário local.',
    }),
  }));

  const cobit = (Array.isArray(caso.cobit) ? caso.cobit : []).map((codigo) => ({
    codigo,
    ...(buscarGlossario(codigo) ?? {
      pilar: 'cobit',
      nome: codigo,
      nomeCurto: codigo,
      descricao: 'Objetivo COBIT 2019 sem descrição detalhada no glossário local.',
    }),
  }));

  const lgpdCodigos = caso.lgpd_relevante
    ? acaoVetor.referenciasLGPD
    : ['ART46', 'RES15_ART5', 'RES15_ART10'];

  const lgpd = lgpdCodigos.map((codigo) => ({
    codigo,
    ...(buscarGlossario(codigo) ?? {
      pilar: 'lgpd',
      nome: codigo,
      nomeCurto: codigo,
      descricao: 'Referência LGPD/ANPD.',
    }),
  }));

  return {
    casoId: caso.id,
    vetor,
    lgpdRelevante: caso.lgpd_relevante === true,
    pilares: { mitre, nist, cobit, lgpd },
    acaoRecomendada: {
      titulo: acaoVetor.titulo,
      acaoImediata: acaoVetor.acaoImediata,
      governanca: acaoVetor.governanca,
      lgpd: acaoVetor.lgpd,
    },
  };
}

export function resumirCorrelacoes(casos = []) {
  const contagem = {
    totalCasos: 0,
    lgpdRelevantes: 0,
    porVetor: {},
    mitre: {},
    nist: {},
    cobit: {},
  };

  for (const caso of Array.isArray(casos) ? casos : []) {
    contagem.totalCasos += 1;
    if (caso.lgpd_relevante) {
      contagem.lgpdRelevantes += 1;
    }
    if (caso.vetor) {
      contagem.porVetor[caso.vetor] = (contagem.porVetor[caso.vetor] ?? 0) + 1;
    }
    for (const codigo of caso.mitre ?? []) {
      contagem.mitre[codigo] = (contagem.mitre[codigo] ?? 0) + 1;
    }
    for (const codigo of caso.nist ?? []) {
      contagem.nist[codigo] = (contagem.nist[codigo] ?? 0) + 1;
    }
    for (const codigo of caso.cobit ?? []) {
      contagem.cobit[codigo] = (contagem.cobit[codigo] ?? 0) + 1;
    }
  }

  return contagem;
}
