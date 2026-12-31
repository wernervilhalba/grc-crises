/**
 * Drawers laterais acessíveis do rodapé:
 * 1. Auditoria SHA-256
 * 2. Glossário Integrado (MITRE, NIST, COBIT, LGPD)
 * 3. Metodologia GRC (Res. CD/ANPD nº 15/2024)
 * 4. Documentação PRD (visão executiva v2)
 *
 * Constrói 100% do DOM via createElement + textContent.
 * Zero HTML dinâmico inseguro e zero estilos inline.
 */

import { GLOSSARIO } from '../domain/correlation.js';
import {
  CRITERIOS_OBJETIVOS,
  DATA_BASE_NORMATIVA,
  PRAZO_COMPLEMENTACAO_DIAS_UTEIS,
  PRAZO_EPP_DIAS_UTEIS,
  PRAZO_GUARDA_REGISTRO_ANOS,
  PRAZO_REGRA_GERAL_DIAS_UTEIS,
} from '../domain/lgpd-engine.js';

const PILAR_LABELS = Object.freeze({
  todos: 'Todos',
  mitre: 'MITRE ATT&CK',
  nist: 'NIST CSF 2.0',
  cobit: 'COBIT 2019',
  lgpd: 'LGPD / ANPD',
});

function criarParagrafo(texto, className = 'drawer-text') {
  const p = document.createElement('p');
  p.className = className;
  p.textContent = texto;
  return p;
}

function criarSecao(titulo) {
  const sec = document.createElement('section');
  sec.className = 'drawer-section';
  const h3 = document.createElement('h3');
  h3.className = 'drawer-section-title';
  h3.textContent = titulo;
  sec.appendChild(h3);
  return sec;
}

function criarLinhaKV(chave, valor, mono = false) {
  const row = document.createElement('div');
  row.className = 'drawer-kv-row';
  const dt = document.createElement('dt');
  dt.className = 'drawer-kv-key';
  dt.textContent = chave;
  const dd = document.createElement('dd');
  dd.className = mono ? 'drawer-kv-val is-mono' : 'drawer-kv-val';
  dd.textContent = valor;
  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

function renderizarAuditoria(body, { resultadoAuditoria, auditLog }) {
  const valida = resultadoAuditoria?.valida === true;
  const totalBlocos = resultadoAuditoria?.totalBlocos ?? 0;
  const erros = Array.isArray(resultadoAuditoria?.erros) ? resultadoAuditoria.erros : [];
  const blocos = Array.isArray(auditLog?.blocos) ? auditLog.blocos : [];
  const ultimoBloco = blocos.length > 0 ? blocos[blocos.length - 1] : null;

  const statusSec = criarSecao('Resultado da verificação local');
  const badge = document.createElement('span');
  badge.className = valida
    ? 'badge-criticidade badge-criticidade--baixa'
    : 'badge-criticidade badge-criticidade--critica';
  badge.textContent = valida ? 'Cadeia íntegra ✓' : `Falha detectada (${erros.length})`;
  statusSec.appendChild(badge);

  statusSec.appendChild(
    criarParagrafo(
      valida
        ? `A verificação criptográfica client-side via Web Crypto API (SHA-256) confirmou que todos os ${totalBlocos} blocos de audit_log.json correspondem exatamente ao conteúdo de casos.json.`
        : 'Foram encontradas divergências entre audit_log.json e casos.json. Revise a lista abaixo.'
    )
  );

  if (erros.length > 0) {
    const ul = document.createElement('ul');
    ul.className = 'drawer-list drawer-error-list';
    for (const err of erros) {
      const li = document.createElement('li');
      li.textContent = err;
      ul.appendChild(li);
    }
    statusSec.appendChild(ul);
  }
  body.appendChild(statusSec);

  const metaSec = criarSecao('Metadados da cadeia');
  const dl = document.createElement('dl');
  dl.className = 'drawer-kv-list';
  dl.appendChild(criarLinhaKV('Algoritmo', auditLog?.algoritmo || 'SHA-256'));
  dl.appendChild(criarLinhaKV('Versão do log', auditLog?.versao || '2.0'));
  dl.appendChild(criarLinhaKV('Data-base', auditLog?.data_base || DATA_BASE_NORMATIVA));
  dl.appendChild(criarLinhaKV('Total de blocos íntegros', `${valida ? totalBlocos : 0} / ${totalBlocos}`));
  if (auditLog?.genesis_hash) {
    dl.appendChild(criarLinhaKV('Genesis hash', `${auditLog.genesis_hash.slice(0, 20)}…`, true));
  }
  if (ultimoBloco) {
    dl.appendChild(criarLinhaKV('Último caso', String(ultimoBloco.caso_id || '—'), true));
    dl.appendChild(criarLinhaKV('Timestamp do último bloco', String(ultimoBloco.timestamp || '—'), true));
    dl.appendChild(criarLinhaKV('Prévia do último hash', `${String(ultimoBloco.hash || '').slice(0, 28)}…`, true));
  }
  metaSec.appendChild(dl);
  body.appendChild(metaSec);

  const limitSec = criarSecao('Limites de auditoria estática');
  const note = document.createElement('div');
  note.className = 'drawer-callout';
  note.appendChild(
    criarParagrafo(
      'Esta cadeia SHA-256 é verificada no navegador contra arquivos estáticos servidos pelo repositório Git. Ela detecta adulteração acidental ou dessincronização entre casos.json e audit_log.json, mas não substitui assinatura digital qualificada (ICP-Brasil), carimbo de tempo RFC 3161 ou custódia imutável externa (WORM).',
      'drawer-text'
    )
  );
  limitSec.appendChild(note);
  body.appendChild(limitSec);
}

function renderizarGlossario(body) {
  const entradas = Object.values(GLOSSARIO).sort((a, b) => a.codigo.localeCompare(b.codigo));

  let filtroPilar = 'todos';
  let termo = '';

  const controls = document.createElement('div');
  controls.className = 'drawer-glossary-controls';

  const input = document.createElement('input');
  input.type = 'search';
  input.className = 'acervo-input';
  input.placeholder = 'Buscar código ou termo (ex.: T1486, RS.MI, DSS04, ART48)...';
  input.setAttribute('aria-label', 'Buscar no glossário integrado');
  controls.appendChild(input);

  const chipsWrap = document.createElement('div');
  chipsWrap.className = 'drawer-chip-group';

  const countEl = document.createElement('p');
  countEl.className = 'drawer-counter';
  countEl.setAttribute('aria-live', 'polite');

  const listEl = document.createElement('div');
  listEl.className = 'drawer-glossary-list';

  function atualizar() {
    const t = termo.trim().toLowerCase();
    const filtradas = entradas.filter((entry) => {
      if (filtroPilar !== 'todos' && entry.pilar !== filtroPilar) {
        return false;
      }
      if (!t) {
        return true;
      }
      const alvo = `${entry.codigo} ${entry.nome} ${entry.descricao} ${entry.pilar}`.toLowerCase();
      return alvo.includes(t);
    });

    countEl.textContent = `Exibindo ${filtradas.length} de ${entradas.length} termos`;
    listEl.replaceChildren();

    if (filtradas.length === 0) {
      listEl.appendChild(criarParagrafo('Nenhum termo corresponde à busca atual.'));
      return;
    }

    for (const entry of filtradas) {
      const item = document.createElement('article');
      item.className = 'drawer-glossary-item';

      const top = document.createElement('div');
      top.className = 'drawer-glossary-top';

      const badge = document.createElement('span');
      badge.className = `badge-framework badge-framework--${entry.pilar}`;
      badge.textContent = entry.codigo;
      top.appendChild(badge);

      const pilarLabel = document.createElement('span');
      pilarLabel.className = 'drawer-glossary-pilar';
      pilarLabel.textContent = PILAR_LABELS[entry.pilar] || entry.pilar;
      top.appendChild(pilarLabel);

      item.appendChild(top);

      const h4 = document.createElement('h4');
      h4.className = 'drawer-glossary-name';
      h4.textContent = entry.nome;
      item.appendChild(h4);

      item.appendChild(criarParagrafo(entry.descricao, 'drawer-glossary-desc'));
      listEl.appendChild(item);
    }
  }

  for (const pilar of ['todos', 'mitre', 'nist', 'cobit', 'lgpd']) {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = `drawer-chip${pilar === filtroPilar ? ' is-active' : ''}`;
    chip.setAttribute('aria-pressed', pilar === filtroPilar ? 'true' : 'false');
    chip.textContent = PILAR_LABELS[pilar];
    chip.addEventListener('click', () => {
      filtroPilar = pilar;
      for (const b of chipsWrap.querySelectorAll('button')) {
        const ativo = b === chip;
        b.classList.toggle('is-active', ativo);
        b.setAttribute('aria-pressed', ativo ? 'true' : 'false');
      }
      atualizar();
    });
    chipsWrap.appendChild(chip);
  }

  input.addEventListener('input', () => {
    termo = input.value;
    atualizar();
  });

  controls.appendChild(chipsWrap);
  controls.appendChild(countEl);
  body.appendChild(controls);
  body.appendChild(listEl);
  atualizar();
}

function renderizarMetodologia(body) {
  const secBase = criarSecao(`Árvore de Decisão LGPD / ANPD (${DATA_BASE_NORMATIVA})`);
  secBase.appendChild(
    criarParagrafo(
      'O motor de enquadramento (site/src/domain/lgpd-engine.js) implementa de forma determinística o Art. 48 da LGPD e a Resolução CD/ANPD nº 15/2024.'
    )
  );

  const ramos = document.createElement('dl');
  ramos.className = 'drawer-kv-list';
  ramos.appendChild(
    criarLinhaKV(
      'Ramo 5A (Sem comunicação externa)',
      `Aplicável quando não há dados pessoais, não há impacto significativo, existe criptografia eficaz sem indisponibilidade grave ou nenhum dos 4 critérios objetivos do Art. 5º é atingido. Mantém registro interno obrigatório por no mínimo ${PRAZO_GUARDA_REGISTRO_ANOS} anos (Art. 10).`
    )
  );
  ramos.appendChild(
    criarLinhaKV(
      'Ramo 5B (Comunicação obrigatória)',
      `Acionado quando há risco relevante aos titulares. Prazo à ANPD e titulares: ${PRAZO_REGRA_GERAL_DIAS_UTEIS} dias úteis (regra geral) ou ${PRAZO_EPP_DIAS_UTEIS} dias úteis para agente de pequeno porte (EPP). Complementação em até ${PRAZO_COMPLEMENTACAO_DIAS_UTEIS} dias úteis.`
    )
  );
  secBase.appendChild(ramos);
  body.appendChild(secBase);

  const secCrit = criarSecao('4 Critérios Objetivos — Art. 5º (Res. 15/2024)');
  const ul = document.createElement('ul');
  ul.className = 'drawer-list';
  for (const c of CRITERIOS_OBJETIVOS) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = `${c.rotulo} `;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(`(${c.referencia})`));
    ul.appendChild(li);
  }
  secCrit.appendChild(ul);
  body.appendChild(secCrit);

  const secSev = criarSecao('Critérios de Criticidade (Tags Pílula)');
  const ulSev = document.createElement('ul');
  ulSev.className = 'drawer-list';
  const niveis = [
    ['Crítica', 'Impacto sistêmico imediato, ransomware ativo ou exposição de dados sensíveis/em larga escala.'],
    ['Alta', 'Vulnerabilidade explorável (ex.: KEV/VPN) ou sequestro de credenciais com potencial lateral relevante.'],
    ['Média', 'Eventos com contenção precoce, exposição limitada ou sem confirmação de exfiltração relevante.'],
    ['Baixa', 'Alertas informativos, melhorias preventivas ou incidentes sem dano relevante aos titulares.'],
  ];
  for (const [nome, desc] of niveis) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = `${nome}: `;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(desc));
    ulSev.appendChild(li);
  }
  secSev.appendChild(ulSev);
  body.appendChild(secSev);

  const secVigencia = criarSecao(`Vigência e Curadoria Normativa (Data-base: ${DATA_BASE_NORMATIVA})`);
  const dlVig = document.createElement('dl');
  dlVig.className = 'drawer-kv-list';
  dlVig.appendChild(criarLinhaKV('NIST CSF 2.0', 'Versão vigente.'));
  dlVig.appendChild(
    criarLinhaKV(
      'LGPD / Res. CD/ANPD nº 15/2024',
      `Vigente (${PRAZO_REGRA_GERAL_DIAS_UTEIS} dias úteis regra geral; ${PRAZO_EPP_DIAS_UTEIS} dias úteis EPP).`
    )
  );
  dlVig.appendChild(criarLinhaKV('MITRE ATT&CK', 'Recorte curado compatível com v20.2.'));
  dlVig.appendChild(
    criarLinhaKV(
      'COBIT 2019',
      'Vigente até 31/12/2027 (com nota de transição para o COBIT 7 lançado pela ISACA em nov/2026).'
    )
  );
  dlVig.appendChild(
    criarLinhaKV(
      'Modelo de atualização',
      'Curadoria humana versionada via Git, sem chamadas externas em runtime (preservando CSP restritiva e auditabilidade).'
    )
  );
  secVigencia.appendChild(dlVig);
  body.appendChild(secVigencia);
}

function renderizarPRD(body) {
  const secVisao = criarSecao('Visão Executiva — v2.0');
  secVisao.appendChild(
    criarParagrafo(
      'O Observatório CTI & GRC v2 une análise técnica de incidentes (MITRE ATT&CK) com controles de resposta e governança (NIST CSF 2.0, COBIT 2019) e conformidade regulatória (LGPD / Res. CD/ANPD nº 15/2024) em uma aplicação estática zero-dependência.'
    )
  );
  body.appendChild(secVisao);

  const secPersonas = criarSecao('Personas Priorizadas');
  const ulP = document.createElement('ul');
  ulP.className = 'drawer-list';
  const personas = [
    ['Encarregado (DPO) / Analista de GRC (primária): ', 'fundamenta rapidamente o Ramo 5A vs. 5B e documenta prazos legais (3/6 dias úteis).'],
    ['Analista SOC / CSIRT (secundária): ', 'correlaciona vetores técnicos a controles e treina tomada de decisão via Tabletop.'],
  ];
  for (const [titulo, desc] of personas) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = titulo;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(desc));
    ulP.appendChild(li);
  }
  secPersonas.appendChild(ulP);
  body.appendChild(secPersonas);

  const secArq = criarSecao('Arquitetura Estática Modular');
  const ulA = document.createElement('ul');
  ulA.className = 'drawer-list';
  const camadas = [
    ['site/src/core/: ', 'estado central com allowlist de rotas, storage seguro, sanitização de URLs e SHA-256 via Web Crypto API.'],
    ['site/src/domain/: ', 'motores puros sem DOM (lgpd-engine, tabletop-score, correlation, ata-builder, acervo-filter).'],
    ['site/src/ui/: ', 'interface construída 100% via createElement / createElementNS e textContent (zero HTML dinâmico inseguro e zero CDNs).'],
  ];
  for (const [titulo, desc] of camadas) {
    const li = document.createElement('li');
    const strong = document.createElement('strong');
    strong.textContent = titulo;
    li.appendChild(strong);
    li.appendChild(document.createTextNode(desc));
    ulA.appendChild(li);
  }
  secArq.appendChild(ulA);
  body.appendChild(secArq);

  const secFora = criarSecao('Fora de Escopo (MVP v2)');
  const ulF = document.createElement('ul');
  ulF.className = 'drawer-list';
  const itensFora = [
    'Backend, banco de dados ou API própria.',
    'Autenticação multi-tenant ou RBAC.',
    'Protocolo real/automático junto ao SEI/ANPD.',
    'Ingestão client-side de feeds externos em tempo real (CSP connect-src \'self\').',
    'Assinatura digital qualificada ICP-Brasil ou carimbo de tempo RFC 3161.',
  ];
  for (const texto of itensFora) {
    const li = document.createElement('li');
    li.textContent = texto;
    ulF.appendChild(li);
  }
  secFora.appendChild(ulF);
  body.appendChild(secFora);
}

const DRAWER_TITLES = Object.freeze({
  auditoria: 'Auditoria SHA-256',
  glossario: 'Glossário Integrado',
  metodologia: 'Metodologia GRC',
  prd: 'Documentação PRD',
});

export function criarDrawersController({ resultadoAuditoria = null, auditLog = null } = {}) {
  let aberto = false;
  let triggerOrigem = null;

  const backdrop = document.createElement('div');
  backdrop.className = 'drawer-backdrop';
  backdrop.hidden = true;

  const dialog = document.createElement('aside');
  dialog.className = 'grc-drawer';
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', 'grc-drawer-title');

  const header = document.createElement('div');
  header.className = 'grc-drawer-header';

  const titleEl = document.createElement('h2');
  titleEl.id = 'grc-drawer-title';
  titleEl.className = 'grc-drawer-title';
  titleEl.textContent = 'Documentação';
  header.appendChild(titleEl);

  const btnClose = document.createElement('button');
  btnClose.type = 'button';
  btnClose.className = 'btn btn-secondary btn-icon';
  btnClose.setAttribute('aria-label', 'Fechar painel lateral');
  btnClose.textContent = '×';
  header.appendChild(btnClose);

  const body = document.createElement('div');
  body.className = 'grc-drawer-body';

  dialog.appendChild(header);
  dialog.appendChild(body);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);

  function onKeyDown(event) {
    if (!aberto) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      fechar();
    }
  }

  function abrir(tipo, trigger = null) {
    const chave = DRAWER_TITLES[tipo] ? tipo : 'prd';
    triggerOrigem = trigger || document.activeElement;
    titleEl.textContent = DRAWER_TITLES[chave];
    body.replaceChildren();

    if (chave === 'auditoria') {
      renderizarAuditoria(body, { resultadoAuditoria, auditLog });
    } else if (chave === 'glossario') {
      renderizarGlossario(body);
    } else if (chave === 'metodologia') {
      renderizarMetodologia(body);
    } else {
      renderizarPRD(body);
    }

    aberto = true;
    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    document.addEventListener('keydown', onKeyDown);
    btnClose.focus();
  }

  function fechar() {
    if (!aberto) {
      return;
    }
    aberto = false;
    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    document.removeEventListener('keydown', onKeyDown);
    if (triggerOrigem && typeof triggerOrigem.focus === 'function') {
      triggerOrigem.focus();
    }
    triggerOrigem = null;
  }

  function atualizarAuditoria(novoResultado, novoLog) {
    resultadoAuditoria = novoResultado;
    auditLog = novoLog;
  }

  btnClose.addEventListener('click', fechar);
  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop) {
      fechar();
    }
  });

  // Conecta todos os botões do rodapé com [data-drawer]
  const botoes = Array.from(document.querySelectorAll('[data-drawer]'));
  for (const btn of botoes) {
    btn.addEventListener('click', () => {
      const tipo = btn.getAttribute('data-drawer');
      if (tipo) {
        abrir(tipo, btn);
      }
    });
  }

  // Suporta abertura programática via CustomEvent
  window.addEventListener('grc:open-drawer', (event) => {
    const tipo = event?.detail?.drawer;
    if (tipo && DRAWER_TITLES[tipo]) {
      abrir(tipo, document.activeElement);
    }
  });

  return {
    abrir,
    fechar,
    atualizarAuditoria,
    isOpen: () => aberto,
  };
}
