/**
 * Modal acessível de sincronização direta da Ata Executiva para Jira Cloud e Miro (/api/export-ata).
 * - 100% DOM seguro (document.createElement + textContent; zero HTML dinâmico inseguro e zero estilos inline).
 * - Modo Dry-Run totalmente offline usando o motor puro integration-payload.js.
 * - Token de operador mantido exclusivamente em memória efêmera durante o envio e limpo imediatamente após o disparo.
 */

import {
  ETAPA_MINIMA_EXPORTACAO,
  calcularAssinaturaAta,
  montarPayloadJira,
  montarPlanoMiro,
  somarDiasUteis,
  validarRequisicaoExportacao,
} from '../domain/integration-payload.js';
import { criarLinkExternoSeguro } from '../core/sanitize.js';

const DRY_RUN_PROJECT_KEY = 'GRC_DRYRUN';

function criarLinhaResumo(rotulo, valor, mono = false) {
  const row = document.createElement('div');
  row.className = 'sync-summary-row';

  const dt = document.createElement('dt');
  dt.className = 'sync-summary-key';
  dt.textContent = rotulo;

  const dd = document.createElement('dd');
  dd.className = mono ? 'sync-summary-val is-mono' : 'sync-summary-val';
  dd.textContent = valor;

  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

function extrairCasoSerializavel(item) {
  if (!item || typeof item !== 'object') {
    return null;
  }
  return {
    id: item.id,
    data: item.data,
    titulo: item.titulo,
    resumo: item.resumo,
    fonte: item.fonte,
    vetor: item.vetor,
    criticidade: item.criticidade,
    severidade: item.severidade,
    cves: Array.isArray(item.cves) ? [...item.cves] : [],
    regiao: item.regiao ?? null,
    mitre: Array.isArray(item.mitre) ? [...item.mitre] : [],
    nist: Array.isArray(item.nist) ? [...item.nist] : [],
    cobit: Array.isArray(item.cobit) ? [...item.cobit] : [],
    lgpd_relevante: item.lgpd_relevante === true,
    url: typeof item.url === 'string' ? item.url : null,
  };
}

function copiarTextoSeguro(texto) {
  if (globalThis.navigator?.clipboard?.writeText) {
    return globalThis.navigator.clipboard.writeText(texto).then(() => true).catch(() => false);
  }
  return Promise.resolve(false);
}

/**
 * Monta e gerencia o modal acessível "Sincronizar Ata (Jira / Miro)".
 */
export function criarModalSync() {
  let aberto = false;
  let triggerOrigem = null;
  let contextoAtual = null;
  let validacaoAtual = null;
  let assinaturaAtual = null;
  let dataDiaAtual = null;
  let dryRunVisivel = false;
  let dryRunJsonAtual = '';
  let enviando = false;

  const backdrop = document.createElement('div');
  backdrop.className = 'modal-backdrop';
  backdrop.hidden = true;

  const dialog = document.createElement('div');
  dialog.className = 'sync-modal';
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', 'sync-modal-title');

  // Cabeçalho
  const header = document.createElement('div');
  header.className = 'sync-modal-header';

  const titleWrap = document.createElement('div');
  titleWrap.className = 'sync-modal-title-wrap';

  const titleEl = document.createElement('h2');
  titleEl.id = 'sync-modal-title';
  titleEl.className = 'sync-modal-title';
  titleEl.textContent = 'Sincronizar Ata Executiva (Jira Cloud / Miro)';

  const subtitleEl = document.createElement('p');
  subtitleEl.className = 'sync-modal-subtitle';
  subtitleEl.textContent = 'Envio autenticado na mesma origem (/api/export-ata) com idempotência SHA-256 e modo Dry-Run offline.';

  titleWrap.appendChild(titleEl);
  titleWrap.appendChild(subtitleEl);

  const btnClose = document.createElement('button');
  btnClose.type = 'button';
  btnClose.className = 'btn btn-secondary btn-icon sync-close-btn';
  btnClose.setAttribute('aria-label', 'Fechar modal de sincronização');
  btnClose.textContent = '×';

  header.appendChild(titleWrap);
  header.appendChild(btnClose);

  // Corpo rolável
  const body = document.createElement('div');
  body.className = 'sync-modal-body';

  // Seção 1: Resumo travado da Ata validada
  const summarySection = document.createElement('section');
  summarySection.className = 'sync-section sync-summary-card';

  const summaryHeading = document.createElement('h3');
  summaryHeading.className = 'sync-section-title';
  summaryHeading.textContent = 'Resumo Travado da Ata Validada (Etapa 5)';

  const summaryList = document.createElement('dl');
  summaryList.className = 'sync-summary-list';

  summarySection.appendChild(summaryHeading);
  summarySection.appendChild(summaryList);

  // Seção 2: Destinos
  const destSection = document.createElement('section');
  destSection.className = 'sync-section';

  const destHeading = document.createElement('h3');
  destHeading.className = 'sync-section-title';
  destHeading.textContent = 'Destinos de Sincronização';

  const destGroup = document.createElement('div');
  destGroup.className = 'sync-dest-group';

  const labelJira = document.createElement('label');
  labelJira.className = 'sync-check-label';
  const chkJira = document.createElement('input');
  chkJira.type = 'checkbox';
  chkJira.className = 'lgpd-checkbox';
  chkJira.checked = true;
  const spanJira = document.createElement('span');
  spanJira.textContent = 'Jira Cloud (Issue + Due Date ANPD)';
  labelJira.appendChild(chkJira);
  labelJira.appendChild(spanJira);

  const labelMiro = document.createElement('label');
  labelMiro.className = 'sync-check-label';
  const chkMiro = document.createElement('input');
  chkMiro.type = 'checkbox';
  chkMiro.className = 'lgpd-checkbox';
  chkMiro.checked = true;
  const spanMiro = document.createElement('span');
  spanMiro.textContent = 'Miro (Frame + Grafo DAG)';
  labelMiro.appendChild(chkMiro);
  labelMiro.appendChild(spanMiro);

  destGroup.appendChild(labelJira);
  destGroup.appendChild(labelMiro);
  destSection.appendChild(destHeading);
  destSection.appendChild(destGroup);

  // Seção 3: Pré-visualização Dry-Run (sem chamadas de rede)
  const dryRunSection = document.createElement('section');
  dryRunSection.className = 'sync-section';

  const dryRunActions = document.createElement('div');
  dryRunActions.className = 'sync-dryrun-bar';

  const btnDryRun = document.createElement('button');
  btnDryRun.type = 'button';
  btnDryRun.className = 'btn btn-secondary btn-sm';
  btnDryRun.setAttribute('aria-expanded', 'false');
  btnDryRun.textContent = 'Pré-visualizar Payloads (Dry-Run)';

  const btnCopyJson = document.createElement('button');
  btnCopyJson.type = 'button';
  btnCopyJson.className = 'btn btn-secondary btn-sm';
  btnCopyJson.textContent = 'Copiar JSON';
  btnCopyJson.hidden = true;

  const copyNotice = document.createElement('span');
  copyNotice.className = 'sync-copy-notice';
  copyNotice.setAttribute('aria-live', 'polite');

  dryRunActions.appendChild(btnDryRun);
  dryRunActions.appendChild(btnCopyJson);
  dryRunActions.appendChild(copyNotice);

  const dryRunPanel = document.createElement('div');
  dryRunPanel.className = 'sync-dryrun-panel';
  dryRunPanel.hidden = true;

  const dryRunNote = document.createElement('p');
  dryRunNote.className = 'sync-helper-text';
  dryRunNote.textContent = 'Modo Dry-Run local: nenhuma requisição de rede é disparada. A chave real do projeto Jira é lida apenas no servidor Cloudflare.';

  const dryRunPre = document.createElement('pre');
  dryRunPre.className = 'sync-code-pre';
  const dryRunCode = document.createElement('code');
  dryRunCode.className = 'sync-code-block';
  dryRunPre.appendChild(dryRunCode);

  dryRunPanel.appendChild(dryRunNote);
  dryRunPanel.appendChild(dryRunPre);

  dryRunSection.appendChild(dryRunActions);
  dryRunSection.appendChild(dryRunPanel);

  // Seção 4: Enviar para Produção
  const prodSection = document.createElement('section');
  prodSection.className = 'sync-section sync-prod-card';

  const prodHeading = document.createElement('h3');
  prodHeading.className = 'sync-section-title';
  prodHeading.textContent = 'Enviar para Produção';

  const prodForm = document.createElement('form');
  prodForm.className = 'sync-prod-form';
  prodForm.setAttribute('novalidate', '');

  const tokenLabel = document.createElement('label');
  tokenLabel.className = 'control-label';
  tokenLabel.setAttribute('for', 'sync-operator-token');
  tokenLabel.textContent = 'Token de Operador (X-Operator-Token)';

  const tokenRow = document.createElement('div');
  tokenRow.className = 'sync-token-row';

  const tokenInput = document.createElement('input');
  tokenInput.id = 'sync-operator-token';
  tokenInput.type = 'password';
  tokenInput.className = 'acervo-input sync-token-input';
  tokenInput.setAttribute('autocomplete', 'off');
  tokenInput.setAttribute('spellcheck', 'false');
  tokenInput.placeholder = 'Informe o token de operador (nunca salvo no navegador)';

  const btnEnviar = document.createElement('button');
  btnEnviar.type = 'submit';
  btnEnviar.className = 'btn btn-primary';
  btnEnviar.textContent = 'Confirmar e Enviar';

  tokenRow.appendChild(tokenInput);
  tokenRow.appendChild(btnEnviar);

  const tokenHelp = document.createElement('p');
  tokenHelp.className = 'sync-helper-text';
  tokenHelp.textContent = 'O token permanece apenas em memória durante o envio e é limpo imediatamente após o disparo (sem localStorage, sessionStorage ou cookies).';

  prodForm.appendChild(tokenLabel);
  prodForm.appendChild(tokenRow);
  prodForm.appendChild(tokenHelp);

  const resultBox = document.createElement('div');
  resultBox.className = 'sync-result-box';
  resultBox.setAttribute('aria-live', 'polite');
  resultBox.hidden = true;

  prodSection.appendChild(prodHeading);
  prodSection.appendChild(prodForm);
  prodSection.appendChild(resultBox);

  body.appendChild(summarySection);
  body.appendChild(destSection);
  body.appendChild(dryRunSection);
  body.appendChild(prodSection);

  dialog.appendChild(header);
  dialog.appendChild(body);
  backdrop.appendChild(dialog);
  document.body.appendChild(backdrop);

  function obterDestinosSelecionados() {
    const destinos = [];
    if (chkJira.checked) {
      destinos.push('jira');
    }
    if (chkMiro.checked) {
      destinos.push('miro');
    }
    return destinos;
  }

  function limparResultado() {
    resultBox.replaceChildren();
    resultBox.className = 'sync-result-box';
    resultBox.hidden = true;
  }

  function exibirMensagemResultado(tipo, titulo, linhas = [], links = []) {
    resultBox.replaceChildren();
    resultBox.className = `sync-result-box sync-result-box--${tipo}`;
    resultBox.hidden = false;

    const strong = document.createElement('strong');
    strong.className = 'sync-result-title';
    strong.textContent = titulo;
    resultBox.appendChild(strong);

    for (const texto of linhas) {
      const p = document.createElement('p');
      p.className = 'sync-result-line';
      p.textContent = texto;
      resultBox.appendChild(p);
    }

    if (links.length > 0) {
      const ul = document.createElement('ul');
      ul.className = 'sync-result-links';
      for (const item of links) {
        const li = document.createElement('li');
        li.className = 'sync-result-link-item';

        const prefixo = document.createElement('span');
        prefixo.textContent = item.rotulo;
        li.appendChild(prefixo);

        if (item.url) {
          const anchor = criarLinkExternoSeguro(
            document,
            item.url,
            item.textoLink || 'Abrir destino ↗',
            'incident-ext-link'
          );
          if (anchor) {
            li.appendChild(document.createTextNode(' '));
            li.appendChild(anchor);
          }
        }
        ul.appendChild(li);
      }
      resultBox.appendChild(ul);
    }
  }

  function atualizarEstadoBotoes() {
    const destinos = obterDestinosSelecionados();
    const semDestino = destinos.length === 0;
    btnEnviar.disabled = enviando || semDestino || !validacaoAtual?.valido;
    btnDryRun.disabled = semDestino || !validacaoAtual?.valido;
  }

  function atualizarDryRun() {
    const destinos = obterDestinosSelecionados();
    if (!validacaoAtual?.valido || !assinaturaAtual || destinos.length === 0) {
      dryRunJsonAtual = '';
      dryRunCode.textContent = '';
      btnCopyJson.hidden = true;
      return;
    }

    const { ata, dataIso } = validacaoAtual.dados;
    const preview = {
      modo: 'dry-run',
      endpoint: '/api/export-ata',
      assinatura: assinaturaAtual,
      destinos,
      payloads: {},
    };

    if (destinos.includes('jira')) {
      preview.payloads.jira = montarPayloadJira({
        ata,
        assinatura: assinaturaAtual,
        projectKey: DRY_RUN_PROJECT_KEY,
        dataReferencia: dataIso,
      });
    }

    if (destinos.includes('miro')) {
      preview.payloads.miro = montarPlanoMiro({
        ata,
        assinatura: assinaturaAtual,
      });
    }

    dryRunJsonAtual = JSON.stringify(preview, null, 2);
    dryRunCode.textContent = dryRunJsonAtual;
    btnCopyJson.hidden = !dryRunVisivel;
  }

  async function prepararContexto(contexto) {
    contextoAtual = contexto;
    dataDiaAtual = new Date().toISOString().slice(0, 10);
    copyNotice.textContent = '';
    limparResultado();

    const casoLimpo = extrairCasoSerializavel(contexto?.item);
    const porte = contexto?.criteriosInput?.porteAgente === 'epp' ? 'epp' : 'geral';
    const destinos = obterDestinosSelecionados();
    const destinosParaValidacao = destinos.length > 0 ? destinos : ['jira', 'miro'];

    validacaoAtual = validarRequisicaoExportacao({
      caso: casoLimpo,
      origem: contexto?.origem === 'cenario' ? 'cenario' : 'caso',
      etapaAtual: contexto?.etapaAtual,
      criteriosLgpd: contexto?.criteriosInput,
      porte,
      destinos: destinosParaValidacao,
      dataIso: dataDiaAtual,
      acoesEtapas: contexto?.acoesEtapas,
      auditoria: contexto?.auditoria,
    });

    summaryList.replaceChildren();

    if (!validacaoAtual.valido || !validacaoAtual.dados) {
      assinaturaAtual = null;
      summaryList.appendChild(
        criarLinhaResumo('Status', validacaoAtual.erros[0] || 'Ata indisponível para sincronização.')
      );
      atualizarEstadoBotoes();
      atualizarDryRun();
      return;
    }

    const { ata, avaliacaoLGPD, caso, criteriosLgpd, dataIso } = validacaoAtual.dados;
    assinaturaAtual = await calcularAssinaturaAta({
      casoId: caso.id,
      criteriosLgpd,
      porte,
      dataIso,
    });

    const duedate = Number.isInteger(avaliacaoLGPD.prazoDiasUteis)
      ? somarDiasUteis(dataIso, avaliacaoLGPD.prazoDiasUteis)
      : null;

    const prazoResumo = avaliacaoLGPD.prazoDiasUteis !== null
      ? `${avaliacaoLGPD.prazoDiasUteis} dias úteis (${porte === 'epp' ? 'EPP' : 'Regra geral'}) — vencimento: ${duedate}`
      : 'Sem comunicação externa • Registro interno obrigatório por 5 anos (Art. 10)';

    summaryList.appendChild(criarLinhaResumo('Caso', `${ata.incidente.titulo} (${ata.incidente.id})`));
    summaryList.appendChild(criarLinhaResumo('Enquadramento', ata.decisaoRegulatoria.tituloRamo));
    summaryList.appendChild(criarLinhaResumo('Prazo Regulatório', prazoResumo));
    summaryList.appendChild(criarLinhaResumo('Assinatura SHA-256', assinaturaAtual, true));

    atualizarEstadoBotoes();
    atualizarDryRun();
  }

  async function enviarProducao(event) {
    event.preventDefault();
    if (enviando || !contextoAtual || !validacaoAtual?.valido) {
      return;
    }

    const destinos = obterDestinosSelecionados();
    if (destinos.length === 0) {
      exibirMensagemResultado('erro', 'Selecione ao menos um destino (Jira Cloud e/ou Miro).');
      return;
    }

    // Lê o token apenas em memória local e limpa o campo imediatamente antes do disparo
    const tokenEfemero = tokenInput.value.trim();
    tokenInput.value = '';

    if (!tokenEfemero) {
      exibirMensagemResultado('erro', 'Informe o Token de Operador (X-Operator-Token) para enviar para produção.');
      tokenInput.focus();
      return;
    }

    enviando = true;
    btnEnviar.textContent = 'Sincronizando...';
    atualizarEstadoBotoes();
    limparResultado();

    const payloadEnvio = {
      caso: extrairCasoSerializavel(contextoAtual.item),
      origem: contextoAtual.origem === 'cenario' ? 'cenario' : 'caso',
      etapaAtual: ETAPA_MINIMA_EXPORTACAO,
      criteriosLgpd: contextoAtual.criteriosInput,
      porte: contextoAtual.criteriosInput?.porteAgente === 'epp' ? 'epp' : 'geral',
      destinos,
      dataIso: dataDiaAtual,
      acoesEtapas: contextoAtual.acoesEtapas,
      auditoria: contextoAtual.auditoria,
    };

    try {
      const resp = await fetch('/api/export-ata', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Operator-Token': tokenEfemero,
        },
        body: JSON.stringify(payloadEnvio),
      });

      let dados = null;
      try {
        dados = await resp.json();
      } catch {
        dados = null;
      }

      if (!resp.ok) {
        if (resp.status === 404 || resp.status === 405) {
          exibirMensagemResultado(
            'aviso',
            'Endpoint /api/export-ata indisponível neste ambiente',
            [
              'O envio direto requer execução no Cloudflare Pages (ou Wrangler Pages Dev) com a pasta functions/ publicada.',
              'Você ainda pode inspecionar e copiar os payloads completos no modo Dry-Run acima.',
            ]
          );
          return;
        }
        if (resp.status === 503) {
          exibirMensagemResultado(
            'aviso',
            'Integração ainda não configurada na Cloudflare (HTTP 503)',
            [
              dados?.erro || 'Configure os 7 secrets obrigatórios no painel do Cloudflare Pages.',
              'Consulte docs/INTEGRACAO-JIRA-MIRO.md para configurar OPERATOR_TOKEN, Jira e Miro.',
            ]
          );
          return;
        }
        if (resp.status === 401) {
          exibirMensagemResultado(
            'erro',
            'Autenticação rejeitada (HTTP 401)',
            [dados?.erro || 'Verifique o Token de Operador informado e tente novamente.']
          );
          return;
        }
        if (resp.status === 403) {
          exibirMensagemResultado(
            'erro',
            'Origem bloqueada pela proteção anti-CSRF (HTTP 403)',
            [dados?.erro || 'A requisição deve partir da mesma origem do Observatório.']
          );
          return;
        }

        const linhasErro = [dados?.erro || `Falha na sincronização (HTTP ${resp.status}).`];
        if (Array.isArray(dados?.detalhes) && dados.detalhes.length > 0) {
          linhasErro.push(...dados.detalhes.slice(0, 3));
        }
        exibirMensagemResultado('erro', `Erro ao sincronizar (HTTP ${resp.status})`, linhasErro);
        return;
      }

      const links = [];
      let houveDuplicata = false;
      const resJira = dados?.resultados?.jira;
      const resMiro = dados?.resultados?.miro;

      if (resJira) {
        if (resJira.status === 'duplicado') {
          houveDuplicata = true;
          links.push({
            rotulo: `Jira Cloud — Duplicata evitada (${resJira.key}):`,
            url: resJira.url,
            textoLink: `Abrir ${resJira.key} ↗`,
          });
        } else if (resJira.status === 'criado') {
          links.push({
            rotulo: `Jira Cloud — Issue criada (${resJira.key}):`,
            url: resJira.url,
            textoLink: `Abrir ${resJira.key} ↗`,
          });
        }
      }

      if (resMiro) {
        if (resMiro.status === 'duplicado') {
          houveDuplicata = true;
          links.push({
            rotulo: `Miro — Duplicata evitada (Frame ${resMiro.frameId}):`,
            url: resMiro.url,
            textoLink: 'Abrir Board Miro ↗',
          });
        } else if (resMiro.status === 'criado') {
          links.push({
            rotulo: `Miro — Frame criado (${resMiro.itensCriados} itens no DAG):`,
            url: resMiro.url,
            textoLink: 'Abrir Board Miro ↗',
          });
        }
      }

      exibirMensagemResultado(
        houveDuplicata ? 'aviso' : 'sucesso',
        houveDuplicata
          ? 'Sincronização concluída com proteção de idempotência'
          : 'Ata sincronizada com sucesso',
        [
          `Assinatura verificada: ${dados?.assinatura || assinaturaAtual} • Enquadramento: Ramo ${dados?.ramo || validacaoAtual.dados.avaliacaoLGPD.ramo}.`,
        ],
        links
      );
    } catch {
      exibirMensagemResultado(
        'erro',
        'Falha de rede ao contactar /api/export-ata',
        ['Não foi possível alcançar o endpoint na mesma origem. Verifique sua conexão ou utilize o modo Dry-Run offline.']
      );
    } finally {
      enviando = false;
      btnEnviar.textContent = 'Confirmar e Enviar';
      tokenInput.value = '';
      atualizarEstadoBotoes();
    }
  }

  function getFocusableElements() {
    return Array.from(
      dialog.querySelectorAll('button:not([disabled]), input:not([disabled]), a[href], [tabindex="0"]')
    ).filter((el) => !el.hidden && el.offsetParent !== null);
  }

  function onKeyDownGlobal(event) {
    if (!aberto) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      fechar();
      return;
    }
    if (event.key === 'Tab') {
      const focusables = getFocusableElements();
      if (focusables.length === 0) {
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }

  function abrir(contexto, triggerElement = null) {
    triggerOrigem = triggerElement || document.activeElement;
    aberto = true;
    dryRunVisivel = false;
    dryRunPanel.hidden = true;
    btnDryRun.setAttribute('aria-expanded', 'false');
    btnCopyJson.hidden = true;
    tokenInput.value = '';

    backdrop.hidden = false;
    document.body.classList.add('modal-open');
    document.addEventListener('keydown', onKeyDownGlobal);
    btnClose.focus();

    void prepararContexto(contexto);
  }

  function fechar() {
    if (!aberto) {
      return;
    }
    aberto = false;
    tokenInput.value = '';
    backdrop.hidden = true;
    document.body.classList.remove('modal-open');
    document.removeEventListener('keydown', onKeyDownGlobal);
    if (triggerOrigem && typeof triggerOrigem.focus === 'function') {
      triggerOrigem.focus();
    }
    triggerOrigem = null;
  }

  btnClose.addEventListener('click', fechar);
  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop) {
      fechar();
    }
  });

  chkJira.addEventListener('change', () => {
    atualizarEstadoBotoes();
    atualizarDryRun();
  });

  chkMiro.addEventListener('change', () => {
    atualizarEstadoBotoes();
    atualizarDryRun();
  });

  btnDryRun.addEventListener('click', () => {
    dryRunVisivel = !dryRunVisivel;
    dryRunPanel.hidden = !dryRunVisivel;
    btnDryRun.setAttribute('aria-expanded', dryRunVisivel ? 'true' : 'false');
    copyNotice.textContent = '';
    atualizarDryRun();
  });

  btnCopyJson.addEventListener('click', () => {
    if (!dryRunJsonAtual) {
      return;
    }
    void copiarTextoSeguro(dryRunJsonAtual).then((ok) => {
      copyNotice.textContent = ok
        ? 'JSON copiado para a área de transferência.'
        : 'Selecione e copie o bloco JSON manualmente.';
    });
  });

  prodForm.addEventListener('submit', (event) => {
    void enviarProducao(event);
  });

  return {
    abrir,
    fechar,
    isOpen: () => aberto,
  };
}
