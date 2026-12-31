/**
 * Cloudflare Pages Function — POST /api/export-ata
 * Integração direta da Ata Executiva (v2.2) com Jira Cloud (REST API v3) e Miro (REST API v2),
 * protegida pelos 5 portões de integridade (Origem anti-CSRF, Auth SHA-256 em tempo constante,
 * limite 32 KB + Schema Zero Trust, proteção JQL/SSRF e idempotência por assinatura SHA-256).
 *
 * Zero dependências externas; utiliza apenas APIs nativas Web/Cloudflare.
 */

import {
  validarRequisicaoExportacao,
  calcularAssinaturaAta,
  montarPayloadJira,
  montarPlanoMiro,
  validarJiraBaseUrl,
  validarJiraProjectKey,
  validarMiroBoardId,
  validarAssinaturaAta,
} from '../../site/src/domain/integration-payload.js';

const MAX_BODY_BYTES = 32 * 1024;
const MIRO_API_ORIGIN = 'https://api.miro.com/v2';

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}

function encodeBase64Utf8(texto) {
  const bytes = new TextEncoder().encode(String(texto));
  let binario = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binario += String.fromCharCode(bytes[i]);
  }
  return btoa(binario);
}

async function sha256Bytes(texto) {
  const data = new TextEncoder().encode(String(texto));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

/**
 * Comparação em tempo constante dos digests SHA-256 do token de operador.
 */
async function compararTokensTempoConstante(tokenRecebido, tokenEsperado) {
  const [hashA, hashB] = await Promise.all([
    sha256Bytes(tokenRecebido),
    sha256Bytes(tokenEsperado),
  ]);
  if (hashA.length !== hashB.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < hashA.length; i += 1) {
    diff |= hashA[i] ^ hashB[i];
  }
  return diff === 0;
}

async function lerJsonSeguro(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

async function executarExportacaoJira({
  ata,
  assinatura,
  dataReferencia,
  jiraBaseUrl,
  jiraEmail,
  jiraApiToken,
  projectKey,
  fetchFn,
}) {
  const authHeader = `Basic ${encodeBase64Utf8(`${jiraEmail}:${jiraApiToken}`)}`;
  const commonHeaders = {
    Authorization: authHeader,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };

  // Portão 5: Idempotência via JQL parametrizado (projectKey e assinatura já validados por regex)
  const jql = `project = "${projectKey}" AND labels = "${assinatura}"`;
  const searchResp = await fetchFn(`${jiraBaseUrl}/rest/api/3/search/jql`, {
    method: 'POST',
    headers: commonHeaders,
    body: JSON.stringify({
      jql,
      maxResults: 1,
      fields: ['summary'],
    }),
  });

  if (!searchResp.ok) {
    throw new Error(`Falha ao verificar idempotência no Jira (HTTP ${searchResp.status}).`);
  }

  const searchData = await lerJsonSeguro(searchResp);
  const existente = Array.isArray(searchData?.issues) && searchData.issues.length > 0
    ? searchData.issues[0]
    : null;

  if (existente && existente.key) {
    const keyExistente = String(existente.key);
    return {
      status: 'duplicado',
      key: keyExistente,
      url: `${jiraBaseUrl}/browse/${encodeURIComponent(keyExistente)}`,
    };
  }

  const payload = montarPayloadJira({
    ata,
    assinatura,
    projectKey,
    dataReferencia,
  });

  const createResp = await fetchFn(`${jiraBaseUrl}/rest/api/3/issue`, {
    method: 'POST',
    headers: commonHeaders,
    body: JSON.stringify(payload),
  });

  if (!createResp.ok) {
    throw new Error(`Falha ao criar issue no Jira Cloud (HTTP ${createResp.status}).`);
  }

  const createdData = await lerJsonSeguro(createResp);
  const keyCriada = String(createdData?.key || '');
  if (!keyCriada) {
    throw new Error('Resposta inesperada do Jira Cloud ao criar issue.');
  }

  return {
    status: 'criado',
    key: keyCriada,
    url: `${jiraBaseUrl}/browse/${encodeURIComponent(keyCriada)}`,
  };
}

async function executarExportacaoMiro({
  ata,
  assinatura,
  miroAccessToken,
  boardId,
  fetchFn,
}) {
  const boardEncoded = encodeURIComponent(boardId);
  const boardUrl = `https://miro.com/app/board/${boardEncoded}/`;
  const headers = {
    Authorization: `Bearer ${miroAccessToken}`,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };

  // Portão 5: Idempotência verificando frames existentes com a assinatura SHA-256
  const listResp = await fetchFn(
    `${MIRO_API_ORIGIN}/boards/${boardEncoded}/items?type=frame&limit=50`,
    {
      method: 'GET',
      headers,
    }
  );

  if (!listResp.ok) {
    throw new Error(`Falha ao consultar frames no Miro (HTTP ${listResp.status}).`);
  }

  const listData = await lerJsonSeguro(listResp);
  const frames = Array.isArray(listData?.data) ? listData.data : [];
  const frameExistente = frames.find((item) =>
    String(item?.data?.title || '').includes(assinatura)
  );

  if (frameExistente && frameExistente.id) {
    return {
      status: 'duplicado',
      frameId: String(frameExistente.id),
      url: boardUrl,
    };
  }

  const plano = montarPlanoMiro({ ata, assinatura });

  // 1) Criar Frame isolado
  const frameResp = await fetchFn(`${MIRO_API_ORIGIN}/boards/${boardEncoded}/frames`, {
    method: 'POST',
    headers,
    body: JSON.stringify(plano.frame),
  });

  if (!frameResp.ok) {
    throw new Error(`Falha ao criar frame no Miro (HTTP ${frameResp.status}).`);
  }

  const frameData = await lerJsonSeguro(frameResp);
  const frameId = String(frameData?.id || '');
  if (!frameId) {
    throw new Error('Resposta inesperada do Miro ao criar frame.');
  }

  // 2) Criar Shapes filhos dentro do Frame
  const localParaRemoto = new Map();
  let itensCriados = 1; // Frame

  for (const node of plano.nodes) {
    const shapePayload = {
      ...node.payload,
      parent: { id: frameId },
    };
    const shapeResp = await fetchFn(`${MIRO_API_ORIGIN}/boards/${boardEncoded}/shapes`, {
      method: 'POST',
      headers,
      body: JSON.stringify(shapePayload),
    });

    if (!shapeResp.ok) {
      throw new Error(`Falha ao criar nó do DAG no Miro (HTTP ${shapeResp.status}).`);
    }

    const shapeData = await lerJsonSeguro(shapeResp);
    const shapeId = String(shapeData?.id || '');
    if (!shapeId) {
      throw new Error('Resposta inesperada do Miro ao criar nó do DAG.');
    }
    localParaRemoto.set(node.localId, shapeId);
    itensCriados += 1;
  }

  // 3) Criar Connectors sequenciais entre os nós do DAG
  for (const conn of plano.connectors) {
    const startId = localParaRemoto.get(conn.fromLocalId);
    const endId = localParaRemoto.get(conn.toLocalId);
    if (!startId || !endId) {
      continue;
    }

    const connPayload = {
      startItem: { id: startId },
      endItem: { id: endId },
      ...conn.payloadTemplate,
    };

    const connResp = await fetchFn(`${MIRO_API_ORIGIN}/boards/${boardEncoded}/connectors`, {
      method: 'POST',
      headers,
      body: JSON.stringify(connPayload),
    });

    if (!connResp.ok) {
      throw new Error(`Falha ao criar conector no Miro (HTTP ${connResp.status}).`);
    }

    itensCriados += 1;
  }

  return {
    status: 'criado',
    frameId,
    itensCriados,
    url: boardUrl,
  };
}

export async function onRequestPost(context) {
  const { request, env = {} } = context || {};
  const fetchFn = typeof context?.fetchImpl === 'function' ? context.fetchImpl : globalThis.fetch;

  if (!request) {
    return jsonResponse({ erro: 'Requisição inválida.' }, 400);
  }

  // 1) Validação de Origem (anti-CSRF)
  let expectedOrigin = '';
  try {
    expectedOrigin = new URL(request.url).origin;
  } catch {
    return jsonResponse({ erro: 'URL da requisição inválida.' }, 400);
  }

  const originHeader = request.headers.get('Origin');
  if (!originHeader || originHeader !== expectedOrigin) {
    return jsonResponse({ erro: 'Origem não autorizada.' }, 403);
  }

  // 2) Autenticação de Operador em tempo constante
  const operatorSecret = typeof env.OPERATOR_TOKEN === 'string' ? env.OPERATOR_TOKEN.trim() : '';
  if (!operatorSecret) {
    return jsonResponse(
      {
        erro: 'Integração indisponível: OPERATOR_TOKEN não configurado no ambiente Cloudflare.',
      },
      503
    );
  }

  const providedToken = request.headers.get('X-Operator-Token');
  if (typeof providedToken !== 'string' || !providedToken.trim()) {
    return jsonResponse({ erro: 'Token de operador ausente.' }, 401);
  }

  const tokenValido = await compararTokensTempoConstante(providedToken.trim(), operatorSecret);
  if (!tokenValido) {
    return jsonResponse({ erro: 'Token de operador inválido.' }, 401);
  }

  // 3) Limite de tamanho (32 KB) + Parsing JSON seguro + Validação Zero Trust
  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader !== null) {
    const declaredLen = Number(contentLengthHeader);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
      return jsonResponse({ erro: 'Payload excede o limite máximo permitido de 32 KB.' }, 413);
    }
  }

  let rawBuffer;
  try {
    rawBuffer = await request.arrayBuffer();
  } catch {
    return jsonResponse({ erro: 'Não foi possível ler o corpo da requisição.' }, 400);
  }

  if (rawBuffer.byteLength > MAX_BODY_BYTES) {
    return jsonResponse({ erro: 'Payload excede o limite máximo permitido de 32 KB.' }, 413);
  }

  let body;
  try {
    const rawText = new TextDecoder().decode(rawBuffer);
    body = JSON.parse(rawText);
  } catch {
    return jsonResponse({ erro: 'JSON malformado no corpo da requisição.' }, 400);
  }

  const validacao = validarRequisicaoExportacao(body);
  if (!validacao.valido || !validacao.dados) {
    return jsonResponse(
      {
        erro: validacao.erros[0] || 'Requisição rejeitada pela validação Zero Trust.',
        detalhes: validacao.erros,
      },
      400
    );
  }

  const { dados } = validacao;
  const assinatura = await calcularAssinaturaAta({
    casoId: dados.caso.id,
    criteriosLgpd: dados.criteriosLgpd,
    porte: dados.porte,
    dataIso: dados.dataIso,
  });

  if (!validarAssinaturaAta(assinatura)) {
    return jsonResponse({ erro: 'Falha ao gerar assinatura SHA-256 da Ata.' }, 500);
  }

  // 4) Validação de secrets e proteções contra JQL Injection e SSRF antes de chamadas externas
  const querJira = dados.destinos.includes('jira');
  const querMiro = dados.destinos.includes('miro');

  let jiraConfig = null;
  if (querJira) {
    const jiraBaseUrl = validarJiraBaseUrl(env.JIRA_BASE_URL);
    const jiraEmail = typeof env.JIRA_EMAIL === 'string' ? env.JIRA_EMAIL.trim() : '';
    const jiraApiToken = typeof env.JIRA_API_TOKEN === 'string' ? env.JIRA_API_TOKEN.trim() : '';
    const projectKey = typeof env.JIRA_PROJECT_KEY === 'string' ? env.JIRA_PROJECT_KEY.trim() : '';

    if (!env.JIRA_BASE_URL || !jiraEmail || !jiraApiToken || !projectKey) {
      return jsonResponse(
        {
          erro: 'Secrets do Jira Cloud incompletos no ambiente Cloudflare.',
        },
        503
      );
    }
    if (!jiraBaseUrl) {
      return jsonResponse(
        {
          erro: 'Configuração JIRA_BASE_URL inválida (somente HTTPS público permitido).',
        },
        503
      );
    }
    if (!validarJiraProjectKey(projectKey)) {
      return jsonResponse(
        {
          erro: 'Configuração JIRA_PROJECT_KEY inválida.',
        },
        503
      );
    }

    jiraConfig = { jiraBaseUrl, jiraEmail, jiraApiToken, projectKey };
  }

  let miroConfig = null;
  if (querMiro) {
    const miroAccessToken = typeof env.MIRO_ACCESS_TOKEN === 'string'
      ? env.MIRO_ACCESS_TOKEN.trim()
      : '';
    const boardId = typeof env.MIRO_BOARD_ID === 'string' ? env.MIRO_BOARD_ID.trim() : '';

    if (!miroAccessToken || !boardId) {
      return jsonResponse(
        {
          erro: 'Secrets do Miro incompletos no ambiente Cloudflare.',
        },
        503
      );
    }
    if (!validarMiroBoardId(boardId)) {
      return jsonResponse(
        {
          erro: 'Configuração MIRO_BOARD_ID inválida.',
        },
        503
      );
    }

    miroConfig = { miroAccessToken, boardId };
  }

  // 5) Execução das integrações solicitadas (erros sanitizados)
  const resultados = {};
  const errosExecucao = [];

  if (querJira && jiraConfig) {
    try {
      resultados.jira = await executarExportacaoJira({
        ata: dados.ata,
        assinatura,
        dataReferencia: dados.dataIso,
        ...jiraConfig,
        fetchFn,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erro ao integrar com Jira Cloud.';
      resultados.jira = { status: 'erro', erro: msg };
      errosExecucao.push(`Jira: ${msg}`);
    }
  }

  if (querMiro && miroConfig) {
    try {
      resultados.miro = await executarExportacaoMiro({
        ata: dados.ata,
        assinatura,
        ...miroConfig,
        fetchFn,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erro ao integrar com Miro.';
      resultados.miro = { status: 'erro', erro: msg };
      errosExecucao.push(`Miro: ${msg}`);
    }
  }

  const respostaBase = {
    assinatura,
    ramo: dados.avaliacaoLGPD.ramo,
    prazoDiasUteis: dados.avaliacaoLGPD.prazoDiasUteis,
    resultados,
  };

  if (errosExecucao.length > 0) {
    return jsonResponse(
      {
        ...respostaBase,
        erro: errosExecucao.join(' | '),
      },
      502
    );
  }

  return jsonResponse(respostaBase, 200);
}

/**
 * Responde 405 Method Not Allowed para qualquer método HTTP diferente de POST.
 */
export async function onRequest(context) {
  if (context?.request?.method === 'POST') {
    return onRequestPost(context);
  }
  return jsonResponse(
    { erro: 'Método HTTP não permitido. Utilize POST em /api/export-ata.' },
    405,
    { Allow: 'POST' }
  );
}
