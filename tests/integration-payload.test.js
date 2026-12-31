import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  PREFIXO_SIMULACAO,
  validarRequisicaoExportacao,
  calcularAssinaturaAta,
  montarPayloadJira,
  montarPlanoMiro,
  somarDiasUteis,
  validarJiraBaseUrl,
  validarJiraProjectKey,
  validarMiroBoardId,
  validarAssinaturaAta,
} from '../site/src/domain/integration-payload.js';
import { onRequest, onRequestPost } from '../functions/api/export-ata.js';

const casos = JSON.parse(
  readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
);
const casoBase = casos.find((c) => c.vetor === 'ransomware') ?? casos[0];

function criarRequisicaoValida(overrides = {}) {
  return {
    caso: casoBase,
    origem: 'caso',
    etapaAtual: 5,
    porte: 'geral',
    destinos: ['jira', 'miro'],
    dataIso: '2026-12-31',
    criteriosLgpd: {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      dadosSensiveisOuVulneraveis: false,
      dadosFinanceirosOuSigilo: true,
      dadosAutenticacao: true,
      largaEscala: true,
    },
    ...overrides,
  };
}

test('trava de maturidade bloqueia exportação quando etapaAtual < 5 ou não inteira', () => {
  for (const etapaInvalida of [1, 2, 3, 4, 0, 6, null, undefined, '5']) {
    const res = validarRequisicaoExportacao(
      criarRequisicaoValida({ etapaAtual: etapaInvalida })
    );
    assert.equal(res.valido, false, `Deveria bloquear etapaAtual=${String(etapaInvalida)}`);
    assert.ok(
      res.erros.some((msg) => /Etapa 5|maturidade/i.test(msg)),
      'Mensagem deve mencionar a trava de maturidade na Etapa 5'
    );
  }

  const ok = validarRequisicaoExportacao(criarRequisicaoValida({ etapaAtual: 5 }));
  assert.equal(ok.valido, true);
  assert.equal(ok.dados.etapaAtual, 5);
});

test('recalcula obrigatoriamente lgpd-engine.js e calcula duedate em dias úteis (3 vs 6, pulando fins de semana)', async () => {
  // Quinta-feira 2026-12-31 -> +3 dias úteis = Terça 2027-01-05 (pula sáb 02 e dom 03)
  assert.equal(somarDiasUteis('2026-12-31', 3), '2027-01-05');
  // Quinta-feira 2026-12-31 -> +6 dias úteis = Sexta 2027-01-08
  assert.equal(somarDiasUteis('2026-12-31', 6), '2027-01-08');
  // Sexta-feira 2026-12-25 -> +3 dias úteis = Quarta 2026-12-30
  assert.equal(somarDiasUteis('2026-12-25', 3), '2026-12-30');

  // Mesmo se cliente tentar forjar ramo 5A no objeto, servidor recalcula 5B pelos critérios
  const reqGeral = criarRequisicaoValida({
    porte: 'geral',
    dataIso: '2026-12-31',
    ramo: '5A',
  });
  const valGeral = validarRequisicaoExportacao(reqGeral);
  assert.equal(valGeral.valido, true);
  assert.equal(valGeral.dados.avaliacaoLGPD.ramo, '5B');
  assert.equal(valGeral.dados.avaliacaoLGPD.prazoDiasUteis, 3);

  const assGeral = await calcularAssinaturaAta({
    casoId: valGeral.dados.caso.id,
    criteriosLgpd: valGeral.dados.criteriosLgpd,
    porte: 'geral',
    dataIso: valGeral.dados.dataIso,
  });
  const jiraGeral = montarPayloadJira({
    ata: valGeral.dados.ata,
    assinatura: assGeral,
    projectKey: 'GRC',
    dataReferencia: '2026-12-31',
  });
  assert.equal(jiraGeral.fields.duedate, '2027-01-05');

  // Porte EPP -> 6 dias úteis
  const valEpp = validarRequisicaoExportacao(
    criarRequisicaoValida({ porte: 'epp', dataIso: '2026-12-31' })
  );
  assert.equal(valEpp.valido, true);
  assert.equal(valEpp.dados.avaliacaoLGPD.ramo, '5B');
  assert.equal(valEpp.dados.avaliacaoLGPD.prazoDiasUteis, 6);

  const assEpp = await calcularAssinaturaAta({
    casoId: valEpp.dados.caso.id,
    criteriosLgpd: valEpp.dados.criteriosLgpd,
    porte: 'epp',
    dataIso: valEpp.dados.dataIso,
  });
  const jiraEpp = montarPayloadJira({
    ata: valEpp.dados.ata,
    assinatura: assEpp,
    projectKey: 'GRC',
    dataReferencia: '2026-12-31',
  });
  assert.equal(jiraEpp.fields.duedate, '2027-01-08');

  // Ramo 5A (nenhum critério objetivo) -> sem duedate externo e label anpd-5a
  const val5a = validarRequisicaoExportacao(
    criarRequisicaoValida({
      criteriosLgpd: {
        envolveDadosPessoais: true,
        afetaInteressesDireitos: true,
        dadosSensiveisOuVulneraveis: false,
        dadosFinanceirosOuSigilo: false,
        dadosAutenticacao: false,
        largaEscala: false,
      },
    })
  );
  assert.equal(val5a.valido, true);
  assert.equal(val5a.dados.avaliacaoLGPD.ramo, '5A');
  assert.equal(val5a.dados.avaliacaoLGPD.prazoDiasUteis, null);

  const ass5a = await calcularAssinaturaAta({
    casoId: val5a.dados.caso.id,
    criteriosLgpd: val5a.dados.criteriosLgpd,
    porte: 'geral',
    dataIso: val5a.dados.dataIso,
  });
  const jira5a = montarPayloadJira({
    ata: val5a.dados.ata,
    assinatura: ass5a,
    projectKey: 'GRC',
    dataReferencia: '2026-12-31',
  });
  assert.equal(jira5a.fields.duedate, undefined);
  assert.ok(jira5a.fields.labels.includes('anpd-5a'));
});

test('assinatura SHA-256 ata-<12hex> é determinística e muda quando qualquer critério ou porte muda', async () => {
  const baseInput = {
    casoId: casoBase.id,
    porte: 'geral',
    dataIso: '2026-12-31T14:22:10.000Z',
    criteriosLgpd: {
      dadosSensiveisOuVulneraveis: false,
      dadosFinanceirosOuSigilo: true,
      dadosAutenticacao: true,
      largaEscala: false,
    },
  };

  const h1 = await calcularAssinaturaAta(baseInput);
  const h2 = await calcularAssinaturaAta({
    ...baseInput,
    dataIso: '2026-12-31',
  });

  assert.equal(validarAssinaturaAta(h1), true);
  assert.match(h1, /^ata-[a-f0-9]{12}$/);
  assert.equal(h1, h2, 'Mesma Ata no mesmo dia deve gerar a mesma assinatura');

  const hCritAlterado = await calcularAssinaturaAta({
    ...baseInput,
    criteriosLgpd: {
      ...baseInput.criteriosLgpd,
      largaEscala: true,
    },
  });
  assert.notEqual(h1, hCritAlterado, 'Alterar critério deve gerar assinatura diferente');

  const hPorteAlterado = await calcularAssinaturaAta({
    ...baseInput,
    porte: 'epp',
  });
  assert.notEqual(h1, hPorteAlterado, 'Alterar porte deve gerar assinatura diferente');
});

test('montarPayloadJira gera ADF v1 válido, prefixo [SIMULAÇÃO GRC], prioridade e labels sanitizadas', async () => {
  const val = validarRequisicaoExportacao(criarRequisicaoValida());
  assert.equal(val.valido, true);

  const assinatura = await calcularAssinaturaAta({
    casoId: val.dados.caso.id,
    criteriosLgpd: val.dados.criteriosLgpd,
    porte: val.dados.porte,
    dataIso: val.dados.dataIso,
  });

  const payload = montarPayloadJira({
    ata: val.dados.ata,
    assinatura,
    projectKey: 'GRC_LAB',
    dataReferencia: '2026-12-31',
  });

  assert.equal(payload.fields.project.key, 'GRC_LAB');
  assert.ok(payload.fields.summary.startsWith(PREFIXO_SIMULACAO));
  assert.equal(payload.fields.priority.name, 'Highest');
  assert.equal(payload.fields.description.type, 'doc');
  assert.equal(payload.fields.description.version, 1);
  assert.ok(Array.isArray(payload.fields.description.content));
  assert.ok(payload.fields.description.content.length >= 6);

  // Garante zero nós de texto vazios no ADF (Jira v3 rejeita texto vazio)
  const verificarAdf = (node) => {
    if (node.type === 'text') {
      assert.equal(typeof node.text, 'string');
      assert.ok(node.text.length > 0, 'Nó text do ADF não pode ser vazio');
    }
    if (Array.isArray(node.content)) {
      node.content.forEach(verificarAdf);
    }
  };
  verificarAdf(payload.fields.description);

  // Labels sanitizadas obrigatórias
  const labels = payload.fields.labels;
  assert.ok(labels.includes('simulacao-grc'));
  assert.ok(labels.includes('anpd-5b'));
  assert.ok(labels.includes(assinatura));
  assert.ok(labels.includes('t1486'));
  for (const label of labels) {
    assert.match(label, /^[a-z0-9._-]+$/, `Label Jira não sanitizada: ${label}`);
  }
});

test('montarPlanoMiro gera Frame isolado, nós DAG + Termômetro e connectors sem IDs órfãos', async () => {
  const val = validarRequisicaoExportacao(criarRequisicaoValida());
  const assinatura = await calcularAssinaturaAta({
    casoId: val.dados.caso.id,
    criteriosLgpd: val.dados.criteriosLgpd,
    porte: val.dados.porte,
    dataIso: val.dados.dataIso,
  });

  const plano = montarPlanoMiro({ ata: val.dados.ata, assinatura });

  assert.ok(plano.frame.data.title.startsWith(PREFIXO_SIMULACAO));
  assert.ok(plano.frame.data.title.includes(assinatura));
  assert.equal(plano.nodes.length, 6);

  const pilares = plano.nodes.map((n) => n.pilar);
  assert.deepEqual(pilares, ['incidente', 'mitre', 'nist', 'cobit', 'lgpd', 'termometro']);

  const idsValidos = new Set(plano.nodes.map((n) => n.localId));
  assert.equal(idsValidos.size, plano.nodes.length, 'localId dos nós deve ser único');
  assert.ok(plano.connectors.length >= 4);

  for (const conn of plano.connectors) {
    assert.ok(idsValidos.has(conn.fromLocalId), `fromLocalId órfão: ${conn.fromLocalId}`);
    assert.ok(idsValidos.has(conn.toLocalId), `toLocalId órfão: ${conn.toLocalId}`);
    assert.notEqual(conn.fromLocalId, conn.toLocalId);
  }
});

test('rejeita projectKey, boardId, jiraBaseUrl e assinatura malformados (proteção JQL Injection / SSRF)', () => {
  // projectKey
  assert.equal(validarJiraProjectKey('GRC'), true);
  assert.equal(validarJiraProjectKey('SEC_OPS_2026'), true);
  assert.equal(validarJiraProjectKey('GRC" OR 1=1 --'), false);
  assert.equal(validarJiraProjectKey('grc'), false);
  assert.equal(validarJiraProjectKey('A'), false);

  // boardId
  assert.equal(validarMiroBoardId('uXjVK1234abc='), true);
  assert.equal(validarMiroBoardId('../admin/boards'), false);
  assert.equal(validarMiroBoardId('abc'), false);
  assert.equal(validarMiroBoardId('board id com espaco'), false);

  // jiraBaseUrl (SSRF e protocolo)
  assert.equal(
    validarJiraBaseUrl('https://empresa.atlassian.net/'),
    'https://empresa.atlassian.net'
  );
  assert.equal(validarJiraBaseUrl('http://empresa.atlassian.net'), null);
  assert.equal(validarJiraBaseUrl('https://localhost:8080'), null);
  assert.equal(validarJiraBaseUrl('https://127.0.0.1'), null);
  assert.equal(validarJiraBaseUrl('https://169.254.169.254/latest/meta-data'), null);
  assert.equal(validarJiraBaseUrl('https://10.0.0.1'), null);
  assert.equal(validarJiraBaseUrl('https://user:pass@empresa.atlassian.net'), null);
  assert.equal(validarJiraBaseUrl('javascript:alert(1)'), null);

  // assinatura
  assert.equal(validarAssinaturaAta('ata-0123456789ab'), true);
  assert.equal(validarAssinaturaAta('ata-0123456789ab" OR project != "X'), false);
  assert.equal(validarAssinaturaAta('ata-ZZZZZZZZZZZZ'), false);

  // montarPayloadJira lança erro com projectKey malicioso
  const val = validarRequisicaoExportacao(criarRequisicaoValida());
  assert.throws(
    () =>
      montarPayloadJira({
        ata: val.dados.ata,
        assinatura: 'ata-0123456789ab',
        projectKey: 'GRC" OR 1=1',
      }),
    /projectKey/i
  );

  // Códigos técnicos fora do glossário são rejeitados
  const valInjecao = validarRequisicaoExportacao(
    criarRequisicaoValida({
      caso: {
        ...casoBase,
        mitre: ['T1486', 'T9999" OR 1=1'],
      },
    })
  );
  assert.equal(valInjecao.valido, false);
});

test('Cloudflare Function /api/export-ata aplica portões 405, 403, 503, 401, 413 e idempotência Jira/Miro', async () => {
  const origin = 'https://grc-crises.pages.dev';
  const endpoint = `${origin}/api/export-ata`;
  const envBase = {
    OPERATOR_TOKEN: 'segredo-operador-forte-2026',
    JIRA_BASE_URL: 'https://org-demo.atlassian.net',
    JIRA_EMAIL: 'bot@org-demo.com',
    JIRA_API_TOKEN: 'jira-token-ficticio',
    JIRA_PROJECT_KEY: 'GRC',
    MIRO_ACCESS_TOKEN: 'miro-token-ficticio',
    MIRO_BOARD_ID: 'uXjVK98765432=',
  };

  // 405 para GET
  const respGet = await onRequest({
    request: new Request(endpoint, { method: 'GET' }),
    env: envBase,
  });
  assert.equal(respGet.status, 405);
  assert.equal(respGet.headers.get('Cache-Control'), 'no-store');
  assert.equal(respGet.headers.get('X-Content-Type-Options'), 'nosniff');

  // 403 para Origin divergente (anti-CSRF)
  const respCsrf = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        'X-Operator-Token': envBase.OPERATOR_TOKEN,
      },
      body: JSON.stringify(criarRequisicaoValida()),
    }),
    env: envBase,
  });
  assert.equal(respCsrf.status, 403);

  // 503 quando OPERATOR_TOKEN não está configurado
  const respNoSecret = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: { Origin: origin, 'X-Operator-Token': 'qualquer' },
      body: JSON.stringify(criarRequisicaoValida()),
    }),
    env: {},
  });
  assert.equal(respNoSecret.status, 503);

  // 401 quando X-Operator-Token está incorreto
  const respBadAuth = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: { Origin: origin, 'X-Operator-Token': 'token-errado' },
      body: JSON.stringify(criarRequisicaoValida()),
    }),
    env: envBase,
  });
  assert.equal(respBadAuth.status, 401);

  // 413 para payload > 32 KB
  const payloadGrande = JSON.stringify({ lixo: 'x'.repeat(35 * 1024) });
  const respLarge = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: { Origin: origin, 'X-Operator-Token': envBase.OPERATOR_TOKEN },
      body: payloadGrande,
    }),
    env: envBase,
  });
  assert.equal(respLarge.status, 413);

  // Fluxo feliz: criação Jira + Miro
  const chamadas = [];
  let seqId = 100;
  const mockFetchCriar = async (url, init = {}) => {
    chamadas.push({ url: String(url), method: init.method || 'GET' });
    if (String(url).endsWith('/rest/api/3/search/jql')) {
      return new Response(JSON.stringify({ issues: [] }), { status: 200 });
    }
    if (String(url).endsWith('/rest/api/3/issue')) {
      return new Response(JSON.stringify({ key: 'GRC-42' }), { status: 201 });
    }
    if (String(url).includes('/items?type=frame')) {
      return new Response(JSON.stringify({ data: [] }), { status: 200 });
    }
    if (String(url).endsWith('/frames')) {
      return new Response(JSON.stringify({ id: 'frame-900' }), { status: 201 });
    }
    if (String(url).endsWith('/shapes') || String(url).endsWith('/connectors')) {
      seqId += 1;
      return new Response(JSON.stringify({ id: `item-${seqId}` }), { status: 201 });
    }
    return new Response('{}', { status: 404 });
  };

  const respOk = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: {
        Origin: origin,
        'Content-Type': 'application/json',
        'X-Operator-Token': envBase.OPERATOR_TOKEN,
      },
      body: JSON.stringify(criarRequisicaoValida()),
    }),
    env: envBase,
    fetchImpl: mockFetchCriar,
  });

  assert.equal(respOk.status, 200);
  assert.equal(respOk.headers.get('Cache-Control'), 'no-store');
  assert.equal(respOk.headers.get('X-Content-Type-Options'), 'nosniff');

  const bodyOk = await respOk.json();
  assert.equal(validarAssinaturaAta(bodyOk.assinatura), true);
  assert.equal(bodyOk.ramo, '5B');
  assert.equal(bodyOk.resultados.jira.status, 'criado');
  assert.equal(bodyOk.resultados.jira.key, 'GRC-42');
  assert.equal(bodyOk.resultados.miro.status, 'criado');
  assert.equal(bodyOk.resultados.miro.frameId, 'frame-900');
  assert.equal(bodyOk.resultados.miro.itensCriados, 12); // 1 frame + 6 shapes + 5 connectors

  // Fluxo de idempotência: evita duplicar Jira e Miro quando assinatura já existe
  const mockFetchDuplicado = async (url) => {
    if (String(url).endsWith('/rest/api/3/search/jql')) {
      return new Response(JSON.stringify({ issues: [{ key: 'GRC-42' }] }), { status: 200 });
    }
    if (String(url).includes('/items?type=frame')) {
      return new Response(
        JSON.stringify({
          data: [{ id: 'frame-900', data: { title: `[SIMULAÇÃO GRC] Caso · ${bodyOk.assinatura}` } }],
        }),
        { status: 200 }
      );
    }
    throw new Error(`Não deveria criar novo recurso em duplicata: ${url}`);
  };

  const respDup = await onRequestPost({
    request: new Request(endpoint, {
      method: 'POST',
      headers: {
        Origin: origin,
        'Content-Type': 'application/json',
        'X-Operator-Token': envBase.OPERATOR_TOKEN,
      },
      body: JSON.stringify(criarRequisicaoValida()),
    }),
    env: envBase,
    fetchImpl: mockFetchDuplicado,
  });

  assert.equal(respDup.status, 200);
  const bodyDup = await respDup.json();
  assert.equal(bodyDup.resultados.jira.status, 'duplicado');
  assert.equal(bodyDup.resultados.jira.key, 'GRC-42');
  assert.equal(bodyDup.resultados.miro.status, 'duplicado');
  assert.equal(bodyDup.resultados.miro.frameId, 'frame-900');
});
