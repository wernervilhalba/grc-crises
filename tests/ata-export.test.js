import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  gerarAtaMarkdown,
  gerarAtaJson,
  sugerirNomeArquivoAta,
} from '../site/src/domain/ata-builder.js';
import {
  sanitizarUrlExterna,
  sanitizarNomeArquivo,
} from '../site/src/core/sanitize.js';
import {
  parseRouteFromHash,
  validarParametrosRota,
  DEFAULT_TAB,
} from '../site/src/core/state.js';

const casos = JSON.parse(
  readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
);
const casoRansomware = casos.find((c) => c.vetor === 'ransomware') ?? casos[0];
const casoTecnico = casos.find((c) => c.lgpd_relevante === false) ?? casos[0];

test('gerarAtaMarkdown e gerarAtaJson para Ramo 5B (regra geral 3 dias úteis)', () => {
  const contexto = {
    item: casoRansomware,
    origem: 'caso',
    etapaAtual: 3,
    criteriosInput: {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      dadosAutenticacao: true,
      largaEscala: true,
      porteAgente: 'geral',
    },
    auditoria: {
      valida: true,
      totalBlocos: casos.length,
      ultimaAtualizacao: '30/12/2026',
    },
    geradoEm: '2026-12-30T16:30:00.000Z',
  };

  const md = gerarAtaMarkdown(contexto);
  assert.match(md, /Ramo 5B/);
  assert.match(md, /3 dias úteis/);
  assert.match(md, /20 dias úteis/);
  assert.match(md, /5 anos/);
  assert.match(md, /Dezembro\/2026/);
  assert.match(md, /Aviso educacional/i);
  assert.match(md, /MITRE ATT&CK/);
  assert.match(md, /NIST CSF 2\.0/);
  assert.match(md, /COBIT 2019/);

  const parsed = JSON.parse(gerarAtaJson(contexto));
  assert.equal(parsed.decisaoRegulatoria.ramo, '5B');
  assert.equal(parsed.decisaoRegulatoria.comunicarANPD, true);
  assert.equal(parsed.decisaoRegulatoria.comunicarTitulares, true);
  assert.equal(parsed.decisaoRegulatoria.prazoDiasUteis, 3);
  assert.equal(parsed.decisaoRegulatoria.prazoComplementacaoDiasUteis, 20);
  assert.equal(parsed.decisaoRegulatoria.prazoGuardaRegistroAnos, 5);
  assert.equal(parsed.dataBaseNormativa, 'Dezembro/2026');
  assert.equal(parsed.auditoria.totalBlocos, casos.length);
  assert.ok(parsed.mapeamento.mitre.length >= 1);
  assert.ok(parsed.mapeamento.nist.length >= 1);
  assert.ok(parsed.mapeamento.cobit.length >= 1);
});

test('gerarAtaJson e gerarAtaMarkdown para Ramo 5B EPP (6 dias úteis)', () => {
  const contexto = {
    item: casoRansomware,
    origem: 'caso',
    criteriosInput: {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      dadosSensiveisOuVulneraveis: true,
      porteAgente: 'epp',
    },
  };

  const parsed = JSON.parse(gerarAtaJson(contexto));
  assert.equal(parsed.decisaoRegulatoria.ramo, '5B');
  assert.equal(parsed.decisaoRegulatoria.porteAgente, 'epp');
  assert.equal(parsed.decisaoRegulatoria.prazoDiasUteis, 6);

  const md = gerarAtaMarkdown(contexto);
  assert.match(md, /6 dias úteis/);
  assert.match(md, /EPP/);
});

test('gerarAtaMarkdown e gerarAtaJson para Ramo 5A (registro interno obrigatório)', () => {
  const contexto = {
    item: casoTecnico,
    origem: 'caso',
    criteriosInput: {
      envolveDadosPessoais: true,
      afetaInteressesDireitos: true,
      dadosSensiveisOuVulneraveis: false,
      dadosFinanceirosOuSigilo: false,
      dadosAutenticacao: false,
      largaEscala: false,
      porteAgente: 'geral',
    },
  };

  const md = gerarAtaMarkdown(contexto);
  assert.match(md, /Ramo 5A/);
  assert.match(md, /5 anos/);
  assert.match(md, /Não aplicável/);

  const parsed = JSON.parse(gerarAtaJson(contexto));
  assert.equal(parsed.decisaoRegulatoria.ramo, '5A');
  assert.equal(parsed.decisaoRegulatoria.comunicarANPD, false);
  assert.equal(parsed.decisaoRegulatoria.prazoDiasUteis, null);
  assert.equal(parsed.decisaoRegulatoria.registroInternoObrigatorio, true);
  assert.equal(parsed.decisaoRegulatoria.prazoGuardaRegistroAnos, 5);
});

test('sanitizarUrlExterna aceita apenas https: e rejeita esquemas perigosos ou inválidos', () => {
  assert.equal(
    sanitizarUrlExterna('https://nvd.nist.gov/vuln/detail/CVE-2026-161211'),
    'https://nvd.nist.gov/vuln/detail/CVE-2026-161211'
  );
  assert.equal(sanitizarUrlExterna('javascript:alert(1)'), null);
  assert.equal(sanitizarUrlExterna('JAVASCRIPT:alert(1)'), null);
  assert.equal(sanitizarUrlExterna('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(sanitizarUrlExterna('vbscript:msgbox(1)'), null);
  assert.equal(sanitizarUrlExterna('http://example.com/inseguro'), null);
  assert.equal(sanitizarUrlExterna(''), null);
  assert.equal(sanitizarUrlExterna('/caminho/relativo'), null);
  assert.equal(sanitizarUrlExterna('https://example.com/\nheader'), null);
  assert.equal(sanitizarUrlExterna(null), null);
});

test('sanitizarNomeArquivo remove acentos, caracteres especiais e impede path traversal', () => {
  assert.equal(
    sanitizarNomeArquivo('../../etc/passwd', 'md'),
    'etc-passwd.md'
  );
  assert.equal(
    sanitizarNomeArquivo('Ata Executiva — Ação & Decisão (2026)!', 'JSON'),
    'ata-executiva-acao-decisao-2026.json'
  );
  assert.equal(
    sanitizarNomeArquivo('dir\\sub/../../../ata', '.md'),
    'dir-sub-ata.md'
  );
  assert.equal(sanitizarNomeArquivo('...', 'md'), 'ata-executiva.md');

  const longo = sanitizarNomeArquivo('a'.repeat(120), 'md');
  assert.ok(longo.length <= 67);
  assert.match(longo, /^[a-z0-9_-]+\.md$/);

  const sugerido = sugerirNomeArquivoAta({ id: 'caso/../teste?' }, 'md');
  assert.equal(sugerido.includes('..'), false);
  assert.equal(sugerido.includes('/'), false);
  assert.match(sugerido, /^[a-z0-9_-]+\.md$/);
});

test('parseRouteFromHash e validarParametrosRota aplicam allowlist estrita', () => {
  const allowlists = {
    validCasoIds: new Set([casoRansomware.id]),
    validCenarioIds: new Set(['ransomware-erp-dados']),
  };

  const valido = parseRouteFromHash(
    `#simulador?origem=caso&id=${casoRansomware.id}&etapa=4&porte=epp`,
    allowlists
  );
  assert.equal(valido.tab, 'simulador');
  assert.deepEqual(valido.params, {
    origem: 'caso',
    id: casoRansomware.id,
    etapa: '4',
    porte: 'epp',
  });

  const invalido = parseRouteFromHash(
    '#admin?origem=externo&id=../../xss&etapa=99&porte=superadmin&extra=malicioso',
    allowlists
  );
  assert.equal(invalido.tab, DEFAULT_TAB);
  assert.deepEqual(invalido.params, {});

  const idForaAllowlist = validarParametrosRota(
    { origem: 'caso', id: 'id-inexistente', etapa: '2', porte: 'geral' },
    allowlists
  );
  assert.deepEqual(idForaAllowlist, {
    origem: 'caso',
    etapa: '2',
    porte: 'geral',
  });
});
