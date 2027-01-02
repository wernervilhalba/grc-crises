import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  GLOSSARIO,
  buscarGlossario,
  correlacionarCaso,
  resumirCorrelacoes,
} from '../site/src/domain/correlation.js';

const casos = JSON.parse(
  readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
);

test('todos os códigos MITRE, NIST e COBIT de casos.json existem no glossário', () => {
  const faltando = [];
  for (const caso of casos) {
    for (const codigo of [...caso.mitre, ...caso.nist, ...caso.cobit]) {
      if (!buscarGlossario(codigo)) {
        faltando.push(`${caso.id}:${codigo}`);
      }
    }
  }
  assert.deepEqual(faltando, []);
});

test('correlacionarCaso retorna 4 pilares e ação prática recomendada', () => {
  const caso = casos[0];
  const correlacao = correlacionarCaso(caso);

  assert.equal(correlacao.casoId, caso.id);
  assert.ok(correlacao.pilares.mitre.length >= 1);
  assert.ok(correlacao.pilares.nist.length >= 1);
  assert.ok(correlacao.pilares.cobit.length >= 1);
  assert.ok(correlacao.pilares.lgpd.length >= 1);
  assert.ok(correlacao.acaoRecomendada.acaoImediata.length > 10);
  assert.ok(correlacao.acaoRecomendada.governanca.length > 10);
  assert.ok(correlacao.acaoRecomendada.lgpd.length > 10);
});

test('resumirCorrelacoes agrega totais consistentes', () => {
  const resumo = resumirCorrelacoes(casos);
  assert.equal(resumo.totalCasos, casos.length);
  assert.ok(resumo.lgpdRelevantes > 0);
  assert.ok(Object.keys(resumo.porVetor).length >= 4);
});

test('todos os itens de GLOSSARIO possuem nomeCurto preenchido, conciso e sem reticências', () => {
  const invalidos = [];
  for (const [codigo, item] of Object.entries(GLOSSARIO)) {
    const curto = item?.nomeCurto;
    if (typeof curto !== 'string' || curto.trim().length === 0) {
      invalidos.push(`${codigo}: vazio`);
    } else if (curto.length > 32) {
      invalidos.push(`${codigo}: muito longo (${curto.length} chars)`);
    } else if (curto.includes('…') || curto.includes('...')) {
      invalidos.push(`${codigo}: contém reticências`);
    }
  }
  assert.deepEqual(invalidos, []);

  // Verifica propagação de nomeCurto em correlacionarCaso
  const correlacao = correlacionarCaso(casos[0]);
  for (const pilar of ['mitre', 'nist', 'cobit', 'lgpd']) {
    for (const entry of correlacao.pilares[pilar]) {
      assert.ok(typeof entry.nomeCurto === 'string' && entry.nomeCurto.trim().length > 0);
    }
  }
});
