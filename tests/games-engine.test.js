import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  gerarBaralhoPareamento,
  gerarQuiz,
} from '../site/src/domain/games-engine.js';
import {
  parseRouteFromHash,
  validarParametrosRota,
  formatRouteHash,
  VALID_MODOS,
  VALID_ESCOPOS,
} from '../site/src/core/state.js';

const casos = JSON.parse(
  readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
);

function criarPrngDeterministico(seedInicial = 42) {
  let s = seedInicial >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function validarEstruturaQuiz(questoes, limiteEsperado) {
  assert.equal(questoes.length, limiteEsperado);
  const ids = new Set();

  for (const q of questoes) {
    assert.ok(q.id && !ids.has(q.id), `ID inválido ou duplicado: ${q.id}`);
    ids.add(q.id);
    assert.ok(typeof q.categoria === 'string' && q.categoria.length > 0);
    assert.ok(typeof q.enunciado === 'string' && q.enunciado.length > 10);
    assert.ok(typeof q.explicacao === 'string' && q.explicacao.length > 15);
    assert.equal(q.alternativas.length, 4);

    const letras = q.alternativas.map((a) => a.letra);
    assert.deepEqual(letras, ['A', 'B', 'C', 'D']);

    const textos = q.alternativas.map((a) => a.texto.trim());
    assert.equal(new Set(textos).size, 4, `Alternativas duplicadas na questão ${q.id}`);
    assert.ok(letras.includes(q.correta), `Resposta correta inválida em ${q.id}: ${q.correta}`);
  }
}

test('gerarQuiz no escopo "caso" retorna 5 questões A–D coerentes com lgpd-engine e correlation', () => {
  const casoRansomware = casos.find((c) => c.vetor === 'ransomware' && c.lgpd_relevante) ?? casos[0];
  const quiz = gerarQuiz({
    casos,
    casoAtivo: casoRansomware,
    escopo: 'caso',
    limite: 5,
    rng: criarPrngDeterministico(101),
  });

  validarEstruturaQuiz(quiz, 5);
  assert.ok(quiz.some((q) => q.categoria === 'LGPD / ANPD'));
  assert.ok(quiz.some((q) => q.categoria === 'MITRE → NIST CSF 2.0'));
  assert.ok(quiz.some((q) => q.categoria === 'COBIT 2019'));

  // Confirma que a questão de enquadramento do caso ransomware (lgpd_relevante: true) aponta Ramo 5B / 3 dias úteis
  const qRamo = quiz.find((q) => q.id.startsWith('lgpd-ramo-'));
  assert.ok(qRamo, 'Questão de enquadramento LGPD deve estar presente');
  const altCorreta = qRamo.alternativas.find((a) => a.letra === qRamo.correta);
  assert.match(altCorreta.texto, /Ramo 5B/);
  assert.match(altCorreta.texto, /3 dias úteis/);
});

test('gerarQuiz no escopo "geral" mistura o acervo e mantém determinismo com PRNG', () => {
  const q1 = gerarQuiz({
    casos,
    escopo: 'geral',
    limite: 5,
    rng: criarPrngDeterministico(777),
  });
  const q2 = gerarQuiz({
    casos,
    escopo: 'geral',
    limite: 5,
    rng: criarPrngDeterministico(777),
  });

  validarEstruturaQuiz(q1, 5);
  assert.deepEqual(q1, q2);
});

test('gerarQuiz completa automaticamente quando caso ativo tem poucas tags', () => {
  const casoMinimo = {
    id: 'caso-minimo-test',
    titulo: 'Incidente técnico restrito sem tags amplas',
    resumo: 'Evento isolado em perímetro sem exposição de dados pessoais.',
    vetor: 'vuln',
    criticidade: 'baixa',
    mitre: ['T1190'],
    nist: ['PR.PS'],
    cobit: [],
    lgpd_relevante: false,
  };

  const quiz = gerarQuiz({
    casos: [casoMinimo],
    casoAtivo: casoMinimo,
    escopo: 'caso',
    limite: 6,
    rng: criarPrngDeterministico(19),
  });

  validarEstruturaQuiz(quiz, 6);
  const qRamo = quiz.find((q) => q.id === 'lgpd-ramo-caso-minimo-test');
  assert.ok(qRamo);
  const altCorreta = qRamo.alternativas.find((a) => a.letra === qRamo.correta);
  assert.match(altCorreta.texto, /Ramo 5A/);
  assert.match(altCorreta.texto, /5 anos/);
});

test('gerarBaralhoPareamento gera exatamente 2*N cartas para 6, 8 e 10 pares sem duplicações', () => {
  const casoRansomware = casos.find((c) => c.vetor === 'ransomware') ?? casos[0];

  for (const pares of [6, 8, 10]) {
    const baralho = gerarBaralhoPareamento({
      casoAtivo: casoRansomware,
      escopo: 'caso',
      pares,
      rng: criarPrngDeterministico(300 + pares),
    });

    assert.equal(baralho.pares, pares);
    assert.equal(baralho.totalCartas, pares * 2);
    assert.equal(baralho.cartas.length, pares * 2);

    const porPairId = new Map();
    const codigosVistos = new Set();

    for (const carta of baralho.cartas) {
      assert.ok(['mitre', 'nist', 'cobit', 'lgpd'].includes(carta.pilar));
      assert.ok(['MITRE', 'NIST', 'COBIT', 'LGPD'].includes(carta.pilarLabel));
      assert.ok(carta.conteudo && carta.conteudo.length > 0);
      if (!porPairId.has(carta.pairId)) {
        porPairId.set(carta.pairId, []);
      }
      porPairId.get(carta.pairId).push(carta);
      codigosVistos.add(carta.codigo);
    }

    assert.equal(porPairId.size, pares, `Esperados ${pares} pares únicos`);
    assert.equal(codigosVistos.size, pares, 'Códigos não podem se repetir entre pares');

    for (const [pairId, dupla] of porPairId.entries()) {
      assert.equal(dupla.length, 2, `Par ${pairId} deve ter exatamente 2 cartas`);
      const tipos = dupla.map((c) => c.tipo).sort();
      assert.deepEqual(tipos, ['codigo', 'definicao']);
      assert.equal(dupla[0].pilar, dupla[1].pilar);
    }
  }
});

test('gerarBaralhoPareamento completa via glossário mesmo com caso de poucas tags', () => {
  const casoCurto = {
    id: 'caso-curto',
    vetor: 'vuln',
    mitre: ['T1486'],
    nist: [],
    cobit: [],
    lgpd_relevante: false,
  };

  const baralho = gerarBaralhoPareamento({
    casoAtivo: casoCurto,
    escopo: 'caso',
    pares: 10,
    rng: criarPrngDeterministico(99),
  });

  assert.equal(baralho.cartas.length, 20);
  const pairIds = new Set(baralho.cartas.map((c) => c.pairId));
  assert.equal(pairIds.size, 10);
  assert.ok(pairIds.has('T1486'));
});

test('state.js valida allowlist estrita para modo e escopo da Aba 2', () => {
  assert.deepEqual([...VALID_MODOS], ['tabletop', 'quiz', 'pareamento']);
  assert.deepEqual([...VALID_ESCOPOS], ['caso', 'geral']);

  assert.deepEqual(
    validarParametrosRota({ modo: 'quiz', escopo: 'geral' }),
    { modo: 'quiz', escopo: 'geral' }
  );

  assert.deepEqual(
    validarParametrosRota({ modo: 'PAREAMENTO', escopo: 'CASO' }),
    { modo: 'pareamento', escopo: 'caso' }
  );

  // Valores inválidos ou tentativas de injeção são descartados
  assert.deepEqual(
    validarParametrosRota({ modo: 'admin', escopo: '<script>', extra: 'malicioso' }),
    {}
  );

  const parsedValido = parseRouteFromHash('#tabletop?modo=quiz&escopo=geral');
  assert.equal(parsedValido.tab, 'tabletop');
  assert.deepEqual(parsedValido.params, { modo: 'quiz', escopo: 'geral' });

  const parsedInvalido = parseRouteFromHash('#tabletop?modo=hack&escopo=todos');
  assert.equal(parsedInvalido.tab, 'tabletop');
  assert.deepEqual(parsedInvalido.params, {});

  assert.equal(
    formatRouteHash('tabletop', { modo: 'pareamento', escopo: 'geral' }),
    '#tabletop?modo=pareamento&escopo=geral'
  );
  assert.equal(
    formatRouteHash('tabletop', { modo: 'invalido', escopo: 'invalido' }),
    '#tabletop'
  );
});
