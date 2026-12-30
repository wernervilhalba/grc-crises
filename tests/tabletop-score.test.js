import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  avaliarTabletop,
  classificarFaixa,
  gerarPistasGRC,
} from '../site/src/domain/tabletop-score.js';

const cenarios = JSON.parse(
  readFileSync(new URL('../site/data/warroom_cenarios.json', import.meta.url), 'utf8')
);
const cenarioRansomware = cenarios.find((c) => c.id === 'ransomware-erp-dados');
const cenarioZeroDay = cenarios.find((c) => c.id === 'zeroday-vpn-tecnico');

function alocacaoPerfeita(cenario) {
  const aloc = {};
  for (const slot of cenario.slots) {
    if (slot.card_correto_id) {
      aloc[slot.id] = slot.card_correto_id;
    }
  }
  return aloc;
}

test('classificarFaixa aplica os limites >=80, 50-79 e <50', () => {
  assert.equal(classificarFaixa(100).codigo, 'alta');
  assert.equal(classificarFaixa(80).codigo, 'alta');
  assert.equal(classificarFaixa(79).codigo, 'parcial');
  assert.equal(classificarFaixa(50).codigo, 'parcial');
  assert.equal(classificarFaixa(49).codigo, 'baixa');
  assert.equal(classificarFaixa(0).codigo, 'baixa');
});

test('nota 100 em alocação perfeita no cenário ransomware (Ramo 5B)', () => {
  const resultado = avaliarTabletop(cenarioRansomware, alocacaoPerfeita(cenarioRansomware));

  assert.equal(resultado.pontuacao, 100);
  assert.equal(resultado.faixa.codigo, 'alta');
  assert.equal(resultado.acertos, 6);
  assert.equal(resultado.totalEsperados, 6);
  assert.equal(resultado.errosDistratores, 0);
  assert.equal(resultado.erroRamoLGPD, false);
});

test('nota parcial (50–79) quando há 4 acertos e 2 etapas incorretas', () => {
  const aloc = {
    n1: 'rw-c1',
    n2: 'rw-c2',
    n3: 'rw-c3',
    n4: 'rw-c4',
    dlgpd: 'rw-c6',
    n5b: 'rw-c5',
  };
  const resultado = avaliarTabletop(cenarioRansomware, aloc);

  assert.ok(resultado.pontuacao >= 50 && resultado.pontuacao <= 79, `nota=${resultado.pontuacao}`);
  assert.equal(resultado.faixa.codigo, 'parcial');
  assert.equal(resultado.acertos, 4);
});

test('nota baixa (<50) quando usa distratores e aciona ramo LGPD indevido', () => {
  const aloc = {
    n1: 'rw-d1',
    n2: 'rw-d2',
    n5a: 'rw-d3',
  };
  const resultado = avaliarTabletop(cenarioRansomware, aloc);

  assert.ok(resultado.pontuacao < 50, `nota=${resultado.pontuacao}`);
  assert.equal(resultado.faixa.codigo, 'baixa');
  assert.equal(resultado.erroRamoLGPD, true);
  assert.equal(resultado.errosDistratores, 3);
});

test('cenário 5A (Zero-Day VPN) penaliza uso indevido do ramo 5B', () => {
  const perfeita = avaliarTabletop(cenarioZeroDay, alocacaoPerfeita(cenarioZeroDay));
  assert.equal(perfeita.pontuacao, 100);

  const comErroRamo = avaliarTabletop(cenarioZeroDay, {
    ...alocacaoPerfeita(cenarioZeroDay),
    n5b: 'zd-d1',
  });
  assert.equal(comErroRamo.erroRamoLGPD, true);
  assert.ok(comErroRamo.pontuacao < perfeita.pontuacao);
});

test('gerarPistasGRC gera até 3 pistas sem vazar o texto literal de nenhum card', () => {
  const aloc = {
    n1: 'rw-d1',
    n2: 'rw-c3',
    n5a: 'rw-d3',
  };
  const pistas = gerarPistasGRC(cenarioRansomware, aloc, 3);

  assert.equal(pistas.length, 3);
  for (const pista of pistas) {
    assert.ok(pista.length > 20);
    for (const card of cenarioRansomware.cards) {
      assert.equal(
        pista.includes(card.texto),
        false,
        `Pista não pode conter o texto literal do card ${card.id}`
      );
    }
  }
});
