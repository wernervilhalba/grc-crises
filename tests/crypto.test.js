import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  calcularHashBloco,
  gerarCadeiaAudit,
  verificarCadeiaAudit,
  GENESIS_HASH,
} from '../site/src/core/crypto.js';

const casosReais = JSON.parse(
  readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
);
const auditLogReal = JSON.parse(
  readFileSync(new URL('../site/data/audit_log.json', import.meta.url), 'utf8')
);

test('cadeia sintética válida é verificada sem erros', async () => {
  const amostra = [
    { id: 'c1', titulo: 'Incidente A', mitre: ['T1486'] },
    { id: 'c2', titulo: 'Incidente B', mitre: ['T1190'] },
  ];
  const cadeia = await gerarCadeiaAudit(amostra, { timestamp: '2026-12-30T12:00:00.000Z' });
  const resultado = await verificarCadeiaAudit(cadeia, amostra);

  assert.equal(cadeia.genesis_hash, GENESIS_HASH);
  assert.equal(cadeia.total_blocos, 2);
  assert.equal(resultado.valida, true);
  assert.equal(resultado.erros.length, 0);

  const hashBloco0 = await calcularHashBloco(cadeia.blocos[0]);
  assert.equal(cadeia.blocos[0].hash, hashBloco0);
});

test('detecta adulteração de 1 caractere no hash do bloco', async () => {
  const amostra = [{ id: 'c1', titulo: 'Incidente A' }];
  const cadeia = await gerarCadeiaAudit(amostra);
  const adulterada = structuredClone(cadeia);

  const original = adulterada.blocos[0].hash;
  const substituto = original.endsWith('0') ? '1' : '0';
  adulterada.blocos[0].hash = original.slice(0, -1) + substituto;

  const resultado = await verificarCadeiaAudit(adulterada, amostra);
  assert.equal(resultado.valida, false);
  assert.ok(resultado.erros.length >= 1);
});

test('detecta adulteração de 1 caractere no conteúdo de um caso', async () => {
  const amostra = [
    { id: 'c1', titulo: 'Incidente A' },
    { id: 'c2', titulo: 'Incidente B' },
  ];
  const cadeia = await gerarCadeiaAudit(amostra);
  const casosAdulterados = structuredClone(amostra);
  casosAdulterados[1].titulo = 'Incidente C';

  const resultado = await verificarCadeiaAudit(cadeia, casosAdulterados);
  assert.equal(resultado.valida, false);
  assert.ok(resultado.erros.some((e) => e.includes('c2')));
});

test('valida integralmente site/data/audit_log.json contra site/data/casos.json', async () => {
  assert.ok(casosReais.length >= 20, `Esperado >= 20 casos, encontrado ${casosReais.length}`);
  const resultado = await verificarCadeiaAudit(auditLogReal, casosReais);

  assert.equal(resultado.valida, true, resultado.erros.join(' | '));
  assert.equal(resultado.totalBlocos, casosReais.length);
  assert.equal(auditLogReal.data_base, 'Dezembro/2026');
});
