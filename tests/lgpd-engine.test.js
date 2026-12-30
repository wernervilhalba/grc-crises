import test from 'node:test';
import assert from 'node:assert/strict';
import {
  avaliarIncidenteLGPD,
  DATA_BASE_NORMATIVA,
  CRITERIOS_OBJETIVOS,
} from '../site/src/domain/lgpd-engine.js';

test('data-base normativa e 4 critérios objetivos da Res. CD/ANPD nº 15/2024', () => {
  assert.equal(DATA_BASE_NORMATIVA, 'Dezembro/2026');
  assert.equal(CRITERIOS_OBJETIVOS.length, 4);
});

test('Ramo 5A quando não envolve dados pessoais', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: false,
    largaEscala: true,
    dadosAutenticacao: true,
  });

  assert.equal(res.ramo, '5A');
  assert.equal(res.comunicarANPD, false);
  assert.equal(res.comunicarTitulares, false);
  assert.equal(res.prazoDiasUteis, null);
  assert.equal(res.criterioDecisivo, 'sem_dados_pessoais');
  assert.equal(res.registroInternoObrigatorio, true);
  assert.equal(res.prazoGuardaRegistroAnos, 5);
  assert.match(res.notaRegistroInterno, /5 anos/);
});

test('Ramo 5A quando nenhum dos 4 critérios objetivos é atingido', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    dadosSensiveisOuVulneraveis: false,
    dadosFinanceirosOuSigilo: false,
    dadosAutenticacao: false,
    largaEscala: false,
  });

  assert.equal(res.ramo, '5A');
  assert.equal(res.comunicarANPD, false);
  assert.equal(res.riscoRelevante, false);
  assert.equal(res.criteriosAtendidos.length, 0);
  assert.equal(res.criterioDecisivo, 'nenhum_criterio_objetivo');
  assert.equal(res.registroInternoObrigatorio, true);
});

test('Ramo 5B regra geral com prazo de 3 dias úteis e complementação em 20 dias úteis', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    afetaInteressesDireitos: true,
    dadosAutenticacao: true,
    largaEscala: true,
    porteAgente: 'geral',
  });

  assert.equal(res.ramo, '5B');
  assert.equal(res.comunicarANPD, true);
  assert.equal(res.comunicarTitulares, true);
  assert.equal(res.riscoRelevante, true);
  assert.equal(res.prazoDiasUteis, 3);
  assert.equal(res.prazoComplementacaoDiasUteis, 20);
  assert.equal(res.criteriosAtendidos.length, 2);
  assert.equal(res.criterioDecisivo, 'dadosAutenticacao');
  assert.match(res.explicacao, /3 dias úteis/);
  assert.equal(res.registroInternoObrigatorio, true);
  assert.equal(res.prazoGuardaRegistroAnos, 5);
});

test('Ramo 5B para EPP dobra prazo para 6 dias úteis', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    dadosSensiveisOuVulneraveis: true,
    porteAgente: 'epp',
  });

  assert.equal(res.ramo, '5B');
  assert.equal(res.porteAgente, 'epp');
  assert.equal(res.prazoDiasUteis, 6);
  assert.match(res.explicacao, /6 dias úteis/);
  assert.match(res.explicacao, /EPP/);
  assert.equal(res.registroInternoObrigatorio, true);
});

test('Criptografia protetiva eficaz mitiga risco relevante e direciona para Ramo 5A', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    dadosFinanceirosOuSigilo: true,
    largaEscala: true,
    criptografiaEficaz: true,
    indisponibilidadeGrave: false,
  });

  assert.equal(res.ramo, '5A');
  assert.equal(res.mitigadoPorCriptografia, true);
  assert.equal(res.comunicarANPD, false);
  assert.equal(res.criterioDecisivo, 'criptografia_eficaz');
  assert.match(res.explicacao, /criptografia/i);
  assert.equal(res.registroInternoObrigatorio, true);
});

test('Criptografia eficaz não afasta 5B quando há indisponibilidade grave', () => {
  const res = avaliarIncidenteLGPD({
    envolveDadosPessoais: true,
    dadosFinanceirosOuSigilo: true,
    criptografiaEficaz: true,
    indisponibilidadeGrave: true,
  });

  assert.equal(res.ramo, '5B');
  assert.equal(res.mitigadoPorCriptografia, false);
  assert.equal(res.prazoDiasUteis, 3);
});
