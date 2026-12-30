import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  agregarCasosPorPais,
  filtrarCasos,
  listarCodigosFrameworks,
} from '../site/src/domain/acervo-filter.js';

const CASOS_SINTETICOS = [
  {
    id: 'caso-br-1',
    titulo: 'Ransomware em clínica de saúde',
    resumo: 'Criptografia de prontuários e indisponibilidade.',
    fonte: 'CERT.br',
    vetor: 'ransomware',
    regiao: 'Brasil',
    pais_iso: 'BR',
    criticidade: 'critica',
    mitre: ['T1486', 'T1490'],
    nist: ['RS.MI', 'RC.RP'],
    cobit: ['DSS04', 'DSS05'],
    lgpd_relevante: true,
    cves: [],
  },
  {
    id: 'caso-br-2',
    titulo: 'Vulnerabilidade crítica em gateway VPN',
    resumo: 'Correção emergencial antes de exploração em produção.',
    fonte: 'CISA KEV',
    vetor: 'vuln',
    regiao: 'Brasil',
    pais_iso: 'BR',
    criticidade: 'alta',
    mitre: ['T1190'],
    nist: ['ID.RA', 'PR.PS'],
    cobit: ['BAI06'],
    lgpd_relevante: false,
    cves: ['CVE-2026-1000'],
  },
  {
    id: 'caso-us-1',
    titulo: 'Campanha de phishing em larga escala',
    resumo: 'Roubo de credenciais corporativas via OAuth.',
    fonte: 'BleepingComputer',
    vetor: 'phishing',
    regiao: 'Global',
    pais_iso: 'US',
    criticidade: 'media',
    mitre: ['T1566', 'T1078'],
    nist: ['PR.AA', 'RS.CO'],
    cobit: ['DSS02', 'MEA03'],
    lgpd_relevante: true,
    cves: [],
  },
];

test('filtrarCasos realiza busca textual livre sem sensibilidade a maiúsculas e acentos', () => {
  const porSaude = filtrarCasos(CASOS_SINTETICOS, { busca: 'saude' });
  assert.equal(porSaude.length, 1);
  assert.equal(porSaude[0].id, 'caso-br-1');

  const porCve = filtrarCasos(CASOS_SINTETICOS, { busca: 'cve-2026-1000' });
  assert.equal(porCve.length, 1);
  assert.equal(porCve[0].id, 'caso-br-2');

  const porMultiTermo = filtrarCasos(CASOS_SINTETICOS, { busca: 'phishing oauth' });
  assert.equal(porMultiTermo.length, 1);
  assert.equal(porMultiTermo[0].id, 'caso-us-1');
});

test('filtrarCasos filtra por criticidade', () => {
  const criticos = filtrarCasos(CASOS_SINTETICOS, { criticidade: 'critica' });
  assert.deepEqual(
    criticos.map((c) => c.id),
    ['caso-br-1']
  );

  const altos = filtrarCasos(CASOS_SINTETICOS, { criticidade: 'alta' });
  assert.deepEqual(
    altos.map((c) => c.id),
    ['caso-br-2']
  );

  const todos = filtrarCasos(CASOS_SINTETICOS, { criticidade: 'todas' });
  assert.equal(todos.length, 3);
});

test('filtrarCasos filtra por país, região e código/pilar de framework', () => {
  const brasil = filtrarCasos(CASOS_SINTETICOS, { pais: 'br' });
  assert.equal(brasil.length, 2);

  const latam = filtrarCasos(CASOS_SINTETICOS, { regiao: 'Brasil', criticidade: 'critica' });
  assert.deepEqual(
    latam.map((c) => c.id),
    ['caso-br-1']
  );

  const porLgpd = filtrarCasos(CASOS_SINTETICOS, { framework: 'lgpd' });
  assert.deepEqual(
    porLgpd.map((c) => c.id),
    ['caso-br-1', 'caso-us-1']
  );

  const porTag = filtrarCasos(CASOS_SINTETICOS, { framework: 'T1190' });
  assert.deepEqual(
    porTag.map((c) => c.id),
    ['caso-br-2']
  );
});

test('agregarCasosPorPais agrega totais, criticidade e relevância LGPD', () => {
  const mapa = agregarCasosPorPais(CASOS_SINTETICOS);
  assert.equal(mapa.BR.total, 2);
  assert.equal(mapa.BR.critica, 1);
  assert.equal(mapa.BR.alta, 1);
  assert.equal(mapa.BR.lgpdRelevante, 1);
  assert.equal(mapa.US.total, 1);
  assert.equal(mapa.US.media, 1);
  assert.equal(mapa.US.lgpdRelevante, 1);
  assert.equal(mapa.FR, undefined);
});

test('listarCodigosFrameworks e agregação funcionam no dataset real casos.json', () => {
  const casos = JSON.parse(
    readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
  );
  const agregado = agregarCasosPorPais(casos);
  assert.ok(agregado.US && agregado.US.total >= 1);
  assert.ok(agregado.BR && agregado.BR.total >= 1);

  const codigos = listarCodigosFrameworks(casos);
  assert.ok(codigos.mitre.includes('T1486'));
  assert.ok(codigos.nist.includes('RS.MI'));
  assert.ok(codigos.cobit.includes('DSS04'));
});
