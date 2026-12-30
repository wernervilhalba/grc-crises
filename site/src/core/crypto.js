/**
 * Primitivas criptográficas SHA-256 para integridade da cadeia de auditoria (audit_log.json).
 * Usa exclusivamente Web Crypto API (globalThis.crypto.subtle), compatível com navegadores modernos e Node.js.
 */

export const GENESIS_HASH = '0'.repeat(64);
export const AUDIT_ALGORITMO = 'SHA-256';
export const AUDIT_VERSAO = '2.0';
export const AUDIT_DATA_BASE = 'Dezembro/2026';

function ordenarEstrutura(valor) {
  if (Array.isArray(valor)) {
    return valor.map(ordenarEstrutura);
  }
  if (valor !== null && typeof valor === 'object') {
    const ordenado = {};
    const chaves = Object.keys(valor).sort();
    for (const chave of chaves) {
      ordenado[chave] = ordenarEstrutura(valor[chave]);
    }
    return ordenado;
  }
  return valor;
}

export function canonicalizarJson(valor) {
  return JSON.stringify(ordenarEstrutura(valor));
}

function bytesParaHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256Hex(texto) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (crypto.subtle) indisponível neste ambiente.');
  }
  const encoder = new TextEncoder();
  const data = encoder.encode(String(texto));
  const digest = await subtle.digest('SHA-256', data);
  return bytesParaHex(digest);
}

export async function calcularHashCaso(caso) {
  if (!caso || typeof caso !== 'object') {
    throw new Error('Caso inválido para cálculo de hash SHA-256.');
  }
  return sha256Hex(canonicalizarJson(caso));
}

export async function calcularHashBloco(bloco) {
  if (!bloco || typeof bloco !== 'object') {
    throw new Error('Bloco inválido para cálculo de hash SHA-256.');
  }
  const payload = {
    indice: bloco.indice,
    timestamp: bloco.timestamp,
    acao: bloco.acao,
    caso_id: bloco.caso_id,
    caso_hash: bloco.caso_hash,
    hash_anterior: bloco.hash_anterior,
  };
  return sha256Hex(JSON.stringify(payload));
}

export async function gerarCadeiaAudit(casos, opcoes = {}) {
  if (!Array.isArray(casos)) {
    throw new Error('A lista de casos deve ser um array.');
  }

  const timestampBase = opcoes.timestamp ?? '2026-12-30T00:00:00.000Z';
  const acao = opcoes.acao ?? 'INGESTAO_CASO';
  const dataBase = opcoes.dataBase ?? AUDIT_DATA_BASE;

  const blocos = [];
  let hashAnterior = GENESIS_HASH;

  for (let i = 0; i < casos.length; i += 1) {
    const caso = casos[i];
    const casoHash = await calcularHashCaso(caso);
    const blocoBase = {
      indice: i,
      timestamp: timestampBase,
      acao,
      caso_id: caso.id,
      caso_hash: casoHash,
      hash_anterior: hashAnterior,
    };
    const hash = await calcularHashBloco(blocoBase);
    blocos.push({ ...blocoBase, hash });
    hashAnterior = hash;
  }

  return {
    versao: AUDIT_VERSAO,
    algoritmo: AUDIT_ALGORITMO,
    data_base: dataBase,
    genesis_hash: GENESIS_HASH,
    total_blocos: blocos.length,
    blocos,
  };
}

export async function verificarCadeiaAudit(auditLog, casos = null) {
  const erros = [];

  if (!auditLog || typeof auditLog !== 'object' || !Array.isArray(auditLog.blocos)) {
    return {
      valida: false,
      totalBlocos: 0,
      erros: ['Estrutura de audit_log inválida: campo blocos ausente.'],
    };
  }

  const blocos = auditLog.blocos;
  if (typeof auditLog.total_blocos === 'number' && auditLog.total_blocos !== blocos.length) {
    erros.push(
      `total_blocos divergente: esperado ${auditLog.total_blocos}, encontrado ${blocos.length}.`
    );
  }

  let hashAnteriorEsperado = auditLog.genesis_hash ?? GENESIS_HASH;

  for (let i = 0; i < blocos.length; i += 1) {
    const bloco = blocos[i];
    if (!bloco || typeof bloco !== 'object') {
      erros.push(`Bloco ${i} inválido.`);
      continue;
    }

    if (bloco.indice !== i) {
      erros.push(`Índice inválido no bloco ${i}: recebido ${bloco.indice}.`);
    }

    if (bloco.hash_anterior !== hashAnteriorEsperado) {
      erros.push(`Encadeamento quebrado no bloco ${i} (${bloco.caso_id ?? 'sem-id'}).`);
    }

    const hashRecalculado = await calcularHashBloco(bloco);
    if (bloco.hash !== hashRecalculado) {
      erros.push(`Hash do bloco ${i} (${bloco.caso_id ?? 'sem-id'}) não confere.`);
    }

    hashAnteriorEsperado = bloco.hash;
  }

  if (casos !== null) {
    if (!Array.isArray(casos)) {
      erros.push('Lista de casos fornecida para verificação é inválida.');
    } else if (casos.length !== blocos.length) {
      erros.push(
        `Quantidade de casos divergente da cadeia: ${casos.length} casos vs ${blocos.length} blocos.`
      );
    } else {
      for (let i = 0; i < casos.length; i += 1) {
        const caso = casos[i];
        const bloco = blocos[i];
        if (!bloco) {
          continue;
        }
        if (bloco.caso_id !== caso.id) {
          erros.push(`ID divergente no bloco ${i}: esperado ${caso.id}, encontrado ${bloco.caso_id}.`);
        }
        const casoHashAtual = await calcularHashCaso(caso);
        if (bloco.caso_hash !== casoHashAtual) {
          erros.push(`Conteúdo adulterado no caso ${caso.id} (bloco ${i}).`);
        }
      }
    }
  }

  return {
    valida: erros.length === 0,
    totalBlocos: blocos.length,
    erros,
  };
}
