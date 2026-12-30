import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname } from 'node:path';

const SITE_DIR = new URL('../site', import.meta.url);
const CODE_EXTS = new Set(['.html', '.js', '.mjs', '.css', '.svg']);

function listarArquivos(dirUrl) {
  const resultado = [];
  const entries = readdirSync(dirUrl);
  for (const name of entries) {
    const full = new URL(`${dirUrl.href}/${name}`);
    const info = statSync(full);
    if (info.isDirectory()) {
      resultado.push(...listarArquivos(full));
    } else {
      resultado.push({ name, url: full, ext: extname(name).toLowerCase() });
    }
  }
  return resultado;
}

const arquivosSite = listarArquivos(SITE_DIR);

test('segurança estática em site/: zero DOM/eval inseguros, handlers inline, scripts inline e CDNs', () => {
  const violacoes = [];
  const regexInnerHtml = new RegExp('inner' + 'HTML', 'i');
  const regexOuterHtml = new RegExp('outer' + 'HTML', 'i');
  const regexInsertAdjacent = new RegExp('insertAdjacent' + 'HTML', 'i');
  const regexDocWrite = new RegExp('document\\s*\\.\\s*' + 'write', 'i');
  const regexEval = new RegExp('\\beval\\s*\\(', 'i');
  const regexNewFunction = new RegExp('new\\s+Function\\s*\\(', 'i');
  const regexInlineHandler = /\son[a-z]+\s*=\s*["']/i;
  const regexInlineStyleAttr = /\sstyle\s*=\s*["']/i;
  const regexExternalUrl = /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i;

  for (const arq of arquivosSite) {
    if (!CODE_EXTS.has(arq.ext)) {
      continue;
    }
    const conteudo = readFileSync(arq.url, 'utf8');
    const rel = arq.url.pathname;

    if (
      regexInnerHtml.test(conteudo)
      || regexOuterHtml.test(conteudo)
      || regexInsertAdjacent.test(conteudo)
      || regexDocWrite.test(conteudo)
    ) {
      violacoes.push(`Uso proibido de manipulação HTML insegura em ${rel}`);
    }
    if (regexEval.test(conteudo) || regexNewFunction.test(conteudo)) {
      violacoes.push(`Execução dinâmica proibida em ${rel}`);
    }
    if (regexExternalUrl.test(conteudo)) {
      violacoes.push(`URL externa/CDN proibida em ${rel}`);
    }

    if (arq.ext === '.html' || arq.ext === '.svg') {
      if (regexInlineHandler.test(conteudo)) {
        violacoes.push(`Handler inline proibido em ${rel}`);
      }
      if (arq.ext === '.html') {
        if (regexInlineStyleAttr.test(conteudo)) {
          violacoes.push(`Atributo style inline proibido em ${rel}`);
        }
        const scriptTags = [...conteudo.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
        for (const match of scriptTags) {
          const attrs = match[1] || '';
          const body = (match[2] || '').trim();
          if (!/\bsrc\s*=/i.test(attrs) || body.length > 0) {
            violacoes.push(`Tag <script> inline proibida em ${rel}`);
          }
        }
      }
    }
  }

  assert.deepEqual(violacoes, []);
});

test('nenhum target="_blank" em site/ existe sem rel="noopener noreferrer"', () => {
  const violacoes = [];

  for (const arq of arquivosSite) {
    if (arq.ext !== '.html' && arq.ext !== '.js' && arq.ext !== '.mjs') {
      continue;
    }
    const conteudo = readFileSync(arq.url, 'utf8');
    const relPath = arq.url.pathname;

    if (arq.ext === '.html') {
      const tags = [...conteudo.matchAll(/<a\b[^>]*>/gi)];
      for (const match of tags) {
        const tag = match[0];
        if (/target\s*=\s*["']_blank["']/i.test(tag)) {
          const relMatch = tag.match(/rel\s*=\s*["']([^"']*)["']/i);
          const relValue = (relMatch?.[1] || '').toLowerCase();
          if (!relValue.includes('noopener') || !relValue.includes('noreferrer')) {
            violacoes.push(`Link target="_blank" sem noopener/noreferrer em ${relPath}`);
          }
        }
      }
    } else {
      const linhas = conteudo.split(/\r?\n/);
      for (let i = 0; i < linhas.length; i += 1) {
        if (/['"]_blank['"]/.test(linhas[i])) {
          const janela = linhas.slice(Math.max(0, i - 3), Math.min(linhas.length, i + 4)).join(' ').toLowerCase();
          if (!janela.includes('noopener') || !janela.includes('noreferrer')) {
            violacoes.push(`Atribuição _blank sem noopener/noreferrer em ${relPath}:${i + 1}`);
          }
        }
      }
    }
  }

  assert.deepEqual(violacoes, []);
});

test('site/_headers contém todos os headers HTTP obrigatórios do Cloudflare Pages e isolamento cross-origin', () => {
  const headers = readFileSync(new URL('../site/_headers', import.meta.url), 'utf8');
  const obrigatorios = [
    "Content-Security-Policy: default-src 'self'",
    "script-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    'X-Content-Type-Options: nosniff',
    'X-Frame-Options: DENY',
    'Referrer-Policy: no-referrer',
    'Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()',
    'Cross-Origin-Opener-Policy: same-origin',
    'Cross-Origin-Resource-Policy: same-origin',
  ];
  for (const trecho of obrigatorios) {
    assert.ok(headers.includes(trecho), `Header ausente: ${trecho}`);
  }
});

test('datasets JSON em site/data/ respeitam auditoria, data-base Dezembro/2026 e integridade', () => {
  const casos = JSON.parse(
    readFileSync(new URL('../site/data/casos.json', import.meta.url), 'utf8')
  );
  const cenarios = JSON.parse(
    readFileSync(new URL('../site/data/warroom_cenarios.json', import.meta.url), 'utf8')
  );
  const mapa = JSON.parse(
    readFileSync(new URL('../site/data/mapa_paises.json', import.meta.url), 'utf8')
  );

  assert.ok(Array.isArray(casos) && casos.length >= 12);
  for (const caso of casos) {
    assert.ok(Array.isArray(caso.mitre) && caso.mitre.length >= 1, `Sem MITRE: ${caso.id}`);
    assert.ok(Array.isArray(caso.nist) && caso.nist.length >= 1, `Sem NIST: ${caso.id}`);
    assert.ok(Array.isArray(caso.cobit) && caso.cobit.length >= 1, `Sem COBIT: ${caso.id}`);
    assert.equal(typeof caso.lgpd_relevante, 'boolean', `lgpd_relevante inválido: ${caso.id}`);
  }

  assert.ok(Array.isArray(cenarios) && cenarios.length >= 3);
  for (const cenario of cenarios) {
    assert.ok(
      String(cenario.revisao_normativa).includes('Dezembro/2026'),
      `Data-base desatualizada em ${cenario.id}`
    );
  }

  assert.ok(mapa && typeof mapa === 'object');
});
