/**
 * Helpers puros de sanitização de URLs externas, nomes de arquivo e criação de links seguros.
 * Não utiliza manipulação HTML insegura nem aceita protocolos perigosos.
 */

const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/;
const DEFAULT_FILENAME = 'ata-executiva';
const MAX_FILENAME_BASE = 64;
const MAX_EXTENSION_LEN = 10;

/**
 * Aceita apenas URLs absolutas cujo protocolo seja estritamente 'https:' e possuam hostname.
 * Rejeita esquemas inseguros (javascript, data, vbscript, http), strings vazias ou malformadas.
 */
export function sanitizarUrlExterna(url) {
  if (typeof url !== 'string') {
    return null;
  }
  const trimmed = url.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

/**
 * Normaliza nome de arquivo removendo acentos, caracteres especiais e tentativas de path traversal.
 * Permite apenas [a-z0-9-_] na base e [a-z0-9] na extensão opcional.
 */
export function sanitizarNomeArquivo(nome, extensao = '') {
  const bruto = typeof nome === 'string' ? nome : String(nome ?? '');
  const semAcentos = bruto.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  let base = semAcentos
    .toLowerCase()
    .replace(/\.\.+/g, '-')
    .replace(/[\\/]+/g, '-')
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '');

  if (base.length > MAX_FILENAME_BASE) {
    base = base.slice(0, MAX_FILENAME_BASE).replace(/[-_]+$/g, '');
  }
  if (!base) {
    base = DEFAULT_FILENAME;
  }

  if (extensao !== undefined && extensao !== null && String(extensao).trim() !== '') {
    const extLimpa = String(extensao)
      .toLowerCase()
      .replace(/^\.+/, '')
      .replace(/[^a-z0-9]+/g, '')
      .slice(0, MAX_EXTENSION_LEN);
    if (extLimpa) {
      return `${base}.${extLimpa}`;
    }
  }

  return base;
}

/**
 * Cria um elemento <a> seguro para links externos, garantindo protocolo HTTPS
 * e atributos rel="noopener noreferrer" obrigatórios.
 */
export function criarLinkExternoSeguro(doc, url, texto, className = '') {
  const hrefSeguro = sanitizarUrlExterna(url);
  if (!doc || !hrefSeguro) {
    return null;
  }
  const anchor = doc.createElement('a');
  anchor.setAttribute('href', hrefSeguro);
  anchor.setAttribute('target', '_blank');
  anchor.setAttribute('rel', 'noopener noreferrer');
  if (className) {
    anchor.className = className;
  }
  anchor.textContent = texto || hrefSeguro;
  return anchor;
}
