/**
 * Lightweight comment stripper for presence-based suppressions (METH-04).
 *
 * Blank-outs comments (JS/TS `//` + `/* *\/`; Python/YAML/shell/Ruby `#`)
 * while preserving newlines (and string contents), so a keyword that only
 * appears in a comment cannot suppress a finding. String-aware: comment
 * markers inside '...', "..." or `...` literals are kept. This is a
 * suppression-evidence helper, not a lexer — it must never throw.
 */

const HASH_COMMENT_EXTS = new Set([
  '.py', '.rb', '.sh', '.bash', '.zsh', '.yaml', '.yml', '.toml', '.pl', '.pm', '.r',
]);

function extOf(filePath = '') {
  const base = String(filePath).split(/[\\/]/).pop() || '';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot).toLowerCase() : '';
}

/**
 * @param {string} content
 * @param {string} [filePath] — used only to pick `#` vs `//` comment style
 * @returns {string} content with comments replaced by spaces (newlines kept)
 */
export function stripCommentsForPresence(content, filePath = '') {
  const text = String(content ?? '');
  const hashComments = HASH_COMMENT_EXTS.has(extOf(filePath));
  const out = new Array(text.length);
  let i = 0;
  let quote = null; // active string delimiter: ' " `

  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1] || '';

    if (quote) {
      out[i] = ch;
      if (ch === '\\' && i + 1 < text.length) {
        out[i + 1] = text[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      // Unterminated single-quoted strings do not span lines in JS/Python.
      if (ch === '\n' && quote !== '`') quote = null;
      i++;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      out[i] = ch;
      i++;
      continue;
    }

    if (hashComments && ch === '#') {
      while (i < text.length && text[i] !== '\n') { out[i] = ' '; i++; }
      continue;
    }

    if (!hashComments && ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') { out[i] = ' '; i++; }
      continue;
    }

    if (!hashComments && ch === '/' && next === '*') {
      out[i] = ' '; out[i + 1] = ' ';
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        out[i] = text[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < text.length) { out[i] = ' '; out[i + 1] = ' '; i += 2; }
      continue;
    }

    out[i] = ch;
    i++;
  }

  return out.join('');
}

export default stripCommentsForPresence;
