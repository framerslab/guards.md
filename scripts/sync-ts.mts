#!/usr/bin/env node
/**
 * scripts/sync-ts.mts: Verifies that every canonical TypeScript source file in
 * `packages/<pkg>/src/*.mts` strips cleanly via Node 22's built-in
 * `module.stripTypeScriptTypes` to the exact JavaScript token stream shipped in
 * `packages/<pkg>/*.mjs`, while preserving zero `node:*` imports in `guards-core`.
 *
 * Usage:
 *   node scripts/sync-ts.mts --check
 */

import fs from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface SyncTarget {
  tsFile: string;
  mjsFile: string;
  importRewrites: ReadonlyArray<readonly [string, string]>;
  forbidNodeImports?: boolean;
}

export interface JsToken {
  kind: 'str' | 'tmpl' | 'regex' | 'id' | 'num' | 'punc';
  value: string;
  line: number;
}

const ROOT_DIR: string = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const TARGETS: readonly SyncTarget[] = [
  {
    tsFile: 'packages/guards-cli/src/guards-core.mts',
    mjsFile: 'packages/guards-cli/guards-core.mjs',
    importRewrites: [],
    forbidNodeImports: true,
  },
  {
    tsFile: 'packages/guards-cli/src/guards-md.mts',
    mjsFile: 'packages/guards-cli/guards-md.mjs',
    importRewrites: [['./guards-core.mts', './guards-core.mjs']],
  },
  {
    tsFile: 'packages/create-guards/src/create-guards.mts',
    mjsFile: 'packages/create-guards/create-guards.mjs',
    importRewrites: [],
  },
  {
    tsFile: 'packages/mcp-guards/src/mcp-guards.mts',
    mjsFile: 'packages/mcp-guards/mcp-guards.mjs',
    importRewrites: [],
  },
];

const REGEX_PRECEDERS: ReadonlySet<string> = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '^', '%', '+', '-', '*', '<', '>',
  'return', 'throw', 'case', 'in', 'of', 'typeof', 'void', 'delete', 'await', 'yield', 'else', 'do',
  '=>', '==', '!=', '===', '!==', '<=', '>=', '&&', '||', '??', '+=', '-=', '*=', '/=', '%=', '??=', '||=', '&&=',
]);

const THREE_CHAR_PUNCS: ReadonlySet<string> = new Set([
  '...', '===', '!==', '>>>', '??=', '||=', '&&=', '**=', '<<=', '>>=',
]);

const TWO_CHAR_PUNCS: ReadonlySet<string> = new Set([
  '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=', '**', '<<', '>>', '&=', '|=', '^=',
]);

function splitShebang(source: string): [string, string] {
  if (source.startsWith('#!')) {
    const nl = source.indexOf('\n');
    return nl === -1 ? [source, ''] : [source.slice(0, nl), source.slice(nl)];
  }
  return ['', source];
}

export function tokenizeJs(code: string): JsToken[] {
  const tokens: JsToken[] = [];
  const n = code.length;
  let i = 0;
  let line = 1;
  let prevSig = ';';
  const templateStack: number[] = [];

  const isAlpha = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  const isDigit = (c: string): boolean => c >= '0' && c <= '9';
  const isIdStart = (c: string): boolean => isAlpha(c) || c === '_' || c === '$' || c.charCodeAt(0) > 127;
  const isIdPart = (c: string): boolean => isIdStart(c) || isDigit(c);

  while (i < n) {
    const ch = code[i];
    if (ch === '\n') {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\f' || ch === '\v') {
      i += 1;
      continue;
    }
    // Single-line comment
    if (ch === '/' && i + 1 < n && code[i + 1] === '/') {
      const end = code.indexOf('\n', i + 2);
      i = end === -1 ? n : end;
      continue;
    }
    // Multi-line comment
    if (ch === '/' && i + 1 < n && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      const stop = end === -1 ? n : end + 2;
      for (let k = i; k < stop; k += 1) {
        if (code[k] === '\n') line += 1;
      }
      i = stop;
      continue;
    }
    // Single- or double-quoted string literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const startLine = line;
      let j = i + 1;
      while (j < n) {
        const c = code[j];
        if (c === '\n') line += 1;
        if (c === '\\') {
          if (j + 1 < n && code[j + 1] === '\n') line += 1;
          j += 2;
          continue;
        }
        if (c === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      tokens.push({ kind: 'str', value: code.slice(i, j), line: startLine });
      prevSig = 'STR';
      i = j;
      continue;
    }
    // Template literal head/full or middle/tail continuation
    if (ch === '`' || (ch === '}' && templateStack.length > 0 && templateStack[templateStack.length - 1] === 0)) {
      if (ch === '}') templateStack.pop();
      const startLine = line;
      let j = i + 1;
      let openedExpr = false;
      while (j < n) {
        const c = code[j];
        if (c === '\n') line += 1;
        if (c === '\\') {
          if (j + 1 < n && code[j + 1] === '\n') line += 1;
          j += 2;
          continue;
        }
        if (c === '`') {
          j += 1;
          break;
        }
        if (c === '$' && j + 1 < n && code[j + 1] === '{') {
          templateStack.push(0);
          j += 2;
          openedExpr = true;
          break;
        }
        j += 1;
      }
      tokens.push({ kind: 'tmpl', value: code.slice(i, j), line: startLine });
      prevSig = openedExpr ? '(' : 'STR';
      i = j;
      continue;
    }
    if (ch === '{' && templateStack.length > 0) {
      templateStack[templateStack.length - 1] += 1;
    } else if (ch === '}' && templateStack.length > 0 && templateStack[templateStack.length - 1] > 0) {
      templateStack[templateStack.length - 1] -= 1;
    }
    // Regular expression literal
    if (ch === '/' && REGEX_PRECEDERS.has(prevSig) && !(i + 1 < n && (code[i + 1] === '/' || code[i + 1] === '*'))) {
      let j = i + 1;
      let inCharClass = false;
      let closed = false;
      while (j < n) {
        const c = code[j];
        if (c === '\n') break;
        if (c === '\\') {
          j += 2;
          continue;
        }
        if (c === '[') inCharClass = true;
        else if (c === ']') inCharClass = false;
        else if (c === '/' && !inCharClass) {
          j += 1;
          while (j < n && isAlpha(code[j])) j += 1;
          closed = true;
          break;
        }
        j += 1;
      }
      if (closed) {
        tokens.push({ kind: 'regex', value: code.slice(i, j), line });
        prevSig = 'REGEX';
        i = j;
        continue;
      }
    }
    // Identifier or keyword
    if (isIdStart(ch)) {
      let j = i + 1;
      while (j < n && isIdPart(code[j])) j += 1;
      const word = code.slice(i, j);
      tokens.push({ kind: 'id', value: word, line });
      prevSig = word;
      i = j;
      continue;
    }
    // Numeric literal
    if (isDigit(ch)) {
      let j = i + 1;
      while (j < n && (isIdPart(code[j]) || code[j] === '.')) j += 1;
      tokens.push({ kind: 'num', value: code.slice(i, j), line });
      prevSig = 'NUM';
      i = j;
      continue;
    }
    // Multi-character operators and punctuation
    const four = code.slice(i, i + 4);
    if (four === '>>>=') {
      tokens.push({ kind: 'punc', value: four, line });
      prevSig = four;
      i += 4;
      continue;
    }
    const three = code.slice(i, i + 3);
    if (THREE_CHAR_PUNCS.has(three)) {
      tokens.push({ kind: 'punc', value: three, line });
      prevSig = three;
      i += 3;
      continue;
    }
    const two = code.slice(i, i + 2);
    if (TWO_CHAR_PUNCS.has(two)) {
      tokens.push({ kind: 'punc', value: two, line });
      prevSig = two;
      i += 2;
      continue;
    }
    tokens.push({ kind: 'punc', value: ch, line });
    prevSig = ch;
    i += 1;
  }
  return tokens;
}

function verifyTarget(target: SyncTarget): string | null {
  const tsAbs = path.join(ROOT_DIR, target.tsFile);
  const mjsAbs = path.join(ROOT_DIR, target.mjsFile);
  if (!fs.existsSync(tsAbs)) return `Missing TypeScript source: ${target.tsFile}`;
  if (!fs.existsSync(mjsAbs)) return `Missing JavaScript output: ${target.mjsFile}`;

  const tsRaw = fs.readFileSync(tsAbs, 'utf8').replace(/\r\n/g, '\n');
  const mjsRaw = fs.readFileSync(mjsAbs, 'utf8').replace(/\r\n/g, '\n');

  if (target.forbidNodeImports) {
    if (/(?:from|import)\s*\(?['"]node:/.test(tsRaw) || /['"]node:[a-z_]/.test(tsRaw)) {
      return `${target.tsFile} must contain zero node:* imports`;
    }
    if (/(?:from|import)\s*\(?['"]node:/.test(mjsRaw)) {
      return `${target.mjsFile} must contain zero node:* imports`;
    }
  }

  const [tsShebang, tsBody] = splitShebang(tsRaw);
  const [mjsShebang, mjsBody] = splitShebang(mjsRaw);
  if (tsShebang !== mjsShebang) {
    return `${target.tsFile} shebang (${JSON.stringify(tsShebang)}) !== ${target.mjsFile} shebang (${JSON.stringify(mjsShebang)})`;
  }

  let stripped = stripTypeScriptTypes(tsBody, { mode: 'strip' });
  for (const [fromSpec, toSpec] of target.importRewrites) {
    stripped = stripped
      .replaceAll(`'${fromSpec}'`, `'${toSpec}'`)
      .replaceAll(`"${fromSpec}"`, `"${toSpec}"`);
  }

  const tsTokens = tokenizeJs(stripped);
  const mjsTokens = tokenizeJs(mjsBody);
  const minLen = Math.min(tsTokens.length, mjsTokens.length);
  for (let idx = 0; idx < minLen; idx += 1) {
    const a = tsTokens[idx];
    const b = mjsTokens[idx];
    if (a.kind !== b.kind || a.value !== b.value) {
      return `${target.tsFile} (line ${a.line}) token #${idx} ${a.kind}:${JSON.stringify(a.value)} !== ${target.mjsFile} (line ${b.line}) ${b.kind}:${JSON.stringify(b.value)}`;
    }
  }
  if (tsTokens.length !== mjsTokens.length) {
    const extra = tsTokens.length > mjsTokens.length ? tsTokens[minLen] : mjsTokens[minLen];
    return `${target.tsFile} token count (${tsTokens.length}) !== ${target.mjsFile} (${mjsTokens.length}); first extra at line ${extra.line}: ${JSON.stringify(extra.value)}`;
  }
  return null;
}

const failures: string[] = [];
for (const target of TARGETS) {
  const err = verifyTarget(target);
  if (err) {
    failures.push(err);
    console.error(`FAIL: ${err}`);
  } else {
    console.log(`OK: ${target.tsFile} == ${target.mjsFile}`);
  }
}

if (failures.length > 0) {
  process.exit(1);
}
