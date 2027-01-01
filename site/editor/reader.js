// Copied from packages/guards-cli/guards-core.mjs by scripts/site/shell-check.mjs.
export const SECRET_CATEGORIES = [
  'PEM_PRIVATE_KEY', 'OPENAI_KEY', 'ANTHROPIC_KEY', 'GITHUB_PAT', 'AWS_KEY',
  'GCP_API_KEY', 'STRIPE_KEY', 'SLACK_TOKEN', 'JWT_BEARER', 'DATABASE_URI',
  'NPM_TOKEN', 'SENDGRID_KEY', 'HUGGINGFACE_TOKEN', 'DOCKER_PAT',
  'DIGITALOCEAN_TOKEN', 'TWILIO_KEY', 'ENV_SECRET_ASSIGNMENT', 'PASSWORD', 'API_KEY',
];
export const FINANCIAL_CATEGORIES = ['CREDIT_CARD', 'IBAN', 'ROUTING_NUMBER', 'TIN_EIN'];
export const CLINICAL_CATEGORIES = ['NPI', 'MRN'];
export const PERSONAL_CATEGORIES = [
  'SSN', 'EMAIL', 'PHONE', 'IP_ADDRESS', 'MAC_ADDRESS', 'DATE_OF_BIRTH',
  'PASSPORT', 'DRIVERS_LICENSE', 'STREET_ADDRESS', 'SOCIAL_HANDLE', 'CRYPTO_ADDRESS',
];
export const ALL_CATEGORIES = new Set([
  ...SECRET_CATEGORIES,
  ...FINANCIAL_CATEGORIES,
  ...CLINICAL_CATEGORIES,
  ...PERSONAL_CATEGORIES,
  'CUSTOM_DENYLIST',
]);

const VALID_PRESETS = new Set(['pii', 'financial', 'clinical', 'secrets']);
const VALID_STYLES = new Set(['placeholder', 'indexed-placeholder', 'mask', 'hash', 'category-tag']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const VALID_TOP_KEYS = new Set([
  '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
  'allow_subdir_relax', 'boundaries', 'deny_paths', 'redaction', 'pii_redaction', 'premise_guard', 'anti_gaslighting',
]);
const VALID_BOUNDARY_KEYS = new Set([
  'input', 'tool_call', 'tool_output', 'stream_output', 'memory_write',
]);
const VALID_PII_KEYS = new Set([
  'enabled', 'presets', 'categories', 'style', 'code_diff_immunity',
  'holdback_chars', 'max_token_chars', 'max_block_chars', 'vault_enabled',
  'vault_allow_tools', 'deny_paths', 'allowlist', 'denylist',
]);
const VALID_PREMISE_KEYS = new Set([
  'enabled', 'cue_gate', 'min_confidence', 'revisions', 'fail_open',
]);

const TEXT_RANK = { off: 0, flag: 1, redact: 2, block: 3 };
const TOOL_CALL_RANK = { off: 0, flag: 1, block_secrets: 2, redact: 3, block: 4 };
const MEMORY_WRITE_RANK = { off: 0, flag: 1, redact: 2, verify_and_redact: 3, block: 4 };

export class GuardsPolicyParseError extends Error {
  constructor(message, line) {
    super(line !== undefined ? `GUARDS.md line ${line}: ${message}` : `GUARDS.md: ${message}`);
    this.name = 'GuardsPolicyParseError';
    this.line = line;
  }
}

export function createDefaultGuardsPolicy() {
  return {
    guardsSpec: '1.0',
    issuer: 'Framers Lab, Inc.',
    standard: 'GUARDS.md 1.0',
    license: 'Apache-2.0',
    mode: 'enforce',
    preset: 'coding-agent',
    allowSubdirRelax: false,
    boundaries: {
      input: 'redact',
      toolCall: 'block_secrets',
      toolOutput: 'redact',
      streamOutput: 'redact',
      memoryWrite: 'redact',
    },
    piiRedaction: {
      enabled: true,
      presets: ['secrets', 'pii', 'financial', 'clinical'],
      style: 'placeholder',
      codeDiffImmunity: true,
      holdbackChars: 256,
      maxTokenChars: 2048,
      maxBlockChars: 4096,
      vaultEnabled: false,
      vaultAllowTools: {},
      denyPaths: ['**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*'],
      allowlist: [],
      denylist: [],
    },
    premiseGuard: {
      enabled: true,
      cueGate: true,
      minConfidence: 0.7,
      revisions: 'allow',
      failOpen: true,
    },
  };
}

function clonePlain(obj) {
  return typeof structuredClone === 'function' ? structuredClone(obj) : JSON.parse(JSON.stringify(obj));
}

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inDouble && ch === '\\' && i + 1 < raw.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

function unquoteString(val, lineNum) {
  if (val.startsWith('"')) {
    if (!/^"(?:[^"\\]|\\.)*"$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated double-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (val.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated single-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }
  return val;
}

const NON_STRING_PATTERN = /^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)/i;

// A subfolder adds only what the author wrote, even if a setting equals its default.
// Keep the lines separately so the public policy object and its JSON stay the same.
const policySources = new WeakMap();
const LEGACY_KEYS = new Set(['issuer', 'standard', 'license', 'preset', 'allow_subdir_relax', 'premise_guard', 'anti_gaslighting', 'pii_redaction']);
const SECTION_KEYS = new Map([
  ['boundaries', VALID_BOUNDARY_KEYS], ['redaction', VALID_PII_KEYS], ['pii_redaction', VALID_PII_KEYS],
  ['premise_guard', VALID_PREMISE_KEYS], ['anti_gaslighting', VALID_PREMISE_KEYS],
]);
const LIST_KEYS = new Set(['deny_paths', 'allowlist', 'denylist', 'presets', 'categories']);
const LENGTH_LIMITS = new Map([
  ['holdback_chars', [64, 1024]], ['max_token_chars', [64, 16384]], ['max_block_chars', [256, 65536]],
]);

function checkPattern(pattern, line) {
  const fail = (why) => { throw new GuardsPolicyParseError(`deny_paths: ${why}`, line); };
  if (pattern.startsWith('!')) fail('there are no exceptions. List only the files to close');
  if (/[{}]/.test(pattern)) fail('write a separate entry for each choice instead of using braces');
  if (pattern.includes('\\')) fail('use / between folder names');
  const path = pattern.replace(/^\.\//, '');
  if (!path || path === '/' || pattern.includes('//')) fail('write a name between slashes, as in config/keys');
  for (const part of path.split('/')) {
    if (part.includes('**') && part !== '**') fail('use * inside a name or ** as a whole folder, as in **/keys');
    if (part === '.' || part === '..') fail('write the path from this folder without . or .. inside it');
  }
}

function parseListString(raw, lineNum, key) {
  if (!raw) throw new GuardsPolicyParseError(`Remove the empty entry in ${key}, or use [] for an empty list`, lineNum);
  if (key && (NON_STRING_PATTERN.test(raw) || /^[*&!|>@`%,\]}]|^[-?:](?: |$)/.test(raw))) {
    if (key === 'deny_paths' && /^[!{]/.test(raw)) checkPattern(raw, lineNum);
    throw new GuardsPolicyParseError(`Each ${key} entry must be text. Put quotes around the name`, lineNum);
  }
  const value = unquoteString(raw, lineNum);
  if (!value.trim()) throw new GuardsPolicyParseError(`Remove the empty entry in ${key}, or use [] for an empty list`, lineNum);
  if (key === 'deny_paths') checkPattern(value, lineNum);
  if (key === 'presets' && !VALID_PRESETS.has(value)) throw new GuardsPolicyParseError('Choose a preset from secrets, pii, financial or clinical', lineNum);
  if (key === 'categories' && !ALL_CATEGORIES.has(value)) throw new GuardsPolicyParseError('Use a category from appendix A', lineNum);
  return value;
}

function parseScalar(raw, lineNum, key) {
  const cleaned = stripInlineComment(raw);
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    const inner = cleaned.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let current = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (inDouble && ch === '\\' && i + 1 < inner.length) {
        current += ch + inner[i + 1];
        i += 1;
        continue;
      }
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        current += ch;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        current += ch;
      } else if (ch === ',' && !inSingle && !inDouble) {
        items.push(parseListString(current.trim(), lineNum, key));
        current = '';
      } else {
        current += ch;
      }
    }
    if (inSingle || inDouble) {
      throw new GuardsPolicyParseError('Unterminated quote inside inline array', lineNum);
    }
    items.push(parseListString(current.trim(), lineNum, key));
    return items;
  }
  if (cleaned === 'true') return true;
  if (cleaned === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(cleaned)) {
    const num = Number(cleaned);
    if (!Number.isFinite(num)) throw new GuardsPolicyParseError(`Invalid finite number: ${cleaned}`, lineNum);
    return num;
  }
  return unquoteString(cleaned, lineNum);
}

const camelKey = (key) => key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());

function readSetting(section, key, raw, line) {
  const fail = (message) => { throw new GuardsPolicyParseError(message, line); };
  if (key === 'guards_spec') {
    const version = unquoteString(raw, line);
    if (version !== '1.0') {
      const wanted = /^\d+(?:\.\d+)*$/.test(version) ? version : 'an unknown version';
      fail(`This file is written for ${wanted}, and this program reads 1.0. Update the program`);
    }
    return version;
  }
  if (/^[*&!|>@`%{]|^[-?](?: |$)/.test(raw)) fail(`Write a single value for ${key} on this line`);
  const value = parseScalar(raw, line, key);
  const choose = (values) => {
    if (!values.includes(value)) fail(`For ${key} use one of ${values.join(', ')}`);
  };
  if (section === 'boundaries') {
    const actions = key === 'tool_call' ? TOOL_CALL_RANK : key === 'memory_write' ? MEMORY_WRITE_RANK : TEXT_RANK;
    choose(Object.keys(actions));
  } else if (key === 'mode') choose(['enforce', 'dry-run']);
  else if (key === 'preset') choose(['coding-agent', 'support-vault', 'clinical-building-block', 'custom']);
  else if (key === 'style') choose([...VALID_STYLES]);
  else if (key === 'revisions') choose(['allow', 'deny']);
  else if (LENGTH_LIMITS.has(key)) {
    const [min, max] = LENGTH_LIMITS.get(key);
    if (!Number.isInteger(value) || value < min || value > max) fail(`Use a whole number from ${min} to ${max} for ${key}`);
  } else if (key === 'min_confidence') {
    if (typeof value !== 'number' || value < 0 || value > 1) fail('Use a number from 0 to 1 for min_confidence');
  } else if (['$schema', 'issuer', 'standard', 'license'].includes(key)) {
    if (typeof value !== 'string' || !value.trim() || NON_STRING_PATTERN.test(raw)) fail(`Write text for ${key}`);
  } else if (typeof value !== 'boolean') fail(`Use true or false without quotes for ${key}`);
  return value;
}

function readHeader(markdown) {
  if (typeof markdown !== 'string') throw new GuardsPolicyParseError('Expected the text of GUARDS.md', 1);
  const lines = markdown.replace(/^\uFEFF/, '').split(/\r?\n/);
  if (lines[0] !== '---') throw new GuardsPolicyParseError('Start the file with --- on its own line', 1);
  const end = lines.indexOf('---', 1);
  if (end < 0) throw new GuardsPolicyParseError('End the settings with --- on its own line', lines.length);
  const rows = [];
  for (let i = 1; i < end; i++) {
    const raw = lines[i];
    if (raw.includes('\t')) throw new GuardsPolicyParseError('Use spaces instead of tabs', i + 1);
    const text = stripInlineComment(raw);
    if (!text) continue;
    const indent = raw.length - raw.trimStart().length;
    if (indent % 2 || /[^ ]/.test(raw.slice(0, indent))) throw new GuardsPolicyParseError('Indent each level by two spaces', i + 1);
    rows.push({ text, indent, line: i + 1 });
  }
  return rows;
}

function readList(rows, row, raw, key, lines) {
  if (raw) {
    const list = parseScalar(raw, row.line, key);
    if (!Array.isArray(list)) throw new GuardsPolicyParseError(`Write ${key} as a list in [ ] or put each entry on its own line`, row.line);
    return list;
  }
  const list = [];
  while (rows.length && /^-(?: |$)/.test(rows.at(-1).text)) {
    const { text, indent, line } = rows.pop();
    if (indent !== row.indent + 2) throw new GuardsPolicyParseError(`Indent entries in ${key} by ${row.indent + 2} spaces`, line);
    lines.push(line);
    list.push(parseListString(text.slice(1).trim(), line, key));
  }
  if (!list.length) throw new GuardsPolicyParseError(`Add entries under ${key} or write ${key}: []`, row.line);
  return list;
}

function readMap(rows, section, indent, source) {
  const map = Object.create(null);
  while (rows.length && rows.at(-1).indent >= indent) {
    const row = rows.pop();
    const { text, line } = row;
    const fail = (why) => { throw new GuardsPolicyParseError(why, line); };
    if (row.indent !== indent) fail(`Start this setting after ${indent} spaces`);
    const colon = text.indexOf(':');
    if (colon <= 0 || (text[colon + 1] && text[colon + 1] !== ' ')) fail('Write a setting as key: value');
    const written = text.slice(0, colon).trim();
    if (/^[*![{&|>@`%]/.test(written)) fail('Use a plain key or put its name in quotes');
    const key = unquoteString(written, line);
    const raw = text.slice(colon + 1).trim();
    if (!key.trim() || FORBIDDEN_KEYS.has(key)) fail(`Choose a different key from "${key}"`);
    if (Object.hasOwn(map, key)) fail(`Write ${key} only once`);
    const tool = section === 'vault_allow_tools';
    if (!tool && !(section ? SECTION_KEYS.get(section) : VALID_TOP_KEYS).has(key)) {
      fail(`Unknown key "${key}"${section ? ' under ' + section : ''}`);
    }
    if (section === 'redaction' && key === 'deny_paths') fail('Move deny_paths to the top, outside redaction');
    if (!section && ((key === 'redaction' && map.pii_redaction) || (key === 'pii_redaction' && map.redaction))) {
      fail('Use only redaction. Move deny_paths to the top and remove pii_redaction');
    }
    if (!section && ((key === 'premise_guard' && map.anti_gaslighting) || (key === 'anti_gaslighting' && map.premise_guard))) {
      fail('Use only one of premise_guard and anti_gaslighting');
    }
    const field = section ? `${section}.${key}` : key;
    source.keys.set(field, line);
    if (tool || LIST_KEYS.has(key)) {
      const lines = [];
      map[key] = readList(rows, row, raw, tool ? 'vault_allow_tools' : key, lines);
      if (!tool && key === 'denylist') source.termLines = lines;
    } else if (SECTION_KEYS.has(key) || key === 'vault_allow_tools') {
      if (raw && raw !== '{}') fail(`Put the settings for ${key} on indented lines below it`);
      if (!raw && !(rows.at(-1)?.indent > indent)) fail(`Add settings under ${key} or remove the key`);
      map[key] = raw ? Object.create(null) : readMap(rows, key, indent + 2, source);
    } else {
      if (!raw) fail(`Write a value after ${key}: or remove the key`);
      map[key] = readSetting(section, key, raw, line);
    }
  }
  return map;
}

function applySettings(target, settings) {
  for (const [key, value] of Object.entries(settings || {})) {
    if (key === 'vault_allow_tools') target.vaultAllowTools = { ...value };
    else if (key !== 'deny_paths') target[camelKey(key)] = value;
  }
}

export function parseGuardsPolicy(markdown, { onWarning } = {}) {
  const source = { keys: new Map(), termLines: [] };
  const root = readMap(readHeader(markdown).reverse(), '', 0, source);
  if (!root.guards_spec) throw new GuardsPolicyParseError('Add guards_spec: "1.0" after the first ---', 2);
  const policy = createDefaultGuardsPolicy();
  for (const key of ['issuer', 'standard', 'license', 'mode', 'preset', 'allow_subdir_relax']) {
    if (root[key] !== undefined) policy[camelKey(key)] = root[key];
  }
  applySettings(policy.boundaries, root.boundaries);
  applySettings(policy.premiseGuard, root.premise_guard || root.anti_gaslighting);
  const pr = policy.piiRedaction;
  applySettings(pr, root.redaction || root.pii_redaction);
  const term = pr.denylist.findIndex((text) => text.length > pr.maxTokenChars);
  if (term >= 0) {
    const field = root.redaction ? 'redaction.denylist' : 'pii_redaction.denylist';
    throw new GuardsPolicyParseError(`Shorten this denylist entry to max_token_chars (${pr.maxTokenChars})`, source.termLines[term] ?? source.keys.get(field));
  }
  const nested = root.pii_redaction?.deny_paths;
  source.patterns = unionStrings(root.deny_paths, nested);
  if (root.deny_paths || nested) {
    const seen = new Set();
    pr.denyPaths = [];
    for (const pattern of source.patterns) {
      const normalized = normalizeDenyPattern(pattern);
      const key = foldPath(normalized.replace(/^\//, ''));
      if (!seen.has(key)) pr.denyPaths.push(normalized);
      seen.add(key);
    }
  }
  policySources.set(policy, source);
  if (onWarning) {
    for (const [key, line] of source.keys) {
      if (key === 'pii_redaction') onWarning(`Line ${line}: pii_redaction is an older name. Put deny_paths at the top and use redaction for the other settings`);
      else if (LEGACY_KEYS.has(key)) onWarning(`Line ${line}: ${key} is an older setting. New files can leave it out`);
    }
    if (policy.boundaries.memoryWrite === 'verify_and_redact') onWarning(`Line ${source.keys.get('boundaries.memory_write')}: verify_and_redact is an older name. Use redact`);
  }
  return policy;
}

export function unionStrings(a, b) {
  return Array.from(new Set([...(a || []), ...(b || [])]));
}

function normalizeDenyPattern(pattern) {
  let path = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '/');
  const folder = path.length > 1 && path.endsWith('/');
  if (path && path !== '**' && !(folder ? path.slice(0, -1) : path).includes('/')) path = `**/${path}`;
  if (folder) path += '**';
  else if (path.startsWith('/')) return path;
  path = path.replace(/^\/+/, '');
  return path === '**' || path.includes('/') ? path : `/${path}`;
}

// Kept for callers that need a RegExp. Policy checks use compilePathGlob.
export function normalizePosixPath(filePath) {
  const raw = String(filePath).replace(/\\/g, '/');
  const isAbs = raw.startsWith('/');
  const segments = raw.split('/');
  const stack = [];
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!isAbs) {
        stack.push('..');
      }
    } else {
      stack.push(seg);
    }
  }
  return stack.join('/');
}

// Only the 26 ASCII letters have a second spelling in a path.
function foldPath(text) {
  return text.replace(/[A-Z]/g, (ch) => ch.toLowerCase());
}

// A whole folder stays closed. A name pattern has to spell out the ending.
const SHOWN_ENDINGS = ['.example', '.sample', '.template', '.defaults', '.dist', '.schema', '.d.ts', '.pub'];
export function isShownFile(filePath, pattern) {
  if (pattern === '**' || pattern.endsWith('/') || pattern.endsWith('/**')) return false;
  const name = foldPath(filePath);
  const ending = SHOWN_ENDINGS.find((suffix) => name.endsWith(suffix));
  return Boolean(ending && !foldPath(pattern).endsWith(ending));
}

// Within one name, only the most recent star needs to be tried again.
function matchesName(pattern, name) {
  if (!/[*?]/.test(pattern)) return pattern === name;
  const parts = [...pattern], target = [...name];
  let i = 0, j = 0, retry = -1, start = 0;
  while (j < target.length) {
    if (parts[i] === '*') {
      retry = ++i;
      start = j;
    } else if (parts[i] === '?' || parts[i] === target[j]) {
      i++;
      j++;
    } else if (retry >= 0) {
      i = retry;
      j = ++start;
    } else return false;
  }
  while (parts[i] === '*') i++;
  return i === parts.length;
}

// The sandbox also needs to ask whether the pattern fits a name exactly, before
// it knows whether that name is a file or a folder.
export function compilePathGlob(pattern, { caseSensitive = false, deny = false } = {}) {
  const fold = caseSensitive ? (s) => s : foldPath;
  const normalized = fold(normalizeDenyPattern(pattern));
  const parts = normalized.replace(/^\//, '').split('/');
  // A trailing /** needs at least one name below the folder.
  if (parts.at(-1) === '**') parts.push('*');
  function test(file) {
    const names = fold(file).split('/');
    // Most policies are just names to check in any folder. Avoid a table
    // for these and for a single name anchored at the top.
    if (parts.length === 1 || (parts.length === 2 && parts[0] === '**')) {
      const last = names.length - 1;
      const start = deny ? 0 : last;
      const end = parts.length === 1 ? 0 : last;
      for (let i = start; i <= end; i++) {
        if (matchesName(parts.at(-1), names[i])) return i < last || !deny || !isShownFile(file, normalized);
      }
      return false;
    }
    // matched[j] says whether the first j parts fit through this name. A **
    // either consumes the name or takes no names at all. Keep only one row.
    const matched = new Uint8Array(parts.length + 1);
    matched[0] = 1;
    for (let j = 0; parts[j] === '**'; j++) matched[j + 1] = 1;
    for (let i = 0; i < names.length; i++) {
      let previous = matched[0];
      matched[0] = 0;
      for (let j = 0; j < parts.length; j++) {
        const old = matched[j + 1];
        matched[j + 1] = parts[j] === '**' ? old || matched[j] : previous && matchesName(parts[j], names[i]);
        previous = old;
      }
      if (matched[parts.length]) {
        if (i === names.length - 1) return !deny || !isShownFile(file, normalized);
        if (deny) return true; // A matching folder closes everything below it.
      }
    }
    return false;
  }
  return { test };
}

/** Return true if a repository-relative or absolute path matches a deny_paths entry. */
export function matchDenyPath(filePath, patterns) {
  const norm = normalizePosixPath(filePath);
  return Boolean(norm) && (patterns || []).some((pat) => compilePathGlob(pat, { deny: true }).test(norm));
}

export function renderDenyPaths(paths) {
  if (paths.length === 0) return 'deny_paths: []';
  const short = (p) => p.replace(/^\*\*\/([^/]+)$/, '$1');
  return ['deny_paths:', ...paths.map((p) => `  - ${JSON.stringify(short(p))}`)].join('\n');
}

// Show the spelling the author chose. Only a missing list gets the defaults.
export function writtenPatterns(policy) {
  const source = policySources.get(policy);
  if (source.keys.has('deny_paths') || source.keys.has('pii_redaction.deny_paths')) return source.patterns;
  return policy.piiRedaction.denyPaths.map((p) => p.slice(3));
}
