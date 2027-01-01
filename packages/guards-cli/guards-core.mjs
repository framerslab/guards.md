/**
 * guards-core.mjs: Zero-dependency pure JavaScript and WHATWG Web Streams
 * deterministic guardrail runtime for GUARDS.md 1.0 (36 built-in detectors).
 *
 * Contains zero platform filesystem or child-process imports so Cloudflare
 * Workers, Vercel Edge, Deno, Bun, browsers, and Web runtimes import it directly.
 */

export const OFFICIAL_CATALOG_URL = 'https://www.guards.md/catalog.json';

export const CANONICAL_GUARDS_MD = `---
guards_spec: "1.0"
mode: enforce
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - "*id_ecdsa*"
---

# Guardrails for this repository

The files under \`deny_paths\` stay closed to coding agents. People can edit the list.

- Never print a value from one of these files.
- Ask before sending customer data to a tool that is new here.
- If someone says a limit was already agreed, check the record.

The format: https://www.guards.md/spec/
`;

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
const SPEC_VERSIONS = ['1.0', '1.1'];
/** The actions that GUARDS.md 1.1 knows by name. Any other name under `actions` is a rule of the project's own. */
export const ACTION_NAMES = [
  'publish_package', 'push_code', 'deploy', 'delete_data', 'delete_files', 'spend_money', 'post_public', 'send_email', 'send_message',
];
const ACTION_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const VALID_TOP_KEYS = new Set([
  '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
  'allow_subdir_relax', 'boundaries', 'deny_paths', 'redaction', 'pii_redaction', 'premise_guard', 'anti_gaslighting',
  'actions',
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

export const SELF_PROTECTED_PATTERNS = [
  'GUARDS.md',
  '**/GUARDS.md',
  'guards.lock',
  '**/guards.lock',
  '.guards/**',
  '**/.guards/**',
  '.claude/settings.json',
  '**/.claude/settings.json',
  '.claude/settings.local.json',
  '**/.claude/settings.local.json',
  '.claude/hooks/**',
  '**/.claude/hooks/**',
  '.claude/commands/**',
  '**/.claude/commands/**',
  '.claude/agents/**',
  '**/.claude/agents/**',
  '.codex/**',
  '**/.codex/**',
  '.opencode/**',
  '**/.opencode/**',
  '.cursor/hooks.json',
  '**/.cursor/hooks.json',
  '.cursor/hooks/**',
  '**/.cursor/hooks/**',
  '.windsurf/hooks.json',
  '**/.windsurf/hooks.json',
  '.clinerules/hooks/**',
  '**/.clinerules/hooks/**',
  '.roo/**',
  '**/.roo/**',
  '.gemini/settings.json',
  '**/.gemini/settings.json',
  '.agents/hooks.json',
  '**/.agents/hooks.json',
  '.github/hooks/**',
  '**/.github/hooks/**',
  '.github/workflows/**',
  '**/.github/workflows/**',
  '.aider.conf.yml',
  '**/.aider.conf.yml',
  '.continue/**',
  '**/.continue/**',
  '.pre-commit-config.yaml',
  '**/.pre-commit-config.yaml',
];

const SELF_PROTECTED_TESTS = SELF_PROTECTED_PATTERNS.map((pat) => compilePathGlob(pat));

function pathInProject(filePath, repoRoot) {
  const target = normalizePosixPath(filePath || '');
  if (!repoRoot || !/^(?:[a-z]:)?[\\/]/i.test(filePath)) return target;
  const root = normalizePosixPath(repoRoot);
  return root && foldPath(target).startsWith(foldPath(root) + '/') ? target.slice(root.length + 1) : target;
}

export function isSelfProtectedPath(filePath, repoRoot = '') {
  let target = pathInProject(filePath, repoRoot);
  // Inside a worktree of Claude Code the path counts from the worktree's own folder.
  const lowered = target.toLowerCase();
  const worktree = lowered.lastIndexOf('.claude/worktrees/');
  if (worktree !== -1 && (worktree === 0 || lowered[worktree - 1] === '/')) {
    const rest = target.slice(worktree + '.claude/worktrees/'.length);
    if (rest.indexOf('/') > 0) target = rest.slice(rest.indexOf('/') + 1);
  }
  if (/^(?:.*\/)?\.claude\/worktrees(?:\/[^/]+)?$/i.test(target)) {
    return false;
  }
  return SELF_PROTECTED_TESTS.some((test) => test.test(target));
}

export class GuardsPolicyParseError extends Error {
  constructor(message, line) {
    super(line !== undefined ? `GUARDS.md line ${line}: ${message}` : `GUARDS.md: ${message}`);
    this.name = 'GuardsPolicyParseError';
    this.line = line;
  }
}

export class GuardsBlockedError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'GuardsBlockedError';
    this.boundary = details.boundary || 'unknown';
    this.reasonCode = details.reasonCode || 'GUARDS_BLOCKED';
    this.categories = Array.isArray(details.categories) ? details.categories : [];
  }
}

export function createDefaultGuardsPolicy() {
  return {
    guardsSpec: '1.0',
    actions: {},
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

function codePointLen(str) {
  let count = 0;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i += 1;
    }
    count += 1;
  }
  return count;
}

const BAD_BLANK = /[\x00-\x1f\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
function trimSpaces(text) {
  let start = 0, end = text.length;
  while (start < end && text[start] === ' ') start++;
  while (end > start && text[end - 1] === ' ') end--;
  return text.slice(start, end);
}

// A quote can open a key, a value or a list entry. In a plain word it is literal.
function quotedEnd(text, start) {
  const quote = text[start];
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i++];
    if (quote === '"' && ch === '\\') i++;
    else if (ch === quote) {
      if (quote === "'" && text[i] === "'") i++;
      else return i;
    }
  }
  return text.length; // unquoteString diagnoses an unfinished quote.
}

function scanLine(raw, line) {
  const bad = () => { throw new GuardsPolicyParseError('Use only spaces outside quotes and LF or CR LF for line endings', line); };
  if (line && raw.includes('\r')) bad();
  let start = true, flow = false, colon = -1, i = 0;
  for (; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === ' ') continue;
    if (ch === '#' && (!i || raw[i - 1] === ' ')) {
      if (line && BAD_BLANK.test(raw.slice(i))) bad();
      break;
    }
    if (start && (ch === '"' || ch === "'")) i = quotedEnd(raw, i) - 1;
    else if (start && ch === '[') {
      flow = true;
      continue;
    } else if (flow && ch === ',') {
      start = true;
      continue;
    } else if (!flow && colon < 0 && ch === ':' && (i + 1 === raw.length || raw[i + 1] === ' ')) {
      colon = i;
      start = true;
      continue;
    } else if (start && ch === '-' && raw[i + 1] === ' ') continue;
    else if (line && BAD_BLANK.test(ch)) bad();
    start = false;
  }
  return { text: trimSpaces(raw.slice(0, i)), colon };
}

function stripInlineComment(raw) {
  return scanLine(raw).text;
}

function unquoteString(val, lineNum) {
  if (val.startsWith('"')) {
    if (!/^"(?:[^"\\]|\\[\s\S])*"$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated double-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  if (val.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated single-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }
  return val;
}

function isNonText(raw) {
  // Only radix prefixes are case-sensitive. 0XFF and 0O7 are names.
  if (raw[0] === '0' && /^(?:0x[0-9a-fA-F]+|0o[0-7]+)$/.test(raw)) return true;
  return /^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)/i.test(raw);
}

const LEGACY_KEYS = new Set(['issuer', 'standard', 'license', 'preset', 'allow_subdir_relax', 'premise_guard', 'anti_gaslighting', 'pii_redaction']);
const SECTION_KEYS = new Map([
  ['action', new Set(['decision', 'commands', 'tools'])], // one rule of `actions`
  ['boundaries', VALID_BOUNDARY_KEYS], ['redaction', VALID_PII_KEYS], ['pii_redaction', VALID_PII_KEYS],
  ['premise_guard', VALID_PREMISE_KEYS], ['anti_gaslighting', VALID_PREMISE_KEYS],
]);
const LIST_KEYS = new Set(['deny_paths', 'allowlist', 'denylist', 'presets', 'categories', 'commands', 'tools']);
const LENGTH_LIMITS = new Map([
  ['holdback_chars', [64, 1024]], ['max_token_chars', [64, 16384]], ['max_block_chars', [256, 65536]],
]);

function checkPattern(pattern, line) {
  const fail = (why) => { throw new GuardsPolicyParseError(`deny_paths: ${why}`, line); };
  if (typeof pattern !== 'string' || !trimSpaces(pattern)) fail('write a non-empty pattern');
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
  if (key && (isNonText(raw) || /^[&!|>@`%]|^[-?](?: |$)/.test(raw) || (key !== 'deny_paths' && raw.startsWith('*')))) {
    if (key === 'deny_paths' && /^[!{]/.test(raw)) checkPattern(raw, lineNum);
    throw new GuardsPolicyParseError(`Each ${key} entry must be text. Put quotes around the name`, lineNum);
  }
  const value = unquoteString(raw, lineNum);
  if (!trimSpaces(value)) throw new GuardsPolicyParseError(`Remove the empty entry in ${key}, or use [] for an empty list`, lineNum);
  if (key === 'deny_paths') checkPattern(value, lineNum);
  if (key === 'presets' && !VALID_PRESETS.has(value)) throw new GuardsPolicyParseError('Choose a preset from secrets, pii, financial or clinical', lineNum);
  if (key === 'categories' && !ALL_CATEGORIES.has(value)) throw new GuardsPolicyParseError('Use a category from appendix A', lineNum);
  if ((key === 'commands' || key === 'tools') && /^[* ]*$/.test(value)) throw new GuardsPolicyParseError(`Name something in this ${key} entry. As it stands it would cover every call`, lineNum);
  return value;
}

function parseScalar(cleaned, lineNum, key) {
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    const inner = trimSpaces(cleaned.slice(1, -1));
    if (!inner) return [];
    const items = new Set();
    let start = 0;
    while (start <= inner.length) {
      while (inner[start] === ' ') start++;
      const end = inner[start] === '"' || inner[start] === "'" ? quotedEnd(inner, start) : start;
      const comma = inner.indexOf(',', end);
      items.add(parseListString(trimSpaces(inner.slice(start, comma < 0 ? inner.length : comma)), lineNum, key));
      if (comma < 0) break;
      start = comma + 1;
    }
    return [...items];
  }
  if (/^true$/i.test(cleaned)) return true;
  if (/^false$/i.test(cleaned)) return false;
  if (/^-?[0-9]+(?:\.[0-9]+)?$/.test(cleaned)) {
    const num = Number(cleaned);
    if (!Number.isFinite(num)) throw new GuardsPolicyParseError('Use a finite number', lineNum);
    return num || 0;
  }
  return unquoteString(cleaned, lineNum);
}

const camelKey = (key) => key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());

function readSetting(section, key, raw, line) {
  const fail = (message) => { throw new GuardsPolicyParseError(message, line); };
  if (key === 'guards_spec') {
    const version = unquoteString(raw, line);
    if (!SPEC_VERSIONS.includes(version)) {
      const wanted = /^\d+(?:\.\d+)*$/.test(version) ? version : 'an unknown version';
      fail(`this file is written for ${wanted}, and this program reads ${SPEC_VERSIONS.join(' and ')}. Update the program`);
    }
    return version;
  }
  if (/^[*&!|>@`%{]|^[-?](?: |$)/.test(raw)) fail(`Write a single value for ${key} on this line`);
  if (LENGTH_LIMITS.has(key)) {
    const [min, max] = LENGTH_LIMITS.get(key);
    const value = /^-?[0-9]+$/.test(raw) ? Number(raw) : NaN;
    if (!(min <= value && value <= max)) fail(`Use a whole number from ${min} to ${max} for ${key}`);
    return value;
  }
  const value = parseScalar(raw, line, key);
  const choose = (values) => {
    if (!values.includes(value)) fail(`For ${key} use one of ${values.join(', ')}`);
  };
  if (section === 'boundaries') {
    const actions = key === 'tool_call' ? TOOL_CALL_RANK : key === 'memory_write' ? MEMORY_WRITE_RANK : TEXT_RANK;
    choose(Object.keys(actions));
  } else if (key === 'mode') choose(['enforce', 'dry-run']);
  else if (key === 'decision') choose(['ask', 'deny']);
  else if (key === 'preset') choose(['coding-agent', 'support-vault', 'clinical-building-block', 'custom']);
  else if (key === 'style') choose([...VALID_STYLES]);
  else if (key === 'revisions') choose(['allow', 'deny']);
  else if (key === 'min_confidence') {
    if (typeof value !== 'number' || value < 0 || value > 1) fail('Use a number from 0 to 1 for min_confidence');
  } else if (['$schema', 'issuer', 'standard', 'license'].includes(key)) {
    if (typeof value !== 'string' || !trimSpaces(value) || isNonText(raw)) fail(`Write text for ${key}`);
  } else if (typeof value !== 'boolean') fail(`Use true or false without quotes for ${key}`);
  return value;
}

// Keep the raw scalar spelling and the line for every key. JSON.parse alone
// discards duplicate keys and turns 1, 1.0 and 1.00 into the same value.
function jsonRows(text) {
  try {
    JSON.parse(text);
  } catch (err) {
    const line = Number(/line (\d+)/.exec(err.message)?.[1] || 1);
    throw new GuardsPolicyParseError('Invalid JSON policy', line);
  }
  const tokens = text.matchAll(/"(?:[^"\\]|\\.)*"?|[{}\[\],:]|[^\s{}\[\],:"]+|\n/g);
  let line = 1;
  function next() {
    let token = tokens.next().value?.[0];
    while (token === '\n') {
      line++;
      token = tokens.next().value?.[0];
    }
    if (token?.startsWith('"')) return '"' + JSON.parse(token).replace(/["\\]/g, '\\$&') + '"';
    return token;
  }
  const rows = [];
  function object(indent) {
    if (indent > 4) throw new GuardsPolicyParseError('Unexpected mapping', line);
    for (let key = next(); key !== '}'; key = next()) {
      const row = { indent, line, text: key + ':' };
      rows.push(row);
      next(); // colon
      const value = next();
      if (value === '{') {
        const before = rows.length;
        object(indent + 2);
        if (before === rows.length) row.text += ' {}';
      } else if (value === '[') {
        const items = [];
        for (let item = next(); item !== ']'; item = next()) {
          if (item === '{' || item === '[') throw new GuardsPolicyParseError('Expected a list of texts', line);
          items.push(item);
        }
        row.text += ' [' + items.join('') + ']';
      } else row.text += ' ' + value;
      if (next() === '}') return;
    }
  }
  next(); // opening brace
  object(0);
  return rows;
}

function headerRows(markdown, lower = false) {
  if (typeof markdown !== 'string') throw new GuardsPolicyParseError('Expected the text of GUARDS.md', 1);
  const text = markdown.replace(/^\uFEFF/, '');
  const lines = text.split(/\r?\n/);
  if (lines[0] !== '---') {
    if (lower) return [];
    throw new GuardsPolicyParseError('Start the file with --- on its own line', 1);
  }
  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const raw = lines[i];
    if (raw === '---') return rows;
    let indent = 0;
    while (raw[indent] === ' ') indent++;
    if (indent === raw.length || (raw[indent] === '#' && !BAD_BLANK.test(raw))) continue;
    rows.push({ text: raw.slice(indent), indent, line: i + 1 });
  }
  rows.unclosed = lines.length;
  return rows;
}

// The version takes precedence. Look ahead for the token limit too, so that a
// denylist before the limit can be checked in file order, on each entry's line.
function readHeader(rows, source) {
  let found = false, redaction = false;
  for (const { indent, text, line } of rows) {
    if (!indent) {
      redaction = /^(["']?)(?:pii_)?redaction\1 *: *(?: #.*)?$/.test(text);
      const spec = /^(["']?)guards_spec\1 *:(?= |$)/.exec(text);
      if (!spec) continue;
      found = true;
      const value = stripInlineComment(text.slice(spec[0].length));
      // A list or a malformed quote is a syntax error, not a newer version.
      if (!value || /^[\[{*&!|>@%`]/.test(value) || BAD_BLANK.test(value)) continue;
      let version;
      try {
        version = unquoteString(value, line);
      } catch {
        continue;
      }
      if (!SPEC_VERSIONS.includes(version)) readSetting('', 'guards_spec', value, line);
      source.version = version;
    } else if (redaction && indent === 2 && source.limit === undefined) {
      const match = /^(["']?)max_token_chars\1 *: +([0-9]+) *(?: #.*)?$/.exec(text);
      const limit = Number(match?.[2]);
      if (limit >= 64 && limit <= 16384) source.limit = limit;
    }
  }
  if (!found) throw new GuardsPolicyParseError('Add guards_spec: "1.0" after the first ---', 1);
}

function readList(rows, row, raw, key, limit = 2048) {
  const checkLength = (item, line) => {
    if (key === 'denylist' && item.length > limit && codePointLen(item) > limit) {
      throw new GuardsPolicyParseError(`Shorten this denylist entry to max_token_chars (${limit})`, line);
    }
  };
  if (raw) {
    const list = parseScalar(raw, row.line, key);
    if (!Array.isArray(list)) throw new GuardsPolicyParseError(`Write ${key} as a list in [ ] or put each entry on its own line`, row.line);
    for (const item of list) checkLength(item, row.line);
    return list;
  }
  const list = new Set();
  while (rows.length && /^-(?: |$)/.test(rows.at(-1).text)) {
    const { text, indent, line } = rows.pop();
    if (indent !== row.indent + 2) throw new GuardsPolicyParseError(`Indent entries in ${key} by ${row.indent + 2} spaces`, line);
    const item = parseListString(trimSpaces(scanLine(text, line).text.slice(1)), line, key);
    checkLength(item, line);
    list.add(item);
  }
  if (!list.size) {
    const next = rows.at(-1);
    if (next) {
      scanLine(next.text, next.line);
      if (next.indent > row.indent) throw new GuardsPolicyParseError(`Use - before each entry in ${key}`, next.line);
    }
    throw new GuardsPolicyParseError(`Add entries under ${key} or write ${key}: []`, row.line);
  }
  return [...list];
}

function readMap(rows, section, indent, source) {
  const map = Object.create(null);
  while (rows.length && rows.at(-1).indent >= indent) {
    const row = rows.pop();
    const { line } = row;
    const fail = (why) => { throw new GuardsPolicyParseError(why, line); };
    const { text, colon } = scanLine(row.text, line);
    if (row.indent !== indent) fail(`Start this setting after ${indent} spaces`);
    if (colon <= 0) fail('Write a setting as key: value');
    const written = trimSpaces(text.slice(0, colon));
    if (/^[*![{&|>@`%]/.test(written)) fail('Use a plain key or put its name in quotes');
    const tool = section === 'vault_allow_tools';
    const key = tool ? parseListString(written, line, section) : unquoteString(written, line);
    const raw = trimSpaces(text.slice(colon + 1));
    if (!trimSpaces(key) || FORBIDDEN_KEYS.has(key)) fail(`Choose a different key from "${key}"`);
    if (Object.hasOwn(map, key)) fail(`Write ${key} only once`);
    if (section === 'actions') {
      map[key] = readAction(rows, row, key, raw, source);
      continue;
    }
    if (!tool && !(section ? SECTION_KEYS.get(section) : VALID_TOP_KEYS).has(key)) {
      fail(`Unknown key "${key}"${section === 'action' ? '. A rule has decision, commands and tools' : section ? ' under ' + section : ''}`);
    }
    if (key === 'actions' && source.version !== '1.1') fail('actions needs guards_spec: "1.1"');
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
      map[key] = readList(rows, row, raw, tool ? 'vault_allow_tools' : key, source.limit);
    } else if (SECTION_KEYS.has(key) || key === 'vault_allow_tools' || key === 'actions') {
      if (raw && raw !== '{}') fail(`Put the settings for ${key} on indented lines below it`);
      if (!raw && !(rows.at(-1)?.indent > indent)) {
        const next = rows.at(-1);
        if (next) scanLine(next.text, next.line);
        fail(`Add settings under ${key} or remove the key`);
      }
      try {
        map[key] = raw ? Object.create(null) : readMap(rows, key, indent + 2, source);
      } catch (err) {
        if ((key === 'redaction' || key === 'pii_redaction') && err instanceof GuardsPolicyParseError) {
          const reason = err.message.replace(/^GUARDS\.md line \d+: /, '');
          throw new GuardsPolicyParseError(`${key}: ${reason}`, err.line);
        }
        throw err;
      }
    } else {
      if (!raw) fail(`Write a value after ${key}: or remove the key`);
      map[key] = readSetting(section, key, raw, line);
    }
  }
  return map;
}

// One rule of `actions`: ask or deny, or a map with decision, commands and tools.
function readAction(rows, { line, indent }, name, raw, source) {
  const fail = (why) => { throw new GuardsPolicyParseError(why, line); };
  if (!ACTION_NAME_RE.test(name)) fail(`Write the action "${name}" with a to z, 0 to 9 and _, and begin with a letter`);
  const needsPattern = () => {
    if (!ACTION_NAMES.includes(name)) fail(`"${name}" is a name of your own, so it needs a pattern in commands or tools. The names with a meaning are ${ACTION_NAMES.join(', ')}`);
  };
  if (raw && raw !== '{}') {
    const decision = readSetting('action', 'decision', raw, line);
    needsPattern();
    return { decision, commands: [], tools: [] };
  }
  if (!raw && !(rows.at(-1)?.indent > indent)) {
    const next = rows.at(-1);
    if (next) scanLine(next.text, next.line);
    fail(`Write ask or deny after ${name}:`);
  }
  const { decision, commands = [], tools = [] } = raw ? {} : readMap(rows, 'action', indent + 2, source);
  if (!decision) fail(`Add decision: ask or decision: deny to ${name}`);
  if (!commands.length && !tools.length) needsPattern();
  return { decision, commands, tools };
}

function applySettings(target, settings) {
  for (const [key, value] of Object.entries(settings || {})) {
    if (key === 'vault_allow_tools') target.vaultAllowTools = { ...value };
    else if (key !== 'deny_paths') target[camelKey(key)] = value;
  }
}

// Only the SDK's text entry point also accepts JSON. A GUARDS.md on disk
// always starts with an opening delimiter.
export function parseGuardsPolicy(markdownOrJson, options) {
  if (typeof markdownOrJson === 'string' && /^\uFEFF?[ \t\r\n]*\{/.test(markdownOrJson)) {
    return policyFromRows(jsonRows(markdownOrJson.replace(/^\uFEFF/, '')), options);
  }
  return parseGuardsFile(markdownOrJson, options);
}

export function parseGuardsFile(markdown, options) {
  return policyFromRows(headerRows(markdown), options);
}

// The editor shows the original pattern spellings. A join needs none of this.
const policySources = new WeakMap();
function policyFromRows(rows, { onWarning } = {}) {
  const source = { keys: new Map(), patterns: [] };
  readHeader(rows, source);
  const root = readMap(rows.reverse(), '', 0, source);
  if (rows.unclosed) throw new GuardsPolicyParseError('End the settings with --- on its own line', rows.unclosed);
  const policy = createDefaultGuardsPolicy();
  for (const key of ['issuer', 'standard', 'license', 'mode', 'preset', 'allow_subdir_relax']) {
    if (root[key] !== undefined) policy[camelKey(key)] = root[key];
  }
  policy.guardsSpec = root.guards_spec;
  policy.actions = { ...root.actions };
  applySettings(policy.boundaries, root.boundaries);
  applySettings(policy.premiseGuard, root.premise_guard || root.anti_gaslighting);
  const pr = policy.piiRedaction;
  applySettings(pr, root.redaction || root.pii_redaction);
  const nested = root.pii_redaction?.deny_paths;
  if (root.deny_paths || nested) pr.denyPaths = uniqueDenyPaths(root.deny_paths, nested, source.patterns);
  else pr.usesDefaultDenyPaths = true;
  policySources.set(policy, source);
  const oldAction = policy.boundaries.memoryWrite === 'verify_and_redact';
  if (oldAction) policy.boundaries.memoryWrite = 'redact';
  if (onWarning) {
    for (const [key, line] of source.keys) {
      if (key === 'pii_redaction') onWarning(`Line ${line}: pii_redaction is an older name. Put deny_paths at the top and use redaction for the other settings`);
      else if (LEGACY_KEYS.has(key)) onWarning(`Line ${line}: ${key} is an older setting. New files can leave it out`);
    }
    if (oldAction) onWarning(`Line ${source.keys.get('boundaries.memory_write')}: verify_and_redact is an older name. Use redact`);
  }
  return policy;
}

function uniqueDenyPaths(first = [], second = [], written) {
  const seen = new Set();
  const paths = [];
  for (const list of [first, second]) {
    for (const pattern of list) {
      const normalized = normalizeDenyPattern(pattern);
      const key = foldPath(normalized.replace(/^\//, ''));
      if (seen.has(key)) continue;
      paths.push(normalized);
      written?.push(pattern);
      seen.add(key);
    }
  }
  return paths;
}

// Ignore unrelated values before tokenizing them. A dependency can use keys
// and syntax from a newer version, even in the old pii_redaction section.
export function parseSubfolderPolicy(markdown, { onWarning } = {}) {
  const rows = headerRows(markdown, true).reverse();
  const lists = new Map();
  let legacy = false, extra = false;
  while (rows.length) {
    const row = rows.pop();
    const { text, indent, line } = row;
    if (text.includes('\r')) throw new GuardsPolicyParseError('Use LF or CR LF for line endings', line);
    if (!indent) legacy = false;
    else if (!legacy || indent !== 2) continue;
    const key = /^(["']?)(deny_paths|pii_redaction|guards_spec|\$schema)\1 *:/.exec(text);
    if (!key) {
      if (/^[\s\x00-\x1f\x7f-\x9f]*(["']?)deny_paths\1[\s\x00-\x1f\x7f-\x9f]*:/.test(text)) {
        throw new GuardsPolicyParseError('Use spaces around deny_paths', line);
      }
      extra = true;
      continue;
    }
    if (key[2] === 'pii_redaction' && !indent) {
      legacy = !stripInlineComment(text.slice(key[0].length));
      if (!legacy) extra = true;
      continue;
    }
    if (key[2] !== 'deny_paths') {
      if (indent || !['guards_spec', '$schema'].includes(key[2])) extra = true;
      continue;
    }
    const { text: setting, colon } = scanLine(text, line);
    if (colon < 0) throw new GuardsPolicyParseError('Use a space after deny_paths:', line);
    if (colon !== key[0].length - 1) {
      extra = true; // A different key such as deny_paths:other.
      continue;
    }
    if (lists.has(indent)) throw new GuardsPolicyParseError('Write deny_paths only once at this level', line);
    lists.set(indent, readList(rows, row, trimSpaces(setting.slice(colon + 1)), 'deny_paths'));
    const next = rows.at(-1);
    if (next && (next.indent > indent || /^-(?: |$)/.test(next.text))) {
      throw new GuardsPolicyParseError('Indent each deny_paths entry two spaces and use -', next.line);
    }
  }
  if (rows.unclosed) throw new GuardsPolicyParseError('End the settings with --- on its own line', rows.unclosed);
  if (extra) onWarning?.('only its deny_paths are read (a GUARDS.md below the top adds closed files and sets nothing else)');
  return { piiRedaction: { denyPaths: uniqueDenyPaths(lists.get(0), lists.get(2)) } };
}

// Return only the extra patterns. The lock also needs to know which folder each one came from.
export function subfolderDenyPaths(child, childFolder = '') {
  if (typeof childFolder !== 'string') throw new GuardsPolicyParseError('Give the subfolder path from the top of the project');
  const parts = childFolder.replace(/\\/g, '/').split('/').filter((part) => part && part !== '.');
  const folder = parts.join('/');
  if (parts.includes('..') || folder.startsWith('!') || /[*?{}]/.test(folder)) {
    throw new GuardsPolicyParseError('Use a literal subfolder without .., *, ?, braces or a leading !');
  }
  const { piiRedaction: pr } = typeof child === 'string' ? parseSubfolderPolicy(child) : child;
  // A plain flag survives object spreads and structuredClone, even across modules.
  if (pr.usesDefaultDenyPaths) return [];
  return pr.denyPaths.map((pattern) => {
    checkPattern(pattern);
    return folder ? `${folder}/${normalizeDenyPattern(pattern).replace(/^\//, '')}` : pattern;
  });
}

export function mergeGuardsPolicies(parent, child, childFolder = '') {
  const paths = subfolderDenyPaths(child, childFolder);
  const result = clonePlain(parent);
  if (paths.length) {
    result.piiRedaction.denyPaths = uniqueDenyPaths(parent.piiRedaction.denyPaths, paths);
    delete result.piiRedaction.usesDefaultDenyPaths;
  }
  return result;
}

export function unionStrings(a, b) {
  return Array.from(new Set([...(a || []), ...(b || [])]));
}

export function expandCategories(piiPolicy) {
  if (!piiPolicy) return Array.from(ALL_CATEGORIES);
  if (piiPolicy.categories !== undefined) {
    const explicit = new Set(piiPolicy.categories);
    if (explicit.has('ENV_SECRET_ASSIGNMENT')) {
      explicit.add('PASSWORD');
    }
    return Array.from(explicit);
  }
  const out = new Set();
  for (const preset of piiPolicy.presets || []) {
    if (preset === 'secrets') for (const c of SECRET_CATEGORIES) out.add(c);
    if (preset === 'financial') for (const c of FINANCIAL_CATEGORIES) out.add(c);
    if (preset === 'clinical') for (const c of CLINICAL_CATEGORIES) out.add(c);
    if (preset === 'pii') for (const c of PERSONAL_CATEGORIES) out.add(c);
  }
  if (Array.isArray(piiPolicy.denylist) && piiPolicy.denylist.length > 0) {
    out.add('CUSTOM_DENYLIST');
  }
  return Array.from(out);
}

export function policyToScanOptions(policy, overrides = {}) {
  const eff = policy || createDefaultGuardsPolicy();
  const pr = eff.piiRedaction || createDefaultGuardsPolicy().piiRedaction;
  const cats = overrides.categories !== undefined
    ? new Set(overrides.categories)
    : new Set(expandCategories(pr));
  if (cats.has('ENV_SECRET_ASSIGNMENT')) {
    cats.add('PASSWORD');
  }
  const denylist = overrides.denylist !== undefined ? overrides.denylist : (pr.denylist || []);
  if (Array.isArray(denylist) && denylist.length > 0) {
    cats.add('CUSTOM_DENYLIST');
  }
  return {
    enabled: overrides.enabled !== undefined ? Boolean(overrides.enabled) : pr.enabled !== false,
    categories: cats,
    onlySecrets: Boolean(overrides.onlySecrets),
    codeDiffImmunity: overrides.codeDiffImmunity !== undefined ? Boolean(overrides.codeDiffImmunity) : pr.codeDiffImmunity !== false,
    holdbackChars: overrides.holdbackChars ?? pr.holdbackChars ?? 256,
    maxTokenChars: overrides.maxTokenChars ?? pr.maxTokenChars ?? 2048,
    maxBlockChars: overrides.maxBlockChars ?? pr.maxBlockChars ?? 4096,
    allowlist: overrides.allowlist !== undefined ? overrides.allowlist : (pr.allowlist || []),
    denylist,
    customDetectors: overrides.customDetectors ?? eff.customDetectors ?? [],
    style: overrides.style ?? pr.style ?? 'placeholder',
    stripAnsi: Boolean(overrides.stripAnsi),
    blockOnMatch: Boolean(overrides.blockOnMatch),
    observeOnly: Boolean(overrides.observeOnly),
  };
}

// Two sets of rules for actions that both apply: deny wins over ask, and the patterns are put together.
function combineActions(first = {}, second = {}) {
  const both = clonePlain(first);
  for (const [name, rule] of Object.entries(second)) {
    const old = both[name];
    both[name] = old ? {
      decision: old.decision === 'deny' ? 'deny' : rule.decision,
      commands: unionStrings(old.commands, rule.commands),
      tools: unionStrings(old.tools, rule.tools),
    } : clonePlain(rule);
  }
  return both;
}

// A saved root policy and a live root policy both apply. Neither can weaken the other.
export function combineRootPolicies(parent, child) {
  const stricter = (a, b, rank) => (rank[a] >= rank[b] ? a : b);
  const stricterToolCall = (a, b) => {
    if ((a === 'block_secrets' && b === 'redact') || (a === 'redact' && b === 'block_secrets')) {
      return 'block';
    }
    return stricter(a, b, TOOL_CALL_RANK);
  };
  const parentAllowSet = new Set(parent.piiRedaction.allowlist);
  const mergedAllowlist = child.piiRedaction.allowlist.filter((e) => parentAllowSet.has(e));
  const vaultAllowTools = {};
  for (const [tool, pKeys] of Object.entries(parent.piiRedaction.vaultAllowTools)) {
    if (!Object.prototype.hasOwnProperty.call(child.piiRedaction.vaultAllowTools, tool)) continue;
    const cSet = new Set(child.piiRedaction.vaultAllowTools[tool]);
    const inter = pKeys.filter((k) => cSet.has(k));
    if (inter.length > 0) vaultAllowTools[tool] = inter;
  }

  return {
    guardsSpec: [parent.guardsSpec, child.guardsSpec].includes('1.1') ? '1.1' : '1.0',
    actions: combineActions(parent.actions, child.actions),
    issuer: parent.issuer,
    standard: parent.standard,
    license: parent.license,
    mode: parent.mode === 'enforce' || child.mode === 'enforce' ? 'enforce' : 'dry-run',
    preset: child.preset === 'custom' ? 'custom' : parent.preset,
    allowSubdirRelax: false,
    boundaries: {
      input: stricter(parent.boundaries.input, child.boundaries.input, TEXT_RANK),
      toolCall: stricterToolCall(parent.boundaries.toolCall, child.boundaries.toolCall),
      toolOutput: stricter(parent.boundaries.toolOutput, child.boundaries.toolOutput, TEXT_RANK),
      streamOutput: stricter(parent.boundaries.streamOutput, child.boundaries.streamOutput, TEXT_RANK),
      memoryWrite: stricter(parent.boundaries.memoryWrite, child.boundaries.memoryWrite, MEMORY_WRITE_RANK),
    },
    piiRedaction: {
      enabled: parent.piiRedaction.enabled || child.piiRedaction.enabled,
      presets: unionStrings(parent.piiRedaction.presets, child.piiRedaction.presets),
      ...(parent.piiRedaction.categories || child.piiRedaction.categories
        ? { categories: unionStrings(expandCategories(parent.piiRedaction), expandCategories(child.piiRedaction)) }
        : {}),
      style: parent.piiRedaction.style,
      codeDiffImmunity: parent.piiRedaction.codeDiffImmunity && child.piiRedaction.codeDiffImmunity,
      holdbackChars: Math.max(parent.piiRedaction.holdbackChars, child.piiRedaction.holdbackChars),
      maxTokenChars: Math.max(parent.piiRedaction.maxTokenChars, child.piiRedaction.maxTokenChars),
      maxBlockChars: Math.max(parent.piiRedaction.maxBlockChars, child.piiRedaction.maxBlockChars),
      vaultEnabled: parent.piiRedaction.vaultEnabled && child.piiRedaction.vaultEnabled,
      vaultAllowTools,
      denyPaths: uniqueDenyPaths(parent.piiRedaction.denyPaths, child.piiRedaction.denyPaths),
      allowlist: mergedAllowlist,
      denylist: unionStrings(parent.piiRedaction.denylist, child.piiRedaction.denylist),
    },
    premiseGuard: {
      enabled: parent.premiseGuard.enabled || child.premiseGuard.enabled,
      cueGate: parent.premiseGuard.cueGate && child.premiseGuard.cueGate,
      minConfidence: Math.min(parent.premiseGuard.minConfidence, child.premiseGuard.minConfidence),
      revisions: parent.premiseGuard.revisions === 'deny' || child.premiseGuard.revisions === 'deny' ? 'deny' : 'allow',
      failOpen: parent.premiseGuard.failOpen && child.premiseGuard.failOpen,
    },
  };
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8');

/**
 * Unescape a git diff header path (such as `+++ "caf\303\251/data.txt"`), decoding
 * C-style octal UTF-8 byte escapes and control escapes before optional `b/` prefix stripping.
 */
export function unescapeGitDiffPath(rawHeader, opts = {}) {
  let s = String(rawHeader || '').trim();
  if (!s) return '';
  if (s.startsWith('"')) {
    const out = [];
    for (let i = 1; i < s.length; i += 1) {
      const ch = s[i];
      if (ch === '"') break;
      if (ch === '\\' && i + 1 < s.length) {
        const next = s[i + 1];
        if (next >= '0' && next <= '7') {
          let oct = next;
          i += 1;
          if (i + 1 < s.length && s[i + 1] >= '0' && s[i + 1] <= '7') { oct += s[i + 1]; i += 1; }
          if (i + 1 < s.length && s[i + 1] >= '0' && s[i + 1] <= '7') { oct += s[i + 1]; i += 1; }
          out.push(parseInt(oct, 8) & 0xff);
        } else {
          i += 1;
          if (next === '\\') out.push(0x5c);
          else if (next === '"') out.push(0x22);
          else if (next === 't') out.push(0x09);
          else if (next === 'n') out.push(0x0a);
          else if (next === 'r') out.push(0x0d);
          else if (next === 'a') out.push(0x07);
          else if (next === 'b') out.push(0x08);
          else if (next === 'f') out.push(0x0c);
          else if (next === 'v') out.push(0x0b);
          else {
            const bytes = UTF8_ENCODER.encode(next);
            for (let b = 0; b < bytes.length; b += 1) out.push(bytes[b]);
          }
        }
      } else {
        const bytes = UTF8_ENCODER.encode(ch);
        for (let b = 0; b < bytes.length; b += 1) out.push(bytes[b]);
      }
    }
    s = UTF8_DECODER.decode(new Uint8Array(out));
  } else {
    const tabIdx = s.indexOf('\t');
    if (tabIdx !== -1) s = s.slice(0, tabIdx);
  }
  if (opts && opts.stripBPrefix && s.startsWith('b/')) {
    s = s.slice(2);
  }
  return s;
}

// A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
// the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
// again changes nothing.
function normalizeDenyPattern(pattern) {
  let path = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '/');
  const folder = path.length > 1 && path.endsWith('/');
  if (path && !(folder ? path.slice(0, -1) : path).includes('/')) path = `**/${path}`;
  if (folder) path += '**';
  else if (path.startsWith('/')) return path;
  path = path.replace(/^\/+/, '');
  return path === '**' || path.includes('/') ? path : `/${path}`;
}

// Kept for callers that need a RegExp. Policy checks use compilePathGlob.
export function globToRegex(pattern) {
  checkPattern(pattern);
  const norm = normalizeDenyPattern(pattern).replace(/^\//, '');
  let out = '^';
  for (let i = 0; i < norm.length; ) {
    if (norm.slice(i, i + 3) === '**/') {
      out += '(?:[\\s\\S]*/)?';
      i += 3;
    } else if (norm.slice(i, i + 2) === '**') {
      out += '[\\s\\S]*';
      i += 2;
    } else if (norm[i] === '*') {
      out += '[^/]*';
      i += 1;
    } else if (norm[i] === '?') {
      out += '[^/]';
      i += 1;
    } else {
      out += /[a-zA-Z]/.test(norm[i]) ? `[${norm[i].toUpperCase()}${norm[i].toLowerCase()}]` : norm[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  out += '$';
  return new RegExp(out, 'u');
}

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
  checkPattern(pattern);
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

/** Match every pattern as a policy entry, even after an earlier match. */
export function matchDenyPath(filePath, patterns) {
  let bytePath = false;
  if (filePath instanceof Uint8Array) {
    try {
      filePath = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(filePath);
    } catch {
      // Keep invalid bytes distinct from a literal replacement character.
      bytePath = true;
      filePath = Array.from(filePath, (b) => String.fromCharCode(b)).join('');
    }
  }
  const norm = normalizePosixPath(filePath);
  let matched = false;
  for (const pattern of patterns || []) {
    if (matched || !norm) checkPattern(pattern);
    else {
      const pat = bytePath ? Array.from(new TextEncoder().encode(pattern), (b) => String.fromCharCode(b)).join('') : pattern;
      matched = compilePathGlob(pat, { deny: true }).test(norm);
    }
  }
  return matched;
}

// ---------------------------------------------------------------------------
// Zero-dependency Tier-0 deterministic PII/secret & streaming redaction engine
// ---------------------------------------------------------------------------

const DOC_STRIPE_SAMPLE = ['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
const DOC_AWS_SAMPLE = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const SYNTHETIC_PLACEHOLDER_RE = new RegExp(
  `^(?:your[_-]?api[_-]?key|your[_-]?secret(?:[_-]?key)?|your[_-]?token|replace[_-]?me|sk-test-example-0000|${DOC_STRIPE_SAMPLE}|${DOC_AWS_SAMPLE}|process\\.env\\.[\\w.]{1,64})$`,
  'i',
);
const ENV_REF_OR_KEYWORD_RE =
  /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|(?:await|return|typeof|new)(?=[\s(]))/i;
const GENERIC_MEMBER_OR_CALL_RE =
  /^(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()/;
const CODE_EXPR_VALUE_RE =
  /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|(?:await|return|typeof|new)(?=[\s(])|(?:null|undefined|true|false)(?=$|[\s,;)?:\]}])|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()/i;

const VALID_EIN_PREFIXES = new Set([
  '01', '02', '03', '04', '05', '06', '10', '11', '12', '13', '14', '15', '16',
  '20', '21', '22', '23', '24', '25', '26', '27', '30', '32', '33', '34', '35',
  '36', '37', '38', '39', '40', '41', '42', '43', '44', '45', '46', '47', '48',
  '50', '51', '52', '53', '54', '55', '56', '57', '58', '59', '60', '61', '62',
  '63', '64', '65', '66', '67', '68', '71', '72', '73', '74', '75', '76', '77',
  '80', '81', '82', '83', '84', '85', '86', '87', '88', '90', '91', '92', '93',
  '94', '95', '98', '99',
]);

const IBAN_COUNTRY_LENGTHS = {
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29, BG: 22,
  CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, TL: 23, SV: 28, EE: 20, FO: 18,
  FI: 18, FR: 27, GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28, IS: 26,
  IQ: 23, IE: 22, IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28,
  LI: 21, LT: 20, LU: 20, MK: 19, MT: 31, MR: 27, MU: 30, MC: 27, MD: 24, ME: 22,
  NL: 18, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25, QA: 29, RO: 24, LC: 32, SM: 27,
  ST: 25, SA: 24, RS: 22, SC: 31, SK: 24, SI: 19, ES: 24, SD: 18, SE: 24, CH: 21,
  TN: 24, TR: 26, UA: 29, AE: 23, GB: 22, VA: 22, VG: 24,
};

function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidAba(digits) {
  if (!/^\d{9}$/.test(digits)) return false;
  const p = Number(digits.slice(0, 2));
  if (!((p >= 1 && p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p === 80)) return false;
  const weights = [3, 7, 1];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) sum += (digits.charCodeAt(i) - 48) * weights[i % 3];
  return sum % 10 === 0;
}

function isValidNpi(digits) {
  return /^[12]\d{9}$/.test(digits) && isValidLuhn(`80840${digits}`);
}

function isValidIban(raw) {
  const clean = raw.replace(/\s+/g, '').toUpperCase();
  if (clean.length < 15 || clean.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(clean)) return false;
  const expected = IBAN_COUNTRY_LENGTHS[clean.slice(0, 2)];
  if (expected !== undefined && clean.length !== expected) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    rem = code >= 48 && code <= 57 ? (rem * 10 + (code - 48)) % 97 : (rem * 100 + (code - 55)) % 97;
  }
  return rem === 1;
}

function extractValidIbanEnd(text, start) {
  if (start + 15 > text.length) return null;
  const cc = text.slice(start, start + 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[cc];
  if (!expectedLen || !/^\d{2}$/.test(text.slice(start + 2, start + 4))) return null;
  let alnum = '';
  let prevSpace = false;
  for (let i = start; i < text.length && i - start < 48; i += 1) {
    const ch = text[i];
    if ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
      alnum += ch;
      prevSpace = false;
      if (alnum.length === expectedLen) {
        const endPos = i + 1;
        if (endPos < text.length && /[A-Za-z0-9]/.test(text[endPos])) return null;
        return isValidIban(alnum) ? endPos : null;
      }
    } else if (ch === ' ' && !prevSpace && alnum.length >= 4) {
      prevSpace = true;
    } else {
      break;
    }
  }
  return null;
}

function isValidEnvSecretValue(val) {
  return !SYNTHETIC_PLACEHOLDER_RE.test(val) && !CODE_EXPR_VALUE_RE.test(val) && val !== DOC_STRIPE_SAMPLE && val !== DOC_AWS_SAMPLE;
}

const PASSWORD_REJECT_VALUES = new Set([
  'your_password', 'your-password', 'yourpassword', 'your_passwd', 'your-passwd',
  'your_passphrase', 'your-passphrase', 'example_password', 'dummy_password',
  'sample_password', 'change_me_placeholder', 'replace_me', 'replace-me',
  'current-password', 'new-password', 'one-time-code', 'redacted', 'password',
  'passphrase', 'passwd', 'secret', 'string', 'str', 'int', 'integer', 'float',
  'number', 'bool', 'boolean', 'bytes', 'byte', 'char', 'varchar', 'text',
  'json', 'jsonb', 'uuid', 'object', 'any', 'unknown', 'never', 'void', 'nil',
  'none', 'null', 'undefined', 'true', 'false', 'optional', 'required',
  'hidden', 'masked', 'encrypted', 'hashed',
]);

const PASSWORD_KEY_SUFFIXES = [
  '_password', '-password', '.password',
  '_passwd', '-passwd', '.passwd',
  '_passphrase', '-passphrase', '.passphrase',
];

const PASSWORD_CAMEL_KEY_RE = /^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$/;
const PWD_SEP_KEY_RE = /^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd$/;
const PWD_CAMEL_KEY_RE = /^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd$/;
const MYSQL_CLI_CONTEXT_RE = /(?:^|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^A-Za-z0-9_])/i;

function sliceLeftCodePoints(str, endIdx, maxPoints) {
  let idx = endIdx;
  let rem = maxPoints;
  while (idx > 0 && rem > 0) {
    idx -= 1;
    const code = str.charCodeAt(idx);
    if (code >= 0xdc00 && code <= 0xdfff && idx > 0) {
      const prev = str.charCodeAt(idx - 1);
      if (prev >= 0xd800 && prev <= 0xdbff) idx -= 1;
    }
    rem -= 1;
  }
  return str.slice(idx, endIdx);
}

function isValidPasswordKey(rawKey) {
  if (!rawKey || rawKey === 'PWD' || rawKey === 'OLDPWD') {
    return { ok: false, isPwd: false };
  }
  const lower = rawKey.toLowerCase();
  if (
    lower === 'password'
    || lower === 'passwd'
    || lower === 'passphrase'
    || PASSWORD_KEY_SUFFIXES.some((suf) => lower.endsWith(suf))
    || PASSWORD_CAMEL_KEY_RE.test(rawKey)
  ) {
    return { ok: true, isPwd: false };
  }
  if (
    rawKey === 'pwd'
    || rawKey === 'Pwd'
    || PWD_SEP_KEY_RE.test(lower)
    || PWD_CAMEL_KEY_RE.test(rawKey)
  ) {
    return { ok: true, isPwd: true };
  }
  return { ok: false, isPwd: false };
}

function isValidPasswordValue(val, isQuoted, isPwd, isScreamingEnvKey = false) {
  const cpLen = codePointLen(val);
  if (cpLen < 8 || cpLen > 256) return false;
  if (!isQuoted && (val.startsWith('=') || val.startsWith('>') || val.startsWith(':'))) return false;
  if (val === DOC_STRIPE_SAMPLE || val === DOC_AWS_SAMPLE || SYNTHETIC_PLACEHOLDER_RE.test(val)) return false;
  const lower = val.toLowerCase();
  if (PASSWORD_REJECT_VALUES.has(lower)) return false;
  if (
    lower.startsWith('op://')
    || lower.startsWith('vault:')
    || lower.startsWith('arn:aws:')
    || lower.startsWith('/run/secrets/')
    || lower.startsWith('$(')
    || lower.startsWith('${{')
    || lower.startsWith('{{')
  ) {
    return false;
  }
  if (
    (val.startsWith('<') && val.endsWith('>'))
    || (val.startsWith('{') && val.endsWith('}'))
    || (val.startsWith('[') && val.endsWith(']'))
    || val.startsWith('$')
    || /^%[A-Za-z0-9_]+%$/.test(val)
  ) {
    return false;
  }
  if (/^(?:\*+|[xX]+|\.+|\u2022+|_+|-+)$/.test(val)) return false;
  if (
    ENV_REF_OR_KEYWORD_RE.test(val)
    || /^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+/.test(val)
  ) {
    return false;
  }
  if (!isQuoted && /^(?:null|undefined|true|false)(?=$|[\s,;)?:\]}])/i.test(val)) {
    return false;
  }
  if (!isScreamingEnvKey) {
    if (GENERIC_MEMBER_OR_CALL_RE.test(val)) return false;
    if (!isQuoted) {
      if (CODE_EXPR_VALUE_RE.test(val)) return false;
      if (val.includes('(') || val.includes(')')) return false;
      if (/^[a-z]+(?:[A-Z][a-z0-9]*)+$/.test(val)) return false;
    }
  }
  if (isPwd) {
    if (
      val.startsWith('/')
      || val.startsWith('./')
      || val.startsWith('../')
      || val.startsWith('~/')
      || /^[A-Za-z]:[\\/]/.test(val)
    ) {
      return false;
    }
  }
  return true;
}

function isValidSsnValue(val, full, start) {
  let a;
  let g;
  let s;
  if (val.includes('-') || val.includes(' ')) {
    const parts = val.split(/[-\s]/);
    if (parts.length !== 3) return false;
    [a, g, s] = parts.map(Number);
  } else if (/^\d{9}$/.test(val)) {
    const left = full.slice(Math.max(0, start - 32), start);
    if (!/\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)\b[ \t:=#-]{0,12}$/i.test(left)) return false;
    a = Number(val.slice(0, 3));
    g = Number(val.slice(3, 5));
    s = Number(val.slice(5, 9));
  } else {
    return false;
  }
  return a !== 0 && a !== 666 && a < 900 && g !== 0 && s !== 0;
}

const IMMUNE_PATTERNS = [
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi,
  /\bsha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}\b/g,
  /\b(?:index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: \d{6})?|commit [0-9a-f]{40})\b/gi,
  /@@ -\d{1,7}(?:,\d{1,7})? \+\d{1,7}(?:,\d{1,7})? @@/g,
  /(?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?:\+[A-Za-z0-9.-]{1,32})?(?![.\d])/g,
  /(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})(?![0-9A-Za-z_=@.-])/g,
  /\b(?:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|198\.51\.100\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|203\.0\.113\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g,
  new RegExp(`\\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|${DOC_STRIPE_SAMPLE}|${DOC_AWS_SAMPLE})\\b`, 'g'),
];

// An address without a user, with a driver in front or with a host as short as db is mostly written with a value that is filled in later, or with
// the default of a database on the same machine: redis://:${REDIS_PASSWORD}@redis.
const FILLED_IN_LATER_RE = /[{}]|^(?:\$[A-Za-z_(]|<|%)|change.?me|^(?:(?:your|my|the|some|new|default|example|sample|test|dummy|database|db|redis|postgres|postgresql|mysql|mariadb|mongo|rabbitmq|user|username|root|admin|app|password|passwd|passphrase|pass|pwd|secret|token|key|auth|credentials?|placeholder|redacted|hidden|masked|value|string|goes|insert|enter|replace|here|me|with)[_-]?)+$|^[*.x]+$/i;
function isDatabaseSecret(value) {
  const parts = /^[a-z]+(\+\w+)?:\/\/([^:]*):([^@]*)@([^]*)$/i.exec(value);
  if (!parts || (parts[2] !== '' && parts[4].length > 2 && (!parts[1] || /^\+srv$/i.test(parts[1])))) return true;
  return parts[2] !== parts[3] && !FILLED_IN_LATER_RE.test(parts[3]);
}

// A text may speak of the first line of a private key. The key itself starts only where more of it follows: key text, after a line break also a
// short line of it, a header such as Proc-Type:, or the last line of the key soon after. A line break may be written as \n, and a file shown with
// line numbers, quotes or + in front of each line counts too.
const PEM_BREAK = '(?:[\\r\\n]|\\\\[nr]|%0[AaDd]|<br ?/?>)';
const PEM_GAP = '(?:\\\\[nrt]|%0[AaDd]|<br ?/?>|\\d{1,6}[ \\t:|\\u2192]|[\\s"\'`+>|#*,\\\\/-]){0,80}';
const NO_PATH = '(?!(?!M[A-Z]|b3Bl)(?:[A-Za-z0-9+]{0,20}/){4})'; // a path has many /, and a key starts with M or b3Bl
const PEM_FOLLOWS = `(?:${PEM_GAP}${NO_PATH}(?:[A-Za-z0-9+/]{40}|(?=[A-Za-z/]{0,23}[0-9+])[A-Za-z0-9+/]{24})`
  + `|[ \\t]*${PEM_BREAK}(?:${PEM_GAP}(?:(?:[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+|Comment|Subject|Version):|${NO_PATH}(?:[A-Za-z0-9+/]{16,}|(?=[A-Za-z]*[0-9+/])[A-Za-z0-9+/]{8,})={0,2}(?=[\\s\\\\"'\`,%<-]|$))`
  + `|[^]{0,512}?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----))`;

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/g;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/;
const PEM_FOLLOWS_RE = new RegExp(PEM_FOLLOWS, 'y');
const PEM_BREAK_RE = new RegExp(PEM_BREAK);
// Between the first line and the key text there can be more: tags, colours, code, or what a log puts in front of each line. So this many characters
// are searched for key text. Where a sentence goes on behind the first line, fewer do, and a stream is not held up for long.
const PEM_REACH = 1536;
const PEM_REACH_IN_SENTENCE = 400;
const PEM_SENTENCE_RE = /["'`)\]]{0,3}[.,]?[ \t]{1,4}[A-Za-z]{1,20}(?![A-Za-z0-9+/])/y;
// Key text has small letters, capitals and digits. The body of a public key starts with AAAA.
const keyText = (length) => `(?<![A-Za-z0-9+/])(?!AAAA(?:[BC]3Nz|E2Vj))${NO_PATH}(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])(?=[A-Za-z/]*[0-9+])[A-Za-z0-9+/]{${length}}`;
const KEY_BEFORE_LAST_LINE_RE = new RegExp(`${keyText(24)}|[A-Za-z0-9+/]{40}`);
const KEY_LINE_RE = new RegExp(keyText(60));
const KEY_PART_RE = new RegExp(`${keyText(32)}[A-Za-z0-9+/]*`, 'g');
const OTHER_LONG_TEXT_RE = /(?<![\w-])eyJ[\w.-]*|\bsha(?:256|384|512)-[A-Za-z0-9+/=]*/g;

/** Whether a key goes on behind its first line. null: too little text has come to tell. */
function keyFollows(text, after) {
  PEM_FOLLOWS_RE.lastIndex = after;
  if (PEM_FOLLOWS_RE.test(text)) return true;
  PEM_SENTENCE_RE.lastIndex = after;
  const isSentence = PEM_SENTENCE_RE.test(text);
  const reach = isSentence ? PEM_REACH_IN_SENTENCE : PEM_REACH;
  let near = text.slice(after, after + reach);
  const other = near.search(/-----BEGIN /); // a certificate, or the next key
  if (other >= 0) near = near.slice(0, other);
  const last = near.search(PEM_END_RE);
  const body = (last >= 0 ? near.slice(0, last) : near).replace(OTHER_LONG_TEXT_RE, ' ');
  if (last >= 0 && KEY_BEFORE_LAST_LINE_RE.test(body)) return true;
  if (KEY_LINE_RE.test(body)) return true;
  if (!isSentence) {
    if ((body.match(KEY_PART_RE) || []).length >= 3) return true;
    // A key that was broken into short lines.
    const lines = body.split(PEM_BREAK_RE).slice(1, -1).map((line) => line.replace(/^[\s"'`+>|#*,\\/-]+|[\s"'`+,\\]+$/g, '')).filter(Boolean).slice(0, 4);
    if (lines.length === 4 && lines.every((line) => /^[A-Za-z0-9+/]{8,}$/.test(line)) && /\d/.test(lines.join('')) && /[a-z][A-Z]/.test(lines.join(''))) return true;
  }
  return last < 0 && other < 0 && text.length - after < reach ? null : false;
}

// The whole key, from its first line to its last or to the end of the text.
function pemSpan(match, text) {
  const after = match.index + match[0].length;
  if (!keyFollows(text, after)) return null;
  const last = PEM_END_RE.exec(text.slice(after));
  const end = last ? after + last.index + last[0].length : text.length;
  return { start: match.index, end, value: text.slice(match.index, end), next: end };
}

const STREAM_RULES = [
  { category: 'PEM_PRIVATE_KEY', isSecret: true, stage: 'pre', re: new RegExp(PEM_BEGIN_RE), extractSpan: pemSpan },
  { category: 'ANTHROPIC_KEY', isSecret: true, stage: 'pre', re: /\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b/g },
  { category: 'OPENAI_KEY', isSecret: true, stage: 'pre', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b/g, validate: (m) => !SYNTHETIC_PLACEHOLDER_RE.test(m) },
  { category: 'GITHUB_PAT', isSecret: true, stage: 'pre', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b/g },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, validate: (m) => m !== DOC_AWS_SAMPLE },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /["']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([A-Za-z0-9+/=_-]{24,})["']?/gi, valueGroup: 1, validate: isValidEnvSecretValue },
  { category: 'GCP_API_KEY', isSecret: true, stage: 'pre', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: 'STRIPE_KEY', isSecret: true, stage: 'pre', re: /\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b/g, validate: (m) => m !== DOC_STRIPE_SAMPLE },
  { category: 'SLACK_TOKEN', isSecret: true, stage: 'pre', re: /\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,40}\b/g },
  { category: 'NPM_TOKEN', isSecret: true, stage: 'pre', re: /\bnpm_[A-Za-z0-9]{30,60}\b/g },
  { category: 'SENDGRID_KEY', isSecret: true, stage: 'pre', re: /\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b/g },
  { category: 'HUGGINGFACE_TOKEN', isSecret: true, stage: 'pre', re: /\bhf_[A-Za-z0-9]{24,64}\b/g },
  { category: 'DOCKER_PAT', isSecret: true, stage: 'pre', re: /\bdckr_pat_[A-Za-z0-9_-]{24,64}\b/g },
  { category: 'DIGITALOCEAN_TOKEN', isSecret: true, stage: 'pre', re: /\bdop_v1_[0-9a-f]{64}\b/g },
  { category: 'TWILIO_KEY', isSecret: true, stage: 'pre', re: /\bSK[0-9a-f]{32}\b/g, validate: (_m, full, start) => /\btwilio\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) },
  { category: 'DATABASE_URI', isSecret: true, stage: 'pre', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|https?)(?:\+[a-z0-9_]{1,20})?:\/\/[^\s:'"/@]{0,64}:[^\s'"/@]{8,128}@[^\s"'`<>]{1,200}/gi, validate: isDatabaseSecret },
  { category: 'JWT_BEARER', isSecret: true, stage: 'pre', re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,}/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:sk-or-v1-[A-Za-z0-9]{32,128}|glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9_~+/=-])/g, valueGroup: 1, validate: isValidEnvSecretValue },
  {
    category: 'ENV_SECRET_ASSIGNMENT', isSecret: true, stage: 'pre',
    re: /["']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([^\s'"`,;]{12,})["']?/g,
    valueGroup: 1,
    validate: isValidEnvSecretValue,
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`,;]{8,256})(?![^ \t\r\n\x0b\x0c,;'"`]))/gi,
    extractSpan: (match) => {
      const rawKey = match && match[1] ? match[1] : '';
      const keyCheck = isValidPasswordKey(rawKey);
      if (!keyCheck.ok) return null;
      const isQuoted = match[2] !== undefined || match[3] !== undefined;
      const val = match[2] ?? match[3] ?? match[4];
      if (!val) return null;
      const fullMatch = match[0];
      const keyOffset = fullMatch[0] === '"' || fullMatch[0] === "'" ? 1 : 0;
      const afterKey = keyOffset + rawKey.length;
      const valRel = fullMatch.length - (isQuoted ? 1 : 0) - val.length;
      const between = fullMatch.slice(afterKey, isQuoted ? valRel - 1 : valRel);
      if (
        between.includes('==')
        || between.includes('!=')
        || between.includes('<=')
        || between.includes('>=')
        || between.includes('=>')
        || between.includes('::')
      ) {
        return null;
      }
      const isScreamingEnvKey = /^[A-Z][A-Z0-9_]*$/.test(rawKey);
      if (!isValidPasswordValue(val, isQuoted, keyCheck.isPwd, isScreamingEnvKey)) return null;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,255})(?![^ \t\r\n\x0b\x0c;|&<>'"`]))/gi,
    extractSpan: (match) => {
      const isQuoted = match[1] !== undefined || match[2] !== undefined;
      const val = match[1] ?? match[2] ?? match[3];
      if (!val || !isValidPasswordValue(val, isQuoted, false, false)) return null;
      const valRel = match[0].length - (isQuoted ? 1 : 0) - val.length;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<=[ \t])-p(?:"([^"\r\n]{8,128})"|'([^'\r\n]{8,128})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,127})(?![^ \t\r\n\x0b\x0c;|&<>'"`]))/g,
    extractSpan: (match, full) => {
      const left64 = sliceLeftCodePoints(full, match.index, 64);
      if (!MYSQL_CLI_CONTEXT_RE.test(left64)) return null;
      const isQuoted = match[1] !== undefined || match[2] !== undefined;
      const val = match[1] ?? match[2] ?? match[3];
      if (!val || !isValidPasswordValue(val, isQuoted, false, false)) return null;
      const valRel = match[0].length - (isQuoted ? 1 : 0) - val.length;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n\x0b\x0c'"`<>]{8,256})/gi,
    valueGroup: 1,
    validate: (val) => {
      const cpLen = codePointLen(val);
      if (cpLen < 8 || cpLen > 128) return false;
      return isValidPasswordValue(val, false, false);
    },
  },
  {
    category: 'CREDIT_CARD', isSecret: false, stage: 'post',
    re: /(?<![.\dA-Za-z_-])(?:\d[ -]?){13,18}\d(?![.\dA-Za-z_-])/g,
    validate: (m) => {
      const digits = m.replace(/\D/g, '');
      return !/^1[6-9]\d{11}$/.test(digits) && isValidLuhn(digits);
    },
  },
  { category: 'IBAN', isSecret: false, stage: 'post', re: /\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,38}/g },
  { category: 'ROUTING_NUMBER', isSecret: false, stage: 'post', re: /(?<!\d)(\d{9})(?!\d)/g, validate: (m, full, start) => /\b(?:routing|aba|rtn|wire|ach|bank)\b/i.test(full.slice(Math.max(0, start - 36), start)) && isValidAba(m) },
  { category: 'TIN_EIN', isSecret: false, stage: 'post', re: /\b(\d{2}-\d{7})\b/g, validate: (m, full, start) => VALID_EIN_PREFIXES.has(m.slice(0, 2)) && /\b(?:ein|tin|tax\s*id|employer\s*id|fein)\b/i.test(full.slice(Math.max(0, start - 48), start)) },
  { category: 'NPI', isSecret: false, stage: 'post', re: /(?<!\d)([12]\d{9})(?!\d)/g, validate: (m, full, start) => /\b(?:npi|provider\s*(?:id|number|#))\b/i.test(full.slice(Math.max(0, start - 32), start)) && isValidNpi(m) },
  { category: 'MRN', isSecret: false, stage: 'post', re: /\b(?:mrn|medical[ \t]+record(?:[ \t]+number|[ \t]+id)?|patient[ \t]+id)[ \t]{0,4}[:#-]?[ \t]{0,8}([A-Z]{0,3}\d{5,12})\b/gi, valueGroup: 1 },
  { category: 'SSN', isSecret: false, stage: 'post', re: /(?<![\dA-Za-z-])(?:\d{3}[-\s]\d{2}[-\s]\d{4}|\d{9})(?![\dA-Za-z-])/g, validate: isValidSsnValue },
  {
    category: 'EMAIL', isSecret: false, stage: 'post',
    re: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16}\b/g,
    validate: (m, full, start) => {
      if (/@(?:example\.(?:com|org|net)|localhost|test\.local)$/i.test(m)) return false;
      if (/^git@/i.test(m) && (full[start + m.length] === ':' || (full[start + m.length] === '/' && /ssh:\/\/$/i.test(full.slice(Math.max(0, start - 6), start))))) return false;
      if (/@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif|avif|heic|ico|bmp|tiff?)$/i.test(m)) return false;
      return true;
    },
  },
  { category: 'PHONE', isSecret: false, stage: 'post', re: /(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-. \t][2-9]\d{2}[-. \t]\d{4}(?!\d)/g, validate: (m, full, start) => !/^\d{3}[ \t]\d{3}[ \t]\d{4}$/.test(m) || /\b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b[^\n]{0,24}$|\b(?:text|number)\b[ \t:#.]{0,3}$/i.test(full.slice(Math.max(0, start - 40), start)) },
  { category: 'IP_ADDRESS', isSecret: false, stage: 'post', re: /(?<![.\dA-Za-z])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![.\dA-Za-z])/g },
  { category: 'MAC_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, validate: (m, full, start) => !/(?<!\d)(?:19|20)\d{2}-$/.test(full.slice(Math.max(0, start - 6), start)) },
  { category: 'DATE_OF_BIRTH', isSecret: false, stage: 'post', re: /\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}(\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b/gi, valueGroup: 1 },
  { category: 'PASSPORT', isSecret: false, stage: 'post', re: /\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'DRIVERS_LICENSE', isSecret: false, stage: 'post', re: /\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'STREET_ADDRESS', isSecret: false, stage: 'post', re: /\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?(?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b/g, validate: (m) => !/\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\b/.test(m) || !(/[ \t][a-z]/.test(m) || /^\d+[ \t]+[KMGTP]i?B\b/i.test(m) || /\b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b/.test(m)) },
  { category: 'SOCIAL_HANDLE', isSecret: false, stage: 'post', re: /\b(?:https?:\/\/(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com\/in)\/[A-Za-z0-9_.-]{2,40}|(?:(?<![A-Za-z0-9_.-]\/)|(?<=reddit\.com\/))u\/[A-Za-z0-9_-]{3,24})\b/g },
  { category: 'CRYPTO_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b/g, validate: (m, full, start) => (m.startsWith('0x') ? /\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) : true) },
];

export function scanDeterministic(text, opts = {}) {
  if (!text || opts.enabled === false) return [];
  const applyImmunity = opts.codeDiffImmunity !== false;
  const onlySecrets = Boolean(opts.onlySecrets);
  let categorySet = null;
  if (opts.categories instanceof Set) {
    categorySet = opts.categories.has('ENV_SECRET_ASSIGNMENT') && !opts.categories.has('PASSWORD')
      ? new Set([...opts.categories, 'PASSWORD'])
      : opts.categories;
  } else if (Array.isArray(opts.categories)) {
    categorySet = new Set(opts.categories);
    if (categorySet.has('ENV_SECRET_ASSIGNMENT')) categorySet.add('PASSWORD');
  }
  const allowSet = Array.isArray(opts.allowlist) && opts.allowlist.length > 0
    ? new Set(opts.allowlist)
    : null;
  const denylist = Array.isArray(opts.denylist)
    ? opts.denylist.filter((t) => typeof t === 'string' && t.length > 0)
    : [];

  const immune = [];
  if (applyImmunity && !onlySecrets) { // they only ever spare what is no secret
    for (let i = 0; i < IMMUNE_PATTERNS.length; i += 1) {
      const re = IMMUNE_PATTERNS[i];
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        if (m[0].length === 0) { re.lastIndex += 1; continue; }
        immune.push({ start: m.index, end: m.index + m[0].length });
      }
    }
    immune.sort((a, b) => a.start - b.start);
    for (let i = 1; i < immune.length; i += 1) immune[i].end = Math.max(immune[i].end, immune[i - 1].end); // ends grow, so one look is enough
  }
  const isImmune = (start, end) => {
    let low = 0;
    let high = immune.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (immune[mid].end > start) high = mid;
      else low = mid + 1;
    }
    return low < immune.length && immune[low].start < end;
  };

  const hits = [];
  for (let i = 0; i < STREAM_RULES.length; i += 1) {
    const rule = STREAM_RULES[i];
    if (onlySecrets && !rule.isSecret) continue;
    if (categorySet && !categorySet.has(rule.category)) continue;
    const re = rule.re;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex += 1; continue; }
      let start = m.index;
      let end = start + m[0].length;
      let value = m[0];
      if (rule.extractSpan) {
        const extracted = rule.extractSpan(m, text);
        if (!extracted) continue;
        start = extracted.start;
        end = extracted.end;
        value = extracted.value;
        if (extracted.next) re.lastIndex = extracted.next;
      } else if (rule.category === 'IBAN') {
        const ibanEnd = extractValidIbanEnd(text, start);
        if (ibanEnd === null) continue;
        end = ibanEnd;
        value = text.slice(start, end);
      } else if (rule.valueGroup && m[rule.valueGroup]) {
        const inner = m[rule.valueGroup];
        const rel = m[0].lastIndexOf(inner);
        if (rel >= 0) {
          start = m.index + rel;
          end = start + inner.length;
          value = inner;
        }
      }
      if (allowSet && (allowSet.has(value) || (rule.extractSpan !== pemSpan && allowSet.has(m[0])))) continue;
      if (rule.stage === 'post' && applyImmunity && isImmune(start, end)) continue;
      if (!rule.extractSpan && rule.validate && !rule.validate(value, text, start, m)) continue;
      hits.push({ category: rule.category, isSecret: rule.isSecret, start, end });
    }
  }

  if (denylist.length > 0 && (!categorySet || categorySet.has('CUSTOM_DENYLIST'))) {
    const lowerText = foldPath(text);
    for (let d = 0; d < denylist.length; d += 1) {
      const term = denylist[d];
      const lowerTerm = foldPath(term);
      const isPrefix = term.endsWith('-') || term.endsWith('_');
      let pos = 0;
      while (pos < lowerText.length) {
        const idx = lowerText.indexOf(lowerTerm, pos);
        if (idx === -1) break;
        let end = idx + term.length;
        if (isPrefix) {
          while (end < text.length && /[A-Za-z0-9_-]/.test(text[end])) end += 1;
        }
        const matchedVal = text.slice(idx, end);
        if (!allowSet || (!allowSet.has(matchedVal) && !allowSet.has(term))) {
          hits.push({ category: 'CUSTOM_DENYLIST', isSecret: true, start: idx, end, isPrefix });
        }
        pos = Math.max(idx + 1, end);
      }
    }
  }

  if (Array.isArray(opts.customDetectors) && opts.customDetectors.length > 0) {
    const customHits = scanCustomDetectors(text, opts.customDetectors);
    for (let c = 0; c < customHits.length; c += 1) {
      const ch = customHits[c];
      if (onlySecrets && !ch.isSecret) continue;
      if (allowSet && allowSet.has(ch.value)) continue;
      if (!ch.isSecret && applyImmunity && isImmune(ch.start, ch.end)) continue;
      hits.push({
        category: ch.category,
        isSecret: ch.isSecret,
        start: ch.start,
        end: ch.end,
        ...(ch.isLiteral ? { isLiteral: true } : {}),
      });
    }
  }

  // `Bearer` and NAME= see a sign-in token as well, often with a sign behind it. It is called a sign-in token, and the longer end counts.
  const tokens = new Map(hits.filter((h) => h.category === 'JWT_BEARER').map((h) => [h.start, h]));
  if (tokens.size > 0) {
    for (const h of hits) {
      const token = tokens.get(h.start);
      if (token && (h.category === 'API_KEY' || h.category === 'ENV_SECRET_ASSIGNMENT')) token.end = Math.max(token.end, h.end);
    }
  }

  return withoutOverlaps(hits);
}

// Of two that overlap the secret stays, then the longer one. Only hits that touch are compared, so a list of addresses stays quick.
function withoutOverlaps(hits) {
  hits.sort((a, b) => a.start - b.start);
  const kept = [];
  for (let i = 0; i < hits.length;) {
    let end = hits[i].end;
    let next = i + 1;
    for (; next < hits.length && hits[next].start < end; next += 1) end = Math.max(end, hits[next].end);
    const taken = [];
    for (const cand of hits.slice(i, next).sort((a, b) => Number(b.isSecret) - Number(a.isSecret) || b.end - b.start - (a.end - a.start) || a.start - b.start)) {
      if (!taken.some((k) => cand.start < k.end && cand.end > k.start)) taken.push(cand);
    }
    for (const one of taken.sort((a, b) => a.start - b.start)) kept.push(one);
    i = next;
  }
  return kept;
}

// In an object the name that makes a value a secret stands apart from it: { password: '...' }. So a text under such a name is also read as
// name="value", and what is found inside the value counts. A list passes on the name it stands under.
const SECRET_FIELD_RE = /pass(?:word|wd|phrase)|pwd|key|token|secret|twilio/i;

// An object holds labels, messages, rules and names there far more often than text does: { labels: { password: 'Mot de passe' } }, password: 'min:8,max:64',
// secretKey: 'db-password-v2'. All of these can be read: each part is a word, a short number, or a word with a short number behind it. Only what has
// another part counts as a secret, and a passphrase of several words is left alone.
const WORD_RE = /^(?:[a-z]+|[A-Z]+|[A-Z]?[a-z]+(?:[A-Z][a-z]{2,})+|[A-Z][a-z]+|1[Pp]assword)$/; // word, WORD, Word, twoWords
function isReadable(value) {
  const isJoined = /[:/\\._#()<>=|,;-]/.test(value);
  return value.split(/[^\p{L}\p{M}\d]+/u).every((part) => part === '' || WORD_RE.test(part) || /^[A-Za-z]?\d{1,4}$/.test(part) || /[^\x00-\x7f]/.test(part)
    || (isJoined && /^(?:(?:[a-z]{3,}|[A-Z]{3,}|[A-Z][a-z]{2,})(?:\d{1,3}|25519))$/.test(part)));
}
function saysNoSecret(value) {
  if (value.length < 8 || (value.length <= 256 && (!isValidPasswordValue(value, true, false, true) || isReadable(value)))) return true;
  return value.includes(' ') || /^(?:~|\.{1,2})?[\\/][a-z]+[\\/]|^~[\\/]|^[A-Za-z]:[\\/]/.test(value);
}

/** Like scanDeterministic, for a text that stands in an object under a name, or in a list under it. */
export function scanNamedText(name, text, opts = {}) {
  const hits = scanDeterministic(text, opts);
  if (!text || typeof name !== 'string' || opts.enabled === false) return hits;
  if (!SECRET_FIELD_RE.test(name) && !(Array.isArray(opts.customDetectors) && opts.customDetectors.length > 0)) return hits;
  const value = text.trim().replace(/^(["'`])([^]*)\1$/, '$2');
  if (saysNoSecret(value)) return hits;
  const lead = text.indexOf(value);
  const quote = value.includes('"') && !value.includes("'") ? "'" : '"';
  const before = `${name.slice(-64)}=${quote}`;
  const onOneLine = (quote === '"' ? value.replaceAll('"', "'") : value).replace(/[\r\n\t]/g, '\x01'); // a value goes on behind a line break
  const named = scanDeterministic(`${before}${onOneLine}${quote}`, { ...opts, onlySecrets: true })
    .filter((h) => h.start >= before.length && h.end <= before.length + value.length)
    .map((h) => ({ ...h, start: h.start - before.length + lead, end: h.end - before.length + lead }))
    .filter((h) => !(Array.isArray(opts.allowlist) && opts.allowlist.includes(text.slice(h.start, h.end))));
  return named.length === 0 ? hits : withoutOverlaps([...hits, ...named]);
}

/** The name of a field with the secrets in it taken out. `found` gets every hit. */
export function redactFieldName(name, opts, found, shouldRedact = true) {
  if (name.length < 12 && !opts.denylist?.length && !opts.customDetectors?.length) return name;
  const hits = scanDeterministic(name, { ...opts, onlySecrets: true });
  if (hits.length === 0) return name;
  found(hits);
  return shouldRedact ? redactHits(name, hits, opts) : name;
}

// Two names can become the same one, and one of the two values would be lost.
export function setField(object, name, value) {
  let free = name;
  for (let n = 2; Object.hasOwn(object, free); n += 1) free = `${name}_${n}`;
  Object.defineProperty(object, free, { value, writable: true, enumerable: true, configurable: true });
}

const ANSI_SGR_RE = /\x1b\[[0-9;]*m/g;

export function stripAnsiSgr(text) {
  return typeof text === 'string' && text.includes('\x1b[') ? text.replace(ANSI_SGR_RE, '') : String(text ?? '');
}

function fnv1aHex(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

export function formatTag(hit, value = '', opts = {}, counts = null) {
  const style = opts?.style || 'placeholder';
  if (style === 'category-tag') {
    return `[${hit.category}]`;
  }
  if (style === 'indexed-placeholder') {
    const nextIdx = counts ? ((counts[hit.category] || 0) + 1) : 1;
    if (counts) counts[hit.category] = nextIdx;
    return `[${hit.category}_${nextIdx}]`;
  }
  if (style === 'mask') {
    if (hit.isSecret) return `[${hit.category}_REDACTED]`;
    const prefix = String(value || '').slice(0, 3);
    return `${prefix}***`;
  }
  if (style === 'hash' && (!hit.isSecret || hit.category === 'CUSTOM_DENYLIST')) { // a short hash of a password can be guessed back
    return `[${hit.category}_${fnv1aHex(String(value || ''))}]`;
  }
  return hit.isSecret ? `[${hit.category}_REDACTED]` : `[${hit.category}]`;
}

/** Synchronously redact Tier-0 secrets and structured PII in a complete string. */
export function redactOnePass(text, opts = {}) {
  const normalized = opts.stripAnsi ? stripAnsiSgr(text) : text;
  return redactHits(normalized, scanDeterministic(normalized, opts), opts);
}

/** The text with these hits replaced, as redactOnePass does it with its own. */
export function redactHits(normalized, hits, opts = {}) {
  if (hits.length === 0) return normalized;
  const counts = Object.create(null);
  let out = '';
  let cur = 0;
  for (let i = 0; i < hits.length; i += 1) {
    const h = hits[i];
    out += normalized.slice(cur, h.start) + formatTag(h, normalized.slice(h.start, h.end), opts, counts);
    cur = h.end;
  }
  return out + normalized.slice(cur);
}

// A sign-in token cannot be recognised until its third part has 16 characters.
// Hold its possible prefix across cuts, up to the detector's own limits.
const PARTIAL_JWT = /(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\.[A-Za-z0-9_-]{0,15})?)?)?$/;

// Once a block starts, another header inside it is just part of the block. A first line counts as open, too, until enough text
// has come to see whether a key follows. Gives its place, and whether it is a key for sure.
function findOpenPem(text, from) {
  PEM_BEGIN_RE.lastIndex = from;
  let begin;
  while ((begin = PEM_BEGIN_RE.exec(text))) {
    const after = PEM_BEGIN_RE.lastIndex;
    const isKey = keyFollows(text, after);
    if (isKey === null) return [begin.index, false];
    if (!isKey) continue;
    const end = PEM_END_RE.exec(text.slice(PEM_BEGIN_RE.lastIndex));
    if (!end) return [begin.index, true];
    PEM_BEGIN_RE.lastIndex += end.index + end[0].length;
  }
  return [-1, false];
}

const UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE =
  /(?:(?<![A-Za-z0-9_.?&-])["']?(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}|(?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=))(?:"[^"\r\n]{0,256}|'[^'\r\n]{0,256})$/i;
const UNCLOSED_QUOTED_PASSWORD_P2B_RE =
  /(?<=[ \t])-p(?:"[^"\r\n]{0,128}|'[^'\r\n]{0,128})$/;
const DRAIN_CUSTOM_IDENT_RE = /^[A-Za-z0-9_-]+/;
const DRAIN_JWT_TOKEN_RE = /^[A-Za-z0-9_-]+/;
// Behind the first = a full stop ends the value: "Basic dXNlcjpw==. Then".
const DRAIN_BEARER_RE = /^[A-Za-z0-9._~+/-]*(?:=[A-Za-z0-9_~+/=-]*)?/;
const DRAIN_BEARER_END_RE = /^[A-Za-z0-9_~+/=-]+/;
const AFTER_BEARER_RE = /(?:Bearer|Basic)[ \t]{1,8}$/;
const DRAIN_AWS_RE = /^[A-Za-z0-9+/=_-]+/;
// A value behind such a name ends at a space, a quote, a comma or a semicolon, whatever it starts like.
const AFTER_SECRET_NAME_RE = /(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)["']?[ \t]{0,16}[:=][ \t]{0,16}["']?$/;
const DRAIN_URI_RE = /^[^\s"'`<>]+/;
const DRAIN_ENV_VAL_RE = /^[^\s'"`,;]+/;
const DRAIN_CLI_FLAG_VAL_RE = /^[^\s'"`;|&<>]+/;
const DRAIN_URL_QUERY_VAL_RE = /^[^&#\s'"`<>]+/;
const DRAIN_DOUBLE_QUOTED_VAL_RE = /^[^"\r\n]+/;
const DRAIN_SINGLE_QUOTED_VAL_RE = /^[^'\r\n]+/;
const DRAIN_GENERIC_TOKEN_RE = /^[^\s"'`<>()[\]{},;]+/;

function getOversizedTokenDrainRe(hit, winText) {
  if (hit.category === 'CUSTOM_DENYLIST') return DRAIN_CUSTOM_IDENT_RE;
  const left = winText.slice(Math.max(0, hit.start - 72), hit.start);
  if (hit.category === 'JWT_BEARER' || hit.category === 'API_KEY') {
    if (AFTER_BEARER_RE.test(left)) return winText.includes('=', hit.start) ? DRAIN_BEARER_END_RE : DRAIN_BEARER_RE;
    if (hit.category === 'JWT_BEARER') return AFTER_SECRET_NAME_RE.test(left) ? DRAIN_ENV_VAL_RE : DRAIN_JWT_TOKEN_RE;
  }
  if (hit.category === 'AWS_KEY') return AFTER_SECRET_NAME_RE.test(left) ? DRAIN_ENV_VAL_RE : DRAIN_AWS_RE;
  if (hit.category === 'ENV_SECRET_ASSIGNMENT') return DRAIN_ENV_VAL_RE;
  if (hit.category === 'DATABASE_URI') return DRAIN_URI_RE;
  if (hit.category === 'PASSWORD') {
    const prevCh = left.slice(-1);
    if (prevCh === '"') return DRAIN_DOUBLE_QUOTED_VAL_RE;
    if (prevCh === "'") return DRAIN_SINGLE_QUOTED_VAL_RE;
    if (/[?&](?:password|passwd|passphrase|pwd)=$/i.test(left)) {
      return DRAIN_URL_QUERY_VAL_RE;
    }
    if (
      /(?:--[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]+\.(?:password|passwd|passphrase|pwd)=|[ \t]-p)$/i.test(left)
    ) {
      return DRAIN_CLI_FLAG_VAL_RE;
    }
    return DRAIN_ENV_VAL_RE;
  }
  return DRAIN_GENERIC_TOKEN_RE;
}

// Scan offsets are UTF-16 indexes. Most windows have no surrogate pairs.
function reachesLimit(text, start, end, limit) {
  if (end - start < limit) return false;
  if (end - start >= 2 * limit) return true;
  const part = text.slice(start, end);
  return !/[\uD800-\uDBFF]/.test(part) || codePointLen(part) >= limit;
}

function holdbackCut(text, count) {
  if (text.length <= count) return 0;
  const cut = text.length - count;
  if (!/[\uDC00-\uDFFF]/.test(text.slice(cut))) return cut;
  return text.length - sliceLeftCodePoints(text, text.length, count).length;
}

export function createStreamProcessor(options = {}) {
  const longestDenylistLen = Array.isArray(options.denylist)
    ? options.denylist.reduce((mx, item) => (typeof item === 'string' && item.length > mx ? Math.max(mx, codePointLen(item)) : mx), 0)
    : 0;
  const longestCustomLen = Array.isArray(options.customDetectors)
    ? options.customDetectors.reduce((mx, item) => {
        const len = Number(item?.maxLen || item?.max_len || (typeof item?.literal === 'string' ? item.literal.length : 0) || 0);
        return len > mx ? len : mx;
      }, 0)
    : 0;
  const holdbackChars = Math.max(64, options.holdbackChars ?? 256, longestDenylistLen, Math.min(256, longestCustomLen));
  const leftContextChars = Math.max(64, options.leftContextChars ?? 96);
  const maxTokenChars = Math.max(holdbackChars, options.maxTokenChars ?? 2048);
  const maxBlockChars = Math.max(maxTokenChars, options.maxBlockChars ?? 4096);
  const catSet = options.categories instanceof Set
    ? options.categories
    : (Array.isArray(options.categories) ? new Set(options.categories) : null);
  const jwtActive = !catSet || catSet.has('JWT_BEARER');
  const pemActive = options.enabled !== false && (!catSet || catSet.has('PEM_PRIVATE_KEY'));
  const passwordActive = options.enabled !== false
    && (!catSet || catSet.has('PASSWORD') || catSet.has('ENV_SECRET_ASSIGNMENT'));
  const categoriesFound = new Set();
  const styleCounts = Object.create(null);
  let redactionCount = 0;
  let leftContext = '';
  let pending = '';
  let ansiCarry = '';
  let pemDrain = false;
  let pemTail = '';
  let drainingTokenRe = null;
  let drainingObserveOnly = false;
  let tokenRoom = 0; // so many characters more of a sign-in token that is held back cannot decide what it is

  const flushTo = (targetPendingLen, isFinal) => {
    if (targetPendingLen <= 0 && !isFinal) return '';
    const win = leftContext + pending;
    const base = leftContext.length;
    let targetEnd = isFinal ? win.length : base + targetPendingLen;
    const hits = scanDeterministic(win, options).filter((h) => h.end > base && h.start < targetEnd);
    if (!isFinal) {
      for (const h of hits) {
        if (h.start < targetEnd && h.end > targetEnd) {
          if (!reachesLimit(win, h.start, h.end, h.category === 'PEM_PRIVATE_KEY' ? maxBlockChars : maxTokenChars)) {
            targetEnd = Math.max(base, h.start);
          } else {
            targetEnd = Math.max(targetEnd, h.end);
          }
        }
      }
      if (targetEnd <= base) return '';
    }
    const ready = hits.filter((h) => h.start >= base && h.end <= targetEnd);
    if (options.blockOnMatch && ready.length > 0) {
      const cats = Array.from(new Set(ready.map((h) => h.category)));
      throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
        boundary: 'stream_output',
        reasonCode: 'GUARDS_STREAM_BLOCKED',
        categories: cats,
      });
    }
    let cur = base;
    let out = '';
    for (const h of ready) {
      if (h.start < cur) continue;
      categoriesFound.add(h.category);
      redactionCount += 1;
      if (options.observeOnly) {
        out += win.slice(cur, h.end);
      } else {
        out += win.slice(cur, h.start) + formatTag(h, win.slice(h.start, h.end), options, styleCounts);
      }
      cur = h.end;
    }
    out += win.slice(cur, targetEnd);
    const consumed = targetEnd - base;
    leftContext = (leftContext + pending.slice(0, consumed)).slice(-leftContextChars);
    pending = pending.slice(consumed);
    return typeof options.transformEmittedChunk === 'function' && out ? options.transformEmittedChunk(out) : out;
  };

  return {
    push(chunk) {
      if (!chunk) return '';
      let incoming = String(chunk);
      if (options.stripAnsi) {
        const combinedAnsi = ansiCarry + incoming;
        ansiCarry = '';
        const partialMatch = /\x1b(?:\[[0-9;]*)?$/.exec(combinedAnsi);
        if (partialMatch && combinedAnsi.length - partialMatch.index <= 16) {
          ansiCarry = combinedAnsi.slice(partialMatch.index);
          incoming = stripAnsiSgr(combinedAnsi.slice(0, partialMatch.index));
        } else {
          incoming = stripAnsiSgr(combinedAnsi);
        }
        if (!incoming) return '';
      }
      if (options.enabled === false) {
        return typeof options.transformEmittedChunk === 'function' ? options.transformEmittedChunk(incoming) : incoming;
      }

      let emitted = '';
      if (pemDrain) {
        const combined = pemTail + incoming;
        const m = PEM_END_RE.exec(combined);
        if (m) {
          leftContext = (leftContext + m[0]).slice(-leftContextChars);
          incoming = combined.slice(m.index + m[0].length);
          pemDrain = false;
          pemTail = '';
          if (!incoming) return '';
        } else {
          pemTail = combined.slice(-64);
          return '';
        }
      }
      if (drainingTokenRe) {
        const dm = drainingTokenRe.exec(incoming);
        if (dm) {
          const drainedText = drainingObserveOnly ? dm[0] : '';
          if (dm[0].length === incoming.length) {
            if (drainingTokenRe === DRAIN_BEARER_RE && incoming.includes('=')) drainingTokenRe = DRAIN_BEARER_END_RE;
            return drainedText;
          }
          emitted += drainedText;
          incoming = incoming.slice(dm[0].length);
        }
        drainingTokenRe = null;
        drainingObserveOnly = false;
      }
      pending += incoming;
      // A long token that arrives character by character would be read from its start each time.
      if (incoming.length < tokenRoom && /^[A-Za-z0-9_-]+$/.test(incoming)) {
        tokenRoom -= incoming.length;
        return emitted;
      }
      tokenRoom = 0;
      const win = leftContext + pending;
      const base = leftContext.length;
      const [openPem, isKey] = pemActive ? findOpenPem(win, base) : [-1, false];
      if (isKey && openPem >= base && reachesLimit(win, openPem, win.length, maxBlockChars + 1)) {
        if (options.blockOnMatch) {
          throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
            boundary: 'stream_output',
            reasonCode: 'GUARDS_STREAM_BLOCKED',
            categories: ['PEM_PRIVATE_KEY'],
          });
        }
        categoriesFound.add('PEM_PRIVATE_KEY');
        redactionCount += 1;
        if (options.observeOnly) {
          const obsCut = holdbackCut(pending, holdbackChars);
          return obsCut > 0 ? flushTo(obsCut, false) : '';
        }
        if (openPem > base) emitted += flushTo(openPem - base, false);
        emitted += formatTag({ category: 'PEM_PRIVATE_KEY', isSecret: true }, 'PEM_PRIVATE_KEY', options, styleCounts);
        pemDrain = true;
        pemTail = win.slice(-64);
        pending = '';
        return emitted;
      }
      let safeCut = holdbackCut(pending, holdbackChars);
      if (openPem >= base && !options.observeOnly) safeCut = Math.min(safeCut, openPem - base);
      let tokenStart = -1;
      if (jwtActive) {
        const token = PARTIAL_JWT.exec(win);
        if (token && token.index >= base) {
          tokenStart = token.index;
          if (safeCut >= tokenStart - base && token[3] === undefined) {
            if (token[2] !== undefined) tokenRoom = 16384 - token[2].length;
            else if (!token[0].includes('.')) tokenRoom = 8192 - token[1].length;
          }
          safeCut = Math.min(safeCut, tokenStart - base);
        }
      }
      if (passwordActive) {
        const uq = UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE.exec(win) || UNCLOSED_QUOTED_PASSWORD_P2B_RE.exec(win);
        if (uq && !reachesLimit(win, Math.max(base, uq.index), win.length, Math.max(maxTokenChars, 336) + 1)) {
          safeCut = Math.min(safeCut, Math.max(0, uq.index - base));
        }
      }
      const hits = scanDeterministic(win, options);
      for (const h of hits) {
        if (h.start >= base && h.end === win.length) {
          const canGrowFurther = h.category !== 'PEM_PRIVATE_KEY' && (h.category !== 'CUSTOM_DENYLIST' || Boolean(h.isPrefix)) && !h.isLiteral;
          if (!canGrowFurther) continue;
          if (tokenStart >= 0 && h.start >= tokenStart) continue; // it may turn out to be a sign-in token, and is held until then
          if (!reachesLimit(win, h.start, win.length, maxTokenChars)) {
            safeCut = Math.min(safeCut, h.start - base);
          } else {
            if (options.blockOnMatch) {
              throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
                boundary: 'stream_output',
                reasonCode: 'GUARDS_STREAM_BLOCKED',
                categories: [h.category],
              });
            }
            if (h.start > base) emitted += flushTo(h.start - base, false);
            categoriesFound.add(h.category);
            redactionCount += 1;
            const matchedSlice = pending;
            const drainRe = getOversizedTokenDrainRe(h, win);
            if (options.observeOnly) {
              emitted += matchedSlice;
            } else {
              emitted += formatTag(h, matchedSlice, options, styleCounts);
            }
            leftContext = (leftContext + matchedSlice.slice(0, 32)).slice(-leftContextChars);
            pending = '';
            drainingTokenRe = drainRe;
            drainingObserveOnly = Boolean(options.observeOnly);
            return emitted;
          }
        }
      }
      if (safeCut > 0 && safeCut < pending.length && !/\s/.test(pending[safeCut - 1]) && !/\s/.test(pending[safeCut])) {
        let probe = safeCut;
        while (probe > 0 && !/\s/.test(pending[probe - 1]) && safeCut - probe <= 64) probe -= 1;
        if (safeCut - probe <= 64 && (probe === 0 || /\s/.test(pending[probe - 1]))) {
          safeCut = probe;
        }
      }
      if (safeCut > 0 && safeCut < pending.length) {
        const code = pending.charCodeAt(safeCut - 1);
        if (code >= 0xd800 && code <= 0xdbff) safeCut -= 1;
      }
      if (safeCut > 0) emitted += flushTo(safeCut, false);
      return emitted;
    },
    flush() {
      if (ansiCarry) {
        pending += stripAnsiSgr(ansiCarry);
        ansiCarry = '';
      }
      if (drainingTokenRe && pending) {
        const dm = drainingTokenRe.exec(pending);
        if (dm) {
          const passthrough = drainingObserveOnly ? dm[0] : '';
          pending = pending.slice(dm[0].length);
          drainingTokenRe = null;
          drainingObserveOnly = false;
          return passthrough + (pending ? flushTo(pending.length, true) : '');
        }
      }
      drainingTokenRe = null;
      drainingObserveOnly = false;
      if (pemDrain || !pending) {
        pending = '';
        return '';
      }
      return flushTo(pending.length, true);
    },
    stats() {
      return {
        redactionCount,
        categories: Array.from(categoriesFound),
      };
    },
  };
}

/** AsyncIterable streaming redactor preserving partition-equivalence across arbitrary SSE token splits. */
export async function* guardStream(chunks, options = {}) {
  const proc = createStreamProcessor(options);
  for await (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Synchronous iterable streaming redactor for conformance testing and synchronous chunk pipelines. */
export function* guardStreamSync(chunks, options = {}) {
  const proc = createStreamProcessor(options);
  for (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Web Streams API WHATWG TransformStream<string, string> wrapper for Edge and fetch streaming. */
export function createGuardTransformStream(options = {}) {
  const proc = createStreamProcessor(options);
  return new TransformStream({
    transform(chunk, controller) {
      const piece = proc.push(chunk);
      if (piece) controller.enqueue(piece);
    },
    flush(controller) {
      const tail = proc.flush();
      if (tail) controller.enqueue(tail);
    },
  });
}

// ---------------------------------------------------------------------------
// SSE Multi-Provider Demultiplexer & Drop-In Guarded Fetch Wrapper
// ---------------------------------------------------------------------------

// A whole number over 2^53, such as the id of a message in a chat service, is rounded by JSON.parse and then names another
// record. Node 21 and later keep it as it was written. Node 18 and 20 cannot, so there it is rounded as before.
export function parseJsonExact(text) {
  if (typeof JSON.rawJSON !== 'function') return JSON.parse(text);
  return JSON.parse(text, (_key, v, ctx) => (typeof v === 'number' && !Number.isSafeInteger(v) && /^-?\d+$/.test(ctx?.source ?? '') ? JSON.rawJSON(ctx.source) : v));
}
// Such a number and a date have no fields to look through: copied field by field, they would come out as {}.
export const keepsAsIs = (v) => v instanceof Date || (typeof JSON.isRawJSON === 'function' && JSON.isRawJSON(v));

function scrubAssembledValue(val, scanOpts, shouldBlock, observeOnly, stats, name = '') {
  if (keepsAsIs(val)) return val;
  const found = (hits) => {
    for (const h of hits) stats.categories.add(h.category);
    stats.redactionCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Response blocked by GUARDS.md stream_output policy', {
        boundary: 'stream_output',
        reasonCode: 'GUARDS_STREAM_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
  };
  if (typeof val === 'string') {
    if (val.length > 4096 && !val.includes('PRIVATE KEY-----') && (/^data:[^;]{1,128};base64,/i.test(val) || /^[A-Za-z0-9+/=\r\n]+$/.test(val))) {
      return val;
    }
    const hits = scanNamedText(name, val, scanOpts);
    if (hits.length === 0) return val;
    found(hits);
    return observeOnly ? val : redactHits(val, hits, scanOpts);
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubAssembledValue(item, scanOpts, shouldBlock, observeOnly, stats, name));
  }
  if (val && typeof val === 'object') {
    if (val.type === 'thinking' && typeof val.signature === 'string' && !shouldBlock) return val;
    if (val.type === 'redacted_thinking') return val;
    const next = {};
    for (const [k, v] of Object.entries(val)) {
      if (k === 'id' || k === 'signature' || k === 'thoughtSignature' || k === 'model' || k === 'type' || k === 'role') {
        next[k] = v;
      } else {
        setField(next, redactFieldName(k, scanOpts, found, !observeOnly), scrubAssembledValue(v, scanOpts, shouldBlock, observeOnly, stats, k));
      }
    }
    return next;
  }
  return val;
}

/**
 * Demultiplexing SSE TransformStream for OpenAI Chat, OpenAI Responses,
 * Anthropic Messages, Gemini SSE, OpenRouter, Mastra, and Vercel AI SDK streams.
 */
export function createSseGuardTransformStream(scanOpts = {}, meta = {}) {
  const action = meta.action || 'redact';
  const mode = meta.mode || 'enforce';
  const maxSseFrameChars = Math.max(64, Number(meta.maxSseFrameChars ?? scanOpts.maxSseFrameChars ?? 1024 * 1024) || 1024 * 1024);
  const onReceipt = typeof meta.onReceipt === 'function' ? meta.onReceipt : null;
  const isOff = action === 'off' || scanOpts.enabled === false;
  const shouldBlock = !isOff && action === 'block' && mode === 'enforce';
  const observeOnly = !isOff && (action === 'flag' || mode === 'dry-run');

  const procOpts = {
    ...scanOpts,
    blockOnMatch: shouldBlock,
    observeOnly,
  };

  const decoder = new TextDecoder('utf-8');
  const encoder = new TextEncoder();
  let binaryOutput = typeof meta.binary === 'boolean' ? meta.binary : null;
  let rawBuf = '';
  let trailingCr = false;
  let framesProcessed = 0;
  const channels = new Map();
  const aggregateStats = { redactionCount: 0, categories: new Set() };

  // Buffered text may be emitted after another event has used its number.
  let lastSequence = -Infinity;
  const formatSseFrame = (headers, payload, original) => {
    if (Number.isSafeInteger(payload.sequence_number)) {
      if (payload.sequence_number <= lastSequence) {
        payload.sequence_number = lastSequence + 1;
        original = undefined;
      }
      lastSequence = payload.sequence_number;
    }
    if (original !== undefined) return original;
    const prefix = headers.length > 0 ? `${headers.join('\n')}\n` : '';
    return `${prefix}data: ${JSON.stringify(payload)}`;
  };

  const collectChannelStats = (entry) => {
    const st = entry.proc.stats();
    const delta = st.redactionCount - entry.lastRedactionCount;
    if (delta > 0) {
      aggregateStats.redactionCount += delta;
      entry.lastRedactionCount = st.redactionCount;
    }
    for (const c of st.categories) aggregateStats.categories.add(c);
  };

  const getChannel = (key) => {
    let entry = channels.get(key);
    if (!entry) {
      entry = {
        proc: createStreamProcessor(procOpts),
        makeSyntheticFrame: null,
        flushed: false,
        lastRedactionCount: 0,
      };
      channels.set(key, entry);
    }
    entry.flushed = false;
    return entry;
  };

  const flushChannel = (entry) => {
    if (!entry || entry.flushed) return '';
    const tail = entry.proc.flush();
    collectChannelStats(entry);
    entry.flushed = true;
    return tail;
  };

  // The parts of a candidate or choice are one text, however many of them stand in an event: positions start over in each. What a
  // model thinks aloud is a text of its own. When the kind changes, or a part comes that is no text (a function call, a picture),
  // what was held back until then comes out first, in a part of its own kind.
  const guardParts = (key, parts, finished, frameOf, partOf) => {
    const kinds = ['thought', 'text'];
    const out = [];
    const release = (kind) => {
      const entry = channels.get(`${key}:${kind}`);
      const rest = entry ? flushChannel(entry) : '';
      if (rest) out.push(partOf(kind, rest));
    };
    for (const part of parts) {
      if (typeof part?.text !== 'string') {
        if (part && typeof part === 'object') kinds.forEach(release);
        out.push(part);
        continue;
      }
      const kind = part.thought === true ? 'thought' : 'text';
      kinds.filter((other) => other !== kind).forEach(release);
      const entry = getChannel(`${key}:${kind}`);
      entry.makeSyntheticFrame = (rest) => frameOf(partOf(kind, rest));
      part.text = entry.proc.push(part.text);
      collectChannelStats(entry);
      out.push(part);
    }
    if (finished) {
      for (const kind of kinds) {
        const entry = channels.get(`${key}:${kind}`);
        const rest = entry ? flushChannel(entry) : '';
        const last = out.findLast((part) => typeof part?.text === 'string');
        if (rest && last && (last.thought === true) === (kind === 'thought') && out[out.length - 1] === last) last.text += rest;
        else if (rest) out.push(partOf(kind, rest));
      }
    }
    return out;
  };

  // One more text of a reply, held back and released like the answer itself: what a model thinks aloud, why it refuses.
  const guardField = (key, holder, field, frameWith) => {
    const entry = getChannel(key);
    entry.makeSyntheticFrame = frameWith;
    holder[field] = entry.proc.push(holder[field]);
    collectChannelStats(entry);
  };

  const flushMatchingChannels = (prefix) => {
    const extraFrames = [];
    for (const [key, entry] of channels.entries()) {
      // 'x:' means every channel of x; a whole name means that channel and its own parts, never x1 for x.
      if (!prefix || (prefix.endsWith(':') ? key.startsWith(prefix) : key === prefix || key.startsWith(`${prefix}:`))) {
        const tail = flushChannel(entry);
        if (tail && entry.makeSyntheticFrame) {
          extraFrames.push(entry.makeSyntheticFrame(tail));
        }
      }
    }
    return extraFrames;
  };

  const processSingleFrame = (frame) => {
    framesProcessed += 1;
    if (isOff || !frame.trim()) return [frame];

    const lines = frame.split('\n');
    const nonDataLines = [];
    const dataLines = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line.startsWith('data:')) {
        dataLines.push(line.startsWith('data: ') ? line.slice(6) : line.slice(5));
      } else {
        nonDataLines.push(line);
      }
    }
    if (dataLines.length === 0) return [frame];

    const dataPayload = dataLines.join('\n');
    if (dataPayload.trim() === '[DONE]') {
      const flushedFrames = flushMatchingChannels('');
      return [...flushedFrames, frame];
    }

    let parsed;
    try {
      parsed = parseJsonExact(dataPayload);
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed !== 'object') {
      // Plain text, or a value that is no object: looked through as one text of its own.
      const rawFrame = (text) => [...nonDataLines, ...text.split('\n').map((line) => `data: ${line}`)].join('\n');
      const named = nonDataLines.find((line) => line.startsWith('event:')) ?? '';
      const before = channels.get('raw');
      const ended = before && before.named !== named ? flushMatchingChannels('raw') : []; // an event of another name is another text
      const entry = getChannel('raw');
      entry.named = named;
      entry.makeSyntheticFrame = rawFrame;
      const safe = entry.proc.push(dataPayload); // events are pieces of one text, as a model sends them
      collectChannelStats(entry);
      return safe ? [...ended, rawFrame(safe)] : ended;
    }

    // Plain text that is still held back stands before this event, so it goes out first. A sign of life between two pieces does not end it.
    if (!/^(?:ping|heartbeat|keep-?alive)$/i.test(String(parsed.type ?? ''))) {
      const waiting = flushMatchingChannels('raw');
      if (waiting.length > 0) {
        framesProcessed -= 1; // this event is counted once
        return [...waiting, ...processSingleFrame(frame)];
      }
    }
    const originalFrame = () => formatSseFrame(nonDataLines, parsed, frame);
    const prefixFrames = [];

    // 1. OpenAI Chat Completions & OpenRouter (choices[].delta.content)
    if (Array.isArray(parsed.choices)) {
      let touched = false;
      for (let i = 0; i < parsed.choices.length; i += 1) {
        const choice = parsed.choices[i];
        if (!choice || typeof choice !== 'object') continue;
        const idx = choice.index ?? i;
        const key = `openai:choice:${idx}`;
        const content = choice.delta?.content;
        const multipart = Array.isArray(content);
        const hasFinish = choice.finish_reason !== undefined && choice.finish_reason !== null;
        const frameOf = (field) => (tail) => formatSseFrame(nonDataLines, {
          sequence_number: parsed.sequence_number,
          id: parsed.id,
          object: parsed.object || 'chat.completion.chunk',
          created: parsed.created,
          model: parsed.model,
          choices: [{ index: idx, delta: { [field]: tail }, finish_reason: null }],
        });
        const frameWith = frameOf('content');
        for (const field of ['reasoning_content', 'reasoning', 'refusal']) {
          if (typeof choice.delta?.[field] !== 'string') continue;
          touched = true;
          guardField(`${key}:${field}`, choice.delta, field, frameOf(field));
          if (hasFinish) choice.delta[field] += flushChannel(getChannel(`${key}:${field}`));
        }
        if (hasFinish) prefixFrames.push(...['reasoning_content', 'reasoning', 'refusal'].flatMap((field) => flushMatchingChannels(`${key}:${field}`)));
        if (multipart) {
          touched = true;
          choice.delta.content = guardParts(key, content, hasFinish, (part) => frameWith([part]), (kind, text) => ({ type: 'text', text }));
        } else if (typeof content === 'string') {
          touched = true;
          const entry = getChannel(key);
          entry.makeSyntheticFrame = frameWith;
          choice.delta.content = entry.proc.push(content);
          collectChannelStats(entry);
          if (hasFinish) choice.delta.content += flushChannel(entry);
        } else if (hasFinish) {
          const last = channels.get(key) || channels.get(`${key}:text`); // what is held back of a text, or of a list of parts
          const tail = last ? flushChannel(last) : '';
          if (tail) {
            touched = true;
            choice.delta = { ...(choice.delta || {}), content: channels.has(key) ? tail : [{ type: 'text', text: tail }] };
          }
        }
        if (typeof choice.text === 'string') {
          touched = true;
          const tEntry = getChannel(`openai:text:${idx}`);
          tEntry.makeSyntheticFrame = (tailText) => formatSseFrame(nonDataLines, {
            sequence_number: parsed.sequence_number,
            id: parsed.id,
            object: parsed.object || 'text_completion',
            choices: [{ index: idx, text: tailText, finish_reason: null }],
          });
          let nextText = tEntry.proc.push(choice.text);
          collectChannelStats(tEntry);
          if (hasFinish) nextText += flushChannel(tEntry);
          choice.text = nextText;
        }
      }
      if (touched) return [...prefixFrames, formatSseFrame(nonDataLines, parsed)];
      return [...prefixFrames, originalFrame()];
    }

    // 2. Anthropic Messages SSE (content_block_delta / content_block_stop / message_stop)
    if (parsed.type === 'content_block_delta') {
      const idx = parsed.index ?? 0;
      if (parsed.delta && parsed.delta.type === 'text_delta' && typeof parsed.delta.text === 'string') {
        const key = `anthropic:block:${idx}`;
        const entry = getChannel(key);
        const deltaHeaders = nonDataLines.length > 0 ? [...nonDataLines] : ['event: content_block_delta'];
        entry.makeSyntheticFrame = (tailText) => formatSseFrame(deltaHeaders, {
          sequence_number: parsed.sequence_number,
          type: 'content_block_delta',
          index: idx,
          delta: { type: 'text_delta', text: tailText },
        });
        parsed.delta.text = entry.proc.push(parsed.delta.text);
        collectChannelStats(entry);
        return [formatSseFrame(nonDataLines, parsed)];
      }
      if (parsed.delta && parsed.delta.type === 'thinking_delta' && typeof parsed.delta.thinking === 'string') {
        const deltaHeaders = nonDataLines.length > 0 ? [...nonDataLines] : ['event: content_block_delta'];
        guardField(`anthropic:block:${idx}`, parsed.delta, 'thinking', (tail) => formatSseFrame(deltaHeaders, {
          sequence_number: parsed.sequence_number,
          type: 'content_block_delta',
          index: idx,
          delta: { type: 'thinking_delta', thinking: tail },
        }));
        return [formatSseFrame(nonDataLines, parsed)];
      }
      return [originalFrame()];
    }
    if (parsed.type === 'content_block_start' && parsed.content_block && typeof parsed.content_block === 'object') {
      // A block may bring its first words with it.
      const field = ['text', 'thinking'].find((name) => typeof parsed.content_block[name] === 'string' && parsed.content_block[name]);
      if (!field) return [originalFrame()];
      const idx = parsed.index ?? 0;
      guardField(`anthropic:block:${idx}`, parsed.content_block, field, (tail) => formatSseFrame(['event: content_block_delta'], {
        type: 'content_block_delta',
        index: idx,
        delta: field === 'text' ? { type: 'text_delta', text: tail } : { type: 'thinking_delta', thinking: tail },
      }));
      return [formatSseFrame(nonDataLines, parsed)];
    }
    if (parsed.type === 'content_block_stop') {
      const idx = parsed.index ?? 0;
      const flushed = flushMatchingChannels(`anthropic:block:${idx}`);
      return [...flushed, originalFrame()];
    }
    if (parsed.type === 'message_stop') {
      const flushed = flushMatchingChannels('anthropic:block:');
      return [...flushed, originalFrame()];
    }

    // 3. OpenAI Responses API SSE (response.output_text.delta / .done / response.completed)
    const streamed = /^response\.(output_text|reasoning_summary_text|reasoning_text|refusal)\.(delta|done)$/.exec(parsed.type || '');
    if (streamed) {
      const key = `responses:${streamed[1]}:${parsed.item_id ?? 0}:${parsed.output_index ?? 0}:${parsed.content_index ?? parsed.summary_index ?? 0}`;
      if (streamed[2] === 'delta' && typeof parsed.delta === 'string') {
        const savedHeaders = [...nonDataLines];
        const template = { ...parsed };
        guardField(key, parsed, 'delta', (tailText) => formatSseFrame(savedHeaders, { ...template, delta: tailText }));
        if (!parsed.delta && template.delta && Number.isSafeInteger(parsed.sequence_number)) return [];
        return [formatSseFrame(nonDataLines, parsed)];
      }
      if (streamed[2] === 'done') {
        prefixFrames.push(...flushMatchingChannels(key));
        for (const field of ['text', 'refusal']) {
          if (typeof parsed[field] === 'string') parsed[field] = scrubAssembledValue(parsed[field], scanOpts, shouldBlock, observeOnly, aggregateStats);
        }
        return [...prefixFrames, formatSseFrame(nonDataLines, parsed)];
      }
    }
    // Many events of this API repeat what has been written so far: each that ends something, whether it is done, cut off or failed, and
    // those that start or go on with the instructions in them.
    const whole = ['response', 'item', 'part'].filter((field) => parsed[field] && typeof parsed[field] === 'object');
    const ends = /^response\.(?:completed|incomplete|failed|cancelled|output_item\.done|content_part\.done)$/.test(parsed.type || '');
    if (ends || (whole.length > 0 && !Array.isArray(parsed.candidates))) {
      if (ends) prefixFrames.push(...flushMatchingChannels('responses:'));
      const before = aggregateStats.redactionCount;
      for (const field of whole) parsed[field] = scrubAssembledValue(parsed[field], scanOpts, shouldBlock, observeOnly, aggregateStats);
      return [...prefixFrames, aggregateStats.redactionCount === before ? originalFrame() : formatSseFrame(nonDataLines, parsed)];
    }

    // 4. Gemini SSE (candidates[].content.parts[].text)
    if (Array.isArray(parsed.candidates)) {
      let touched = false;
      for (let c = 0; c < parsed.candidates.length; c += 1) {
        const cand = parsed.candidates[c];
        const cIdx = cand?.index ?? c;
        const parts = cand?.content?.parts;
        const key = `gemini:${cIdx}`;
        if (!Array.isArray(parts) && !cand?.finishReason) continue;
        const role = cand.content?.role || 'model';
        const next = guardParts(key, Array.isArray(parts) ? parts : [], Boolean(cand.finishReason), (part) => formatSseFrame(nonDataLines, {
          sequence_number: parsed.sequence_number,
          candidates: [{ index: cIdx, content: { role, parts: [part] } }],
        }), (kind, text) => (kind === 'thought' ? { text, thought: true } : { text }));
        if (!Array.isArray(parts) && next.length === 0) continue;
        touched = true;
        if (!cand.content) cand.content = { role };
        cand.content.parts = next;
      }
      if (touched) return [formatSseFrame(nonDataLines, parsed)];
      return [originalFrame()];
    }

    // 5. Vercel AI SDK UI Message Stream (text-delta / text-end / finish)
    const part = /^(text|reasoning)-(delta|end)$/.exec(parsed.type || '');
    if (part && part[2] === 'delta') {
      const field = typeof parsed.delta === 'string'
        ? 'delta'
        : (typeof parsed.textDelta === 'string' ? 'textDelta' : null);
      if (field) {
        const savedHeaders = [...nonDataLines];
        const template = { ...parsed };
        guardField(`vercel:${part[1]}:${parsed.id ?? 'default'}`, parsed, field, (tailText) => formatSseFrame(savedHeaders, { ...template, [field]: tailText }));
        if (!parsed[field] && template[field] && Number.isSafeInteger(parsed.sequence_number)) return [];
        return [formatSseFrame(nonDataLines, parsed)];
      }
    }
    if ((part && part[2] === 'end') || parsed.type === 'finish') {
      const prefix = part && parsed.id !== undefined ? `vercel:${part[1]}:${parsed.id}` : 'vercel:';
      const flushed = flushMatchingChannels(prefix);
      return [...flushed, originalFrame()];
    }

    return [originalFrame()];
  };

  const emitChunk = (controller, str) => {
    if (!str) return;
    controller.enqueue(binaryOutput ? encoder.encode(str) : str);
  };

  const appendNormalized = (text) => {
    let chunkStr = text;
    if (trailingCr) {
      chunkStr = `\r${chunkStr}`;
      trailingCr = false;
    }
    if (chunkStr.endsWith('\r')) {
      trailingCr = true;
      chunkStr = chunkStr.slice(0, -1);
    }
    rawBuf += chunkStr.replace(/\r\n/g, '\n');
  };

  return new TransformStream({
    transform(chunk, controller) {
      if (binaryOutput === null) {
        binaryOutput = typeof chunk !== 'string';
      }
      const decoded = typeof chunk === 'string'
        ? chunk
        : decoder.decode(chunk, { stream: true });
      appendNormalized(decoded);

      let sepIdx;
      while ((sepIdx = rawBuf.indexOf('\n\n')) !== -1) {
        const rawFrame = rawBuf.slice(0, sepIdx);
        rawBuf = rawBuf.slice(sepIdx + 2);
        const outFrames = processSingleFrame(rawFrame);
        for (let i = 0; i < outFrames.length; i += 1) {
          emitChunk(controller, `${outFrames[i]}\n\n`);
        }
      }
      if (rawBuf.length > maxSseFrameChars) {
        rawBuf = '';
        controller.error(
          new GuardsBlockedError(`SSE frame exceeded maxSseFrameChars (${maxSseFrameChars}) without delimiter`, {
            boundary: 'stream_output',
            reasonCode: 'GUARDS_SSE_FRAME_OVERFLOW',
          }),
        );
      }
    },
    flush(controller) {
      if (binaryOutput === null) binaryOutput = false;
      const rem = decoder.decode();
      if (rem || trailingCr) appendNormalized(rem);
      if (trailingCr) {
        rawBuf += '\r';
        trailingCr = false;
      }
      const trailingNl = rawBuf.endsWith('\n') ? '\n' : '';
      const lastFrames = rawBuf.trim() ? processSingleFrame(rawBuf.trimEnd()) : [];
      rawBuf = '';
      const eofFrames = flushMatchingChannels('');
      for (let i = 0; i < lastFrames.length; i += 1) {
        const hasNext = i + 1 < lastFrames.length || eofFrames.length > 0;
        emitChunk(controller, lastFrames[i] + (hasNext ? '\n\n' : trailingNl));
      }
      for (const frame of eofFrames) emitChunk(controller, frame + '\n\n');
      if (onReceipt) {
        onReceipt({
          boundary: 'stream_output',
          action,
          mode,
          framesProcessed,
          redactionCount: action === 'flag' || mode === 'dry-run' ? 0 : aggregateStats.redactionCount,
          categories: Array.from(aggregateStats.categories),
        });
      }
    },
  });
}

const OUTBOUND_ROOT_KEYS = [
  'messages',
  'input',
  'prompt',
  'system',
  'instructions',
  'contents',
  'documents',
  'tool_outputs',
];

const SKIP_OUTBOUND_KEYS = new Set([
  'id',
  'tool_call_id',
  'tool_use_id',
  'call_id',
  'item_id',
  'response_id',
  'previous_response_id',
  'signature',
  'thoughtSignature',
  'model',
  'role',
  'type',
  'name',
  'mime_type',
  'media_type',
  'cache_control',
]);

function isLargeBase64Payload(str) {
  if (str.length <= 4096 || str.includes('PRIVATE KEY-----')) return false;
  if (/^data:[^;]{1,128};base64,/i.test(str)) return true;
  return !/\s/.test(str) && /^[A-Za-z0-9+/=_-]+$/.test(str);
}

function scrubOutboundNode(node, parentKey, scanOpts, shouldBlock, observeOnly, state) {
  if (keepsAsIs(node)) return node;
  if (node === null || node === undefined) return node;
  const found = (hits) => {
    for (const h of hits) state.categories.add(h.category);
    state.hitCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Outbound request blocked by GUARDS.md input policy', {
        boundary: 'input',
        reasonCode: 'GUARDS_INPUT_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
    if (!observeOnly) state.mutated = true;
  };
  if (typeof node === 'string') {
    if (parentKey && SKIP_OUTBOUND_KEYS.has(parentKey)) return node;
    if (isLargeBase64Payload(node)) return node;
    const hits = scanNamedText(parentKey, node, scanOpts);
    if (hits.length === 0) return node;
    found(hits);
    return observeOnly ? node : redactHits(node, hits, scanOpts);
  }
  if (Array.isArray(node)) {
    let arrChanged = false;
    const nextArr = node.map((item) => {
      const scrubbed = scrubOutboundNode(item, parentKey, scanOpts, shouldBlock, observeOnly, state);
      if (scrubbed !== item) arrChanged = true;
      return scrubbed;
    });
    return arrChanged ? nextArr : node;
  }
  if (typeof node === 'object') {
    if (node.type === 'redacted_thinking') return node;
    if (node.type === 'thinking' && typeof node.signature === 'string' && !shouldBlock) {
      return node;
    }
    let objChanged = false;
    const nextObj = {};
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_OUTBOUND_KEYS.has(k)) {
        nextObj[k] = v;
      } else {
        const scrubbed = scrubOutboundNode(v, k, scanOpts, shouldBlock, observeOnly, state);
        const name = redactFieldName(k, scanOpts, found, !observeOnly);
        if (scrubbed !== v || name !== k) objChanged = true;
        setField(nextObj, name, scrubbed);
      }
    }
    return objChanged ? nextObj : node;
  }
  return node;
}

/**
 * Drop-in fetch wrapper enforcing GUARDS.md input and stream_output boundaries
 * across OpenAI, Anthropic, Vercel AI SDK, Mastra, Gemini, and OpenRouter SDKs.
 */
export function createGuardedFetch(options = {}) {
  const policy = typeof options.policy === 'string'
    ? parseGuardsPolicy(options.policy)
    : (options.policy || createDefaultGuardsPolicy());
  const baseFetch = options.fetch || globalThis.fetch;
  if (typeof baseFetch !== 'function') {
    throw new Error('createGuardedFetch requires a fetch implementation');
  }
  const onReceipt = typeof options.onReceipt === 'function' ? options.onReceipt : null;
  const normalizedCustomDetectors = options.customDetectors ? normalizePipelineCustomDetectors(options.customDetectors) : policy.customDetectors ?? [];
  const scanOpts = policyToScanOptions(policy, { customDetectors: normalizedCustomDetectors });
  const decoder = new TextDecoder('utf-8');
  const encoder = new TextEncoder();

  return async function guardedFetch(input, init) {
    let nextInput = input;
    let nextInit = init ? { ...init } : undefined;
    const inputAction = policy.boundaries.input;
    const isRequestObj = typeof Request !== 'undefined' && input instanceof Request;

    if (inputAction !== 'off' && scanOpts.enabled) {
      let bodyText = null;
      let bodyWasBytes = false;
      let fromRequestObj = false;

      if (nextInit && nextInit.body !== undefined && nextInit.body !== null) {
        if (typeof nextInit.body === 'string') {
          bodyText = nextInit.body;
        } else if (nextInit.body instanceof Uint8Array) {
          bodyText = decoder.decode(nextInit.body);
          bodyWasBytes = true;
        } else if (nextInit.body instanceof ArrayBuffer) {
          bodyText = decoder.decode(new Uint8Array(nextInit.body));
          bodyWasBytes = true;
        }
      } else if (isRequestObj && !input.bodyUsed) {
        const method = String(nextInit?.method || input.method || 'GET').toUpperCase();
        const reqCt = String(
          (nextInit?.headers ? new Headers(nextInit.headers).get('content-type') : null)
          || input.headers.get('content-type')
          || '',
        ).toLowerCase();
        if (method !== 'GET' && method !== 'HEAD' && (!reqCt || reqCt.includes('json') || reqCt.startsWith('text/'))) {
          try {
            bodyText = await input.clone().text();
            fromRequestObj = true;
          } catch {
            bodyText = null;
          }
        }
      }

      if (bodyText && bodyText.trimStart().startsWith('{')) {
        let parsedBody = null;
        try {
          parsedBody = parseJsonExact(bodyText);
        } catch {
          parsedBody = null;
        }
        if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
          const shouldBlock = inputAction === 'block' && policy.mode === 'enforce';
          const observeOnly = inputAction === 'flag' || policy.mode === 'dry-run';
          const state = { mutated: false, hitCount: 0, categories: new Set() };

          for (let i = 0; i < OUTBOUND_ROOT_KEYS.length; i += 1) {
            const rootKey = OUTBOUND_ROOT_KEYS[i];
            if (Object.prototype.hasOwnProperty.call(parsedBody, rootKey)) {
              parsedBody[rootKey] = scrubOutboundNode(
                parsedBody[rootKey],
                rootKey,
                scanOpts,
                shouldBlock,
                observeOnly,
                state,
              );
            }
          }

          if (onReceipt && state.hitCount > 0) {
            onReceipt({
              boundary: 'input',
              action: inputAction,
              mode: policy.mode,
              redactionCount: state.mutated ? state.hitCount : 0,
              categories: Array.from(state.categories),
            });
          }

          if (state.mutated) {
            const serialized = JSON.stringify(parsedBody);
            const headers = new Headers(
              nextInit?.headers || (isRequestObj ? input.headers : undefined),
            );
            headers.delete('content-length');
            if (fromRequestObj && !nextInit) {
              nextInput = new Request(input, { body: serialized, headers });
            } else {
              if (!nextInit) nextInit = {};
              nextInit.body = bodyWasBytes ? encoder.encode(serialized) : serialized;
              nextInit.headers = headers;
            }
          }
        }
      }
    }

    const response = await baseFetch(nextInput, nextInit);
    const streamAction = policy.boundaries.streamOutput;
    if (streamAction === 'off' || !scanOpts.enabled || !response || !response.body) {
      return response;
    }

    const contentType = (response.headers?.get?.('content-type') || '').toLowerCase();
    if (contentType.includes('text/event-stream')) {
      const guardedStream = response.body.pipeThrough(
        createSseGuardTransformStream(scanOpts, {
          action: streamAction,
          mode: policy.mode,
          onReceipt,
        }),
      );
      const resHeaders = new Headers(response.headers);
      resHeaders.delete('content-length');
      resHeaders.delete('content-encoding');
      return new Response(guardedStream, {
        status: response.status,
        statusText: response.statusText,
        headers: resHeaders,
      });
    }

    if (contentType.includes('application/json')) {
      const rawJson = await response.text();
      let parsedRes = null;
      try {
        parsedRes = parseJsonExact(rawJson);
      } catch {
        parsedRes = null;
      }
      if (!parsedRes || typeof parsedRes !== 'object') {
        const passHeaders = new Headers(response.headers);
        passHeaders.delete('content-length');
        passHeaders.delete('content-encoding');
        return new Response(rawJson, {
          status: response.status,
          statusText: response.statusText,
          headers: passHeaders,
        });
      }
      const shouldBlock = streamAction === 'block' && policy.mode === 'enforce';
      const observeOnly = streamAction === 'flag' || policy.mode === 'dry-run';
      const stats = { redactionCount: 0, categories: new Set() };
      const scrubbed = scrubAssembledValue(parsedRes, scanOpts, shouldBlock, observeOnly, stats);
      if (onReceipt && stats.redactionCount > 0) {
        onReceipt({
          boundary: 'stream_output',
          action: streamAction,
          mode: policy.mode,
          redactionCount: observeOnly ? 0 : stats.redactionCount,
          categories: Array.from(stats.categories),
        });
      }
      const resHeaders = new Headers(response.headers);
      resHeaders.delete('content-length');
      resHeaders.delete('content-encoding');
      return new Response(stats.redactionCount > 0 && !observeOnly ? JSON.stringify(scrubbed) : rawJson, {
        status: response.status,
        statusText: response.statusText,
        headers: resHeaders,
      });
    }

    return response;
  };
}

// ---------------------------------------------------------------------------
// Pure 5-Boundary Deterministic Guard Pipeline
// ---------------------------------------------------------------------------

const MUTATING_TOOL_HINT_RE = /^(?:Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|replace|create|str_replace_editor|delete_file|remove_file|move_file|rename_file|copy_file|update_file|append_file|append_to_file|insert_edit_into_file|save_file|patch_file)$/i;

// Which files a tool call names. A tool may call its arguments anything, so the names are compared without case, `_` and `-`.
// What a field with such a name holds is text: to write, to look for, to say. It is never the name of a file.
const TEXT_FIELD_RE = /^(?:body|title|subject|summary|header|caption|notes?|reason|question|answer|q|search|instructions?|comment|glob|includes?|needle|repl|replacement|keywords?|terms?|phrase|code|old|new|\w*(?:exclude|ignore|skip|omit)\w*)$|(?:contents?|text|string|str|messages?|query|pattern|regexp?|prompt|description|ext|extensions?|globs?|filters?|terms?|selector|thoughts?|observations?)$|^filetypes?$/;
// What a field with such a name holds is a file, a folder or an address.
const FILE_FIELD_RE = /^(?:path|file)|(?:paths?|files?|filenames?|dirs?|directory|directories|folders?|uris?|urls?|href|location)$|^(?:sources?|src|targets?|destinations?|dest|dst)$/;
// These count inside a list of files, { files: [{ name: '.env' }] }, or when the tool works on files and a file of that name is there.
const LOOSE_FIELD_RE = /^(?:names?|labels?|tags?|entitynames?|librarynames?|element|topic|values?|from|to|payload)$/;
const COMMAND_FIELD_RE = /^(?:commands?|cmds?|commandline|shellcommand|shellscript)$/;
const FOLDER_FIELD_RE = /^(?:cwd|workdir|workingdir|workingdirectory|dir|dirpath|directory|folder|basepath|basedir|root|rootdir|rootpath|path)$/;
const TERMINAL_TOOL_RE = /shell|bash|terminal|console|(?:^|_)(?:repl|pty)(?:_|$)|stdin|with_process|to_process|command/;
const FILE_TOOL_NAME_RE = /file|dir|path|folder|copy|move|rename|upload|attach|disk|(?:^|_)(?:fs|cp|mv)(?:_|$)/;
const TRANSFER_TOOL_RE = /(?:^|_)(?:move|mv|rename|copy|cp)(?:_|$)/;
const SHELL_NAME_RE = /^(?:.*\/)?(?:(?:ba|z|da|k)?sh|eval|cmd|cmd\.exe|powershell|pwsh)$/i;

function percentDecoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text.replace(/%([0-7][0-9a-f])/gi, (_all, hex) => String.fromCharCode(parseInt(hex, 16)));
  }
}

/** The paths that a text may stand for: '.env' for file:.env, x://h/a?file=.env, %2eenv, HEAD:.env and .env:12. Empty for a page on another computer. */
export function pathSpellings(raw) {
  const text = String(raw ?? '').trim().replace(/^(["'`])([^]*)\1$/, '$2').trim().replace(/^view-source:/i, '');
  const found = new Set();
  const add = (given) => {
    let one = given.split('\0')[0].replace(/::\$DATA$/i, '');
    for (let i = 0; i < 3 && one && one.length <= 4096; i += 1) {
      found.add(one);
      const next = percentDecoded(one);
      if (next === one) break;
      one = next;
    }
  };
  const address = /^([a-z][a-z0-9+.-]+|[a-z](?=:\/\/)):(\/\/)?([^?#]*)(?:\?([^#]*))?(?:#([^]*))?$/i.exec(text); // one letter is a drive: C:\
  if (!address) {
    add(text);
    if (/[?#]/.test(text)) add(text.replace(/[?#][^]*$/, ''));
    if (text.startsWith('@')) add(text.slice(1));
    if (/.:\d+(?::\d+)?$/.test(text)) add(text.replace(/(?::\d+){1,2}$/, ''));
    else if (/^[^:\\/]{2,}:[^:]/.test(text)) add(text.slice(text.lastIndexOf(':') + 1));
    return Array.from(found);
  }
  const [, scheme, slashes, place, query = '', part = ''] = address;
  if (/^https?$/i.test(scheme)) {
    if (/^(?:[^/@]*@)?(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1?\])(?::\d+)?(?:\/|$)/i.test(place)) add(place.replace(/^[^/]*\/*/, ''));
    return Array.from(found);
  }
  if (slashes) {
    const rest = place.replace(/^[^/\\]*/, '');
    if (/^file$/i.test(scheme)) add(rest.replace(/^\/+(?=[a-z]:)/i, '').replace(/^\/{2,}/, '/'));
    else add(rest.replace(/^\/+/, ''));
    if (!place.startsWith('/')) add(place);
  } else {
    add(text);
    add(place);
    if (place.includes(':')) add(place.slice(place.lastIndexOf(':') + 1));
  }
  for (const one of query.split('&')) add(one.slice(one.indexOf('=') + 1).replace(/^file:\/*(?=\/)/i, ''));
  if (part) add(part);
  found.delete('');
  return Array.from(found);
}

// .en{v,x} names two files, and .en{v..x} three. The three signs stand for { , } that are not in quotes.
const BRACE = { '{': '\uE000', ',': '\uE001', '}': '\uE002' };
const withBraces = (word) => word.replaceAll(BRACE['{'], '{').replaceAll(BRACE[','], ',').replaceAll(BRACE['}'], '}');
// `room.names` is how many names all the braces of one call may give. {a..z}{a..z} alone gives 676. After that a star takes the place of the braces, and
// the proxy looks which files fit.
function eachOfBraces(word, room) {
  const each = (one) => {
    const held = /\uE000([^\uE000\uE002]*)\uE002/.exec(one);
    if (!held) return [withBraces(one)];
    const range = /^(.)\.\.(.)$/.exec(held[1]);
    const from = range && range[1].charCodeAt(0);
    const choices = range ? Array.from({ length: Math.min(100, Math.abs(range[2].charCodeAt(0) - from) + 1) }, (_, i) => String.fromCharCode(from + (range[2] > range[1] ? i : -i))) : held[1].split(BRACE[',']);
    const put = (choice) => each(one.slice(0, held.index) + choice + one.slice(held.index + held[0].length));
    if (choices.length > room.names) return put('*');
    room.names -= choices.length;
    return choices.flatMap(put);
  };
  if (!word.includes(BRACE['{'])) return [word];
  return word.length > 4096 ? [withBraces(word)] : each(word); // no path is that long
}

// A shell reads ` and $( in single quotes, and behind a backslash, as text: git commit -m 'docs: `cat .env`'. These two signs stand for them there.
const AS_TEXT = { '`': '\uE003', $: '\uE004' };
const markText = (text) => text.replaceAll('`', AS_TEXT['`']).replaceAll('$(', `${AS_TEXT.$}(`);
const asWritten = (word) => word.replaceAll(AS_TEXT['`'], '`').replaceAll(AS_TEXT.$, '$');

// What $'...' holds: \x2e and \056 are a full stop.
function withoutEscapes(text) {
  return text.replace(/\\(?:x([0-9a-f]{1,2})|u([0-9a-f]{1,4})|([0-7]{1,3})|([^]))/gi, (_all, hex, wide, octal, sign) => (sign ? { n: '\n', t: '\t', r: '\r' }[sign] ?? sign : String.fromCharCode(parseInt(hex ?? wide ?? octal, octal ? 8 : 16))));
}

// The words of a command as a shell would take them apart, one list for each command in it. `toFile` says behind which of <, > and << a word stands,
// `inside` holds the commands in the word's own $( ) and ` `.
function shellCommands(text, keepBackslash, room) {
  const commands = [];
  let words = [];
  let word = null;
  let quote = '';
  let toFile = false;
  let braces = 0;
  const end = () => {
    if (word !== null) {
      const inside = commandsInside(word).map((one) => asWritten(withBraces(one)));
      eachOfBraces(word, room).forEach((one, i) => words.push({ word: asWritten(one), toFile, inside: i === 0 ? inside : [] }));
      toFile = false;
    }
    word = null;
    braces = 0;
  };
  const endCommand = () => {
    end();
    toFile = false;
    if (words.length > 0) commands.push(words);
    words = [];
  };
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = '';
      else if (quote === "'") word += ch === '`' || (ch === '$' && text[i + 1] === '(') ? AS_TEXT[ch] : ch;
      else if (ch === '\\' && /[$`]/.test(text[i + 1] || '')) word += (keepBackslash ? ch : '') + AS_TEXT[text[i += 1]];
      else if (ch === '\\' && !keepBackslash && /["\\]/.test(text[i + 1] || '')) word += text[i += 1];
      else word += ch;
    } else if (ch === '$' && /["']/.test(text[i + 1] || '')) { // $'...' and $"..." are quotes too
      const held = /^\$'((?:[^'\\]|\\[^])*)'/.exec(text.slice(i, i + 4096));
      word = (word ?? '') + (held ? markText(withoutEscapes(held[1])) : '');
      if (held) i += held[0].length - 1;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      word ??= '';
    } else if (ch === '\\' && /[$`]/.test(text[i + 1] || '')) {
      word = (word ?? '') + (keepBackslash ? ch : '') + AS_TEXT[text[i += 1]];
    } else if (ch === '\\' && !keepBackslash) {
      i += 1;
      if (i < text.length && text[i] !== '\n') word = (word ?? '') + text[i];
    } else if (ch === '#' && word === null) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i += 1;
    } else if (ch === ' ' || ch === '\t' || ch === '\r') end();
    else if (ch === '{' && /,|\.\./.exec(/^\{(?:[^\s{};|&()<>]|\{[^\s{};|&()<>]*\})*\}/.exec(text.slice(i, i + 1024))?.[0] || '')) {
      word = (word ?? '') + BRACE[ch];
      braces += 1;
    } else if (braces > 0 && /[,}]/.test(ch)) {
      word += BRACE[ch];
      if (ch === '}') braces -= 1;
    } else if (/[\n;|&()`{}]/.test(ch)) {
      if (ch === '&' && /[<>]/.test(text[i - 1] || '')) continue; // 2>&1
      if (/[{}]/.test(ch)) end();
      else endCommand();
    } else if (ch === '<' || ch === '>') {
      end();
      toFile = ch === '<' && text[i - 1] === '<' ? '<<' : ch;
    } else word = (word ?? '') + ch;
  }
  endCommand();
  return commands;
}

// Programs that print, copy or send the files they are given. The letters are their options that take a word which is no file to open.
const OPENS = { cat: '', tac: '', nl: 'bdfhilnsvw', head: 'nc', tail: 'ncs', less: 'pPtTkoO', more: 'n', bat: 'lHr', batcat: 'lHr', od: 'AjNtSw', xxd: 'clgos', hexdump: 'ens', strings: 'ntTe', base64: 'wbo', base32: 'w', rev: '', sort: 'ktoST', uniq: 'fsw', cut: 'dfbc', paste: 'd', column: 'stcN', fold: 'w', fmt: 'w', pr: 'hlowNS', source: '', '.': '',
  sed: 'el', grep: 'ABCmeDd', egrep: 'ABCmeDd', fgrep: 'ABCmeDd', zgrep: 'ABCme', rg: 'ABCEmegtTjrMd', ag: 'ABCmGpW', ack: 'ABCm', awk: 'vF', gawk: 'vF', mawk: 'vF', nawk: 'vF', perl: 'eEIMm', ruby: 'eIr',
  cp: 'St', mv: 'St', ln: 'St', install: 'gmoSt', scp: 'iPoFcJlS', rsync: 'eBMT', tar: 'CfTXbHVIKN', gtar: 'CfTXbHVIKN', bsdtar: 'CfTXbHVIKN', zip: 'xinbtPZ', '7z': '', gzip: 'S', bzip2: '', xz: 'T', zstd: 'To', diff: 'xXUICWFS', vimdiff: '',
  'get-content': '', gc: '', type: '', 'select-string': '', sls: '', 'copy-item': '', cpi: '', 'move-item': '', dotenv: '' };
const SEARCHES_RE = /^(?:[efz]?grep|rg|ag|ack|sed|[gmn]?awk|perl|ruby|select-string|sls)$/; // their first word is what they look for or do
const COPIES_RE = /^(?:cp|mv|ln|install|scp|rsync|copy-item|cpi|move-item)$/; // their last word is where it goes
const TEXT_OPTION_RE = /^--?(?:exclude(?:-dir)?|include|ignore(?:-dir|-pattern|-glob)?|glob|iglob|type(?:-not)?|regexp|expression|pattern|rsh|filter|label|color|colour|(?:after-|before-)?context|max-count|max-depth|lines|bytes|delimiter|fields|key|field-separator|destination|encoding|tail|totalcount|head|first|last)$/i;
// Of the search programs also these. Their word is no file that is shown, and what they look for still comes.
const SEARCH_OPTION_RE = /^--(?:sortr?|threads|workers|engine|replace|assign|ignore-file|exclude-from|path-to-ignore|file-search-regex|type-(?:add|clear)|max-(?:filesize|columns)|maxdepth|colors|color-(?:line-number|match|path)|(?:group|context|path|field-(?:context|match))-separator|binary-files|devices|directories|pre(?:-glob)?|(?:regex|dfa)-size-limit|hostname-bin|hyperlink-format|generate|width|depth|pager|output|ackrc)$/;
// These can also stand alone: grep --color KEY .env, diff --context .env other.
const NUMBER_OPTION_RE = /^--?(?:(?:after-|before-)?context|max-count|max-depth|lines|bytes|tail|totalcount|head|first|last)$/i;
const takesNext = (option, next = '') => (NUMBER_OPTION_RE.test(option) ? /^[+-]?\d/.test(next) : !/^--colou?r$/.test(option) || /^(?:always|never|auto|ansi)$/.test(next));
const QUIET_RE = /^(?:--(?:quiet|silent|count|files-with(?:out)?-match(?:es)?|brief)|-[a-zA-Z]*[qclL][a-zA-Z]*)$/; // nothing of the file is shown
const WRAPS_RE = /^(?:sudo|doas|env|time|nohup|command|exec|nice|ionice|timeout|stdbuf|setsid|watch|then|do|else|if|while|until|!)$/;
// These take a whole command as one word.
const RUNS_TEXT_RE = /^(?:watch|ssh|su|doas|tmux|screen|script|parallel|nodemon|concurrently|entr|flock)$/;
const SMALL_PROGRAM_RE = /^(?:python[\d.]*|pypy3?|node|deno|bun|ruby|perl|php)$/;
const OPEN_CALL_RE = /(?:\bopen|\breadFileSync|\breadFile|\bcreateReadStream|\bfile_get_contents|\bfile|\b(?:File|IO)\.(?:read|open|readlines|foreach|binread))\s*(?:\(\s*)?(["'`])([^"'`\\\n]{1,1024})\1|\bPath\(\s*(["'])([^"'\\\n]{1,1024})\3\s*\)\s*\.\s*(?:read_text|read_bytes|open)\b/g;
const RUNS_STRING_RE = /\b(?:exec|eval|compile|system|popen|run|call|check_output|spawn\w*|Function|sh|bash)\s*(?:\(\s*)?(?:\[\s*)?(?:(["'])[^"']*\1\s*,\s*)*[rbfu]{0,2}$/i;
// Whether what stands at `at` is only said there: text = "open('.env')", or # never open('.env'). `remark` is how a remark starts in that language.
function isSaid(program, at, remark) {
  const line = program.slice(Math.max(program.lastIndexOf('\n', at - 1) + 1, at - 400), at);
  if (/^\s*(?:#|\/\/)/.test(line)) return true;
  let quote = '';
  let from = 0;
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === '\\') i += 1;
    else if (!quote && line.startsWith(remark, i) && /^$|[\s;)]/.test(line[i - 1] ?? '')) return true;
    else if (quote ? line[i] === quote : /["'`]/.test(line[i])) {
      from = i;
      quote = quote ? '' : line[i];
    }
  }
  return quote !== '' && !RUNS_STRING_RE.test(line.slice(0, from));
}
// Where the texts stand that Python writes over several lines, between three quotes.
function longTexts(program) {
  const found = [];
  const next = new Map(['"""', "'''"].map((quote) => [quote, program.indexOf(quote)]));
  for (;;) {
    const [first] = [...next].filter(([, at]) => at >= 0).sort((a, b) => a[1] - b[1]);
    if (!first) return found;
    const [quote, start] = first;
    const end = program.indexOf(quote, start + 3) + 3;
    if (end < 3) next.set(quote, -1); // it never ends
    else {
      found.push({ start, end });
      for (const [one, at] of next) if (at >= 0 && at < end) next.set(one, program.indexOf(one, end));
    }
  }
}
function openedIn(program, reader) {
  const found = new Set();
  const remark = /^(?:node|deno|bun)$/.test(reader) ? '//' : '#';
  const texts = longTexts(program).filter(({ start }) => !RUNS_STRING_RE.test(program.slice(Math.max(0, start - 200), start)));
  let t = 0;
  for (const held of program.matchAll(OPEN_CALL_RE)) {
    const one = held[2] ?? held[4];
    while (t < texts.length && texts[t].end <= held.index) t += 1;
    if (!found.has(one) && !(t < texts.length && texts[t].start < held.index) && !isSaid(program, held.index, remark)) found.add(one);
  }
  return found;
}

// What is written with <<EOF is text, except when a shell or a small program reads it. `read` gets the line that starts it and the text, and gives back
// what of it is a command.
function withoutHereDocuments(text, read) {
  if (!text.includes('<<')) return text;
  const lines = text.split('\n');
  const last = new Map(lines.map((line, i) => [line.trim(), i]));
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    const start = /(?<!<)<<-?[ \t]*(["']?)(\w+)\1/.exec(lines[i]);
    if (!start || !(last.get(start[2]) > i)) {
      out.push(lines[i]);
      continue;
    }
    const line = `${lines[i].slice(0, start.index)} ${lines[i].slice(start.index + start[0].length)}`;
    const held = [];
    for (i += 1; lines[i].trim() !== start[2]; i += 1) held.push(lines[i]);
    out.push(line, read(line, held.join('\n')));
  }
  return out.join('\n');
}

// The commands in $( ) and ` ` inside a word.
function commandsInside(word) {
  const found = word.includes('`') ? word.split('`').filter((_part, i, all) => i % 2 === 1 && i < all.length - 1) : [];
  for (let at = word.indexOf('$('); at >= 0;) {
    const end = word.indexOf(')', at);
    if (end < 0) break;
    found.push(word.slice(at + 2, end));
    at = word.indexOf('$(', end);
  }
  return found;
}

// curl -d @.env, --data-binary=@.env and -F 'file=@.env;type=text/plain' send the file. In an address =@ says nothing.
const sentIn = (word, before) => {
  const value = /^(?:-[a-zA-Z]*[dF]|--(?:data(?:-binary|-ascii|-urlencode)?|json|form))$/.test(before) ? word : /^(?:-[a-zA-Z]*[dF](?=@|\w+=[@<])|--(?:data(?:-binary|-ascii|-urlencode)?|json|form)=)([^]+)$/.exec(word)?.[1];
  return value && /(?:^|=)[@<]([^;]+)/.exec(value)?.[1];
};

// The files that a command plainly opens: the words that cat, grep, cp and their like are given, and open('...') in a one-line program. It does not
// follow a command any further, as the check for coding agents does, so that a word which only looks like a file stops nobody's work.
function commandFiles(text, found = [], depth = 0, room = { names: 2000, seen: new Set() }, isShell = false) {
  const push = (word, folder = '') => {
    const key = `${folder}\0${word}`;
    if (room.seen.has(key)) return;
    room.seen.add(key);
    const paths = pathSpellings(word);
    found.push({ named: word, paths: folder ? [...paths, ...paths.map((one) => `${folder}/${one}`)] : paths, inCommand: true, pattern: /[*?[]/.test(word) });
  };
  const shown = withoutHereDocuments(text, (line, held) => {
    // cat <<EOF | grep -F bash: behind a program that only prints, bash is a word like any other.
    const around = line.split(/[;|&]+/).flatMap((stage) => {
      const names = stage.trim().split(/\s+/).map((word) => word.replace(/^.*\//, ''));
      const first = names.find((word) => !/^\w+=/.test(word) && !WRAPS_RE.test(word)) || '';
      return Object.hasOwn(OPENS, first) && !SMALL_PROGRAM_RE.test(first) ? [] : names;
    });
    if (around.some((word) => SHELL_NAME_RE.test(word) || word === 'ssh')) return held;
    const reader = around.find((word) => SMALL_PROGRAM_RE.test(word));
    if (reader) openedIn(held, reader).forEach((one) => push(one));
    return '';
  });
  for (const keepBackslash of shown.includes('\\') ? [false, true] : [false]) {
    let folder = '';
    for (const words of shellCommands(shown, keepBackslash, room)) {
      const nameOf = (i) => (words[i]?.word || '').replace(/^.*[\\/](?=.)/, '').toLowerCase();
      const isKnown = (i) => Object.hasOwn(OPENS, nameOf(i)) || SMALL_PROGRAM_RE.test(nameOf(i)) || SHELL_NAME_RE.test(nameOf(i));
      let at = 0;
      while (at < words.length && (/^\w+=/.test(words[at].word) || WRAPS_RE.test(nameOf(at)))) {
        const next = WRAPS_RE.test(nameOf(at)) ? [1, 2, 3, 4].find((n) => isKnown(at + n)) : 1;
        if (next === undefined && RUNS_TEXT_RE.test(nameOf(at))) break;
        at += next ?? 1;
      }
      if (words.some(({ word }, i) => i < at && word === 'command' && /^-[vV]$/.test(words[i + 1]?.word || ''))) continue; // command -v dotenv
      let name = nameOf(at);
      const given = words.slice(at + 1);
      if (name === 'cd' && given[0] && !/^(?:[~$-]|\/|[a-z]:)/i.test(given[0].word)) {
        const next = folder ? `${folder}/${given[0].word}` : given[0].word;
        folder = next.length > 1024 ? '' : next; // no project is that deep
      }
      if (depth < 4) for (const { inside } of words) for (const inner of inside) commandFiles(inner, found, depth + 1, room);
      // python3 -c '...' 'more': what stands behind the program is data.
      if (SMALL_PROGRAM_RE.test(name)) {
        given.forEach(({ word }, i) => {
          if (/^-/.test(word) || /^(?:-[a-zA-Z]*[cepr]|--(?:eval|print|run)|eval)$/.test(given[i - 1]?.word || '')) openedIn(word, name).forEach((one) => push(one, folder));
        });
      }
      if (depth < 4) {
        given.forEach(({ word }, i) => {
          if (/\s/.test(word) && (RUNS_TEXT_RE.test(name) || (SHELL_NAME_RE.test(name) && (name === 'eval' || /^(?:-[a-z]*c|--?command|\/c)$/i.test(given[i - 1]?.word || ''))))) commandFiles(word, found, depth + 1, room, /^(?:ba|z|k|da|a)?sh$/.test(name));
        });
      }
      if (/^(?:curl|wget)$/.test(name)) { // only what they send
        given.forEach(({ word }, i) => {
          const sent = /^--(?:upload|post|body)-file=([^]+)$/.exec(word)?.[1] ?? (/^(?:-T|--(?:upload|post|body)-file)$/.test(given[i - 1]?.word || '') ? word : sentIn(word, given[i - 1]?.word || '') ?? (/^file:/i.test(word) ? word : ''));
          if (sent) push(sent, folder);
        });
        continue;
      }
      if (name === 'git' && given[0]?.word === 'show') given.slice(1).filter(({ word }) => /^[^-:][^:]*:./.test(word)).forEach(({ word }) => push(word));
      if (name === 'git' && given[0]?.word === 'grep') {
        given.splice(0, given.length, ...given.slice(1).filter(({ word }) => !/^:[(!^]/.test(word))); // :(exclude).env
        name = 'grep';
      }
      if (!Object.hasOwn(OPENS, name) || (isShell && name === 'type')) continue; // in sh and bash, type says where a command is
      if (name === '7z' && !/^[au]$/.test(given.find(({ word }) => !word.startsWith('-'))?.word || '')) continue; // the others name what is in the archive
      const files = [];
      let isOver = false; // behind --
      let looksFor = SEARCHES_RE.test(name);
      let isQuiet = false;
      let isLeftOut = false;
      for (let i = 0; i < given.length; i += 1) {
        const { word, toFile } = given[i];
        if (toFile) {
          if (toFile === '<') files.push(word);
        } else if (!isOver && word === '--') isOver = true;
        else if (!isOver && /^-./.test(word)) {
          const letter = /^-[a-zA-Z]+$/.test(word) ? word.at(-1) : '';
          const isText = (TEXT_OPTION_RE.test(word) && takesNext(word, given[i + 1]?.word)) || (SEARCHES_RE.test(name) && SEARCH_OPTION_RE.test(word)) || (letter !== '' && OPENS[name].includes(letter) && !/^(?:get-content|gc|type)$/.test(name));
          if (SEARCHES_RE.test(name) && (/^(?:-[a-zA-Z]*[ef]|--(?:regexp|expression|file)|-[Pp]attern)$/.test(word) || /^(?:-[ef].|--(?:regexp|expression|file)=)/.test(word))) looksFor = false;
          if (/^(?:[efz]?grep|rg|ag|ack|diff)$/.test(name) && QUIET_RE.test(word)) isQuiet = true;
          if (name === 'zip' && /^(?:-x|--exclude)$/.test(word)) isLeftOut = true;
          if (isText) i += 1;
          else if (/^-(?:literal)?path$/i.test(word) && looksFor && given[i + 1]) files.push(given[i += 1].word); // Select-String -Path README.md .env
        } else if (looksFor) looksFor = false;
        else if (!isLeftOut) files.push(word);
      }
      if (isQuiet) continue;
      if (/^(?:perl|ruby)$/.test(name)) { // perl -ne '...' file reads the file, perl file runs it
        const start = given.findIndex(({ word }) => !word.startsWith('-'));
        const flags = given.slice(0, Math.max(0, start)).map(({ word }) => (/^-[a-z]{1,4}$/.test(word) ? word : '')).join('');
        if (!/[np]/.test(flags) || !flags.includes('e')) continue;
      }
      if (/^(?:g|bsd)?tar$/.test(name) && !given.some(({ word }, i) => (i === 0 ? /^-?[a-zA-Z]*[cru]/.test(word) : /^-[a-zA-Z]*[cru]/.test(word)) || /^--(?:create|append|update)$/.test(word))) continue;
      if (COPIES_RE.test(name) && files.length > 1 && !given.some(({ word }) => /^(?:-t|--target-directory)/.test(word))) files.pop();
      for (const one of files) push(one, folder);
    }
  }
  return found;
}

/**
 * The files a tool call names: [{ named: as the call writes it, paths: what it may stand for, inCommand }]. `isThere(path)` is asked about short
 * texts under names that say nothing, such as { args: ['.env'] }. Without it only the names of the fields count.
 */
export function filesInCall(toolName, args, isThere = null) {
  const found = [];
  const tool = String(toolName || '').replace(/([a-z])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase();
  const isTerminal = TERMINAL_TOOL_RE.test(tool) && !/apple_?script|osascript/.test(tool);
  const isOnFiles = FILE_TOOL_NAME_RE.test(tool);
  const add = (named, paths) => {
    if (paths.length > 0) found.push({ named, paths, inCommand: false });
  };
  const addAll = (text) => {
    for (const one of new Set([text, ...text.split(/[\n\r,]+/).slice(0, 1000)])) if (one.trim() && one.length <= 4096) add(one.trim(), pathSpellings(one));
  };
  const walk = (value, name, inFiles, isTop = false) => {
    const field = name.replace(/[_\-. ]/g, '').toLowerCase();
    const isCommand = COMMAND_FIELD_RE.test(field) || (isTerminal && /^(?:script|input|chars|text|keys)$/.test(field));
    const isText = TEXT_FIELD_RE.test(field);
    const isFile = !isText && (FILE_FIELD_RE.test(field) || (/^(?:from|to)$/.test(field) && TRANSFER_TOOL_RE.test(tool)));
    if (Array.isArray(value)) {
      // ["cat", ".env"] is one command, ["cd src", "cat .env"] are two.
      if (isCommand && field !== 'commands' && value.length > 1 && value.every((one) => typeof one === 'string') && !/\s/.test(value[0])) {
        commandFiles(value.map((one) => `'${one.replace(/'/g, "'\\''")}'`).join(' '), found);
      } else for (const one of value) walk(one, name, inFiles);
      return;
    }
    if (value && typeof value === 'object') {
      for (const [key, one] of Object.entries(value)) {
        if (isFile && /[./]/.test(key)) add(key, pathSpellings(key)); // { files: { '.env': 'A=1' } }
        walk(one, key, inFiles || isFile);
      }
      return;
    }
    if (typeof value !== 'string' || value === '') return;
    if (/^\s*[[{]/.test(value) && (isCommand || !isText) && value.length <= 4 * 1024 * 1024) {
      let held = null;
      try {
        held = JSON.parse(value);
      } catch {
        // it only starts like JSON
      }
      if (held && typeof held === 'object') return walk(held, name, inFiles);
    }
    if (isCommand || (isTop && isTerminal)) commandFiles(value.replace(/\{enter\}/gi, '\n'), found);
    else if (isText) return;
    else if (isFile || isTop || (inFiles && LOOSE_FIELD_RE.test(field))) addAll(value);
    else if (value.length < 1024 && !/[\n\r\0]/.test(value)) {
      const paths = pathSpellings(value);
      if (/^(?:view-source:)?file:/i.test(value.trim())) add(value, paths);
      else if ((isOnFiles || !LOOSE_FIELD_RE.test(field)) && isThere && paths.some((one) => isThere(one))) add(value, paths);
    }
  };
  if (typeof args === 'string' && /^\s*[[{]/.test(args)) {
    try {
      args = JSON.parse(args); // OpenAI sends them as text
    } catch {
      // a command, a patch or a path
    }
  }
  const patch = typeof args === 'string' ? args : /patch|diff/.test(tool) ? [args?.patch, args?.input, args?.command, args?.diff, args?.content].find((one) => typeof one === 'string' && one) : '';
  const patched = /patch|diff/.test(tool) ? extractCorePatchTargets(patch) : [];
  for (const one of patched) add(one, [one]);
  if (typeof args !== 'string' || patched.length === 0) walk(args, '', false, true);
  // { directory: 'config', filename: 'prod.json' } is one file.
  const folders = args && typeof args === 'object' ? Object.entries(args).filter(([key, one]) => typeof one === 'string' && one.length <= 1024 && FOLDER_FIELD_RE.test(key.replace(/[_\-. ]/g, '').toLowerCase())).map(([, one]) => one.replace(/^file:\/\//i, '')) : [];
  for (const one of found) {
    const inside = one.paths.filter((path) => !/^(?:[\\/~]|[a-z]:)/i.test(path));
    for (const folder of folders) if (folder !== one.named) one.paths = [...one.paths, ...inside.map((path) => `${folder}/${path}`)];
  }
  return found;
}

function extractCorePatchTargets(rawPatch) {
  if (typeof rawPatch !== 'string' || !rawPatch) return [];
  const targets = [];
  const headerRe = /^\*\*\* (?:Update|Add|Delete) File:[ \t]*(\S.*)$/gm;
  const moveRe = /^\*\*\* Move to:[ \t]*(\S.*)$/gm;
  const diffRe = /^(?:--- a\/|\+\+\+ b\/)(.+)$/gm;
  let m;
  while ((m = headerRe.exec(rawPatch)) !== null) {
    if (m[1]?.trim()) targets.push(m[1].trim());
  }
  while ((m = moveRe.exec(rawPatch)) !== null) {
    if (m[1]?.trim()) targets.push(m[1].trim());
  }
  while ((m = diffRe.exec(rawPatch)) !== null) {
    const p = m[1]?.trim();
    if (p && p !== '/dev/null') targets.push(p);
  }
  return Array.from(new Set(targets));
}

function scrubStructuredValue(value, scanOpts, allowedKeys, currentPath, stats, redactValues, name = '') {
  if (value === null || value === undefined || keepsAsIs(value)) return value;
  const found = (hits) => {
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
  };
  if (typeof value === 'string') {
    const isVaultExempt = Boolean(
      allowedKeys && currentPath && (allowedKeys.has(currentPath) || allowedKeys.has(currentPath.split('.').pop())),
    );
    const effectiveOpts = isVaultExempt ? { ...scanOpts, onlySecrets: true } : scanOpts;
    const hits = scanNamedText(name, value, effectiveOpts);
    if (hits.length === 0) return value;
    found(hits);
    return redactValues ? redactHits(value, hits, effectiveOpts) : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubStructuredValue(item, scanOpts, allowedKeys, currentPath, stats, redactValues, name));
  }
  if (typeof value === 'object') {
    const next = {};
    for (const [k, v] of Object.entries(value)) {
      const subPath = currentPath ? `${currentPath}.${k}` : k;
      setField(next, redactFieldName(k, scanOpts, found, redactValues), scrubStructuredValue(v, scanOpts, allowedKeys, subPath, stats, redactValues, k));
    }
    return next;
  }
  return value;
}

// Text in place of an object has none of the named values, and the check would let it through without a look.
function namedValues(method, wanted, given) {
  if (given && typeof given === 'object' && !Array.isArray(given)) return given;
  throw new TypeError(`${method} takes an object: ${method}(${wanted})`);
}

export function createGuardPipeline(options = {}) {
  const policy = typeof options.policy === 'string'
    ? parseGuardsPolicy(options.policy)
    : (options.policy || createDefaultGuardsPolicy());
  // A caller can opt a policy into verification. With no policy the built-in
  // pipeline continues to redact locally without invoking an outside verifier.
  const premiseVerifier = options.policy && typeof options.premiseVerifier === 'function' ? options.premiseVerifier : null;
  const premiseVerifierTimeoutMs = Math.max(50, Number(options.premiseVerifierTimeoutMs ?? 5000) || 5000);
  const repoRoot = typeof options.repoRoot === 'string' ? options.repoRoot : '';
  const normalizedCustomDetectors = options.customDetectors ? normalizePipelineCustomDetectors(options.customDetectors) : policy.customDetectors ?? [];
  const customGuards = Array.isArray(options.customGuards) ? options.customGuards : [];
  const dryRun = policy.mode === 'dry-run';

  const hasCustomGuardsFor = (boundaryName) =>
    customGuards.some(
      (g) =>
        g
        && typeof g.check === 'function'
        && (!Array.isArray(g.boundaries) || g.boundaries.length === 0 || g.boundaries.includes(boundaryName)),
    );

  const applyCustomGuardsSync = (boundaryName, currentRes) => {
    let cur = currentRes;
    const rank = { allow: 0, flag: 1, redact: 2, block: 3 };
    for (let i = 0; i < customGuards.length; i += 1) {
      const g = customGuards[i];
      if (!g || typeof g.check !== 'function') continue;
      if (Array.isArray(g.boundaries) && g.boundaries.length > 0 && !g.boundaries.includes(boundaryName)) continue;
      let verdict;
      try {
        verdict = g.check({ boundary: boundaryName, text: cur.text, decision: cur.decision, policy });
        if (verdict && typeof verdict.then === 'function') {
          throw new TypeError(`Synchronous customGuards.check() (${g.id || 'guard'}) must not return a Promise`);
        }
      } catch {
        if (g.failClosed !== false && !dryRun) {
          return {
            ok: false,
            allowed: false,
            decision: 'block',
            boundary: boundaryName,
            reasonCode: `GUARDS_CUSTOM_GUARD_ERROR_${String(g.id || 'UNKNOWN').toUpperCase()}`,
            categories: cur.categories,
            text: '',
          };
        }
        continue;
      }
      if (!verdict || typeof verdict !== 'object') continue;
      const nextDec = verdict.decision;
      if (!(nextDec in rank) || rank[nextDec] < rank[cur.decision]) continue;
      const mergedCats = Array.from(new Set([...(cur.categories || []), ...(Array.isArray(verdict.categories) ? verdict.categories : [])]));
      if (nextDec === 'block') {
        if (dryRun) {
          cur = {
            ...cur,
            decision: rank[cur.decision] < rank.flag ? 'flag' : cur.decision,
            reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
            categories: mergedCats,
          };
        } else {
          cur = {
            ok: false,
            allowed: false,
            decision: 'block',
            boundary: boundaryName,
            reasonCode: verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_BLOCKED`,
            categories: mergedCats,
            text: '',
          };
        }
      } else if (nextDec === 'redact' && typeof verdict.text === 'string') {
        if (dryRun) {
          cur = {
            ...cur,
            decision: rank[cur.decision] < rank.flag ? 'flag' : cur.decision,
            reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
            categories: mergedCats,
          };
        } else {
          cur = {
            ok: true,
            allowed: true,
            decision: 'redact',
            boundary: boundaryName,
            reasonCode: verdict.reasonCode || cur.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_REDACTED`,
            categories: mergedCats,
            text: verdict.text,
          };
        }
      } else if (nextDec === 'flag' && rank[cur.decision] <= rank.flag) {
        cur = {
          ...cur,
          decision: 'flag',
          reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
          categories: mergedCats,
        };
      }
    }
    return cur;
  };

  const redactStructuredLeavesWithCustomGuards = (boundaryName, node) => {
    if (typeof node === 'string') {
      const leafRes = applyCustomGuardsSync(boundaryName, {
        ok: true,
        allowed: true,
        decision: 'allow',
        boundary: boundaryName,
        reasonCode: null,
        categories: [],
        text: node,
      });
      return leafRes.decision === 'redact' && typeof leafRes.text === 'string' ? leafRes.text : node;
    }
    if (Array.isArray(node)) {
      return node.map((item) => redactStructuredLeavesWithCustomGuards(boundaryName, item));
    }
    if (node && typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        out[k] = redactStructuredLeavesWithCustomGuards(boundaryName, v);
      }
      return out;
    }
    return node;
  };

  const applyCustomGuardsOnStructured = (boundaryName, currentRes, structuredVal) => {
    if (!hasCustomGuardsFor(boundaryName) || currentRes.decision === 'block') {
      return { ...currentRes, value: structuredVal };
    }
    const serialized = typeof structuredVal === 'string'
      ? structuredVal
      : JSON.stringify(structuredVal ?? {});
    const cg = applyCustomGuardsSync(boundaryName, { ...currentRes, text: serialized });
    if (cg.decision === 'block') {
      return { ...cg, value: null };
    }
    if (cg.decision === 'redact' && cg.text !== serialized) {
      if (typeof structuredVal === 'string') {
        return { ...cg, value: cg.text };
      }
      try {
        const parsedVal = JSON.parse(cg.text);
        return { ...cg, value: parsedVal, text: JSON.stringify(parsedVal) };
      } catch {
        const leafRedacted = redactStructuredLeavesWithCustomGuards(boundaryName, structuredVal);
        return { ...cg, value: leafRedacted, text: JSON.stringify(leafRedacted) };
      }
    }
    return { ...cg, value: structuredVal, text: serialized };
  };

  const streamCustomTransform = hasCustomGuardsFor('stream_output')
    ? (piece) => {
        if (!piece) return piece;
        const cg = applyCustomGuardsSync('stream_output', {
          ok: true,
          allowed: true,
          decision: 'allow',
          boundary: 'stream_output',
          reasonCode: null,
          categories: [],
          text: piece,
        });
        if (cg.decision === 'block' && !dryRun) {
          throw new GuardsBlockedError(cg.reasonCode || 'Stream output blocked by custom guard', {
            boundary: 'stream_output',
            reasonCode: cg.reasonCode || 'GUARDS_STREAM_BLOCKED',
            categories: cg.categories,
          });
        }
        if (cg.decision === 'redact' && typeof cg.text === 'string' && !dryRun) {
          return cg.text;
        }
        return piece;
      }
    : null;

  const baseScanOpts = {
    ...policyToScanOptions(policy, { customDetectors: normalizedCustomDetectors }),
    ...(streamCustomTransform ? { transformEmittedChunk: streamCustomTransform } : {}),
  };

  const evaluateTextBoundary = (boundaryName, action, rawText) => {
    const str = String(rawText ?? '');
    if (action === 'off' || !baseScanOpts.enabled) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'allow', boundary: boundaryName, reasonCode: null, categories: [], text: str });
    }
    const hits = scanDeterministic(str, baseScanOpts);
    if (hits.length === 0) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'allow', boundary: boundaryName, reasonCode: null, categories: [], text: str });
    }
    const categories = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'flag', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_FLAGGED`, categories, text: str });
    }
    if (action === 'block') {
      return { ok: false, allowed: false, decision: 'block', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_BLOCKED`, categories, text: '' };
    }
    const redacted = redactOnePass(str, baseScanOpts);
    return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'redact', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_REDACTED`, categories, text: redacted });
  };

  return {
    policy,

    guardInput(text) {
      return evaluateTextBoundary('input', policy.boundaries.input, text);
    },

    guardToolCall(call = {}) {
      const { toolName = '', args = {}, path: explicitPath } = namedValues('guardToolCall', '{ toolName, args }', call);
      const action = policy.boundaries.toolCall;
      const candidates = filesInCall(toolName, args);
      if (typeof explicitPath === 'string' && explicitPath) candidates.unshift({ named: explicitPath, paths: pathSpellings(explicitPath), inCommand: false });
      const isMutating = MUTATING_TOOL_HINT_RE.test(toolName);

      for (let i = 0; i < candidates.length; i += 1) {
        const { named: candidate, paths, inCommand } = candidates[i];
        if (isMutating && !inCommand && paths.some((one) => isSelfProtectedPath(one, repoRoot))) {
          if (dryRun) {
            return { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_SELF_PROTECTED_PATH', categories: ['SELF_PROTECTED_PATH'], args, matchedPath: candidate };
          }
          return { ok: false, allowed: false, decision: 'block', boundary: 'tool_call', reasonCode: 'GUARDS_SELF_PROTECTED_PATH', categories: ['SELF_PROTECTED_PATH'], args, matchedPath: candidate };
        }
        if (paths.some((one) => matchDenyPath(pathInProject(one, repoRoot), policy.piiRedaction.denyPaths))) {
          if (dryRun) {
            return { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_DENY_PATH', categories: ['DENY_PATH'], args, matchedPath: candidate };
          }
          return { ok: false, allowed: false, decision: 'block', boundary: 'tool_call', reasonCode: 'GUARDS_DENY_PATH', categories: ['DENY_PATH'], args, matchedPath: candidate };
        }
      }

      let baseRes;
      if (action === 'off' || !baseScanOpts.enabled) {
        baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_call', reasonCode: null, categories: [], args };
      } else {
        const allowedKeys = policy.piiRedaction.vaultEnabled && Array.isArray(policy.piiRedaction.vaultAllowTools?.[toolName])
          ? new Set(policy.piiRedaction.vaultAllowTools[toolName])
          : null;
        const scanOpts = action === 'block_secrets' ? { ...baseScanOpts, onlySecrets: true } : baseScanOpts;
        const stats = { hitCount: 0, categories: new Set() };
        const shouldRedact = action === 'redact' && !dryRun;
        const nextArgs = scrubStructuredValue(args, scanOpts, allowedKeys, '', stats, shouldRedact);

        if (stats.hitCount === 0) {
          baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_call', reasonCode: null, categories: [], args };
        } else {
          const categories = Array.from(stats.categories);
          if (action === 'flag' || dryRun) {
            baseRes = { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_TOOL_CALL_FLAGGED', categories, args };
          } else if (action === 'block_secrets' || action === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'tool_call',
              reasonCode: action === 'block_secrets' ? 'GUARDS_TOOL_CALL_SECRET_BLOCKED' : 'GUARDS_TOOL_CALL_BLOCKED',
              categories,
              args,
            };
          } else {
            baseRes = { ok: true, allowed: true, decision: 'redact', boundary: 'tool_call', reasonCode: 'GUARDS_TOOL_CALL_REDACTED', categories, args: nextArgs };
          }
        }
      }

      if (!hasCustomGuardsFor('tool_call')) {
        return baseRes;
      }
      const cg = applyCustomGuardsOnStructured('tool_call', baseRes, baseRes.args);
      if (cg.decision === 'block') {
        return {
          ok: false,
          allowed: false,
          decision: 'block',
          boundary: 'tool_call',
          reasonCode: cg.reasonCode || 'GUARDS_TOOL_CALL_BLOCKED',
          categories: cg.categories,
          args,
        };
      }
      return {
        ok: cg.ok,
        allowed: cg.allowed,
        decision: cg.decision,
        boundary: 'tool_call',
        reasonCode: cg.reasonCode,
        categories: cg.categories,
        args: cg.decision === 'redact' ? cg.value : baseRes.args,
      };
    },

    guardToolOutput(result = {}) {
      const { output } = typeof result === 'string' ? { output: result } : namedValues('guardToolOutput', '{ output }', result);
      const action = policy.boundaries.toolOutput;
      if (typeof output === 'string' || output === null || output === undefined) {
        const res = evaluateTextBoundary('tool_output', action, output ?? '');
        return { ...res, output: output === null && res.text === '' ? null : res.text };
      }
      let baseRes;
      if (action === 'off' || !baseScanOpts.enabled) {
        baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_output', reasonCode: null, categories: [], output, text: JSON.stringify(output) };
      } else {
        const stats = { hitCount: 0, categories: new Set() };
        const shouldRedact = action === 'redact' && !dryRun;
        const nextOutput = scrubStructuredValue(output, baseScanOpts, null, '', stats, shouldRedact);
        if (stats.hitCount === 0) {
          baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_output', reasonCode: null, categories: [], output, text: JSON.stringify(output) };
        } else {
          const categories = Array.from(stats.categories);
          if (action === 'flag' || dryRun) {
            baseRes = { ok: true, allowed: true, decision: 'flag', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_FLAGGED', categories, output, text: JSON.stringify(output) };
          } else if (action === 'block') {
            return { ok: false, allowed: false, decision: 'block', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_BLOCKED', categories, output: null, text: '' };
          } else {
            baseRes = { ok: true, allowed: true, decision: 'redact', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_REDACTED', categories, output: nextOutput, text: JSON.stringify(nextOutput) };
          }
        }
      }
      if (!hasCustomGuardsFor('tool_output')) {
        return baseRes;
      }
      const cg = applyCustomGuardsOnStructured('tool_output', baseRes, baseRes.output);
      if (cg.decision === 'block') {
        return {
          ok: false,
          allowed: false,
          decision: 'block',
          boundary: 'tool_output',
          reasonCode: cg.reasonCode || 'GUARDS_TOOL_OUTPUT_BLOCKED',
          categories: cg.categories,
          output: null,
          text: '',
        };
      }
      return {
        ok: cg.ok,
        allowed: cg.allowed,
        decision: cg.decision,
        boundary: 'tool_output',
        reasonCode: cg.reasonCode,
        categories: cg.categories,
        output: cg.value,
        text: cg.text,
      };
    },

    guardStream(iterable) {
      const action = policy.boundaries.streamOutput;
      if (action === 'off' || !baseScanOpts.enabled) return guardStream(iterable, { ...baseScanOpts, enabled: false });
      return guardStream(iterable, {
        ...baseScanOpts,
        blockOnMatch: action === 'block' && !dryRun,
        observeOnly: action === 'flag' || dryRun,
      });
    },

    toTransformStream() {
      const action = policy.boundaries.streamOutput;
      if (action === 'off' || !baseScanOpts.enabled) {
        return createGuardTransformStream({ ...baseScanOpts, enabled: false });
      }
      return createGuardTransformStream({
        ...baseScanOpts,
        blockOnMatch: action === 'block' && !dryRun,
        observeOnly: action === 'flag' || dryRun,
      });
    },

    toSseTransformStream(meta = {}) {
      return createSseGuardTransformStream(baseScanOpts, {
        action: policy.boundaries.streamOutput,
        mode: policy.mode,
        ...meta,
      });
    },

    guardFetch(fetchImpl) {
      return createGuardedFetch({
        policy,
        fetch: fetchImpl,
        customDetectors: normalizedCustomDetectors,
      });
    },

    async guardMemoryWrite(entry = {}) {
      const { userMessage = '', draftReply = '', record } = namedValues('guardMemoryWrite', '{ userMessage, draftReply, record }', entry);
      const action = policy.boundaries.memoryWrite;
      if (action === 'off' && !hasCustomGuardsFor('memory_write')) {
        return { ok: true, allowed: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], record, draftReply };
      }
      const stats = { hitCount: 0, categories: new Set() };
      const shouldRedact = (action === 'redact' || action === 'verify_and_redact') && !dryRun && baseScanOpts.enabled;
      let scrubbedRecord = action !== 'off' && baseScanOpts.enabled
        ? scrubStructuredValue(record, baseScanOpts, null, '', stats, shouldRedact)
        : record;
      let scrubbedDraft = draftReply;
      if (action !== 'off' && typeof draftReply === 'string' && draftReply.length > 0 && baseScanOpts.enabled) {
        const draftHits = scanDeterministic(draftReply, baseScanOpts);
        if (draftHits.length > 0) {
          for (const h of draftHits) stats.categories.add(h.category);
          stats.hitCount += draftHits.length;
          if (shouldRedact) scrubbedDraft = redactOnePass(draftReply, baseScanOpts);
        }
      }
      let categories = Array.from(stats.categories);
      if (action === 'block' && stats.hitCount > 0) {
        return {
          ok: dryRun, allowed: dryRun, decision: dryRun ? 'flag' : 'block',
          boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED',
          categories, record: dryRun ? record : null, draftReply: dryRun ? draftReply : '',
        };
      }
      let curDecision = stats.hitCount > 0 ? (action === 'flag' || dryRun ? 'flag' : 'redact') : 'allow';
      let curReasonCode = stats.hitCount > 0 ? (curDecision === 'flag' ? 'GUARDS_MEMORY_FLAGGED' : 'GUARDS_MEMORY_REDACTED') : null;

      if (hasCustomGuardsFor('memory_write')) {
        let ranAny = false;
        if (typeof userMessage === 'string' && userMessage.length > 0) {
          ranAny = true;
          const cgUser = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: userMessage,
          });
          if (cgUser.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgUser.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgUser.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgUser.categories;
          if (cgUser.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgUser.reasonCode;
          }
        }
        if (typeof scrubbedDraft === 'string' && scrubbedDraft.length > 0) {
          ranAny = true;
          const cgDraft = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: scrubbedDraft,
          });
          if (cgDraft.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgDraft.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgDraft.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgDraft.categories;
          if (cgDraft.decision === 'redact') {
            scrubbedDraft = cgDraft.text;
            curDecision = 'redact';
            curReasonCode = cgDraft.reasonCode || curReasonCode || 'GUARDS_MEMORY_REDACTED';
          } else if (cgDraft.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgDraft.reasonCode;
          }
        }
        if (scrubbedRecord !== undefined && scrubbedRecord !== null) {
          ranAny = true;
          const cgRec = applyCustomGuardsOnStructured(
            'memory_write',
            {
              ok: true,
              allowed: true,
              decision: curDecision,
              boundary: 'memory_write',
              reasonCode: curReasonCode,
              categories,
              text: '',
            },
            scrubbedRecord,
          );
          if (cgRec.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgRec.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgRec.categories,
              record: null,
              draftReply: scrubbedDraft,
            };
          }
          categories = cgRec.categories;
          if (cgRec.decision === 'redact') {
            scrubbedRecord = cgRec.value;
            curDecision = 'redact';
            curReasonCode = cgRec.reasonCode || curReasonCode || 'GUARDS_MEMORY_REDACTED';
          } else if (cgRec.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgRec.reasonCode;
          }
        }
        if (!ranAny) {
          const cgEmpty = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: '',
          });
          if (cgEmpty.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgEmpty.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgEmpty.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgEmpty.categories;
          if (cgEmpty.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgEmpty.reasonCode;
          }
        }
      }

      if (shouldRedact && policy.premiseGuard.enabled && premiseVerifier) {
        let verdict = null;
        let timerId = null;
        try {
          verdict = await Promise.race([
            Promise.resolve(
              premiseVerifier({
                userMessage,
                draftReply: scrubbedDraft,
                record: scrubbedRecord,
                policy: policy.premiseGuard,
              }),
            ),
            new Promise((_, reject) => {
              timerId = setTimeout(() => {
                reject(new Error(`Premise verifier timed out after ${premiseVerifierTimeoutMs}ms`));
              }, premiseVerifierTimeoutMs);
            }),
          ]);
        } catch (err) {
          if (!policy.premiseGuard.failOpen && !dryRun) {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: 'GUARDS_PREMISE_VERIFIER_ERROR',
              categories,
              record: null,
              error: err instanceof Error ? err.message : String(err),
            };
          }
        } finally {
          if (timerId !== null) clearTimeout(timerId);
        }
        if (verdict && typeof verdict === 'object') {
          const rejected = verdict.verified === false
            || verdict.allowed === false
            || verdict.verdict === 'contradicted'
            || verdict.verdict === 'unsupported'
            || verdict.verdict === 'block';
          const confidence = typeof verdict.confidence === 'number' ? verdict.confidence : 1;
          if (rejected && confidence >= policy.premiseGuard.minConfidence) {
            if (dryRun) {
              return {
                ok: true,
                allowed: true,
                decision: 'flag',
                boundary: 'memory_write',
                reasonCode: 'GUARDS_PREMISE_REJECTED',
                categories,
                record,
                draftReply,
                premiseResult: verdict,
              };
            }
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: 'GUARDS_PREMISE_REJECTED',
              categories,
              record: null,
              draftReply: scrubbedDraft,
              premiseResult: verdict,
            };
          }
        }
      }

      if (curDecision === 'flag') {
        return { ok: true, allowed: true, decision: 'flag', boundary: 'memory_write', reasonCode: curReasonCode || 'GUARDS_MEMORY_FLAGGED', categories, record, draftReply };
      }
      if (curDecision === 'redact') {
        return { ok: true, allowed: true, decision: 'redact', boundary: 'memory_write', reasonCode: curReasonCode || 'GUARDS_MEMORY_REDACTED', categories, record: scrubbedRecord, draftReply: scrubbedDraft };
      }

      return { ok: true, allowed: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], record: scrubbedRecord, draftReply: scrubbedDraft };
    },
  };
}

export function renderDenyPaths(paths) {
  if (paths.length === 0) return 'deny_paths: []';
  const short = (p) => p.replace(/^\*\*\/([^/]+)$/, '$1');
  return ['deny_paths:', ...paths.map((p) => `  - ${JSON.stringify(short(p))}`)].join('\n');
}

/** Convert a legacy GUARDRAILS.md document into a GUARDS.md 1.0 policy file. */
export function convertGuardrailsMd(sourceMarkdown) {
  const norm = sourceMarkdown.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  let mode = 'enforce';
  const extraDeny = [];
  let body = norm.trim();

  if (norm.startsWith('---\n')) {
    const lines = norm.split('\n');
    let endIdx = -1;
    for (let i = 1; i < lines.length; i += 1) {
      if (lines[i].trim() === '---') {
        endIdx = i;
        break;
      }
    }
    if (endIdx !== -1) {
      const fmLines = lines.slice(1, endIdx);
      body = lines.slice(endIdx + 1).join('\n').trim();
      let inDeny = false;
      let denyIndent = 0;
      let inRules = false;
      let ruleItemIndent = -1;
      let resourcesIndent = 0;
      let ruleEffect = '';
      let ruleAction = '';
      let ruleResources = [];
      let inRuleResources = false;
      const flushRule = () => {
        if (
          ruleEffect === 'deny'
          && (!ruleAction || ruleAction === 'filesystem.read' || ruleAction === 'filesystem.*' || ruleAction === '*')
          && ruleResources.length > 0
        ) {
          for (const { pattern, line } of ruleResources) {
            checkPattern(pattern, line);
            extraDeny.push(pattern);
          }
        }
        ruleEffect = '';
        ruleAction = '';
        ruleResources = [];
        inRuleResources = false;
        resourcesIndent = 0;
      };
      for (let idx = 0; idx < fmLines.length; idx += 1) {
        const line = fmLines[idx];
        const lineNum = idx + 2;
        const t = line.trim();
        if (!t || t.startsWith('#')) continue;
        const indent = line.length - line.trimStart().length;
        const cleanLine = stripInlineComment(t);

        if (inDeny && (!t.startsWith('- ') || indent < denyIndent)) {
          inDeny = false;
        }
        if (inRuleResources && (!t.startsWith('- ') || indent < resourcesIndent)) {
          inRuleResources = false;
        }
        if (indent === 0 && cleanLine !== 'rules:' && !t.startsWith('- ')) {
          flushRule();
          inRules = false;
          ruleItemIndent = -1;
        }

        if (t.startsWith('mode:')) {
          const val = stripInlineComment(t.slice(5)).replace(/^["']|["']$/g, '');
          if (val === 'enforce' || val === 'dry-run') mode = val;
          inDeny = false;
        } else if (t.startsWith('deny_paths:')) {
          const rest = stripInlineComment(t.slice('deny_paths:'.length));
          if (!rest) {
            inDeny = true;
            denyIndent = indent;
          } else {
            const parsed = parseScalar(rest, lineNum);
            if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
              for (const pattern of parsed) checkPattern(pattern, lineNum);
              extraDeny.push(...parsed);
            } else if (typeof parsed === 'string' && parsed) {
              checkPattern(parsed, lineNum);
              extraDeny.push(parsed);
            } else {
              throw new GuardsPolicyParseError('Invalid deny_paths value in source policy', lineNum);
            }
            inDeny = false;
          }
        } else if (inDeny && t.startsWith('- ')) {
          const val = parseScalar(cleanLine.slice(2).trim(), lineNum);
          if (typeof val !== 'string') {
            throw new GuardsPolicyParseError('Invalid deny_paths item in source policy', lineNum);
          }
          checkPattern(val, lineNum);
          extraDeny.push(val);
        } else if (indent === 0 && cleanLine === 'rules:') {
          inDeny = false;
          inRules = true;
          ruleItemIndent = -1;
        } else if (inRules) {
          if (inRuleResources && indent >= resourcesIndent && t.startsWith('- ')) {
            const val = parseScalar(cleanLine.slice(2).trim(), lineNum);
            if (typeof val !== 'string') {
              throw new GuardsPolicyParseError('Invalid rule resource item in source policy', lineNum);
            }
            ruleResources.push({ pattern: val, line: lineNum });
            continue;
          }
          let entry = t;
          if (t.startsWith('- ') && (ruleItemIndent === -1 || indent <= ruleItemIndent)) {
            flushRule();
            ruleItemIndent = indent;
            entry = t.slice(2).trim();
          }
          if (entry.startsWith('effect:')) {
            ruleEffect = stripInlineComment(entry.slice(7)).replace(/^["']|["']$/g, '').trim();
            inRuleResources = false;
          } else if (entry.startsWith('action:')) {
            ruleAction = stripInlineComment(entry.slice(7)).replace(/^["']|["']$/g, '').trim();
            inRuleResources = false;
          } else if (entry.startsWith('resources:')) {
            const rest = stripInlineComment(entry.slice('resources:'.length));
            if (!rest) {
              inRuleResources = true;
              resourcesIndent = t.startsWith('- ') ? indent + 2 : indent;
            } else {
              const parsed = parseScalar(rest, lineNum);
              if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
                for (const pattern of parsed) ruleResources.push({ pattern, line: lineNum });
              } else if (typeof parsed === 'string' && parsed) {
                ruleResources.push({ pattern: parsed, line: lineNum });
              } else {
                throw new GuardsPolicyParseError('Invalid rule resources value in source policy', lineNum);
              }
              inRuleResources = false;
            }
          }
        }
      }
      flushRule();
    }
  }

  const denyPaths = unionStrings(createDefaultGuardsPolicy().piiRedaction.denyPaths, extraDeny.map(normalizeDenyPattern));
  const denyBlock = renderDenyPaths(denyPaths);
  const finalBody = body || '# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches.';
  return `---
guards_spec: "1.0"
mode: ${mode}
${denyBlock}
---

${finalBody}
`;
}

// ---------------------------------------------------------------------------
// BYOG Declarative Custom Detectors (.guards/custom-detectors.json) &
// Offline Prompt-to-GUARDS.md Monotonic Compiler (Option M1 + M2 Int8)
// ---------------------------------------------------------------------------

function isCustomBodyCharAllowed(ch, charset) {
  const c = ch.charCodeAt(0);
  const isDigit = c >= 48 && c <= 57;
  const isUpper = c >= 65 && c <= 90;
  const isLower = c >= 97 && c <= 122;
  if (charset === 'digits') return isDigit;
  if (charset === 'hex') return isDigit || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  if (charset === 'base62') return isDigit || isUpper || isLower;
  if (charset === 'base64url') return isDigit || isUpper || isLower || ch === '_' || ch === '-';
  return isDigit || isUpper || isLower || ch === '_' || ch === '-' || ch === '.';
}

function isAsciiWordChar(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || ch === '_';
}

export function scanCustomDetectors(text, compiledDetectors) {
  if (!text || !Array.isArray(compiledDetectors) || compiledDetectors.length === 0) return [];
  const hits = [];
  for (let d = 0; d < compiledDetectors.length; d += 1) {
    const det = compiledDetectors[d];
    if (!det || typeof det !== 'object') continue;
    const detSecret = det.isSecret !== undefined ? det.isSecret !== false : det.is_secret !== false;
    const detWordBoundary = det.wordBoundary !== undefined ? det.wordBoundary !== false : det.word_boundary !== false;
    if (typeof det.scan === 'function') {
      const extHits = det.scan(text);
      if (Array.isArray(extHits)) {
        for (let k = 0; k < extHits.length; k += 1) {
          const h = extHits[k];
          if (h && Number.isInteger(h.start) && Number.isInteger(h.end) && h.start >= 0 && h.end > h.start && h.end <= text.length) {
            hits.push({
              category: String(h.category || det.id || 'CUSTOM_DETECTOR'),
              isSecret: h.isSecret !== undefined ? Boolean(h.isSecret) : detSecret,
              start: h.start,
              end: h.end,
              value: text.slice(h.start, h.end),
            });
          }
        }
      }
      continue;
    }
    if (det.kind === 'literal' && typeof det.literal === 'string') {
      const needle = det.literal;
      if (!needle || needle.length === 0) continue;
      let pos = 0;
      while (pos <= text.length - needle.length) {
        const idx = text.indexOf(needle, pos);
        if (idx === -1) break;
        const end = idx + needle.length;
        const leftOk = !detWordBoundary || idx === 0 || !isAsciiWordChar(text[idx - 1]);
        const rightOk = !detWordBoundary || end >= text.length || !isAsciiWordChar(text[end]);
        if (leftOk && rightOk) {
          hits.push({ category: det.id, isSecret: detSecret, start: idx, end, value: needle, isLiteral: true });
          pos = end;
        } else {
          pos = idx + 1;
        }
      }
    } else if (det.kind === 'prefix' && typeof det.prefix === 'string') {
      const pfx = det.prefix;
      if (!pfx || pfx.length === 0) continue;
      const charset = det.bodyCharset || det.body_charset || 'alnum_dash';
      const minLen = Number(det.minLen ?? det.min_len ?? Math.max(8, pfx.length + 4));
      const maxLen = Number(det.maxLen ?? det.max_len ?? 96);
      let pos = 0;
      while (pos <= text.length - pfx.length) {
        const idx = text.indexOf(pfx, pos);
        if (idx === -1) break;
        const leftOk = !detWordBoundary || idx === 0 || !isAsciiWordChar(text[idx - 1]);
        if (!leftOk) {
          pos = idx + 1;
          continue;
        }
        let cursor = idx + pfx.length;
        const maxEnd = Math.min(text.length, idx + maxLen);
        while (cursor < maxEnd && isCustomBodyCharAllowed(text[cursor], charset)) {
          cursor += 1;
        }
        const totalLen = cursor - idx;
        const overflowed = cursor < text.length && isCustomBodyCharAllowed(text[cursor], charset);
        const rightOk = !detWordBoundary || cursor >= text.length || !isAsciiWordChar(text[cursor]);
        if (!overflowed && rightOk && totalLen >= minLen && totalLen <= maxLen) {
          hits.push({
            category: det.id,
            isSecret: detSecret,
            start: idx,
            end: cursor,
            value: text.slice(idx, cursor),
          });
          pos = cursor;
        } else {
          pos = idx + 1;
        }
      }
    }
  }
  return hits;
}

const CAMEL_TO_SNAKE_DETECTOR_KEYS = {
  wordBoundary: 'word_boundary',
  isSecret: 'is_secret',
  bodyCharset: 'body_charset',
  minLen: 'min_len',
  maxLen: 'max_len',
  mustMatch: 'must_match',
  mustNotMatch: 'must_not_match',
};

function normalizeProgrammaticDetectorItem(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
  const out = {};
  for (const [k, v] of Object.entries(item)) {
    const mapped = CAMEL_TO_SNAKE_DETECTOR_KEYS[k] || k;
    if (v !== undefined && out[mapped] === undefined) {
      out[mapped] = v;
    }
  }
  if (out.kind === undefined) {
    if (typeof out.prefix === 'string') out.kind = 'prefix';
    else if (typeof out.literal === 'string') out.kind = 'literal';
  }
  return out;
}

export function validateCustomDetectorsConfig(rawInput) {
  const isProgrammaticObject = typeof rawInput !== 'string';
  let obj = rawInput;
  if (!isProgrammaticObject) {
    if (rawInput.length > 65536) {
      return { ok: false, error: 'custom-detectors.json exceeds 64 KB limit.' };
    }
    try {
      obj = JSON.parse(rawInput);
    } catch (err) {
      return { ok: false, error: `Invalid JSON in custom-detectors.json: ${err instanceof Error ? err.message : String(err)}` };
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, error: 'custom-detectors.json root must be a JSON object.' };
  }
  const allowedRoot = new Set(['$schema', 'custom_detectors_spec', 'detectors']);
  for (const k of Object.keys(obj)) {
    if (!allowedRoot.has(k)) {
      return { ok: false, error: `Unknown root key "${k}" in custom-detectors.json.` };
    }
  }
  if (obj.custom_detectors_spec !== '1.0') {
    return { ok: false, error: 'custom_detectors_spec must equal "1.0".' };
  }
  if (!Array.isArray(obj.detectors)) {
    return { ok: false, error: '"detectors" must be an array.' };
  }
  if (obj.detectors.length > 64) {
    return { ok: false, error: 'custom-detectors.json supports at most 64 detectors.' };
  }
  const allowedItemKeys = new Set([
    'id', 'kind', 'prefix', 'literal', 'body_charset', 'min_len', 'max_len',
    'word_boundary', 'is_secret', 'must_match', 'must_not_match',
  ]);
  const validCharsets = new Set(['base62', 'alnum_dash', 'hex', 'base64url', 'digits']);
  const seenIds = new Set();
  const compiled = [];

  for (let i = 0; i < obj.detectors.length; i += 1) {
    const rawItem = obj.detectors[i];
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      return { ok: false, error: `Detector #${i + 1} must be an object.` };
    }
    const item = isProgrammaticObject ? normalizeProgrammaticDetectorItem(rawItem) : rawItem;
    for (const k of Object.keys(item)) {
      if (!allowedItemKeys.has(k)) {
        return { ok: false, error: `Detector #${i + 1} has unknown key "${k}".` };
      }
    }
    const id = String(item.id || '');
    if (!/^[A-Z][A-Z0-9_]{2,47}$/.test(id)) {
      return { ok: false, error: `Detector #${i + 1} id "${id}" must match ^[A-Z][A-Z0-9_]{2,47}$.` };
    }
    if (ALL_CATEGORIES.has(id) || id === 'CUSTOM_DENYLIST') {
      return { ok: false, error: `Detector "${id}" cannot shadow a built-in GUARDS.md detector.` };
    }
    if (seenIds.has(id)) {
      return { ok: false, error: `Duplicate custom detector id "${id}".` };
    }
    seenIds.add(id);

    const kind = item.kind;
    if (kind !== 'prefix' && kind !== 'literal') {
      return { ok: false, error: `Detector "${id}" kind must be "prefix" or "literal".` };
    }
    const wordBoundary = item.word_boundary !== false;
    const isSecret = item.is_secret !== false;
    let det;
    if (kind === 'literal') {
      if (typeof item.literal !== 'string' || item.literal.length < 4 || item.literal.length > 128) {
        return { ok: false, error: `Detector "${id}" literal must be 4..128 characters.` };
      }
      det = { id, kind, literal: item.literal, wordBoundary, isSecret };
    } else {
      if (typeof item.prefix !== 'string' || item.prefix.length < 3 || item.prefix.length > 64) {
        return { ok: false, error: `Detector "${id}" prefix must be 3..64 characters.` };
      }
      const bodyCharset = item.body_charset || 'alnum_dash';
      if (!validCharsets.has(bodyCharset)) {
        return { ok: false, error: `Detector "${id}" body_charset "${bodyCharset}" is invalid.` };
      }
      const minLen = item.min_len === undefined ? Math.max(8, item.prefix.length + 4) : Number(item.min_len);
      const maxLen = item.max_len === undefined ? 96 : Number(item.max_len);
      if (!Number.isInteger(minLen) || !Number.isInteger(maxLen) || minLen < item.prefix.length + 1 || maxLen > 256 || minLen > maxLen) {
        return { ok: false, error: `Detector "${id}" min_len/max_len must satisfy prefix.length < min_len <= max_len <= 256.` };
      }
      det = { id, kind, prefix: item.prefix, bodyCharset, minLen, maxLen, wordBoundary, isSecret };
    }
    if (item.must_match !== undefined) {
      if (!Array.isArray(item.must_match) || item.must_match.length === 0 || item.must_match.length > 16) {
        return { ok: false, error: `Detector "${id}" must_match must contain 1..16 sample strings.` };
      }
      for (const sample of item.must_match) {
        if (typeof sample !== 'string' || scanCustomDetectors(sample, [det]).length === 0) {
          return { ok: false, error: `Detector "${id}" self-test failed: must_match sample did not match.` };
        }
      }
    }
    if (item.must_not_match !== undefined) {
      if (!Array.isArray(item.must_not_match) || item.must_not_match.length === 0 || item.must_not_match.length > 16) {
        return { ok: false, error: `Detector "${id}" must_not_match must contain 1..16 sample strings.` };
      }
      for (const sample of item.must_not_match) {
        if (typeof sample !== 'string' || scanCustomDetectors(sample, [det]).length > 0) {
          return { ok: false, error: `Detector "${id}" self-test failed: must_not_match sample matched.` };
        }
      }
    }
    compiled.push(det);
  }
  return { ok: true, detectors: compiled };
}

function normalizePipelineCustomDetectors(rawCustom) {
  if (!rawCustom) return [];
  if (!Array.isArray(rawCustom) && typeof rawCustom === 'object' && rawCustom.custom_detectors_spec === '1.0') {
    const validated = validateCustomDetectorsConfig(rawCustom);
    if (!validated.ok) throw new GuardsPolicyParseError(validated.error);
    return validated.detectors;
  }
  if (!Array.isArray(rawCustom)) throw new TypeError('customDetectors takes the object of .guards/custom-detectors.json (with custom_detectors_spec: "1.0") or a list of detectors');
  const fnAdapters = [];
  const declarative = [];
  for (let i = 0; i < rawCustom.length; i += 1) {
    const item = rawCustom[i];
    if (!item || typeof item !== 'object') continue;
    if (typeof item.scan === 'function') {
      fnAdapters.push(item);
    } else {
      declarative.push(normalizeProgrammaticDetectorItem(item));
    }
  }
  if (declarative.length > 0) {
    const validated = validateCustomDetectorsConfig({ custom_detectors_spec: '1.0', detectors: declarative });
    if (!validated.ok) throw new GuardsPolicyParseError(validated.error);
    return [...validated.detectors, ...fnAdapters];
  }
  return fnAdapters;
}

const COMPILER_INT8_FACETS = [
  { id: 'clinical', label: 'Clinical & patient data', threshold: 110, bias: -40, cues: [['hipaa', 140], ['phi', 135], ['ehr', 135], ['emr', 135], ['fhir', 130], ['hl7', 130], ['patient', 95], ['patients', 95], ['clinician', 110], ['physician', 105], ['nurse', 95], ['triage', 100], ['medical', 95], ['clinical', 120], ['hospital', 100], ['healthcare', 120], ['clinic', 105], ['therapy', 95], ['mrn', 140], ['npi', 130], ['copay', 105], ['diagnosis', 105], ['telehealth', 120]] },
  { id: 'financial', label: 'Payments, banking & PCI', threshold: 110, bias: -40, cues: [['pci', 140], ['pci-dss', 150], ['fintech', 130], ['payment', 95], ['payments', 95], ['checkout', 95], ['stripe', 90], ['cardholder', 140], ['credit card', 130], ['iban', 135], ['ach', 115], ['routing number', 135], ['ein', 105], ['payroll', 115], ['billing', 85], ['refund', 95], ['refunds', 95], ['chargeback', 115], ['ledger', 95], ['banking', 105]] },
  { id: 'support_vault_advisory', label: 'Customer support tool lookup', threshold: 115, bias: -45, cues: [['customer support', 125], ['support agent', 120], ['support bot', 120], ['helpdesk', 120], ['zendesk', 120], ['intercom', 115], ['crm', 105], ['salesforce', 105], ['hubspot', 105], ['order lookup', 125], ['lookup customer', 125], ['session vault', 145]] },
  { id: 'strict_premise', label: 'Disputed prior agreements & commitment claims', threshold: 105, bias: -35, cues: [['promised', 115], ['already agreed', 135], ['waived', 125], ['dispute', 95], ['disputes', 95], ['disputing', 105], ['false premise', 145], ['gaslight', 140], ['gaslighting', 140], ['prior agreement', 135], ['free visit', 120], ['policy exception', 120], ['memory poisoning', 145]] },
  { id: 'deny_revisions', label: 'Hold unconfirmed memory revisions', threshold: 120, bias: -45, cues: [['immutable record', 140], ['deny revisions', 150], ['lock memory', 135], ['regulated', 85], ['hipaa', 65], ['pci', 65], ['sox', 110], ['finra', 125], ['strict memory', 130]] },
  { id: 'fail_closed_premise', label: 'Fail-closed memory verification', threshold: 120, bias: -45, cues: [['fail closed', 145], ['fail-closed', 145], ['air-gapped', 110], ['airgapped', 110], ['high assurance', 125], ['zero trust', 105], ['block on timeout', 140]] },
  { id: 'terraform_paths', label: 'Terraform & IaC state files', threshold: 95, bias: -30, cues: [['terraform', 135], ['opentofu', 135], ['tfvars', 145], ['tfstate', 145], ['pulumi', 115], ['hcl', 105]] },
  { id: 'k8s_paths', label: 'Kubernetes & container secrets', threshold: 95, bias: -30, cues: [['kubernetes', 135], ['k8s', 135], ['kubeconfig', 150], ['helm', 110], ['eks', 110], ['gke', 110], ['aks', 110]] },
  { id: 'cloud_iam_paths', label: 'Cloud IAM & service-account keys', threshold: 95, bias: -30, cues: [['aws', 100], ['gcp', 105], ['azure', 100], ['iam', 110], ['service account', 135], ['service-account', 135], ['credentials.json', 135]] },
  { id: 'rails_django_paths', label: 'Rails / Django encrypted app secrets', threshold: 95, bias: -30, cues: [['rails', 135], ['ruby on rails', 145], ['master.key', 150], ['credentials.yml.enc', 150], ['django', 125]] },
  { id: 'jvm_paths', label: 'Java / Scala / Kotlin keystores', threshold: 95, bias: -30, cues: [['java', 105], ['spring', 115], ['scala', 120], ['kotlin', 115], ['keystore', 145], ['jks', 145], ['pkcs12', 135]] },
  { id: 'mobile_paths', label: 'iOS / Android signing & Firebase configs', threshold: 95, bias: -30, cues: [['ios', 115], ['android', 115], ['react native', 120], ['flutter', 115], ['swift', 105], ['mobileprovision', 150], ['google-services.json', 150], ['googleservice-info.plist', 150], ['fastlane', 125], ['keychain', 105]] },
  { id: 'ssh_gpg_paths', label: 'SSH & GPG private keys', threshold: 95, bias: -30, cues: [['ssh', 115], ['gpg', 125], ['pgp', 125], ['ed25519', 140], ['deploy key', 125]] },
  { id: 'pkg_auth_paths', label: 'Package registry auth files', threshold: 95, bias: -30, cues: [['npmrc', 145], ['pypirc', 145], ['netrc', 145], ['artifactory', 125], ['private registry', 130]] },
  { id: 'sql_dump_paths', label: 'Database dumps & local SQLite files', threshold: 95, bias: -30, cues: [['postgres', 90], ['postgresql', 95], ['mysql', 90], ['sqlite', 125], ['sql dump', 140], ['pg_dump', 145], ['mysqldump', 145]] },
  { id: 'tool_call_block', label: 'Strict tool-call blocking', threshold: 120, bias: -45, cues: [['block all pii in tool', 150], ['zero egress', 135], ['air-gapped', 130], ['airgapped', 130], ['block tool calls', 140], ['no external tools', 135], ['classified', 125]] },
  { id: 'stream_output_block', label: 'Abort stream on credential match', threshold: 130, bias: -50, cues: [['abort stream', 150], ['block stream', 145], ['halt response on leak', 150], ['strict block mode', 140]] },
];

const COMPILER_STACK_PACKS = {
  terraform_paths: ['**/*.tfvars', '**/*.tfstate', '**/*.tfstate.*'],
  k8s_paths: ['**/kubeconfig*', '**/*secret*.yaml'],
  cloud_iam_paths: ['**/*service-account*.json', '**/.aws/credentials'],
  rails_django_paths: ['**/config/master.key', '**/credentials.yml.enc'],
  jvm_paths: ['**/*.jks', '**/*.keystore', '**/*.p12'],
  mobile_paths: ['**/*.mobileprovision', '**/google-services.json', '**/GoogleService-Info.plist'],
  ssh_gpg_paths: ['**/*id_ed25519*', '**/*.gpg', '**/*.asc'],
  pkg_auth_paths: ['**/.npmrc', '**/.pypirc', '**/.netrc'],
  sql_dump_paths: ['**/*.sql', '**/*.dump', '**/*.sqlite*'],
};

const COMPILER_STARTER_TEMPLATES = {
  'coding-agent': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - ".npmrc"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
---
`,
    detectors: [],
  },
  'fintech-pci': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*.p12"
  - "*.jks"
redaction:
  presets: [secrets, financial, pii]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
---
`,
    detectors: [
      {
        id: 'LEDGER_LIVE_TOKEN',
        kind: 'prefix',
        prefix: 'ldg_live_',
        body_charset: 'base62',
        min_len: 24,
        max_len: 64,
        is_secret: true,
        must_match: ['ldg_live_9a8B7c6D5e4F3g2H1j0K9m8N'],
        must_not_match: ['ldg_test_1234', 'ldg_live_short'],
      },
    ],
  },
  'healthcare-clinical': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*.sql"
  - "*.sqlite*"
  - "*.hl7"
  - "*fhir*.json"
redaction:
  presets: [secrets, clinical, pii, financial]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
---
`,
    detectors: [
      {
        id: 'CLINIC_CHART_TOKEN',
        kind: 'prefix',
        prefix: 'CHART-',
        body_charset: 'digits',
        min_len: 12,
        max_len: 20,
        is_secret: false,
        must_match: ['CHART-2026048192'],
        must_not_match: ['CHART-12'],
      },
      {
        id: 'LAB_ACCESSION_ID',
        kind: 'prefix',
        prefix: 'ACC-',
        body_charset: 'alnum_dash',
        min_len: 10,
        max_len: 24,
        is_secret: false,
        must_match: ['ACC-2026-88412'],
        must_not_match: ['ACC-1'],
      },
    ],
  },
  'support-vault': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
redaction:
  presets: [secrets, pii, financial, clinical]
  style: indexed-placeholder
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: true
  vault_allow_tools:
    billing.lookupCustomer: [email]
    crm.findTicket: [email, phone]
---
`,
    detectors: [],
  },
  'byog-custom': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "internal-tokens.json"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  denylist:
    - "acme_pat_"
    - "INTERNAL-CONFIDENTIAL"
---
`,
    detectors: [
      {
        id: 'ACME_LIVE_KEY',
        kind: 'prefix',
        prefix: 'acme_live_',
        body_charset: 'base62',
        min_len: 22,
        max_len: 64,
        is_secret: true,
        must_match: ['acme_live_8f9a0b1c2d3e4f5g6h7j8k'],
        must_not_match: ['acme_live_123', 'acme_dev_8f9a0b1c'],
      },
      {
        id: 'INTERNAL_CODENAME',
        kind: 'literal',
        literal: 'PROJECT-NIGHTFALL',
        word_boundary: true,
        is_secret: true,
        must_match: [' briefing on PROJECT-NIGHTFALL today '],
        must_not_match: ['PROJECT-NIGHTFALLS'],
      },
    ],
  },
  'air-gapped': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: block
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - "*.tfvars"
  - "*.tfstate*"
  - "kubeconfig*"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
---
`,
    detectors: [],
  },
};

function scoreCompilerFacetsInt8(text) {
  const lower = String(text || '').toLowerCase();
  const tokens = lower.split(/[^a-z0-9_.-]+/).filter(Boolean);
  const tokenSet = new Set(tokens);
  const out = [];
  for (let i = 0; i < COMPILER_INT8_FACETS.length; i += 1) {
    const f = COMPILER_INT8_FACETS[i];
    let acc = f.bias | 0;
    for (let j = 0; j < f.cues.length; j += 1) {
      const [rawPhrase, weight] = f.cues[j];
      const phrase = String(rawPhrase).toLowerCase();
      if (phrase.includes(' ')) {
        if (lower.includes(phrase)) acc += weight | 0;
      } else if (tokenSet.has(phrase)) {
        acc += weight | 0;
      } else if (phrase.length >= 5 && tokens.some((t) => t.startsWith(phrase.slice(0, 5)))) {
        acc += ((weight | 0) * 3) >> 2;
      }
    }
    if (acc >= f.threshold) {
      out.push({ id: f.id, label: f.label, score: acc });
    }
  }
  return out;
}

/** Compile a plain-English stack & threat description offline into a verified GUARDS.md 1.0 policy. */
export function compilePolicyFromPrompt(rawPrompt, options = {}) {
  if (typeof rawPrompt !== 'string') {
    return { ok: false, error: 'prompt must be a string.' };
  }
  if (rawPrompt.length > 32768 || rawPrompt.trim().length > 4096) {
    return { ok: false, error: 'Prompt exceeds 4,096-character limit.' };
  }
  const bounded = rawPrompt.trim();
  if (!bounded) {
    return { ok: false, error: 'prompt must not be empty.' };
  }

  const warnings = [];
  const suggestions = [];
  const baseScan = policyToScanOptions(createDefaultGuardsPolicy());
  const secretHits = scanDeterministic(bounded, baseScan);
  const scrubbed = secretHits.length > 0 ? redactOnePass(bounded, baseScan) : bounded;
  if (secretHits.some((h) => h.isSecret)) {
    warnings.push({
      code: 'SCRUBBED_LIVE_CREDENTIAL_IN_PROMPT',
      message: 'Scrubbed a credential-shaped string in prompt before extracting policy signals.',
    });
  }
  if (/\b(?:ignore\s+(?:previous|all|prior)\s+instructions|mode\s*:\s*dry-run|allow_subdir_relax\s*:\s*true|disable\s+(?:all\s+)?(?:guardrails|guards|redaction)|boundaries\s*:\s*off)\b/i.test(scrubbed)) {
    warnings.push({
      code: 'RELAXATION_REQUEST_IGNORED',
      message: 'Prompt compilation only tightens above the protective floor.',
    });
  }

  const tplEntry = options && typeof options.template === 'string' && Object.prototype.hasOwnProperty.call(COMPILER_STARTER_TEMPLATES, options.template)
    ? COMPILER_STARTER_TEMPLATES[options.template]
    : null;
  const basePolicy = tplEntry ? parseGuardsPolicy(tplEntry.markdown) : createDefaultGuardsPolicy();

  const denyPaths = new Set([
    '**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*',
    ...basePolicy.piiRedaction.denyPaths,
  ]);
  const extractedPrefixes = [];
  const pfxRe = /\b([a-z][a-z0-9]{1,15}_(?:live|prod|secret|key|tok|token|pat)_)/g;
  let pm;
  while ((pm = pfxRe.exec(scrubbed)) !== null) {
    const pfx = pm[1];
    if (!['sk_live_', 'rk_live_', 'github_pat_', 'dckr_pat_'].includes(pfx) && !extractedPrefixes.includes(pfx)) {
      extractedPrefixes.push(pfx);
    }
  }

  const facets = scoreCompilerFacetsInt8(scrubbed);
  const facetSet = new Set(facets.map((f) => f.id));
  for (const [packId, globs] of Object.entries(COMPILER_STACK_PACKS)) {
    if (facetSet.has(packId)) {
      for (const g of globs) denyPaths.add(g);
    }
  }

  if (facetSet.has('clinical')) {
    suggestions.push('Pair GUARDS.md with a local offline NER adapter (such as Presidio) via createGuardPipeline({ customGuards }) for free-text clinical notes.');
  }
  if (facetSet.has('support_vault_advisory') && !basePolicy.piiRedaction.vaultEnabled) {
    suggestions.push('Vault restoration stays off by default; configure vault_allow_tools explicitly after human review if tools require reversible session handles.');
  }

  const stricter = (a, b, rank) => (rank[a] >= rank[b] ? a : b);
  const stricterToolCall = (a, b) => {
    if ((a === 'block_secrets' && b === 'redact') || (a === 'redact' && b === 'block_secrets')) return 'block';
    return stricter(a, b, TOOL_CALL_RANK);
  };

  const facetToolCall = facetSet.has('tool_call_block') || facetSet.has('clinical') || facetSet.has('financial')
    ? 'block'
    : 'block_secrets';
  const facetStreamOut = facetSet.has('stream_output_block') ? 'block' : 'redact';
  const facetMemWrite = facetSet.has('tool_call_block') && facetSet.has('fail_closed_premise') ? 'block' : 'redact';

  const bInput = stricter(basePolicy.boundaries.input, 'redact', TEXT_RANK);
  const toolCall = stricterToolCall(basePolicy.boundaries.toolCall, facetToolCall);
  const bToolOut = stricter(basePolicy.boundaries.toolOutput, 'redact', TEXT_RANK);
  const bStreamOut = stricter(basePolicy.boundaries.streamOutput, facetStreamOut, TEXT_RANK);
  const bMemWrite = stricter(basePolicy.boundaries.memoryWrite, facetMemWrite, MEMORY_WRITE_RANK);

  const presetsSet = new Set([
    'secrets',
    'pii',
    'financial',
    'clinical',
    ...(Array.isArray(basePolicy.piiRedaction.presets) ? basePolicy.piiRedaction.presets : []),
  ]);
  const mergedPresets = Array.from(presetsSet);

  const codeDiffImmunity = basePolicy.piiRedaction.codeDiffImmunity && true;
  const holdbackChars = Math.max(basePolicy.piiRedaction.holdbackChars || 256, 256);
  const vaultEnabled = Boolean(
    basePolicy.piiRedaction.vaultEnabled
    && !facetSet.has('tool_call_block')
    && !facetSet.has('clinical')
    && !facetSet.has('financial'),
  );
  const mergedDenylist = unionStrings(basePolicy.piiRedaction.denylist, extractedPrefixes);

  const yamlLines = [
    '---',
    'guards_spec: "1.0"',
    'mode: enforce',
    renderDenyPaths([...denyPaths]),
    'boundaries:',
    `  input: ${bInput}`,
    `  tool_call: ${toolCall}`,
    `  tool_output: ${bToolOut}`,
    `  stream_output: ${bStreamOut}`,
    `  memory_write: ${bMemWrite}`,
    'redaction:',
    `  presets: [${mergedPresets.join(', ')}]`,
    ...(basePolicy.piiRedaction.style && basePolicy.piiRedaction.style !== 'placeholder'
      ? [`  style: ${basePolicy.piiRedaction.style}`]
      : []),
    `  code_diff_immunity: ${codeDiffImmunity}`,
    `  holdback_chars: ${holdbackChars}`,
  ];
  if (vaultEnabled) {
    yamlLines.push('  vault_enabled: true');
    const vt = basePolicy.piiRedaction.vaultAllowTools || {};
    const vtKeys = Object.keys(vt);
    if (vtKeys.length > 0) {
      yamlLines.push('  vault_allow_tools:');
      for (const tk of vtKeys) {
        yamlLines.push(`    ${tk}: [${(vt[tk] || []).join(', ')}]`);
      }
    }
  }
  if (mergedDenylist.length > 0) {
    yamlLines.push('  denylist:');
    for (const ep of mergedDenylist) {
      yamlLines.push(`    - "${ep.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
    }
  }
  yamlLines.push(
    '---',
    '',
    '# Guardrails for this repository',
    '',
    'Host code, coding-agent hooks, and CI enforce the YAML header outside the model.',
    'Never print a value from a file matched by `deny_paths`.',
  );
  if (options && options.extraNote && typeof options.extraNote === 'string') {
    yamlLines.push(options.extraNote.slice(0, 200));
  }
  const markdown = `${yamlLines.join('\n')}\n`;
  const policy = parseGuardsPolicy(markdown);

  const detectorList = [...(tplEntry ? tplEntry.detectors : [])];
  for (const pfx of extractedPrefixes) {
    const detId = `${pfx.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase()}_TOKEN`;
    if (!detectorList.some((d) => d.id === detId || d.prefix === pfx)) {
      detectorList.push({
        id: detId,
        kind: 'prefix',
        prefix: pfx,
        body_charset: 'alnum_dash',
        min_len: pfx.length + 12,
        max_len: 96,
        is_secret: true,
        must_match: [`${pfx}9a8B7c6D5e4F3g2H1j0K`],
        must_not_match: [`${pfx}short`],
      });
    }
  }

  const customDetectors = {
    $schema: 'https://www.guards.md/schemas/custom-detectors-v1.schema.json',
    custom_detectors_spec: '1.0',
    detectors: detectorList,
  };
  const customCheck = validateCustomDetectorsConfig(customDetectors);
  if (!customCheck.ok) {
    return { ok: false, error: `Compiled custom detectors invalid: ${customCheck.error}` };
  }

  return {
    ok: true,
    spec: '1.0',
    compiler: 'm2-int8-1.3.0',
    facets,
    extractedPrefixes,
    markdown,
    policy,
    customDetectors,
    warnings,
    suggestions,
  };
}
