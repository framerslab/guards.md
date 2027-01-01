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

export { codePointLen, holdbackCut, reachesLimit, stripInlineComment };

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
