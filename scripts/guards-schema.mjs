// Holds a GUARDS.md to schemas/guards-md-v1.schema.json, for the tests. Node alone, no packages.
import fs from 'node:fs';

const schema = JSON.parse(fs.readFileSync(new URL('../schemas/guards-md-v1.schema.json', import.meta.url), 'utf8'));
const QUOTED = /"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'/g;

/** The comment on a line, with the end of the line, or ''. A # in quotes starts none. */
export function commentOf(line) {
  const at = line.replace(QUOTED, (one) => one.replaceAll('#', '-')).search(/(?<!\S)#/);
  return at < 0 ? '' : line.slice(at);
}

function plain(raw) {
  if (/^\[.*\]$/.test(raw)) return (raw.slice(1, -1).match(new RegExp(QUOTED.source + '|[^,\\s][^,]*', 'g')) ?? []).map((one) => plain(one.trim()));
  if (/^".*"$/.test(raw)) return raw.slice(1, -1).replace(/\\(["\\])/g, '$1');
  if (/^'.*'$/.test(raw)) return raw.slice(1, -1).replaceAll("''", "'");
  if (raw === '{}') return {};
  return /^(?:true|false|-?\d+(?:\.\d+)?)$/.test(raw) ? JSON.parse(raw) : raw;
}

/** The settings of a file as plain data, the way the schema sees them. */
export function settingsOf(text) {
  const root = {};
  const maps = [root];
  let open = null; // the key that has nothing behind it: a list or a map stands under it
  for (const line of text.trim().split(/\r?\n/).slice(1)) {
    if (line === '---') return root;
    const said = line.slice(0, line.length - commentOf(line).length).trimEnd();
    if (!said.trim()) continue;
    if (/^ *- /.test(said)) {
      if (!Array.isArray(open.map[open.key])) open.map[open.key] = [];
      open.map[open.key].push(plain(said.trim().slice(2).trim()));
      continue;
    }
    const [, indent, key, value] = /^( *)["']?(.+?)["']?\s*:(?:\s+(.*))?$/.exec(said);
    const depth = indent.length / 2;
    const map = maps[depth];
    if (Object.hasOwn(map, key)) throw new Error(`${key} stands there twice`);
    if (value) map[key] = plain(value);
    else {
      map[key] = maps[depth + 1] = {};
      open = { map, key };
    }
  }
  throw new Error('The settings have no end');
}

// It knows the words our schema uses. Any other is an error, so that nothing goes unchecked.
function faultsIn(rule, value, at) {
  const isMap = value !== null && typeof value === 'object' && !Array.isArray(value);
  const isText = typeof value === 'string';
  const isNumber = typeof value === 'number';
  const fits = (one) => faultsIn(one, value, at).length === 0;
  const named = isMap ? Object.keys(value) : [];
  const say = (isRight, word) => (isRight ? [] : [`${at}: ${word}`]);
  const words = {
    $ref: (path) => faultsIn(path.split('/').slice(1).reduce((part, key) => part[key], schema), value, at),
    type: (name) => say({ object: isMap, array: Array.isArray(value), string: isText, number: isNumber, integer: Number.isInteger(value), boolean: typeof value === 'boolean' }[name], `is no ${name}`),
    const: (one) => say(value === one, `is not ${one}`),
    enum: (list) => say(list.includes(value), `is none of ${list}`),
    minLength: (n) => say(!isText || value.length >= n, 'is too short'),
    pattern: (source) => say(!isText || new RegExp(source, 'u').test(value), `is not like ${source}`),
    minimum: (n) => say(!isNumber || value >= n, `is below ${n}`),
    maximum: (n) => say(!isNumber || value <= n, `is above ${n}`),
    minItems: (n) => say(!Array.isArray(value) || value.length >= n, 'holds too little'),
    uniqueItems: () => say(!Array.isArray(value) || new Set(value).size === value.length, 'says one thing twice'),
    items: (one) => (Array.isArray(value) ? value.flatMap((item, i) => faultsIn(one, item, `${at}[${i}]`)) : []),
    required: (keys) => say(!isMap || keys.every((key) => Object.hasOwn(value, key)), `lacks one of ${keys}`),
    properties: (map) => named.filter((key) => Object.hasOwn(map, key)).flatMap((key) => faultsIn(map[key], value[key], `${at}.${key}`)),
    additionalProperties: (one) => named.filter((key) => !Object.hasOwn(rule.properties ?? {}, key))
      .flatMap((key) => (typeof one === 'object' ? faultsIn(one, value[key], `${at}.${key}`) : say(one, `has the unknown key ${key}`))),
    propertyNames: (one) => named.flatMap((key) => faultsIn(one, key, `${at}.${key}`)),
    allOf: (list) => list.flatMap((one) => faultsIn(one, value, at)),
    anyOf: (list) => say(list.some(fits), 'fits none of the choices'),
    oneOf: (list) => say(list.filter(fits).length === 1, 'does not fit exactly one of the choices'),
    not: (one) => say(!fits(one), 'is what the schema leaves out'),
  };
  const silent = ['$schema', '$id', 'title', 'description', 'default', 'definitions'];
  return Object.entries(rule).flatMap(([word, asks]) => {
    if (silent.includes(word)) return [];
    if (!Object.hasOwn(words, word)) throw new Error(`The schema uses ${word}, and scripts/guards-schema.mjs does not know it`);
    return words[word](asks);
  });
}

/** What the schema finds wrong in a file. An empty list is a file that passes. */
export const schemaFaults = (text) => faultsIn(schema, settingsOf(text), 'GUARDS.md');
