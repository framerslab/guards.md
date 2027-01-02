// Run the editor's own file picker and form handlers without a browser.
import './own-git.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseGuardsFile, stripInlineComment } from '../site/editor/reader.js';
import { parseEditableGuardsPolicy } from '../site/editor/policy.js';
import { STARTER_TEMPLATES, compilePolicyFromPrompt, serializeGuardsPolicy, withoutUsualSettings } from '../site/guards-compiler.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const html = read('site/editor/index.html');

// Every text written into the page, in order, and whether its panel was open at that moment.
const written: Array<[Element, string, boolean]> = [];
class Element {
  declare tagName: string;
  declare words?: string;
  declare panel: string;
  declare attributes: Record<string, any>;
  declare id: string;
  declare type: string;
  declare value: any;
  declare checked?: boolean;
  declare disabled?: boolean;
  declare hidden: boolean;
  declare open?: boolean;
  declare files?: any[];
  declare dataset: Record<string, any>;
  declare listeners: Record<string, Array<(ev: any) => any>>;
  declare children: any[];
  declare classList: { add(...args: any[]): void; remove(...args: any[]): void; toggle(...args: any[]): void };
  constructor(tag: string, attributes: string = '', words: string = '', panel: string = '') {
    this.tagName = tag.toUpperCase();
    if (words.trim()) this.words = words.trim();
    this.panel = panel;
    this.attributes = Object.fromEntries([...attributes.matchAll(/([\w-]+)(?:="([^"]*)")?/g)].map(([, key, value]) => [key, value ?? '']));
    this.id = this.attributes.id;
    this.type = this.attributes.type;
    this.value = this.attributes.value ?? '';
    this.hidden = 'hidden' in this.attributes;
    this.dataset = { chunk: this.attributes['data-chunk'] };
    this.listeners = {};
    this.children = [];
    this.classList = { add() {}, remove() {}, toggle() {} };
  }
  getAttribute(key) { return this.attributes[key]; }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  removeAttribute(key) { delete this.attributes[key]; }
  get validity() {
    if (this.type !== 'number' || this.value === '') return { valid: true };
    return { valid: Number(this.value) >= this.attributes.min && Number(this.value) <= this.attributes.max };
  }
  addEventListener(name, fn) { (this.listeners[name] ??= []).push(fn); }
  async fire(name, options = {}) {
    const event = { target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...options };
    for (const fn of this.listeners[name] ?? []) await fn(event);
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
  click() { this.fire('click'); }
  closest() { return null; }
  focus() { document.activeElement = this; }
  scrollIntoView() {}
  get textContent() { return this.words ?? this.children.map((child) => (typeof child === 'string' ? child : child.textContent)).join(''); }
  set textContent(value) {
    this.words = String(value);
    this.children = [];
    written.push([this, this.words, !byId(this.panel)?.hidden]);
  }
  append(...children) {
    if (this.words) this.children = [this.words];
    this.words = undefined;
    this.children.push(...children);
  }
  appendChild(child) { this.append(child); }
  replaceChildren(...children) { this.words = undefined; this.children = children; }
  querySelector() { return null; }
}
// An element stands in the last panel that opened before it. The status bar comes after the panels.
const page = source => [...source.matchAll(/<(\w+)\s+([^>]+)>([^<]*)/g)].map(({ 0: { length }, index, 1: tag, 2: attributes, 3: words }) =>
  new Element(tag, attributes, words, source.slice(0, index + length).match(/id="(?:wb-panel-\w+|wb-status-bar)"/g)?.at(-1).slice(4, -1)));
let elements = page(html);
const byId = id => elements.find(el => el.id === id);
const all = selector => elements.filter(el => selector.includes('[') && selector.slice(selector.indexOf('[') + 1, -1) in el.attributes);
const controls = elements.filter(el => el.id?.startsWith('cfg-') || el.getAttribute('data-cfg-preset'));
// The stream preview is independent of these checks. Avoid running it for each keystroke.
globalThis.document = { body: new Element('body'), getElementById: id => id === 'val-naive-pre' ? null : byId(id), querySelectorAll: all, querySelector: () => null, createElement: tag => new Element(tag), createElementNS: (space, tag) => new Element(tag) };
const preferences = new Map();
Object.defineProperty(globalThis, 'localStorage', {
  value: { getItem: key => preferences.get(key), setItem: (key, value) => preferences.set(key, value), removeItem: key => preferences.delete(key) },
  configurable: true,
});
// Time stands still until a test waits.
let now = 0, timers = [], count = 0;
async function wait(ms) {
  const end = now + ms;
  for (;;) {
    const [next] = timers.filter(timer => timer.at <= end).sort((a, b) => a.at - b.at);
    if (!next) break;
    window.clearTimeout(next.id);
    now = next.at;
    await next.fn();
  }
  now = end;
}
globalThis.window = {
  location: new URL('https://www.guards.md/editor/'),
  history: { replaceState(_, __, url) { window.location.href = new URL(url, window.location).href; } },
  requestAnimationFrame(fn) { fn(); },
  setTimeout(fn, ms = 0) { timers.push({ id: ++count, at: now + ms, fn }); return count; },
  clearTimeout(id) { timers = timers.filter(timer => timer.id !== id); },
};
const load = async (text: string | Uint8Array, name: string = 'GUARDS.md'): Promise<void> => {
  const picker = byId('wb-load-file');
  picker.files = [{ name, arrayBuffer: async () => new Blob([text]).arrayBuffer() }];
  await picker.fire('change');
};
const preview = () => byId('wb-live-preview').textContent;
await import('../site/editor/editor.js' as string);
byId('val-sample-input').value = 'A short example.';

const policies: Array<[string, string]> = [];
function collect(folder: string): void {
  for (const file of fs.readdirSync(path.join(root, folder), { withFileTypes: true })) {
    if (file.name.startsWith('.') || file.name === 'node_modules' || file.isSymbolicLink()) continue;
    const name = path.posix.join(folder, file.name);
    if (file.isDirectory()) collect(name);
    else if (file.name === 'GUARDS.md' || (/^(templates|examples)\//.test(name) && /\.md$/.test(name) && /^---\r?\n/.test(read(name)))) {
      policies.push([name, read(name)]);
    } else if (name.startsWith('conformance/') && file.name === 'fixtures.json') {
      for (const group of Object.values(JSON.parse(read(name)))) {
        if (!Array.isArray(group)) continue;
        for (const item of group) for (const [key, value] of Object.entries(item)) {
          if (/markdown$/i.test(key)) policies.push([item.id + '/' + key, value]);
        }
      }
    } else if (name.startsWith('site/') && name.endsWith('.html')) {
      for (const [, text] of read(name).matchAll(/<pre[^>]*>(---\r?\nguards_spec:[\s\S]*?)<\/pre>/g)) {
        policies.push([name, text.replace(/<\/?span[^>]*>/g, '')]);
      }
    }
  }
}
collect('');
function checkNewFile(text) {
  const header = text.split('\n---')[0];
  assert.doesNotMatch(header, /^(?:pii_redaction|preset|allow_subdir_relax|premise_guard|anti_gaslighting|issuer|standard|license|  deny_paths):|memory_write: verify_and_redact/m);
  assert.match(header, /^deny_paths:/m);
  assert.doesNotMatch(header, /^  - "\*\*\/[^/"]+"$/m);
  const parsed = parseEditableGuardsPolicy(text);
  assert.ok(parsed.ok, parsed.error);
  return parsed.policy;
}
for (const template of STARTER_TEMPLATES) {
  const fresh = withoutUsualSettings(template.guardsMd);
  assert.deepEqual(checkNewFile(fresh), checkNewFile(template.guardsMd));
  policies.push([template.id, template.guardsMd], [template.id + '/short', fresh]);
}
const compiled = compilePolicyFromPrompt('A small repository with a package file');
assert.ok(compiled.ok, compiled.error);
assert.match(compiled.markdown, /^redaction:/m);
assert.equal(checkNewFile(compiled.markdown).boundaries.memory_write, 'redact');
const legacy = parseEditableGuardsPolicy('---\nguards_spec: 1.0\nissuer: Example\nboundaries:\n  memory_write: verify_and_redact\npii_redaction:\n  deny_paths: []\n---');
assert.ok(legacy.ok);
assert.deepEqual(checkNewFile(serializeGuardsPolicy(legacy.policy)).denyPaths, []);
for (const file of ['SPEC.md', 'site/demo.js']) {
  const text = read(file).match(/---\r?\nguards_spec:[\s\S]*?\r?\n---/)[0];
  policies.push([file, text]);
}
const unusual = `---
# Keep the original line order and spaces.
issuer: "Example"
guards_spec: '1.0'
license: Apache-2.0
mode : 'enforce'  # try this first
standard: "GUARDS.md"
pii_redaction:
  enabled: false
  categories: [EMAIL]
  presets: []
  deny_paths: [] # intentionally empty
  denylist:
    - 'one' # first
    # in between
    - "two"
  allowlist: []
  vault_enabled: false
  vault_allow_tools:
    test.tool: [name]
anti_gaslighting:
  enabled: false
  cue_gate: false
  fail_open: false
  min_confidence: 0.73
---

# Keep this

mode: dry-run
---`;
policies.push(['comments and settings switched off', unusual.replaceAll('\n', '\r\n')]);
policies.push(['one group', '---\nguards_spec: "1.0"\npii_redaction:\n  presets:\n    - pii # last one\n  categories: []\n---']);
policies.push(['no settings', '---\nguards_spec: "1.0"\n---\n']);

const fields: Record<string, [string, string]> = {
  'cfg-mode': ['mode', 'mode'],
  'cfg-holdback': ['redaction.holdback_chars', 'holdbackChars'],
  'cfg-diff-immunity': ['redaction.code_diff_immunity', 'codeDiffImmunity'],
  'cfg-deny-paths': ['deny_paths', 'denyPaths'],
  'cfg-denylist': ['redaction.denylist', 'denylist'],
};
for (const key of ['input', 'tool_call', 'tool_output', 'stream_output', 'memory_write']) {
  fields['cfg-b-' + key.replace('_', '-')] = ['boundaries.' + key, 'boundaries.' + key];
}

// Compare every other line, including all comments, even ones inside the edited list.
function exceptSetting(text, name, original) {
  let [section, child] = name.split('.');
  if (section === 'redaction' && /^pii_redaction:/m.test(original)) section = 'pii_redaction';
  if (name === 'deny_paths' && /^  deny_paths:/m.test(original)) [section, child] = ['pii_redaction', 'deny_paths'];
  let inSection = false, inList = false, inBody = false, started = false;
  const comments = [];
  const lines = text.split(/(?<=\n)/).filter(line => {
    if (inBody) return true;
    if (line.trim() === '---') { inBody = started; started = true; return true; }
    const content = stripInlineComment(line.replace(/\r?\n$/, ''));
    const comment = line.slice(line.indexOf(content) + content.length).trim();
    if (comment) comments.push(comment);
    if (/^\s*(#|$)/.test(line)) return !inList;
    if (name === 'deny_paths' && /^  deny_paths:/.test(line)) {
      inList = true;
      return false;
    }
    if (inList && /^(?:  |    )- /.test(line)) return false;
    const key = line.match(/^ *(\w+) *:/)?.[1];
    if (!line.startsWith(' ')) {
      inSection = key === section;
      inList = key === 'deny_paths' && name === 'deny_paths';
      if (inList) return false;
      if (inSection && (!child || !original.includes('\n' + section + ':'))) return false;
    } else if (/^  \w/.test(line)) {
      inList = inSection && key === child;
      if (inList) return false;
    }
    return true;
  });
  // Adding a first child expands the empty map on the parent's line.
  if (child) {
    const index = lines.findIndex(line => line.startsWith(section + ':'));
    if (index >= 0) lines[index] = lines[index].replace(/: *\{\}/, ':');
  }
  return [lines.join(''), comments];
}

let changes = 0, locked = 0;
const exercised = new Set();
assert.equal(controls.length, Object.keys(fields).length + 4);
const patterns = STARTER_TEMPLATES.find(t => JSON.parse(t.customDetectorsJson).detectors.length).customDetectorsJson;
await load(patterns, 'custom-detectors.json');
for (const [name, source] of policies) {
  await load(source);
  assert.equal(preview(), source, name);
  const before = parseEditableGuardsPolicy(source);
  const banner = byId('wb-config-lock-banner');
  if (!before.ok) {
    assert.match(banner.textContent, /Edit .* under “The file itself”/, name);
    assert.ok(!banner.hidden, name);
    // The file picker opens the document on its own, without a parent.
    if (name.endsWith('/childMarkdown')) assert.throws(() => parseGuardsFile(source), { name: 'GuardsPolicyParseError' });
    else assert.ok(/^(invalid-|convert-)/.test(name) || /vault_allow_tools/.test(before.error), name + ' ' + before.error);
    assert.ok(controls.every(el => el.disabled), name);
    await byId('cfg-mode').fire('change');
    assert.equal(preview(), source, name);
    locked++;
    continue;
  }
  for (const el of controls) {
    const group = el.getAttribute('data-cfg-preset');
    const [setting, property] = group ? ['redaction.presets', 'presets'] : fields[el.id];
    const where = name + ' / ' + (group || el.id);
    const expected = structuredClone(before.policy);
    const parts = property.split('.');
    const key = parts.pop();
    const target = parts.length ? expected[parts[0]] : expected;
    const current = target[key];
    const attr = el.type === 'checkbox' ? 'checked' : 'value';
    const old = el[attr];
    if (el.disabled) {
      assert.equal(el.id, 'cfg-denylist', where);
      assert.match(name, /^valid-crlf-comments-escaped-quotes/);
      assert.ok(!banner.hidden && banner.textContent.includes(setting.split('.').at(-1)), where);
      assert.equal(preview(), source, where);
      continue;
    }
    assert.equal(old, group ? current.includes(group) : Array.isArray(current) ? current.join('\n') : attr === 'checked' ? current : String(current), where);
    if (group) target[key] = old ? current.filter(p => p !== group) : [...current, group];
    else if (typeof current === 'boolean') target[key] = !current;
    else if (Array.isArray(current)) target[key] = [...current, 'example.txt'];
    else if (el.type === 'number') target[key] = key === 'holdbackChars' ? (current === 128 ? 512 : 128) : (current === 0.5 ? 0.8 : 0.5);
    else {
      const options = html.split('id="' + el.id + '"')[1].split('</select>')[0];
      target[key] = [...options.matchAll(/<option value="([^"]+)">/g)].map(m => m[1]).find(value => value !== current);
    }
    if (key === 'stream_output') expected.streamOutput = target[key];
    el[attr] = attr === 'checked' ? !old : Array.isArray(current) ? target[key].join('\n') : String(target[key]);
    await el.fire('change');
    const after = parseEditableGuardsPolicy(preview());
    assert.ok(after.ok, where);
    assert.deepEqual(after.policy, expected, where);
    assert.deepEqual(exceptSetting(preview(), setting, source), exceptSetting(source, setting, source), where);
    await byId('wb-prev-tab-byog').fire('click');
    assert.equal(preview(), patterns, where);
    await byId('wb-prev-tab-guards').fire('click');
    el[attr] = old;
    await el.fire('change');
    assert.equal(preview(), source, where);
    assert.deepEqual(parseEditableGuardsPolicy(preview()), before, where);
    exercised.add(group || el.id);
    changes++;
  }
}
assert.equal(exercised.size, controls.length);
console.log(`${policies.length} policies and examples, ${changes} changes and reversals, ${locked} files kept as text`);

const press = id => byId(id).fire('click');
const change = async (id, value) => {
  byId(id).value = value;
  await byId(id).fire('input');
};
await load(unusual);
await press('wb-tab-config');
assert.match(byId('wb-config-lock-banner').textContent, /categories/);
byId('cfg-mode').value = 'dry-run';
await byId('cfg-mode').fire('change');
assert.equal(preview(), unusual.replace("'enforce'", "'dry-run'"));
byId('cfg-mode').value = 'enforce';
await byId('cfg-mode').fire('change');
await change('cfg-denylist', '');
assert.deepEqual(parseEditableGuardsPolicy(preview()).policy.denylist, []);
assert.ok(preview().includes('# first') && preview().includes('# in between'));
await change('cfg-holdback', '512');
await change('cfg-denylist', 'one\ntwo');
assert.ok(preview().includes('holdback_chars: 512'));
await change('cfg-holdback', '256');
assert.equal(preview(), unusual);
await load(read('GUARDS.md'));
await load(new Uint8Array([0xff]));
assert.equal(preview(), read('GUARDS.md'), 'unreadable bytes leave the open policy alone');
await change('cfg-deny-paths', '');
assert.deepEqual(parseEditableGuardsPolicy(preview()).policy.denyPaths, []);
await press('wb-tab-source');
await change('wb-source-textarea', unusual);
await press('wb-tab-config');
await change('cfg-holdback', '500');
await change('cfg-holdback', '256');
assert.equal(preview(), unusual);
await load('{"detectors": [', 'custom-detectors.json');
await press('byog-add-btn');
assert.equal(preview(), '{"detectors": [');
await load(STARTER_TEMPLATES[0].customDetectorsJson, 'custom-detectors.json');

await load(read('GUARDS.md').replace('deny_paths:', 'mode: dry-run\ndeny_paths:'));
await change('val-path-input', 'folder/.env');
assert.equal(byId('val-path-result').textContent, 'Would be refused');
await press('val-run-200-btn');
assert.match(byId('val-stream-detail').textContent, /of 200/);
await change('val-sample-input', 'Other text');
assert.equal(byId('val-stream-badge').textContent, 'Not tried');
assert.doesNotMatch(byId('val-stream-detail').textContent, /of 200/);
await press('val-run-200-btn');
await all('[data-wb-chunk]')[0].fire('click');
assert.equal(byId('val-stream-badge').textContent, 'Not tried');
await press('val-run-200-btn');
await load(read('GUARDS.md'));
assert.equal(byId('val-stream-badge').textContent, 'Not tried');
assert.equal(byId('val-path-result').textContent, 'Closed');

let copied;
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText(text) { copied = text; } } }, configurable: true });
async function share(...names) {
  copied = undefined;
  await press('wb-share-btn');
  assert.equal(copied, undefined);
  const choices = byId('wb-share-choices').children;
  for (const { children: [box] } of choices) assert.equal(box.checked, false);
  for (const name of names) {
    const label = choices.find(row => row.children[1] === 'Also put in: ' + name);
    assert.ok(label, name);
    label.children[0].checked = true;
  }
  await press('wb-share-copy');
  if (!copied) return null;
  return JSON.parse(Buffer.from(copied.split('#state=')[1], 'base64url').toString());
}
const notes = 'Instructions for this project ✓';
await change('cfg-denylist', 'PRIVATE-EXAMPLE');
await load('PRIVATE-EXAMPLE', 'AGENTS.md');
assert.equal(await share(), null);
assert.match(byId('wb-share-error').textContent, /secret/);
await press('wb-share-cancel');
await load(read('GUARDS.md'));
assert.deepEqual(await share(), { g: read('GUARDS.md') });
await load('a'.repeat(17000), 'AGENTS.md');
await load(notes, 'CLAUDE.md');
assert.deepEqual(await share(), { c: notes });
assert.equal(await share('AGENTS.md'), null);
assert.equal(byId('wb-share-error').hidden, false);
await press('wb-share-cancel');
await load('Other notes', 'AGENTS.md');
await press('wb-prev-tab-guards');
assert.deepEqual(await share(), { g: read('GUARDS.md') });
assert.deepEqual(await share('AGENTS.md'), { g: read('GUARDS.md'), a: 'Other notes' });
await press('wb-tab-source');
await press('wb-src-tab-claude');
assert.deepEqual(await share(), { c: notes });
await press('wb-src-tab-byog');
assert.deepEqual(await share(), { b: byId('wb-source-textarea').value });
await press('wb-src-tab-agents');
assert.deepEqual(await share('GUARDS.md'), { a: 'Other notes', g: read('GUARDS.md') });

for (const row of ['data-wb-tab', 'data-preview-file', 'data-src-file']) {
  const buttons = all('[' + row + ']');
  for (const [from, key, to] of [[0, 'End', -1], [-1, 'ArrowRight', 0], [0, 'ArrowLeft', -1], [-1, 'Home', 0]] as Array<[number, string, number]>) {
    await buttons.at(from).fire('keydown', { key });
    const selected = buttons.at(to);
    assert.equal(document.activeElement, selected);
    assert.equal(selected.getAttribute('aria-selected'), 'true');
    assert.equal(buttons.filter(b => b.getAttribute('tabindex') === '0').length, 1);
    await selected.fire('click');
    assert.equal(document.activeElement, selected);
  }
}

const encode = text => Buffer.from(text).toString('base64url');
const policy = read('GUARDS.md').replace('deny_paths:', 'mode: enforce\ndeny_paths:');
for (const [index, [hash, expected]] of [
  [new URL(copied).hash, 'Other notes'],
  ['#state=' + encode(JSON.stringify({ g: policy, a: notes, b: '{}' })), policy],
  ['#policy=' + encode(policy), policy],
  ['#p=' + encode(policy), policy],
].entries()) {
  elements = page(html);
  window.location.hash = hash;
  await import('../site/editor/editor.js?link=' + index);
  assert.equal(byId('wb-source-textarea').value, expected);
}
console.log('Visible files, optional files, old links, keyboard focus and test results passed');

// What a screen reader is told: the words written into a live element on the screen, also when they are the ones that stood there.
const isLive = el => ['status', 'alert'].includes(el.getAttribute('role')) || el.getAttribute('aria-live');
const heard = () => written.splice(0).filter(([el, words, open]) => words && open && isLive(el)).map(([el, words]) => el.id + ': ' + words);
let visits = 0;
async function visit(tab, address = '') {
  elements = page(html);
  timers = [];
  window.location.href = 'https://www.guards.md/editor/' + address;
  await import('../site/editor/editor.js?visit=' + ++visits);
  if (tab) await press('wb-tab-' + tab);
  heard();
}
async function answer(id) {
  await press(id);
  await wait(100);
  return heard();
}

// 1. "Use this one" says what it loaded and leaves the reader on the tab that opens.
{
  await visit('templates');
  const buttons = byId('wb-template-grid').children.map(card => card.children.at(-1));
  const names = buttons.map(button => button.getAttribute('aria-label'));
  assert.deepEqual(names, STARTER_TEMPLATES.map(({ label }) => 'Use this one: ' + label));
  assert.ok(buttons.every((button, i) => names[i].startsWith(button.textContent)));
  await buttons[1].fire('click');
  assert.equal(document.activeElement, byId('wb-tab-config'));
  assert.equal(byId('wb-panel-config').hidden, false);
  await wait(100);
  assert.deepEqual(heard(), [`wb-said: The example “${STARTER_TEMPLATES[1].label}” is loaded.`]);
}

// 2. Each answer is read out once, by an element that stands in the page from the start.
{
  await visit('validate');
  for (const id of ['wb-said', 'wb-file-state', 'wb-config-lock-banner', 'byog-add-status', 'val-path-result']) {
    assert.equal(byId(id)?.getAttribute('role'), 'status', id);
    assert.ok(!byId(id).hidden, id);
  }
  assert.equal(byId('val-path-input').getAttribute('aria-describedby'), 'val-path-result');
  for (const path of ['R', 'RE', 'README', 'README.md']) await change('val-path-input', path);
  assert.deepEqual(heard(), ['val-path-result: Open']);
  assert.match((await answer('val-run-200-btn')).join('|'), /^wb-said: 200 of 200 [^|]*\.$/);
  await press('wb-tab-config');
  // The same words are read again after a second press.
  for (const again of [false, true]) {
    assert.match((await answer('byog-add-btn')).join('|'), /^byog-add-status: That does not work: [^|]+$/, 'again: ' + again);
  }
  byId('byog-id').value = 'ACME_KEY';
  byId('byog-prefix').value = 'acme_live_';
  assert.deepEqual(await answer('byog-add-btn'), ['byog-add-status: Added ACME_KEY (acme_live_*)']);
  for (const id of ['wb-copy-btn', 'wb-preview-copy']) {
    for (const again of [false, true]) assert.deepEqual(await answer(id), ['wb-said: Copied custom-detectors.json.'], 'again: ' + again);
    assert.equal(byId(id).textContent, 'Copied');
    await wait(3000);
    assert.equal(byId(id).textContent, 'Copy', 'two quick presses do not leave the key on Copied');
    await press(id);
    await wait(1500);
    await press(id);
    await wait(1500);
    assert.equal(byId(id).textContent, 'Copied', 'the time runs from the last press');
    await wait(3000);
    assert.equal(byId(id).textContent, 'Copy');
    heard();
  }
  const { clipboard } = navigator, { writeText } = clipboard;
  clipboard.writeText = () => { throw new Error('not allowed'); };
  assert.deepEqual(await answer('wb-copy-btn'), ['wb-said: Could not copy. Allow clipboard access and try again.']);
  clipboard.writeText = writeText;
  await press('wb-share-btn');
  assert.deepEqual(await answer('wb-share-copy'), ['wb-said: The link is copied.']);
  await wait(3000);
  assert.equal(byId('wb-share-btn').textContent, 'Share');
  await load('Some notes', 'AGENTS.md');
  await wait(100);
  assert.deepEqual(heard(), ['wb-said: Opened AGENTS.md.']);
  await load('---\nmode: no\n---');
  await wait(100);
  heard();
  assert.deepEqual(await answer('val-run-200-btn'), ['wb-said: Correct the mistake first.']);
}

// 3. A number outside its range is named beside its field. The file stays as it was.
{
  for (const field of all('[min]')) {
    const range = field.getAttribute('min') + ' to ' + field.getAttribute('max');
    const label = html.split('id="' + field.id + '"')[0].match(/<span>([^<]*)<\/span>\s*<input $/)[1];
    assert.ok(label.endsWith('(' + range + ')'), label);
    assert.ok(byId('note-' + field.id)?.textContent.includes(' from ' + range + '. This change has not been saved.'), field.id);
  }
  await visit('config');
  const file = preview(), banner = byId('wb-config-lock-banner');
  for (const [id, wrong, right, line] of [['cfg-holdback', '9999', '512', 'holdback_chars: 512']]) {
    const field = byId(id), note = byId('note-' + id), before = preview();
    const type = async (word, rest = 0) => {
      for (let i = 1; i <= word.length; i += 1) {
        await change(id, word.slice(0, i));
        await wait(rest);
      }
    };
    const unmarked = () => note.hidden && !banner.textContent && !field.getAttribute('aria-invalid') && !field.getAttribute('aria-describedby');
    // 9, 99 and 999 on the way to 9999 leave nothing behind, and nobody is told anything while the keys go.
    await type(wrong);
    await wait(699);
    assert.equal(preview(), before, id);
    assert.ok(unmarked(), id);
    assert.deepEqual(heard(), []);
    await wait(1);
    assert.deepEqual(heard(), ['wb-config-lock-banner: ' + note.textContent]);
    assert.ok(!note.hidden);
    assert.equal(field.getAttribute('aria-invalid'), 'true');
    assert.equal(field.getAttribute('aria-describedby'), note.id);
    assert.equal(field.value, wrong);
    // Another setting is saved meanwhile. The words stay until the number is right.
    byId('cfg-mode').value = 'dry-run';
    await byId('cfg-mode').fire('change');
    assert.ok(preview().includes('mode: dry-run') && !note.hidden && banner.textContent === note.textContent);
    byId('cfg-mode').value = 'enforce';
    await byId('cfg-mode').fire('change');
    heard();
    await type(right);
    assert.ok(preview().includes(line), id);
    assert.ok(unmarked(), id);
    await wait(2000);
    assert.deepEqual(heard(), [], 'a right number is not talked about');
    // Leaving the field does not wait, and an empty field is no number.
    await field.fire('change');
    const saved = preview();
    for (const value of [wrong, '']) {
      field.value = value;
      await field.fire('change');
      assert.ok(!note.hidden && field.getAttribute('aria-invalid') === 'true', id + ' ' + value);
      assert.equal(preview(), saved);
    }
    // Nor does 999 stay behind when each key takes a person two seconds.
    await type(wrong, 2000);
    assert.equal(preview(), saved, id);
    // Another file brings right numbers with it.
    await load(file);
    assert.ok(unmarked(), id);
    await wait(100);
    heard();
  }
}

// 4. A mistake is named once, when the keys rest, and the text points to it.
{
  await visit('source');
  const text = byId('wb-source-textarea'), under = byId('wb-source-error'), good = text.value;
  const type = async (...words) => {
    for (const word of words) {
      await change('wb-source-textarea', good.replace('mode:', word + '\nmode:'));
      await wait(100);
    }
  };
  const mistake = 'There is a mistake in GUARDS.md: Line 3: Unknown key "modx"';
  await type('m', 'mo', 'mod', 'modx', 'modx:');
  await wait(599);
  assert.deepEqual(heard(), []);
  assert.ok(under.hidden && !text.getAttribute('aria-invalid'));
  await wait(1);
  assert.deepEqual(heard(), ['wb-file-state: ' + mistake]);
  assert.ok(!under.hidden && under.textContent === mistake);
  assert.equal(text.getAttribute('aria-invalid'), 'true');
  assert.equal(text.getAttribute('aria-describedby'), under.id);
  await type('modx: a', 'modx: ab');
  await wait(2000);
  assert.deepEqual(heard(), [], 'the mistake that is there already is not read again');
  await change('wb-source-textarea', good);
  assert.deepEqual(heard(), ['wb-file-state: No mistakes in this file. Everything on this page runs in your browser.']);
  assert.ok(under.hidden && !text.getAttribute('aria-invalid') && !text.getAttribute('aria-describedby'));
  // With a mistake in two files, the one on the screen is named.
  await type('modx');
  await wait(700);
  heard();
  await press('wb-src-tab-byog');
  assert.ok(under.hidden && !text.getAttribute('aria-invalid'));
  await change('wb-source-textarea', '{');
  await wait(700);
  assert.match(heard().join('|'), /^wb-file-state: There is a mistake in your own patterns: [^|]+$/);
  assert.equal(text.getAttribute('aria-invalid'), 'true');
  await press('wb-src-tab-agents');
  assert.ok(under.hidden && !text.getAttribute('aria-invalid'));
  assert.deepEqual(heard(), ['wb-file-state: There is a mistake in GUARDS.md: Line 3: Write a setting as key: value']);
}

// 5. One press does not lose what a person wrote: it is kept until the next edit.
{
  const again = () => byId('wb-reset-btn');
  const examples = () => byId('wb-template-grid').children.map(card => card.children.at(-1));
  const describe = async () => {
    byId('wb-prompt-input').value = 'a shop with Stripe';
    await byId('wb-compiler-form').fire('submit');
  };
  const files = async () => {
    const texts: Record<string, string> = {};
    for (const tab of all('[data-src-file]')) {
      if (tab.hidden) continue;
      await tab.fire('click');
      texts[tab.getAttribute('data-src-file')] = byId('wb-source-textarea').value;
    }
    return texts;
  };
  const undo = 'Until your next change, “Undo” brings your file back.';
  const undoThere = 'Until your next change, “Undo” under “The file itself” brings your file back.';
  await visit('source');
  const start = await files();
  assert.deepEqual(await answer('wb-reset-btn'), ['wb-said: Started again.']);
  await examples()[2].fire('click');
  await describe();
  assert.equal(again().textContent, 'Start again', 'nothing was changed, so there is nothing to bring back');

  for (const [name, replace, line] of [
    ['Start again', () => press('wb-reset-btn'), 'Started again. ' + undo],
    ['Use this one', () => examples()[2].fire('click'), `The example “${STARTER_TEMPLATES[2].label}” is loaded. ` + undoThere],
    ['Write it', describe, undo],
    ['Write it, twice', async () => { await describe(); await describe(); }, undo],
    ['two examples in a row', async () => { await examples()[2].fire('click'); await examples()[3].fire('click'); }, `The example “${STARTER_TEMPLATES[3].label}” is loaded. ` + undoThere],
  ] as Array<[string, () => Promise<any>, string]>) {
    await visit('source');
    await load('My agents', 'AGENTS.md');
    await load('My notes', 'CLAUDE.md');
    await load(patterns, 'custom-detectors.json');
    await load(start.guards.replace('mode: enforce', 'mode: dry-run'));
    const mine = await files();
    assert.equal(Object.keys(mine).length, 4);
    await press('wb-src-tab-agents');
    await wait(100);
    heard();
    await replace();
    await wait(100);
    assert.equal(heard().filter(words => words.startsWith('wb-said')).join('|'), 'wb-said: ' + line, name);
    assert.equal(again().textContent, 'Undo', name);
    assert.notEqual((await files()).guards, mine.guards, name);
    assert.deepEqual((await answer('wb-reset-btn')).filter(words => words.startsWith('wb-said')), ['wb-said: Your file is back.'], name);
    assert.equal(byId('wb-source-textarea').value, 'My agents', name + ': the file that was on the screen');
    assert.deepEqual(await files(), mine, name);
    assert.equal(again().textContent, 'Start again', name);
    assert.ok(byId('wb-compiler-receipt').hidden, name + ': "Written below" is over');
    // An edit ends the offer, and the words about it go.
    await replace();
    await wait(100);
    await press('wb-src-tab-guards');
    await change('wb-source-textarea', byId('wb-source-textarea').value + '\nMore.');
    assert.equal(again().textContent, 'Start again', name);
    assert.equal(byId('wb-said').textContent, '', name);
  }
  // "Write it" leaves AGENTS.md alone. What was written there counts afterwards as well.
  await visit('source');
  await press('wb-src-tab-agents');
  await change('wb-source-textarea', 'My agents');
  await describe();
  const made = byId('wb-source-textarea').value;
  await change('wb-source-textarea', made + '.');
  await change('wb-source-textarea', made);
  await press('wb-reset-btn');
  assert.equal(again().textContent, 'Undo');
  await press('wb-reset-btn');
  assert.equal((await files()).agents, 'My agents');
  // A shared link is in the address again too.
  const link = '#state=' + encode(JSON.stringify({ g: policy, a: notes }));
  await visit('', link);
  await press('wb-reset-btn');
  assert.equal(window.location.hash, '');
  await press('wb-reset-btn');
  assert.equal(window.location.hash, link);
  assert.equal(byId('wb-source-textarea').value, policy);
}
{
  await visit('config');
  const sent: any[] = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: any, init: any) => { sent.push(JSON.parse(init.body)); return {} as any; }) as any;
  assert.equal(byId('wb-adoption-bar').hidden, true);
  assert.deepEqual(await answer('wb-copy-btn'), ['wb-said: Copied GUARDS.md.']);
  assert.equal(byId('wb-adoption-bar').hidden, false);
  localStorage.setItem('plausible_ignore', 'true');
  assert.deepEqual(await answer('wb-copy-badge-btn'), ['wb-said: Copied README badge.']);
  for (const link of all('[data-star-placement]')) await link.fire('click');
  assert.equal(sent.length, 0, 'opt-out suppresses editor analytics events');
  localStorage.removeItem('plausible_ignore');
  for (const link of all('[data-star-placement]')) await link.fire('click');
  assert.deepEqual(sent.map((e) => e.p?.placement), ['header', 'menu', 'editor']);
  globalThis.fetch = prevFetch;
  await press('wb-adoption-dismiss');
  assert.equal(byId('wb-adoption-bar').hidden, true);
  await answer('wb-copy-btn');
  assert.equal(byId('wb-adoption-bar').hidden, true, 'in-memory dismissal persists across subsequent copies');
}
console.log('Examples, answers, numbers, mistakes and the way back passed');

const redaction = read('site/redaction/index.html');
const result = redaction.slice(redaction.indexOf('<div id="live-diff-view">'), redaction.indexOf('<details class="verifier-more">'));
assert.equal(result.split('<div').length, result.split('</div>').length, 'the editor stands beside the result, not in it');
elements = page(redaction);
window.location.hash = '';
await import('../site/demo.js' as string);
const examples = byId('stack-bar').children;
assert.ok(examples.length > 2);
await examples[0].fire('keydown', { key: 'End' });
const last = examples.at(-1);
assert.equal(document.activeElement, last);
assert.equal(byId('stack-code').getAttribute('aria-labelledby'), last.id);
await last.fire('click');
assert.equal(byId('stack-bar').children.at(-1), last);
await last.fire('keydown', { key: 'Home' });
assert.equal(document.activeElement, examples[0]);
await change('input-editor', 'Short text');
await press('run-custom-btn');
await press('cut-200-btn');
assert.match(byId('cut-result').textContent, /of 200/);
await all('[data-chunk]')[0].fire('click');
assert.equal(byId('cut-result').textContent, '');
await press('cut-200-btn');
await change('policy-editor', policy);
assert.equal(byId('cut-result').textContent, '');
// The old result stays in its place, marked as old: nothing disappears or moves under the person who is typing.
assert.ok(byId('cut-200-btn').disabled && byId('live-diff-view').getAttribute('data-old') === 'true' && !byId('live-diff-view').hidden);
await press('run-custom-btn');
assert.ok(!byId('cut-200-btn').disabled && byId('live-diff-view').getAttribute('data-old') === 'false');
await change('input-editor', 'Updated text');
assert.ok(byId('live-diff-view').getAttribute('data-old') === 'true' && byId('receipt-drawer').hidden);
// A mistake marks the rules. "Reset default policy" goes away with it, so the reader stands in the rules afterwards.
{
  const rules = byId('policy-editor'), reset = new Element('button');
  byId('recorded-trace-view').querySelector = () => reset;
  const marks = () => [rules.getAttribute('aria-invalid'), rules.getAttribute('aria-describedby')];
  await change('policy-editor', policy.replace('mode:', 'modx:'));
  heard();
  await change('policy-editor', policy.replace('mode:', 'mody:'));
  assert.deepEqual(heard(), [], 'the same line is not read again with every key');
  assert.deepEqual(marks(), [undefined, undefined]);
  await press('run-custom-btn');
  assert.deepEqual(marks(), ['true', 'policy-error']);
  assert.match(byId('policy-error').textContent, /mody/);
  await reset.fire('click');
  assert.equal(document.activeElement, rules);
  assert.deepEqual(marks(), [undefined, undefined]);
  await change('policy-editor', 'no');
  await press('run-custom-btn');
  await change('policy-editor', 'not');
  assert.deepEqual(marks(), [undefined, undefined]);
}
console.log('Language tabs and results on the redaction page passed');

elements = page(read('site/index.html'));
const { bindTabs }: any = await import('../site/ui.js' as string);
const chosen = [];
const storyTabs = ['actions', 'files', 'programs', 'rules', 'mcp', 'app'].map((id) => byId(`story-tab-${id}`));
bindTabs(storyTabs, 'data-tab', (name, _, byHand) => chosen.push([name, byHand]));
await storyTabs[0].fire('keydown', { key: 'End' });
assert.equal(document.activeElement, storyTabs[5]);
await storyTabs[5].fire('keydown', { key: 'ArrowRight' });
assert.equal(document.activeElement, storyTabs[0]);
await storyTabs[0].fire('keydown', { key: 'ArrowRight' });
await storyTabs[4].fire('click');
assert.deepEqual(chosen, [['app', true], ['actions', true], ['files', true], ['mcp', true]]);
assert.deepEqual(storyTabs.map((tab) => tab.getAttribute('aria-selected')), ['false', 'false', 'false', 'false', 'true', 'false']);
assert.deepEqual(storyTabs.map((tab) => tab.getAttribute('tabindex')), ['-1', '-1', '-1', '-1', '0', '-1']);
for (const tab of storyTabs) assert.ok(byId(tab.getAttribute('aria-controls')), `No panel for ${tab.id}`);
console.log('The tabs of the home page work with the keyboard');
