// Run the editor's own file picker and form handlers without a browser.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseEditableGuardsPolicy } from '../site/tier0-engine.js';
import { STARTER_TEMPLATES, withoutUsualSettings } from '../site/guards-compiler.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const html = read('site/editor/index.html');

class Element {
  constructor(tag, attributes = '') {
    this.tagName = tag.toUpperCase();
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
  addEventListener(name, fn) { (this.listeners[name] ??= []).push(fn); }
  async fire(name, options = {}) {
    const event = { target: this, currentTarget: this, preventDefault() {}, stopPropagation() {}, ...options };
    for (const fn of this.listeners[name] ?? []) await fn(event);
  }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() { document.activeElement = this; }
  scrollIntoView() {}
  get textContent() { return this.words ?? this.children.map((child) => (typeof child === 'string' ? child : (child?.textContent ?? ''))).join(''); }
  set textContent(value) { this.words = String(value ?? ''); this.children = []; }
  append(...children) {
    if (this.words) this.children = [this.words];
    this.words = undefined;
    for (const c of children) {
      if (c && c.tagName === '#FRAGMENT') this.children.push(...c.children);
      else this.children.push(c);
    }
  }
  appendChild(child) { this.append(child); return child; }
  replaceChildren(...children) { this.words = undefined; this.children = []; this.append(...children); }
  querySelector() { return null; }
}
const page = source => [...source.matchAll(/<(\w+)\s+([^>]+)>/g)].map(([, tag, attributes]) => new Element(tag, attributes));
let elements = page(html);
const byId = id => elements.find(el => el.id === id);
const all = selector => elements.filter(el => selector.includes('[') && selector.slice(selector.indexOf('[') + 1, -1) in el.attributes);
const controls = elements.filter(el => el.id?.startsWith('cfg-') || el.getAttribute('data-cfg-preset'));
// The stream preview is independent of these checks. Avoid running it for each keystroke.
globalThis.document = {
  body: new Element('body'),
  getElementById: id => id === 'val-naive-pre' ? null : byId(id),
  querySelectorAll: all,
  querySelector: () => null,
  createElement: tag => new Element(tag),
  createTextNode: text => { const n = new Element('#text'); n.textContent = text; return n; },
  createDocumentFragment: () => new Element('#fragment'),
};
const preferences = new Map();
Object.defineProperty(globalThis, 'localStorage', {
  value: { getItem: key => preferences.get(key), setItem: (key, value) => preferences.set(key, value) },
  configurable: true,
});
globalThis.window = {
  location: new URL('https://www.guards.md/editor/'),
  history: { replaceState(_, __, url) { window.location.href = new URL(url, window.location).href; } },
  requestAnimationFrame(fn) { fn(); }, setTimeout() {},
};
const load = async (text, name = 'GUARDS.md') => {
  const picker = byId('wb-load-file');
  picker.files = [{ name, text: async () => text }];
  await picker.fire('change');
};
const preview = () => byId('wb-live-preview').textContent;
await import('../site/editor/editor.js');
byId('val-sample-input').value = 'A short example.';

const policies = [];
function collect(folder) {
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
for (const template of STARTER_TEMPLATES) {
  policies.push([template.id, template.guardsMd], [template.id + '/short', withoutUsualSettings(template.guardsMd)]);
}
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
policies.push(['with actions', '---\nguards_spec: "1.0"\nactions:\n  send_email: ask\n  delete_data: deny\n---\n']);

const fields = {
  'cfg-mode': ['mode', 'mode'],
  'cfg-preset': ['preset', 'preset'],
  'cfg-subdir-relax': ['allow_subdir_relax', 'allowSubdirRelax'],
  'cfg-holdback': ['pii_redaction.holdback_chars', 'holdbackChars'],
  'cfg-diff-immunity': ['pii_redaction.code_diff_immunity', 'codeDiffImmunity'],
  'cfg-deny-paths': ['pii_redaction.deny_paths', 'denyPaths'],
  'cfg-denylist': ['pii_redaction.denylist', 'denylist'],
  'cfg-prem-conf': ['premise_guard.min_confidence', 'premiseGuard.min_confidence'],
  'cfg-prem-rev': ['premise_guard.revisions', 'premiseGuard.revisions'],
  'cfg-prem-failopen': ['premise_guard.fail_open', 'premiseGuard.fail_open'],
  'cfg-act-send-email': ['actions.send_email', 'actions.send_email'],
  'cfg-act-post-public': ['actions.post_public', 'actions.post_public'],
  'cfg-act-deploy': ['actions.deploy', 'actions.deploy'],
  'cfg-act-delete-data': ['actions.delete_data', 'actions.delete_data'],
};
for (const key of ['input', 'tool_call', 'tool_output', 'stream_output', 'memory_write']) {
  fields['cfg-b-' + key.replace('_', '-')] = ['boundaries.' + key, 'boundaries.' + key];
}

// Compare every other line, including all comments, even ones inside the edited list.
function exceptSetting(text, name, original) {
  const [parent, child] = name.split('.');
  const section = parent === 'premise_guard' && /^anti_gaslighting:/m.test(original) ? 'anti_gaslighting' : parent;
  let inSection = false, inList = false, inBody = false, started = false;
  const comments = [];
  const lines = text.split(/(?<=\n)/).filter(line => {
    if (inBody) return true;
    if (line.trim() === '---') { inBody = started; started = true; return true; }
    const comment = line.match(/(?:^|\s)(#.*)/)?.[1];
    if (comment) comments.push(comment);
    if (/^\s*(#|$)/.test(line)) return !inList;
    if (inList && /^    - /.test(line)) return false;
    const key = line.match(/^ *(\w+) *:/)?.[1];
    if (!line.startsWith(' ')) {
      inSection = key === section;
      inList = false;
      if (inSection && (!child || !original.includes('\n' + section + ':'))) return false;
    } else if (/^  \w/.test(line)) {
      inList = inSection && key === child;
      if (inList) return false;
    }
    return true;
  });
  if (section === 'actions') {
    for (let i = 0; i < lines.length; i += 1) {
      if (!lines[i].startsWith(' ') && lines[i].match(/^ *(\w+) *:/)?.[1] === 'actions') {
        let hasChild = false;
        for (let j = i + 1; j < lines.length; j += 1) {
          if (lines[j].trim() === '---' || (!lines[j].startsWith(' ') && /^\w/.test(lines[j]))) break;
          if (/^  \w/.test(lines[j])) { hasChild = true; break; }
        }
        if (!hasChild) {
          const secComment = lines[i].match(/\s+#.*/);
          if (secComment) lines[i] = lines[i].slice(secComment.index).trimStart();
          else lines.splice(i, 1);
          break;
        }
      }
    }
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
    assert.ok(/^(invalid-|convert-)/.test(name) || /vault_allow_tools/.test(before.error), name + ' ' + before.error);
    assert.ok(controls.every(el => el.disabled), name);
    await byId('cfg-mode').fire('change');
    assert.equal(preview(), source, name);
    locked++;
    continue;
  }
  for (const el of controls) {
    const group = el.getAttribute('data-cfg-preset');
    const [setting, property] = group ? ['pii_redaction.presets', 'presets'] : fields[el.id];
    const where = name + ' / ' + (group || el.id);
    const expected = structuredClone(before.policy);
    const parts = property.split('.');
    const key = parts.pop();
    const target = parts.length ? expected[parts[0]] : expected;
    const current = target[key];
    const attr = el.type === 'checkbox' ? 'checked' : 'value';
    const old = el[attr];
    if (el.disabled) {
      if (el.id.startsWith('cfg-act-')) {
        assert.equal(typeof current, 'object', where);
      } else {
        assert.equal(el.id, 'cfg-denylist', where);
        assert.match(name, /^valid-crlf-comments-escaped-quotes/);
      }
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
      target[key] = [...options.matchAll(/<option value="([^"]+)"/g)].map(m => m[1]).find(value => value !== current);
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

await load(read('GUARDS.md').replace('mode: enforce', 'mode: dry-run'));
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
byId('cfg-act-send-email').value = 'ask';
await byId('cfg-act-send-email').fire('change');
byId('cfg-act-delete-data').value = 'deny';
await byId('cfg-act-delete-data').fire('change');
await press('val-act-draft');
assert.equal(byId('val-action-result').textContent, 'Allowed');
await press('val-act-send');
assert.equal(byId('val-action-result').textContent, 'Asks you every time');
await press('val-act-bare');
assert.equal(byId('val-action-result').textContent, 'Refused: missing to, subject, body');
await press('val-act-drop');
assert.equal(byId('val-action-result').textContent, 'Refused');
await press('wb-prev-tab-antigravity');
assert.match(preview(), /"force_ask"/);
await press('wb-prev-tab-claude-settings');
assert.match(preview(), /"PreToolUse"/);
await press('wb-prev-tab-guards');
await load(read('GUARDS.md'));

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
  for (const [from, key, to] of [[0, 'End', -1], [-1, 'ArrowRight', 0], [0, 'ArrowLeft', -1], [-1, 'Home', 0]]) {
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
const policy = read('GUARDS.md');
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

const redaction = read('site/redaction/index.html');
const result = redaction.slice(redaction.indexOf('<div id="live-diff-view">'), redaction.indexOf('<details class="verifier-more">'));
assert.equal(result.split('<div').length, result.split('</div>').length, 'the editor stands beside the result, not in it');
elements = page(redaction);
window.location.hash = '';
await import('../site/demo.js');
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
console.log('Language tabs and results on the redaction page passed');

elements = page(read('site/index.html'));
window.location.search = '?for=mcp';
const { initCommandTabs } = await import('../site/ui.js');
const choices = [];
initCommandTabs((_, data) => choices.push(data.manager));
assert.equal(byId('init-cmd-text').textContent, 'npx mcp-guards wrap-config .mcp.json');
await byId('cmd-tab-mcp').fire('keydown', { key: 'End' });
assert.equal(document.activeElement, byId('cmd-tab-app'));
assert.equal(byId('init-cmd-text').textContent, 'npm install guards-sdk');
await byId('cmd-tab-app').fire('keydown', { key: 'Home' });
assert.equal(document.activeElement, byId('cmd-tab-agents'));
assert.equal(byId('init-cmd-text').textContent, 'npx guards-md init --hooks');
assert.deepEqual(choices, ['app', 'agents']);
assert.equal(preferences.get('guards-place'), 'agents');
for (const part of all('[data-for]')) assert.equal(part.hidden, part.getAttribute('data-for') !== 'agents');
console.log('Install tab helper passed with the home page buttons');
