// Run the editor's own file picker and form handlers without a browser.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseEditableGuardsPolicy } from '../site/tier0-engine.js';
import { STARTER_TEMPLATES, withoutUsualSettings } from '../site/guards-compiler.js';
import { evaluateActionGate, parseGuardsPolicy } from '../packages/guards-cli/guards-core.mjs';
import { commentOf, schemaFaults } from './guards-schema.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const html = read('site/editor/index.html');

// Every text written into the page, in order, and whether its panel was open at that moment.
const written = [];
class Element {
  constructor(tag, attributes = '', words = '', panel = '') {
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
  value: { getItem: key => preferences.get(key), setItem: (key, value) => preferences.set(key, value) },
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
// Actions in the short and the long form, two with names of their own, and comments in every place.
const waiting = `---
guards_spec: "1.0"
actions:  # what waits for me
  # The shop is live
  deploy: "ask"   # until March
  charge_customer:
    decision: ask
    tools: ["mcp__stripe__create_*"]
  delete_data: # all of it
    # never in production
    tools:
      - "db # reset"  # ours

    decision : 'deny' # sure
    commands: ["make reset*"]
    # that is all
  input:
    decision: deny
    commands: ["cat *"]
mode: enforce  # keep
---

# Notes

actions: these words are no setting
  deploy: nor are these
`;
policies.push(['actions', waiting], ['actions in CRLF', waiting.replaceAll('\n', '\r\n')]);
policies.push(['a list of actions with nothing in it', '---\nactions: # later\nguards_spec: "1.0"\n---\n']);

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
};
for (const key of ['input', 'tool_call', 'tool_output', 'stream_output', 'memory_write']) {
  fields['cfg-b-' + key.replace('_', '-')] = ['boundaries.' + key, 'boundaries.' + key];
}

// The seven kinds of action, in the order of the page, and what can be chosen for each.
const actionNames = {
  publish_package: 'Publish a package',
  deploy: 'Deploy',
  delete_data: 'Delete data in a database or a bucket',
  spend_money: 'Spend money',
  post_public: 'Post in public',
  send_message: 'Send a chat message',
  send_email: 'Send an email',
};
const choices = { unset: 'Let it through', ask: 'Ask me first', deny: 'Refuse it' };
const choiceOf = action => byId('cfg-act-' + action.replaceAll('_', '-'));
const decisionOf = rule => rule.decision ?? rule;
// null when the library does not read the file: it does not know the old name anti_gaslighting.
const readByLibrary = text => { try { return parseGuardsPolicy(text); } catch { return null; } };
async function choose(action, value) {
  choiceOf(action).value = value;
  await choiceOf(action).fire('change');
}

// What has to stay when one action changes: every other line, and every comment, also one behind a line that goes.
function exceptAction(text, action) {
  const lines = text.split(/(?<=\n)/);
  const end = lines.findIndex((line, i) => i > 0 && line.trim() === '---');
  const header = lines.slice(0, end);
  let section = '', name = '';
  const kept = header.map(line => line.slice(0, line.length - commentOf(line).length)).filter(line => {
    if (!line.trim()) return false;
    if (/^\S/.test(line)) section = line.match(/^[\w$-]+/)[0];
    if (/^  \S/.test(line)) name = line.match(/\w+/)[0];
    return section !== 'actions' || (/^ /.test(line) && name !== action);
  });
  return [kept, header.map(commentOf).filter(Boolean), lines.slice(end)];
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
  return [lines.join(''), comments];
}

let changes = 0, locked = 0;
const exercised = new Set();
assert.equal(controls.length, Object.keys(fields).length + Object.keys(actionNames).length + 4);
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
  // Each of the seven, each other choice, and back. The library reads what the page reads, and the schema finds nothing that it did not find before.
  const library = readByLibrary(source), faults = schemaFaults(source);
  assert.ok(library || /^anti_gaslighting:/m.test(source), name);
  for (const action of Object.keys(actionNames)) {
    const old = decisionOf(before.policy.actions[action]);
    assert.equal(choiceOf(action).value, old, name + ' / ' + action);
    for (const value of Object.keys(choices).filter(one => one !== old)) {
      const where = name + ' / ' + action + ': ' + value;
      // An action with lists keeps them, unless it goes.
      const withChoice = policy => ({ ...policy, actions: { ...policy.actions, [action]: policy.actions[action]?.decision && value !== 'unset' ? { ...policy.actions[action], decision: value } : value } });
      const expected = withChoice(before.policy), wanted = library && withChoice(library);
      if (value === 'unset') delete wanted?.actions[action];
      await choose(action, value);
      const after = preview();
      assert.deepEqual(parseEditableGuardsPolicy(after).policy, expected, where);
      assert.deepEqual(readByLibrary(after), wanted, where);
      assert.deepEqual(schemaFaults(after), faults, where);
      assert.deepEqual(exceptAction(after, action), exceptAction(source, action), where);
      assert.equal(/^actions *:/m.test(after.split(/\n---/)[0]), Object.values(expected.actions).some(rule => rule !== 'unset'), where);
      assert.equal(/[^\r]\n/.test(after), /[^\r]\n/.test(source), where + ', line ends');
      await choose(action, old);
      assert.equal(preview(), source, where + ', and back');
      changes++;
    }
    exercised.add(choiceOf(action).id);
  }
  for (const el of controls) {
    if (exercised.has(el.id) && el.id.startsWith('cfg-act-')) continue;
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

// The schema refuses what is wrong, or its yes would mean nothing.
for (const { id, markdown } of JSON.parse(read('conformance/guards-md-v1/fixtures.json')).parseInvalid) {
  if (/^invalid-actions-(?!duplicate|eight)/.test(id)) assert.notDeepEqual(schemaFaults(markdown), [], id);
}

// The whole text, letter by letter.
for (const [end, file] of [['LF', waiting], ['CRLF', waiting.replaceAll('\n', '\r\n')]]) {
  const block = waiting.slice(waiting.indexOf('  delete_data:'), waiting.indexOf('    # that is all'));
  const last = '    commands: ["make reset*"]\n';
  for (const [action, value, from, to] of [
    ['publish_package', 'ask', '# what waits for me\n', '# what waits for me\n  publish_package: ask\n'],
    ['deploy', 'deny', '"ask"   # until March', '"deny"   # until March'],
    ['deploy', 'unset', '  deploy: "ask"   # until March\n', '  # until March\n'],
    ['delete_data', 'ask', "'deny' # sure", "'ask' # sure"],
    ['delete_data', 'unset', block, '  # all of it\n    # never in production\n      # ours\n    # sure\n'],
    ['spend_money', 'deny', last, last + '  spend_money: deny\n'],
    ['send_email', 'ask', last, last + '  send_email: ask\n'],
  ]) {
    assert.equal(waiting.split(from).length, 2, from);
    await load(file);
    await choose(action, value);
    const wanted = waiting.replace(from, () => to);
    assert.equal(preview(), end === 'LF' ? wanted : wanted.replaceAll('\n', '\r\n'), action + ': ' + value + ', ' + end);
  }
}

// The order of the page, whichever was chosen first. With the last one `actions:` goes too.
{
  const bare = '---\nguards_spec: "1.0"\nmode: enforce\n---\n\nNotes.\n', names = Object.keys(actionNames);
  await load(bare);
  for (const action of [...names].reverse()) await choose(action, 'ask');
  assert.equal(preview(), bare.replace('enforce\n', 'enforce\nactions:\n' + names.map(action => '  ' + action + ': ask\n').join('')));
  const full = preview();
  for (const action of names) await choose(action, 'unset');
  assert.equal(preview(), bare);
  // The same when the lines were in the file from the start, and next to another setting that changes.
  await load(full);
  for (const action of names) await choose(action, 'unset');
  assert.equal(preview(), bare);
  byId('cfg-mode').value = 'dry-run';
  await byId('cfg-mode').fire('change');
  await choose('deploy', 'deny');
  assert.equal(preview(), bare.replace('enforce\n', 'dry-run\nactions:\n  deploy: deny\n'));
  // What a person wrote behind the two lines stays.
  await load(bare.replace('enforce\n', 'enforce\nactions: # mine\n  deploy: ask # until March\n'));
  await choose('deploy', 'unset');
  assert.equal(preview(), bare.replace('enforce\n', 'enforce\n# mine\n  # until March\n'));
}

// What only the text can hold has a name in the note, for as long as it is there.
{
  const note = () => byId('wb-config-lock-banner').textContent;
  const all = 'Edit charge_customer, delete_data.tools, delete_data.commands, input under “The file itself”.';
  await load(waiting);
  assert.equal(note(), all);
  await choose('delete_data', 'ask');
  assert.equal(note(), all);
  await choose('delete_data', 'unset');
  assert.equal(note(), 'Edit charge_customer, input under “The file itself”.');
  await choose('delete_data', 'deny');
  assert.equal(note(), all);
}

// Each choice has a name that can be seen, and the three answers in the same order.
for (const [action, name] of Object.entries(actionNames)) {
  const [, label, options] = html.match(new RegExp('<label class="wb-field">\\s*<span>([^<]*)</span>\\s*<select id="' + choiceOf(action).id + '"[^>]*>([\\s\\S]*?)</select>\\s*</label>'));
  assert.equal(label, name);
  assert.deepEqual([...options.matchAll(/<option value="(\w+)">([^<]*)</g)].map(([, value, words]) => [value, words]), Object.entries(choices));
}

// The page names the agents that show a question. They are the ones for which the check asks; for every other one it refuses.
{
  const agents = { claude: 'Claude Code', copilot: 'GitHub Copilot', gemini: 'Gemini CLI', antigravity: 'Antigravity', codex: 'Codex', opencode: 'OpenCode', cursor: 'Cursor', windsurf: 'Windsurf', cline: 'Cline', qwen: 'Qwen Code', kiro: 'Kiro', factory: 'Factory Droid' };
  const [, named] = html.match(/>([^<>.]+) show you the question\. The other agents with a check refuse instead\./);
  for (const [host, name] of Object.entries(agents)) {
    const { decision } = evaluateActionGate({ actions: { deploy: 'ask' } }, { toolName: 'Bash', toolArgs: { command: 'vercel deploy --prod' }, command: 'vercel deploy --prod', host });
    assert.equal(decision, named.includes(name) ? 'ask' : 'deny', name);
  }
}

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

// Five calls in "Try it". Each belongs to one of the seven: with that one the library refuses it, with the six others it does not.
{
  const calls = {
    publish_package: ['npm publish', { command: 'npm publish' }],
    deploy: ['vercel deploy --prod', { command: 'vercel deploy --prod' }],
    delete_data: ['psql -c "DROP TABLE users"', { command: 'psql -c "DROP TABLE users"' }],
    post_public: ['gh pr comment 3 --body "done"', { command: 'gh pr comment 3 --body "done"' }],
    send_email: ['A mail sent by a tool', { to: 'a@example.com', subject: 'Hello', body: 'Hello' }],
  };
  const answers = all('[data-call]');
  assert.deepEqual(answers.map(cell => cell.getAttribute('data-call')), Object.keys(calls));
  const rows = [...html.matchAll(/<th [^>]*>([^<]*)<\/th>\s*<td [^>]*data-call="(\w+)"[^>]*>([^<]*)<\/td>\s*<td [^>]*>([^<]*)<\/td>/g)];
  assert.deepEqual(rows.map(([, call, action, answer, setting]) => [action, call.replaceAll('&quot;', '"'), answer, setting]),
    Object.entries(calls).map(([action, [call]]) => [action, call, 'Runs', actionNames[action]]));
  const only = (...names) => ({ actions: Object.fromEntries(names.map(action => [action, 'deny'])) });
  for (const [action, [call, toolArgs]] of Object.entries(calls)) {
    const asked = { toolName: toolArgs.command ? 'Bash' : 'mcp__mail__send_email', toolArgs, command: toolArgs.command };
    assert.equal(evaluateActionGate(only(action), asked).decision, 'deny', call);
    assert.equal(evaluateActionGate(only(...Object.keys(actionNames).filter(one => one !== action)), asked).decision, 'allow', call);
  }
  const said = () => answers.map(cell => cell.textContent + ' ' + cell.className.replace('mono-cell', '').trim());
  const policy = read('GUARDS.md');
  for (const mode of ['enforce', 'dry-run']) {
    const [asks, refuses] = mode === 'enforce' ? ['Asks you first ', 'Refused deny-word'] : ['Would ask you first ', 'Would be refused deny-word'];
    await load(policy.replace('mode: enforce', 'mode: ' + mode));
    assert.deepEqual(said(), Array(5).fill('Runs ok-word'));
    for (const [i, action] of Object.keys(calls).entries()) {
      for (const [value, words] of [['ask', asks], ['deny', refuses], ['unset', 'Runs ok-word']]) {
        await choose(action, value);
        assert.deepEqual(said(), Object.keys(calls).map((_, n) => (n === i ? words : 'Runs ok-word')), action + ': ' + value);
      }
    }
  }
  await load(waiting);
  assert.deepEqual(said(), ['Runs ok-word', 'Asks you first ', 'Refused deny-word', 'Runs ok-word', 'Runs ok-word']);
  await load(waiting.replace('"ask"', 'allow'));
  assert.deepEqual(said(), Array(5).fill('Check the file first deny-word'));
  await load(policy);
}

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
  for (const [id, wrong, right, line] of [['cfg-holdback', '9999', '512', 'holdback_chars: 512'], ['cfg-prem-conf', '05', '0.5', 'min_confidence: 0.5']]) {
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
  const mistake = 'There is a mistake in GUARDS.md: Line 3: unknown key "modx".';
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
  assert.deepEqual(heard(), ['wb-file-state: There is a mistake in GUARDS.md: Line 3: invalid top-level YAML syntax.']);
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
    const texts = {};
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
    ['Write it for me', describe, undo],
    ['Write it for me, twice', async () => { await describe(); await describe(); }, undo],
    ['two examples in a row', async () => { await examples()[2].fire('click'); await examples()[3].fire('click'); }, `The example “${STARTER_TEMPLATES[3].label}” is loaded. ` + undoThere],
  ]) {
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
  // "Write it for me" leaves AGENTS.md alone. What was written there counts afterwards as well.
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

// 6. The example for publishing asks first, and says so. No other example holds actions: an older check refuses every call when it finds them.
const actionsChosen = () => Object.fromEntries(Object.keys(actionNames).map(action => [action, choiceOf(action).value]).filter(([, value]) => value !== 'unset'));
{
  const asking = STARTER_TEMPLATES.filter(({ guardsMd }) => /^actions:/m.test(guardsMd));
  assert.deepEqual(asking.map(({ id }) => id), ['publishing']);
  assert.match(asking[0].summary, /^Publishing and deploying need your yes\./);
  for (const { guardsMd } of STARTER_TEMPLATES) for (const file of [guardsMd, withoutUsualSettings(guardsMd)]) assert.deepEqual(schemaFaults(file), []);
  await visit('templates');
  assert.deepEqual(actionsChosen(), {});
  await byId('wb-template-grid').children.find(card => card.children[0].textContent === asking[0].label).children.at(-1).fire('click');
  assert.deepEqual(actionsChosen(), { publish_package: 'ask', deploy: 'ask' });
}

// 7. "Write it for me": a wish about an action sets it, and the answer names it in the words of the page. Without such a wish there is none.
{
  const describe = async words => {
    byId('wb-prompt-input').value = words;
    await byId('wb-compiler-form').fire('submit');
    assert.deepEqual(schemaFaults(preview()), [], words);
    return byId('wb-compiler-receipt').textContent;
  };
  await visit('config');
  for (const [words, wanted, also = []] of [
    ['Ask me before publishing', { publish_package: 'ask' }, ['post_public']],
    ['A Python library. ask me before you publish a package', { publish_package: 'ask' }],
    ['never delete data', { delete_data: 'deny' }],
    ["Django on AWS, and don't drop any tables", { delete_data: 'deny' }],
    ['Ask me before you deploy. Never delete data.', { deploy: 'ask', delete_data: 'deny' }],
    ['Never delete data, but ask me before deploying', { deploy: 'ask', delete_data: 'deny' }],
    ['Never deploy without asking me', { deploy: 'ask' }],
    ['Never delete data, but never deploy without asking me', { deploy: 'ask', delete_data: 'deny' }],
    ['Ask me before sending an email or a message', { send_email: 'ask', send_message: 'ask' }],
    ['Do not send emails and ask me before spending money', { send_email: 'deny', spend_money: 'ask' }],
  ]) {
    const answer = await describe(words);
    for (const one of also) if (!(one in wanted)) await choose(one, 'unset');
    assert.deepEqual(actionsChosen(), wanted, words);
    for (const [action, value] of Object.entries(wanted)) assert.match(answer, new RegExp(choices[value] + ': [^.]*' + actionNames[action]), words);
    assert.doesNotMatch(answer, /nothing special|actions\./, words);
  }
  for (const words of [
    'a shop with Stripe',
    'A Next.js shop with Stripe payments, keys in .env and certs/',
    'We deploy to Vercel and publish packages to npm',
    'A Python service on Kubernetes that sends emails through SendGrid',
    'Never open .env; deployments run on Vercel',
    'Never print a payment key',
    "Don't show payment data to the model",
    'Never store emails',
    'Block tool calls with secrets, we use Slack tokens',
    'A bot that answers questions about deployments',
    'The agent may deploy without asking',
  ]) {
    const answer = await describe(words);
    assert.deepEqual(actionsChosen(), {}, words);
    assert.doesNotMatch(preview(), /^actions/m, words);
    assert.doesNotMatch(answer, new RegExp(Object.values(choices).join('|')), words);
  }
}
console.log('Examples, answers, numbers, mistakes, the way back and actions passed');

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
const { bindTabs } = await import('../site/ui.js');
const chosen = [];
const storyTabs = ['files', 'rules', 'git', 'mcp', 'app'].map((id) => byId(`story-tab-${id}`));
bindTabs(storyTabs, 'data-tab', (name, _, byHand) => chosen.push([name, byHand]));
await storyTabs[0].fire('keydown', { key: 'End' });
assert.equal(document.activeElement, storyTabs[4]);
await storyTabs[4].fire('keydown', { key: 'ArrowRight' });
assert.equal(document.activeElement, storyTabs[0]);
await storyTabs[0].fire('keydown', { key: 'ArrowRight' });
await storyTabs[3].fire('click');
assert.deepEqual(chosen, [['app', true], ['files', true], ['rules', true], ['mcp', true]]);
assert.deepEqual(storyTabs.map((tab) => tab.getAttribute('aria-selected')), ['false', 'false', 'false', 'true', 'false']);
assert.deepEqual(storyTabs.map((tab) => tab.getAttribute('tabindex')), ['-1', '-1', '-1', '0', '-1']);
for (const tab of storyTabs) assert.ok(byId(tab.getAttribute('aria-controls')), `No panel for ${tab.id}`);
console.log('The tabs of the home page work with the keyboard');
