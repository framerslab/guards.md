import { stripInlineComment } from './reader.js?v=20270101j';

// Each row names the control, the setting in the file and the value the reader returns.
const fields = [
  ['cfg-mode', 'mode', 'mode'],
  ['cfg-holdback', 'redaction.holdback_chars', 'holdbackChars'],
  ['cfg-diff-immunity', 'redaction.code_diff_immunity', 'codeDiffImmunity'],
  ['cfg-deny-paths', 'deny_paths', 'denyPaths'],
  ['cfg-denylist', 'redaction.denylist', 'denylist'],
];
for (const key of ['input', 'tool_call', 'tool_output', 'stream_output', 'memory_write']) {
  fields.push(['cfg-b-' + key.replace('_', '-'), 'boundaries.' + key, 'boundaries.' + key]);
}

// While a person types, half a word or half a number counts as a mistake. It is named when the keys have rested this long, in milliseconds.
export const PAUSE = 700;

// A screen reader reads a live element again whenever it is written to, even when the words are the same.
export const write = (el, text) => { if (el.textContent !== text) el.textContent = text; };

// A field with a mistake in it points to the words that name it, for as long as they stand there.
export function mark(field, note, wrong) {
  note.hidden = !wrong;
  if (wrong) {
    field.setAttribute('aria-invalid', 'true');
    field.setAttribute('aria-describedby', note.id);
  } else {
    field.removeAttribute('aria-invalid');
    field.removeAttribute('aria-describedby');
  }
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const quote = item => item.includes('"') || item.includes('\\') ? `'${item}'` : JSON.stringify(item);
const valueOnLine = text => stripInlineComment(text.replace(/\r?\n$/, ''));
const lineKey = line => /^ *(\w+)\s*:/.exec(line)?.[1];
const readSetting = (policy, property) => property.split('.').reduce((obj, key) => obj[key], policy);

function withSetting(policy, property, value) {
  const [key, child] = property.split('.');
  const next = { ...policy };
  if (child) next[key] = { ...policy[key], [child]: value };
  else next[key] = value;
  // The reader also exposes this setting directly.
  if (property === 'boundaries.stream_output') next.streamOutput = value;
  return next;
}

// The file has already been read. Only look for a key at its own depth, above the closing line.
export function changeSetting(text, name, value) {
  const lines = text.split(/(?<=\n)/);
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  const start = lines.findIndex(line => line.trim() === '---') + 1;
  const end = lines.findIndex((line, i) => i >= start && line.trim() === '---');
  let [section, child] = name.split('.');
  const header = lines.slice(start, end).join('');
  if (section === 'redaction' && /^pii_redaction *:/m.test(header)) section = 'pii_redaction';
  if (section === 'deny_paths' && /^  deny_paths *:/m.test(header)) {
    // When both lists exist the field edits their union. Keep the old section's other settings and comments.
    if (/^deny_paths *:/m.test(header)) {
      const top = changeSetting(text, 'pii_redaction.deny_paths', []);
      return changeSetting(top, 'top.deny_paths', value);
    }
    section = 'pii_redaction';
    child = 'deny_paths';
  } else if (section === 'top') {
    section = child;
    child = undefined;
  }
  let row = lines.findIndex((line, i) => i >= start && i < end && /^\w/.test(line) && lineKey(line) === section);
  const list = Array.isArray(value);
  const block = list && child !== 'presets' && value.length > 0;
  const replacement = block ? '' : list ? '[' + value.join(', ') + ']' : String(value);
  const entry = (child ? '  ' : '') + (child || section) + ':' + (replacement ? ' ' + replacement : '') + newline;
  if (row < 0) {
    lines.splice(end, 0, ...(child ? [section + ':' + newline] : []), entry);
    row = end + (child ? 1 : 0);
  } else {
    if (child) {
      lines[row] = lines[row].replace(/: *\{\}/, ':');
      const first = row + 1;
      row = first;
      while (row < end && !/^[^\s#]/.test(lines[row])) {
        if (/^  \w/.test(lines[row]) && lineKey(lines[row]) === child) break;
        row++;
      }
      if (row === end || !/^  \w/.test(lines[row])) {
        row = first;
        lines.splice(row, 0, entry);
      }
    }
    // Retain any quotes, spacing and trailing comment on this line.
    const line = lines[row];
    const colon = line.indexOf(':') + 1;
    const rest = line.slice(colon);
    const old = valueOnLine(rest);
    const offset = old ? rest.indexOf(old) : 0;
    const mark = !list && /^['"]/.test(old) ? old[0] : '';
    const next = old ? mark + replacement + mark : replacement ? ' ' + replacement : '';
    const prefix = block && old ? line.slice(0, colon) : line.slice(0, colon + offset);
    lines[row] = prefix + next + rest.slice(offset + old.length);
  }
  if (list) {
    const prefix = child ? '    - ' : '  - ';
    let index = 0;
    let i = row + 1;
    while (i < lines.length) {
      const line = lines[i];
      if (/^\s*(?:#|$)/.test(line)) { i++; continue; }
      if (!line.startsWith(prefix)) break;
      const item = valueOnLine(line.slice(prefix.length));
      const keep = block && index < value.length;
      if (keep) {
        const next = value[index++];
        if (item.replace(/^(['"])(.*)\1$/, '$2') !== next) {
          lines[i] = prefix + line.slice(prefix.length).replace(item, () => quote(next));
        }
        i++;
      } else {
        const comment = line.slice(line.indexOf(item, prefix.length) + item.length).trimStart();
        if (comment) lines[i++] = prefix.slice(0, -2) + comment;
        else lines.splice(i, 1);
      }
    }
    if (block && index < value.length) {
      lines.splice(i, 0, value.slice(index).map(item => prefix + quote(item) + newline).join(''));
    }
  }
  return lines.join('');
}

function textOnlyParts(text, parsed) {
  if (!parsed.ok) {
    const line = /^Line (\d+)/.exec(parsed.error)?.[1];
    const part = parsed.error.includes('vault_allow_tools') ? 'vault_allow_tools'
      : line ? 'line ' + line : parsed.error.includes('guards_spec') ? 'guards_spec'
      : parsed.error.includes('denylist') ? 'denylist' : 'the lines marked ---';
    return [part];
  }
  const header = text.trim().split(/\r?\n---(?:\r?\n|$)/)[0];
  const extra = [];
  const shown = new Set(fields.map(([, name]) => name.split('.').pop()));
  let section = '';
  for (const [, indent, key] of header.matchAll(/^(  )?([\w$]+) *:/gm)) {
    if (!indent) section = key;
    if (shown.has(key) || ['guards_spec', 'boundaries', 'redaction', 'pii_redaction', 'presets'].includes(key)) continue;
    extra.push(key === 'enabled' ? section + '.' + key : key);
  }
  return extra;
}

export function bindSettings(parse, save) {
  const controls = fields.map(([id, name, property]) => ({ el: document.getElementById(id), note: document.getElementById('note-' + id), name, property }));
  const groups = Array.from(document.querySelectorAll('[data-cfg-preset]'));
  for (const el of groups) controls.push({ el, name: 'redaction.presets', property: 'presets' });
  const banner = document.getElementById('wb-config-lock-banner');
  let edits = new Map();
  let original, current, policy, notice;
  const show = message => write(banner, message);
  // A number that was not saved stays named until it is right.
  const remind = () => show(controls.filter(({ note }) => note && !note.hidden).map(({ note }) => note.textContent).join(' ') || notice);

  function update(control, typing) {
    const { el, note, name, property, initial } = control;
    if (el.disabled) return;
    let value;
    if (name === 'redaction.presets') {
      const selected = groups.filter(box => box.checked).map(box => box.getAttribute('data-cfg-preset'));
      value = initial.filter(group => selected.includes(group)).concat(selected.filter(group => !initial.includes(group)));
    } else if (Array.isArray(initial)) {
      value = el.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      if (value.some(item => (item.includes('"') || item.includes('\\')) && item.includes("'"))) {
        show('Edit ' + name.split('.').pop() + ' under “The file itself” to mix quote marks.');
        return;
      }
    } else if (el.type === 'checkbox') value = el.checked;
    else if (typeof initial === 'boolean') value = el.value === 'true';
    else if (typeof initial === 'number') {
      const wrong = el.value === '' || el.validity?.valid === false;
      window.clearTimeout(control.timer);
      if (wrong && typing) control.timer = window.setTimeout(() => { mark(el, note, true); remind(); }, PAUSE);
      else mark(el, note, wrong);
      // 999 on the way to 9999 was never meant. A wrong number puts back the one from before the first key.
      value = wrong ? control.saved : Number(el.value);
      if (!typing) control.saved = value;
    } else value = el.value;

    // Start at the last text edit. Removing a change brings back the original lines exactly.
    const changes = new Map(edits);
    if (same(value, initial)) changes.delete(name);
    else changes.set(name, value);
    let next = original;
    for (const [field, setting] of changes) next = changeSetting(next, field, setting);
    const result = parse(next);
    if (!result.ok || !same(result.policy, withSetting(policy, property, value))) {
      show('Edit ' + name.split('.').pop() + ' under “The file itself”. This change has not been saved.');
      return;
    }
    edits = changes;
    remind();
    if (next === current) return;
    current = next;
    policy = result.policy;
    save(next);
  }

  for (const control of controls) {
    const { el } = control;
    el.addEventListener('change', () => update(control, false));
    if (el.tagName === 'TEXTAREA' || el.type === 'number') el.addEventListener('input', () => update(control, true));
  }
  return (text, parsed) => {
    policy = parsed.policy;
    current = original = text;
    edits.clear();
    const extra = textOnlyParts(text, parsed);
    for (const control of controls) {
      const { el, note, property } = control;
      window.clearTimeout(control.timer);
      if (note) mark(el, note, false);
      el.disabled = !parsed.ok;
      if (!parsed.ok) {
        if (el.type === 'checkbox') el.checked = false;
        else el.value = '';
        continue;
      }
      const value = readSetting(parsed.policy, property);
      control.initial = control.saved = value;
      if (property === 'presets') el.checked = value.includes(el.getAttribute('data-cfg-preset'));
      else if (el.type === 'checkbox') el.checked = value;
      else if (Array.isArray(value)) {
        // A line per item cannot describe escaped quotes, spaces at the ends or a comma inside quotes.
        el.disabled = value.some(item => item !== item.trim() || /"|\\|''|^["']|["']$/.test(item));
        if (el.disabled) extra.push(control.name.split('.').pop());
        el.value = el.disabled ? '' : value.join('\n');
      } else el.value = String(value);
    }
    notice = extra.length ? 'Edit ' + extra.join(', ') + ' under “The file itself”.' : '';
    show(notice);
  };
}
