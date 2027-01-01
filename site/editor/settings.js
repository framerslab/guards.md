// What can need a person's yes, in the order of the page.
export const ACTIONS = {
  publish_package: 'Publish a package',
  deploy: 'Deploy',
  delete_data: 'Delete data in a database or a bucket',
  spend_money: 'Spend money',
  post_public: 'Post in public',
  send_message: 'Send a chat message',
  send_email: 'Send an email',
};

// An action is one word, or a decision with lists of its own.
export const decisionOf = rule => rule.decision ?? rule;

// Each row names the control, the setting in the file and the value the reader returns.
const fields = [
  ['cfg-mode', 'mode', 'mode'],
  ['cfg-preset', 'preset', 'preset'],
  ['cfg-subdir-relax', 'allow_subdir_relax', 'allowSubdirRelax'],
  ['cfg-holdback', 'pii_redaction.holdback_chars', 'holdbackChars'],
  ['cfg-diff-immunity', 'pii_redaction.code_diff_immunity', 'codeDiffImmunity'],
  ['cfg-deny-paths', 'pii_redaction.deny_paths', 'denyPaths'],
  ['cfg-denylist', 'pii_redaction.denylist', 'denylist'],
  ['cfg-prem-conf', 'premise_guard.min_confidence', 'premiseGuard.min_confidence'],
  ['cfg-prem-rev', 'premise_guard.revisions', 'premiseGuard.revisions'],
  ['cfg-prem-failopen', 'premise_guard.fail_open', 'premiseGuard.fail_open'],
];
for (const key of ['input', 'tool_call', 'tool_output', 'stream_output', 'memory_write']) {
  fields.push(['cfg-b-' + key.replace('_', '-'), 'boundaries.' + key, 'boundaries.' + key]);
}
for (const key of Object.keys(ACTIONS)) {
  fields.push(['cfg-act-' + key.replaceAll('_', '-'), 'actions.' + key, 'actions.' + key]);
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
function changeSetting(text, name, value) {
  const lines = text.split(/(?<=\n)/);
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  const start = lines.findIndex(line => line.trim() === '---') + 1;
  const end = lines.findIndex((line, i) => i >= start && line.trim() === '---');
  let [section, child] = name.split('.');
  if (section === 'premise_guard' && lines.slice(start, end).some(line => lineKey(line) === 'anti_gaslighting')) {
    section = 'anti_gaslighting';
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
    const old = rest.replace(/(^|\s)#.*/, '').trim();
    const offset = old ? rest.indexOf(old) : 0;
    const mark = !list && /^['"]/.test(old) ? old[0] : '';
    const next = old ? mark + replacement + mark : replacement ? ' ' + replacement : '';
    const prefix = block && old ? line.slice(0, colon) : line.slice(0, colon + offset);
    lines[row] = prefix + next + rest.slice(offset + old.length);
  }
  if (list) {
    let index = 0;
    let i = row + 1;
    while (i < lines.length) {
      const line = lines[i];
      if (/^\s*(?:#|$)/.test(line)) { i++; continue; }
      if (!/^    - /.test(line)) break;
      const item = line.slice(6).replace(/\s+#.*/, '').trim();
      const keep = block && index < value.length;
      if (keep) {
        const next = value[index++];
        if (item.replace(/^(['"])(.*)\1$/, '$2') !== next) {
          lines[i] = line.slice(0, 6) + line.slice(6).replace(item, () => quote(next));
        }
        i++;
      } else {
        const comment = line.match(/\s+#.*/);
        if (comment) lines[i++] = '    ' + line.slice(comment.index).trimStart();
        else lines.splice(i, 1);
      }
    }
    if (block && index < value.length) {
      lines.splice(i, 0, value.slice(index).map(item => '    - ' + quote(item) + newline).join(''));
    }
  }
  return lines.join('');
}

// The comment on a line, as a line of its own, or nothing. A # in quotes starts none.
function commentOn(line) {
  const at = line.replace(/"[^"]*"|'[^']*'/g, quoted => quoted.replaceAll('#', '-')).search(/(?<!\S)#/);
  return at < 0 ? [] : [line.match(/^\s*/)[0] + line.slice(at)];
}

// The lines of an action: the one with its name, and the last that says something about it.
function placeOf(section, name) {
  const first = section.findIndex(line => /^  \w/.test(line) && lineKey(line) === name);
  let last = first;
  for (let i = first + 1; first > 0 && i < section.length && !/^  \w/.test(section[i]); i++) {
    if (!/^\s*(?:#|$)/.test(section[i])) last = i;
  }
  return { first, last };
}

// A new action goes below the nearest one that stands before it on the page. When an action goes, its comments stay.
function changeActions(text, changes) {
  const names = Object.keys(ACTIONS);
  if (!names.some(name => changes.has('actions.' + name))) return text;
  const lines = text.split(/(?<=\n)/);
  const newline = text.includes('\r\n') ? '\r\n' : '\n';
  const start = lines.findIndex(line => line.trim() === '---') + 1;
  const end = lines.findIndex((line, i) => i >= start && line.trim() === '---');
  const top = lines.findIndex((line, i) => i >= start && i < end && /^\w/.test(line) && lineKey(line) === 'actions');
  const at = top < 0 ? end : top;
  let below = at;
  if (top >= 0) do below++; while (/^[\s#]/.test(lines[below]));
  const section = top < 0 ? ['actions:' + newline] : lines.slice(at, below);
  for (const [i, name] of names.entries()) {
    const decision = changes.get('actions.' + name);
    if (!decision) continue;
    const { first, last } = placeOf(section, name);
    if (first < 0) {
      const above = names.slice(0, i).map(other => placeOf(section, other).last).filter(row => row > 0).pop() ?? 0;
      section.splice(above + 1, 0, '  ' + name + ': ' + decision + newline);
    } else if (decision === 'unset') {
      section.splice(first, last - first + 1, ...section.slice(first, last + 1).flatMap(commentOn));
    } else {
      const row = section.findIndex((line, j) => j >= first && /^(?:  \w+|    decision)\s*:\s*['"]?(?:ask|deny)/.test(line));
      section[row] = section[row].replace(/(:\s*['"]?)(?:ask|deny)/, '$1' + decision);
    }
  }
  if (!section.some(line => /^  \w/.test(line))) section.splice(0, 1, ...commentOn(section[0]));
  lines.splice(at, below - at, ...section);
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
  let section = '', action = '';
  for (const [, indent = '', key] of header.matchAll(/^(  |    )?([\w$]+) *:/gm)) {
    if (!indent) section = key;
    else if (section === 'actions') {
      // An action with a name of its own, and the lists of one of ours.
      if (indent.length === 2) action = key;
      const isOurs = Object.hasOwn(ACTIONS, action);
      if (indent.length === 2 && !isOurs) extra.push(key);
      if (indent.length === 4 && isOurs && key !== 'decision') extra.push(action + '.' + key);
      continue;
    } else if (indent.length === 4) continue;
    if (shown.has(key) || ['guards_spec', 'boundaries', 'pii_redaction', 'premise_guard', 'anti_gaslighting', 'presets', 'actions'].includes(key)) continue;
    extra.push(key === 'enabled' ? section + '.' + key : key);
  }
  return extra;
}

export function bindSettings(parse, save) {
  const controls = fields.map(([id, name, property]) => ({ el: document.getElementById(id), note: document.getElementById('note-' + id), name, property }));
  const groups = Array.from(document.querySelectorAll('[data-cfg-preset]'));
  for (const el of groups) controls.push({ el, name: 'pii_redaction.presets', property: 'presets' });
  const banner = document.getElementById('wb-config-lock-banner');
  let edits = new Map();
  let original, current, policy, notice;
  let closed = []; // the lists that no field can show
  const show = message => write(banner, message);
  const nameTextOnly = (text, parsed) => {
    const extra = textOnlyParts(text, parsed).concat(closed);
    notice = extra.length ? 'Edit ' + extra.join(', ') + ' under “The file itself”.' : '';
  };
  // A number that was not saved stays named until it is right.
  const remind = () => show(controls.filter(({ note }) => note && !note.hidden).map(({ note }) => note.textContent).join(' ') || notice);

  function update(control, typing) {
    const { el, note, name, property, initial } = control;
    if (el.disabled) return;
    let value;
    if (name === 'pii_redaction.presets') {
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
    for (const [field, setting] of changes) if (!field.startsWith('actions.')) next = changeSetting(next, field, setting);
    next = changeActions(next, changes);
    const result = parse(next);
    // An action with lists keeps them when its decision changes.
    const wanted = control.rule?.decision && value !== 'unset' ? { ...control.rule, decision: value } : value;
    if (!result.ok || !same(result.policy, withSetting(policy, property, wanted))) {
      show('Edit ' + name.split('.').pop() + ' under “The file itself”. This change has not been saved.');
      return;
    }
    edits = changes;
    nameTextOnly(next, result);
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
    closed = [];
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
      control.rule = readSetting(parsed.policy, property);
      const value = property.startsWith('actions.') ? decisionOf(control.rule) : control.rule;
      control.initial = control.saved = value;
      if (property === 'presets') el.checked = value.includes(el.getAttribute('data-cfg-preset'));
      else if (el.type === 'checkbox') el.checked = value;
      else if (Array.isArray(value)) {
        // A line per item cannot describe escaped quotes, spaces at the ends or a comma inside quotes.
        el.disabled = value.some(item => item !== item.trim() || /\\|''|^["']|["']$/.test(item));
        if (el.disabled) closed.push(control.name.split('.').pop());
        el.value = el.disabled ? '' : value.join('\n');
      } else el.value = String(value);
    }
    nameTextOnly(text, parsed);
    show(notice);
  };
}
