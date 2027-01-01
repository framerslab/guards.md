import { createDefaultGuardsPolicy, GuardsPolicyParseError, matchDenyPath as matches, parseGuardsFile, writtenPatterns } from './reader.js?v=20270101m';

// Keep the BOM for the reader. Only locate a bad byte by line if decoding failed.
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
export function decodeFile(bytes) {
  try {
    return utf8.decode(bytes);
  } catch {
    let line = 1;
    for (let start = 0; start < bytes.length; line++) {
      const end = bytes.indexOf(10, start);
      try {
        utf8.decode(bytes.subarray(start, end < 0 ? bytes.length : end));
      } catch {
        break;
      }
      if (end < 0) break;
      start = end + 1;
    }
    throw new GuardsPolicyParseError('Save the file as UTF-8', line);
  }
}

export function matchDenyPath(file, patterns = createDefaultGuardsPolicy().piiRedaction.denyPaths) {
  return matches(file, patterns);
}

// The editor and stream preview use the names in the form and keep paths as typed.
const settingsOf = object => Object.fromEntries(Object.entries(object).map(([key, value]) =>
  [key.replace(/[A-Z]/g, letter => '_' + letter.toLowerCase()), value]));

export function parseEditableGuardsPolicy(text) {
  try {
    const warnings = [];
    const policy = parseGuardsFile(text, { onWarning: message => warnings.push(message) });
    const { enabled, categories = null, usesDefaultDenyPaths, ...settings } = policy.piiRedaction;
    return { ok: true, warnings, policy: {
      guardsSpec: policy.guardsSpec,
      mode: policy.mode,
      actions: policy.actions || {},
      preset: policy.preset,
      allowSubdirRelax: policy.allowSubdirRelax,
      boundaries: settingsOf(policy.boundaries),
      streamOutput: policy.boundaries.streamOutput,
      piiEnabled: enabled,
      premiseEnabled: policy.premiseGuard.enabled,
      premiseGuard: settingsOf(policy.premiseGuard),
      ...settings,
      categories,
      denyPaths: writtenPatterns(policy),
      markdownBody: text.slice(text.search(/\r?\n---(?:\r?\n|$)/)).trim().slice(3).trim(),
    } };
  } catch (err) {
    return { ok: false, error: err.message.replace(/^GUARDS\.md line /, 'Line ') };
  }
}
