import { createDefaultGuardsPolicy, matchDenyPath as matches, parseGuardsPolicy, writtenPatterns } from './reader.js?v=20270101a';

export function matchDenyPath(file, patterns = createDefaultGuardsPolicy().piiRedaction.denyPaths) {
  return matches(file, patterns);
}

// The editor and stream preview use the names in the form and keep paths as typed.
const settingsOf = object => Object.fromEntries(Object.entries(object).map(([key, value]) =>
  [key.replace(/[A-Z]/g, letter => '_' + letter.toLowerCase()), value]));

export function parseEditableGuardsPolicy(text) {
  try {
    const policy = parseGuardsPolicy(text);
    const { enabled, categories = null, ...settings } = policy.piiRedaction;
    return { ok: true, policy: {
      guardsSpec: policy.guardsSpec,
      mode: policy.mode,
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
