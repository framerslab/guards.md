import { createDefaultGuardsPolicy, matchDenyPath as matches, parseGuardsPolicy, renderDenyPaths, writtenPatterns } from './reader.js?v=20261231z';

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

// Only new examples and compiler output pass through here. Opening a file never rewrites it.
export function examplePolicy(markdown) {
  markdown = markdown.replace(/\r\n/g, '\n');
  const end = markdown.indexOf('\n---', 3);
  const header = markdown.slice(0, end + 1);
  const policy = parseGuardsPolicy(markdown);
  const paths = renderDenyPaths(policy.piiRedaction.denyPaths);
  const settings = header
    .replace(/^(?:preset|allow_subdir_relax|issuer|standard|license):.*\n/gm, '')
    .replace(/^(?:premise_guard|anti_gaslighting):\n(?: .+\n)*/gm, '')
    .replace(/^  memory_write: verify_and_redact$/m, '  memory_write: redact')
    .replace(/^deny_paths:.*\n(?:  - .*\n)*/m, '')
    .replace(/^  deny_paths:.*\n(?:    - .*\n)*/m, '')
    .replace(/^pii_redaction:\n(?! )/m, '')
    .replace(/^pii_redaction:/m, 'redaction:');
  return settings + paths + markdown.slice(end);
}
