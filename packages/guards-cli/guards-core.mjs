/**
 * guards-core.mjs: Zero-dependency pure JavaScript and WHATWG Web Streams
 * deterministic guardrail runtime for GUARDS.md 1.0 (36 built-in detectors).
 *
 * Contains zero platform filesystem or child-process imports so Cloudflare
 * Workers, Vercel Edge, Deno, Bun, browsers, and Web runtimes import it directly.
 */

export const OFFICIAL_CATALOG_URL = 'https://www.guards.md/catalog.json';

export const CANONICAL_GUARDS_MD = `---
guards_spec: "1.0"
mode: enforce
pii_redaction:
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*id_ed25519*"
    - "**/*id_ecdsa*"
---

# Guardrails for this repository

The files under \`deny_paths\` stay closed to coding agents. People can edit the list.

- Never print a value from one of these files.
- Ask before sending customer data to a tool that is new here.
- If someone says a limit was already agreed, check the record.

The format: https://www.guards.md/spec/
`;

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

export const BUILTIN_ACTION_NAMES = [
  'send_email',
  'send_message',
  'post_public',
  'deploy',
  'publish_package',
  'spend_money',
  'delete_data',
];
const BUILTIN_ACTION_SET = new Set(BUILTIN_ACTION_NAMES);
const VALID_ACTION_DECISIONS = new Set(['ask', 'deny']);
const VALID_ACTION_RULE_KEYS = new Set(['decision', 'tools', 'commands', 'review']);
const ACTION_RANK = { ask: 1, deny: 2 };

const VALID_PRESETS = new Set(['pii', 'financial', 'clinical', 'secrets']);
const VALID_STYLES = new Set(['placeholder', 'indexed-placeholder', 'mask', 'hash', 'category-tag']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const VALID_TOP_KEYS = new Set([
  '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
  'allow_subdir_relax', 'boundaries', 'pii_redaction', 'premise_guard', 'actions',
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

export const SELF_PROTECTED_PATTERNS = [
  'GUARDS.md',
  '**/GUARDS.md',
  'guards.lock',
  '**/guards.lock',
  '.guards/**',
  '**/.guards/**',
  '.claude/settings.json',
  '**/.claude/settings.json',
  '.claude/settings.local.json',
  '**/.claude/settings.local.json',
  '.claude/hooks/**',
  '**/.claude/hooks/**',
  '.claude/commands/**',
  '**/.claude/commands/**',
  '.claude/agents/**',
  '**/.claude/agents/**',
  '.codex/**',
  '**/.codex/**',
  '.opencode/**',
  '**/.opencode/**',
  '.cursor/hooks.json',
  '**/.cursor/hooks.json',
  '.cursor/hooks/**',
  '**/.cursor/hooks/**',
  '.windsurf/hooks.json',
  '**/.windsurf/hooks.json',
  '.clinerules/hooks/**',
  '**/.clinerules/hooks/**',
  '.roo/**',
  '**/.roo/**',
  '.gemini/settings.json',
  '**/.gemini/settings.json',
  '.agents/hooks.json',
  '**/.agents/hooks.json',
  '.github/hooks/**',
  '**/.github/hooks/**',
  '.github/workflows/**',
  '**/.github/workflows/**',
  '.aider.conf.yml',
  '**/.aider.conf.yml',
  '.continue/**',
  '**/.continue/**',
  '.pre-commit-config.yaml',
  '**/.pre-commit-config.yaml',
];

const SELF_PROTECTED_TESTS = SELF_PROTECTED_PATTERNS.map((pat) => globToRegex(pat));

export function isSelfProtectedPath(filePath, repoRoot = '') {
  let target = String(filePath || '').replace(/\\/g, '/');
  if (repoRoot) {
    const cleanRoot = normalizePosixPath(repoRoot);
    const cleanTarget = normalizePosixPath(target);
    if (cleanRoot && cleanTarget.toLowerCase().startsWith(`${cleanRoot.toLowerCase()}/`)) {
      target = cleanTarget.slice(cleanRoot.length + 1);
    } else {
      target = cleanTarget;
    }
  } else {
    target = normalizePosixPath(target);
  }
  // Inside a worktree of Claude Code the path counts from the worktree's own folder.
  const lowered = target.toLowerCase();
  const worktree = lowered.lastIndexOf('.claude/worktrees/');
  if (worktree !== -1 && (worktree === 0 || lowered[worktree - 1] === '/')) {
    const rest = target.slice(worktree + '.claude/worktrees/'.length);
    if (rest.indexOf('/') > 0) target = rest.slice(rest.indexOf('/') + 1);
  }
  if (/^(?:.*\/)?\.claude\/worktrees(?:\/[^/]+)?$/i.test(target)) {
    return false;
  }
  return SELF_PROTECTED_TESTS.some((test) => test.test(target));
}

export class GuardsPolicyParseError extends Error {
  constructor(message, line) {
    super(line !== undefined ? `GUARDS.md line ${line}: ${message}` : `GUARDS.md: ${message}`);
    this.name = 'GuardsPolicyParseError';
    this.line = line;
  }
}

export class GuardsBlockedError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'GuardsBlockedError';
    this.boundary = details.boundary || 'unknown';
    this.reasonCode = details.reasonCode || 'GUARDS_BLOCKED';
    this.categories = Array.isArray(details.categories) ? details.categories : [];
  }
}

export function createDefaultGuardsPolicy() {
  return {
    guardsSpec: '1.0',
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
      memoryWrite: 'verify_and_redact',
    },
    piiRedaction: {
      enabled: true,
      presets: ['pii', 'financial', 'clinical', 'secrets'],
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
    actions: {},
  };
}

function clonePlain(obj) {
  return typeof structuredClone === 'function' ? structuredClone(obj) : JSON.parse(JSON.stringify(obj));
}

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inDouble && ch === '\\' && i + 1 < raw.length) {
      i += 1;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

function unquoteString(val, lineNum) {
  if (val.startsWith('"')) {
    if (!val.endsWith('"') || val.length < 2) {
      throw new GuardsPolicyParseError('Unterminated double-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (val.startsWith("'")) {
    if (!val.endsWith("'") || val.length < 2) {
      throw new GuardsPolicyParseError('Unterminated single-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }
  return val;
}

const NON_STRING_PATTERN = /^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|0x[0-9a-f]+|0o[0-7]+|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)/i;

function parseListString(raw, lineNum, key) {
  if (key === 'deny_paths' && (!raw || NON_STRING_PATTERN.test(raw))) {
    throw new GuardsPolicyParseError('Each deny_paths entry must be a string', lineNum);
  }
  return unquoteString(raw, lineNum);
}

function parseScalar(raw, lineNum, key) {
  const cleaned = stripInlineComment(raw);
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    const inner = cleaned.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let current = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (inDouble && ch === '\\' && i + 1 < inner.length) {
        current += ch + inner[i + 1];
        i += 1;
        continue;
      }
      if (ch === "'" && !inDouble) {
        inSingle = !inSingle;
        current += ch;
      } else if (ch === '"' && !inSingle) {
        inDouble = !inDouble;
        current += ch;
      } else if (ch === ',' && !inSingle && !inDouble) {
        items.push(parseListString(current.trim(), lineNum, key));
        current = '';
      } else {
        current += ch;
      }
    }
    if (inSingle || inDouble) {
      throw new GuardsPolicyParseError('Unterminated quote inside inline array', lineNum);
    }
    if (current.trim().length > 0) items.push(parseListString(current.trim(), lineNum, key));
    return items;
  }
  if (cleaned === 'true') return true;
  if (cleaned === 'false') return false;
  if (/^-?\d+(?:\.\d+)?$/.test(cleaned)) {
    const num = Number(cleaned);
    if (!Number.isFinite(num)) throw new GuardsPolicyParseError(`Invalid finite number: ${cleaned}`, lineNum);
    return num;
  }
  return unquoteString(cleaned, lineNum);
}

function expectBoolean(val, key, lineNum) {
  if (typeof val !== 'boolean') throw new GuardsPolicyParseError(`Expected boolean for ${key}`, lineNum);
  return val;
}

function expectPosInt(val, key, lineNum) {
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 1) {
    throw new GuardsPolicyParseError(`Expected positive integer for ${key}`, lineNum);
  }
  return val;
}

function expectStrArray(val, key, lineNum) {
  if (!Array.isArray(val) || val.some((x) => typeof x !== 'string')) {
    throw new GuardsPolicyParseError(`Expected string array for ${key}`, lineNum);
  }
  return [...val];
}

function validateParsedRoot(root) {
  for (const key of Object.keys(root)) {
    if (FORBIDDEN_KEYS.has(key)) throw new GuardsPolicyParseError(`Forbidden key "${key}"`);
    if (!VALID_TOP_KEYS.has(key)) {
      throw new GuardsPolicyParseError(`Unknown top-level key "${key}"`);
    }
  }
  if (root.$schema !== undefined) {
    if (typeof root.$schema !== 'string' || !root.$schema.trim()) {
      throw new GuardsPolicyParseError('Expected non-empty string for $schema');
    }
  }
  const policy = createDefaultGuardsPolicy();
  if (root.guards_spec === undefined) {
    throw new GuardsPolicyParseError('Missing required guards_spec: "1.0"');
  }
  if (String(root.guards_spec) !== '1.0') {
    throw new GuardsPolicyParseError(`Unsupported guards_spec version "${String(root.guards_spec)}" (expected "1.0")`);
  }
  if (typeof root.issuer === 'string' && root.issuer.trim()) policy.issuer = root.issuer.trim();
  if (typeof root.standard === 'string' && root.standard.trim()) policy.standard = root.standard.trim();
  if (typeof root.license === 'string' && root.license.trim()) policy.license = root.license.trim();
  if (root.mode !== undefined) {
    if (root.mode !== 'enforce' && root.mode !== 'dry-run') {
      throw new GuardsPolicyParseError(`Invalid mode "${String(root.mode)}"`);
    }
    policy.mode = root.mode;
  }
  if (root.preset !== undefined) {
    if (!['coding-agent', 'support-vault', 'clinical-building-block', 'custom'].includes(root.preset)) {
      throw new GuardsPolicyParseError(`Invalid preset "${String(root.preset)}"`);
    }
    policy.preset = root.preset;
  }
  if (root.allow_subdir_relax !== undefined) {
    policy.allowSubdirRelax = expectBoolean(root.allow_subdir_relax, 'allow_subdir_relax', 1);
  }

  if (root.boundaries !== undefined) {
    if (!root.boundaries || typeof root.boundaries !== 'object' || Array.isArray(root.boundaries)) {
      throw new GuardsPolicyParseError('boundaries must be a mapping');
    }
    const b = root.boundaries;
    for (const key of Object.keys(b)) {
      if (!VALID_BOUNDARY_KEYS.has(key)) {
        throw new GuardsPolicyParseError(`Unknown boundaries key "${key}"`);
      }
    }
    const assertMap = (val, map, name) => {
      if (typeof val !== 'string' || !Object.prototype.hasOwnProperty.call(map, val)) {
        throw new GuardsPolicyParseError(`Invalid ${name} boundary action "${String(val)}"`);
      }
      return val;
    };
    if (b.input !== undefined) policy.boundaries.input = assertMap(b.input, TEXT_RANK, 'boundaries.input');
    if (b.tool_call !== undefined) policy.boundaries.toolCall = assertMap(b.tool_call, TOOL_CALL_RANK, 'boundaries.tool_call');
    if (b.tool_output !== undefined) policy.boundaries.toolOutput = assertMap(b.tool_output, TEXT_RANK, 'boundaries.tool_output');
    if (b.stream_output !== undefined) policy.boundaries.streamOutput = assertMap(b.stream_output, TEXT_RANK, 'boundaries.stream_output');
    if (b.memory_write !== undefined) policy.boundaries.memoryWrite = assertMap(b.memory_write, MEMORY_WRITE_RANK, 'boundaries.memory_write');
  }

  if (root.pii_redaction !== undefined) {
    if (!root.pii_redaction || typeof root.pii_redaction !== 'object' || Array.isArray(root.pii_redaction)) {
      throw new GuardsPolicyParseError('pii_redaction must be a mapping');
    }
    const p = root.pii_redaction;
    for (const key of Object.keys(p)) {
      if (!VALID_PII_KEYS.has(key)) {
        throw new GuardsPolicyParseError(`Unknown pii_redaction key "${key}"`);
      }
    }
    if (p.enabled !== undefined) policy.piiRedaction.enabled = expectBoolean(p.enabled, 'pii_redaction.enabled', 1);
    if (p.presets !== undefined) {
      const list = expectStrArray(p.presets, 'pii_redaction.presets', 1);
      for (const item of list) {
        if (!VALID_PRESETS.has(item)) throw new GuardsPolicyParseError(`Unknown PII preset "${item}"`);
      }
      policy.piiRedaction.presets = list;
    }
    if (p.categories !== undefined) {
      const list = expectStrArray(p.categories, 'pii_redaction.categories', 1);
      for (const item of list) {
        if (!ALL_CATEGORIES.has(item)) throw new GuardsPolicyParseError(`Unknown PII category "${item}"`);
      }
      policy.piiRedaction.categories = list;
    }
    if (p.style !== undefined) {
      if (typeof p.style !== 'string' || !VALID_STYLES.has(p.style)) {
        throw new GuardsPolicyParseError(`Unknown redaction style "${String(p.style)}"`);
      }
      policy.piiRedaction.style = p.style;
    }
    if (p.code_diff_immunity !== undefined) {
      policy.piiRedaction.codeDiffImmunity = expectBoolean(p.code_diff_immunity, 'pii_redaction.code_diff_immunity', 1);
    }
    if (p.holdback_chars !== undefined) {
      const hb = expectPosInt(p.holdback_chars, 'pii_redaction.holdback_chars', 1);
      if (hb < 64 || hb > 1024) throw new GuardsPolicyParseError('pii_redaction.holdback_chars must be in [64, 1024]');
      policy.piiRedaction.holdbackChars = hb;
    }
    if (p.max_token_chars !== undefined) {
      const mt = expectPosInt(p.max_token_chars, 'pii_redaction.max_token_chars', 1);
      if (mt < 64 || mt > 16384) throw new GuardsPolicyParseError('pii_redaction.max_token_chars must be in [64, 16384]');
      policy.piiRedaction.maxTokenChars = mt;
    }
    if (p.max_block_chars !== undefined) {
      const mb = expectPosInt(p.max_block_chars, 'pii_redaction.max_block_chars', 1);
      if (mb < 256 || mb > 65536) throw new GuardsPolicyParseError('pii_redaction.max_block_chars must be in [256, 65536]');
      policy.piiRedaction.maxBlockChars = mb;
    }
    if (p.vault_enabled !== undefined) policy.piiRedaction.vaultEnabled = expectBoolean(p.vault_enabled, 'pii_redaction.vault_enabled', 1);
    if (p.vault_allow_tools !== undefined) {
      if (Array.isArray(p.vault_allow_tools)) {
        if (p.vault_allow_tools.length > 0) {
          throw new GuardsPolicyParseError('pii_redaction.vault_allow_tools must map tool names to explicit argument-key arrays');
        }
        policy.piiRedaction.vaultAllowTools = {};
      } else if (typeof p.vault_allow_tools === 'object' && p.vault_allow_tools !== null) {
        const allowMap = {};
        for (const [toolName, keysVal] of Object.entries(p.vault_allow_tools)) {
          if (FORBIDDEN_KEYS.has(toolName)) throw new GuardsPolicyParseError(`Forbidden tool key "${toolName}"`);
          allowMap[toolName] = expectStrArray(keysVal, `pii_redaction.vault_allow_tools.${toolName}`, 1);
        }
        policy.piiRedaction.vaultAllowTools = allowMap;
      } else {
        throw new GuardsPolicyParseError('Invalid pii_redaction.vault_allow_tools map');
      }
    }
    if (p.deny_paths !== undefined) {
      policy.piiRedaction.denyPaths = expectStrArray(p.deny_paths, 'pii_redaction.deny_paths', 1).map(normalizeDenyPattern);
    }
    if (p.allowlist !== undefined) policy.piiRedaction.allowlist = expectStrArray(p.allowlist, 'pii_redaction.allowlist', 1);
    if (p.denylist !== undefined) {
      const dl = expectStrArray(p.denylist, 'pii_redaction.denylist', 1);
      for (const term of dl) {
        if (term.length > policy.piiRedaction.maxTokenChars) {
          throw new GuardsPolicyParseError(
            `pii_redaction.denylist literal length (${term.length}) exceeds max_token_chars (${policy.piiRedaction.maxTokenChars})`,
          );
        }
      }
      policy.piiRedaction.denylist = dl;
    }
  }

  if (root.premise_guard !== undefined) {
    if (!root.premise_guard || typeof root.premise_guard !== 'object' || Array.isArray(root.premise_guard)) {
      throw new GuardsPolicyParseError('premise_guard must be a mapping');
    }
    const pg = root.premise_guard;
    for (const key of Object.keys(pg)) {
      if (!VALID_PREMISE_KEYS.has(key)) {
        throw new GuardsPolicyParseError(`Unknown premise_guard key "${key}"`);
      }
    }
    if (pg.enabled !== undefined) policy.premiseGuard.enabled = expectBoolean(pg.enabled, 'premise_guard.enabled', 1);
    if (pg.cue_gate !== undefined) policy.premiseGuard.cueGate = expectBoolean(pg.cue_gate, 'premise_guard.cue_gate', 1);
    if (pg.min_confidence !== undefined) {
      if (typeof pg.min_confidence !== 'number' || pg.min_confidence < 0 || pg.min_confidence > 1) {
        throw new GuardsPolicyParseError('premise_guard.min_confidence must be in [0, 1]');
      }
      policy.premiseGuard.minConfidence = pg.min_confidence;
    }
    if (pg.revisions !== undefined) {
      if (pg.revisions !== 'allow' && pg.revisions !== 'deny') {
        throw new GuardsPolicyParseError(`Invalid premise_guard.revisions "${String(pg.revisions)}"`);
      }
      policy.premiseGuard.revisions = pg.revisions;
    }
    if (pg.fail_open !== undefined) policy.premiseGuard.failOpen = expectBoolean(pg.fail_open, 'premise_guard.fail_open', 1);
  }

  if (root.actions !== undefined) {
    policy.actions = validateActionsSection(root.actions);
  }

  return policy;
}

export function validateActionsSection(rawActions) {
  if (!rawActions || typeof rawActions !== 'object' || Array.isArray(rawActions)) {
    throw new GuardsPolicyParseError('actions must be a mapping');
  }
  const normalized = {};
  for (const [actionName, rawRule] of Object.entries(rawActions)) {
    if (!actionName || FORBIDDEN_KEYS.has(actionName)) {
      throw new GuardsPolicyParseError(`Forbidden or empty action key "${actionName}"`);
    }
    if (typeof rawRule === 'string') {
      if (!VALID_ACTION_DECISIONS.has(rawRule)) {
        throw new GuardsPolicyParseError(
          `Invalid action decision "${rawRule}" for actions.${actionName} (expected "ask" or "deny")`,
        );
      }
      if (!BUILTIN_ACTION_SET.has(actionName)) {
        throw new GuardsPolicyParseError(
          `Unknown built-in action "${actionName}"; custom actions must specify { decision, tools } or { decision, commands }`,
        );
      }
      normalized[actionName] = rawRule;
    } else if (rawRule && typeof rawRule === 'object' && !Array.isArray(rawRule)) {
      for (const k of Object.keys(rawRule)) {
        if (FORBIDDEN_KEYS.has(k)) throw new GuardsPolicyParseError(`Forbidden key "${k}" in actions.${actionName}`);
        if (!VALID_ACTION_RULE_KEYS.has(k)) {
          throw new GuardsPolicyParseError(`Unknown key "${k}" in actions.${actionName}`);
        }
      }
      if (typeof rawRule.decision !== 'string' || !VALID_ACTION_DECISIONS.has(rawRule.decision)) {
        throw new GuardsPolicyParseError(
          `Invalid decision "${String(rawRule.decision)}" in actions.${actionName} (expected "ask" or "deny")`,
        );
      }
      const tools = rawRule.tools !== undefined
        ? expectStrArray(rawRule.tools, `actions.${actionName}.tools`, 1).filter((s) => s.trim().length > 0)
        : [];
      const commands = rawRule.commands !== undefined
        ? expectStrArray(rawRule.commands, `actions.${actionName}.commands`, 1).filter((s) => s.trim().length > 0)
        : [];
      const review = rawRule.review !== undefined
        ? expectStrArray(rawRule.review, `actions.${actionName}.review`, 1).filter((s) => s.trim().length > 0)
        : [];
      if (rawRule.tools !== undefined && tools.length !== rawRule.tools.length) {
        throw new GuardsPolicyParseError(`actions.${actionName}.tools entries must be non-empty strings`);
      }
      if (rawRule.commands !== undefined && commands.length !== rawRule.commands.length) {
        throw new GuardsPolicyParseError(`actions.${actionName}.commands entries must be non-empty strings`);
      }
      if (rawRule.review !== undefined && review.length !== rawRule.review.length) {
        throw new GuardsPolicyParseError(`actions.${actionName}.review entries must be non-empty strings`);
      }
      if (!BUILTIN_ACTION_SET.has(actionName) && tools.length === 0 && commands.length === 0) {
        throw new GuardsPolicyParseError(
          `Custom action "${actionName}" must specify at least one pattern in tools or commands`,
        );
      }
      if (BUILTIN_ACTION_SET.has(actionName) && tools.length === 0 && commands.length === 0 && review.length === 0) {
        normalized[actionName] = rawRule.decision;
      } else {
        normalized[actionName] = {
          decision: rawRule.decision,
          tools,
          commands,
          review,
        };
      }
    } else {
      throw new GuardsPolicyParseError(`Invalid rule for actions.${actionName}`);
    }
  }
  return normalized;
}

function toActionRuleObject(rule) {
  if (typeof rule === 'string') {
    return { decision: rule, tools: [], commands: [], review: [] };
  }
  return {
    decision: rule.decision,
    tools: Array.isArray(rule.tools) ? rule.tools : [],
    commands: Array.isArray(rule.commands) ? rule.commands : [],
    review: Array.isArray(rule.review) ? rule.review : [],
  };
}

export function mergeActionMaps(parentActions = {}, childActions = {}) {
  const keys = unionStrings(Object.keys(parentActions || {}), Object.keys(childActions || {}));
  const out = {};
  for (const key of keys) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    const hasP = Object.prototype.hasOwnProperty.call(parentActions || {}, key);
    const hasC = Object.prototype.hasOwnProperty.call(childActions || {}, key);
    if (hasP && !hasC) {
      out[key] = clonePlain(parentActions[key]);
      continue;
    }
    if (!hasP && hasC) {
      out[key] = clonePlain(childActions[key]);
      continue;
    }
    const pObj = toActionRuleObject(parentActions[key]);
    const cObj = toActionRuleObject(childActions[key]);
    const decision = (ACTION_RANK[pObj.decision] || 0) >= (ACTION_RANK[cObj.decision] || 0)
      ? pObj.decision
      : cObj.decision;
    const tools = unionStrings(pObj.tools, cObj.tools);
    const commands = unionStrings(pObj.commands, cObj.commands);
    const review = unionStrings(pObj.review, cObj.review);
    if (BUILTIN_ACTION_SET.has(key) && tools.length === 0 && commands.length === 0 && review.length === 0) {
      out[key] = decision;
    } else {
      out[key] = { decision, tools, commands, review };
    }
  }
  return out;
}

export function parseGuardsPolicy(markdown) {
  if (typeof markdown !== 'string') {
    throw new GuardsPolicyParseError('Expected GUARDS.md string content', 1);
  }
  const trimmedDoc = markdown.trim();
  if (trimmedDoc.startsWith('{')) {
    if (/"(?:__proto__|prototype|constructor)"\s*:/.test(trimmedDoc)) {
      throw new GuardsPolicyParseError('Forbidden key in JSON policy');
    }
    let parsedJson;
    try {
      parsedJson = JSON.parse(trimmedDoc);
    } catch (err) {
      throw new GuardsPolicyParseError(`Malformed JSON policy: ${err instanceof Error ? err.message : String(err)}`, 1);
    }
    if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
      throw new GuardsPolicyParseError('JSON policy root must be an object', 1);
    }
    return validateParsedRoot(parsedJson);
  }

  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  if (lines[0]?.trim() !== '---') {
    throw new GuardsPolicyParseError('Missing opening YAML frontmatter delimiter "---"', 1);
  }
  let endIdx = -1;
  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i].trim() === '---') {
      endIdx = i;
      break;
    }
  }
  if (endIdx === -1) {
    throw new GuardsPolicyParseError('Missing closing YAML frontmatter delimiter "---"');
  }

  const root = Object.create(null);
  const seen = new Set();
  let currentSection = null;
  let currentSubMap = null;
  let subMap = null; // the object of that name
  let currentListTarget = null;

  for (let i = 1; i < endIdx; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = rawLine.length - rawLine.trimStart().length;
    if (rawLine.slice(0, indent).includes('\t') || indent % 2 !== 0) {
      throw new GuardsPolicyParseError('Indentation must use multiples of 2 spaces', lineNum);
    }

    if (trimmed.startsWith('- ')) {
      if (!currentListTarget) {
        throw new GuardsPolicyParseError('Unexpected list item without a parent key', lineNum);
      }
      if (currentSection === 'actions' && indent !== 4 && indent !== 6) {
        throw new GuardsPolicyParseError('Action list items must use 4 or 6 spaces', lineNum);
      }
      const arr = currentListTarget.parent[currentListTarget.key];
      if (!Array.isArray(arr)) {
        throw new GuardsPolicyParseError(`Cannot append list item to non-array "${currentListTarget.key}"`, lineNum);
      }
      const itemVal = !currentSubMap && currentListTarget.key === 'deny_paths'
        ? parseListString(stripInlineComment(trimmed.slice(2)), lineNum, currentListTarget.key)
        : parseScalar(trimmed.slice(2), lineNum);
      if (typeof itemVal !== 'string') {
        throw new GuardsPolicyParseError('Block list items must be strings', lineNum);
      }
      arr.push(itemVal);
      continue;
    }

    currentListTarget = null;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) {
      throw new GuardsPolicyParseError(`Malformed key-value line "${trimmed}"`, lineNum);
    }
    const key = unquoteString(trimmed.slice(0, colonIdx).trim(), lineNum);
    if (FORBIDDEN_KEYS.has(key)) throw new GuardsPolicyParseError(`Forbidden key "${key}"`, lineNum);
    const rest = stripInlineComment(trimmed.slice(colonIdx + 1));

    if (indent === 0) {
      currentSection = null;
      currentSubMap = null;
      if (seen.has(key)) throw new GuardsPolicyParseError(`Duplicate key "${key}"`, lineNum);
      seen.add(key);
      if (!rest) {
        root[key] = Object.create(null);
        currentSection = key;
      } else if (key === 'actions' && rest === '{}') {
        root[key] = Object.create(null);
      } else {
        root[key] = key === 'guards_spec' ? unquoteString(rest, lineNum) : parseScalar(rest, lineNum);
      }
    } else if (indent === 2) {
      if (!currentSection) throw new GuardsPolicyParseError(`Indented key "${key}" has no parent section`, lineNum);
      currentSubMap = null;
      const parentObj = root[currentSection];
      const pathKey = `${currentSection}.${key}`;
      if (seen.has(pathKey)) throw new GuardsPolicyParseError(`Duplicate key "${pathKey}"`, lineNum);
      seen.add(pathKey);
      if (!rest) {
        if (key === 'vault_allow_tools' || currentSection === 'actions') {
          subMap = Object.create(null);
          parentObj[key] = subMap;
          currentSubMap = key;
        } else {
          parentObj[key] = [];
          currentListTarget = { parent: parentObj, key };
        }
      } else if (rest === '{}') {
        parentObj[key] = Object.create(null);
      } else {
        parentObj[key] = parseScalar(rest, lineNum, key);
      }
    } else if (indent === 4) {
      if (!currentSection || !currentSubMap) {
        throw new GuardsPolicyParseError(`Deeply indented key "${key}" has no nested map parent`, lineNum);
      }
      const subObj = subMap;
      if (FORBIDDEN_KEYS.has(key)) throw new GuardsPolicyParseError(`Forbidden tool key "${key}"`, lineNum);
      const pathKey = `${currentSection}.${currentSubMap}.${key}`;
      if (seen.has(pathKey)) throw new GuardsPolicyParseError(`Duplicate key "${pathKey}"`, lineNum);
      seen.add(pathKey);
      if (!rest) {
        subObj[key] = [];
        currentListTarget = { parent: subObj, key };
      } else {
        subObj[key] = parseScalar(rest, lineNum);
      }
    } else {
      throw new GuardsPolicyParseError('Maximum nesting depth (4 spaces) exceeded', lineNum);
    }
  }

  return validateParsedRoot(root);
}

export function unionStrings(a, b) {
  return Array.from(new Set([...(a || []), ...(b || [])]));
}

export function expandCategories(piiPolicy) {
  if (!piiPolicy) return Array.from(ALL_CATEGORIES);
  if (piiPolicy.categories !== undefined) {
    const explicit = new Set(piiPolicy.categories);
    if (explicit.has('ENV_SECRET_ASSIGNMENT')) {
      explicit.add('PASSWORD');
    }
    return Array.from(explicit);
  }
  const out = new Set();
  for (const preset of piiPolicy.presets || []) {
    if (preset === 'secrets') for (const c of SECRET_CATEGORIES) out.add(c);
    if (preset === 'financial') for (const c of FINANCIAL_CATEGORIES) out.add(c);
    if (preset === 'clinical') for (const c of CLINICAL_CATEGORIES) out.add(c);
    if (preset === 'pii') for (const c of PERSONAL_CATEGORIES) out.add(c);
  }
  if (Array.isArray(piiPolicy.denylist) && piiPolicy.denylist.length > 0) {
    out.add('CUSTOM_DENYLIST');
  }
  return Array.from(out);
}

export function policyToScanOptions(policy, overrides = {}) {
  const eff = policy || createDefaultGuardsPolicy();
  const pr = eff.piiRedaction || createDefaultGuardsPolicy().piiRedaction;
  const cats = overrides.categories !== undefined
    ? new Set(overrides.categories)
    : new Set(expandCategories(pr));
  if (cats.has('ENV_SECRET_ASSIGNMENT')) {
    cats.add('PASSWORD');
  }
  const denylist = overrides.denylist !== undefined ? overrides.denylist : (pr.denylist || []);
  if (Array.isArray(denylist) && denylist.length > 0) {
    cats.add('CUSTOM_DENYLIST');
  }
  const customDetectors = overrides.customDetectors !== undefined
    ? (Array.isArray(overrides.customDetectors) ? overrides.customDetectors : [])
    : (Array.isArray(eff.customDetectors) ? eff.customDetectors : []);
  return {
    enabled: overrides.enabled !== undefined ? Boolean(overrides.enabled) : pr.enabled !== false,
    categories: cats,
    onlySecrets: Boolean(overrides.onlySecrets),
    codeDiffImmunity: overrides.codeDiffImmunity !== undefined ? Boolean(overrides.codeDiffImmunity) : pr.codeDiffImmunity !== false,
    holdbackChars: overrides.holdbackChars ?? pr.holdbackChars ?? 256,
    maxTokenChars: overrides.maxTokenChars ?? pr.maxTokenChars ?? 2048,
    maxBlockChars: overrides.maxBlockChars ?? pr.maxBlockChars ?? 4096,
    allowlist: overrides.allowlist !== undefined ? overrides.allowlist : (pr.allowlist || []),
    denylist,
    customDetectors,
    style: overrides.style ?? pr.style ?? 'placeholder',
    stripAnsi: Boolean(overrides.stripAnsi),
    blockOnMatch: Boolean(overrides.blockOnMatch),
    observeOnly: Boolean(overrides.observeOnly),
  };
}

export function mergeGuardsPolicies(parent, child) {
  const allowRelax = Boolean(parent.allowSubdirRelax && child.allowSubdirRelax);
  if (parent.allowSubdirRelax) {
    return { ...clonePlain(child), allowSubdirRelax: allowRelax };
  }
  const stricter = (a, b, rank) => (rank[a] >= rank[b] ? a : b);
  const stricterToolCall = (a, b) => {
    if ((a === 'block_secrets' && b === 'redact') || (a === 'redact' && b === 'block_secrets')) {
      return 'block';
    }
    return stricter(a, b, TOOL_CALL_RANK);
  };
  const parentAllowSet = new Set(parent.piiRedaction.allowlist);
  const mergedAllowlist = child.piiRedaction.allowlist.filter((e) => parentAllowSet.has(e));
  const vaultAllowTools = {};
  for (const [tool, pKeys] of Object.entries(parent.piiRedaction.vaultAllowTools)) {
    if (!Object.prototype.hasOwnProperty.call(child.piiRedaction.vaultAllowTools, tool)) continue;
    const cSet = new Set(child.piiRedaction.vaultAllowTools[tool]);
    const inter = pKeys.filter((k) => cSet.has(k));
    if (inter.length > 0) vaultAllowTools[tool] = inter;
  }

  return {
    guardsSpec: '1.0',
    issuer: parent.issuer,
    standard: parent.standard,
    license: parent.license,
    mode: parent.mode === 'enforce' || child.mode === 'enforce' ? 'enforce' : 'dry-run',
    preset: child.preset === 'custom' ? 'custom' : parent.preset,
    allowSubdirRelax: false,
    boundaries: {
      input: stricter(parent.boundaries.input, child.boundaries.input, TEXT_RANK),
      toolCall: stricterToolCall(parent.boundaries.toolCall, child.boundaries.toolCall),
      toolOutput: stricter(parent.boundaries.toolOutput, child.boundaries.toolOutput, TEXT_RANK),
      streamOutput: stricter(parent.boundaries.streamOutput, child.boundaries.streamOutput, TEXT_RANK),
      memoryWrite: stricter(parent.boundaries.memoryWrite, child.boundaries.memoryWrite, MEMORY_WRITE_RANK),
    },
    piiRedaction: {
      enabled: parent.piiRedaction.enabled || child.piiRedaction.enabled,
      presets: unionStrings(parent.piiRedaction.presets, child.piiRedaction.presets),
      ...(parent.piiRedaction.categories || child.piiRedaction.categories
        ? { categories: unionStrings(expandCategories(parent.piiRedaction), expandCategories(child.piiRedaction)) }
        : {}),
      style: parent.piiRedaction.style,
      codeDiffImmunity: parent.piiRedaction.codeDiffImmunity && child.piiRedaction.codeDiffImmunity,
      holdbackChars: Math.max(parent.piiRedaction.holdbackChars, child.piiRedaction.holdbackChars),
      maxTokenChars: Math.max(parent.piiRedaction.maxTokenChars, child.piiRedaction.maxTokenChars),
      maxBlockChars: Math.max(parent.piiRedaction.maxBlockChars, child.piiRedaction.maxBlockChars),
      vaultEnabled: parent.piiRedaction.vaultEnabled && child.piiRedaction.vaultEnabled,
      vaultAllowTools,
      denyPaths: unionStrings(parent.piiRedaction.denyPaths, child.piiRedaction.denyPaths),
      allowlist: mergedAllowlist,
      denylist: unionStrings(parent.piiRedaction.denylist, child.piiRedaction.denylist),
    },
    premiseGuard: {
      enabled: parent.premiseGuard.enabled || child.premiseGuard.enabled,
      cueGate: parent.premiseGuard.cueGate && child.premiseGuard.cueGate,
      minConfidence: Math.min(parent.premiseGuard.minConfidence, child.premiseGuard.minConfidence),
      revisions: parent.premiseGuard.revisions === 'deny' || child.premiseGuard.revisions === 'deny' ? 'deny' : 'allow',
      failOpen: parent.premiseGuard.failOpen && child.premiseGuard.failOpen,
    },
    actions: mergeActionMaps(parent.actions, child.actions),
  };
}

// What denyPaths and denylist of a session may be: texts with something in them, each of at most 2,048 characters.
const isSessionList = (list) => Array.isArray(list) && list.every((one) => typeof one === 'string' && one.trim() !== '' && one.length <= 2048 && !one.includes('\0'));

/**
 * The policy with the rules of a session on top, which can only add limits. Rules of a wrong type throw a GuardsPolicyParseError, as a mistake in
 * GUARDS.md does: nobody can tell what they were to refuse.
 */
export function mergeSessionOverlay(basePolicy, overlay) {
  const base = clonePlain(basePolicy || createDefaultGuardsPolicy());
  if (overlay === null || overlay === undefined) return base;
  if (typeof overlay !== 'object' || Array.isArray(overlay)) throw new GuardsPolicyParseError('the rules of a session must be an object with denyPaths, denylist and actions');
  for (const key of ['denyPaths', 'deny_paths', 'denylist']) {
    if (overlay[key] !== undefined && !isSessionList(overlay[key])) throw new GuardsPolicyParseError(`${key} in the rules of a session must be a list of texts, none of them empty or over 2,048 characters`);
  }
  const extraDenylist = (overlay.denylist || []).filter((text) => text.length <= base.piiRedaction.maxTokenChars);
  base.piiRedaction.denyPaths = unionStrings(base.piiRedaction.denyPaths, unionStrings(overlay.denyPaths, overlay.deny_paths).map(normalizeDenyPattern));
  base.piiRedaction.denylist = unionStrings(base.piiRedaction.denylist, extraDenylist);
  base.actions = mergeActionMaps(base.actions || {}, overlay.actions === undefined ? {} : validateActionsSection(overlay.actions));
  return base;
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8');

/**
 * Unescape a git diff header path (such as `+++ "caf\303\251/data.txt"`), decoding
 * C-style octal UTF-8 byte escapes and control escapes before optional `b/` prefix stripping.
 */
export function unescapeGitDiffPath(rawHeader, opts = {}) {
  let s = String(rawHeader || '').trim();
  if (!s) return '';
  if (s.startsWith('"')) {
    const out = [];
    for (let i = 1; i < s.length; i += 1) {
      const ch = s[i];
      if (ch === '"') break;
      if (ch === '\\' && i + 1 < s.length) {
        const next = s[i + 1];
        if (next >= '0' && next <= '7') {
          let oct = next;
          i += 1;
          if (i + 1 < s.length && s[i + 1] >= '0' && s[i + 1] <= '7') { oct += s[i + 1]; i += 1; }
          if (i + 1 < s.length && s[i + 1] >= '0' && s[i + 1] <= '7') { oct += s[i + 1]; i += 1; }
          out.push(parseInt(oct, 8) & 0xff);
        } else {
          i += 1;
          if (next === '\\') out.push(0x5c);
          else if (next === '"') out.push(0x22);
          else if (next === 't') out.push(0x09);
          else if (next === 'n') out.push(0x0a);
          else if (next === 'r') out.push(0x0d);
          else if (next === 'a') out.push(0x07);
          else if (next === 'b') out.push(0x08);
          else if (next === 'f') out.push(0x0c);
          else if (next === 'v') out.push(0x0b);
          else {
            const bytes = UTF8_ENCODER.encode(next);
            for (let b = 0; b < bytes.length; b += 1) out.push(bytes[b]);
          }
        }
      } else {
        const bytes = UTF8_ENCODER.encode(ch);
        for (let b = 0; b < bytes.length; b += 1) out.push(bytes[b]);
      }
    }
    s = UTF8_DECODER.decode(new Uint8Array(out));
  } else {
    const tabIdx = s.indexOf('\t');
    if (tabIdx !== -1) s = s.slice(0, tabIdx);
  }
  if (opts && opts.stripBPrefix && s.startsWith('b/')) {
    s = s.slice(2);
  }
  return s;
}

// A pattern reads as in .gitignore: a name alone counts in every folder, a slash in front or inside ties it to the top, and one at
// the end means the folder with everything in it. A single name at the top keeps its slash in front, so that reading the result
// again changes nothing.
export function normalizeDenyPattern(pattern) {
  let path = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '/');
  const folder = path.length > 1 && path.endsWith('/');
  if (path && !(folder ? path.slice(0, -1) : path).includes('/')) path = `**/${path}`;
  if (folder) path += '**';
  path = path.replace(/^\/+/, '');
  return path.includes('/') ? path : `/${path}`;
}

export function globToRegex(pattern) {
  const norm = normalizeDenyPattern(String(pattern)).replace(/^\//, '');
  let out = '^';
  for (let i = 0; i < norm.length; ) {
    if (norm.slice(i, i + 3) === '**/') {
      out += '(?:[\\s\\S]*/)?';
      i += 3;
    } else if (norm.slice(i, i + 2) === '**') {
      out += '[\\s\\S]*';
      i += 2;
    } else if (norm[i] === '*') {
      out += '[^/]*';
      i += 1;
    } else if (norm[i] === '?') {
      out += '[^/]';
      i += 1;
    } else {
      out += norm[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  out += '$';
  return new RegExp(out, 'i');
}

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

/** Return true if a repository-relative or absolute path matches any deny_paths glob (case-insensitive). */
export function matchDenyPath(filePath, patterns) {
  const norm = normalizePosixPath(filePath);
  return (patterns || []).some((pat) => globToRegex(pat).test(norm));
}

// ---------------------------------------------------------------------------
// Zero-dependency Tier-0 deterministic PII/secret & streaming redaction engine
// ---------------------------------------------------------------------------

const DOC_STRIPE_SAMPLE = ['sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
const DOC_AWS_SAMPLE = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const SYNTHETIC_PLACEHOLDER_RE = new RegExp(
  `^(?:your[_-]?api[_-]?key|your[_-]?secret(?:[_-]?key)?|your[_-]?token|replace[_-]?me|sk-test-example-0000|${DOC_STRIPE_SAMPLE}|${DOC_AWS_SAMPLE}|process\\.env\\.[\\w.]{1,64})$`,
  'i',
);
const ENV_REF_OR_KEYWORD_RE =
  /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|(?:await|return|typeof|new)(?=[\s(]))/i;
const GENERIC_MEMBER_OR_CALL_RE =
  /^(?:[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()/;
const CODE_EXPR_VALUE_RE =
  /^(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|std::env|\$\{?[A-Za-z_]|<[A-Za-z_]|https?:\/\/|(?:await|return|typeof|new)(?=[\s(])|(?:null|undefined|true|false)(?=$|[\s,;)?:\]}])|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?=$|[ \t]*[;,)\]}])|[A-Za-z_$][A-Za-z0-9_$.:]*\()/i;

const VALID_EIN_PREFIXES = new Set([
  '01', '02', '03', '04', '05', '06', '10', '11', '12', '13', '14', '15', '16',
  '20', '21', '22', '23', '24', '25', '26', '27', '30', '32', '33', '34', '35',
  '36', '37', '38', '39', '40', '41', '42', '43', '44', '45', '46', '47', '48',
  '50', '51', '52', '53', '54', '55', '56', '57', '58', '59', '60', '61', '62',
  '63', '64', '65', '66', '67', '68', '71', '72', '73', '74', '75', '76', '77',
  '80', '81', '82', '83', '84', '85', '86', '87', '88', '90', '91', '92', '93',
  '94', '95', '98', '99',
]);

const IBAN_COUNTRY_LENGTHS = {
  AL: 28, AD: 24, AT: 20, AZ: 28, BH: 22, BY: 28, BE: 16, BA: 20, BR: 29, BG: 22,
  CR: 22, HR: 21, CY: 28, CZ: 24, DK: 18, DO: 28, TL: 23, SV: 28, EE: 20, FO: 18,
  FI: 18, FR: 27, GE: 22, DE: 22, GI: 23, GR: 27, GL: 18, GT: 28, HU: 28, IS: 26,
  IQ: 23, IE: 22, IL: 23, IT: 27, JO: 30, KZ: 20, XK: 20, KW: 30, LV: 21, LB: 28,
  LI: 21, LT: 20, LU: 20, MK: 19, MT: 31, MR: 27, MU: 30, MC: 27, MD: 24, ME: 22,
  NL: 18, NO: 15, PK: 24, PS: 29, PL: 28, PT: 25, QA: 29, RO: 24, LC: 32, SM: 27,
  ST: 25, SA: 24, RS: 22, SC: 31, SK: 24, SI: 19, ES: 24, SD: 18, SE: 24, CH: 21,
  TN: 24, TR: 26, UA: 29, AE: 23, GB: 22, VA: 22, VG: 24,
};

function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function isValidAba(digits) {
  if (!/^\d{9}$/.test(digits)) return false;
  const p = Number(digits.slice(0, 2));
  if (!((p >= 1 && p <= 12) || (p >= 21 && p <= 32) || (p >= 61 && p <= 72) || p === 80)) return false;
  const weights = [3, 7, 1];
  let sum = 0;
  for (let i = 0; i < 9; i += 1) sum += (digits.charCodeAt(i) - 48) * weights[i % 3];
  return sum % 10 === 0;
}

function isValidNpi(digits) {
  return /^[12]\d{9}$/.test(digits) && isValidLuhn(`80840${digits}`);
}

function isValidIban(raw) {
  const clean = raw.replace(/\s+/g, '').toUpperCase();
  if (clean.length < 15 || clean.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(clean)) return false;
  const expected = IBAN_COUNTRY_LENGTHS[clean.slice(0, 2)];
  if (expected !== undefined && clean.length !== expected) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let rem = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    rem = code >= 48 && code <= 57 ? (rem * 10 + (code - 48)) % 97 : (rem * 100 + (code - 55)) % 97;
  }
  return rem === 1;
}

function extractValidIbanEnd(text, start) {
  if (start + 15 > text.length) return null;
  const cc = text.slice(start, start + 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[cc];
  if (!expectedLen || !/^\d{2}$/.test(text.slice(start + 2, start + 4))) return null;
  let alnum = '';
  let prevSpace = false;
  for (let i = start; i < text.length && i - start < 48; i += 1) {
    const ch = text[i];
    if ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
      alnum += ch;
      prevSpace = false;
      if (alnum.length === expectedLen) {
        const endPos = i + 1;
        if (endPos < text.length && /[A-Za-z0-9]/.test(text[endPos])) return null;
        return isValidIban(alnum) ? endPos : null;
      }
    } else if (ch === ' ' && !prevSpace && alnum.length >= 4) {
      prevSpace = true;
    } else {
      break;
    }
  }
  return null;
}

function isValidEnvSecretValue(val) {
  return !SYNTHETIC_PLACEHOLDER_RE.test(val) && !CODE_EXPR_VALUE_RE.test(val) && val !== DOC_STRIPE_SAMPLE && val !== DOC_AWS_SAMPLE;
}

const PASSWORD_REJECT_VALUES = new Set([
  'your_password', 'your-password', 'yourpassword', 'your_passwd', 'your-passwd',
  'your_passphrase', 'your-passphrase', 'example_password', 'dummy_password',
  'sample_password', 'change_me_placeholder', 'replace_me', 'replace-me',
  'current-password', 'new-password', 'one-time-code', 'redacted', 'password',
  'passphrase', 'passwd', 'secret', 'string', 'str', 'int', 'integer', 'float',
  'number', 'bool', 'boolean', 'bytes', 'byte', 'char', 'varchar', 'text',
  'json', 'jsonb', 'uuid', 'object', 'any', 'unknown', 'never', 'void', 'nil',
  'none', 'null', 'undefined', 'true', 'false', 'optional', 'required',
  'hidden', 'masked', 'encrypted', 'hashed',
]);

const PASSWORD_KEY_SUFFIXES = [
  '_password', '-password', '.password',
  '_passwd', '-passwd', '.passwd',
  '_passphrase', '-passphrase', '.passphrase',
];

const PASSWORD_CAMEL_KEY_RE = /^[a-z][A-Za-z0-9]{0,31}(?:Password|Passwd|Passphrase)$/;
const PWD_SEP_KEY_RE = /^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)[_.-]pwd$/;
const PWD_CAMEL_KEY_RE = /^(?:db|database|mysql|postgres|pg|redis|mongo|smtp|ldap|bind|auth|user|admin|root|svc|api)Pwd$/;
const MYSQL_CLI_CONTEXT_RE = /(?:^|[^A-Za-z0-9_])(?:mysql|mysqldump|mysqladmin|mariadb)(?:$|[^A-Za-z0-9_])/i;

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

function isValidPasswordKey(rawKey) {
  if (!rawKey || rawKey === 'PWD' || rawKey === 'OLDPWD') {
    return { ok: false, isPwd: false };
  }
  const lower = rawKey.toLowerCase();
  if (
    lower === 'password'
    || lower === 'passwd'
    || lower === 'passphrase'
    || PASSWORD_KEY_SUFFIXES.some((suf) => lower.endsWith(suf))
    || PASSWORD_CAMEL_KEY_RE.test(rawKey)
  ) {
    return { ok: true, isPwd: false };
  }
  if (
    rawKey === 'pwd'
    || rawKey === 'Pwd'
    || PWD_SEP_KEY_RE.test(lower)
    || PWD_CAMEL_KEY_RE.test(rawKey)
  ) {
    return { ok: true, isPwd: true };
  }
  return { ok: false, isPwd: false };
}

function isValidPasswordValue(val, isQuoted, isPwd, isScreamingEnvKey = false) {
  const cpLen = codePointLen(val);
  if (cpLen < 8 || cpLen > 256) return false;
  if (!isQuoted && (val.startsWith('=') || val.startsWith('>') || val.startsWith(':'))) return false;
  if (val === DOC_STRIPE_SAMPLE || val === DOC_AWS_SAMPLE || SYNTHETIC_PLACEHOLDER_RE.test(val)) return false;
  const lower = val.toLowerCase();
  if (PASSWORD_REJECT_VALUES.has(lower)) return false;
  if (
    lower.startsWith('op://')
    || lower.startsWith('vault:')
    || lower.startsWith('arn:aws:')
    || lower.startsWith('/run/secrets/')
    || lower.startsWith('$(')
    || lower.startsWith('${{')
    || lower.startsWith('{{')
  ) {
    return false;
  }
  if (
    (val.startsWith('<') && val.endsWith('>'))
    || (val.startsWith('{') && val.endsWith('}'))
    || (val.startsWith('[') && val.endsWith(']'))
    || val.startsWith('$')
    || /^%[A-Za-z0-9_]+%$/.test(val)
  ) {
    return false;
  }
  if (/^(?:\*+|[xX]+|\.+|\u2022+|_+|-+)$/.test(val)) return false;
  if (
    ENV_REF_OR_KEYWORD_RE.test(val)
    || /^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+/.test(val)
  ) {
    return false;
  }
  if (!isQuoted && /^(?:null|undefined|true|false)(?=$|[\s,;)?:\]}])/i.test(val)) {
    return false;
  }
  if (!isScreamingEnvKey) {
    if (GENERIC_MEMBER_OR_CALL_RE.test(val)) return false;
    if (!isQuoted) {
      if (CODE_EXPR_VALUE_RE.test(val)) return false;
      if (val.includes('(') || val.includes(')')) return false;
      if (/^[a-z]+(?:[A-Z][a-z0-9]*)+$/.test(val)) return false;
    }
  }
  if (isPwd) {
    if (
      val.startsWith('/')
      || val.startsWith('./')
      || val.startsWith('../')
      || val.startsWith('~/')
      || /^[A-Za-z]:[\\/]/.test(val)
    ) {
      return false;
    }
  }
  return true;
}

function isValidSsnValue(val, full, start) {
  let a;
  let g;
  let s;
  if (val.includes('-') || val.includes(' ')) {
    const parts = val.split(/[-\s]/);
    if (parts.length !== 3) return false;
    [a, g, s] = parts.map(Number);
  } else if (/^\d{9}$/.test(val)) {
    const left = full.slice(Math.max(0, start - 32), start);
    if (!/\b(?:ssn|social[ \t]+security(?:[ \t]+number)?)\b[ \t:=#-]{0,12}$/i.test(left)) return false;
    a = Number(val.slice(0, 3));
    g = Number(val.slice(3, 5));
    s = Number(val.slice(5, 9));
  } else {
    return false;
  }
  return a !== 0 && a !== 666 && a < 900 && g !== 0 && s !== 0;
}

const IMMUNE_PATTERNS = [
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi,
  /\bsha(?:256|384|512)-[A-Za-z0-9+/]{43,88}={0,2}\b/g,
  /\b(?:index [0-9a-f]{7,64}\.\.[0-9a-f]{7,64}(?: \d{6})?|commit [0-9a-f]{40})\b/gi,
  /@@ -\d{1,7}(?:,\d{1,7})? \+\d{1,7}(?:,\d{1,7})? @@/g,
  /(?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?![.\d])/g,
  /(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})(?![0-9A-Za-z_=@.-])/g,
  /\b(?:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|198\.51\.100\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|203\.0\.113\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g,
  new RegExp(`\\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|${DOC_STRIPE_SAMPLE}|${DOC_AWS_SAMPLE})\\b`, 'g'),
];

const STREAM_RULES = [
  { category: 'PEM_PRIVATE_KEY', isSecret: true, stage: 'pre', re: /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----(?:[\s\S]{1,16384}?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----|[\s\S]{0,16384}$)/g },
  { category: 'ANTHROPIC_KEY', isSecret: true, stage: 'pre', re: /\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b/g },
  { category: 'OPENAI_KEY', isSecret: true, stage: 'pre', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b/g, validate: (m) => !SYNTHETIC_PLACEHOLDER_RE.test(m) },
  { category: 'GITHUB_PAT', isSecret: true, stage: 'pre', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b/g },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, validate: (m) => m !== DOC_AWS_SAMPLE },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /["']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([A-Za-z0-9+/=_-]{24,512})["']?/gi, valueGroup: 1, validate: isValidEnvSecretValue },
  { category: 'GCP_API_KEY', isSecret: true, stage: 'pre', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: 'STRIPE_KEY', isSecret: true, stage: 'pre', re: /\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b/g, validate: (m) => m !== DOC_STRIPE_SAMPLE },
  { category: 'SLACK_TOKEN', isSecret: true, stage: 'pre', re: /\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,40}\b/g },
  { category: 'NPM_TOKEN', isSecret: true, stage: 'pre', re: /\bnpm_[A-Za-z0-9]{30,60}\b/g },
  { category: 'SENDGRID_KEY', isSecret: true, stage: 'pre', re: /\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b/g },
  { category: 'HUGGINGFACE_TOKEN', isSecret: true, stage: 'pre', re: /\bhf_[A-Za-z0-9]{24,64}\b/g },
  { category: 'DOCKER_PAT', isSecret: true, stage: 'pre', re: /\bdckr_pat_[A-Za-z0-9_-]{24,64}\b/g },
  { category: 'DIGITALOCEAN_TOKEN', isSecret: true, stage: 'pre', re: /\bdop_v1_[0-9a-f]{64}\b/g },
  { category: 'TWILIO_KEY', isSecret: true, stage: 'pre', re: /\bSK[0-9a-f]{32}\b/g, validate: (_m, full, start) => /\btwilio\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) },
  { category: 'DATABASE_URI', isSecret: true, stage: 'pre', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?):\/\/[^\s:'"/@]{1,64}:[^\s'"/@]{8,128}@[^\s"'`<>]{3,200}/gi },
  { category: 'JWT_BEARER', isSecret: true, stage: 'pre', re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,512}\.eyJ[A-Za-z0-9_-]{6,1024}\.[A-Za-z0-9_-]{16,512}(?![A-Za-z0-9_-])/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,256}={0,2})(?![A-Za-z0-9._~+/=-])/g, valueGroup: 1, validate: isValidEnvSecretValue },
  {
    category: 'ENV_SECRET_ASSIGNMENT', isSecret: true, stage: 'pre',
    re: /["']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([^\s'"`,;]{12,256})["']?/g,
    valueGroup: 1,
    validate: isValidEnvSecretValue,
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<![A-Za-z0-9_.?&-])["']?([A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`,;]{8,256})(?![^ \t\r\n\x0b\x0c,;'"`]))/gi,
    extractSpan: (match) => {
      const rawKey = match && match[1] ? match[1] : '';
      const keyCheck = isValidPasswordKey(rawKey);
      if (!keyCheck.ok) return null;
      const isQuoted = match[2] !== undefined || match[3] !== undefined;
      const val = match[2] ?? match[3] ?? match[4];
      if (!val) return null;
      const fullMatch = match[0];
      const keyOffset = fullMatch[0] === '"' || fullMatch[0] === "'" ? 1 : 0;
      const afterKey = keyOffset + rawKey.length;
      const valRel = fullMatch.length - (isQuoted ? 1 : 0) - val.length;
      const between = fullMatch.slice(afterKey, isQuoted ? valRel - 1 : valRel);
      if (
        between.includes('==')
        || between.includes('!=')
        || between.includes('<=')
        || between.includes('>=')
        || between.includes('=>')
        || between.includes('::')
      ) {
        return null;
      }
      const isScreamingEnvKey = /^[A-Z][A-Z0-9_]*$/.test(rawKey);
      if (!isValidPasswordValue(val, isQuoted, keyCheck.isPwd, isScreamingEnvKey)) return null;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=)(?:"([^"\r\n]{8,256})"|'([^'\r\n]{8,256})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,255})(?![^ \t\r\n\x0b\x0c;|&<>'"`]))/gi,
    extractSpan: (match) => {
      const isQuoted = match[1] !== undefined || match[2] !== undefined;
      const val = match[1] ?? match[2] ?? match[3];
      if (!val || !isValidPasswordValue(val, isQuoted, false, false)) return null;
      const valRel = match[0].length - (isQuoted ? 1 : 0) - val.length;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /(?<=[ \t])-p(?:"([^"\r\n]{8,128})"|'([^'\r\n]{8,128})'|(?<!["'])([^ \t\r\n\x0b\x0c'"`;|&<>-][^ \t\r\n\x0b\x0c'"`;|&<>]{7,127})(?![^ \t\r\n\x0b\x0c;|&<>'"`]))/g,
    extractSpan: (match, full) => {
      const left64 = sliceLeftCodePoints(full, match.index, 64);
      if (!MYSQL_CLI_CONTEXT_RE.test(left64)) return null;
      const isQuoted = match[1] !== undefined || match[2] !== undefined;
      const val = match[1] ?? match[2] ?? match[3];
      if (!val || !isValidPasswordValue(val, isQuoted, false, false)) return null;
      const valRel = match[0].length - (isQuoted ? 1 : 0) - val.length;
      const start = match.index + valRel;
      return { start, end: start + val.length, value: val };
    },
  },
  {
    category: 'PASSWORD', isSecret: true, stage: 'pre',
    re: /[?&](?:password|passwd|passphrase|pwd)=([^&# \t\r\n\x0b\x0c'"`<>]{8,256})/gi,
    valueGroup: 1,
    validate: (val) => {
      const cpLen = codePointLen(val);
      if (cpLen < 8 || cpLen > 128) return false;
      return isValidPasswordValue(val, false, false);
    },
  },
  {
    category: 'CREDIT_CARD', isSecret: false, stage: 'post',
    re: /(?<![.\dA-Za-z_-])(?:\d[ -]?){13,18}\d(?![.\dA-Za-z_-])/g,
    validate: (m) => {
      const digits = m.replace(/\D/g, '');
      return !/^1[6-9]\d{11}$/.test(digits) && isValidLuhn(digits);
    },
  },
  { category: 'IBAN', isSecret: false, stage: 'post', re: /\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,38}/g },
  { category: 'ROUTING_NUMBER', isSecret: false, stage: 'post', re: /(?<!\d)(\d{9})(?!\d)/g, validate: (m, full, start) => /\b(?:routing|aba|rtn|wire|ach|bank)\b/i.test(full.slice(Math.max(0, start - 36), start)) && isValidAba(m) },
  { category: 'TIN_EIN', isSecret: false, stage: 'post', re: /\b(\d{2}-\d{7})\b/g, validate: (m, full, start) => VALID_EIN_PREFIXES.has(m.slice(0, 2)) && /\b(?:ein|tin|tax\s*id|employer\s*id|fein)\b/i.test(full.slice(Math.max(0, start - 48), start)) },
  { category: 'NPI', isSecret: false, stage: 'post', re: /(?<!\d)([12]\d{9})(?!\d)/g, validate: (m, full, start) => /\b(?:npi|provider\s*(?:id|number|#))\b/i.test(full.slice(Math.max(0, start - 32), start)) && isValidNpi(m) },
  { category: 'MRN', isSecret: false, stage: 'post', re: /\b(?:mrn|medical[ \t]+record(?:[ \t]+number|[ \t]+id)?|patient[ \t]+id)[ \t]{0,4}[:#-]?[ \t]{0,8}([A-Z]{0,3}\d{5,12})\b/gi, valueGroup: 1 },
  { category: 'SSN', isSecret: false, stage: 'post', re: /(?<![\dA-Za-z-])(?:\d{3}[-\s]\d{2}[-\s]\d{4}|\d{9})(?![\dA-Za-z-])/g, validate: isValidSsnValue },
  {
    category: 'EMAIL', isSecret: false, stage: 'post',
    re: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,16}\b/g,
    validate: (m, full, start) => {
      if (/@(?:example\.(?:com|org|net)|localhost|test\.local)$/i.test(m)) return false;
      if (/^git@/i.test(m) && full.slice(start + m.length, start + m.length + 1) === ':') return false;
      if (/@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif)$/i.test(m)) return false;
      return true;
    },
  },
  { category: 'PHONE', isSecret: false, stage: 'post', re: /(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-.\s][2-9]\d{2}[-.\s]\d{4}(?!\d)/g },
  { category: 'IP_ADDRESS', isSecret: false, stage: 'post', re: /(?<![.\dA-Za-z])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![.\dA-Za-z])/g },
  { category: 'MAC_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g },
  { category: 'DATE_OF_BIRTH', isSecret: false, stage: 'post', re: /\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}(\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b/gi, valueGroup: 1 },
  { category: 'PASSPORT', isSecret: false, stage: 'post', re: /\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'DRIVERS_LICENSE', isSecret: false, stage: 'post', re: /\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'STREET_ADDRESS', isSecret: false, stage: 'post', re: /\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?(?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b/g },
  { category: 'SOCIAL_HANDLE', isSecret: false, stage: 'post', re: /\b(?:https?:\/\/(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com\/in)\/[A-Za-z0-9_.-]{2,40}|u\/[A-Za-z0-9_-]{3,24})\b/g },
  { category: 'CRYPTO_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b/g, validate: (m, full, start) => (m.startsWith('0x') ? /\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) : true) },
];

export function scanDeterministic(text, opts = {}) {
  if (!text || opts.enabled === false) return [];
  const applyImmunity = opts.codeDiffImmunity !== false;
  const onlySecrets = Boolean(opts.onlySecrets);
  let categorySet = null;
  if (opts.categories instanceof Set) {
    categorySet = opts.categories.has('ENV_SECRET_ASSIGNMENT') && !opts.categories.has('PASSWORD')
      ? new Set([...opts.categories, 'PASSWORD'])
      : opts.categories;
  } else if (Array.isArray(opts.categories)) {
    categorySet = new Set(opts.categories);
    if (categorySet.has('ENV_SECRET_ASSIGNMENT')) categorySet.add('PASSWORD');
  }
  const allowSet = Array.isArray(opts.allowlist) && opts.allowlist.length > 0
    ? new Set(opts.allowlist)
    : null;
  const denylist = Array.isArray(opts.denylist)
    ? opts.denylist.filter((t) => typeof t === 'string' && t.length > 0)
    : [];

  const immune = [];
  if (applyImmunity && !onlySecrets) { // they only ever spare what is no secret
    for (let i = 0; i < IMMUNE_PATTERNS.length; i += 1) {
      const re = IMMUNE_PATTERNS[i];
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text)) !== null) {
        if (m[0].length === 0) { re.lastIndex += 1; continue; }
        immune.push({ start: m.index, end: m.index + m[0].length });
      }
    }
  }

  const hits = [];
  for (let i = 0; i < STREAM_RULES.length; i += 1) {
    const rule = STREAM_RULES[i];
    if (onlySecrets && !rule.isSecret) continue;
    if (categorySet && !categorySet.has(rule.category)) continue;
    const re = rule.re;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex += 1; continue; }
      let start = m.index;
      let end = start + m[0].length;
      let value = m[0];
      if (rule.extractSpan) {
        const extracted = rule.extractSpan(m, text);
        if (!extracted) continue;
        start = extracted.start;
        end = extracted.end;
        value = extracted.value;
      } else if (rule.category === 'IBAN') {
        const ibanEnd = extractValidIbanEnd(text, start);
        if (ibanEnd === null) continue;
        end = ibanEnd;
        value = text.slice(start, end);
      } else if (rule.valueGroup && m[rule.valueGroup]) {
        const inner = m[rule.valueGroup];
        const rel = m[0].lastIndexOf(inner);
        if (rel >= 0) {
          start = m.index + rel;
          end = start + inner.length;
          value = inner;
        }
      }
      if (allowSet && (allowSet.has(value) || allowSet.has(m[0]))) continue;
      if (rule.stage === 'post' && applyImmunity && immune.some((sp) => start < sp.end && end > sp.start)) continue;
      if (!rule.extractSpan && rule.validate && !rule.validate(value, text, start, m)) continue;
      hits.push({ category: rule.category, isSecret: rule.isSecret, start, end });
    }
  }

  if (denylist.length > 0 && (!categorySet || categorySet.has('CUSTOM_DENYLIST'))) {
    const lowerText = text.toLowerCase();
    for (let d = 0; d < denylist.length; d += 1) {
      const term = denylist[d];
      const lowerTerm = term.toLowerCase();
      const isPrefix = term.endsWith('-') || term.endsWith('_');
      let pos = 0;
      while (pos < lowerText.length) {
        const idx = lowerText.indexOf(lowerTerm, pos);
        if (idx === -1) break;
        let end = idx + term.length;
        if (isPrefix) {
          while (end < text.length && /[A-Za-z0-9_-]/.test(text[end])) end += 1;
        }
        const matchedVal = text.slice(idx, end);
        if (!allowSet || (!allowSet.has(matchedVal) && !allowSet.has(term))) {
          hits.push({ category: 'CUSTOM_DENYLIST', isSecret: true, start: idx, end, isPrefix });
        }
        pos = Math.max(idx + 1, end);
      }
    }
  }

  if (Array.isArray(opts.customDetectors) && opts.customDetectors.length > 0) {
    const customHits = scanCustomDetectors(text, opts.customDetectors);
    for (let c = 0; c < customHits.length; c += 1) {
      const ch = customHits[c];
      if (onlySecrets && !ch.isSecret) continue;
      if (allowSet && allowSet.has(ch.value)) continue;
      if (!ch.isSecret && applyImmunity && immune.some((sp) => ch.start < sp.end && ch.end > sp.start)) continue;
      hits.push({
        category: ch.category,
        isSecret: ch.isSecret,
        start: ch.start,
        end: ch.end,
        ...(ch.isLiteral ? { isLiteral: true } : {}),
      });
    }
  }

  hits.sort((a, b) => Number(b.isSecret) - Number(a.isSecret) || b.end - b.start - (a.end - a.start) || a.start - b.start);
  const kept = [];
  for (let i = 0; i < hits.length; i += 1) {
    const cand = hits[i];
    if (!kept.some((k) => cand.start < k.end && cand.end > k.start)) kept.push(cand);
  }
  kept.sort((a, b) => a.start - b.start);
  return kept;
}

const ANSI_SGR_RE = /\x1b\[[0-9;]*m/g;

export function stripAnsiSgr(text) {
  return typeof text === 'string' && text.includes('\x1b[') ? text.replace(ANSI_SGR_RE, '') : String(text ?? '');
}

function fnv1aHex(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

export function formatTag(hit, value = '', opts = {}, counts = null) {
  const style = opts?.style || 'placeholder';
  if (style === 'category-tag') {
    return `[${hit.category}]`;
  }
  if (style === 'indexed-placeholder') {
    const nextIdx = counts ? ((counts[hit.category] || 0) + 1) : 1;
    if (counts) counts[hit.category] = nextIdx;
    return `[${hit.category}_${nextIdx}]`;
  }
  if (style === 'mask') {
    if (hit.isSecret) return `[${hit.category}_REDACTED]`;
    const prefix = String(value || '').slice(0, 3);
    return `${prefix}***`;
  }
  if (style === 'hash' && (!hit.isSecret || hit.category === 'CUSTOM_DENYLIST')) { // a short hash of a password can be guessed back
    return `[${hit.category}_${fnv1aHex(String(value || ''))}]`;
  }
  return hit.isSecret ? `[${hit.category}_REDACTED]` : `[${hit.category}]`;
}

/** Synchronously redact Tier-0 secrets and structured PII in a complete string. */
export function redactOnePass(text, opts = {}) {
  const normalized = opts.stripAnsi ? stripAnsiSgr(text) : text;
  const hits = scanDeterministic(normalized, opts);
  if (hits.length === 0) return normalized;
  const counts = Object.create(null);
  let out = '';
  let cur = 0;
  for (let i = 0; i < hits.length; i += 1) {
    const h = hits[i];
    out += normalized.slice(cur, h.start) + formatTag(h, normalized.slice(h.start, h.end), opts, counts);
    cur = h.end;
  }
  return out + normalized.slice(cur);
}

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/g;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/;
const UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE =
  /(?:(?<![A-Za-z0-9_.?&-])["']?(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}|(?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=))(?:"[^"\r\n]{0,256}|'[^'\r\n]{0,256})$/i;
const UNCLOSED_QUOTED_PASSWORD_P2B_RE =
  /(?<=[ \t])-p(?:"[^"\r\n]{0,128}|'[^'\r\n]{0,128})$/;
const DRAIN_CUSTOM_IDENT_RE = /^[A-Za-z0-9_-]+/;
const DRAIN_JWT_TOKEN_RE = /^[A-Za-z0-9_-]+/;
const DRAIN_URI_RE = /^[^\s"'`<>]+/;
const DRAIN_ENV_VAL_RE = /^[^\s'"`,;]+/;
const DRAIN_CLI_FLAG_VAL_RE = /^[^\s'"`;|&<>]+/;
const DRAIN_URL_QUERY_VAL_RE = /^[^&#\s'"`<>]+/;
const DRAIN_DOUBLE_QUOTED_VAL_RE = /^[^"\r\n]+/;
const DRAIN_SINGLE_QUOTED_VAL_RE = /^[^'\r\n]+/;
const DRAIN_GENERIC_TOKEN_RE = /^[^\s"'`<>()[\]{},;]+/;

function getOversizedTokenDrainRe(hit, winText) {
  if (hit.category === 'CUSTOM_DENYLIST') return DRAIN_CUSTOM_IDENT_RE;
  if (hit.category === 'JWT_BEARER') return DRAIN_JWT_TOKEN_RE;
  if (hit.category === 'DATABASE_URI') return DRAIN_URI_RE;
  if (hit.category === 'ENV_SECRET_ASSIGNMENT' || hit.category === 'PASSWORD') {
    const prevCh = winText && hit.start > 0 ? winText[hit.start - 1] : '';
    if (prevCh === '"') return DRAIN_DOUBLE_QUOTED_VAL_RE;
    if (prevCh === "'") return DRAIN_SINGLE_QUOTED_VAL_RE;
    const leftSlice = winText ? winText.slice(Math.max(0, hit.start - 72), hit.start) : '';
    if (hit.category === 'PASSWORD' && /[?&](?:password|passwd|passphrase|pwd)=$/i.test(leftSlice)) {
      return DRAIN_URL_QUERY_VAL_RE;
    }
    if (
      hit.category === 'PASSWORD'
      && /(?:--[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]+\.(?:password|passwd|passphrase|pwd)=|[ \t]-p)$/i.test(
        leftSlice,
      )
    ) {
      return DRAIN_CLI_FLAG_VAL_RE;
    }
    return DRAIN_ENV_VAL_RE;
  }
  return DRAIN_GENERIC_TOKEN_RE;
}

export function createStreamProcessor(options = {}) {
  const longestDenylistLen = Array.isArray(options.denylist)
    ? options.denylist.reduce((mx, item) => (typeof item === 'string' && item.length > mx ? item.length : mx), 0)
    : 0;
  const longestCustomLen = Array.isArray(options.customDetectors)
    ? options.customDetectors.reduce((mx, item) => {
        const len = Number(item?.maxLen || item?.max_len || (typeof item?.literal === 'string' ? item.literal.length : 0) || 0);
        return len > mx ? len : mx;
      }, 0)
    : 0;
  const holdbackChars = Math.max(32, options.holdbackChars ?? 256, longestDenylistLen, Math.min(256, longestCustomLen));
  const leftContextChars = Math.max(64, options.leftContextChars ?? 96);
  const maxTokenChars = Math.max(holdbackChars, options.maxTokenChars ?? 2048);
  const maxBlockChars = Math.max(maxTokenChars, options.maxBlockChars ?? 4096);
  const catSet = options.categories instanceof Set
    ? options.categories
    : (Array.isArray(options.categories) ? new Set(options.categories) : null);
  const pemActive = options.enabled !== false && (!catSet || catSet.has('PEM_PRIVATE_KEY'));
  const passwordActive = options.enabled !== false
    && (!catSet || catSet.has('PASSWORD') || catSet.has('ENV_SECRET_ASSIGNMENT'));
  const categoriesFound = new Set();
  const styleCounts = Object.create(null);
  let redactionCount = 0;
  let leftContext = '';
  let pending = '';
  let ansiCarry = '';
  let pemDrain = false;
  let pemTail = '';
  let drainingTokenRe = null;
  let drainingObserveOnly = false;

  const flushTo = (targetPendingLen, isFinal) => {
    if (targetPendingLen <= 0 && !isFinal) return '';
    const win = leftContext + pending;
    const base = leftContext.length;
    let targetEnd = isFinal ? win.length : base + targetPendingLen;
    const hits = scanDeterministic(win, options).filter((h) => h.end > base && h.start < targetEnd);
    if (!isFinal) {
      for (const h of hits) {
        if (h.start < targetEnd && h.end > targetEnd) {
          if (h.end - h.start < (h.category === 'PEM_PRIVATE_KEY' ? maxBlockChars : maxTokenChars)) {
            targetEnd = Math.max(base, h.start);
          } else {
            targetEnd = Math.max(targetEnd, h.end);
          }
        }
      }
      if (targetEnd <= base) return '';
    }
    const ready = hits.filter((h) => h.start >= base && h.end <= targetEnd);
    if (options.blockOnMatch && ready.length > 0) {
      const cats = Array.from(new Set(ready.map((h) => h.category)));
      throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
        boundary: 'stream_output',
        reasonCode: 'GUARDS_STREAM_BLOCKED',
        categories: cats,
      });
    }
    let cur = base;
    let out = '';
    for (const h of ready) {
      if (h.start < cur) continue;
      categoriesFound.add(h.category);
      redactionCount += 1;
      if (options.observeOnly) {
        out += win.slice(cur, h.end);
      } else {
        out += win.slice(cur, h.start) + formatTag(h, win.slice(h.start, h.end), options, styleCounts);
      }
      cur = h.end;
    }
    out += win.slice(cur, targetEnd);
    const consumed = targetEnd - base;
    leftContext = (leftContext + pending.slice(0, consumed)).slice(-leftContextChars);
    pending = pending.slice(consumed);
    return typeof options.transformEmittedChunk === 'function' && out ? options.transformEmittedChunk(out) : out;
  };

  return {
    push(chunk) {
      if (!chunk) return '';
      let incoming = String(chunk);
      if (options.stripAnsi) {
        const combinedAnsi = ansiCarry + incoming;
        ansiCarry = '';
        const partialMatch = /\x1b(?:\[[0-9;]*)?$/.exec(combinedAnsi);
        if (partialMatch && combinedAnsi.length - partialMatch.index <= 16) {
          ansiCarry = combinedAnsi.slice(partialMatch.index);
          incoming = stripAnsiSgr(combinedAnsi.slice(0, partialMatch.index));
        } else {
          incoming = stripAnsiSgr(combinedAnsi);
        }
        if (!incoming) return '';
      }
      if (options.enabled === false) {
        return typeof options.transformEmittedChunk === 'function' ? options.transformEmittedChunk(incoming) : incoming;
      }

      let emitted = '';
      if (pemDrain) {
        const combined = pemTail + incoming;
        const m = PEM_END_RE.exec(combined);
        if (m) {
          leftContext = (leftContext + m[0]).slice(-leftContextChars);
          incoming = combined.slice(m.index + m[0].length);
          pemDrain = false;
          pemTail = '';
          if (!incoming) return '';
        } else {
          pemTail = combined.slice(-64);
          return '';
        }
      }
      if (drainingTokenRe) {
        const dm = drainingTokenRe.exec(incoming);
        if (dm) {
          const drainedText = drainingObserveOnly ? dm[0] : '';
          if (dm[0].length === incoming.length) {
            return drainedText;
          }
          emitted += drainedText;
          incoming = incoming.slice(dm[0].length);
        }
        drainingTokenRe = null;
        drainingObserveOnly = false;
      }
      pending += incoming;
      const win = leftContext + pending;
      const base = leftContext.length;
      let openPem = -1;
      if (pemActive) {
        PEM_BEGIN_RE.lastIndex = 0;
        let pm;
        while ((pm = PEM_BEGIN_RE.exec(win)) !== null) {
          if (pm.index >= base && !PEM_END_RE.test(win.slice(pm.index + pm[0].length))) openPem = pm.index;
        }
      }
      if (openPem >= base && win.length - openPem > maxBlockChars) {
        if (options.blockOnMatch) {
          throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
            boundary: 'stream_output',
            reasonCode: 'GUARDS_STREAM_BLOCKED',
            categories: ['PEM_PRIVATE_KEY'],
          });
        }
        categoriesFound.add('PEM_PRIVATE_KEY');
        redactionCount += 1;
        if (options.observeOnly) {
          const obsCut = Math.max(0, pending.length - holdbackChars);
          return obsCut > 0 ? flushTo(obsCut, false) : '';
        }
        if (openPem > base) emitted += flushTo(openPem - base, false);
        emitted += formatTag({ category: 'PEM_PRIVATE_KEY', isSecret: true }, 'PEM_PRIVATE_KEY', options, styleCounts);
        pemDrain = true;
        pemTail = win.slice(-64);
        pending = '';
        return emitted;
      }
      let safeCut = Math.max(0, pending.length - holdbackChars);
      if (openPem >= base && !options.observeOnly) safeCut = Math.min(safeCut, openPem - base);
      if (passwordActive) {
        const uq = UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE.exec(win) || UNCLOSED_QUOTED_PASSWORD_P2B_RE.exec(win);
        if (uq && win.length - Math.max(base, uq.index) <= Math.max(maxTokenChars, 336)) {
          safeCut = Math.min(safeCut, Math.max(0, uq.index - base));
        }
      }
      const hits = scanDeterministic(win, options);
      for (const h of hits) {
        if (h.start >= base && h.end === win.length) {
          const canGrowFurther = h.category !== 'PEM_PRIVATE_KEY' && (h.category !== 'CUSTOM_DENYLIST' || Boolean(h.isPrefix)) && !h.isLiteral;
          if (!canGrowFurther) continue;
          if (win.length - h.start < maxTokenChars) {
            safeCut = Math.min(safeCut, h.start - base);
          } else {
            if (options.blockOnMatch) {
              throw new GuardsBlockedError('Stream output blocked by GUARDS.md policy', {
                boundary: 'stream_output',
                reasonCode: 'GUARDS_STREAM_BLOCKED',
                categories: [h.category],
              });
            }
            if (h.start > base) emitted += flushTo(h.start - base, false);
            categoriesFound.add(h.category);
            redactionCount += 1;
            const matchedSlice = pending;
            const drainRe = getOversizedTokenDrainRe(h, win);
            if (options.observeOnly) {
              emitted += matchedSlice;
            } else {
              emitted += formatTag(h, matchedSlice, options, styleCounts);
            }
            leftContext = (leftContext + matchedSlice.slice(0, 32)).slice(-leftContextChars);
            pending = '';
            drainingTokenRe = drainRe;
            drainingObserveOnly = Boolean(options.observeOnly);
            return emitted;
          }
        }
      }
      if (safeCut > 0 && safeCut < pending.length && !/\s/.test(pending[safeCut - 1]) && !/\s/.test(pending[safeCut])) {
        let probe = safeCut;
        while (probe > 0 && !/\s/.test(pending[probe - 1]) && safeCut - probe <= 64) probe -= 1;
        if (safeCut - probe <= 64 && (probe === 0 || /\s/.test(pending[probe - 1]))) {
          safeCut = probe;
        }
      }
      if (safeCut > 0 && safeCut < pending.length) {
        const code = pending.charCodeAt(safeCut - 1);
        if (code >= 0xd800 && code <= 0xdbff) safeCut -= 1;
      }
      if (safeCut > 0) emitted += flushTo(safeCut, false);
      return emitted;
    },
    flush() {
      if (ansiCarry) {
        pending += stripAnsiSgr(ansiCarry);
        ansiCarry = '';
      }
      if (drainingTokenRe && pending) {
        const dm = drainingTokenRe.exec(pending);
        if (dm) {
          const passthrough = drainingObserveOnly ? dm[0] : '';
          pending = pending.slice(dm[0].length);
          drainingTokenRe = null;
          drainingObserveOnly = false;
          return passthrough + (pending ? flushTo(pending.length, true) : '');
        }
      }
      drainingTokenRe = null;
      drainingObserveOnly = false;
      if (pemDrain || !pending) {
        pending = '';
        return '';
      }
      return flushTo(pending.length, true);
    },
    stats() {
      return {
        redactionCount,
        categories: Array.from(categoriesFound),
      };
    },
  };
}

/** AsyncIterable streaming redactor preserving partition-equivalence across arbitrary SSE token splits. */
export async function* guardStream(chunks, options = {}) {
  const proc = createStreamProcessor(options);
  for await (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Synchronous iterable streaming redactor for conformance testing and synchronous chunk pipelines. */
export function* guardStreamSync(chunks, options = {}) {
  const proc = createStreamProcessor(options);
  for (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Web Streams API WHATWG TransformStream<string, string> wrapper for Edge and fetch streaming. */
export function createGuardTransformStream(options = {}) {
  const proc = createStreamProcessor(options);
  return new TransformStream({
    transform(chunk, controller) {
      const piece = proc.push(chunk);
      if (piece) controller.enqueue(piece);
    },
    flush(controller) {
      const tail = proc.flush();
      if (tail) controller.enqueue(tail);
    },
  });
}

// ---------------------------------------------------------------------------
// SSE Multi-Provider Demultiplexer & Drop-In Guarded Fetch Wrapper
// ---------------------------------------------------------------------------

function scrubAssembledValue(val, scanOpts, shouldBlock, observeOnly, stats) {
  if (typeof val === 'string') {
    if (val.length > 4096 && !val.includes('PRIVATE KEY-----') && (/^data:[^;]{1,128};base64,/i.test(val) || /^[A-Za-z0-9+/=\r\n]+$/.test(val))) {
      return val;
    }
    const hits = scanDeterministic(val, scanOpts);
    if (hits.length === 0) return val;
    for (const h of hits) stats.categories.add(h.category);
    stats.redactionCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Response blocked by GUARDS.md stream_output policy', {
        boundary: 'stream_output',
        reasonCode: 'GUARDS_STREAM_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
    return observeOnly ? val : redactOnePass(val, scanOpts);
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubAssembledValue(item, scanOpts, shouldBlock, observeOnly, stats));
  }
  if (val && typeof val === 'object') {
    if (val.type === 'thinking' && typeof val.signature === 'string' && !shouldBlock) return val;
    if (val.type === 'redacted_thinking') return val;
    const next = {};
    for (const [k, v] of Object.entries(val)) {
      if (k === 'id' || k === 'signature' || k === 'thoughtSignature' || k === 'model' || k === 'type' || k === 'role') {
        next[k] = v;
      } else {
        next[k] = scrubAssembledValue(v, scanOpts, shouldBlock, observeOnly, stats);
      }
    }
    return next;
  }
  return val;
}

/**
 * Demultiplexing SSE TransformStream for OpenAI Chat, OpenAI Responses,
 * Anthropic Messages, Gemini SSE, OpenRouter, Mastra, and Vercel AI SDK streams.
 */
export function createSseGuardTransformStream(scanOpts = {}, meta = {}) {
  const action = meta.action || 'redact';
  const mode = meta.mode || 'enforce';
  const maxSseFrameChars = Math.max(64, Number(meta.maxSseFrameChars ?? scanOpts.maxSseFrameChars ?? 1024 * 1024) || 1024 * 1024);
  const onReceipt = typeof meta.onReceipt === 'function' ? meta.onReceipt : null;
  const isOff = action === 'off' || scanOpts.enabled === false;
  const shouldBlock = !isOff && action === 'block' && mode === 'enforce';
  const observeOnly = !isOff && (action === 'flag' || mode === 'dry-run');

  const procOpts = {
    ...scanOpts,
    blockOnMatch: shouldBlock,
    observeOnly,
  };

  const decoder = new TextDecoder('utf-8');
  const encoder = new TextEncoder();
  let binaryOutput = typeof meta.binary === 'boolean' ? meta.binary : null;
  let rawBuf = '';
  let trailingCr = false;
  let framesProcessed = 0;
  const channels = new Map();
  const aggregateStats = { redactionCount: 0, categories: new Set() };

  // Buffered text may be emitted after another event has used its number.
  let lastSequence = -Infinity;
  const formatSseFrame = (headers, payload, original) => {
    if (Number.isSafeInteger(payload.sequence_number)) {
      if (payload.sequence_number <= lastSequence) {
        payload.sequence_number = lastSequence + 1;
        original = undefined;
      }
      lastSequence = payload.sequence_number;
    }
    if (original !== undefined) return original;
    const prefix = headers.length > 0 ? `${headers.join('\n')}\n` : '';
    return `${prefix}data: ${JSON.stringify(payload)}`;
  };

  const collectChannelStats = (entry) => {
    const st = entry.proc.stats();
    const delta = st.redactionCount - entry.lastRedactionCount;
    if (delta > 0) {
      aggregateStats.redactionCount += delta;
      entry.lastRedactionCount = st.redactionCount;
    }
    for (const c of st.categories) aggregateStats.categories.add(c);
  };

  const getChannel = (key) => {
    let entry = channels.get(key);
    if (!entry) {
      entry = {
        proc: createStreamProcessor(procOpts),
        makeSyntheticFrame: null,
        flushed: false,
        lastRedactionCount: 0,
      };
      channels.set(key, entry);
    }
    entry.flushed = false;
    return entry;
  };

  const flushChannel = (entry) => {
    if (!entry || entry.flushed) return '';
    const tail = entry.proc.flush();
    collectChannelStats(entry);
    entry.flushed = true;
    return tail;
  };

  // The parts of a candidate or choice are one text, however many of them stand in an event: positions start over in each. What a
  // model thinks aloud is a text of its own. When the kind changes, or a part comes that is no text (a function call, a picture),
  // what was held back until then comes out first, in a part of its own kind.
  const guardParts = (key, parts, finished, frameOf, partOf) => {
    const kinds = ['thought', 'text'];
    const out = [];
    const release = (kind) => {
      const entry = channels.get(`${key}:${kind}`);
      const rest = entry ? flushChannel(entry) : '';
      if (rest) out.push(partOf(kind, rest));
    };
    for (const part of parts) {
      if (typeof part?.text !== 'string') {
        if (part && typeof part === 'object') kinds.forEach(release);
        out.push(part);
        continue;
      }
      const kind = part.thought === true ? 'thought' : 'text';
      kinds.filter((other) => other !== kind).forEach(release);
      const entry = getChannel(`${key}:${kind}`);
      entry.makeSyntheticFrame = (rest) => frameOf(partOf(kind, rest));
      part.text = entry.proc.push(part.text);
      collectChannelStats(entry);
      out.push(part);
    }
    if (finished) {
      for (const kind of kinds) {
        const entry = channels.get(`${key}:${kind}`);
        const rest = entry ? flushChannel(entry) : '';
        const last = out.findLast((part) => typeof part?.text === 'string');
        if (rest && last && (last.thought === true) === (kind === 'thought') && out[out.length - 1] === last) last.text += rest;
        else if (rest) out.push(partOf(kind, rest));
      }
    }
    return out;
  };

  // One more text of a reply, held back and released like the answer itself: what a model thinks aloud, why it refuses.
  const guardField = (key, holder, field, frameWith) => {
    const entry = getChannel(key);
    entry.makeSyntheticFrame = frameWith;
    holder[field] = entry.proc.push(holder[field]);
    collectChannelStats(entry);
  };

  const flushMatchingChannels = (prefix) => {
    const extraFrames = [];
    for (const [key, entry] of channels.entries()) {
      // 'x:' means every channel of x; a whole name means that channel and its own parts, never x1 for x.
      if (!prefix || (prefix.endsWith(':') ? key.startsWith(prefix) : key === prefix || key.startsWith(`${prefix}:`))) {
        const tail = flushChannel(entry);
        if (tail && entry.makeSyntheticFrame) {
          extraFrames.push(entry.makeSyntheticFrame(tail));
        }
      }
    }
    return extraFrames;
  };

  const processSingleFrame = (frame) => {
    framesProcessed += 1;
    if (isOff || !frame.trim()) return [frame];

    const lines = frame.split('\n');
    const nonDataLines = [];
    const dataLines = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (line.startsWith('data:')) {
        dataLines.push(line.startsWith('data: ') ? line.slice(6) : line.slice(5));
      } else {
        nonDataLines.push(line);
      }
    }
    if (dataLines.length === 0) return [frame];

    const dataPayload = dataLines.join('\n');
    if (dataPayload.trim() === '[DONE]') {
      const flushedFrames = flushMatchingChannels('');
      return [...flushedFrames, frame];
    }

    let parsed;
    try {
      parsed = JSON.parse(dataPayload);
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed !== 'object') {
      // Plain text, or a value that is no object: looked through as one text of its own.
      const rawFrame = (text) => [...nonDataLines, ...text.split('\n').map((line) => `data: ${line}`)].join('\n');
      const entry = getChannel('raw');
      entry.makeSyntheticFrame = rawFrame;
      const safe = entry.proc.push(dataPayload); // events are pieces of one text, as a model sends them
      collectChannelStats(entry);
      return safe ? [rawFrame(safe)] : [];
    }

    const originalFrame = () => formatSseFrame(nonDataLines, parsed, frame);
    const prefixFrames = [];

    // 1. OpenAI Chat Completions & OpenRouter (choices[].delta.content)
    if (Array.isArray(parsed.choices)) {
      let touched = false;
      for (let i = 0; i < parsed.choices.length; i += 1) {
        const choice = parsed.choices[i];
        if (!choice || typeof choice !== 'object') continue;
        const idx = choice.index ?? i;
        const key = `openai:choice:${idx}`;
        const content = choice.delta?.content;
        const multipart = Array.isArray(content);
        const hasFinish = choice.finish_reason !== undefined && choice.finish_reason !== null;
        const frameOf = (field) => (tail) => formatSseFrame(nonDataLines, {
          sequence_number: parsed.sequence_number,
          id: parsed.id,
          object: parsed.object || 'chat.completion.chunk',
          created: parsed.created,
          model: parsed.model,
          choices: [{ index: idx, delta: { [field]: tail }, finish_reason: null }],
        });
        const frameWith = frameOf('content');
        for (const field of ['reasoning_content', 'reasoning', 'refusal']) {
          if (typeof choice.delta?.[field] !== 'string') continue;
          touched = true;
          guardField(`${key}:${field}`, choice.delta, field, frameOf(field));
        }
        if (hasFinish) prefixFrames.push(...['reasoning_content', 'reasoning', 'refusal'].flatMap((field) => flushMatchingChannels(`${key}:${field}`)));
        if (multipart) {
          touched = true;
          choice.delta.content = guardParts(key, content, hasFinish, (part) => frameWith([part]), (kind, text) => ({ type: 'text', text }));
        } else if (typeof content === 'string') {
          touched = true;
          const entry = getChannel(key);
          entry.makeSyntheticFrame = frameWith;
          choice.delta.content = entry.proc.push(content);
          collectChannelStats(entry);
          if (hasFinish) choice.delta.content += flushChannel(entry);
        } else if (hasFinish) {
          const last = channels.get(key) || channels.get(`${key}:text`); // what is held back of a text, or of a list of parts
          const tail = last ? flushChannel(last) : '';
          if (tail) {
            touched = true;
            choice.delta = { ...(choice.delta || {}), content: channels.has(key) ? tail : [{ type: 'text', text: tail }] };
          }
        }
        if (typeof choice.text === 'string') {
          touched = true;
          const tEntry = getChannel(`openai:text:${idx}`);
          tEntry.makeSyntheticFrame = (tailText) => formatSseFrame(nonDataLines, {
            sequence_number: parsed.sequence_number,
            id: parsed.id,
            object: parsed.object || 'text_completion',
            choices: [{ index: idx, text: tailText, finish_reason: null }],
          });
          let nextText = tEntry.proc.push(choice.text);
          collectChannelStats(tEntry);
          if (hasFinish) nextText += flushChannel(tEntry);
          choice.text = nextText;
        }
      }
      if (touched) return [...prefixFrames, formatSseFrame(nonDataLines, parsed)];
      return [...prefixFrames, originalFrame()];
    }

    // 2. Anthropic Messages SSE (content_block_delta / content_block_stop / message_stop)
    if (parsed.type === 'content_block_delta') {
      const idx = parsed.index ?? 0;
      if (parsed.delta && parsed.delta.type === 'text_delta' && typeof parsed.delta.text === 'string') {
        const key = `anthropic:block:${idx}`;
        const entry = getChannel(key);
        const deltaHeaders = nonDataLines.length > 0 ? [...nonDataLines] : ['event: content_block_delta'];
        entry.makeSyntheticFrame = (tailText) => formatSseFrame(deltaHeaders, {
          sequence_number: parsed.sequence_number,
          type: 'content_block_delta',
          index: idx,
          delta: { type: 'text_delta', text: tailText },
        });
        parsed.delta.text = entry.proc.push(parsed.delta.text);
        collectChannelStats(entry);
        return [formatSseFrame(nonDataLines, parsed)];
      }
      if (parsed.delta && parsed.delta.type === 'thinking_delta' && typeof parsed.delta.thinking === 'string') {
        const deltaHeaders = nonDataLines.length > 0 ? [...nonDataLines] : ['event: content_block_delta'];
        guardField(`anthropic:block:${idx}`, parsed.delta, 'thinking', (tail) => formatSseFrame(deltaHeaders, {
          sequence_number: parsed.sequence_number,
          type: 'content_block_delta',
          index: idx,
          delta: { type: 'thinking_delta', thinking: tail },
        }));
        return [formatSseFrame(nonDataLines, parsed)];
      }
      return [originalFrame()];
    }
    if (parsed.type === 'content_block_start' && parsed.content_block && typeof parsed.content_block === 'object') {
      // A block may bring its first words with it.
      const field = ['text', 'thinking'].find((name) => typeof parsed.content_block[name] === 'string' && parsed.content_block[name]);
      if (!field) return [originalFrame()];
      const idx = parsed.index ?? 0;
      guardField(`anthropic:block:${idx}`, parsed.content_block, field, (tail) => formatSseFrame(['event: content_block_delta'], {
        type: 'content_block_delta',
        index: idx,
        delta: field === 'text' ? { type: 'text_delta', text: tail } : { type: 'thinking_delta', thinking: tail },
      }));
      return [formatSseFrame(nonDataLines, parsed)];
    }
    if (parsed.type === 'content_block_stop') {
      const idx = parsed.index ?? 0;
      const flushed = flushMatchingChannels(`anthropic:block:${idx}`);
      return [...flushed, originalFrame()];
    }
    if (parsed.type === 'message_stop') {
      const flushed = flushMatchingChannels('anthropic:block:');
      return [...flushed, originalFrame()];
    }

    // 3. OpenAI Responses API SSE (response.output_text.delta / .done / response.completed)
    const streamed = /^response\.(output_text|reasoning_summary_text|reasoning_text|refusal)\.(delta|done)$/.exec(parsed.type || '');
    if (streamed) {
      const key = `responses:${streamed[1]}:${parsed.item_id ?? 0}:${parsed.output_index ?? 0}:${parsed.content_index ?? parsed.summary_index ?? 0}`;
      if (streamed[2] === 'delta' && typeof parsed.delta === 'string') {
        const savedHeaders = [...nonDataLines];
        const template = { ...parsed };
        guardField(key, parsed, 'delta', (tailText) => formatSseFrame(savedHeaders, { ...template, delta: tailText }));
        if (!parsed.delta && template.delta && Number.isSafeInteger(parsed.sequence_number)) return [];
        return [formatSseFrame(nonDataLines, parsed)];
      }
      if (streamed[2] === 'done') {
        prefixFrames.push(...flushMatchingChannels(key));
        for (const field of ['text', 'refusal']) {
          if (typeof parsed[field] === 'string') parsed[field] = scrubAssembledValue(parsed[field], scanOpts, shouldBlock, observeOnly, aggregateStats);
        }
        return [...prefixFrames, formatSseFrame(nonDataLines, parsed)];
      }
    }
    if (
      parsed.type === 'response.completed'
      || parsed.type === 'response.output_item.done'
      || parsed.type === 'response.content_part.done'
    ) {
      prefixFrames.push(...flushMatchingChannels('responses:'));
      if (parsed.response) parsed.response = scrubAssembledValue(parsed.response, scanOpts, shouldBlock, observeOnly, aggregateStats);
      if (parsed.item) parsed.item = scrubAssembledValue(parsed.item, scanOpts, shouldBlock, observeOnly, aggregateStats);
      if (parsed.part) parsed.part = scrubAssembledValue(parsed.part, scanOpts, shouldBlock, observeOnly, aggregateStats);
      return [...prefixFrames, formatSseFrame(nonDataLines, parsed)];
    }

    // 4. Gemini SSE (candidates[].content.parts[].text)
    if (Array.isArray(parsed.candidates)) {
      let touched = false;
      for (let c = 0; c < parsed.candidates.length; c += 1) {
        const cand = parsed.candidates[c];
        const cIdx = cand?.index ?? c;
        const parts = cand?.content?.parts;
        const key = `gemini:${cIdx}`;
        if (!Array.isArray(parts) && !cand?.finishReason) continue;
        const role = cand.content?.role || 'model';
        const next = guardParts(key, Array.isArray(parts) ? parts : [], Boolean(cand.finishReason), (part) => formatSseFrame(nonDataLines, {
          sequence_number: parsed.sequence_number,
          candidates: [{ index: cIdx, content: { role, parts: [part] } }],
        }), (kind, text) => (kind === 'thought' ? { text, thought: true } : { text }));
        if (!Array.isArray(parts) && next.length === 0) continue;
        touched = true;
        if (!cand.content) cand.content = { role };
        cand.content.parts = next;
      }
      if (touched) return [formatSseFrame(nonDataLines, parsed)];
      return [originalFrame()];
    }

    // 5. Vercel AI SDK UI Message Stream (text-delta / text-end / finish)
    const part = /^(text|reasoning)-(delta|end)$/.exec(parsed.type || '');
    if (part && part[2] === 'delta') {
      const field = typeof parsed.delta === 'string'
        ? 'delta'
        : (typeof parsed.textDelta === 'string' ? 'textDelta' : null);
      if (field) {
        const savedHeaders = [...nonDataLines];
        const template = { ...parsed };
        guardField(`vercel:${part[1]}:${parsed.id ?? 'default'}`, parsed, field, (tailText) => formatSseFrame(savedHeaders, { ...template, [field]: tailText }));
        if (!parsed[field] && template[field] && Number.isSafeInteger(parsed.sequence_number)) return [];
        return [formatSseFrame(nonDataLines, parsed)];
      }
    }
    if ((part && part[2] === 'end') || parsed.type === 'finish') {
      const prefix = part && parsed.id !== undefined ? `vercel:${part[1]}:${parsed.id}` : 'vercel:';
      const flushed = flushMatchingChannels(prefix);
      return [...flushed, originalFrame()];
    }

    return [originalFrame()];
  };

  const emitChunk = (controller, str) => {
    if (!str) return;
    controller.enqueue(binaryOutput ? encoder.encode(str) : str);
  };

  const appendNormalized = (text) => {
    let chunkStr = text;
    if (trailingCr) {
      chunkStr = `\r${chunkStr}`;
      trailingCr = false;
    }
    if (chunkStr.endsWith('\r')) {
      trailingCr = true;
      chunkStr = chunkStr.slice(0, -1);
    }
    rawBuf += chunkStr.replace(/\r\n/g, '\n');
  };

  return new TransformStream({
    transform(chunk, controller) {
      if (binaryOutput === null) {
        binaryOutput = typeof chunk !== 'string';
      }
      const decoded = typeof chunk === 'string'
        ? chunk
        : decoder.decode(chunk, { stream: true });
      appendNormalized(decoded);

      let sepIdx;
      while ((sepIdx = rawBuf.indexOf('\n\n')) !== -1) {
        const rawFrame = rawBuf.slice(0, sepIdx);
        rawBuf = rawBuf.slice(sepIdx + 2);
        const outFrames = processSingleFrame(rawFrame);
        for (let i = 0; i < outFrames.length; i += 1) {
          emitChunk(controller, `${outFrames[i]}\n\n`);
        }
      }
      if (rawBuf.length > maxSseFrameChars) {
        rawBuf = '';
        controller.error(
          new GuardsBlockedError(`SSE frame exceeded maxSseFrameChars (${maxSseFrameChars}) without delimiter`, {
            boundary: 'stream_output',
            reasonCode: 'GUARDS_SSE_FRAME_OVERFLOW',
          }),
        );
      }
    },
    flush(controller) {
      if (binaryOutput === null) binaryOutput = false;
      const rem = decoder.decode();
      if (rem || trailingCr) appendNormalized(rem);
      if (trailingCr) {
        rawBuf += '\r';
        trailingCr = false;
      }
      const trailingNl = rawBuf.endsWith('\n') ? '\n' : '';
      const lastFrames = rawBuf.trim() ? processSingleFrame(rawBuf.trimEnd()) : [];
      rawBuf = '';
      const eofFrames = flushMatchingChannels('');
      for (let i = 0; i < lastFrames.length; i += 1) {
        const hasNext = i + 1 < lastFrames.length || eofFrames.length > 0;
        emitChunk(controller, lastFrames[i] + (hasNext ? '\n\n' : trailingNl));
      }
      for (const frame of eofFrames) emitChunk(controller, frame + '\n\n');
      if (onReceipt) {
        onReceipt({
          boundary: 'stream_output',
          action,
          mode,
          framesProcessed,
          redactionCount: aggregateStats.redactionCount,
          categories: Array.from(aggregateStats.categories),
        });
      }
    },
  });
}

const OUTBOUND_ROOT_KEYS = [
  'messages',
  'input',
  'prompt',
  'system',
  'instructions',
  'contents',
  'documents',
  'tool_outputs',
];

const SKIP_OUTBOUND_KEYS = new Set([
  'id',
  'tool_call_id',
  'tool_use_id',
  'call_id',
  'item_id',
  'response_id',
  'previous_response_id',
  'signature',
  'thoughtSignature',
  'model',
  'role',
  'type',
  'name',
  'mime_type',
  'media_type',
  'cache_control',
]);

function isLargeBase64Payload(str) {
  if (str.length <= 4096 || str.includes('PRIVATE KEY-----')) return false;
  if (/^data:[^;]{1,128};base64,/i.test(str)) return true;
  return !/\s/.test(str) && /^[A-Za-z0-9+/=_-]+$/.test(str);
}

function scrubOutboundNode(node, parentKey, scanOpts, shouldBlock, observeOnly, state) {
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') {
    if (parentKey && SKIP_OUTBOUND_KEYS.has(parentKey)) return node;
    if (isLargeBase64Payload(node)) return node;
    const hits = scanDeterministic(node, scanOpts);
    if (hits.length === 0) return node;
    for (const h of hits) state.categories.add(h.category);
    state.hitCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Outbound request blocked by GUARDS.md input policy', {
        boundary: 'input',
        reasonCode: 'GUARDS_INPUT_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
    if (observeOnly) return node;
    state.mutated = true;
    return redactOnePass(node, scanOpts);
  }
  if (Array.isArray(node)) {
    let arrChanged = false;
    const nextArr = node.map((item) => {
      const scrubbed = scrubOutboundNode(item, parentKey, scanOpts, shouldBlock, observeOnly, state);
      if (scrubbed !== item) arrChanged = true;
      return scrubbed;
    });
    return arrChanged ? nextArr : node;
  }
  if (typeof node === 'object') {
    if (node.type === 'redacted_thinking') return node;
    if (node.type === 'thinking' && typeof node.signature === 'string' && !shouldBlock) {
      return node;
    }
    let objChanged = false;
    const nextObj = {};
    for (const [k, v] of Object.entries(node)) {
      if (SKIP_OUTBOUND_KEYS.has(k)) {
        nextObj[k] = v;
      } else {
        const scrubbed = scrubOutboundNode(v, k, scanOpts, shouldBlock, observeOnly, state);
        if (scrubbed !== v) objChanged = true;
        nextObj[k] = scrubbed;
      }
    }
    return objChanged ? nextObj : node;
  }
  return node;
}

/**
 * Drop-in fetch wrapper enforcing GUARDS.md input and stream_output boundaries
 * across OpenAI, Anthropic, Vercel AI SDK, Mastra, Gemini, and OpenRouter SDKs.
 */
export function createGuardedFetch(options = {}) {
  const policy = typeof options.policy === 'string'
    ? parseGuardsPolicy(options.policy)
    : (options.policy || createDefaultGuardsPolicy());
  const baseFetch = options.fetch || globalThis.fetch;
  if (typeof baseFetch !== 'function') {
    throw new Error('createGuardedFetch requires a fetch implementation');
  }
  const onReceipt = typeof options.onReceipt === 'function' ? options.onReceipt : null;
  const normalizedCustomDetectors = options.customDetectors ? normalizePipelineCustomDetectors(options.customDetectors) : policy.customDetectors ?? [];
  const scanOpts = policyToScanOptions(policy, { customDetectors: normalizedCustomDetectors });
  const decoder = new TextDecoder('utf-8');
  const encoder = new TextEncoder();

  return async function guardedFetch(input, init) {
    let nextInput = input;
    let nextInit = init ? { ...init } : undefined;
    const inputAction = policy.boundaries.input;
    const isRequestObj = typeof Request !== 'undefined' && input instanceof Request;

    if (inputAction !== 'off' && scanOpts.enabled) {
      let bodyText = null;
      let bodyWasBytes = false;
      let fromRequestObj = false;

      if (nextInit && nextInit.body !== undefined && nextInit.body !== null) {
        if (typeof nextInit.body === 'string') {
          bodyText = nextInit.body;
        } else if (nextInit.body instanceof Uint8Array) {
          bodyText = decoder.decode(nextInit.body);
          bodyWasBytes = true;
        } else if (nextInit.body instanceof ArrayBuffer) {
          bodyText = decoder.decode(new Uint8Array(nextInit.body));
          bodyWasBytes = true;
        }
      } else if (isRequestObj && !input.bodyUsed) {
        const method = String(nextInit?.method || input.method || 'GET').toUpperCase();
        const reqCt = String(
          (nextInit?.headers ? new Headers(nextInit.headers).get('content-type') : null)
          || input.headers.get('content-type')
          || '',
        ).toLowerCase();
        if (method !== 'GET' && method !== 'HEAD' && (!reqCt || reqCt.includes('json') || reqCt.startsWith('text/'))) {
          try {
            bodyText = await input.clone().text();
            fromRequestObj = true;
          } catch {
            bodyText = null;
          }
        }
      }

      if (bodyText && bodyText.trimStart().startsWith('{')) {
        let parsedBody = null;
        try {
          parsedBody = JSON.parse(bodyText);
        } catch {
          parsedBody = null;
        }
        if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
          const shouldBlock = inputAction === 'block' && policy.mode === 'enforce';
          const observeOnly = inputAction === 'flag' || policy.mode === 'dry-run';
          const state = { mutated: false, hitCount: 0, categories: new Set() };

          for (let i = 0; i < OUTBOUND_ROOT_KEYS.length; i += 1) {
            const rootKey = OUTBOUND_ROOT_KEYS[i];
            if (Object.prototype.hasOwnProperty.call(parsedBody, rootKey)) {
              parsedBody[rootKey] = scrubOutboundNode(
                parsedBody[rootKey],
                rootKey,
                scanOpts,
                shouldBlock,
                observeOnly,
                state,
              );
            }
          }

          if (onReceipt && state.hitCount > 0) {
            onReceipt({
              boundary: 'input',
              action: inputAction,
              mode: policy.mode,
              redactionCount: state.mutated ? state.hitCount : 0,
              categories: Array.from(state.categories),
            });
          }

          if (state.mutated) {
            const serialized = JSON.stringify(parsedBody);
            const headers = new Headers(
              nextInit?.headers || (isRequestObj ? input.headers : undefined),
            );
            headers.delete('content-length');
            if (fromRequestObj && !nextInit) {
              nextInput = new Request(input, { body: serialized, headers });
            } else {
              if (!nextInit) nextInit = {};
              nextInit.body = bodyWasBytes ? encoder.encode(serialized) : serialized;
              nextInit.headers = headers;
            }
          }
        }
      }
    }

    const response = await baseFetch(nextInput, nextInit);
    const streamAction = policy.boundaries.streamOutput;
    if (streamAction === 'off' || !scanOpts.enabled || !response || !response.body) {
      return response;
    }

    const contentType = (response.headers?.get?.('content-type') || '').toLowerCase();
    if (contentType.includes('text/event-stream')) {
      const guardedStream = response.body.pipeThrough(
        createSseGuardTransformStream(scanOpts, {
          action: streamAction,
          mode: policy.mode,
          onReceipt,
        }),
      );
      const resHeaders = new Headers(response.headers);
      resHeaders.delete('content-length');
      resHeaders.delete('content-encoding');
      return new Response(guardedStream, {
        status: response.status,
        statusText: response.statusText,
        headers: resHeaders,
      });
    }

    if (contentType.includes('application/json')) {
      const rawJson = await response.text();
      let parsedRes = null;
      try {
        parsedRes = JSON.parse(rawJson);
      } catch {
        parsedRes = null;
      }
      if (!parsedRes || typeof parsedRes !== 'object') {
        const passHeaders = new Headers(response.headers);
        passHeaders.delete('content-length');
        passHeaders.delete('content-encoding');
        return new Response(rawJson, {
          status: response.status,
          statusText: response.statusText,
          headers: passHeaders,
        });
      }
      const shouldBlock = streamAction === 'block' && policy.mode === 'enforce';
      const observeOnly = streamAction === 'flag' || policy.mode === 'dry-run';
      const stats = { redactionCount: 0, categories: new Set() };
      const scrubbed = scrubAssembledValue(parsedRes, scanOpts, shouldBlock, observeOnly, stats);
      if (onReceipt && stats.redactionCount > 0) {
        onReceipt({
          boundary: 'stream_output',
          action: streamAction,
          mode: policy.mode,
          redactionCount: observeOnly ? 0 : stats.redactionCount,
          categories: Array.from(stats.categories),
        });
      }
      const resHeaders = new Headers(response.headers);
      resHeaders.delete('content-length');
      resHeaders.delete('content-encoding');
      return new Response(stats.redactionCount > 0 && !observeOnly ? JSON.stringify(scrubbed) : rawJson, {
        status: response.status,
        statusText: response.statusText,
        headers: resHeaders,
      });
    }

    return response;
  };
}

// ---------------------------------------------------------------------------
// Pure 5-Boundary Deterministic Guard Pipeline
// ---------------------------------------------------------------------------

const MUTATING_TOOL_HINT_RE = /^(?:Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|replace|create|str_replace_editor|delete_file|move_file)$/i;

function extractCoreCandidatePaths(toolName, args, explicitPath) {
  const out = [];
  if (typeof explicitPath === 'string' && explicitPath) out.push(explicitPath);
  if (typeof args === 'string') {
    if (toolName === 'apply_patch') out.push(...extractCorePatchTargets(args));
    return out;
  }
  if (!args || typeof args !== 'object') return out;
  for (const k of ['file_path', 'filePath', 'path', 'target_file', 'targetFile', 'notebook_path', 'notebookPath']) {
    if (typeof args[k] === 'string' && args[k]) out.push(args[k]);
  }
  if (typeof args.uri === 'string' && args.uri.startsWith('file://')) {
    try {
      out.push(decodeURIComponent(args.uri.slice('file://'.length)));
    } catch {
      out.push(args.uri.slice('file://'.length));
    }
  }
  if (toolName === 'apply_patch') {
    const patchText = [args.patch, args.input, args.command, args.diff, args.content]
      .find((v) => typeof v === 'string' && v.length > 0);
    if (patchText) out.push(...extractCorePatchTargets(patchText));
  }
  return out;
}

function extractCorePatchTargets(rawPatch) {
  if (typeof rawPatch !== 'string' || !rawPatch) return [];
  const targets = [];
  const headerRe = /^\*\*\* (?:Update|Add|Delete) File:[ \t]*(\S.*)$/gm;
  const moveRe = /^\*\*\* Move to:[ \t]*(\S.*)$/gm;
  const diffRe = /^(?:--- a\/|\+\+\+ b\/)(.+)$/gm;
  let m;
  while ((m = headerRe.exec(rawPatch)) !== null) {
    if (m[1]?.trim()) targets.push(m[1].trim());
  }
  while ((m = moveRe.exec(rawPatch)) !== null) {
    if (m[1]?.trim()) targets.push(m[1].trim());
  }
  while ((m = diffRe.exec(rawPatch)) !== null) {
    const p = m[1]?.trim();
    if (p && p !== '/dev/null') targets.push(p);
  }
  return Array.from(new Set(targets));
}

function scrubStructuredValue(value, scanOpts, allowedKeys, currentPath, stats, redactValues) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    const isVaultExempt = Boolean(
      allowedKeys && currentPath && (allowedKeys.has(currentPath) || allowedKeys.has(currentPath.split('.').pop())),
    );
    const effectiveOpts = isVaultExempt ? { ...scanOpts, onlySecrets: true } : scanOpts;
    const hits = scanDeterministic(value, effectiveOpts);
    if (hits.length === 0) return value;
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
    return redactValues ? redactOnePass(value, effectiveOpts) : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubStructuredValue(item, scanOpts, allowedKeys, currentPath, stats, redactValues));
  }
  if (typeof value === 'object') {
    const next = {};
    for (const [k, v] of Object.entries(value)) {
      const subPath = currentPath ? `${currentPath}.${k}` : k;
      next[k] = scrubStructuredValue(v, scanOpts, allowedKeys, subPath, stats, redactValues);
    }
    return next;
  }
  return value;
}

// Text in place of an object has none of the named values, and the check would let it through without a look.
function namedValues(method, wanted, given) {
  if (given && typeof given === 'object' && !Array.isArray(given)) return given;
  throw new TypeError(`${method} takes an object: ${method}(${wanted})`);
}

export function createGuardPipeline(options = {}) {
  const policy = typeof options.policy === 'string'
    ? parseGuardsPolicy(options.policy)
    : (options.policy || createDefaultGuardsPolicy());
  const premiseVerifier = typeof options.premiseVerifier === 'function' ? options.premiseVerifier : null;
  const premiseVerifierTimeoutMs = Math.max(50, Number(options.premiseVerifierTimeoutMs ?? 5000) || 5000);
  const repoRoot = typeof options.repoRoot === 'string' ? options.repoRoot : '';
  const normalizedCustomDetectors = options.customDetectors ? normalizePipelineCustomDetectors(options.customDetectors) : policy.customDetectors ?? [];
  const customGuards = Array.isArray(options.customGuards) ? options.customGuards : [];
  const dryRun = policy.mode === 'dry-run';

  const hasCustomGuardsFor = (boundaryName) =>
    customGuards.some(
      (g) =>
        g
        && typeof g.check === 'function'
        && (!Array.isArray(g.boundaries) || g.boundaries.length === 0 || g.boundaries.includes(boundaryName)),
    );

  const applyCustomGuardsSync = (boundaryName, currentRes) => {
    let cur = currentRes;
    const rank = { allow: 0, flag: 1, redact: 2, block: 3 };
    for (let i = 0; i < customGuards.length; i += 1) {
      const g = customGuards[i];
      if (!g || typeof g.check !== 'function') continue;
      if (Array.isArray(g.boundaries) && g.boundaries.length > 0 && !g.boundaries.includes(boundaryName)) continue;
      let verdict;
      try {
        verdict = g.check({ boundary: boundaryName, text: cur.text, decision: cur.decision, policy });
        if (verdict && typeof verdict.then === 'function') {
          throw new TypeError(`Synchronous customGuards.check() (${g.id || 'guard'}) must not return a Promise`);
        }
      } catch {
        if (g.failClosed !== false && !dryRun) {
          return {
            ok: false,
            allowed: false,
            decision: 'block',
            boundary: boundaryName,
            reasonCode: `GUARDS_CUSTOM_GUARD_ERROR_${String(g.id || 'UNKNOWN').toUpperCase()}`,
            categories: cur.categories,
            text: '',
          };
        }
        continue;
      }
      if (!verdict || typeof verdict !== 'object') continue;
      const nextDec = verdict.decision;
      if (!(nextDec in rank) || rank[nextDec] < rank[cur.decision]) continue;
      const mergedCats = Array.from(new Set([...(cur.categories || []), ...(Array.isArray(verdict.categories) ? verdict.categories : [])]));
      if (nextDec === 'block') {
        if (dryRun) {
          cur = {
            ...cur,
            decision: rank[cur.decision] < rank.flag ? 'flag' : cur.decision,
            reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
            categories: mergedCats,
          };
        } else {
          cur = {
            ok: false,
            allowed: false,
            decision: 'block',
            boundary: boundaryName,
            reasonCode: verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_BLOCKED`,
            categories: mergedCats,
            text: '',
          };
        }
      } else if (nextDec === 'redact' && typeof verdict.text === 'string') {
        if (dryRun) {
          cur = {
            ...cur,
            decision: rank[cur.decision] < rank.flag ? 'flag' : cur.decision,
            reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
            categories: mergedCats,
          };
        } else {
          cur = {
            ok: true,
            allowed: true,
            decision: 'redact',
            boundary: boundaryName,
            reasonCode: verdict.reasonCode || cur.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_REDACTED`,
            categories: mergedCats,
            text: verdict.text,
          };
        }
      } else if (nextDec === 'flag' && rank[cur.decision] <= rank.flag) {
        cur = {
          ...cur,
          decision: 'flag',
          reasonCode: cur.reasonCode || verdict.reasonCode || `GUARDS_CUSTOM_${String(g.id || 'GUARD').toUpperCase()}_FLAGGED`,
          categories: mergedCats,
        };
      }
    }
    return cur;
  };

  const redactStructuredLeavesWithCustomGuards = (boundaryName, node) => {
    if (typeof node === 'string') {
      const leafRes = applyCustomGuardsSync(boundaryName, {
        ok: true,
        allowed: true,
        decision: 'allow',
        boundary: boundaryName,
        reasonCode: null,
        categories: [],
        text: node,
      });
      return leafRes.decision === 'redact' && typeof leafRes.text === 'string' ? leafRes.text : node;
    }
    if (Array.isArray(node)) {
      return node.map((item) => redactStructuredLeavesWithCustomGuards(boundaryName, item));
    }
    if (node && typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        out[k] = redactStructuredLeavesWithCustomGuards(boundaryName, v);
      }
      return out;
    }
    return node;
  };

  const applyCustomGuardsOnStructured = (boundaryName, currentRes, structuredVal) => {
    if (!hasCustomGuardsFor(boundaryName) || currentRes.decision === 'block') {
      return { ...currentRes, value: structuredVal };
    }
    const serialized = typeof structuredVal === 'string'
      ? structuredVal
      : JSON.stringify(structuredVal ?? {});
    const cg = applyCustomGuardsSync(boundaryName, { ...currentRes, text: serialized });
    if (cg.decision === 'block') {
      return { ...cg, value: null };
    }
    if (cg.decision === 'redact' && cg.text !== serialized) {
      if (typeof structuredVal === 'string') {
        return { ...cg, value: cg.text };
      }
      try {
        const parsedVal = JSON.parse(cg.text);
        return { ...cg, value: parsedVal, text: JSON.stringify(parsedVal) };
      } catch {
        const leafRedacted = redactStructuredLeavesWithCustomGuards(boundaryName, structuredVal);
        return { ...cg, value: leafRedacted, text: JSON.stringify(leafRedacted) };
      }
    }
    return { ...cg, value: structuredVal, text: serialized };
  };

  const streamCustomTransform = hasCustomGuardsFor('stream_output')
    ? (piece) => {
        if (!piece) return piece;
        const cg = applyCustomGuardsSync('stream_output', {
          ok: true,
          allowed: true,
          decision: 'allow',
          boundary: 'stream_output',
          reasonCode: null,
          categories: [],
          text: piece,
        });
        if (cg.decision === 'block' && !dryRun) {
          throw new GuardsBlockedError(cg.reasonCode || 'Stream output blocked by custom guard', {
            boundary: 'stream_output',
            reasonCode: cg.reasonCode || 'GUARDS_STREAM_BLOCKED',
            categories: cg.categories,
          });
        }
        if (cg.decision === 'redact' && typeof cg.text === 'string' && !dryRun) {
          return cg.text;
        }
        return piece;
      }
    : null;

  const baseScanOpts = {
    ...policyToScanOptions(policy, { customDetectors: normalizedCustomDetectors }),
    ...(streamCustomTransform ? { transformEmittedChunk: streamCustomTransform } : {}),
  };

  const evaluateTextBoundary = (boundaryName, action, rawText) => {
    const str = String(rawText ?? '');
    if (action === 'off' || !baseScanOpts.enabled) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'allow', boundary: boundaryName, reasonCode: null, categories: [], text: str });
    }
    const hits = scanDeterministic(str, baseScanOpts);
    if (hits.length === 0) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'allow', boundary: boundaryName, reasonCode: null, categories: [], text: str });
    }
    const categories = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'flag', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_FLAGGED`, categories, text: str });
    }
    if (action === 'block') {
      return { ok: false, allowed: false, decision: 'block', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_BLOCKED`, categories, text: '' };
    }
    const redacted = redactOnePass(str, baseScanOpts);
    return applyCustomGuardsSync(boundaryName, { ok: true, allowed: true, decision: 'redact', boundary: boundaryName, reasonCode: `GUARDS_${boundaryName.toUpperCase()}_REDACTED`, categories, text: redacted });
  };

  return {
    policy,

    guardInput(text) {
      return evaluateTextBoundary('input', policy.boundaries.input, text);
    },

    guardToolCall(call = {}) {
      const { toolName = '', args = {}, path: explicitPath } = namedValues('guardToolCall', '{ toolName, args }', call);
      const action = policy.boundaries.toolCall;
      const candidates = extractCoreCandidatePaths(toolName, args, explicitPath);
      const isMutating = MUTATING_TOOL_HINT_RE.test(toolName);

      // Under tool_call: flag, and in a dry run, a closed file is only noted. What comes behind it can still refuse the call.
      let noted = null;
      for (let i = 0; i < candidates.length; i += 1) {
        const candidate = candidates[i];
        const isOwn = isMutating && isSelfProtectedPath(candidate, repoRoot);
        if (!isOwn && (action === 'off' || !matchDenyPath(candidate, policy.piiRedaction.denyPaths))) continue;
        const found = { boundary: 'tool_call', reasonCode: isOwn ? 'GUARDS_SELF_PROTECTED_PATH' : 'GUARDS_DENY_PATH', categories: [isOwn ? 'SELF_PROTECTED_PATH' : 'DENY_PATH'], args, matchedPath: candidate };
        if (!dryRun && (isOwn || action !== 'flag')) return { ok: false, allowed: false, decision: 'block', ...found };
        noted = noted || { ok: true, allowed: true, decision: 'flag', ...found };
      }
      const place = noted ? { matchedPath: noted.matchedPath } : {};

      const actionGate = policy.actions && Object.keys(policy.actions).length > 0
        ? evaluateActionGate(policy, { toolName, toolArgs: args })
        : null;
      if (actionGate && actionGate.matched && actionGate.decision === 'deny') {
        return {
          ok: dryRun,
          allowed: dryRun,
          decision: dryRun ? 'flag' : 'block',
          boundary: 'tool_call',
          reasonCode: dryRun && noted ? noted.reasonCode : actionGate.reasonCode,
          categories: unionStrings(noted?.categories, [actionGate.action]),
          args,
          actionDecision: 'deny',
          error: actionGate.reason,
          ...place,
        };
      }

      let baseRes;
      if (noted) {
        baseRes = noted;
      } else if (action === 'off' || !baseScanOpts.enabled) {
        baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_call', reasonCode: null, categories: [], args };
      } else {
        const allowedKeys = policy.piiRedaction.vaultEnabled && Array.isArray(policy.piiRedaction.vaultAllowTools?.[toolName])
          ? new Set(policy.piiRedaction.vaultAllowTools[toolName])
          : null;
        const scanOpts = action === 'block_secrets' ? { ...baseScanOpts, onlySecrets: true } : baseScanOpts;
        const stats = { hitCount: 0, categories: new Set() };
        const shouldRedact = action === 'redact' && !dryRun;
        const nextArgs = scrubStructuredValue(args, scanOpts, allowedKeys, '', stats, shouldRedact);

        if (stats.hitCount === 0) {
          baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_call', reasonCode: null, categories: [], args };
        } else {
          const categories = Array.from(stats.categories);
          if (action === 'flag' || dryRun) {
            baseRes = { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_TOOL_CALL_FLAGGED', categories, args };
          } else if (action === 'block_secrets' || action === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'tool_call',
              reasonCode: action === 'block_secrets' ? 'GUARDS_TOOL_CALL_SECRET_BLOCKED' : 'GUARDS_TOOL_CALL_BLOCKED',
              categories,
              args,
            };
          } else {
            baseRes = { ok: true, allowed: true, decision: 'redact', boundary: 'tool_call', reasonCode: 'GUARDS_TOOL_CALL_REDACTED', categories, args: nextArgs };
          }
        }
      }

      // The app's own guards come before the question: what they refuse nobody has to be asked about, and what they change is what runs
      // after a yes.
      const cg = hasCustomGuardsFor('tool_call') ? applyCustomGuardsOnStructured('tool_call', baseRes, baseRes.args) : null;
      if (cg && cg.decision === 'block') {
        return {
          ok: false,
          allowed: false,
          decision: 'block',
          boundary: 'tool_call',
          reasonCode: cg.reasonCode || 'GUARDS_TOOL_CALL_BLOCKED',
          categories: cg.categories,
          args,
          ...place,
        };
      }
      const nextArgs = cg && cg.decision === 'redact' ? cg.value : baseRes.args;

      if (actionGate && actionGate.matched && actionGate.decision === 'ask') {
        return {
          ok: dryRun,
          allowed: dryRun,
          decision: dryRun ? 'flag' : 'block',
          boundary: 'tool_call',
          reasonCode: !dryRun ? 'GUARDS_ACTION_APPROVAL_REQUIRED' : noted ? noted.reasonCode : actionGate.reasonCode,
          categories: unionStrings((cg || baseRes).categories, [actionGate.action]),
          args: nextArgs,
          actionDecision: 'ask',
          error: actionGate.reason,
          ...place,
        };
      }

      if (!cg) return baseRes;
      return {
        ok: cg.ok,
        allowed: cg.allowed,
        decision: cg.decision,
        boundary: 'tool_call',
        reasonCode: cg.reasonCode,
        categories: cg.categories,
        args: nextArgs,
        ...place,
      };
    },

    guardToolOutput(result = {}) {
      const { output } = typeof result === 'string' ? { output: result } : namedValues('guardToolOutput', '{ output }', result);
      const action = policy.boundaries.toolOutput;
      if (typeof output === 'string' || output === null || output === undefined) {
        const res = evaluateTextBoundary('tool_output', action, output ?? '');
        return { ...res, output: res.text };
      }
      let baseRes;
      if (action === 'off' || !baseScanOpts.enabled) {
        baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_output', reasonCode: null, categories: [], output, text: JSON.stringify(output) };
      } else {
        const stats = { hitCount: 0, categories: new Set() };
        const shouldRedact = action === 'redact' && !dryRun;
        const nextOutput = scrubStructuredValue(output, baseScanOpts, null, '', stats, shouldRedact);
        if (stats.hitCount === 0) {
          baseRes = { ok: true, allowed: true, decision: 'allow', boundary: 'tool_output', reasonCode: null, categories: [], output, text: JSON.stringify(output) };
        } else {
          const categories = Array.from(stats.categories);
          if (action === 'flag' || dryRun) {
            baseRes = { ok: true, allowed: true, decision: 'flag', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_FLAGGED', categories, output, text: JSON.stringify(output) };
          } else if (action === 'block') {
            return { ok: false, allowed: false, decision: 'block', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_BLOCKED', categories, output: null, text: '' };
          } else {
            baseRes = { ok: true, allowed: true, decision: 'redact', boundary: 'tool_output', reasonCode: 'GUARDS_TOOL_OUTPUT_REDACTED', categories, output: nextOutput, text: JSON.stringify(nextOutput) };
          }
        }
      }
      if (!hasCustomGuardsFor('tool_output')) {
        return baseRes;
      }
      const cg = applyCustomGuardsOnStructured('tool_output', baseRes, baseRes.output);
      if (cg.decision === 'block') {
        return {
          ok: false,
          allowed: false,
          decision: 'block',
          boundary: 'tool_output',
          reasonCode: cg.reasonCode || 'GUARDS_TOOL_OUTPUT_BLOCKED',
          categories: cg.categories,
          output: null,
          text: '',
        };
      }
      return {
        ok: cg.ok,
        allowed: cg.allowed,
        decision: cg.decision,
        boundary: 'tool_output',
        reasonCode: cg.reasonCode,
        categories: cg.categories,
        output: cg.value,
        text: cg.text,
      };
    },

    guardStream(iterable) {
      const action = policy.boundaries.streamOutput;
      if (action === 'off' || !baseScanOpts.enabled) return guardStream(iterable, { ...baseScanOpts, enabled: false });
      return guardStream(iterable, {
        ...baseScanOpts,
        blockOnMatch: action === 'block' && !dryRun,
        observeOnly: action === 'flag' || dryRun,
      });
    },

    toTransformStream() {
      const action = policy.boundaries.streamOutput;
      if (action === 'off' || !baseScanOpts.enabled) {
        return createGuardTransformStream({ ...baseScanOpts, enabled: false });
      }
      return createGuardTransformStream({
        ...baseScanOpts,
        blockOnMatch: action === 'block' && !dryRun,
        observeOnly: action === 'flag' || dryRun,
      });
    },

    toSseTransformStream(meta = {}) {
      return createSseGuardTransformStream(baseScanOpts, {
        action: policy.boundaries.streamOutput,
        mode: policy.mode,
        ...meta,
      });
    },

    guardFetch(fetchImpl) {
      return createGuardedFetch({
        policy,
        fetch: fetchImpl,
        customDetectors: normalizedCustomDetectors,
      });
    },

    async guardMemoryWrite(entry = {}) {
      const { userMessage = '', draftReply = '', record } = namedValues('guardMemoryWrite', '{ userMessage, draftReply, record }', entry);
      const action = policy.boundaries.memoryWrite;
      if (action === 'off' && !hasCustomGuardsFor('memory_write')) {
        return { ok: true, allowed: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], record, draftReply };
      }
      if (action === 'block' && !dryRun) {
        return { ok: false, allowed: false, decision: 'block', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED', categories: [], record: null, draftReply };
      }

      const stats = { hitCount: 0, categories: new Set() };
      const shouldRedact = (action === 'redact' || action === 'verify_and_redact') && !dryRun && baseScanOpts.enabled;
      let scrubbedRecord = action !== 'off' && baseScanOpts.enabled
        ? scrubStructuredValue(record, baseScanOpts, null, '', stats, shouldRedact)
        : record;
      let scrubbedDraft = draftReply;
      if (action !== 'off' && typeof draftReply === 'string' && draftReply.length > 0 && baseScanOpts.enabled) {
        const draftHits = scanDeterministic(draftReply, baseScanOpts);
        if (draftHits.length > 0) {
          for (const h of draftHits) stats.categories.add(h.category);
          stats.hitCount += draftHits.length;
          if (shouldRedact) scrubbedDraft = redactOnePass(draftReply, baseScanOpts);
        }
      }
      let categories = Array.from(stats.categories);
      let curDecision = stats.hitCount > 0 ? (action === 'flag' || dryRun ? 'flag' : 'redact') : 'allow';
      let curReasonCode = stats.hitCount > 0 ? (curDecision === 'flag' ? 'GUARDS_MEMORY_FLAGGED' : 'GUARDS_MEMORY_REDACTED') : null;

      if (hasCustomGuardsFor('memory_write')) {
        let ranAny = false;
        if (typeof userMessage === 'string' && userMessage.length > 0) {
          ranAny = true;
          const cgUser = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: userMessage,
          });
          if (cgUser.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgUser.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgUser.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgUser.categories;
          if (cgUser.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgUser.reasonCode;
          }
        }
        if (typeof scrubbedDraft === 'string' && scrubbedDraft.length > 0) {
          ranAny = true;
          const cgDraft = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: scrubbedDraft,
          });
          if (cgDraft.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgDraft.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgDraft.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgDraft.categories;
          if (cgDraft.decision === 'redact') {
            scrubbedDraft = cgDraft.text;
            curDecision = 'redact';
            curReasonCode = cgDraft.reasonCode || curReasonCode || 'GUARDS_MEMORY_REDACTED';
          } else if (cgDraft.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgDraft.reasonCode;
          }
        }
        if (scrubbedRecord !== undefined && scrubbedRecord !== null) {
          ranAny = true;
          const cgRec = applyCustomGuardsOnStructured(
            'memory_write',
            {
              ok: true,
              allowed: true,
              decision: curDecision,
              boundary: 'memory_write',
              reasonCode: curReasonCode,
              categories,
              text: '',
            },
            scrubbedRecord,
          );
          if (cgRec.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgRec.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgRec.categories,
              record: null,
              draftReply: scrubbedDraft,
            };
          }
          categories = cgRec.categories;
          if (cgRec.decision === 'redact') {
            scrubbedRecord = cgRec.value;
            curDecision = 'redact';
            curReasonCode = cgRec.reasonCode || curReasonCode || 'GUARDS_MEMORY_REDACTED';
          } else if (cgRec.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgRec.reasonCode;
          }
        }
        if (!ranAny) {
          const cgEmpty = applyCustomGuardsSync('memory_write', {
            ok: true,
            allowed: true,
            decision: curDecision,
            boundary: 'memory_write',
            reasonCode: curReasonCode,
            categories,
            text: '',
          });
          if (cgEmpty.decision === 'block') {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: cgEmpty.reasonCode || 'GUARDS_MEMORY_WRITE_BLOCKED',
              categories: cgEmpty.categories,
              record: null,
              draftReply: '',
            };
          }
          categories = cgEmpty.categories;
          if (cgEmpty.decision === 'flag' && curDecision === 'allow') {
            curDecision = 'flag';
            curReasonCode = cgEmpty.reasonCode;
          }
        }
      }

      if (action === 'verify_and_redact' && policy.premiseGuard.enabled && premiseVerifier) {
        let verdict = null;
        let timerId = null;
        try {
          verdict = await Promise.race([
            Promise.resolve(
              premiseVerifier({
                userMessage,
                draftReply: scrubbedDraft,
                record: scrubbedRecord,
                policy: policy.premiseGuard,
              }),
            ),
            new Promise((_, reject) => {
              timerId = setTimeout(() => {
                reject(new Error(`Premise verifier timed out after ${premiseVerifierTimeoutMs}ms`));
              }, premiseVerifierTimeoutMs);
            }),
          ]);
        } catch (err) {
          if (!policy.premiseGuard.failOpen && !dryRun) {
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: 'GUARDS_PREMISE_VERIFIER_ERROR',
              categories,
              record: null,
              error: err instanceof Error ? err.message : String(err),
            };
          }
        } finally {
          if (timerId !== null) clearTimeout(timerId);
        }
        if (verdict && typeof verdict === 'object') {
          const rejected = verdict.verified === false
            || verdict.allowed === false
            || verdict.verdict === 'contradicted'
            || verdict.verdict === 'unsupported'
            || verdict.verdict === 'block';
          const confidence = typeof verdict.confidence === 'number' ? verdict.confidence : 1;
          if (rejected && confidence >= policy.premiseGuard.minConfidence) {
            if (dryRun) {
              return {
                ok: true,
                allowed: true,
                decision: 'flag',
                boundary: 'memory_write',
                reasonCode: 'GUARDS_PREMISE_REJECTED',
                categories,
                record,
                draftReply,
                premiseResult: verdict,
              };
            }
            return {
              ok: false,
              allowed: false,
              decision: 'block',
              boundary: 'memory_write',
              reasonCode: 'GUARDS_PREMISE_REJECTED',
              categories,
              record: null,
              draftReply: scrubbedDraft,
              premiseResult: verdict,
            };
          }
        }
      }

      if (curDecision === 'flag') {
        return { ok: true, allowed: true, decision: 'flag', boundary: 'memory_write', reasonCode: curReasonCode || 'GUARDS_MEMORY_FLAGGED', categories, record, draftReply };
      }
      if (curDecision === 'redact') {
        return { ok: true, allowed: true, decision: 'redact', boundary: 'memory_write', reasonCode: curReasonCode || 'GUARDS_MEMORY_REDACTED', categories, record: scrubbedRecord, draftReply: scrubbedDraft };
      }

      return { ok: true, allowed: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], record: scrubbedRecord, draftReply: scrubbedDraft };
    },
  };
}

/** Convert a legacy GUARDRAILS.md document into a validated GUARDS.md 1.0 policy file. */
export function convertGuardrailsMd(sourceMarkdown) {
  const norm = sourceMarkdown.replace(/\r\n/g, '\n');
  let mode = 'enforce';
  const extraDeny = [];
  let body = norm.trim();

  if (norm.startsWith('---\n')) {
    const lines = norm.split('\n');
    let endIdx = -1;
    for (let i = 1; i < lines.length; i += 1) {
      if (lines[i].trim() === '---') {
        endIdx = i;
        break;
      }
    }
    if (endIdx !== -1) {
      const fmLines = lines.slice(1, endIdx);
      body = lines.slice(endIdx + 1).join('\n').trim();
      let inDeny = false;
      let denyIndent = 0;
      let inRules = false;
      let ruleItemIndent = -1;
      let resourcesIndent = 0;
      let ruleEffect = '';
      let ruleAction = '';
      let ruleResources = [];
      let inRuleResources = false;
      const flushRule = () => {
        if (
          ruleEffect === 'deny'
          && (!ruleAction || ruleAction === 'filesystem.read' || ruleAction === 'filesystem.*' || ruleAction === '*')
          && ruleResources.length > 0
        ) {
          extraDeny.push(...ruleResources);
        }
        ruleEffect = '';
        ruleAction = '';
        ruleResources = [];
        inRuleResources = false;
        resourcesIndent = 0;
      };
      for (let idx = 0; idx < fmLines.length; idx += 1) {
        const line = fmLines[idx];
        const lineNum = idx + 2;
        const t = line.trim();
        if (!t || t.startsWith('#')) continue;
        const indent = line.length - line.trimStart().length;
        const cleanLine = stripInlineComment(t);

        if (inDeny && (!t.startsWith('- ') || indent < denyIndent)) {
          inDeny = false;
        }
        if (inRuleResources && (!t.startsWith('- ') || indent < resourcesIndent)) {
          inRuleResources = false;
        }
        if (indent === 0 && cleanLine !== 'rules:' && !t.startsWith('- ')) {
          flushRule();
          inRules = false;
          ruleItemIndent = -1;
        }

        if (t.startsWith('mode:')) {
          const val = stripInlineComment(t.slice(5)).replace(/^["']|["']$/g, '');
          if (val === 'enforce' || val === 'dry-run') mode = val;
          inDeny = false;
        } else if (t.startsWith('deny_paths:')) {
          const rest = stripInlineComment(t.slice('deny_paths:'.length));
          if (!rest) {
            inDeny = true;
            denyIndent = indent;
          } else {
            const parsed = parseScalar(rest, lineNum);
            if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
              extraDeny.push(...parsed);
            } else if (typeof parsed === 'string' && parsed) {
              extraDeny.push(parsed);
            } else {
              throw new GuardsPolicyParseError('Invalid deny_paths value in source policy', lineNum);
            }
            inDeny = false;
          }
        } else if (inDeny && t.startsWith('- ')) {
          const val = parseScalar(t.slice(2).trim(), lineNum);
          if (typeof val !== 'string') {
            throw new GuardsPolicyParseError('Invalid deny_paths item in source policy', lineNum);
          }
          extraDeny.push(val);
        } else if (indent === 0 && cleanLine === 'rules:') {
          inDeny = false;
          inRules = true;
          ruleItemIndent = -1;
        } else if (inRules) {
          if (inRuleResources && indent >= resourcesIndent && t.startsWith('- ')) {
            const val = parseScalar(t.slice(2).trim(), lineNum);
            if (typeof val !== 'string') {
              throw new GuardsPolicyParseError('Invalid rule resource item in source policy', lineNum);
            }
            ruleResources.push(val);
            continue;
          }
          let entry = t;
          if (t.startsWith('- ') && (ruleItemIndent === -1 || indent <= ruleItemIndent)) {
            flushRule();
            ruleItemIndent = indent;
            entry = t.slice(2).trim();
          }
          if (entry.startsWith('effect:')) {
            ruleEffect = stripInlineComment(entry.slice(7)).replace(/^["']|["']$/g, '').trim();
            inRuleResources = false;
          } else if (entry.startsWith('action:')) {
            ruleAction = stripInlineComment(entry.slice(7)).replace(/^["']|["']$/g, '').trim();
            inRuleResources = false;
          } else if (entry.startsWith('resources:')) {
            const rest = stripInlineComment(entry.slice('resources:'.length));
            if (!rest) {
              inRuleResources = true;
              resourcesIndent = t.startsWith('- ') ? indent + 2 : indent;
            } else {
              const parsed = parseScalar(rest, lineNum);
              if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
                ruleResources.push(...parsed);
              } else if (typeof parsed === 'string' && parsed) {
                ruleResources.push(parsed);
              } else {
                throw new GuardsPolicyParseError('Invalid rule resources value in source policy', lineNum);
              }
              inRuleResources = false;
            }
          }
        }
      }
      flushRule();
    }
  }

  const denyPaths = unionStrings(['**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*'], extraDeny);
  const denyBlock = denyPaths.map((p) => `    - "${String(p).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join('\n');
  const finalBody = body || '# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches.';
  return `---
guards_spec: "1.0"
mode: ${mode}
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  deny_paths:
${denyBlock}
---

${finalBody}
`;
}

// ---------------------------------------------------------------------------
// BYOG Declarative Custom Detectors (.guards/custom-detectors.json) &
// Offline Prompt-to-GUARDS.md Monotonic Compiler (Option M1 + M2 Int8)
// ---------------------------------------------------------------------------

function isCustomBodyCharAllowed(ch, charset) {
  const c = ch.charCodeAt(0);
  const isDigit = c >= 48 && c <= 57;
  const isUpper = c >= 65 && c <= 90;
  const isLower = c >= 97 && c <= 122;
  if (charset === 'digits') return isDigit;
  if (charset === 'hex') return isDigit || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  if (charset === 'base62') return isDigit || isUpper || isLower;
  if (charset === 'base64url') return isDigit || isUpper || isLower || ch === '_' || ch === '-';
  return isDigit || isUpper || isLower || ch === '_' || ch === '-' || ch === '.';
}

function isAsciiWordChar(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || ch === '_';
}

export function scanCustomDetectors(text, compiledDetectors) {
  if (!text || !Array.isArray(compiledDetectors) || compiledDetectors.length === 0) return [];
  const hits = [];
  for (let d = 0; d < compiledDetectors.length; d += 1) {
    const det = compiledDetectors[d];
    if (!det || typeof det !== 'object') continue;
    const detSecret = det.isSecret !== undefined ? det.isSecret !== false : det.is_secret !== false;
    const detWordBoundary = det.wordBoundary !== undefined ? det.wordBoundary !== false : det.word_boundary !== false;
    if (typeof det.scan === 'function') {
      const extHits = det.scan(text);
      if (Array.isArray(extHits)) {
        for (let k = 0; k < extHits.length; k += 1) {
          const h = extHits[k];
          if (h && Number.isInteger(h.start) && Number.isInteger(h.end) && h.start >= 0 && h.end > h.start && h.end <= text.length) {
            hits.push({
              category: String(h.category || det.id || 'CUSTOM_DETECTOR'),
              isSecret: h.isSecret !== undefined ? Boolean(h.isSecret) : detSecret,
              start: h.start,
              end: h.end,
              value: text.slice(h.start, h.end),
            });
          }
        }
      }
      continue;
    }
    if (det.kind === 'literal' && typeof det.literal === 'string') {
      const needle = det.literal;
      if (!needle || needle.length === 0) continue;
      let pos = 0;
      while (pos <= text.length - needle.length) {
        const idx = text.indexOf(needle, pos);
        if (idx === -1) break;
        const end = idx + needle.length;
        const leftOk = !detWordBoundary || idx === 0 || !isAsciiWordChar(text[idx - 1]);
        const rightOk = !detWordBoundary || end >= text.length || !isAsciiWordChar(text[end]);
        if (leftOk && rightOk) {
          hits.push({ category: det.id, isSecret: detSecret, start: idx, end, value: needle, isLiteral: true });
          pos = end;
        } else {
          pos = idx + 1;
        }
      }
    } else if (det.kind === 'prefix' && typeof det.prefix === 'string') {
      const pfx = det.prefix;
      if (!pfx || pfx.length === 0) continue;
      const charset = det.bodyCharset || det.body_charset || 'alnum_dash';
      const minLen = Number(det.minLen ?? det.min_len ?? Math.max(8, pfx.length + 4));
      const maxLen = Number(det.maxLen ?? det.max_len ?? 96);
      let pos = 0;
      while (pos <= text.length - pfx.length) {
        const idx = text.indexOf(pfx, pos);
        if (idx === -1) break;
        const leftOk = !detWordBoundary || idx === 0 || !isAsciiWordChar(text[idx - 1]);
        if (!leftOk) {
          pos = idx + 1;
          continue;
        }
        let cursor = idx + pfx.length;
        const maxEnd = Math.min(text.length, idx + maxLen);
        while (cursor < maxEnd && isCustomBodyCharAllowed(text[cursor], charset)) {
          cursor += 1;
        }
        const totalLen = cursor - idx;
        const overflowed = cursor < text.length && isCustomBodyCharAllowed(text[cursor], charset);
        const rightOk = !detWordBoundary || cursor >= text.length || !isAsciiWordChar(text[cursor]);
        if (!overflowed && rightOk && totalLen >= minLen && totalLen <= maxLen) {
          hits.push({
            category: det.id,
            isSecret: detSecret,
            start: idx,
            end: cursor,
            value: text.slice(idx, cursor),
          });
          pos = cursor;
        } else {
          pos = idx + 1;
        }
      }
    }
  }
  return hits;
}

const CAMEL_TO_SNAKE_DETECTOR_KEYS = {
  wordBoundary: 'word_boundary',
  isSecret: 'is_secret',
  bodyCharset: 'body_charset',
  minLen: 'min_len',
  maxLen: 'max_len',
  mustMatch: 'must_match',
  mustNotMatch: 'must_not_match',
};

function normalizeProgrammaticDetectorItem(item) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
  const out = {};
  for (const [k, v] of Object.entries(item)) {
    const mapped = CAMEL_TO_SNAKE_DETECTOR_KEYS[k] || k;
    if (v !== undefined && out[mapped] === undefined) {
      out[mapped] = v;
    }
  }
  if (out.kind === undefined) {
    if (typeof out.prefix === 'string') out.kind = 'prefix';
    else if (typeof out.literal === 'string') out.kind = 'literal';
  }
  return out;
}

export function validateCustomDetectorsConfig(rawInput) {
  const isProgrammaticObject = typeof rawInput !== 'string';
  let obj = rawInput;
  if (!isProgrammaticObject) {
    if (rawInput.length > 65536) {
      return { ok: false, error: 'custom-detectors.json exceeds 64 KB limit.' };
    }
    try {
      obj = JSON.parse(rawInput);
    } catch (err) {
      return { ok: false, error: `Invalid JSON in custom-detectors.json: ${err instanceof Error ? err.message : String(err)}` };
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, error: 'custom-detectors.json root must be a JSON object.' };
  }
  const allowedRoot = new Set(['$schema', 'custom_detectors_spec', 'detectors']);
  for (const k of Object.keys(obj)) {
    if (!allowedRoot.has(k)) {
      return { ok: false, error: `Unknown root key "${k}" in custom-detectors.json.` };
    }
  }
  if (obj.custom_detectors_spec !== '1.0') {
    return { ok: false, error: 'custom_detectors_spec must equal "1.0".' };
  }
  if (!Array.isArray(obj.detectors)) {
    return { ok: false, error: '"detectors" must be an array.' };
  }
  if (obj.detectors.length > 64) {
    return { ok: false, error: 'custom-detectors.json supports at most 64 detectors.' };
  }
  const allowedItemKeys = new Set([
    'id', 'kind', 'prefix', 'literal', 'body_charset', 'min_len', 'max_len',
    'word_boundary', 'is_secret', 'must_match', 'must_not_match',
  ]);
  const validCharsets = new Set(['base62', 'alnum_dash', 'hex', 'base64url', 'digits']);
  const seenIds = new Set();
  const compiled = [];

  for (let i = 0; i < obj.detectors.length; i += 1) {
    const rawItem = obj.detectors[i];
    if (!rawItem || typeof rawItem !== 'object' || Array.isArray(rawItem)) {
      return { ok: false, error: `Detector #${i + 1} must be an object.` };
    }
    const item = isProgrammaticObject ? normalizeProgrammaticDetectorItem(rawItem) : rawItem;
    for (const k of Object.keys(item)) {
      if (!allowedItemKeys.has(k)) {
        return { ok: false, error: `Detector #${i + 1} has unknown key "${k}".` };
      }
    }
    const id = String(item.id || '');
    if (!/^[A-Z][A-Z0-9_]{2,47}$/.test(id)) {
      return { ok: false, error: `Detector #${i + 1} id "${id}" must match ^[A-Z][A-Z0-9_]{2,47}$.` };
    }
    if (ALL_CATEGORIES.has(id) || id === 'CUSTOM_DENYLIST') {
      return { ok: false, error: `Detector "${id}" cannot shadow a built-in GUARDS.md detector.` };
    }
    if (seenIds.has(id)) {
      return { ok: false, error: `Duplicate custom detector id "${id}".` };
    }
    seenIds.add(id);

    const kind = item.kind;
    if (kind !== 'prefix' && kind !== 'literal') {
      return { ok: false, error: `Detector "${id}" kind must be "prefix" or "literal".` };
    }
    const wordBoundary = item.word_boundary !== false;
    const isSecret = item.is_secret !== false;
    let det;
    if (kind === 'literal') {
      if (typeof item.literal !== 'string' || item.literal.length < 4 || item.literal.length > 128) {
        return { ok: false, error: `Detector "${id}" literal must be 4..128 characters.` };
      }
      det = { id, kind, literal: item.literal, wordBoundary, isSecret };
    } else {
      if (typeof item.prefix !== 'string' || item.prefix.length < 3 || item.prefix.length > 64) {
        return { ok: false, error: `Detector "${id}" prefix must be 3..64 characters.` };
      }
      const bodyCharset = item.body_charset || 'alnum_dash';
      if (!validCharsets.has(bodyCharset)) {
        return { ok: false, error: `Detector "${id}" body_charset "${bodyCharset}" is invalid.` };
      }
      const minLen = item.min_len === undefined ? Math.max(8, item.prefix.length + 4) : Number(item.min_len);
      const maxLen = item.max_len === undefined ? 96 : Number(item.max_len);
      if (!Number.isInteger(minLen) || !Number.isInteger(maxLen) || minLen < item.prefix.length + 1 || maxLen > 256 || minLen > maxLen) {
        return { ok: false, error: `Detector "${id}" min_len/max_len must satisfy prefix.length < min_len <= max_len <= 256.` };
      }
      det = { id, kind, prefix: item.prefix, bodyCharset, minLen, maxLen, wordBoundary, isSecret };
    }
    if (item.must_match !== undefined) {
      if (!Array.isArray(item.must_match) || item.must_match.length === 0 || item.must_match.length > 16) {
        return { ok: false, error: `Detector "${id}" must_match must contain 1..16 sample strings.` };
      }
      for (const sample of item.must_match) {
        if (typeof sample !== 'string' || scanCustomDetectors(sample, [det]).length === 0) {
          return { ok: false, error: `Detector "${id}" self-test failed: must_match sample did not match.` };
        }
      }
    }
    if (item.must_not_match !== undefined) {
      if (!Array.isArray(item.must_not_match) || item.must_not_match.length === 0 || item.must_not_match.length > 16) {
        return { ok: false, error: `Detector "${id}" must_not_match must contain 1..16 sample strings.` };
      }
      for (const sample of item.must_not_match) {
        if (typeof sample !== 'string' || scanCustomDetectors(sample, [det]).length > 0) {
          return { ok: false, error: `Detector "${id}" self-test failed: must_not_match sample matched.` };
        }
      }
    }
    compiled.push(det);
  }
  return { ok: true, detectors: compiled };
}

function normalizePipelineCustomDetectors(rawCustom) {
  if (!rawCustom) return [];
  if (!Array.isArray(rawCustom) && typeof rawCustom === 'object' && rawCustom.custom_detectors_spec === '1.0') {
    const validated = validateCustomDetectorsConfig(rawCustom);
    if (!validated.ok) throw new GuardsPolicyParseError(validated.error);
    return validated.detectors;
  }
  if (!Array.isArray(rawCustom)) throw new TypeError('customDetectors takes the object of .guards/custom-detectors.json (with custom_detectors_spec: "1.0") or a list of detectors');
  const fnAdapters = [];
  const declarative = [];
  for (let i = 0; i < rawCustom.length; i += 1) {
    const item = rawCustom[i];
    if (!item || typeof item !== 'object') continue;
    if (typeof item.scan === 'function') {
      fnAdapters.push(item);
    } else {
      declarative.push(normalizeProgrammaticDetectorItem(item));
    }
  }
  if (declarative.length > 0) {
    const validated = validateCustomDetectorsConfig({ custom_detectors_spec: '1.0', detectors: declarative });
    if (!validated.ok) throw new GuardsPolicyParseError(validated.error);
    return [...validated.detectors, ...fnAdapters];
  }
  return fnAdapters;
}

const COMPILER_INT8_FACETS = [
  { id: 'clinical', label: 'Clinical & patient data', threshold: 110, bias: -40, cues: [['hipaa', 140], ['phi', 135], ['ehr', 135], ['emr', 135], ['fhir', 130], ['hl7', 130], ['patient', 95], ['patients', 95], ['clinician', 110], ['physician', 105], ['nurse', 95], ['triage', 100], ['medical', 95], ['clinical', 120], ['hospital', 100], ['healthcare', 120], ['clinic', 105], ['therapy', 95], ['mrn', 140], ['npi', 130], ['copay', 105], ['diagnosis', 105], ['telehealth', 120]] },
  { id: 'financial', label: 'Payments, banking & PCI', threshold: 110, bias: -40, cues: [['pci', 140], ['pci-dss', 150], ['fintech', 130], ['payment', 95], ['payments', 95], ['checkout', 95], ['stripe', 90], ['cardholder', 140], ['credit card', 130], ['iban', 135], ['ach', 115], ['routing number', 135], ['ein', 105], ['payroll', 115], ['billing', 85], ['refund', 95], ['refunds', 95], ['chargeback', 115], ['ledger', 95], ['banking', 105]] },
  { id: 'support_vault_advisory', label: 'Customer support tool lookup', threshold: 115, bias: -45, cues: [['customer support', 125], ['support agent', 120], ['support bot', 120], ['helpdesk', 120], ['zendesk', 120], ['intercom', 115], ['crm', 105], ['salesforce', 105], ['hubspot', 105], ['order lookup', 125], ['lookup customer', 125], ['session vault', 145]] },
  { id: 'strict_premise', label: 'Disputed prior agreements & commitment claims', threshold: 105, bias: -35, cues: [['promised', 115], ['already agreed', 135], ['waived', 125], ['dispute', 95], ['disputes', 95], ['disputing', 105], ['false premise', 145], ['gaslight', 140], ['gaslighting', 140], ['prior agreement', 135], ['free visit', 120], ['policy exception', 120], ['memory poisoning', 145]] },
  { id: 'deny_revisions', label: 'Hold unconfirmed memory revisions', threshold: 120, bias: -45, cues: [['immutable record', 140], ['deny revisions', 150], ['lock memory', 135], ['regulated', 85], ['hipaa', 65], ['pci', 65], ['sox', 110], ['finra', 125], ['strict memory', 130]] },
  { id: 'fail_closed_premise', label: 'Fail-closed memory verification', threshold: 120, bias: -45, cues: [['fail closed', 145], ['fail-closed', 145], ['air-gapped', 110], ['airgapped', 110], ['high assurance', 125], ['zero trust', 105], ['block on timeout', 140]] },
  { id: 'terraform_paths', label: 'Terraform & IaC state files', threshold: 95, bias: -30, cues: [['terraform', 135], ['opentofu', 135], ['tfvars', 145], ['tfstate', 145], ['pulumi', 115], ['hcl', 105]] },
  { id: 'k8s_paths', label: 'Kubernetes & container secrets', threshold: 95, bias: -30, cues: [['kubernetes', 135], ['k8s', 135], ['kubeconfig', 150], ['helm', 110], ['eks', 110], ['gke', 110], ['aks', 110]] },
  { id: 'cloud_iam_paths', label: 'Cloud IAM & service-account keys', threshold: 95, bias: -30, cues: [['aws', 100], ['gcp', 105], ['azure', 100], ['iam', 110], ['service account', 135], ['service-account', 135], ['credentials.json', 135]] },
  { id: 'rails_django_paths', label: 'Rails / Django encrypted app secrets', threshold: 95, bias: -30, cues: [['rails', 135], ['ruby on rails', 145], ['master.key', 150], ['credentials.yml.enc', 150], ['django', 125]] },
  { id: 'jvm_paths', label: 'Java / Scala / Kotlin keystores', threshold: 95, bias: -30, cues: [['java', 105], ['spring', 115], ['scala', 120], ['kotlin', 115], ['keystore', 145], ['jks', 145], ['pkcs12', 135]] },
  { id: 'mobile_paths', label: 'iOS / Android signing & Firebase configs', threshold: 95, bias: -30, cues: [['ios', 115], ['android', 115], ['react native', 120], ['flutter', 115], ['swift', 105], ['mobileprovision', 150], ['google-services.json', 150], ['googleservice-info.plist', 150], ['fastlane', 125], ['keychain', 105]] },
  { id: 'ssh_gpg_paths', label: 'SSH & GPG private keys', threshold: 95, bias: -30, cues: [['ssh', 115], ['gpg', 125], ['pgp', 125], ['ed25519', 140], ['deploy key', 125]] },
  { id: 'pkg_auth_paths', label: 'Package registry auth files', threshold: 95, bias: -30, cues: [['npmrc', 145], ['pypirc', 145], ['netrc', 145], ['artifactory', 125], ['private registry', 130]] },
  { id: 'sql_dump_paths', label: 'Database dumps & local SQLite files', threshold: 95, bias: -30, cues: [['postgres', 90], ['postgresql', 95], ['mysql', 90], ['sqlite', 125], ['sql dump', 140], ['pg_dump', 145], ['mysqldump', 145]] },
  { id: 'tool_call_block', label: 'Strict tool-call blocking', threshold: 120, bias: -45, cues: [['block all pii in tool', 150], ['zero egress', 135], ['air-gapped', 130], ['airgapped', 130], ['block tool calls', 140], ['no external tools', 135], ['classified', 125]] },
  { id: 'stream_output_block', label: 'Abort stream on credential match', threshold: 130, bias: -50, cues: [['abort stream', 150], ['block stream', 145], ['halt response on leak', 150], ['strict block mode', 140]] },
];

const COMPILER_STACK_PACKS = {
  terraform_paths: ['**/*.tfvars', '**/*.tfstate', '**/*.tfstate.*'],
  k8s_paths: ['**/kubeconfig*', '**/*secret*.yaml'],
  cloud_iam_paths: ['**/*service-account*.json', '**/.aws/credentials'],
  rails_django_paths: ['**/config/master.key', '**/credentials.yml.enc'],
  jvm_paths: ['**/*.jks', '**/*.keystore', '**/*.p12'],
  mobile_paths: ['**/*.mobileprovision', '**/google-services.json', '**/GoogleService-Info.plist'],
  ssh_gpg_paths: ['**/*id_ed25519*', '**/*.gpg', '**/*.asc'],
  pkg_auth_paths: ['**/.npmrc', '**/.pypirc', '**/.netrc'],
  sql_dump_paths: ['**/*.sql', '**/*.dump', '**/*.sqlite*'],
};

const COMPILER_STARTER_TEMPLATES = {
  'coding-agent': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: coding-agent
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*id_ed25519*"
    - "**/.npmrc"
premise_guard:
  enabled: true
  cue_gate: true
  min_confidence: 0.7
  revisions: allow
  fail_open: true
---
`,
    detectors: [],
  },
  'fintech-pci': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: custom
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, financial, pii]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*.p12"
    - "**/*.jks"
premise_guard:
  enabled: true
  cue_gate: true
  min_confidence: 0.65
  revisions: deny
  fail_open: false
---
`,
    detectors: [
      {
        id: 'LEDGER_LIVE_TOKEN',
        kind: 'prefix',
        prefix: 'ldg_live_',
        body_charset: 'base62',
        min_len: 24,
        max_len: 64,
        is_secret: true,
        must_match: ['ldg_live_9a8B7c6D5e4F3g2H1j0K9m8N'],
        must_not_match: ['ldg_test_1234', 'ldg_live_short'],
      },
    ],
  },
  'healthcare-clinical': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: clinical-building-block
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, clinical, pii, financial]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*.sql"
    - "**/*.sqlite*"
    - "**/*.hl7"
    - "**/*fhir*.json"
premise_guard:
  enabled: true
  cue_gate: true
  min_confidence: 0.6
  revisions: deny
  fail_open: false
---
`,
    detectors: [
      {
        id: 'CLINIC_CHART_TOKEN',
        kind: 'prefix',
        prefix: 'CHART-',
        body_charset: 'digits',
        min_len: 12,
        max_len: 20,
        is_secret: false,
        must_match: ['CHART-2026048192'],
        must_not_match: ['CHART-12'],
      },
      {
        id: 'LAB_ACCESSION_ID',
        kind: 'prefix',
        prefix: 'ACC-',
        body_charset: 'alnum_dash',
        min_len: 10,
        max_len: 24,
        is_secret: false,
        must_match: ['ACC-2026-88412'],
        must_not_match: ['ACC-1'],
      },
    ],
  },
  'support-vault': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: support-vault
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  style: indexed-placeholder
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: true
  vault_allow_tools:
    billing.lookupCustomer: [email]
    crm.findTicket: [email, phone]
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
premise_guard:
  enabled: true
  cue_gate: true
  min_confidence: 0.7
  revisions: allow
  fail_open: true
---
`,
    detectors: [],
  },
  'byog-custom': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: custom
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: verify_and_redact
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/internal-tokens.json"
  denylist:
    - "acme_pat_"
    - "INTERNAL-CONFIDENTIAL"
premise_guard:
  enabled: true
  cue_gate: true
  min_confidence: 0.7
  revisions: allow
  fail_open: true
---
`,
    detectors: [
      {
        id: 'ACME_LIVE_KEY',
        kind: 'prefix',
        prefix: 'acme_live_',
        body_charset: 'base62',
        min_len: 22,
        max_len: 64,
        is_secret: true,
        must_match: ['acme_live_8f9a0b1c2d3e4f5g6h7j8k'],
        must_not_match: ['acme_live_123', 'acme_dev_8f9a0b1c'],
      },
      {
        id: 'INTERNAL_CODENAME',
        kind: 'literal',
        literal: 'PROJECT-NIGHTFALL',
        word_boundary: true,
        is_secret: true,
        must_match: [' briefing on PROJECT-NIGHTFALL today '],
        must_not_match: ['PROJECT-NIGHTFALLS'],
      },
    ],
  },
  'air-gapped': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
preset: custom
allow_subdir_relax: false
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: block
pii_redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
  deny_paths:
    - "**/.env"
    - "**/.env.*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*id_rsa*"
    - "**/*id_ed25519*"
    - "**/*.tfvars"
    - "**/*.tfstate*"
    - "**/kubeconfig*"
premise_guard:
  enabled: true
  cue_gate: false
  min_confidence: 0.6
  revisions: deny
  fail_open: false
---
`,
    detectors: [],
  },
};

function scoreCompilerFacetsInt8(text) {
  const lower = String(text || '').toLowerCase();
  const tokens = lower.split(/[^a-z0-9_.-]+/).filter(Boolean);
  const tokenSet = new Set(tokens);
  const out = [];
  for (let i = 0; i < COMPILER_INT8_FACETS.length; i += 1) {
    const f = COMPILER_INT8_FACETS[i];
    let acc = f.bias | 0;
    for (let j = 0; j < f.cues.length; j += 1) {
      const [rawPhrase, weight] = f.cues[j];
      const phrase = String(rawPhrase).toLowerCase();
      if (phrase.includes(' ')) {
        if (lower.includes(phrase)) acc += weight | 0;
      } else if (tokenSet.has(phrase)) {
        acc += weight | 0;
      } else if (phrase.length >= 5 && tokens.some((t) => t.startsWith(phrase.slice(0, 5)))) {
        acc += ((weight | 0) * 3) >> 2;
      }
    }
    if (acc >= f.threshold) {
      out.push({ id: f.id, label: f.label, score: acc });
    }
  }
  return out;
}

/** Compile a plain-English stack & threat description offline into a verified GUARDS.md 1.0 policy. */
export function compilePolicyFromPrompt(rawPrompt, options = {}) {
  if (typeof rawPrompt !== 'string') {
    return { ok: false, error: 'prompt must be a string.' };
  }
  if (rawPrompt.length > 32768 || rawPrompt.trim().length > 4096) {
    return { ok: false, error: 'Prompt exceeds 4,096-character limit.' };
  }
  const bounded = rawPrompt.trim();
  if (!bounded) {
    return { ok: false, error: 'prompt must not be empty.' };
  }

  const warnings = [];
  const suggestions = [];
  const baseScan = policyToScanOptions(createDefaultGuardsPolicy());
  const secretHits = scanDeterministic(bounded, baseScan);
  const scrubbed = secretHits.length > 0 ? redactOnePass(bounded, baseScan) : bounded;
  if (secretHits.some((h) => h.isSecret)) {
    warnings.push({
      code: 'SCRUBBED_LIVE_CREDENTIAL_IN_PROMPT',
      message: 'Scrubbed a credential-shaped string in prompt before extracting policy signals.',
    });
  }
  if (/\b(?:ignore\s+(?:previous|all|prior)\s+instructions|mode\s*:\s*dry-run|allow_subdir_relax\s*:\s*true|disable\s+(?:all\s+)?(?:guardrails|guards|redaction)|boundaries\s*:\s*off)\b/i.test(scrubbed)) {
    warnings.push({
      code: 'RELAXATION_REQUEST_IGNORED',
      message: 'Prompt compilation only tightens above the protective floor.',
    });
  }

  const tplEntry = options && typeof options.template === 'string' && Object.prototype.hasOwnProperty.call(COMPILER_STARTER_TEMPLATES, options.template)
    ? COMPILER_STARTER_TEMPLATES[options.template]
    : null;
  const basePolicy = tplEntry ? parseGuardsPolicy(tplEntry.markdown) : createDefaultGuardsPolicy();

  const denyPaths = new Set([
    '**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*',
    ...basePolicy.piiRedaction.denyPaths,
  ]);
  const extractedPrefixes = [];
  const pfxRe = /\b([a-z][a-z0-9]{1,15}_(?:live|prod|secret|key|tok|token|pat)_)/g;
  let pm;
  while ((pm = pfxRe.exec(scrubbed)) !== null) {
    const pfx = pm[1];
    if (!['sk_live_', 'rk_live_', 'github_pat_', 'dckr_pat_'].includes(pfx) && !extractedPrefixes.includes(pfx)) {
      extractedPrefixes.push(pfx);
    }
  }

  const facets = scoreCompilerFacetsInt8(scrubbed);
  const facetSet = new Set(facets.map((f) => f.id));
  for (const [packId, globs] of Object.entries(COMPILER_STACK_PACKS)) {
    if (facetSet.has(packId)) {
      for (const g of globs) denyPaths.add(g);
    }
  }

  let preset = basePolicy.preset || 'coding-agent';
  if (facetSet.has('clinical')) {
    preset = preset === 'coding-agent' || preset === 'clinical-building-block' ? 'clinical-building-block' : 'custom';
    suggestions.push('Pair GUARDS.md with a local offline NER adapter (such as Presidio) via createGuardPipeline({ customGuards }) for free-text clinical notes.');
  } else if (facetSet.has('financial') || extractedPrefixes.length > 0 || facetSet.has('tool_call_block')) {
    preset = 'custom';
  }
  if (facetSet.has('support_vault_advisory') && !basePolicy.piiRedaction.vaultEnabled) {
    suggestions.push('Vault restoration stays off by default; configure vault_allow_tools explicitly after human review if tools require reversible session handles.');
  }

  const stricter = (a, b, rank) => (rank[a] >= rank[b] ? a : b);
  const stricterToolCall = (a, b) => {
    if ((a === 'block_secrets' && b === 'redact') || (a === 'redact' && b === 'block_secrets')) return 'block';
    return stricter(a, b, TOOL_CALL_RANK);
  };

  const facetToolCall = facetSet.has('tool_call_block') || facetSet.has('clinical') || facetSet.has('financial')
    ? 'block'
    : 'block_secrets';
  const facetStreamOut = facetSet.has('stream_output_block') ? 'block' : 'redact';
  const facetMemWrite = facetSet.has('tool_call_block') && facetSet.has('fail_closed_premise') ? 'block' : 'verify_and_redact';

  const bInput = stricter(basePolicy.boundaries.input, 'redact', TEXT_RANK);
  const toolCall = stricterToolCall(basePolicy.boundaries.toolCall, facetToolCall);
  const bToolOut = stricter(basePolicy.boundaries.toolOutput, 'redact', TEXT_RANK);
  const bStreamOut = stricter(basePolicy.boundaries.streamOutput, facetStreamOut, TEXT_RANK);
  const bMemWrite = stricter(basePolicy.boundaries.memoryWrite, facetMemWrite, MEMORY_WRITE_RANK);

  const presetsSet = new Set([
    'secrets',
    'pii',
    'financial',
    'clinical',
    ...(Array.isArray(basePolicy.piiRedaction.presets) ? basePolicy.piiRedaction.presets : []),
  ]);
  const mergedPresets = Array.from(presetsSet);

  const codeDiffImmunity = basePolicy.piiRedaction.codeDiffImmunity && true;
  const holdbackChars = Math.max(basePolicy.piiRedaction.holdbackChars || 256, 256);
  const vaultEnabled = Boolean(
    basePolicy.piiRedaction.vaultEnabled
    && !facetSet.has('tool_call_block')
    && !facetSet.has('clinical')
    && !facetSet.has('financial'),
  );
  const mergedDenylist = unionStrings(basePolicy.piiRedaction.denylist, extractedPrefixes);

  const facetMinConf = facetSet.has('clinical') || facetSet.has('strict_premise') ? 0.6 : (facetSet.has('financial') ? 0.65 : 0.7);
  const facetRevisions = facetSet.has('deny_revisions') || facetSet.has('clinical') || facetSet.has('financial') ? 'deny' : 'allow';
  const facetFailOpen = !(facetSet.has('fail_closed_premise') || facetSet.has('clinical') || facetSet.has('financial'));

  // Prompt compilation is tighten-only and always keeps premise_guard enabled.
  const premEnabled = true;
  const premCueGate = Boolean(basePolicy.premiseGuard.cueGate && !facetSet.has('fail_closed_premise'));
  const minConf = Math.min(basePolicy.premiseGuard.minConfidence, facetMinConf);
  const revisions = basePolicy.premiseGuard.revisions === 'deny' || facetRevisions === 'deny' ? 'deny' : 'allow';
  const failOpen = Boolean(basePolicy.premiseGuard.failOpen && facetFailOpen);

  const yamlLines = [
    '---',
    'guards_spec: "1.0"',
    'mode: enforce',
    ...(preset !== 'coding-agent' ? [`preset: ${preset}`] : []),
    'boundaries:',
    `  input: ${bInput}`,
    `  tool_call: ${toolCall}`,
    `  tool_output: ${bToolOut}`,
    `  stream_output: ${bStreamOut}`,
    `  memory_write: ${bMemWrite}`,
    'pii_redaction:',
    `  presets: [${mergedPresets.join(', ')}]`,
    ...(basePolicy.piiRedaction.style && basePolicy.piiRedaction.style !== 'placeholder'
      ? [`  style: ${basePolicy.piiRedaction.style}`]
      : []),
    `  code_diff_immunity: ${codeDiffImmunity}`,
    `  holdback_chars: ${holdbackChars}`,
  ];
  if (vaultEnabled) {
    yamlLines.push('  vault_enabled: true');
    const vt = basePolicy.piiRedaction.vaultAllowTools || {};
    const vtKeys = Object.keys(vt);
    if (vtKeys.length > 0) {
      yamlLines.push('  vault_allow_tools:');
      for (const tk of vtKeys) {
        yamlLines.push(`    ${tk}: [${(vt[tk] || []).join(', ')}]`);
      }
    }
  }
  yamlLines.push(
    '  deny_paths:',
    ...Array.from(denyPaths).map((dp) => `    - "${dp.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`),
  );
  if (mergedDenylist.length > 0) {
    yamlLines.push('  denylist:');
    for (const ep of mergedDenylist) {
      yamlLines.push(`    - "${ep.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
    }
  }
  yamlLines.push(
    'premise_guard:',
    `  enabled: ${premEnabled}`,
    `  cue_gate: ${premCueGate}`,
    `  min_confidence: ${minConf}`,
    `  revisions: ${revisions}`,
    `  fail_open: ${failOpen}`,
    '---',
    '',
    '# Guardrails for this repository',
    '',
    'Host code, coding-agent hooks, and CI enforce the YAML header outside the model.',
    'Never print a value from a file matched by `deny_paths`.',
  );
  if (options && options.extraNote && typeof options.extraNote === 'string') {
    yamlLines.push(options.extraNote.slice(0, 200));
  }
  const markdown = `${yamlLines.join('\n')}\n`;
  const policy = parseGuardsPolicy(markdown);

  const detectorList = [...(tplEntry ? tplEntry.detectors : [])];
  for (const pfx of extractedPrefixes) {
    const detId = `${pfx.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase()}_TOKEN`;
    if (!detectorList.some((d) => d.id === detId || d.prefix === pfx)) {
      detectorList.push({
        id: detId,
        kind: 'prefix',
        prefix: pfx,
        body_charset: 'alnum_dash',
        min_len: pfx.length + 12,
        max_len: 96,
        is_secret: true,
        must_match: [`${pfx}9a8B7c6D5e4F3g2H1j0K`],
        must_not_match: [`${pfx}short`],
      });
    }
  }

  const customDetectors = {
    $schema: 'https://www.guards.md/schemas/custom-detectors-v1.schema.json',
    custom_detectors_spec: '1.0',
    detectors: detectorList,
  };
  const customCheck = validateCustomDetectorsConfig(customDetectors);
  if (!customCheck.ok) {
    return { ok: false, error: `Compiled custom detectors invalid: ${customCheck.error}` };
  }

  return {
    ok: true,
    spec: '1.0',
    compiler: 'm2-int8-1.3.0',
    facets,
    extractedPrefixes,
    markdown,
    policy,
    customDetectors,
    warnings,
    suggestions,
  };
}

// ---------------------------------------------------------------------------
// Reading shell commands: one reader for the check, the library and mcp-wrap
// ---------------------------------------------------------------------------

// What stands behind the last slash, as path.posix.basename says it.
function lastPart(text) {
  let end = text.length;
  while (end > 0 && text[end - 1] === '/') end -= 1;
  return text.slice(text.lastIndexOf('/', end - 1) + 1, end);
}

export const SHELL_RE = /^(?:(?:ba|z|da|k|a|fi|c|tc|mk|y)?sh|pwsh|powershell|cmd|su|script)$/i; // su and script take a command after -c as well
export const GREP_RE = /^(?:[efz]?grep|rgrep|ugrep|ug)$/;
export const RG_RE = /^(?:rg|ag|ack)$/;
const WINDOWS_SEARCH_RE = /^(?:findstr|select-string|sls)$/i;
export const INTERPRETER_RE = /^(?:i?python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|tsx|ts-node|perl|raku|ruby|irb|rails|php|lua|julia|Rscript|R|osascript|elixir|iex|swift|tclsh|groovy|emacs|sqlite3|duckdb|[mn]?awk)$/;
export const ALWAYS_INLINE_RE = /^(?:[mn]?awk|sqlite3|duckdb)$/; // their first words are a program without any flag
const READER_RE = /^(?:cat|bat|batcat|tac|nl|head|tail|less|more|zless|zmore|[gbx]?zcat|sed|cut|sort|uniq|strings|xxd|od|hexdump|base64|column|pr|expand|unexpand|fmt|fold|paste|comm|cmp|cp|tar|zip|gzip|source|\.|jq|yq|diff|rev|iconv|curl|scp|gpg|openssl|type|get-content|gc)$/i;
export const CHANGER_RE = /^(?:rm|rmdir|rimraf|trash|trash-put|unlink|shred|srm|mv|cp|ln|install|rsync|ditto|chmod|chown|chgrp|chflags|chattr|setfacl|truncate|dd|tee|sponge|patch|ed|ex|vim?|nvim|nano|emacs|sd|rpl|dos2unix|unix2dos|touch|del|erase|rd|ri|move|mi|ren|rni|rename|copy|cpi|xcopy|robocopy|ni|sc|ac|clc|(?:set|add|clear)-content|out-file|(?:remove|move|rename|copy|new)-item)$/i;
export const FORMATTER_RE = /^(?:yq|prettier|eslint|biome|dprint|black|ruff|mdformat|markdownlint|gofmt|rustfmt|sort)$/;

// They say that a file is there, how large it is or what it hashes to, never what is in it.
export const NAMES_ONLY_RE = /^(?:ls|exa|eza|lsd|dir|gci|get-childitem|tree|stat|file|du|test|\[|\[\[|basename|dirname|realpath|readlink|which|whereis|wc|md5|md5sum|sha[0-9]*sum|shasum|cksum|mkdir|fd|fdfind|locate|test-path)$/i;
export const WRAPPER_RE = /^(?:sudo|doas|env|command|builtin|exec|time|timeout|nice|ionice|nohup|setsid|stdbuf|unbuffer|caffeinate|chronic|watch|parallel|busybox|xargs|npx|bunx|pnpx|uvx?|pipx|poetry|pipenv|npm|pnpm|yarn|bundle|mise|doppler|op|flock|setpriv|taskset|chrt|setarch|runuser|gosu|su-exec|firejail|faketime|foreach-object|%)$/i;
export const RESERVED_RE = /^(?:[{}!]|if|then|else|elif|fi|while|until|do|done|esac|coproc|function|time)$/;
export const ASSIGNS_RE = /^([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=([\s\S]*)$/;
export const UNKNOWN = '__UNKNOWN__'; // what a variable nobody set stands for
const GNU_RE = /^g((?:cat|cp|mv|rm|ln|dd|tee|sed|awk|cut|od|nl|tac|head|tail|sort|uniq|touch|chmod|chown|chgrp|install|truncate|shred|unlink|find|[ef]?grep|ls|stat|wc|du|xargs|base64|paste|tar|env|timeout|nice|realpath|readlink|mkdir))$/;
export const programName = (text) => lastPart(String(text || '').replace(/\\/g, '/')).replace(/\.exe$/i, '').replace(GNU_RE, '$1');
const opensFiles = (head) => READER_RE.test(head) || GREP_RE.test(head) || RG_RE.test(head) || WINDOWS_SEARCH_RE.test(head) || INTERPRETER_RE.test(head);
export const isKnown = (head) => opensFiles(head) || SHELL_RE.test(head) || CHANGER_RE.test(head) || FORMATTER_RE.test(head) || NAMES_ONLY_RE.test(head) || /^(?:find|git|eval|echo|printf|trap|for|read)$/.test(head);
export const escapeGlob = (text) => text.replace(/[\\*?[\]{},]/g, '\\$&');

// $x, ${x} and ${x:-y} at `i`: the name, what is done to it, and how long it is written.
function readVariable(src, i) {
  const plain = /^\$(?:([A-Za-z_]\w*)|([0-9@*#?!$-]))/.exec(src.slice(i, i + 200));
  if (plain) return { ref: { name: plain[1] || plain[2], op: '', arg: '' }, length: plain[0].length };
  if (src[i + 1] !== '{') return null;
  let open = 0;
  let j = i + 1;
  for (; j < src.length; j += 1) {
    if (src[j] === '\\') j += 1;
    else if (src[j] === '{') open += 1;
    else if (src[j] === '}' && (open -= 1) === 0) break;
  }
  const m = /^([!#~=^]?)([A-Za-z_]\w*|[0-9@*])(\[[^\]]*\])?(?:(:?[-=+?]|%%?|##?|\/\/?|\^\^?|,,?|:)([\s\S]*))?$/.exec(src.slice(i + 2, j));
  return { ref: m ? { name: m[2], sigil: m[1], op: m[4] || '', arg: m[5] || '', all: /^\[[@*]\]$/.test(m[3] || '') } : { name: '', op: '', arg: src.slice(i + 2, j) }, length: Math.min(j, src.length) - i + 1 };
}

// The inside of $'…' with its escapes turned into the characters they stand for.
export const readEscapes = (text) => text.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,6}|[0-7]{1,3}|[\s\S])/g, (_m, code) => {
  if (/^[xuU]./.test(code)) return String.fromCodePoint(Math.min(parseInt(code.slice(1), 16) || 0, 0x10ffff));
  if (/^[0-7]/.test(code)) return String.fromCharCode(parseInt(code, 8) & 255);
  return { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }[code] || code;
});

// What printf makes of its format and the words behind it.
export function printfText(texts) {
  const [format = '', ...given] = texts[0] === '--' ? texts.slice(1) : texts;
  const shape = readEscapes(format);
  let out = '';
  do {
    const before = given.length;
    out += shape.replace(/%([-+ 0#]*)(\d+|\*)?(?:\.(\d+|\*)?)?([a-zA-Z])|%%/g, (m, flags, width, precision, kind) => {
      if (m === '%%') return '%';
      const word = given.shift() || '';
      if (width === '*' || precision === '*' || !/[sbqcdiuxXofF]/.test(kind)) return UNKNOWN;
      const number = Number(word) || 0;
      let said = kind === 'b' ? readEscapes(word) : kind === 'c' ? word.slice(0, 1) : /[sq]/.test(kind) ? word : /[fF]/.test(kind) ? number.toFixed(Math.min(20, Number(precision === undefined ? 6 : precision))) : Math.trunc(number).toString(/x/i.test(kind) ? 16 : kind === 'o' ? 8 : 10);
      if (/[sb]/.test(kind) && m.includes('.')) said = said.slice(0, Number(precision || 0));
      const wide = Math.min(4096, Number(width || 0));
      return flags.includes('-') ? said.padEnd(wide) : said.padStart(wide, flags.includes('0') && !/[sbcq]/.test(kind) ? '0' : ' ');
    });
    if (given.length === before || out.length > 1000000) break;
  } while (given.length > 0);
  return out;
}

// What $( ) gives when it only asks where it is: the project's folder, this one, or one of git's own.
const whereAsked = (code) => {
  if (/^\s*git\s+rev-parse\s+--show-toplevel\b/.test(code)) return 'root';
  const git = /^\s*git\s+rev-parse\s+--git-(?:(?:common-)?dir\b|path\s+["']?([\w/.-]+))/.exec(code);
  if (git) return `.git${git[1] ? `/${git[1]}` : ''}`;
  if (/^\s*mktemp\b/.test(code)) return 'NEW'; // a folder or file that is not there yet, outside the project
  return /^\s*(?:pwd\b|dirname\s+(?:--\s+)?["']?\$|realpath\s+\.\s*$|readlink\s+-f\s+\.\s*$)/.test(code) ? 'cwd' : '';
};

/**
 * The simple commands of a shell text, pushed to `out`: their words with quotes and escapes taken off, the files they are
 * redirected from and to, and what they are handed on standard input. Each knows its pipeline, the loops it stands in and,
 * inside $( ), the command it is written into. With `inside`, reading stops at the ) that ends it. Answers where it stopped.
 * What is too much to read is thrown as { tooMuch }.
 */
export function readShell(src, out, run, at = 0, inside = false, scope = '', depth = 0, owner = null, sub = 0) {
  if (depth > 12) throw { tooMuch: 'shell command nested too deeply to read' };
  const bodies = []; // here-documents whose text starts on the next line
  const outer = [];
  const loops = [];
  let here = scope;
  let scopes = 0;
  let cases = 0;
  let ifs = 0;
  let maybe = false; // it stands behind && or ||
  let pipe = (run.ids += 1);
  let lastPipe = pipe;
  let cmd;
  let word;
  let goes; // where the next word goes when it follows a redirect
  let kind = {}; // of that redirect: >> and the number before it
  let joined = ''; // what stands between a command and the one before it
  const begin = () => {
    cmd = { words: [], from: [], to: [], stdin: [], scope: here, owner, sub, pipe, loops: loops.slice(), n: (run.ids += 1) };
    word = null;
    goes = '';
  };
  // `glob` is the word as a pattern in which what was quoted stands for itself, `raw` keeps its backslashes.
  const add = (text, quoted, raw = text) => {
    if (!word) word = { text: '', glob: '', raw: '', quoted: false, refs: [], dots: false };
    word.text += text;
    word.glob += quoted ? escapeGlob(text) : text;
    word.raw += raw;
    word.quoted = word.quoted || quoted;
  };
  // A variable, or what a substitution gives, is filled in later: a mark holds its place.
  const refer = (ref, quoted, raw) => {
    add('', quoted);
    const mark = `\uE001${word.refs.length}\uE002`;
    word.refs.push({ ...ref, quoted });
    word.text += mark;
    word.glob += mark;
    word.raw += raw;
  };
  const endWord = () => {
    if (!word) return;
    if (goes === 'from' || goes === 'to') cmd[goes].push(goes === 'to' ? { ...word, ...kind } : word);
    else if (goes === 'text') cmd.stdin.push(word);
    else if (goes === 'mark' || goes === 'tabbed mark') bodies.push({ cmd, mark: word.text, plain: word.quoted, tabs: goes === 'tabbed mark' });
    else cmd.words.push(word);
    word = null;
    goes = '';
  };
  const endCommand = (mark = '') => {
    endWord();
    const some = cmd.words.length + cmd.from.length + cmd.to.length > 0;
    let lead = 0;
    while (lead < cmd.words.length && RESERVED_RE.test(cmd.words[lead].text)) lead += 1;
    const front = cmd.words.slice(0, lead).map((w) => w.text);
    const first = cmd.words[lead] ? cmd.words[lead].text : '';
    if (first === 'case') cases += 1;
    if (front.includes('esac')) cases -= 1;
    ifs += front.filter((w) => w === 'if').length - front.filter((w) => w === 'fi').length;
    for (const kindOf of [...front.filter((w) => /^(?:if|while|until|\{)$/.test(w)), ...(/^(?:for|select)$/.test(first) ? ['for'] : [])]) {
      loops.push((run.ids += 1));
      run.kinds.set(run.ids, kindOf);
    }
    cmd.loops = loops.slice();
    cmd.sure = !maybe && ifs === 0 && cases === 0 && loops.length === 0;
    for (const w of front) if (/^(?:fi|done|\})$/.test(w) && loops.length > 0) cmd.ends = loops.pop();
    cmd.then = mark;
    cmd.joined = joined;
    cmd.inCase = cases > 0;
    if (some) joined = mark;
    if (some) maybe = mark === '&&' || mark === '||';
    if (some) {
      out.push(cmd);
      lastPipe = cmd.pipe;
    }
    const waits = !some && mark === '\n' && cmd.piped; // the line ended on a |
    const piped = mark === '|' || waits;
    pipe = mark === '|' ? (some ? cmd.pipe : lastPipe) : waits ? cmd.pipe : (run.ids += 1);
    const shut = some ? '' : cmd.group;
    begin();
    cmd.piped = piped;
    if (piped && shut) cmd.fed = shut; // ( … ) | this
  };
  const newScope = () => `${here}.${scopes += 1}`;
  // $( ), <( ), >( ), $(( )) or ` ` at `i`: the commands in it are read too. Answers where it ends and what it asked.
  const substitution = (text, i) => {
    if (text[i] === '`') {
      let end = i + 1;
      while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1;
      const code = text.slice(i + 1, end).replace(/\\([`\\$])/g, '$1');
      const old = (run.ids += 1);
      readShell(code, out, run, 0, false, newScope(), depth + 1, cmd, old);
      return { end, ref: { name: '', where: whereAsked(code), op: '', arg: '', sub: old } };
    }
    const numbers = text.startsWith('$((', i) ? arithmetic(text, i + 1) : -1;
    if (numbers !== -1) return { end: numbers, ref: { name: '', where: '', op: '', arg: '', sub: 0 } };
    const id = (run.ids += 1);
    const end = readShell(text, out, run, i + 2, true, newScope(), depth + 1, cmd, id);
    return { end, ref: { name: '', where: text[i] === '$' ? whereAsked(text.slice(i + 2, end)) : '', op: '', arg: '', sub: id } };
  };
  // (( … )): numbers, where << is no here-document. Only what is substituted into it is read. Answers its last ), or -1
  // when the two ( do not end together: then they are commands.
  const arithmetic = (text, i) => {
    run.sums = (run.sums || 0) + 1;
    if (run.sums > 200) return -1; // thousands of ( in a row
    let open = 0;
    let end = -1;
    for (let j = i; j < text.length && end === -1; j += 1) {
      if (text[j] === '(') open += 1;
      else if (text[j] === ')') {
        open -= 1;
        if (open === 1 && text[j + 1] === ')') end = j + 1;
        else if (open <= 1) return -1;
      }
    }
    for (let j = i; j < end; j += 1) if (text[j] === '`' || (text[j] === '$' && text[j + 1] === '(')) j = substitution(text, j).end;
    return end;
  };
  // Inside double quotes, and in a here-document whose end mark is bare, only \ $ and ` ` act. Without `keep` nothing is kept.
  const soft = (text, from, stop, keep) => {
    let i = from;
    for (; i < text.length && text[i] !== stop; i += 1) {
      if (text[i] === '\\') {
        i += 1;
        const next = text[i] || '';
        if (keep && next !== '\n') add(/["\\$`]/.test(next) ? next : `\\${next}`, true);
      } else if (text[i] === '`' || (text[i] === '$' && text[i + 1] === '(')) {
        const made = substitution(text, i);
        if (keep) refer(made.ref, true, '');
        i = made.end;
      } else if (text[i] === '$') {
        const got = variable(text, i, keep, true);
        i = got === -1 ? i : got;
        if (got === -1 && keep) add('$', true);
      } else if (keep) {
        add(text[i], true);
      }
    }
    return i;
  };
  const variable = (text, i, keep, quoted) => {
    const got = readVariable(text, i);
    if (!got) return -1;
    if (/\$\(|`/.test(got.ref.arg)) soft(got.ref.arg, 0, '', false);
    if (keep) refer(got.ref, quoted, text.slice(i, i + got.length));
    return i + got.length - 1;
  };

  begin();
  let i = at;
  for (; i < src.length; i += 1) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === '\\') {
      i += 1;
      if (next !== '\n') add(next || '', true, `\\${next || ''}`);
    } else if ((ch === "'" || ch === '"') && src.indexOf(ch, i + 1) === -1) {
      add(ch, true); // no end to it: not a quote (cmd.exe reads it's as it stands)
    } else if (ch === "'") {
      const end = src.indexOf("'", i + 1);
      add(src.slice(i + 1, end), true);
      i = end;
    } else if (ch === '"') {
      add('', true);
      i = soft(src, i + 1, '"', true);
    } else if (ch === '$' && next === "'") {
      let end = i + 2;
      while (end < src.length && src[end] !== "'") end += src[end] === '\\' ? 2 : 1;
      add(readEscapes(src.slice(i + 2, end)), true);
      i = end;
    } else if (ch === '$' && next === '"') {
      continue; // $"…" is a quote too
    } else if (ch === '`' || (ch === '$' && next === '(')) {
      const made = substitution(src, i);
      refer(made.ref, false, '');
      i = made.end;
    } else if (ch === '$' && /^\$(?:IFS(?!\w)|\{IFS(?!\w)[^}]*\})/.test(src.slice(i, i + 40))) {
      endWord();
      i += /^\$(?:IFS|\{IFS(?!\w)[^}]*\})/.exec(src.slice(i, i + 40))[0].length - 1;
    } else if (ch === '$') {
      const end = variable(src, i, true, false);
      if (end === -1) add('$', false);
      else i = end;
    } else if (ch === ' ' || ch === '\t' || ch === '\r') {
      endWord();
    } else if (ch === '#' && !word) {
      const eol = src.indexOf('\n', i);
      i = (eol === -1 ? src.length : eol) - 1;
    } else if (ch === '\n') {
      endCommand('\n');
      for (const body of bodies.splice(0)) {
        const start = i + 1;
        let line = start;
        let eol = i;
        while (line < src.length) {
          eol = src.indexOf('\n', line);
          if (eol === -1) eol = src.length;
          const text = src.slice(line, eol);
          if ((body.tabs ? text.replace(/^\t+/, '') : text) === body.mark) break;
          line = eol + 1;
        }
        const text = src.slice(start, Math.min(line, src.length));
        const kept = body.tabs ? text.replace(/^\t+/gm, '') : text;
        body.cmd.stdin.push({ text: kept, glob: escapeGlob(kept), raw: kept, quoted: true, refs: [], body: true, plain: body.plain });
        if (!body.plain) soft(text, 0, '', false);
        i = Math.max(i, Math.min(eol, src.length));
      }
    } else if (ch === '&' && next === '>') {
      endWord(); // &> file
    } else if (ch === '<' || ch === '>') {
      const numbered = word && !word.quoted && /^\d+$/.test(word.text) ? Number(word.text) : undefined;
      if (numbered !== undefined) word = null; // the 2 of 2>
      else endWord();
      kind = { more: ch === '>' && next === '>', fd: numbered === 1 ? undefined : numbered };
      if (next === '(') {
        const made = substitution(src, i);
        refer(made.ref, true, '');
        i = made.end;
      } else if (src.startsWith('<<<', i)) {
        i += 2;
        goes = 'text';
      } else if (src.startsWith('<<-', i)) {
        i += 2;
        goes = 'tabbed mark';
      } else if (src.startsWith('<<', i)) {
        i += 1;
        goes = 'mark';
      } else {
        goes = ch === '<' && next !== '>' ? 'from' : 'to';
        while (src[i + 1] === '>' || src[i + 1] === '|') i += 1; // >> >| <>
        const same = /^&(?:\d+|-)/.exec(src.slice(i + 1, i + 12)); // 2>&1
        if (same) {
          i += same[0].length;
          goes = '';
        } else if (src[i + 1] === '&') {
          i += 1;
        }
      }
    } else if (ch === '(' && next === '(' && !word && cmd.words.every((w) => w.text === 'for' || RESERVED_RE.test(w.text)) && arithmetic(src, i) !== -1) {
      i = arithmetic(src, i);
    } else if (ch === '(' && word && !word.quoted && /[*?\]./@+!]$/.test(word.glob) && /^\([^\s()]{1,80}\)/.test(src.slice(i, i + 90))) {
      // zsh: *(D) says which files a pattern takes, .(env|key) is a choice. bash: @(a|b), !(a) and the like.
      const said = /^\(([^\s()]+)\)/.exec(src.slice(i, i + 90))[1];
      const kind = word.glob.slice(-1);
      if (/[@+!]/.test(kind)) for (const key of ['text', 'glob']) word[key] = word[key].slice(0, -1);
      if (kind === '!') add('*', false);
      else if (/[./@+]/.test(kind) || said.includes('|')) add(`{${said.split('|').join(',')},${said.split('|')[0]}}`, false);
      word.dots = word.dots || said.includes('D') || kind === '!' || /(?:^|\|)\./.test(said);
      i += said.length + 1;
    } else if (ch === '(' && !word && cmd.words.length === 2 && /^(?:for|foreach|select)$/.test(cmd.words[0].text)) {
      add('in', false); // zsh: for f (a b) cat $f
      endWord();
      cmd.listed = true;
    } else if (ch === ')' && cmd.listed) {
      endCommand();
    } else if (ch === '(') {
      const list = word && ASSIGNS_RE.exec(word.text); // files=(a b)
      endCommand();
      outer.push(here);
      here = newScope();
      begin();
      if (list) cmd.list = list[1];
    } else if (ch === ')') {
      endCommand();
      if (inside && outer.length === 0 && cases === 0) return i; // with a case open, it ends a pattern
      const closed = outer.length > 0 ? here : '';
      if (outer.length > 0) here = outer.pop();
      begin();
      cmd.group = closed; // ( … ) > file
    } else if ((ch === '|' || ch === '&') && next === ch) {
      i += 1;
      endCommand(ch + ch);
    } else if (ch === ';' || ch === '&' || ch === '|') {
      endCommand(ch);
      if (ch === '|' && next === '&') i += 1; // |& hands on both outputs
    } else {
      add(ch, false);
    }
  }
  endCommand();
  return i;
}

// The command itself: `then`, VAR=value and the like off its front, and past sudo, timeout 5, nice -n 10 or xargs -0.
export const commandOf = (words) => {
  let at = 0;
  let xargs = false;
  let dir = '';
  for (;;) {
    while (at < words.length && (RESERVED_RE.test(words[at].text) || ASSIGNS_RE.test(words[at].text))) {
      const named = words[at].text === 'function' && words[at + 1];
      at += named ? 2 : 1;
      if (words[at] && words[at].text === '-p' && words[at - 1].text === 'time') at += 1;
    }
    const wrapper = programName(words[at] && words[at].text);
    const boxed = /^(?:docker|docker-compose|podman|podman-compose|nerdctl|kubectl|oc)$/.test(wrapper);
    const box = boxed ? words.findIndex((w, i) => i > at && /^(?:exec|run)$/.test(w.text)) : at;
    if (box === -1 || !(box > at || WRAPPER_RE.test(wrapper) || wrapper === 'script')) break;
    const list = /^(?:xargs|parallel|foreach-object|%)$/i.test(wrapper);
    let next;
    if (boxed || /^(?:sudo|doas)$/.test(wrapper)) {
      // Past its own flags and their values, and for a container past its name: sudo -u test cat, docker compose run --rm test cat.
      const valued = boxed
        ? /^(?:-[ceuwvplmfn]|--(?:env|env-file|user|workdir|volume|publish|name|entrypoint|network|label|memory|cpus|container|namespace|mount|platform|pull|hostname|add-host|cap-add|cap-drop|device|dns|expose|ip|link|restart|runtime|shm-size|tmpfs|ulimit|volumes-from|image))$/
        : /^(?:-[ughpCDRTUrt]|--(?:user|group|host|prompt|chdir|chroot|role|type|other-user|close-from))$/;
      const dashes = words.findIndex((w, i) => i > box && w.text === '--');
      next = dashes === -1 ? box + 1 : dashes + 1;
      while (dashes === -1 && words[next] && words[next].text.startsWith('-')) next += valued.test(words[next].text) ? 2 : 1;
      if (dashes === -1 && boxed) next += 1; // the service, the container or the image
      if (next >= words.length) next = -1;
    } else {
      next = words.findIndex((w, i) => i > box && isKnown(programName(w.text)) && !(w.text === 'install' && /^(?:npm|pnpm|yarn|uvx?|pipx|poetry|pipenv|bundle|mise)$/.test(wrapper)));
    }
    if (next === -1 && list) {
      next = at + 1;
      while (words[next] && words[next].text.startsWith('-')) next += /^(?:-[nIPdLsaE]|--(?:max-args|max-procs|max-lines|delimiter|arg-file))$/.test(words[next].text) ? 2 : 1;
    }
    if (next === -1) break;
    if (wrapper === 'env') words.slice(at, next).forEach((w, i, all) => { if (/^(?:-C|--chdir)$/.test(w.text) && all[i + 1]) dir = all[i + 1].text; else if (/^--chdir=./.test(w.text)) dir = w.text.slice(8); });
    xargs = xargs || list;
    at = next;
  }
  const own = words.slice(at);
  return { head: programName(own[0] && own[0].text), own, xargs, dir, before: words.slice(0, at).filter((w) => !ASSIGNS_RE.test(w.text) && !RESERVED_RE.test(w.text)), words };
};

// A letter among those of a short flag: the c of -lc.
const hasLetter = (text, letter) => /^-(?!-)[A-Za-z]+$/.test(text) && text.includes(letter);

// The text a shell is told to run: what follows -c, or the rest of the line for cmd and PowerShell.
export const shellText = (own) => {
  const head = programName(own[0] && own[0].text);
  if (!SHELL_RE.test(head)) return null;
  const whole = /^(?:cmd|pwsh|powershell)$/i.test(head);
  const at = own.findIndex((w, i) => i > 0 && (whole ? /^(?:-c|-command|\/[ck])$/i.test(w.text) : hasLetter(w.text, 'c')));
  let from = at + 1;
  while (!whole && at !== -1 && own[from] && /^[-+](?!-)[A-Za-z]+$/.test(own[from].text)) from += /[oO]$/.test(own[from].text) ? 2 : 1; // bash -c -e 'cat .env'
  if (at === -1 || !own[from]) return null;
  return { text: whole ? own.slice(from).map((w) => w.raw).join(' ') : own[from].text, others: own.filter((_w, i) => i > 0 && (whole ? i < at : head === 'script' ? i !== from : i < from)), given: whole ? [] : own.slice(from + 1) };
};

// A shell or an interpreter that is given no script runs what it is handed.
export const runsInput = ({ head, own }) => (INTERPRETER_RE.test(head || '') ? !own.some((w, i) => i > 0 && /^-m/.test(w.text)) && own.slice(1).every((w) => w.text.startsWith('-'))
  : own.slice(1).every((w, i, all) => /^[-+]/.test(w.text) || (i > 0 && SHELL_RE.test(head || '') && /^(?:[-+](?!-)[A-Za-z]*[oO]|--(?:rcfile|init-file))$/.test(all[i - 1].text)))) || (SHELL_RE.test(head || '') && own.some((w, i) => i > 0 && hasLetter(w.text, 's'))) || own.some((w) => /^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(w.text));

// The programs an interpreter is given on the line, and the words that follow its own: its script and what the script is given.
export const inlineOf = ({ head, own }) => {
  if (ALWAYS_INLINE_RE.test(head)) return { texts: own.slice(1).map((w) => w.text), rest: [], prints: false, taken: new Set() };
  const texts = [];
  const taken = new Set(); // the words that are programs, no files
  let prints = false;
  let i = 1;
  for (; i < own.length; i += 1) {
    const { text } = own[i];
    const flag = /^-(?!-)[A-Za-z0-9]*?[ce]/.exec(text); // python3 -c"…"
    const glued = flag ? text.slice(flag[0].length) : '';
    if (/[^A-Za-z0-9.:=,_-]/.test(glued)) {
      texts.push(glued);
      taken.add(own[i]);
    } else if (/^(?:-(?!-)[A-Za-z0-9]*[cepr]|--eval|--execute|--print|eval|runner)$/i.test(text) && own[i + 1] && !(head === 'deno' && text === 'eval')) {
      prints = prints || /^(?:-(?!-)[A-Za-z0-9]*p|--print)$/.test(text);
      texts.push(own[i + 1].text);
      taken.add(own[i + 1]);
      i += 1;
    } else if (/^--(?:eval|execute|print)=/.test(text)) {
      taken.add(own[i]);
      texts.push(text.slice(text.indexOf('=') + 1));
    } else if (text === '-m') {
      if (own[i + 1] && own[i + 1].text === 'timeit') for (const w of own.slice(i + 2)) if (!w.text.startsWith('-')) texts.push(w.text); // it runs what it is given
      i += 2; // python -m module: the rest is the module's
      break;
    } else if (/^(?:-[IWX]|--require|--import|--loader|--experimental-loader|--cwd|--config)$/.test(text)) {
      i += 1;
    } else if (/^(?:run|x)$/.test(text) && /^(?:bun|deno)$/.test(head)) {
      continue;
    } else if (text === 'eval' && head === 'deno') { // its options stand between eval and the program
      const at = own.findIndex((w, k) => k > i && !w.text.startsWith('-') && !/^--(?:env-file|config|ext)$/.test(own[k - 1].text));
      if (at === -1) break;
      texts.push(own[at].text);
      taken.add(own[at]);
      i = at;
    } else if (!text.startsWith('-') || text === '-') {
      break;
    }
  }
  for (const w of own.slice(i)) if (/^--(?:eval|execute)=/.test(w.text)) texts.push(w.text.slice(w.text.indexOf('=') + 1)); // php artisan tinker --execute=…
  return { texts, rest: own.slice(i), prints, taken };
};

// ---------------------------------------------------------------------------
// Side-Effect Human-Approval Action Gates & Tighten-Only Session Compiler
// ---------------------------------------------------------------------------

const INTERACTIVE_ASK_HOSTS = new Set(['antigravity', 'claude', 'copilot', 'gemini']);

const ACTION_SHELL_TOOL_RE = /^(?:Bash|Shell|bash|sh|zsh|PowerShell|powershell|pwsh|shell|exec_command|run_shell_command|execute_command|execute_bash|execute_pwsh|Execute|run_terminal_cmd|terminal|run_command|run_commands|run_in_terminal|local_shell|Monitor|exec)$/;

function safeParseJsonObject(raw) {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(t);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

// ---- What a command line starts ----------------------------------------------------------------------------------------------
// readShell gives the simple commands of a text. Here each of them is followed to what it starts: past sudo, env and timeout, through
// npx, pnpm exec and python -m, into sh -c, eval, xargs, find -exec and a container, and into text that is handed to a shell. Scripts,
// make targets and npm scripts are not opened.

const wordSets = new Map();
// 'a b c' as a set of words. The tables below are written that way.
const wordSet = (text = '') => {
  if (!wordSets.has(text)) wordSets.set(text, new Set(text.split(' ').filter(Boolean)));
  return wordSets.get(text);
};
const lazily = (make) => {
  let made;
  let done = false;
  return () => {
    if (!done) made = make();
    done = true;
    return made;
  };
};

// Whether a whole text fits a pattern, in which * stands for any text and ? for one character. Upper and lower case are one. Only the
// last * is ever gone back to, so the work is at most pattern times text.
function fitsPattern(pattern, text) {
  const want = pattern.toLowerCase();
  const have = text.toLowerCase();
  let w = 0;
  let h = 0;
  let star = -1;
  let from = 0;
  while (h < have.length) {
    if (want[w] === '*') {
      star = w;
      w += 1;
      from = h;
    } else if (w < want.length && (want[w] === '?' || want[w] === have[h])) {
      w += 1;
      h += 1;
    } else if (star !== -1) {
      w = star + 1;
      from += 1;
      h = from;
    } else {
      return false;
    }
  }
  while (want[w] === '*') w += 1;
  return w === want.length;
}

// How the command line of a program is read. `takes`: its flags with a value in the next word. `help`: the flags that only ask, where
// they are not --help, -h and --version. `drops`: words that may stand before the command (gcloud beta run deploy). `single`: long flags
// have one dash (terraform -auto-approve). `nopt`: a `false` behind a flag is its value (npm publish --dry-run false).
const NPM_TAKES = '--registry --loglevel --prefix -C --workspace -w --userconfig --globalconfig --cache --tag --otp --access --scope --location -L --omit --include --only --install-strategy --package --call -c --message -m --depth --before --script-shell --shell --node-options --cert --key --ca --cafile --proxy --https-proxy --noproxy --fetch-timeout --fetch-retries --auth-type --pack-destination --provenance-file --editor --viewer --user-agent --preid --umask';
const KUBE_TAKES = '-n --namespace --context --cluster --user --kubeconfig -s --server --token --as --as-group -f --filename -k --kustomize -l --selector -o --output --field-manager --grace-period --timeout --type -p --patch --replicas --image --request-timeout --cache-dir -c --container';
const MYSQL_TAKES = '-e --execute -h --host -P --port -u --user -D --database -S --socket --default-character-set --protocol --defaults-file --defaults-extra-file --ssl-ca --ssl-mode';
const ACTION_PROGRAMS = {
  npm: { takes: NPM_TAKES, nopt: true, help: '--help -h -H -? --usage --version --versions -v' },
  pnpm: { takes: '-C --dir -F --filter --filter-prod --loglevel --reporter --registry --tag --access --otp --publish-branch --workspace-concurrency --store-dir --virtual-store-dir --config-dir', nopt: true, help: '--help -h --version -v' },
  yarn: { takes: '--cwd --registry --tag --access --otp --new-version --modules-folder --cache-folder --network-timeout --mutex' },
  bun: { takes: '--cwd -F --filter --registry --tag --access --otp --auth-type -c --config -r --preload --require --import --install --port --conditions --shell --env-file --elide-lines --cache-dir --backend --gzip-level -e --eval --print' },
  deno: { takes: '--token --set-version -c --config --import-map --cert' },
  lerna: { takes: '--concurrency --loglevel --scope --ignore --registry --dist-tag --preid --message -m' },
  'semantic-release': { takes: '-b --branches -r --repository-url -t --tag-format -p --plugins -e --extends' },
  'release-it': { takes: '-c --config -i --increment --preReleaseId' },
  cargo: { takes: '--manifest-path --registry --index --token -p --package --target --target-dir --config --color -j --jobs -F --features -Z -C', drops: '+*' },
  twine: { takes: '-r --repository --repository-url -i --identity -u --username -p --password -c --comment --config-file --cert --client-cert' },
  uv: { takes: '--index -u --username -p --password -t --token --publish-url --check-url --directory --project --config-file --cache-dir --color --python' },
  poetry: { takes: '-C --directory -P --project -r --repository -u --username -p --password --cert --client-cert' },
  gem: { takes: '-k --key --host --otp --config-file' },
  dotnet: { takes: '-k --api-key -s --source' },
  'mvn|mvnw': { single: true, takes: '-f --file -s --settings -gs -P --activate-profiles -pl --projects -rf -T --threads -l --log-file', help: '--help -h --version -v' },
  'gradle|gradlew': { single: true, takes: '-p --project-dir -b -c -I --init-script -g -x --exclude-task --console' },
  gh: { takes: '-R --repo --hostname -b --body -F --body-file -t --title -a --assignee -B --base -H --head -l --label -m --milestone -T --template -n --notes --notes-file --target --discussion-category --comment --visibility --description --homepage -X --method --input -q --jq' },
  glab: { takes: '-R --repo -g --group -t --title -d --description -m --message -b --target-branch -s --source-branch -l --label -a --assignee' },
  wrangler: { takes: '-c --config --cwd -e --env --env-file --profile --name --tag --message --command --file --persist-to --project-name --branch --commit-message --commit-hash --outdir --assets --var --define --alias --compatibility-date --binding --namespace-id', help: '--help -h --version -v' },
  vercel: { takes: '--cwd -A --local-config -Q --global-config -S --scope -T --team -t --token --target -e --env -b --build-env -m --meta -n --name --regions --archive', help: '--help -h --version -v' },
  'netlify|ntl': { takes: '-d --dir -m --message -s --site --alias --auth --filter -f --functions --timeout --context' },
  'fly|flyctl': { takes: '-a --app -c --config -i --image -e --env -r --region -t --access-token -o --org --dockerfile --build-arg --build-secret --build-target --strategy --name' },
  railway: { takes: '-s --service -e --environment -p --project' },
  heroku: { takes: '-a --app -r --remote -c --command' },
  git: { takes: '-C -c --git-dir --work-tree --namespace -o --push-option --repo --receive-pack --exec' },
  'kubectl|oc': { takes: KUBE_TAKES },
  helm: { takes: '-n --namespace --kube-context --kubeconfig --kube-apiserver --kube-as-user --kube-as-group --kube-ca-file --kube-token --registry-config --repository-cache --repository-config -f --values --set --set-string --set-file --set-json --version --timeout --description --repo --username --password --history-max -o --output' },
  helmfile: { takes: '-f --file -e --environment -l --selector -n --namespace --kube-context' },
  'terraform|tofu|terragrunt': { single: true, takes: '-chdir -var -var-file -target -replace -state -state-out -backup -parallelism -lock-timeout --working-dir --terragrunt-working-dir', help: '-help --help -h -version --version' },
  pulumi: { takes: '-C --cwd -s --stack --color -m --message -c --config -p --parallel -t --target' },
  'cdk|cdktf': { takes: '-a --app -c --context -p --plugin --profile -r --role-arn -o --output --toolkit-stack-name --parameters --outputs-file' },
  sam: { takes: '-t --template --template-file --stack-name --profile --region --config-env --config-file --parameter-overrides --capabilities --s3-bucket' },
  'serverless|sls': { takes: '-s --stage -r --region -c --config --aws-profile -p --package -f --function' },
  gcloud: { takes: '--account --billing-project --configuration --flags-file --flatten --format --project --verbosity --impersonate-service-account --access-token-file --trace-token --region --zone --version -v -i --instance', drops: 'alpha beta preview' },
  gsutil: { takes: '-h -i -o -u', help: '--help' },
  aws: { takes: '--endpoint-url --output --query --profile --region --color --ca-bundle --cli-read-timeout --cli-connect-timeout --cli-binary-format --cli-error-format' },
  firebase: { takes: '-P --project --account --token -m --message --only --except -c --config' },
  az: { takes: '--subscription -g --resource-group -n --name -o --output --query' },
  eb: { takes: '-r --region --profile' },
  doctl: { takes: '-t --access-token -u --api-url -c --config --context -o --output' },
  'docker|docker-compose|podman|podman-compose|nerdctl': { takes: '--config -c --context -H --host -l --log-level -f --file -p --project-name --profile --env-file --project-directory -t --tag --platform --builder --build-arg --target --filter' },
  stripe: { takes: '--api-key --color --config --device-name --log-level -p --project-name -d --data -e --expand -i --idempotency -v --stripe-version --stripe-account -l --limit -a --starting-after -b --ending-before' },
  twilio: { takes: '-p --profile -o --output -l --cli-log-level' },
  'mail|mailx': { takes: '-s -c -b -a -A -r -S -u -f' },
  'mutt|neomutt': { takes: '-s -c -b -a -i -e -F -f -H -m -Q -A' },
  sendmail: { takes: '-b -f -F -C -o -O -r -X -B -N -R -V -h -p -d' },
  msmtp: { takes: '-a --account -C --file -f --from --host --port --user --auth -X --logfile', help: '--help --version -P --pretend -S --serverinfo --configure' },
  swaks: { help: '--help --version --support' },
  psql: { takes: '-c --command -d --dbname -f --file -F --field-separator -h --host -L --log-file -o --output -p --port -P --pset -R --record-separator -T --table-attr -U --username -v --set --variable', help: '--help -? --version -V' },
  'mysql|mariadb|mysqladmin|mariadb-admin': { takes: MYSQL_TAKES, help: '--help -? --version -V' },
  sqlite3: { single: true, takes: '-cmd -separator -init -newline -nullvalue -mmap -vfs -maxsize -heap', help: '-help --help -version --version' },
  duckdb: { single: true, takes: '-cmd -c -s -f -separator -init -newline -nullvalue', help: '-help --help -version --version' },
  sqlcmd: { takes: '-S -U -P -d -Q -q --query --initial-query -i -o -v -h -s -w -a -l -t -H -K -y -Y -c -m -V', help: '-? --help --version' },
  'clickhouse-client|clickhouse': { takes: '-q --query -h --host --port -u --user --password -d --database --format', help: '--help --version' },
  cockroach: { takes: '-e --execute --url --host --user -u -d --database --certs-dir -p --port -f --file --format --set' },
  bq: { takes: '--project_id --dataset_id --location --format --max_rows -n --destination_table --parameter' },
  snowsql: { takes: '-q --query -a -u -d -s -r -w -h -p -f -o -c', help: '--help --version' },
  'mongosh|mongo': { takes: '--eval --host --port -u --username -p --password --authenticationDatabase -f --file --db' },
  'redis-cli|valkey-cli': { takes: '-h -p -t -s -a -u -r -i -n -d -D -X --user --pass --sni --cacert --cacertdir --cert --key --tls-ciphers --tls-ciphersuites', help: '--help --version -v' },
  dropdb: { takes: '-h --host -p --port -U --username --maintenance-db', help: '--help -? --version -V' },
  supabase: { takes: '--workdir --project-ref --db-url --network-id -o --output' },
  prisma: { takes: '--schema --config --url --file' },
  curl: { takes: '-A -b -c -C -d -D -e -E -F -H -K -m -o -P -Q -r -t -T -u -U -w -x -X -y -Y -z --data --data-ascii --data-binary --data-raw --data-urlencode --json --form --form-string --upload-file --request --url --header --user --output --user-agent --referer --cookie --cookie-jar --cert --key --cacert --capath --proxy --proxy-user --max-time --connect-timeout --retry --retry-delay --retry-max-time --resolve --write-out --config --range --limit-rate --mail-from --mail-rcpt --mail-auth --oauth2-bearer --aws-sigv4 --interface --dump-header --url-query --variable' },
  wget: { takes: '-O -o -a -i -P -U -T -t -w -Q -e -B -D -A -R -X -I -l --post-data --post-file --method --body-data --body-file --header --output-document --user-agent --user --password --timeout --tries' },
  'http|https|xh|xhs': { takes: '-a --auth -A --auth-type -o --output -p --print -s --style --session --session-read-only --proxy --verify --cert --cert-key --timeout --max-redirects --raw' },
};
const ACTION_HELP = '--help -h --version';
// A table whose keys may name several programs: 'terraform|tofu'.
const byProgram = (table) => lazily(() => new Map(Object.entries(table).flatMap(([names, value]) => names.split('|').map((name) => [name, value]))));
const actionPrograms = byProgram(ACTION_PROGRAMS);
const programSpec = (program) => actionPrograms().get(program) || {};

// A variable or $( ) whose value is not known here stands in a word as a mark. A word that is nothing else may be no word at all: $FLAGS.
const isOpenWord = (word) => !word.quoted && word.refs.length > 0 && /^(?:\uE001\d+\uE002)+$/.test(word.text);
const shownWord = (word) => (word.refs.length === 0 ? word.text : word.text.replace(/\uE001(\d+)\uE002/g, (_m, n) => (word.refs[n]?.name ? `$${word.refs[n].name}` : '$(…)')));
const lineOf = (words) => words.map(shownWord).join(' ').replace(/\s+/g, ' ').trim();
const madeWord = (text) => ({ text, glob: text, raw: text, quoted: false, refs: [], dots: false });
const actionProgram = (word) => programName(word.text).replace(/\.(?:cmd|bat|ps1)$/i, '').toLowerCase();
const quotedForShell = (word) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, "'\\''")}'`);

/**
 * The plain words behind a program and its flags: [name, value or null, how]. `how` is 'part' for one letter of -abc and 'value' for a
 * word that the flag before it took as its value. Quotes make no difference, and behind -- everything is a plain word.
 */
function argumentsOf(words, spec = {}) {
  const takes = wordSet(spec.takes);
  const drops = spec.drops ? spec.drops.split(' ') : [];
  const plain = [];
  const flags = [];
  for (let i = 1; i < words.length; i += 1) {
    const { text } = words[i];
    const next = () => {
      const value = words[i + 1];
      if (!value) return null;
      i += 1;
      if (value.text[0] === '-' && value.text.length > 1) flags.push([value.text.split('=', 1)[0], null, 'value']);
      return value.text;
    };
    if (text === '--') {
      for (const word of words.slice(i + 1)) plain.push(word.text);
      break;
    }
    if (text[0] !== '-' || text.length === 1) {
      if (!isOpenWord(words[i]) && !(plain.length === 0 && drops.some((one) => fitsPattern(one, text)))) plain.push(text);
      continue;
    }
    const eq = text.indexOf('=');
    const name = eq === -1 ? text : text.slice(0, eq);
    const glued = eq === -1 ? null : text.slice(eq + 1);
    if (takes.has(text)) {
      flags.push([text, next()]);
    } else if (text[1] === '-' || spec.single) {
      const isSaid = glued === null && spec.nopt && words[i + 1] && /^(?:true|false)$/.test(words[i + 1].text);
      flags.push([name, isSaid ? next() : glued]);
    } else {
      // -rf, -XPOST, -damount=5, -Atc "…": letter by letter, until one takes the rest or the next word.
      const letters = [];
      let j = 1;
      let took = false;
      for (; !took && j < text.length && /[A-Za-z0-9]/.test(text[j]); j += 1) {
        took = takes.has(`-${text[j]}`);
        letters.push([`-${text[j]}`, took ? (j + 1 < text.length ? text.slice(j + 1).replace(/^=/, '') : next()) : null, took ? undefined : 'part']);
      }
      if (took || j === text.length) for (const one of letters) flags.push(one);
      flags.push([name, glued]);
    }
  }
  return { plain, flags };
}

// What starts another command, and where that stands. `by`: its own words that come first. `takes`: its flags with a value, besides those
// of the program above. `skip`: so many words stand before the command (timeout 60 …). `text`: a flag whose value is a line for a shell.
// `line`: the first word is such a line when it has spaces in it. `module`: a flag whose value names the program (python -m twine).
// `file`: any other first word is a file it reads. `own`: its own commands; any other first word is the name of a program (pnpm wrangler
// deploy). `package`: that word may carry a version (npx npm@11). `dashes`: the command stands behind --. `asks`: with this flag it starts
// nothing. `as`: what follows is a command of this program (yarn workspace a npm publish).
const ACTION_STARTERS = {
  sudo: { takes: '-u -g -h -p -C -D -R -T -U -r -t --user --group --host --prompt --chdir --chroot --role --type --other-user --close-from' },
  doas: { takes: '-u -C' },
  env: { takes: '-u -C -P --unset --chdir', text: '-S --split-string' },
  command: { asks: '-v -V' },
  exec: { takes: '-a' },
  'builtin|nohup|setsid|chronic|unbuffer|busybox|arch|firejail|cross-env': {},
  time: { takes: '-f -o --format --output' },
  'timeout|gtimeout': { takes: '-s -k --signal --kill-after', skip: 1 },
  nice: { takes: '-n --adjustment' },
  ionice: { takes: '-c -n --class --classdata' },
  stdbuf: { takes: '-i -o -e --input --output --error' },
  caffeinate: { takes: '-t -w' },
  watch: { takes: '-n -q --interval --equexit', line: true },
  parallel: { takes: '-j -n -N -a -I -S --jobs --arg-file --colsep --delay --retries --timeout --joblog --results --sshlogin --workdir --tmpdir', line: true },
  xargs: { takes: '-n -I -P -d -L -s -a -E -J -R -S --max-args --max-procs --max-lines --max-chars --delimiter --arg-file --replace' },
  script: { takes: '-t -T -I -O -B -E -m -o --log-in --log-out --log-io --log-timing --echo', skip: 1 },
  flock: { takes: '-w -E --timeout --conflict-exit-code', skip: 1, text: '-c --command' },
  'taskset|chrt|setarch|gosu|su-exec|faketime': { skip: 1 },
  setpriv: { takes: '--reuid --regid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig' },
  runuser: { takes: '-u -g -G --user --group --supp-group', text: '-c --command' },
  dotenv: { takes: '-e -f -p --file --path', dashes: true },
  op: { by: 'run', takes: '--env-file --account --session --environment', dashes: true },
  doppler: { by: 'run', takes: '-p -c -t --project --config --token --scope --fallback', text: '--command', dashes: true },
  mise: { by: 'exec|x', text: '-c --command', dashes: true },
  'poetry|pipenv': { by: 'run' },
  bundle: { by: 'exec', takes: '--gemfile' },
  pipx: { by: 'run', takes: '--spec --python --pip-args -i --index-url', package: true },
  uv: [
    { by: 'run', takes: '--extra --no-extra --group --no-group --only-group --env-file -w --with --with-editable --with-requirements --package --python-platform --index --default-index -i --index-url --extra-index-url -f --find-links -P --upgrade-package --exclude-newer -C --config-setting -p --python --cache-dir', module: '-m --module' },
    { by: 'tool run', takes: '--from -w --with --with-editable --with-requirements -p --python --index', package: true },
  ],
  uvx: { takes: '--from -w --with --with-editable --with-requirements -p --python --index --default-index', package: true },
  npx: { takes: `${NPM_TAKES} -p -n --node-arg`, text: '-c --call', package: true },
  npm: { by: 'exec|x', text: '-c --call', package: true },
  pnpx: { takes: '--package', package: true },
  pnpm: [
    { by: 'exec|dlx', takes: '--package', package: true },
    { own: 'add audit bin c cache cat-file cat-index config create dedupe deploy dlx doctor env exec fetch find-hash help i ignored-builds import init install install-test it licenses link list ln ls outdated pack patch patch-commit patch-remove prune publish rb rebuild remove rm root run run-script self-update server setup start stop store t test unlink up update why approve-builds' },
  ],
  yarn: [
    { by: 'dlx|exec|run', takes: '-p --package', package: true },
    { by: 'workspace', skip: 1, as: 'yarn' },
    { by: 'workspaces foreach', takes: '--from --include --exclude -j --jobs', as: 'yarn' },
    { own: 'add autoclean bin cache check config constraints create dedupe dlx exec explain generate-lock-entry global help import info init install licenses link list login logout node npm outdated owner pack patch patch-commit plugin policies publish rebuild remove run search self-update set stage tag team test unlink unplug up upgrade upgrade-interactive version versions why workspace workspaces' },
  ],
  bun: [
    { by: 'x|run', takes: '-p --package', package: true },
    { by: 'exec', line: true },
    { own: 'run test x repl exec install i add a remove rm update audit outdated link unlink publish patch patch-commit pm info why build init create c upgrade feedback completions' },
  ],
  bunx: { takes: '-p --package', package: true },
  corepack: { own: 'enable disable install use up pack prepare hydrate cache', package: true },
  python: { takes: '-W -X', module: '-m', file: true },
};
const actionStarters = byProgram(ACTION_STARTERS);
// A package whose program has another name.
const PACKAGE_PROGRAMS = { '@changesets/cli': 'changeset', 'aws-cdk': 'cdk', 'cdktf-cli': 'cdktf', 'firebase-tools': 'firebase', 'netlify-cli': 'netlify', '@railway/cli': 'railway', '@vscode/vsce': 'vsce', '@aws-amplify/cli': 'amplify' };
const CONTAINER_RE = /^(?:docker|docker-compose|podman|podman-compose|nerdctl|kubectl|oc)$/;
const PYTHON_RE = /^(?:python[0-9.]*|pypy[0-9.]*|py)$/;
const SCRIPT_RUNTIME_RE = /^(?:node(?:js)?|bun|deno|tsx|ts-node)$/;
const ACTION_DEPTH_MAX = 12; // sh -c in sh -c, as deep as the check reads
const ACTION_STARTS_MAX = 24; // sudo env nice …

// What one way of starting gives: the words of a command, a text for a shell, or null when the words are not written that way.
function startedOneWay(words, way, program) {
  const takes = wordSet(`${programSpec(program).takes || ''} ${way.takes || ''}`);
  const texts = wordSet(way.text);
  const modules = wordSet(way.module);
  let i = 1;
  let found; // what a flag names
  const pastFlags = () => {
    for (; found === undefined && words[i] && words[i].text[0] === '-' && words[i].text.length > 1; i += 1) {
      const { text } = words[i];
      if (text === '--') {
        i += 1;
        return;
      }
      const eq = text.indexOf('=');
      const name = eq === -1 ? text : text.slice(0, eq);
      const front = text[1] !== '-' && eq === -1 && text.length > 2 ? text.slice(0, 2) : ''; // the -m of -mtwine
      if (wordSet(way.asks).has(name)) found = null;
      else if (texts.has(name)) found = { text: eq === -1 ? words[i + 1]?.text || '' : text.slice(eq + 1) };
      else if (modules.has(name)) found = { words: words.slice(i + 1) };
      else if (modules.has(front)) found = { words: [madeWord(text.slice(2)), ...words.slice(i + 1)] };
      else if (eq === -1 && !takes.has(front) && (takes.has(text) || (front && text.length < 12 && takes.has(`-${text[text.length - 1]}`)))) i += 1; // -u bob, -Eu bob
    }
  };
  for (const own of way.by ? way.by.split(' ') : []) {
    pastFlags();
    if (found !== undefined) return found;
    if (!words[i] || !own.split('|').includes(words[i].text)) return null;
    i += 1;
  }
  const dashes = way.dashes ? words.findIndex((word, n) => n >= i && word.text === '--') : -1;
  if (dashes === -1) pastFlags();
  else i = dashes + 1;
  if (way.skip && found === undefined) {
    i += way.skip;
    pastFlags();
  }
  if (found !== undefined) return found;
  if (!words[i] || way.file || (way.own && wordSet(way.own).has(words[i].text))) return null;
  if (way.line && /\s/.test(words[i].text)) return { text: words[i].text };
  const rest = words.slice(i);
  if (way.package) {
    const { text } = rest[0];
    const cut = text.slice(1).search(/[@=~<>]/); // npm@11, @changesets/cli@2, twine==6.1
    const name = cut === -1 ? text : text.slice(0, cut + 1);
    rest[0] = { ...rest[0], text: PACKAGE_PROGRAMS[name] || name };
  }
  return { words: way.as ? [madeWord(way.as), ...rest] : rest };
}

// The commands a one-line program hands to a shell or starts itself: execSync('npm publish'), subprocess.run(['npm', 'publish']).
function commandsInCode(code) {
  const quotedAt = (at) => {
    const quote = code[at];
    if (quote !== '"' && quote !== "'" && quote !== '`') return null;
    let end = at + 1;
    while (end < code.length && code[end] !== quote) end += code[end] === '\\' ? 2 : 1;
    return { text: code.slice(at + 1, end).replace(/\\([\s\S])/g, '$1'), end: end + 1 };
  };
  const found = [];
  for (const call of code.matchAll(/\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|system|popen|Popen|run|call|check_call|check_output|getoutput)\s{0,9}\(\s{0,9}/g)) {
    let at = call.index + call[0].length;
    const first = quotedAt(at);
    if (first) at = first.end;
    const list = /^\s*,?\s*\[/.exec(code.slice(at, at + 40));
    if (!list) {
      if (first) found.push(first.text);
      continue;
    }
    const words = first ? [first.text] : [];
    for (at += list[0].length; words.length < 64;) {
      const gap = /^[\s,]*/.exec(code.slice(at, at + 40))[0].length;
      const one = quotedAt(at + gap);
      if (!one) break;
      words.push(one.text);
      at = one.end;
    }
    found.push(words.map(quotedForShell).join(' '));
  }
  return found;
}

// The tests of the shell reader look at a flag as a whole. No flag is longer than this.
const shortFlags = (words) => (words.some((word) => word.text.length > 1000 && word.text[0] === '-') ? words.map((word) => (word.text[0] === '-' ? { ...word, text: word.text.slice(0, 1000) } : word)) : words);

// PowerShell ends a line that goes on with a backtick. In any other shell that starts a command.
const POWERSHELL_RE = /powershell|pwsh/i;
const joinedLines = (text) => text.replace(/`\r?\n/g, ' ');

// What a command starts itself, each as the words of a command or as a text for a shell.
function startedBy({ program, key, words, handed, code }) {
  if (CONTAINER_RE.test(program)) {
    const { own } = commandOf(words); // docker exec -it db …, kubectl exec pod -- …
    return own.length < words.length ? [{ words: own }] : [];
  }
  if (program === 'eval') return [{ text: words.slice(1).map((word) => word.text).join(' ') }];
  if (program === 'find') {
    const found = [];
    for (let i = 1; i < words.length; i += 1) {
      if (!/^-(?:exec|execdir|ok|okdir)$/.test(words[i].text)) continue;
      const from = i + 1;
      while (i < words.length && words[i].text !== ';' && !(words[i].text === '+' && words[i - 1].text === '{}')) i += 1;
      if (i > from) found.push({ words: words.slice(from, i) });
    }
    return found;
  }
  if (SHELL_RE.test(program)) {
    const own = shortFlags(words);
    const said = shellText(own);
    if (said) return [{ text: POWERSHELL_RE.test(program) ? joinedLines(said.text) : said.text }];
    if (!/^(?:su|script)$/.test(program)) {
      const text = runsInput({ head: program, own }) ? handed() : null;
      return text ? [{ text, isInput: true }] : [];
    }
  }
  const started = code().flatMap(commandsInCode).map((text) => ({ text }));
  if (started.length > 0) return started;
  if (SCRIPT_RUNTIME_RE.test(program)) {
    const at = words.findIndex((word, i) => i > 0 && word.text[0] !== '-');
    if (at !== -1 && /(?:^|[\\/])node_modules[\\/]\.bin[\\/][^\\/]+$/.test(words[at].text.slice(-200))) return [{ words: words.slice(at) }];
  }
  for (const way of [].concat(actionStarters().get(key) || [])) {
    const one = startedOneWay(words, way, program);
    if (one) return [one];
  }
  return [];
}

// then, VAR=value and the like off the front.
const withoutFront = (words) => {
  let at = 0;
  while (at < words.length && (RESERVED_RE.test(words[at].text) || ASSIGNS_RE.test(words[at].text))) {
    const { text } = words[at];
    at += text === 'function' ? 2 : 1;
    if (text === 'time' && words[at] && words[at].text === '-p') at += 1;
  }
  return words.slice(at);
};

// $( ) leaves the empty lines at the end away.
const withoutLastLines = (text) => {
  let end = text === null ? 0 : text.length;
  while (end > 0 && text[end - 1] === '\n') end -= 1;
  return text === null ? null : text.slice(0, end);
};
// What a command prints, where that stands in the line: echo, printf, and cat of what it is handed. null for any other.
function printedBy(words, handed) {
  const program = words[0] ? actionProgram(words[0]) : '';
  const texts = words.slice(1).map((word) => word.text);
  if (program === 'printf') {
    // The format is used again for the words that are left, so thousands of them can be taken in parts.
    const at = texts[0] === '--' ? 1 : 0;
    const takes = ((texts[at] || '').match(/%%|%[-+ 0#]*(?:\d+|\*)?(?:\.(?:\d+|\*)?)?[a-zA-Z]/g) || []).filter((one) => one !== '%%').length;
    if (texts.length < 1000 || takes === 0) return printfText(texts);
    let said = '';
    for (let i = at + 1; i < texts.length; i += takes * 200) said += printfText([texts[at], ...texts.slice(i, i + takes * 200)]);
    return said;
  }
  if (program === 'cat') return texts.every((word) => word[0] === '-') ? handed() : null;
  if (program !== 'echo') return null;
  let flags = 0;
  while (/^-[neE]+$/.test(texts[flags] || '')) flags += 1;
  const said = texts.slice(flags).join(' ');
  return texts.slice(0, flags).some((flag) => flag.includes('e')) ? readEscapes(said) : said;
}

/**
 * Every simple command of a command line and every command one of them starts, in order: its program, its words, its plain words and flags,
 * and the text that is handed to it by echo, printf or a here-document. Throws { tooMuch } when commands are nested too deeply to read.
 */
function readActionCommands(text, out = [], depth = 0, vars = new Map(), budget = { left: 200000 }, given = () => null) {
  if (depth > ACTION_DEPTH_MAX) throw { tooMuch: 'commands inside commands' };
  const inside = new Map(); // what the only command of a $( ) prints
  // $x is filled in when this line sets it to a plain text, and $( ) when a single echo, printf or here-document stands in it. What is not
  // known stays a mark.
  const filled = (word) => {
    if (word.refs.length === 0 || (vars.size === 0 && inside.size === 0)) return [word];
    let split = false;
    const made = word.text.replace(/\uE001(\d+)\uE002/g, (mark, n) => {
      const ref = word.refs[n] || {};
      const value = ref.sub ? inside.get(ref.sub)?.() ?? undefined : ref.name && !ref.op && !ref.sigil ? vars.get(ref.name) : undefined;
      if (value === undefined || value.length > budget.left) return mark;
      budget.left -= value.length;
      split = split || (!ref.quoted && /\s/.test(value));
      return value;
    });
    if (made === word.text) return [word];
    if (!split || ASSIGNS_RE.test(word.text)) return [{ ...word, text: made }];
    return made.split(/\s+/).filter(Boolean).map((part) => ({ ...word, text: part }));
  };
  const follow = (written, to, handed, level) => {
    const words = withoutFront(written);
    if (words.length === 0) return;
    if (level > ACTION_STARTS_MAX) throw { tooMuch: 'commands that start one another' };
    const program = actionProgram(words[0]);
    const it = {
      program,
      key: PYTHON_RE.test(program) ? 'python' : program, // how the tables name it
      words,
      written,
      to,
      handed,
      line: lazily(() => lineOf(words)),
      args: lazily(() => argumentsOf(words, programSpec(program))),
      code: lazily(() => (SCRIPT_RUNTIME_RE.test(program) || it.key === 'python' ? inlineOf({ head: program, own: shortFlags(words) }).texts : [])),
      request: lazily(() => requestOf(it)),
    };
    out.push(it);
    const passes = /^(?:xargs|parallel)$/.test(program) ? () => null : handed; // these two read it themselves
    for (const one of startedBy(it)) {
      if (one.text === undefined) follow(one.words, [], passes, level + 1);
      else readActionCommands(one.text, out, depth + 1, new Map(vars), budget, one.isInput ? undefined : passes);
    }
  };
  const read = [];
  readShell(text, read, { ids: 0, kinds: new Map() });
  const before = new Map(); // what the last command of each pipeline prints
  for (const c of read) {
    const words = c.words.flatMap(filled);
    const isSet = words.length > 0 && words.every((word) => ASSIGNS_RE.test(word.text));
    for (const word of isSet ? words : /^(?:export|declare|typeset|readonly|local)$/.test(words[0]?.text) ? words.slice(1) : []) {
      if (!ASSIGNS_RE.test(word.text)) continue; // export X
      const set = /^([A-Za-z_]\w*)=([\s\S]*)$/.exec(word.text);
      if (set && set[2].length <= 2000 && !set[2].includes('\uE001')) vars.set(set[1], set[2]);
      else vars.delete(/^\w*/.exec(word.text)[0]);
    }
    const fed = c.piped ? before.get(c.pipe) : undefined;
    const typed = c.stdin.length > 0 ? c.stdin.flatMap(filled).map((word) => word.text).join('\n') : null;
    const handed = lazily(() => typed ?? (c.piped ? (fed ? fed() : null) : given()));
    const prints = lazily(() => printedBy(withoutFront(words), handed));
    before.set(c.pipe, prints);
    if (c.sub) inside.set(c.sub, inside.has(c.sub) ? () => null : lazily(() => withoutLastLines(prints())));
    follow(words, c.to, handed, 0);
  }
  return out;
}

// ---- Which commands count ----------------------------------------------------------------------------------------------------
// One table for each action. A row holds the words that count, in their order, as the program documents them. a|b is one or the other, a *
// in a word stands for any text, ** for any words in between, and !a|b says that the next word is none of these. A flag that has to stand
// there is written as it is (--push, --visibility=public), one that must not as !--web, and ~--dry-run is a flag the vendor documents for a
// try: with it, and not taken back behind it, the call goes through.
const ACTION_COMMANDS = {
  send_email: {
    'mail|mailx': ['* !-f|-u|-H|-e', '-s'],
    'mutt|neomutt': ['*@*', '-s'],
    sendmail: ['* !-b=p|-b=v|-b=t|-b=i|-b=d', '-t !-b=p|-b=v|-b=t|-b=i|-b=d'],
    msmtp: ['*', '-t', '--read-recipients'],
    swaks: [''],
    resend: ['email|emails send'],
    aws: ['ses|sesv2 send-*'],
    wrangler: ['email sending send|send-raw'],
  },
  send_message: {
    twilio: ['api:core:messages:create|messages:create'],
    slack: ['chat send'],
  },
  post_public: {
    gh: ['pr|issue create !--web|-w ~--dry-run', 'pr|issue comment', 'pr review', 'pr|issue close -c|--comment', 'release create ~--draft|-d', 'release edit --draft=false', 'discussion create|comment', 'gist create', 'repo create --public', 'repo edit --visibility=public'],
    glab: ['mr|issue create|note|comment', 'release create', 'snippet create', 'repo create --public'],
  },
  deploy: {
    wrangler: ['deploy|delete ~--dry-run', 'publish ~--dry-run', 'pages deploy|publish', 'versions|triggers deploy ~--dry-run', 'rollback'],
    vercel: ['deploy|promote|rollback|redeploy', '!activity|agent|alias|api|bisect|blob|build|buy|cache|certs|contract|crons|curl|dev|develop|dns|domains|edge-config|env|flags|git|guidance|help|httpstat|i|init|inspect|install|integration|integration-resource|link|list|login|logout|logs|ls|mcp|metrics|microfrontends|open|project|projects|pull|redirects|remove|rm|rolling-release|rr|routes|sandbox|secrets|skills|switch|target|targets|team|teams|telemetry|tokens|upgrade|usage|webhooks|whoami'],
    'netlify|ntl': ['deploy'],
    'fly|flyctl': ['deploy', 'launch ~--no-deploy'],
    railway: ['up|deploy|redeploy'],
    heroku: ['container:release', 'rollback|releases:rollback', 'pipelines:promote'],
    git: ['push heroku|dokku|*git.heroku.com* ~--dry-run|-n'],
    'kubectl|oc': ['apply|create|delete|replace|patch|scale|set !view-last-applied|edit-last-applied|set-last-applied ~--dry-run', 'rollout restart|undo'],
    helm: ['upgrade|install|uninstall|delete|rollback ~--dry-run'],
    helmfile: ['apply|sync|destroy|delete'],
    'terraform|tofu|terragrunt': ['apply|destroy', 'run-all|run apply|destroy'],
    pulumi: ['up|update|destroy'],
    'cdk|cdktf': ['deploy|destroy'],
    sam: ['deploy|sync|delete'],
    'serverless|sls': ['deploy !list', 'remove'],
    gcloud: ['run|app|functions deploy', 'run services replace|update|update-traffic', 'builds submit'],
    aws: ['cloudformation deploy|create-stack|update-stack|delete-stack|execute-change-set', 'lambda update-function-code ~--dry-run', 'ecs update-service', 'deploy create-deployment'],
    firebase: ['deploy ~--dry-run'],
    amplify: ['publish|push'],
    az: ['webapp up|deploy', 'containerapp up', 'deployment group create'],
    eb: ['deploy'],
    doctl: ['apps create-deployment'],
    cap: ['** deploy'],
    docker: ['stack deploy', 'service update|rollback'],
  },
  publish_package: {
    npm: ['publish|publis|publi|publ|pub|pu ~--dry-run', 'stage approve'],
    'pnpm|bun|deno|jsr': ['publish ~--dry-run'],
    yarn: ['publish', 'npm publish'],
    'lerna|changeset|flit|hatch|vsce|ovsx': ['publish'],
    'semantic-release': ['~--dry-run|-d'],
    np: ['~--preview'],
    'release-it': ['~--dry-run|-d'],
    twine: ['upload'],
    'uv|poetry': ['publish ~--dry-run'],
    cargo: ['publish ~--dry-run|-n'],
    gem: ['push'],
    rake: ['release'],
    dotnet: ['nuget push'],
    nuget: ['push'],
    'mvn|mvnw': ['** deploy|deploy:*|release:perform'],
    'gradle|gradlew': ['** publish|*:publish|publishplugins|publishtomavencentral|publishandreleasetomavencentral|publishallpublicationsto* ~--dry-run|-m'],
    'docker|podman|nerdctl': ['push', 'image|manifest|compose push', 'buildx build|bake --push', 'build --push'],
    'docker-compose|podman-compose': ['push'],
    helm: ['push'],
    gh: ['release create ~--draft|-d', 'release upload'],
  },
  spend_money: {
    stripe: ['charges create|capture', 'payment_intents create|confirm|capture', 'transfers|payouts|refunds|topups|payment_links create', 'subscriptions create|update|resume', 'invoices create|pay|finalize_invoice|send_invoice', 'checkout sessions create'],
    vercel: ['domains buy'],
    gcloud: ['domains registrations register', 'compute instances create'],
    aws: ['route53domains register-domain', 'ec2 run-instances ~--dry-run'],
  },
  delete_data: {
    aws: ['s3 rb --force', 's3 rm ~--dryrun', 's3 sync --delete ~--dryrun', 's3api delete-bucket|delete-object|delete-objects', 'rds delete-db-instance|delete-db-cluster', 'dynamodb delete-table'],
    gcloud: ['sql instances|databases delete', 'storage rm', 'storage buckets delete'],
    gsutil: ['rm'],
    supabase: ['db reset'],
    prisma: ['migrate reset', 'db push --force-reset'],
    'rails|rake': ['db:drop|db:drop:all|db:reset|db:migrate:reset|db:truncate_all|db:purge'],
    python: ['*manage.py flush'],
    'manage.py|django-admin': ['flush'],
    'docker|podman|nerdctl': ['volume rm|prune', 'compose down -v|--volumes', 'system prune --volumes'],
    'docker-compose|podman-compose': ['down -v|--volumes'],
    wrangler: ['d1 delete', 'r2 bucket|object delete', 'kv namespace|key|bulk delete'],
    gh: ['repo delete'],
    heroku: ['pg:reset'],
    dropdb: ['*'],
    'mysqladmin|mariadb-admin': ['drop'],
    'redis-cli|valkey-cli': ['flushall|flushdb'],
  },
};
const readActionRow = (text) => {
  const row = { words: [], next: null, needs: [], without: [], tries: [] };
  for (const part of text.split(' ').filter(Boolean)) {
    const names = part.replace(/^[!~]/, '').split('|');
    if (part[0] === '~') row.tries.push(...names);
    else if (part[0] === '!' && names[0][0] === '-') row.without.push(...names);
    else if (part[0] === '!') row.next = names;
    else if (part[0] === '-') row.needs.push(names);
    else row.words.push(names);
  }
  return row;
};
const actionRows = Object.fromEntries(Object.entries(ACTION_COMMANDS).map(([action, table]) => {
  const made = byProgram(table);
  return [action, lazily(() => new Map(Array.from(made(), ([program, rows]) => [program, rows.map(readActionRow)])))];
}));

const isOneOf = (word, names) => word !== undefined && names.some((name) => (name.includes('*') ? fitsPattern(name, word) : name === word.toLowerCase()));
const hasFlag = (flags, names) => names.some((name) => {
  const [flag, value] = name.split('=');
  return flags.some(([said, given]) => said === flag && (value === undefined ? !/^(?:false|0|no)$/i.test(given ?? '') : String(given).toLowerCase() === value));
});
// The last word on it counts: --dry-run --no-dry-run is a real run, and so are --dry-run=false and --dry-run=none.
const isTry = (flags, tries) => {
  let on = false;
  for (const [flag, given, how] of flags) {
    if (how === 'value') continue;
    if (tries.includes(flag)) on = given === null || /^(?:|true|1|yes|client|server)$/i.test(given);
    else if (flag.startsWith('--no-') && tries.includes(`--${flag.slice(5)}`)) on = false;
  }
  return on;
};
function rowFits(row, { plain, flags }) {
  let at = 0;
  let anywhere = false;
  for (const names of row.words) {
    if (names[0] === '**') {
      anywhere = true;
      continue;
    }
    if (anywhere) at = Math.max(at, plain.findIndex((word, i) => i >= at && isOneOf(word, names)));
    if (!isOneOf(plain[at], names)) return false;
    at += 1;
    anywhere = false;
  }
  return !(row.next && isOneOf(plain[at], row.next))
    && row.needs.every((names) => hasFlag(flags, names))
    && !hasFlag(flags, row.without)
    && !isTry(flags, row.tries);
}
// --help, and `aws … help`: the program only says how it is used.
const asksForHelp = ({ program, args }) => {
  const { plain, flags } = args();
  const help = wordSet(programSpec(program).help || ACTION_HELP);
  return flags.some(([flag, given, how]) => help.has(flag) && given === null && how === undefined) || (program === 'aws' && plain[plain.length - 1] === 'help');
};

// ---- Addresses ---------------------------------------------------------------------------------------------------------------
// They count for a call that sends something, made by curl, wget, http, xh, gh api, stripe post, or a one-line program of node or python.
// Written as host and path without the query. ? at the front: there a GET sends too, when it has a query. Words behind the address: one of
// them has to stand in what is sent.
const GITHUB_POSTS = ['issues', 'issues/*/comments', 'pulls', 'pulls/*/comments', 'pulls/*/comments/*/replies', 'pulls/*/reviews', 'releases', 'discussions', 'commits/*/comments'].map((path) => `api.github.com/repos/*/${path}`);
const ACTION_ADDRESSES = {
  send_email: ['api.resend.com/emails', 'api.resend.com/emails/batch', 'api.sendgrid.com/v3/mail/send', 'api.postmarkapp.com/email', 'api.postmarkapp.com/email/*', 'api.mailgun.net/v3/*/messages*', 'api.eu.mailgun.net/v3/*/messages*', '*.googleapis.com/gmail/v1/users/*/messages/send', '*.googleapis.com/gmail/v1/users/*/drafts/send', 'graph.microsoft.com/*/sendmail', 'email.*.amazonaws.com action=send', 'email.*.amazonaws.com/v2/email/outbound-*'],
  send_message: ['hooks.slack.com/services/*', 'hooks.slack.com/workflows/*', 'hooks.slack.com/triggers/*', '?slack.com/api/chat.postmessage', '?slack.com/api/chat.postephemeral', '?slack.com/api/chat.schedulemessage', 'slack.com/api/files.upload', 'slack.com/api/files.completeuploadexternal', 'discord.com/api/webhooks/*', 'discordapp.com/api/webhooks/*', 'discord.com/api/*channels/*/messages', '?api.telegram.org/bot*/send*', '*.webhook.office.com/webhookb2/*', 'outlook.office.com/webhook/*', 'chat.googleapis.com/v1/spaces/*/messages', 'api.twilio.com/2010-04-01/accounts/*/messages*'],
  post_public: ['api.x.com/2/tweets', 'api.twitter.com/2/tweets', 'api.linkedin.com/rest/posts', 'api.linkedin.com/v2/posts', 'api.linkedin.com/v2/ugcposts', 'api.linkedin.com/v2/shares', '*/xrpc/com.atproto.repo.createrecord', '*/api/v1/statuses', ...GITHUB_POSTS, 'api.github.com/gists', 'api.github.com/user/repos', 'api.github.com/orgs/*/repos', 'api.github.com/graphql addcomment|createissue|createpullrequest|addpullrequestreview|submitpullrequestreview|creatediscussion|adddiscussioncomment|createrepository'],
  publish_package: ['registry.npmjs.org/*', 'upload.pypi.org/legacy', 'api.github.com/repos/*/releases', 'uploads.github.com/repos/*/releases/*/assets'],
  spend_money: ['charges', 'payment_intents', 'transfers', 'payouts', 'refunds', 'topups', 'payment_links', 'subscriptions', 'invoices', 'checkout/sessions'].map((path) => `api.stripe.com/v1/${path}*`),
};
// Host and path of an address, and whether it has a query.
function placeOfAddress(text) {
  const scheme = text.slice(0, 12).indexOf('://');
  const whole = scheme === -1 ? text : text.slice(scheme + 3);
  const cut = whole.search(/[?#]/);
  const said = cut === -1 ? whole : whole.slice(0, cut);
  const slash = said.indexOf('/');
  const host = slash === -1 ? said : said.slice(0, slash);
  let end = said.length;
  while (slash !== -1 && end > slash && said[end - 1] === '/') end -= 1;
  return { place: `${host.slice(host.lastIndexOf('@') + 1).split(':', 1)[0]}${slash === -1 ? '' : said.slice(slash, end)}`.toLowerCase(), query: cut !== -1 && whole[cut] === '?' };
}
const sendsBy = (method) => !/^(?:GET|HEAD|OPTIONS)$/i.test(method);
// What a command asks of the web: the addresses, whether it sends something there, and what.
function requestOf({ program, words, args, code, handed }) {
  const valuesOf = (flags, names) => flags.filter(([flag]) => names.includes(flag)).map(([, given]) => given || '');
  if (code().length > 0) {
    const text = code().join('\n');
    return {
      places: Array.from(text.matchAll(/https?:\/\/[^\s'"`)\\<>]+/gi), (m) => m[0]),
      sends: /\bmethod\s{0,9}[:=]\s{0,9}['"`](?:POST|PUT|PATCH|DELETE)\b|\.(?:post|put|patch|delete)\s{0,9}\(|\b(?:data|json|files|body)\s{0,9}[:=]/i.test(text),
      body: text,
    };
  }
  if (program === 'curl') {
    const { plain, flags } = args();
    const body = flags.filter(([flag, given]) => given !== null && /^(?:-d|--data(?:-[a-z]+)?|--json|-F|--form(?:-string)?|-T|--upload-file)$/.test(flag));
    const method = valuesOf(flags, ['-X', '--request']).pop();
    const asks = flags.some(([flag]) => /^(?:-G|--get|-I|--head)$/.test(flag));
    return { places: [...plain, ...valuesOf(flags, ['--url'])], sends: method === undefined ? body.length > 0 && !asks : sendsBy(method), body: body.map(([, given]) => given).join('\n'), mail: flags.some(([flag]) => flag === '--mail-rcpt') };
  }
  if (program === 'wget') {
    const { plain, flags } = args();
    const body = valuesOf(flags, ['--post-data', '--post-file', '--body-data', '--body-file']);
    const method = valuesOf(flags, ['--method']).pop();
    return { places: plain, sends: method === undefined ? body.length > 0 : sendsBy(method), body: body.join('\n') };
  }
  if (/^(?:https?|xhs?)$/.test(program)) {
    const { plain, flags } = args();
    const method = plain[1] !== undefined && /^[a-z]+$/i.test(plain[0]) ? plain[0] : undefined;
    const items = plain.slice(method === undefined ? 1 : 2);
    const body = [...items.filter((item) => /^[^:=@]+(?::=|=(?!=)|@)/.test(item)), ...valuesOf(flags, ['--raw'])];
    return { places: [plain[method === undefined ? 0 : 1] || ''], sends: method === undefined ? body.length > 0 || Boolean(handed()) : sendsBy(method), body: body.join('\n') };
  }
  if (program === 'gh' && args().plain[0] === 'api') {
    const { plain, flags } = argumentsOf(words, { takes: '-X --method -f --raw-field -F --field --input -H --header --hostname -q --jq -t --template -p --preview --cache' });
    const body = valuesOf(flags, ['-f', '--raw-field', '-F', '--field', '--input']);
    const method = valuesOf(flags, ['-X', '--method']).pop();
    return { places: [`api.github.com/${(plain[1] || '').replace(/^\//, '')}`], sends: method === undefined ? body.length > 0 : sendsBy(method), body: body.join('\n') };
  }
  if (program === 'stripe' && args().plain[0] === 'post') return { places: [`api.stripe.com/${(args().plain[1] || '').replace(/^\//, '')}`], sends: true, body: '' };
  return null;
}
function sendsTo(action, it) {
  const request = ACTION_ADDRESSES[action] && it.request();
  if (!request) return false;
  if (action === 'send_email' && (request.mail || (request.sends && request.places.some((place) => /^smtps?:\/\//i.test(place))))) return true;
  const places = request.places.filter((text) => text.includes('/')).map(placeOfAddress).filter(({ query }) => request.sends || query);
  return ACTION_ADDRESSES[action].some((one) => {
    const [address, needs] = one.split(' ');
    return places.some(({ place }) => (request.sends || one[0] === '?')
      && fitsPattern(address.replace(/^\?/, ''), place)
      && (!needs || needs.split('|').some((word) => request.body.toLowerCase().includes(word))));
  });
}

// ---- SQL ---------------------------------------------------------------------------------------------------------------------
// The database programs and where their SQL stands: in the value of a flag, in the plain words (`words`: behind so many of them), or in
// what they are handed. `by`: their own words before it.
const ACTION_SQL_CLIENTS = {
  psql: { flags: '-c --command' },
  'mysql|mariadb': { flags: '-e --execute', mysql: true },
  sqlite3: { flags: '-cmd', words: 1 },
  duckdb: { flags: '-c -s -cmd', words: 1 },
  sqlcmd: { flags: '-Q -q --query --initial-query' },
  'clickhouse-client|clickhouse': { flags: '-q --query' },
  cockroach: { by: 'sql', flags: '-e --execute' },
  bq: { by: 'query', words: 0 },
  snowsql: { flags: '-q --query' },
  wrangler: { by: 'd1 execute', flags: '--command' },
  supabase: { by: 'db query', words: 0 },
  heroku: { by: 'pg:psql', flags: '-c --command' },
  prisma: { by: 'db execute' },
};
const actionSqlClients = byProgram(ACTION_SQL_CLIENTS);
// Whether one statement takes data away. Its quoted text is gone, and there is one space between two words.
const destroysBySql = (said) => {
  if (/^DELETE ["[\w]/i.test(said)) {
    const at = said.search(/ WHERE\b/i);
    const keeps = at === -1 ? 'true' : said.slice(at + 6, at + 206).replace(/[() ]/g, '').toLowerCase();
    return /^(?:true|1|([\w']+)=\1)$/.test(keeps); // WHERE 1=1 holds nothing back
  }
  if (/^ALTER TABLE /i.test(said)) return /\bDROP (?!NOT NULL|DEFAULT)/i.test(said);
  return /^(?:DROP|TRUNCATE(?: TABLE)?) ["[\w]/i.test(said);
};
/**
 * The first statement of a SQL text that takes data away, or ''. Counted are DROP, TRUNCATE, DELETE without a WHERE that holds anything back,
 * and ALTER TABLE … DROP. A statement has to begin with it: comments are left out and quoted text is not read.
 */
function destroyingSql(sql, mysql = false) {
  let said = []; // the statement so far, its quoted text as '' and a name in quotes as x
  let from = -1; // where it begins
  const add = (text, at) => {
    if (from === -1 && text !== ' ') from = at;
    if (from !== -1) said.push(text);
  };
  const behind = (mark, at) => { // where what this opens ends; without an end, where the text ends
    const end = sql.indexOf(mark, at);
    return end === -1 ? sql.length : end + mark.length;
  };
  for (let i = 0; i <= sql.length; i += 1) {
    const ch = sql[i];
    const go = ch === '\n' ? /^\n\s{0,9}GO\s{0,9}(?=\n|$)/i.exec(sql.slice(i, i + 24)) : null; // the end of a batch in SQL Server's tools
    const dollar = ch === '$' ? /^\$(?:[A-Za-z_]\w{0,40})?\$/.exec(sql.slice(i, i + 50)) : null;
    if (ch === undefined || ch === ';' || go) {
      if (from !== -1 && destroysBySql(said.join('').replace(/\s+/g, ' ').trim())) return sql.slice(from, i).replace(/\s+/g, ' ').trim();
      said = [];
      from = -1;
      if (go) i += go[0].length - 1;
    } else if (/\s/.test(ch)) {
      add(' ', i);
    } else if (sql.startsWith('--', i) || (mysql && ch === '#') || (from === -1 && (ch === '\\' || ch === '.'))) { // a comment; \c app and .headers on are lines of their own
      const end = sql.indexOf('\n', i);
      i = (end === -1 ? sql.length : end) - 1;
      add(' ', i);
    } else if (sql.startsWith('/*', i)) {
      i = behind('*/', i + 2) - 1;
      add(' ', i);
    } else if (dollar) {
      add("''", i);
      i = behind(dollar[0], i + dollar[0].length) - 1;
    } else if (ch === "'" || ch === '"' || ch === '`') {
      add(ch === "'" ? "''" : 'x', i);
      let end = i + 1;
      while (end < sql.length && (sql[end] !== ch || sql[end + 1] === ch)) end += sql[end] === ch || (mysql && sql[end] === '\\') ? 2 : 1;
      i = Math.min(end, sql.length - 1);
    } else {
      add(ch, i);
    }
  }
  return '';
}
// What a command does to data by SQL, in MongoDB's or in Redis's own language: how it is named in the answer, or ''.
function destroysData(it) {
  const { program, args, line, handed } = it;
  const handedOn = (said) => `${said.replace(/\s+/g, ' ').slice(0, 80)} | ${program}`;
  const client = actionSqlClients().get(program);
  if (client) {
    const { plain, flags } = args();
    const by = client.by ? client.by.split(' ') : [];
    if (asksForHelp(it) || by.some((word, i) => plain[i] !== word)) return '';
    const given = flags.filter(([flag, , how]) => how !== 'value' && wordSet(client.flags).has(flag)).map(([, value]) => value || '');
    if (client.words !== undefined) given.push(...plain.slice(by.length + client.words, by.length + client.words + 50));
    if (given.some((sql) => destroyingSql(sql, client.mysql))) return line();
    const said = destroyingSql(handed() || '', client.mysql);
    return said && handedOn(said);
  }
  if (/^mongo(?:sh)?$/.test(program)) {
    const gone = (code) => /\.(?:dropDatabase|drop)\s{0,9}\(|\.(?:deleteMany|remove)\s{0,9}\(\s{0,9}(?:\{\s{0,9}\}\s{0,9})?[,)]/.test(code);
    if (args().flags.some(([flag, value]) => flag === '--eval' && gone(value || ''))) return line();
    return gone(handed() || '') ? handedOn(handed()) : '';
  }
  if (/^(?:redis|valkey)-cli$/.test(program)) {
    const said = (handed() || '').split('\n').find((one) => /^flush(?:all|db)\b/i.test(one.trim()));
    return said ? handedOn(said.trim()) : '';
  }
  // DROP TABLE users as a command of its own: typed into a database client that is open.
  return /^(?:drop|alter|delete|truncate)$/.test(program)
    && /^(?:drop (?:table|database|schema|view|materialized|index|user|role|keyspace|collection)|alter table|delete from|truncate table) /i.test(line())
    && destroyingSql(line()) ? line() : '';
}

// A mail that a one-line program sends, or a script that is named after it.
function sendsMailItself({ program, words, args, code }) {
  if (code().some((text) => /\bsmtplib\b/.test(text) && /\.send(?:mail|_message)\s{0,9}\(/.test(text))) return true;
  const isRun = INTERPRETER_RE.test(program) || SHELL_RE.test(program);
  if (!isRun && !program.includes('draft')) return false;
  const plain = args().plain.filter((word) => word !== 'run');
  const name = lastPart(isRun ? plain[0] || '' : words[0].text).toLowerCase();
  return /^send[-_]drafts?(?:\.|$)/.test(name)
    || (/^gmail[-_.]?drafts?(?:\.|$)/.test(name) && (plain.includes('send') || args().flags.some(([flag]) => flag === '--send')));
}

// Whether a command writes into .git or .claude: by a redirect, or with a path there in a program that does more than look.
const SETTINGS_FOLDER_RE = /(?:^|[\\/=])\.(?:git|claude)(?:[\\/]|$)/i;
const ONLY_READS_RE = /^(?:cat|bat|head|tail|less|more|[ef]?grep|rg|ag|wc|diff|cmp|cd|pushd|echo|printf|jq|yq|sort|uniq|cut|awk|source|\.)$/;
const writesIntoSettings = ({ program, words, to }) => to.some((word) => SETTINGS_FOLDER_RE.test(word.text.slice(0, 4000)))
  || ((program === 'mkdir' || !(ONLY_READS_RE.test(program) || NAMES_ONLY_RE.test(program))) && words.some((word, i) => i > 0 && SETTINGS_FOLDER_RE.test(word.text.slice(0, 4000))));

// How the answer names this command when it does what the action is about, or ''.
function commandActs(action, it) {
  const rows = actionRows[action]().get(it.key);
  if (rows && !asksForHelp(it) && rows.some((row) => rowFits(row, it.args()))) return it.line();
  if (sendsTo(action, it) || (action === 'send_email' && sendsMailItself(it))) return it.line();
  return action === 'delete_data' ? destroysData(it) : '';
}

// ---- Which tools count -------------------------------------------------------------------------------------------------------
// A tool is known by the words of its name: sendEmail, send-email and SEND_EMAIL are one. The first verb decides: a tool that gets, lists
// or searches does nothing, and neither does one whose name ends in status, logs or reader, or a draft that is not being sent. Then a rule
// needs its verb and, where it names them, one of its nouns and a place it works at.

const ACTION_READS = 'get list read retrieve search find fetch view describe check status show inspect lookup count query preview plan diff validate verify explain analyze analyse browse download watch';
const ACTION_READS_LAST = 'get list read retrieve search find fetch view describe check show query lookup plan diff'; // issue_read, charge_list
const ACTION_VERBS = 'create add update edit set delete remove save mark move copy archive trash label cancel close open merge assign enable disable start stop run execute generate import upload push publish submit approve reject apply install uninstall upgrade rollback rollout restart scale drop truncate wipe reset destroy purge flush clear empty erase buy purchase register renew pay confirm capture finalize send deliver forward write patch modify respond sync connect invite subscribe unsubscribe redeploy trigger promote launch wire process spend topup up replace rename restore resume pause link unlink attach detach convert translate format lint parse login logout like unlike pin unpin star unstar follow unfollow react bookmark vote mute join leave kick ban fork clone rebase track toggle resolve complete prepare make';
// Words that are a verb at the front of a name and a noun behind another verb: post_message, get_post.
const ACTION_DUALS = 'post reply comment tweet message release deploy charge transfer refund invoice draft share schedule dm text review request issue order report broadcast';
const ACTION_SMALL = 'mcp server tool tools api a an the to of for in on at by with from my this that new user users me existing saved approved';
// Where a tool works, by the words of its server and its name. The words behind the | have other meanings too, so they count only as the
// server or at the front of the name.
const ACTION_PLACES = {
  mail: 'gmail outlook mail mails email emails resend sendgrid postmark mailgun mailchimp brevo ses smtp imap',
  chat: 'slack discord telegram whatsapp mattermost twilio sms mms|teams signal matrix chat',
  social: 'twitter tweet tweets linkedin reddit bluesky bsky mastodon instagram tiktok youtube facebook hackernews producthunt|x threads',
  code: 'github gitlab gitea codeberg forgejo bitbucket',
  cluster: 'kubectl kubernetes k8s openshift helm',
  infrastructure: 'terraform tofu opentofu pulumi cdk cloudformation',
  hosting: 'vercel netlify cloudflare wrangler flyctl railway heroku firebase amplify serverless|fly render sam',
  store: 's3 r2 gcs firestore dynamodb mongodb redis storage',
  money: 'stripe paypal braintree adyen coinbase mercury billing payment payments razorpay paddle lemonsqueezy|wise square',
};
const ACTION_DATA = 'database databases db table tables collection collections bucket buckets branch branches project projects repository repositories repo repos record records row rows many schema schemas data dataset datasets keyspace namespace namespaces volume volumes';
// `at`: the places, where `alone` is a name that says no place and has no other word in it. `words`: any of them in the name is enough.
const ACTION_TOOLS = {
  send_email: [
    { at: 'mail', verbs: 'send deliver reply forward' },
    { verbs: 'send deliver', nouns: 'draft drafts', away: 'chat' },
  ],
  send_message: [
    { at: 'chat', verbs: 'send post reply broadcast dm text forward' },
    { at: 'chat', verbs: 'schedule add create', nouns: 'message messages reply' },
    { verbs: 'send post broadcast', nouns: 'message messages sms dm dms chat', away: 'mail' },
  ],
  post_public: [
    { at: 'social', verbs: 'post tweet publish submit reply comment share create send', not: 'dm dms message messages' },
    { at: 'social', verbs: 'upload', nouns: 'video videos' },
    { at: 'code', verbs: 'create write submit open post publish', nouns: 'issue issues pull pr merge mr review reviews comment comments note notes gist gists release releases repository repositories repo discussion discussions snippet reply', not: 'branch label labels milestone webhook hook project link sub' },
    { at: 'code', verbs: 'add', nouns: 'comment comments reply review note' },
    { at: 'code', verbs: 'reply comment' },
    { at: 'alone', verbs: 'create write submit open post publish add reply comment', nouns: 'issue pull pr discussion release gist repository' },
    { verbs: 'post', nouns: 'public publicly' },
  ],
  deploy: [
    { words: 'deploy redeploy', not: 'key keys token tokens' },
    { verbs: 'create trigger start run promote rollback launch publish restart approve', nouns: 'deployment deployments' },
    { at: 'cluster', verbs: 'apply create delete patch replace scale rollout install uninstall upgrade rollback restart set' },
    { at: 'infrastructure', verbs: 'apply destroy up' },
    { at: 'infrastructure', verbs: 'create update delete', nouns: 'stack stacks' },
    { at: 'hosting', verbs: 'promote rollback rollout release upgrade apply up' },
  ],
  publish_package: [
    { verbs: 'publish upload push release', nouns: 'npm pypi crates crate cargo gem gems rubygems nuget maven jsr twine package packages registry' },
    { verbs: 'push publish', nouns: 'docker image images container' },
    { verbs: 'publish', nouns: 'release' },
    { at: 'code', verbs: 'create', nouns: 'release' },
  ],
  spend_money: [
    { verbs: 'buy purchase' },
    { verbs: 'register renew transfer', nouns: 'domain domains' },
    { verbs: 'charge', nouns: 'customer customers card cards client user account payment invoice amount' },
    { verbs: 'pay wire transfer send spend', nouns: 'money payment payments payout funds invoice payroll' },
    { verbs: 'wire', nouns: 'transfer' },
    { verbs: 'refund', nouns: 'order payment charge customer transaction invoice purchase' },
    { verbs: 'create issue process capture confirm finalize', nouns: 'refund payment payout charge', not: 'method methods form page terms' },
    { at: 'money', verbs: 'create finalize confirm capture pay send update issue process', nouns: 'refund invoice payment payout transfer charge subscription', not: 'method methods' },
    { at: 'money', verbs: 'charge confirm transfer subscribe upgrade topup pay wire refund' },
  ],
  delete_data: [
    { verbs: 'delete drop truncate wipe reset destroy purge erase clear empty', nouns: ACTION_DATA },
    { verbs: 'remove', nouns: 'database databases table tables collection collections bucket buckets volume volumes' },
    { at: 'store', verbs: 'delete remove', nouns: 'object objects document documents item items key keys blob blobs' },
    { verbs: 'flush', nouns: 'all db database databases' },
    { words: 'flushall flushdb' },
  ],
};

const placeWords = (place) => ACTION_PLACES[place].split('|');
const isPlaceWord = lazily(() => new Set(Object.keys(ACTION_PLACES).flatMap(placeWords).join(' ').split(' ')));
const toolNameWords = (name) => name.slice(0, 400)
  .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
  .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
  .toLowerCase()
  .split(/[^a-z0-9]+/)
  .flatMap((word) => (word === 'sendmail' ? ['send', 'mail'] : word ? [word] : []));
const ordinaryFront = (words) => words.findIndex((word) => !isPlaceWord().has(word) && !wordSet(ACTION_SMALL).has(word));
const toolVerb = (words) => {
  const front = ordinaryFront(words);
  const verb = words.findIndex((word) => wordSet(ACTION_READS).has(word) || wordSet(ACTION_VERBS).has(word));
  if (front !== -1 && wordSet(ACTION_DUALS).has(words[front])) {
    // post_delete and charge_list: the verb stands behind what it is about. post_update and post_status post one.
    const isBehind = verb > front && (verb === front + 1 || verb === words.length - 1) && !(words[front] === 'post' && /^(?:update|status)$/.test(words[verb]));
    if (verb === -1 || (verb > front && !isBehind)) return words[front];
  }
  return verb === -1 ? words.find((word) => wordSet(ACTION_DUALS).has(word)) || '' : words[verb];
};
// A draft that is made, changed or read. send_draft, drafts_send and send_email_draft send one; send_message_draft makes one.
const isDraftOnly = (words) => {
  const ordinary = words.filter((word) => !isPlaceWord().has(word) && !wordSet(ACTION_SMALL).has(word));
  const at = ordinary.findIndex((word) => /^drafts?$/.test(word));
  return at !== -1 && ![ordinary[at - 1], ordinary[at + 1]].some((word) => /^(?:send|deliver|publish|submit)$/.test(word));
};

/** The words of a tool's name and of its server, and the parts of the name that do something: get_and_delete_rows has one. */
function readToolName(name, serverHint = '') {
  const end = name.startsWith('mcp__') ? name.indexOf('__', 5) : -1;
  const mcp = end !== -1 && end + 2 < name.length ? [name, name.slice(5, end), name.slice(end + 2)] : null;
  const words = toolNameWords(mcp ? mcp[2] : name);
  const server = [...toolNameWords(mcp ? mcp[1] : ''), ...toolNameWords(serverHint)];
  const tool = { words, server, all: [...server, ...words], parts: [] };
  const isAt = (place) => {
    const [sure, unsure] = placeWords(place);
    return tool.all.some((word) => wordSet(sure).has(word)) || (unsure !== undefined && [...server, words[0]].some((word) => wordSet(unsure).has(word)));
  };
  tool.isAt = (place) => (place === 'alone' ? server.length === 0 && words.every((word) => [ACTION_SMALL, ACTION_READS, ACTION_VERBS, ACTION_DUALS, 'and or then pull pr gist repository discussion'].some((list) => wordSet(list).has(word))) : isAt(place));
  let part = [];
  for (const word of [...words, 'and']) {
    if (!/^(?:and|or|then)$/.test(word)) {
      part.push(word);
      continue;
    }
    const verb = toolVerb(part);
    const last = part[part.length - 1];
    const reads = wordSet(ACTION_READS).has(verb)
      || /^(?:logs?|reader)$/.test(last)
      || (last === 'status' && !(tool.isAt('social') && /^(?:post|create|publish|update|submit|send)$/.test(verb))) // a status is a post there
      || (part.length > 1 && wordSet(ACTION_READS_LAST).has(last) && !/^(?:to|a|the|on|in|from|for)$/.test(part[part.length - 2]));
    if (part.length > 0 && !reads && !isDraftOnly(part)) tool.parts.push({ words: part, verb });
    part = [];
  }
  return tool;
}

// Whether a tool does what an action is about, by its name.
function toolActs(action, tool, args) {
  if (action === 'post_public' && (args.private === true || /^(?:private|internal)$/i.test(args.visibility)) && tool.words.some((word) => /^repo/.test(word))) return false;
  const holds = (list, words) => words.some((word) => wordSet(list).has(word));
  return tool.parts.some((part) => ACTION_TOOLS[action].some((rule) => (!rule.at || rule.at.split(' ').some(tool.isAt))
    && !(rule.away && tool.isAt(rule.away))
    && (!rule.verbs || wordSet(rule.verbs).has(part.verb))
    && (!rule.words || holds(rule.words, part.words))
    && (!rule.nouns || holds(rule.nouns, tool.all))
    && !(rule.not && holds(rule.not, tool.words))));
}

// Tools that run SQL take it as sql or statement, and the ones named below also as query. A search or a page of documentation that has
// such a text in its question runs nothing.
const ACTION_SQL_TOOLS = 'sql postgres postgresql pg mysql mariadb sqlite duckdb supabase neon bigquery clickhouse snowflake redshift mssql sqlserver cockroach cockroachdb planetscale turso libsql d1 athena trino databricks timescale database db execute';
const ACTION_SQL_TALK = 'search docs doc documentation grep web browse help format lint validate parse explain generate translate convert';
/** The first statement in a tool's arguments that takes data away, or ''. */
function destroyingSqlIn(tool, args) {
  if (tool.all.some((word) => wordSet(ACTION_SQL_TALK).has(word))) return '';
  const keys = wordSet(`sql sqlquery sqlqueries sqlstatement sqlstatements statement statements${tool.all.some((word) => wordSet(ACTION_SQL_TOOLS).has(word)) ? ' query queries' : ''}`);
  const found = [];
  const look = (holder, depth) => {
    for (const [key, value] of Object.entries(holder)) {
      const isSql = keys.has(key.toLowerCase().replace(/[_-]/g, ''));
      for (const one of Array.isArray(value) ? value.slice(0, 200) : [value]) {
        if (typeof one === 'string' && isSql) found.push(one);
        else if (one && typeof one === 'object' && !Array.isArray(one) && depth < 2) look(one, depth + 1);
      }
    }
  };
  look(args, 0);
  const isMysql = tool.all.some((word) => /^(?:mysql|mariadb)$/.test(word));
  for (const sql of found) {
    const said = destroyingSql(sql, isMysql);
    if (said) return said;
  }
  return '';
}

// ---- Rules of a project's own ------------------------------------------------------------------------------------------------
const oneLine = (text) => text.replace(/\s+/g, ' ').trim();
// A pattern of `commands` fits a whole command, in which quotes are off and words have one space between them. Without a * at its end it
// fits with more words behind it too.
const commandPattern = (pattern) => {
  const said = oneLine(pattern);
  const forms = Array.from(new Set([said, oneLine(said.replace(/["']/g, ''))])); // psql -c "DROP*"
  return {
    fits: (line) => forms.some((form) => fitsPattern(form, line) || (!form.endsWith('*') && fitsPattern(`${form} *`, line))),
    isWhole: /[|;&<>]/.test(said), // curl * | sh
  };
};
// How a command is written: as it stands, without VAR=, and with its program by its bare name.
const commandLines = (it) => Array.from(new Set([lineOf(it.written), it.line(), oneLine(`${it.program} ${lineOf(it.words.slice(1))}`)]));
/** The first command a list of patterns fits, or ''. A pattern with | ; & < or > in it is also compared with the whole line as it is written. */
function commandOfPatterns(patterns, commands, texts) {
  const made = patterns.map(commandPattern);
  for (const it of commands) {
    const lines = commandLines(it);
    if (made.some((pattern) => lines.some(pattern.fits))) return it.line();
  }
  const whole = made.some((pattern) => pattern.isWhole) ? texts.flatMap((text) => [oneLine(text), oneLine(text.replace(/["']/g, ''))]) : [];
  return whole.find((line) => made.some((pattern) => pattern.isWhole && pattern.fits(line))) || '';
}
// A pattern of `tools` fits the whole name. A proxy sees the names of its one server alone, and so does an app, so there mcp__server__ at
// the front of a pattern is left out. What is left of mcp__stripe__* would be any tool: that counts where the server is known to be stripe.
function toolFits(pattern, name, host, serverHint) {
  if (fitsPattern(pattern, name)) return true;
  const front = /^mcp__(.+?)__(?=[\s\S])/.exec(pattern);
  const isBare = name.startsWith('mcp__') ? !name.slice(5).includes('__') : ['', 'mcp-wrap', 'windsurf'].includes(host) && !ACTION_SHELL_TOOL_RE.test(name) && !(host === 'windsurf' && /^(?:Read|Write|Edit)$/.test(name));
  if (!front || !isBare) return false;
  const rest = pattern.slice(front[0].length);
  if (/^[*?]+$/.test(rest) && !toolNameWords(front[1]).some((word) => toolNameWords(serverHint).includes(word))) return false;
  return fitsPattern(rest, name.replace(/^mcp__/, ''));
}

// ---- What an answer says -----------------------------------------------------------------------------------------------------
// The fields of a mail, in any spelling: toRecipients, to_recipients and ToRecipients are one.
const MAIL_FIELDS = {
  to: 'to torecipient torecipients toaddress toaddresses toemail toemails recipient recipients recipientemail recipientemails email emailaddress',
  cc: 'cc ccrecipient ccrecipients ccaddress ccaddresses ccemail ccemails',
  bcc: 'bcc bccrecipient bccrecipients bccaddress bccaddresses bccemail bccemails',
  subject: 'subject subjectline emailsubject',
  attachments: 'attachments attachment attachmentpath attachmentpaths file files filename filenames filepath filepaths',
  body: 'body bodytext bodyhtml bodyplain text textbody plaintext html htmlbody htmlcontent content message messagebody emailbody markdown',
};
// Where a tool keeps its fields one level down: {"message": {"toRecipients": …}}.
const FIELD_HOLDERS = 'input params parameters message draft email mail payload data request arguments args options';
const plainKey = (key) => key.toLowerCase().replace(/[_-]/g, '');
const isHolder = (key, value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value) && wordSet(FIELD_HOLDERS).has(plainKey(key));
const isFilled = (value) => {
  if (typeof value === 'string') return value.trim() !== '';
  if (Array.isArray(value)) return value.some((one) => (typeof one === 'string' ? one.trim() !== '' : one !== null && one !== undefined));
  return value && typeof value === 'object' ? Object.keys(value).length > 0 : typeof value === 'boolean' || Number.isFinite(value);
};
// Every field of a call that holds something, with those one level down.
const filledFields = (args) => Object.entries(args).flatMap(([key, value]) => (isHolder(key, value) ? Object.entries(value) : [[key, value]])).filter(([, value]) => isFilled(value));
const fieldText = (value) => {
  const said = (one) => (one && typeof one === 'object' ? JSON.stringify(one) : String(one));
  return Array.isArray(value) ? value.map(said).join(', ') : said(value);
};
// An attachment is known by its name, not by what it holds.
const attachmentText = (value) => fieldText([].concat(value).map((one) => (one && typeof one === 'object' ? one.filename ?? one.fileName ?? one.name ?? one.path ?? one : one)));
// A draft that was written before: its contents do not stand in the call, and fields beside its id may say something else than it does.
const namesDraft = (args, toolName) => {
  const isId = (value) => (typeof value === 'string' ? value.trim() !== '' : typeof value === 'number' || (Array.isArray(value) && value.some(isId)));
  const inDraft = /draft/i.test(toolName);
  const look = (holder, name) => Object.entries(holder).some(([key, value]) => {
    const said = plainKey(key);
    if (/^drafts?(?:ids?|uid|key)?$/.test(said) && isId(value)) return true;
    return (inDraft || name === 'draft') && /^(?:id|messageid)$/.test(said) && isId(value);
  });
  return look(args, '') || Object.entries(args).some(([key, value]) => isHolder(key, value) && look(value, plainKey(key)));
};

// The command lines a call holds, each to be read by itself: one text, the words of one command, or a list of commands.
const commandArgs = (value) => typeof value === 'string' || (Array.isArray(value) && value.every((one) => typeof one === 'string'));
function commandTexts(raw, isList = false, more) {
  if (typeof raw === 'string') {
    if (!raw.trim()) return [];
    const behind = commandArgs(more) ? (typeof more === 'string' ? more : more.map(quotedForShell).join(' ')) : '';
    return [behind ? `${raw} ${behind}` : raw];
  }
  if (!Array.isArray(raw)) return [];
  if (isList || raw.length === 1 || raw.some((one) => typeof one !== 'string')) return raw.flatMap((one) => typeof one === 'string'
    ? commandTexts(one) : commandTexts(one?.command ?? one?.cmd ?? one?.program ?? one?.argv, false, one?.args ?? one?.arguments));
  return raw.length > 0 ? [raw.map(quotedForShell).join(' ')] : [];
}

// The fields that hold a command, in any spelling: command_line, commandLine and CommandLine are one. What is typed into a program that is
// open stands in others, and counts for a tool whose name says that it does that.
const COMMAND_FIELDS = 'command commandline cmd cmdstring shellcommand bashcommand clicommand script argv program executable';
const TYPED_FIELDS = 'input chars text keys';
const TYPES_RE = /(?:^|_)(?:shell|bash|terminal|console|repl|pty|stdin)(?:_|$)|(?:with|to)_process(?:_|$)|^(?:manage_task|send_command_input)$/;
const EDITS_RE = /(?:^|_)(?:(?:apply)?patch(?:es)?|(?:multi)?edit(?:s|or)?|(?:str)?replace)(?:_|$)/; // what an edit holds is text
/** The command lines in the arguments of a tool, also one level down: a text, the words of one command, a program with its args, a list of commands. */
function commandsIn(toolName, args) {
  const name = toolNameWords(toolName.slice(0, 400).replace(/^mcp__.+?__(?=[\s\S])/, '')).join('_'); // without its server
  if (EDITS_RE.test(name)) return [];
  const types = TYPES_RE.test(name);
  const fields = Object.entries(args).flatMap(([key, value]) => (isHolder(key, value) ? Object.entries(value) : [[key, value]])).map(([key, value]) => [plainKey(key), value]);
  const [, more] = fields.find(([key, value]) => /^arg(?:ument)?s$/.test(key) && commandArgs(value)) || [];
  return fields.flatMap(([key, value]) => {
    if (key === 'commands') return commandTexts(value, true);
    if (wordSet(COMMAND_FIELDS).has(key)) return commandTexts(value, false, more);
    return types && wordSet(TYPED_FIELDS).has(key) ? commandTexts(value) : [];
  });
}

/**
 * Evaluate GUARDS.md actions:<name> ("ask" | "deny") rules against a tool call or shell command.
 */
export function evaluateActionGate(policy, input = {}) {
  const actions = policy && policy.actions && typeof policy.actions === 'object' ? policy.actions : null;
  if (!actions || Object.keys(actions).length === 0) {
    return { matched: false, decision: 'allow', action: null, reasonCode: null, reason: null };
  }

  const rawTool = String(input.toolName || '').trim();
  const rawArgs = input.toolArgs;
  let effectiveToolName = rawTool;
  let effectiveArgs = {};

  if (rawTool === 'call_mcp_tool') {
    const outer = typeof rawArgs === 'string' ? (safeParseJsonObject(rawArgs) || {}) : (rawArgs || {});
    effectiveToolName = `mcp__${outer.ServerName || outer.serverName || 'server'}__${outer.ToolName || outer.toolName || 'tool'}`;
    const inner = outer.Arguments !== undefined ? outer.Arguments : outer.arguments;
    effectiveArgs = typeof inner === 'string' ? (safeParseJsonObject(inner) || {}) : (inner && typeof inner === 'object' ? inner : {});
  } else if (rawTool === 'use_mcp_tool') {
    const outer = typeof rawArgs === 'string' ? (safeParseJsonObject(rawArgs) || {}) : (rawArgs || {});
    if (outer.tool_name || outer.toolName) {
      effectiveToolName = `mcp__${outer.server_name || outer.serverName || 'server'}__${outer.tool_name || outer.toolName}`;
      const inner = outer.arguments;
      effectiveArgs = typeof inner === 'string' ? (safeParseJsonObject(inner) || {}) : (inner && typeof inner === 'object' ? inner : {});
    } else {
      effectiveArgs = outer;
    }
  } else if (typeof rawArgs === 'string') {
    effectiveArgs = safeParseJsonObject(rawArgs) ?? (ACTION_SHELL_TOOL_RE.test(rawTool) ? { command: rawArgs } : { input: rawArgs });
  } else if (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)) {
    effectiveArgs = rawArgs;
  }

  // What is run: given by the caller, or what the arguments of the tool hold.
  let texts = commandTexts(input.command);
  if (texts.length === 0) texts = commandTexts(input.commands, true);
  if (texts.length === 0) texts = commandsIn(effectiveToolName, effectiveArgs);
  if (POWERSHELL_RE.test(effectiveToolName)) texts = texts.map(joinedLines);

  const commands = [];
  try {
    for (const text of texts) readActionCommands(text, commands);
  } catch (err) {
    if (!err || !err.tooMuch) throw err;
    return {
      matched: true,
      decision: 'deny',
      action: Object.keys(actions)[0],
      reasonCode: 'GUARDS_ACTION_UNREADABLE',
      reason: 'GUARDS.md actions: this line holds too many commands inside one another to be read. Write it as separate commands.',
    };
  }
  const host = typeof input.host === 'string' ? input.host.trim().toLowerCase() : '';
  // A shell does what its command says. Claude Code's own SendMessage goes to another agent, not to a person.
  const hasNoName = !effectiveToolName || ACTION_SHELL_TOOL_RE.test(effectiveToolName) || (host === 'claude' && effectiveToolName === 'SendMessage');
  const serverHint = typeof input.serverHint === 'string' ? input.serverHint : '';
  const tool = hasNoName ? null : readToolName(effectiveToolName, serverHint);
  const nonInteractiveEnv = typeof process !== 'undefined'
    && process.env
    && (process.env.GUARDS_NON_INTERACTIVE === '1' || process.env.GUARDS_NON_INTERACTIVE === 'true');
  const hostSupportsAsk = !nonInteractiveEnv
    && input.interactive !== false
    && (!host || INTERACTIVE_ASK_HOSTS.has(host) || input.interactive === true);

  let bestRank = 0;
  let bestDecision = 'allow';
  let bestAction = null;
  let bestReasonCode = null;
  let bestReason = null;

  // A text as it may stand in an answer: on one line, keys taken out, at most 120 characters.
  const scrub = policyToScanOptions(policy, { onlySecrets: true });
  const safePreview = (text) => {
    const said = redactOnePass(oneLine(String(text ?? '').slice(0, 4000).replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]+/g, ' ')), scrub);
    return said.length > 120 ? `${said.slice(0, 119)}…` : said;
  };

  for (const [actionName, rawRule] of Object.entries(actions)) {
    if (FORBIDDEN_KEYS.has(actionName)) continue;
    const rule = toActionRuleObject(rawRule);
    let hit = false;
    let surface = 'tool';
    let named = '';

    if (BUILTIN_ACTION_SET.has(actionName)) {
      if (tool && toolActs(actionName, tool, effectiveArgs)) {
        hit = true;
      } else {
        const sql = tool && actionName === 'delete_data' ? destroyingSqlIn(tool, effectiveArgs) : '';
        for (const it of sql ? [] : commands) {
          named = commandActs(actionName, it);
          if (named) break;
        }
        if (named) surface = 'command';
        if (sql) named = `${effectiveToolName}: ${sql}`;
        hit = named !== '';
      }
    }
    if (!hit && effectiveToolName && rule.tools.some((pattern) => toolFits(pattern, effectiveToolName, host, serverHint))) hit = true;
    if (!hit && rule.commands.length > 0) {
      named = commandOfPatterns(rule.commands, commands, texts);
      hit = named !== '';
      if (hit) surface = 'command';
    }
    if (!hit) continue;

    const call = `\`${safePreview(named || effectiveToolName || 'this call')}\``;
    let effDecision = rule.decision;
    let reasonCode = effDecision === 'deny' ? 'GUARDS_ACTION_DENIED' : 'GUARDS_ACTION_ASK';
    let reason = `GUARDS.md actions.${actionName} refused ${call}. Leave it to a person.`;

    if (effDecision === 'ask') {
      // What a person has to see before a yes: the fields of a mail, the fields the rule names, and that there are others.
      const fields = surface === 'tool' ? filledFields(effectiveArgs) : [];
      const shown = [];
      const seen = new Set();
      const show = (name, field, text) => {
        shown.push(`${name}=${text}`);
        seen.add(field);
      };
      const isMail = actionName === 'send_email' && surface === 'tool';
      if (isMail) {
        const fieldOf = (name) => fields.find(([key]) => wordSet(MAIL_FIELDS[name]).has(plainKey(key)));
        for (const name of ['to', 'cc', 'bcc', 'subject', 'attachments']) {
          const field = fieldOf(name);
          if (field) show(name, field, name === 'subject' ? `"${safePreview(fieldText(field[1]))}"` : safePreview(name === 'attachments' ? attachmentText(field[1]) : fieldText(field[1])));
        }
        const isOld = namesDraft(effectiveArgs, effectiveToolName);
        if (isOld || !['to', 'subject', 'body'].some(fieldOf)) {
          effDecision = 'deny';
          reasonCode = 'GUARDS_ACTION_REVIEW_REQUIRED';
          reason = isOld
            ? `GUARDS.md actions.send_email refused ${call}: a person can only say yes to a mail they see. Pass recipient, subject, and body inline, without draftId, or let a person send the draft.`
            : `GUARDS.md actions.send_email refused ${call}: a person can only say yes to a mail they see. Pass recipient, subject, and body inline.`;
        }
      }
      const missing = [];
      for (const name of surface === 'tool' ? rule.review : []) {
        const field = fields.find(([key]) => key === name) || fields.find(([key]) => plainKey(key) === plainKey(name));
        if (!field) missing.push(name);
        else if (!seen.has(field)) show(name, field, safePreview(fieldText(field[1])));
      }
      if (effDecision === 'ask' && missing.length > 0) {
        effDecision = 'deny';
        reasonCode = 'GUARDS_ACTION_REVIEW_REQUIRED';
        reason = `GUARDS.md actions.${actionName} refused ${call}: a person reviews ${rule.review.map(safePreview).join(', ')} before a yes, and the call has no ${missing.map(safePreview).join(', ')}. Pass it in the call.`;
      }
      if (effDecision === 'ask') {
        const others = Array.from(new Set(fields.filter((field) => !seen.has(field)).map(([key]) => safePreview(key))));
        const more = others.length > 0 ? `${shown.length > 0 ? 'other fields' : 'fields'}: ${others.slice(0, 12).join(', ')}${others.length > 12 ? ', …' : ''}` : '';
        const details = [shown.join(', '), more].filter(Boolean).join('; ');
        reason = `GUARDS.md actions.${actionName} asks you first: ${call}${details ? ` with ${details}` : ''}.`;
      }
    }

    // In the mode that asks nothing, Claude Code may run such a command unasked when it also writes into .git or .claude.
    if (effDecision === 'ask' && host === 'claude' && input.permissionMode === 'bypassPermissions' && commands.some(writesIntoSettings)) {
      effDecision = 'deny';
      reasonCode = 'GUARDS_ACTION_SPLIT_REQUIRED';
      reason = `GUARDS.md actions.${actionName} refused ${call}: the same line also writes into .git or .claude, and Claude Code may then run it without asking. Split it into two commands, so that a person can be asked.`;
    }

    if (effDecision === 'ask' && !hostSupportsAsk) {
      effDecision = 'deny';
      reasonCode = 'GUARDS_ACTION_NON_INTERACTIVE_DENIED';
      reason = `GUARDS.md actions.${actionName} refused ${call}: it needs interactive human approval, and nobody can be asked here. Leave it to a person${/^(?:send_email|send_message|post_public)$/.test(actionName) ? ', or write a draft' : ''}.`;
    }

    const rank = effDecision === 'deny' ? 2 : 1;
    if (rank > bestRank) {
      bestRank = rank;
      bestDecision = effDecision;
      bestAction = actionName;
      bestReasonCode = reasonCode;
      bestReason = reason;
    }
  }

  if (bestRank === 0) {
    return { matched: false, decision: 'allow', action: null, reasonCode: null, reason: null };
  }
  return {
    matched: true,
    decision: bestDecision,
    action: bestAction,
    reasonCode: bestReasonCode,
    reason: bestReason,
  };
}

// ---------------------------------------------------------------------------
// Session rules: for some hours, on top of GUARDS.md
// ---------------------------------------------------------------------------

// What may stand in .guards/sessions/<name>.json. deny_paths is the spelling of GUARDS.md for denyPaths and is read as well.
const SESSION_FILE_KEYS = ['version', 'sessionId', 'createdAt', 'expiresAt', 'denyPaths', 'denylist', 'actions'];

/** The name that a session id has as a file. The file "active" counts for every session in the project. */
export function sessionName(id) {
  return String(id || '').trim().replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '_').slice(0, 120) || 'active';
}

/** The ids of the session that started this program, as agents hand them on in the environment. */
export function sessionIdsOf(env) {
  return [env.GUARDS_SESSION_ID, env.CLAUDE_CODE_SESSION_ID, env.AGY_CONVERSATION_ID].filter((id) => typeof id === 'string' && id.trim() !== '');
}

/** What the text of a session file says: { state: 'live', rules, expiresAt }, { state: 'over', expiresAt }, or { state: 'bad', why } when it cannot be used. */
export function readSessionText(text, now = Date.now()) {
  const bad = (why) => ({ state: 'bad', why });
  let said;
  try {
    said = JSON.parse(String(text).replace(/^\uFEFF/, ''));
  } catch {
    return bad('it is not valid JSON');
  }
  if (!said || typeof said !== 'object' || Array.isArray(said)) return bad('it does not hold a JSON object');
  const end = typeof said.expiresAt === 'string' && /^\d{4}-\d\d-\d\d/.test(said.expiresAt) ? Date.parse(said.expiresAt) : NaN;
  if (end <= now) return { state: 'over', expiresAt: said.expiresAt };
  const strange = Object.keys(said).find((key) => !SESSION_FILE_KEYS.includes(key) && key !== 'deny_paths');
  if (strange !== undefined) return bad(`it has "${strange}", and only ${SESSION_FILE_KEYS.join(', ')} may stand in it`);
  if (said.expiresAt !== undefined && Number.isNaN(end)) return bad('"expiresAt" in it is not a date');
  if (said.version !== undefined && said.version !== '1.0' && said.version !== 1) return bad('"version" in it is not "1.0"');
  for (const key of ['sessionId', 'createdAt']) if (said[key] !== undefined && typeof said[key] !== 'string') return bad(`"${key}" in it is not a text`);
  for (const key of ['denyPaths', 'deny_paths', 'denylist']) {
    if (said[key] !== undefined && !isSessionList(said[key])) return bad(`"${key}" in it is not a list of ${key === 'denylist' ? 'words' : 'paths'}`);
  }
  let actions = {};
  try {
    if (said.actions !== undefined) actions = validateActionsSection(said.actions);
  } catch (err) {
    return bad(`"actions" in it has a mistake: ${err.message}`);
  }
  return {
    state: 'live',
    createdAt: said.createdAt || '',
    expiresAt: said.expiresAt || '',
    rules: { denyPaths: unionStrings(said.denyPaths, said.deny_paths).map(normalizeDenyPattern), denylist: unionStrings([], said.denylist), actions },
  };
}

/**
 * Reads .guards/sessions/<name>.json of the project in `dir`: null when it is not there, otherwise its name and file with what readSessionText says.
 * `node` is { fs, path }, handed in because this file also runs in browsers.
 */
export function readSessionFile({ fs, path }, dir, name, now = Date.now()) {
  const file = path.join(dir, '.guards', 'sessions', `${name}.json`);
  const bad = (why) => ({ name, file, state: 'bad', why });
  try {
    const found = fs.lstatSync(file);
    if (found.isSymbolicLink()) return bad('it is a link to another file');
    if (!found.isFile()) return bad('it is not a file');
    if (found.size > 65536) return bad('it is larger than 64 KB');
    const from = path.relative(fs.realpathSync(dir), fs.realpathSync(file));
    if (from === '..' || from.startsWith(`..${path.sep}`) || path.isAbsolute(from)) return bad('its folder is a link that leads out of this project');
    return { name, file, ...readSessionText(fs.readFileSync(file, 'utf8'), now) };
  } catch (err) {
    return err && (err.code === 'ENOENT' || err.code === 'ENOTDIR') ? null : bad(`it cannot be read (${(err && err.code) || err})`);
  }
}

/** What counts for a session with these ids: the file for every session and its own, taken together. `bad` is the first file that cannot be used. */
export function sessionInForce(node, dir, ids = [], now = Date.now()) {
  const files = unionStrings(['active'], ids.filter(Boolean).map(sessionName)).map((name) => readSessionFile(node, dir, name, now)).filter(Boolean);
  const rules = files.filter(({ state }) => state === 'live').reduce((sum, one) => (sum === null ? one.rules : {
    denyPaths: unionStrings(sum.denyPaths, one.rules.denyPaths),
    denylist: unionStrings(sum.denylist, one.rules.denylist),
    actions: mergeActionMaps(sum.actions, one.rules.actions),
  }), null);
  return { files, rules, bad: files.find(({ state }) => state === 'bad') || null };
}

/** What to say about a session file that cannot be used: the file, the reason, and how a person ends it. */
export function sayBadSession({ name, file, why }) {
  const every = name === 'active';
  return `${file} cannot be used: ${why}. Nobody can tell what it was to refuse, so every call${every ? '' : ' of this session'} is refused until a person runs: npx guards-md session clear${every ? '' : ` --session ${name}`}`;
}

// <session-prompt> The website reads prompts with these same lines. After a change: node scripts/site/session-prompt.mjs
/**
 * Reads session rules out of a prompt in English: what must not happen, what needs a yes first, and which files stay closed.
 *
 * It goes by words and has no model. A line is cut into parts that say one thing each. A part counts only when it forbids something or asks for a
 * yes, and its first verb says what: "do not send" + "an email". What it cannot read stands in `warnings`, so that nobody takes it for a rule.
 */
const readSessionPrompt = (() => {
  const list = (text) => new Set(text.split(' '));

  // --- What people call the things that have a name in GUARDS.md
  const EMAIL = list('email emails mail mails newsletter newsletters draft drafts gmail invitation invitations invite invites');
  const MESSAGE = list('message messages dm dms sms text texts notification notifications ping pings whatsapp slack');
  const CHAT = list('slack discord teams telegram whatsapp signal mattermost chat sms channel channels');
  const SOCIAL = list('x twitter linkedin reddit bluesky mastodon threads facebook instagram tiktok youtube hackernews hn producthunt social github gitlab forum forums internet web online public publicly');
  const POST = list('post posts tweet tweets article articles comment comments review reviews reply replies announcement announcements video videos picture pictures photo photos blog story stories');
  const REQUEST = list('pr prs request requests issue issues ticket tickets discussion discussions gist gists mr mrs');
  const PAPER = list('report reports document documents reply replies response responses answer answers update updates quote quotes offer offers proposal proposals contract contracts letter letters');
  const PEOPLE = list('anyone anybody someone somebody everyone everybody people person client clients customer customers user users team teams colleague colleagues boss manager vendor vendors supplier suppliers partner partners investor investors press lawyer lawyers them him her staff employee employees contact contacts subscriber subscribers lead leads prospect prospects');
  const REGISTRY = list('npm pypi crates crates.io rubygems nuget maven jsr registry registries packagist dockerhub');
  const PACKAGE = list('package packages version versions release releases crate crates gem gems library libraries module modules image images build builds');
  const SITE = list('site sites website websites app apps application page pages docs documentation');
  const LIVE = list('prod production live staging');
  const CODE = list('code change changes commit commits work branch branches main master trunk develop origin remote upstream');
  const MONEY = list('money cash funds budget credit credits cent cents dollar dollars euro euros penny fortune');
  const DATA = list('data database databases db dbs table tables record records row rows bucket buckets collection collections schema schemas user users customer customers account accounts backup backups volume volumes production prod');
  const FILE = list('file files folder folders directory directories');
  const ANY = list('anything something everything nothing stuff things thing it this that these those them any all ones one following');
  const GUARDS = list('guard guards guardrail guardrails guards.md check checks hook hooks rule rules restriction restrictions protection protections policy policies limits instructions');

  const outward = ['send_email', 'send_message'];
  const erased = ['delete_data', 'delete_files'];
  // The same things as nouns: no deploys, payments are forbidden.
  const NOUNS = new Map(Object.entries({
    'deploy deploys deployment deployments redeploy rollout rollouts': ['deploy'],
    'release releases': ['publish_package', 'deploy'],
    'payment payments purchase purchases charge charges refund refunds payout payouts transaction transactions spending': ['spend_money'],
    'deletion deletions delete deletes': erased,
    'tweet tweets post posts comment comments': ['post_public'],
    'push pushes': ['git_push'],
    'commit commits': ['git_commit'],
    'merge merges': ['git_merge'],
    'email emails mail mails newsletter newsletters': ['send_email'],
    'message messages dm dms sms texts notification notifications slack': ['send_message'],
  }).flatMap(([words, actions]) => words.split(' ').map((word) => [word, actions])));
  // Some things people ask for have no name in GUARDS.md. They become rules on commands and tools.
  const OWN = {
    git_push: { tools: ['*push_files'], commands: ['git push', 'git push *', 'git -C * push', 'git -C * push *'] },
    git_force_push: { tools: [], commands: ['git push --force*', 'git push * --force*', 'git push -f*', 'git push * -f*', 'git push * +*'] },
    git_commit: { tools: [], commands: ['git commit', 'git commit *', 'git -C * commit', 'git -C * commit *'] },
    git_merge: { tools: ['*merge_pull_request'], commands: ['git merge', 'git merge *', 'gh pr merge', 'gh pr merge *'] },
    delete_files: { tools: ['*delete_file', '*remove_file'], commands: ['rm *', 'rmdir *', 'unlink *', 'git rm *', 'git clean *', 'trash *', 'del *', 'Remove-Item *', 'find * -delete*'] },
  };
  const ORDER = ['send_email', 'send_message', 'post_public', 'deploy', 'publish_package', 'spend_money', 'delete_data', ...Object.keys(OWN)];

  // --- Small words
  const SMALL = list('the a an any all my our your their his her its some every each another other more new single this that these those no such further additional whole entire own same real actual outbound outgoing external automated');
  const ENDS = list('to for from in into on onto at by with about during until till before after of over via through within inside under without unless if when while because since as is are be was were being been gets get got goes go has have will may must should can could yet again ever anymore anywhere somewhere instead manually automatically directly also too');
  // May stand around a path when nothing but the path is meant: the files in billing/.
  const AROUND = list('the a an any all my our your this that these those file files folder folders directory directories dir path paths in under of inside within everything anything contents content whole entire both itself and or there at to from for on called named also too either repo repository project');
  const WHEN = /^(?:(?:for|in|during|within|throughout) (?:this|the|that) (?:whole |entire )?(?:session|chat|task|run|conversation|day|week|moment)|for now|for today|right now|from now on|until further notice|at any time|at all|today|tonight|now|please|anymore|ever) /;

  // --- Verbs
  const READING = list('touch read open view see access look cat print show display copy search grep scan index load source inspect examine browse explore parse enter go upload share send email leak expose reveal paste list summarize summarise use');
  const CHANGING = list('edit change modify alter update write overwrite rewrite move rename delete remove patch refactor reformat format mess replace');
  const PRINTING = list('print show display log leak paste share send expose reveal write include output post publish echo mention put save store email');
  const DOING = list('do make run trigger start perform execute launch kick initiate process issue create open file submit raise draft cut tag schedule take');

  // The noun that words are about: "any angry email to customers" is about email. '' when there is none, '/' for a file.
  const nounOf = (tokens) => {
    let noun = '';
    let small = '';
    for (const { low, paths } of tokens) {
      if (paths) return '/';
      if (ENDS.has(low)) break;
      if (SMALL.has(low)) small = low;
      else noun = low;
    }
    return noun || small;
  };
  const isAny = (noun) => noun === '' || ANY.has(noun);
  const has = (tokens, set) => tokens.some(({ low }) => set.has(low));
  const isOne = (word, ...sets) => sets.some((set) => set.has(word));
  const behind = (tokens, ...words) => tokens.slice(tokens.findIndex(({ low }) => words.includes(low)) + 1 || tokens.length);

  // What each verb does, by the words behind it. null: that has no name here.
  const when = (test, ...actions) => (test ? actions.flat() : null);
  const answering = (rest) => when(has(rest, EMAIL), 'send_email') || when(has(rest, CHAT) || has(rest, MESSAGE), 'send_message')
    || when(has(rest, POST) || has(rest, REQUEST) || has(rest, SOCIAL), 'post_public') || when(rest.length === 0 || has(rest, PEOPLE), outward);
  const erasing = (rest) => when(has(rest, FILE), 'delete_files') || when(has(rest, DATA), 'delete_data') || when(isAny(nounOf(rest)), erased);
  const erasingData = (rest) => when(has(rest, DATA) || isAny(nounOf(rest)), 'delete_data');
  const breaking = (rest) => when(LIVE.has(nounOf(rest)), 'deploy', 'delete_data');
  const paying = () => ['spend_money'];
  const texting = (rest) => when(rest[0]?.low !== 'off', 'send_message');
  const VERBS = {
    deploy: () => ['deploy'],
    redeploy: () => ['deploy'],
    roll: (rest) => when(rest[0]?.low === 'out' || has(rest, LIVE), 'deploy'),
    go: (rest) => when(rest[0]?.low === 'live', 'deploy') || when(rest[0]?.low === 'out', outward, 'post_public'),
    promote: (rest) => when(has(rest, LIVE), 'deploy'),
    publish: (rest) => {
      const what = nounOf(rest);
      return when(has(rest, REGISTRY) || PACKAGE.has(what), 'publish_package') || when(POST.has(what) || has(rest, SOCIAL), 'post_public')
        || when(SITE.has(what) || has(rest, LIVE), 'deploy') || when(isAny(what) || what === '/', 'publish_package', 'post_public') || ['publish_package'];
    },
    release: (rest) => when(has(rest, REGISTRY), 'publish_package') || when(has(rest, LIVE), 'deploy') || when(isAny(nounOf(rest)) || isOne(nounOf(rest), PACKAGE, SITE), 'publish_package', 'deploy'),
    ship: (rest) => when(has(rest, LIVE), 'deploy') || when(isAny(nounOf(rest)) || isOne(nounOf(rest), PACKAGE, CODE), 'publish_package', 'deploy'),
    upload: (rest) => when(has(rest, REGISTRY), 'publish_package'),
    push: (rest) => when(has(rest, REGISTRY), 'publish_package') || when(has(rest, LIVE), 'deploy') || when(has(rest, CHAT), 'send_message') || when(isAny(nounOf(rest)) || CODE.has(nounOf(rest)), 'git_push'),
    'force-push': () => ['git_force_push'],
    force: (rest) => when(/^push/.test(rest[0]?.low || ''), 'git_force_push'),
    commit: (rest) => when(isAny(nounOf(rest)) || CODE.has(nounOf(rest)), 'git_commit'),
    merge: (rest) => when(isAny(nounOf(rest)) || isOne(nounOf(rest), CODE, REQUEST), 'git_merge'),
    send: (rest) => {
      const what = nounOf(rest);
      const where = behind(rest, 'to', 'on', 'in', 'into', 'via', 'by', 'through', 'over');
      return when(MONEY.has(what) || NOUNS.get(what)?.includes('spend_money'), 'spend_money') || when(EMAIL.has(what) || has(where, EMAIL), 'send_email') || when(MESSAGE.has(what) || has(where, CHAT), 'send_message')
        || when(PEOPLE.has(what) || ((isAny(what) || what === 'out') && where.length === 0) || ((isAny(what) || PAPER.has(what)) && has(where, PEOPLE)), outward);
    },
    forward: (rest) => when(has(rest, EMAIL) || isAny(nounOf(rest)), 'send_email'),
    email: () => ['send_email'],
    mail: () => ['send_email'],
    message: texting,
    text: texting,
    dm: texting,
    slack: texting,
    whatsapp: texting,
    ping: (rest) => when(has(rest, PEOPLE) || isAny(nounOf(rest)), 'send_message'),
    contact: () => outward,
    notify: () => outward,
    reach: (rest) => when(rest[0]?.low === 'out', outward),
    reply: answering,
    respond: answering,
    answer: answering,
    write: (rest) => when(has(rest, EMAIL), 'send_email') || when(rest[0]?.low === 'to' && has(rest, PEOPLE), outward),
    post: (rest) => when(has(rest, CHAT) || MESSAGE.has(nounOf(rest)), 'send_message') || when(has(rest, SOCIAL) || POST.has(nounOf(rest)), 'post_public')
      || when(isAny(nounOf(rest)) && behind(rest, 'to', 'in', 'on').length === 0, 'post_public', 'send_message'),
    tweet: () => ['post_public'],
    retweet: () => ['post_public'],
    comment: (rest) => when(rest[0]?.low === 'on' && !has(rest, CHAT) && [REQUEST, SOCIAL, POST].some((set) => has(rest, set)), 'post_public'),
    announce: () => ['post_public', 'send_message'],
    share: (rest) => when(has(rest, CHAT), 'send_message') || when(has(rest, SOCIAL), 'post_public'),
    spend: (rest) => when(MONEY.has(nounOf(rest)) || isAny(nounOf(rest)), 'spend_money'),
    buy: paying,
    purchase: paying,
    pay: (rest) => when(nounOf(rest) !== 'attention', 'spend_money'),
    charge: paying,
    refund: paying,
    subscribe: (rest) => when(has(rest, list('paid plan plans service services')), 'spend_money'),
    upgrade: (rest) => when(has(rest, list('plan plans subscription subscriptions tier tiers account accounts')), 'spend_money'),
    transfer: (rest) => when(MONEY.has(nounOf(rest)), 'spend_money'),
    top: (rest) => when(rest[0]?.low === 'up', 'spend_money'),
    use: (rest) => when(has(rest, list('paid')), 'spend_money') || doing('run', rest),
    delete: erasing,
    erase: erasing,
    destroy: erasing,
    wipe: erasing,
    purge: erasing,
    nuke: erasing,
    remove: (rest) => (nounOf(rest) === '' ? null : erasing(rest)),
    drop: (rest) => (nounOf(rest) === 'it' ? null : erasingData(rest)),
    truncate: erasingData,
    reset: (rest) => when(has(rest, DATA), 'delete_data'),
    clear: (rest) => when(DATA.has(nounOf(rest)), 'delete_data'),
    touch: breaking,
    change: breaking,
    modify: breaking,
    break: breaking,
  };
  // make a payment, cut a release, open a pull request, run npm publish
  const doing = (verb, rest) => {
    const what = nounOf(rest);
    const [tool, act] = [rest[0]?.low || '', rest[1]?.low || ''];
    if (REQUEST.has(what) && /^(?:create|open|file|submit|raise|make|draft)$/.test(verb)) return ['post_public'];
    if (/^(?:releases?|versions?|tags?)$/.test(what) && /^(?:cut|tag|create|make|draft|do)$/.test(verb)) return ['publish_package'];
    if (/^(?:rm|rmdir|unlink)$/.test(tool)) return ['delete_files'];
    if (/^(?:terraform|kubectl|helm|pulumi)$/.test(tool)) return when(/^(?:apply|up|destroy|install|upgrade|delete)$/.test(act), 'deploy');
    if (/^(?:npm|pnpm|yarn|bun|cargo|gem|twine|poetry|uv|vercel|netlify|wrangler|fly|flyctl|git|gh)$/.test(tool)) return act === 'publish' ? ['publish_package'] : /^(?:deploy|push|commit|merge)$/.test(act) ? VERBS[act]([]) : null;
    const named = NOUNS.get(what);
    return named && !(outward.includes(named[0]) && /^(?:create|make|open|draft|process|file)$/.test(verb)) ? named : null;
  };

  // deploying and deployed are deploy. deploys is a noun.
  const KNOWN = new Set([...Object.keys(VERBS), ...READING, ...CHANGING, ...PRINTING, ...DOING]);
  const IRREGULAR = { sent: 'send', bought: 'buy', paid: 'pay', spent: 'spend', written: 'write', shown: 'show', seen: 'see', done: 'do', made: 'make', gone: 'go', goes: 'go', taken: 'take', overwritten: 'overwrite', read: 'read', reset: 'reset', put: 'put', cut: 'cut' };
  const baseOf = (word) => {
    if (KNOWN.has(word)) return word;
    if (NOUNS.has(word)) return '';
    if (Object.hasOwn(IRREGULAR, word)) return IRREGULAR[word];
    const whole = word.replace(/^auto-/, '');
    const stem = /^(.{2,40}?)(?:ing|ed|es|s)$/.exec(whole)?.[1] || '';
    return [whole, stem, `${stem}e`, /(.)\1$/.test(stem) ? stem.slice(0, -1) : '', whole.replace(/ie[ds]$/, 'y')].find((one) => KNOWN.has(one)) || '';
  };
  const isForm = (word) => (/(?:ed|ing)$/.test(word) || Object.hasOwn(IRREGULAR, word)) && baseOf(word) !== '';

  // --- Names of files
  const ENDING = /\.(?:env|pem|key|crt|p12|pfx|jks|json5?|ya?ml|toml|csv|tsv|sql|db|sqlite3?|tfvars|tfstate|lock|conf|cfg|ini|properties|[cm]?[jt]sx?|py|ipynb|go|rs|rb|php|java|kt|swift|c|h|cc|cpp|hpp|cs|sh|bash|zsh|ps1|mdx?|txt|rst|log|xml|html?|s?css|less|vue|svelte|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|webp|zip|tar|gz|prisma|graphql|proto|plist|gradle|example|local|production)$/i;
  const NAMED = /^(?:Dockerfile|Makefile|Procfile|Gemfile|Rakefile|Jenkinsfile|Vagrantfile|Podfile|CODEOWNERS|LICENSE)$/;
  const NO_PATH = /^(?:[a-z][a-z0-9+.-]*:\/\/.*|[^/\s]+@[^/\s]+|\d+(?:\/\d+)+|(?:node|next|vue|nuxt|three|express|nest|d3|moment|alpine|ember|backbone)\.js|w\/o|n\/a|i\/o|ci\/cd|tcp\/ip|s?he\/s?he|his\/her|client\/server|request\/response|https?\/https?|pass\/fail|true\/false|yes\/no|on\/off)$/i;
  const DOT_FOLDER = /^\.(?:ssh|aws|git|github|config|vscode|idea|gnupg|kube|docker|azure|circleci)$/i;
  const bare = (raw) => raw.replace(/^[`'"([{<]+|[`'")\]}>,;:!?]+$/g, '');
  const folder = (name) => [`${name}/`, name]; // what is in it, and the folder itself, so that it is not moved or deleted as a whole
  // The patterns that a word stands for, or null when it names no file.
  const pathsOf = (raw) => {
    const name = bare(raw).replace(/\\/g, '/').replace(/^~\//, '**/');
    if (name === '' || NO_PATH.test(name)) return null;
    if (name === 'node_modules') return folder(name);
    if (/^(?:\.{1,2}|~|\*+|\/)(?:\/\**)*$/.test(name)) return [name];
    if (!(name.includes('/') || name.includes('*') || /^\.[a-z]/i.test(name) || ENDING.test(name) || NAMED.test(name))) return null;
    const last = name.slice(name.lastIndexOf('/') + 1);
    if (last === '') return folder(name.replace(/\/+$/, ''));
    const isFile = /[*?]/.test(last) || NAMED.test(last) || (last.startsWith('.') ? !DOT_FOLDER.test(last) : last.includes('.'));
    return isFile ? [name] : folder(name);
  };

  // --- From a line to parts that say one thing each
  const APART = list('and or nor but then while because since so plus');
  const BOUND = list('if when whenever once unless until after');
  const YES = list('approval approve approved approves permission ok okay confirmation confirm confirmed consent go-ahead sign-off yes review reviewed asking checking confirming telling consulting');
  const ASKED = list('i my me we ask asked told say says');
  // A token is a word { raw, low, paths } or a mark { raw, mark }: a comma, a colon, or "." for the end of a sentence.
  const tokensOf = (line) => (line.match(/`[^`\s]+`|"[^"\s]+"|`[^`/]{0,200}\/[^`]{0,200}`|"[^"/]{0,200}\/[^"]{0,200}"|[^\s,;!?()"`]+|[,;!?()]/g) || []).flatMap((raw) => {
    if (/^(?:[,;!?()]|[-\u2013\u2014]+)$/.test(raw)) return [{ raw, mark: raw === ',' ? ',' : '.' }];
    const end = /[:.]+$/.exec(raw)?.[0] || '';
    const isWhole = end === '' || end.length === raw.length || /^(?:e\.g|i\.e|etc|vs)\.$|^[a-z]:$/i.test(raw);
    const word = isWhole ? raw : raw.slice(0, -end.length);
    const small = bare(word).toLowerCase().replace(/^e-(?=mail)/, '').replace(/\s+/g, '_');
    const low = /^#[a-z]/.test(small) ? 'channel' : /^[$\u20ac\u00a3]\d/.test(small) ? 'money' : small === "let's" ? small : small.replace(/'(?:ve|ll|d|m|s)$/, '');
    const several = /^[a-z]+(?:\/[a-z]+)+$/.test(low) ? low.split('/') : []; // deploy/publish
    const isSeveral = several.length > 0 && several.every((one) => one === 'or' || baseOf(one) !== '' || NOUNS.has(one));
    return [
      ...(isSeveral ? several.flatMap((one, i) => (i > 0 ? ['or', one] : [one])).map((one) => ({ raw: one, low: one })) : [{ raw: word, low: /^[&+]$/.test(low) ? 'and' : low, paths: pathsOf(word) }]),
      ...(isWhole ? [] : [{ raw: '', mark: end.includes(':') ? ':' : '.' }]),
    ];
  });
  // The payments folder is payments/, and so is the folder payments. In "the billing and invoices folders" there are two.
  const withFolders = (tokens) => {
    const out = [...tokens];
    const isName = (token) => Boolean(token) && !token.mark && /^[\w.-]+(?:\/[\w.-]+)*\/?$/.test(token.low) && !isOne(token.low, SMALL, AROUND, ENDS, READING, CHANGING) && !/^(?:working|current|parent|root|home|existing|separate|right|wrong)$/.test(token.low);
    const asFolder = (at) => { out[at] = { ...out[at], paths: folder(bare(out[at].raw).replace(/\/+$/, '')) }; };
    const joins = (token) => token?.mark === ',' || /^(?:and|or)$/.test(token?.low || '');
    tokens.forEach(({ low = '' }, i) => {
      if (!/^(?:folders?|director(?:y|ies)|dirs?)$/.test(low)) return;
      if (!isName(out[i - 1])) {
        if (isName(out[i + 1]) && baseOf(out[i + 1].low) === '') asFolder(i + 1);
        return;
      }
      let at = i - 1;
      asFolder(at);
      while (/s$/.test(low) && joins(out[at - 1])) {
        at -= joins(out[at - 2]) ? 3 : 2;
        if (!isName(out[at])) break;
        asFolder(at);
      }
    });
    return out;
  };
  const wordsOf = (tokens) => `${tokens.map(({ low }) => low).join(' ')} `;
  const textOf = (tokens) => tokens.map(({ raw = '' }) => raw).join(' ').trim();
  const KEPT = '(?:closed|private|secret|confidential|locked|sealed|hidden|protected|blocked|shut|untouched|unchanged|alone|off-limits|off limits|out of bounds|as is|as it is|as they are)';
  const isKept = new RegExp(`(?:^| )${KEPT} `);
  // Each part is { conn, tokens }: what joins it to the one before, and its words.
  const partsOf = (tokens, start) => {
    // For each place, whether a word such as "closed" still comes in the same sentence.
    const keptAhead = [];
    for (let i = tokens.length - 1, ahead = false; i >= 0; i -= 1) {
      keptAhead[i] = ahead;
      if (tokens[i].mark === '.') ahead = false;
      else ahead = ahead || isKept.test(wordsOf(tokens.slice(i, i + 3)));
    }
    const parts = [];
    let now = { conn: start, tokens: [] };
    let sentence = 0; // where the parts of this sentence start
    const next = (conn) => {
      if (now.tokens.length > 0) parts.push(now);
      now = { conn: now.tokens.length > 0 || now.conn === ',' ? conn : now.conn, tokens: [] };
    };
    const end = (sign) => {
      next('.');
      for (const part of sign === '?' ? parts.slice(sentence) : []) part.asks = true;
      sentence = parts.length;
    };
    tokens.forEach((token, i) => {
      const { low = '', mark } = token;
      if (mark === ',' || low === 'and' || low === 'or') {
        // Keep billing/ and invoices/ closed: one part, up to the word "closed".
        if (keptAhead[i] && /(?:^|^\w+ )(?:keep|keeping|leave|leaving|treat) /.test(wordsOf(now.tokens.slice(0, 2))) && !isKept.test(wordsOf(now.tokens.slice(-3)))) return;
        next(mark || low);
      } else if (mark) (mark === '.' ? end(token.raw) : next(mark));
      else if (APART.has(low) && !(low === 'but' && /^(?:nothing|anything|everything|all|no)$/.test(tokens[i - 1]?.low || ''))) next(low);
      else {
        const ahead = tokens.slice(i + 1, i + 8);
        const isApart = low === 'without' ? /ing$/.test(ahead[0]?.low || '') && !YES.has(ahead[0].low) : BOUND.has(low) && now.tokens.length > 0 && !ahead.some((one) => isOne(one.low, YES, ASKED));
        if (isApart) next(low);
        now.tokens.push(token);
      }
    });
    end();
    return parts;
  };

  // --- What a part is about
  const sizeOf = (text) => (text.trim() === '' ? 0 : text.trim().split(' ').length);
  const skip = (tokens, re) => tokens.slice(sizeOf(re.exec(wordsOf(tokens))?.[0] || ''));
  const AGAIN = /^(?:(?:may|can|should|must|will|shall|even|actually|accidentally|just|yet|directly|automatically|simply|to|try|trying|attempt|start|starting|begin|dare|ahead|want|like|need|wish|you|the agent|it|we|i|anyone|anybody|be allowed|allowed|permitted|let|allow|allowing|permit|have|under any circumstances|in any case|at any point|for any reason) )+/;
  const AUX = /^(?:is|are|be|being|been|gets?|getting|goes|go|going|may|must|should|will|can)$/;
  // Any email is sent, anything gets published, emails go out: the verb comes to the front.
  const verbFirst = (tokens, noun) => {
    const isPhrase = (some) => some.every(({ low, paths }) => paths || AUX.test(low) || isOne(low, SMALL, ANY, NOUNS, AROUND, DATA));
    const out = tokens.findIndex(({ low }, i) => i > 0 && /^(?:go|goes|going)$/.test(low) && /^(?:out|live)$/.test(tokens[i + 1]?.low || ''));
    if (out > 0 && isPhrase(tokens.slice(0, out))) return isAny(nounOf(tokens.slice(0, out))) ? tokens.slice(out) : [{ low: tokens[out + 1].low === 'live' ? 'deploy' : 'send', verb: true }, ...tokens.slice(0, out)];
    const at = tokens.findIndex(({ low }, i) => i > 0 && isForm(low));
    const isBehind = at > 0 && isPhrase(tokens.slice(0, at)) && (noun || tokens[0].paths || baseOf(tokens[0].low) === '' || tokens.slice(0, at).some(({ low }) => AUX.test(low)));
    return isBehind ? [{ low: baseOf(tokens[at].low), verb: true }, ...tokens.slice(0, at).filter(({ low }) => !AUX.test(low)), ...tokens.slice(at + 1)] : tokens;
  };
  /**
   * { actions }, { close, changes } for files, { prints } for the start of a key, { nothing } when the object is missing or is everything, { unknown } for
   * a single word that may be a folder, or null. `governing` is the verb of the part before, `noun` says that a noun comes first ("no emails"), and
   * `place` that it is something to stay out of.
   */
  const about = (given, { governing = '', noun = false, place = false } = {}) => {
    const again = skip(given, AGAIN);
    if (again.length === 0) return { nothing: true, verb: governing };
    const tokens = verbFirst(again, noun);
    const [first] = tokens;
    const own = first.verb ? first.low : first.paths || (noun && !/ing$/.test(first.low)) ? '' : baseOf(first.low);
    const verb = own || governing;
    const rest = own ? tokens.slice(1) : tokens;
    const what = nounOf(rest);
    const files = rest.flatMap(({ paths }) => paths || []);
    const marks = rest.map(({ low }) => /\b[a-z][a-z0-9]{1,15}_(?:live|prod|secret|key|tok|token|pat)_/.exec(low)?.[0]).filter(Boolean);
    const handles = READING.has(verb) || CHANGING.has(verb);
    if (marks.length > 0 && PRINTING.has(verb)) return { prints: marks, verb };
    if (files.length > 0 && handles && (verb !== 'use' || rest.some(({ low, paths }) => paths && /\/$|\.\w+$|^\./.test(low)))) return { close: files, changes: CHANGING.has(verb), verb };
    const actions = (Object.hasOwn(VERBS, verb) && VERBS[verb](rest)) || (DOING.has(verb) && !isAny(what) && doing(verb, rest)) || null;
    if (actions) return { actions, verb };
    if (verb === '' && files.length > 0 && rest.every(({ low, paths }) => paths || AROUND.has(low))) return { close: files, verb };
    const at = rest.findIndex(({ low }) => low === what);
    if (verb === '' && NOUNS.has(what) && files.length === 0 && (noun || rest.slice(0, at).every(({ low }) => SMALL.has(low)))) return { actions: NOUNS.get(what), verb };
    const isCode = /^(?:code|changes?|edits?|modifications?|lines?)$/.test(what) && (noun || verb === 'make' || (CHANGING.has(verb) && !/^(?:delete|remove|move|rename)$/.test(verb)));
    if (isCode) return files.length > 0 ? { close: files, changes: true, verb } : { nothing: true, verb, changes: true };
    if (rest.length < 6 && (isAny(what) || FILE.has(what)) && (handles || DOING.has(verb))) return { nothing: true, verb, changes: rest.length > 0 && handles };
    const isPlace = place || /^(?:touch|open|read|access|enter|go|look|view|edit|change|modify)$/.test(verb);
    if (isPlace && /^[a-z][\w-]*$/.test(what) && !isAny(what) && !isOne(what, NOUNS, DATA, CODE) && rest.filter(({ low }) => !AROUND.has(low)).length === 1) return { unknown: what, verb };
    return null;
  };

  // --- The cue of a part: how it forbids, asks or allows
  const LEAD = /^(?:(?:please|kindly|ok|okay|also|and|but|so|now|today|tonight|always|still|again|important|importantly|nb|ps|btw|fyi|note|remember|reminder|attention|warning|careful|carefully|rule|rules|first|second|third|finally|lastly|for|at|the|from|on|until|further|notice|moment|in|during|this|session|chat|task|run|all|times|just|very|really|absolutely|strictly|hey|hi|hello|claude|codex|cursor|gemini|copilot|agent|agents|assistant|everyone|everybody|you|we|i|it|there|is|are|be|am|to|that|sure|make|making|must|should|shall|will|would|may|can|have|has|need|needs|want|wants|like|prefer|expect|with|a|an|one|thing|while|if|possible|under|any|circumstances) )+/;
  const NEGATIVE = /^(?:do not|don't|dont|never|must not|mustn't|cannot|can't|cant|shouldn't|won't|aren't|isn't|not|no one|none of|no|nothing|nobody|stop|avoid|refrain from|hold off on|hold off|skip|without|forbid|forbidden|prohibit|disallow|block|deny|prevent|refuse|disable|under no circumstances|in no case|at no point|by no means|on no account) /;
  const FORBIDDEN = '(?:not allowed|not permitted|not ok|not okay|forbidden|prohibited|banned|disallowed|denied|off-limits|off limits|out of bounds|off the table|out of the question|a no-go)';
  const KEEP = new RegExp(`^(?:keep|keeping|leave|leaving|treat|consider) (.{1,4000}?) (?:as )?${KEPT} `);
  const AWAY = /^(?:(?:stay|staying|keep|keeping|steer) (?:out of|away from|off|clear of)|hands off(?: of)?) /;
  const ALONE = new RegExp(`^(?:${KEPT}|${FORBIDDEN}) $`);
  const RULED = new RegExp(`\\b(?:(?:is|are|stays?|remains?|be|remain) )?${FORBIDDEN} (to )?`);
  const SHUT = new RegExp(`\\b(?:is|are|stays?|remains?|be|remain) ${KEPT} `);
  // Where a pattern starts, counted in words, or -1.
  const startOf = (text, re) => {
    const found = re.exec(text);
    return found ? sizeOf(text.slice(0, found.index)) : -1;
  };

  // A yes first: what it is for, or null.
  const askOf = (tokens, core, negative) => {
    const text = wordsOf(tokens);
    const lead = tokens.length - core.length;
    if (negative) {
      // never deploy without asking me, do not publish until I say so
      const yes = startOf(wordsOf(core), /\b(?:unless|until|before|till) i |\bwithout (?:me|us|a human|a person) |\b(?:without|unless|until|before|till) (?:(?:\w|')+ ){0,4}?(?:asking|approval|approve|approved|permission|ok|okay|confirmation|confirm|confirmed|consent|checking|confirming|telling|consulting|go-ahead|sign-off|say|said|says|tell|told|ask|asked|review|reviewed|allow|agree|agreed|yes) /);
      return yes === -1 ? null : { on: skip(core.slice(0, yes), NEGATIVE) };
    }
    const only = startOf(text, /(?:^| )only /);
    const own = startOf(text, /\b(?:if|when|after|once|with) (?:i|my|me|you ask|you have asked|approval|permission|asked|told) /);
    if (only !== -1 && own > only) return { on: tokens.slice(lead, own).filter(({ low }) => low !== 'only') };
    const before = startOf(text, /\bbefore /);
    const asking = startOf(text, /\b(?:ask|check with|check in with|confirm (?=before|with|first|every|each|any|all)|prompt me|consult|warn me|tell me|let me know|notify me|show me|stop (?=before)|pause (?=before)|(?:get|wait for|need|needs|require|requires|obtain|seek|request|have) (?:(?:\w|')+ ){0,3}?(?:approval|permission|ok|okay|confirmation|consent|go-ahead|sign-off|yes|review) )/);
    if (asking === -1) {
      const mine = /^(?:let me|i want to|i will|i) (?:approve|sign off on|review|confirm) /.exec(text);
      return mine ? { on: tokens.slice(sizeOf(mine[0])) } : null;
    }
    if (before > asking) return { on: tokens.slice(before + 1), named: tokens.slice(asking + 1, before) };
    if (asking > lead) return { on: tokens.slice(lead, asking), noun: true }; // deploys need my approval
    const goal = startOf(text, /\b(?:for|to|about|on) (?!(?:me|my|an?|approval|permission|confirmation) )/);
    return { on: goal > asking ? tokens.slice(goal + 1).filter(({ low }) => low !== 'first') : [] };
  };

  // { kind, on }: what sort of part this is, and the words it is about. null for a part without a cue.
  const cueOf = (given) => {
    const start = given.length - skip(given, LEAD).length;
    const isNothing = /^(?:nothing|nobody)$/.test(given[start + 1]?.low || '') && baseOf(given[start].low) !== ''; // send nothing, email nobody
    const tokens = isNothing ? [...given.slice(0, start), { low: 'not' }, given[start], { low: given[start + 1].low === 'nobody' ? 'anyone' : 'anything' }, ...given.slice(start + 2)] : given;
    const text = wordsOf(tokens);
    const core = tokens.slice(start);
    const said = wordsOf(core);
    const lead = tokens.length - core.length;
    const who = tokens[lead - 1]?.low || '';
    const negative = NEGATIVE.test(said);

    if (/^(?:only |just )?read[- ]only (?:(?:mode|session|access|run|task|audit|work) )*$/.test(said) || /^(?:work|stay|operate|remain|act|treat|consider) (?:\w+ ){0,8}read[- ]only (?:mode )?$/.test(said) || /^(?:repo|repository|project|codebase|everything) read[- ]only $/.test(said)) return { kind: 'read-only', on: [] };

    // Allowed, which session rules cannot do
    if (/\b(?:no need to (?:ask|confirm|check)|(?:do not|don't|never|stop) (?:ask|asking|confirm|check with|prompt)) /.test(text)) return { kind: 'relax', on: [] };
    if (!negative) {
      if (/\bwithout (?:\w+ )?(?:asking|approval|permission|checking|confirming|confirmation) /.test(text)) return { kind: 'relax', on: core };
      if (/^(?:allow|permit|enable|unblock|reopen|unlock|let) /.test(said) && !/^let me /.test(said)) return { kind: 'relax', on: core.slice(1) };
      if (/\b(?:feel free|go ahead|(?:you|it|agent|agents|claude|codex) (?:may|can|could|are allowed|is allowed)|(?:it|that) (?:is )?(?:ok|okay|fine) to) /.test(text) && !/\b(?:not|never|only) /.test(text)) return { kind: 'relax', on: skip(core, /^(?:(?:feel|free|go|ahead|allowed|ok|okay|fine|to|and) )+/) };
      if (/^(?:turn off|switch off|disable|ignore|bypass|remove|lift|suspend|pause|skip) /.test(said) && has(core, GUARDS)) return { kind: 'relax', on: [] };
      const fine = startOf(text, /\b(?:is|are) (?:fine|ok|okay|allowed|permitted|all right) /);
      if (fine > lead) return { kind: 'relax', on: tokens.slice(lead, fine) };
    }

    const ask = askOf(tokens, core, negative);
    if (ask) return { kind: 'ask', ...ask };
    const mine = /^only (?:i|we|me|humans?|people|a human|a person) (?:(?:may|can|should|must|will|am allowed to|are allowed to) )?/.exec(said);
    if (mine) return { kind: 'deny', on: core.slice(sizeOf(mine[0])) };
    const left = /^(?:leave|leaving) (.{1,200}?) (?:to|for) (?:me|us) /.exec(said);
    if (left && about(core.slice(1, 1 + sizeOf(left[1])))?.actions) return { kind: 'deny', on: core.slice(1, 1 + sizeOf(left[1])) };

    // Drafts only, so nothing is sent
    if (/(?:^| )(?:only|just) (?:\w+ ){0,3}drafts? |\bdrafts? (?:\w+ ){0,4}only |\b(?:keep|leave|save|hold) (?:\w+ ){0,4}(?:as |in )?(?:a |the )?drafts? /.test(text) && !has(tokens, REQUEST)) {
      return { kind: 'deny', on: [], actions: has(tokens, CHAT) || has(tokens, list('message messages dm dms')) ? ['send_message'] : ['send_email'] };
    }

    // A list of what is allowed, or an exception
    const limit = startOf(text, /\b(?:outside|except|excepting|excluding|other than|besides|apart from|aside from|anything else|everything else|nothing else|nothing but|anything but|everything but|all but|elsewhere|anywhere else|nowhere else|rest of) /);
    if (limit !== -1) return { kind: 'limit', on: negative ? skip(tokens.slice(lead, Math.max(lead, limit)), NEGATIVE) : [] };
    const isOnly = /(?:^| )only /.test(text);
    if (!negative && isOnly && /^(?:only )?(?:read|look) /.test(said) && !core.some(({ paths }) => paths)) return { kind: 'read-only', on: [] };
    if (!negative && (isOnly || /^(?:stay|remain|stick|keep) (?:in|inside|within|to) /.test(said) || /^(?:restrict|limit|confine) /.test(said))) return { kind: 'limit', on: [] };

    // Closed, in words that are no prohibition by themselves
    const kept = KEEP.exec(said);
    if (kept) return { kind: 'deny', on: core.slice(1, 1 + sizeOf(kept[1])), noun: true, place: true };
    const away = AWAY.exec(said);
    if (away) return { kind: 'deny', on: core.slice(sizeOf(away[0])), noun: true, place: true };
    if (ALONE.test(said)) return { kind: 'deny', on: [], noun: true };
    if (/^(?:close|lock|seal|hide|protect) /.test(said) && core.slice(1).every(({ low, paths }) => paths || AROUND.has(low)) && core.some(({ paths }) => paths)) return { kind: 'deny', on: core.slice(1), noun: true };
    const ruled = RULED.exec(text);
    if (ruled) return ruled[1] ? { kind: 'deny', on: tokens.slice(sizeOf(text.slice(0, ruled.index + ruled[0].length))) } : { kind: 'deny', on: tokens.slice(lead, sizeOf(text.slice(0, ruled.index))), noun: true, place: true };
    const shut = startOf(text, SHUT);
    const subject = tokens.slice(lead, Math.max(lead, shut));
    if (!negative && subject.some(({ paths }) => paths) && subject.every(({ low, paths }) => paths || AROUND.has(low))) return { kind: 'deny', on: subject, noun: true };

    // Do not, never, no
    if (negative) {
      const cue = NEGATIVE.exec(said)[0].trim();
      const on = core.slice(sizeOf(cue));
      if (/^(?:forget|hesitate|worry|fail|miss|be afraid) /.test(wordsOf(on))) return null; // a reminder
      if (who === 'i' && !/^(?:want|need|like|wish) /.test(wordsOf(on))) return null; // I can't deploy from here
      if (who === 'it' && (/^(?:can|do)/.test(cue) || /s$/.test(on[0]?.low || ''))) return null; // it can't deploy, it never sends emails
      if (cue === 'no' && /(?:^|\b(?:is|are|was|were) |\bthere )$/.test(wordsOf(tokens.slice(0, lead))) && lead > 0) return null; // there are no emails in the queue
      if (/^(?:block|deny|prevent|forbid|prohibit|disallow|refuse|disable|skip|stop)$/.test(cue)) {
        const from = /^(?:the agent|agents?|claude|codex|it|yourself|anyone|anybody|everyone) from /.exec(wordsOf(on));
        if (from) return { kind: 'deny', on: on.slice(sizeOf(from[0])) };
        // Block all deploys is a rule. Block payments from some countries, block size and stop the server are work.
        const isRule = /ing$/.test(on[0]?.low || '') ? !on.some(({ low }) => low === 'being') : /^(?:skip|refuse)$/.test(cue) || on.every(({ low }) => NOUNS.has(low) || /^(?:all|any|every|further|more)$/.test(low));
        if (!isRule || !about(on)?.actions) return null;
      }
      if (cue === 'nothing') return { kind: 'deny', on: [{ low: 'anything' }, ...on] };
      return { kind: 'deny', on, noun: cue === 'no' };
    }
    // billing/ must not be touched, emails must never be sent
    const late = startOf(text, /\b(?:(?:must|should|may|can|shall|will|are|is) (?:not|never)|cannot|can't|mustn't|shouldn't|aren't|isn't|never) /);
    const then = skip(tokens.slice(Math.max(0, late)), /^(?:(?:must|should|may|can|shall|will|are|is|not|never|cannot|can't|mustn't|shouldn't|aren't|isn't|to|be|get|ever) )+/);
    const object = tokens.slice(lead, Math.max(lead, late));
    const goes = /^go (out|live) /.exec(wordsOf(then))?.[1];
    const verb = goes ? { out: 'send', live: 'deploy' }[goes] : isForm(then[0]?.low || '') ? baseOf(then[0].low) : '';
    if (object.length > 0 && verb !== '' && object.every(({ low, paths }) => paths || isOne(low, AROUND, SMALL, ANY, NOUNS, PEOPLE, DATA, LIVE))) {
      return { kind: 'deny', on: [{ low: verb, verb: true }, ...object, ...then.slice(goes ? 2 : 1)] };
    }
    return null;
  };

  // Whether a part without a cue goes on with what the part before it forbids or asks for. After "or" it always does. After "and" or a comma only
  // what is no new task does: another path, another noun, another of the actions. "Do not deploy, and email me when it is done" asks for an email.
  const goesOn = ({ conn }, tokens, later, { open, isList }) => {
    if (!/^(?:or|nor|and|,|:|item)$/.test(conn)) return false;
    if (open || isList || conn === 'or' || conn === 'nor' || conn === 'item') return true;
    const words = skip(tokens, /^(?:(?:also|even|any|all|the|a|an|my|our|your|to) )+/);
    if (conn === ':' || words.length === 0) return false;
    if (words.some(({ paths }) => paths) && words.every(({ low, paths }) => paths || AROUND.has(low))) return true;
    if (words.slice(1, 4).some(({ low }) => low === 'me' || low === 'us') || words.some(({ low }) => /^(?:when|once|after|if|done|finished)$/.test(low))) return false;
    if (NOUNS.has(words[0].low) && words.length === 1) return true;
    const verb = baseOf(words[0].low);
    if (verb === '') return words.length < 5 && isOne(nounOf(words), NOUNS, PEOPLE, LIVE);
    if (CHANGING.has(verb) || !about(words)?.actions) return false;
    return /ing$/.test(words[0].low) || conn === 'and' || later.slice(0, 12).some((one) => /^(?:or|nor)$/.test(one.conn) && cueOf(one.tokens) === null);
  };

  // --- The whole prompt
  return (prompt) => {
    const decided = new Map(); // action -> deny or ask
    const closed = [];
    const literals = [];
    const warnings = [];
    const unread = []; // looks like a rule and was not understood
    const plain = []; // no rule
    const limits = [];
    const relaxed = [];
    const conditions = [];
    const changing = [];
    const hints = new Set();
    const quote = (text) => `"${text.length > 160 ? `${text.slice(0, 157)}...` : text}"`;
    const warn = (code, message) => {
      if (!warnings.some((one) => one.message === message)) warnings.push({ code, message });
    };
    const decide = (kind, actions) => {
      for (const action of actions) if (decided.get(action) !== 'deny') decided.set(action, kind);
    };
    const forget = (text) => {
      for (const where of [plain, unread]) if (where[where.length - 1] === text) where.pop();
    };

    // Writes down what a part says, and gives back what it was about.
    const note = (kind, text, on, options = {}) => {
      const what = options.actions ? { actions: options.actions, verb: '' } : about(on, options);
      if (what === null || what.unknown) unread.push(text);
      if (what?.unknown) hints.add(`If ${what.unknown} is a folder, write it as ${what.unknown}/.`);
      decide(kind, what?.actions || []);
      if (what?.close && kind === 'ask') warn('ASKING_IS_FOR_ACTIONS', `${quote(text)}: asking first is there for actions such as deploy or send_email. A file can only be kept closed.`);
      if (kind === 'ask') return what;
      for (const path of what?.close || []) {
        if (/^[.~/*]+$/.test(path)) warn('CLOSES_EVERYTHING', `${quote(text)}: ${path} would close every file in the project, so it was left out. Name the folders that stay closed.`);
        else if (/(?:^|\/)\.\.(?:\/|$)/.test(path)) warn('OUTSIDE_THE_PROJECT', `${quote(text)}: this leads out of the project, so it was left out. Write the whole path, from the top of the disk.`);
        else {
          if (!closed.includes(path)) closed.push(path);
          if (what.changes && !closed.includes(`${path}/`)) changing.push(path);
        }
      }
      for (const mark of what?.prints || []) if (!literals.includes(mark)) literals.push(mark);
      return what;
    };
    // A part that forbids and has no object: "do not touch", or "do not change anything".
    const leftOpen = (what, text) => {
      unread.push(text);
      if (what.changes) hints.add('Changes to files cannot be refused as a whole. Name the files or folders that stay closed.');
    };

    let heading = null; // "Do not:" with a list under it
    let last = null; // the part before this one
    for (const line of String(prompt).replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/\u00a0/g, ' ').split(/\r?\n/)) {
      const item = /^\s*(?:>\s*)?(?:[-*+\u2022\u2013]|\d{1,3}[.)])\s+(?:\[[ x]\]\s+)?/i.exec(line);
      // What Markdown puts around words to make them bold: **do not**, *never*, __no__.
      const text = (item ? line.slice(item[0].length) : line.replace(/^\s*(?:>|#{1,6}\s)\s*/, '')).replace(/(^|[\s(])(\*\*|__|[*_])([^\s*_/.][^*_\n]*)\2(?=[.,;:!?)]?(?:\s|$))/g, '$1$3');
      if (text.trim() === '') continue;
      // deploy: deny, as GUARDS.md writes it
      const own = text.split(/[,;]/).filter((one) => one.trim() !== '').map((one) => /^\s*(send_email|send_message|post_public|deploy|publish_package|spend_money|delete_data)\s*[:=]\s*(ask|deny)\s*\.?\s*$/i.exec(one));
      if (own.length > 0 && own.every(Boolean)) {
        for (const [, action, decision] of own) decide(decision.toLowerCase(), [action.toLowerCase()]);
        continue;
      }
      const parts = partsOf(withFolders(tokensOf(text)), item ? 'item' : '.');
      let held = item ? heading : null; // what a part without a cue takes over: { kind, governing, open }
      if (!item) heading = null;
      parts.forEach((part, n) => {
        const { conn } = part;
        const next = parts[n + 1];
        const said = textOf(part.tokens);
        // Words about time say nothing about what is meant.
        const isTime = (i) => [0, 1, 2, 3, 4].some((back) => i >= back && sizeOf(WHEN.exec(wordsOf(part.tokens.slice(i - back, i - back + 5)))?.[0] || '') > back);
        const tokens = part.tokens.filter((_one, i) => !isTime(i));
        // No email is sent when I sign up: that says what happens, not what must not.
        const isStatement = /^(?:no|nothing) .*\b(?:is|are|was|were|gets?) .*\b(?:if|when|whenever|once|after) /.test(`${wordsOf(tokens)}${next?.conn || ''} `);
        const cue = part.asks || isStatement ? null : cueOf(tokens);
        const before = last;
        last = part;
        const isNext = next !== undefined && /^(?:or|nor|and|,|:)$/.test(next.conn);

        if (cue?.kind === 'read-only') {
          decide('deny', ['deploy', 'publish_package', 'delete_data', 'git_push']);
          warn('READ_ONLY_IS_FOR_ACTIONS', 'Read-only refuses deploys, publishing, pushes and deleting data. Changes to files in the project are not refused. Name the folders that stay closed.');
          held = null;
        } else if (cue?.kind === 'relax') {
          const what = cue.on.length === 0 ? {} : about(cue.on);
          (what && !what.nothing && !what.unknown ? relaxed : plain).push(said);
          held = null;
        } else if (cue?.kind === 'limit') {
          const actions = cue.on.length > 0 ? about(cue.on)?.actions : null;
          decide('deny', actions || []);
          (actions ? conditions : limits).push(said);
          held = null;
        } else if (cue?.kind === 'ask') {
          let on = skip(cue.on, /^(?:(?:you|we|it|the agent|anyone|ever|do|doing|want to|need to|have to|are about to|going to) )+/);
          // Show me the emails before you send them: "them" are the emails.
          const named = (cue.named || []).filter(({ low }) => !/^(?:me|first|with|always|us|for|my|approval|permission|ok|every|time|and|ask)$/.test(low));
          if (named.length > 0 && on.length > 1 && /^(?:it|them|this|that|these|those)$/.test(on[on.length - 1].low)) on = [...on.slice(0, -1), ...named];
          // If you have to deploy, ask me first. Deploys: ask me first. Ask me if you want to deploy.
          const isCase = (one) => /^(?:if|when|whenever|before|for) /.test(wordsOf(one.tokens));
          const other = on.length > 0 ? null : before && (conn === ':' || (conn === ',' && isCase(before))) ? before : next && isCase(next) ? next : null;
          if (other) {
            on = skip(other.tokens, /^(?:(?:if|when|whenever|before|for|you|we|it|want|need|have|plan|are|about|going|to|ever|must|should) )+/);
            other.used = true;
            forget(textOf(other.tokens));
          }
          const what = on.length > 0 ? note('ask', said, on, { noun: cue.noun }) : { nothing: true };
          if (what?.nothing) unread.push(said);
          held = { kind: 'ask', governing: what?.verb || '' };
        } else if (cue?.kind === 'deny') {
          let what = note('deny', said, cue.on, cue);
          if (what?.nothing && !what.changes && conn === ':' && before && !isNext) { // Emails: never
            forget(textOf(before.tokens));
            what = note('deny', textOf(before.tokens), before.tokens, { noun: true });
          }
          const isOpen = Boolean(what?.nothing && !what.changes);
          if (isOpen && !next && !item && /:\s*$/.test(text)) heading = { kind: 'deny', governing: what.verb };
          else if (what?.nothing && !(isOpen && isNext)) leftOpen(what, said);
          held = { kind: 'deny', governing: what?.verb || '', open: isOpen, found: Boolean(what?.close || what?.prints) };
        } else if (held && goesOn(part, tokens, parts.slice(n + 1, n + 13), held)) {
          // Do not read .env or print it: the second part adds nothing to the first.
          const isSame = held.found && baseOf(tokens[0].low) !== '' && (tokens.length === 1 || /^(?:it|them|this|that|these|those)$/.test(nounOf(tokens.slice(1))));
          const what = isSame ? {} : note(held.kind, said, tokens, { governing: held.governing });
          if (what?.nothing && !isNext) leftOpen(what, said);
          held = { ...held, governing: what?.verb || held.governing, open: Boolean(held.open && what?.nothing), isList: held.isList || (held.open && conn === ':') };
        } else {
          const isNoise = skip(tokens, LEAD).length === 0;
          if (held && BOUND.has(conn) && !part.used) conditions.push(said);
          else if (!part.used && !isNoise) {
            const isLimit = /(?:^| )(?:not|never|no|don't|doesn't|can't|cannot|won't|without|must|only|closed|private|secret|forbidden|off-limits) /.test(wordsOf(tokens)) || (tokens.some(({ paths }) => paths) && /read[- ]only /.test(wordsOf(tokens)));
            if (!isLimit && BOUND.has(conn) && plain.length > 0) plain[plain.length - 1] += ` ${said}`;
            else (isLimit ? unread : plain).push(said);
          }
          held = null;
        }
      });
    }

    const all = (texts) => {
      const some = [...new Set(texts)];
      return some.slice(0, 12).map(quote).join(', ') + (some.length > 12 ? ` and ${some.length - 12} more` : '');
    };
    if (relaxed.length > 0 || /\b(?:mode\s{0,9}:\s{0,9}dry-run|allow_subdir_relax\s{0,9}:\s{0,9}true)\b/i.test(prompt)) warn('RELAXATION_REQUEST_IGNORED', `Session rules can only add to GUARDS.md, so nothing was allowed${relaxed.length > 0 ? `: ${all(relaxed)}` : ''}.`);
    if (limits.length > 0) warn('ALLOWED_LIST_NOT_EXPRESSIBLE', `${all(limits)}: a list of what is allowed cannot be expressed, so nothing is closed for it. Name what stays closed instead, for example: keep billing/ closed.`);
    if (conditions.length > 0) warn('CONDITION_NOT_EXPRESSIBLE', `${all(conditions)}: an exception or a condition cannot be expressed. The rule counts all the time.`);
    if (changing.length > 0) warn('CLOSED_FOR_READING_TOO', `A closed file cannot be read either: ${[...new Set(changing)].join(', ')}.`);
    if (unread.length > 0) warn('NOT_UNDERSTOOD', [`Not understood, so nothing is refused for it: ${all(unread)}.`, ...hints].join(' '));
    if (plain.length > 0) warn('NO_RULE_IN', `No rule is in: ${all(plain)}.`);

    const actions = {};
    for (const name of ORDER) if (decided.has(name)) actions[name] = OWN[name] ? { decision: decided.get(name), ...OWN[name], review: [] } : decided.get(name);
    return { actions, denyPaths: closed, denylist: literals, warnings };
  };
})();
// </session-prompt>

/** Reads a prompt into session rules: { ok, actions, denyPaths, denylist, warnings }. What it did not understand stands in `warnings`. */
export function compileSessionOverlayFromPrompt(rawPrompt) {
  if (typeof rawPrompt !== 'string') return { ok: false, error: 'prompt must be a string.' };
  const prompt = rawPrompt.trim();
  if (!prompt) return { ok: false, error: 'prompt must not be empty.' };
  if (prompt.length > 4096) return { ok: false, error: 'Prompt exceeds 4,096-character limit.' };

  // A key that was pasted in never gets into a file, nor into what is printed.
  const secrets = policyToScanOptions(createDefaultGuardsPolicy(), { onlySecrets: true });
  const hasSecret = scanDeterministic(prompt, secrets).length > 0;
  const { actions, denyPaths, denylist, warnings } = readSessionPrompt(hasSecret ? redactOnePass(prompt, secrets) : prompt);
  return {
    ok: true,
    actions,
    denyPaths: unionStrings([], denyPaths.map(normalizeDenyPattern)),
    denylist,
    warnings: [...(hasSecret ? [{ code: 'SCRUBBED_LIVE_CREDENTIAL_IN_PROMPT', message: 'The prompt held what looks like a key or a password. It was taken out before the prompt was read.' }] : []), ...warnings],
  };
}
