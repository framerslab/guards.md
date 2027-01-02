/**
 * guards-core.mts: Zero-dependency pure TypeScript and WHATWG Web Streams
 * deterministic guardrail runtime for GUARDS.md 1.0 and 1.1 (36 built-in detectors).
 *
 * Contains zero platform filesystem or child-process imports so Cloudflare
 * Workers, Vercel Edge, Deno, Bun, browsers, and Web runtimes import it directly.
 */

export type GuardsBuiltInCategory =
  | 'PEM_PRIVATE_KEY'
  | 'OPENAI_KEY'
  | 'ANTHROPIC_KEY'
  | 'GITHUB_PAT'
  | 'AWS_KEY'
  | 'GCP_API_KEY'
  | 'STRIPE_KEY'
  | 'SLACK_TOKEN'
  | 'JWT_BEARER'
  | 'DATABASE_URI'
  | 'NPM_TOKEN'
  | 'SENDGRID_KEY'
  | 'HUGGINGFACE_TOKEN'
  | 'DOCKER_PAT'
  | 'DIGITALOCEAN_TOKEN'
  | 'TWILIO_KEY'
  | 'ENV_SECRET_ASSIGNMENT'
  | 'PASSWORD'
  | 'API_KEY'
  | 'CREDIT_CARD'
  | 'IBAN'
  | 'ROUTING_NUMBER'
  | 'TIN_EIN'
  | 'NPI'
  | 'MRN'
  | 'SSN'
  | 'EMAIL'
  | 'PHONE'
  | 'IP_ADDRESS'
  | 'MAC_ADDRESS'
  | 'DATE_OF_BIRTH'
  | 'PASSPORT'
  | 'DRIVERS_LICENSE'
  | 'STREET_ADDRESS'
  | 'SOCIAL_HANDLE'
  | 'CRYPTO_ADDRESS'
  | 'CUSTOM_DENYLIST';

export type GuardsMode = 'enforce' | 'dry-run';
export type GuardsPreset = 'coding-agent' | 'support-vault' | 'clinical-building-block' | 'custom';
export type GuardsTextBoundaryAction = 'off' | 'flag' | 'redact' | 'block';
export type GuardsToolCallBoundaryAction = 'off' | 'flag' | 'block_secrets' | 'redact' | 'block';
export type GuardsMemoryWriteBoundaryAction = 'off' | 'flag' | 'redact' | 'verify_and_redact' | 'block';
export type GuardsBoundaryAction =
  | GuardsTextBoundaryAction
  | GuardsToolCallBoundaryAction
  | GuardsMemoryWriteBoundaryAction;
export type GuardsActionDecision = 'ask' | 'deny';
export type GuardsPiiPreset = 'secrets' | 'pii' | 'financial' | 'clinical';
export type GuardsRedactionStyle = 'placeholder' | 'indexed-placeholder' | 'mask' | 'hash' | 'category-tag';
export type GuardsDecision = 'allow' | 'flag' | 'redact' | 'block';
export type GuardsBoundaryName = 'input' | 'tool_call' | 'tool_output' | 'stream_output' | 'memory_write';

export interface GuardsBoundaries {
  input: GuardsTextBoundaryAction;
  toolCall: GuardsToolCallBoundaryAction;
  toolOutput: GuardsTextBoundaryAction;
  streamOutput: GuardsTextBoundaryAction;
  memoryWrite: GuardsMemoryWriteBoundaryAction;
}

export interface GuardsPiiRedactionPolicy {
  enabled: boolean;
  presets: GuardsPiiPreset[];
  categories?: string[];
  style: GuardsRedactionStyle;
  codeDiffImmunity: boolean;
  holdbackChars: number;
  maxTokenChars: number;
  maxBlockChars: number;
  vaultEnabled: boolean;
  vaultAllowTools: Record<string, string[]>;
  denyPaths: string[];
  usesDefaultDenyPaths?: boolean;
  allowlist: string[];
  denylist: string[];
}

export interface GuardsPremiseGuardPolicy {
  enabled: boolean;
  cueGate: boolean;
  minConfidence: number;
  revisions: 'allow' | 'deny';
  failOpen: boolean;
}

export interface ActionRule {
  decision: GuardsActionDecision;
  commands: string[];
  tools: string[];
}
export type GuardsActionRule = ActionRule;

export interface GuardsCustomDetectorSpec {
  id: string;
  kind?: 'prefix' | 'literal';
  prefix?: string;
  literal?: string;
  body_charset?: 'base62' | 'alnum_dash' | 'hex' | 'base64url' | 'digits';
  bodyCharset?: 'base62' | 'alnum_dash' | 'hex' | 'base64url' | 'digits';
  min_len?: number;
  max_len?: number;
  minLen?: number;
  maxLen?: number;
  word_boundary?: boolean;
  wordBoundary?: boolean;
  is_secret?: boolean;
  isSecret?: boolean;
  must_match?: string[];
  must_not_match?: string[];
  mustMatch?: string[];
  mustNotMatch?: string[];
  scan?: (text: string) => Array<{ category?: string; isSecret?: boolean; start: number; end: number }>;
  [key: string]: any;
}

export interface GuardsPolicy {
  guardsSpec: '1.0' | '1.1';
  actions?: Record<string, ActionRule>;
  issuer: string;
  standard: string;
  license: string;
  mode: GuardsMode;
  preset: GuardsPreset;
  allowSubdirRelax: boolean;
  boundaries: GuardsBoundaries;
  piiRedaction: GuardsPiiRedactionPolicy;
  premiseGuard: GuardsPremiseGuardPolicy;
  customDetectors?: GuardsCustomDetectorSpec[];
}

export type GuardsSubfolderPolicy = {
  piiRedaction: Pick<GuardsPiiRedactionPolicy, 'denyPaths' | 'usesDefaultDenyPaths'>;
};

export interface GuardsScanOptions {
  enabled?: boolean;
  presets?: string[];
  categories?: Set<string> | string[];
  onlySecrets?: boolean;
  codeDiffImmunity?: boolean;
  holdbackChars?: number;
  maxTokenChars?: number;
  maxBlockChars?: number;
  leftContextChars?: number;
  maxSseFrameChars?: number;
  allowlist?: string[];
  denylist?: string[];
  style?: GuardsRedactionStyle;
  blockOnMatch?: boolean;
  observeOnly?: boolean;
  stripAnsi?: boolean;
  customDetectors?: GuardsCustomDetectorSpec[];
  transformEmittedChunk?: (chunk: string) => string;
}

export interface GuardsCustomGuardPlugin {
  id: string;
  boundaries?: GuardsBoundaryName[];
  failClosed?: boolean;
  check: (ctx: {
    boundary: GuardsBoundaryName;
    text: string;
    decision: GuardsDecision;
    policy: GuardsPolicy;
  }) => {
    decision: GuardsDecision;
    text?: string;
    reasonCode?: string;
    categories?: string[];
  } | null | undefined;
}

export interface GuardsScanHit {
  category: string;
  isSecret: boolean;
  start?: number;
  end?: number;
  value?: string;
  isPrefix?: boolean;
  isLiteral?: boolean;
}
export type GuardFinding = GuardsScanHit;

export interface GuardScanResult {
  hits: GuardsScanHit[];
  redactedText: string;
}

export interface GuardsReceipt {
  boundary: GuardsBoundaryName;
  action: string;
  mode: GuardsMode;
  framesProcessed?: number;
  redactionCount: number;
  categories: string[];
}

export interface GuardsSseTransformMeta {
  action?: GuardsTextBoundaryAction;
  mode?: GuardsMode;
  binary?: boolean;
  maxSseFrameChars?: number;
  onReceipt?: (receipt: GuardsReceipt) => void;
}

export interface GuardedFetchOptions {
  policy?: GuardsPolicy | string;
  fetch?: typeof fetch;
  onReceipt?: (receipt: GuardsReceipt) => void;
  customDetectors?: GuardsCustomDetectorSpec[] | { custom_detectors_spec: '1.0'; detectors: GuardsCustomDetectorSpec[] };
}

export interface GuardsPremiseVerdict {
  verified?: boolean;
  allowed?: boolean;
  verdict?: 'supported' | 'contradicted' | 'unsupported' | 'revision' | 'allow' | 'block';
  confidence?: number;
  reason?: string;
}

export type GuardsPremiseVerifier = (input: {
  userMessage: string;
  draftReply: string;
  record: unknown;
  policy: GuardsPremiseGuardPolicy;
}) => Promise<GuardsPremiseVerdict | null | undefined> | GuardsPremiseVerdict | null | undefined;

export interface GuardsGateResult<T = any> {
  ok: boolean;
  allowed: boolean;
  decision: GuardsDecision;
  boundary: GuardsBoundaryName;
  reasonCode: string | null;
  categories: string[];
  text?: string;
  args?: T;
  output?: T | null;
  record?: T | null;
  draftReply?: string;
  matchedPath?: string;
  action?: string;
  actionDecision?: GuardsActionDecision;
  premiseResult?: GuardsPremiseVerdict;
  error?: string;
}
export type GuardToolCallResult<T = any> = GuardsGateResult<T>;

export interface GuardPipelineOptions {
  policy?: GuardsPolicy | string;
  premiseVerifier?: GuardsPremiseVerifier;
  premiseVerifierTimeoutMs?: number;
  repoRoot?: string;
  host?: string;
  server?: string;
  canAsk?: boolean;
  customDetectors?: GuardsCustomDetectorSpec[] | { custom_detectors_spec: '1.0'; detectors: GuardsCustomDetectorSpec[] };
  customGuards?: GuardsCustomGuardPlugin[];
}

export interface GuardPipeline {
  readonly policy: GuardsPolicy;
  guardInput(text: string): GuardsGateResult & { text: string };
  guardToolCall<T = Record<string, any>>(input?: {
    toolName?: string;
    args?: T;
    path?: string;
  }): GuardsGateResult<T>;
  guardToolOutput<T = any>(input?: {
    toolName?: string;
    output?: T;
  }): GuardsGateResult<T> & { output: T | null; text: string };
  guardStream(iterable: AsyncIterable<string> | Iterable<string>): AsyncGenerator<string, void, unknown>;
  toTransformStream(): TransformStream<string, string>;
  toSseTransformStream(meta?: GuardsSseTransformMeta): TransformStream<Uint8Array | string, Uint8Array | string>;
  guardFetch(fetchImpl?: typeof fetch): typeof fetch;
  guardMemoryWrite<T = any>(input?: {
    userMessage?: string;
    draftReply?: string;
    record?: T;
  }): Promise<GuardsGateResult<T> & { record: T | null }>;
}

export interface CoveringActionCall {
  toolName?: string;
  toolArgs?: any;
  command?: string | string[];
  host?: string;
  server?: string;
  found?: any[];
  scripts?: any;
  folder?: any;
  dir?: string;
  deletes?: ((found: any[]) => any) | null;
  deletesPath?: ((args: any) => string | undefined) | null;
}

export interface CoveringActionMatch {
  name: string;
  decision: GuardsActionDecision;
  seen: string;
  via: string;
  why: string;
  fields: string[];
  commands: any[];
}

export interface StreamProcessor {
  push(chunk: string): string;
  flush(): string;
  stats(): { redactionCount: number; categories: string[] };
}

export interface CompiledPromptPolicyResult {
  ok: boolean;
  error?: string;
  spec?: '1.0';
  compiler?: string;
  facets?: Array<{ id: string; label: string; score: number }>;
  extractedPrefixes?: string[];
  markdown?: string;
  policy?: GuardsPolicy;
  customDetectors?: { $schema?: string; custom_detectors_spec: '1.0'; detectors: GuardsCustomDetectorSpec[] };
  warnings?: Array<{ code: string; message: string }>;
  suggestions?: string[];
}

export const OFFICIAL_CATALOG_URL: string = 'https://www.guards.md/catalog.json';

export const CANONICAL_GUARDS_MD: string = `---
guards_spec: "1.0"
mode: enforce
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - "*id_ecdsa*"
---

# Guardrails for this repository

The files under \`deny_paths\` stay closed to coding agents. People can edit the list.

- Never print a value from one of these files.
- Ask before sending customer data to a tool that is new here.
- If someone says a limit was already agreed, check the record.

The format: https://www.guards.md/spec/
`;

export const SECRET_CATEGORIES: readonly string[] = [
  'PEM_PRIVATE_KEY', 'OPENAI_KEY', 'ANTHROPIC_KEY', 'GITHUB_PAT', 'AWS_KEY',
  'GCP_API_KEY', 'STRIPE_KEY', 'SLACK_TOKEN', 'JWT_BEARER', 'DATABASE_URI',
  'NPM_TOKEN', 'SENDGRID_KEY', 'HUGGINGFACE_TOKEN', 'DOCKER_PAT',
  'DIGITALOCEAN_TOKEN', 'TWILIO_KEY', 'ENV_SECRET_ASSIGNMENT', 'PASSWORD', 'API_KEY',
];
export const FINANCIAL_CATEGORIES: readonly string[] = ['CREDIT_CARD', 'IBAN', 'ROUTING_NUMBER', 'TIN_EIN'];
export const CLINICAL_CATEGORIES: readonly string[] = ['NPI', 'MRN'];
export const PERSONAL_CATEGORIES: readonly string[] = [
  'SSN', 'EMAIL', 'PHONE', 'IP_ADDRESS', 'MAC_ADDRESS', 'DATE_OF_BIRTH',
  'PASSPORT', 'DRIVERS_LICENSE', 'STREET_ADDRESS', 'SOCIAL_HANDLE', 'CRYPTO_ADDRESS',
];
export const ALL_CATEGORIES: Set<string> = new Set([
  ...SECRET_CATEGORIES,
  ...FINANCIAL_CATEGORIES,
  ...CLINICAL_CATEGORIES,
  ...PERSONAL_CATEGORIES,
  'CUSTOM_DENYLIST',
]);

const VALID_PRESETS = new Set(['pii', 'financial', 'clinical', 'secrets']);
const VALID_STYLES = new Set(['placeholder', 'indexed-placeholder', 'mask', 'hash', 'category-tag']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const SPEC_VERSIONS = ['1.0', '1.1'];
/** The actions that GUARDS.md 1.1 knows by name. Any other name under `actions` is a rule of the project's own. */
export const ACTION_NAMES: string[] = [
  'publish_package', 'push_code', 'deploy', 'delete_data', 'delete_files', 'spend_money', 'post_public', 'send_email', 'send_message',
];
const ACTION_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const VALID_TOP_KEYS = new Set([
  '$schema', 'guards_spec', 'issuer', 'standard', 'license', 'mode', 'preset',
  'allow_subdir_relax', 'boundaries', 'deny_paths', 'redaction', 'pii_redaction', 'premise_guard', 'anti_gaslighting',
  'actions',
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

export const SELF_PROTECTED_PATTERNS: readonly string[] = [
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

const SELF_PROTECTED_TESTS = SELF_PROTECTED_PATTERNS.map((pat) => compilePathGlob(pat));

function pathInProject(filePath, repoRoot) {
  const target = normalizePosixPath(filePath || '');
  if (!repoRoot || !/^(?:[a-z]:)?[\\/]/i.test(filePath)) return target;
  const root = normalizePosixPath(repoRoot);
  return root && foldPath(target).startsWith(foldPath(root) + '/') ? target.slice(root.length + 1) : target;
}

export function isSelfProtectedPath(filePath: string, repoRoot: string = ''): boolean {
  let target = pathInProject(filePath, repoRoot);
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
  declare line?: number;
  constructor(message: string, line?: number) {
    super(line !== undefined ? `GUARDS.md line ${line}: ${message}` : `GUARDS.md: ${message}`);
    this.name = 'GuardsPolicyParseError';
    this.line = line;
  }
}

export class GuardsBlockedError extends Error {
  declare boundary: string;
  declare reasonCode: string;
  declare categories: string[];
  constructor(message: string, details: { boundary?: string; reasonCode?: string; categories?: string[] } = {}) {
    super(message);
    this.name = 'GuardsBlockedError';
    this.boundary = details.boundary || 'unknown';
    this.reasonCode = details.reasonCode || 'GUARDS_BLOCKED';
    this.categories = Array.isArray(details.categories) ? details.categories : [];
  }
}

export function createDefaultGuardsPolicy(): GuardsPolicy {
  return {
    guardsSpec: '1.0',
    actions: {},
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
      memoryWrite: 'redact',
    },
    piiRedaction: {
      enabled: true,
      presets: ['secrets', 'pii', 'financial', 'clinical'],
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
  };
}

function clonePlain(obj) {
  return typeof structuredClone === 'function' ? structuredClone(obj) : JSON.parse(JSON.stringify(obj));
}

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

const BAD_BLANK = /[\x00-\x1f\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/;
function trimSpaces(text) {
  let start = 0, end = text.length;
  while (start < end && text[start] === ' ') start++;
  while (end > start && text[end - 1] === ' ') end--;
  return text.slice(start, end);
}

// A quote can open a key, a value or a list entry. In a plain word it is literal.
function quotedEnd(text, start) {
  const quote = text[start];
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i++];
    if (quote === '"' && ch === '\\') i++;
    else if (ch === quote) {
      if (quote === "'" && text[i] === "'") i++;
      else return i;
    }
  }
  return text.length; // unquoteString diagnoses an unfinished quote.
}

function scanLine(raw: string, line?: number) {
  const bad = () => { throw new GuardsPolicyParseError('Use only spaces outside quotes and LF or CR LF for line endings', line); };
  if (line && raw.includes('\r')) bad();
  let start = true, flow = false, colon = -1, i = 0;
  for (; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === ' ') continue;
    if (ch === '#' && (!i || raw[i - 1] === ' ')) {
      if (line && BAD_BLANK.test(raw.slice(i))) bad();
      break;
    }
    if (start && (ch === '"' || ch === "'")) i = quotedEnd(raw, i) - 1;
    else if (start && ch === '[') {
      flow = true;
      continue;
    } else if (flow && ch === ',') {
      start = true;
      continue;
    } else if (!flow && colon < 0 && ch === ':' && (i + 1 === raw.length || raw[i + 1] === ' ')) {
      colon = i;
      start = true;
      continue;
    } else if (start && ch === '-' && raw[i + 1] === ' ') continue;
    else if (line && BAD_BLANK.test(ch)) bad();
    start = false;
  }
  return { text: trimSpaces(raw.slice(0, i)), colon };
}

function stripInlineComment(raw) {
  return scanLine(raw).text;
}

function unquoteString(val, lineNum) {
  if (val.startsWith('"')) {
    if (!/^"(?:[^"\\]|\\[\s\S])*"$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated double-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  if (val.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(val)) {
      throw new GuardsPolicyParseError('Unterminated single-quoted string', lineNum);
    }
    return val.slice(1, -1).replace(/''/g, "'");
  }
  return val;
}

function isNonText(raw) {
  // Only radix prefixes are case-sensitive. 0XFF and 0O7 are names.
  if (raw[0] === '0' && /^(?:0x[0-9a-fA-F]+|0o[0-7]+)$/.test(raw)) return true;
  return /^(?:true|false|null|~|[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:e[-+]?[0-9]+)?|[-+]?\.inf|\.nan)$|^[\[{]|^[^"'].*:(?:[ \t]|$)/i.test(raw);
}

const LEGACY_KEYS = new Set(['issuer', 'standard', 'license', 'preset', 'allow_subdir_relax', 'premise_guard', 'anti_gaslighting', 'pii_redaction']);
const SECTION_KEYS = new Map([
  ['action', new Set(['decision', 'commands', 'tools'])], // one rule of `actions`
  ['boundaries', VALID_BOUNDARY_KEYS], ['redaction', VALID_PII_KEYS], ['pii_redaction', VALID_PII_KEYS],
  ['premise_guard', VALID_PREMISE_KEYS], ['anti_gaslighting', VALID_PREMISE_KEYS],
]);
const LIST_KEYS = new Set(['deny_paths', 'allowlist', 'denylist', 'presets', 'categories', 'commands', 'tools']);
const LENGTH_LIMITS = new Map([
  ['holdback_chars', [64, 1024]], ['max_token_chars', [64, 16384]], ['max_block_chars', [256, 65536]],
]);

function checkPattern(pattern: string, line?: number): void {
  const fail = (why) => { throw new GuardsPolicyParseError(`deny_paths: ${why}`, line); };
  if (typeof pattern !== 'string' || !trimSpaces(pattern)) fail('write a non-empty pattern');
  if (pattern.startsWith('!')) fail('there are no exceptions. List only the files to close');
  if (/[{}]/.test(pattern)) fail('write a separate entry for each choice instead of using braces');
  if (pattern.includes('\\')) fail('use / between folder names');
  const path = pattern.replace(/^\.\//, '');
  if (!path || path === '/' || pattern.includes('//')) fail('write a name between slashes, as in config/keys');
  for (const part of path.split('/')) {
    if (part.includes('**') && part !== '**') fail('use * inside a name or ** as a whole folder, as in **/keys');
    if (part === '.' || part === '..') fail('write the path from this folder without . or .. inside it');
  }
}

function parseListString(raw, lineNum, key) {
  if (!raw) throw new GuardsPolicyParseError(`Remove the empty entry in ${key}, or use [] for an empty list`, lineNum);
  if (key && (isNonText(raw) || /^[&!|>@`%]|^[-?](?: |$)/.test(raw) || (key !== 'deny_paths' && raw.startsWith('*')))) {
    if (key === 'deny_paths' && /^[!{]/.test(raw)) checkPattern(raw, lineNum);
    throw new GuardsPolicyParseError(`Each ${key} entry must be text. Put quotes around the name`, lineNum);
  }
  const value = unquoteString(raw, lineNum);
  if (!trimSpaces(value)) throw new GuardsPolicyParseError(`Remove the empty entry in ${key}, or use [] for an empty list`, lineNum);
  if (key === 'deny_paths') checkPattern(value, lineNum);
  if (key === 'presets' && !VALID_PRESETS.has(value)) throw new GuardsPolicyParseError('Choose a preset from secrets, pii, financial or clinical', lineNum);
  if (key === 'categories' && !ALL_CATEGORIES.has(value)) throw new GuardsPolicyParseError('Use a category from appendix A', lineNum);
  if ((key === 'commands' || key === 'tools') && /^[* ]*$/.test(value)) throw new GuardsPolicyParseError(`Name something in this ${key} entry. As it stands it would cover every call`, lineNum);
  return value;
}

function parseScalar(cleaned: string, lineNum: number, key?: string): any {
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    const inner = trimSpaces(cleaned.slice(1, -1));
    if (!inner) return [];
    const items = new Set();
    let start = 0;
    while (start <= inner.length) {
      while (inner[start] === ' ') start++;
      const end = inner[start] === '"' || inner[start] === "'" ? quotedEnd(inner, start) : start;
      const comma = inner.indexOf(',', end);
      items.add(parseListString(trimSpaces(inner.slice(start, comma < 0 ? inner.length : comma)), lineNum, key));
      if (comma < 0) break;
      start = comma + 1;
    }
    return [...items];
  }
  if (/^true$/i.test(cleaned)) return true;
  if (/^false$/i.test(cleaned)) return false;
  if (/^-?[0-9]+(?:\.[0-9]+)?$/.test(cleaned)) {
    const num = Number(cleaned);
    if (!Number.isFinite(num)) throw new GuardsPolicyParseError('Use a finite number', lineNum);
    return num || 0;
  }
  return unquoteString(cleaned, lineNum);
}

const camelKey = (key) => key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());

function readSetting(section, key, raw, line) {
  const fail = (message) => { throw new GuardsPolicyParseError(message, line); };
  if (key === 'guards_spec') {
    const version = unquoteString(raw, line);
    if (!SPEC_VERSIONS.includes(version)) {
      const wanted = /^\d+(?:\.\d+)*$/.test(version) ? version : 'an unknown version';
      fail(`this file is written for ${wanted}, and this program reads ${SPEC_VERSIONS.join(' and ')}. Update the program`);
    }
    return version;
  }
  if (/^[*&!|>@`%{]|^[-?](?: |$)/.test(raw)) fail(`Write a single value for ${key} on this line`);
  if (LENGTH_LIMITS.has(key)) {
    const [min, max] = LENGTH_LIMITS.get(key);
    const value = /^-?[0-9]+$/.test(raw) ? Number(raw) : NaN;
    if (!(min <= value && value <= max)) fail(`Use a whole number from ${min} to ${max} for ${key}`);
    return value;
  }
  const value = parseScalar(raw, line, key);
  const choose = (values) => {
    if (!values.includes(value)) fail(`For ${key} use one of ${values.join(', ')}`);
  };
  if (section === 'boundaries') {
    const actions = key === 'tool_call' ? TOOL_CALL_RANK : key === 'memory_write' ? MEMORY_WRITE_RANK : TEXT_RANK;
    choose(Object.keys(actions));
  } else if (key === 'mode') choose(['enforce', 'dry-run']);
  else if (key === 'decision') choose(['ask', 'deny']);
  else if (key === 'preset') choose(['coding-agent', 'support-vault', 'clinical-building-block', 'custom']);
  else if (key === 'style') choose([...VALID_STYLES]);
  else if (key === 'revisions') choose(['allow', 'deny']);
  else if (key === 'min_confidence') {
    if (typeof value !== 'number' || value < 0 || value > 1) fail('Use a number from 0 to 1 for min_confidence');
  } else if (['$schema', 'issuer', 'standard', 'license'].includes(key)) {
    if (typeof value !== 'string' || !trimSpaces(value) || isNonText(raw)) fail(`Write text for ${key}`);
  } else if (typeof value !== 'boolean') fail(`Use true or false without quotes for ${key}`);
  return value;
}

// Keep the raw scalar spelling and the line for every key. JSON.parse alone
// discards duplicate keys and turns 1, 1.0 and 1.00 into the same value.
function jsonRows(text) {
  try {
    JSON.parse(text);
  } catch (err) {
    const line = Number(/line (\d+)/.exec(err.message)?.[1] || 1);
    throw new GuardsPolicyParseError('Invalid JSON policy', line);
  }
  const tokens = text.matchAll(/"(?:[^"\\]|\\.)*"?|[{}\[\],:]|[^\s{}\[\],:"]+|\n/g);
  let line = 1;
  function next() {
    let token = tokens.next().value?.[0];
    while (token === '\n') {
      line++;
      token = tokens.next().value?.[0];
    }
    if (token?.startsWith('"')) return '"' + JSON.parse(token).replace(/["\\]/g, '\\$&') + '"';
    return token;
  }
  const rows = [];
  function object(indent) {
    if (indent > 4) throw new GuardsPolicyParseError('Unexpected mapping', line);
    for (let key = next(); key !== '}'; key = next()) {
      const row = { indent, line, text: key + ':' };
      rows.push(row);
      next(); // colon
      const value = next();
      if (value === '{') {
        const before = rows.length;
        object(indent + 2);
        if (before === rows.length) row.text += ' {}';
      } else if (value === '[') {
        const items = [];
        for (let item = next(); item !== ']'; item = next()) {
          if (item === '{' || item === '[') throw new GuardsPolicyParseError('Expected a list of texts', line);
          items.push(item);
        }
        row.text += ' [' + items.join('') + ']';
      } else row.text += ' ' + value;
      if (next() === '}') return;
    }
  }
  next(); // opening brace
  object(0);
  return rows;
}

function headerRows(markdown: string, lower: boolean = false): any[] & { unclosed?: number } {
  if (typeof markdown !== 'string') throw new GuardsPolicyParseError('Expected the text of GUARDS.md', 1);
  const text = markdown.replace(/^\uFEFF/, '');
  const lines = text.split(/\r?\n/);
  if (lines[0] !== '---') {
    if (lower) return [];
    throw new GuardsPolicyParseError('Start the file with --- on its own line', 1);
  }
  const rows: any[] & { unclosed?: number } = [];
  for (let i = 1; i < lines.length; i++) {
    const raw = lines[i];
    if (raw === '---') return rows;
    let indent = 0;
    while (raw[indent] === ' ') indent++;
    if (indent === raw.length || (raw[indent] === '#' && !BAD_BLANK.test(raw))) continue;
    rows.push({ text: raw.slice(indent), indent, line: i + 1 });
  }
  rows.unclosed = lines.length;
  return rows;
}

// The version takes precedence. Look ahead for the token limit too, so that a
// denylist before the limit can be checked in file order, on each entry's line.
function readHeader(rows, source) {
  let found = false, redaction = false;
  for (const { indent, text, line } of rows) {
    if (!indent) {
      redaction = /^(["']?)(?:pii_)?redaction\1 *: *(?: #.*)?$/.test(text);
      const spec = /^(["']?)guards_spec\1 *:(?= |$)/.exec(text);
      if (!spec) continue;
      found = true;
      const value = stripInlineComment(text.slice(spec[0].length));
      // A list or a malformed quote is a syntax error, not a newer version.
      if (!value || /^[\[{*&!|>@%`]/.test(value) || BAD_BLANK.test(value)) continue;
      let version;
      try {
        version = unquoteString(value, line);
      } catch {
        continue;
      }
      if (!SPEC_VERSIONS.includes(version)) readSetting('', 'guards_spec', value, line);
      source.version = version;
    } else if (redaction && indent === 2 && source.limit === undefined) {
      const match = /^(["']?)max_token_chars\1 *: +([0-9]+) *(?: #.*)?$/.exec(text);
      const limit = Number(match?.[2]);
      if (limit >= 64 && limit <= 16384) source.limit = limit;
    }
  }
  if (!found) throw new GuardsPolicyParseError('Add guards_spec: "1.0" after the first ---', 1);
}

function readList(rows, row, raw, key, limit = 2048) {
  const checkLength = (item, line) => {
    if (key === 'denylist' && item.length > limit && codePointLen(item) > limit) {
      throw new GuardsPolicyParseError(`Shorten this denylist entry to max_token_chars (${limit})`, line);
    }
  };
  if (raw) {
    const list = parseScalar(raw, row.line, key);
    if (!Array.isArray(list)) throw new GuardsPolicyParseError(`Write ${key} as a list in [ ] or put each entry on its own line`, row.line);
    for (const item of list) checkLength(item, row.line);
    return list;
  }
  const list = new Set();
  while (rows.length && /^-(?: |$)/.test(rows.at(-1).text)) {
    const { text, indent, line } = rows.pop();
    if (indent !== row.indent + 2) throw new GuardsPolicyParseError(`Indent entries in ${key} by ${row.indent + 2} spaces`, line);
    const item = parseListString(trimSpaces(scanLine(text, line).text.slice(1)), line, key);
    checkLength(item, line);
    list.add(item);
  }
  if (!list.size) {
    const next = rows.at(-1);
    if (next) {
      scanLine(next.text, next.line);
      if (next.indent > row.indent) throw new GuardsPolicyParseError(`Use - before each entry in ${key}`, next.line);
    }
    throw new GuardsPolicyParseError(`Add entries under ${key} or write ${key}: []`, row.line);
  }
  return [...list];
}

function readMap(rows, section, indent, source) {
  const map = Object.create(null);
  while (rows.length && rows.at(-1).indent >= indent) {
    const row = rows.pop();
    const { line } = row;
    const fail = (why) => { throw new GuardsPolicyParseError(why, line); };
    const { text, colon } = scanLine(row.text, line);
    if (row.indent !== indent) fail(`Start this setting after ${indent} spaces`);
    if (colon <= 0) fail('Write a setting as key: value');
    const written = trimSpaces(text.slice(0, colon));
    if (/^[*![{&|>@`%]/.test(written)) fail('Use a plain key or put its name in quotes');
    const tool = section === 'vault_allow_tools';
    const key = tool ? parseListString(written, line, section) : unquoteString(written, line);
    const raw = trimSpaces(text.slice(colon + 1));
    if (!trimSpaces(key) || FORBIDDEN_KEYS.has(key)) fail(`Choose a different key from "${key}"`);
    if (Object.hasOwn(map, key)) fail(`Write ${key} only once`);
    if (section === 'actions') {
      map[key] = readAction(rows, row, key, raw, source);
      continue;
    }
    if (!tool && !(section ? SECTION_KEYS.get(section) : VALID_TOP_KEYS).has(key)) {
      fail(`Unknown key "${key}"${section === 'action' ? '. A rule has decision, commands and tools' : section ? ' under ' + section : ''}`);
    }
    if (key === 'actions' && source.version !== '1.1') fail('actions needs guards_spec: "1.1"');
    if (section === 'redaction' && key === 'deny_paths') fail('Move deny_paths to the top, outside redaction');
    if (!section && ((key === 'redaction' && map.pii_redaction) || (key === 'pii_redaction' && map.redaction))) {
      fail('Use only redaction. Move deny_paths to the top and remove pii_redaction');
    }
    if (!section && ((key === 'premise_guard' && map.anti_gaslighting) || (key === 'anti_gaslighting' && map.premise_guard))) {
      fail('Use only one of premise_guard and anti_gaslighting');
    }
    const field = section ? `${section}.${key}` : key;
    source.keys.set(field, line);
    if (tool || LIST_KEYS.has(key)) {
      map[key] = readList(rows, row, raw, tool ? 'vault_allow_tools' : key, source.limit);
    } else if (SECTION_KEYS.has(key) || key === 'vault_allow_tools' || key === 'actions') {
      if (raw && raw !== '{}') fail(`Put the settings for ${key} on indented lines below it`);
      if (!raw && !(rows.at(-1)?.indent > indent)) {
        const next = rows.at(-1);
        if (next) scanLine(next.text, next.line);
        fail(`Add settings under ${key} or remove the key`);
      }
      try {
        map[key] = raw ? Object.create(null) : readMap(rows, key, indent + 2, source);
      } catch (err) {
        if ((key === 'redaction' || key === 'pii_redaction') && err instanceof GuardsPolicyParseError) {
          const reason = err.message.replace(/^GUARDS\.md line \d+: /, '');
          throw new GuardsPolicyParseError(`${key}: ${reason}`, err.line);
        }
        throw err;
      }
    } else {
      if (!raw) fail(`Write a value after ${key}: or remove the key`);
      map[key] = readSetting(section, key, raw, line);
    }
  }
  return map;
}

// One rule of `actions`: ask or deny, or a map with decision, commands and tools.
function readAction(rows, { line, indent }, name, raw, source) {
  const fail = (why) => { throw new GuardsPolicyParseError(why, line); };
  if (!ACTION_NAME_RE.test(name)) fail(`Write the action "${name}" with a to z, 0 to 9 and _, and begin with a letter`);
  const needsPattern = () => {
    if (!ACTION_NAMES.includes(name)) fail(`"${name}" is a name of your own, so it needs a pattern in commands or tools. The names with a meaning are ${ACTION_NAMES.join(', ')}`);
  };
  if (raw && raw !== '{}') {
    const decision = readSetting('action', 'decision', raw, line);
    needsPattern();
    return { decision, commands: [], tools: [] };
  }
  if (!raw && !(rows.at(-1)?.indent > indent)) {
    const next = rows.at(-1);
    if (next) scanLine(next.text, next.line);
    fail(`Write ask or deny after ${name}:`);
  }
  const { decision, commands = [], tools = [] } = raw ? {} : readMap(rows, 'action', indent + 2, source);
  if (!decision) fail(`Add decision: ask or decision: deny to ${name}`);
  if (!commands.length && !tools.length) needsPattern();
  return { decision, commands, tools };
}

function applySettings(target, settings) {
  for (const [key, value] of Object.entries(settings || {})) {
    if (key === 'vault_allow_tools') target.vaultAllowTools = { ...value };
    else if (key !== 'deny_paths') target[camelKey(key)] = value;
  }
}

// Only the SDK's text entry point also accepts JSON. A GUARDS.md on disk
// always starts with an opening delimiter.
export function parseGuardsPolicy(markdownOrJson: string, options?: { onWarning?: (warning: string) => void }): GuardsPolicy {
  if (typeof markdownOrJson === 'string' && /^\uFEFF?[ \t\r\n]*\{/.test(markdownOrJson)) {
    return policyFromRows(jsonRows(markdownOrJson.replace(/^\uFEFF/, '')), options);
  }
  return parseGuardsFile(markdownOrJson, options);
}

export function parseGuardsFile(markdown: string, options?: { onWarning?: (warning: string) => void }): GuardsPolicy {
  return policyFromRows(headerRows(markdown), options);
}

// The editor shows the original pattern spellings. A join needs none of this.
const policySources = new WeakMap();
function policyFromRows(rows: any[] & { unclosed?: number }, { onWarning }: { onWarning?: (warning: string) => void } = {}): GuardsPolicy {
  const source = { keys: new Map(), patterns: [] };
  readHeader(rows, source);
  const root = readMap(rows.reverse(), '', 0, source);
  if (rows.unclosed) throw new GuardsPolicyParseError('End the settings with --- on its own line', rows.unclosed);
  const policy = createDefaultGuardsPolicy();
  for (const key of ['issuer', 'standard', 'license', 'mode', 'preset', 'allow_subdir_relax']) {
    if (root[key] !== undefined) policy[camelKey(key)] = root[key];
  }
  policy.guardsSpec = root.guards_spec;
  policy.actions = { ...root.actions };
  applySettings(policy.boundaries, root.boundaries);
  applySettings(policy.premiseGuard, root.premise_guard || root.anti_gaslighting);
  const pr = policy.piiRedaction;
  applySettings(pr, root.redaction || root.pii_redaction);
  const nested = root.pii_redaction?.deny_paths;
  if (root.deny_paths || nested) pr.denyPaths = uniqueDenyPaths(root.deny_paths, nested, source.patterns);
  else pr.usesDefaultDenyPaths = true;
  policySources.set(policy, source);
  const oldAction = policy.boundaries.memoryWrite === 'verify_and_redact';
  if (oldAction) policy.boundaries.memoryWrite = 'redact';
  if (onWarning) {
    for (const [key, line] of source.keys) {
      if (key === 'pii_redaction') onWarning(`Line ${line}: pii_redaction is an older name. Put deny_paths at the top and use redaction for the other settings`);
      else if (LEGACY_KEYS.has(key)) onWarning(`Line ${line}: ${key} is an older setting. New files can leave it out`);
    }
    if (oldAction) onWarning(`Line ${source.keys.get('boundaries.memory_write')}: verify_and_redact is an older name. Use redact`);
  }
  return policy;
}

function uniqueDenyPaths(first: readonly string[] = [], second: readonly string[] = [], written?: string[]): string[] {
  const seen = new Set();
  const paths = [];
  for (const list of [first, second]) {
    for (const pattern of list) {
      const normalized = normalizeDenyPattern(pattern);
      const key = foldPath(normalized.replace(/^\//, ''));
      if (seen.has(key)) continue;
      paths.push(normalized);
      written?.push(pattern);
      seen.add(key);
    }
  }
  return paths;
}

// Ignore unrelated values before tokenizing them. A dependency can use keys
// and syntax from a newer version, even in the old pii_redaction section.
export function parseSubfolderPolicy(markdown: string, { onWarning }: { onWarning?: (warning: string) => void } = {}): GuardsSubfolderPolicy {
  const rows: any = headerRows(markdown, true).reverse();
  const lists = new Map();
  let legacy = false, extra = false;
  while (rows.length) {
    const row = rows.pop();
    const { text, indent, line } = row;
    if (text.includes('\r')) throw new GuardsPolicyParseError('Use LF or CR LF for line endings', line);
    if (!indent) legacy = false;
    else if (!legacy || indent !== 2) continue;
    const key = /^(["']?)(deny_paths|pii_redaction|guards_spec|\$schema)\1 *:/.exec(text);
    if (!key) {
      if (/^[\s\x00-\x1f\x7f-\x9f]*(["']?)deny_paths\1[\s\x00-\x1f\x7f-\x9f]*:/.test(text)) {
        throw new GuardsPolicyParseError('Use spaces around deny_paths', line);
      }
      extra = true;
      continue;
    }
    if (key[2] === 'pii_redaction' && !indent) {
      legacy = !stripInlineComment(text.slice(key[0].length));
      if (!legacy) extra = true;
      continue;
    }
    if (key[2] !== 'deny_paths') {
      if (indent || !['guards_spec', '$schema'].includes(key[2])) extra = true;
      continue;
    }
    const { text: setting, colon } = scanLine(text, line);
    if (colon < 0) throw new GuardsPolicyParseError('Use a space after deny_paths:', line);
    if (colon !== key[0].length - 1) {
      extra = true; // A different key such as deny_paths:other.
      continue;
    }
    if (lists.has(indent)) throw new GuardsPolicyParseError('Write deny_paths only once at this level', line);
    lists.set(indent, readList(rows, row, trimSpaces(setting.slice(colon + 1)), 'deny_paths'));
    const next = rows.at(-1);
    if (next && (next.indent > indent || /^-(?: |$)/.test(next.text))) {
      throw new GuardsPolicyParseError('Indent each deny_paths entry two spaces and use -', next.line);
    }
  }
  if (rows.unclosed) throw new GuardsPolicyParseError('End the settings with --- on its own line', rows.unclosed);
  if (extra) onWarning?.('only its deny_paths are read (a GUARDS.md below the top adds closed files and sets nothing else)');
  return { piiRedaction: { denyPaths: uniqueDenyPaths(lists.get(0), lists.get(2)) } };
}

// Return only the extra patterns. The lock also needs to know which folder each one came from.
export function subfolderDenyPaths(child: GuardsSubfolderPolicy | string, childFolder: string = ''): string[] {
  if (typeof childFolder !== 'string') throw new GuardsPolicyParseError('Give the subfolder path from the top of the project');
  const parts = childFolder.replace(/\\/g, '/').split('/').filter((part) => part && part !== '.');
  const folder = parts.join('/');
  if (parts.includes('..') || folder.startsWith('!') || /[*?{}]/.test(folder)) {
    throw new GuardsPolicyParseError('Use a literal subfolder without .., *, ?, braces or a leading !');
  }
  const { piiRedaction: pr } = typeof child === 'string' ? parseSubfolderPolicy(child) : child;
  // A plain flag survives object spreads and structuredClone, even across modules.
  if (pr.usesDefaultDenyPaths) return [];
  return pr.denyPaths.map((pattern) => {
    checkPattern(pattern);
    return folder ? `${folder}/${normalizeDenyPattern(pattern).replace(/^\//, '')}` : pattern;
  });
}

export function mergeGuardsPolicies(parent: GuardsPolicy, child: GuardsSubfolderPolicy | string, childFolder: string = ''): GuardsPolicy {
  const paths = subfolderDenyPaths(child, childFolder);
  const result = clonePlain(parent);
  if (paths.length) {
    result.piiRedaction.denyPaths = uniqueDenyPaths(parent.piiRedaction.denyPaths, paths);
    delete result.piiRedaction.usesDefaultDenyPaths;
  }
  return result;
}

export function unionStrings(a: readonly string[], b: readonly string[]): string[] {
  return Array.from(new Set([...(a || []), ...(b || [])]));
}

export function expandCategories(piiPolicy?: GuardsPiiRedactionPolicy): string[] {
  if (!piiPolicy) return Array.from(ALL_CATEGORIES);
  if (piiPolicy.categories !== undefined) {
    const explicit = new Set(piiPolicy.categories);
    if (explicit.has('ENV_SECRET_ASSIGNMENT')) {
      explicit.add('PASSWORD');
    }
    return Array.from(explicit);
  }
  const out = new Set<string>();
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

export function policyToScanOptions(policy?: GuardsPolicy, overrides: Partial<GuardsScanOptions> = {}): GuardsScanOptions {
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
    customDetectors: overrides.customDetectors ?? eff.customDetectors ?? [],
    style: overrides.style ?? pr.style ?? 'placeholder',
    stripAnsi: Boolean(overrides.stripAnsi),
    blockOnMatch: Boolean(overrides.blockOnMatch),
    observeOnly: Boolean(overrides.observeOnly),
  };
}

// Two sets of rules for actions that both apply: deny wins over ask, and the patterns are put together.
function combineActions(first = {}, second = {}) {
  const both = clonePlain(first);
  for (const [name, rule] of Object.entries(second)) {
    const old = both[name];
    both[name] = old ? {
      decision: old.decision === 'deny' ? 'deny' : rule.decision,
      commands: unionStrings(old.commands, rule.commands),
      tools: unionStrings(old.tools, rule.tools),
    } : clonePlain(rule);
  }
  return both;
}

// A saved root policy and a live root policy both apply. Neither can weaken the other.
export function combineRootPolicies(parent: GuardsPolicy, child: GuardsPolicy): GuardsPolicy {
  const stricter = (a, b, rank) => (rank[a] >= rank[b] ? a : b);
  const stricterToolCall = (a, b) => {
    if ((a === 'block_secrets' && b === 'redact') || (a === 'redact' && b === 'block_secrets')) {
      return 'block';
    }
    return stricter(a, b, TOOL_CALL_RANK);
  };
  const parentAllowSet = new Set(parent.piiRedaction.allowlist);
  const mergedAllowlist = child.piiRedaction.allowlist.filter((e) => parentAllowSet.has(e));
  const vaultAllowTools: Record<string, string[]> = {};
  for (const [tool, pKeys] of Object.entries(parent.piiRedaction.vaultAllowTools)) {
    if (!Object.prototype.hasOwnProperty.call(child.piiRedaction.vaultAllowTools, tool)) continue;
    const cSet = new Set(child.piiRedaction.vaultAllowTools[tool]);
    const inter = pKeys.filter((k) => cSet.has(k));
    if (inter.length > 0) vaultAllowTools[tool] = inter;
  }

  return {
    guardsSpec: [parent.guardsSpec, child.guardsSpec].includes('1.1') ? '1.1' : '1.0',
    actions: combineActions(parent.actions, child.actions),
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
      presets: unionStrings(parent.piiRedaction.presets, child.piiRedaction.presets) as GuardsPiiPreset[],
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
      denyPaths: uniqueDenyPaths(parent.piiRedaction.denyPaths, child.piiRedaction.denyPaths),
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
  };
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8');

/**
 * Unescape a git diff header path (such as `+++ "caf\303\251/data.txt"`), decoding
 * C-style octal UTF-8 byte escapes and control escapes before optional `b/` prefix stripping.
 */
export function unescapeGitDiffPath(rawHeader: string, opts: { stripBPrefix?: boolean } = {}): string {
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
function normalizeDenyPattern(pattern) {
  let path = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '/');
  const folder = path.length > 1 && path.endsWith('/');
  if (path && !(folder ? path.slice(0, -1) : path).includes('/')) path = `**/${path}`;
  if (folder) path += '**';
  else if (path.startsWith('/')) return path;
  path = path.replace(/^\/+/, '');
  return path === '**' || path.includes('/') ? path : `/${path}`;
}

// Kept for callers that need a RegExp. Policy checks use compilePathGlob.
export function globToRegex(pattern: string): RegExp {
  checkPattern(pattern);
  const norm = normalizeDenyPattern(pattern).replace(/^\//, '');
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
      out += /[a-zA-Z]/.test(norm[i]) ? `[${norm[i].toUpperCase()}${norm[i].toLowerCase()}]` : norm[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  out += '$';
  return new RegExp(out, 'u');
}

export function normalizePosixPath(filePath: string): string {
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

// Only the 26 ASCII letters have a second spelling in a path.
function foldPath(text) {
  return text.replace(/[A-Z]/g, (ch) => ch.toLowerCase());
}

// A whole folder stays closed. A name pattern has to spell out the ending.
const SHOWN_ENDINGS = ['.example', '.sample', '.template', '.defaults', '.dist', '.schema', '.d.ts', '.pub'];
export function isShownFile(filePath: string, pattern: string): boolean {
  if (pattern === '**' || pattern.endsWith('/') || pattern.endsWith('/**')) return false;
  const name = foldPath(filePath);
  const ending = SHOWN_ENDINGS.find((suffix) => name.endsWith(suffix));
  return Boolean(ending && !foldPath(pattern).endsWith(ending));
}

// Within one name, only the most recent star needs to be tried again.
function matchesName(pattern, name) {
  if (!/[*?]/.test(pattern)) return pattern === name;
  const parts = [...pattern], target = [...name];
  let i = 0, j = 0, retry = -1, start = 0;
  while (j < target.length) {
    if (parts[i] === '*') {
      retry = ++i;
      start = j;
    } else if (parts[i] === '?' || parts[i] === target[j]) {
      i++;
      j++;
    } else if (retry >= 0) {
      i = retry;
      j = ++start;
    } else return false;
  }
  while (parts[i] === '*') i++;
  return i === parts.length;
}

// The sandbox also needs to ask whether the pattern fits a name exactly, before
// it knows whether that name is a file or a folder.
export function compilePathGlob(pattern: string, { caseSensitive = false, deny = false }: { caseSensitive?: boolean; deny?: boolean } = {}): { test(file: string): boolean } {
  checkPattern(pattern);
  const fold = caseSensitive ? (s) => s : foldPath;
  const normalized = fold(normalizeDenyPattern(pattern));
  const parts = normalized.replace(/^\//, '').split('/');
  // A trailing /** needs at least one name below the folder.
  if (parts.at(-1) === '**') parts.push('*');
  function test(file) {
    const names = fold(file).split('/');
    // Most policies are just names to check in any folder. Avoid a table
    // for these and for a single name anchored at the top.
    if (parts.length === 1 || (parts.length === 2 && parts[0] === '**')) {
      const last = names.length - 1;
      const start = deny ? 0 : last;
      const end = parts.length === 1 ? 0 : last;
      for (let i = start; i <= end; i++) {
        if (matchesName(parts.at(-1), names[i])) return i < last || !deny || !isShownFile(file, normalized);
      }
      return false;
    }
    // matched[j] says whether the first j parts fit through this name. A **
    // either consumes the name or takes no names at all. Keep only one row.
    const matched: any = new Uint8Array(parts.length + 1);
    matched[0] = 1;
    for (let j = 0; parts[j] === '**'; j++) matched[j + 1] = 1;
    for (let i = 0; i < names.length; i++) {
      let previous = matched[0];
      matched[0] = 0;
      for (let j = 0; j < parts.length; j++) {
        const old = matched[j + 1];
        matched[j + 1] = parts[j] === '**' ? old || matched[j] : previous && matchesName(parts[j], names[i]);
        previous = old;
      }
      if (matched[parts.length]) {
        if (i === names.length - 1) return !deny || !isShownFile(file, normalized);
        if (deny) return true; // A matching folder closes everything below it.
      }
    }
    return false;
  }
  return { test };
}

/** Match every pattern as a policy entry, even after an earlier match. */
export function matchDenyPath(filePath: string | Uint8Array, patterns: readonly string[]): boolean {
  let bytePath = false;
  if (filePath instanceof Uint8Array) {
    try {
      filePath = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(filePath);
    } catch {
      // Keep invalid bytes distinct from a literal replacement character.
      bytePath = true;
      filePath = Array.from(filePath as Uint8Array, (b) => String.fromCharCode(b)).join('');
    }
  }
  const norm = normalizePosixPath(filePath);
  let matched = false;
  for (const pattern of patterns || []) {
    if (matched || !norm) checkPattern(pattern);
    else {
      const pat = bytePath ? Array.from(new TextEncoder().encode(pattern), (b) => String.fromCharCode(b)).join('') : pattern;
      matched = compilePathGlob(pat, { deny: true }).test(norm);
    }
  }
  return matched;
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
  /(?<![.\d])(?:v|\^|~|@)?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.-]{1,32})?(?:\+[A-Za-z0-9.-]{1,32})?(?![.\d])/g,
  /(?<![0-9A-Za-z_=-])(?:[0-9a-f]{40}|[0-9a-f]{64})(?![0-9A-Za-z_=@.-])/g,
  /\b(?:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|0\.0\.0\.0|192\.0\.2\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|198\.51\.100\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|203\.0\.113\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b/g,
  new RegExp(`\\b(?:YOUR_API_KEY|YOUR_SECRET_KEY|sk-test-example-0000|${DOC_STRIPE_SAMPLE}|${DOC_AWS_SAMPLE})\\b`, 'g'),
];

// An address without a user, with a driver in front or with a host as short as db is mostly written with a value that is filled in later, or with
// the default of a database on the same machine: redis://:${REDIS_PASSWORD}@redis.
const FILLED_IN_LATER_RE = /[{}]|^(?:\$[A-Za-z_(]|<|%)|change.?me|^(?:(?:your|my|the|some|new|default|example|sample|test|dummy|database|db|redis|postgres|postgresql|mysql|mariadb|mongo|rabbitmq|user|username|root|admin|app|password|passwd|passphrase|pass|pwd|secret|token|key|auth|credentials?|placeholder|redacted|hidden|masked|value|string|goes|insert|enter|replace|here|me|with)[_-]?)+$|^[*.x]+$/i;
function isDatabaseSecret(value) {
  const parts = /^[a-z]+(\+\w+)?:\/\/([^:]*):([^@]*)@([^]*)$/i.exec(value);
  if (!parts || (parts[2] !== '' && parts[4].length > 2 && (!parts[1] || /^\+srv$/i.test(parts[1])))) return true;
  return parts[2] !== parts[3] && !FILLED_IN_LATER_RE.test(parts[3]);
}

// A text may speak of the first line of a private key. The key itself starts only where more of it follows: key text, after a line break also a
// short line of it, a header such as Proc-Type:, or the last line of the key soon after. A line break may be written as \n, and a file shown with
// line numbers, quotes or + in front of each line counts too.
const PEM_BREAK = '(?:[\\r\\n]|\\\\[nr]|%0[AaDd]|<br ?/?>)';
const PEM_GAP = '(?:\\\\[nrt]|%0[AaDd]|<br ?/?>|\\d{1,6}[ \\t:|\\u2192]|[\\s"\'`+>|#*,\\\\/-]){0,80}';
const NO_PATH = '(?!(?!M[A-Z]|b3Bl)(?:[A-Za-z0-9+]{0,20}/){4})'; // a path has many /, and a key starts with M or b3Bl
const PEM_FOLLOWS = `(?:${PEM_GAP}${NO_PATH}(?:[A-Za-z0-9+/]{40}|(?=[A-Za-z/]{0,23}[0-9+])[A-Za-z0-9+/]{24})`
  + `|[ \\t]*${PEM_BREAK}(?:${PEM_GAP}(?:(?:[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+|Comment|Subject|Version):|${NO_PATH}(?:[A-Za-z0-9+/]{16,}|(?=[A-Za-z]*[0-9+/])[A-Za-z0-9+/]{8,})={0,2}(?=[\\s\\\\"'\`,%<-]|$))`
  + `|[^]{0,512}?-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----))`;

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/g;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,24}PRIVATE KEY-----/;
const PEM_FOLLOWS_RE = new RegExp(PEM_FOLLOWS, 'y');
const PEM_BREAK_RE = new RegExp(PEM_BREAK);
// Between the first line and the key text there can be more: tags, colours, code, or what a log puts in front of each line. So this many characters
// are searched for key text. Where a sentence goes on behind the first line, fewer do, and a stream is not held up for long.
const PEM_REACH = 1536;
const PEM_REACH_IN_SENTENCE = 400;
const PEM_SENTENCE_RE = /["'`)\]]{0,3}[.,]?[ \t]{1,4}[A-Za-z]{1,20}(?![A-Za-z0-9+/])/y;
// Key text has small letters, capitals and digits. The body of a public key starts with AAAA.
const keyText = (length) => `(?<![A-Za-z0-9+/])(?!AAAA(?:[BC]3Nz|E2Vj))${NO_PATH}(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])(?=[A-Za-z/]*[0-9+])[A-Za-z0-9+/]{${length}}`;
const KEY_BEFORE_LAST_LINE_RE = new RegExp(`${keyText(24)}|[A-Za-z0-9+/]{40}`);
const KEY_LINE_RE = new RegExp(keyText(60));
const KEY_PART_RE = new RegExp(`${keyText(32)}[A-Za-z0-9+/]*`, 'g');
const OTHER_LONG_TEXT_RE = /(?<![\w-])eyJ[\w.-]*|\bsha(?:256|384|512)-[A-Za-z0-9+/=]*/g;

/** Whether a key goes on behind its first line. null: too little text has come to tell. */
function keyFollows(text, after) {
  PEM_FOLLOWS_RE.lastIndex = after;
  if (PEM_FOLLOWS_RE.test(text)) return true;
  PEM_SENTENCE_RE.lastIndex = after;
  const isSentence = PEM_SENTENCE_RE.test(text);
  const reach = isSentence ? PEM_REACH_IN_SENTENCE : PEM_REACH;
  let near = text.slice(after, after + reach);
  const other = near.search(/-----BEGIN /); // a certificate, or the next key
  if (other >= 0) near = near.slice(0, other);
  const last = near.search(PEM_END_RE);
  const body = (last >= 0 ? near.slice(0, last) : near).replace(OTHER_LONG_TEXT_RE, ' ');
  if (last >= 0 && KEY_BEFORE_LAST_LINE_RE.test(body)) return true;
  if (KEY_LINE_RE.test(body)) return true;
  if (!isSentence) {
    if ((body.match(KEY_PART_RE) || []).length >= 3) return true;
    // A key that was broken into short lines.
    const lines = body.split(PEM_BREAK_RE).slice(1, -1).map((line) => line.replace(/^[\s"'`+>|#*,\\/-]+|[\s"'`+,\\]+$/g, '')).filter(Boolean).slice(0, 4);
    if (lines.length === 4 && lines.every((line) => /^[A-Za-z0-9+/]{8,}$/.test(line)) && /\d/.test(lines.join('')) && /[a-z][A-Z]/.test(lines.join(''))) return true;
  }
  return last < 0 && other < 0 && text.length - after < reach ? null : false;
}

// The whole key, from its first line to its last or to the end of the text.
function pemSpan(match, text) {
  const after = match.index + match[0].length;
  if (!keyFollows(text, after)) return null;
  const last = PEM_END_RE.exec(text.slice(after));
  const end = last ? after + last.index + last[0].length : text.length;
  return { start: match.index, end, value: text.slice(match.index, end), next: end };
}

const STREAM_RULES: any[] = [
  { category: 'PEM_PRIVATE_KEY', isSecret: true, stage: 'pre', re: new RegExp(PEM_BEGIN_RE), extractSpan: pemSpan },
  { category: 'ANTHROPIC_KEY', isSecret: true, stage: 'pre', re: /\bsk-ant-(?:api\d{2}|admin\d{2}|oat\d{2}|sid\d{2})-[A-Za-z0-9_-]{24,160}\b/g },
  { category: 'OPENAI_KEY', isSecret: true, stage: 'pre', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,200}\b|\bsk-[A-Za-z0-9]{40,64}\b/g, validate: (m) => !SYNTHETIC_PLACEHOLDER_RE.test(m) },
  { category: 'GITHUB_PAT', isSecret: true, stage: 'pre', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,80}|github_pat_[A-Za-z0-9_]{30,120})\b/g },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, validate: (m) => m !== DOC_AWS_SAMPLE },
  { category: 'AWS_KEY', isSecret: true, stage: 'pre', re: /["']?\b(?:aws_secret_access_key|aws_session_token|SecretAccessKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([A-Za-z0-9+/=_-]{24,})["']?/gi, valueGroup: 1, validate: isValidEnvSecretValue },
  { category: 'GCP_API_KEY', isSecret: true, stage: 'pre', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { category: 'STRIPE_KEY', isSecret: true, stage: 'pre', re: /\b(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{16,120}\b/g, validate: (m) => m !== DOC_STRIPE_SAMPLE },
  { category: 'SLACK_TOKEN', isSecret: true, stage: 'pre', re: /\bxox[abprs]-[0-9A-Za-z-]{16,120}\b|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,40}\b/g },
  { category: 'NPM_TOKEN', isSecret: true, stage: 'pre', re: /\bnpm_[A-Za-z0-9]{30,60}\b/g },
  { category: 'SENDGRID_KEY', isSecret: true, stage: 'pre', re: /\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{30,64}\b/g },
  { category: 'HUGGINGFACE_TOKEN', isSecret: true, stage: 'pre', re: /\bhf_[A-Za-z0-9]{24,64}\b/g },
  { category: 'DOCKER_PAT', isSecret: true, stage: 'pre', re: /\bdckr_pat_[A-Za-z0-9_-]{24,64}\b/g },
  { category: 'DIGITALOCEAN_TOKEN', isSecret: true, stage: 'pre', re: /\bdop_v1_[0-9a-f]{64}\b/g },
  { category: 'TWILIO_KEY', isSecret: true, stage: 'pre', re: /\bSK[0-9a-f]{32}\b/g, validate: (_m, full, start) => /\btwilio\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) },
  { category: 'DATABASE_URI', isSecret: true, stage: 'pre', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|https?)(?:\+[a-z0-9_]{1,20})?:\/\/[^\s:'"/@]{0,64}:[^\s'"/@]{8,128}@[^\s"'`<>]{1,200}/gi, validate: isDatabaseSecret },
  { category: 'JWT_BEARER', isSecret: true, stage: 'pre', re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,8192}\.eyJ[A-Za-z0-9_-]{6,16384}\.[A-Za-z0-9_-]{16,}/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:sk-or-v1-[A-Za-z0-9]{32,128}|glpat-[A-Za-z0-9_-]{20,80}|GOCSPX-[A-Za-z0-9_-]{20,80}|xai-[A-Za-z0-9_-]{32,160}|gsk_[A-Za-z0-9]{32,120})\b/g },
  { category: 'API_KEY', isSecret: true, stage: 'pre', re: /\b(?:Bearer|Basic)[ \t]{1,8}([A-Za-z0-9._~+/-]{16,}={0,2})(?![A-Za-z0-9_~+/=-])/g, valueGroup: 1, validate: isValidEnvSecretValue },
  {
    category: 'ENV_SECRET_ASSIGNMENT', isSecret: true, stage: 'pre',
    re: /["']?\b[A-Za-z0-9_]{0,32}(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)\b["']?[ \t]{0,16}[:=][ \t]{0,16}["']?([^\s'"`,;]{12,})["']?/g,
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
      if (/^git@/i.test(m) && (full[start + m.length] === ':' || (full[start + m.length] === '/' && /ssh:\/\/$/i.test(full.slice(Math.max(0, start - 6), start))))) return false;
      if (/@[1-4]x\.(?:png|jpg|jpeg|svg|webp|gif|avif|heic|ico|bmp|tiff?)$/i.test(m)) return false;
      return true;
    },
  },
  { category: 'PHONE', isSecret: false, stage: 'post', re: /(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-. \t][2-9]\d{2}[-. \t]\d{4}(?!\d)/g, validate: (m, full, start) => !/^\d{3}[ \t]\d{3}[ \t]\d{4}$/.test(m) || /\b(?:(?:tele|cell)?phones?|tel|call|calling|mobile|cell|fax|contact|sms|whatsapp)\b[^\n]{0,24}$|\b(?:text|number)\b[ \t:#.]{0,3}$/i.test(full.slice(Math.max(0, start - 40), start)) },
  { category: 'IP_ADDRESS', isSecret: false, stage: 'post', re: /(?<![.\dA-Za-z])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![.\dA-Za-z])/g },
  { category: 'MAC_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g, validate: (m, full, start) => !/(?<!\d)(?:19|20)\d{2}-$/.test(full.slice(Math.max(0, start - 6), start)) },
  { category: 'DATE_OF_BIRTH', isSecret: false, stage: 'post', re: /\b(?:dob|date[ \t]{1,4}of[ \t]{1,4}birth|born(?:[ \t]{1,4}on)?)[ \t]{0,4}[:=-]?[ \t]{0,8}(\d{4}-\d{2}-\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4})\b/gi, valueGroup: 1 },
  { category: 'PASSPORT', isSecret: false, stage: 'post', re: /\bpassport(?:[ \t]{0,4}(?:no\.?|number|#|id))?[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9]{6,12})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'DRIVERS_LICENSE', isSecret: false, stage: 'post', re: /\b(?:driver'?s?[ \t]{1,4}license|dl(?:[ \t]{0,4}#|[ \t]{0,4}no\.?)?)[ \t]{0,4}[:=-]?[ \t]{0,8}([A-Z0-9-]{6,16})\b/gi, valueGroup: 1, validate: (m) => /\d{4,}/.test(m) },
  { category: 'STREET_ADDRESS', isSecret: false, stage: 'post', re: /\b\d{1,6}[ \t]{1,4}(?:[A-Za-z0-9.]{1,20}[ \t]{1,4}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Terrace|Ter|Circle|Cir|Trail|Trl)\.?(?:[ \t]{0,4},?[ \t]{0,4}(?:Apt|Suite|Ste|Unit|#)[ \t]{0,4}[A-Za-z0-9-]{1,10})?\b/g, validate: (m) => !/\b(?:Drive|Dr|Way|Court|Ct|Terrace|Ter|Circle|Cir|Trail|Trl)\b/.test(m) || !(/[ \t][a-z]/.test(m) || /^\d+[ \t]+[KMGTP]i?B\b/i.test(m) || /\b(?:Google|Hard|USB|Flash|External|Shared|Network)[ \t]+Drive\b/.test(m)) },
  { category: 'SOCIAL_HANDLE', isSecret: false, stage: 'post', re: /\b(?:https?:\/\/(?:www\.)?(?:x\.com|twitter\.com|instagram\.com|tiktok\.com|linkedin\.com\/in)\/[A-Za-z0-9_.-]{2,40}|(?:(?<![A-Za-z0-9_.-]\/)|(?<=reddit\.com\/))u\/[A-Za-z0-9_-]{3,24})\b/g },
  { category: 'CRYPTO_ADDRESS', isSecret: false, stage: 'post', re: /\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})\b/g, validate: (m, full, start) => (m.startsWith('0x') ? /\b(?:eth|ethereum|wallet|address|crypto|usdc|usdt)\b/i.test(full.slice(Math.max(0, start - 48), start + 48)) : true) },
];

export function scanDeterministic(text: string, opts: GuardsScanOptions = {}): GuardsScanHit[] {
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
    immune.sort((a, b) => a.start - b.start);
    for (let i = 1; i < immune.length; i += 1) immune[i].end = Math.max(immune[i].end, immune[i - 1].end); // ends grow, so one look is enough
  }
  const isImmune = (start, end) => {
    let low = 0;
    let high = immune.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if (immune[mid].end > start) high = mid;
      else low = mid + 1;
    }
    return low < immune.length && immune[low].start < end;
  };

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
        if (extracted.next) re.lastIndex = extracted.next;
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
      if (allowSet && (allowSet.has(value) || (rule.extractSpan !== pemSpan && allowSet.has(m[0])))) continue;
      if (rule.stage === 'post' && applyImmunity && isImmune(start, end)) continue;
      if (!rule.extractSpan && rule.validate && !rule.validate(value, text, start, m)) continue;
      hits.push({ category: rule.category, isSecret: rule.isSecret, start, end });
    }
  }

  if (denylist.length > 0 && (!categorySet || categorySet.has('CUSTOM_DENYLIST'))) {
    const lowerText = foldPath(text);
    for (let d = 0; d < denylist.length; d += 1) {
      const term = denylist[d];
      const lowerTerm = foldPath(term);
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
      if (!ch.isSecret && applyImmunity && isImmune(ch.start, ch.end)) continue;
      hits.push({
        category: ch.category,
        isSecret: ch.isSecret,
        start: ch.start,
        end: ch.end,
        ...(ch.isLiteral ? { isLiteral: true } : {}),
      });
    }
  }

  // `Bearer` and NAME= see a sign-in token as well, often with a sign behind it. It is called a sign-in token, and the longer end counts.
  const tokens = new Map(hits.filter((h) => h.category === 'JWT_BEARER').map((h) => [h.start, h]));
  if (tokens.size > 0) {
    for (const h of hits) {
      const token = tokens.get(h.start);
      if (token && (h.category === 'API_KEY' || h.category === 'ENV_SECRET_ASSIGNMENT')) token.end = Math.max(token.end, h.end);
    }
  }

  return withoutOverlaps(hits);
}

// Of two that overlap the secret stays, then the longer one. Only hits that touch are compared, so a list of addresses stays quick.
function withoutOverlaps(hits) {
  hits.sort((a, b) => a.start - b.start);
  const kept = [];
  for (let i = 0; i < hits.length;) {
    let end = hits[i].end;
    let next = i + 1;
    for (; next < hits.length && hits[next].start < end; next += 1) end = Math.max(end, hits[next].end);
    const taken = [];
    for (const cand of hits.slice(i, next).sort((a, b) => Number(b.isSecret) - Number(a.isSecret) || b.end - b.start - (a.end - a.start) || a.start - b.start)) {
      if (!taken.some((k) => cand.start < k.end && cand.end > k.start)) taken.push(cand);
    }
    for (const one of taken.sort((a, b) => a.start - b.start)) kept.push(one);
    i = next;
  }
  return kept;
}

// In an object the name that makes a value a secret stands apart from it: { password: '...' }. So a text under such a name is also read as
// name="value", and what is found inside the value counts. A list passes on the name it stands under.
const SECRET_FIELD_RE = /pass(?:word|wd|phrase)|pwd|key|token|secret|twilio/i;

// An object holds labels, messages, rules and names there far more often than text does: { labels: { password: 'Mot de passe' } }, password: 'min:8,max:64',
// secretKey: 'db-password-v2'. All of these can be read: each part is a word, a short number, or a word with a short number behind it. Only what has
// another part counts as a secret, and a passphrase of several words is left alone.
const WORD_RE = /^(?:[a-z]+|[A-Z]+|[A-Z]?[a-z]+(?:[A-Z][a-z]{2,})+|[A-Z][a-z]+|1[Pp]assword)$/; // word, WORD, Word, twoWords
function isReadable(value) {
  const isJoined = /[:/\\._#()<>=|,;-]/.test(value);
  return value.split(/[^\p{L}\p{M}\d]+/u).every((part) => part === '' || WORD_RE.test(part) || /^[A-Za-z]?\d{1,4}$/.test(part) || /[^\x00-\x7f]/.test(part)
    || (isJoined && /^(?:(?:[a-z]{3,}|[A-Z]{3,}|[A-Z][a-z]{2,})(?:\d{1,3}|25519))$/.test(part)));
}
function saysNoSecret(value) {
  if (value.length < 8 || (value.length <= 256 && (!isValidPasswordValue(value, true, false, true) || isReadable(value)))) return true;
  return value.includes(' ') || /^(?:~|\.{1,2})?[\\/][a-z]+[\\/]|^~[\\/]|^[A-Za-z]:[\\/]/.test(value);
}

/** Like scanDeterministic, for a text that stands in an object under a name, or in a list under it. */
export function scanNamedText(name: string, text: string, opts: GuardsScanOptions = {}): GuardsScanHit[] {
  const hits = scanDeterministic(text, opts);
  if (!text || typeof name !== 'string' || opts.enabled === false) return hits;
  if (!SECRET_FIELD_RE.test(name) && !(Array.isArray(opts.customDetectors) && opts.customDetectors.length > 0)) return hits;
  const value = text.trim().replace(/^(["'`])([^]*)\1$/, '$2');
  if (saysNoSecret(value)) return hits;
  const lead = text.indexOf(value);
  const quote = value.includes('"') && !value.includes("'") ? "'" : '"';
  const before = `${name.slice(-64)}=${quote}`;
  const onOneLine = (quote === '"' ? value.replaceAll('"', "'") : value).replace(/[\r\n\t]/g, '\x01'); // a value goes on behind a line break
  const named = scanDeterministic(`${before}${onOneLine}${quote}`, { ...opts, onlySecrets: true })
    .filter((h) => h.start >= before.length && h.end <= before.length + value.length)
    .map((h) => ({ ...h, start: h.start - before.length + lead, end: h.end - before.length + lead }))
    .filter((h) => !(Array.isArray(opts.allowlist) && opts.allowlist.includes(text.slice(h.start, h.end))));
  return named.length === 0 ? hits : withoutOverlaps([...hits, ...named]);
}

/** The name of a field with the secrets in it taken out. `found` gets every hit. */
export function redactFieldName(name: string, opts: GuardsScanOptions, found: (hits: GuardsScanHit[]) => void, shouldRedact: boolean = true): string {
  if (name.length < 12 && !opts.denylist?.length && !opts.customDetectors?.length) return name;
  const hits = scanDeterministic(name, { ...opts, onlySecrets: true });
  if (hits.length === 0) return name;
  found(hits);
  return shouldRedact ? redactHits(name, hits, opts) : name;
}

// Two names can become the same one, and one of the two values would be lost.
export function setField(object: Record<string, any>, name: string, value: unknown): void {
  let free = name;
  for (let n = 2; Object.hasOwn(object, free); n += 1) free = `${name}_${n}`;
  Object.defineProperty(object, free, { value, writable: true, enumerable: true, configurable: true });
}

const ANSI_SGR_RE = /\x1b\[[0-9;]*m/g;

export function stripAnsiSgr(text: string): string {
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

export function formatTag(hit: GuardsScanHit, value: string = '', opts: GuardsScanOptions = {}, counts: Record<string, number> | null = null): string {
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
export function redactOnePass(text: string, opts: GuardsScanOptions = {}): string {
  const normalized = opts.stripAnsi ? stripAnsiSgr(text) : text;
  return redactHits(normalized, scanDeterministic(normalized, opts), opts);
}

/** The text with these hits replaced, as redactOnePass does it with its own. */
export function redactHits(normalized: string, hits: GuardsScanHit[], opts: GuardsScanOptions = {}): string {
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

// A sign-in token cannot be recognised until its third part has 16 characters.
// Hold its possible prefix across cuts, up to the detector's own limits.
const PARTIAL_JWT = /(?<![A-Za-z0-9_-])eyJ([A-Za-z0-9_-]{0,8192})(?:\.(?:e|ey|eyJ([A-Za-z0-9_-]{0,16384})(\.[A-Za-z0-9_-]{0,15})?)?)?$/;

// Once a block starts, another header inside it is just part of the block. A first line counts as open, too, until enough text
// has come to see whether a key follows. Gives its place, and whether it is a key for sure.
function findOpenPem(text, from) {
  PEM_BEGIN_RE.lastIndex = from;
  let begin;
  while ((begin = PEM_BEGIN_RE.exec(text))) {
    const after = PEM_BEGIN_RE.lastIndex;
    const isKey = keyFollows(text, after);
    if (isKey === null) return [begin.index, false];
    if (!isKey) continue;
    const end = PEM_END_RE.exec(text.slice(PEM_BEGIN_RE.lastIndex));
    if (!end) return [begin.index, true];
    PEM_BEGIN_RE.lastIndex += end.index + end[0].length;
  }
  return [-1, false];
}

const UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE =
  /(?:(?<![A-Za-z0-9_.?&-])["']?(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?:password|passwd|passphrase|pwd)|(?:password|passwd|passphrase|pwd))["']?[ \t]{0,16}(?::=|=|:)[ \t]{0,16}|(?<=^|[ \t\r\n'"(`])(?:--(?!no[-_.]|without[-_.]|skip[-_.]|disable[-_.]|enable[-_.]|prompt[-_.]|ask[-_.])(?:[A-Za-z0-9]+[-_.]){0,4}(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]{1,48}\.(?:password|passwd|passphrase|pwd)=))(?:"[^"\r\n]{0,256}|'[^'\r\n]{0,256})$/i;
const UNCLOSED_QUOTED_PASSWORD_P2B_RE =
  /(?<=[ \t])-p(?:"[^"\r\n]{0,128}|'[^'\r\n]{0,128})$/;
const DRAIN_CUSTOM_IDENT_RE = /^[A-Za-z0-9_-]+/;
const DRAIN_JWT_TOKEN_RE = /^[A-Za-z0-9_-]+/;
// Behind the first = a full stop ends the value: "Basic dXNlcjpw==. Then".
const DRAIN_BEARER_RE = /^[A-Za-z0-9._~+/-]*(?:=[A-Za-z0-9_~+/=-]*)?/;
const DRAIN_BEARER_END_RE = /^[A-Za-z0-9_~+/=-]+/;
const AFTER_BEARER_RE = /(?:Bearer|Basic)[ \t]{1,8}$/;
const DRAIN_AWS_RE = /^[A-Za-z0-9+/=_-]+/;
// A value behind such a name ends at a space, a quote, a comma or a semicolon, whatever it starts like.
const AFTER_SECRET_NAME_RE = /(?:API_KEY|apiKey|SECRET_KEY|secretKey|SECRET_ACCESS_KEY|SESSION_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|privateKey|ACCESS_TOKEN|accessToken|AUTH_TOKEN|authToken|JWT_SECRET|jwtSecret|SIGNING_SECRET|CLIENT_SECRET|client_secret|AccountKey)["']?[ \t]{0,16}[:=][ \t]{0,16}["']?$/;
const DRAIN_URI_RE = /^[^\s"'`<>]+/;
const DRAIN_ENV_VAL_RE = /^[^\s'"`,;]+/;
const DRAIN_CLI_FLAG_VAL_RE = /^[^\s'"`;|&<>]+/;
const DRAIN_URL_QUERY_VAL_RE = /^[^&#\s'"`<>]+/;
const DRAIN_DOUBLE_QUOTED_VAL_RE = /^[^"\r\n]+/;
const DRAIN_SINGLE_QUOTED_VAL_RE = /^[^'\r\n]+/;
const DRAIN_GENERIC_TOKEN_RE = /^[^\s"'`<>()[\]{},;]+/;

function getOversizedTokenDrainRe(hit, winText) {
  if (hit.category === 'CUSTOM_DENYLIST') return DRAIN_CUSTOM_IDENT_RE;
  const left = winText.slice(Math.max(0, hit.start - 72), hit.start);
  if (hit.category === 'JWT_BEARER' || hit.category === 'API_KEY') {
    if (AFTER_BEARER_RE.test(left)) return winText.includes('=', hit.start) ? DRAIN_BEARER_END_RE : DRAIN_BEARER_RE;
    if (hit.category === 'JWT_BEARER') return AFTER_SECRET_NAME_RE.test(left) ? DRAIN_ENV_VAL_RE : DRAIN_JWT_TOKEN_RE;
  }
  if (hit.category === 'AWS_KEY') return AFTER_SECRET_NAME_RE.test(left) ? DRAIN_ENV_VAL_RE : DRAIN_AWS_RE;
  if (hit.category === 'ENV_SECRET_ASSIGNMENT') return DRAIN_ENV_VAL_RE;
  if (hit.category === 'DATABASE_URI') return DRAIN_URI_RE;
  if (hit.category === 'PASSWORD') {
    const prevCh = left.slice(-1);
    if (prevCh === '"') return DRAIN_DOUBLE_QUOTED_VAL_RE;
    if (prevCh === "'") return DRAIN_SINGLE_QUOTED_VAL_RE;
    if (/[?&](?:password|passwd|passphrase|pwd)=$/i.test(left)) {
      return DRAIN_URL_QUERY_VAL_RE;
    }
    if (
      /(?:--[A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd)(?:=|[ \t]{1,8})|-D[A-Za-z0-9_.-]+\.(?:password|passwd|passphrase|pwd)=|[ \t]-p)$/i.test(left)
    ) {
      return DRAIN_CLI_FLAG_VAL_RE;
    }
    return DRAIN_ENV_VAL_RE;
  }
  return DRAIN_GENERIC_TOKEN_RE;
}

// Scan offsets are UTF-16 indexes. Most windows have no surrogate pairs.
function reachesLimit(text, start, end, limit) {
  if (end - start < limit) return false;
  if (end - start >= 2 * limit) return true;
  const part = text.slice(start, end);
  return !/[\uD800-\uDBFF]/.test(part) || codePointLen(part) >= limit;
}

function holdbackCut(text, count) {
  if (text.length <= count) return 0;
  const cut = text.length - count;
  if (!/[\uDC00-\uDFFF]/.test(text.slice(cut))) return cut;
  return text.length - sliceLeftCodePoints(text, text.length, count).length;
}

export function createStreamProcessor(options: GuardsScanOptions = {}): StreamProcessor {
  const longestDenylistLen = Array.isArray(options.denylist)
    ? options.denylist.reduce((mx, item) => (typeof item === 'string' && item.length > mx ? Math.max(mx, codePointLen(item)) : mx), 0)
    : 0;
  const longestCustomLen = Array.isArray(options.customDetectors)
    ? options.customDetectors.reduce((mx, item) => {
        const len = Number(item?.maxLen || item?.max_len || (typeof item?.literal === 'string' ? item.literal.length : 0) || 0);
        return len > mx ? len : mx;
      }, 0)
    : 0;
  const holdbackChars = Math.max(64, options.holdbackChars ?? 256, longestDenylistLen, Math.min(256, longestCustomLen));
  const leftContextChars = Math.max(64, options.leftContextChars ?? 96);
  const maxTokenChars = Math.max(holdbackChars, options.maxTokenChars ?? 2048);
  const maxBlockChars = Math.max(maxTokenChars, options.maxBlockChars ?? 4096);
  const catSet = options.categories instanceof Set
    ? options.categories
    : (Array.isArray(options.categories) ? new Set(options.categories) : null);
  const jwtActive = !catSet || catSet.has('JWT_BEARER');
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
  let tokenRoom = 0; // so many characters more of a sign-in token that is held back cannot decide what it is

  const flushTo = (targetPendingLen, isFinal) => {
    if (targetPendingLen <= 0 && !isFinal) return '';
    const win = leftContext + pending;
    const base = leftContext.length;
    let targetEnd = isFinal ? win.length : base + targetPendingLen;
    const hits = scanDeterministic(win, options).filter((h) => h.end > base && h.start < targetEnd);
    if (!isFinal) {
      for (const h of hits) {
        if (h.start < targetEnd && h.end > targetEnd) {
          if (!reachesLimit(win, h.start, h.end, h.category === 'PEM_PRIVATE_KEY' ? maxBlockChars : maxTokenChars)) {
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
            if (drainingTokenRe === DRAIN_BEARER_RE && incoming.includes('=')) drainingTokenRe = DRAIN_BEARER_END_RE;
            return drainedText;
          }
          emitted += drainedText;
          incoming = incoming.slice(dm[0].length);
        }
        drainingTokenRe = null;
        drainingObserveOnly = false;
      }
      pending += incoming;
      // A long token that arrives character by character would be read from its start each time.
      if (incoming.length < tokenRoom && /^[A-Za-z0-9_-]+$/.test(incoming)) {
        tokenRoom -= incoming.length;
        return emitted;
      }
      tokenRoom = 0;
      const win = leftContext + pending;
      const base = leftContext.length;
      const [openPem, isKey] = pemActive ? findOpenPem(win, base) : [-1, false];
      if (isKey && openPem >= base && reachesLimit(win, openPem, win.length, maxBlockChars + 1)) {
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
          const obsCut = holdbackCut(pending, holdbackChars);
          return obsCut > 0 ? flushTo(obsCut, false) : '';
        }
        if (openPem > base) emitted += flushTo(openPem - base, false);
        emitted += formatTag({ category: 'PEM_PRIVATE_KEY', isSecret: true }, 'PEM_PRIVATE_KEY', options, styleCounts);
        pemDrain = true;
        pemTail = win.slice(-64);
        pending = '';
        return emitted;
      }
      let safeCut = holdbackCut(pending, holdbackChars);
      if (openPem >= base && !options.observeOnly) safeCut = Math.min(safeCut, openPem - base);
      let tokenStart = -1;
      if (jwtActive) {
        const token = PARTIAL_JWT.exec(win);
        if (token && token.index >= base) {
          tokenStart = token.index;
          if (safeCut >= tokenStart - base && token[3] === undefined) {
            if (token[2] !== undefined) tokenRoom = 16384 - token[2].length;
            else if (!token[0].includes('.')) tokenRoom = 8192 - token[1].length;
          }
          safeCut = Math.min(safeCut, tokenStart - base);
        }
      }
      if (passwordActive) {
        const uq = UNCLOSED_QUOTED_PASSWORD_P1_P2A_RE.exec(win) || UNCLOSED_QUOTED_PASSWORD_P2B_RE.exec(win);
        if (uq && !reachesLimit(win, Math.max(base, uq.index), win.length, Math.max(maxTokenChars, 336) + 1)) {
          safeCut = Math.min(safeCut, Math.max(0, uq.index - base));
        }
      }
      const hits = scanDeterministic(win, options);
      for (const h of hits) {
        if (h.start >= base && h.end === win.length) {
          const canGrowFurther = h.category !== 'PEM_PRIVATE_KEY' && (h.category !== 'CUSTOM_DENYLIST' || Boolean(h.isPrefix)) && !h.isLiteral;
          if (!canGrowFurther) continue;
          if (tokenStart >= 0 && h.start >= tokenStart) continue; // it may turn out to be a sign-in token, and is held until then
          if (!reachesLimit(win, h.start, win.length, maxTokenChars)) {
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
export async function* guardStream(chunks: AsyncIterable<string> | Iterable<string>, options: GuardsScanOptions = {}): AsyncGenerator<string, void, unknown> {
  const proc = createStreamProcessor(options);
  for await (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Synchronous iterable streaming redactor for conformance testing and synchronous chunk pipelines. */
export function* guardStreamSync(chunks: Iterable<string>, options: GuardsScanOptions = {}): Generator<string, void, unknown> {
  const proc = createStreamProcessor(options);
  for (const chunk of chunks) {
    const piece = proc.push(chunk);
    if (piece) yield piece;
  }
  const tail = proc.flush();
  if (tail) yield tail;
}

/** Web Streams API WHATWG TransformStream<string, string> wrapper for Edge and fetch streaming. */
export function createGuardTransformStream(options: GuardsScanOptions = {}): TransformStream<string, string> {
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

// A whole number over 2^53, such as the id of a message in a chat service, is rounded by JSON.parse and then names another
// record. Node 21 and later keep it as it was written. Node 18 and 20 cannot, so there it is rounded as before.
export function parseJsonExact(text: string): any {
  if (typeof JSON.rawJSON !== 'function') return JSON.parse(text);
  return JSON.parse(text, (_key, v, ctx) => (typeof v === 'number' && !Number.isSafeInteger(v) && /^-?\d+$/.test(ctx?.source ?? '') ? JSON.rawJSON(ctx.source) : v));
}
// Such a number and a date have no fields to look through: copied field by field, they would come out as {}.
export const keepsAsIs = (v: unknown): boolean => v instanceof Date || (typeof JSON.isRawJSON === 'function' && JSON.isRawJSON(v));

function scrubAssembledValue(val, scanOpts, shouldBlock, observeOnly, stats, name = '') {
  if (keepsAsIs(val)) return val;
  const found = (hits) => {
    for (const h of hits) stats.categories.add(h.category);
    stats.redactionCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Response blocked by GUARDS.md stream_output policy', {
        boundary: 'stream_output',
        reasonCode: 'GUARDS_STREAM_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
  };
  if (typeof val === 'string') {
    if (val.length > 4096 && !val.includes('PRIVATE KEY-----') && (/^data:[^;]{1,128};base64,/i.test(val) || /^[A-Za-z0-9+/=\r\n]+$/.test(val))) {
      return val;
    }
    const hits = scanNamedText(name, val, scanOpts);
    if (hits.length === 0) return val;
    found(hits);
    return observeOnly ? val : redactHits(val, hits, scanOpts);
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubAssembledValue(item, scanOpts, shouldBlock, observeOnly, stats, name));
  }
  if (val && typeof val === 'object') {
    if (val.type === 'thinking' && typeof val.signature === 'string' && !shouldBlock) return val;
    if (val.type === 'redacted_thinking') return val;
    const next = {};
    for (const [k, v] of Object.entries(val)) {
      if (k === 'id' || k === 'signature' || k === 'thoughtSignature' || k === 'model' || k === 'type' || k === 'role') {
        next[k] = v;
      } else {
        setField(next, redactFieldName(k, scanOpts, found, !observeOnly), scrubAssembledValue(v, scanOpts, shouldBlock, observeOnly, stats, k));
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
export function createSseGuardTransformStream(scanOpts: GuardsScanOptions = {}, meta: GuardsSseTransformMeta = {}): TransformStream<Uint8Array | string, Uint8Array | string> {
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
  const formatSseFrame = (headers: string[], payload: any, original?: string): string => {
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
      parsed = parseJsonExact(dataPayload);
    } catch {
      parsed = null;
    }
    if (!parsed || typeof parsed !== 'object') {
      // Plain text, or a value that is no object: looked through as one text of its own.
      const rawFrame = (text) => [...nonDataLines, ...text.split('\n').map((line) => `data: ${line}`)].join('\n');
      const named = nonDataLines.find((line) => line.startsWith('event:')) ?? '';
      const before = channels.get('raw');
      const ended = before && before.named !== named ? flushMatchingChannels('raw') : []; // an event of another name is another text
      const entry = getChannel('raw');
      entry.named = named;
      entry.makeSyntheticFrame = rawFrame;
      const safe = entry.proc.push(dataPayload); // events are pieces of one text, as a model sends them
      collectChannelStats(entry);
      return safe ? [...ended, rawFrame(safe)] : ended;
    }

    // Plain text that is still held back stands before this event, so it goes out first. A sign of life between two pieces does not end it.
    if (!/^(?:ping|heartbeat|keep-?alive)$/i.test(String(parsed.type ?? ''))) {
      const waiting = flushMatchingChannels('raw');
      if (waiting.length > 0) {
        framesProcessed -= 1; // this event is counted once
        return [...waiting, ...processSingleFrame(frame)];
      }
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
          if (hasFinish) choice.delta[field] += flushChannel(getChannel(`${key}:${field}`));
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
    // Many events of this API repeat what has been written so far: each that ends something, whether it is done, cut off or failed, and
    // those that start or go on with the instructions in them.
    const whole = ['response', 'item', 'part'].filter((field) => parsed[field] && typeof parsed[field] === 'object');
    const ends = /^response\.(?:completed|incomplete|failed|cancelled|output_item\.done|content_part\.done)$/.test(parsed.type || '');
    if (ends || (whole.length > 0 && !Array.isArray(parsed.candidates))) {
      if (ends) prefixFrames.push(...flushMatchingChannels('responses:'));
      const before = aggregateStats.redactionCount;
      for (const field of whole) parsed[field] = scrubAssembledValue(parsed[field], scanOpts, shouldBlock, observeOnly, aggregateStats);
      return [...prefixFrames, aggregateStats.redactionCount === before ? originalFrame() : formatSseFrame(nonDataLines, parsed)];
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
          redactionCount: action === 'flag' || mode === 'dry-run' ? 0 : aggregateStats.redactionCount,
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
  if (keepsAsIs(node)) return node;
  if (node === null || node === undefined) return node;
  const found = (hits) => {
    for (const h of hits) state.categories.add(h.category);
    state.hitCount += hits.length;
    if (shouldBlock) {
      throw new GuardsBlockedError('Outbound request blocked by GUARDS.md input policy', {
        boundary: 'input',
        reasonCode: 'GUARDS_INPUT_BLOCKED',
        categories: Array.from(new Set(hits.map((h) => h.category))),
      });
    }
    if (!observeOnly) state.mutated = true;
  };
  if (typeof node === 'string') {
    if (parentKey && SKIP_OUTBOUND_KEYS.has(parentKey)) return node;
    if (isLargeBase64Payload(node)) return node;
    const hits = scanNamedText(parentKey, node, scanOpts);
    if (hits.length === 0) return node;
    found(hits);
    return observeOnly ? node : redactHits(node, hits, scanOpts);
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
        const name = redactFieldName(k, scanOpts, found, !observeOnly);
        if (scrubbed !== v || name !== k) objChanged = true;
        setField(nextObj, name, scrubbed);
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
export function createGuardedFetch(options: GuardedFetchOptions = {}): typeof fetch {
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
          parsedBody = parseJsonExact(bodyText);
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
        parsedRes = parseJsonExact(rawJson);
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

const MUTATING_TOOL_HINT_RE = /^(?:Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|replace|create|str_replace_editor|delete_file|remove_file|move_file|rename_file|copy_file|update_file|append_file|append_to_file|insert_edit_into_file|save_file|patch_file)$/i;

// Which files a tool call names. A tool may call its arguments anything, so the names are compared without case, `_` and `-`.
// What a field with such a name holds is text: to write, to look for, to say. It is never the name of a file.
const TEXT_FIELD_RE = /^(?:body|title|subject|summary|header|caption|notes?|reason|question|answer|q|search|instructions?|comment|glob|includes?|needle|repl|replacement|keywords?|terms?|phrase|code|old|new|\w*(?:exclude|ignore|skip|omit)\w*)$|(?:contents?|text|string|str|messages?|query|pattern|regexp?|prompt|description|ext|extensions?|globs?|filters?|terms?|selector|thoughts?|observations?)$|^filetypes?$/;
// What a field with such a name holds is a file, a folder or an address.
const FILE_FIELD_RE = /^(?:path|file)|(?:paths?|files?|filenames?|dirs?|directory|directories|folders?|uris?|urls?|href|location)$|^(?:sources?|src|targets?|destinations?|dest|dst)$/;
// These count inside a list of files, { files: [{ name: '.env' }] }, or when the tool works on files and a file of that name is there.
const LOOSE_FIELD_RE = /^(?:names?|labels?|tags?|entitynames?|librarynames?|element|topic|values?|from|to|payload)$/;
const COMMAND_FIELD_RE = /^(?:commands?|cmds?|commandline|shellcommand|shellscript)$/;
const FOLDER_FIELD_RE = /^(?:cwd|workdir|workingdir|workingdirectory|dir|dirpath|directory|folder|basepath|basedir|root|rootdir|rootpath|path)$/;
const TERMINAL_TOOL_RE = /shell|bash|terminal|console|(?:^|_)(?:repl|pty)(?:_|$)|stdin|with_process|to_process|command/;
const FILE_TOOL_NAME_RE = /file|dir|path|folder|copy|move|rename|upload|attach|disk|(?:^|_)(?:fs|cp|mv)(?:_|$)/;
const TRANSFER_TOOL_RE = /(?:^|_)(?:move|mv|rename|copy|cp)(?:_|$)/;
const SHELL_NAME_RE = /^(?:.*\/)?(?:(?:ba|z|da|k)?sh|eval|cmd|cmd\.exe|powershell|pwsh)$/i;

function percentDecoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text.replace(/%([0-7][0-9a-f])/gi, (_all, hex) => String.fromCharCode(parseInt(hex, 16)));
  }
}

/** The paths that a text may stand for: '.env' for file:.env, x://h/a?file=.env, %2eenv, HEAD:.env and .env:12. Empty for a page on another computer. */
export function pathSpellings(raw: string): string[] {
  const text = String(raw ?? '').trim().replace(/^(["'`])([^]*)\1$/, '$2').trim().replace(/^view-source:/i, '');
  const found = new Set<string>();
  const add = (given) => {
    let one = given.split('\0')[0].replace(/::\$DATA$/i, '');
    for (let i = 0; i < 3 && one && one.length <= 4096; i += 1) {
      found.add(one);
      const next = percentDecoded(one);
      if (next === one) break;
      one = next;
    }
  };
  const address = /^([a-z][a-z0-9+.-]+|[a-z](?=:\/\/)):(\/\/)?([^?#]*)(?:\?([^#]*))?(?:#([^]*))?$/i.exec(text); // one letter is a drive: C:\
  if (!address) {
    add(text);
    if (/[?#]/.test(text)) add(text.replace(/[?#][^]*$/, ''));
    if (text.startsWith('@')) add(text.slice(1));
    if (/.:\d+(?::\d+)?$/.test(text)) add(text.replace(/(?::\d+){1,2}$/, ''));
    else if (/^[^:\\/]{2,}:[^:]/.test(text)) add(text.slice(text.lastIndexOf(':') + 1));
    return Array.from(found);
  }
  const [, scheme, slashes, place, query = '', part = ''] = address;
  if (/^https?$/i.test(scheme)) {
    if (/^(?:[^/@]*@)?(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1?\])(?::\d+)?(?:\/|$)/i.test(place)) add(place.replace(/^[^/]*\/*/, ''));
    return Array.from(found);
  }
  if (slashes) {
    const rest = place.replace(/^[^/\\]*/, '');
    if (/^file$/i.test(scheme)) add(rest.replace(/^\/+(?=[a-z]:)/i, '').replace(/^\/{2,}/, '/'));
    else add(rest.replace(/^\/+/, ''));
    if (!place.startsWith('/')) add(place);
  } else {
    add(text);
    add(place);
    if (place.includes(':')) add(place.slice(place.lastIndexOf(':') + 1));
  }
  for (const one of query.split('&')) add(one.slice(one.indexOf('=') + 1).replace(/^file:\/*(?=\/)/i, ''));
  if (part) add(part);
  found.delete('');
  return Array.from(found);
}

// .en{v,x} names two files, and .en{v..x} three. The three signs stand for { , } that are not in quotes.
const BRACE = { '{': '\uE000', ',': '\uE001', '}': '\uE002' };
const withBraces = (word) => word.replaceAll(BRACE['{'], '{').replaceAll(BRACE[','], ',').replaceAll(BRACE['}'], '}');
// `room.names` is how many names all the braces of one call may give. {a..z}{a..z} alone gives 676. After that a star takes the place of the braces, and
// the proxy looks which files fit.
function eachOfBraces(word, room) {
  const each = (one) => {
    const held = /\uE000([^\uE000\uE002]*)\uE002/.exec(one);
    if (!held) return [withBraces(one)];
    const range = /^(.)\.\.(.)$/.exec(held[1]);
    const from = range && range[1].charCodeAt(0);
    const choices = range ? Array.from({ length: Math.min(100, Math.abs(range[2].charCodeAt(0) - from) + 1) }, (_, i) => String.fromCharCode(from + (range[2] > range[1] ? i : -i))) : held[1].split(BRACE[',']);
    const put = (choice) => each(one.slice(0, held.index) + choice + one.slice(held.index + held[0].length));
    if (choices.length > room.names) return put('*');
    room.names -= choices.length;
    return choices.flatMap(put);
  };
  if (!word.includes(BRACE['{'])) return [word];
  return word.length > 4096 ? [withBraces(word)] : each(word); // no path is that long
}

// A shell reads ` and $( in single quotes, and behind a backslash, as text: git commit -m 'docs: `cat .env`'. These two signs stand for them there.
const AS_TEXT = { '`': '\uE003', $: '\uE004' };
const markText = (text) => text.replaceAll('`', AS_TEXT['`']).replaceAll('$(', `${AS_TEXT.$}(`);
const asWritten = (word) => word.replaceAll(AS_TEXT['`'], '`').replaceAll(AS_TEXT.$, '$');

// What $'...' holds: \x2e and \056 are a full stop.
function withoutEscapes(text) {
  return text.replace(/\\(?:x([0-9a-f]{1,2})|u([0-9a-f]{1,4})|([0-7]{1,3})|([^]))/gi, (_all, hex, wide, octal, sign) => (sign ? { n: '\n', t: '\t', r: '\r' }[sign] ?? sign : String.fromCharCode(parseInt(hex ?? wide ?? octal, octal ? 8 : 16))));
}

// The words of a command as a shell would take them apart, one list for each command in it. `toFile` says behind which of <, > and << a word stands,
// `inside` holds the commands in the word's own $( ) and ` `.
function shellCommands(text, keepBackslash, room) {
  const commands = [];
  let words = [];
  let word = null;
  let quote = '';
  let toFile = false;
  let braces = 0;
  const end = () => {
    if (word !== null) {
      const inside = commandsInside(word).map((one) => asWritten(withBraces(one)));
      eachOfBraces(word, room).forEach((one, i) => words.push({ word: asWritten(one), toFile, inside: i === 0 ? inside : [] }));
      toFile = false;
    }
    word = null;
    braces = 0;
  };
  const endCommand = () => {
    end();
    toFile = false;
    if (words.length > 0) commands.push(words);
    words = [];
  };
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = '';
      else if (quote === "'") word += ch === '`' || (ch === '$' && text[i + 1] === '(') ? AS_TEXT[ch] : ch;
      else if (ch === '\\' && /[$`]/.test(text[i + 1] || '')) word += (keepBackslash ? ch : '') + AS_TEXT[text[i += 1]];
      else if (ch === '\\' && !keepBackslash && /["\\]/.test(text[i + 1] || '')) word += text[i += 1];
      else word += ch;
    } else if (ch === '$' && /["']/.test(text[i + 1] || '')) { // $'...' and $"..." are quotes too
      const held = /^\$'((?:[^'\\]|\\[^])*)'/.exec(text.slice(i, i + 4096));
      word = (word ?? '') + (held ? markText(withoutEscapes(held[1])) : '');
      if (held) i += held[0].length - 1;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      word ??= '';
    } else if (ch === '\\' && /[$`]/.test(text[i + 1] || '')) {
      word = (word ?? '') + (keepBackslash ? ch : '') + AS_TEXT[text[i += 1]];
    } else if (ch === '\\' && !keepBackslash) {
      i += 1;
      if (i < text.length && text[i] !== '\n') word = (word ?? '') + text[i];
    } else if (ch === '#' && word === null) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i += 1;
    } else if (ch === ' ' || ch === '\t' || ch === '\r') end();
    else if (ch === '{' && /,|\.\./.exec(/^\{(?:[^\s{};|&()<>]|\{[^\s{};|&()<>]*\})*\}/.exec(text.slice(i, i + 1024))?.[0] || '')) {
      word = (word ?? '') + BRACE[ch];
      braces += 1;
    } else if (braces > 0 && /[,}]/.test(ch)) {
      word += BRACE[ch];
      if (ch === '}') braces -= 1;
    } else if (/[\n;|&()`{}]/.test(ch)) {
      if (ch === '&' && /[<>]/.test(text[i - 1] || '')) continue; // 2>&1
      if (/[{}]/.test(ch)) end();
      else endCommand();
    } else if (ch === '<' || ch === '>') {
      end();
      toFile = ch === '<' && text[i - 1] === '<' ? '<<' : ch;
    } else word = (word ?? '') + ch;
  }
  endCommand();
  return commands;
}

// Programs that print, copy or send the files they are given. The letters are their options that take a word which is no file to open.
const OPENS = { cat: '', tac: '', nl: 'bdfhilnsvw', head: 'nc', tail: 'ncs', less: 'pPtTkoO', more: 'n', bat: 'lHr', batcat: 'lHr', od: 'AjNtSw', xxd: 'clgos', hexdump: 'ens', strings: 'ntTe', base64: 'wbo', base32: 'w', rev: '', sort: 'ktoST', uniq: 'fsw', cut: 'dfbc', paste: 'd', column: 'stcN', fold: 'w', fmt: 'w', pr: 'hlowNS', source: '', '.': '',
  sed: 'el', grep: 'ABCmeDd', egrep: 'ABCmeDd', fgrep: 'ABCmeDd', zgrep: 'ABCme', rg: 'ABCEmegtTjrMd', ag: 'ABCmGpW', ack: 'ABCm', awk: 'vF', gawk: 'vF', mawk: 'vF', nawk: 'vF', perl: 'eEIMm', ruby: 'eIr',
  cp: 'St', mv: 'St', ln: 'St', install: 'gmoSt', scp: 'iPoFcJlS', rsync: 'eBMT', tar: 'CfTXbHVIKN', gtar: 'CfTXbHVIKN', bsdtar: 'CfTXbHVIKN', zip: 'xinbtPZ', '7z': '', gzip: 'S', bzip2: '', xz: 'T', zstd: 'To', diff: 'xXUICWFS', vimdiff: '',
  'get-content': '', gc: '', type: '', 'select-string': '', sls: '', 'copy-item': '', cpi: '', 'move-item': '', dotenv: '' };
const SEARCHES_RE = /^(?:[efz]?grep|rg|ag|ack|sed|[gmn]?awk|perl|ruby|select-string|sls)$/; // their first word is what they look for or do
const COPIES_RE = /^(?:cp|mv|ln|install|scp|rsync|copy-item|cpi|move-item)$/; // their last word is where it goes
const TEXT_OPTION_RE = /^--?(?:exclude(?:-dir)?|include|ignore(?:-dir|-pattern|-glob)?|glob|iglob|type(?:-not)?|regexp|expression|pattern|rsh|filter|label|color|colour|(?:after-|before-)?context|max-count|max-depth|lines|bytes|delimiter|fields|key|field-separator|destination|encoding|tail|totalcount|head|first|last)$/i;
// Of the search programs also these. Their word is no file that is shown, and what they look for still comes.
const SEARCH_OPTION_RE = /^--(?:sortr?|threads|workers|engine|replace|assign|ignore-file|exclude-from|path-to-ignore|file-search-regex|type-(?:add|clear)|max-(?:filesize|columns)|maxdepth|colors|color-(?:line-number|match|path)|(?:group|context|path|field-(?:context|match))-separator|binary-files|devices|directories|pre(?:-glob)?|(?:regex|dfa)-size-limit|hostname-bin|hyperlink-format|generate|width|depth|pager|output|ackrc)$/;
// These can also stand alone: grep --color KEY .env, diff --context .env other.
const NUMBER_OPTION_RE = /^--?(?:(?:after-|before-)?context|max-count|max-depth|lines|bytes|tail|totalcount|head|first|last)$/i;
const takesNext = (option, next = '') => (NUMBER_OPTION_RE.test(option) ? /^[+-]?\d/.test(next) : !/^--colou?r$/.test(option) || /^(?:always|never|auto|ansi)$/.test(next));
const QUIET_RE = /^(?:--(?:quiet|silent|count|files-with(?:out)?-match(?:es)?|brief)|-[a-zA-Z]*[qclL][a-zA-Z]*)$/; // nothing of the file is shown
const WRAPS_RE = /^(?:sudo|doas|env|time|nohup|command|exec|nice|ionice|timeout|stdbuf|setsid|watch|then|do|else|if|while|until|!)$/;
// These take a whole command as one word.
const RUNS_TEXT_RE = /^(?:watch|ssh|su|doas|tmux|screen|script|parallel|nodemon|concurrently|entr|flock)$/;
const SMALL_PROGRAM_RE = /^(?:python[\d.]*|pypy3?|node|deno|bun|ruby|perl|php)$/;
const OPEN_CALL_RE = /(?:\bopen|\breadFileSync|\breadFile|\bcreateReadStream|\bfile_get_contents|\bfile|\b(?:File|IO)\.(?:read|open|readlines|foreach|binread))\s*(?:\(\s*)?(["'`])([^"'`\\\n]{1,1024})\1|\bPath\(\s*(["'])([^"'\\\n]{1,1024})\3\s*\)\s*\.\s*(?:read_text|read_bytes|open)\b/g;
const RUNS_STRING_RE = /\b(?:exec|eval|compile|system|popen|run|call|check_output|spawn\w*|Function|sh|bash)\s*(?:\(\s*)?(?:\[\s*)?(?:(["'])[^"']*\1\s*,\s*)*[rbfu]{0,2}$/i;
// Whether what stands at `at` is only said there: text = "open('.env')", or # never open('.env'). `remark` is how a remark starts in that language.
function isSaid(program, at, remark) {
  const line = program.slice(Math.max(program.lastIndexOf('\n', at - 1) + 1, at - 400), at);
  if (/^\s*(?:#|\/\/)/.test(line)) return true;
  let quote = '';
  let from = 0;
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === '\\') i += 1;
    else if (!quote && line.startsWith(remark, i) && /^$|[\s;)]/.test(line[i - 1] ?? '')) return true;
    else if (quote ? line[i] === quote : /["'`]/.test(line[i])) {
      from = i;
      quote = quote ? '' : line[i];
    }
  }
  return quote !== '' && !RUNS_STRING_RE.test(line.slice(0, from));
}
// Where the texts stand that Python writes over several lines, between three quotes.
function longTexts(program) {
  const found = [];
  const next = new Map(['"""', "'''"].map((quote) => [quote, program.indexOf(quote)]));
  for (;;) {
    const [first] = [...next].filter(([, at]) => at >= 0).sort((a, b) => a[1] - b[1]);
    if (!first) return found;
    const [quote, start] = first;
    const end = program.indexOf(quote, start + 3) + 3;
    if (end < 3) next.set(quote, -1); // it never ends
    else {
      found.push({ start, end });
      for (const [one, at] of next) if (at >= 0 && at < end) next.set(one, program.indexOf(one, end));
    }
  }
}
function openedIn(program, reader) {
  const found = new Set();
  const remark = /^(?:node|deno|bun)$/.test(reader) ? '//' : '#';
  const texts = longTexts(program).filter(({ start }) => !RUNS_STRING_RE.test(program.slice(Math.max(0, start - 200), start)));
  let t = 0;
  for (const held of program.matchAll(OPEN_CALL_RE)) {
    const one = held[2] ?? held[4];
    while (t < texts.length && texts[t].end <= held.index) t += 1;
    if (!found.has(one) && !(t < texts.length && texts[t].start < held.index) && !isSaid(program, held.index, remark)) found.add(one);
  }
  return found;
}

// What is written with <<EOF is text, except when a shell or a small program reads it. `read` gets the line that starts it and the text, and gives back
// what of it is a command.
function withoutHereDocuments(text, read) {
  if (!text.includes('<<')) return text;
  const lines = text.split('\n');
  const last = new Map<string, number>(lines.map((line: any, i: number) => [line.trim(), i]));
  const out = [];
  for (let i = 0; i < lines.length; i += 1) {
    const start = /(?<!<)<<-?[ \t]*(["']?)(\w+)\1/.exec(lines[i]);
    if (!start || !(last.get(start[2]) > i)) {
      out.push(lines[i]);
      continue;
    }
    const line = `${lines[i].slice(0, start.index)} ${lines[i].slice(start.index + start[0].length)}`;
    const held = [];
    for (i += 1; lines[i].trim() !== start[2]; i += 1) held.push(lines[i]);
    out.push(line, read(line, held.join('\n')));
  }
  return out.join('\n');
}

// The commands in $( ) and ` ` inside a word.
function commandsInside(word) {
  const found = word.includes('`') ? word.split('`').filter((_part, i, all) => i % 2 === 1 && i < all.length - 1) : [];
  for (let at = word.indexOf('$('); at >= 0;) {
    const end = word.indexOf(')', at);
    if (end < 0) break;
    found.push(word.slice(at + 2, end));
    at = word.indexOf('$(', end);
  }
  return found;
}

// curl -d @.env, --data-binary=@.env and -F 'file=@.env;type=text/plain' send the file. In an address =@ says nothing.
const sentIn = (word, before) => {
  const value = /^(?:-[a-zA-Z]*[dF]|--(?:data(?:-binary|-ascii|-urlencode)?|json|form))$/.test(before) ? word : /^(?:-[a-zA-Z]*[dF](?=@|\w+=[@<])|--(?:data(?:-binary|-ascii|-urlencode)?|json|form)=)([^]+)$/.exec(word)?.[1];
  return value && /(?:^|=)[@<]([^;]+)/.exec(value)?.[1];
};

// The files that a command plainly opens: the words that cat, grep, cp and their like are given, and open('...') in a one-line program. It does not
// follow a command any further, as the check for coding agents does, so that a word which only looks like a file stops nobody's work.
function commandFiles(text, found = [], depth = 0, room = { names: 2000, seen: new Set() }, isShell = false) {
  const push = (word, folder = '') => {
    const key = `${folder}\0${word}`;
    if (room.seen.has(key)) return;
    room.seen.add(key);
    const paths = pathSpellings(word);
    found.push({ named: word, paths: folder ? [...paths, ...paths.map((one) => `${folder}/${one}`)] : paths, inCommand: true, pattern: /[*?[]/.test(word) });
  };
  const shown = withoutHereDocuments(text, (line, held) => {
    // cat <<EOF | grep -F bash: behind a program that only prints, bash is a word like any other.
    const around = line.split(/[;|&]+/).flatMap((stage) => {
      const names = stage.trim().split(/\s+/).map((word) => word.replace(/^.*\//, ''));
      const first = names.find((word) => !/^\w+=/.test(word) && !WRAPS_RE.test(word)) || '';
      return Object.hasOwn(OPENS, first) && !SMALL_PROGRAM_RE.test(first) ? [] : names;
    });
    if (around.some((word) => SHELL_NAME_RE.test(word) || word === 'ssh')) return held;
    const reader = around.find((word) => SMALL_PROGRAM_RE.test(word));
    if (reader) openedIn(held, reader).forEach((one) => push(one));
    return '';
  });
  for (const keepBackslash of shown.includes('\\') ? [false, true] : [false]) {
    let folder = '';
    for (const words of shellCommands(shown, keepBackslash, room)) {
      const nameOf = (i) => (words[i]?.word || '').replace(/^.*[\\/](?=.)/, '').toLowerCase();
      const isKnown = (i) => Object.hasOwn(OPENS, nameOf(i)) || SMALL_PROGRAM_RE.test(nameOf(i)) || SHELL_NAME_RE.test(nameOf(i));
      let at = 0;
      while (at < words.length && (/^\w+=/.test(words[at].word) || WRAPS_RE.test(nameOf(at)))) {
        const next = WRAPS_RE.test(nameOf(at)) ? [1, 2, 3, 4].find((n) => isKnown(at + n)) : 1;
        if (next === undefined && RUNS_TEXT_RE.test(nameOf(at))) break;
        at += next ?? 1;
      }
      if (words.some(({ word }, i) => i < at && word === 'command' && /^-[vV]$/.test(words[i + 1]?.word || ''))) continue; // command -v dotenv
      let name = nameOf(at);
      const given = words.slice(at + 1);
      if (name === 'cd' && given[0] && !/^(?:[~$-]|\/|[a-z]:)/i.test(given[0].word)) {
        const next = folder ? `${folder}/${given[0].word}` : given[0].word;
        folder = next.length > 1024 ? '' : next; // no project is that deep
      }
      if (depth < 4) for (const { inside } of words) for (const inner of inside) commandFiles(inner, found, depth + 1, room);
      // python3 -c '...' 'more': what stands behind the program is data.
      if (SMALL_PROGRAM_RE.test(name)) {
        given.forEach(({ word }, i) => {
          if (/^-/.test(word) || /^(?:-[a-zA-Z]*[cepr]|--(?:eval|print|run)|eval)$/.test(given[i - 1]?.word || '')) openedIn(word, name).forEach((one) => push(one, folder));
        });
      }
      if (depth < 4) {
        given.forEach(({ word }, i) => {
          if (/\s/.test(word) && (RUNS_TEXT_RE.test(name) || (SHELL_NAME_RE.test(name) && (name === 'eval' || /^(?:-[a-z]*c|--?command|\/c)$/i.test(given[i - 1]?.word || ''))))) commandFiles(word, found, depth + 1, room, /^(?:ba|z|k|da|a)?sh$/.test(name));
        });
      }
      if (/^(?:curl|wget)$/.test(name)) { // only what they send
        given.forEach(({ word }, i) => {
          const sent = /^--(?:upload|post|body)-file=([^]+)$/.exec(word)?.[1] ?? (/^(?:-T|--(?:upload|post|body)-file)$/.test(given[i - 1]?.word || '') ? word : sentIn(word, given[i - 1]?.word || '') ?? (/^file:/i.test(word) ? word : ''));
          if (sent) push(sent, folder);
        });
        continue;
      }
      if (name === 'git' && given[0]?.word === 'show') given.slice(1).filter(({ word }) => /^[^-:][^:]*:./.test(word)).forEach(({ word }) => push(word));
      if (name === 'git' && given[0]?.word === 'grep') {
        given.splice(0, given.length, ...given.slice(1).filter(({ word }) => !/^:[(!^]/.test(word))); // :(exclude).env
        name = 'grep';
      }
      if (!Object.hasOwn(OPENS, name) || (isShell && name === 'type')) continue; // in sh and bash, type says where a command is
      if (name === '7z' && !/^[au]$/.test(given.find(({ word }) => !word.startsWith('-'))?.word || '')) continue; // the others name what is in the archive
      const files = [];
      let isOver = false; // behind --
      let looksFor = SEARCHES_RE.test(name);
      let isQuiet = false;
      let isLeftOut = false;
      for (let i = 0; i < given.length; i += 1) {
        const { word, toFile } = given[i];
        if (toFile) {
          if (toFile === '<') files.push(word);
        } else if (!isOver && word === '--') isOver = true;
        else if (!isOver && /^-./.test(word)) {
          const letter = /^-[a-zA-Z]+$/.test(word) ? word.at(-1) : '';
          const isText = (TEXT_OPTION_RE.test(word) && takesNext(word, given[i + 1]?.word)) || (SEARCHES_RE.test(name) && SEARCH_OPTION_RE.test(word)) || (letter !== '' && OPENS[name].includes(letter) && !/^(?:get-content|gc|type)$/.test(name));
          if (SEARCHES_RE.test(name) && (/^(?:-[a-zA-Z]*[ef]|--(?:regexp|expression|file)|-[Pp]attern)$/.test(word) || /^(?:-[ef].|--(?:regexp|expression|file)=)/.test(word))) looksFor = false;
          if (/^(?:[efz]?grep|rg|ag|ack|diff)$/.test(name) && QUIET_RE.test(word)) isQuiet = true;
          if (name === 'zip' && /^(?:-x|--exclude)$/.test(word)) isLeftOut = true;
          if (isText) i += 1;
          else if (/^-(?:literal)?path$/i.test(word) && looksFor && given[i + 1]) files.push(given[i += 1].word); // Select-String -Path README.md .env
        } else if (looksFor) looksFor = false;
        else if (!isLeftOut) files.push(word);
      }
      if (isQuiet) continue;
      if (/^(?:perl|ruby)$/.test(name)) { // perl -ne '...' file reads the file, perl file runs it
        const start = given.findIndex(({ word }) => !word.startsWith('-'));
        const flags = given.slice(0, Math.max(0, start)).map(({ word }) => (/^-[a-z]{1,4}$/.test(word) ? word : '')).join('');
        if (!/[np]/.test(flags) || !flags.includes('e')) continue;
      }
      if (/^(?:g|bsd)?tar$/.test(name) && !given.some(({ word }, i) => (i === 0 ? /^-?[a-zA-Z]*[cru]/.test(word) : /^-[a-zA-Z]*[cru]/.test(word)) || /^--(?:create|append|update)$/.test(word))) continue;
      if (COPIES_RE.test(name) && files.length > 1 && !given.some(({ word }) => /^(?:-t|--target-directory)/.test(word))) files.pop();
      for (const one of files) push(one, folder);
    }
  }
  return found;
}

/**
 * The files a tool call names: [{ named: as the call writes it, paths: what it may stand for, inCommand }]. `isThere(path)` is asked about short
 * texts under names that say nothing, such as { args: ['.env'] }. Without it only the names of the fields count.
 */
export function filesInCall(toolName: string, args: any, isThere: ((path: string) => boolean) | null = null): Array<{ named: string; paths: string[]; inCommand: boolean; pattern?: boolean }> {
  const found = [];
  const tool = String(toolName || '').replace(/([a-z])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase();
  const isTerminal = TERMINAL_TOOL_RE.test(tool) && !/apple_?script|osascript/.test(tool);
  const isOnFiles = FILE_TOOL_NAME_RE.test(tool);
  const add = (named, paths) => {
    if (paths.length > 0) found.push({ named, paths, inCommand: false });
  };
  const addAll = (text) => {
    for (const one of new Set([text, ...text.split(/[\n\r,]+/).slice(0, 1000)])) if (one.trim() && one.length <= 4096) add(one.trim(), pathSpellings(one));
  };
  const walk = (value, name, inFiles, isTop = false) => {
    const field = name.replace(/[_\-. ]/g, '').toLowerCase();
    const isCommand = COMMAND_FIELD_RE.test(field) || (isTerminal && /^(?:script|input|chars|text|keys)$/.test(field));
    const isText = TEXT_FIELD_RE.test(field);
    const isFile = !isText && (FILE_FIELD_RE.test(field) || (/^(?:from|to)$/.test(field) && TRANSFER_TOOL_RE.test(tool)));
    if (Array.isArray(value)) {
      // ["cat", ".env"] is one command, ["cd src", "cat .env"] are two.
      if (isCommand && field !== 'commands' && value.length > 1 && value.every((one) => typeof one === 'string') && !/\s/.test(value[0])) {
        commandFiles(value.map((one) => `'${one.replace(/'/g, "'\\''")}'`).join(' '), found);
      } else for (const one of value) walk(one, name, inFiles);
      return;
    }
    if (value && typeof value === 'object') {
      for (const [key, one] of Object.entries(value)) {
        if (isFile && /[./]/.test(key)) add(key, pathSpellings(key)); // { files: { '.env': 'A=1' } }
        walk(one, key, inFiles || isFile);
      }
      return;
    }
    if (typeof value !== 'string' || value === '') return;
    if (/^\s*[[{]/.test(value) && (isCommand || !isText) && value.length <= 4 * 1024 * 1024) {
      let held = null;
      try {
        held = JSON.parse(value);
      } catch {
        // it only starts like JSON
      }
      if (held && typeof held === 'object') return walk(held, name, inFiles);
    }
    if (isCommand || (isTop && isTerminal)) commandFiles(value.replace(/\{enter\}/gi, '\n'), found);
    else if (isText) return;
    else if (isFile || isTop || (inFiles && LOOSE_FIELD_RE.test(field))) addAll(value);
    else if (value.length < 1024 && !/[\n\r\0]/.test(value)) {
      const paths = pathSpellings(value);
      if (/^(?:view-source:)?file:/i.test(value.trim())) add(value, paths);
      else if ((isOnFiles || !LOOSE_FIELD_RE.test(field)) && isThere && paths.some((one) => isThere(one))) add(value, paths);
    }
  };
  if (typeof args === 'string' && /^\s*[[{]/.test(args)) {
    try {
      args = JSON.parse(args); // OpenAI sends them as text
    } catch {
      // a command, a patch or a path
    }
  }
  const patch = typeof args === 'string' ? args : /patch|diff/.test(tool) ? [args?.patch, args?.input, args?.command, args?.diff, args?.content].find((one) => typeof one === 'string' && one) : '';
  const patched = /patch|diff/.test(tool) ? extractCorePatchTargets(patch) : [];
  for (const one of patched) add(one, [one]);
  if (typeof args !== 'string' || patched.length === 0) walk(args, '', false, true);
  // { directory: 'config', filename: 'prod.json' } is one file.
  const folders = args && typeof args === 'object' ? Object.entries(args).filter(([key, one]) => typeof one === 'string' && one.length <= 1024 && FOLDER_FIELD_RE.test(key.replace(/[_\-. ]/g, '').toLowerCase())).map(([, one]) => one.replace(/^file:\/\//i, '')) : [];
  for (const one of found) {
    const inside = one.paths.filter((path) => !/^(?:[\\/~]|[a-z]:)/i.test(path));
    for (const folder of folders) if (folder !== one.named) one.paths = [...one.paths, ...inside.map((path) => `${folder}/${path}`)];
  }
  return found;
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

function scrubStructuredValue(value, scanOpts, allowedKeys, currentPath, stats, redactValues, name = '') {
  if (value === null || value === undefined || keepsAsIs(value)) return value;
  const found = (hits) => {
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
  };
  if (typeof value === 'string') {
    const isVaultExempt = Boolean(
      allowedKeys && currentPath && (allowedKeys.has(currentPath) || allowedKeys.has(currentPath.split('.').pop())),
    );
    const effectiveOpts = isVaultExempt ? { ...scanOpts, onlySecrets: true } : scanOpts;
    const hits = scanNamedText(name, value, effectiveOpts);
    if (hits.length === 0) return value;
    found(hits);
    return redactValues ? redactHits(value, hits, effectiveOpts) : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubStructuredValue(item, scanOpts, allowedKeys, currentPath, stats, redactValues, name));
  }
  if (typeof value === 'object') {
    const next = {};
    for (const [k, v] of Object.entries(value)) {
      const subPath = currentPath ? `${currentPath}.${k}` : k;
      setField(next, redactFieldName(k, scanOpts, found, redactValues), scrubStructuredValue(v, scanOpts, allowedKeys, subPath, stats, redactValues, k));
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

export function createGuardPipeline(options: GuardPipelineOptions = {}): GuardPipeline {
  const policy = typeof options.policy === 'string'
    ? parseGuardsPolicy(options.policy)
    : (options.policy || createDefaultGuardsPolicy());
  // A caller can opt a policy into verification. With no policy the built-in
  // pipeline continues to redact locally without invoking an outside verifier.
  const premiseVerifier = options.policy && typeof options.premiseVerifier === 'function' ? options.premiseVerifier : null;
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

  const applyCustomGuardsSync = (boundaryName: GuardsBoundaryName, currentRes: any): any => {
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

  const applyCustomGuardsOnStructured = (boundaryName: GuardsBoundaryName, currentRes: any, structuredVal: any): any => {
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

  const evaluateTextBoundary = (boundaryName: GuardsBoundaryName, action: GuardsTextBoundaryAction, rawText: unknown): any => {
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
      const candidates = filesInCall(toolName, args);
      if (typeof explicitPath === 'string' && explicitPath) candidates.unshift({ named: explicitPath, paths: pathSpellings(explicitPath), inCommand: false });
      const isMutating = MUTATING_TOOL_HINT_RE.test(toolName);

      for (let i = 0; i < candidates.length; i += 1) {
        const { named: candidate, paths, inCommand } = candidates[i];
        if (isMutating && !inCommand && paths.some((one) => isSelfProtectedPath(one, repoRoot))) {
          if (dryRun) {
            return { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_SELF_PROTECTED_PATH', categories: ['SELF_PROTECTED_PATH'], args, matchedPath: candidate };
          }
          return { ok: false, allowed: false, decision: 'block', boundary: 'tool_call', reasonCode: 'GUARDS_SELF_PROTECTED_PATH', categories: ['SELF_PROTECTED_PATH'], args, matchedPath: candidate };
        }
        if (paths.some((one) => matchDenyPath(pathInProject(one, repoRoot), policy.piiRedaction.denyPaths))) {
          if (dryRun) {
            return { ok: true, allowed: true, decision: 'flag', boundary: 'tool_call', reasonCode: 'GUARDS_DENY_PATH', categories: ['DENY_PATH'], args, matchedPath: candidate };
          }
          return { ok: false, allowed: false, decision: 'block', boundary: 'tool_call', reasonCode: 'GUARDS_DENY_PATH', categories: ['DENY_PATH'], args, matchedPath: candidate };
        }
      }

      // The rules for actions. `ask` is handed to the app: it asks, and after a yes it makes the call itself.
      if (policy.actions && Object.keys(policy.actions).length > 0) {
        let covered;
        try {
          covered = coveringAction(policy, { toolName, toolArgs: args, host: options.host || '', server: options.server || '' });
        } catch (err) {
          if (!err || !err.tooMuch) throw err;
          covered = { name: 'unreadable', decision: 'deny', seen: toolName, via: '', why: `${err.tooMuch}, too deep to read`, fields: [], commands: [] };
        }
        if (covered) {
          const { decision, reasonCode, reason } = actionAnswer(policy, covered, { canAsk: options.canAsk !== false });
          return { ok: dryRun, allowed: dryRun, decision: dryRun ? 'flag' : 'block', boundary: 'tool_call', reasonCode, categories: [covered.name], args, action: covered.name, actionDecision: decision, error: reason };
        }
      }

      let baseRes;
      if (action === 'off' || !baseScanOpts.enabled) {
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

      if (!hasCustomGuardsFor('tool_call')) {
        return baseRes;
      }
      const cg = applyCustomGuardsOnStructured('tool_call', baseRes, baseRes.args);
      if (cg.decision === 'block') {
        return {
          ok: false,
          allowed: false,
          decision: 'block',
          boundary: 'tool_call',
          reasonCode: cg.reasonCode || 'GUARDS_TOOL_CALL_BLOCKED',
          categories: cg.categories,
          args,
        };
      }
      return {
        ok: cg.ok,
        allowed: cg.allowed,
        decision: cg.decision,
        boundary: 'tool_call',
        reasonCode: cg.reasonCode,
        categories: cg.categories,
        args: cg.decision === 'redact' ? cg.value : baseRes.args,
      };
    },

    guardToolOutput(result = {}) {
      const { output } = typeof result === 'string' ? { output: result } : namedValues('guardToolOutput', '{ output }', result);
      const action = policy.boundaries.toolOutput;
      if (typeof output === 'string' || output === null || output === undefined) {
        const res = evaluateTextBoundary('tool_output', action, output ?? '');
        return { ...res, output: output === null && res.text === '' ? null : res.text };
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

    async guardMemoryWrite(entry: any = {}): Promise<any> {
      const { userMessage = '', draftReply = '', record } = namedValues('guardMemoryWrite', '{ userMessage, draftReply, record }', entry);
      const action = policy.boundaries.memoryWrite;
      if (action === 'off' && !hasCustomGuardsFor('memory_write')) {
        return { ok: true, allowed: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], record, draftReply };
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
      if (action === 'block' && stats.hitCount > 0) {
        return {
          ok: dryRun, allowed: dryRun, decision: dryRun ? 'flag' : 'block',
          boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED',
          categories, record: dryRun ? record : null, draftReply: dryRun ? draftReply : '',
        };
      }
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

      if (shouldRedact && policy.premiseGuard.enabled && premiseVerifier) {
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

export function renderDenyPaths(paths: string[]): string {
  if (paths.length === 0) return 'deny_paths: []';
  const short = (p) => p.replace(/^\*\*\/([^/]+)$/, '$1');
  return ['deny_paths:', ...paths.map((p) => `  - ${JSON.stringify(short(p))}`)].join('\n');
}

/** Convert a legacy GUARDRAILS.md document into a GUARDS.md 1.0 policy file. */
export function convertGuardrailsMd(sourceMarkdown: string): string {
  const norm = sourceMarkdown.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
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
          for (const { pattern, line } of ruleResources) {
            checkPattern(pattern, line);
            extraDeny.push(pattern);
          }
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
              for (const pattern of parsed) checkPattern(pattern, lineNum);
              extraDeny.push(...parsed);
            } else if (typeof parsed === 'string' && parsed) {
              checkPattern(parsed, lineNum);
              extraDeny.push(parsed);
            } else {
              throw new GuardsPolicyParseError('Invalid deny_paths value in source policy', lineNum);
            }
            inDeny = false;
          }
        } else if (inDeny && t.startsWith('- ')) {
          const val = parseScalar(cleanLine.slice(2).trim(), lineNum);
          if (typeof val !== 'string') {
            throw new GuardsPolicyParseError('Invalid deny_paths item in source policy', lineNum);
          }
          checkPattern(val, lineNum);
          extraDeny.push(val);
        } else if (indent === 0 && cleanLine === 'rules:') {
          inDeny = false;
          inRules = true;
          ruleItemIndent = -1;
        } else if (inRules) {
          if (inRuleResources && indent >= resourcesIndent && t.startsWith('- ')) {
            const val = parseScalar(cleanLine.slice(2).trim(), lineNum);
            if (typeof val !== 'string') {
              throw new GuardsPolicyParseError('Invalid rule resource item in source policy', lineNum);
            }
            ruleResources.push({ pattern: val, line: lineNum });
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
                for (const pattern of parsed) ruleResources.push({ pattern, line: lineNum });
              } else if (typeof parsed === 'string' && parsed) {
                ruleResources.push({ pattern: parsed, line: lineNum });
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

  const denyPaths = unionStrings(createDefaultGuardsPolicy().piiRedaction.denyPaths, extraDeny.map(normalizeDenyPattern));
  const denyBlock = renderDenyPaths(denyPaths);
  const finalBody = body || '# Guardrails for this repository\n\nNever print a value from a file that `deny_paths` matches.';
  return `---
guards_spec: "1.0"
mode: ${mode}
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

export function scanCustomDetectors(text: string, compiledDetectors: readonly GuardsCustomDetectorSpec[]): Array<GuardsScanHit & { value: string }> {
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
  const out: Record<string, any> = {};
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

export function validateCustomDetectorsConfig(rawInput: any): { ok: boolean; error?: string; detectors?: GuardsCustomDetectorSpec[] } {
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

const COMPILER_INT8_FACETS: any[] = [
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
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - ".npmrc"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
---
`,
    detectors: [],
  },
  'fintech-pci': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*.p12"
  - "*.jks"
redaction:
  presets: [secrets, financial, pii]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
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
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*.sql"
  - "*.sqlite*"
  - "*.hl7"
  - "*fhir*.json"
redaction:
  presets: [secrets, clinical, pii, financial]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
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
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
redaction:
  presets: [secrets, pii, financial, clinical]
  style: indexed-placeholder
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: true
  vault_allow_tools:
    billing.lookupCustomer: [email]
    crm.findTicket: [email, phone]
---
`,
    detectors: [],
  },
  'byog-custom': {
    markdown: `---
guards_spec: "1.0"
mode: enforce
boundaries:
  input: redact
  tool_call: block_secrets
  tool_output: redact
  stream_output: redact
  memory_write: redact
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "internal-tokens.json"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  denylist:
    - "acme_pat_"
    - "INTERNAL-CONFIDENTIAL"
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
boundaries:
  input: redact
  tool_call: block
  tool_output: redact
  stream_output: redact
  memory_write: block
deny_paths:
  - ".env"
  - ".env.*"
  - "*.pem"
  - "*.key"
  - "*id_rsa*"
  - "*id_ed25519*"
  - "*.tfvars"
  - "*.tfstate*"
  - "kubeconfig*"
redaction:
  presets: [secrets, pii, financial, clinical]
  code_diff_immunity: true
  holdback_chars: 256
  vault_enabled: false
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
export function compilePolicyFromPrompt(rawPrompt: string, options: { template?: string; extraNote?: string } = {}): CompiledPromptPolicyResult {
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

  if (facetSet.has('clinical')) {
    suggestions.push('Pair GUARDS.md with a local offline NER adapter (such as Presidio) via createGuardPipeline({ customGuards }) for free-text clinical notes.');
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
  const facetMemWrite = facetSet.has('tool_call_block') && facetSet.has('fail_closed_premise') ? 'block' : 'redact';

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

  const yamlLines = [
    '---',
    'guards_spec: "1.0"',
    'mode: enforce',
    renderDenyPaths([...denyPaths]),
    'boundaries:',
    `  input: ${bInput}`,
    `  tool_call: ${toolCall}`,
    `  tool_output: ${bToolOut}`,
    `  stream_output: ${bStreamOut}`,
    `  memory_write: ${bMemWrite}`,
    'redaction:',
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
  if (mergedDenylist.length > 0) {
    yamlLines.push('  denylist:');
    for (const ep of mergedDenylist) {
      yamlLines.push(`    - "${ep.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
    }
  }
  yamlLines.push(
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

  const customDetectors: { $schema: string; custom_detectors_spec: '1.0'; detectors: GuardsCustomDetectorSpec[] } = {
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
// Actions (GUARDS.md 1.1, section 10): which rule covers a command or a tool
// ---------------------------------------------------------------------------
// First a command line is taken apart as a shell does it, then every command in it and every command that one of them starts is looked up
// in the tables below. docs/actions.md shows the tables to people. The check has a fuller reader of its own, which knows the files and the
// folders, and hands over what it found as well.

// What stands behind the last slash, as path.posix.basename says it.
function lastPart(text) {
  let end = text.length;
  while (end > 0 && text[end - 1] === '/') end -= 1;
  return text.slice(text.lastIndexOf('/', end - 1) + 1, end);
}

const SHELL_RE = /^(?:(?:ba|z|da|k|a|fi|c|tc|mk|y)?sh|pwsh|powershell|cmd|su|script)$/i; // su and script take a command after -c as well
const GREP_RE = /^(?:[efz]?grep|rgrep|ugrep|ug)$/;
const RG_RE = /^(?:rg|ag|ack)$/;
const WINDOWS_SEARCH_RE = /^(?:findstr|select-string|sls)$/i;
const INTERPRETER_RE = /^(?:i?python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|tsx|ts-node|perl|raku|ruby|irb|rails|php|lua|julia|Rscript|R|osascript|elixir|iex|swift|tclsh|groovy|emacs|sqlite3|duckdb|[mn]?awk)$/;
const ALWAYS_INLINE_RE = /^(?:[mn]?awk|sqlite3|duckdb)$/; // their first words are a program without any flag
const READER_RE = /^(?:cat|bat|batcat|tac|nl|head|tail|less|more|zless|zmore|[gbx]?zcat|sed|cut|sort|uniq|strings|xxd|od|hexdump|base64|column|pr|expand|unexpand|fmt|fold|paste|comm|cmp|cp|tar|zip|gzip|source|\.|jq|yq|diff|rev|iconv|curl|scp|gpg|openssl|type|get-content|gc)$/i;
const CHANGER_RE = /^(?:rm|rmdir|rimraf|trash|trash-put|unlink|shred|srm|mv|cp|ln|install|rsync|ditto|chmod|chown|chgrp|chflags|chattr|setfacl|truncate|dd|tee|sponge|patch|ed|ex|vim?|nvim|nano|emacs|sd|rpl|dos2unix|unix2dos|touch|del|erase|rd|ri|move|mi|ren|rni|rename|copy|cpi|xcopy|robocopy|ni|sc|ac|clc|(?:set|add|clear)-content|out-file|(?:remove|move|rename|copy|new)-item)$/i;
const FORMATTER_RE = /^(?:yq|prettier|eslint|biome|dprint|black|ruff|mdformat|markdownlint|gofmt|rustfmt|sort)$/;

// They say that a file is there, how large it is or what it hashes to, never what is in it.
const NAMES_ONLY_RE = /^(?:ls|exa|eza|lsd|dir|gci|get-childitem|tree|stat|file|du|test|\[|\[\[|basename|dirname|realpath|readlink|which|whereis|wc|md5|md5sum|sha[0-9]*sum|shasum|cksum|mkdir|fd|fdfind|locate|test-path)$/i;
const WRAPPER_RE = /^(?:sudo|doas|env|command|builtin|exec|time|timeout|nice|ionice|nohup|setsid|stdbuf|unbuffer|caffeinate|chronic|watch|parallel|busybox|xargs|npx|bunx|pnpx|uvx?|pipx|poetry|pipenv|npm|pnpm|yarn|bundle|mise|doppler|op|flock|setpriv|taskset|chrt|setarch|runuser|gosu|su-exec|firejail|faketime|foreach-object|%)$/i;
const RESERVED_RE = /^(?:[{}!]|if|then|else|elif|fi|while|until|do|done|esac|coproc|function|time)$/;
const ASSIGNS_RE = /^([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=([\s\S]*)$/;
const UNKNOWN = '__UNKNOWN__'; // what a variable nobody set stands for
const GNU_RE = /^g((?:cat|cp|mv|rm|ln|dd|tee|sed|awk|cut|od|nl|tac|head|tail|sort|uniq|touch|chmod|chown|chgrp|install|truncate|shred|unlink|find|[ef]?grep|ls|stat|wc|du|xargs|base64|paste|tar|env|timeout|nice|realpath|readlink|mkdir))$/;
const programName = (text) => lastPart(String(text || '').replace(/\\/g, '/')).replace(/\.exe$/i, '').replace(GNU_RE, '$1');
const opensFiles = (head) => READER_RE.test(head) || GREP_RE.test(head) || RG_RE.test(head) || WINDOWS_SEARCH_RE.test(head) || INTERPRETER_RE.test(head);
const isKnown = (head) => opensFiles(head) || SHELL_RE.test(head) || CHANGER_RE.test(head) || FORMATTER_RE.test(head) || NAMES_ONLY_RE.test(head) || /^(?:find|git|eval|echo|printf|trap|for|read)$/.test(head);
const escapeGlob = (text) => text.replace(/[\\*?[\]{},]/g, '\\$&');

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
const readEscapes = (text) => text.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,6}|[0-7]{1,3}|[\s\S])/g, (_m, code) => {
  if (/^[xuU]./.test(code)) return String.fromCodePoint(Math.min(parseInt(code.slice(1), 16) || 0, 0x10ffff));
  if (/^[0-7]/.test(code)) return String.fromCharCode(parseInt(code, 8) & 255);
  return { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }[code] || code;
});

// What printf makes of its format and the words behind it.
function printfText(texts) {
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
function readShell(src, out, run, at = 0, inside = false, scope = '', depth = 0, owner = null, sub = 0) {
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
        refer({ ...made.ref, isFile: ch === '<' }, true, '');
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
const commandOf = (words) => {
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
const shellText = (own) => {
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
const runsInput = ({ head, own }) => (INTERPRETER_RE.test(head || '') ? !own.some((w, i) => i > 0 && /^-m/.test(w.text)) && own.slice(1).every((w) => w.text.startsWith('-'))
  : own.slice(1).every((w, i, all) => /^[-+]/.test(w.text) || (i > 0 && SHELL_RE.test(head || '') && /^(?:[-+](?!-)[A-Za-z]*[oO]|--(?:rcfile|init-file))$/.test(all[i - 1].text)))) || (SHELL_RE.test(head || '') && own.some((w, i) => i > 0 && hasLetter(w.text, 's'))) || own.some((w) => /^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(w.text));

// The programs an interpreter is given on the line, and the words that follow its own: its script and what the script is given.
const inlineOf = ({ head, own }) => {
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
// npx, pnpm exec and python -m, into sh -c, eval, xargs, find -exec and a container, into text that is handed to a shell, and into the
// scripts of the project where the program that asks can open them.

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
  const isWide = pattern.includes('?') && /[\uD800-\uDBFF]/.test(text); // one character of it takes two places in a string
  const want = isWide ? Array.from(pattern.toLowerCase()) : pattern.toLowerCase();
  const have = isWide ? Array.from(text.toLowerCase()) : text.toLowerCase();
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
  cargo: { takes: '--version --vers --manifest-path --registry --index --token -p --package --target --target-dir --config --color -j --jobs -F --features -Z -C', drops: '+*' },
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
  'make|gmake': { takes: '-C --directory -f --file --makefile -I -o -W' },
  just: { takes: '-f --justfile -d --working-directory --set' },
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
function argumentsOf(words: any[], spec: Record<string, any> = {}) {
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
// nothing. `as`: what follows is a command of this program (yarn workspace a npm publish). `behind`: words of its own may stand in front of
// that flag (nix shell nixpkgs#nodejs -c npm publish).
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
  nix: { by: 'develop|shell', module: '-c --command', behind: true, takes: '--extra-experimental-features --experimental-features --extra-substituters --substituters -I --inputs-from' },
  'nix-shell': { text: '--run --command', behind: true },
  'conda|mamba|micromamba': { by: 'run', takes: '-n --name -p --prefix --cwd' },
  dotenvx: { by: 'run', takes: '-f --env-file -fv --env-vault-file -e --env', dashes: true },
  watchexec: { takes: '-e --exts -w --watch -i --ignore -f --filter -d --debounce -s --signal', line: true },
  lerna: { by: 'exec', takes: '--scope --ignore --concurrency', dashes: true },
  'ssh-agent': { takes: '-a -t -E -O -P' },
  screen: { takes: '-S -t -s -c -p -h -T' },
  entr: { line: true },
  git: { by: 'submodule foreach', takes: '', line: true },
  tmux: [{ by: 'send-keys|send', takes: '-t -N', line: true }, { by: 'new-session|new|new-window|neww|split-window|splitw|respawn-pane', takes: '-s -t -n -c -x -y -F -e -l -p', line: true }],
  hyperfine: { takes: '-r --runs -w --warmup -m --min-runs -M --max-runs -p --prepare -c --cleanup -n --command-name -S --shell -i -u --time-unit --export-json --export-markdown', line: true },
};
const actionStarters = byProgram(ACTION_STARTERS);
// A package whose program has another name.
const PACKAGE_PROGRAMS = { '@changesets/cli': 'changeset', 'aws-cdk': 'cdk', 'cdktf-cli': 'cdktf', 'firebase-tools': 'firebase', 'netlify-cli': 'netlify', '@railway/cli': 'railway', 'eas-cli': 'eas', '@vscode/vsce': 'vsce', '@aws-amplify/cli': 'amplify' };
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
  if (way.behind) {
    const at = words.findIndex((word, n) => {
      if (n < i) return false;
      const eq = word.text.indexOf('=');
      const name = eq === -1 ? word.text : word.text.slice(0, eq);
      return modules.has(word.text) || texts.has(name);
    });
    if (at === -1) return null;
    if (modules.has(words[at].text)) return { words: words.slice(at + 1) };
    const eq = words[at].text.indexOf('=');
    return { text: eq === -1 ? words[at + 1]?.text || '' : words[at].text.slice(eq + 1) };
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
function commandsInCode(code, hint = '') {
  const head = code.slice(0, 200);
  const shortHint = String(hint || '').slice(-200);
  const isPython = /(?:^|[\\/.\s-])(?:python[0-9.]{0,20}|pypy[0-9.]{0,20}|py)\b|\.py$/i.test(shortHint) || /^#![^\n]{0,180}\b(?:python|pypy)/i.test(head);
  const isJs = !isPython && (/(?:^|[\\/.\s-])(?:node(?:js)?|bun|deno|tsx|ts-node)\b|\.[cm]?[jt]sx?$/i.test(shortHint)
    || /^#![^\n]{0,180}\b(?:node(?:js)?|bun|deno|tsx|ts-node)\b/i.test(head)
    || (!shortHint && /\b(?:execSync|execFileSync|spawnSync|child_process)\b/.test(code)));
  const masked = new Uint8Array(code.length);
  const tplStack = [];
  let braceDepth = 0;
  let prevSig = '';
  let prevWord = '';
  const JS_REGEX_KW = /^(?:return|throw|case|delete|void|typeof|in|of|instanceof|new|yield|await|else|do)$/;
  const scanTemplate = (start) => {
    let j = start + 1;
    while (j < code.length) {
      if (code[j] === '\\') { j += 2; continue; }
      if (code[j] === '$' && code[j + 1] === '{') {
        masked.fill(1, start, j + 2);
        tplStack.push(braceDepth);
        prevSig = '{';
        prevWord = '';
        return j + 2;
      }
      if (code[j] === '`') {
        masked.fill(1, start, j + 1);
        prevSig = '`';
        prevWord = '';
        return j + 1;
      }
      j += 1;
    }
    masked.fill(1, start, code.length);
    return code.length;
  };
  for (let i = 0; i < code.length;) {
    const ch = code[i];
    const next = code[i + 1];
    if (!isPython && ch === '/' && next === '/') {
      let p = i - 1;
      while (p >= 0 && (code[p] === ' ' || code[p] === '\t')) p -= 1;
      const end = code.indexOf('\n', i + 2);
      const stop = end === -1 ? code.length : end;
      const isFloorDiv = !isJs && (code[i + 2] === '=' || (p >= 0 && /[A-Za-z0-9_)\]]/.test(code[p]) && /^\s{0,20}(?:[+-~]?\s{0,20}(?:\d|\(|\[)|[A-Za-z_]\w{0,99}\s{0,20}(?:[+\-*/%|&^~<>=!)\],:;]|$))/.test(code.slice(i + 2, Math.min(stop, i + 120)))));
      if (isFloorDiv) {
        prevSig = '/';
        prevWord = '';
        i += 2;
      } else {
        masked.fill(1, i, stop);
        i = stop;
      }
    } else if (!isPython && ch === '/' && next === '*') {
      const end = code.indexOf('*/', i + 2);
      const stop = end === -1 ? code.length : end + 2;
      masked.fill(1, i, stop);
      i = stop;
    } else if (isJs && ch === '/' && next !== '/' && next !== '*' && (!/[A-Za-z0-9_$)\]`'"]/.test(prevSig) || JS_REGEX_KW.test(prevWord))) {
      let j = i + 1;
      let inClass = false;
      let closed = -1;
      while (j < code.length && code[j] !== '\n') {
        if (code[j] === '\\') {
          if (code[j + 1] === '\n') break;
          j += 2;
          continue;
        }
        if (code[j] === '[') inClass = true;
        else if (code[j] === ']') inClass = false;
        else if (code[j] === '/' && !inClass) { closed = j + 1; break; }
        j += 1;
      }
      if (closed !== -1) {
        while (closed < code.length && /[A-Za-z]/.test(code[closed])) closed += 1;
        masked.fill(1, i, closed);
        prevSig = '/';
        prevWord = '';
        i = closed;
      } else {
        prevSig = '/';
        prevWord = '';
        i += 1;
      }
    } else if (ch === '#' && (isJs ? i === 0 && next === '!' : i === 0 || code[i - 1] !== '$')) {
      const end = code.indexOf('\n', i + 1);
      const stop = end === -1 ? code.length : end;
      masked.fill(1, i, stop);
      i = stop;
    } else if (ch === '`') {
      i = scanTemplate(i);
    } else if (ch === '"' || ch === "'") {
      const triple = !isJs && next === ch && code[i + 2] === ch;
      let j = i + (triple ? 3 : 1);
      while (j < code.length) {
        if (code[j] === '\\') { j += 2; continue; }
        if (!triple && code[j] === '\n') break;
        if (triple ? (code[j] === ch && code[j + 1] === ch && code[j + 2] === ch) : code[j] === ch) {
          j += triple ? 3 : 1;
          break;
        }
        j += 1;
      }
      masked.fill(1, i, Math.min(j, code.length));
      prevSig = ch;
      prevWord = '';
      i = j;
    } else if (ch === '{') {
      braceDepth += 1;
      prevSig = '{';
      prevWord = '';
      i += 1;
    } else if (ch === '}') {
      if (tplStack.length > 0 && braceDepth === tplStack[tplStack.length - 1]) {
        tplStack.pop();
        i = scanTemplate(i);
      } else {
        if (braceDepth > 0) braceDepth -= 1;
        prevSig = '}';
        prevWord = '';
        i += 1;
      }
    } else {
      if (!/\s/.test(ch)) {
        if (/[A-Za-z0-9_$]/.test(ch)) {
          prevWord = /[A-Za-z0-9_$]/.test(prevSig) ? prevWord + ch : ch;
        } else {
          prevWord = '';
        }
        prevSig = ch;
      }
      i += 1;
    }
  }
  const quotedAt = (at) => {
    const quote = code[at];
    if (quote !== '"' && quote !== "'" && quote !== '`') return null;
    let end = at + 1;
    while (end < code.length && code[end] !== quote) end += code[end] === '\\' ? 2 : 1;
    return { text: code.slice(at + 1, end).replace(/\\([\s\S])/g, '$1'), end: end + 1 };
  };
  const found = [];
  for (const call of code.matchAll(/\b(?:(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|popen|Popen|run|call|check_call|check_output|getoutput|shell_exec|passthru)\s{0,9}\(|(?:system|exec)\b\s{0,9}\(?|\$(?=`)|%x(?=["'`]))\s{0,9}/g)) {
    if (masked[call.index]) continue;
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

/** The commands that a program of the project starts, by execSync, subprocess.run and the like, as lines of a shell. SQL that it runs is left out. */
export const commandsOfProgram = (code: string, hint: string = ''): string => {
  const all = commandsInCode(code, hint).filter((one) => !/^\s{0,40}(?:(?:drop|alter|delete|insert|select|update|create|with|pragma)(?=\s)|(?:begin|commit|vacuum)(?:\s|;|$)|truncate\s{1,20}table\b)/i.test(one));
  if (all.length > 300) throw { tooMuch: 'too many commands in one script' };
  return all.join('\n');
};

// The tests of the shell reader look at a flag as a whole. No flag is longer than this.
const shortFlags = (words) => (words.some((word) => word.text.length > 1000 && word.text[0] === '-') ? words.map((word) => (word.text[0] === '-' ? { ...word, text: word.text.slice(0, 1000) } : word)) : words);

// PowerShell ends a line that goes on with a backtick. In any other shell that starts a command.
const POWERSHELL_RE = /powershell|pwsh/i;
const joinedLines = (text) => text.replace(/`\r?\n/g, ' ');

// What a command starts itself, each as the words of a command or as a text for a shell.
function startedBy({ program, key, words, handed, code, inlineCode }) {
  if (CONTAINER_RE.test(program)) {
    const { own } = commandOf(words); // docker exec -it db …, kubectl exec pod -- …
    return own.length < words.length ? [{ words: own }] : [];
  }
  if (program === 'eval') return [{ text: words.slice(1).map((word) => word.text).join(' ') }];
  if (program === 'ssh') { // ssh -p 2222 me@host "cd app && git push"
    let i = 1;
    for (; words[i] && /^-./.test(words[i].text); i += 1) if (/^-[46AaCfGgKkMNnqsTtVvXxYy]*[bcDEeFIiJLlmOopQRSWwB]$/.test(words[i].text)) i += 1;
    return words.length > i + 1 ? [{ text: words.slice(i + 1).map((word) => word.text).join(' ') }] : [];
  }
  if (/^(?:foreach-object|foreach|%)$/.test(program) && words.some((word) => word.text === '{')) { // ls | ForEach-Object { npm publish $_ }
    const from = words.findIndex((word) => word.text === '{') + 1;
    const end = words.findIndex((word, i) => i > from && word.text === '}');
    return [{ words: words.slice(from, end === -1 ? undefined : end) }];
  }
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
  const isFromInput = inlineCode ? inlineCode().length === 0 : true;
  const started = code().flatMap((src) => commandsInCode(src, key || program)).map((text) => ({ text, isInput: isFromInput })); // what was handed over is the program itself only when stdin held it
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
    const takes = ((texts[at] || '').match(/%%|%[-+ 0#]*(?:[1-9]\d*|\*)?(?:\.(?:\d+|\*)?)?[a-zA-Z]/g) || []).filter((one) => one !== '%%').length;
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
  const out = texts.slice(0, flags).some((flag) => flag.includes('e')) ? readEscapes(said) : said;
  return texts.slice(0, flags).some((flag) => flag.includes('n')) ? out : `${out}\n`;
}

// A file by the name a line gives it: ./push.sh and push.sh are one, resolved against `dir` so subfolders stay distinct.
const writtenName = (text, dir = '', run = null) => {
  const clean = String(text ?? '').replace(/^(?:\.\/)+/, '');
  if (!clean) return '';
  if (run && run.folder) return run.folder(dir, clean);
  return clean.startsWith('/') ? normalizePosixPath(clean) : normalizePosixPath(dir ? `${dir}/${clean}` : clean);
};

/** The script that a shell is told to run: bash -euo pipefail release.sh. '' with -c, -n (which only reads it) and -s, or without one. */
export function scriptOfShell(words: Array<{ text: string }>): string {
  for (let i = 1; i < words.length; i += 1) {
    const { text } = words[i];
    if (text === '--') return words[i + 1]?.text || '';
    if (/^(?:--(?:rcfile|init-file))$/.test(text)) i += 1;
    else if (/^[-+](?!-)[A-Za-z]+$/.test(text)) {
      if (text[0] === '-' && /[cns]/.test(text)) return '';
      if (/[oO]$/.test(text)) {
        i += 1;
        if (words[i]?.text === 'noexec') return '';
      }
    } else if (text[0] !== '-' || text === '-') return text === '-' ? '' : text;
  }
  return '';
}

// A command and everything it starts, put into run.found: its program, its words, its plain words and flags, and the text that is handed to it
// by echo, printf or a here-document. `via` is the command of the line that runs the script it stands in.
function followCommand(written, to, handed, run, { level = 0, depth = 0, vars = new Map(), dir = '', via = '', isAway = false, from = [], fed = null } = {}) {
  const words = withoutFront(written);
  if (words.length === 0) return;
  if (level > ACTION_STARTS_MAX) throw { tooMuch: 'commands that start one another' };
  if (run.found.length >= 5000) throw { tooMuch: 'too many commands in one call' };
  // $DRY npm publish: in a normal run the variable in front is empty.
  if (words.length > 1 && !words[0].quoted && /^\uE001\d+\uE002$/.test(words[0].text)) followCommand(words.slice(1), to, handed, run, { level: level + 1, depth, vars, dir, via, isAway, from, fed });
  const program = actionProgram(words[0]);
  const it = {
    program,
    key: PYTHON_RE.test(program) ? 'python' : program, // how the tables name it
    words,
    written,
    to,
    handed,
    dir,
    via,
    isAway, // in a container or on another computer
    from,
    fed,
    line: lazily(() => lineOf(words)),
    args: lazily(() => argumentsOf(words, programSpec(program))),
    inlineCode: lazily(() => (!SCRIPT_RUNTIME_RE.test(program) && it.key !== 'python' && !/^(?:perl|ruby|php)$/.test(program) ? [] : inlineOf({ head: program, own: shortFlags(words) }).texts)),
    code: lazily(() => {
      if (!SCRIPT_RUNTIME_RE.test(program) && it.key !== 'python' && !/^(?:perl|ruby|php)$/.test(program)) return [];
      const texts = it.inlineCode();
      if (texts.length > 0) return texts;
      const own = shortFlags(words);
      return own.slice(1).every((word) => word.text[0] === '-') ? [handed()].filter(Boolean) : []; // python3 - <<EOF
    }),
    request: lazily(() => requestOf(it)),
  };
  run.found.push(it);
  const passes = /^(?:xargs|parallel)$/.test(program) ? () => null : handed; // these two read it themselves
  // What the line itself writes into a file and then runs, and what it gives a name with alias.
  run.written ??= new Map();
  run.aliases ??= new Map();
  const teeAppend = program === 'tee' && it.args().flags.some(([flag]) => flag === '-a' || flag === '--append');
  const goesTo = [...to.map((word) => [word.text, word.more]), ...(program === 'tee' ? it.args().plain.map((text) => [text, teeAppend]) : [])];
  if (goesTo.length > 0) {
    const text = program === 'tee' ? handed() : printedBy(words, handed);
    for (const [name, isMore] of text !== null && text !== undefined ? goesTo : []) {
      const key = writtenName(name, dir, run);
      if (key) run.written.set(key, `${isMore ? run.written.get(key) ?? '' : ''}${text}`);
    }
  }
  // git -c alias.p=push p, and git config alias.p push && git p
  if (program === 'git') {
    run.gitNames ??= new Map();
    const localGitNames = new Map();
    const { plain, flags } = it.args();
    for (const [flag, value] of flags) {
      const set = flag === '-c' ? /^alias\.([\w-]+)=([\s\S]+)$/.exec(value || '') : null;
      if (set) localGitNames.set(set[1], set[2]);
    }
    const named = plain[0] === 'config' ? plain.find((word) => word.startsWith('alias.')) : '';
    if (named && plain[plain.indexOf(named) + 1]) run.gitNames.set(named.slice(6), plain[plain.indexOf(named) + 1]);
    const text = (localGitNames.has(plain[0]) ? localGitNames.get(plain[0]) : run.gitNames.get(plain[0])) ?? run.gitAlias?.(plain[0]);
    if (text && level < ACTION_STARTS_MAX) {
      const rest = words.slice(words.findIndex((word) => word.text === plain[0]) + 1).map((word) => quotedForShell(word.text)).join(' ');
      const had = run.gitNames.has(plain[0]);
      const prev = run.gitNames.get(plain[0]);
      run.gitNames.set(plain[0], ''); // an alias is not looked up in itself
      try {
        readActionCommands(text[0] === '!' ? `${text.slice(1)} ${rest}` : `git ${text} ${rest}`, run, { depth: depth + 1, vars: new Map(vars), given: handed, dir, via, isAway });
      } finally {
        if (had) run.gitNames.set(plain[0], prev);
        else run.gitNames.delete(plain[0]);
      }
    }
  }
  if (program === 'alias') for (const word of words.slice(1)) { const set = /^([\w.:-]+)=([\s\S]+)$/.exec(word.text); if (set) run.aliases.set(set[1], set[2]); }
  else if (!words[0].quoted && run.aliases.has(words[0].text)) {
    const text = run.aliases.get(words[0].text);
    run.aliases.delete(words[0].text); // an alias is not looked up in itself
    readActionCommands(`${text} ${words.slice(1).map((word) => quotedForShell(word.text)).join(' ')}`, run, { depth: depth + 1, vars: new Map(vars), given: handed, dir, via, isAway });
    run.aliases.set(words[0].text, text);
  }
  // A file that the same line writes and runs: cat > release.sh <<EOF … EOF; sh release.sh. Of a program only the commands that it starts are read.
  const isShellRun = /^(?:(?:ba|z|da|k|a)?sh|source|\.)$/.test(program);
  const isProgramRun = SCRIPT_RUNTIME_RE.test(program) || it.key === 'python' || /^(?:perl|ruby|php)$/.test(program);
  const file = run.written.size === 0 ? '' : writtenName(isShellRun ? scriptOfShell(words) : isProgramRun ? it.args().plain.find((text) => text !== 'run') : words[0].text, dir, run);
  const script = file ? run.written.get(file) : undefined;
  if (script) {
    run.written.set(file, ''); // it may run itself
    const text = isProgramRun || (!isShellRun && /^#!.*\b(?:node|python|perl|ruby|php|deno|bun)/.test(script)) ? commandsOfProgram(script, file || it.key || program) : script;
    readActionCommands(text, run, { depth: depth + 1, dir, via, isAway });
    run.written.set(file, script);
  }
  const away = isAway || CONTAINER_RE.test(program) || program === 'ssh';
  for (const one of startedBy(it)) {
    if (program === 'xargs' && one.words) { // echo publish | xargs npm
      const more = (handed() || '').slice(0, 20000).split(/\s+/).filter(Boolean).slice(0, 200).map(madeWord);
      const at = one.words.findIndex((word) => word.text.includes('{}'));
      if (more.length > 0) one.words = at === -1 ? [...one.words, ...more] : [...one.words.slice(0, at), ...more, ...one.words.slice(at + 1)];
    }
    if (one.text === undefined) followCommand(one.words, [], passes, run, { level: level + 1, depth, vars, dir, via, isAway: away });
    else readActionCommands(one.text, run, { depth: depth + 1, vars: new Map(vars), given: one.isInput ? undefined : passes, dir, via, isAway: away });
  }
  for (const one of run.scripts && !away ? run.scripts(it, dir) : []) readActionCommands(one.text, run, { depth: depth + 1, dir: one.dir, via: via || it.line() });
}

/**
 * Every simple command of a command line, in order, and every command that one of them starts. Throws { tooMuch } when they are nested too
 * deeply to read. What all of them share stands in `run`: `found`, `left` (how many letters variables may still fill in), and two functions
 * of a program that can open files: `scripts` gives the texts of the project that a command runs, `folder` where a cd leads.
 */
function readActionCommands(text, run, { depth = 0, vars = new Map(), given = () => null, dir = '', via = '', isAway = false } = {}) {
  run.steps = (run.steps || 0) + 1;
  if (depth > ACTION_DEPTH_MAX || run.steps > 500) throw { tooMuch: 'commands inside commands' };
  const inside = new Map(); // what the only command of a $( ) prints
  // $x is filled in when this line sets it to a plain text, and $( ) when a single echo, printf or here-document stands in it. What is not
  // known stays a mark.
  const filled = (word) => {
    if (word.refs.length === 0 || (vars.size === 0 && inside.size === 0)) return [word];
    let split = false;
    const made = word.text.replace(/\uE001(\d+)\uE002/g, (mark, n) => {
      const ref = word.refs[n] || {};
      const value = ref.sub ? inside.get(ref.sub)?.() ?? undefined : ref.name && !ref.op && !ref.sigil ? vars.get(ref.name) : undefined;
      if (value === undefined || value.length > run.left) return mark;
      run.left -= value.length;
      split = split || (!ref.quoted && /\s/.test(value));
      return value;
    });
    if (made === word.text) return [word];
    if (!split || ASSIGNS_RE.test(word.text)) return [{ ...word, text: made }];
    return made.split(/\s+/).filter(Boolean).map((part) => ({ ...word, text: part }));
  };
  const read = [];
  readShell(text, read, { ids: 0, kinds: new Map() });
  const before = new Map(); // what the last command of each pipeline prints
  const folders = new Map([['', dir]]); // where each ( ) stands
  const folderOf = (scope) => folders.get(scope) ?? folderOf(scope.slice(0, scope.lastIndexOf('.')));
  for (const c of read) {
    const words = c.words.flatMap(filled);
    const isSet = words.length > 0 && words.every((word) => ASSIGNS_RE.test(word.text));
    for (const word of isSet ? words : /^(?:export|declare|typeset|readonly|local)$/.test(words[0]?.text) ? words.slice(1) : []) {
      if (!ASSIGNS_RE.test(word.text)) continue; // export X
      const set = /^([A-Za-z_]\w*)=([\s\S]*)$/.exec(word.text);
      const asked = set && /^\uE001\d+\uE002$/.test(set[2]) ? word.refs[Number(/\d+/.exec(set[2])[0])]?.where : '';
      const known = { NEW: '/tmp/.made', root: run.root, cwd: dir }[asked];
      if (known) vars.set(set[1], known);
      else if (set && set[2].length <= 2000 && set[2].replace(/\uE001\d+\uE002/g, '') !== '') vars.set(set[1], set[2].replace(/\uE001\d+\uE002/g, UNKNOWN));
      else if (set && set[2] === '') vars.set(set[1], '');
      else vars.delete(/^\w*/.exec(word.text)[0]);
    }
    const fed = c.piped ? before.get(c.pipe) : undefined;
    const typed = c.stdin.length > 0 ? c.stdin.flatMap(filled).map((word) => (word.body ? word.text : `${word.text}\n`)).join('') : null;
    const handed = lazily(() => typed ?? (c.piped ? (fed ? fed() : null) : given()));
    const own = withoutFront(words);
    const prints = lazily(() => printedBy(own, handed));
    before.set(c.pipe, prints);
    if (c.sub) inside.set(c.sub, inside.has(c.sub) ? () => null : lazily(() => withoutLastLines(prints())));
    const here = folderOf(c.scope);
    if (run.folder && own.length === 2 && /^(?:cd|pushd)$/.test(own[0].text) && own[1].refs.length === 0) folders.set(c.scope, run.folder(here, own[1].text));
    followCommand(words, c.to, handed, run, { depth, vars, dir: here, via, isAway });
    // bash <(echo "npm publish")
    const file = c.words.flatMap((word) => word.refs).find((ref) => ref.isFile && ref.sub);
    const made = file && /^(?:(?:ba|z|da|k|a)?sh|source|\.)$/.test(commandOf(own).head.toLowerCase()) ? inside.get(file.sub)?.() : '';
    if (made) readActionCommands(made, run, { depth: depth + 1, vars: new Map(vars), dir: here, via, isAway });
  }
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
    tea: ['pr|pull|pulls|issue|issues create|c', 'comment', 'release|releases create|c'],
  },
  push_code: {
    git: ['push|send-pack ~--dry-run|-n', 'subtree push', 'lfs push ~--dry-run|-d', 'svn dcommit ~--dry-run|-n'],
    gh: ['pr merge !--disable-auto', 'pr update-branch', 'repo sync', 'repo create --push'],
    glab: ['mr merge|accept|rebase'],
    tea: ['pr|pull|pulls merge|m'],
    jj: ['git push ~--dry-run'],
    'hg|sl': ['push'],
    svn: ['commit|ci|import'],
    gt: ['submit|ss ~--dry-run', 'stack submit ~--dry-run', 'merge ~--dry-run'],
  },
  deploy: {
    wrangler: ['deploy|delete ~--dry-run', 'publish ~--dry-run', 'pages deploy|publish', 'versions|triggers deploy ~--dry-run', 'rollback'],
    vercel: ['deploy|promote|rollback|redeploy|remove|rm', '!activity|agent|alias|api|bisect|blob|build|buy|cache|certs|contract|crons|curl|dev|develop|dns|domains|edge-config|env|flags|git|guidance|help|httpstat|i|init|inspect|install|integration|integration-resource|link|list|login|logout|logs|ls|mcp|metrics|microfrontends|open|project|projects|pull|redirects|remove|rm|rolling-release|rr|routes|sandbox|secrets|skills|switch|target|targets|team|teams|telemetry|tokens|upgrade|usage|webhooks|whoami'],
    'netlify|ntl': ['deploy'],
    'fly|flyctl': ['deploy', 'launch ~--no-deploy', 'apps|app destroy|restart|suspend', 'destroy|restart|suspend', 'scale count|vm|memory', 'machine|machines|m destroy|stop|restart|update'],
    railway: ['up|deploy|redeploy|down'],
    heroku: ['container:release', 'rollback|releases:rollback', 'pipelines:promote', 'ps:scale|ps:restart|ps:stop|restart|scale', 'apps:destroy|destroy|apps:delete'],
    git: ['push heroku|dokku|*git.heroku.com* ~--dry-run|-n'],
    'kubectl|oc': ['apply|create|delete|replace|patch|scale|set !view-last-applied|edit-last-applied|set-last-applied ~--dry-run', 'rollout restart|undo'],
    helm: ['upgrade|install|uninstall|delete|rollback ~--dry-run'],
    helmfile: ['apply|sync|destroy|delete'],
    'terraform|tofu|terragrunt': ['apply|destroy', 'run-all|run apply|destroy'],
    pulumi: ['up|update|destroy'],
    'cdk|cdktf': ['deploy|destroy'],
    sam: ['deploy|sync|delete'],
    'serverless|sls': ['deploy !list', 'remove'],
    gcloud: ['run|app|functions deploy', 'run services replace|update|update-traffic', 'builds submit', 'run services|jobs delete', 'functions delete', 'app versions delete|stop|migrate', 'app services set-traffic', 'compute instances delete|stop|reset|suspend', 'container clusters delete|resize', 'deploy releases create|promote'],
    aws: ['cloudformation deploy|create-stack|update-stack|delete-stack|execute-change-set', 'lambda update-function-code ~--dry-run', 'ecs update-service', 'deploy create-deployment', 'ec2 terminate-instances|stop-instances|reboot-instances ~--dry-run', 'ecs create-service|delete-service|run-task|stop-task', 'lambda delete-function|publish-version|update-alias', 'elasticbeanstalk update-environment|terminate-environment', 'amplify start-job|start-deployment', 'apigateway create-deployment'],
    firebase: ['deploy ~--dry-run'],
    amplify: ['publish|push'],
    az: ['webapp up|deploy', 'containerapp up', 'deployment group create', 'functionapp deployment source config-zip', 'group delete', 'webapp|functionapp|containerapp|vm|aks delete|stop|restart'],
    eb: ['deploy'],
    doctl: ['apps create-deployment', 'apps delete|update', 'compute droplet delete', 'kubernetes cluster delete'],
    cap: ['** deploy'],
    docker: ['stack deploy', 'service update|rollback'],
    'gh-pages': ['~--no-push|-n'],
    surge: ['!login|logout|whoami|list|token|plan|card|invite|revoke|files|certs'],
    'ansible-playbook': ['* ~--check|-C|--syntax-check|--list-hosts|--list-tasks|--list-tags'],
    kamal: ['deploy|redeploy|rollback|setup|remove', 'app boot|start|stop|remove'],
    eas: ['update|submit', 'build --auto-submit'],
    fastlane: ['** release|deploy|beta|deliver|supply|pilot|upload_to_app_store|upload_to_testflight|upload_to_play_store'],
    supabase: ['functions deploy|delete'],
  },
  publish_package: {
    npm: ['publish|publis|publi|publ|pub|pu ~--dry-run', 'stage approve', 'unpublish|deprecate|undeprecate ~--dry-run', 'dist-tag|dist-tags add|set|rm|remove|delete'],
    'pnpm|bun|deno|jsr': ['publish ~--dry-run'],
    'pdm|rye|maturin': ['publish'],
    yarn: ['publish', 'npm publish'],
    'lerna|changeset|flit|hatch|vsce|ovsx': ['publish'],
    'semantic-release': ['~--dry-run|-d'],
    np: ['~--preview'],
    'release-it': ['~--dry-run|-d'],
    twine: ['upload'],
    'uv|poetry': ['publish ~--dry-run'],
    cargo: ['publish ~--dry-run|-n', 'yank'],
    gem: ['push', 'yank'],
    rake: ['release'],
    dotnet: ['nuget push'],
    nuget: ['push'],
    'mvn|mvnw': ['** deploy|deploy:*|release:perform'],
    'gradle|gradlew': ['** publish|*:publish|publishplugins|publishtomavencentral|publishandreleasetomavencentral|publishallpublicationsto* ~--dry-run|-m'],
    'docker|podman|nerdctl': ['push', 'image|manifest|compose push', 'buildx build|bake --push', 'build --push'],
    'docker-compose|podman-compose': ['push'],
    helm: ['push'],
    gh: ['release create ~--draft|-d', 'release upload'],
    mix: ['hex.publish ~--dry-run', 'hex.retire'],
    'dart|flutter': ['pub publish|lish ~--dry-run|-n'],
    pod: ['trunk push|delete|deprecate'],
    luarocks: ['upload'],
    sbt: ['** *publish|*publishsigned|*sonatyperelease|*sonatypebundlerelease|*ci-release'],
    lein: ['deploy'],
    'stack|cabal': ['upload !--candidate'],
    snapcraft: ['upload|push|release|promote'],
    anaconda: ['upload'],
    'hf|huggingface-cli': ['upload|upload-large-folder'],
    'crane|oras': ['push|copy|cp'],
    skopeo: ['copy|sync ~--dry-run'],
    buildah: ['push'],
  },
  spend_money: {
    stripe: ['charges create|capture', 'payment_intents create|confirm|capture', 'transfers|payouts|refunds|topups|payment_links create', 'subscriptions create|update|resume', 'invoices create|pay|finalize_invoice|send_invoice', 'checkout sessions create'],
    vercel: ['domains buy'],
    gcloud: ['domains registrations register', 'compute instances create', 'compute instances bulk create'],
    aws: ['route53domains register-domain', 'ec2 run-instances ~--dry-run', '* purchase-*'],
    doctl: ['compute droplet create', 'kubernetes cluster create', 'databases create'],
    hcloud: ['server|volume|load-balancer create'],
    'linode-cli': ['linodes create'],
  },
  delete_data: {
    aws: ['s3 rb --force', 's3 rm ~--dryrun', 's3 sync --delete ~--dryrun', '* delete-*|batch-delete-*|schedule-key-deletion|deregister-* ~--dry-run'],
    gcloud: ['** delete', 'storage rm'],
    az: ['** delete|purge'],
    'doctl|hcloud': ['** delete'],
    'linode-cli': ['** delete|rm'],
    gsutil: ['rm|rb'],
    supabase: ['db reset', 'projects delete', 'storage rm', 'branches delete'],
    'terraform|tofu|terragrunt': ['destroy', 'apply -destroy', 'run-all|run destroy'],
    'pulumi|cdk|cdktf': ['destroy'],
    'kubectl|oc': ['delete pvc|pvc/*|pv|pv/*|persistentvolume*|namespace|namespaces|ns|namespace/*|ns/*|project|all ~--dry-run'],
    prisma: ['migrate reset', 'db push --force-reset', 'db push --accept-data-loss'],
    php: ['artisan migrate:fresh|migrate:reset|migrate:refresh|db:wipe ~--pretend'],
    'artisan|sail': ['** migrate:fresh|migrate:reset|migrate:refresh|db:wipe ~--pretend'],
    mix: ['ecto.drop|ecto.reset'],
    'sequelize|sequelize-cli': ['db:drop|db:migrate:undo:all'],
    typeorm: ['schema:drop'],
    knex: ['migrate:rollback --all'],
    alembic: ['downgrade base'],
    flyway: ['clean'],
    liquibase: ['drop-all|dropall'],
    dbmate: ['drop'],
    dotnet: ['ef database drop ~--dry-run'],
    'neon|neonctl': ['projects|project|branches|branch|databases|database|roles delete'],
    'pscale': ['database|branch delete'],
    turso: ['db|group destroy'],
    etcdctl: ['del'],
    consul: ['kv delete'],
    vault: ['kv delete|destroy', 'kv metadata delete', 'delete'],
    rclone: ['delete|purge|deletefile ~--dry-run|-n'],
    s3cmd: ['del|rm|rb ~--dry-run|-n'],
    restic: ['prune ~--dry-run|-n', 'forget --prune ~--dry-run|-n'],
    'rails|rake': ['db:drop|db:drop:all|db:reset|db:migrate:reset|db:truncate_all|db:purge'],
    python: ['*manage.py flush|reset_db'],
    'manage.py|django-admin': ['flush|reset_db'],
    'docker|podman|nerdctl': ['volume rm|prune', 'compose down -v|--volumes', 'system prune --volumes'],
    'docker-compose|podman-compose': ['down -v|--volumes'],
    wrangler: ['d1 delete', 'r2 bucket|object delete', 'kv namespace|key|bulk delete'],
    gh: ['repo delete', 'release delete|delete-asset'],
    glab: ['repo|release delete'],
    heroku: ['pg:reset', 'addons:destroy', 'apps:destroy|destroy|apps:delete'],
    'fly|flyctl': ['volumes|volume|vol destroy|delete', 'apps|app destroy', 'destroy'],
    firebase: ['firestore:delete|database:remove'],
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
  push_code: [
    ...['pulls/*/merge', 'pulls/*/update-branch', 'merges', 'git/refs', 'git/refs/*', 'contents/*', 'merge-upstream'].map((path) => `api.github.com/repos/*/${path}`),
    'api.github.com/graphql mergepullrequest|enablepullrequestautomerge|enqueuepullrequest|createcommitonbranch|updatepullrequestbranch|mergebranch|createref|updateref',
    ...['merge_requests/*/merge', 'merge_requests/*/rebase', 'repository/commits', 'repository/files/*', 'repository/branches', 'repository/tags'].map((path) => `*/api/v4/projects/*/${path}`),
  ],
  post_public: [...['issues', 'issues/*/notes', 'merge_requests', 'merge_requests/*/notes', 'merge_requests/*/discussions', 'releases', 'snippets'].map((path) => `*/api/v4/projects/*/${path}`), 'api.x.com/2/tweets', 'api.twitter.com/2/tweets', 'api.linkedin.com/rest/posts', 'api.linkedin.com/v2/posts', 'api.linkedin.com/v2/ugcposts', 'api.linkedin.com/v2/shares', '*/xrpc/com.atproto.repo.createrecord', '*/api/v1/statuses', ...GITHUB_POSTS, 'api.github.com/gists', 'api.github.com/user/repos', 'api.github.com/orgs/*/repos', 'api.github.com/graphql addcomment|createissue|createpullrequest|addpullrequestreview|submitpullrequestreview|creatediscussion|adddiscussioncomment|createrepository'],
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
    return { method, places: [...plain, ...valuesOf(flags, ['--url'])], sends: method === undefined ? body.length > 0 && !asks : sendsBy(method), body: body.map(([, given]) => given).join('\n'), mail: flags.some(([flag]) => flag === '--mail-rcpt') };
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
    return { method, places: [`api.github.com/${(plain[1] || '').replace(/^\//, '')}`], sends: method === undefined ? body.length > 0 : sendsBy(method), body: body.join('\n') };
  }
  if (/^(?:invoke-restmethod|invoke-webrequest|irm|iwr)$/.test(program)) {
    const behind = (flag) => words[words.findIndex((word) => flag.test(word.text)) + 1]?.text;
    const has = (flag) => words.some((word) => flag.test(word.text));
    const method = has(/^-m(?:e(?:t(?:h(?:o(?:d)?)?)?)?)?$/i) ? behind(/^-m(?:e(?:t(?:h(?:o(?:d)?)?)?)?)?$/i) : undefined;
    const VALUED = /^-(?:m(?:e(?:t(?:h(?:o(?:d)?)?)?)?)?|uri?|body|headers?|contenttype|infile|outfile|form|auth(?:entication)?|credential|token|useragent|timeoutsec|maximumredirection|proxy|proxycredential|sessionvariable|websession|certificate(?:thumbprint)?|sslprotocol)$/i;
    let positional = '';
    for (let k = 1; k < words.length; k += 1) {
      if (words[k].text.startsWith('-')) {
        if (VALUED.test(words[k].text)) k += 1;
      } else {
        positional = words[k].text;
        break;
      }
    }
    return { method, places: [has(/^-uri?$/i) ? behind(/^-uri?$/i) : positional], sends: method === undefined ? has(/^-(?:body|infile|form)$/i) : sendsBy(method), body: has(/^-body$/i) ? behind(/^-body$/i) || '' : '' };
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
  if (/^DELETE ["[\w\uE001]/i.test(said)) {
    const at = said.search(/ WHERE\b/i);
    const keeps = at === -1 ? 'true' : said.slice(at + 6, at + 206).replace(/[() ]/g, '').toLowerCase();
    return /^(?:true|1|([\w']+)=\1)$/.test(keeps); // WHERE 1=1 holds nothing back
  }
  if (/^ALTER TABLE /i.test(said)) return /\bDROP (?!NOT NULL|DEFAULT)/i.test(said);
  return /^(?:DROP|TRUNCATE(?: TABLE)?) ["[\w\uE001]/i.test(said);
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
  const request = it.request();
  if (/^delete$/i.test(request?.method || '') && request.places.some((text) => /^api\.github\.com\/repos\/[^/]+\/[^/]+$|\/api\/v4\/projects\/[^/]+$/.test(placeOfAddress(text).place))) return line();
  // c.execute('DROP TABLE users') in a one-line program
  for (const code of it.code()) {
    for (const call of code.matchAll(/\b(?:execute|executescript|executemany|query|exec|run|raw|unsafe|sql)\s*\(?\s*(['"`]{1,3})([^'"`]{4,2000})\1/gi)) if (destroyingSql(call[2])) return line();
  }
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
    { at: 'code', verbs: 'create write submit open post publish save', nouns: 'issue issues pull pr merge mr review reviews comment comments note notes gist gists release releases repository repositories repo discussion discussions snippet reply', not: 'branch label labels milestone webhook hook project link sub' },
    { at: 'code', verbs: 'add', nouns: 'comment comments reply review note' },
    { at: 'code', verbs: 'reply comment' },
    { at: 'alone', verbs: 'create write submit open post publish add reply comment', nouns: 'issue pull pr discussion release gist repository' },
    { verbs: 'post', nouns: 'public publicly' },
  ],
  push_code: [
    { at: 'code', verbs: 'push' },
    { at: 'code', verbs: 'merge', not: 'status' },
    { at: 'code', verbs: 'create update delete write edit upload', nouns: 'file files', not: 'gist' },
    { at: 'code', verbs: 'update merge', nouns: 'branch' },
    { at: 'code', verbs: 'add create', nouns: 'commit commits', not: 'status comment comments' },
    { verbs: 'push', nouns: 'git commit commits branch code repository repo origin file files' },
    { verbs: 'merge', nouns: 'pull pr mr' },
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
  delete_files: [
    { verbs: 'delete remove trash wipe erase purge', nouns: 'file files folder folders directory directories dir', away: 'code' },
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
  const tool: Record<string, any> = { words, server, all: [...server, ...words], parts: [] };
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
/** The first command a list of patterns fits, and what runs it, or ''. A pattern with | ; & < or > in it is also compared with the whole line as it is written. */
function commandOfPatterns(patterns, commands, texts) {
  const made = patterns.map(commandPattern);
  for (const it of commands) {
    const lines = commandLines(it);
    if (made.some((pattern) => lines.some(pattern.fits))) return [it.line(), it.via];
  }
  const whole = made.some((pattern) => pattern.isWhole) ? texts.flatMap((text) => [oneLine(text), oneLine(text.replace(/["']/g, ''))]) : [];
  return [whole.find((line) => made.some((pattern) => pattern.isWhole && pattern.fits(line))) || '', ''];
}
// A pattern of `tools` fits the whole name. A proxy sees the names of its one server alone, and so does an app, so there mcp__server__ at
// the front of a pattern is left out. What is left of mcp__stripe__* would be any tool: that counts where the server is known to be stripe.
function toolFits(pattern, name, host, serverHint) {
  if (fitsPattern(pattern, name)) return true;
  const front = /^mcp__(.+?)__(?=[\s\S])/.exec(pattern);
  const isBare = name.startsWith('mcp__') ? !name.slice(5).includes('__') : ['', 'mcp-guards', 'windsurf'].includes(host) && !ACTION_SHELL_TOOL_RE.test(name) && !(host === 'windsurf' && /^(?:Read|Write|Edit)$/.test(name));
  if (!front || !isBare) return false;
  const rest = pattern.slice(front[0].length);
  if (/^[*?]+$/.test(rest) && !toolNameWords(front[1]).some((word) => toolNameWords(serverHint).includes(word))) return false;
  return fitsPattern(rest, name.replace(/^mcp__/, ''));
}

// ---- The call of a tool ------------------------------------------------------------------------------------------------------
// Where a tool keeps its fields one level down: {"message": {"toRecipients": …}}.
const FIELD_HOLDERS = 'input params parameters message draft email mail payload data request arguments args options';
const plainKey = (key) => key.toLowerCase().replace(/[_-]/g, '');
const isHolder = (key, value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value) && wordSet(FIELD_HOLDERS).has(plainKey(key));
// The command lines a call holds, each to be read by itself: one text, the words of one command, or a list of commands.
const commandArgs = (value) => typeof value === 'string' || (Array.isArray(value) && value.every((one) => typeof one === 'string'));
function commandTexts(raw: any, isList: boolean = false, more?: any): string[] {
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

// A tool of a server behind a tool that calls servers: its name as Claude Code writes it, and its own arguments.
function innerCall(toolName, toolArgs) {
  const read = (value) => (typeof value === 'string' ? safeParseJsonObject(value) : value && typeof value === 'object' && !Array.isArray(value) ? value : null);
  const outer = read(toolArgs);
  const isWrapper = /^(?:call_mcp_tool|use_mcp_tool)$/.test(toolName);
  const inner = isWrapper && outer ? outer.ToolName || outer.toolName || outer.tool_name : '';
  if (inner) return [`mcp__${outer.ServerName || outer.serverName || outer.server_name || 'server'}__${inner}`, read(outer.Arguments ?? outer.arguments) || {}];
  if (outer) return [toolName, outer];
  return [toolName, typeof toolArgs === 'string' ? (ACTION_SHELL_TOOL_RE.test(toolName) ? { command: toolArgs } : { input: toolArgs }) : {}];
}

// Without a look at the files: what rm, git clean and the like would delete for good as far as the words say it.
const FAR_RE = /^(?:\/|~|\.\.(?:\/|$)|\$(?:HOME|\{HOME\})|[A-Za-z]:[\\/]?|%USERPROFILE%)/i;
const TEMP_RE = /^(?:\/(?:private\/)?(?:tmp|var\/tmp|var\/folders|dev\/shm)\/.|\$(?:TMPDIR|\{TMPDIR\})|%TEMP%)/i;
function deletesByWords(it) {
  const { program, args, words } = it;
  if (/^(?:rm|rmdir|unlink|shred|srm|rimraf|del|erase|rd|ri|remove-item|trash-empty)$/.test(program)) {
    const shown = words.slice(1).map((word) => shownWord(word)).filter((text) => text && !/^-|^\/[a-z]$/i.test(text));
    return shown.some((text) => /^(?:\*|\.\/?|\.\/\*|\.git\/?)$/.test(text) || (FAR_RE.test(text) && !TEMP_RE.test(text)));
  }
  if (program !== 'git') return false;
  const { plain, flags } = args();
  const has = (...names) => hasFlag(flags, names);
  const all = plain.slice(1).some((word) => /^(?:\.\/?|\*|:\/)$/.test(word));
  return (plain[0] === 'clean' && has('-f', '--force') && !isTry(flags, ['-n', '--dry-run']))
    || (plain[0] === 'reset' && has('--hard'))
    || (plain[0] === 'checkout' && (all || has('-f', '--force')))
    || (plain[0] === 'restore' && all && !(has('--staged', '-S') && !has('--worktree', '-W')))
    || (plain[0] === 'stash' && /^(?:drop|clear)$/.test(plain[1] || ''));
}

/**
 * The rule of `actions` that covers a call, or null: { name, decision, seen, via, fields, commands }. Of several the strictest counts, and of
 * those the first in the file. `seen` is the command or the tool, `via` the command that runs the script it stands in.
 *
 * toolName, toolArgs, command: the call as the agent makes it. host: the agent, or 'mcp-guards' in front of one server, whose name is `server`.
 * A program that knows the files gives more: `found`, a list that readCommandWords filled; `scripts` and `folder` as readActionCommands takes
 * them; `deletes`, which answers what these commands would delete for good, or ''; and `deletesPath`, which says it of a tool's arguments.
 *
 * Throws { tooMuch } for a line whose commands are nested too deeply to read.
 */
export function coveringAction(policy: GuardsPolicy, { toolName = '', toolArgs, command, host = '', server = '', found = [], scripts, folder, dir = '', deletes, deletesPath }: CoveringActionCall = {}): CoveringActionMatch | null {
  const rules = Object.entries(policy?.actions || {});
  if (rules.length === 0) return null;
  const [name, args] = innerCall(String(toolName || '').trim(), toolArgs);
  let texts = commandTexts(command);
  if (texts.length === 0) texts = commandsIn(name, args);
  if (POWERSHELL_RE.test(name)) texts = texts.map(joinedLines);
  const run = { found: [...found], left: 200000, scripts, folder };
  for (const text of texts) readActionCommands(text, run, { dir });
  // A shell does what its command says. Claude Code's own SendMessage goes to another agent, not to a person.
  const isNameless = !name || ACTION_SHELL_TOOL_RE.test(name) || (host === 'claude' && name === 'SendMessage');
  const tool = isNameless ? null : readToolName(name, server);
  let best = null;
  for (const [action, rule] of rules) {
    if (best && (best.decision === rule.decision || rule.decision !== 'deny')) continue;
    let seen = '';
    let via = '';
    let why = '';
    let isTool = false;
    const isNamed = ACTION_NAMES.includes(action);
    if (action === 'delete_files') {
      const gone = deletes ? deletes(run.found) : '';
      const it = deletes ? null : run.found.find(deletesByWords);
      if (gone || it) {
        seen = gone ? gone.seen : it.line();
        via = gone ? gone.via || '' : it.via;
        why = gone ? gone.why || '' : '';
      }
    }
    if (!seen && isNamed && tool && toolActs(action, tool, args)) {
      const lost = action === 'delete_files' && deletesPath ? deletesPath(args) : undefined; // '' for a file that git can bring back
      isTool = lost !== '';
      why = lost || '';
    }
    if (!seen && !isTool && isNamed && action !== 'delete_files') {
      const sql = tool && action === 'delete_data' ? destroyingSqlIn(tool, args) : '';
      if (sql) seen = `${name}: ${sql}`;
      for (const it of sql ? [] : run.found) {
        seen = commandActs(action, it);
        via = it.via;
        if (seen) break;
      }
    }
    if (!seen && !isTool && name && rule.tools.some((pattern) => toolFits(pattern, name, host, server))) isTool = true;
    if (!seen && !isTool && rule.commands.length > 0) [seen, via] = commandOfPatterns(rule.commands, run.found, texts);
    if (!seen && !isTool) continue;
    best = { name: action, decision: rule.decision, seen: seen || name, via: seen ? via : '', why, fields: isTool ? Object.keys(args).slice(0, 12) : [], commands: run.found };
    if (rule.decision === 'deny') break;
  }
  return best;
}

/**
 * A command that another reader took apart already, as words, for coveringAction: it is followed to what it starts and put into run.found.
 * `run` is one record for all commands of a call: { found: [], left: 200000, scripts, folder, gitAlias }. `from` are the files it reads on its
 * standard input, and `fed` the commands in front of it in a pipe.
 */
export function readCommandWords(words: Array<string | { text: string; quoted?: boolean; [key: string]: any }>, run: { found: any[]; left: number; [key: string]: any }, { to = [], from = [], fed = null, handed = () => null, dir = '', isAway = false }: { to?: Array<string | { text: string; [key: string]: any }>; from?: string[]; fed?: string[][] | null; handed?: () => string | null; dir?: string; isAway?: boolean } = {}): void {
  // A word that is only a variable nobody knows may be no word, or several.
  const own = words.map((word) => (typeof word === 'string' ? madeWord(word)
    : word.text === UNKNOWN && !word.quoted ? { ...madeWord('\uE0010\uE002'), refs: [{ name: word.from?.refs?.[0]?.name ?? '' }], isFromLoop: word.isFromLoop }
      : { ...madeWord(word.text), quoted: Boolean(word.quoted), isFromLoop: word.isFromLoop }));
  followCommand(own, to.map((word) => (typeof word === 'string' ? madeWord(word) : word)), handed, run, { dir, isAway, from, fed });
}

/** Whether one of the commands writes into .git or .claude. In the mode that asks nothing Claude Code may then run the line unasked. */
export const writesSettings = (commands: any[]): boolean => commands.some(writesIntoSettings);

/**
 * What a program answers when a rule covers a call: { decision, reasonCode, reason }. `canAsk` says whether a person can be asked; where nobody
 * can, `ask` refuses. Keys and passwords are taken out of what was seen.
 */
export function actionAnswer(policy: GuardsPolicy, covered: CoveringActionMatch, { canAsk = false }: { canAsk?: boolean } = {}): { decision: GuardsActionDecision; reasonCode: string; reason: string } {
  const hide = policyToScanOptions(policy, { onlySecrets: true });
  const short = (text) => {
    const said = redactOnePass(oneLine(String(text).replace(/__UNKNOWN__/g, '$…').slice(0, 4000).replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]+/g, ' ')), hide);
    return said.length > 120 ? `${said.slice(0, 119)}…` : said;
  };
  const { name, decision, seen, via, why, fields } = covered;
  const because = why ? ` (${short(why)})` : '';
  const call = via ? `\`${short(via)}\`, which runs \`${short(seen)}\`${because}` : `\`${short(seen)}\`${because}`;
  const rule = `GUARDS.md actions.${name}`;
  if (decision === 'ask' && canAsk) {
    const more = fields.length > 0 ? ` with ${fields.map(short).join(', ')}` : '';
    return { decision: 'ask', reasonCode: 'GUARDS_ACTION_ASK', reason: `${rule} asks you first: ${call}${more}.` };
  }
  const after = 'Leave it to a person, do not look for another way, and go on with the rest.';
  return decision === 'ask'
    ? { decision: 'deny', reasonCode: 'GUARDS_ACTION_NOBODY_TO_ASK', reason: `${rule} refused ${call}: a person has to say yes, and nobody can be asked here. ${after}` }
    : { decision: 'deny', reasonCode: 'GUARDS_ACTION_DENIED', reason: `${rule} refused ${call}. ${after}` };
}
