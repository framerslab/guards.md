/** All 36 built-in deterministic detector categories plus CUSTOM_DENYLIST. */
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

export declare const OFFICIAL_CATALOG_URL: string;
export declare const CANONICAL_GUARDS_MD: string;
export declare const SECRET_CATEGORIES: readonly string[];
export declare const FINANCIAL_CATEGORIES: readonly string[];
export declare const CLINICAL_CATEGORIES: readonly string[];
export declare const PERSONAL_CATEGORIES: readonly string[];
export declare const ALL_CATEGORIES: ReadonlySet<string>;
export declare const SELF_PROTECTED_PATTERNS: readonly string[];
export declare const BUILTIN_ACTION_NAMES: readonly GuardsBuiltInActionName[];

export type GuardsBuiltInActionName =
  | 'send_email'
  | 'send_message'
  | 'post_public'
  | 'deploy'
  | 'publish_package'
  | 'spend_money'
  | 'delete_data';

export type GuardsActionDecision = 'ask' | 'deny';

export interface GuardsActionRuleObject {
  decision: GuardsActionDecision;
  tools?: string[];
  commands?: string[];
  review?: string[];
}

export type GuardsActionRule = GuardsActionDecision | GuardsActionRuleObject;

export type GuardsMode = 'enforce' | 'dry-run';
export type GuardsPreset = 'coding-agent' | 'support-vault' | 'clinical-building-block' | 'custom';
export type GuardsTextBoundaryAction = 'off' | 'flag' | 'redact' | 'block';
export type GuardsToolCallBoundaryAction = 'off' | 'flag' | 'block_secrets' | 'redact' | 'block';
export type GuardsMemoryWriteBoundaryAction = 'off' | 'flag' | 'redact' | 'verify_and_redact' | 'block';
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

export interface GuardsPolicy {
  guardsSpec: '1.0';
  issuer: string;
  standard: string;
  license: string;
  mode: GuardsMode;
  preset: GuardsPreset;
  allowSubdirRelax: boolean;
  boundaries: GuardsBoundaries;
  piiRedaction: GuardsPiiRedactionPolicy;
  premiseGuard: GuardsPremiseGuardPolicy;
  actions: Record<string, GuardsActionRule>;
}

export interface GuardsScanOptions {
  enabled?: boolean;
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
  start: number;
  end: number;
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
  fetch?: typeof globalThis.fetch;
  onReceipt?: (receipt: GuardsReceipt) => void;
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

export interface GuardsGateResult<T = unknown> {
  ok: boolean;
  allowed: boolean;
  decision: GuardsDecision;
  boundary: GuardsBoundaryName;
  reasonCode: string | null;
  categories: string[];
  text?: string;
  /** The arguments to call the tool with. After a question they are the ones to use when the person says yes. */
  args?: T;
  output?: T | null;
  record?: T | null;
  draftReply?: string;
  matchedPath?: string;
  /** Set when `actions` has a rule for the call. 'ask': show `error` and `args` to a person and call the tool only after a yes. */
  actionDecision?: GuardsActionDecision;
  premiseResult?: GuardsPremiseVerdict;
  error?: string;
}

export interface GuardsActionGateResult {
  matched: boolean;
  decision: 'allow' | GuardsActionDecision;
  action: string | null;
  reasonCode: string | null;
  reason: string | null;
}

/** What stands in .guards/sessions/<name>.json. */
export interface GuardsSessionOverlay {
  version?: '1.0';
  sessionId?: string;
  createdAt?: string;
  expiresAt?: string;
  denyPaths?: string[];
  /** The spelling of GUARDS.md for denyPaths. */
  deny_paths?: string[];
  denylist?: string[];
  actions?: Record<string, GuardsActionRule>;
}

export interface GuardsSessionRules {
  denyPaths: string[];
  denylist: string[];
  actions: Record<string, GuardsActionRule>;
}

/** A session file as it was read. "over" is one whose time has passed, and "bad" one that cannot be used, with the reason in `why`. */
export interface GuardsSessionFile {
  name: string;
  file: string;
  state: 'live' | 'over' | 'bad';
  why?: string;
  createdAt?: string;
  expiresAt?: string;
  rules?: GuardsSessionRules;
}

export interface GuardPipeline {
  readonly policy: GuardsPolicy;
  guardInput(text: string): GuardsGateResult & { text: string };
  guardToolCall<T = Record<string, unknown>>(input: {
    toolName?: string;
    args?: T;
    path?: string;
  }): GuardsGateResult<T>;
  guardToolOutput<T = unknown>(input: {
    toolName?: string;
    output?: T;
  }): GuardsGateResult<T> & { output: T | null; text: string };
  guardStream(iterable: AsyncIterable<string> | Iterable<string>): AsyncGenerator<string, void, unknown>;
  toTransformStream(): TransformStream<string, string>;
  toSseTransformStream(meta?: GuardsSseTransformMeta): TransformStream<Uint8Array | string, Uint8Array | string>;
  guardFetch(fetchImpl?: typeof globalThis.fetch): typeof globalThis.fetch;
  guardMemoryWrite<T = unknown>(input: {
    userMessage?: string;
    draftReply?: string;
    record?: T;
  }): Promise<GuardsGateResult<T> & { record: T | null }>;
}

export declare class GuardsPolicyParseError extends Error {
  line?: number;
  constructor(message: string, line?: number);
}

export declare class GuardsBlockedError extends Error {
  boundary: string;
  reasonCode: string;
  categories: string[];
  constructor(message: string, details?: { boundary?: string; reasonCode?: string; categories?: string[] });
}

export declare function createDefaultGuardsPolicy(): GuardsPolicy;
export declare function parseGuardsPolicy(markdownOrJson: string): GuardsPolicy;
export declare function validateActionsSection(rawActions: Record<string, unknown>): Record<string, GuardsActionRule>;
export declare function mergeActionMaps(
  parentActions?: Record<string, GuardsActionRule>,
  childActions?: Record<string, GuardsActionRule>,
): Record<string, GuardsActionRule>;
export declare function mergeGuardsPolicies(parent: GuardsPolicy, child: GuardsPolicy): GuardsPolicy;
/** Adds the rules of a session to a policy. They can only add limits. Rules of a wrong type throw a GuardsPolicyParseError. */
export declare function mergeSessionOverlay(basePolicy: GuardsPolicy, overlay: GuardsSessionOverlay | null | undefined): GuardsPolicy;
export declare function evaluateActionGate(
  policy: GuardsPolicy,
  input?: {
    toolName?: string;
    toolArgs?: unknown;
    /** The command line that is run, or the words of one command. Without it, it is taken from the arguments of the tool. */
    command?: string | string[];
    /** Several command lines, each read by itself. */
    commands?: string[];
    /** The agent that asks: claude, codex, mcp-wrap and so on. Where nobody can be asked there, "ask" is a refusal. */
    host?: string;
    interactive?: boolean;
    /** The package or program a proxy starts, when the names of its tools do not say whose they are. */
    serverHint?: string;
    /** Claude Code's permission_mode. */
    permissionMode?: string;
  },
): GuardsActionGateResult;
/** One word of a shell command, with quotes and escapes taken off. `refs` are the variables and $( ) in it. */
export interface GuardsShellWord {
  text: string;
  glob: string;
  raw: string;
  quoted: boolean;
  refs: Array<{ name: string; op: string; arg: string; quoted?: boolean; sub?: number }>;
  dots?: boolean;
  /** Set on the text of a here-document. */
  body?: boolean;
}
/** One simple command of a shell text: its words, where it reads from and writes to, and the pipeline it stands in. */
export interface GuardsShellCommand {
  words: GuardsShellWord[];
  from: GuardsShellWord[];
  to: GuardsShellWord[];
  stdin: GuardsShellWord[];
  pipe: number;
  piped?: boolean;
  [detail: string]: unknown;
}
/**
 * The reader of shell commands that the check and `actions` use. It is shared between the files of this package:
 * names and shapes may change in any version. Text that is nested too deeply is thrown as `{ tooMuch: string }`.
 */
export declare function readShell(
  src: string,
  out: GuardsShellCommand[],
  run: { ids: number; kinds: Map<number, string> },
): number;
export declare function commandOf(words: GuardsShellWord[]): {
  head: string;
  own: GuardsShellWord[];
  xargs: boolean;
  dir: string;
  before: GuardsShellWord[];
  words: GuardsShellWord[];
};
export declare function shellText(own: GuardsShellWord[]): { text: string; others: GuardsShellWord[]; given: GuardsShellWord[] } | null;
export declare function runsInput(command: { head: string; own: GuardsShellWord[] }): boolean;
export declare function inlineOf(command: { head: string; own: GuardsShellWord[] }): {
  texts: string[];
  rest: GuardsShellWord[];
  prints: boolean;
  taken: Set<GuardsShellWord>;
};
export declare function printfText(texts: string[]): string;
export declare function programName(text: string): string;
export declare function isKnown(head: string): boolean;
export declare function escapeGlob(text: string): string;
export declare function readEscapes(text: string): string;
export declare const UNKNOWN: string;
export declare const SHELL_RE: RegExp;
export declare const GREP_RE: RegExp;
export declare const RG_RE: RegExp;
export declare const INTERPRETER_RE: RegExp;
export declare const ALWAYS_INLINE_RE: RegExp;
export declare const CHANGER_RE: RegExp;
export declare const FORMATTER_RE: RegExp;
export declare const NAMES_ONLY_RE: RegExp;
export declare const WRAPPER_RE: RegExp;
export declare const RESERVED_RE: RegExp;
export declare const ASSIGNS_RE: RegExp;
export declare function compileSessionOverlayFromPrompt(rawPrompt: string): {
  ok: boolean;
  error?: string;
  actions?: Record<string, GuardsActionRule>;
  denyPaths?: string[];
  denylist?: string[];
  /** What the prompt said that is no rule, and what was not understood. */
  warnings?: Array<{ code: string; message: string }>;
};
export declare function sessionName(id: string): string;
export declare function sessionIdsOf(env: Record<string, string | undefined>): string[];
export declare function readSessionText(text: string, now?: number): Omit<GuardsSessionFile, 'name' | 'file'>;
/** `node` is { fs, path } of Node, handed in because this module also runs in browsers. */
export declare function readSessionFile(node: { fs: unknown; path: unknown }, dir: string, name: string, now?: number): GuardsSessionFile | null;
export declare function sessionInForce(
  node: { fs: unknown; path: unknown },
  dir: string,
  ids?: Array<string | undefined>,
  now?: number,
): { files: GuardsSessionFile[]; rules: GuardsSessionRules | null; bad: GuardsSessionFile | null };
export declare function sayBadSession(file: Pick<GuardsSessionFile, 'name' | 'file' | 'why'>): string;
export declare function unionStrings(a: readonly string[], b: readonly string[]): string[];
export declare function expandCategories(piiPolicy: GuardsPiiRedactionPolicy): string[];
export declare function policyToScanOptions(policy?: GuardsPolicy, overrides?: Partial<GuardsScanOptions>): GuardsScanOptions;
export declare function normalizeDenyPattern(pattern: string): string;
export declare function globToRegex(pattern: string): RegExp;
export declare function unescapeGitDiffPath(rawHeader: string, opts?: { stripBPrefix?: boolean }): string;
export declare function normalizePosixPath(filePath: string): string;
export declare function isSelfProtectedPath(filePath: string, repoRoot?: string): boolean;
export declare function stripAnsiSgr(text: string): string;
export declare function formatTag(
  hit: GuardsScanHit,
  value?: string,
  opts?: GuardsScanOptions,
  counts?: Record<string, number> | null,
): string;
export declare function matchDenyPath(filePath: string, patterns: readonly string[]): boolean;
export declare function scanDeterministic(text: string, opts?: GuardsScanOptions): GuardsScanHit[];
export declare function redactOnePass(text: string, opts?: GuardsScanOptions): string;
export declare function createStreamProcessor(options?: GuardsScanOptions): {
  push(chunk: string): string;
  flush(): string;
  stats(): { redactionCount: number; categories: string[] };
};
export declare function guardStream(chunks: AsyncIterable<string> | Iterable<string>, options?: GuardsScanOptions): AsyncGenerator<string, void, unknown>;
export declare function guardStreamSync(chunks: Iterable<string>, options?: GuardsScanOptions): Generator<string, void, unknown>;
export declare function createGuardTransformStream(options?: GuardsScanOptions): TransformStream<string, string>;
export declare function createSseGuardTransformStream(
  scanOpts?: GuardsScanOptions,
  meta?: GuardsSseTransformMeta,
): TransformStream<Uint8Array | string, Uint8Array | string>;
export declare function createGuardedFetch(options?: GuardedFetchOptions): typeof globalThis.fetch;
export declare function createGuardPipeline(options?: {
  policy?: GuardsPolicy | string;
  premiseVerifier?: GuardsPremiseVerifier;
  premiseVerifierTimeoutMs?: number;
  repoRoot?: string;
  customDetectors?: GuardsCustomDetectorSpec[] | { custom_detectors_spec: '1.0'; detectors: GuardsCustomDetectorSpec[] };
  customGuards?: GuardsCustomGuardPlugin[];
}): GuardPipeline;
export declare function convertGuardrailsMd(sourceMarkdown: string): string;
export declare function validateCustomDetectorsConfig(rawInput: unknown): { ok: boolean; error?: string; detectors?: GuardsCustomDetectorSpec[] };
export declare function scanCustomDetectors(text: string, compiledDetectors: readonly GuardsCustomDetectorSpec[]): Array<GuardsScanHit & { value: string }>;
export declare function compilePolicyFromPrompt(
  rawPrompt: string,
  options?: { template?: string; extraNote?: string },
): {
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
};
