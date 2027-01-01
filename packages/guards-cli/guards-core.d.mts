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
  /** The file omitted its list. Its defaults count only at the project root. */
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

/** One rule under `actions` (GUARDS.md 1.1). */
export interface ActionRule {
  decision: 'ask' | 'deny';
  commands: string[];
  tools: string[];
}

export interface GuardsPolicy {
  guardsSpec: '1.0' | '1.1';
  /** What an agent may not do, or only after a person's yes, by the name of the action. */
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
  args?: T;
  output?: T | null;
  record?: T | null;
  draftReply?: string;
  matchedPath?: string;
  premiseResult?: GuardsPremiseVerdict;
  error?: string;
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
export declare function parseGuardsFile(markdown: string, options?: { onWarning?: (warning: string) => void }): GuardsPolicy;
export declare function parseGuardsPolicy(markdownOrJson: string, options?: { onWarning?: (warning: string) => void }): GuardsPolicy;
export type GuardsSubfolderPolicy = { piiRedaction: Pick<GuardsPiiRedactionPolicy, 'denyPaths' | 'usesDefaultDenyPaths'> };
export declare function parseSubfolderPolicy(markdown: string, options?: { onWarning?: (warning: string) => void }): GuardsSubfolderPolicy;
export declare function mergeGuardsPolicies(parent: GuardsPolicy, child: GuardsSubfolderPolicy | string, childFolder?: string): GuardsPolicy;
export declare function subfolderDenyPaths(child: GuardsSubfolderPolicy | string, childFolder?: string): string[];
export declare function combineRootPolicies(parent: GuardsPolicy, child: GuardsPolicy): GuardsPolicy;
export declare function renderDenyPaths(paths: string[]): string;
export declare function isShownFile(filePath: string, pattern: string): boolean;
export declare function unionStrings(a: readonly string[], b: readonly string[]): string[];
export declare function expandCategories(piiPolicy: GuardsPiiRedactionPolicy): string[];
export declare function policyToScanOptions(policy?: GuardsPolicy, overrides?: Partial<GuardsScanOptions>): GuardsScanOptions;
export declare function compilePathGlob(pattern: string, options?: { caseSensitive?: boolean; deny?: boolean }): { test(file: string): boolean };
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
export declare function matchDenyPath(filePath: string | Uint8Array, patterns: readonly string[]): boolean;
export declare function scanDeterministic(text: string, opts?: GuardsScanOptions): GuardsScanHit[];
export declare function redactOnePass(text: string, opts?: GuardsScanOptions): string;
export declare function scanNamedText(name: string, text: string, opts?: GuardsScanOptions): GuardsScanHit[];
export declare function redactFieldName(name: string, opts: GuardsScanOptions, found: (hits: GuardsScanHit[]) => void, shouldRedact?: boolean): string;
export declare function setField(object: object, name: string, value: unknown): void;
export declare function pathSpellings(raw: string): string[];
export declare function filesInCall(toolName: string, args: unknown, isThere?: ((path: string) => boolean) | null): { named: string; paths: string[]; inCommand: boolean; pattern?: boolean }[];
export declare function redactHits(text: string, hits: GuardsScanHit[], opts?: GuardsScanOptions): string;
export declare function parseJsonExact(text: string): unknown;
export declare function keepsAsIs(value: unknown): boolean;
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

/** The actions that GUARDS.md 1.1 knows by name. */
export declare const ACTION_NAMES: string[];

/** The rule of `actions` that covers a call, or null. Throws `{ tooMuch }` for a line whose commands are nested too deeply to read. */
export declare function coveringAction(policy: GuardsPolicy, call?: {
  toolName?: string;
  toolArgs?: unknown;
  command?: string | string[];
  host?: string;
  server?: string;
  found?: unknown[];
}): { name: string; decision: 'ask' | 'deny'; seen: string; via: string; why: string; fields: string[]; commands: unknown[] } | null;

/** Commands that another reader took apart already, as words, for `coveringAction` (its `found`): each is followed to what it starts. */
export declare function readCommandWords(
  words: (string | { text: string; quoted?: boolean })[],
  run: { found: unknown[]; left: number; root?: string; scripts?: unknown; folder?: unknown; gitAlias?: unknown },
  options?: { to?: (string | { text: string })[]; from?: string[]; fed?: string[][] | null; handed?: () => string | null; dir?: string; isAway?: boolean },
): void;

/** The commands that a program in JavaScript, Python, Ruby, Perl or PHP hands to a shell or starts itself, one on each line. */
export declare function commandsOfProgram(code: string, hint?: string): string;

/** The script that the words of a shell command run: `release.sh` of `bash -eu release.sh`. Empty with -c, -n and -s, or without one. */
export declare function scriptOfShell(words: { text: string }[]): string;

/** What to answer when a rule covers a call. Without `canAsk` a rule that asks refuses. */
export declare function actionAnswer(
  policy: GuardsPolicy,
  covered: NonNullable<ReturnType<typeof coveringAction>>,
  options?: { canAsk?: boolean },
): { decision: 'ask' | 'deny'; reasonCode: string; reason: string };
