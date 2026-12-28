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
export declare function parseGuardsPolicy(markdownOrJson: string): GuardsPolicy;
export declare function mergeGuardsPolicies(parent: GuardsPolicy, child: GuardsPolicy): GuardsPolicy;
export declare function unionStrings(a: readonly string[], b: readonly string[]): string[];
export declare function expandCategories(piiPolicy: GuardsPiiRedactionPolicy): string[];
export declare function policyToScanOptions(policy?: GuardsPolicy, overrides?: Partial<GuardsScanOptions>): GuardsScanOptions;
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
}): GuardPipeline;
export declare function convertGuardrailsMd(sourceMarkdown: string): string;
