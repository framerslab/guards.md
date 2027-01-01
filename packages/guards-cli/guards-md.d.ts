export * from './guards-core.mjs';

export interface DiscoveredDenyPathCandidate {
  pattern: string;
  source: string;
}

export interface DiscoveredMcpConfigStatus {
  file: string;
  unwrappedServers: string[];
  parseError?: boolean;
}

export interface DiscoveredLlmsTxtStatus {
  exists: boolean;
  generated: boolean;
  generatedReasons: string[];
  hasGuardsFence: boolean;
}

export interface RepoDiscoverySignals {
  rootDir: string;
  guardsExists: boolean;
  hookInstalled: boolean;
  runtimes: Array<'node' | 'python'>;
  instructionFiles: string[];
  detectedAgents: string[];
  suggestedDenyPaths: DiscoveredDenyPathCandidate[];
  mcpConfigs: DiscoveredMcpConfigStatus[];
  llmsTxt: DiscoveredLlmsTxtStatus;
}

export interface McpServerConfigEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  [key: string]: unknown;
}

export interface McpConfigDocument {
  mcpServers?: Record<string, McpServerConfigEntry>;
  servers?: Record<string, McpServerConfigEntry>;
  [key: string]: unknown;
}

export declare function insertOrUpdateEarlyFence(existingText: string, block?: string): string;

export declare function discoverRepoSignals(dir?: string): RepoDiscoverySignals;

export declare function wrapMcpConfigObject(config: McpConfigDocument): {
  config: McpConfigDocument;
  wrapped: string[];
  skipped: string[];
  why: Record<string, string>;
};

/** What an MCP server is called that is started with these words: its package or its program, without the folders it lies in. */
export declare function mcpServerName(words: string[]): string;

export declare function runGuardsCli(rawArgs?: string[], rawBin?: string): void;
