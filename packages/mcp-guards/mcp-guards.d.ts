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

export declare function wrapMcpConfigObject(config: McpConfigDocument): {
  config: McpConfigDocument;
  wrapped: string[];
  skipped: string[];
};

export declare function runMcpGuards(args?: string[]): void;
