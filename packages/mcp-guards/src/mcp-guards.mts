#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

export interface McpWrapResult {
  config: McpConfigDocument;
  wrapped: string[];
  skipped: string[];
  reasons?: Record<string, string>;
}

interface GuardsCliModule {
  wrapMcpConfigObject: (config: McpConfigDocument) => McpWrapResult;
  runGuardsCli: (rawArgs?: string[], rawBin?: string) => void;
}

const SELF_FILE: string = (() => {
  const raw: string = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
})();
const __dirname: string = path.dirname(SELF_FILE);

const localCli: string = path.join(__dirname, 'guards-md.mjs');
const repoCli: string = path.resolve(__dirname, '../guards-cli/guards-md.mjs');
const cliTarget: string = fs.existsSync(localCli) ? localCli : repoCli;

const mod: GuardsCliModule = await import(pathToFileURL(cliTarget).href);

export const wrapMcpConfigObject: (config: McpConfigDocument) => McpWrapResult = mod.wrapMcpConfigObject;
export const runMcpGuards = (args: string[] = process.argv.slice(2)): void => mod.runGuardsCli(args, 'mcp-guards');

let invokedDirect: boolean = false;
if (process.argv[1]) {
  try {
    invokedDirect = fs.realpathSync(process.argv[1]) === SELF_FILE;
  } catch {
    invokedDirect = path.resolve(process.argv[1]) === SELF_FILE;
  }
}

if (invokedDirect) {
  runMcpGuards();
}
