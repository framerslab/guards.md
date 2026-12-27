#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SELF_FILE = (() => {
  const raw = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
})();
const __dirname = path.dirname(SELF_FILE);

const localCli = path.join(__dirname, 'guards-md.mjs');
const repoCli = path.resolve(__dirname, '../guards-cli/guards-md.mjs');
const cliTarget = fs.existsSync(localCli) ? localCli : repoCli;

const mod = await import(pathToFileURL(cliTarget).href);

export const wrapMcpConfigObject = mod.wrapMcpConfigObject;
export const runMcpGuards = (args = process.argv.slice(2)) => mod.runGuardsCli(args, 'mcp-guards');

let invokedDirect = false;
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
