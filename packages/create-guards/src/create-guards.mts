#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export type CreateGuardsRunner = (args?: string[], bin?: string) => void;

interface GuardsCliModule {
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

export const runCreateGuards = (
  args: string[] = process.argv.slice(2),
  bin: string = process.argv[1] || 'create-guards',
): void => mod.runGuardsCli(args, bin);

let invokedDirect: boolean = false;
if (process.argv[1]) {
  try {
    invokedDirect = fs.realpathSync(process.argv[1]) === SELF_FILE;
  } catch {
    invokedDirect = path.resolve(process.argv[1]) === SELF_FILE;
  }
}

if (invokedDirect) {
  runCreateGuards();
}
