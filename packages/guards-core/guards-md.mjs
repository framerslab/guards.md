#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export * from '../guards-cli/guards-md.mjs';
import { runGuardsCli } from '../guards-cli/guards-md.mjs';

const SELF_FILE = (() => {
  const raw = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
})();

let invokedDirect = false;
if (process.argv[1]) {
  try {
    invokedDirect = fs.realpathSync(process.argv[1]) === SELF_FILE;
  } catch {
    invokedDirect = path.resolve(process.argv[1]) === SELF_FILE;
  }
}

if (invokedDirect) {
  runGuardsCli();
}
