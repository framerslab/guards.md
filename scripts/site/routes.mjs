#!/usr/bin/env node
// site/_routes.json tells Cloudflare which addresses go past the Worker. A stylesheet, a script, a font or a picture needs
// nothing from it, and every request that starts the Worker counts toward the day's limit.
//
//   node scripts/site/routes.mjs   exit 1 when a file of a page starts the Worker, or an address of the Worker goes past it
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const site = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'site');
const routes = JSON.parse(fs.readFileSync(path.join(site, '_routes.json'), 'utf8'));
// The rules of developers.cloudflare.com/pages/functions/routing: * is any text, also across folders, and exclude wins.
const rule = (text) => new RegExp(`^${text.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
const startsWorker = (address) => routes.include.some((r) => rule(r).test(address)) && !routes.exclude.some((r) => rule(r).test(address));

const wrong = [];
const rules = [...routes.include, ...routes.exclude];
if (routes.version !== 1 || routes.include.length === 0) wrong.push('version has to be 1, and include needs a rule');
if (rules.length > 100 || rules.some((r) => r.length > 100 || !r.startsWith('/'))) wrong.push('at most 100 rules, each at most 100 characters, each starting with /');

const files = fs.readdirSync(site, { recursive: true }).map((f) => `/${String(f).split(path.sep).join('/')}`);
for (const file of files) {
  if (/^\/_/.test(file)) continue;
  if (/\.(?:css|js|woff2|png|jpe?g|webp|avif|gif|svg|ico|webmanifest|mp4|webm)$/.test(file) && startsWorker(file)) wrong.push(`${file} starts the Worker for nothing`);
}
// What site/_worker.js answers by itself, and one page: the other host names are sent to www.guards.md there.
for (const address of ['/', '/agents/', '/mcp', '/mcp/', '/api/event', '/api/v1/redact', '/api/v1/catalog', '/openapi.json', '/go.mod', '/tests/', '/verifier/', '/vs/', '/robots.txt', '/sitemap.xml']) {
  if (!startsWorker(address)) wrong.push(`${address} has to start the Worker`);
}
for (const line of wrong) console.error(line);
console.log(wrong.length ? `FAIL: ${wrong.length} wrong in site/_routes.json` : `OK: ${files.filter((f) => !/^\/_/.test(f) && /\.\w+$/.test(f) && !startsWorker(f)).length} files go past the Worker, and its own addresses start it`);
process.exitCode = wrong.length ? 1 : 0;
