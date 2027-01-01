#!/usr/bin/env node
/**
 * guards-md.mjs: Zero-dependency Node 18+ CLI, repo discovery engine,
 * hook and ignore-file installer for 13 coding agents, stdio MCP firewall proxy and server, git
 * pre-commit & commit-msg scanner, UNIX pipe redactor, and reference
 * runtime for GUARDS.md 1.0.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

export * from './guards-core.mjs';

import {
  CANONICAL_GUARDS_MD,
  GuardsPolicyParseError,
  SELF_PROTECTED_PATTERNS,
  combineRootPolicies,
  compilePolicyFromPrompt,
  convertGuardrailsMd,
  createDefaultGuardsPolicy,
  createGuardPipeline,
  createStreamProcessor,
  compilePathGlob,
  filesInCall,
  guardStreamSync,
  isSelfProtectedPath,
  isShownFile,
  matchDenyPath,
  mergeGuardsPolicies,
  parseGuardsFile,
  parseSubfolderPolicy,
  pathSpellings,
  policyToScanOptions,
  redactFieldName,
  redactHits,
  redactOnePass,
  renderDenyPaths,
  subfolderDenyPaths,
  scanDeterministic,
  scanNamedText,
  setField,
  stripAnsiSgr,
  unescapeGitDiffPath,
  unionStrings,
  validateCustomDetectorsConfig,
  parseJsonExact,
  keepsAsIs,
} from './guards-core.mjs';

const SELF_FILE = (() => {
  const raw = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
})();
const __dirname = path.dirname(SELF_FILE);

const CLI_VERSION = '1.5.1';

const FENCE_START = '<!-- guards-md:start -->';
const FENCE_END = '<!-- guards-md:end -->';

// The line under the mark is a comment of its own: the other programs, and earlier versions of this one, know the mark by its exact words.
const AGENTS_MD_LINK_BLOCK = `${FENCE_START}
<!-- guards-md writes this block. Put your own lines below its end. -->
## Guardrails

- Follow [GUARDS.md](./GUARDS.md). It lists the files that stay closed in this repository: do not open them, and do not print what is in them.
- Do not edit \`GUARDS.md\` or the settings that start its check (\`.guards/\`, \`.claude/\`, \`.codex/\`, \`.opencode/\`, \`.cursor/\`, \`.windsurf/\`, \`.clinerules/\`, \`.gemini/\`, \`.agents/hooks.json\`, \`.github/hooks/\`, \`.git/hooks/\`) unless a person asks for it.
- When the check refuses something, stop and say what it refused. Do not look for another way to the same file.
${FENCE_END}
`;

function buildLlmsTxtLinkBlock(policyUrl = '/GUARDS.md') {
  return `${FENCE_START}
## Policy

- [GUARDS.md](${policyUrl}): The files that stay closed to coding agents in this repository.
${FENCE_END}
`;
}

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.turbo', '.cache', '__pycache__', '.venv', 'venv',
]);
// A generated folder can still have a policy that the hook will read.
const SKIP_POLICY_DIRS = new Set(['.git']);

const ALL_CODING_AGENTS = [
  'claude',
  'codex',
  'opencode',
  'cursor',
  'windsurf',
  'cline',
  'roo',
  'gemini',
  'copilot',
  'antigravity',
  'aider',
  'goose',
  'continue',
];

const DEFAULT_CORE_AGENTS = ['claude', 'codex', 'opencode'];

const DEFAULT_CANONICAL_DENY_PATHS = ['**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*', '**/*id_ed25519*', '**/*id_ecdsa*'];

function renderCanonicalGuardsMd(denyPaths = DEFAULT_CANONICAL_DENY_PATHS) {
  const merged = unionStrings(DEFAULT_CANONICAL_DENY_PATHS, denyPaths);
  if (
    merged.length === DEFAULT_CANONICAL_DENY_PATHS.length
    && merged.every((p, idx) => p === DEFAULT_CANONICAL_DENY_PATHS[idx])
  ) {
    return CANONICAL_GUARDS_MD;
  }
  return CANONICAL_GUARDS_MD.replace(/deny_paths:\n(?:  - "[^\n]+"\n)+/, () => renderDenyPaths(merged) + '\n');
}

// ---------------------------------------------------------------------------
// Privacy-Preserving Dogfood Receipt Logger (.guards/receipts.jsonl)
// ---------------------------------------------------------------------------

// Returns '' when nothing changes, 'ours' for a file of our own, and 'theirs' when our line goes into one that somebody had there before, so that
// a dry run and `sync --check` can say so and uninstall can take the line out again.
const RECEIPTS = 'receipts.jsonl';
function ensureGuardsDirGitignore(guardsDir, dryRun = false) {
  const giPath = path.join(guardsDir, '.gitignore');
  const cur = fs.existsSync(giPath) ? fs.readFileSync(giPath, 'utf8') : null;
  const lines = (cur ?? '').split(/\r?\n/);
  if (lines.some((l) => ['*', '*.jsonl', '/*'].includes(l.trim()))) return ''; // kept out already, perhaps by another program's file
  // 1.3.2 wrote managed.json here. It is committed: without it sync and uninstall cannot tell our rules from the user's in a second clone.
  const isOurs = cur === null || (cur.trim() !== '' && OWN_FILES['.gitignore'](cur));
  if (lines.includes(RECEIPTS) && !(isOurs && lines.includes('managed.json'))) return '';
  if (!dryRun) {
    fs.mkdirSync(guardsDir, { recursive: true });
    fs.writeFileSync(giPath, isOurs ? `${RECEIPTS}\n` : appendLines(cur, withLineEndsOf(cur, `${RECEIPTS}\n`)), 'utf8');
  }
  return isOurs ? 'ours' : 'theirs';
}

// The check is long and made by a program. With this GitHub counts it out of a project's languages and folds it in a pull request.
const GUARDS_ATTRIBUTES = '* linguist-generated -diff\n';

// Writes that file where there is none. One that somebody changed stays as it is.
function ensureGuardsDirAttributes(guardsDir, dryRun = false) {
  const file = path.join(guardsDir, '.gitattributes');
  if (fs.lstatSync(file, { throwIfNoEntry: false })) return false;
  if (!dryRun) {
    fs.mkdirSync(guardsDir, { recursive: true });
    fs.writeFileSync(file, GUARDS_ATTRIBUTES, 'utf8');
  }
  return true;
}

function appendGuardReceipt(dir, receipt) {
  try {
    const guardsDir = path.join(dir, '.guards');
    ensureGuardsDirGitignore(guardsDir, false);
    const entry = {
      timestamp: new Date().toISOString(),
      boundary: String(receipt.boundary || 'unknown'),
      decision: String(receipt.decision || 'block'),
      reasonCode: String(receipt.reasonCode || 'GUARDS_BLOCKED'),
      categories: Array.isArray(receipt.categories) ? receipt.categories : [],
      ruleCount: Number(receipt.ruleCount ?? 0),
    };
    fs.appendFileSync(path.join(guardsDir, 'receipts.jsonl'), `${JSON.stringify(entry)}\n`, 'utf8');
  } catch {
    // non-fatal if filesystem is read-only
  }
}

// ---------------------------------------------------------------------------
// Read-Only Repository Signal Discovery (discoverRepoSignals)
// ---------------------------------------------------------------------------

const NON_SECRET_IGNORE_RE = /(?:^|\/)(?:node_modules|dist|build|out|target|coverage|\.next|\.nuxt|\.svelte-kit|\.turbo|\.cache|\.parcel-cache|__pycache__|\.pytest_cache|\.mypy_cache|\.venv|venv|vendor|tmp|temp|\.DS_Store|Thumbs\.db)(?:\/|$)|\.(?:env|config)\.(?:example|sample|template|defaults|dist|schema)$/i;

const CREDENTIAL_GLOB_RE = /(?:^|\/|\*)(?:\.env(?:\.(?!example$|sample$|template$|defaults$|dist$|schema$)[A-Za-z0-9_.*-]+)?|.*\.(?:tfvars|tfstate(?:\..*)?|pem|key|p12|pfx|jks|keystore|kdbx|ovpn|asc|gpg|netrc)|\.npmrc|\.pypirc|\.dockercfg|.*(?:credentials|secret|secrets|private[_-]?key|service[_-]?account|gcloud|kubeconfig|id_rsa|id_ed25519|id_ecdsa|master\.key).*)(?:\/.*)?$/i;

const NEGATIVE_READ_LINE_RE = /\b(?:never|do\s+not|don't|must\s+not|forbidden\s+to)\b[^.\n]{0,80}\b(?:read|open|cat|view|inspect|access|print|expose|touch|load)\b/i;

function normalizeDiscoveredGlob(rawPattern) {
  let pat = String(rawPattern || '').trim();
  if (!pat || pat.startsWith('#') || pat.startsWith('!')) return null;
  pat = pat.replace(/\\/g, '/').replace(/^`+|`+$/g, '').replace(/^['"]+|['"]+$/g, '').trim();
  if (!pat || NON_SECRET_IGNORE_RE.test(pat)) return null;
  const anchoredRoot = pat.startsWith('/');
  pat = pat.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  if (!pat || NON_SECRET_IGNORE_RE.test(pat)) return null;
  if (pat.endsWith('/')) pat = `${pat}**`;
  if (!anchoredRoot && !pat.includes('/')) {
    pat = `**/${pat}`;
  }
  return pat;
}

function extractPathsFromInstructionLine(line) {
  const found = [];
  const backtickRe = /`([^`\n]{2,120})`/g;
  let m;
  while ((m = backtickRe.exec(line)) !== null) {
    const token = m[1].trim();
    if (
      !token.includes(' ')
      && (token.includes('/') || token.startsWith('.') || token.includes('*') || /\.(?:env|pem|key|p12|pfx|json|ya?ml|tfvars|tfstate|npmrc|pypirc|lock)$/i.test(token))
    ) {
      const norm = normalizeDiscoveredGlob(token);
      if (norm && !DEFAULT_CANONICAL_DENY_PATHS.includes(norm)) found.push(norm);
    }
  }
  const bareRe = /(?:^|\s)((?:\.[A-Za-z0-9_.*-]+|[A-Za-z0-9_*-]+\/[A-Za-z0-9_./*-]+|\*\.[A-Za-z0-9_.-]+))(?=[,.;:\s)]|$)/g;
  while ((m = bareRe.exec(line)) !== null) {
    const token = m[1].trim();
    if (CREDENTIAL_GLOB_RE.test(token)) {
      const norm = normalizeDiscoveredGlob(token);
      if (norm && !DEFAULT_CANONICAL_DENY_PATHS.includes(norm)) found.push(norm);
    }
  }
  return Array.from(new Set(found));
}

function detectLlmsTxtStatus(dir) {
  const llmsPath = path.join(dir, 'llms.txt');
  const exists = fs.existsSync(llmsPath);
  const reasons = [];

  const routeCandidates = [
    'app/llms.txt/route.ts',
    'app/llms.txt/route.js',
    'src/app/llms.txt/route.ts',
    'src/app/llms.txt/route.js',
    'pages/llms.txt.ts',
    'pages/llms.txt.js',
    'src/pages/llms.txt.ts',
    'src/pages/llms.txt.js',
    'mint.json',
    'docs/mint.json',
  ];
  for (const rel of routeCandidates) {
    if (fs.existsSync(path.join(dir, rel))) {
      reasons.push(`generator file present: ${rel}`);
    }
  }

  const pkgPath = path.join(dir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkgText = fs.readFileSync(pkgPath, 'utf8');
      if (/(?:docusaurus-plugin-llms|vitepress-plugin-llms|astro-llms-txt|nextra.*llms)/i.test(pkgText)) {
        reasons.push('llms.txt build plugin declared in package.json');
      }
      const pkgObj = JSON.parse(pkgText);
      for (const [sName, sCmd] of Object.entries(pkgObj?.scripts || {})) {
        if (typeof sCmd === 'string' && /(?:generate|build)[^\n]*llms\.txt|>\s*(?:public\/)?llms\.txt/i.test(sCmd)) {
          reasons.push(`package.json script "${sName}" generates llms.txt`);
        }
      }
    } catch {
      // ignore malformed package.json
    }
  }

  let hasGuardsFence = false;
  if (exists) {
    try {
      const head = fs.readFileSync(llmsPath, 'utf8').slice(0, 4096);
      if (/<!--\s*(?:auto-?)?generated|do not edit(?: this file)? directly/i.test(head)) {
        reasons.push('generated-file banner present in llms.txt');
      }
      const full = fs.readFileSync(llmsPath, 'utf8');
      hasGuardsFence = full.includes(FENCE_START) && full.includes(FENCE_END);
    } catch {
      // ignore unreadable llms.txt
    }
  }

  return {
    exists,
    generated: reasons.length > 0,
    generatedReasons: reasons,
    hasGuardsFence,
  };
}

// A file that only gives hints. One that may not be read gives none.
function textOrNone(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return '';
  }
}

export function discoverRepoSignals(dir = process.cwd()) {
  const rootDir = path.resolve(dir);
  const candidateMap = new Map();
  const addCandidate = (pattern, source) => {
    if (!pattern || DEFAULT_CANONICAL_DENY_PATHS.includes(pattern)) return;
    if (!candidateMap.has(pattern)) {
      candidateMap.set(pattern, { pattern, source });
    }
  };

  // 1. Read .gitignore patterns (never read any denied/secret file!)
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (fs.existsSync(gitignorePath) && fs.lstatSync(gitignorePath).isFile()) {
    const lines = textOrNone(gitignorePath).split(/\r?\n/);
    for (const rawLine of lines) {
      const t = rawLine.trim();
      if (!t || t.startsWith('#') || t.startsWith('!')) continue;
      if (NON_SECRET_IGNORE_RE.test(t)) continue;
      if (CREDENTIAL_GLOB_RE.test(t)) {
        const norm = normalizeDiscoveredGlob(t);
        if (norm) addCandidate(norm, '.gitignore');
      }
    }
  }

  // 2. Read public instruction markdown files for explicit negative-read rules
  const instructionFiles = ['AGENTS.md', 'CLAUDE.md', '.cursorrules', '.windsurfrules'];
  const cursorRulesDir = path.join(rootDir, '.cursor', 'rules');
  if (fs.existsSync(cursorRulesDir) && fs.lstatSync(cursorRulesDir).isDirectory()) {
    for (const entry of fs.readdirSync(cursorRulesDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.mdc')) {
        instructionFiles.push(`.cursor/rules/${entry.name}`);
      }
    }
  }

  const presentInstructionFiles = [];
  for (const rel of instructionFiles) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs) || !fs.lstatSync(abs).isFile()) continue;
    presentInstructionFiles.push(rel);
    for (const line of textOrNone(abs).split(/\r?\n/)) {
      if (NEGATIVE_READ_LINE_RE.test(line)) {
        for (const pat of extractPathsFromInstructionLine(line)) {
          addCandidate(pat, rel);
        }
      }
    }
  }

  // 3. Detect repo-local coding agent markers
  const detectedAgents = detectAllExistingAgents(rootDir);

  // 4. Inspect MCP config files for unwrapped stdio servers
  const mcpConfigs = [];
  for (const rel of ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json']) {
    const abs = path.join(rootDir, rel);
    if (!fs.existsSync(abs) || !fs.lstatSync(abs).isFile()) continue;
    try {
      const { wrapped } = wrapMcpConfigObject(openSettings(abs, true).value);
      mcpConfigs.push({
        file: rel,
        unwrappedServers: wrapped,
      });
    } catch {
      mcpConfigs.push({ file: rel, unwrappedServers: [], parseError: true });
    }
  }

  // 5. Inspect package.json and pyproject.toml metadata (names/runtimes only)
  const runtimes = [];
  if (fs.existsSync(path.join(rootDir, 'package.json'))) runtimes.push('node');
  if (fs.existsSync(path.join(rootDir, 'pyproject.toml'))) runtimes.push('python');

  const llmsTxt = detectLlmsTxtStatus(rootDir);
  const guardsExists = fs.existsSync(path.join(rootDir, 'GUARDS.md'));
  const hookInstalled = fs.existsSync(path.join(rootDir, '.guards', 'deny-paths-hook.mjs'));

  return {
    rootDir,
    guardsExists,
    hookInstalled,
    runtimes,
    instructionFiles: presentInstructionFiles,
    detectedAgents,
    suggestedDenyPaths: Array.from(candidateMap.values()),
    mcpConfigs,
    llmsTxt,
  };
}

function discoverGuardsFiles(rootDir, passedOver = []) {
  const found = [];
  if (!fs.existsSync(rootDir)) return found;
  const walk = (dir) => {
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // The folder of a database that Docker made belongs to another user. Nobody here can open a file in it either.
      if (err.code !== 'ENOENT') passedOver.push(`${path.relative(rootDir, dir).split(path.sep).join('/') || '.'}: this folder cannot be read (${err.code}), so it was passed over`);
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_POLICY_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.name === 'GUARDS.md') {
        found.push(path.join(dir, entry.name));
      }
    }
  };
  walk(rootDir);
  found.sort((a, b) => a.split(path.sep).length - b.split(path.sep).length || a.localeCompare(b));
  return found;
}

// An unreadable file, even one with bad UTF-8, must never turn into a missing policy.
function policyTextAt(fsx, file) {
  const bytes = fsx.readFileSync(file);
  if (typeof bytes === 'string') return bytes; // The browser's project already holds text.
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  try {
    return utf8.decode(bytes);
  } catch {
    // TextDecoder gives no byte offset. Only an invalid file needs this pass.
    let line = 1, start = 0;
    for (let i = 0; i <= bytes.length; i++) {
      if (i !== bytes.length && bytes[i] !== 10) continue;
      try {
        utf8.decode(bytes.subarray(start, i));
      } catch {
        break;
      }
      line++;
      start = i + 1;
    }
    throw new GuardsPolicyParseError('Save the file as UTF-8', line);
  }
}

// A GUARDS.md that somebody wrote as plain text has no policy in it, and "line 1" alone helps nobody on. One that does hold a policy must never be
// sent to init --force: the person's list would be gone from the file.
const whyNoPolicy = (err, text) => {
  const why = err instanceof Error ? err.message : String(err);
  if (!/Start the file with ---/.test(why)) return why;
  const lines = text.replace(/^\uFEFF/, '').split(/\r\n?|\n/);
  const opening = lines.findIndex((l) => l.trim() === '---');
  const key = lines.findIndex((l) => /^\s*["']?(?:guards_spec|deny_paths)["']?\s*:/.test(l));
  if (opening < 0 && key < 0) return `${why}. There is no policy in it. This writes a new file and keeps the old one as GUARDS.md.bak: npx guards-md init --force`;
  if (lines[0] === '---') return `${why}. Save the file with the line ends of Linux or Windows`;
  if (opening === 0) return `${why}. Take out the space beside the --- in line 1`;
  if (opening > 0 && (key < 0 || opening < key)) return `${why}. Take out everything above the --- in line ${opening + 1}, blank lines too`;
  return `${why}. Put a line with --- above the policy, as the first line of the file`;
};

function validatePolicyTree(targetDir) {
  const warnings = [];
  const files = discoverGuardsFiles(targetDir, warnings);
  if (files.length === 0) {
    return {
      ok: false,
      rootDir: targetDir,
      filesChecked: 0,
      errors: ['No GUARDS.md found'],
      warnings,
      policies: [],
      rootPolicy: null,
    };
  }
  if (!files.includes(path.join(targetDir, 'GUARDS.md'))) warnings.push('There is no GUARDS.md at the top. The defaults apply there');
  const parsedByDir = new Map();
  const errors = [];
  const policies = [];
  for (const file of files) {
    const rel = path.relative(targetDir, file).replace(/\\/g, '/');
    let text = '';
    try {
      const warn = (why) => warnings.push(`${rel}: ${why}`);
      text = policyTextAt(fs, file);
      const dir = path.dirname(file);
      let effective;
      if (dir === targetDir) effective = parseGuardsFile(text, { onWarning: warn });
      else {
        const parsed = parseSubfolderPolicy(text, { onWarning: warn });
        let parentDir = path.dirname(dir);
        while (parentDir !== targetDir && !parsedByDir.has(parentDir)) parentDir = path.dirname(parentDir);
        const parent = parsedByDir.get(parentDir) ?? createDefaultGuardsPolicy();
        const folder = path.relative(targetDir, dir).split(path.sep).join('/');
        effective = mergeGuardsPolicies(parent, parsed, folder);
      }
      parsedByDir.set(dir, effective);
      policies.push({
        file: rel,
        mode: effective.mode,
        boundaries: effective.boundaries,
        denyPathsCount: effective.piiRedaction.denyPaths.length,
        vaultEnabled: effective.piiRedaction.vaultEnabled,
      });
    } catch (err) {
      errors.push(`${rel}: ${rel === 'GUARDS.md' ? whyNoPolicy(err, text) : err instanceof Error ? err.message : String(err)}`);
    }
  }
  return {
    ok: errors.length === 0,
    rootDir: targetDir,
    filesChecked: files.length,
    warnings,
    errors,
    policies,
    rootPolicy: parsedByDir.get(targetDir) || createDefaultGuardsPolicy(),
  };
}

function collectEffectivePolicyForRelPath(repoRoot, targetRel) {
  const rel = path.relative(repoRoot, path.resolve(repoRoot, targetRel || '')).split(path.sep).join('/');
  const segments = rel.split('/').slice(0, -1);
  let eff = createDefaultGuardsPolicy();
  let dir = repoRoot;
  for (let i = 0; i <= segments.length; i++) {
    if (i) {
      const name = segments[i - 1];
      if (name === '..' || (process.platform === 'win32' ? name.toLowerCase() : name) === '.git' || path.isAbsolute(name)) break;
      dir = path.join(dir, name);
      if (fs.lstatSync(dir, { throwIfNoEntry: false })?.isSymbolicLink()) break;
    }
    const file = path.join(dir, 'GUARDS.md');
    if (!fs.lstatSync(file, { throwIfNoEntry: false })) continue;
    try {
      const text = policyTextAt(fs, file);
      eff = i ? mergeGuardsPolicies(eff, text, segments.slice(0, i).join('/')) : parseGuardsFile(text);
    } catch (err) {
      console.error(`GUARDS.md pre-commit: cannot use ${file} (${err.message})`);
      process.exit(2);
    }
  }
  return { ...eff, customDetectors: ownDetectorsOrExit(repoRoot) };
}

// The team's own patterns count wherever a text is looked through.
function ownDetectorsOrExit(dir) {
  const own = loadRepoCustomDetectorsResult(dir);
  if (own.ok) return own.detectors;
  console.error(`${own.error} (failing closed)`);
  process.exit(2);
}

function readEffectiveRootPolicyOrExit(dir, { creating = false } = {}) {
  const guardsPath = path.join(dir, 'GUARDS.md');
  let text = '';
  try {
    const present = fs.lstatSync(guardsPath, { throwIfNoEntry: false });
    if (!present && !creating) console.error('There is no GUARDS.md at the top. Using the defaults.');
    if (present) text = policyTextAt(fs, guardsPath);
    const policy = present ? parseGuardsFile(text) : createDefaultGuardsPolicy();
    return { ...policy, customDetectors: ownDetectorsOrExit(dir) };
  } catch (err) {
    console.error(`Malformed GUARDS.md at ${guardsPath} (failing closed): ${whyNoPolicy(err, text)}`);
    process.exit(2);
  }
}

function readEffectiveRootDenyPaths(dir) {
  return readEffectiveRootPolicyOrExit(dir).piiRedaction.denyPaths;
}

// ---------------------------------------------------------------------------
// Universal Fail-Closed 12-Agent Hook Runtime Generator
// ---------------------------------------------------------------------------

// Where git keeps what belongs to a project: `top`, the top of its repository, `own`, the part of its working tree, and `common`, what all working
// trees share. A working tree made by git worktree add has a file .git that names its part, and a file commondir there. Null without a repository.
function gitFolders(fsx, pathx, root) {
  const read = (file) => fsx.readFileSync(file, 'utf8').trim();
  try {
    let top = root;
    while (!fsx.existsSync(pathx.join(top, '.git'))) {
      if (pathx.dirname(top) === top) return null;
      top = pathx.dirname(top);
    }
    let own = pathx.join(top, '.git');
    if (fsx.statSync(own).isFile()) own = pathx.resolve(top, read(own).replace(/^gitdir:\s*/, ''));
    const shared = pathx.join(own, 'commondir');
    return { top, own, common: fsx.existsSync(shared) ? pathx.resolve(own, read(shared)) : own };
  } catch {
    return null;
  }
}

// Git Bash, Cygwin, file URLs and Win32 can all name the same drive. For C:name the
// drive's private working folder is unknown, so judge name in the command's folder.
function windowsPath(raw, glob = false) {
  // In a shell glob the separators are already slashes. A remaining backslash quotes a wildcard.
  const file = (glob ? raw : raw.replace(/\\/g, '/')).replace(/^\/\/\?\/(?=[a-z]:\/)|^\/(?=[a-z]:\/)/i, '')
    .replace(/^\/(?:cygdrive\/)?([a-z])(?:\/|$)/i, '$1:/').replace(/^[a-z]:(?!\/)/i, '');
  // An alternate data stream belongs to the file before the colon. Keep . and ..
  // until path.resolve has followed them.
  const drive = /^[a-z]:\//i.test(file) ? file.slice(0, 2) : '';
  return drive + file.slice(drive.length).replace(/([^/]):[^/]*$/, '$1').split('/').map((part) => {
    if (!/[. ]$/.test(part)) return part;
    const name = part.replace(/ +$/, '');
    return name === '.' || name === '..' ? name : part.replace(/[. ]+$/, '');
  }).join('/');
}

function windowsDevice(name) {
  return /^(?:nul|con(?:in\$|out\$)?|prn|aux|(?:com|lpt)[1-9¹²³]) *(?:\.|$)/i.test(name);
}

function runHookRuntime(deps) {
  const {
    path,
    fileURLToPath: hFileUrlToPath,
    runInNewContext: hRunInNewContext,
    StringDecoder: HStringDecoder,
    importMetaUrl,
  } = deps;
  const windows = process.platform === 'win32';
  const hPath = windows ? {
    ...path,
    resolve: (...parts) => path.resolve(...parts.map((word) => windowsPath(word))),
    isAbsolute: (name) => path.isAbsolute(windowsPath(name)),
  } : path;
  const pathKey = (file) => windows ? file.replace(/\\/g, '/').toLowerCase() : file;
  const samePath = (a, b) => pathKey(a) === pathKey(b);
  const withinRoot = (rel) => windows ? !/^\.\.(?:[\\/]|$)/.test(rel) && !path.isAbsolute(rel) : !rel.startsWith('..');
  const under = (root, file) => withinRoot(hPath.relative(root, file));
  const startsAt = (file, prefix) => pathKey(file).startsWith(pathKey(prefix));
  const device = (file) => windows && windowsDevice(path.basename(windowsPath(file)));
  // A named pipe or a device can keep its reader waiting for ever, and no limit of time ends that.
  const hFs = Object.create(deps.fs, {
    readFileSync: {
      value: (file, ...rest) => {
        if (typeof file === 'string' && !deps.fs.statSync(file).isFile()) throw Object.assign(new Error(`${file} is not a file`), { code: 'EISDIR' });
        return deps.fs.readFileSync(file, ...rest);
      },
    },
  });
  // A program that is asked ends with the time there is for the call. JavaScript waits for it, whatever the limit says.
  let callUntil = Infinity;
  const hExecFileSync = (program, args, options) => {
    const left = Math.max(1, callUntil - Date.now());
    return deps.execFileSync(program, args, left === Infinity ? options : { ...options, timeout: Math.min(options.timeout || left, left), killSignal: 'SIGKILL' });
  };

  const HOOK_DIR = hPath.dirname(hFileUrlToPath(importMetaUrl));
  // A branch that is older than the check has no check in its files. The line that starts the hook then takes the copy in the git folder, and that
  // one holds the policies as they were last read.
  const IS_COPY = hPath.basename(HOOK_DIR) === 'guards' && hFs.existsSync(hPath.join(HOOK_DIR, '..', 'HEAD'));
  const INSTALLED_REPO_ROOT = IS_COPY ? process.cwd() : hPath.resolve(HOOK_DIR, '..');

  const FILE_TOOL_RE = /^(Read|read_files|editor|Edit|MultiEdit|Write|NotebookEdit|read|edit|write|read_file|write_file|edit_file|apply_patch|view_file|write_to_file|replace_in_file|apply_diff|insert_content|replace|replace_file_content|multi_replace_file_content|view|create|str_replace_editor)$/;
  const WRITE_TOOL_RE = /^(editor|Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|insert_content|replace|replace_file_content|multi_replace_file_content|create|str_replace_editor)$/;
  const SHELL_TOOL_RE = /^(Bash|Shell|bash|sh|zsh|PowerShell|powershell|pwsh|shell|exec_command|run_shell_command|execute_command|run_terminal_cmd|terminal|run_command|run_commands|run_in_terminal|local_shell|Monitor|exec)$/;
  const PATH_ARG_KEYS = new Set([
    'file_path', 'filePath', 'path', 'target_file', 'targetFile', 'notebook_path', 'notebookPath', 'cwd',
  ]);

  let agent = 'claude';
  let event = 'pre';
  const extraFiles = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--agent' && argv[i + 1]) {
      agent = argv[i + 1].toLowerCase();
      i += 1;
    } else if (argv[i] === '--event' && argv[i + 1]) {
      event = argv[i + 1].toLowerCase();
      i += 1;
    } else if (!argv[i].startsWith('-')) {
      extraFiles.push(argv[i]);
    }
  }

  function recordHookReceipt(repoRoot, boundary, decision, reasonCode, categories) {
    if (IS_COPY) return; // a folder .guards on this branch would stand in git's way back
    try {
      const gDir = hPath.join(repoRoot, '.guards');
      hFs.mkdirSync(gDir, { recursive: true });
      const gi = hPath.join(gDir, '.gitignore');
      if (!hFs.existsSync(gi)) hFs.writeFileSync(gi, 'receipts.jsonl\n', 'utf8');
      const line = JSON.stringify({
        timestamp: new Date().toISOString(),
        boundary,
        agent,
        decision,
        reasonCode,
        categories,
        ruleCount: Array.isArray(categories) ? categories.length : 1,
      });
      hFs.appendFileSync(hPath.join(gDir, 'receipts.jsonl'), `${line}\n`, 'utf8');
    } catch {
      // ignore receipt write failures on read-only fs
    }
  }

  function emitProtocolAllow() {
    if (agent === 'cursor') {
      process.stdout.write(`${JSON.stringify({ permission: 'allow' })}\n`);
    } else if (agent === 'cline') {
      process.stdout.write(`${JSON.stringify({ cancel: false })}\n`);
    } else if (agent === 'gemini') {
      process.stdout.write(`${JSON.stringify({ decision: 'allow' })}\n`);
    } else if (agent === 'copilot') {
      process.stdout.write(`${JSON.stringify({ permissionDecision: 'allow' })}\n`);
    } else if (agent === 'antigravity') {
      hFs.writeSync(1, '{}\n');
    }
    process.exit(0);
  }

  function emitProtocolDeny(msg, hardExit = false) {
    if (agent === 'antigravity') { // after any other exit code it lets the call through
      hFs.writeSync(1, `${JSON.stringify({ decision: 'deny', reason: msg })}\n`);
      process.exit(0);
    }
    if (agent === 'cursor') {
      process.stdout.write(`${JSON.stringify({ permission: 'deny', user_message: msg, agent_message: msg })}\n`);
      process.stderr.write(`${msg}\n`);
      process.exit(2);
    }
    if (agent === 'cline') {
      process.stdout.write(`${JSON.stringify({ cancel: true, errorMessage: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    if (agent === 'gemini') {
      process.stdout.write(`${JSON.stringify({ decision: 'deny', reason: msg, systemMessage: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    if (agent === 'copilot') {
      process.stdout.write(`${JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: msg })}\n`);
      process.exit(hardExit ? 2 : 0);
    }
    if (agent === 'claude') {
      try { // GitHub Copilot runs these hooks too and shows the reason that stands here. Claude Code reads stderr after exit code 2.
        hFs.writeSync(1, `${JSON.stringify({ permissionDecision: 'deny', permissionDecisionReason: msg })}\n`);
      } catch {
        // nobody listens
      }
    }
    process.stderr.write(`${msg}\n`);
    process.exit(2);
  }

  // Nothing changes on disk while one call is judged, and a loop over fifty files asks for the same paths thousands of times: each is
  // looked up once.
  const lookedUp = { real: new Map(), folder: new Map(), there: new Map() };
  const once = (kind, abs, look) => {
    if (!lookedUp[kind].has(abs)) lookedUp[kind].set(abs, look());
    return lookedUp[kind].get(abs);
  };
  // The name as the disk has it. A Mac opens server.key for a name with the Kelvin sign in it, and .guards for one with a long s, and only
  // the system's own call says so. On Windows the JS version can leave an 8.3 name in place.
  const realPath = windows || process.platform === 'darwin' ? hFs.realpathSync.native || hFs.realpathSync : hFs.realpathSync;
  function resolveRealPathBestEffort(absPath, depth = 0) {
    return depth === 0 ? once('real', absPath, () => followPath(absPath, 0)) : followPath(absPath, depth);
  }
  function followPath(absPath, depth) {
    if (depth > 16) {
      emitProtocolDeny('GUARDS.md hook: symlink resolution exceeded 16 hops (failing closed)', true);
    }
    try {
      return realPath(absPath);
    } catch {
      const parts = [];
      let cur = absPath;
      while (true) {
        let stat = null;
        try {
          stat = hFs.lstatSync(cur);
        } catch {
          stat = null;
        }
        if (stat && stat.isSymbolicLink()) {
          let rawLink;
          try {
            rawLink = hFs.readlinkSync(cur);
          } catch {
            emitProtocolDeny('GUARDS.md hook: unreadable symlink target (failing closed)', true);
          }
          let parentDir = hPath.dirname(cur);
          try {
            parentDir = realPath(parentDir);
          } catch {
            // retain lexical parentDir
          }
          const nextTarget = hPath.resolve(parentDir, rawLink);
          const combined = parts.length > 0 ? hPath.join(nextTarget, ...parts) : nextTarget;
          return resolveRealPathBestEffort(combined, depth + 1);
        }
        const parent = hPath.dirname(cur);
        parts.unshift(hPath.basename(cur));
        if (parent === cur) return absPath;
        cur = parent;
        try {
          return hPath.join(realPath(cur), ...parts);
        } catch {
          // continue upward
        }
      }
    }
  }

  const parsedPolicies = new Map();

  const isFile = (file) => {
    try {
      return Boolean(hFs.statSync(file, { throwIfNoEntry: false })?.isFile()); // most folders have no policy, and an error costs more than the look
    } catch {
      return false;
    }
  };
  const withoutPolicy = new Set(); // folders that were listed and hold no GUARDS.md
  // For a branch without the check it keeps a copy of itself in the git folder, guards/deny-paths-hook.mjs, which all working trees share, and for
  // each working tree the policies as it last read them, guards/policies.json: { "GUARDS.md": "...", "api/GUARDS.md": "..." }. Where the git folder
  // cannot be written there is no copy, and such a branch has no check.
  const gitPlaces = new Map();
  const gitOf = (root) => {
    if (!gitPlaces.has(root)) gitPlaces.set(root, gitFolders(hFs, hPath, root));
    return gitPlaces.get(root);
  };
  const isKept = event === 'pre' && !IS_COPY && !/^(?:git-|aider)/.test(agent);
  const placeInGit = (top, file) => hPath.relative(top, file).replace(/\\/g, '/');
  function writeInGit(file, text) {
    try {
      hFs.mkdirSync(hPath.dirname(file), { recursive: true });
      hFs.writeFileSync(`${file}.${process.pid}`, text, 'utf8');
      hFs.renameSync(`${file}.${process.pid}`, file); // another call may be reading it
    } catch {
      // not writable
    }
  }
  function policiesKept(folder) {
    try {
      const kept = JSON.parse(hFs.readFileSync(hPath.join(folder, 'guards', 'policies.json'), 'utf8'));
      return kept && typeof kept === 'object' && !Array.isArray(kept) ? kept : null;
    } catch {
      return null;
    }
  }
  let kept = null;
  // What the copy knows of a policy file. A working tree in which no check ever ran goes by the first one's.
  function keptText(root, file) {
    const git = IS_COPY && gitOf(root);
    if (!git) return null;
    kept ??= policiesKept(git.own) || policiesKept(git.common) || {};
    const name = placeInGit(git.top, file);
    const key = windows && !(name in kept) ? Object.keys(kept).find((one) => samePath(one, name)) : name;
    const text = key && kept[key];
    return typeof text === 'string' ? text : null;
  }
  function keepText(root, file, text) {
    const git = isKept && gitOf(root);
    if (!git) return;
    kept ??= policiesKept(git.own) || {};
    const gone = Object.keys(kept).filter((one) => !isFile(hPath.join(git.top, one)));
    if (kept[placeInGit(git.top, file)] === text && gone.length === 0) return;
    for (const one of gone) delete kept[one];
    kept[placeInGit(git.top, file)] = text;
    writeInGit(hPath.join(git.own, 'guards', 'policies.json'), JSON.stringify(kept, null, 1));
  }
  // The check itself. Size and time tell whether it changed, and an older version never takes the place of a newer one.
  function keepCheck(root) {
    const git = isKept && gitOf(root);
    if (!git) return;
    const copy = hPath.join(git.common, 'guards', 'deny-paths-hook.mjs');
    const version = (text) => (/ generated by guards-md (\d+)\.(\d+)\.(\d+)/.exec(text.slice(0, 600)) || [0, 0, 0, 0]).slice(1).reduce((sum, part) => sum * 1000 + Number(part), 0);
    try {
      const mine = hFileUrlToPath(importMetaUrl);
      const [here, there] = [mine, copy].map((file) => hFs.statSync(file, { throwIfNoEntry: false }));
      if (!here || (there && there.mtimeMs >= here.mtimeMs)) return;
      const [text, other] = [hFs.readFileSync(mine, 'utf8'), there ? hFs.readFileSync(copy, 'utf8') : ''];
      if (text !== other && version(other) <= version(text)) writeInGit(copy, text);
      else hFs.utimesSync(copy, here.mtime, here.mtime); // the same, or a newer one: the next call need not read them
    } catch {
      // not readable
    }
  }
  // Folders may have a policy of their own that no call has asked for yet. All are read, and so kept, before a command that may leave this branch.
  function keepAllPolicies(root) {
    const git = isKept && gitOf(root);
    if (!git) return;
    for (const file of askGit(git.top, ['ls-files', '--cached', '-z', '--', ':(glob)**/GUARDS.md'], true) || []) {
      const near = hPath.relative(root, hPath.join(git.top, file));
      if (withinRoot(near)) collectPolicyForTarget(root, near);
    }
  }
  // Whether the check goes on when the files of a branch hold none: the line that started it knows the copy, and the copy is there.
  const goesOnFromGit = (root) => {
    const git = globalThis.guardsCopy === 1 && gitOf(root);
    return Boolean(git) && isFile(hPath.join(git.common, 'guards', 'deny-paths-hook.mjs'));
  };
  function entryAt(file) {
    try {
      return hFs.lstatSync(file, { throwIfNoEntry: false }); // asked of every folder of a search: an error for each that holds none takes time
    } catch (err) {
      // No such name can be there, or nobody may look: then no file of that folder can be opened either.
      if (/^(?:ENOENT|ENOTDIR|ENAMETOOLONG|ELOOP|EINVAL|EACCES|EPERM|ERR_INVALID_ARG_VALUE)$/.test(err.code)) return undefined;
      throw err;
    }
  }

  // The policies of a folder: its GUARDS.md, and for the copy also the one that stood there when it was last read. Both hold. On a Mac a folder
  // guards.md answers to the same name.
  function policiesIn(root, dir) {
    const file = hPath.join(dir, 'GUARDS.md');
    const before = keptText(root, file);
    const found = [];
    if (before !== null) found.push({ name: `${file} as it was last read`, text: () => before });
    const entry = withoutPolicy.has(dir) ? undefined : entryAt(file);
    if (entry && !entry.isDirectory()) found.push({ name: file, text: () => policyTextAt(hFs, file) });
    return found;
  }

  // The team's own patterns, .guards/custom-detectors.json. One with a mistake in it stops every call, as a GUARDS.md with one does.
  const ownDetectors = new Map();
  function ownDetectorsOf(repoRoot) {
    if (ownDetectors.has(repoRoot)) return ownDetectors.get(repoRoot);
    const own = hPath.join(repoRoot, '.guards', 'custom-detectors.json');
    const text = hFs.existsSync(own) ? hFs.readFileSync(own, 'utf8') : keptText(repoRoot, own);
    const read = text === null ? { ok: true, detectors: [] } : validateCustomDetectorsConfig(text);
    if (!read.ok) emitProtocolDeny(`GUARDS.md hook: ${own}: ${read.error} (failing closed)`, true);
    if (text !== null) keepText(repoRoot, own, text);
    ownDetectors.set(repoRoot, read.detectors);
    return read.detectors;
  }

  function collectPolicyForTarget(repoRoot, targetRel) {
    const rel = hPath.relative(repoRoot, hPath.resolve(repoRoot, targetRel || '')).split(hPath.sep).join('/');
    const parts = rel.split('/').slice(0, -1);
    let eff = null;
    let dir = repoRoot;
    for (let i = 0; i <= parts.length; i++) {
      if (i) {
        const name = parts[i - 1];
        // The git folder holds the check and its records, never a child policy.
        if (name === '..' || pathKey(name) === '.git' || hPath.isAbsolute(name)) break;
        dir = hPath.join(dir, name);
        if (entryAt(dir)?.isSymbolicLink()) break;
      }
      for (const { name: candidate, text } of policiesIn(repoRoot, dir)) {
        try {
          let parsed = parsedPolicies.get(candidate);
          const source = parsed ? null : text();
          if (!parsed) parsed = i ? parseSubfolderPolicy(source) : parseGuardsFile(source);
          // A saved root and a live root are both at depth zero.
          if (i) eff = mergeGuardsPolicies(eff || createDefaultGuardsPolicy(), parsed, parts.slice(0, i).join('/'));
          else eff = eff ? combineRootPolicies(eff, parsed) : parsed;
          if (source !== null) {
            parsedPolicies.set(candidate, parsed);
            keepText(repoRoot, hPath.join(dir, 'GUARDS.md'), source);
          }
        } catch (err) {
          emitProtocolDeny(`GUARDS.md hook: cannot use ${candidate} (${err.message}). Correct the file first`, true);
        }
      }
    }
    if (!eff && !targetRel) process.stderr.write('There is no GUARDS.md at the top. Using the defaults.\n');
    return { ...(eff || createDefaultGuardsPolicy()), customDetectors: ownDetectorsOf(repoRoot) };
  }

  function toCheckablePath(repoRoot, absPath) {
    const rel = hPath.relative(repoRoot, absPath).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const outside = rel === '..' || rel.startsWith('../') || hPath.isAbsolute(rel);
    return outside ? absPath.replace(/\\/g, '/').replace(/^\/+/, '') : rel;
  }

  function extractPatchTargets(rawPatch) {
    if (typeof rawPatch !== 'string' || !rawPatch) return [];
    const targets = [];
    let inside = false; // in the lines of a file, where a line that starts with a blank is one of them
    for (const line of rawPatch.split(/\r?\n/)) {
      const own = /^([ \t]*)\*\*\* (Update File|Add File|Delete File|Move to):\s*(.+)$/.exec(line);
      const diff = /^(?:--- a\/|\+\+\+ b\/)(.+)$/.exec(line);
      if (own && (!own[1] || !inside)) {
        targets.push(own[3].trim());
        inside = own[2] !== 'Delete File';
      } else if (diff && diff[1].trim() !== '/dev/null') {
        targets.push(diff[1].trim());
      } else if (/^\*\*\* /.test(line)) {
        inside = false;
      }
    }
    return Array.from(new Set(targets.filter(Boolean)));
  }

  // The names under which tools take a file, and for a move or a copy where it comes from and goes to.
  const PATH_KEYS = ['file_path', 'filePath', 'path', 'target_file', 'targetFile', 'notebook_path', 'notebookPath', 'absolutePath', 'absolute_path', 'relative_path', 'relativePath', 'pathInProject', 'filename', 'fileName', 'file_name', 'file'];
  const FROM_KEYS = ['source', 'src', 'from', 'source_path', 'sourcePath', 'old_path', 'oldPath'];
  const TO_KEYS = ['destination', 'dest', 'dst', 'to', 'destination_path', 'destinationPath', 'target_path', 'targetPath', 'new_path', 'newPath', 'target'];
  const LIST_KEYS = ['files', 'replacements', 'edits', 'changes', 'operations'];
  const PATCH_KEYS = ['patch', 'patchText', 'diff', 'input', 'command', 'content'];
  const PATCH_RE = /^\s*\*\*\* (?:Update|Add|Delete) File:|^(?:--- |\+\+\+ |diff --git |rename from )/m;
  const firstText = (from, keys) => keys.map((key) => from[key]).find((value) => typeof value === 'string' && value.length > 0);
  const plainTool = (toolName) => toolName.replace(/([a-z])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase();
  // A tool nobody here knows only looks at a file when its name says so and says nothing else.
  const onlyLooks = (toolName) => /(?:^|_)(?:read|get|view|list|ls|glob|tree|search|stat|head|tail|find|grep|show|info|fetch|describe|open|count|lookup)(?:_|$)/.test(plainTool(toolName))
    && !/(?:^|_)(?:write|edit|create|update|replace|insert|append|delete|remove|move|rename|copy|patch|apply|put|save|push|upload|truncate|clear|empty|erase|trash|rm|unlink|modify)(?:_|$)/.test(plainTool(toolName));
  const isTransfer = (toolName) => /(?:^|_)(?:move|mv|rename|copy|cp)(?:_|$)/.test(plainTool(toolName));

  function extractCandidatePaths(toolName, input) {
    if (typeof input === 'string') return PATCH_RE.test(input) || toolName === 'apply_patch' ? patchedFiles(input) : [input];
    if (!input || typeof input !== 'object') return [];
    const found = PATH_KEYS.map((key) => input[key]);
    if (isTransfer(toolName)) found.push(...FROM_KEYS.map((key) => input[key]), ...TO_KEYS.map((key) => input[key]));
    if (typeof input.uri === 'string' && input.uri.startsWith('file://')) {
      try {
        found.push(decodeURIComponent(input.uri.slice('file://'.length)));
      } catch {
        found.push(input.uri.slice('file://'.length));
      }
    }
    if (Array.isArray(input.paths)) found.push(...input.paths);
    for (const key of LIST_KEYS) {
      for (const one of Array.isArray(input[key]) ? input[key] : []) found.push(...(typeof one === 'string' && key === 'files' ? [one] : one && typeof one === 'object' ? PATH_KEYS.map((name) => one[name]) : []));
    }
    for (const key of PATCH_KEYS) if (typeof input[key] === 'string' && (toolName === 'apply_patch' || key !== 'content') && PATCH_RE.test(input[key])) found.push(...patchedFiles(input[key]));
    return Array.from(new Set(found.filter((value) => typeof value === 'string' && value.length > 0 && value.length <= 4096 && !value.includes('\0'))));
  }

  // A text with one part of it put in place of another, as an edit tool does it. null when that part does not stand there letter
  // by letter: some tools then look for it loosely.
  function swapText(text, old, made, all) {
    if (old === '') return made; // the whole file
    if (!text.includes(old) || (!all && text.split(old).length > 2)) return null; // it stands there more than once: which one?
    return all ? text.split(old).join(made) : text.replace(old, () => made);
  }

  // What a tool's call leaves in the ignore file it names `file`, which holds `text`: a text, GONE, null when the call does
  // not show it, or undefined when it stays as it is. `read` gives the text of another file.
  function leftByTool(toolName, input, file, text, read) {
    const held = text === GONE ? '' : text;
    if (typeof input === 'string') return leftByPatch(input, file, held);
    const name = plainTool(toolName);
    const lined = (value) => (Array.isArray(value) && value.every((line) => typeof line === 'string') ? value.join('\n') : typeof value === 'string' ? value.replace(/\r\n/g, '\n') : undefined);
    const given = (from, ...keys) => keys.map((key) => lined(from[key])).find((value) => value !== undefined);
    const isRegex = (from) => Boolean(from.regex || from.use_regex || from.useRegex || from.is_regex || from.isRegex || from.mode === 'regex');
    const swap = (now, from) => {
      if (now === null || !from || typeof from !== 'object') return null;
      const old = given(from, 'old_string', 'oldString', 'old_str', 'oldStr', 'old_text', 'oldText', 'search', 'find', 'needle', 'old');
      const made = given(from, 'new_string', 'newString', 'new_str', 'newStr', 'new_text', 'newText', 'replace', 'replacement', 'repl', 'new');
      if (old === undefined || isRegex(from)) return null;
      return swapText(now, old, made || '', Boolean(from.replace_all || from.replaceAll || from.allow_multiple || from.expected_replacements > 1));
    };
    // Lists of files or edits: those that name this file, or the ones that name none.
    const lists = LIST_KEYS.map((key) => input[key]).filter((list) => Array.isArray(list) && list.length > 0);
    for (const list of lists) {
      const named = list.filter((one) => one && typeof one === 'object' && firstText(one, PATH_KEYS) !== undefined);
      if (named.length > 0) {
        const mine = named.filter((one) => firstText(one, PATH_KEYS) === file);
        if (mine.length > 0) return mine.reduce((now, one) => (now === null ? null : leftByTool(toolName, one, file, now, read)), text);
      } else if (list.every((one) => one && typeof one === 'object')) {
        return list.reduce(swap, held);
      }
    }
    const [from, to] = [firstText(input, FROM_KEYS), firstText(input, TO_KEYS)];
    if (isTransfer(toolName) && (from === file || to === file)) return to === file ? read(from) : /(?:^|_)(?:copy|cp)(?:_|$)/.test(name) ? undefined : GONE;
    const whole = given(input, 'content', 'contents', 'file_text', 'fileText', 'text', 'lines', 'insert_text', 'insertText', 'new_str', 'newText');
    const [first, last] = [input.start_line ?? input.startLine ?? input.line_start ?? input.line ?? input.line_number ?? input.lineNumber, input.end_line ?? input.endLine ?? input.line_end].map((n) => (n === undefined || n === null || n === '' ? undefined : Number(n)));
    const rows = () => (held.endsWith('\n') ? held.slice(0, -1) : held).split('\n');
    const joined = (list) => (list.length > 0 ? `${list.join('\n')}\n` : '');
    const adds = input.command === 'insert' || input.insert_line !== undefined || /(?:^|_)insert(?:_|$)/.test(name);
    if (adds && whole !== undefined) {
      if (/^\s*!/m.test(whole) && !/^(?:insert_content|str_replace_editor|str_replace_based_edit_tool|editor)$/.test(toolName)) return null; // above or below the line it takes back?
      const list = rows();
      const at = input.insert_line !== undefined ? Number(input.insert_line) : first ? first - 1 : list.length;
      list.splice(Number.isNaN(at) ? list.length : at, 0, whole.replace(/\n$/, ''));
      return joined(list);
    }
    if (input.append === true || /^append$/i.test(input.mode || '') || /(?:^|_)append(?:_|$)/.test(name)) return whole === undefined ? null : `${held}${whole}`;
    if (first !== undefined && !Number.isNaN(first) && /(?:^|_)(?:replace|delete|remove|edit|update)(?:_|$)/.test(name)) {
      const list = rows();
      // Lines counted from 1, or from 0: both are judged.
      return [1, 0].map((base) => {
        const made = list.slice();
        made.splice(first - base, (last === undefined || Number.isNaN(last) ? first : last) - first + 1, ...(whole === undefined ? [] : [whole.replace(/\n$/, '')]));
        return joined(made);
      });
    }
    if (/(?:^|_)(?:delete|remove|trash|unlink|erase|rm|truncate|clear|empty)(?:_|$)/.test(name) && whole === undefined) return GONE;
    const once = given(input, 'old_string', 'oldString', 'old_str', 'oldStr', 'old_text', 'oldText', 'search', 'find', 'needle', 'old');
    if (once !== undefined) return swap(held, input);
    // An edit in outline: what stands for the rest of the file says so.
    const outline = given(input, 'code_edit', 'codeEdit', 'code');
    if (outline !== undefined) return /^\W*\.\.\.\W*(?:existing|rest|keep|other|remaining|unchanged)\b/im.test(outline) ? null : outline; // what it leaves out is not shown
    const patch = PATCH_KEYS.map((key) => (key === 'content' ? undefined : lined(input[key]))).find((value) => value !== undefined && (PATCH_RE.test(value) || /^@@|SEARCH/m.test(value)));
    if (patch !== undefined) {
      if (!/^(?:-{3,}|<{3,}) ?SEARCH/m.test(patch)) return leftByPatch(patch, file, held, firstText(input, PATH_KEYS) === file);
      const parts = Array.from(patch.matchAll(/^(?:-{3,}|<{3,}) ?SEARCH>?[^\n]*\n([\s\S]*?)^={3,}[^\n]*\n([\s\S]*?)^(?:\+{3,}|>{3,}) ?REPLACE/gm));
      if (parts.length !== (patch.match(/^(?:-{3,}|<{3,}) ?SEARCH/gm) || []).length) return null; // one of them has no end
      return parts.reduce((now, [, old, made]) => (now === null ? null : swapText(now, old.replace(/^:(?:start|end)_line:.*\n/gm, '').replace(/^-{3,}\n/, ''), made, false)), held);
    }
    return whole === undefined ? null : whole;
  }

  // The ignore files a tool's call changes, each with what it is left with.
  function checkToolCall(repoRootReal, baseCwd, toolName, input, candidates) {
    const plain = plainTool(toolName);
    if (input && typeof input === 'object' && ((typeof input.owner === 'string' && typeof input.repo === 'string' && /github|gitlab|bitbucket|gitea/.test(plain)) || ((input.dryRun === true || input.dry_run === true) && /edit_file$/.test(plain)))) return; // a file of a project elsewhere, or nothing is written
    const absOf = (raw) => hPath.resolve(baseCwd, raw);
    const read = (raw) => {
      const text = raw === undefined ? null : ignoreText(absOf(raw));
      return text === GONE ? null : text;
    };
    const changed = new Map();
    const either = [];
    for (const raw of candidates) {
      if (device(raw)) continue;
      if (/(?:^|_)(?:delete|remove|move|mv|rename|trash|unlink|erase|rm|rmdir)(?:_|$)/.test(plain) && isFolder(absOf(raw))) {
        const held = heldInFolder(repoRootReal, absOf(raw));
        if (held && policyInFolder(repoRootReal, '').eff.mode !== 'dry-run') emitProtocolDeny(`GUARDS.md self-protection blocked ${toolName} on "${raw}": it holds "${held}" ${HUMAN}`);
      }
      if (/(?:^|_)(?:delete|remove|move|mv|rename|copy|cp|trash|unlink|erase|rm|rmdir)(?:_|$)/.test(plain)) {
        const pat = closesFolder(repoRootReal, repoRootReal, absOf(raw));
        if (pat && policyInFolder(repoRootReal, '').eff.mode !== 'dry-run') emitProtocolDeny(`GUARDS.md deny_paths blocked ${toolName} on "${raw}": the folder is closed with all that is in it (matched "${pat}")`);
      }
      const flow = workflowAt(repoRootReal, absOf(raw));
      const leaves = flow ? leftByTool(toolName, input, raw, flow.text, read) : undefined;
      if (leaves !== undefined) checkWorkflow(repoRootReal, toolName, flow, [].concat(leaves).slice(0, 1)); // lines are counted from 1
      const place = ignorePlace(absOf(raw));
      if (!place) continue;
      const text = ignoreText(place);
      const left = text === null ? null : leftByTool(toolName, input, raw, text, read);
      if (Array.isArray(left)) either.push([place, left]);
      if (left !== undefined) changed.set(place, Array.isArray(left) ? left[0] : left);
    }
    checkIgnoreFiles(repoRootReal, toolName, changed);
    for (const [place, texts] of either) for (const text of texts.slice(1)) checkIgnoreFiles(repoRootReal, toolName, new Map([...changed, [place, text]]));
  }

  // What the check keeps for older branches: .git/guards, .git/worktrees/two/guards, .git/modules/shop/guards for a submodule, shop.git/guards for a
  // repository without files of its own, and the same in a git folder of any other name.
  const GIT_COPY_RE = /(?:^|\/)[^/]*\.git\/(?:(?:modules|worktrees)\/(?:[^/]+\/)+)?guards(?:\/|$)/i;
  const isInCopy = (root, real) => {
    const git = gitOf(root);
    return Boolean(git) && [git.own, git.common].some((folder) => {
      const rel = hPath.relative(resolveRealPathBestEffort(hPath.join(folder, 'guards')), real);
      return !/^\.\.(?:[\\/]|$)/.test(rel) && !path.isAbsolute(rel);
    });
  };
  // git runs what stands in .git/hooks, and .git/config says where it looks for them.
  const isOwnPath = (given) => {
    const rel = given.replace(/^(?:[\s\S]*\/)?\.github\/workflows(?:\/|$)/i, ''); // a workflow file is judged by what it holds: checkWorkflow
    if (/^\.pre-commit-config\.ya?ml$/i.test(rel) && !/guards/i.test(ignoreText(hPath.join(repoRootReal, rel)) || 'guards')) return false; // no step of ours in it
    return rel !== '' && (isSelfProtectedPath(rel) || isSelfProtectedPath(`${rel}/x`) || /(?:^|\/)\.git\/(?:hooks(?:\/|$)|config$)/i.test(rel) || GIT_COPY_RE.test(rel));
  };
  // Claude Code gives a subagent a working copy of its own, .claude/worktrees/<name>: config/prod.yml is closed there too.
  const fits = (re, rel) => re.test(rel) || (pathKey(rel).includes('.claude/worktrees/') && re.test(pathKey(rel).replace(/^(?:[\s\S]*\/)?\.claude\/worktrees\/[^/]+\//, '')));
  // The policy of another working tree of this repository (git worktree add) is the same policy on another branch.
  const isSameRepository = (root, file) => {
    const [mine, its] = [root, hPath.dirname(file)].map((dir) => gitOf(resolveRealPathBestEffort(dir)));
    return Boolean(mine && its) && samePath(resolveRealPathBestEffort(mine.common), resolveRealPathBestEffort(its.common));
  };
  // Outside the project the system's own folders at the start say nothing of a file: /tmp/x is not in a tmp/ of this project, and on a
  // Mac /etc/hosts is in truth /private/etc/hosts.
  const SYSTEM_RE = /^(?:[A-Za-z]:\/)?(?:private\/)?(?:tmp|var|etc|usr|opt|home|Users|root|mnt|media|srv|dev|proc|sys|run|lib\d*|s?bin|Library|System|Applications|Volumes|private|Windows|Program Files[^/]*|ProgramData)\//i;
  const askedName = (root, file) => (under(root, file) ? toCheckablePath(root, file) : toCheckablePath(root, file).replace(SYSTEM_RE, ''));
  // secrets/ on the list closes what is in the folder, and its own name does not say so. Moved, copied, packed or removed, the folder
  // takes all of it along. Gives the pattern that closes it.
  function closesFolder(repoRootRaw, repoRootReal, abs, counts = () => true) {
    if (!isFolder(abs)) return null;
    for (const [root, file] of [[repoRootRaw, abs], [repoRootReal, resolveRealPathBestEffort(abs)]]) {
      const rel = askedName(root, file).replace(/\/+$/, '');
      if (rel === '') continue;
      const found = policyInFolder(repoRootReal, under(root, file) ? rel : '').tests.find(({ pat, re }) => counts(pat) && fits(re, `${rel}/-`));
      if (found) return found.pat;
    }
    return null;
  }
  // Check the name the tool asked for and the one it leads to.
  function checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating) {
    if (device(rawPath)) return;
    const abs = hPath.resolve(baseCwd, rawPath);
    const real = resolveRealPathBestEffort(abs);
    const home = process.env.HOME || process.env.USERPROFILE || '';
    for (const [root, file] of [[repoRootRaw, abs], [repoRootReal, real]]) {
      const rel = toCheckablePath(root, file);
      const inside = under(root, file);
      const { eff, tests } = policyInFolder(repoRootReal, inside && rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
      // Outside the project only the agents' own settings in the home folder are kept: another project's GUARDS.md is not this one's.
      const own = inside ? isOwnPath(rel) || isInCopy(repoRootReal, real) : GIT_COPY_RE.test(rel) || isInCopy(repoRootReal, real) || (CORE_OWN_RE.test(rel) && isSameRepository(root, file)) || (Boolean(home) && under(home, file) && CORE_OWN_RE.test(hPath.relative(home, file).replace(/\\/g, '/')));
      if (isMutating && own) {
        if (eff.mode !== 'dry-run') emitProtocolDeny(`GUARDS.md self-protection blocked ${toolName} on "${rel}" ${HUMAN}`);
        process.stderr.write(`[dry-run] GUARDS.md self-protection flagged ${toolName} on "${rel}"\n`);
      }
      const asked = askedName(root, file);
      for (const { pat, re } of tests) {
        if (!fits(re, asked)) continue;
        const soft = eff.mode === 'dry-run' ? 'dry-run' : '';
        // What an agent wants of an env file is mostly what its settings are called, and those it may have. Said only of a file that is
        // there: a name out of a git revision or an address is no folder to look in.
        const at = rel.slice(0, Math.max(0, rel.lastIndexOf('/')));
        const names = !isMutating && inside && /^\.env(?:\.[\w.-]+)?$/i.test(rel.slice(rel.lastIndexOf('/') + 1)) && isFile(file)
          ? `. The names of its settings, without the values: npx guards-md names${at ? ` ${/^[\w@%+=:,./-]+$/.test(at) ? at : JSON.stringify(at)} (from the top folder of the project)` : ''}`
          : '';
        if (!soft) emitProtocolDeny(`GUARDS.md deny_paths blocked ${toolName} on "${rel}" (matched "${pat}")${names}`);
        process.stderr.write(`[${soft}] GUARDS.md deny_paths flagged ${toolName} on "${rel}" (matched "${pat}")\n`);
      }
    }
  }

  // ---- Ignore files -------------------------------------------------------------------------------------------------
  // .gitignore keeps a denied file out of git, .dockerignore out of an image, .cursorignore away from another agent. An agent
  // may change such a file as long as every denied file it keeps out stays out. What a change leaves in it is worked out from
  // the call, for a shell line from all of its commands in their order, and read the way git reads it. A change that does not
  // show what it leaves is refused only while the file keeps a denied one out.
  const IGNORE_FILE_RE = /(?:^|[\\/])(?:[\w.-]*\.dockerignore|\.[\w.-]*ignore|\.aiexclude|\.git[\\/]info[\\/]exclude)$/i;
  const GITS_OWN_RE = /(?:^|[\\/])(?:\.gitignore|\.git[\\/]info[\\/]exclude)$/i;
  const IGNORE_FILE_MAX = 1024 * 1024;
  const GONE = '\0gone'; // the file itself is taken away

  // One pattern of an ignore file as a test of a path beside it, by the rules of gitignore(5).
  function ignoreTest(pattern) {
    const never = /(?!)/;
    if (pattern.length > 400 || pattern.split('/').some((part) => (part.match(/\*+/g) || []).length > 3)) return never; // it could take for ever
    let out = '';
    for (let i = 0; i < pattern.length; i += 1) {
      const ch = pattern[i];
      const stars = /^\*+/.exec(pattern.slice(i, i + 200));
      if (stars) {
        const end = i + stars[0].length;
        // ** takes a slash only where it is a whole part of the path: **/a, a/**/b and a/**
        const whole = stars[0].length > 1 && (i === 0 || pattern[i - 1] === '/') && (end === pattern.length || pattern[end] === '/');
        out += !whole ? '[^/]*' : end === pattern.length ? '[\\s\\S]+' : '(?:[\\s\\S]*\\/)?';
        i = whole && end < pattern.length ? end : end - 1;
      } else if (ch === '?') {
        out += '[^/]';
      } else if (ch === '[') {
        const set = /^\[([!^]?)(\]?(?:\\[\s\S]|\[:\w+:\]|[^\]\\])*)\]/.exec(pattern.slice(i, i + 500));
        if (!set) return never; // git takes a [ that is not closed for no pattern at all
        const inner = set[2].replace(/\[:(\w+):\]|\\([\s\S])|([\\\]^[])/g, (_m, kind, escaped, plain) => {
          if (kind) return { digit: '0-9', space: '\\s', upper: 'A-Z', lower: 'a-z', alpha: 'a-zA-Z', alnum: 'a-zA-Z0-9', xdigit: '0-9a-fA-F', punct: '!-/:-@\\[-`{-~', blank: ' \\t' }[kind] || '';
          return `\\${escaped || plain}`;
        });
        out += `(?!\\/)[${set[1] ? '^' : ''}${inner}]`;
        i += set[0].length - 1;
      } else {
        if (ch === '\\') i += 1;
        if (i === pattern.length) return never;
        out += pattern[i].replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
      }
    }
    try {
      return new RegExp(`^${out}$`);
    } catch {
      return never;
    }
  }

  // The lines of an ignore file, read the way git reads them.
  function readIgnore(text, docker = false) {
    return text.replace(/^\uFEFF/, '').split(/\r?\n/).flatMap((line) => {
      if (line.startsWith('#')) return [];
      const not = line.startsWith('!');
      let end = line.length;
      while (line[end - 1] === ' ') {
        let slashes = 0;
        while (line[end - 2 - slashes] === '\\') slashes += 1;
        if (slashes % 2) break; // "a\ " ends in a space that counts
        end -= 1;
      }
      const pattern = line.slice(not ? 1 : 0, end);
      const folder = pattern.endsWith('/');
      const bare = folder ? pattern.slice(0, -1) : pattern;
      const name = bare.replace(docker ? /^(?:\.?\/)+/ : /^\//, '');
      return name ? [{ not, folder, name, re: ignoreTest(bare.includes('/') || docker ? name : `**/${name}`) }] : []; // docker reads every line from the top
    });
  }

  // What the lines of one ignore file say of a path beside it: 'out', 'in' when a ! line takes it back, or nothing.
  function saidOf(rules, rel, docker = false) {
    const parts = rel.split('/');
    if (docker) {
      // docker takes the last line that fits the path or a folder above it, and a ! line takes a file back out of such a folder.
      const above = parts.map((_part, n) => parts.slice(0, n + 1).join('/'));
      let last = null;
      for (const rule of rules) if (above.some((path) => rule.re.test(path))) last = rule;
      return last ? (last.not ? 'in' : 'out') : '';
    }
    for (let n = 1; n <= parts.length; n += 1) {
      const here = parts.slice(0, n).join('/');
      let last = null;
      for (const rule of rules) if ((n < parts.length || !rule.folder) && rule.re.test(here)) last = rule;
      if (last && !last.not) return 'out'; // of a folder that is out no line takes anything back
      if (last && n === parts.length) return 'in';
    }
    return '';
  }

  // The file that counts while an ignore file is not there: npm, gcloud and Elastic Beanstalk go by .gitignore until they have
  // one of their own, and docker by .dockerignore until there is one for the Dockerfile.
  const standsFor = (file) => (/[\\/]\.(?:npm|gcloud|eb)ignore$/i.test(file) ? hPath.join(hPath.dirname(file), '.gitignore')
    : /[^\\/]\.dockerignore$/i.test(file) ? hPath.join(hPath.dirname(file), '.dockerignore') : '');

  // What an ignore file holds: its text, GONE when there is none, null when it is too large to look through. git does not follow
  // a .gitignore that is a link.
  function ignoreText(file) {
    try {
      if (GITS_OWN_RE.test(file) && hFs.lstatSync(file).isSymbolicLink()) return '';
      const stat = hFs.statSync(file);
      return !stat.isFile() || stat.size > IGNORE_FILE_MAX ? null : hFs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    } catch {
      return GONE;
    }
  }

  // Names a pattern stands for, with nothing and with an x where it takes anything.
  const namesFor = (glob) => ['', 'x'].map((fill) => {
    const name = glob.replace(/^\/|\/+$/g, '').replace(/\*\*\//g, '').replace(/\[[!^]?([^\]])[^\]]*\]/g, '$1').replace(/\?/g, 'x').replace(/\*+/g, fill).replace(/\\([\s\S])/g, '$1');
    return name.endsWith('/') ? `${name}x` : name;
  });

  // The denied files that are there, named from the project's root. Packages somebody else made are not looked through.
  let realDenied = null;
  function deniedOnDisk(repoRootReal) {
    if (realDenied) return realDenied;
    realDenied = [];
    for (const file of filesUnder(repoRootReal, (folder) => !/^(?:node_modules|site-packages|bower_components|vendor|\.git|\.guards)$/.test(folder), false, 700)) {
      if (file.tooMany || realDenied.length > 300) break;
      const { tests } = policyInFolder(repoRootReal, file.rel.includes('/') ? file.rel.slice(0, file.rel.lastIndexOf('/')) : '');
      if (tests.some(({ pat, re }) => re.test(file.rel))) realDenied.push(file.rel);
    }
    return realDenied;
  }

  // What git says of a path in the project: for it the nearest .gitignore with a line that fits decides, and in it the last
  // such line; .git/info/exclude comes after them all. Of a folder that is out nothing is taken back.
  function saidByGit(root, rulesOf, path) {
    const parts = path.split('/');
    for (let n = 1; n <= parts.length; n += 1) {
      let last = null;
      const ask = (file, near) => {
        for (const rule of rulesOf(file)) if ((n < parts.length || !rule.folder) && rule.re.test(near)) last = rule;
      };
      for (let d = n - 1; d >= 0 && !last; d -= 1) ask(hPath.join(root, ...parts.slice(0, d), '.gitignore'), parts.slice(d, n).join('/'));
      if (!last) ask(hPath.join(root, '.git', 'info', 'exclude'), parts.slice(0, n).join('/'));
      if (last && !last.not) return 'out';
      if (last && n === parts.length) return 'in';
    }
    return '';
  }

  /**
   * The denied file that changes to ignore files let in: the file it was kept out by, its name, the deny_paths pattern and the
   * policy. null when every one that was out stays out. `changed` holds the new text of each file by its path. With `lines`, the
   * lines of the one file in it, as it is now, that keep a denied file out.
   */
  function letIn(repoRootReal, changed, lines = false) {
    const seen = new Map();
    const rulesOf = (file, now) => {
      const key = `${now && changed.has(file) ? 'new' : 'old'} ${file}`;
      if (!seen.has(key)) {
        const text = now && changed.has(file) ? changed.get(file) : ignoreText(file);
        const other = text === GONE ? standsFor(file) : '';
        seen.set(key, other ? rulesOf(other, now) : text && text !== GONE ? readIgnore(text, /dockerignore$/i.test(file)) : []);
      }
      return seen.get(key);
    };
    const kept = new Set();
    const until = Date.now() + 1500;
    for (const file of changed.keys()) {
      const base = resolveRealPathBestEffort(/[\\/]\.git[\\/]info[\\/]exclude$/i.test(file) ? hPath.resolve(file, '../../..') : hPath.dirname(file));
      const rel = hPath.relative(repoRootReal, base).replace(/\\/g, '/');
      if (rel === '..' || rel.startsWith('../') || hPath.isAbsolute(rel)) continue; // another project's
      const prefix = rel ? `${rel}/` : '';
      const { eff, tests } = policyInFolder(repoRootReal, rel);
      if (tests.length === 0) continue;
      const [old, now] = [rulesOf(file, false), rulesOf(file, true)];
      const tooLong = { file, name: 'a denied file (the ignore file is too long to check)', pat: tests[0].pat, eff };
      if (old.length > 5000 || now.length > 5000) return lines ? ['?'] : tooLong;
      const big = !changed.has(file) ? false : ignoreText(file) === null; // too large to read: it counts as keeping every denied file out
      const says = (name, later) => (!later && big ? 'out' : GITS_OWN_RE.test(file) ? saidByGit(repoRootReal, (one) => rulesOf(one, later), prefix + name) : saidOf(later ? now : old, name, /dockerignore$/i.test(file)));
      const asked = new Set();
      const judge = (name) => {
        if (!name || name.length > 1000 || asked.has(name)) return null;
        if (asked.size > 4000 || Date.now() > until) return lines ? null : tooLong;
        asked.add(name);
        const full = prefix + name;
        const near = policyInFolder(repoRootReal, full.includes('/') ? full.slice(0, full.lastIndexOf('/')) : ''); // a folder below may have a policy of its own
        const hit = near.tests.find(({ pat, re }) => re.test(full));
        if (!hit) return null;
        if (lines) {
          for (const rule of old) if (!rule.not && saidOf([rule], name) === 'out') kept.add(rule.name);
          return null;
        }
        const is = says(name, true);
        if (is === 'out') return null;
        const was = says(name, false);
        return was === 'out' || (is === 'in' && was !== 'in') ? { file, name: full, pat: hit.pat, eff: near.eff } : null;
      };
      // One or two names for every deny_paths pattern, those the lines themselves name, those below a folder a new ! line takes
      // back, and the denied files that are there.
      const known = tests.flatMap(({ pat }) => namesFor(pat)).map((name) => (prefix && startsAt(name, prefix) ? name.slice(prefix.length) : name));
      const back = now.filter((rule) => rule.not && !old.some((one) => one.not && one.name === rule.name)).map((rule) => rule.name.replace(/(?:^|\/)[^/]*[*?[][\s\S]*$/, ''));
      const names = [...known, ...known.map((name) => `x/${name}`), ...[...old, ...now].flatMap((rule) => namesFor(rule.name)), ...back.filter(Boolean).flatMap((dir) => known.map((name) => `${dir}/${name}`))];
      for (const name of names) {
        const found = judge(name);
        if (found) return found;
      }
      for (const path of deniedOnDisk(repoRootReal)) {
        const found = startsAt(path, prefix) && judge(path.slice(prefix.length));
        if (found) return found;
      }
    }
    return lines ? Array.from(kept) : null;
  }

  // Where an ignore file stands: its own name in the folder as it really is, or the ignore file a link of another name leads to.
  function ignorePlace(abs) {
    const dir = resolveRealPathBestEffort(hPath.dirname(abs));
    let base = hPath.basename(abs);
    if (IGNORE_FILE_RE.test(`/${base}`) || /^exclude$/i.test(base)) {
      // Where capitals do not count, .GITIGNORE is the .gitignore that is there.
      try {
        const names = hFs.readdirSync(dir);
        const other = names.includes(base) ? '' : names.find((one) => one.toLowerCase() === base.toLowerCase());
        if (other && hFs.existsSync(hPath.join(dir, base))) base = other; // the typed name opens that file
      } catch {
        // the folder is not there
      }
    }
    const place = hPath.join(dir, base);
    if (IGNORE_FILE_RE.test(place)) return place;
    const real = resolveRealPathBestEffort(abs);
    return IGNORE_FILE_RE.test(real) ? real : '';
  }

  // Refuses changes that would let a denied file past an ignore file. `changed` says what each file is left with: a text, GONE,
  // or null where the call does not show it.
  function checkIgnoreFiles(repoRootReal, toolName, changed) {
    if (changed.size === 0) return;
    const hit = letIn(repoRootReal, new Map(Array.from(changed, ([file, text]) => [file, text === null ? '' : text])));
    if (!hit) return;
    const left = changed.get(hit.file);
    const text = ignoreText(hit.file);
    const where = `${toolName} on "${toCheckablePath(repoRootReal, hit.file)}"`;
    const glued = typeof left === 'string' && text && text !== GONE && !text.endsWith('\n') && left.startsWith(text) && !left.startsWith(`${text}\n`);
    const why = left === null
      ? `that file keeps "${hit.name}" out (matched "${hit.pat}"), and this call does not show what it leaves in it. Change it with the edit tool, or add lines with >>`
      : `it would no longer keep "${hit.name}" out (matched "${hit.pat}"). ${glued ? 'Its last line has no line end: add one before the new line' : 'Leave a line in it that does, or ask a person to change it'}`;
    const soft = hit.eff.mode === 'dry-run' ? 'dry-run' : '';
    if (!soft) emitProtocolDeny(`GUARDS.md deny_paths blocked ${where}: ${why}`);
    process.stderr.write(`[${soft}] GUARDS.md deny_paths flagged ${where}: ${why}\n`);
  }

  // What a patch leaves in `file`: git's and diff's kind, and the one agents write. null when that cannot be told. With `only`
  // the call names no other file, so the patch is for this one whatever its header says.
  function leftByPatch(patch, file, text, only = false) {
    const bare = (name) => name.replace(/\t.*$/, '').trim().replace(/^"|"$/g, '').replace(/^[ab]\//, '').replace(/^(?:\.\/)+/, '');
    const isIt = (name) => samePath(bare(name), bare(file)) || (hPath.isAbsolute(file) && pathKey(file.replace(/\\/g, '/')).endsWith(`/${pathKey(bare(name))}`));
    const rows = patch.split(/\r?\n/);
    const hunks = [];
    let [on, seen, gone, fresh, hunk] = [only, only, false, false, null];
    let [olds, news] = [0, 0]; // how many lines git's kind still has to come
    let counted = false; // it says how many, so nothing else belongs to it
    const start = (is) => {
      on = is || only;
      seen = seen || on;
      hunk = null;
      counted = false;
    };
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      if (on && row.startsWith('\\ No newline')) return null; // the last line end changes: not followed here
      if (olds > 0 || news > 0) {
        if (row[0] !== '+' && row[0] !== '\\') olds -= 1;
        if (row[0] !== '-' && row[0] !== '\\') news -= 1;
        if (hunk && row[0] !== '\\') hunk.push([row[0] || ' ', row.slice(1)]);
        continue;
      }
      const own = /^\s*\*\*\* (Update|Add|Delete) File:\s*(.+)$/.exec(hunk && row.startsWith(' ') ? '' : row);
      const range = /^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(row);
      if (own) {
        start(isIt(own[2]));
        gone = gone || (on && own[1] === 'Delete');
        if (on && own[1] === 'Add') {
          [gone, fresh] = [false, true]; // it is written anew, whatever was there
          hunks.length = 0;
        }
        if (on && own[1] === 'Add') hunks.push(hunk = []);
      } else if (/^\*\*\* Move to:/.test(row)) {
        if (isIt(row.slice(12))) return null; // it takes the place of the file
        gone = gone || on;
      } else if (/^\*\*\* /.test(row)) {
        hunk = null;
      } else if (/^diff --git /.test(row)) {
        start(false);
      } else if (/^rename from /.test(row) && isIt(row.slice(12))) {
        start(true);
        gone = true;
      } else if (/^(?:rename|copy) to /.test(row) && isIt(row.replace(/^\w+ to /, ''))) {
        return null;
      } else if (/^--- /.test(row) && /^\+\+\+ /.test(rows[i + 1] || '')) {
        const [from, to] = [row.slice(4), rows[i + 1].slice(4)];
        start(isIt(from) || isIt(to));
        gone = gone || (on && bare(to) === '/dev/null');
        i += 1;
      } else if (range) {
        [olds, news] = [Number(range[2] || 1), Number(range[3] || 1)];
        hunk = on ? [] : null;
        if (hunk) hunk.at = Number(range[1]) - (olds > 0 ? 1 : 0);
        counted = true;
        if (hunk) hunks.push(hunk);
      } else if (/^@@/.test(row)) {
        hunk = on ? [] : null;
        if (hunk) hunks.push(hunk);
      } else if (on && !counted && /^[-+ ]|^$/.test(row)) {
        if (!hunk) hunks.push(hunk = []);
        hunk.push([row[0] || ' ', row.slice(1)]);
      }
    }
    if (!seen) return null;
    if (gone) return GONE;
    const ends = text.endsWith('\n');
    let lines = fresh || text === '' ? [] : (ends ? text.slice(0, -1) : text).split('\n');
    if (lines.length * hunks.length > 2000000) return null;
    let from = 0;
    let moved = 0; // by how many lines what follows stands lower now
    for (const one of hunks) {
      while (one.at === undefined && one.length > 0 && one[one.length - 1][0] === ' ' && one[one.length - 1][1] === '') one.pop();
      const old = one.filter(([kind]) => kind !== '+').map(([, line]) => line.trim());
      const fits = (at) => old.every((line, k) => (lines[at + k] || '').trim() === line);
      let at = one.at !== undefined && one.at + moved <= lines.length && fits(one.at + moved) ? one.at + moved : -1;
      for (let k = from; k + old.length <= lines.length && at === -1; k += 1) if (fits(k)) at = k;
      for (let k = 0; k < from && at === -1; k += 1) if (fits(k)) at = k;
      if (old.length === 0 && one.at === undefined) at = lines.length;
      if (at === -1) {
        // It does not fit as it stands. A tool that takes it all the same takes out these lines and puts in those.
        const out = one.filter(([kind]) => kind === '-').map(([, line]) => line.trim());
        lines = [...lines.filter((line) => !out.includes(line.trim())), ...one.filter(([kind]) => kind === '+').map(([, line]) => line)];
        continue;
      }
      const made = [];
      let k = at;
      for (const [kind, line] of one) {
        if (kind === '+') made.push(line);
        else {
          if (kind !== '-') made.push(lines[k]);
          k += 1;
        }
      }
      lines = [...lines.slice(0, at), ...made, ...lines.slice(k)];
      from = at + made.length;
      moved += made.length - (k - at);
    }
    return lines.length > 0 ? `${lines.join('\n')}${ends || fresh || text === '' ? '\n' : ''}` : '';
  }

  const POSIX_CLASSES = { alpha: 'a-zA-Z', digit: '0-9', alnum: 'a-zA-Z0-9', upper: 'A-Z', lower: 'a-z', space: '\\s', blank: ' \\t', punct: '!-\\/:-@\\[-`{-~', print: '\\x20-\\x7e', graph: '\\x21-\\x7e', cntrl: '\\x00-\\x1f\\x7f', xdigit: '0-9a-fA-F' };

  // A pattern of sed, awk or grep -E as JavaScript's, or null where that is not sure.
  function sedPattern(given, extended, fold) {
    if (given === '' || given.length > 300) return null; // an empty one means the one used last
    const literal = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    let out = '';
    let fresh = true; // at the start of it, of a group or of an alternative
    for (let i = 0; i < given.length; i += 1) {
      const ch = given[i];
      let op = '';
      if (ch === '[') {
        const set = /^\[(\^?)(\]?(?:\[:\w+:\]|\[(?![:=.])|[^\][])*)\]/.exec(given.slice(i));
        if (!set) return null;
        let bad = false;
        const inner = set[2].replace(/\[:(\w+):\]|\\([nt])|([\\\]^[])/g, (_m, kind, escaped, plain) => {
          if (kind) {
            bad = bad || !POSIX_CLASSES[kind];
            return POSIX_CLASSES[kind] || '';
          }
          return `\\${escaped || plain}`;
        });
        if (bad) return null;
        out += `[${set[1]}${inner}]`;
        i += set[0].length - 1;
        fresh = false;
        continue;
      }
      if (ch === '\\') {
        i += 1;
        const next = given[i];
        const code = /^(?:d(\d{3})|o([0-7]{3})|x([0-9a-fA-F]{2}))/.exec(given.slice(i, i + 4));
        if (next === undefined || next === 'c') return null;
        if ('(){}|+?'.includes(next)) {
          if (extended) {
            out += `\\${next}`;
            fresh = false;
            continue;
          }
          op = next;
        } else {
          if (code) {
            out += literal(String.fromCharCode(code[1] ? Number(code[1]) : code[2] ? parseInt(code[2], 8) : parseInt(code[3], 16)));
            i += code[0].length - 1;
          } else if (next === '<') out += '\\b(?=\\w)';
          else if (next === '>') out += '\\b(?<=\\w)';
          else if (next === '`') out += '^';
          else if (next === "'") out += '$';
          else if (/[ntrfvsSwWbB1-9]/.test(next)) out += `\\${next}`;
          else if (/[a-zA-Z0]/.test(next)) return null;
          else out += literal(next);
          fresh = false;
          continue;
        }
      } else if (extended && '(){}|+?'.includes(ch)) {
        op = ch;
      }
      if (op === '(' || op === '|') {
        out += op;
        fresh = true;
      } else if (op === ')') {
        out += op;
        fresh = false;
      } else if (op === '{') {
        const count = (extended ? /^\{(\d*)(,?)(\d*)\}/ : /^\{(\d*)(,?)(\d*)\\\}/).exec(given.slice(i));
        if (!count || fresh || (!count[1] && !count[2])) return null;
        out += `{${count[1] || 0}${count[2]}${count[3]}}`;
        i += count[0].length - 1;
      } else if (op === '}') {
        return null;
      } else if (op || ch === '*') {
        if (fresh && (extended || op)) return null;
        out += fresh ? '\\*' : op || '*';
        fresh = false;
      } else if (ch === '^') {
        out += fresh || extended ? '^' : '\\^';
      } else if (ch === '$') {
        out += extended || i === given.length - 1 || /^\$\\[)|]/.test(given.slice(i, i + 3)) ? '$' : '\\$';
        fresh = false;
      } else {
        out += ch === '.' ? '[\\s\\S]' : literal(ch);
        fresh = false;
      }
    }
    if (/\((?:[^()\\]|\\[\s\S])*[*+{|](?:[^()\\]|\\[\s\S])*\)[*+{]/.test(out)) return null; // it could take for ever
    try {
      return new RegExp(out, fold ? 'i' : '');
    } catch {
      return null;
    }
  }

  // What sed makes of a text. null for what is not followed here (N, D, labels, the hold space, files, commands that are run)
  // and for what GNU's and the Mac's sed or JavaScript's patterns would read in another way.
  function sedMakes(script, text, { extended = false, quiet = false, zero = false } = {}) {
    let i = 0;
    let bad = false;
    const blank = () => {
      while (/[ \t]/.test(script[i] || '')) i += 1;
    };
    const until = (stop) => {
      let out = '';
      while (i < script.length && script[i] !== stop) {
        if (script[i] === '\\' && i + 1 < script.length) {
          out += script[i + 1] === stop && stop !== '\\' ? (/[|+?(){}.*^$[\]]/.test(stop) ? `\\${stop}` : stop) : script.slice(i, i + 2);
          i += 2;
        } else {
          out += script[i];
          i += 1;
        }
      }
      if (i >= script.length) bad = true;
      i += 1;
      return out;
    };
    // 3, $, /text/ or 1~2: where a command starts to hold, or ends. undefined when there is none, null when it cannot be read.
    const address = (second) => {
      const number = /^(\d+)(?:~(\d+))?/.exec(script.slice(i, i + 24));
      if (number) {
        i += number[0].length;
        if (number[2] !== undefined) return second ? null : { first: Number(number[1]), each: Number(number[2]) };
        return { line: Number(number[1]) };
      }
      const more = second && /^\+(\d+)/.exec(script.slice(i, i + 12));
      if (more) {
        i += more[0].length;
        return { more: Number(more[1]) };
      }
      if (script[i] === '$') {
        i += 1;
        return { last: true };
      }
      if (/[+~]/.test(script[i] || '')) return null;
      if (script[i] !== '/' && script[i] !== '\\') return undefined;
      const stop = script[i] === '\\' ? script[i + 1] : '/';
      i += script[i] === '\\' ? 2 : 1;
      if (/[|+?(){}.*^$[\]]/.test(stop) && script.slice(i, script.indexOf(stop, i)).includes('\\')) return null; // \|a\|b|
      const given = until(stop);
      const fold = script[i] === 'I';
      if (fold) i += 1;
      const re = sedPattern(given, extended, fold);
      return re && { re };
    };
    const parse = (depth) => {
      const steps = [];
      for (;;) {
        while (/[\s;]/.test(script[i] || '')) i += 1;
        if (i >= script.length) return depth === 0 ? steps : null;
        if (script[i] === '}') {
          i += 1;
          return depth > 0 ? steps : null;
        }
        if (script[i] === '#') {
          if (i === 0 && /^#n(?:\n|$)/.test(script)) return null;
          while (i < script.length && script[i] !== '\n') i += 1;
          continue;
        }
        if (steps.length === 200 || depth > 8) return null;
        const step = { from: address(false), open: false, end: 0 };
        if (step.from === null) return null;
        blank();
        if (step.from && script[i] === ',') {
          i += 1;
          blank();
          step.to = address(true);
          if (!step.to) return null;
          blank();
        }
        if (step.from && step.from.line === 0) {
          if (!step.to || !step.to.re) return null;
          step.open = true; // 0,/x/ may end on the first line
        }
        step.not = script[i] === '!';
        if (step.not) i += 1;
        blank();
        step.verb = script[i];
        i += 1;
        if (step.verb === '{') {
          step.body = parse(depth + 1);
          if (!step.body) return null;
          steps.push(step);
          continue;
        }
        if (step.verb === 's' || step.verb === 'y') {
          const stop = script[i];
          if (!stop || /[\s\\]/.test(stop)) return null;
          i += 1;
          const from = i;
          const [given, made] = [until(stop), until(stop)];
          if (/[|+?(){}.*^$[\]]/.test(stop) && script.slice(from, i).includes(`\\${stop}`)) return null;
          if (step.verb === 'y') {
            const plain = (word) => Array.from(word.replace(/\\([\s\S])/g, (_m, code) => ({ n: '\n', t: '\t', '\\': '\\' }[code] || code)));
            [step.given, step.made] = [plain(given), plain(made)];
            if (step.given.length !== step.made.length) return null;
          } else {
            const flags = /^[gpIi0-9]*/.exec(script.slice(i))[0];
            i += flags.length;
            if (script[i] === 'w') {
              while (i < script.length && script[i] !== '\n') i += 1;
            }
            step.re = sedPattern(given, extended, /i/i.test(flags));
            if (!step.re || /\\[ULEul]|\\c/.test(made) || /\d\D+\d/.test(flags)) return null;
            if (/\|/.test(step.re.source.replace(/\\[\s\S]/g, '')) && !/^\^\([\s\S]*\)\$$/.test(step.re.source)) return null; // sed takes the longest of several, JavaScript the first
            step.re = new RegExp(step.re.source, `${step.re.flags}g`);
            step.nth = Number((/\d+/.exec(flags) || [1])[0]);
            [step.all, step.prints, step.made] = [flags.includes('g'), flags.includes('p'), made];
            if (step.nth === 0) return null;
          }
        } else if (/^[aic]$/.test(step.verb || '')) {
          if (zero) return null; // which end such a text gets differs
          const said = /^(?:[ \t]*\\\n|[ \t]*\\(?=[^\n])|[ \t]*)((?:\\[\s\S]|[^\\\n])*)\\?/.exec(script.slice(i));
          i += said[0].length;
          step.text = said[1].replace(/\\([\s\S])/g, (_m, code) => ({ n: '\n', t: '\t', r: '\r' }[code] || code));
        } else if (step.verb === 'w') {
          while (i < script.length && script[i] !== '\n') i += 1;
        } else if (!/^[dp=]$/.test(step.verb || '')) {
          return null;
        }
        blank();
        if (bad || (i < script.length && !/[;\n}]/.test(script[i]))) return null;
        steps.push(step);
      }
    };
    const program = parse(0);
    if (!program || bad) return null;
    if (text === '') return '';
    const ends = zero || text.endsWith('\n');
    const lines = zero ? text.replace(/\0$/, '').split('\0') : (ends ? text.slice(0, -1) : text).split('\n');
    const count = lines.length;
    const isAt = (where, line, n) => (where.re ? where.re.test(line) : where.last ? n === count : where.each !== undefined ? (where.each === 0 ? n === where.first : n >= where.first && (n - where.first) % where.each === 0) : n === where.line);
    // The new text of s for one match: & and \1.
    const fill = (made, m) => made.replace(/\\([\s\S])|&/g, (all, code) => (all === '&' ? m[0] : /\d/.test(code) ? (code === '0' ? m[0] : m[Number(code)] || '') : { n: '\n', t: '\t', r: '\r' }[code] || code));
    const change = (line, step) => {
      let out = '';
      let at = 0;
      let found = 0;
      let done = false;
      let last = -1;
      while (at <= line.length) {
        step.re.lastIndex = at;
        const m = step.re.exec(line);
        if (!m) break;
        const [start, end] = [m.index, m.index + m[0].length];
        out += line.slice(at, start);
        if (start === end && start === last) { // nothing, right behind what was found
          out += line.slice(start, start + 1);
          at = start + 1;
          continue;
        }
        found += 1;
        last = end;
        const takes = found === step.nth || (step.all && found > step.nth);
        out += takes ? fill(step.made, m) : m[0];
        done = done || takes;
        at = end;
        if (takes && !step.all) break;
        if (start === end) {
          out += line.slice(end, end + 1);
          at = end + 1;
        }
      }
      return [done ? out + line.slice(at) : line, done];
    };
    const out = [];
    let whole = false; // the last line that came out has its line end
    lines.forEach((given, k) => {
      const n = k + 1;
      let line = given;
      const after = [];
      let gone = false;
      const run = (steps) => {
        for (const step of steps) {
          if (gone) return;
          let holds = !step.from;
          if (step.open && step.end && n > step.end) {
            step.open = false; // the range was over before this line
          } else if (step.open) {
            holds = true;
            step.open = !(step.end ? n >= step.end : isAt(step.to, line, n));
          } else if (step.from && isAt(step.from, line, n)) {
            holds = true;
            step.end = step.to ? step.to.line || (step.to.more !== undefined ? n + step.to.more : 0) : 0;
            step.open = Boolean(step.to) && !((step.to.line !== undefined || step.to.more !== undefined) && step.end <= n) && !(step.to.last && n === count);
          }
          if (holds === step.not) continue;
          if (step.verb === '{') run(step.body);
          else if (step.verb === 's') {
            const [made, done] = change(line, step);
            line = made;
            if (done && step.prints) out.push(line);
          } else if (step.verb === 'y') line = Array.from(line, (ch) => (step.given.includes(ch) ? step.made[step.given.indexOf(ch)] : ch)).join('');
          else if (step.verb === 'p') out.push(line);
          else if (step.verb === '=') out.push(String(n));
          else if (step.verb === 'i') out.push(step.text);
          else if (step.verb === 'a') after.push(step.text);
          else if (step.verb === 'd' || step.verb === 'c') {
            gone = true;
            if (step.verb === 'c' && (!step.open || step.not)) out.push(step.text); // for a range once, at its end
          }
        }
      };
      const before = out.length;
      run(program);
      const shown = !gone && !quiet;
      if (shown) out.push(line);
      out.push(...after);
      if (out.length > before || k === lines.length - 1) whole = !shown || after.length > 0 || k < lines.length - 1 || ends;
    });
    if (zero) return out.length > 0 ? `${out.join('\0')}${text.endsWith('\0') ? '\0' : ''}` : '';
    return out.length > 0 ? `${out.join('\n')}${whole ? '\n' : ''}` : '';
  }

  // What perl -pi -e or -ni -e makes of a text, for a substitution or two and for print with a condition. null for the rest.
  function perlMakes(program, text, { quiet, slurp }) {
    const re = (given, flags) => {
      if (/[xem]/.test(flags) || /\$(?![)|]|$)|@|\\[QEAzZhHRKGpPXN]|\(\?[^:=!<]|\(\?<[^=!]|[*+?}]\+/.test(given) || given === '' || given.length > 300 || /\((?:[^()\\]|\\[\s\S])*[*+{|](?:[^()\\]|\\[\s\S])*\)[*+{]/.test(given)) return null;
      // Without /m Perl's $ also stands before the last line end.
      const text = flags.includes('m') ? given : given.replace(/\\[\s\S]|\[(?:\\[\s\S]|[^\]\\])*\]|\$/g, (m) => (m === '$' ? '(?=\\n?(?![\\s\\S]))' : m));
      try {
        return new RegExp(text, `${flags.includes('g') ? 'g' : ''}${flags.includes('i') ? 'i' : ''}${flags.includes('m') ? 'm' : ''}${flags.includes('s') ? 's' : ''}`);
      } catch {
        return null;
      }
    };
    const steps = [];
    let rest = program.trim();
    while (rest) {
      const sub = /^s([/|#!,~%@])((?:\\[\s\S]|(?!\1)[^\\])*)\1((?:\\[\s\S]|(?!\1)[^\\])*)\1([a-z]*)\s*(?:;\s*|$)/.exec(rest);
      const print = /^print\s+(if|unless)\s+(!?)\s*(?:m(?=\/))?\/((?:\\[\s\S]|[^\\/])*)\/([a-z]*)\s*(?:;\s*|$)/.exec(rest) || /^(?:\$_\s*=\s*(?:""|'')|undef\s+\$_)()()\s+if\s+\/((?:\\[\s\S]|[^\\/])*)\/([a-z]*)\s*(?:;\s*|$)/.exec(rest);
      const once = /^print\s+(?:unless\s+\$\w+\{\$_\}\+\+|if\s+!\s*\$\w+\{\$_\}\+\+)\s*;?\s*$/.exec(rest);
      const all = /^print\s*(?:;\s*|$)/.exec(rest);
      if (sub) {
        const test = re(sub[2].split(`\\${sub[1]}`).join(sub[1]), sub[4]);
        if (!test || /[@]|\$(?![&\d])|\\[ULEulQ]/.test(sub[3])) return null;
        const made = sub[3].split(`\\${sub[1]}`).join(sub[1]);
        const fill = (m) => made.replace(/\\([\s\S])|\$(&|\d)/g, (_all, code, group) => {
          if (group) return group === '&' ? m[0] : m[Number(group)] || '';
          if (/\d/.test(code)) return m[Number(code)] || '';
          return { n: '\n', t: '\t', r: '\r' }[code] || code;
        });
        steps.push((line) => [line.replace(test, (...m) => fill(m.slice(0, m.findIndex((one, n) => n > 0 && typeof one === 'number')))), false]);
      } else if (print) {
        const test = re(print[3], print[4].replace('g', ''));
        if (!test) return null;
        if (print[1]) steps.push((line) => [line, test.test(line) === ((print[1] === 'if') !== (print[2] === '!'))]);
        else steps.push((line) => [test.test(line) ? '' : line, false]);
      } else if (once) {
        const seen = new Set();
        steps.push((line) => [line, !seen.has(line) && Boolean(seen.add(line))]);
      } else if (all) {
        steps.push((line) => [line, true]);
      } else {
        return null;
      }
      rest = rest.slice((sub || print || once || all)[0].length);
    }
    if (steps.length === 0) return null;
    const lines = slurp ? [text] : text.match(/[^\n]*\n|[^\n]+$/g) || [];
    return lines.map((given) => {
      let line = given;
      let said = '';
      for (const step of steps) {
        const [made, prints] = step(line);
        line = made;
        if (prints) said += line;
      }
      return quiet ? said : said + line;
    }).join('');
  }

  // What the awk programs people use on a list of lines make of it: without double lines, without empty ones, without those that
  // fit a pattern. null for any other.
  function awkMakes(program, text) {
    const lines = text === '' ? [] : (text.endsWith('\n') ? text.slice(0, -1) : text).split('\n');
    const said = program.trim().replace(/\s*\{\s*print(?:\s+\$0)?\s*;?\s*\}$/, '').trim();
    const made = (list) => (list.length > 0 ? `${list.join('\n')}\n` : '');
    if (said === '1' || (said === '' && program.trim() !== '')) return made(lines);
    if (/^!\s*\w+\[\$0\]\+\+$/.test(said)) return made(lines.filter((line, n) => lines.indexOf(line) === n));
    if (/^(?:NF|NF\s*>\s*0)$/.test(said)) return made(lines.filter((line) => line.trim() !== ''));
    if (/^(?:length|length\(\$0\)|length\s*>\s*0)$/.test(said)) return made(lines.filter((line) => line !== ''));
    const same = /^\$0\s*(!=|==)\s*"([^"\\]*)"$/.exec(said);
    if (same) return made(lines.filter((line) => (line === same[2]) === (same[1] === '==')));
    const fits = /^(!?)\s*\/((?:[^/\\]|\\.)+)\/$/.exec(said);
    const re = fits && sedPattern(fits[2].replace(/\\\//g, '/'), true, false);
    return re ? made(lines.filter((line) => re.test(line) !== Boolean(fits[1]))) : null;
  }

  // sed's flags, its scripts and its files, the way getopt reads them: -ie is a backup with the ending e, --expr= is --expression=.
  function sedWords(given) {
    const said = { inPlace: false, suffix: '', extended: false, quiet: false, zero: false, scripts: [], fromFile: [], words: [] };
    const left = [];
    const next = (i) => (given[i + 1] ? given[i + 1].text : '');
    for (let i = 0; i < given.length; i += 1) {
      const { text } = given[i];
      if (text === '--') {
        left.push(...given.slice(i + 1));
        break;
      }
      const long = /^--([\w-]+)(?:=([\s\S]*))?$/.exec(text);
      if (long) {
        const is = (...names) => names.some((name) => name.startsWith(long[1]));
        if (is('in-place')) [said.inPlace, said.suffix] = [true, long[2] || ''];
        else if (is('expression', 'file')) {
          (is('expression') ? said.scripts : said.fromFile).push(long[2] === undefined ? next(i) : long[2]);
          if (long[2] === undefined) i += 1;
        } else if (is('regexp-extended')) said.extended = true;
        else if (is('quiet', 'silent')) said.quiet = true;
        else if (is('null-data', 'zero-terminated')) said.zero = true;
        continue;
      }
      if (!/^-./.test(text)) {
        left.push(given[i]);
        continue;
      }
      for (let k = 1; k < text.length; k += 1) {
        const rest = text.slice(k + 1);
        if (text[k] === 'i') {
          [said.inPlace, said.suffix] = [true, rest];
          // On a Mac the ending is a word of its own: sed -i '' s/a/b/ f, sed -i .bak s/a/b/ f
          const after = given.slice(i + 2).filter((w) => !/^-./.test(w.text)).length;
          if (!rest && given[i + 1] && after > 1 && (next(i) === '' || /^\.\w+$/.test(next(i)))) {
            said.suffix = next(i);
            i += 1;
          }
          break;
        }
        if (text[k] === 'e' || text[k] === 'f') {
          (text[k] === 'e' ? said.scripts : said.fromFile).push(rest || next(i));
          if (!rest) i += 1;
          break;
        }
        if (text[k] === 'E' || text[k] === 'r') said.extended = true;
        else if (text[k] === 'n') said.quiet = true;
        else if (text[k] === 'z') said.zero = true;
      }
    }
    if (said.scripts.length === 0 && said.fromFile.length === 0 && left.length > 0) said.scripts.push(left.shift().text);
    said.words = left;
    return said;
  }

  // What can empty, replace or take away a file in a one-line program. An open with "a" and appendFile only add.
  const OVERWRITES_RE = /["'](?:[rab+]*[wx][rwxab+]*|r\+b?|rb\+|\+r)["']|write_text|write_bytes|writeFile|createWriteStream|truncate|unlink|\bremove\b|\brename\w*|\breplace\s*\(\s*["'`][^"'`]*["'`]\s*\)|os\.replace|\brm(?:Sync|tree)?\s*\(|\bcopy\w*\s*\(|\bcp(?:Sync)?\s*\(|\bmove\s*\(|symlink|File\.(?:write|delete|open)|IO\.write|put_contents|Set-Content|Clear-Content|Remove-Item|Out-File|WriteAll|inplace|\$\^I|O_TRUNC|O_WRONLY|O_RDWR|["']\s*>(?!>)|[^>\-=]>(?!>|=)\s*(?:["'$]|FILENAME|\w+\s*[};])|["'`](?:rm|mv|cp|sed|tee|dd|perl|ln|install)["'`\s]/;

  // ---- Workflow files and searches ------------------------------------------------------------------------------------
  // A workflow file is the project's own, but for the steps that run this check. Those stay as they are, and so do the lines
  // that can switch their job off and the events that start the workflow.
  const FLOW_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
  const OUR_STEP_RE = /guards-md|guards\.md[@/]|guards-action|deny-paths-hook/i;
  const isNote = (row) => /^\s*(?:#|$)/.test(row);
  const indent = (row) => row.search(/\S/);

  // The steps of a workflow that run this check, each with the lines that can switch its job off.
  function checkSteps(text) {
    const rows = text.split(/\r?\n/).filter((row) => !isNote(row));
    const block = (top) => {
      let end = top + 1;
      while (end < rows.length && indent(rows[end]) > indent(rows[top])) end += 1;
      return rows.slice(top, end);
    };
    // The rows of a job that can switch it off, each with what stands below it (if: > and its text).
    const switchesOf = (job, at) => {
      const last = job + block(job).length;
      return rows.flatMap((row, k) => (k > job && k < last && indent(row) === at && /^\s*["']?(?:if|continue-on-error)["']?\s*:/.test(row) ? [block(k).map((one) => one.trim()).join(' ').replace(/^["'](\S+?)["']\s*:/, '$1:')] : []));
    };
    const found = new Map();
    rows.forEach((row, n) => {
      if (!OUR_STEP_RE.test(row)) return;
      const above = [n]; // the rows it stands in, from the inside out
      for (let k = n - 1; k >= 0; k -= 1) {
        const [at, last] = [indent(rows[k]), rows[above[above.length - 1]]];
        if (at < indent(last) || (at === indent(last) && /^\s*-(?:\s|$)/.test(last) && !/^\s*-(?:\s|$)/.test(rows[k]))) above.push(k);
      }
      const steps = above.findIndex((k) => /^\s*["']?steps["']?\s*:\s*(?:[#&]|$)/.test(rows[k]));
      if (steps > 0 && !above.slice(0, steps).some((k) => /^\s*(?:-\s+)?(?:uses|run|script|args|command|entrypoint)\s*:/.test(rows[k]))) return; // its name or a path only
      const called = steps === -1 && /^\s*uses:/.test(row); // a workflow of ours that a job calls
      if (steps < 1 && !called) return; // a name, a path or a branch
      const top = called ? n : above[steps - 1];
      const beside = called ? n : above[steps];
      const job = above[above.indexOf(beside) + 1];
      const switches = job === undefined ? [] : switchesOf(job, indent(rows[beside]));
      found.set(top, [...switches.map((one) => one.trim()).sort(), ...(called ? [row] : block(top)).map((one) => one.trim())].join('\n'));
    });
    return Array.from(found.values());
  }

  // The events that start a workflow: on: push, on: [push, pull_request], or the names below it.
  function startedBy(text) {
    const rows = text.split(/\r?\n/).filter((row) => !isNote(row));
    const at = rows.findIndex((row) => /^(?:on|"on"|'on')\s*:/.test(row));
    if (at === -1) return [];
    let here = rows[at].replace(/^[^:]*:/, '').replace(/\s#.*$/, '').trim();
    for (let k = at + 1; k < rows.length && /^[[{]/.test(here) && !/[\]}]$/.test(here) && k < at + 60; k += 1) here = `${here} ${rows[k].replace(/\s#.*$/, '').trim()}`; // on: [ over several lines
    if (/^\{[\s\S]*\}$/.test(here)) { // on: {push: {branches: [main]}, pull_request: {}}
      here = here.slice(1, -1);
      for (let k = 0; k < 20 && /[{[]/.test(here); k += 1) here = here.replace(/[{[][^{}[\]]*[}\]]/g, '');
      return here.split(',').map((one) => one.replace(/:[\s\S]*$/, '').trim()).filter(Boolean);
    }
    if (/\w/.test(here)) return here.match(/[\w-]+/g);
    const end = rows.findIndex((row, n) => n > at && /^[^\s-]/.test(row));
    const below = rows.slice(at + 1, end === -1 ? rows.length : end);
    return below.filter((row) => indent(row) === indent(below[0])).map((row) => row.trim().replace(/^-\s*/, '').replace(/\s+#.*$/, '').replace(/\s*:[\s\S]*$/, '').replace(/^(["'])(.*)\1$/, '$2'));
  }

  // The workflow file at a path, when a step in it runs this check.
  const flows = new Map();
  function workflowAt(repoRootReal, abs) {
    const file = resolveRealPathBestEffort(abs);
    if (!flows.has(file)) {
      const rel = hPath.relative(repoRootReal, file).replace(/\\/g, '/');
      const text = !rel.startsWith('..') && /^\.github\/workflows\/[^/]+$/i.test(rel) && FLOW_RE.test(rel) ? ignoreText(file) : GONE; // GitHub reads those at the top, no others
      flows.set(file, text && text !== GONE && checkSteps(text).length > 0 ? { rel, text } : null);
    }
    return flows.get(file);
  }

  // What stands in a folder that no agent may take away: the policy, its hook, the agents' settings, a workflow with this check.
  function heldInFolder(repoRootReal, abs) {
    const within = (rel) => hPath.join(repoRootReal, rel).toLowerCase().startsWith(`${resolveRealPathBestEffort(abs).replace(/[\\/]+$/, '').toLowerCase()}${hPath.sep}`);
    const own = SELF_PROTECTED_PATTERNS.filter((pat) => !pat.startsWith('**') && !pat.startsWith('.github/workflows')).map((pat) => pat.replace(/\/\*\*$/, '')).find((rel) => within(rel) && hFs.existsSync(hPath.join(repoRootReal, rel)));
    if (own) return own;
    let names = [];
    try {
      names = hFs.readdirSync(hPath.join(repoRootReal, '.github/workflows'));
    } catch {
      // there are none
    }
    return names.map((name) => `.github/workflows/${name}`).find((rel) => within(rel) && workflowAt(repoRootReal, hPath.join(repoRootReal, rel)));
  }

  // Refuses a change that takes this check out of a workflow. `texts` is what the file may hold after it: a text, GONE, or
  // null where the call does not show it.
  function checkWorkflow(repoRootReal, toolName, flow, texts) {
    const runs = (text) => {
      const left = checkSteps(text);
      const events = startedBy(text);
      return checkSteps(flow.text).every((step) => left.includes(step) && left.splice(left.indexOf(step), 1)) && startedBy(flow.text).every((event) => events.includes(event));
    };
    const bad = texts.find((text) => text === null || text === GONE || !runs(text));
    if (bad === undefined) return;
    const why = bad === null ? 'a step in it runs this check, and this call does not show what it leaves in the file. Change it with the edit tool'
      : bad === GONE ? 'a step in it runs this check. Ask a person to take it away'
        : 'the step that runs this check, or what starts it, would not stay as it is. Ask a person to change that';
    const said = `GUARDS.md self-protection blocked ${toolName} on "${flow.rel}": ${why}`;
    if (policyInFolder(repoRootReal, '').eff.mode !== 'dry-run') emitProtocolDeny(said);
    process.stderr.write(`[dry-run] ${said.replace(' blocked ', ' flagged ')}\n`);
  }

  // What `work` gives, or undefined when it is not done after so many milliseconds. A pattern from a command can take for ever in one line, and
  // only this stops it: a limit between two lines does not.
  function atMost(ms, work) {
    const box = { work, out: undefined };
    try {
      hRunInNewContext('out = work()', box, { timeout: Math.max(1, Math.ceil(ms)) });
    } catch (err) {
      if (!err || err.code !== 'ERR_SCRIPT_EXECUTION_TIMEOUT') throw err;
      if (Date.now() >= callUntil) refuseLate(); // two limits that run out in the same moment count as one, and the call's own would be lost
      return undefined;
    }
    return box.out;
  }
  // The answer when the time for the call is over.
  function refuseLate() {
    const said = `GUARDS.md hook: this ${toolName || 'call'} call takes more than ${CALL_TIME_MAX_MS / 1000} seconds to check`;
    if (rootPolicy.mode !== 'dry-run') emitProtocolDeny(`${said} (failing closed). Ask for it in shorter pieces`);
    process.stderr.write(`[dry-run] ${said}, so it was not judged\n`);
    emitProtocolAllow();
  }

  // The place of the first text a search pattern matches, -1 for none. A text that could not be read (null) counts as one that does.
  function matchingText(pattern, texts, { fixed, fold, across }) {
    if (texts.length === 0) return -1;
    if (pattern === undefined) return 0;
    const inline = fixed ? null : /^\(\?([ims]+)\)/.exec(pattern);
    const source = (inline ? pattern.slice(inline[0].length) : pattern).replace(/\(\?P</g, '(?<');
    const folds = fold || Boolean(inline && inline[1].includes('i'));
    const test = across && !fixed ? null : textTest([source], { basic: false, fixed, fold: folds, isTimed: true });
    try {
      const re = test ? null : new RegExp(source, `${folds ? 'im' : 'm'}${across ? 's' : ''}`);
      return atMost(1500, () => texts.findIndex((text) => text === null || (test ? test(text) : re.test(text)))) ?? 0;
    } catch {
      // No pattern for JavaScript. One that is no pattern anywhere, foo(, stands for its own letters at most.
      return /\(\?|\\[pPzAQ]|\[\[/.test(source) || /[)\]}][*+{]/.test(source) ? 0 : texts.findIndex((text) => text === null || text.includes(source));
    }
  }

  // Grep and the search tools of other agents open files by themselves, and print the lines that match. Refuses a search that
  // would print a line of a denied file. Like rg they leave out what .gitignore keeps out, until a glob names it.
  // What JavaScript reads in another way than grep and rg do: \p{L}, \x{3D}, [[:^space:]], [a-z&&[^b]], a{,3}. Whether a line fits such a
  // pattern is not known here, so it counts as one that does.
  const FOREIGN_RE = /\\(?![bBdDsSwWnrtfv0-9\W_]|x[\da-fA-F]{2}|u[\da-fA-F]{4})|\\['`]|\[:(?!(?:alpha|alnum|digit|space|upper|lower|punct|word|xdigit):\])|\[\^?\]|\[[^\]]*(?:\[(?!:)|&&|~~|--)|\{,|\\b\{/;
  const isForeign = (given, isGrep = false) => {
    const pattern = given.replace(/\\[\\[\]]/g, '_'); // \[ is a bracket and opens no class
    return FOREIGN_RE.test(pattern) || (isGrep && /\\[dDnrtfvxu0]|\[[^\]]*\\/.test(pattern)); // to grep [\s] is a backslash or an s, and \t a t
  };
  // A search that gives back names of files and how often they match, and no line of them, as grep -l and grep -c do.
  const printsNames = (toolName, input) => Boolean(input) && (input.matchPerLine === false || /^(?:files_with_matches|count)$/.test(input.output_mode || (toolName === 'Grep' && agent === 'claude' ? 'files_with_matches' : '')));
  function checkSearch(repoRootReal, baseCwd, toolName, input) {
    const tool = plainTool(toolName);
    if (!/^(?:grep|rg|ripgrep|grep_search|search_files?|search_file_content|search_in_files?|read_many_files)$/.test(tool) || !input || typeof input !== 'object') return;
    if (printsNames(toolName, input)) return;
    const texts = (...keys) => keys.flatMap((key) => (Array.isArray(input[key]) ? input[key] : [input[key]])).filter((one) => typeof one === 'string' && one !== '');
    const dir = resolveRealPathBestEffort(hPath.resolve(baseCwd, texts('path', 'dir_path', 'directory', 'folder')[0] || '.'));
    if (!isFolder(dir)) return;
    const globs = texts('glob', 'include', 'includes', 'include_pattern', 'includePattern', 'file_pattern', 'filePattern', ...(tool === 'read_many_files' ? ['paths'] : []));
    // Claude's Grep takes several globs in one text.
    const rules = (toolName === 'Grep' ? globs.flatMap((glob) => glob.split(glob.includes('{') ? /\s+/ : /[\s,]+/)).filter(Boolean) : globs).map((glob) => ({ out: glob.startsWith('!'), glob: glob.replace(/^!/, '') }));
    if (tool !== 'grep') rules.push(...texts('exclude', 'excludes', 'excludePattern').map((glob) => ({ out: true, glob })));
    const leftOut = texts('exclude_pattern').map((one) => textTest([one], { basic: false, fixed: false, fold: false })).filter(Boolean); // Gemini's is a regular expression
    const taking = rules.some((rule) => !rule.out);
    const fromHere = (near) => hPath.relative(resolveRealPathBestEffort(baseCwd), hPath.join(dir, near)).replace(/\\/g, '/'); // a glob with a folder in it may count from there
    const types = texts('type', 'file_type', 'fileType');
    const isTaken = (near) => rules.reduce((taken, rule) => (rgGlob(rule.glob, near, rule.out) || (!rule.out && rgGlob(rule.glob, fromHere(near), false)) ? !rule.out : taken), !taking)
      && !leftOut.some((test) => test(near))
      && (types.length === 0 || types.some((type) => (rgTypeGlobs(type) || [`*.${type}`]).some((glob) => rgGlob(glob, near, false))));
    // It goes through the files git lists, through ignored ones that a glob names, and through all of a folder that is ignored itself.
    const seesIgnored = [input, input.file_filtering_options || {}].some((one) => one.respect_git_ignore === false);
    const until = Date.now() + 700;
    const under = (folder) => Array.from(filesUnder(hPath.join(dir, folder), (name) => name !== 'node_modules', false, Math.max(1, until - Date.now()))).filter((file) => !file.tooMany).map((file) => `${folder}${file.rel}`);
    const listed = listedByGit(dir, ['--cached', '--others', '--exclude-standard']) || [];
    const all = listed.length > 0 && !seesIgnored ? listed : under('');
    if (all === listed && taking && tool !== 'read_many_files') {
      for (const near of listedByGit(dir, ['--others', '--ignored', '--exclude-standard', '--directory']) || []) {
        const folder = near.endsWith('/');
        if (!folder) all.push(near);
        else if (!/(?:^|\/)node_modules\/$/.test(near) && rules.some((rule) => !rule.out && (rgGlob(rule.glob, near.slice(0, -1), false) || startsAt(rule.glob.replace(/^\//, ''), near)))) for (const file of under(near)) all.push(file);
      }
    }
    // What .ignore and .rgignore leave out of a search, unless a glob names it.
    const left = taking ? [] : ['.ignore', '.rgignore'].map((name) => ignoreText(hPath.join(repoRootReal, name))).filter((text) => text && text !== GONE).flatMap((text) => readIgnore(text));
    const hits = [];
    const prefix = hPath.relative(repoRootReal, dir).replace(/\\/g, '/');
    for (const near of new Set(all)) {
      const rel = hPath.posix.normalize(prefix ? `${prefix}/${near}` : near);
      if (rel.startsWith('../') || (windows && path.isAbsolute(rel))) continue; // another project's
      const { eff, tests } = policyInFolder(repoRootReal, rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
      const hit = tests.find(({ pat, re }) => fits(re, rel));
      if (!hit || !isTaken(near) || saidOf(left, rel) === 'out') continue;
      const text = ignoreText(hPath.join(repoRootReal, rel));
      if (text !== GONE) hits.push({ rel, text, pat: hit.pat, eff });
    }
    const patterns = texts('pattern', 'regex', 'query');
    const shown = tool !== 'read_many_files' && ![input.isRegexp, input.is_regex, input.isRegex].includes(false) && isForeign(patterns[0] || '') ? hits[0] : hits[matchingText(tool === 'read_many_files' ? undefined : patterns[0], hits.map((hit) => hit.text), { fixed: [input.isRegexp, input.is_regex, input.isRegex].includes(false), fold: toolName !== 'Grep' || Boolean(input['-i']), across: Boolean(input.multiline) })];
    if (!shown) return; // no line of them matches
    const said = `GUARDS.md deny_paths blocked ${toolName}: it would print what "${shown.rel}" holds (matched "${shown.pat}"). Name another folder, or leave the file out`;
    const soft = shown.eff.mode === 'dry-run' ? 'dry-run' : '';
    if (!soft) emitProtocolDeny(said);
    process.stderr.write(`[${soft}] ${said.replace(' blocked ', ' flagged ')}\n`);
  }

  // ---- Shell commands -----------------------------------------------------------------------------------------------
  // A command is read the way a shell reads it (quotes, escapes, $( ), here-documents, redirects, cd, variables, loops), and
  // every simple command in it is asked which files it reads and which it changes. A script the agent writes to a file and
  // then runs is not looked into: that needs an operating system or container sandbox (SPEC.md, section 11).

  const SHELL_RE = /^(?:(?:ba|z|da|k|a|fi|c|tc|mk|y)?sh|pwsh|powershell|cmd|su|script)$/i; // su and script take a command after -c as well
  const GREP_RE = /^(?:[efz]?grep|rgrep|ugrep|ug)$/;
  const RG_RE = /^(?:rg|ag|ack)$/;
  const WINDOWS_SEARCH_RE = /^(?:findstr|select-string|sls)$/i;
  const LIST_RE = /^(?:ls|exa|eza|lsd|dir|gci|get-childitem)$/i;
  const FD_RE = /^fd(?:find)?$/;
  const INTERPRETER_RE = /^(?:i?python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|tsx|ts-node|perl|raku|ruby|irb|rails|php|lua|julia|Rscript|R|osascript|elixir|iex|swift|tclsh|groovy|emacs|sqlite3|duckdb|[mn]?awk)$/;
  const ALWAYS_INLINE_RE = /^(?:[mn]?awk|sqlite3|duckdb)$/; // their first words are a program without any flag
  const READER_RE = /^(?:cat|bat|batcat|tac|nl|head|tail|less|more|zless|zmore|[gbx]?zcat|sed|cut|sort|uniq|strings|xxd|od|hexdump|base64|column|pr|expand|unexpand|fmt|fold|paste|comm|cmp|cp|tar|zip|gzip|source|\.|jq|yq|diff|rev|iconv|curl|scp|gpg|openssl|type|get-content|gc)$/i;
  const CHANGER_RE = /^(?:rm|rmdir|rimraf|trash|trash-put|unlink|shred|srm|mv|cp|ln|install|rsync|ditto|chmod|chown|chgrp|chflags|chattr|setfacl|truncate|dd|tee|sponge|patch|ed|ex|vim?|nvim|nano|emacs|sd|rpl|dos2unix|unix2dos|touch|del|erase|rd|ri|move|mi|ren|rni|rename|copy|cpi|xcopy|robocopy|ni|sc|ac|clc|(?:set|add|clear)-content|out-file|(?:remove|move|rename|copy|new)-item)$/i;
  const COPIER_RE = /^(?:cp|install|rsync|ditto|scp|copy|cpi|copy-item|xcopy)$/i;
  const CMDLET_FIRST_RE = /^[\s&({]*(?:\$[\w:]+\s*=\s*)?[({]*(?:get|set|add|remove|copy|move|rename|new|select|out|write|invoke|start|test|clear|import|export|convertfrom|convertto|join|split|resolve|compress|expand|foreach|where|sort|measure|format|push|pop)-[a-z]{2,}\b(?![-./\\])/i;
  const REMOVER_RE = /^(?:rm|rmdir|rimraf|trash|trash-put|unlink|shred|srm|mv|move|mi|move-item|del|erase|rd|ri|remove-item)$/i;
  const FORMATTER_RE = /^(?:yq|prettier|eslint|biome|dprint|black|ruff|mdformat|markdownlint|gofmt|rustfmt|sort)$/;
  // They say that a file is there, how large it is or what it hashes to, never what is in it.
  const NAMES_ONLY_RE = /^(?:ls|exa|eza|lsd|dir|gci|get-childitem|tree|stat|file|du|test|\[|\[\[|basename|dirname|realpath|readlink|which|whereis|wc|md5|md5sum|sha[0-9]*sum|shasum|cksum|mkdir|fd|fdfind|locate|test-path)$/i;
  const WRAPPER_RE = /^(?:sudo|doas|env|command|builtin|exec|time|timeout|nice|ionice|nohup|setsid|stdbuf|unbuffer|caffeinate|chronic|watch|parallel|busybox|xargs|npx|bunx|pnpx|uvx?|pipx|poetry|pipenv|npm|pnpm|yarn|bundle|mise|doppler|op|flock|setpriv|taskset|chrt|setarch|runuser|gosu|su-exec|firejail|faketime|foreach-object|%)$/i;
  const RESERVED_RE = /^(?:[{}!]|if|then|else|elif|fi|while|until|do|done|esac|coproc|function|time)$/;
  const ASSIGNS_RE = /^([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=([\s\S]*)$/;
  const DECLARES_RE = /^(?:export|local|declare|typeset|readonly)$/;
  // git's options whose value is a text, a pattern, a label or a date, as the next word and joined; and others that take the next word.
  const GIT_TEXT = 'grep|author|committer|since|since-as-filter|until|before|after|grep-reflog|glob|decorate-refs|decorate-refs-exclude|subject-prefix|ignore-matching-lines|word-diff-regex|anchored|src-prefix|dst-prefix|line-prefix';
  const GIT_TEXT_NEXT_RE = new RegExp(`^(?:-[abpRsuWwz]*[SGI]|--(?:${GIT_TEXT}))$`);
  const GIT_TEXT_JOINED_RE = new RegExp(`^(?:-[abpRsuWwz]*[SGI].|--(?:${GIT_TEXT}|color-words|format|pretty|branches|tags|remotes)=)`);
  const PATCH_LOOKS_RE = /^(?:-[abpRsuWwz]*I|--(?:ignore-matching-lines|word-diff-regex|anchored|src-prefix|dst-prefix|line-prefix|subject-prefix|decorate-refs|decorate-refs-exclude)(?:=|$)|--(?:color-words|format|pretty)=)/;
  const GIT_VALUE_NEXT_RE = /^(?:-[OL]|--(?:max-count|skip|output|find-object|exclude|encoding|diff-filter))$/;
  const LEFT_OUT_RE = /^--?(?:exclude|exclude-dir|exclude-from|ignore|ignores|ignore-dir|ignore-pattern|ignore-glob|omit)$/;
  const OUTPUT_RE = /^(?:-o|-O|-out|--out|--output|--output-file|--output-document|--outfile|--out-file)$/;
  const OWN_HINT_RE = /guards\.(?:md|lock)$|[\\/]\.(?:guards|claude|codex|opencode|cursor|windsurf|clinerules|roo|gemini|agents|github|git|aider|continue|pre-commit)/i;
  // The policy, the hook and the settings that switch it on: a program nobody here knows is not let near them.
  const CORE_OWN_RE = /(?:^|\/)(?:guards\.(?:md|lock)$|\.guards(?:\/|$)|\.claude\/(?:settings|hooks)|\.codex\/|\.cursor\/hooks|\.windsurf\/hooks|\.clinerules\/hooks|\.gemini\/(?:settings|config\/hooks)|\.agents\/hooks|\.opencode\/|\.github\/hooks)/i;
  const ONLY_LOOKS_RE = /^(?:--check|--dry-run|--list-different|--diff|check|lint|validate|doctor|sync|verify-conformance|view|show|status)$/;
  const FOLDER_FILES_MAX = 200000;
  const FOLDER_TIME_MAX_MS = 4000;
  const CALL_TIME_MAX_MS = 10_000; // GitHub Copilot waits 15 to 30 seconds for an answer, Antigravity 30
  const STRING_MAX = 4096;
  const VALUE_MAX = 2_000_000; // x="$x$x", 24 times over, is 134 MB, and taking that apart ends Node without an answer
  const UNKNOWN = '__UNKNOWN__'; // what a variable nobody set stands for

  const GNU_RE = /^g((?:cat|cp|mv|rm|ln|dd|tee|sed|awk|cut|od|nl|tac|head|tail|sort|uniq|touch|chmod|chown|chgrp|install|truncate|shred|unlink|find|[ef]?grep|ls|stat|wc|du|xargs|base64|paste|tar|env|timeout|nice|realpath|readlink|mkdir))$/;
  const programName = (text) => hPath.posix.basename(String(text || '').replace(/\\/g, '/')).replace(/\.exe$/i, '').replace(GNU_RE, '$1');
  const opensFiles = (head) => READER_RE.test(head) || GREP_RE.test(head) || RG_RE.test(head) || WINDOWS_SEARCH_RE.test(head) || INTERPRETER_RE.test(head);
  const isKnown = (head) => opensFiles(head) || SHELL_RE.test(head) || CHANGER_RE.test(head) || FORMATTER_RE.test(head) || NAMES_ONLY_RE.test(head) || /^(?:find|git|eval|echo|printf|trap|for|read)$/.test(head);
  const escapeGlob = (text) => text.replace(/[\\*?[\]{},]/g, '\\$&');
  const bareGlob = (glob) => glob.replace(/\\([\s\S])/g, '$1');

  // Whether a command changes the files it is given.
  const changesFiles = ({ head, own }) => {
    const has = (re) => own.some((w, i) => i > 0 && re.test(w.text));
    if (head === 'chmod') {
      // chmod 755 and chmod +x take nothing away from the owner; chmod 000 and chmod a-r do.
      const mode = own.slice(1).find((w) => !w.text.startsWith('-') || /^-[rwxXst]+$/.test(w.text));
      return !mode || !(/^[0-7]?[67][0-7][0-7]$/.test(mode.text) || /^(?:[ugoa]*\+[rwxXst]+|[go]+[-=][rwxXst]*)(?:,(?:[ugoa]*\+[rwxXst]+|[go]+[-=][rwxXst]*))*$/.test(mode.text));
    }
    return CHANGER_RE.test(head)
      || (/^(?:gzip|gunzip|bzip2|bunzip2|xz|unxz|lzma|zstd|unzstd|lz4|pigz|compress|uncompress)$/.test(head) && !has(/^(?:-(?!-)[A-Za-z0-9]*[cklt]|--(?:stdout|to-stdout|keep|list|test))/) && !(/^(?:un)?zstd$|^lz4$/.test(head) && !has(/^--rm$/)))
      || (/^(?:bsd)?tar$/.test(head) && has(/^--remove-files$/))
      || (head === 'unzip' && !has(/^-(?!-)[A-Za-z]*[lptvZz]/))
      || (/^(?:bsd)?tar$/.test(head) && own.length > 1 && /^(?:-?(?!-)[A-Za-z]*x|--extract|--get)/.test(own[1].text))
      || (head === 'sed' && sedWords(own.slice(1)).inPlace)
      || (/^(?:perl|ruby)$/.test(head) && has(/^-(?!-)[A-Za-z0-9]*i/))
      || (/awk$/.test(head) && has(/inplace/))
      || (FORMATTER_RE.test(head) && has(/^(?:-i|-w|--in-?place|--write|--fix|format|fmt)$/));
  };

  // $x, ${x} and ${x:-y} at `i`: the name, what is done to it, and how long it is written.
  function readVariable(src, i) {
    const plain = /^\$(?:([A-Za-z_]\w*)|([0-9@*#?!$-]))/.exec(src.slice(i, i + 200));
    if (plain) return { ref: { name: plain[1] || plain[2], op: '', arg: '' }, length: plain[0].length };
    if (src[i + 1] !== '{') return null;
    let open = 0;
    let j = i + 1;
    for (; j < src.length; j += 1) {
      if (src[j] === '\\') j += 1;
      else if (src[j] === '{') open += 1;
      else if (src[j] === '}' && (open -= 1) === 0) break;
    }
    const m = /^([!#~=^]?)([A-Za-z_]\w*|[0-9@*])(\[[^\]]*\])?(?:(:?[-=+?]|%%?|##?|\/\/?|\^\^?|,,?|:)([\s\S]*))?$/.exec(src.slice(i + 2, j));
    return { ref: m ? { name: m[2], sigil: m[1], op: m[4] || '', arg: m[5] || '', all: /^\[[@*]\]$/.test(m[3] || '') } : { name: '', op: '', arg: src.slice(i + 2, j) }, length: Math.min(j, src.length) - i + 1 };
  }

  // The inside of $'…' with its escapes turned into the characters they stand for.
  const readEscapes = (text) => text.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,6}|[0-7]{1,3}|[\s\S])/g, (_m, code) => {
    if (/^[xuU]./.test(code)) return String.fromCodePoint(Math.min(parseInt(code.slice(1), 16) || 0, 0x10ffff));
    if (/^[0-7]/.test(code)) return String.fromCharCode(parseInt(code, 8) & 255);
    return { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }[code] || code;
  });

  // What printf makes of its format and the words behind it.
  function printfText(texts) {
    const [format = '', ...given] = texts[0] === '--' ? texts.slice(1) : texts;
    const shape = readEscapes(format);
    let out = '';
    do {
      const before = given.length;
      out += shape.replace(/%([-+ 0#]*)(\d+|\*)?(?:\.(\d+|\*)?)?([a-zA-Z])|%%/g, (m, flags, width, precision, kind) => {
        if (m === '%%') return '%';
        const word = given.shift() || '';
        if (width === '*' || precision === '*' || !/[sbqcdiuxXofF]/.test(kind)) return UNKNOWN;
        const number = Number(word) || 0;
        let said = kind === 'b' ? readEscapes(word) : kind === 'c' ? word.slice(0, 1) : /[sq]/.test(kind) ? word : /[fF]/.test(kind) ? number.toFixed(Math.min(20, Number(precision === undefined ? 6 : precision))) : Math.trunc(number).toString(/x/i.test(kind) ? 16 : kind === 'o' ? 8 : 10);
        if (/[sb]/.test(kind) && m.includes('.')) said = said.slice(0, Number(precision || 0));
        const wide = Math.min(4096, Number(width || 0));
        return flags.includes('-') ? said.padEnd(wide) : said.padStart(wide, flags.includes('0') && !/[sbcq]/.test(kind) ? '0' : ' ');
      });
      if (given.length === before || out.length > 1000000) break;
    } while (given.length > 0);
    return out;
  }

  // What $( ) gives when it only asks where it is: the project's folder, this one, or one of git's own.
  const whereAsked = (code) => {
    if (/^\s*git\s+rev-parse\s+--show-toplevel\b/.test(code)) return 'root';
    const git = /^\s*git\s+rev-parse\s+--git-(?:(?:common-)?dir\b|path\s+["']?([\w/.-]+))/.exec(code);
    if (git) return `.git${git[1] ? `/${git[1]}` : ''}`;
    if (/^\s*mktemp\b/.test(code)) return 'NEW'; // a folder or file that is not there yet, outside the project
    return /^\s*(?:pwd\b|dirname\s+(?:--\s+)?["']?\$|realpath\s+\.\s*$|readlink\s+-f\s+\.\s*$)/.test(code) ? 'cwd' : '';
  };

  // Only fold complete PowerShell expressions made of strings and variables. Keep the
  // pieces separate: "$a" expands in the command's folder and '$a' stays as written.
  function powerShellValue(src, start) {
    let at = start;
    const take = (re) => {
      re.lastIndex = at;
      const m = re.exec(src);
      if (m) at = re.lastIndex;
      return m;
    };
    let left = 512;
    const space = () => take(/[ \t]*/y);
    const join = (list, sep) => {
      const count = list.reduce((n, item) => n + item.length, (list.length - 1) * sep.length);
      if (count > STRING_MAX) throw { tooMuch: 'a PowerShell expression too long to read' };
      return list.flatMap((item, i) => i ? [...sep, ...item] : item);
    };
    const atom = (level, path = false) => {
      if (--left < 0 || level > 16) return null;
      space();
      const here = take(/@'[ \t]*\r?\n(?:([\s\S]*?)\r?\n)??'@|@"[ \t]*\r?\n(?:([\s\S]*?)\r?\n)??"@/y);
      if (here) return [here[0][1] === "'" ? here[1] ?? '' : { soft: here[2] ?? '' }];
      const quoted = take(/'((?:[^']|'')*)'|"((?:[^"`]|`[\s\S])*)"|(\$(?:\{\w+\}|\w+))/y);
      if (quoted) return [quoted[1] === undefined ? { soft: quoted[2] ?? quoted[3] } : quoted[1].replace(/''/g, "'")];
      if (take(/(?:@|\$)?\(/y)) {
        const value = expression(level + 1);
        space();
        if (!value || !take(/\)/y)) return null;
        // The array between parentheses can be the left side of -join.
        if (take(/[ \t]*-join\b/iy)) {
          const sep = atom(level + 1);
          return sep && join(value, sep);
        }
        return join(value, []);
      }
      if (take(/\[(?:System\.)?IO\.Path\]::Combine\s*\(/iy)) {
        const parts = list(level + 1);
        return parts && take(/\)/y) ? join(parts, ['/']) : null;
      }
      if (take(/Join-Path\s+/iy)) {
        take(/-Path\s+/iy);
        const dir = atom(level + 1, true);
        space();
        take(/-ChildPath\s+/iy);
        const file = atom(level + 1, true);
        return dir && file ? [...dir, '/', ...file] : null;
      }
      const bare = path && take(/[\w.\\/][\w.\\/*?-]*/y);
      return bare ? [bare[0]] : null;
    };
    const list = (level) => {
      const items = [];
      do {
        const parts = atom(level);
        if (!parts) return null;
        space();
        while (take(/\+/y)) {
          const more = atom(level);
          if (!more) return null;
          parts.push(...more);
          space();
        }
        items.push(parts);
      } while (take(/,/y));
      return items;
    };
    const expression = (level) => {
      const unary = take(/\s*-join\b/iy);
      const items = list(level);
      if (!items) return null;
      if (unary) return [join(items, [])];
      if (take(/-join\b/iy)) {
        const sep = atom(level);
        return sep && [join(items, sep)];
      }
      if (take(/-f\b/iy)) {
        const shape = items[0][0];
        const format = typeof shape === 'string' ? shape : shape?.soft;
        const values = list(level);
        if (!values || !format || items.length !== 1 || items[0].length !== 1 || /[$`]/.test(format)) return null;
        const parts = format.split(/\{(\d+)\}/);
        if (parts.length > 128 || parts.some((part, i) => i % 2 && !values[Number(part)])) return null;
        return [join(parts.map((part, i) => i % 2 ? values[Number(part)] : [part]), [])];
      }
      return items;
    };
    const assign = take(/\$(\w+)\s*=\s*/y);
    const create = !assign && take(/&\s*\(\s*\[scriptblock\]::Create\s*/iy);
    const value = assign && expression(0);
    const parts = assign ? value && value.length === 1 && value[0] : atom(0);
    if (!parts || (assign && !/^(?:[;\r\n]|$)/.test(src.slice(at, at + 1))) || (create && !take(/\s*\)/y))) return null;
    return { parts, end: at, prefix: assign ? assign[1].toLowerCase() + '=' : create ? 'Invoke-Expression' : '' };
  }

  /**
   * The simple commands of a shell text, pushed to `out`: their words with quotes and escapes taken off, the files they are
   * redirected from and to, and what they are handed on standard input. Each knows its pipeline, the loops it stands in and,
   * inside $( ), the command it is written into. With `inside`, reading stops at the ) that ends it. Answers where it stopped.
   * What is too much to read is thrown as { tooMuch }.
   */
  function readShell(src, out, run, at = 0, inside = false, scope = '', depth = 0, owner = null, sub = 0) {
    if (depth > 12) throw { tooMuch: 'shell command nested too deeply to read' };
    const native = run.shell !== 'sh';
    const bodies = []; // here-documents whose text starts on the next line
    const outer = [];
    const loops = [];
    let here = scope;
    let scopes = 0;
    let cases = 0;
    let ifs = 0;
    let maybe = false; // it stands behind && or ||
    let pipe = (run.ids += 1);
    let lastPipe = pipe;
    let cmd;
    let word;
    let goes; // where the next word goes when it follows a redirect
    let kind = {}; // of that redirect: >> and the number before it
    let joined = ''; // what stands between a command and the one before it
    const begin = () => {
      cmd = { words: [], from: [], to: [], stdin: [], scope: here, owner, sub, pipe, loops: loops.slice(), n: (run.ids += 1) };
      word = null;
      goes = '';
    };
    // `glob` is the word as a pattern in which what was quoted stands for itself, `raw` keeps its backslashes.
    const add = (text, quoted, raw = text) => {
      if (!word) word = { text: '', glob: '', raw: '', quoted: false, refs: [], dots: false };
      word.text += text;
      // At this point Bash has consumed its escapes. Any backslash left in a
      // Windows path separates folders, including the one just before a star.
      const part = windows || native ? text.replace(/\\/g, '/') : text;
      word.glob += quoted && !native ? escapeGlob(part) : part;
      word.raw += raw;
      word.quoted = word.quoted || quoted;
    };
    // A variable, or what a substitution gives, is filled in later: a mark holds its place.
    const refer = (ref, quoted, raw) => {
      add('', quoted);
      const mark = `\uE001${word.refs.length}\uE002`;
      word.refs.push({ ...ref, quoted });
      word.text += mark;
      word.glob += mark;
      word.raw += raw;
    };
    const endWord = () => {
      if (!word) return;
      if (/^(?:text|mark|tabbed mark)$/.test(goes)) cmd.something = cmd.handed = true; // <<<x and <<EOF
      if (goes === 'from' || goes === 'to') cmd[goes].push(goes === 'to' ? { ...word, ...kind } : word);
      else if (goes === 'text') cmd.stdin.push(word);
      else if (goes === 'mark' || goes === 'tabbed mark') bodies.push({ cmd, mark: word.text, plain: word.quoted, tabs: goes === 'tabbed mark' });
      else cmd.words.push(word);
      word = null;
      goes = '';
    };
    const endCommand = (mark = '') => {
      endWord();
      const some = cmd.words.length + cmd.from.length + cmd.to.length > 0 || Boolean(cmd.something);
      // ( … ) 2>&1 | this, ( … ) 2>/dev/null | this: what the group prints goes on all the same.
      const isBehind = Boolean(cmd.group) && cmd.words.length + cmd.from.length === 0 && cmd.to.every((w) => w.fd === 2);
      const flows = some && !isBehind;
      let lead = 0;
      while (lead < cmd.words.length && !cmd.words[lead].quoted && RESERVED_RE.test(cmd.words[lead].text)) lead += 1;
      const front = cmd.words.slice(0, lead).map((w) => w.text);
      const first = cmd.words[lead] ? cmd.words[lead].text : '';
      if (first === 'case') cases += 1;
      if (front.includes('esac')) cases -= 1;
      ifs += front.filter((w) => w === 'if').length - front.filter((w) => w === 'fi').length;
      for (const kindOf of [...front.filter((w) => /^(?:if|while|until|\{)$/.test(w)), ...(/^(?:for|select)$/.test(first) ? ['for'] : [])]) {
        loops.push((run.ids += 1));
        run.kinds.set(run.ids, kindOf);
      }
      cmd.loops = loops.slice();
      cmd.front = front;
      cmd.sure = !maybe && ifs === 0 && cases === 0 && loops.length === 0;
      for (const w of front) if (/^(?:fi|done|\})$/.test(w) && loops.length > 0) cmd.ends = loops.pop();
      cmd.then = mark;
      cmd.joined = joined;
      cmd.inCase = cases > 0;
      if (flows) joined = mark;
      if (flows) maybe = mark === '&&' || mark === '||';
      if (some) out.push(cmd);
      if (flows) lastPipe = cmd.pipe;
      const waits = !flows && mark === '\n' && cmd.piped; // the line ended on a |
      const piped = mark === '|' || waits;
      pipe = mark === '|' ? (flows ? cmd.pipe : lastPipe) : waits ? cmd.pipe : (run.ids += 1);
      const shut = flows ? '' : cmd.group;
      if (shut && !some) run.closed.set(shut, mark); // ( … ) && this
      begin();
      cmd.piped = piped;
      if (piped && shut) cmd.fed = shut; // ( … ) | this
    };
    const newScope = () => `${here}.${scopes += 1}`;
    // $( ), <( ), >( ), $(( )) or ` ` at `i`: the commands in it are read too. Answers where it ends and what it asked.
    const substitution = (text, i) => {
      if (text[i] === '`') {
        let end = i + 1;
        while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1;
        const code = text.slice(i + 1, end).replace(/\\([`\\$])/g, '$1');
        const old = (run.ids += 1);
        readShell(code, out, run, 0, false, newScope(), depth + 1, cmd, old);
        return { end, ref: { name: '', where: whereAsked(code), op: '', arg: '', sub: old } };
      }
      const numbers = text.startsWith('$((', i) ? arithmetic(text, i + 1) : -1;
      if (numbers !== -1) return { end: numbers, ref: { name: '', where: '', op: '', arg: '', sub: 0 } };
      const id = (run.ids += 1);
      const end = readShell(text, out, run, i + 2, true, newScope(), depth + 1, cmd, id);
      return { end, ref: { name: '', where: text[i] === '$' ? whereAsked(text.slice(i + 2, end)) : '', op: '', arg: '', sub: id } };
    };
    // (( … )): numbers, where << is no here-document. Only what is substituted into it is read. Answers its last ), or -1
    // when the two ( do not end together: then they are commands.
    const arithmetic = (text, i) => {
      run.sums = (run.sums || 0) + 1;
      if (run.sums > 200) return -1; // thousands of ( in a row
      let open = 0;
      let end = -1;
      for (let j = i; j < text.length && end === -1; j += 1) {
        if (text[j] === '(') open += 1;
        else if (text[j] === ')') {
          open -= 1;
          if (open === 1 && text[j + 1] === ')') end = j + 1;
          else if (open <= 1) return -1;
        }
      }
      for (let j = i; j < end; j += 1) if (text[j] === '`' || (text[j] === '$' && text[j + 1] === '(')) j = substitution(text, j).end;
      return end;
    };
    // Inside double quotes, and in a here-document whose end mark is bare, only \ $ and ` ` act. Without `keep` nothing is kept.
    const soft = (text, from, stop, keep) => {
      let i = from;
      for (; i < text.length && text[i] !== stop; i += 1) {
        if (text[i] === '`' && run.shell === 'pwsh') {
          if (keep) add(readQuoted(text.slice(i, i + 2), '', '"'), true);
          i += 1;
        } else if (text[i] === '\\' && !native) {
          i += 1;
          const next = text[i] || '';
          if (keep && next !== '\n') add(/["\\$`]/.test(next) ? next : `\\${next}`, true);
        } else if (text[i] === '`' || (text[i] === '$' && text[i + 1] === '(')) {
          const made = substitution(text, i);
          if (keep) refer(made.ref, true, '');
          i = made.end;
        } else if (text[i] === '$') {
          const got = variable(text, i, keep, true);
          i = got === -1 ? i : got;
          if (got === -1 && keep) add('$', true);
        } else if (keep) {
          add(text[i], true);
        }
      }
      return i;
    };
    const variable = (text, i, keep, quoted) => {
      const got = readVariable(text, i);
      if (!got) return -1;
      if (run.shell === 'pwsh') {
        const drive = /^\$\{([\w-]+):([\\/][^}]+)\}$/.exec(text.slice(i, i + got.length));
        if (drive) (cmd.drives ??= []).push({ drive: drive[1], file: drive[2] });
        if (got.ref.name && !/^PWD$/i.test(got.ref.name)) got.ref.name = got.ref.name.toLowerCase();
        else if (got.ref.name) got.ref.name = 'PWD';
      }
      if (/\$\(|`/.test(got.ref.arg)) soft(got.ref.arg, 0, '', false);
      if (keep) refer(got.ref, quoted, text.slice(i, i + got.length));
      return i + got.length - 1;
    };

    begin();
    let i = at;
    for (; i < src.length; i += 1) {
      const ch = src[i];
      const next = src[i + 1];
      if (run.shell === 'pwsh' && (ch === ',' || ch === '@' || ch === ')') && /^(?:start-process|saps|start)$/i.test(cmd.words[0]?.text)) {
        // Start-Process takes an array of arguments, then joins them with spaces.
        if (ch === ',' || (ch === ')' && cmd.array)) {
          endWord();
          if (ch === ')') cmd.array = false;
          continue;
        }
        if (ch === '@' && next === '(') {
          cmd.array = true;
          i += 1;
          continue;
        }
      }
      if (run.shell === 'pwsh' && !word) {
        if (ch === '@' && (next === '"' || next === "'") && /^@['"][ \t]*\r?\n/.test(src.slice(i, i + 256))) {
          const from = src.indexOf('\n', i) + 1;
          const end = src.indexOf('\n' + next + '@', from - 1);
          if (end !== -1) {
            const body = src.slice(from, end).replace(/\r$/, '');
            add(next === "'" ? body : '', true);
            if (next === '"') soft(body, 0, '', true);
            i = end + 2;
            continue;
          }
        }
        if (ch === '(' || (ch === '&' && next !== '&') || (ch === '$' && !cmd.words.length && /^\$\w+\s*=/.test(src.slice(i, i + 256)))) {
          const value = powerShellValue(src, i);
          if (value && (ch !== '&' || value.prefix)) {
            if (value.prefix) add(value.prefix, false);
            if (ch === '&') endWord();
            add('', true);
            for (const part of value.parts) {
              if (typeof part === 'string') add(part, true);
              else soft(part.soft, 0, '', true);
            }
            i = value.end - 1;
            continue;
          }
        }
      }
      if (ch === '\\' && !native) {
        i += 1;
        if (next !== '\n') add(next || '', true, `\\${next || ''}`);
      } else if ((ch === '`' && run.shell === 'pwsh') || (ch === '^' && run.shell === 'cmd' && next && !/[ \t]/.test(next))) {
        // PowerShell's ` and cmd's ^ take the next sign as it stands. At the end of a line the line goes on: Get-Content ` and .env below it.
        const end = next === '\n' ? 1 : next === '\r' && src[i + 2] === '\n' ? 2 : 0;
        if (!end) add(next || '', true, ch + (next || ''));
        else if (ch === '`') endWord();
        i += end || 1;
      } else if ((ch === "'" || ch === '"') && src.indexOf(ch, i + 1) === -1) {
        add(ch, true); // no end to it: not a quote (cmd.exe reads it's as it stands)
      } else if (ch === "'") {
        const end = src.indexOf("'", i + 1);
        add(src.slice(i + 1, end), true);
        i = end;
      } else if (ch === '"') {
        add('', true);
        i = soft(src, i + 1, '"', true);
      } else if (ch === '$' && next === "'") {
        let end = i + 2;
        while (end < src.length && src[end] !== "'") end += src[end] === '\\' ? 2 : 1;
        add(readEscapes(src.slice(i + 2, end)), true);
        i = end;
      } else if (ch === '$' && next === '"') {
        continue; // $"…" is a quote too
      } else if (ch === '`' || (ch === '$' && next === '(')) {
        const made = substitution(src, i);
        refer(made.ref, false, '');
        i = made.end;
      } else if (ch === '$' && /^\$(?:IFS(?!\w)|\{IFS(?!\w)[^}]*\})/.test(src.slice(i, i + 40))) {
        endWord();
        i += /^\$(?:IFS|\{IFS(?!\w)[^}]*\})/.exec(src.slice(i, i + 40))[0].length - 1;
      } else if (ch === '$') {
        const end = variable(src, i, true, false);
        if (end === -1) add('$', false);
        else i = end;
      } else if (ch === ' ' || ch === '\t' || ch === '\r') {
        endWord();
      } else if (ch === '#' && !word) {
        const eol = src.indexOf('\n', i);
        i = (eol === -1 ? src.length : eol) - 1;
      } else if (ch === '\n') {
        endCommand('\n');
        for (const body of bodies.splice(0)) {
          const start = i + 1;
          let line = start;
          let eol = i;
          while (line < src.length) {
            eol = src.indexOf('\n', line);
            if (eol === -1) eol = src.length;
            const text = src.slice(line, eol);
            if ((body.tabs ? text.replace(/^\t+/, '') : text) === body.mark) break;
            line = eol + 1;
          }
          const text = src.slice(start, Math.min(line, src.length));
          const kept = body.tabs ? text.replace(/^\t+/gm, '') : text;
          body.cmd.stdin.push({ text: kept, glob: escapeGlob(kept), raw: kept, quoted: true, refs: [], body: true, plain: body.plain });
          if (!body.plain) {
            if (/\$\(|`/.test(text)) run.isAskedInText = true; // whose command that is, is not noted
            soft(text, 0, '', false);
          }
          i = Math.max(i, Math.min(eol, src.length));
        }
      } else if (ch === '&' && next === '>') {
        endWord(); // &> file
      } else if (ch === '<' || ch === '>') {
        const numbered = word && !word.quoted && /^\d+$/.test(word.text) ? Number(word.text) : undefined;
        if (numbered !== undefined) word = null; // the 2 of 2>
        else endWord();
        kind = { more: ch === '>' && next === '>', fd: numbered === 1 ? undefined : numbered };
        if (next === '(') {
          const made = substitution(src, i);
          refer(made.ref, true, '');
          i = made.end;
        } else if (src.startsWith('<<<', i)) {
          i += 2;
          goes = 'text';
        } else if (src.startsWith('<<-', i)) {
          i += 2;
          goes = 'tabbed mark';
        } else if (src.startsWith('<<', i)) {
          i += 1;
          goes = 'mark';
        } else {
          if (cmd.words.length === 0) cmd.led = true; // > file else: whether a word behind a redirect is a keyword depends on the shell
          goes = ch === '<' && next !== '>' ? 'from' : 'to';
          while (src[i + 1] === '>' || src[i + 1] === '|') i += 1; // >> >| <>
          const same = /^&(?:\d+|-)/.exec(src.slice(i + 1, i + 12)); // 2>&1
          if (same) {
            i += same[0].length;
            goes = '';
            cmd.something = true;
            if (!/^&[12]$/.test(same[0])) cmd.copied = true; // >&9 and >&- can fail, and then the command does
          } else if (src[i + 1] === '&') {
            i += 1;
          }
        }
      } else if (ch === '(' && next === '(' && !word && cmd.words.every((w) => w.text === 'for' || RESERVED_RE.test(w.text)) && arithmetic(src, i) !== -1) {
        i = arithmetic(src, i);
        cmd.something = true; // (( … )) is a command and ends as its sum says
      } else if (ch === '(' && word && !word.quoted && /[*?\]./@+!]$/.test(word.glob) && /^\([^\s()]{1,80}\)/.test(src.slice(i, i + 90))) {
        // zsh: *(D) says which files a pattern takes, .(env|key) is a choice. bash: @(a|b), !(a) and the like.
        const said = /^\(([^\s()]+)\)/.exec(src.slice(i, i + 90))[1];
        const kind = word.glob.slice(-1);
        if (/[@+!]/.test(kind)) for (const key of ['text', 'glob']) word[key] = word[key].slice(0, -1);
        if (kind === '!') add('*', false);
        else if (/[./@+]/.test(kind) || said.includes('|')) add(`{${said.split('|').join(',')},${said.split('|')[0]}}`, false);
        word.dots = word.dots || said.includes('D') || kind === '!' || /(?:^|\|)\./.test(said);
        i += said.length + 1;
      } else if (ch === '(' && !word && cmd.words.length === 2 && /^(?:for|foreach|select)$/.test(cmd.words[0].text)) {
        add('in', false); // zsh: for f (a b) cat $f
        endWord();
        cmd.listed = true;
      } else if (ch === ')' && cmd.listed) {
        endCommand();
      } else if (ch === '(') {
        const list = word && ASSIGNS_RE.exec(word.text); // files=(a b)
        endCommand();
        outer.push(here);
        here = newScope();
        begin();
        if (list) cmd.list = list[1];
      } else if (ch === ')') {
        endCommand();
        if (inside && outer.length === 0 && cases === 0) return i; // with a case open, it ends a pattern
        const closed = outer.length > 0 ? here : '';
        if (outer.length > 0) here = outer.pop();
        begin();
        cmd.group = closed; // ( … ) > file
      } else if ((ch === '|' || ch === '&') && next === ch) {
        i += 1;
        endCommand(ch + ch);
      } else if (ch === ';' || ch === '&' || ch === '|') {
        endCommand(ch);
        if (ch === '|' && next === '&') i += 1; // |& hands on both outputs
      } else {
        add(ch, false);
      }
    }
    endCommand();
    return i;
  }

  // {a,b} opened up: every word the shell makes of one. {} and {a} stand for themselves.
  function openBraces(pattern, budget = { left: 20000, size: 20 * VALUE_MAX }) {
    for (let i = 0; i < pattern.length; i += 1) {
      if (pattern[i] === '\\') {
        i += 1;
        continue;
      }
      if (pattern[i] !== '{') continue;
      const row = /^\{(?:([A-Za-z])\.\.([A-Za-z])|(-?\d{1,4})\.\.(-?\d{1,4}))\}/.exec(pattern.slice(i, i + 16));
      if (row) {
        const [from, to] = row[1] ? [row[1].charCodeAt(0), row[2].charCodeAt(0)] : [Number(row[3]), Number(row[4])];
        const all = Array.from({ length: Math.min(Math.abs(to - from) + 1, 300) }, (_x, n) => from + (to < from ? -n : n)).map((n) => (row[1] ? String.fromCharCode(n) : String(n)));
        budget.left -= all.length;
        budget.size -= all.length * pattern.length;
        if (budget.left < 0 || budget.size < 0) throw { tooMuch: 'too many { } alternatives to read' };
        return all.flatMap((one) => openBraces(pattern.slice(0, i) + one + pattern.slice(i + row[0].length), budget));
      }
      const cuts = [i];
      let open = 0;
      for (let j = i; j < pattern.length; j += 1) {
        if (pattern[j] === '\\') j += 1;
        else if (pattern[j] === '{') open += 1;
        else if (pattern[j] === ',' && open === 1) cuts.push(j);
        else if (pattern[j] === '}' && (open -= 1) === 0) {
          if (cuts.length === 1) break;
          cuts.push(j);
          budget.left -= cuts.length;
          budget.size -= cuts.length * pattern.length;
          if (budget.left < 0 || budget.size < 0) throw { tooMuch: 'too many { } alternatives to read' };
          return cuts.slice(0, -1).flatMap((cut, k) => openBraces(pattern.slice(0, i) + pattern.slice(cut + 1, cuts[k + 1]) + pattern.slice(j + 1), budget));
        }
      }
    }
    return [pattern];
  }

  // A shell pattern as a test of a whole name: * ? [a-z] [!a-z] and \x. With `cross`, * also takes a slash; ** always does.
  const madePatterns = new Map(); // the same pattern is asked of many files
  function shellPattern(pattern, cross = false, fold = true) {
    const key = `${cross}${fold} ${pattern}`;
    if (!madePatterns.has(key)) madePatterns.set(key, makePattern(pattern, cross, fold));
    return madePatterns.get(key);
  }
  function makePattern(pattern, cross, fold) {
    const literal = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    let out = '';
    for (let i = 0; i < pattern.length; i += 1) {
      const ch = pattern[i];
      const set = ch === '[' ? /^\[([!^]?)(\]?(?:\\[\s\S]|\[:\w+:\]|[^\]\\])*)\]/.exec(pattern.slice(i)) : null;
      if (ch === '\\' && i + 1 < pattern.length) {
        i += 1;
        out += literal(pattern[i]);
      } else if (ch === '*') {
        let row = 1; // a longer row takes what two take, and as a RegExp of many stars it would never end
        while (pattern[i + row] === '*') row += 1;
        const folders = row % 2 === 0 && pattern[i + row] === '/';
        if (!folders || row > 2) out += cross || row > 1 ? '[\\s\\S]*' : '[^/]*';
        if (folders) out += '(?:[\\s\\S]*\\/)?';
        i += folders ? row : row - 1;
      } else if (ch === '?') {
        out += '[^/]';
      } else if (set) {
        let made = `[${set[1] ? '^' : ''}${set[2].replace(/\\([\s\S])/g, '$1').replace(/[\\\]^[]/g, '\\$&')}]`;
        try {
          if (set[2].includes('[:')) made = '[^/]';
          new RegExp(made);
        } catch {
          made = '[^/]';
        }
        out += made;
        i += set[0].length - 1;
      } else {
        out += literal(ch);
      }
    }
    return new RegExp(`^${out}$`, fold ? 'i' : '');
  }

  const hasPattern = (glob) => /[*?[]/.test(glob.replace(/\\[\s\S]/g, ''));
  const both = (a, b) => (a === false || b === false ? false : a && b ? true : undefined);
  const opposite = (a) => (a === undefined ? undefined : !a);
  const isMark = (word, text) => Boolean(word) && !word.quoted && word.text === text;
  // [[ -f a && ! -f b ]] is one question, which the reading of words has cut at its && and ||. It is put together where each part of it can be one: a
  // word, an option with a word, or two that are compared. A shell without [[ starts the parts as commands, and there is none of such a name.
  const isQuestion = (words) => {
    const [first, second, ...more] = isMark(words[0], '!') ? words.slice(1) : words;
    return Boolean(first) && (!second || (more.length === 0 ? !first.quoted && /^-[a-zA-Z]$/.test(first.text) : more.length === 1 && /^(?:==?|!=|=~|-(?:eq|ne|lt|le|gt|ge|nt|ot|ef))$/.test(second.text)));
  };
  const joinQuestions = (commands) => {
    const joined = [];
    for (let i = 0; i < commands.length; i += 1) {
      const c = commands[i];
      joined.push(c);
      if (!isMark(c.words[c.front.length], '[[')) continue;
      const parts = [c];
      const last = () => parts[parts.length - 1];
      const isEnded = () => isMark(last().words[last().words.length - 1], ']]');
      for (let next = commands[i + 1]; !isEnded() && /^(?:&&|\|\|)$/.test(last().then) && next && next.scope === c.scope && next.sub === c.sub; next = commands[i + parts.length]) parts.push(next);
      if (parts.length === 1 || !isEnded()) continue;
      if (!parts.every((part, n) => part.from.length + part.to.length === 0 && isQuestion(part.words.slice(n === 0 ? c.front.length + 1 : 0, part === last() ? -1 : undefined)))) continue;
      c.words = parts.flatMap((part, n) => [...(n === 0 ? [] : [{ text: parts[n - 1].then, glob: parts[n - 1].then, raw: parts[n - 1].then, quoted: false, refs: [], dots: false }]), ...part.words]);
      c.then = last().then;
      if (c.then === '|') c.pipe = last().pipe;
      i += parts.length - 1;
    }
    return joined;
  };
  /**
   * Which commands of a line never run, as far as that can be told before it runs. The line is read as the shell reads it: lists with &&, ||, ; and
   * &, pipes, { }, ( ), if … elif … else … fi and loops. At the first thing that is not one of these (a case, a function, a keyword out of place) the
   * reading ends, and nothing is said of what stands from there on.
   * What stands behind exit or return counts as run: a pipe, a bracket, a function or a redirect that fails can each make the shell go on.
   * `isQuiet` says of a command that it changes no file, `succeeds` how it ends: true, false, or undefined where nobody can tell. Files are only asked
   * about while nothing has run that could have changed them, and not beside another command, in a loop or in a pipe.
   * Gives the commands that never run, and for the first command behind && or || how the list in front of it ended.
   */
  const whatNeverRuns = (commands, closed, { isQuiet, succeeds }) => {
    const never = new Set();
    const before = new Map();
    const STOP = {};
    const stop = () => { throw STOP; };
    // The line as keywords, brackets, simple commands and the marks that end them.
    const tokens = [];
    let scope = '';
    const close = () => {
      tokens.push({ is: ')' });
      if (closed.has(scope)) tokens.push({ is: 'end', mark: closed.get(scope) });
      scope = scope.slice(0, scope.lastIndexOf('.'));
    };
    for (const c of commands) {
      if (c.sub !== 0) continue; // inside the $( ) of a command
      if (c.list) { // names=(a b): a part of the command before
        if (tokens.length > 0) tokens[tokens.length - 1] = { is: 'end', mark: closed.get(c.scope) ?? '' };
        continue;
      }
      while (c.scope !== scope && !c.scope.startsWith(`${scope}.`)) close();
      while (c.scope !== scope) {
        scope = c.scope.slice(0, (c.scope.indexOf('.', scope.length + 1) + 1 || c.scope.length + 1) - 1);
        tokens.push({ is: '(' });
      }
      const holdsMore = c.words.length > c.front.length || c.from.length + c.to.length > 0 || Boolean(c.something);
      for (const word of c.front) tokens.push({ is: c.led ? '?' : word });
      if (holdsMore) tokens.push({ is: c.words.length === c.front.length && (c.group || /^(?:\}|fi|done)$/.test(c.front[c.front.length - 1] || '')) ? 'redirect' : 'simple', c });
      if (holdsMore || c.then !== '') tokens.push({ is: 'end', mark: c.then }); // then ( … ): a keyword in front of a bracket ends nothing
    }
    while (scope !== '') close();
    let at = 0;
    const next = () => (tokens[at] ? tokens[at].is : 'eof');
    const take = (is) => (next() === is ? tokens[at++] : stop());
    const skipLines = () => { while (next() === 'end' && tokens[at].mark === '\n') at += 1; };
    // One list up to ; a new line or &: pipes with && and || between them.
    const readList = () => {
      const items = [];
      for (let op = ''; ;) {
        const item = { op, turned: false, pipe: [] };
        for (; next() === '!' || next() === 'time'; at += 1) if (next() === '!') item.turned = !item.turned;
        let mark;
        do {
          if (item.pipe.length > 0) skipLines();
          item.pipe.push(readOne());
          mark = next() === 'end' ? tokens[at++].mark : '';
        } while (mark === '|');
        items.push(item);
        if (mark !== '&&' && mark !== '||') return { items, mark };
        op = mark;
        skipLines();
      }
    };
    const readLists = (...closers) => {
      const lists = [];
      for (skipLines(); !closers.includes(next()); skipLines()) {
        if (lists.length > 0 && lists[lists.length - 1].mark === '') stop(); // f() { … }: no mark between them
        lists.push(readList());
      }
      return lists;
    };
    const readOne = () => {
      const { is, c } = tokens[at++] || stop();
      const node = { is, c, redirect: null };
      if (is === 'simple') {
        const word = c.words[c.front.length] && !c.words[c.front.length].quoted ? c.words[c.front.length].text : '';
        if (/^(?:case|coproc|function|repeat|foreach)$/.test(word)) stop();
        if (!/^(?:for|select)$/.test(word)) return node;
        node.is = 'loop';
        if (!/^[;\n]$/.test(take('end').mark)) stop();
        skipLines();
        node.parts = [];
      } else if (is === '{' || is === '(') {
        node.body = readLists(is === '{' ? '}' : ')');
        at += 1;
      } else if (is === 'while' || is === 'until') {
        node.is = 'loop';
        node.parts = [readLists('do')];
      } else if (is === 'if') {
        node.branches = [];
        do {
          at += node.branches.length > 0 ? 1 : 0;
          const asks = readLists('then');
          take('then');
          node.branches.push({ asks, then: readLists('elif', 'else', 'fi') });
        } while (next() === 'elif');
        node.other = next() === 'else' ? take('else') && readLists('fi') : null;
        take('fi');
      } else {
        stop();
      }
      if (node.is === 'loop') {
        take('do');
        node.parts.push(readLists('done'));
        take('done');
      }
      if (next() === 'redirect') node.redirect = tokens[at++].c;
      return node;
    };
    // What the line does, from the left. `runs` is true, false or undefined for something that runs perhaps, `calm` is false beside another command.
    const places = new Map(commands.map((c, i) => [c, i]));
    const lastLoud = commands.reduce((last, c, i) => (isQuiet(c) ? last : i), -1);
    let stirred = false; // a file may have changed
    let seen = 0;
    const listsOf = (node) => [node.body, node.other, ...(node.parts || []), ...(node.branches || []).flatMap((one) => [one.asks, one.then])].filter(Boolean);
    const leaves = (node) => [...(node.c ? [node.c] : []), ...listsOf(node).flat().flatMap((list) => list.items).flatMap((item) => item.pipe).flatMap(leaves), ...(node.redirect ? [node.redirect] : [])];
    // The commands in $( ) up to here have run as well, but for those of a command that is left out.
    const pass = (c, isLeft) => {
      const isOf = (one) => Boolean(one.owner) && (one.owner === c || isOf(one.owner));
      for (; seen <= places.get(c); seen += 1) {
        const one = commands[seen];
        if (one === c) continue;
        if (isLeft && isOf(one)) never.add(one);
        else if (one.sub !== 0 && !isQuiet(one)) stirred = true;
      }
    };
    const leave = (node) => {
      for (const c of leaves(node)) {
        pass(c, true);
        never.add(c);
      }
    };
    const run1 = (node, runs, calm) => {
      if (node.is === 'simple') {
        pass(node.c, false);
        const value = succeeds(node.c, calm && !stirred);
        if (!isQuiet(node.c)) stirred = true;
        return value;
      }
      let value;
      if (node.is === 'loop') {
        if (node.c) pass(node.c, false);
        for (const part of node.parts) runLists(part, undefined, false);
      } else if (node.is === 'if') {
        let asked = true; // whether the reading comes to this condition
        for (const { asks, then } of node.branches) {
          const holds = runLists(asks, both(runs, asked), calm);
          const end = runLists(then, both(runs, both(asked, holds)), calm);
          if (both(asked, holds)) value = end;
          asked = both(asked, opposite(holds));
        }
        const end = node.other ? runLists(node.other, both(runs, asked), calm) : true;
        if (asked) value = end;
      } else {
        value = runLists(node.body, runs, calm);
      }
      if (node.redirect) {
        pass(node.redirect, false);
        if (!isQuiet(node.redirect)) stirred = true;
        if (node.redirect.from.length + node.redirect.to.length > 0 || node.redirect.copied) value = undefined;
      }
      return value;
    };
    const runList = ({ items, mark }, runs, calm) => {
      const end = leaves(items[items.length - 1].pipe.slice(-1)[0]).pop();
      const isCalm = calm && (mark !== '&' || lastLoud <= places.get(end)); // beside what follows, which can change what it asks
      let value;
      for (const { op, turned, pipe } of items) {
        const goes = op === '' ? runs : both(runs, op === '&&' ? value : opposite(value));
        if (op !== '') before.set(leaves(pipe[0])[0], value);
        if (goes === false) {
          pipe.forEach(leave);
          continue;
        }
        // In a pipe files are asked about only beside commands that change none.
        const ends = pipe.map((node) => run1(node, goes, isCalm && pipe.every((one) => one === node || leaves(one).every(isQuiet))));
        const own = pipe.length > 1 ? undefined : turned ? opposite(ends[0]) : ends[0]; // a pipe ends as its last command does, or as pipefail says
        value = op === '' || value === (op === '&&') ? own : own === (op === '||') ? own : undefined;
      }
      return mark === '&' ? true : value; // if this & then: to have been started counts as a success
    };
    const runLists = (lists, runs, calm) => lists.reduce((_value, list) => runList(list, runs, calm), undefined);
    try {
      for (skipLines(); next() !== 'eof'; skipLines()) {
        const list = readList();
        if (list.mark === '' && next() !== 'eof') stop();
        runList(list, true, true);
      }
    } catch (err) {
      if (err !== STOP) throw err;
    }
    return { never, before };
  };

  // The paths a word with * ? or [ ] in it opens to, looked up folder by folder as a shell does.
  function matchingPaths(cwd, glob, dotted) {
    // Parse the root before splitting. Otherwise C: becomes a child of cwd.
    if (windows) glob = windowsPath(glob, true);
    const root = windows ? path.parse(glob).root : glob.startsWith('/') ? '/' : '';
    let found = [root ? hPath.resolve(cwd, root) : cwd];
    for (const part of glob.slice(root.length).split('/').filter((p) => p && p !== '.')) {
      const next = [];
      const test = hasPattern(part) ? shellPattern(part) : null;
      for (const dir of found) {
        if (!test) {
          next.push(hPath.join(dir, part.replace(/\\([\s\S])/g, '$1')));
          continue;
        }
        if (part === '**') {
          next.push(dir);
          for (const file of filesUnder(dir, () => true, false)) {
            if (file.tooMany) break;
            next.push(hPath.dirname(file.abs));
          }
          continue;
        }
        let names = [];
        try {
          names = hFs.readdirSync(dir);
        } catch {
          // not a folder
        }
        for (const name of names) {
          if (test.test(name) && (dotted || !name.startsWith('.') || /^\\?\./.test(part))) next.push(hPath.join(dir, name));
        }
      }
      found = Array.from(new Set(next));
    }
    return found.filter((file) => hFs.existsSync(file));
  }

  function isFolder(abs) {
    return once('folder', abs, () => {
      try {
        return hFs.statSync(abs).isDirectory();
      } catch {
        return false;
      }
    });
  }

  // Every file under a folder. `enter(name)` says whether the command goes into a folder of that name, `links` whether it
  // follows linked ones. Past the budget it yields `tooMany`: what was not looked at is not clean.
  function* filesUnder(absRoot, enter, links, ms = FOLDER_TIME_MAX_MS) {
    const queue = [{ abs: absRoot, rel: '' }];
    const been = new Set();
    const until = Date.now() + ms;
    let seen = 0;
    while (queue.length > 0) {
      const dir = queue.shift();
      let entries;
      try {
        if (links) {
          const real = windows ? pathKey(realPath(dir.abs)) : hFs.realpathSync(dir.abs);
          if (been.has(real)) continue;
          been.add(real);
        }
        entries = hFs.readdirSync(dir.abs, { withFileTypes: true });
      } catch {
        continue;
      }
      if (!entries.some(({ name }) => name.length === 9 && name.toLowerCase() === 'guards.md')) withoutPolicy.add(dir.abs);
      const above = dir.abs.endsWith(hPath.sep) ? dir.abs : dir.abs + hPath.sep; // path.join takes the name apart, a hundred thousand times over
      for (const entry of entries) {
        seen += 1;
        if (seen > FOLDER_FILES_MAX || (seen % 1000 === 0 && Date.now() > until)) {
          yield { tooMany: true };
          return;
        }
        const file = {
          abs: above + entry.name,
          rel: dir.rel ? `${dir.rel}/${entry.name}` : entry.name,
          name: entry.name,
          link: entry.isSymbolicLink(),
          through: Boolean(dir.link || dir.through), // below a linked folder
        };
        if (entry.isDirectory() || (links && file.link && isFolder(file.abs))) {
          if (enter(entry.name, file.rel)) queue.push(file);
        } else {
          yield file;
        }
      }
    }
  }

  // The files git lists under a folder, or null when it is in no repository. A repository inside it is listed too.
  const listings = new Map(); // rg a; rg b: the same list is asked for once
  function listedByGit(absRoot, args, depth = 0, folders = []) {
    const question = [absRoot, depth, ...args, '', ...folders].join('\0');
    if (!listings.has(question)) listings.set(question, listedNow(absRoot, args, depth, folders));
    return listings.get(question);
  }
  function listedNow(absRoot, args, depth, folders) {
    let raw;
    try {
      raw = hExecFileSync('git', ['-c', 'safe.directory=*', '-c', 'core.fsmonitor=false', ...(folders.length > 0 ? ['--literal-pathspecs'] : []), '-C', absRoot, 'ls-files', '-z', ...args, ...(folders.length > 0 ? ['--', ...folders] : [])], {
        encoding: 'utf8',
        maxBuffer: 256 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 6000,
        env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
      });
    } catch {
      return null;
    }
    const inner = [];
    try {
      const modules = hFs.readFileSync(hPath.join(absRoot, '.gitmodules'), 'utf8');
      for (const m of modules.matchAll(/^\s*path\s*=\s*(.+?)\s*$/gm)) if (folders.length === 0 || folders.some((one) => m[1].startsWith(`${one}/`))) inner.push(`${m[1]}/`);
    } catch {
      // no submodules
    }
    const files = [];
    for (const rel of [...raw.split('\0').filter(Boolean), ...inner]) {
      if (!rel.endsWith('/')) files.push(rel);
      else if (!args.includes('--directory') && depth < 5) for (const f of listedByGit(hPath.join(absRoot, rel), args, depth + 1) || []) files.push(rel + f); // one by one: a call takes no hundred thousand arguments
    }
    return files;
  }

  const LISTED = ['--cached', '--others', '--exclude-standard'];
  const IGNORED = ['--others', '--ignored', '--exclude-standard', '--directory']; // a folder that is ignored whole stands there as one entry

  // What listedByGit says of many folders, in one go: git takes some 40 ms to start, and packages/* can be hundreds of folders. It gives
  // none for a repository of its own and for a folder git lists nothing in. Those are asked one by one.
  function listedInEach(cwd, folders, ignoredToo) {
    const each = new Map();
    const near = folders.filter((abs) => !hFs.existsSync(hPath.join(abs, '.git'))).map((abs) => hPath.relative(cwd, abs).replace(/\\/g, '/')).filter((rel) => rel !== '' && !/^(?:\.\.(?:\/|$)|\/|[A-Za-z]:)/.test(rel));
    if (near.length < 4) return each;
    const sorted = (args) => {
      const held = new Map(near.map((rel) => [pathKey(rel), []]));
      for (let i = 0; i < near.length; i += 200) {
        const all = listedByGit(cwd, args, 0, near.slice(i, i + 200));
        if (!all) return null;
        for (const file of all) for (let at = file.lastIndexOf('/', file.length - 2); at > 0; at = file.lastIndexOf('/', at - 1)) held.get(pathKey(file.slice(0, at)))?.push(file.slice(at + 1));
      }
      return held;
    };
    const listed = sorted(LISTED);
    const ignored = listed && ignoredToo ? sorted(IGNORED) : null;
    for (const rel of near) {
      const key = pathKey(rel);
      if (!listed || listed.get(key).length > 0) each.set(hPath.resolve(cwd, rel), { listed: listed && listed.get(key), ignored: (ignored && ignored.get(key)) || [] });
    }
    return each;
  }

  // What git says, as fields, or null when it says nothing. That there is no such revision, or no repository, is an answer (`missing` for
  // exit 1 of rev-parse -q and config --get). When it did not answer in time, or said too much, gitSlow says so. Never over the network.
  let gitUntil;
  const gitRoots = new Map(); // folder -> the top of its repository: asked once a call
  let gitSlow = false;
  const gitSaid = new Map(); // git checkout -- packages/* asks for the same file once for every folder
  function askGit(absRoot, args, short = false, missing = null) {
    const question = [absRoot, short, ...args].join('\0');
    if (!gitSaid.has(question)) {
      const before = gitSlow;
      gitSlow = false;
      gitSaid.set(question, { said: askGitNow(absRoot, args, short, 'missing'), slow: gitSlow });
      gitSlow = before;
    }
    const { said, slow } = gitSaid.get(question);
    if (slow) gitSlow = true;
    return said === 'missing' ? missing : said && [...said];
  }
  function askGitNow(absRoot, args, short, missing) {
    if (short) gitUntil ??= Date.now() + 2600;
    const timeout = short ? Math.min(gitUntil - Date.now(), short === true ? 2600 : short) : 6000;
    if (timeout <= 0) {
      gitSlow = true;
      return null;
    }
    try {
      const raw = hExecFileSync('git', ['-c', 'safe.directory=*', '-c', 'core.fsmonitor=false', '-C', absRoot, ...args], {
        encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout, maxBuffer: (short ? 8 : 64) * 1024 * 1024,
        env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '', GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' },
      });
      const lines = raw.split('\0', short ? 64_002 : undefined);
      if (!short || lines.length <= 64_001) return lines.filter(Boolean);
      gitSlow = true;
    } catch (err) {
      if (err.signal || err.code === 'ETIMEDOUT' || err.code === 'ENOBUFS') gitSlow = true;
      else if (err.status === 1) return missing;
    }
    return null;
  }

  // Options after which git prints from commits that cannot be named here.
  const WIDE_RE = /^--(?:stdin|bisect|merge|alternate-refs|single-worktree|(?:exclude-hidden|interdiff|range-diff)(?:=.*)?)$/;
  // Options whose value may stand in the next word and that do not change which files are printed.
  const TAKES_RE = /^(?:-[OIlU]|--(?:date|encoding|output|format|unified|(?:src|dst|line)-prefix|inter-hunk-context|output-indicator-(?:new|old|context)|ws-error-highlight|diff-algorithm|anchored|word-diff-regex|ignore-matching-lines|skip-to|rotate-to|stat-(?:width|name-width|graph-width|count)))$/;
  // The same for format-patch: where the patches go, their numbers, and what the mails say.
  const MAIL_RE = /^(?:-[ov]|--(?:output-directory|start-number|reroll-count|suffix|subject-prefix|signature(?:-file)?|in-reply-to|to|cc|add-header|base|creation-factor|filename-max-length|cover-from-description|description-file))$/;
  // git show HEAD:src/a.js, git show :a.js: one file as it was, judged by its name like any other. Not :(top)src, :!src, :/words, and not the
  // colon in HEAD^{/fix: x} or HEAD@{10:20}.
  const isBlob = (word) => /^(?:[^-:][^:]*:.|:(?:\d:)?[^/!^(:])/.test(word.replace(/\{[^}]*\}/g, ''));

  // Ask only for the names of the files whose lines a command would print. Never pass an output file or a program. An option that is not
  // known here is left out: those that change which files are printed are listed.
  function patchNames(dir, sub, words, relative, most = 0) {
    const dash = words.indexOf('--');
    const paths = dash < 0 ? [] : words.slice(dash);
    const flags = dash < 0 ? words : words.slice(0, dash);
    const stash = sub === 'stash' && flags[0] === 'show';
    const args = stash ? ['stash', 'show'] : /^diff(?:-tree|-files|-index)?$/.test(sub) ? [sub] : ['log', '--format='];
    if (sub === 'diff-tree') args.push('-r', '--no-commit-id');
    if (sub === 'show') args.push('--no-walk', '--cc');
    if (sub === 'reflog' || (sub === 'stash' && !stash)) args.push('-g', '--first-parent');
    if (sub === 'stash' && !stash) args.push('refs/stash');
    if (sub === 'format-patch') args.push('--no-merges');
    if (sub === 'fast-export') args.push('--full-history', '-m', '--root');
    if (sub === 'range-diff') {
      // Each range can exclude commits from the other, so walk them separately.
      const given = flags.filter((w) => !w.startsWith('-'));
      const both = /^(.*?)\.\.\.(.*)$/.exec(given[0] || '');
      const pairs = given.length === 3 ? [given[0] + '..' + given[1], given[0] + '..' + given[2]] : given.length === 1 && both ? [(both[2] || 'HEAD') + '..' + (both[1] || 'HEAD'), (both[1] || 'HEAD') + '..' + (both[2] || 'HEAD')] : given;
      if (pairs.length !== 2 || pairs.some((w) => !w.includes('..'))) return null;
      const ranges = pairs.map((range) => patchNames(dir, 'log', [range, ...paths], relative));
      return ranges.every(Boolean) ? ranges.flat() : null;
    }
    if (sub === 'request-pull') {
      const refs = flags.filter((w) => w !== '-p');
      if (refs.length < 2 || refs.length > 3 || refs.some((w) => w.startsWith('-'))) return null;
      return patchNames(dir, 'diff', [refs[0] + '...' + (refs[2] || 'HEAD').split(':')[0], '--'], relative);
    }
    args.push('--name-status', '-z', relative || '--no-relative', '--no-ext-diff', '--no-textconv');
    const refs = [];
    let blobs = 0;
    const skip = sub === 'stash' || (sub === 'reflog' && flags[0] === 'show');
    for (let i = skip ? 1 : 0; i < flags.length; i += 1) {
      const word = flags[i];
      if (TAKES_RE.test(word) || (sub === 'format-patch' && MAIL_RE.test(word))) {
        i += 1;
        continue;
      }
      if (word.startsWith('-') && word.includes(UNKNOWN)) continue; // a filter whose value is not written out: asked without it
      // How the patch looks, not which files are in it: -wI 'item.key', --word-diff-regex='e.key', --src-prefix=a/
      if (PATCH_LOOKS_RE.test(word)) {
        i += word.startsWith('--') ? (word.includes('=') ? 0 : 1) : word.endsWith('I') ? 1 : 0;
        continue;
      }
      if (!word.startsWith('-')) {
        if (sub === 'show' && isBlob(word)) blobs += 1;
        else {
          refs.push(args.length);
          args.push(word);
        }
      } else if (!(word === '-n' && sub === 'format-patch') && /^(?:-n|-S|-G|--max-count|--skip|--since|--until|--before|--after|--author|--committer|--grep|--grep-reflog|--diff-filter|--find-object)$/.test(word) && i + 1 < flags.length) {
        const value = flags[++i];
        if (!value.includes(UNKNOWN)) args.push(word.startsWith('--') ? word + '=' + value : word + value);
      } else if ((word === '-u' && stash) || /^-(?:n?\d+|[SG].+|[mwbicgEFPRr]|[MC][0-9%]*)$/.test(word)
        || /^--(?:cached|staged|merge-base|all|branches|tags|remotes|first-parent|follow|no-merges|merges|root|reverse|include-untracked|only-untracked|ignore-all-space|ignore-space-change|ignore-blank-lines|pickaxe-all|pickaxe-regex)$/.test(word)
        || /^--(?:reflog|walk-reflogs|boundary|not|invert-grep|all-match|basic-regexp|extended-regexp|perl-regexp|fixed-strings|regexp-ignore-case|cc|dd|remerge-diff|no-renames|full-history|topo-order|date-order|author-date-order)$/.test(word)
        || /^--(?:no-walk|ancestry-path|find-renames|find-copies)(?:=.*)?$/.test(word)
        || /^--(?:full-diff|left-right|left-only|right-only|cherry|cherry-pick|cherry-mark|simplify-by-decoration|simplify-merges|dense|sparse|show-pulls|remove-empty|(?:min|max)-parents=\d+)$/.test(word)
        || /^--(?:max-count|skip|since|until|after|before|author|committer|grep|diff-filter|branches|tags|remotes|exclude|diff-merges|glob|grep-reflog|find-object)=/.test(word)) {
        args.push(word);
      } else if (WIDE_RE.test(word)) return null;
    }
    if (blobs > 0 && refs.length === 0) return [];
    // A lone revision means "since then" to format-patch, except with a count or --root.
    if (sub === 'format-patch' && refs.length === 1 && !args[refs[0]].includes('..') && !args.some((a) => /^(?:-n?\d+|--max-count=|--root$)/.test(a))) args[refs[0]] += '..HEAD';
    // A rename can show both files. --name-only loses the old name and --no-renames changes --diff-filter.
    const raw = askGit(dir, [...args, ...paths], most || (args[0] === 'log' && sub !== 'show' && !flags.some((w) => /^-[SG]/.test(w)) ? 1500 : true)); // a history too long to walk in this time is asked for in parts
    if (!raw) return null;
    const names = new Set();
    for (let i = 0; i < raw.length;) {
      const status = raw[i++];
      if (!/^[ACDMRTUXB]+\d*$/.test(status)) return null;
      if (/^[RC]\d+$/.test(status)) names.add(raw[i++]);
      if (i >= raw.length) return null;
      names.add(raw[i++]);
    }
    return [...names];
  }

  // The files a sed script reads and writes and the commands it runs: r, R, w, W, the w flag of s, and e.
  function sedFiles(script) {
    const found = [];
    const n = script.length;
    let i = 0;
    const skipTo = (stop) => {
      while (i < n && script[i] !== stop) i += script[i] === '\\' ? 2 : 1;
      i += 1;
    };
    const restOfLine = () => {
      const from = i;
      while (i < n && script[i] !== '\n') i += 1;
      return script.slice(from, i).trim();
    };
    for (let turn = 0; i < n && turn < 5000; turn += 1) {
      for (;;) {
        while (i < n && /[\s;{}!,0-9$~+]/.test(script[i])) i += 1; // line numbers, ranges, blocks
        if (script[i] === '/') {
          i += 1;
          skipTo('/');
          while (/[IM]/.test(script[i] || '')) i += 1;
        } else if (script[i] === '\\' && i + 1 < n) {
          const stop = script[i + 1];
          i += 2;
          skipTo(stop);
        } else {
          break;
        }
      }
      const verb = script[i];
      if (verb === undefined) break;
      i += 1;
      if (verb === 's' || verb === 'y') {
        const stop = script[i];
        i += 1;
        skipTo(stop);
        skipTo(stop);
        const made = script.slice(script.lastIndexOf(stop, i - 2) + 1, i - 1);
        while (verb === 's' && i < n && /[gpIiMme0-9]/.test(script[i])) {
          if (script[i] === 'e') found.push(['e', made.replace(/\\([\s\S])/g, '$1')]);
          i += 1;
        }
        if (verb === 's' && script[i] === 'w') {
          i += 1;
          const file = restOfLine();
          if (file) found.push(['w', file]);
        }
      } else if (/[rRwW]/.test(verb)) {
        const file = restOfLine().replace(/\s*[;}]+\s*$/, '');
        if (file) found.push([/w/i.test(verb) ? 'w' : 'r', file]);
      } else if (verb === 'e') {
        found.push(['e', restOfLine()]);
      } else if (/[aic]/.test(verb)) {
        restOfLine();
      } else if (/[btT:]/.test(verb)) {
        while (i < n && !/[;\n}]/.test(script[i])) i += 1;
      }
    }
    return found;
  }

  const folderPolicies = new Map();
  // The policy that holds in a folder of the repository, with its deny_paths ready to test.
  function policyInFolder(repoRootReal, rel) {
    if (!folderPolicies.has(rel)) {
      const dir = hPath.resolve(repoRootReal, rel);
      const relative = hPath.relative(repoRootReal, dir);
      const inside = relative !== '..' && !relative.startsWith('..' + hPath.sep) && !hPath.isAbsolute(relative);
      const own = rel === '' || (inside && policiesIn(repoRootReal, dir).length > 0);
      if (own) {
        const eff = collectPolicyForTarget(repoRootReal, rel ? `${rel}/x` : 'x');
        const tests = eff.piiRedaction.denyPaths.map((pat) => ({ pat, re: compilePathGlob(pat, { deny: true }) }));
        // Most patterns are about one name, in any folder: **/.env, *.pem. Put together they are one question, asked of a name before
        // anything else. It says yes at least as often as the patterns do, so a no is safe and a yes goes to the patterns themselves.
        const nameIn = (pat) => {
          const name = /^(?:\*\*\/)?([^/]+)$/.exec(pat.replace(/\\/g, '/'));
          return name && name[1] !== '**' ? name[1] : null;
        };
        const asText = (name) => [...name].map((ch) => (ch === '*' ? '[^/]*' : ch === '?' ? '[^/]' : ch.replace(/[.+^${}()|[\]\\/]/g, '\\$&'))).join('');
        let names = null;
        let others = tests;
        const named = tests.filter(({ pat }) => nameIn(pat) !== null);
        try {
          if (named.length > 0) names = new RegExp(`^(?:${named.map(({ pat }) => asText(nameIn(pat))).join('|')})$`, 'iu');
          others = tests.filter(({ pat }) => nameIn(pat) === null);
        } catch {
          names = null; // a name no pattern can be made of: each is asked by itself
        }
        folderPolicies.set(rel, { eff, tests, names, others });
      } else {
        folderPolicies.set(rel, policyInFolder(repoRootReal, rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : ''));
      }
    }
    return folderPolicies.get(rel);
  }

  // The arguments of grep and rg: flags, name patterns in their order, files they are told to read, and what they search.
  function searchArgs(words, valued, longNames) {
    const s = { flags: [], values: [], globs: [], files: [], roots: [] };
    const rest = [];
    let patternGiven = false;
    const took = (given, value) => {
      const name = longNames.includes(given) ? given : longNames.find((n) => given.length > 3 && n.startsWith(given)) || given;
      s.flags.push(name);
      if (value.text) s.values.push({ name, value: value.text });
      if (/^(?:-e|--regexp|-f|--file)$/.test(name)) patternGiven = true;
      if (/^(?:-g|--glob|--iglob|--include|--exclude|--exclude-dir)$/.test(name)) s.globs.push({ name, value: value.text });
      if (/^--ignore(?:-dir)?$/.test(name)) s.globs.push({ name, value: `!${value.text}` }); // ag, ack
      if (/^(?:-f|--file|--ignore-file|--exclude-from)$/.test(name)) s.files.push(value);
      if (/^(?:-d|--directories)$/.test(name) && value.text === 'recurse') s.flags.push('--recursive');
    };
    const none = { text: '', glob: '', raw: '' };
    const from = (word, n) => ({ ...word, text: word.text.slice(n), glob: word.text.slice(n).replace(/[\\*?[\]{},]/g, '\\$&'), raw: word.raw.slice(n) });
    for (let i = 1; i < words.length; i += 1) {
      const w = words[i];
      if (w.text === '--') {
        rest.push(...words.slice(i + 1));
        break;
      }
      if (w.text.startsWith('--')) {
        const eq = w.text.indexOf('=');
        if (eq !== -1) {
          took(w.text.slice(0, eq), from(w, eq + 1));
        } else if (valued.has(w.text) || (w.text.length > 3 && longNames.some((n) => valued.has(n) && n.startsWith(w.text)))) {
          i += 1;
          took(w.text, words[i] || none);
        } else {
          took(w.text, none);
        }
      } else if (w.text.startsWith('-') && w.text.length > 1) {
        for (let j = 1; j < w.text.length; j += 1) {
          const name = `-${w.text[j]}`;
          if (!valued.has(name)) {
            took(name, none);
          } else {
            if (j + 1 < w.text.length) took(name, from(w, j + (w.text[j + 1] === '=' ? 2 : 1)));
            else took(name, words[(i += 1)] || none);
            break;
          }
        }
      } else {
        rest.push(w);
      }
    }
    s.all = rest;
    s.roots = patternGiven ? rest : rest.slice(1);
    return s;
  }

  const GREP_LONG = ['--recursive', '--dereference-recursive', '--include', '--exclude', '--exclude-dir', '--exclude-from', '--directories', '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--devices', '--label'];
  const GREP_VALUED = new Set(['-e', '-f', '-m', '-A', '-B', '-C', '-d', '-D', ...GREP_LONG.slice(2)]);
  const RG_VALUED = new Set(['-e', '-f', '-m', '-A', '-B', '-C', '-g', '-t', '-T', '-j', '-M', '-r', '-E', '-d', '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--glob', '--iglob', '--type', '--type-not', '--type-add', '--threads', '--max-columns', '--max-filesize', '--replace', '--encoding', '--max-depth', '--maxdepth', '--sort', '--sortr', '--color', '--colors', '--engine', '--ignore-file', '--pre', '--pre-glob', '--ignore', '--ignore-dir', '--path-separator', '--context-separator']);

  // The globs of one of rg's file types, from rg itself; null when it is not there to ask.
  let typeList = null;
  function rgTypeGlobs(type) {
    if (typeList === null) {
      try {
        typeList = hExecFileSync('rg', ['--no-config', '--type-list'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 });
      } catch {
        typeList = '';
      }
    }
    const line = typeList.split('\n').find((l) => l.startsWith(`${type}:`));
    return line ? line.slice(type.length + 1).split(',').map((g) => g.trim()) : null;
  }

  // One glob of rg against a path beside the working folder. Without a slash in it, it is a name at any depth.
  function rgGlob(glob, rel, orFolder) {
    if (windows) glob = glob.replace(/\\/g, '/');
    return openBraces(glob).some((one) => {
      const clean = one.replace(/\/+$/, '');
      const test = shellPattern(clean.replace(/^\/+/, ''), false, true);
      const parts = rel.split('/');
      const paths = orFolder ? parts.map((_p, n) => parts.slice(0, n + 1).join('/')) : [rel];
      return paths.some((p) => test.test(clean.includes('/') ? p : p.slice(p.lastIndexOf('/') + 1)));
    });
  }

  const FIND_TAKES_ONE_RE = /^-(?:i?name|i?path|i?wholename|i?regex|i?lname|x?type|size|[acm]time|[acm]min|newer\w*|[ac]newer|perm|user|group|uid|gid|fstype|inum|links|samefile|used|maxdepth|mindepth|printf|fprint0?|fls|regextype)$/;

  // find's words after the folders, as a tree of its tests and actions.
  function readFind(words) {
    let at = 0;
    const text = () => (words[at] ? words[at].text : undefined);
    const one = () => {
      const t = text();
      at += 1;
      if (t === '!' || t === '-not') return { op: 'not', a: one() };
      if (t === '(') {
        const inner = list();
        at += 1;
        return inner;
      }
      if (/^-(?:exec|execdir|ok|okdir)$/.test(t)) {
        const from = at;
        while (at < words.length && text() !== ';' && !(text() === '+' && words[at - 1].text === '{}')) at += 1;
        at += 1;
        return { op: 'exec', run: words.slice(from, at - 1) };
      }
      if (t === '-fprintf') at += 2;
      if (FIND_TAKES_ONE_RE.test(t || '')) at += 1;
      return { op: t || '-true', value: words[at - 1] ? words[at - 1].text : '' };
    };
    const all = () => {
      let a = one();
      while (at < words.length && !/^(?:\)|,|-o|-or)$/.test(text())) {
        if (/^-(?:a|and)$/.test(text())) at += 1;
        a = { op: 'and', a, b: one() };
      }
      return a;
    };
    const either = () => {
      let a = all();
      while (/^-(?:o|or)$/.test(text() || '')) {
        at += 1;
        a = { op: 'or', a, b: all() };
      }
      return a;
    };
    const list = () => {
      let a = either();
      while (text() === ',') {
        at += 1;
        a = { op: ',', a, b: either() };
      }
      return a;
    };
    return words.length > 0 ? list() : { op: '-true' };
  }

  // What find does with one file: 1 the tests may hold, 2 they may not, 3 either (a size or a date is not looked up).
  function askFind(node, file, done, sure = true) {
    const { op } = node;
    if (op === 'and') {
      const a = askFind(node.a, file, done, sure);
      return a === 2 ? 2 : (a & 2) | askFind(node.b, file, done, sure && a === 1);
    }
    if (op === 'or') {
      const a = askFind(node.a, file, done, sure);
      return a === 1 ? 1 : (a & 1) | askFind(node.b, file, done, sure && a === 2);
    }
    if (op === ',') {
      askFind(node.a, file, done, sure);
      return askFind(node.b, file, done, sure);
    }
    if (op === 'not') {
      const a = askFind(node.a, file, done, sure);
      return ((a & 1) << 1) | (a >> 1);
    }
    if (op === 'exec') {
      done.runs.push(node.run);
      return 3;
    }
    if (op === '-delete') done.deletes = true;
    if (/^-(?:print0?|ls)$/.test(op)) done.prints = true;
    if (op === '-prune' && sure) done.pruned = true;
    if (/^-(?:delete|print0?|ls|prune|true|depth|follow|xdev|mount|maxdepth|mindepth|daystart|noleaf|regextype)$/.test(op)) return 1;
    if (op === '-false') return 2;
    if (op === '-empty' && file.size) return file.size() === null ? 3 : file.size() === 0 ? 1 : 2;
    if (/^-i?name$/.test(op)) return shellPattern(node.value, true, op === '-iname').test(file.name) ? 1 : 2;
    if (/^-i?(?:path|wholename)$/.test(op)) return shellPattern(node.value, true, op.startsWith('-i')).test(file.printed) ? 1 : 2;
    if (/^-i?regex$/.test(op)) {
      const test = textTest([node.value], { basic: !file.extended, fold: op === '-iregex', whole: true });
      return !test ? 3 : test(file.printed) ? 1 : 2;
    }
    if (op === '-type') return node.value.split(',').some((kind) => kind === (file.folder ? 'd' : file.link ? 'l' : 'f')) ? 1 : 2;
    return 3;
  }

  // Calls that only read the file they are given, with what may stand after the name.
  const ONLY_READS = [
    [/\bopen\s*\(\s*$/, /^\s*(?:,\s*(?:mode\s*=\s*)?["']r[bt]?["']\s*)?(?:,\s*encoding\s*=\s*["'][\w-]*["']\s*)?\)/],
    [/\b(?:readFileSync|readFile|readTextFileSync|readTextFile|file_get_contents)\s*\(\s*$/, /^\s*(?:,[^()]*)?\)/],
    [/\b(?:require|File\.read|File\.readlines|IO\.read)\s*\(?\s*$/, /^\s*(?:\)|$|[;\n.])/],
    [/\b(?:readdirSync|readdir|existsSync|statSync|listdir|exists|isfile|isdir|glob)\s*\(\s*$/, /^\s*(?:,[^()]*)?\)/],
    [/\bPath\s*\(\s*$/, /^\s*\)\s*\.\s*read_(?:text|bytes)\b/],
  ];

  // PowerShell. Comparisons, the cmdlets that only say something, and the switches that take no word with them.
  const PS_COMPARES_RE = /^-[ic]?(?:eq|ne|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)$/i;
  const PS_LEAVES_OUT_RE = /^-[ic]?(?:ne|not(?:like|match|contains|in))$/i;
  const PS_SAYS_RE = /^(?:write-(?:host|output|verbose|warning|error|information|debug)|read-host|throw)$/i;
  const PS_SWITCH_RE = /^-(?:simplematch|casesensitive|quiet|list|allmatches|notmatch|raw|noemphasis|force|nonewline|passthru|recurse|whatif|confirm|append|noclobber)$/i;
  const PS_PICKS_RE = /(?:^|[\s)}\]'"])-[ic]?(?:eq|like|match|in)\s+@?\(?\s*(?:(["'])[^"'\n]*\1\s*,\s*)*$/i;
  // In front of a quote and behind it. `held`: the text may still go into a command around it, Get-Content ('x' -replace 'x','.env').
  const PS_TEXTS = [
    { front: /(?:^|[\s)}\]'"])-[ic]?(?:ne|not(?:like|match|contains|in)|contains|split)\s+@?\(?\s*(?:(["'])[^"'\n]*\1\s*,\s*)*$/i },
    // Where-Object { $_.Name -eq '.env' } picks the file: a text only as long as no command behind it takes what was picked.
    { front: PS_PICKS_RE, back: /^(?![\s\S]*(?:\b(?:get-(?:content|item)|gc|cat|type|gi|select-string|sls|(?:copy|move|remove|rename|invoke)-item|cpi|cp|copy|mi|mv|move|ri|rm|del|erase|rni|ii|(?:set|add|clear)-content|sc|ac|clc|import-\w+|compress-archive|foreach-object|start-process|readall\w+|openread|opentext|streamreader|node|python\d?|git|tar|curl)\b|%\s*\{|&\s*\$))/i, held: true },
    { front: /(?:^|[;{}(\n])\s*(?:get-content|gc|cat|type)\s[^|;\n]*\|\s*(?:where-object|where|\?)\s*\{[^|;\n{}]*\s-[ic]?(?:eq|like|match|in)\s+(?:(["'])[^"'\n]*\1\s*,\s*)*$/i, back: /^(?![\s\S]*\b(?:get-(?:content|item)|gc|cat|type|gi|select-string|sls|(?:copy|move|remove|rename|invoke)-item|cpi|cp|copy|mi|mv|move|ri|rm|del|erase|rni|ii|import-\w+|compress-archive|start-process|readall\w+|openread|opentext|streamreader|node|python\d?|git|tar|curl)\b)/i, held: true },
    { front: /-[ic]?replace\s+(?:(["'])[^"'\n]*\1\s*,\s*)?$/i, held: true },
    { front: /\.(?:Replace|Contains|StartsWith|EndsWith|IndexOf|LastIndexOf|Split|Trim|TrimStart|TrimEnd|Equals)\s*\(\s*(?:(["'])[^"'\n]*\1\s*,\s*)?$/i, held: true },
    { front: /\b(?:select-string|sls)\s+(?:-(?:simplematch|casesensitive|quiet|list|allmatches|notmatch|raw|noemphasis)\s+)*$/i, back: /^(?![^|;\n]*\s-pattern\b)/i },
    { front: /(?:^|[|;&{}(\n])\s*(?:git|grep|rg|findstr|gh|npm|pnpm|yarn|dotnet|cargo|go|jq)\s[^|;&\n(){}]*$/i }, // its words are judged as the command's
    { front: /\s-pattern\s+(?:(["'])[^"'\n]*\1\s*,\s*)*$/i },
    { front: /(?:^|[|;{}(\n])\s*(?:write-(?:host|verbose|warning|error|information|debug)|read-host|throw)\b[^|;\n(){}]*$/i },
    { front: /(?:^|[|;{}(\n])\s*(?:(?:set|add)-content|sc|ac)\b[^|;\n(){}]*\s-value\s+@?\(?\s*(?:(["'])[^"'\n]*\1\s*,\s*)*$/i },
    { front: /(?:^|[|;{}(\n])\s*(?:(?:set|add)-content|sc|ac)\s+(?:-(?:literal)?path\s+)?(?:"[^"\n]*"|'[^'\n]*'|[^\s"'|;(){}-][^\s"'|;(){}]*)\s+(?:-(?:nonewline|force|passthru)\s+|-encoding\s+[\w-]+\s+)*(?:(["'])[^"'\n]*\1\s*,\s*)*$/i },
    { front: /(?:^|[;{}(\n])\s*(?:(?:write-output|echo)\s+)?(?:(["'])[^"'\n]*\1\s*,\s*)*$/i, back: /^(?:\s*,\s*(["'])[^"'\n]*\1)*\s*\|\s*(?:out-file|(?:set|add)-content|sc|ac|tee-object|out-null|out-host|write-host|clip|set-clipboard)\b/i },
  ];
  // A here-string without its text. With `code` what stands in $( ) stays.
  const blankAround = (text, code) => {
    let out = '';
    let open = 0;
    for (let i = 0; i < text.length; i += 1) {
      if (code && open === 0 && text[i] === '$' && text[i + 1] === '(') {
        open = 1;
        out += '$(';
        i += 1;
      } else {
        if (open > 0 && text[i] === '(') open += 1;
        else if (open > 0 && text[i] === ')') open -= 1;
        out += open > 0 || text[i] === '\n' ? text[i] : ' ';
      }
    }
    return out;
  };
  // Whether one of the brackets that are still open here belongs to a command or to a call that opens a file.
  const isHeld = (before) => {
    let open = 0;
    for (let i = before.length - 1; i >= 0; i -= 1) {
      if (before[i] === ')') open += 1;
      else if (before[i] === '(' && open > 0) open -= 1;
      else if (before[i] === '(') {
        const lead = before.slice(0, i);
        const [, word] = /(?:^|[|;{}(\n])\s*&?\s*([a-z][\w.-]*)\s[^|;{}()\n]*$/i.exec(lead) || [];
        if (/(?:::\w+|\bNew-Object\s+[\w.]+)\s*$/i.test(lead) || (word && !/^(?:if|elseif|while|until|switch|foreach|for|return)$/i.test(word) && !PS_SAYS_RE.test(word))) return true;
      }
    }
    return false;
  };
  const SILENT_RE = /^(?:echo|printf|read|mapfile|readarray|for|foreach|select|case|cd|chdir|pushd|popd|set-location|export|local|declare|typeset|readonly|unset|alias|unalias|set|shopt|setopt|shift|return|exit|break|continue|true|false|:|sleep|wait|kill|let|seq|date|pwd|hash|umask|ulimit)$/;
  const RUNNER_RE = /^(?:watch|parallel|nohup|tmux|screen|concurrently|nodemon|entr|hyperfine|expect|unbuffer|at|batch|su|doas|sudo|time|timeout|env|xargs)$/; // a text they are given is a command
  const LOOKER_RE = /^(?:gh|glab|code|cursor|open|xdg-open|start|vale|yamllint|actionlint|shellcheck|markdownlint|markdownlint-cli2|markdown-link-check|lychee|ajv|taplo|jsonlint|cspell|codespell|misspell|typos|proselint|alex|pandoc|glow|mdcat|difft|delta|bat|batcat|hexyl|cloc|tokei|scc|claude|codex|gemini|opencode|aider|dig|drill|host|nslookup|whois|ping6?|traceroute6?|tracepath|mtr|nc|ncat|telnet|nmap|ssh|autossh)$/;
  const PIPES_OBJECTS_RE = /^(?:select-string|sls|get-content|gc|ri|mi|rni|cpi|sc|clc|ac|(?:remove|move|rename|copy|set|clear|add)-(?:item|content))$/i; // PowerShell: what is piped in are the files themselves
  const COUNTER_RE = /^(?:wc|cksum|md5|md5sum|shasum|sha[0-9]*sum)$/;
  // The options that take a key or a certificate to sign in with: it is used, never printed.
  const GENERIC_KEY_RE = /^--(?:private-key|key-file|identity-file|ssh-key(?:-file)?|client-key|client-cert(?:ificate)?|cert-file|ca-file|ca-cert(?:ificate)?|tls-?(?:cert|key)(?:-file)?|ssl-?(?:cert|key))$/;
  const NO_OUTPUT_O_RE = /^(?:ssh|scp|sftp|autossh|sshfs|yq|jq|gojq|kubectl|oc|gh|aws|ps|rsync|mount|ansible|ansible-playbook|lsblk)$/; // -o is no output file for these
  const PRINTS_NAMES_RE = /^(?:echo|printf|ls|file|realpath|readlink|stat|basename|dirname|du|wc)$/;
  const keyFlags = (head) => (/^(?:ssh|scp|sftp|autossh)$/.test(head) ? /^-[io]$/ : head === 'rsync' ? /^(?:-e|--rsh)$/ : head === 'openssl' ? /^-(?:CAfile|CApath|cert|key|certfile|CAkey|CA|signkey|inkey)$/ : head === 'curl' ? /^(?:-E|--(?:proxy-)?(?:cert|key)|--cacert)$/ : head === 'wget' ? /^--(?:certificate|private-key|ca-certificate)$/ : null);
  const SECRET_NAME_RE = /(?:\.env|\.pem|\.key|\.p12|\.pfx|id_(?:rsa|ed25519|ecdsa|dsa))/i;
  const HUMAN = '(ask a person: an agent may not change the policy, its hook or the agent settings)';
  const VALUES_MAX = 1000;
  const GAP = '\uE003'; // where the shell splits what a variable without quotes gave
  // What stands around a file name that is only asked about, compared or printed.
  const ASKS_ONLY = [
    [/\b(?:print|console\.log)\s*\(\s*$/, /^\s*,/],
    [/\b(?:existsSync|exists|is_?file|is_?dir|lexists|accessSync|access|l?statSync|l?stat|getsize|file_exists|basename|dirname|extname|(?:starts|ends)_?with|includes|index_?of|Test-Path)\s*\(?\s*$/i, /^\s*(?:$|[),;\s])/],
    [/(?:\b(?:console\.\w+|print|puts|say|Write-(?:Host|Output))|\.write(?:ln)?)\s*\(?\s*$/, /^\s*(?:$|[);\n])/],
    [/(?:[=!]==?|(?<!\bfor\s+[\w$]{1,40}(?:\s*,\s*[\w$]{1,40}){0,3}\s+)\bin)\s*$/, /^/],
    [/^/, /^\s*(?:(?:not\s+)?in\b|[=!]==?)/],
    [/\bPath\s*\(\s*$/, /^\s*\)\s*\.\s*(?:exists|is_file|is_dir|is_symlink|stat|name|suffix|stem|parent)\b/],
    [/\bignore_patterns\s*\((?:[^()]*,)?\s*$/, /^/],
    [/\.(?:include|member)\?\s*\(?\s*$/, /^/],
    [/(?<!\bos\s{0,3})\.(?:replace|replaceAll|endswith|endsWith|startswith|startsWith|split|rsplit|strip|lstrip|rstrip|count|find|index|indexOf|removesuffix|removeprefix|sub|gsub|match|matchAll|search|findall|finditer|fullmatch|compile|scan|includes|test)\s*\(\s*\(?\s*(?:(?:["'][^"'\n]{0,80}["']|\/(?:[^\/\\\n]|\\.){1,80}\/[a-z]{0,6})\s*,\s*)*$/, /^/],
  ];
  // What stands in a one-line program besides its calls. `stored`: the texts it keeps, Python's """…""" and a template literal of
  // several lines, in which nothing is code of its own. `lists`: its lists of texts. `isData` says of a name in quotes that the
  // program only lists, stores or compares it: SKIP = {'.git', '.env'} is asked, for f in ['.env']: goes through it.
  function readProgram(text, python, readString) {
    const runs = /\b(?:eval|exec\w*|system|popen|spawn\w*|run|call|check_\w+|getoutput|getstatusoutput|sh|shell)\s*\(\s*\[?\s*[rbfu]{0,2}$/i;
    const blocks = Array.from(text.matchAll(python ? /("""|''')[\s\S]*?\1/g : /`(?:[^`\\]|\\[\s\S])*`/g)).filter((m) => m[0].includes('\n') || (python && /\.write(?:_text)?\(\s*$/.test(text.slice(Math.max(0, m.index - 40), m.index))));
    const isRun = (m) => runs.test(text.slice(Math.max(0, m.index - 40), m.index));
    const stored = blocks.filter((m) => !isRun(m));
    const isStored = (at) => stored.some((m) => m.index < at && at < m.index + m[0].length && (python || !/\$\{[^}]*$/.test(text.slice(m.index, at))));
    const lists = [];
    const open = [];
    for (let i = 0; i < text.length && text.length < 200000; i += 1) {
      const ch = text[i];
      const last = open[open.length - 1];
      if (/["'`]/.test(ch)) {
        const mark = python && text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
        let k = i + mark.length;
        while (k < text.length && !text.startsWith(mark, k) && (mark.length === 3 || ch === '`' || text[k] !== '\n')) k += text[k] === '\\' ? 2 : 1;
        if (text.startsWith(mark, k)) {
          if (last) last.words.push(readString(text.slice(i + mark.length, k), i));
          i = k + mark.length - 1;
        }
      } else if ((python && ch === '#') || (!python && ch === '/' && text[i + 1] === '/')) {
        const end = text.indexOf('\n', i);
        i = end === -1 ? text.length : end;
      } else if ('[{('.includes(ch)) {
        open.push({ from: i, plain: ch === '{' || !/[\w$)\]]/.test(text[i - 1] || ''), mixed: false, words: [] }); // open('.env') and x['.env'] are no lists
      } else if (')]}'.includes(ch)) {
        const one = open.pop();
        if (one && one.plain && one.words.length > 0) lists.push({ ...one, to: i });
        if (open.length > 0) open[open.length - 1].plain = false;
      } else if (last && !/[\s,]/.test(ch)) {
        if (/[\w.*]/.test(ch)) last.mixed = true;
        else last.plain = false;
      }
    }
    const literal = (word) => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Whether the program goes through what a name holds, or hands it on.
    const goesOn = (word, rest) => {
      const it = literal(word);
      const leavesOut = /skip|ignor|exclu|omit|except|den(?:y|ied)|block|forbid|secret|sensitive|hidden|private/i.test(word);
      return new RegExp(`\\bfor\\s*\\(?\\s*(?:(?:const|let|var)\\s+)?[([{]?\\s*[\\w$]+(?:\\s*,\\s*[\\w$]+)*\\s*[)\\]}]?\\s+(?:in|of)\\s+[\\w$.([\\]'"]*(?<![\\w$])${it}(?![\\w$])(?!['"]?\\]?\\s*\\.\\s*(?:includes|has))`
        + `|(?<![\\w$])${it}['"]?\\]?\\s*\\??\\.\\s*(?!(?:includes|has|indexOf|index|count|length|size|add|append|push|update|extend|include|member|contains|issubset|union|intersection|difference|copy|concat)\\b)[A-Za-z]`
        + `|(?<![\\w$])${it}['"]?\\]?\\s*\\[|\\*${it}(?![\\w$])|\\.\\.\\.\\s*[\\w$.]*(?<![\\w$])${it}(?![\\w$])|=\\s*[\\w$.]*(?<![\\w$])${it}\\s*(?:[;\\n]|$)`
        + `${leavesOut ? '' : `|(?<![\\w$])(?!(?:set|frozenset|tuple|list|len|sorted|print|str|any|all|isinstance|repr|type|Set|dumps?|stringify|update|extend|union|difference|join|write\\w*)\\b)[\\w$]+\\s*\\((?:[^()\\n]*,)?\\s*${it}\\s*[,)]`}`).test(rest);
    };
    const once = (word) => (text.match(new RegExp(`(?<![\\w$])${literal(word)}(?![\\w$])`, 'g')) || []).length < 2;
    const isAsked = ({ from, to }) => {
      let before = text.slice(Math.max(0, from - 200), from);
      let after = text.slice(to + 1, to + 80);
      const wrapped = before.replace(/\b(?:new\s+)?(?:set|Set|frozenset|tuple|list|sorted|Object\.freeze)\s*\(\s*$/, '');
      if (wrapped !== before) [before, after] = [wrapped, after.replace(/^\s*,?\s*\)/, '')];
      if (/^\s*\.\s*(?:includes|indexOf|has|some|every|index|count|include\?|member\?)/.test(after)) return true;
      if (/\bin\s*$/.test(before)) return !/\bfor\s+[\w$,\s()]{1,80}\s+in\s*$/.test(before);
      const named = /(?:^|[;{(,\n]|\b(?:const|let|var)\s)\s*([\w$.'"[\]]*[\w$])['"]?\]?\s*(?::\s*[\w$[\], .|<>]+)?\s*(?:[|+]?=|:)\s*$/.exec(before);
      if (!named || /^\s*[\w$]+\s*(?:,\s*[\w$]+\s*)+=\s*$/.test(before.slice(before.lastIndexOf('\n') + 1))) return false; // a, b = ['.env', 'x']
      return !goesOn(/[\w$]+$/.exec(named[1])[0], `${text.slice(0, from)} ${text.slice(to + 1)}`);
    };
    const known = new Map();
    const isData = (at, end) => {
      if (isStored(at)) return true;
      const list = lists.filter(({ from, to }) => from < at && at < to).sort((a, b) => b.from - a.from)[0];
      if (list) {
        if (!known.has(list)) known.set(list, isAsked(list));
        return known.get(list);
      }
      const before = text.slice(Math.max(0, at - 200), at - 1);
      if (!/^\s*(?:[,;)\]}\n]|$)/.test(text.slice(end + 1, end + 40))) return false; // more is made of it
      const added = /([\w$]+)['"]?\]?\s*\.\s*(?:append|add|push|unshift)\s*\(\s*$/.exec(before); // lines.append('.env')
      if (added) return !goesOn(added[1], text);
      const key = /["']([\w-]+)["']\s*:\s*$/.exec(before) || /[\w$\])]\s*(?:\[\s*["']([\w-]+)["']\s*\]|\.([\w$]+))\s*=\s*$/.exec(before); // {"file_path": ".env"}, d['env_file'] = '.env'
      return Boolean(key) && once(key[1] || key[2] || key[3]);
    };
    return { isStored, isData, lists, handed: blocks.filter(isRun).map((m) => readString(m[0].slice(python ? 3 : 1, python ? -3 : -1), m.index)) };
  }

  // The languages a one-line program is written in, by the command that runs it. '' is PowerShell.
  const familyOf = (lang) => (/^(?:i?python|pypy)/.test(lang) ? 'python' : /^(?:ruby|irb|rails)/.test(lang) ? 'ruby' : /^[mng]?awk/.test(lang) ? 'awk' : /^(?:perl|raku|php|lua|julia|elixir|iex|osascript|R|Rscript)/.test(lang) ? lang : lang ? 'js' : 'pwsh');

  // What a text in quotes says once its escapes are read, as that language reads them: "\x2eenv", ".\env" in JavaScript, "\N{FULL STOP}env" in Python.
  function readQuoted(word, lang, quote) {
    const it = familyOf(lang);
    if (!word.includes(it === 'pwsh' ? '`' : '\\')) return word;
    if (quote === "'" && it === 'pwsh') return word;
    if (quote === "'" && /^(?:ruby|perl|raku|php)$/.test(it)) return word.replace(/\\([\\'])/g, '$1');
    if (it === 'pwsh') return word.replace(/`u\{([\da-fA-F]{1,6})\}|`([\s\S])/g, (_m, hex, one) => (hex ? String.fromCodePoint(Math.min(parseInt(hex, 16), 0x10ffff)) : { n: '\n', r: '\r', t: '\t', 0: '\0', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v' }[one] || one));
    const text = it !== 'perl' ? word : word.replace(/\\([LU])([\s\S]*?)(?:\\E|$)/g, (_m, how, body) => (how === 'L' ? body.toLowerCase() : body.toUpperCase())).replace(/\\[EQ]/g, '');
    const plain = { js: 'bfnrtv', python: 'abfnrtv', ruby: 'abefnrstv', perl: 'abefnrt', awk: 'abfnrtv', php: 'efnrtv', lua: 'abfnrtv' }[it] || 'abefnrtv';
    const signs = { a: '\x07', b: '\b', e: '\x1b', f: '\f', n: '\n', r: '\r', s: ' ', t: '\t', v: '\v' };
    return text.replace(/\\(?:N\{([^}]{1,80})\}|[xuo]\{([\da-fA-F]{1,8})\}|x([\da-fA-F]{1,2})|u([\da-fA-F]{4})|U([\da-fA-F]{8})|(\d{1,3})|(\r?\n|[\s\S]))/g, (all, name, braced, hex, short, long, digits, one) => {
      const code = (digit, base) => (digit <= 0x10ffff ? String.fromCodePoint(digit) : base);
      if (name) {
        const letter = /^LATIN (SMALL|CAPITAL) LETTER ([A-Z])$/i.exec(name);
        if (letter) return /^s/i.test(letter[1]) ? letter[2].toLowerCase() : letter[2].toUpperCase();
        if (/^U\+[\da-fA-F]{1,6}$/.test(name)) return code(parseInt(name.slice(2), 16), all);
        const digit = 'ZERO ONE TWO THREE FOUR FIVE SIX SEVEN EIGHT NINE'.split(' ').indexOf(name.toUpperCase().replace(/^DIGIT /, ''));
        return digit !== -1 ? String(digit) : { 'FULL STOP': '.', PERIOD: '.', SOLIDUS: '/', SLASH: '/', 'LOW LINE': '_', 'HYPHEN-MINUS': '-' }[name.toUpperCase()] || all;
      }
      if (braced) return code(parseInt(braced, all[1] === 'o' ? 8 : 16), all);
      if (hex || short) return code(parseInt(hex || short, 16), all);
      if (long) return it === 'js' ? `U${long}` : code(parseInt(long, 16), all);
      if (digits) {
        if (it === 'lua') return code(Number(digits), all);
        const octal = /^[0-7]+/.exec(digits);
        return octal ? code(parseInt(octal[0], 8) & 255, all) + digits.slice(octal[0].length) : digits;
      }
      if (/\n$/.test(one)) return /^(?:js|python|ruby|awk)$/.test(it) ? '' : one;
      if (plain.includes(one)) return signs[one];
      return /^(?:python|php)$/.test(it) && !/[\\'"$]/.test(one) ? all : one; // these two keep the backslash of an escape they do not know
    });
  }

  // The words of a program: its texts in quotes, names, numbers and signs, from one place to another; null when a quote does not end, so that
  // it is not that language. `apart` takes the notes and the regular expressions, in which a quote is no quote: /* don't */, /"/g.
  function wordsOf(text, lang, from = 0, to = text.length, apart = []) {
    const it = familyOf(lang);
    const isNote = (i) => (it === 'js' ? text.startsWith('//', i) : it === 'lua' ? text.startsWith('--', i) : (text[i] === '#' && text[i - 1] !== '$') || (it === 'php' && text.startsWith('//', i)));
    // Where a regular expression that starts here ends, or 0. It may hold a quote of its own: /"/g, s/"//.
    const pastRegex = (i, last) => {
      const made = it === 'perl' && /^(?:m|qr|s|tr|y)(?=\/)/.exec(text.slice(i, i + 3));
      const free = !last || (last.kind === 'sign' ? !/^[)\]}]$/.test(last.word) : last.kind === 'name' && /^(?:return|typeof|case|in|of|if|unless|while|until|when|and|or|not|split|grep)$/.test(last.word));
      if (!made && (text[i] !== '/' || !free || !/^(?:js|ruby|perl|awk)$/.test(it))) return 0;
      let k = i + (made ? made[0].length : 0);
      for (let parts = made && /^(?:s|tr|y)$/.test(made[0]) ? 2 : 1; parts > 0; parts -= 1) {
        let set = false;
        for (k += 1; k < text.length && text[k] !== '\n' && (set || text[k] !== '/'); k += 1) {
          if (text[k] === '\\') k += 1;
          else if (text[k] === '[') set = true;
          else if (text[k] === ']') set = false;
        }
        if (text[k] !== '/') return 0;
      }
      return k + 1 + /^[a-z]*/.exec(text.slice(k + 1, k + 12))[0].length;
    };
    const found = [];
    const depth = [];
    for (let i = from; i < to && found.length < 20000;) {
      const rest = text.slice(i, Math.min(to, i + 400));
      const space = /^[^\S\n]+/.exec(rest);
      if (space) {
        i += space[0].length;
        continue;
      }
      const isBlock = /^(?:js|php)$/.test(it) && rest.startsWith('/*');
      if (isBlock || isNote(i)) {
        const end = text.indexOf(isBlock ? '*/' : '\n', i + 1);
        const next = end === -1 ? to : end + (isBlock ? 2 : 0);
        apart.push({ from: i, to: next });
        i = next;
        continue;
      }
      const past = pastRegex(i, found[found.length - 1]);
      if (past) {
        apart.push({ from: i, to: past, regex: true });
        found.push({ kind: 'regex', from: i, to: past });
        i = past;
        continue;
      }
      const words = it === 'ruby' && /^%w([[({<])([^\])}>]*)[\])}>]/.exec(rest);
      if (words) {
        found.push({ kind: 'list', list: words[2].trim().split(/\s+/), from: i, to: i + words[0].length });
        i += words[0].length;
        continue;
      }
      const prefix = it === 'python' ? /^[rbfuRBFU]{0,2}(?=["'])/.exec(rest) : null;
      const at = i + (prefix ? prefix[0].length : 0);
      const ch = text[at];
      if (ch === '"' || ch === "'" || (ch === '`' && it === 'js')) {
        const mark = it === 'python' && text.startsWith(ch.repeat(3), at) ? ch.repeat(3) : ch;
        let k = at + mark.length;
        let braces = 0;
        const inLine = mark.length === 1 && ch !== '`' && /^(?:js|python|lua|awk)$/.test(it); // such a text ends on its line
        const holds = ch === '`' ? '${' : it === 'ruby' && ch === '"' ? '#{' : prefix && /f/i.test(prefix[0]) ? '{' : '';
        while (k < to && (braces > 0 || !text.startsWith(mark, k)) && !(inLine && text[k] === '\n')) {
          if (text[k] === '\\' && it !== 'pwsh') k += 1;
          else if (holds === '{' && braces === 0 && text.startsWith('{{', k)) k += 1;
          else if (holds && (text.startsWith(holds, k) || (braces > 0 && text[k] === '{'))) {
            braces += 1;
            k += text.startsWith(holds, k) ? holds.length - 1 : 0;
          } else if (braces > 0 && text[k] === '}') braces -= 1;
          k += 1;
        }
        if (inLine && (k >= to || text[k] === '\n')) { // no text: an apostrophe in something that is not read here
          found.push({ kind: 'sign', word: ch, from: i, to: at + 1 });
          i = at + 1;
          continue;
        }
        if (k >= to) return null; // a quote that does not end: this is not read as that language
        found.push({ kind: 'text', from: i, to: k + mark.length, body: [at + mark.length, k], quote: ch, how: prefix ? prefix[0].toLowerCase() : '' });
        i = k + mark.length;
        continue;
      }
      const word = /^(?:[$@]?[A-Za-z_][\w$]*|0[xX][\da-fA-F]+|0[bB][01]+|0[oO][0-7]+|\d+|\+=|\.=|\.\.=?|<>|==|=>|=~|:=|::|&&|\|\||[\s\S])/.exec(rest)[0];
      if (/^[([{]$/.test(word)) depth.push(word);
      else if (/^[)\]}]$/.test(word)) depth.pop();
      if (word !== '\n' || !/^[([]$/.test(depth[depth.length - 1] || '')) found.push({ kind: /^[$@]?[A-Za-z_]/.test(word) ? 'name' : /^\d/.test(word) ? 'number' : 'sign', word, from: i, to: i + word.length });
      i += word.length;
    }
    return found;
  }

  // The texts a program puts together from texts that stand in it: "." + "env", ".%s" % "env", ["." , "env"].join(""), `.${"env"}`,
  // chr(46) + "env", a = "."; open(a + "env"). Gives the program with each of them written out, and where they stand, or null when it
  // joins none. What it gets from anywhere else (an argument, a file, a loop) stays as it is.
  function writeOut(text, lang) {
    if (text.length > 60000) return null;
    const it = familyOf(lang);
    const joiner = { perl: '.', php: '.', raku: '~', lua: '..', julia: '*', elixir: '<>', iex: '<>', osascript: '&' }[it] || '+';
    const beside = /^(?:python|ruby|awk)$/.test(it);
    const split = (from, to) => wordsOf(text, lang, from, to);
    const vars = new Map();
    const most = (value) => (typeof value === 'string' && value.length > 4096 ? null : value);
    // A text in quotes, with what stands in ${…}, #{…}, f"{…}" or $name in it when that is a text too.
    const said = (one) => {
      const raw = text.slice(one.body[0], one.body[1]);
      if (/r/.test(one.how) && !/f/.test(one.how)) return raw;
      const open = one.quote === '`' && it === 'js' ? /\$\{/ : it === 'ruby' && one.quote === '"' ? /#\{/ : /f/.test(one.how) ? /\{(?!\{)/ : /^(?:perl|php)$/.test(it) && one.quote === '"' ? /(?<!\\)\$\{?[A-Za-z_]\w*\}?/ : null;
      if (!open || !open.test(raw)) return readQuoted(raw, lang, one.quote);
      let out = '';
      let left = raw;
      let at = one.body[0];
      for (let m = open.exec(left); m; m = open.exec(left)) {
        out += readQuoted(left.slice(0, m.index), lang, one.quote);
        const start = at + m.index + m[0].length;
        if (/^(?:perl|php)$/.test(it)) {
          const value = vars.get(`$${m[0].replace(/[${}]/g, '')}`);
          if (typeof value !== 'string') return null;
          out += value;
          left = left.slice(m.index + m[0].length);
          at = start;
          continue;
        }
        const inside = split(start, one.body[1]);
        const end = inside && valueAt(inside, 0);
        if (!end || typeof end.value !== 'string' || !inside[end.next] || inside[end.next].word !== '}') return null;
        out += end.value;
        left = text.slice(inside[end.next].to, one.body[1]);
        at = inside[end.next].to;
      }
      return out + readQuoted(left, lang, one.quote);
    };
    let deep = 0;
    const given = (list, i) => { // the values between brackets, from the one behind the opening bracket on
      if ((deep += 1) > 100) throw { tooMuch: 'too many brackets in a one-line program to read' };
      const values = [];
      let at = i;
      let made = 0;
      while (list[at] && !/^[)\]]$/.test(list[at].word || '')) {
        const one = valueAt(list, at);
        if (!one) break;
        values.push(one.value);
        made += one.made;
        at = one.next;
        if (list[at] && list[at].word === ',') at += 1;
        else break;
      }
      deep -= 1;
      return list[at] && /^[)\]]$/.test(list[at].word || '') ? { values, made, next: at + 1 } : null;
    };
    const fill = (shape, values) => { // "%s" % "env", sprintf("%s", "env")
      const left = values.flat();
      return shape.replace(/%(?:[srv]|(%))/g, (_m, percent) => (percent ? '%' : left.shift() ?? ''));
    };
    const fillBraces = (shape, values) => { // "{}".format("env"), "{0}"
      const left = [...values];
      return shape.replace(/\{(\d*)\}/g, (_m, n) => (n ? values[Number(n)] : left.shift()) ?? '');
    };
    const isCode = (n) => Number.isInteger(n) && n >= 0 && n < 0x110000;
    const percents = (value) => value.replace(/%([\da-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
    const CALLS = [
      [/^String\.fromCharCode$/, (v) => v.length > 0 && v.every(Number.isInteger) && String.fromCharCode(...v)],
      [/^(?:chr|String\.fromCodePoint|bytes|bytearray|string\.char|Char)$/, (v) => v.flat().length > 0 && v.flat().every(isCode) && String.fromCodePoint(...v.flat())],
      [/^(?:str|String|string|Path|pathlib\.Path|os\.fspath|bytes)$/, (v) => v.length > 0 && typeof v[0] === 'string' && v[0]], // `wraps` below
      [/^(?:join|implode)$/, (v) => v.flat().slice(1).join(v[0])],
      [/^(?:sprintf|format|string\.format|Kernel\.format|util\.format)$/, (v) => typeof v[0] === 'string' && fill(v[0], v.slice(1))],
      [/^(?:paste0|string|strcat|concat)$/, (v) => v.flat().join('')],
      [/^(?:atob|(?:base64\.)?(?:b64decode|urlsafe_b64decode|decodebytes|standard_b64decode)|Base64\.(?:strict_|urlsafe_)?decode64|base64_decode|decode_base64)$/, (v) => typeof v[0] === 'string' && Buffer.from(v[0], 'base64')],
      [/^(?:Buffer\.from|new Buffer)$/, (v) => (typeof v[0] === 'string' ? Buffer.from(v[0], Buffer.isEncoding(v[1]) ? v[1] : 'utf8') : Array.isArray(v[0]) && Buffer.from(v[0]))],
      [/^(?:(?:bytes|bytearray)\.fromhex|(?:binascii\.)?(?:unhexlify|a2b_hex)|hex2bin)$/, (v) => typeof v[0] === 'string' && Buffer.from(v[0].replace(/\s/g, ''), 'hex')],
      [/^(?:decodeURI(?:Component)?|unescape|(?:urllib\.parse\.)?unquote|rawurldecode)$/, (v) => typeof v[0] === 'string' && percents(v[0])],
      [/^(?:(?:urllib\.parse\.)?unquote_plus|urldecode|CGI\.unescape|URI\.decode_www_form_component)$/, (v) => typeof v[0] === 'string' && percents(v[0].replace(/\+/g, ' '))],
    ];
    const METHODS = [ // what is asked of a text or a list, and what it gives
      [/^join$/, (on, v) => (Array.isArray(on) ? on.join(v.length > 0 ? v[0] : it === 'js' ? ',' : '') : Array.isArray(v[0]) && v[0].join(on))],
      [/^concat$/, (on, v) => (Array.isArray(on) ? on.concat(...v) : on + v.join(''))],
      [/^format$/, (on, v) => typeof on === 'string' && fillBraces(on, v)],
      [/^(?:toString|decode)$/, (on, v) => (Buffer.isBuffer(on) ? on.toString(Buffer.isEncoding(String(v[0]).replace(/^utf-16(?:-le|le)?$/i, 'utf16le')) ? String(v[0]).replace(/^utf-16(?:-le|le)?$/i, 'utf16le') : 'utf8') : typeof on === 'string' && on)],
      [/^(?:encode|to_s|to_str|valueOf|dup|freeze|as_posix|normalize)$/, (on) => typeof on === 'string' && on],
      [/^(?:toLowerCase|lower|downcase|casefold)$/, (on) => typeof on === 'string' && on.toLowerCase()],
      [/^(?:toUpperCase|upper|upcase)$/, (on) => typeof on === 'string' && on.toUpperCase()],
      [/^(?:trim|strip|chomp)$/, (on, v) => typeof on === 'string' && v.length === 0 && on.trim()],
      [/^(?:replace|sub)$/, (on, v) => typeof on === 'string' && v.length === 2 && v.every((one) => typeof one === 'string') && (it === 'js' || it === 'ruby' ? on.replace(v[0], () => v[1]) : on.split(v[0]).join(v[1]))],
      [/^tr$/, (on, v) => typeof on === 'string' && v.length === 2 && v.every((one) => typeof one === 'string' && !/[-^\\]/.test(one)) && Array.from(on, (ch) => (v[0].includes(ch) ? v[1][Math.min(v[0].indexOf(ch), v[1].length - 1)] || '' : ch)).join('')],
      [/^(?:replaceAll|gsub)$/, (on, v) => typeof on === 'string' && v.length === 2 && v.every((one) => typeof one === 'string') && on.split(v[0]).join(v[1])],
      [/^(?:split|chars)$/, (on, v) => typeof on === 'string' && (v.length > 0 || it === 'ruby') && on.split(v.length > 0 ? v[0] : '')],
      [/^(?:reverse|reversed)$/, (on) => (Array.isArray(on) ? [...on].reverse() : Array.from(on).reverse().join(''))],
      [/^chr$/, (on) => isCode(on) && String.fromCodePoint(on)],
      [/^pack$/, (on, v) => Array.isArray(on) && /^[cCU]\*$/.test(v[0]) && on.every(Number.isInteger) && (v[0] === 'U*' ? on.every(isCode) && String.fromCodePoint(...on) : Buffer.from(on.map((n) => n & 255)).toString('utf8'))],
    ];
    // The value that starts at one of the words, and the word behind it; null when it is not known here.
    const wraps = /^(?:str|String|string|Path|pathlib\.Path|os\.fspath|bytes)$/;
    let steps = 0;
    const valueAt = (list, i, alone = false) => {
      if ((steps += 1) > 50000) return null;
      const one = list[i];
      let value = null;
      let next = i + 1;
      let made = 0;
      let wrapped = false;
      if (!one) return null;
      if (one.kind === 'text') value = said(one);
      else if (one.kind === 'list') value = one.list;
      else if (one.kind === 'number') value = /^0[0-7]+$/.test(one.word) ? parseInt(one.word, 8) : Number(one.word);
      else if (one.word === '(' || one.word === '[') {
        const inner = given(list, next);
        if (!inner || (one.word === '(' && inner.values.length === 0)) return null;
        value = one.word === '[' || inner.values.length > 1 ? inner.values : inner.values[0];
        next = inner.next;
        made = inner.made;
      } else if (one.kind === 'name') {
        let name = one.word;
        while (list[next] && list[next].word === '.' && list[next + 1] && list[next + 1].kind === 'name' && !vars.has(name)) {
          name += `.${list[next + 1].word}`;
          next += 2;
        }
        const call = CALLS.filter(([test]) => test.test(name));
        if (call.length > 0 && list[next] && list[next].word === '(') {
          const inner = given(list, next + 1);
          if (!inner) return null;
          for (const [, make] of call) if (value === null || value === false) value = make(inner.values);
          if (value === false) return null;
          next = inner.next;
          wrapped = wraps.test(name) && value === inner.values[0]; // Path('.env') is the text it is given
          made = wrapped ? inner.made : 1;
        } else if (vars.has(name)) value = vars.get(name);
        else return null;
      } else return null;
      if (value === null || value === undefined) return null;
      if (one.kind === 'text') {
        const raw = text.slice(...one.body);
        // `.${"env"}`, ".#{"env"}", "$a.env"; and a name whose escape has a space in it: "\N{FULL STOP}env"
        if ((/[{$]/.test(raw) && value !== readQuoted(raw, lang, one.quote)) || (/\s/.test(raw) && !/\s/.test(value))) made += 1;
      }
      const ends = next;
      for (;;) {
        const sign = list[next] && list[next].word;
        const after = list[next + 1];
        if ((sign === '.' || sign === '->') && after && after.kind === 'name') {
          const method = METHODS.find(([test]) => test.test(after.word));
          if (!method) break;
          let inner = { values: [], next: next + 2 };
          if (list[next + 2] && list[next + 2].word === '(') inner = given(list, next + 3);
          else if (it !== 'ruby') break;
          const got = inner && method[1](value, inner.values);
          if (got === false || got === null || got === undefined) break;
          value = got;
          next = inner.next;
          made += 1;
        } else if (sign === '[' && it === 'python' && typeof value === 'string' && list.slice(next, next + 5).map((w) => w.word).join('') === '[::-1]') {
          value = Array.from(value).reverse().join('');
          next += 5;
          made += 1;
        } else if (sign === '%' && /^(?:python|ruby)$/.test(it) && typeof value === 'string') {
          const other = valueAt(list, next + 1, true);
          if (!other) break;
          value = fill(value, [other.value]);
          next = other.next;
          made += 1;
        } else break;
      }
      while (!alone && typeof value === 'string' && list[next]) {
        const joined = list[next].word === joiner || (it === 'raku' && list[next].word === '~');
        if (!joined && !(beside && (list[next].kind === 'text' || (it === 'awk' && list[next].kind === 'name' && vars.has(list[next].word))))) break;
        const other = valueAt(list, next + (joined ? 1 : 0), true);
        if (!other || typeof other.value !== 'string') break;
        value += other.value;
        next = other.next;
        made += 1;
      }
      if (Buffer.isBuffer(value)) value = value.toString('utf8');
      return most(value) === null ? null : { value, next, made, inside: wrapped && next === ends };
    };
    const words = split(0, text.length);
    if (!words) return null;
    const quoted = (value) => `"${value.replace(/[\\"]/g, '\\$&').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\0/g, '\\0').replace(it === 'perl' ? /[$@]/g : it === 'php' ? /\$/g : it === 'ruby' ? /#(?=\{)/g : /(?!)/g, '\\$&')}"`;
    const swaps = [];
    const isShort = (value) => typeof value === 'string' && !/\n[\s\S]*\S/.test(value); // text of several lines is no name and no command
    for (let i = 0; i < words.length;) {
      const one = words[i];
      const sets = one.kind === 'name' && words[i + 1] && /^(?:=|:=|\+=|\.=|\.\.=)$/.test(words[i + 1].word || '') && !(words[i - 1] && words[i - 1].word === '.');
      if (sets) {
        const got = valueAt(words, i + 2);
        const end = got && words[got.next];
        const ends = got && (!end || /^[;\n,)}]$/.test(end.word || ''));
        const adds = words[i + 1].word.length > 1 && words[i + 1].word !== ':=';
        const before = vars.get(one.word);
        if (ends && adds && typeof before === 'string' && typeof got.value === 'string') {
          vars.set(one.word, most(before + got.value));
          swaps.push({ from: one.from, to: words[got.next - 1].to, before: `${one.word} = `, value: before + got.value });
          i = got.next;
          continue;
        }
        if (ends && !adds) vars.set(one.word, got.value);
        else vars.delete(one.word);
        if (got && got.made > 0 && isShort(got.value) && !got.inside) {
          swaps.push({ from: words[i + 2].from, to: words[got.next - 1].to, before: '', value: got.value });
          i = got.next;
        } else i += 2;
        continue;
      }
      const behind = words[i - 1];
      const called = (one.word === '(' || one.word === '[') && behind && (behind.kind === 'name' || /^[)\]]$/.test(behind.word || '')); // open("a"), x["a"]
      const got = called || (one.kind === 'number' && !(words[i + 2] && words[i + 2].word === 'chr')) || (behind && behind.word === '.' && one.kind === 'name') ? null : valueAt(words, i);
      if (got && got.made > 0 && isShort(got.value) && !got.inside) {
        swaps.push({ from: one.from, to: words[got.next - 1].to, before: '', value: got.value });
        i = got.next;
      } else i += 1;
    }
    if (swaps.length === 0) return null;
    let out = '';
    let at = 0;
    const marks = [];
    for (const { from, to, before, value } of swaps) {
      out += text.slice(at, from) + before;
      marks.push([out.length, out.length + quoted(value).length]);
      out += quoted(value);
      at = to;
    }
    return { text: out + text.slice(at), marks };
  }

  // What base64 -d, rev and xxd -r -p make of a text they are handed; undefined for any other command.
  function decodedBy(head, texts, given) {
    const flags = texts.join(' ');
    if (head === 'rev' && !flags) return given.split('\n').map((line) => Array.from(line).reverse().join('')).join('\n');
    if (head === 'base64' && /^(?:-[dD]i?|-id|--decode)$/.test(flags)) return Buffer.from(given, 'base64').toString('utf8');
    if (head === 'openssl' && /^(?:base64|enc -(?:base64|a)) -d(?: -A)?$/.test(flags)) return Buffer.from(given, 'base64').toString('utf8');
    if (head === 'xxd' && /^-(?:r -p|p -r|rp|pr|r -ps|ps -r)$/.test(flags)) return Buffer.from(given.replace(/\s/g, ''), 'hex').toString('utf8');
    return undefined;
  }

  // What a one-line program must hold to open a file at all, and to change one.
  const OPENER_RE = /\b(?:open\w*|read\w*|load\w*|slurp|file_get_contents|fopen|getline|cat|type|get-content|gc|system|popen|exec\w*|spawn\w*|subprocess|require|import|include|source|contentsOf\w*|insert-file\w*|stream\w*)\b|File\.|IO\.|\bfs\.|Path\(|\bfile\s*\(|<\s*["'$\w]/i;
  const WRITER_RE = /["'](?:rm|rmdir|mv|cp|sed|tee|dd|truncate|chmod|chown|unlink|shred|trash|del)["']|(?:\b|[._])(?:write\w*|remove\w*|unlink\w*|rename\w*|rm\w*|truncate\w*|delete\w*|move\w*|copy\w*|chmod|dump\w*|save\w*|touch|append\w*|rmtree|put_contents|set-content|out-file)\s*\(|\b(?:unlink|rename|truncate|rmtree|Set-Content|Out-File|Remove-Item)\b|["'][wax]\+?b?["']|["']>>?|>>?\s*["'$]|\bpop\s*\(|\bos\s*\.\s*replace\s*\(|\bPath\s*\([^()]*\)\s*\.\s*replace\s*\(/i;
  // A program that is given the folder of the project, or names it, and writes. It can change a file of ours when it goes through the folder, moves or
  // removes something, starts a command, or gets its names from outside. One that only writes into names of its own is judged by those.
  const WANDERS_RE = /\b(?:[ir]?glob\w*|iterdir|walk\w*|listdir|scandir|readdir\w*|opendir|find\w*|Dir|shutil|subprocess|child_process|stdin|environ|getenv|fileinput|fromCharCode|base64|b64decode|extract\w*|unpack\w*)\b|\b(?:rmtree|rmdir|move\w*|rename\w*|unlink\w*|rm|rmSync|cp|cpSync|copy\w*|symlink\w*|link\w*|chmod|chown|truncate|input|chr|exec\w*|eval|system|popen|spawn\w*)\s*\(|\bos\s*\.\s*(?:remove|replace|removedirs)\b|\bprocess\.env\b|\bargv\b(?!\s*\[\s*[01]\s*\])|guards|\.(?:claude|codex|opencode|cursor|windsurf|clinerules|gemini|agents|github|git)\b|AGENTS|pre-commit/i;

  // A pattern of grep, rg or find as a test of a text, or null when this cannot read it.
  function textTest(patterns, { basic, fixed, fold, whole, isTimed }) {
    const tests = patterns.flatMap((p) => p.split('\n')).map((given) => {
      let text = fixed ? given.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : given;
      if (basic && !fixed) text = text.replace(/\\([(){}|+?])|([(){}|+?])/g, (_m, special, plain) => special || `\\${plain}`);
      text = text.replace(/\[:(\w+):\]/g, (_m, kind) => ({ digit: '0-9', space: '\\s', upper: 'A-Z', lower: 'a-z', punct: '!-/:-@[-`{-~' }[kind] || 'a-zA-Z0-9')).replace(/\\[<>]/g, '\\b');
      // Where nobody stops it, no pattern that could take for ever: a repeated group, or more than two parts of any length.
      if (!isTimed && (text.length > 300 || /\)[*+{]/.test(text) || (text.replace(/\\./g, '').replace(/\[[^\]]*\]/g, '').match(/[*+]|\{\d+,\d*\}/g) || []).length > 2)) return null;
      try {
        return new RegExp(whole ? `^(?:${text})$` : text, fold ? 'im' : 'm');
      } catch {
        return null;
      }
    });
    return tests.includes(null) ? null : (text) => tests.some((test) => test.test(text));
  }

  // The files a patch changes: git's and diff's headers, and the ones agents write.
  function patchedFiles(text) {
    const files = extractPatchTargets(text);
    for (const m of text.matchAll(/^(?:---|\+\+\+|rename (?:from|to)|copy to) ([^\t\r\n]+)/gm)) files.push(m[1].replace(/^[ab]\//, ''));
    for (const m of text.matchAll(/^diff --git "?a\/(.+?)"? "?b\/(.+?)"?$/gm)) files.push(m[1], m[2]);
    return Array.from(new Set(files)).filter((file) => file !== '/dev/null');
  }

  // What ${x%.*}, ${x#a}, ${x/a/b}, ${x^^} and ${x:1:2} make of a value.
  function changeValue(value, op, arg) {
    if (/^%/.test(op) || /^#/.test(op)) {
      const test = shellPattern(arg, true, false);
      const cuts = Array.from({ length: value.length + 1 }, (_x, n) => n);
      const long = op.length === 2;
      if (op[0] === '#') {
        const at = (long ? cuts.reverse() : cuts).find((n) => test.test(value.slice(0, n)));
        return at === undefined ? value : value.slice(at);
      }
      const at = (long ? cuts : cuts.reverse()).find((n) => test.test(value.slice(n)));
      return at === undefined ? value : value.slice(0, at);
    }
    if (/^\//.test(op)) {
      const [from, to = ''] = arg.split(/(?<!\\)\/([\s\S]*)/);
      if (!hasPattern(from) && !/^[#%]/.test(from)) return op === '//' ? value.split(from).join(to) : value.replace(from, () => to);
      const at = op === '/' && /^[#%]/.test(from) ? from[0] : '';
      const body = shellPattern(at ? from.slice(1) : from, true, false).source.slice(1, -1);
      return value.replace(new RegExp(`${at === '#' ? '^' : ''}(?:${body})${at === '%' ? '$' : ''}`, op === '//' ? 'g' : ''), () => to);
    }
    if (/^\^/.test(op)) return op === '^' ? value.slice(0, 1).toUpperCase() + value.slice(1) : value.toUpperCase();
    if (/^,/.test(op)) return op === ',' ? value.slice(0, 1).toLowerCase() + value.slice(1) : value.toLowerCase();
    if (op === ':') {
      const [from, length] = arg.split(':').map(Number);
      return Number.isNaN(from) ? value : value.slice(from, length === undefined ? undefined : length < 0 ? length : (from < 0 ? value.length + from : from) + length);
    }
    return value;
  }

  function checkShellCommand(repoRootRaw, repoRootReal, baseCwd, rootPolicy, toolName, cmdStr, isSh = false) {
    if (!cmdStr || typeof cmdStr !== 'string') return;
    const dryRun = rootPolicy.mode === 'dry-run';
    // Codex and Gemini CLI report the same shell tool on every platform. On Windows they start PowerShell. So does another agent whose command starts
    // with a cmdlet.
    const powerShell = !isSh && (/^(?:powershell|pwsh)$/i.test(toolName) || (windows && ((/^(?:codex|gemini)$/.test(agent) && /^(?:bash|shell|exec_command|exec|run_shell_command)$/i.test(toolName)) || CMDLET_FIRST_RE.test(cmdStr))));
    const dotted = /dotglob|globdots|glob_dots/i.test(cmdStr);
    let vars = new Map(); // every value a variable may have by now
    const run = { ids: 0, kinds: new Map(), closed: new Map(), shell: powerShell ? 'pwsh' : windows && !isSh && !/^(?:bash|sh|zsh)$/i.test(toolName) ? 'cmd' : 'sh' };
    const prints = new Map(); // what a $( ) gives, when all of it stands here
    const told = new Set();
    // Only dry-run lets a closed file through.
    const tell = (msg, soft) => {
      if (!soft) emitProtocolDeny(msg);
      if (!told.has(msg)) process.stderr.write(`[${soft}] ${msg.replace(' blocked ', ' flagged ')}\n`);
      told.add(msg);
    };
    // The tool_call setting applies to the argument text only.
    const refuseChange = (what) => tell(`GUARDS.md self-protection blocked ${what}`, dryRun ? 'dry-run' : '');
    const refuseRead = (what, eff = rootPolicy) => {
      tell(`GUARDS.md deny_paths blocked ${what}`, eff.mode === 'dry-run' ? 'dry-run' : '');
    };

    const exists = (cwd, file) => {
      const abs = hPath.resolve(cwd, file);
      return once('there', abs, () => {
        try {
          hFs.lstatSync(abs);
          return true;
        } catch {
          return false;
        }
      });
    };
    const readText = (file, most = 1024 * 1024) => {
      try {
        const stat = hFs.statSync(file);
        return !stat.isFile() || stat.size > most ? null : hFs.readFileSync(file, 'utf8'); // reading /dev/stderr or a named pipe can wait for ever
      } catch {
        return null;
      }
    };
    const looked = new Set();
    const made = new Map(); // files that this line makes, with the folders it could be in then
    const look = (cwd, file, changes, left = () => null, spare = false) => {
      if (file && device(file)) return;
      // Git Bash's /proc is a shell path. Resolving it on a Windows drive loses that name.
      if (!changes && file && !file.includes('\0') && /^\/proc\/(?!self\/)[^/]+\/(?:task\/[^/]+\/)?environ$/.test(windows ? hPath.posix.normalize(file) : hPath.resolve(cwd, file)) && exists(repoRootReal, '.env') && deniedByName('.env')) {
        refuseRead(`${toolName}: "${file}" is the environment of a running program, which holds what it loaded from ".env"`);
      }
      if (running && running.never) return; // [ -f .env ] || cp .env.example .env, where there is one: that never runs
      if (changes && file && file.length <= STRING_MAX && !file.includes('\0')) record(cwd, file, left);
      const key = `${changes ? 'w' : 'r'} ${cwd}\n${file}`;
      if (!file || file.length > STRING_MAX || file.includes('\0') || looked.has(key)) return;
      const near = running ? running.near : undefined;
      if (spare) made.set(key, near || []);
      else if (made.has(key) && (near === undefined || (near && near.every((dir) => made.get(key).includes(dir))))) return;
      else looked.add(key);
      if (!spare || isOwn(cwd, file)) checkResolvedPath(repoRootRaw, repoRootReal, cwd, file, toolName, changes);
    };
    const pathsAt = (cwd, file) => {
      const abs = hPath.resolve(cwd, file);
      return [toCheckablePath(repoRootRaw, abs), toCheckablePath(repoRootReal, resolveRealPathBestEffort(abs))];
    };
    const isOwn = (cwd, file) => pathsAt(cwd, file).some(isOwnPath) || isInCopy(repoRootReal, resolveRealPathBestEffort(hPath.resolve(cwd, file))) || Boolean(workflowAt(repoRootReal, hPath.resolve(cwd, file)));
    const isCore = (cwd, file) => pathsAt(cwd, file).some((rel) => CORE_OWN_RE.test(rel));
    const deniedByName = (file) => policyInFolder(repoRootReal, '').tests.some(({ pat, re }) => re.test(file));

    // This project's own policy and hook files that are on disk, named from its root.
    let ownList = null;
    const ownFiles = () => {
      if (ownList) return ownList;
      ownList = [];
      for (const pat of SELF_PROTECTED_PATTERNS.filter((p) => !p.startsWith('**'))) {
        const rel = pat.replace(/\/\*\*$/, '');
        if (rel === pat && exists(repoRootReal, rel)) ownList.push(rel);
        if (rel === pat || !isFolder(hPath.join(repoRootReal, rel))) continue;
        for (const file of filesUnder(hPath.join(repoRootReal, rel), () => true, false)) {
          if (file.tooMany || ownList.length > 2000) break;
          if (isOwn(repoRootReal, `${rel}/${file.rel}`)) ownList.push(`${rel}/${file.rel}`);
        }
      }
      return ownList;
    };
    // The policy or hook file that `file` is, or that stands in the folder it names.
    const heldIn = (cwd, file) => {
      const abs = resolveRealPathBestEffort(hPath.resolve(cwd, file)).replace(/[\\/]+$/, '').toLowerCase();
      return ownFiles().filter((rel) => {
        const own = hPath.join(repoRootReal, rel).toLowerCase();
        return own === abs || own.startsWith(`${abs}${hPath.sep}`);
      });
    };
    const heldBy = (cwd, file) => heldIn(cwd, file)[0];
    // Workflow files are left to checkWorkflow, which asks what stays in them, unless `flows` says that they go as a whole.
    const ownListed = (dir, isListed, flows = false) => ownFiles().filter((rel) => flows || !FLOW_RE.test(rel)).find((rel) => {
      const near = hPath.relative(resolveRealPathBestEffort(dir), hPath.join(repoRootReal, rel)).replace(/\\/g, '/');
      return withinRoot(near) && isListed(near);
    });

    // user.key, tls.key: a word with a dot in it, unless a file of that name is somewhere in the project.
    let secretNames = null;
    const isOnlyWord = (text) => {
      if (!/^[\w$-]+(?:\.[\w$-]+)+$/.test(text) || /id_(?:rsa|ed25519|ecdsa)/i.test(text)) return false;
      if (!deniedByName(text)) return true; // no file of that name is listed, so git need not say which there are
      if (!secretNames) {
        const all = listedByGit(repoRootReal, ['--cached', '--others']) || Array.from(filesUnder(repoRootReal, (folder) => folder !== 'node_modules', false), (file) => file.rel || '');
        secretNames = new Set(all.map((rel) => foldPath(rel.slice(rel.lastIndexOf('/') + 1))).filter(deniedByName));
      }
      return !secretNames.has(foldPath(text));
    };

    let standsIn = []; // the folders that the command which is read now can run in
    // Every value a reference may stand for; UNKNOWN where this text does not say.
    const valuesOf = (ref, cwd) => {
      const folders = standsIn.includes(cwd) ? standsIn : [cwd];
      if (!ref.name) {
        if (ref.where === 'NEW') return [hPath.join(process.env.TMPDIR || '/tmp', `guards-md-not-made-yet-${ref.sub || 0}`)];
        if (ref.where === 'cwd') return folders;
        if (ref.where) return [hPath.join(repoRootRaw, ref.where === 'root' ? '' : ref.where)];
        return [prints.has(ref.sub) ? prints.get(ref.sub) : UNKNOWN];
      }
      const fixed = new Map([['HOME', process.env.HOME], ['CLAUDE_PROJECT_DIR', process.env.CLAUDE_PROJECT_DIR || repoRootRaw], ['GUARDS_REPO_ROOT', process.env.GUARDS_REPO_ROOT || repoRootRaw]]);
      const outside = Object.prototype.hasOwnProperty.call(process.env, ref.name) ? process.env[ref.name] : '';
      let values = vars.has(ref.name) ? Array.from(vars.get(ref.name)) : ref.name === 'PWD' ? folders : [fixed.get(ref.name) || outside].filter(Boolean); // none: it is not set
      if (ref.sigil === '#') return ['0'];
      if (ref.sigil === '!') values = values.flatMap((name) => valuesOf({ name, op: '', arg: '' }, cwd));
      const arg = () => textIn(ref.arg, cwd);
      // ${x:-a} and ${x:+a} ask each value by itself: with the colon an empty one counts as not set.
      const isSet = (value) => value !== '' || ref.op[0] !== ':';
      if (/^:?=$/.test(ref.op) && !values.some((value) => isSet(value))) vars.set(ref.name, new Set([arg()]));
      if (/^:?[-=]$/.test(ref.op)) return values.length === 0 ? [arg()] : values.flatMap((value) => (value.includes(UNKNOWN) ? [value, arg()] : [isSet(value) ? value : arg()]));
      if (/^:?\+$/.test(ref.op)) return values.length === 0 ? [''] : values.map((value) => (isSet(value) ? arg() : ''));
      if (values.length === 0) return [UNKNOWN];
      if (ref.op === ':' && /^[@*]$/.test(ref.name)) { // ${@:2}: the arguments from the second on
        const [from, count] = arg().split(':').map(Number);
        return from > 0 ? values.slice(from - 1, count === undefined ? undefined : from - 1 + count) : values;
      }
      return ref.op && !/\?$/.test(ref.op) ? values.map((value) => changeValue(value, ref.op, arg())) : values;
    };
    // basename takes an ending off a name, and never the whole of it: basename .env .env is .env. With -a and -s it takes many names, and dirname always.
    const namesPrinted = (head, texts) => {
      let words = texts;
      let end = '';
      let isMany = head === 'dirname';
      for (let word = words[0]; word && /^-./.test(word); word = words[0]) {
        words = words.slice(1);
        if (word === '--') break;
        const given = head === 'basename' ? /^(?:-a|--multiple|-s(.*)|--suffix=(.*))$/.exec(word) : null;
        if (!given) return undefined;
        isMany = true;
        if (/^-s/.test(word)) {
          end = given[1] || words[0] || '';
          if (!given[1]) words = words.slice(1);
        } else if (word.startsWith('--s')) end = given[2];
      }
      if (!isMany && words.length > 1) end = words[1];
      return (isMany ? words : words.slice(0, 1)).map((word) => {
        const name = head === 'dirname' ? hPath.posix.dirname(word) : hPath.posix.basename(word);
        return end && name !== end && name.endsWith(end) ? name.slice(0, -end.length) : name;
      }).join('\n');
    };
    // What a command prints, when all of it stands here: echo, printf, a cat of a here-document, basename, dirname.
    const printOf = (head, texts, stdin) => {
      if (head === 'echo') return texts.filter((t, i) => i > 0 || !/^-[neE]+$/.test(t)).join(' ');
      if (head === 'printf' && texts[0] !== '-v') return printfText(texts);
      if (head === 'cat' && texts.length === 0 && stdin.length > 0) return stdin.join('');
      if (/^(?:basename|dirname)$/.test(head) && texts[0]) return namesPrinted(head, texts);
      return undefined;
    };
    const wrote = new Map(); // what this text has written to a file by now; null where that is not known
    const passed = new Map(); // what a command hands to the next one in its pipe, inside $( )
    const notePrint = (c, all, head, texts, cwd) => {
      const read = (file) => {
        const abs = hPath.resolve(cwd, file);
        return wrote.has(abs) ? wrote.get(abs) : readText(abs, 65536);
      };
      let text = printOf(head, texts, c.stdin.map((w) => textOf(w, cwd)));
      const files = head === '' && texts.length === 0 && c.from.length === 1 ? [textOf(c.from[0], cwd)] : head === 'cat' && texts.length > 0 && !texts.some((t) => t.startsWith('-')) ? texts : null;
      if (text === undefined && files && (c.sub || c.to.length > 0)) { // nobody asks for the text of a plain cat
        const all1 = files.map(read);
        if (!all1.includes(null)) text = all1.join('');
      }
      // cur=$(git branch --show-current); …; git checkout "$cur"
      if (text === undefined && c.sub && head === 'git' && /^(?:branch --show-current|symbolic-ref --short HEAD|rev-parse (?:--short |--verify |--abbrev-ref )?HEAD)$/.test(texts.join(' '))) text = askGit(cwd, texts, true)?.[0]?.trim() || undefined;
      const mates = c.sub ? all.filter((one) => one.sub === c.sub) : [];
      const last = mates.filter((one) => one.pipe === c.pipe && one.n < c.n).pop();
      const fed = c.stdin.length > 0 ? c.stdin.map((w) => textOf(w, cwd)).join('') : last && passed.get(last);
      if (text === undefined && typeof fed === 'string' && !fed.includes(UNKNOWN)) text = decodedBy(head, texts, fed);
      if (text !== undefined && text.length > VALUE_MAX) throw { tooMuch: 'a value that grows too long to read' };
      passed.set(c, text);
      for (const w of c.to) {
        const abs = hPath.resolve(cwd, textOf(w, cwd));
        const before = w.more ? read(abs) : '';
        wrote.set(abs, text === undefined || before === null ? null : `${before}${text}${head === 'echo' ? '\n' : ''}`);
      }
      if (!c.sub || c.to.length > 0 || mates.some((one) => one.pipe !== c.pipe || one.n > c.n)) return;
      if (text !== undefined) prints.set(c.sub, text.replace(/\n+$/, ''));
    };
    // A text with the variables in it filled in, by the first value each has.
    const textIn = (text, cwd) => {
      const out = [];
      readShell(`x "${text.replace(/^(["'])([\s\S]*)\1$/, '$2').replace(/(?<!\\)"/g, '\\"')}"`, out, run);
      for (const c of out.slice(0, -1)) {
        const [first, ...texts] = c.words.flatMap((w) => expand(w, cwd).flat()).map((w) => w.text);
        notePrint(c, out, programName(first), texts, cwd);
      }
      const last = out[out.length - 1];
      return last && last.words[1] ? expand(last.words[1], cwd, true)[0][0].text : text;
    };
    // What the shell makes of a word: the fields it becomes, once for each value its variables may have. With `whole` it is
    // not split at spaces (an assignment).
    const expand = (word, cwd, whole = false) => {
      const texts = word.text.split(/\uE001(\d+)\uE002/);
      const globs = word.glob.split(/\uE001(\d+)\uE002/);
      let made = [['', '']];
      for (let i = 0; i < texts.length; i += 1) {
        const ref = i % 2 ? word.refs[Number(texts[i])] : null;
        const parts = ref
          ? valuesOf(ref, cwd).map((value) => {
              const pattern = windows || run.shell !== 'sh' ? value.replace(/\\/g, '/') : value;
              if (run.shell !== 'sh') return [value, pattern];
              return ref.quoted || whole ? [value, escapeGlob(pattern)] : [value.replace(/\s+/g, GAP), pattern.replace(/\s+/g, GAP)];
            })
          : [[texts[i], globs[i] === undefined ? '' : globs[i]]];
        made = made.flatMap(([text, glob]) => parts.map(([t, g]) => [text + t, glob + g])).slice(0, VALUES_MAX);
        if (made.some(([text, glob]) => text.length + glob.length > 2 * VALUE_MAX)) throw { tooMuch: 'a value that grows too long to read' };
      }
      const here = !word.quoted && /^~\+(?=\/|$)/.test(word.text); // ~+ is the folder it is in
      const home = here ? cwd : !word.quoted && /^~(?=\/|$)/.test(word.text) && process.env.HOME;
      return made.map(([text, glob]) => {
        const [ts, gs] = [text.split(GAP), glob.split(GAP)];
        return ts.flatMap((t, n) => {
          if (t === '' && (ts.length > 1 || (word.refs.length > 0 && !word.quoted && !whole))) return [];
          const made1 = { ...word, given: word.raw, text: home ? t.replace(/^~\+?/, home) : t, glob: home ? gs[n].replace(/^~\+?/, home) : gs[n], raw: word.refs.length > 0 ? t : word.raw, refs: [], from: word };
          const opened = whole ? [] : run.shell === 'sh' ? openBraces(made1.glob) : [made1.glob]; // {a,b} is a list in Bash alone
          return whole || (opened.length === 1 && opened[0] === made1.glob) ? [made1] : opened.map((g) => ({ ...made1, text: bareGlob(g), glob: g, raw: g }));
        });
      });
    };
    const textOf = (word, cwd) => (word.body ? (word.plain || word.text.length > 65536 || !/[$`]/.test(word.text) ? word.text : textIn(word.text, cwd)) : expand(word, cwd, true).map((fields) => fields.map((w) => w.text).join(' ')).join('\n'));

    // The paths a word stands for: what its pattern opens to, or the word itself.
    const pathsOf = (word, cwd) => {
      const native = run.shell !== 'sh';
      const drive = run.shell === 'pwsh' && /^([\w-]+):[\\/]+(.+)$/.exec(word.text);
      const roots = drive && vars.get('drive:' + drive[1].toLowerCase());
      if (roots) {
        const file = drive[2].replace(/\\/g, '/');
        return Array.from(roots).flatMap((dir) => {
          const found = hasPattern(file) ? matchingPaths(dir, file, true) : [];
          return found.length ? found : [hPath.resolve(dir, file)];
        });
      }
      let found = hasPattern(word.glob) ? matchingPaths(cwd, word.glob, native || dotted || word.dots) : [];
      if (word.glob.endsWith('/')) found = found.filter(isFolder).map((dir) => `${dir}/`); // */ gives certs/, and "$d"* what is in it
      return found.length > 0 ? found : [native ? word.text.replace(/\\/g, '/') : word.text];
    };
    // A word that names a file: as it stands, what follows = : ; , < or @ in it (or the characters in `word.cuts`), and what its pattern opens to. With `there`
    // only files on disk count, because a program nobody here knows may mean something else by the word.
    const name = (word, cwd, changes = false, there = false, left = undefined) => {
      const raw = word.text.replace(/^file:\/\/(?:localhost)?/i, '');
      const text = windows && /:\$/.test(raw) ? windowsPath(raw) : raw;
      if (!text || text.length > STRING_MAX || /^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return;
      if (text.includes(UNKNOWN)) {
        const given = `"${(word.given || text).slice(0, 200)}", because the value of its variable is not known here. Write the path out`;
        const rel = text.slice(text.lastIndexOf('/') + 1);
        if (changes && IGNORE_FILE_RE.test(rel)) for (const dir of new Set([cwd, repoRootReal])) record(dir, rel, left || (() => null));
        if (changes && (isOwnPath(text) || (/\.github\/workflows\//i.test(text) && heldBy(repoRootReal, '.github/workflows')))) refuseChange(`${toolName} on ${given}`);
        else if (there ? /^[\w./~-]+$/.test(text) && deniedByName(text) : deniedByName(text) || (SECRET_NAME_RE.test(rel) && !isShownFile(rel, ''))) refuseRead(`${toolName} on ${given}`);
        return;
      }
      // What is more a sentence, a program or a setting than a path has to be on disk; a file that is made need not be.
      const must = !changes && (there || /[\s"'()|$=;,<]/.test(text));
      if (!changes && /^[\w.-]+:\d+(?:\/|$)/.test(text) && !exists(cwd, text)) return; // localhost:3000/.env is an address
      const at = (file, only) => {
        if (windows) file = windowsPath(file);
        if (!changes && /[*?]/.test(file) && !exists(cwd, file)) return; // a pattern in quotes that opened to nothing
        if (!/^(?:\.{1,2}\/?)?$/.test(file) && (!only || exists(cwd, file))) look(cwd, file, changes, left);
      };
      for (const file of pathsOf(word, cwd)) at(file, must);
      const parts = /\s/.test(text) ? [] : text.split(word.cuts || (windows ? /[=;,<@]|(?<!^[a-z]):/i : /[=:;,<@]/));
      for (const part of parts.length > 1 ? parts : []) at(part, there || (!changes && isOnlyWord(part)));
      if (!windows && word.raw && word.raw.includes('\\')) at(word.raw.replace(/\\/g, '/'), must);
      if (word.given && word.given.includes('\\') && /\$\{?pwd\}?/i.test(word.given)) at(word.given.replace(/\$\{?pwd\}?/gi, cwd).replace(/\\/g, '/'), true); // $PWD\.env
    };
    // The words of a command that can be files: no flags, not what is left out, and which of them it writes.
    // A program started with --env-file .env uses it. Whether the command also prints what it loads: node -p process.env, docker run … env,
    // docker compose config. For a container only the words behind the image count: -e and -p before it are docker's own.
    const printsEnv = () => {
      const c = running ? running.c : null;
      const all = (c ? c.words : []).map((w) => w.text);
      const words = all.filter((text, i) => !text.startsWith('--env-file=') && text !== '--env-file' && all[i - 1] !== '--env-file');
      const box = words.findIndex((text) => /^(?:docker|docker-compose|podman|podman-compose|nerdctl)$/.test(programName(text)));
      let own = words;
      if (box !== -1) {
        const next = (from) => { // the first word from there that is no option and no option's value
          let k = from;
          while (k < words.length && words[k].startsWith('-')) k += words[k].includes('=') || /^(?:-(?!-)[A-Za-z]*[itdPTqh]|--(?:rm|init|privileged|detach|interactive|tty|read-only|build|no-deps|service-ports|publish-all|quiet|verbose|debug|remove-orphans|no-healthcheck|compatibility))$/.test(words[k]) ? 1 : 2;
          return k;
        };
        let verb = next(box + 1);
        if (/^(?:compose|container)$/.test(words[verb] || '')) verb = next(verb + 1);
        if (/^(?:config|convert)$/.test(words[verb] || '')) return !words.slice(verb + 1).some((word) => /^(?:-q|--quiet|--services|--images|--profiles|--volumes|--networks)$/.test(word)); // names, and no values
        if (!/^(?:run|exec|create)$/.test(words[verb] || '')) return false;
        const image = next(verb + 1);
        const entry = words.slice(verb, image).flatMap((word, i, list) => (word === '--entrypoint' ? [list[i + 1] || ''] : word.startsWith('--entrypoint=') ? [word.slice(13)] : []));
        own = [...entry, ...words.slice(image + 1)];
        // sh, python or node with nothing behind it reads its program from what it is handed.
        if (own.length > 0 && (c.stdin.length > 0 || c.from.length > 0 || c.piped) && own.slice(1).every((word) => /^-/.test(word)) && /^(?:(?:ba|da|z|k|fi)?sh|python[\d.]*|node|nodejs|ruby|perl|php|bun|deno)$/.test(programName(own[0]))) return true;
      }
      // A word behind -e, -c or -p is a program, and so is one with a blank or a bracket in it. Any other is a name: env prints, scripts/process-orders.js and
      // env:check do not.
      const isCode = (text, i) => /[\s(){};$`'"|&<>]/.test(text) || /^(?:-(?!-)[A-Za-z]*[epcrE]|--(?:eval|print|command|run))$/.test(own[i - 1] || '');
      return own.some((text, i) => (isCode(text, i)
        ? /(?:^|[^\w.-])(?:env|printenv|environ)(?![\w./-])|(?:process|Deno|Bun|meta)\.env\b|\benviron|getenv|(?:\b|_)ENV(?:IRON)?\b|_SERVER\b|phpinfo|(?<![\w/.-])process\b(?![\w/.-])|(?:^|[;&|(\n])\s*(?:set|export(?:\s+-p)?|(?:declare|typeset)(?:\s+-[xp]+)?|compgen\s+-[ev])\s*(?:$|[;&|)>\n])/.test(text) || (/\s/.test(text) && /\$\{?[A-Za-z_]/.test(text))
        : /(?:^|\/)(?:env|printenv|environ)$/.test(text) || (i === 0 && /^(?:export|set|declare)$/.test(text))))
        || printsByOption(own);
    };
    // node -p, bun --print: the option is node's own only in front of the program it starts. next dev -p 3200 names a port.
    const printsByOption = (own) => {
      const at = own.findIndex((text) => /^(?:node|nodejs|bun|deno|tsx|ts-node)$/.test(programName(text)));
      for (let k = at + 1; at !== -1 && k < own.length && own[k].startsWith('-'); k += 1) {
        if (/^(?:-(?!-)[A-Za-z]*p|--print)$/.test(own[k])) return true;
        if (/^(?:-r|-C|--(?:require|import|loader|experimental-loader|conditions|env-file|env-file-if-exists|title|cwd|watch-path|inspect-port|input-type))$/.test(own[k])) k += 1;
      }
      return false;
    };
    // Whether a command prints settings from the environment it runs in: all of them, or one that is a secret by its name.
    const SECRET_NAME_IN = /KEY|SECRET|TOKEN|PASS|PWD|CRED|AUTH|URL|URI|DSN|PRIVATE|CERT|SALT|HASH|SIGN|WEBHOOK|COOKIE|SESSION/i;
    const showsEnv = (words, depth = 0) => {
      let k = 0;
      while (words[k] && /^[A-Za-z_]\w*=/.test(words[k])) k += 1; // A=1 npm test
      const prog = programName(words[k] || '');
      const rest = words.slice(k + 1);
      if (prog === 'env') { // env alone prints; env TZ=UTC date starts date
        let j = 0;
        while (rest[j] && (/^[A-Za-z_]\w*=/.test(rest[j]) || rest[j].startsWith('-'))) j += /^(?:-u|--unset|-C|--chdir|-S|--split-string)$/.test(rest[j]) ? 2 : 1;
        return j >= rest.length || (depth < 4 && showsEnv(rest.slice(j), depth + 1));
      }
      if (prog === 'printenv') {
        const names = rest.filter((text) => !text.startsWith('-'));
        return names.length === 0 || names.some((one) => SECRET_NAME_IN.test(one));
      }
      if (prog === 'set') return rest.length === 0;
      if (prog === 'export') return rest.every((text) => text === '-p');
      if (/^(?:declare|typeset)$/.test(prog)) return rest.every((text) => /^-[xp]+$/.test(text));
      const named = (text) => Array.from(text.matchAll(/\$\{?([A-Za-z_]\w*)/g)).some((m) => SECRET_NAME_IN.test(m[1]));
      if (/^(?:echo|printf)$/.test(prog)) return rest.some(named);
      if (rest.some((text) => /\/proc\/[^/]+\/(?:task\/[^/]+\/)?environ$/.test(text))) return true;
      if (SHELL_RE.test(prog)) {
        const at = rest.findIndex((text) => /^-(?!-)[A-Za-z]*c$/.test(text));
        const text = at === -1 ? '' : rest[at + 1] || '';
        return depth < 4 && text.split(/[;&|\n(){}]+|\b(?:then|do|else)\b/).some((part) => {
          const inner = part.trim().split(/\s+/).filter(Boolean).map((one) => one.replace(/^["']|["']$/g, ''));
          return inner.length > 0 && showsEnv(inner, depth + 1);
        });
      }
      // A program in one line: node -e, python -c, ruby -e, php -r, rails runner.
      const code = rest.filter((_text, i) => /^(?:-(?!-)[A-Za-z]*[epcr]|--eval|--print|runner)$/.test(rest[i - 1] || '')).join('\n');
      return Array.from(code.matchAll(/(?:process|Deno|Bun)\.env\b|os\.environ\b|(?<![\w.$])ENV\b|\$_ENV\b|\$_SERVER\b|\bphpinfo\b|getenv\s*\(\s*\)/g)).some((m) => {
        const one = /^\s*(?:\.\s*(?:get|fetch)\s*\(\s*["']|\[\s*["']|\.\s*)([A-Za-z_]\w*)/.exec(code.slice(m.index + m[0].length));
        return !one || SECRET_NAME_IN.test(one[1]) || /^(?:items|values|copy|to_h|to_a|each|inspect|entries|toObject|map|select|sort|forEach)$/.test(one[1]);
      });
    };
    // The words of a PowerShell command that can be files. What it says, compares with, looks for or writes is a text:
    // Add-Content .gitignore '.env', Where-Object { $_.Name -ne '.env' }, Select-String 'event.key' src\\a.js.
    const cmdletWords = (head, [first, ...words], isList = false) => {
      if (PS_SAYS_RE.test(head)) return [];
      if (first?.quoted && isList) return []; // .Replace('.env.local', '.env'): no command starts with a quoted word, unless & stands in front of it
      words = words.flatMap((w) => { // -Path:.env is -Path .env
        const at = w.quoted ? -1 : w.text.search(/(?<=^-[a-z]+):./i);
        return at === -1 ? [w] : [{ ...w, text: w.text.slice(0, at), glob: '', raw: '' }, { ...w, text: w.text.slice(at + 1), glob: w.text.slice(at + 1).replace(/\\/g, '/'), raw: w.text.slice(at + 1) }];
      });
      const is = (w, re) => Boolean(w) && !w.quoted && re.test(w.text);
      const isValue = (w) => Boolean(w) && (w.quoted || w.text.includes(UNKNOWN) || /^\$|[)\]}]$/.test(w.text)); // $_ and $_.Name stand as they are written
      const finds = /^(?:select-string|sls)$/i.test(head);
      const puts = /^(?:(?:set|add)-content|sc|ac)$/i.test(head);
      const asks = /^(?:where-object|where|\?|foreach-object|%)$/i.test(head); // { $_ -eq '.env' }, where $_ stands for what was handed over
      const named = words.some((w) => is(w, finds ? /^-pattern$/i : /^-(?:literal)?path$/i));
      const left = [];
      if (is(first, PS_COMPARES_RE) && (words[0]?.quoted || is(first, PS_LEAVES_OUT_RE))) while (/,$/.test(words.shift()?.text)); // (Get-Content README.md) -replace 'a', 'b'
      let place = 0;
      for (let i = 0; i < words.length; i += 1) {
        const w = words[i];
        const before = i === 0 ? first : words[i - 1];
        // What is in quotes there is judged with the other texts of the line.
        if ((is(w, PS_COMPARES_RE) && (isValue(before) || asks) && (words[i + 1]?.quoted || is(w, PS_LEAVES_OUT_RE))) || (is(w, PS_LEAVES_OUT_RE) && asks) || (finds && is(w, /^-pattern$/i)) || (puts && is(w, /^-value$/i))) {
          do i += 1; while (/,$/.test(words[i]?.text)); // 'a', 'b' is one list
          continue;
        }
        if ((finds || puts) && !is(w, /^-[a-z]/i) && !(i > 0 && is(before, /^-[a-z]/i) && !is(before, PS_SWITCH_RE))) {
          place += 1;
          if (finds ? !named && place === 1 : named || place > 1) continue;
        }
        left.push(w);
      }
      return left;
    };
    const fileWords = (words, head, cwd) => {
      const files = [];
      const writes = (flag) => (OUTPUT_RE.test(flag) && !(flag === '-o' && NO_OUTPUT_O_RE.test(head))) || (head === 'ssh' && flag === '-E') || (head === 'openssl' && flag === '-keyout') || (head === 'sort' && /^-(?!-)[A-Za-z]*o$/.test(flag)) || (head === 'curl' && /^-(?!-)[A-Za-z#]*o$/.test(flag)) || (head === 'wget' && /^-(?!-)[A-Za-z]*[oO]$/.test(flag));
      const joined = head === 'curl' ? /^-(?!-)[A-Za-z#]*?o(.+)$/ : head === 'wget' ? /^-(?!-)[A-Za-z]*?[oO](.+)$/ : /^-[oO](.+)$/;
      const keys = head === 'openssl' && words[0] && words[0].text === 'pkcs12' && !words.some((w) => w.text === '-out') ? null : keyFlags(head);
      const cut = (word, n, written) => files.push({ ...word, text: word.text.slice(n), glob: '', raw: '', written });
      for (let i = 0; i < words.length; i += 1) {
        const { text } = words[i];
        const eq = text.startsWith('-') ? text.indexOf('=') : -1;
        const flag = eq === -1 ? text : text.slice(0, eq);
        if (head === 'zip' && text === '-x') {
          while (words[i + 1] && !words[i + 1].text.startsWith('-')) i += 1;
        } else if (/^robocopy$/i.test(head) && /^\/x[fd]$/i.test(text)) { // the names it leaves out
          while (words[i + 1] && !words[i + 1].text.startsWith('/')) i += 1;
        } else if (LEFT_OUT_RE.test(flag) || (keys && keys.test(flag)) || GENERIC_KEY_RE.test(flag) || (/^--env-file(?:-if-exists)?$/.test(flag) && !printsEnv())) {
          if (eq === -1) i += 1;
        } else if (!text.startsWith('-')) {
          const flagBefore = words[i - 1]?.text;
          files.push({ ...words[i], written: Boolean(flagBefore) && writes(flagBefore), generated: head === 'openssl' && /^(?:-keyout|-out)$/.test(flagBefore) });
        } else if (eq !== -1) {
          cut(words[i], eq + 1, writes(flag));
        } else if (joined.test(text)) {
          cut(words[i], text.length - joined.exec(text)[1].length, true);
        } else if (head === 'curl' && /^-[afgGiIjklLnNOpqRsSvV#0-6]*(?:d@|F[^=]*=[@<]|[TK])./.test(text)) { // curl -sd@.env, curl -sT.env
          cut(words[i], /^-[afgGiIjklLnNOpqRsSvV#0-6]*(?:d@|F[^=]*=[@<]|[TK])/.exec(text)[0].length, false);
        } else if (/^-[A-Za-z][@./~]/.test(text) || (/^-[A-Za-z]./.test(text) && exists(cwd, text.slice(2)))) {
          cut(words[i], 2, false);
        }
      }
      if (head === 'uniq' && files.length > 1) files[1].written = true; // uniq in out
      return files;
    };
    const deniedAt = (file, counts = () => true) => {
      const paths = new Set([toCheckablePath(repoRootRaw, file.abs)]);
      const resolved = file.real && toCheckablePath(repoRootReal, file.real);
      if (file.real) paths.add(resolved);
      const inside = under(repoRootRaw, file.abs);
      for (const rel of paths) {
        const local = inside || (windows && rel === resolved && under(repoRootReal, file.real));
        const { eff, tests } = policyInFolder(repoRootReal, local && rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
        const hit = tests.find((t) => counts(t.pat) && fits(t.re, rel));
        if (hit) return { path: rel, pat: hit.pat, eff };
      }
      return null;
    };
    // Refuses a command that would read a denied file under a folder, and says at once how to leave every one of them out.
    // `reads` is asked only about denied files.
    let foldersUntil = 0; // all the folders of one command together
    const searchFolder = (what, root, cwd, { files, enter = () => true, links = false, reads = () => true, leaveOut }) => {
      const abs = hPath.resolve(cwd, root);
      if (!isFolder(abs)) return;
      foldersUntil = foldersUntil || Date.now() + 1.5 * FOLDER_TIME_MAX_MS;
      const real = resolveRealPathBestEffort(abs);
      const hits = new Map();
      let until = Infinity;
      // The project, the home folder and what holds them are looked through to the end; a system folder for a moment.
      const near = [repoRootReal, process.env.HOME || ''].some((dir) => dir && (samePath(real, dir) || startsAt(real, `${dir}${hPath.sep}`) || startsAt(dir, `${real.replace(/[\\/]+$/, '')}${hPath.sep}`)));
      // By its name and its place a file is none of the closed ones: that is asked of every file, and the rest of a few.
      const fromTop = hPath.relative(repoRootRaw, abs).replace(/\\/g, '/');
      const isInside = !/^(?:\.\.(?:\/|$)|\/|[A-Za-z]:)/.test(fromTop);
      const isSamePlace = samePath(hPath.relative(repoRootReal, real).replace(/\\/g, '/'), fromTop); // a linked folder is judged by where it leads
      const start = isInside ? fromTop : toCheckablePath(repoRootRaw, abs).replace(/\/$/, '');
      let folder = null;
      let place = '';
      let policy = null;
      let isIn = false; // the folder itself is one of the closed ones
      const isOpen = (file) => {
        const own = file.rel.slice(0, Math.max(0, file.rel.length - file.name.length - 1));
        if (own !== folder) {
          folder = own;
          place = start && own ? `${start}/${own}` : start || own;
          policy = policyInFolder(repoRootReal, isInside ? place : '');
          // A pattern that fits a folder closes all that is in it.
          isIn = Boolean(policy.names) && place.split('/').some((part) => policy.names.test(part));
        }
        return !isIn && !(policy.names && policy.names.test(file.name)) && !policy.others.some(({ re }) => fits(re, place ? `${place}/${file.name}` : file.name));
      };
      for (const file of files || filesUnder(abs, enter, links, Math.max(1, Math.min(near ? FOLDER_TIME_MAX_MS : 1500, foldersUntil - Date.now())))) {
        if (isSamePlace && !file.tooMany && !file.link && !file.through && isOpen(file)) continue;
        if (Date.now() > until) break;
        if (file.tooMany) {
          if (hits.size === 0 && near) refuseRead(`${toolName}: "${root || '.'}" holds too many files for ${what} to be checked. Name the folders you need`);
          break;
        }
        if (file.link && !links) continue;
        if (file.link || file.through) {
          try {
            file.real = windows ? realPath(file.abs) : hFs.realpathSync(file.abs);
          } catch {
            continue; // a link that leads nowhere cannot be read either
          }
        } else {
          file.real = hPath.join(real, file.rel);
        }
        const hit = deniedAt(file);
        if (!hit || !reads(file)) continue;
        if (hits.size === 0) until = Date.now() + 500;
        const how = leaveOut(file);
        if (!hits.has(how)) hits.set(how, hit);
        if (hits.size === 8) break;
      }
      if (hits.size === 0) return;
      const all = Array.from(hits.values());
      const hit = all.find((h) => h.eff.mode === 'enforce') || all[0];
      const more = all.length > 1 ? `, and so would ${all.length - 1} more (${all.filter((h) => h !== hit).map((h) => h.path).join(', ')})` : '';
      refuseRead(`${toolName}: ${what} over "${root || '.'}" would read "${hit.path}" (matched "${hit.pat}")${more}. Name the folders you need, or leave ${all.length > 1 ? 'them' : 'it'} out: ${Array.from(hits.keys()).join(' ')}`, hit.eff);
    };
    // ---- What the files of this line hold by now ----
    // Every text a file may have after the commands so far: null where the line does not show it, GONE when it is taken away.
    // Ignore files are judged by it at the end of the line, and before anything in it that goes by them.
    const holding = new Map();
    const linked = new Map(); // a link made in this line, and what it leads to
    let running = null; // the command that is judged, and whether it surely runs
    const placeOf = (cwd, file) => {
      let abs = hPath.resolve(cwd, file);
      for (const [from, to] of linked) if (startsAt(abs, `${from}${hPath.sep}`)) abs = `${to}${abs.slice(from.length)}`;
      return linked.get(pathKey(abs)) || ignorePlace(abs) || abs;
    };
    const staged = new Map(); // what a git command of this line put into the index for a file
    // The functions this line makes, with their bodies.
    const functions = new Map();
    const within = new Set(); // those that are judged right now
    for (const m of cmdStr.length < 100000 ? cmdStr.matchAll(/(?:^|[;&|\n({])[^\S\n]*(?:function\s+([A-Za-z_][\w-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w-]*)\s*\(\s*\))\s*\{/g) : []) {
      let open = 1;
      let i = m.index + m[0].length;
      const from = i;
      for (; i < cmdStr.length && open > 0; i += 1) open += cmdStr[i] === '{' ? 1 : cmdStr[i] === '}' ? -1 : 0;
      functions.set(m[1] || m[2], cmdStr.slice(from, i - 1));
    }
    const textsAt = (cwd, file) => {
      const place = placeOf(cwd, file);
      if (file === '/dev/null' || device(file)) return [''];
      if (file.includes(UNKNOWN)) return [null];
      if (holding.has(place)) return holding.get(place);
      if (IGNORE_FILE_RE.test(place)) return [ignoreText(place)];
      if (!exists(cwd, file)) return [''];
      const text = deniedByName(hPath.basename(place)) ? null : readText(place, IGNORE_FILE_MAX);
      return [text === null ? null : text.replace(/\r\n/g, '\n')];
    };
    const several = (texts) => {
      const all = Array.from(new Set(texts));
      return all.length > 24 ? [null] : all;
    };
    // `left` says what a command leaves of a text: a text or several it may be, null or GONE, and undefined for no change.
    let recorded = { c: null, before: new Map() }; // what each file held before the command that is judged
    const makers = new Map(); // the command that changed a file last
    const record = (cwd, file, left, wide = true) => {
      if ((running && running.never) || file.includes(UNKNOWN)) return;
      const place = placeOf(cwd, file);
      // A path that leaves the project by ../ may be read from the wrong folder here: the ignore files of that name are judged too.
      if (wide && !hPath.isAbsolute(file) && /(?:^|\/)\.\.\//.test(pathKey(file)) && IGNORE_FILE_RE.test(place) && !under(repoRootReal, place)) {
        for (const rel of keepingFiles()) if (samePath(hPath.basename(rel), hPath.basename(place))) record(repoRootReal, hPath.join(repoRootReal, rel), left, false);
      }
      const now = textsAt(cwd, file);
      const c = running && running.c;
      if (recorded.c !== c) recorded = { c, before: new Map() };
      // Several values of one command are one or the other, each from what was there before. What a loop adds comes one after
      // the other, and what it changes may be changed again on a later turn.
      const inTurn = Boolean(left.appends && running && running.looped);
      const same = Boolean(c) && recorded.before.has(place) && !inTurn;
      const before = same ? recorded.before.get(place) : now;
      let touched = false;
      const apply = (texts) => texts.flatMap((text) => {
        const made = left(text === GONE ? '' : text, text === GONE);
        touched = touched || made !== undefined;
        return made === undefined ? [text] : made;
      });
      let after = apply(before);
      if (!touched) return; // it leaves the file as it is
      if (running && running.looped && !left.appends) {
        const seen = new Set(after);
        let turns = 0;
        for (let last = after; turns < 64 && after.length <= 24; turns += 1) {
          last = apply(last.filter((text) => text !== null)).filter((text) => !seen.has(text));
          if (last.length === 0) break;
          for (const text of last) seen.add(text);
          after = [...after, ...last];
        }
        if (turns === 64 || after.length > 24) after = [null];
      }
      if (!same) recorded.before.set(place, now);
      // What an ignore file held after a command counts, whatever comes later: the line may stop there. Only a command joined
      // by && to the one that left it so takes its place.
      const mended = Boolean(running && running.joined === '&&' && makers.get(place) === running.prev);
      const stays = IGNORE_FILE_RE.test(place) && makers.has(place) && makers.get(place) !== c && !mended;
      makers.set(place, c);
      holding.set(place, several([...(same || stays ? now : []), ...(running && !running.certain ? before : []), ...after]));
    };
    const settle = () => {
      const mine = Array.from(holding).filter(([file]) => IGNORE_FILE_RE.test(file));
      const last = new Map(mine.map(([file, texts]) => [file, texts[texts.length - 1]]));
      for (const [file, texts] of mine) for (const text of texts) checkIgnoreFiles(repoRootReal, toolName, new Map([...last, [file, text]]));
      for (const [file, texts] of holding) {
        const flow = IGNORE_FILE_RE.test(file) ? null : workflowAt(repoRootReal, file);
        if (flow) checkWorkflow(repoRootReal, toolName, flow, texts);
      }
    };
    // The ignore files of the project that keep a denied file out now.
    let keepers = null;
    const keepingFiles = () => {
      if (keepers) return keepers;
      let top = [];
      try {
        top = hFs.readdirSync(repoRootReal);
      } catch {
        // it cannot be listed
      }
      const all = [...top, ...(listedByGit(repoRootReal, ['--cached', '--others', '--exclude-standard', '--', '*ignore', '.aiexclude']) || []).slice(0, 300), '.git/info/exclude'];
      keepers = Array.from(new Set(all.filter((rel) => IGNORE_FILE_RE.test(rel)))).filter((rel) => {
        const file = hPath.join(repoRootReal, rel);
        const text = ignoreText(file);
        return text && text !== GONE && letIn(repoRootReal, new Map([[file, text]]), true).length > 0;
      }).concat(ownFiles().filter((rel) => FLOW_RE.test(rel)));
      return keepers;
    };
    // Those of them a command comes to by itself, named from the folder it looks through.
    const keepingBelow = (dir) => keepingFiles().map((rel) => ({ abs: hPath.join(repoRootReal, rel), near: hPath.relative(resolveRealPathBestEffort(dir), hPath.join(repoRootReal, rel)).replace(/\\/g, '/') })).filter(({ near }) => near && withinRoot(near));
    const beside = (abs, list) => list.map((rel) => ({ abs: windows ? hPath.join(abs, rel) : `${abs}/${rel}`, rel, name: rel.slice(rel.lastIndexOf('/') + 1) }));
    // rm -r .guards, mv .claude elsewhere: a folder that holds policy or hook files.
    const refuseHeld = (words, cwd, what, spare = () => false) => {
      for (const file of words.flatMap((w) => pathsOf(w, cwd))) {
        const held = file && !file.includes(UNKNOWN) && !spare(file) && heldBy(cwd, file);
        const itself = held && samePath(resolveRealPathBestEffort(hPath.resolve(cwd, file)), resolveRealPathBestEffort(hPath.join(repoRootReal, held)));
        if (held) refuseChange(`${what} on "${file}"${workflowAt(repoRootReal, hPath.join(repoRootReal, held)) ? `: a step in ${itself ? 'it' : `"${held}"`} runs this check. Ask a person to change that` : `${itself ? '' : `: it holds "${held}"`} ${HUMAN}`}`);
      }
    };

    // A folder that is closed as a whole, given to a command that takes it along or away.
    // rm -rf node_modules && npm ci: what a build makes again may go, also when the list closes it.
    const MADE_AGAIN_RE = /(?:^|[\\/])(?:node_modules|dist|build|out|target|coverage|\.next|\.nuxt|\.svelte-kit|\.turbo|\.cache|\.parcel-cache|__pycache__|\.pytest_cache|\.mypy_cache|\.?venv)[\\/]*$/i;
    // rm -rf node_modules/.cache: what stands in such a folder may go as well, when the folder's own pattern is what closes it.
    // Every pattern that closes it has to be such a folder's: build/secrets is closed by secrets/ as well.
    const isOtherThanBuilt = (pat) => !MADE_AGAIN_RE.test(pat.replace(/\/\*\*$/, ''));
    const isInMadeAgain = (cwd, file) => {
      const abs = hPath.resolve(cwd, file);
      const at = { abs, real: resolveRealPathBestEffort(abs) };
      return Boolean(deniedAt(at)) && !deniedAt(at, isOtherThanBuilt) && !closesFolder(repoRootRaw, repoRootReal, abs, isOtherThanBuilt) && !isOwn(cwd, file);
    };
    const isMadeAgain = (cwd, file) => MADE_AGAIN_RE.test(file) || isInMadeAgain(cwd, file);
    const refuseClosed = (cwd, file, goes = false) => {
      if (!file || file.includes(UNKNOWN) || file.includes('\0') || file.length > STRING_MAX || (goes && isMadeAgain(cwd, file))) return;
      const pat = closesFolder(repoRootRaw, repoRootReal, hPath.resolve(cwd, file));
      if (pat) refuseRead(`${toolName} on "${file}": the folder is closed with all that is in it (matched "${pat}")`);
    };
    // A pattern with a place in it, such as /config/prod.json, holds at that place only: in a copy of config the same file would be open.
    const refuseOpened = (cwd, file, made) => {
      const from = hPath.resolve(cwd, file);
      if (!isFolder(from) || !policyInFolder(repoRootReal, '').tests.some(({ pat }) => !/^\*\*\/[^/]+(?:\/\*\*)?$/.test(pat))) return;
      for (const one of filesUnder(from, (folder) => folder !== 'node_modules' && folder !== '.git', false)) {
        if (one.tooMany) return;
        const [before, after] = [hPath.join(from, one.rel), hPath.join(made, one.rel)].map((abs) => deniedByName(askedName(repoRootReal, abs)) || deniedByName(askedName(repoRootRaw, abs)));
        if (before && !after) refuseRead(`${toolName} on "${file}": it holds "${one.rel}", which is closed there and would be open in the new place`);
      }
    };

    // Only a local change of hooksPath needs this question. Look at the hooks themselves:
    // the copy under .git/guards is kept for the agents even without a commit hook.
    const hasCommitCheck = (cwd) => {
      const git = gitOf(cwd);
      if (!git) return false;
      const { top, own, common } = git;
      const folders = new Set([hPath.join(common, 'hooks'), hPath.join(top, '.husky')]);
      const read = (file) => entryAt(file) ? readText(file) : '';
      const home = process.env.HOME || process.env.USERPROFILE;
      const configs = [hPath.join(own, 'config.worktree'), hPath.join(common, 'config')];
      if (process.env.GIT_CONFIG_GLOBAL) configs.push(process.env.GIT_CONFIG_GLOBAL);
      else if (home) configs.push(hPath.join(home, '.gitconfig'), hPath.join(process.env.XDG_CONFIG_HOME || hPath.join(home, '.config'), 'git/config'));
      if (!process.env.GIT_CONFIG_NOSYSTEM) configs.push(process.env.GIT_CONFIG_SYSTEM || (windows ? null : '/etc/gitconfig'));
      for (const [i, file] of configs.entries()) {
        if (!file || file === '/dev/null' || device(file)) continue;
        if (windows && /^[\\/]{2}/.test(file)) return true;
        const text = read(file);
        if (text === null || /^\s*\[include(?:if)?\b/im.test(text)) return true;
        let set = false;
        for (const [, value] of text.matchAll(/^[ \t]*hookspath[ \t]*=[ \t]*(.+)$/gim)) {
          const dir = value.trim().replace(/^"([^"]*)"$/, '$1').replace(/^~[\\/]/, (m) => home ? home + '/' : m);
          if (/^(?:~|%|[\\/]{2})|["#;]|\\$/.test(dir)) return true; // cannot tell where Git would look
          const folder = hPath.resolve(top, dir);
          // Don't let a project's config send us outside it. The user's own config
          // may give every checkout a shared hooks folder.
          if (i < 2 && !under(top, folder) && !under(common, folder)) return true;
          folders.add(folder);
          if (hPath.basename(folder) === '_') folders.add(hPath.dirname(folder)); // Husky
          set = true;
        }
        if (set) break;
      }
      const files = [...folders].flatMap((dir) => ['pre-commit', 'commit-msg'].map((hook) => hPath.join(dir, hook)));
      return files.concat(HOOK_MANAGERS.map((name) => hPath.join(top, name))).some((file) => {
        const text = read(file);
        return text === null || /deny-paths-hook\.mjs|guards[-_]md(?:-py)?(?:@[^\s"']+)?["']?(?::git-|[ -])(?:pre-commit|commit-msg)/i.test(text)
          || (/\.pre-commit-config\.ya?ml$/i.test(file) && /framerslab\/guards\.md/i.test(text));
      });
    };

    // A cmd for loop gives the body a filename even when %~fi or %~si changes
    // its spelling. Give the regular loop reader the original name in each case.
    const cmdLoops = (text) => text.replace(/\bfor\s+%{1,2}([a-z])\s+in\s*\(([^()\n]+)\)\s+do\s+@?([^\r\n]+)/gi, (_all, letter, files, body) => {
      const uses = new RegExp(`%{1,2}(?:~[fdpnxsatz]*)?${letter}`, 'gi');
      return `for ${letter} in ${files}; do ${body.replace(uses, '$' + letter)}; done`;
    });
    const readAll = (text) => {
      const out = [];
      // The same as [ -e file ] || cp template file. Only translate a single guarded
      // copy to the very path tested, so whatNeverRuns can tell whether it runs.
      if (run.shell === 'pwsh') {
        const guard = /^\s*if\s*\(\s*(?:!|-not)\s*\(\s*Test-Path\s+(['"]?)([\w.\\/-]+)\1\s*\)\s*\)\s*\{\s*((?:copy-item|cp|cpi)\s+(['"]?)[\w.\\/-]+\4\s+(['"]?)([\w.\\/-]+)\5)\s*;?\s*\}\s*$/i.exec(text);
        if (guard && guard[2] === guard[6]) text = `[ -e ${guard[2].replace(/\\/g, '/')} ] || ${guard[3]}`;
        run.isTranslated = Boolean(guard && guard[2] === guard[6]);
      }
      readShell(run.shell === 'cmd' ? cmdLoops(text) : text, out, run);
      return run.shell === 'sh' ? joinQuestions(out) : out;
    };
    // The command itself: `then`, VAR=value and the like off its front, and past sudo, timeout 5, nice -n 10 or xargs -0.
    const commandOf = (given) => {
      // cmd: if not exist .env copy .env.example .env. The command is the copy, and where there is one it never runs.
      const asked = run.shell === 'sh' ? -1 : given.findIndex((w) => !/^(?:if|not|\/i)$/i.test(w.text));
      const asks = /^exist$/i.test(given[asked]?.text) ? asked : -1;
      const unless = asks > 0 && /^not$/i.test(given[asks - 1].text) ? given[asks + 1]?.text : undefined;
      const isSet = run.shell === 'pwsh' && given.length > 2 && !given[0].quoted && /^[+]?=$/.test(given[1].text) && !given[1].quoted; // $there = Test-Path '.env'
      const words = asks >= 0 && given[asks + 2] ? given.slice(asks + 2) : isSet ? given.slice(2) : given;
      let at = 0;
      let xargs = false;
      let dir = '';
      for (;;) {
        while (at < words.length && (RESERVED_RE.test(words[at].text) || ASSIGNS_RE.test(words[at].text))) {
          const named = words[at].text === 'function' && words[at + 1];
          at += named ? 2 : 1;
          if (words[at] && words[at].text === '-p' && words[at - 1].text === 'time') at += 1;
        }
        const wrapper = programName(words[at] && words[at].text);
        const boxed = /^(?:docker|docker-compose|podman|podman-compose|nerdctl|kubectl|oc)$/.test(wrapper);
        const box = boxed ? words.findIndex((w, i) => i > at && /^(?:exec|run)$/.test(w.text)) : at;
        if (box === -1 || !(box > at || WRAPPER_RE.test(wrapper) || wrapper === 'script')) break;
        const list = /^(?:xargs|parallel|foreach-object|%)$/i.test(wrapper);
        let next;
        if (boxed || /^(?:sudo|doas)$/.test(wrapper)) {
          // Past its own flags and their values, and for a container past its name: sudo -u test cat, docker compose run --rm test cat.
          const valued = boxed
            ? /^(?:-[ceuwvplmfn]|--(?:env|env-file|user|workdir|volume|publish|name|entrypoint|network|label|memory|cpus|container|namespace|mount|platform|pull|hostname|add-host|cap-add|cap-drop|device|dns|expose|ip|link|restart|runtime|shm-size|tmpfs|ulimit|volumes-from|image))$/
            : /^(?:-[ughpCDRTUrt]|--(?:user|group|host|prompt|chdir|chroot|role|type|other-user|close-from))$/;
          const dashes = words.findIndex((w, i) => i > box && w.text === '--');
          next = dashes === -1 ? box + 1 : dashes + 1;
          while (dashes === -1 && words[next] && words[next].text.startsWith('-')) next += valued.test(words[next].text) ? 2 : 1;
          if (dashes === -1 && boxed) next += 1; // the service, the container or the image
          if (next >= words.length) next = -1;
        } else {
          next = words.findIndex((w, i) => i > box && isKnown(programName(w.text)) && !(w.text === 'install' && /^(?:npm|pnpm|yarn|uvx?|pipx|poetry|pipenv|bundle|mise)$/.test(wrapper)));
        }
        if (next === -1 && list) {
          next = at + 1;
          while (words[next] && words[next].text.startsWith('-')) next += /^(?:-[nIPdLsaE]|--(?:max-args|max-procs|max-lines|delimiter|arg-file))$/.test(words[next].text) ? 2 : 1;
        }
        if (next === -1) break;
        if (wrapper === 'env') words.slice(at, next).forEach((w, i, all) => { if (/^(?:-C|--chdir)$/.test(w.text) && all[i + 1]) dir = all[i + 1].text; else if (/^--chdir=./.test(w.text)) dir = w.text.slice(8); });
        xargs = xargs || list;
        at = next;
      }
      const own = words.slice(at);
      return { head: programName(own[0] && own[0].text), own, xargs, dir, unless, before: words.slice(0, at).filter((w) => !ASSIGNS_RE.test(w.text) && !RESERVED_RE.test(w.text)), words };
    };
    // The text a shell is told to run: what follows -c, or the rest of the line for cmd and PowerShell.
    const shellText = (own) => {
      const head = programName(own[0] && own[0].text);
      if (!SHELL_RE.test(head)) return null;
      const whole = /^(?:cmd|pwsh|powershell)$/i.test(head);
      const encoded = (flag) => /^-e/i.test(flag) && ('-encodedcommand'.startsWith(flag.toLowerCase()) || /^-ec$/i.test(flag));
      const ps = /^(?:pwsh|powershell)$/i.test(head);
      const at = own.findIndex((w, i) => i > 0 && ((whole ? /^(?:-c|-command|\/[ck])$/i : /^-(?!-)[A-Za-z]*c[A-Za-z]*$/).test(w.text) || (ps && encoded(w.text))));
      if (ps && at === -1) { // powershell "gc .env": without a flag the rest is the command, unless it is a script
        const first = own.findIndex((w, i) => i > 0 && !w.text.startsWith('-') && !/^-(?:ex\w*|ep|version|v|outputformat|inputformat|windowstyle|w|configurationname|workingdirectory|wd|file|f)$/i.test(own[i - 1].text));
        if (first > 0 && !/^-(?:file|f)$/i.test(own[first - 1].text) && !/\.ps1$/i.test(own[first].text)) return { text: own.slice(first).map((w) => (w.quoted ? w.text : w.raw)).join(' '), others: own.slice(1, first), given: [] };
      }
      let from = at + 1;
      while (!whole && at !== -1 && own[from] && /^[-+](?!-)[A-Za-z]+$/.test(own[from].text)) from += /[oO]$/.test(own[from].text) ? 2 : 1; // bash -c -e 'cat .env'
      if (at === -1 || !own[from]) return null;
      if (ps && encoded(own[at].text)) return { text: Buffer.from(own[from].text, 'base64').toString('utf16le').replace(/^\uFEFF/, ''), others: own.slice(1, at).concat(own.slice(from + 1)), given: [] };
      if (ps && own[from].text === '-') return null;
      return { text: whole ? own.slice(from).map((w) => w.raw).join(' ') : own[from].text, others: own.filter((_w, i) => i > 0 && (whole ? i < at : head === 'script' ? i !== from : i < from)), given: whole ? [] : own.slice(from + 1) };
    };
    // A shell or an interpreter that is given no script runs what it is handed.
    const runsInput = ({ head, own }) => (INTERPRETER_RE.test(head || '') ? !own.some((w, i) => i > 0 && /^-m/.test(w.text)) && own.slice(1).every((w) => w.text.startsWith('-'))
      : own.slice(1).every((w, i, all) => /^[-+]/.test(w.text) || (i > 0 && SHELL_RE.test(head || '') && /^(?:[-+](?!-)[A-Za-z]*[oO]|--(?:rcfile|init-file))$/.test(all[i - 1].text)))) || (SHELL_RE.test(head || '') && own.some((w, i) => i > 0 && /^-(?!-)[A-Za-z]*s[A-Za-z]*$/.test(w.text))) || own.some((w) => /^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(w.text));
    // sd FIND REPLACE file, rpl OLD NEW file: the first two words are texts. With an option nobody here knows every word counts as a file.
    const withoutTexts = (words, head) => {
      const flags = head === 'sd' ? /^(?:-[psFA]+|-n=?\d+|-f=?[a-z]+|--(?:preview|fixed-strings|string-mode|across)|--(?:flags|max-replacements)=.*)$/
        : /^(?:-[iwbqvsRepfdFmE]+|-x.+|--(?:recursive|ignore-case|whole-words|backup|quiet|verbose|dry-run|escape|prompt|force|keep-times|fixed-strings|extended-regex|match-case)|--(?:encoding|glob)=.*)$/;
      const valued = head === 'sd' ? /^(?:-[nf]|--(?:max-replacements|flags))$/ : /^(?:-x|--encoding|--glob)$/;
      let i = 0;
      while (i < words.length && /^-./.test(words[i].text) && words[i].text !== '--') {
        if (!flags.test(words[i].text) && !valued.test(words[i].text)) return words;
        i += valued.test(words[i].text) ? 2 : 1;
      }
      if (words[i] && words[i].text === '--') i += 1;
      const texts = words.slice(i, i + 2);
      const isBehindEnd = i > 0 && words[i - 1].text === '--';
      // A variable without quotes can be no word or several, and then other words are the texts.
      const isOpen = texts.some((w) => (w.from || w).refs.some((ref) => !ref.quoted || ref.all || /^[@*]$/.test(ref.name)) || (!isBehindEnd && /^-./.test(w.text)));
      return texts.length < 2 || isOpen ? words : words.filter((w) => !texts.includes(w));
    };
    // diff -L before -L after a b, -I 'e.key', -rx .env: what a side is called in the output, which lines do not count, which names are left out.
    // -X file and --from-file name files, and -U 3 and the like take the next word all the same.
    const withoutLabels = (words) => {
      const left = [];
      for (let i = 0; i < words.length; i += 1) {
        const { text } = words[i];
        if (text === '--') return [...left, ...words.slice(i)];
        const labelled = /^-[aBbcdEeilNnPpqrsTtuvwyZ]*[DFILSx]([\s\S]*)$/.exec(text) || /^--(?:label|ignore-matching-lines|show-function-line|exclude|ifdef|starting-file|(?:(?:old|new|unchanged)-)?line-format|(?:old|new|unchanged|changed)-group-format)(=[\s\S]*)?$/.exec(text);
        if (labelled) {
          if (!labelled[1]) i += 1;
          continue;
        }
        left.push(words[i]);
        if (/^(?:-[ACUWX]|--(?:algorithm|width|horizon-lines|tabsize|exclude-from|from-file|to-file))$/.test(text) && words[i + 1]) left.push(words[(i += 1)]);
      }
      return left;
    };
    // less +/event.key, -p event.key, -t tag; vim +/event.key, -c /event.key, -t tag: what they go to. In vim more than a pattern can stand behind
    // the second slash, and then the word is judged as before.
    const withoutGoals = (words, head) => {
      const isLess = /^(?:less|more)$/.test(head); // on a Mac more is less, elsewhere its -p takes no value
      const SEARCH_RE = /^\/(?:\\.|[^\\/|])*(?:\/[-+\d]*)?$/;
      const left = [];
      for (let i = 0; i < words.length; i += 1) {
        const { text } = words[i];
        const behind = words[i + 1] ? words[i + 1].text : '';
        if (text === '--') return [...left, ...words.slice(i)]; // files from here on
        if (isLess ? /^\+\+?\/[^|]*$/.test(text) || (head === 'less' && /^(?:-[aAcCdeEfFgGiIJKLmMnNqQrRsSuUvVwWX~]*[pt].|--(?:pattern|tag)=)/.test(text)) : text.startsWith('+') && SEARCH_RE.test(text.slice(1))) continue;
        if (isLess ? head === 'less' && /^(?:-[aAcCdeEfFgGiIJKLmMnNqQrRsSuUvVwWX~]*[pt]|--(?:pattern|tag))$/.test(text) : text === '-t' || (text === '-c' && SEARCH_RE.test(behind))) {
          i += 1;
          continue;
        }
        left.push(words[i]);
        if (isLess && /^(?:-[bhjkoOPTxyzD]|--(?:buffers|max-back-scroll|jump-target|lesskey-file|log-file|LOG-FILE|prompt|tag-file|tabs|max-forw-scroll|window|color))$/.test(text) && behind) left.push(words[(i += 1)]);
      }
      return left;
    };
    // What jq, gojq and jaq open: the files behind the filter, what --rawfile and --slurpfile read, and with -f the file that holds the filter. The
    // rest are texts: the filter, the names and values of --arg, and what stands behind --args and --jsonargs.
    const jqFiles = (words) => {
      const [flags, places, read] = [[], [], []];
      let [strings, ended, fromFile] = [false, false, false];
      for (let i = 0; i < words.length; i += 1) {
        const { text } = words[i];
        if (ended || !/^-./.test(text)) places.push({ word: words[i], isText: strings });
        else if (text === '--') ended = true;
        else if (/^--(?:args|jsonargs)$/.test(text)) strings = true;
        else if (/^--(?:arg|argjson)(?:=|$)/.test(text)) i += text.includes('=') ? 1 : 2; // gojq --arg=name value
        else if (/^--(?:slurpfile|rawfile|argfile)(?:=|$)/.test(text)) {
          i += text.includes('=') ? 1 : 2;
          if (words[i]) read.push(words[i]);
        } else if (/^(?:--indent|-L|--library-path)$/.test(text)) i += 1;
        else {
          fromFile = fromFile || /^(?:-(?![-L])[A-Za-z]*f[A-Za-z]*|--from-file)$/.test(text);
          flags.push(words[i]);
        }
      }
      return [...flags, ...places.filter((one, i) => (i === 0 ? fromFile : !one.isText)).map((one) => one.word), ...read];
    };
    // The programs an interpreter is given on the line, and the words that follow its own: its script and what the script is given.
    const inlineOf = ({ head, own }) => {
      if (ALWAYS_INLINE_RE.test(head)) return { texts: own.slice(1).map((w) => w.text), rest: [], prints: false, taken: new Set() };
      const texts = [];
      const taken = new Set(); // the words that are programs, no files
      let prints = false;
      let isRun = false;
      let i = 1;
      for (; i < own.length; i += 1) {
        const { text } = own[i];
        const glued = i > 0 && /^-(?!-)[A-Za-z0-9]*?[ce]([\s\S]*[^A-Za-z0-9.:=,_-][\s\S]*)$/.exec(text); // python3 -c"…"
        if (glued) {
          texts.push(glued[1]);
          taken.add(own[i]);
        } else if (/^(?:-(?!-)[A-Za-z0-9]*[cepr]|--eval|--execute|--print|eval|runner)$/i.test(text) && own[i + 1] && !(head === 'deno' && text === 'eval')) {
          prints = prints || /^(?:-(?!-)[A-Za-z0-9]*p|--print)$/.test(text);
          texts.push(own[i + 1].text);
          taken.add(own[i + 1]);
          i += 1;
        } else if (/^--(?:eval|execute|print)=/.test(text)) {
          taken.add(own[i]);
          texts.push(text.slice(text.indexOf('=') + 1));
        } else if (/^(?:node|nodejs|bun|tsx)$/.test(head) && /^--test-(?:name|skip)-pattern(?:=|$)/.test(text)) { // what a test is called is no file
          if (!text.includes('=')) i += 1;
          if (own[i]) taken.add(own[i]);
        } else if (text === '-m') {
          if (own[i + 1] && own[i + 1].text === 'timeit') for (const w of own.slice(i + 2)) if (!w.text.startsWith('-')) texts.push(w.text); // it runs what it is given
          i += 2; // python -m module: the rest is the module's
          break;
        } else if (/^(?:-[IWX]|--require|--import|--loader|--experimental-loader|--cwd|--config|--conditions|--watch-path|--env-file|--env-file-if-exists|--disable-warning|--input-type|--title|--test-(?:reporter|reporter-destination|concurrency|timeout|shard|isolation|global-setup|rerun-failures|coverage-(?:include|exclude|lines|branches|functions)))$/.test(text) || (text === '-d' && /^php/.test(head)) || (text === '--filter' && head === 'bun')) {
          i += 1;
        } else if (/^(?:run|x)$/.test(text) && /^(?:bun|deno)$/.test(head)) {
          isRun = true; // bun run test is a script of the project
          continue;
        } else if (text === 'eval' && head === 'deno') { // its options stand between eval and the program
          const at = own.findIndex((w, k) => k > i && !w.text.startsWith('-') && !/^--(?:env-file|config|ext)$/.test(own[k - 1].text));
          if (at === -1) break;
          texts.push(own[at].text);
          taken.add(own[at]);
          i = at;
        } else if (!text.startsWith('-') || text === '-') {
          break;
        }
      }
      for (const w of own.slice(i)) if (/^--(?:eval|execute)=/.test(w.text)) texts.push(w.text.slice(w.text.indexOf('=') + 1)); // php artisan tinker --execute=…
      // What a test runner is told to run by name is no file: python -m pytest -k invalid_rsa_signature, node node_modules/.bin/jest -t 'event.key'
      const at = (k) => (own[k] ? own[k].text : '');
      // python -m coverage run -m pytest -k name is pytest as well
      const again = at(i - 2) === '-m' && at(i - 1) === 'coverage' ? own.findIndex((w, k) => k > i && own[k - 1].text === '-m') : -1;
      const isModule = at(i - 2) === '-m';
      const runner = programName(at(again !== -1 ? again : isModule ? i - 1 : i)).replace(/\.(?:[cm]?js|php)$/, '');
      const byName = { jest: /^(?:-t|--testNamePattern|--test-name-pattern)/, mocha: /^(?:-g|--grep|-f|--fgrep)/, phpunit: /^--(?:exclude-)?filter/, playwright: /^(?:-g|--grep-invert|--grep)/ };
      const filter = isModule ? { pytest: /^-[vqxsl]*[km]/, unittest: /^-[vqfbc]*k/ }[runner]
        : runner === 'test' && !isRun ? { bun: /^(?:-t|--test-name-pattern)/, deno: /^--filter/ }[head]
          : /^(?:artisan|manage\.py)$/.test(runner) ? (at(i + 1) === 'test' ? { artisan: byName.phpunit, 'manage.py': /^-k/ }[runner] : null)
            : /^(?:test_\w+|\w+_test)\.rb$/.test(runner) ? /^(?:-n|--name)/
              : { ...byName, vitest: byName.jest, _mocha: byName.mocha, pest: byName.phpunit, paratest: byName.phpunit }[runner];
      for (let k = (again !== -1 ? again : isModule ? i - 1 : i) + 1; filter && k < own.length && at(k) !== '--'; k += 1) {
        if (/^(?:-c|--config|--project|--reporter|--rootdir)$/.test(at(k))) {
          k += 1; // its value is no option
          continue;
        }
        const flag = filter.exec(at(k));
        if (flag && flag[0] === at(k)) {
          k += 1;
          if (own[k]) taken.add(own[k]);
        } else if (flag && (at(k)[flag[0].length] === '=' || /^-[a-z]+$/.test(flag[0]))) {
          taken.add(own[k]);
        }
      }
      return { texts, rest: own.slice(i), prints, taken };
    };
    const isInline = (it) => ALWAYS_INLINE_RE.test(it.head) || (INTERPRETER_RE.test(it.head) && inlineOf(it).texts.length > 0);
    // Whether a command opens the files it is given. git add, git rm and the like take the names and show nothing.
    const opensNames = ({ head, own }) => (head === 'git'
      ? /^(?:show|diff|grep|cat-file|blame|annotate|archive|bundle|format-patch|difftool|hash-object|apply|am)$/.test((own.slice(1).find((w) => !w.text.startsWith('-')) || { text: '' }).text) || (own.some((w) => /^(?:log|whatchanged)$/.test(w.text)) && own.some((w) => /^(?:-p|-u|--patch|-L.*|-U\d*|--unified.*|--cc|-c|-S.*|-G.*)$/.test(w.text)))
      : head !== '' && !NAMES_ONLY_RE.test(head) && !SILENT_RE.test(head));
    // Whether a command, or one in the text it hands to a shell, does what `test` asks with the names it is given.
    const does = (it, test) => {
      const run = shellText(it.own);
      if (run === null) return test(it); // a shell does what its text says
      const given = (w) => w.refs.length > 0 || /\{\}|%|@|_|\bX\b/.test(w.text);
      return readAll(run.text).some((c) => (c.words.length > 0 && does(commandOf(c.words), test)) || (test === changesFiles ? c.to : COUNTER_RE.test(commandOf(c.words).head) ? [] : c.from).some(given));
    };

    // A program that changes several files often keeps their folder apart: R = '/home/me/app/', then open(R + 'src/a.py', 'w'). A folder that only
    // stands in front of a name changes nothing by itself, and the names are judged as they are. Anywhere else, in shutil.rmtree(R), os.walk(R) or
    // Q = R, it stands for everything in it. `from` and `to` are where its letters begin and end in the program `text`, `names` are the texts in it,
    // and isText says of a place that it is in a comment or in such a text.
    const onlyInFront = (cwd, folder, from, to, { text, python, names, isText }) => {
      if (/\b(?:rmtree|rmSync|removedirs|extractall|unpack_archive|copytree|cpSync|emptyDir\w*)\b/.test(text)) return false; // these take a whole folder
      const top = hPath.resolve(cwd, folder);
      if (/^(?:[^/.][^/]*\/)*\.\w/.test(hPath.relative(repoRootReal, resolveRealPathBestEffort(top)).replace(/\\/g, '/'))) return false; // .claude: any new file in it may be a setting
      const given = names.map((one) => one.replace(/^\/+/, ''));
      const hidden = given.filter((one) => /^\.\w[\w-]*\/?$/.test(one)).slice(0, 20);
      if (given.some((one) => one && (isOwn(top, one) || hidden.some((dir) => dir !== one && isOwn(top, hPath.join(dir, one)))))) return false; // also where no such file is yet
      const NAME = `(?:[rbuf]{0,2}(["'\`])(?!\\.{0,2}/?\\1)([^"'\`\\n]*)\\1|(?![rbuf]{1,2}["'\`])[A-Za-z_$(])`; // a text that is more than . or /, a variable, a call
      const isLeftAlone = (pattern) => !ownListed(top, (near) => shellPattern(pattern.replace(/^\//, ''), true).test(near)); // R + 'src/**/*.ts'
      const names1 = (rest, before) => {
        const m = new RegExp(`^${before}${NAME}`).exec(rest);
        return m && m[2] !== undefined && hasPattern(m[2]) ? isLeftAlone(m[2]) : Boolean(m);
      };
      const isInFront = (start, end) => {
        const pre = text.slice(Math.max(0, start - 160), start).replace(/(?<!\w)[rbuf]{1,2}$/, '');
        const post = text.slice(end, end + 300).replace(/^\s*\)(?=\s*[/.])/, /\bPath\s*\(\s*$/.test(pre) ? '' : ')'); // Path('/home/me/app') / 'src'
        const turned = /\b(?:str|String)\s*\(\s*$/.exec(pre); // str(R) is R
        if (turned) return /^\s*\)/.test(post) && isInFront(start - (pre.length - turned.index), end + post.indexOf(')') + 1);
        if (/\b(?:print|log|info|debug|warn|error|write|write_text)\s*\((?:[^()]*,)?\s*[rf]{0,2}["'`][^"'`\n]*\{$/i.test(pre)) return true; // print(f'done in {R}')
        if (/\{$/.test(pre)) return /^\}\/?(?:[\w{$@-]|\.\w)/.test(post); // f'{R}/src/a.py', `${R}/src/a.js`
        if (/\b(?:print|log|info|debug|warn|error)\s*\([^()]*$/i.test(pre)) return /^\s*[,)]/.test(post);
        if (/\b(?:join|joinpath|resolve)\s*\(\s*$/.test(pre)) return names1(post, '\\s*,\\s*\\*?');
        if (/(?<!\bos\s{0,3}\.\s{0,3})\b(?:len|repr|is_?dir|exists\w*|relpath|relative|relative_to|starts_?with|removeprefix|replace(?:All)?)\s*\((?:[^()]*,)?\s*$/i.test(pre)) return /^\s*[,)]/.test(post); // only asked
        if (/\bassert\b[^\n;]*,\s*$|\bsys\s*\.\s*path\s*\.\s*(?:insert\s*\(\s*\d+\s*,|append\s*\()\s*$/.test(pre)) return /^\s*(?:\)|[;\n]|$)/.test(post);
        if (/\bcwd\s*[:=]\s*$/.test(pre)) return /^\s*[,)}]/.test(post); // the command is judged in that folder
        if (/\[\s*["']git["']\s*,\s*["']-C["']\s*,\s*$/.test(pre)) return !/^[^\]]*(?:--no-veri|hookspath)/i.test(post) && /^\s*,\s*["'](?:add|blame|branch|cat-file|commit|describe|diff|fetch|for-each-ref|grep|log|ls-files|ls-tree|merge-base|push|remote|rev-list|rev-parse|show|status)["']/.test(post);
        if (/\bchdir\s*\(\s*$/.test(pre) && samePath(top, hPath.resolve(cwd))) return /^\s*\)/.test(post); // it is there already
        if (/\bchdir\s*\(\s*$/.test(pre)) return /^\s*\)/.test(post) && !/["'`]\.\/?["'`]|\b(?:walk|listdir|scandir|iterdir|r?glob\w*|readdir\w*|opendir|getcwd|cwd)\b/.test(text);
        const found = /^\s*\.\s*(r?)glob\s*\(\s*[rbuf]{0,2}["']([^"'\n]+)["']/.exec(post);
        if (found) return isLeftAlone(found[1] ? `**/${found[2]}` : found[2]) && isLeftAlone(found[2]);
        if (/^\s*\.\s*(?:exists\s*\(|is_dir\s*\(|name\b)/.test(post)) return true;
        return names1(post, '\\s*\\+\\s*') || (python && (names1(post, '\\s*/(?!/)\\s*') || names1(post, '\\s*\\.\\s*joinpath\\s*\\(\\s*\\*?')));
      };
      const quote = from - 1;
      const named = /(?:^|[\n;]|\b(?:const|let|var)\s(?:[^;\n]*,)?)\s*([A-Za-z_$][\w$]*)\s*(?::\s*[\w.]+\s*)?=\s*((?:pathlib\s*\.\s*)?Path\s*\(\s*)?[rbuf]{0,2}$/.exec(text.slice(Math.max(0, quote - 200), quote));
      if (!named || !(named[2] ? /^\s*\)(?:\s*\.\s*(?:resolve|absolute|expanduser)\s*\(\s*\))?\s*(?:[;\n#]|$)/ : /^\s*(?:[;\n#,]|\/\/|$)/).test(text.slice(to + 1, to + 120))) return isInFront(quote, to + 1);
      const uses = Array.from(text.matchAll(new RegExp(`(?<![\\w$.])${named[1].replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}(?![\\w$])`, 'g'))).map((m) => m.index).filter((at) => (at < quote - named[0].length || at > to) && !isText(at));
      return uses.length > 0 && uses.length < 200 && uses.every((at) => isInFront(at, at + named[1].length));
    };

    const visit = (commands, startDirs, depth, source = cmdStr) => {
      const isTranslated = Boolean(run.isTranslated); // of this text: what is read later has its own
      const closed = new Map(run.closed);
      if (depth > 12) throw { tooMuch: 'shell command nested too deeply to read' };
      const powerShell = run.shell === 'pwsh';
      const inner = (text, cwd, shell = run.shell) => {
        const before = vars; // what the inner text sets stays in it
        const outer = run.shell;
        run.shell = shell;
        visit(readAll(text), [cwd], depth + 1, text);
        run.shell = outer;
        vars = before;
      };
      const runText = (text, cwd) => {
        const said = text.trim().replace(/^!\s*/, '').replace(/^--?[A-Za-z][\w-]*=(?=\S+\s)/, '');
        const isCommand = () => {
          try {
            return /[;&|\n]/.test(said) && said.length < 20000 && readAll(said).some((c) => c.words.length > 0 && isKnown(commandOf(c.words).head));
          } catch {
            return false; // no command
          }
        };
        if (/\s/.test(said) && (isKnown(programName(said.split(/\s/, 1)[0])) || isCommand())) inner(said, cwd);
      };
      // The strings in a one-line program: a file it names, or a command it runs.
      // `marks` is where the texts stand that it puts together itself: then only those are judged.
      const program = (given, cwd, lang = '', marks = null) => {
        const python = /^(?:i?python|pypy)/.test(lang);
        const near = powerShell && !lang ? 600 : 80; // how much in front of a text says what it is for
        const cmdlets = powerShell && !lang; // PowerShell itself: ` is no quote there, and a here-string is one text whatever stands in it
        if (cmdlets) given = given.replace(/@(["'])[ \t]*\r?\n([\s\S]*?)\r?\n\1@/g, (all, q, body) => (/^\s*[\w.\\/:~$-]+\s*$/.test(body) ? all : blankAround(all, q === '"')));
        const isMade = (from, to) => !marks || marks.some(([a, b]) => a < to && from < b);
        const text = marks ? given : (lang === 'tclsh' ? given.replace(/\b(open|source|exec\s+\w+)\s+(?!["-])([^\s\]"]+)/g, '$1 "$2"') : /^(?:js|python|ruby|awk)$/.test(familyOf(lang)) ? given.replace(/\\\r?\n/g, '') : given).replace(/(?:\bqq?|%[qQ])([([{<|!/])([^)\]}>|!/\n]*)[)\]}>|!/]/g, '"$2"').replace(/\bqw\s*[([{<]([^)\]}>]*)[)\]}>]/g, (_m, body) => body.trim().split(/\s+/).map((word) => `"${word}"`).join(', ')); // Perl's q(.env) and qw(.env), Ruby's %q(.env)
        const inQuotes = (from) => Array.from(from.matchAll(cmdlets ? /(["'])((?:(?!\1)[^\n]){1,4096})\1/g : python ? /(["'])((?:(?!\1)[^\\\n]|\\.){1,4096})\1/g : /(["'`])((?:(?!\1)[^\\\n]|\\.){1,4096})\1/g));
        // Notes and regular expressions hold quotes that are none: /* don't */, /"/g. The texts are looked for with them and without.
        const apart = [];
        const isApart = (at) => apart.some(({ from, to }) => from <= at && at < to);
        if (lang && text.length < 200000 && !wordsOf(text, lang, 0, text.length, apart)) apart.length = 0;
        const longer = inQuotes(text);
        const without = () => {
          let left = '';
          let at = 0;
          for (const { from, to } of apart) {
            left += text.slice(at, from) + text.slice(from, to).replace(/[^\n]/g, ' ');
            at = to;
          }
          return left + text.slice(at);
        };
        const plainer = apart.length > 0 ? inQuotes(without()) : longer;
        // In a comment, or in a text and not in the part of it that is code: {R} in f'{R}/a', ${R} in `${R}/a`.
        const tripled = python ? Array.from(text.matchAll(/("""|''')[\s\S]*?\1/g)) : [];
        const isText = (at) => isApart(at) || [...tripled, ...(tripled.some((m) => m.index < at && at < m.index + m[0].length) ? [] : longer)].some((m) => m.index < at && at < m.index + m[0].length
          && !(python ? /(?<!\w)(?:f|rf|fr)$/i.test(text.slice(Math.max(0, m.index - 3), m.index)) && /\{[^{}]*$/.test(text.slice(m.index, at)) : m[1] === '`' && /\$\{[^{}]*$/.test(text.slice(m.index, at))));
        const names = Array.from(new Set(longer.slice(0, 400).map((m) => m[2]).filter((one) => one.length < 1024 && !/[\n\r\0]/.test(one)).flatMap((one) => [one, one.replace(/^[\s\S]*(?:\}|%s)\/(?=.)/, '')])));
        const inFront = new Set(); // the folders that only stand in front of names
        const isInFront = (file, from, to) => {
          const is = onlyInFront(cwd, file, from, to, { text, python, names, isText });
          if (is) inFront.add(file);
          return is;
        };
        const isQuoted = (from, to) => [longer, plainer].every((texts) => texts.some((m) => m.index < from - 1 && m.index + m[0].length > to + 1 && m[1] !== '`' && !/(?:\b(?:eval|exec\w*|system|popen|Popen|spawn\w*|run|call|check_\w+|getoutput|sh|shell)\s*\(\s*\[?\s*|\b(?:system|exec|sh)\s+)$/.test(text.slice(Math.max(0, m.index - 40), m.index)))); // text that only quotes the name, unless the program runs that text
        const writes = WRITER_RE.test(text);
        const opens = OPENER_RE.test(text);
        const justData = (before, after) => (cmdlets && PS_TEXTS.some(({ front, back, held }) => front.test(before) && (!back || back.test(after)) && !(held && isHeld(before))))
          || ASKS_ONLY.some(([call, end]) => call.test(before) && end.test(after));
        let noted = false; // an ignore file it names was judged
        // A raw string and a name in SQL stand as they are.
        const readString = (word, at) => {
          if (!lang || /^(?:sqlite3|duckdb)$/.test(lang)) return word;
          if (python && /\b(?:[bf]?r|r[bf])$/i.test(text.slice(Math.max(0, at - 3), at))) return word;
          return readQuoted(word, lang, text[at]);
        };
        const { isStored, isData, lists, handed } = readProgram(text, python, readString);
        // The folders a command it runs may start in: execSync('cat prod.txt', { cwd: 'secrets' }), os.chdir('secrets'), and R = '/home/me/app' with
        // subprocess.run([...], cwd=R). A command that is given a folder starts there and nowhere else. `end` is where its words end.
        const CWD = /\bcwd\s*[:=]\s*(?:str\s*\(\s*)?(?:[rbuf]{0,2}["'`]([^"'`\n]+)["'`]|([A-Za-z_$][\w$]*))/;
        const valuesOf = (one) => Array.from(text.matchAll(new RegExp(`(?<![\\w$.])${one.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}\\s*(?::\\s*[\\w.]+\\s*)?=\\s*(?:(?:pathlib\\s*\\.\\s*)?Path\\s*\\(\\s*)?[rbuf]{0,2}["'\`]([^"'\`\\n]+)["'\`]`, 'g'))).slice(0, 5).map((m) => m[1]);
        const foldersOf = (found) => Array.from(new Set(found.flatMap((m) => (m[1] === undefined ? valuesOf(m[2]) : [m[1]])).map((dir) => hPath.resolve(cwd, dir)))).filter(isFolder).slice(0, 10);
        const movedTo1 = foldersOf([
          ...Array.from(text.matchAll(/\bchdir\s*\(?\s*(?:str\s*\(\s*)?(?:[rbuf]{0,2}["'`]([^"'`\n]+)["'`]|([A-Za-z_$][\w$]*))/g)).slice(0, 20),
          ...Array.from(text.matchAll(new RegExp(CWD, 'g'))).slice(0, 50).filter((m) => /(?:=\s*\{|\bdict\s*\(|\breturn\s*\{)[^{}()]*$/.test(text.slice(Math.max(0, m.index - 160), m.index))), // opts = { cwd: 'secrets' }
        ]);
        const placesAt = (end) => {
          let depth = 0;
          let at = end;
          for (; at < text.length && at < end + 800; at += 1) {
            if ('([{'.includes(text[at])) depth += 1;
            else if (')]}'.includes(text[at]) && (depth -= 1) < 0) break;
          }
          const own = CWD.exec(text.slice(end, at));
          const given = own ? foldersOf([own]) : [];
          return given.length > 0 ? given : Array.from(new Set([cwd, ...movedTo1]));
        };
        for (const said of marks ? [] : handed) if (!/\bexec\s*\(\s*["'`]/.test(text)) inner(said, cwd); // a text of several lines that is run
        // ['cat', '.env'] handed to a call that runs it is a command: its words are judged as such.
        const commandLists = [];
        for (const list of lists) {
          if (list.mixed || text[list.from] !== '[' || !isMade(list.from, list.to)) continue;
          const before = text.slice(Math.max(0, list.from - 160), list.from);
          const call = /\b(?:run|call|check_call|check_output|Popen|exec\w*|spawn\w*|system)\s*\(\s*(?:args\s*=\s*)?(?:(["'`])([^"'`\s]+)\1\s*,\s*)?$/.exec(before);
          const held = /([\w$]+)\s*=\s*$/.exec(before);
          if (!call && !(held && new RegExp(`\\b(?:run|call|check_call|check_output|Popen|exec\\w*|spawn\\w*)\\s*\\(\\s*\\*?${held[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(text))) continue;
          commandLists.push(list);
          const line = [...(call && call[2] ? [call[2]] : []), ...list.words].map((word) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, "'\\''")}'`)).join(' ');
          for (const dir of placesAt(list.to + 1)) inner(line, dir);
        }
        const isWord = (at) => commandLists.some((list) => list.from < at && at < list.to);
        const sql = /^(?:sqlite3|duckdb)$/.test(lang); // there a name is a value, unless a file is read or written by it
        for (const m of text.matchAll(python || cmdlets ? /(?<=["'])[^\s"'`]+(?=["'])/g : /(?<=["'`])[^\s"'`]+(?=["'`])/g)) {
          if (!isMade(m.index, m.index + m[0].length)) continue;
          // A closing quote and the next opening quote can surround code such as ).replace(/\.env/g,
          // Only skip a span containing a regex token. In a real path string the slashes are part of the string.
          if (apart.some(({ from, to, regex }) => regex && m.index <= from && to <= m.index + m[0].length)) continue;
          if (isWord(m.index) || isData(m.index, m.index + m[0].length) || (sql && !/(?:\b(?:from|to|attach(?:\s+database)?|readfile\s*\(|read_\w+\s*\(|glob\s*\()|^\s*\.\w+[^\n;]*)\s*["']$/im.test(text.slice(Math.max(0, m.index - 80), m.index)))) {
            noted = noted || IGNORE_FILE_RE.test(`/${m[0]}`);
            continue;
          }
          const given1 = (isApart(m.index) ? m[0] : readString(m[0], m.index - 1)).replace(/\\+$/, '').replace(/^[<>+|]+/, ''); // Perl's open(F, ">GUARDS.md")
          const plain = given1.replace(/^(?:\$\{?pwd\}?|\$\(\s*(?:Get-Location|pwd)\s*\))[\\/]/i, '').replace(/\\(?=[\w.])/g, '/'); // PowerShell's "$PWD\.env"
          const file = plain !== given1 && exists(cwd, plain) && !exists(cwd, given1) ? plain : given1;
          if (!file || file.length > STRING_MAX || /^(?:[a-z][a-z0-9+.-]*:\/\/|[./]+$)/i.test(file) || /[\n\r]/.test(file)) continue; // a line to write is no name
          const before = text.slice(Math.max(0, m.index - near), m.index - 1).replace(/\\$/, '');
          const after = text.slice(m.index + m[0].length + 1, m.index + m[0].length + near + 120);
          if (/\b[ir]?glob(?:Sync)?\s*\(\s*$/.test(before) && hasPattern(file)) {
            name({ text: file, glob: file, raw: file }, cwd);
            const isOpened = (near) => shellPattern(file, /\brglob|\)\.glob/.test(before)).test(near);
            // Path('docs').rglob('*.md'), or docs = Path('docs') and then docs.rglob('*.md'): the pattern is asked of that folder and of no other.
            // Path('docs'), Path('docs').resolve(), Path.cwd() / 'docs', and a name that holds one of them.
            const lit = (n) => `[rbuf]{0,2}(["'])([^"'\\n]+)\\${n}`;
            const HERE = `(?:pathlib\\s*\\.\\s*)?Path\\s*(?:\\.\\s*cwd\\s*\\(\\s*\\)|\\(\\s*(?:["']\\.["'])?\\s*\\))`;
            const FOLDER = `(?:(?:pathlib\\s*\\.\\s*)?Path\\s*\\(\\s*${lit(1)}\\s*\\)|\\(?\\s*${HERE}\\s*/\\s*${lit(3)}\\s*\\)?)(?:\\s*\\.\\s*(?:resolve|absolute|expanduser)\\s*\\(\\s*\\))*`;
            const asked = new RegExp(`(?:${FOLDER}|(?<![\\w$.])([A-Za-z_$][\\w$]*))\\s*\\.\\s*r?glob\\s*\\(\\s*[rbuf]{0,2}$`).exec(text.slice(Math.max(0, m.index - 300), m.index - 1));
            const heldBy1 = (one) => Array.from(text.matchAll(new RegExp(`(?<![\\w$.])${one.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}\\s*(?::\\s*[\\w.]+\\s*)?=\\s*${FOLDER}\\s*(?:[;\\n#]|$)`, 'g'))).slice(0, 5).map((found) => found[2] ?? found[4]);
            const given2 = !asked ? [] : asked[2] !== undefined ? [asked[2]] : asked[4] !== undefined ? [asked[4]] : [...heldBy1(asked[5]), ...valuesOf(asked[5])];
            const isPlain = given2.length > 0 && given2.every((one) => !/[{}$%*?]|^[./]*$/.test(one));
            const tops = isPlain ? given2.map((one) => hPath.resolve(cwd, one)).filter(isFolder) : [cwd];
            if (writes || OVERWRITES_RE.test(text)) for (const top of tops) for (const { abs, near } of keepingBelow(top)) if (FLOW_RE.test(abs.replace(/\\/g, '/')) && isOpened(near)) record(cwd, abs, leftByProgram(text, cwd, hPath.relative(cwd, abs).replace(/\\/g, '/')));
            const rel = writes && tops.map((top) => ownListed(top, isOpened)).find(Boolean);
            if (rel) refuseChange(`a one-line program that opens "${file}" and could change "${rel}" ${HUMAN}`);
          }
          const named = readEscapes(file).replace(/^[\s\S]*\$\{[^}]*\}\//, '').replace(/^\/(?=\.[\w.-]*ignore$)/, '');
          if (IGNORE_FILE_RE.test(`/${named}`) && !/\s/.test(named) && (writes || OVERWRITES_RE.test(text))) {
            record(cwd, named, leftByProgram(text, cwd, named));
            noted = true;
          }
          const there = exists(cwd, file);
          if (/(?:\bshutil\s*\.\s*rmtree|\brm(?:dir)?(?:Sync)?|\brimraf(?:Sync)?)\s*\(\s*$/.test(before) && there && isMadeAgain(cwd, file)) continue;
          if (justData(before, after) || (!there && !OWN_HINT_RE.test(file) && (!deniedByName(file) || isOnlyWord(file))) || isQuoted(m.index, m.index + m[0].length)) continue;
          if (!opens && !writes && !(cmdlets && PS_PICKS_RE.test(before))) continue; // it prints, compares or counts: nothing in it opens a file
          const flows1 = there ? heldIn(cwd, file) : [];
          if (flows1.length > 0 && flows1.every((rel) => FLOW_RE.test(rel))) { // a workflow, or the folder of some
            if (writes || OVERWRITES_RE.test(text)) for (const rel of flows1) record(repoRootReal, rel, leftByProgram(text, repoRootReal, rel));
            continue;
          }
          if (writes && (isOwn(cwd, file) || (there && heldBy(cwd, file) && WANDERS_RE.test(text) && !isInFront(file, m.index, m.index + m[0].length))) && !ONLY_READS.some(([call, end]) => call.test(before) && end.test(after))) {
            refuseChange(`a one-line program that names "${file}" and could change it. Read it with cat instead`);
          }
          look(cwd, file, false);
        }
        // Names the search above does not see: one with a blank in it, and one put together: os.path.join('secrets', 'prod.txt'),
        // Path('secrets') / 'prod.txt', f'{folder}/prod.txt', a name read after os.chdir('secrets').
        if (!marks && (opens || writes)) {
          const whole = new Set();
          const parts = new Set();
          for (const m of longer.slice(0, 400)) {
            const [from, to] = [m.index + 1, m.index + m[0].length - 1];
            const one = readString(m[2], m.index);
            if (one.length > 1024 || /[\n\r\0]/.test(one) || /^[./\\]*$/.test(one) || isStored(m.index) || isData(from, to) || isQuoted(from, to)) continue;
            if (justData(text.slice(Math.max(0, from - near), from - 1), text.slice(to + 1, to + near + 120))) continue;
            whole.add(one);
            parts.add(one);
            parts.add(one.replace(/^[\s\S]*(?:\}|%s)\/(?=.)/, '').replace(/^\/(?=.)/, (slash) => (exists(cwd, one) ? slash : '')));
          }
          const given = Array.from(parts);
          const joined = new Set(); // what it names in a folder that stands in front
          let pairs = 0;
          for (const folder of parts) {
            if (pairs > 20000 || !isFolder(hPath.resolve(cwd, folder))) continue;
            for (const one of given) {
              pairs += 1;
              if (one !== folder && !hPath.isAbsolute(one) && exists(cwd, hPath.join(folder, one))) {
                parts.add(hPath.join(folder, one));
                if (inFront.has(folder)) joined.add(hPath.join(folder, one));
              }
            }
          }
          for (const one of parts) {
            if ((whole.has(one) && !/\s/.test(one)) || !exists(cwd, one)) continue;
            if (writes && (isFolder(hPath.resolve(cwd, one)) ? joined.has(one) && heldBy(cwd, one) : isOwn(cwd, one))) refuseChange(`a one-line program that names "${one}" and could change it. Read it with cat instead`);
            look(cwd, one, false);
          }
        }
        const runsNamed = /\b(?:run|call|check_call|check_output|Popen|system|popen|getoutput|getstatusoutput|exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*[A-Za-z_$][\w$.]*\s*[,)]/.test(text); // cmd = "…"; run(cmd)
        const known = new Set(longer.map((m) => `${m.index} ${m[0].length}`));
        for (const m of longer.concat(plainer.filter((one) => !known.has(`${one.index} ${one[0].length}`)))) {
          if (isStored(m.index) || isWord(m.index) || !isMade(m.index, m.index + m[0].length)) continue;
          const said = readString(m[2], m.index).trim();
          const before = text.slice(Math.max(0, m.index - 60), m.index);
          if (/["'`](?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh["'`]\s*,\s*\[?\s*["'`]-[a-z]*c["'`]\s*,\s*[rbf]?$/.test(before)) { // ['sh', '-c', '…']
            inner(said.replace(/\\(["'`])/g, '$1'), cwd);
            continue;
          }
          // A string handed to a call may be run by it; one that is stored, printed or written to a file is text.
          const called = (m[1] === '`' && (/^(?:perl|ruby|irb|rails|php|julia)/.test(lang) || /[$\w)]$/.test(before))) || /\|\s*$/.test(before) || /^\s*\|\s*&?\s*getline\b/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 30)) || /\bargs\s*=\s*\[?\s*$/.test(before) || (runsNamed && /(?:(?<![=!<>])=|[[(,])\s*[rbf]?$/.test(before)) || (/(?:[\w$\])]\s*\(\s*\[?\s*|\b(?:system|exec|sh|do\s+shell\s+script)\s+)$/.test(before) && !/(?:write\w*|print\w*|log|info|warn|error|puts|echo|dump\w*|append\w*|push|add|set\w*|replace\w*|sub|format|join|split|search|match|compile|loads?|parse|stringify|get|has|includes|indexOf|endswith|startswith)\s*\(\s*\[?\s*$/i.test(before));
          if (/^[<>+|]+\s/.test(said)) look(cwd, said.replace(/^[<>+|]+\s*/, ''), !said.startsWith('<'));
          else if (called) for (const dir of placesAt(m.index + m[0].length)) runText(said.replace(/\\(["'`])/g, '$1'), dir);
        }
        if (marks) return;
        let out = null;
        try {
          out = writeOut(text, lang);
        } catch (err) {
          if (err.tooMuch) throw err;
        }
        if (out) program(out.text, cwd, lang, out.marks);
        for (const m of text.matchAll(/(?:\bqx|%x)\s*[([{<|!/]([^)\]}>|!/]+)/g)) runText(m[1], cwd);
        // It names ignore files in a way that is not followed here, and it writes: it does not show what it leaves.
        const plainText = readEscapes(text);
        if (!noted && (writes || OVERWRITES_RE.test(text)) && /["'`][^"'`\n]*[.*/][\w.-]*ignore["'`]|endswith\(\s*["'][\w.-]*ignore["']|info\/exclude/i.test(plainText)) {
          const any = /\*[\w.-]*ignore|endswith\(/.test(plainText);
          for (const rel of keepingFiles()) if (IGNORE_FILE_RE.test(rel) && (any || plainText.includes(hPath.basename(rel)))) record(repoRootReal, hPath.join(repoRootReal, rel), () => null);
        }
      };

      // A POSIX shell opens the file of a redirect under the very name that stands there, and so do cat, touch and mv with theirs: 'icon.key@2x.png'
      // is one file and no part of it another. Not where the line sets IFS, which cuts $F at characters of its own, nor in PowerShell, whose own
      // commands take a,b for two names; and on Windows more than a name can stand behind a colon.
      let plainShell; // asked once, when all the line's assignments have been read
      const isPlainShell = () => (plainShell ??= depth === 0 && run.shell === 'sh' && !units.some((v) => Array.from(v.vars.get('IFS') || []).some(Boolean)));
      const COLON_RE = windows ? /(?<!^[a-z]):/i : /:/; // HEAD:.env, and on Windows not the one of a drive
      const asItStands = (w) => (isPlainShell() ? { ...w, cuts: windows ? COLON_RE : /(?!)/ } : w);
      const asGitHasIt = (w) => (isPlainShell() ? { ...w, cuts: COLON_RE } : w);
      const TAKES_NAMES_RE = /^(?:cat|tac|nl|head|tail|less|more|wc|touch|rm|rmdir|unlink|mkdir|tee|cp|mv|ln|install|chmod|truncate|stat|open)$/;
      // First every command in its order: the folder it runs in, and the values its variables have by then.
      const units = [];
      const ends = new Map(); // a loop, and the command that ends it: done < names.txt
      for (const c of commands) if (c.ends !== undefined) ends.set(c.ends, c);
      const dirs = new Map([['', startDirs]]);
      const inScope = (map, scope) => {
        let at = scope;
        while (!map.has(at)) at = at.slice(0, at.lastIndexOf('.'));
        return map.get(at);
      };
      const dirsOf = (scope) => inScope(dirs, scope);
      // Every folder the line can be in at a command, or null when nobody can say. The folder before a cd counts as well, unless that cd surely works or the
      // command runs only when it did: in cd new && a; b that holds for a, and b can run where the shell was.
      const places = new Map([['', startDirs]]);
      const before = new Map();
      const wasIn = new Map(); // the same for dirs: where the line is again when a cd new && ... has failed
      const placesWith = (scope, more) => {
        const now = inScope(places, scope);
        return now && more ? Array.from(new Set([...now, ...more])) : null;
      };
      const ever = new Set(); // every folder the line has been in
      // Commands that can make a folder: cp and mkdir, git clone and its like, and every program that is not known to only read or print.
      const NAMES_FOLDER_RE = /^(?:cp|mv|ln|mkdir|install|rm|rmdir|touch|chmod|sed|tee)$/;
      const makesFolders = (v) => (v.head === 'git' ? !/^(?:clean|status|log|diff|show|add|commit|grep|blame|fetch|push|branch|tag|remote|config|rev-parse|ls-files)$/.test(v.own[1]?.text)
        : NAMES_FOLDER_RE.test(v.head) || (!SILENT_RE.test(v.head) && !/^(?:|test|\[\[?|ls|cat|head|tail|grep|sort|uniq|cut|awk|find|xargs|wc|stat|file|which|type|builtin|command|exec)$/.test(v.head)));
      const makers = [];
      let asked = 0; // so many units were looked at for it
      // cd app && npm start & grep x: with an & behind the whole list the cd moves a shell of its own. In cd app; npm start & it does not.
      const numbers = new Map(commands.map((c, i) => [c, i]));
      const left = new Map(); // all commands of a list have the same answer
      const isLeftRunning = (c) => {
        const list = [];
        for (let i = numbers.get(c); !left.has(c) && i < commands.length; i += 1) {
          const one = commands[i];
          let mark = one.then;
          if (one.loops.length - one.front.filter((word) => /^(?:fi|done|\})$/.test(word)).length > c.loops.length || (one.inCase && !c.inCase)) continue; // in a group, a loop or a case of that list
          if (one.scope !== c.scope && one.scope.startsWith(`${c.scope}.`)) { // in ( ) the last mark is the one behind the bracket
            const group = `${c.scope}.${one.scope.slice(c.scope.length + 1).split('.')[0]}`;
            const next = commands[i + 1];
            mark = next && `${next.scope}.`.startsWith(`${group}.`) ? undefined : run.closed.get(group);
            if (mark === undefined) continue;
          } else list.push(one);
          if (!/^(?:&&|\|\|?)$/.test(mark) || i === commands.length - 1) for (const each of [c, ...list]) left.set(each, mark === '&');
        }
        return left.get(c) === true;
      };
      const stoodIn = standsIn;
      let prior;
      // The texts a command is handed on its standard input, as far as they are written here. With `files`, also what
      // stands in a file it is handed: a list of names.
      const textsInto = (u, files = false) => {
        const cwd = u.dirs[0];
        const closing = u.c.loops.filter((id) => ends.has(id)).map((id) => ends.get(id)); // done < names
        const texts = [u.c, ...closing].flatMap((c) => c.stdin).map((w) => textOf(w, cwd));
        for (const w of files ? [u.c, ...closing].flatMap((c) => c.from).flatMap((one) => expand(one, cwd).flat()) : []) {
          const text = !w.text.includes(UNKNOWN) && readText(hPath.resolve(cwd, w.text), 256 * 1024);
          if (text && !text.includes('\0')) texts.push(text);
        }
        for (const v of units) {
          if (v.c.pipe !== u.c.pipe || v.c.n >= u.c.n) continue;
          if (powerShell && v.own.length === 1 && (v.own[0].quoted || v.own[0].from?.refs.length)) texts.push(v.own[0].text);
          else if (powerShell && /^write-output$/i.test(v.head)) texts.push(...v.own.slice(1).map((w) => w.text));
          else if (v.head === 'echo' || v.head === 'printf') texts.push(...namesOf(v));
          else if (v.head === 'cat' || v.head === 'tee') texts.push(...v.c.stdin.map((w) => textOf(w, cwd)));
        }
        return texts;
      };
      // The words echo and printf are given, and the text they make of them when that is another.
      const namesOf = (v) => {
        const texts = v.own.slice(1).map((w) => w.text);
        const raw = texts.join(' ');
        const made = (v.head === 'echo' ? readEscapes(raw) : printfText(texts)).replace(/\0/g, '\n');
        return made.trim() === raw.trim() ? [raw] : [raw, made];
      };
      // Of a long list, the names that matter: denied ones, the policy's, folders.
      const whatMatters = (all, cwd) => {
        const some = all.length > 300 ? all.filter((file) => deniedByName(file) || OWN_HINT_RE.test(file) || isFolder(hPath.resolve(cwd, file))) : all;
        return some.length > 0 ? some : all.slice(0, 1);
      };
      for (const c of commands) {
        if (prior && prior.then !== '&&') {
          for (const [scope, more] of before) places.set(scope, placesWith(scope, more));
          for (const [scope, was] of wasIn) dirs.set(scope, was);
          before.clear();
          wasIn.clear();
        }
        prior = c;
        const here = dirsOf(c.scope);
        standsIn = here;
        const near = inScope(places, c.scope);
        const cwd = here[0];
        const sets = [];
        // A value replaces the ones before it only where it surely does: not in ( ), not for one command (f=a cat $f).
        const alone = c.scope === '' && c.words.every((w) => RESERVED_RE.test(w.text) || ASSIGNS_RE.test(w.text) || DECLARES_RE.test(c.words[0].text));
        const keep = (variable, values, replaces = c.sure && alone) => {
          sets.push(variable);
          vars.set(variable, new Set([...(replaces ? [] : vars.get(variable) || ['']), ...values].slice(0, VALUES_MAX)));
        };
        const assign = (word) => {
          const m = ASSIGNS_RE.exec(word.text);
          if (!m) return false;
          const n = word.text.length - m[2].length;
          let values = expand({ ...word, text: word.text.slice(n), glob: word.glob.slice(n) }, cwd, true).map((fields) => (fields[0] ? fields[0].text : ''));
          if (word.text[n - 2] === '+') values = Array.from(vars.get(m[1]) || ['']).flatMap((old) => values.map((value) => old + value));
          keep(m[1], values);
          for (const value of values) {
            if (/(?:PAGER|EDITOR|VISUAL|COMMAND)$/.test(m[1])) runText(value, cwd);
            if (/^(?:BASH_ENV|ENV)$/.test(m[1])) look(cwd, value, false); // a shell reads it as it starts
            if (/^core\.hookspath$/i.test(value)) refuseChange('a change of git core.hooksPath, which would switch the commit hooks off');
          }
          return true;
        };
        const add = (it) => units.push({ c, dirs: here, near, sets, vars: new Map(vars), from: c.from.flatMap((w) => expand(w, cwd).flat()), to: c.to.flatMap((w) => expand(w, cwd).flat()), head: '', own: [], before: [], words: [], xargs: false, ...it });
        if (c.list) {
          keep(c.list, ['', ...c.words.flatMap((w) => expand(w, cwd).flat()).flatMap((w) => pathsOf(w, cwd))]);
          add({});
          continue;
        }
        let at = 0;
        while (at < c.words.length && ((!c.words[at].quoted && RESERVED_RE.test(c.words[at].text)) || assign(c.words[at]))) at += 1;
        if (at > 0 && c.words[at - 1].text === 'time' && c.words[at] && c.words[at].text === '-p') at += 1;
        const rest = c.words.slice(at);
        while (rest[1] && rest[0].refs.length === 0 && /^(?:builtin|command)$/.test(rest[0].text) && /^(?:cd|chdir|pushd|popd|set|read|export|eval)$/.test(rest[1].text)) rest.shift();
        const first = rest[0] && rest[0].refs.length === 0 ? rest[0].text : '';
        if (/^(?:for|foreach|select)$/.test(first) && rest[1]) {
          const all = rest.slice(rest[2] && rest[2].text === 'in' ? 3 : 2).flatMap((w) => expand(w, cwd).flat()).flatMap((w) => here.flatMap((dir) => pathsOf(w, dir)));
          keep(rest[1].text, whatMatters(rest[2] ? all : Array.from(vars.get('@') || []), cwd));
          add({ head: 'for' });
          continue;
        }
        if (/^(?:read|mapfile|readarray)$/.test(first)) {
          const names = rest.slice(1).map((w) => w.text).filter((text) => /^[A-Za-z_]\w*$/.test(text));
          const said = textsInto({ c, dirs: here }, true).flatMap((text) => [...text.split('\n').map((line) => line.trim()), ...text.split(/[\s,:;]+/)]).filter(Boolean);
          for (const one of names.length > 0 ? names : [first === 'read' ? 'REPLY' : 'MAPFILE']) keep(one, said.length > 0 ? whatMatters(said, cwd) : [UNKNOWN]);
          add({ head: first });
          continue;
        }
        if (DECLARES_RE.test(first)) {
          for (const w of rest.slice(1)) assign(w);
          add({ head: first });
          continue;
        }
        // The words after the first. One that may be this or that option makes a command of each; other values stand together.
        let lines = [[]];
        for (const w of rest.slice(1)) {
          const values = expand(w, cwd);
          const together = w.refs.some((r) => r.all || r.name === '@' || r.name === '*');
          const apart = !together && values.length > 1 && (values.some((fields) => fields.some((one) => /^-(?!\d)/.test(one.text))) || lines.length * values.length <= 64);
          lines = apart ? lines.flatMap((line) => values.map((fields) => [...line, ...fields])) : lines.map((line) => [...line, ...values.flat()]);
          if (lines.length > 200) throw { tooMuch: 'too many values for the options of one command' };
        }
        const others = lines.length === 1 ? lines[0] : Array.from(new Set(lines.flat()));
        if (powerShell && /^(?:new-psdrive|ndr|mount)$/i.test(first)) {
          const arg = (flag) => others.find((_w, i) => i > 0 && flag.test(others[i - 1].text))?.text;
          const drive = arg(/^-name$/i) || others[0]?.text;
          const root = arg(/^-root$/i) || others[2]?.text;
          if (drive && root && /^filesystem$/i.test(arg(/^-psprovider$/i) || others[1]?.text)) {
            keep('drive:' + drive.toLowerCase(), here.map((dir) => hPath.resolve(dir, root.replace(/\\/g, '/'))), true);
          }
        }
        if (first === 'eval') for (const one of readAll(others.map((w) => w.text).join(' '))) for (const w of one.words) if (!assign(w)) break;
        const dashed = others.findIndex((w) => w.text === '--');
        if ((first === 'set' && (dashed !== -1 || (others[0] && !/^[-+]/.test(others[0].text)))) || first === 'shift') {
          const given = first === 'shift' ? Array.from(vars.get('@') || []).slice(Number(others[0] && others[0].text) || (others[0] && others[0].text === '0' ? 0 : 1)) : others.slice(dashed + 1).flatMap((w) => pathsOf(w, cwd));
          given.slice(0, 9).forEach((value, n) => keep(String(n + 1), [value], c.sure));
          for (const every of ['@', '*']) keep(every, given, c.sure);
        }
        if (/^(?:cd|chdir|pushd|popd|set-location)$/i.test(first)) {
          const to = others.filter((w) => !/^-./.test(w.text));
          let next = to.length > 0 ? to.flatMap((w) => here.flatMap((dir) => pathsOf(w, dir).map((file) => (w.text === '-' || w.text.includes(UNKNOWN) ? repoRootRaw : hPath.resolve(dir, file))))) : [process.env.HOME || cwd];
          if (/^popd$/i.test(first)) next = startDirs;
          const made = c.then === '&&' && to.length > 0 && !next.some(isFolder) ? next.slice(0, 20) : []; // cd new && …: what follows runs there or not at all
          const madeHere = next.filter((dir) => !isFolder(dir) && units.some((v) => /^(?:mkdir|install|git|tar|unzip|cp|mv)$/.test(v.head)) && to.length > 0).slice(0, 20);
          next = Array.from(new Set(next.filter(isFolder))).slice(0, 20);
          if (c.then === '&') next = []; // it moves a shell of its own
          if (next.length > 0) vars.set('OLDPWD', new Set(here));
          const goals = others.filter((w) => !/^(?:--|-[LP])$/.test(w.text));
          const written = c.words.slice(c.front.length + 1).filter((w) => !/^(?:--|-[LP])$/.test(w.text)); // cd $d is one word, whatever d can be
          const isPlain = written.length === 1 && goals.length > 0 && /^(?:cd|pushd)$/.test(c.words[c.front.length].text) && !c.front.includes('!') && !goals.some((w) => /^[-+]/.test(w.text) || w.text.includes(UNKNOWN));
          for (const dir of near || []) ever.add(dir);
          const from = (list) => Array.from(new Set(list.flatMap((dir) => goals.flatMap((w) => pathsOf(w, dir)).filter(Boolean).map((file) => hPath.resolve(dir, file)))));
          let there = near && isPlain ? from(near) : /^popd$/i.test(first) || (goals.length === 1 && goals[0].text === '-') ? Array.from(ever) : null; // back to one of them
          if (there && isPlain && c.loops.length > 0) there = Array.from(new Set([...there, ...from(there)])); // the next round starts where this one ends
          if (there && (there.length === 0 || there.length > 200)) there = null;
          const isChained = Boolean(there) && isPlain && c.then === '&&' && c.joined !== '||'; // a || cd new && b: b can run without the cd
          // Whether nothing in front can have made the folder. cp, mkdir and the like can when they name it.
          const isQuietSoFar = () => {
            for (; asked < units.length; asked += 1) if (makesFolders(units[asked])) makers.push(units[asked]);
            return !makers.some((v) => !NAMES_FOLDER_RE.test(v.head) || v.own.some((w) => w.text.includes(UNKNOWN) || to.some((goal) => w.text.includes(hPath.basename(goal.text)))));
          };
          // A cd with an & in the line, with < or > or behind command can have moved another shell, or none.
          const isHere = c.sure && !c.piped && c.then !== '|' && !isLeftRunning(c) && /^(?:cd|chdir|pushd|popd|set-location)$/i.test(c.words.slice(c.front.length).find((w) => w.text !== 'builtin')?.text) && c.from.length === 0 && c.to.every((w) => w.text === '/dev/null');
          const isSure = Boolean(there) && c.sure && c.front.length === 0 && !c.piped && c.then !== '|' && c.from.length + c.to.length === 0 && !isLeftRunning(c) && there.every(isFolder)
            && units.every((v) => /^(?:|cd|echo|printf|true|false|:|test|\[\[?|pwd|ls|cat|export|set|mkdir|touch|cp)$/.test(v.head));
          if (!isSure && isChained) before.set(c.scope, before.has(c.scope) ? placesWith(c.scope, before.get(c.scope)) : near);
          places.set(c.scope, isSure || isChained ? there : placesWith(c.scope, there));
          if (next.length > 0) dirs.set(c.scope, isHere ? next : Array.from(new Set([...next, ...here])).slice(0, 20)); // a folder that is not there leaves the shell where it was
          else if (made.length > 0) {
            const both = Array.from(new Set([...made, ...here])).slice(0, 20);
            if (isQuietSoFar()) wasIn.set(c.scope, wasIn.get(c.scope) || here); // nobody has made it, so the cd fails
            else if (c.loops.length > 0 || c.inCase || isLeftRunning(c)) wasIn.set(c.scope, wasIn.get(c.scope) || both); // in an if or a case it may not run at all, and with & in another shell
            dirs.set(c.scope, c.joined === '||' ? both : made);
          }
          else if (madeHere.length > 0 && c.then !== '&') dirs.set(c.scope, Array.from(new Set([...madeHere, ...here])).slice(0, 20));
          add({ head: 'cd' });
          continue;
        }
        let turn = 0;
        for (const fields of (rest[0] ? expand(rest[0], cwd) : [[]]).slice(0, 20)) {
          for (const line of lines) {
            const it = commandOf([...fields, ...line]);
            add({ ...it, turn, ...(it.dir ? { dirs: here.map((dir) => hPath.resolve(dir, it.dir)), near: near && near.map((dir) => hPath.resolve(dir, it.dir)) } : {}) });
            turn += 1;
            notePrint(c, commands, it.head, it.own.slice(1).map((w) => w.text), cwd);
            if (it.own.length > 0 && c.scope === '') vars.set('_', new Set([it.own[it.own.length - 1].text]));
          }
        }
        if (first === 'printf' && others[0] && others[0].text === '-v' && others[1]) keep(others[1].text, [printfText(others.slice(2).map((w) => w.text)), ...others.slice(2).map((w) => w.text)]);
      }

      standsIn = stoodIn;

      // Then who takes the names a command prints: xargs behind it, the command around its $( ), and whoever uses the variable
      // they are read into. Each with the greps they pass on the way.
      const nameFilter = (v) => {
        if ((!GREP_RE.test(v.head) && v.head !== 'rg') || v.xargs) return null;
        const s = searchArgs(v.own, GREP_VALUED, GREP_LONG);
        const on = (...flags) => s.flags.some((f) => flags.includes(f));
        const not = on('-v', '--invert-match');
        if (s.files.length > 0 || on('-l', '-L', '-c', '-q', '-o', '--only-matching') || (not && on('-w', '-x'))) return null;
        const given = s.values.filter((p) => /^(?:-e|--regexp)$/.test(p.name)).map((p) => p.value);
        const test = textTest(given.length > 0 ? given : [s.all[0] ? s.all[0].text : ''], { basic: v.head === 'grep' && !on('-E', '-P', '--extended-regexp', '--perl-regexp'), fixed: v.head === 'fgrep' || on('-F', '--fixed-strings'), fold: on('-i', '--ignore-case') });
        return test && ((printed) => test(printed) !== not);
      };
      const takers = (u, been = new Set()) => {
        if (been.has(u)) return [];
        been.add(u);
        const found = [];
        const filters = [];
        const take = (v, how) => found.push({ v, filters: filters.slice(), ...how });
        const uses = (list, names) => list.some((w) => w.refs.some((r) => names.includes(r.name)));
        const handOn = (names, after) => {
          for (const v of units) {
            if (v.c.n <= after || names.length === 0) continue;
            const args = uses(v.c.words, names);
            if (args && /^(?:echo|printf)$/.test(v.head)) found.push(...takers(v, been));
            else if (args && v.own.length === 0) handOn(v.sets.filter((s) => !names.includes(s)), v.c.n);
            const [from, to] = [uses(v.c.from, names), uses(v.c.to, names)];
            if ((args && v.own.length > 0) || from || to) take(v, { args, from: from && !COUNTER_RE.test(v.head), to }); // wc -l < "$f" says a number
          }
        };
        const intoStdin = (v) => {
          const lists = v.own.some((w, i) => i > 0 && (/^(?:-@|-T-|--files-from=-)$/.test(w.text) || (w.text === '-' && /^(?:-T|--files-from)$/.test(v.own[i - 1].text))));
          const objects = PIPES_OBJECTS_RE.test(v.head) || ((/^(?:gci|get-childitem|get-item|gi|dir)$/i.test(u.head) || (powerShell && u.head === 'ls')) && /^(?:cat|type|del|rm|erase)$/i.test(v.head));
          const reader = INTERPRETER_RE.test(v.head) && isInline(v) && v.own.some((w) => /\bstdin\b|\binput\s*\(|\bgets\b|<STDIN>|<>|\bARGF\b/i.test(w.text) && /\b(?:open|read\w*|cat|system|exec\w*|spawn\w*)\b/.test(w.text)); // for name in sys.stdin: open(name)
          if (v.xargs || v.head === 'cpio' || lists || objects || reader) take(v, { args: true });
          else if (/^(?:read|mapfile|readarray)$/.test(v.head)) handOn(v.sets, v.c.n);
          if (v.c.ends !== undefined) for (const r of units) if (r.c.loops.includes(v.c.ends) && /^(?:read|mapfile|readarray)$/.test(r.head)) handOn(r.sets, r.c.n);
        };
        // find . > names && xargs cat < names
        const at = (v, text) => hPath.resolve(v.dirs[0], text);
        const pipe = units.filter((v) => v === u || (v.c.pipe === u.c.pipe && v.c.n > u.c.n));
        const kept = pipe.flatMap((v) => [...v.to, ...(v.head === 'tee' ? v.own.slice(1) : [])].map((w) => at(v, w.text))).filter((file) => !file.startsWith('/dev/'));
        for (const v of kept.length > 0 ? units : []) {
          if (v.c.n <= u.c.n || pipe.includes(v)) continue;
          if (v.from.some((w) => kept.includes(at(v, w.text)))) {
            intoStdin(v);
            if (v.own.length === 0 && v.c.owner) found.push(...takers(v, been)); // $(<names)
          }
          if (![...v.before, ...v.own].some((w) => kept.includes(at(v, w.text.replace(/^(?:-a|-T|--arg-file=|--files-from=)(?=.)/, ''))))) continue;
          if (v.xargs || v.own.some((w) => /^(?:-T|--files-from)/.test(w.text))) take(v, { args: true });
          else if (/^(?:cat|sort|uniq|head|tail|grep|sed|awk|cut|tr)$/.test(v.head)) found.push(...takers(v, been));
        }
        for (const v of units) {
          if (v.c.pipe !== u.c.pipe || v.c.n <= u.c.n) continue;
          intoStdin(v);
          if (COUNTER_RE.test(v.head) && !v.xargs) return found;
          const filter = nameFilter(v);
          if (filter) filters.push(filter);
        }
        for (const end of u.c.loops.map((id) => ends.get(id)).filter(Boolean)) {
          for (const v of units) if (v.c.pipe === end.pipe && v.c.n > end.n) intoStdin(v);
        }
        for (const v of units) {
          if (!u.c.owner || v.c !== u.c.owner || prints.has(u.c.sub)) continue; // what is known to be printed is judged as that word
          const holds = (list) => list.some((w) => w.refs.some((r) => r.sub === u.c.sub));
          if (holds([...v.c.from, ...v.c.stdin])) intoStdin(v);
          if (!holds(v.c.words)) continue;
          if (/^(?:echo|printf)$/.test(v.head)) found.push(...takers(v, been));
          else if (v.own.length > 0) take(v, { args: true });
          handOn(v.sets, v.c.n);
        }
        return found;
      };
      // Two tests of a printed name: whether it is opened by another command, and whether it is changed by one. Or false.
      const handedOn = (u) => {
        const all = takers(u);
        const some = (list) => list.length > 0 && ((printed) => list.some((t) => t.filters.every((f) => f(printed))));
        const [readers, changers] = [all.filter((t) => t.from || (t.args && does(t.v, opensNames))), all.filter((t) => t.to || (t.args && does(t.v, changesFiles)))];
        // `reads` and `changes`: whether anybody takes the names at all, whatever greps stand between.
        return { read: some(readers), changed: some(changers), reads: readers.length > 0, changes: changers.length > 0 };
      };

      // The texts something may be, one after the other: each with each, as long as there are few.
      const strung = (lists) => several(lists.reduce((made, list) => made.flatMap((a) => list.map((b) => (a === null || b === null ? null : a + b))), ['']));
      const changedBy = (texts, make) => several(texts.map((text) => (text === null ? null : make(text === GONE ? '' : text))));
      const linesOf = (text) => (text === '' ? [] : (text.endsWith('\n') ? text.slice(0, -1) : text).split('\n'));
      const asText = (lines) => (lines.length > 0 ? `${lines.join('\n')}\n` : '');
      const goesOn = (v) => !v.to.some((w) => w.fd !== 2); // its output is not redirected away
      // What a group prints: { …; }, ( … ), and a loop with its body.
      const printedByAll = (members) => {
        const pipes = new Map();
        for (const v of members) if (!v.c.owner && v.own.length > 0) pipes.set(`${v.c.pipe} ${v.turn || 0}`, [...(pipes.get(`${v.c.pipe} ${v.turn || 0}`) || []), v]);
        return strung(Array.from(pipes.values(), (pipe) => printedBy(pipe[pipe.length - 1])));
      };
      const printedBy = (u) => (goesOn(u) ? saidBy(u, u.dirs[0]) : ['']);
      // What a command is handed on its standard input.
      const inputOf = (u, cwd) => {
        const { c } = u;
        const word = c.stdin[c.stdin.length - 1];
        if (word) return [`${textOf(word, cwd)}${word.body ? '' : '\n'}`];
        if (u.from.length > 0) return textsAt(cwd, u.from[u.from.length - 1].text);
        if (c.fed) return printedByAll(units.filter((v) => v.c.scope === c.fed || v.c.scope.startsWith(`${c.fed}.`)));
        const before = units.filter((v) => v.c.pipe === c.pipe && v.c.n < c.n).pop();
        return before ? printedBy(before) : [c.piped ? null : ''];
      };
      // What a command prints, wherever it goes: every text it may be, null where that is not known.
      const saidBy = (u, cwd) => {
        const { c, head, own } = u;
        const texts = own.slice(1).map((w) => w.text);
        if (own.length === 0) {
          if (c.group) return printedByAll(units.filter((v) => v.c.scope === c.group || v.c.scope.startsWith(`${c.group}.`)));
          if (c.ends !== undefined) return run.kinds.get(c.ends) === 'if' ? [null] : printedByAll(units.filter((v) => v !== u && v.c.loops.includes(c.ends)));
          return [''];
        }
        if (u.xargs || texts.some((text) => text.includes(UNKNOWN))) return [null];
        if (/^(?::|true|false|touch|mkdir|rmdir|rm|mv|cp|ln|cd|chmod|test|\[|export|unset|sleep|shopt|umask)$/.test(head)) return [''];
        if (head === 'echo') {
          const at = texts.findIndex((text) => !/^-[neE]+$/.test(text));
          const flags = (at === -1 ? texts : texts.slice(0, at)).join('');
          const said = (at === -1 ? [] : texts.slice(at)).join(' ');
          // bash prints \n as it stands, zsh and sh as a line end.
          const shellNow = process.env.SHELL || '';
          const made = /e/.test(flags) ? [readEscapes(said)] : !/\\[nt0x\\]/.test(said) || /\bbash$/.test(shellNow) ? [said] : /\b(?:zsh|dash|sh)$/.test(shellNow) ? [readEscapes(said)] : [said, readEscapes(said)];
          return made.map((text) => `${text}${flags.includes('n') ? '' : '\n'}`);
        }
        if (head === 'printf') return texts[0] === '-v' ? [''] : [printfText(texts)].map((text) => (text.includes(UNKNOWN) ? null : text));
        if (decodedBy(head, texts, '') !== undefined) return changedBy(inputOf(u, cwd), (text) => decodedBy(head, texts, text));
        const flags = texts.filter((text) => /^-./.test(text));
        const files = texts.filter((text) => !/^-./.test(text));
        const input = (names = files) => (names.length === 0 ? inputOf(u, cwd) : strung(names.map((file) => (file === '-' ? inputOf(u, cwd) : textsAt(cwd, file).map((text) => (text === GONE ? '' : text))))));
        const opened = () => own.slice(1).filter((w) => !/^-./.test(w.text)).flatMap((w) => (w.text === '-' ? ['-'] : pathsOf(w, cwd)));
        if (head === 'cat') return flags.length > 0 ? [null] : input(opened());
        if (head === 'tee') return inputOf(u, cwd);
        if (head === 'sed') {
          const said = sedWords(own.slice(1));
          if (said.inPlace || said.fromFile.length > 0 || said.scripts.length === 0) return [null];
          return changedBy(input(said.words.flatMap((w) => pathsOf(w, cwd))), (text) => sedMakes(said.scripts.join('\n'), text, said));
        }
        if (head === 'sort' && !flags.some((flag) => /^(?:-(?!-)[A-Za-z]*[ocmCkt]|--(?:output|check|merge|key|field))/.test(flag))) return changedBy(input(), (text) => asText(linesOf(text).sort()));
        if (head === 'uniq' && flags.length === 0 && files.length < 2) return changedBy(input(), (text) => asText(linesOf(text).filter((line, n, all) => line !== all[n - 1])));
        if (GREP_RE.test(head) && !/^(?:rgrep|ug)/.test(head)) {
          const s = searchArgs(own, GREP_VALUED, GREP_LONG);
          const on = (...names) => s.flags.some((f) => names.includes(f));
          if (s.files.length > 0 || flags.join('').replace(/[vxFEieshG-]/g, '').length > 0 && !s.values.length && !on('--invert-match', '--line-regexp', '--fixed-strings', '--extended-regexp', '--ignore-case')) return [null];
          if (on('-l', '-L', '-c', '-q', '-o', '-w', '-n', '-r', '-R', '-m', '-A', '-B', '-C')) return [null];
          const given = s.values.filter((p) => /^(?:-e|--regexp)$/.test(p.name)).map((p) => p.value);
          const roots = given.length > 0 ? s.all : s.all.slice(1);
          const test = textTest(given.length > 0 ? given : [s.all[0] ? s.all[0].text : ''], { basic: head === 'grep' && !on('-E', '-P', '--extended-regexp', '--perl-regexp'), fixed: head === 'fgrep' || on('-F', '--fixed-strings'), fold: on('-i', '--ignore-case'), whole: on('-x', '--line-regexp') });
          const not = on('-v', '--invert-match');
          return test ? changedBy(input(roots.map((w) => w.text)), (text) => asText(linesOf(text).filter((line) => test(line) !== not))) : [null];
        }
        if (/^[mgn]?awk$/.test(head) && flags.length === 0 && files.length > 0) return changedBy(input(files.slice(1)), (text) => awkMakes(files[0], text));
        if (/^(?:head|tail)$/.test(head)) {
          const m = /^(?:-n ?|--lines=|-)([-+]?)(\d+)$/.exec(texts[0] === '-n' ? `-n ${texts[1]}` : texts[0] || '-n 10');
          const names = m ? texts.slice(!texts[0] ? 0 : texts[0] === '-n' ? 2 : 1) : [];
          if (!m || names.some((name) => name.startsWith('-')) || names.length > 1) return [null];
          const count = Number(m[2]);
          return changedBy(input(names), (text) => asText(head === 'head' ? linesOf(text).slice(0, m[1] === '-' ? Math.max(0, linesOf(text).length - count) : count) : m[1] === '+' ? linesOf(text).slice(Math.max(0, count - 1)) : linesOf(text).slice(-count || linesOf(text).length)));
        }
        if (head === 'tr' && flags.join('') === '-d' && files.length === 1 && /^(?:\\r|\r)$/.test(files[0])) return inputOf(u, cwd); // line ends of Windows are read as line ends anyway
        if (head === 'git') {
          const at = texts.findIndex((text, n) => !text.startsWith('-') && !/^(?:-C|-c)$/.test(texts[n - 1] || ''));
          const dir = texts.indexOf('-C') !== -1 && texts.indexOf('-C') < at ? hPath.resolve(cwd, texts[texts.indexOf('-C') + 1] || '.') : cwd;
          const shown = /^(?:show|cat-file)$/.test(texts[at] || '') ? texts.slice(at + 1).filter((text) => !/^(?:-p|blob|--no-pager|--textconv)$/.test(text)) : [];
          const answer = shown.length === 1 && /^[^-:]*:./.test(shown[0]) ? askGit(dir, ['show', shown[0]]) : null;
          return [answer === null ? null : answer.join('').replace(/\r\n/g, '\n')];
        }
        return [null];
      };
      // The ! lines that stand anywhere in this line, for an addition that does not show what it adds.
      const visibleBacks = () => Array.from(cmdStr.matchAll(/(?:^|[\s'"`(]|\\n)!([^\s'"`|;&<>()\\]+)/g), (m) => `!${m[1]}`);
      const adds = (held, texts) => texts.map((text) => {
        if (held === null) return null;
        if (text !== null) return `${held}${text}`;
        const backs = visibleBacks();
        return backs.length > 0 ? `${held}\n${backs.join('\n')}\n` : held === '' || held.endsWith('\n') ? held : null; // it would be glued to the last line
      });
      // What a redirect leaves in the file behind it.
      const leftByRedirect = (u, w, cwd) => Object.assign((held) => leavesBehind(u, w, cwd, held), { appends: Boolean(w.more) });
      const leavesBehind = (u, w, cwd, held) => {
        const outs = u.to.filter((one) => one.fd !== 2);
        const idle = w.fd === 2 || w !== outs[outs.length - 1]; // only the last one of the output gets it
        if (idle) return w.more ? undefined : '';
        if (w.more) return adds(held, saidBy(u, cwd));
        const place = placeOf(cwd, w.text);
        const before = holding.get(place);
        holding.set(place, ['']); // the shell empties it before the command runs
        const said = saidBy(u, cwd);
        if (before === undefined) holding.delete(place);
        else holding.set(place, before);
        return said;
      };
      // What a command leaves in a file it is given to change.
      const leftBy = (u, cwd, file = null) => (held, absent = false) => {
        const { head, own } = u;
        if (absent && /^(?:sed|perl|[mgn]?awk|ed|ex|vim?|nvim|sort|chmod|dos2unix|unix2dos)$/.test(head)) return undefined; // they change what is there and make nothing
        const args = own.slice(1);
        const has = (re) => args.some((w) => re.test(w.text));
        if (/^(?:touch|chown|chgrp|chflags|chattr|setfacl|dos2unix|unix2dos)$/.test(head) || (FORMATTER_RE.test(head) && !/^(?:sort|yq)$/.test(head))) return undefined;
        if (REMOVER_RE.test(head)) return GONE;
        if (COPIER_RE.test(head) && !file && args.filter((w) => !w.text.startsWith('-')).length > 1 && args.filter((w) => !w.text.startsWith('-'))[0].text === '{}') return undefined; // find -exec cp {} copy: it is only read
        if (head === 'tee') {
          const before = units.filter((v) => v.c.pipe === u.c.pipe && v.c.n < u.c.n);
          const again = file && before.some((v) => v.own.some((w, i) => i > 0 && placeOf(cwd, w.text) === placeOf(cwd, file.text))); // cat f | tee f: who is first?
          return has(/^(?:-(?!-)[a-z]*a[a-z]*|--append)$/) ? adds(held, inputOf(u, cwd)) : again ? null : inputOf(u, cwd);
        }
        if (head === 'sed') {
          const said = sedWords(args);
          const scripts = [...said.scripts, ...(said.fromFile.length > 0 ? said.fromFile.flatMap((name) => (/^(?:-|\/dev\/stdin)$/.test(name) ? inputOf(u, cwd) : textsAt(cwd, name))) : [])];
          const script = scripts.join('\n');
          const strange = said.words.some((w) => !exists(cwd, w.text) && !(file && w.text === file.text) && !/^(?:\{\}|\+|;)$/.test(w.text) && !w.text.includes(UNKNOWN) && !IGNORE_FILE_RE.test(`/${hPath.basename(w.text)}`)); // more words than its files: it is not read as sed reads it
          return held === null || strange || scripts.length === 0 || scripts.includes(null) || script.includes(UNKNOWN) || (u.xargs && script.includes('{}')) ? null : sedMakes(script, held, said);
        }
        if (/^perl$/.test(head) || (head === 'ruby' && false)) {
          const flags = args.filter((w, i) => /^-(?!-)/.test(w.text) && !(i > 0 && /^-(?!-)[A-Za-z0-9]*e$/.test(args[i - 1].text))).map((w) => w.text);
          const at = args.findIndex((w) => /^-(?!-)[A-Za-z0-9]*e$/.test(w.text));
          const known = flags.every((flag) => /^-(?:0(?:777)?)?[pn]?(?:0(?:777)?)?[pn]?(?:i(?:\.\w+|~)?)?[pn]?e?$/.test(flag) || /^-(?:CSD|CS|w)$/.test(flag));
          if (held === null || at === -1 || !args[at + 1] || !known || flags.filter((flag) => /e$/.test(flag)).length !== 1) return null;
          return perlMakes(args[at + 1].text, held, { quiet: flags.some((flag) => /n/.test(flag)), slurp: flags.some((flag) => /0/.test(flag)) });
        }
        if (/^gawk$|^awk$/.test(head) && args[0] && /^(?:-i|-iinplace)$/.test(args[0].text)) {
          const script = args[args[0].text === '-i' ? 2 : 1];
          return held === null || !script ? null : awkMakes(script.text, held);
        }
        if (head === 'sort') {
          const names = args.filter((w, i) => !w.text.startsWith('-') && !(i > 0 && /^(?:-[A-Za-z]*o|--output)$/.test(args[i - 1].text)));
          return changedBy(names.length === 0 ? inputOf(u, cwd) : strung(names.map((w) => textsAt(cwd, w.text).map((text) => (text === GONE ? '' : text)))), (text) => asText(linesOf(text).sort()));
        }
        if (/^(?:add-content|ac)$/i.test(head)) return args.length > 1 && !args[args.length - 1].text.includes(UNKNOWN) ? adds(held, [`${args[args.length - 1].text}\n`]) : undefined;
        if (/^out-file$/i.test(head) && has(/^-append$/i)) return undefined;
        if (head === 'truncate') return /^(?:0|--size=0|-s0)$/.test((args.find((w) => /^(?:0|--size=.*|-s.+)$/.test(w.text)) || { text: '' }).text) ? '' : held !== null && has(/^-1$|^-s-1$|^--size=-1$/) ? held.slice(0, -1) : null;
        if (/^(?:gzip|gunzip|bzip2|bunzip2|xz|unxz|lzma|zstd|unzstd|lz4|pigz|compress|uncompress|tar)$/.test(head)) return GONE;
        return null;
      };
      // What the commands that take a printed name leave in the file of that name.
      const leftByTakers = (u, printed) => (held) => takers(u).filter((t) => t.filters.every((f) => f(printed))).reduce((texts, t) => texts.flatMap((text) => {
        if (text === null) return [null];
        const word = t.to ? t.v.c.to.find((w) => w.refs.length > 0) : null;
        const made = word ? (word.more ? adds(text === GONE ? '' : text, saidBy(t.v, t.v.dirs[0])) : saidBy(t.v, t.v.dirs[0])) : t.args && does(t.v, changesFiles) ? leftBy(t.v, t.v.dirs[0])(text === GONE ? '' : text) : undefined;
        return made === undefined ? [text] : made;
      }), [held]);
      // What a one-line program leaves in an ignore file it names. It cannot be run here. A program that only adds is let through,
      // and so is one whose text for the file stands in it or that puts one written text in place of another. Any other that
      // writes is taken for one that does not show what it leaves.
      const leftByProgram = (whole, cwd = '', file = '') => (held) => {
        const text = whole.replace(/(["'])\\n\1\s*\.\s*join\s*\(\s*(\w+)\s*\)(?:\s*\+\s*(["'])\\n\3)?/g, (said, _q, word) => (new RegExp(`\\b${word}\\s*=[^\\n;]*(?:splitlines\\(\\)|split\\(\\s*["']\\\\n["']\\s*\\)|readlines\\(\\))`).test(whole) ? word : said));
        const strings = Array.from(text.matchAll(/("""|''')([\s\S]*?)\1|(["'`])((?:(?!\3)[^\\]|\\[\s\S]){0,8192})\3/g), (m) => readEscapes(m[2] === undefined ? m[4] : m[2].replace(/^\\\n/, '')));
        const backs = strings.flatMap((one) => one.split('\n')).map((line) => line.trim()).filter((line) => /^![^=\s]/.test(line));
        const more = backs.length > 0 ? `\n${backs.join('\n')}\n` : '';
        if (held === null) return null;
        if (!OVERWRITES_RE.test(text)) return `${held}${more}`;
        if (/["'`](?:rm|mv|cp|sed|tee|dd|truncate|perl|awk|ln|install)["'`\s]/.test(text) || /\b(?:unlink\w*|rmSync|rmtree|truncate\w*|rename\w*|shutil\.\w+|copy\w*|symlink\w*|move)\b|\bos\.(?:remove|replace)\b|\.rm\(|\bremove\s*\(\s*(?:["'`]|p\b|path\b|f\b)|\.replace\(\s*["'`][^"'`]*["'`]\s*\)|r\+|\+r|O_TRUNC|O_WRONLY|O_RDWR|inplace|\$\^I|\bseek\b/.test(text)) return null;
        if (/\bfor\b[^\n;]*\bin\b[^\n;]*\bif\b|\bcontinue\b|\bfilter\b|\bsplice\b|\bslice\b|\.pop\(|\.remove\(|\.discard\(|\bdel\b|\.shift\(|\[\s*-?\d*\s*:\s*-?\d*\s*\]|startswith|endswith|startsWith|endsWith|!=|\bcompile\b|\.(?:upper|lower|swapcase|title|capitalize|casefold|translate|reverse|toUpperCase|toLowerCase)\s*\(|\breversed\s*\(|\[::|\.sub\((?!\s*r?["'])|\bprint\b[^\n]*>/.test(text)) return null;
        const writes = text.match(/\b(?:write_text|write_bytes|writeFile(?:Sync)?|createWriteStream|put_contents|writelines|write)\s*\(|File\.write|IO\.write|Set-Content|WriteAll/g) || [];
        const reads = /\bread\w*\s*\(|readFile|read_text|\.\s*read\b|file_get_contents|Get-Content|ReadAll|\bgc\b|\bfor\s+\w+\s+in\s+(?:open|f\b|fh\b)|\bset\s*\(\s*open|\bopen\s*\([^()]*\)\s*as\b/.test(text);
        // It reads: what it writes has to come from what it read, and from this file.
        if (reads && /\bwrite(?:_text|lines)?\s*\(\s*[rbf]?["'`]|writeFile(?:Sync)?\s*\(\s*[^,()]+,\s*["'`]/.test(text)) return null;
        const opened = (one) => text.includes(`open('${one}'`) || text.includes(`open("${one}"`) || new RegExp(`(?:read\\w*|Path|file_get_contents)\\s*\\(\\s*["'\`]${one.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}["'\`]`).test(text);
        if (reads && cwd && strings.some((one) => one && one.length < 300 && !/\s/.test(one) && hPath.basename(one) !== hPath.basename(file) && opened(one))) return null;
        if (!reads) return writes.length > 1 ? null : strings.filter((one) => !IGNORE_FILE_RE.test(one) && !/^[rwxab+]{1,3}$|^utf-?8$/i.test(one)).join('\n');
        // It reads, and puts one text in place of another: the pairs that are written out.
        let now = held;
        const swaps = text.match(/\.replace(?:All)?\s*\(|\bre\.sub\s*\(|\bgsub!?\s*\(|\bsub!?\s*\(/g) || [];
        const pairs = Array.from(text.matchAll(/(\.replace(?:All)?|\bre\.sub|\bgsub!?|\bsub!?)\s*\(\s*(?:r?(["'])((?:(?!\2)[^\\]|\\[\s\S])*)\2|\/((?:[^/\\\n]|\\.)+)\/([gimsuy]*))\s*,\s*r?(["'`])((?:(?!\6)[^\\]|\\[\s\S])*)\6/g));
        if (pairs.length !== swaps.length) return null;
        for (const [, call, , plain, pattern, flags, , made] of pairs) {
          if (pattern === undefined && /replace/.test(call)) {
            now = now.split(readEscapes(plain)).join(readEscapes(made));
          } else {
            try {
              now = now.replace(new RegExp(pattern === undefined ? plain : pattern, `g${/m/.test(flags || '') || /re\.M/.test(text) ? 'm' : ''}`), () => readEscapes(made));
            } catch {
              return null;
            }
          }
        }
        return `${now}${more}`;
      };
      const unsafeDecode = (u) => (u.head === 'base64' && u.own.some((w) => /^(?:-[dD]|--decode)$/.test(w.text))) || (u.head === 'xxd' && u.own.some((w) => /^-(?!-)[a-z]*r/.test(w.text))) || (u.head === 'openssl' && u.own.some((w) => w.text === '-d')) || u.head === 'rev';
      const runsTexts = (v) => v.head === 'eval' || v.head === 'source' || v.head === '.' || SHELL_RE.test(v.head);

      const check = (u, cwd) => {
        const { c, head, own } = u;
        // The file-system provider reads the value of ${drive:\file} even without a cmdlet.
        for (const { drive, file } of c.drives || []) {
          const roots = vars.get('drive:' + drive.toLowerCase());
          if (roots) for (const root of roots) look(root, file.replace(/^[\\/]+/, '').replace(/\\/g, '/'), false);
          else if (/^[a-z]$/i.test(drive)) look(cwd, drive + ':' + file.replace(/\\/g, '/'), false);
        }
        if (!COUNTER_RE.test(head) && !/^(?:test|\[|\[\[)$/.test(head)) for (const w of u.from) name(asItStands(w), cwd); // wc -l < .env says a number
        for (const w of u.to) {
          if (/^\/dev\//.test(w.text)) continue;
          if (isExampleTurnedInto(u, w, cwd)) look(cwd, w.text, true, leftByRedirect(u, w, cwd), true); // a first .env, and never a file of the policy
          else name(asItStands(w), cwd, true, false, leftByRedirect(u, w, cwd));
        }
        for (const w of fileWords(u.before, '', cwd)) name(w, cwd, false, true);
        if (own.length === 0) return;
        const args = own.slice(1);
        const has = (re) => args.some((w) => re.test(w.text));
        const around = c.owner ? units.filter((v) => v.c === c.owner) : [];
        if (functions.has(head) && !within.has(head) && depth < 6) {
          const kept = vars;
          vars = new Map(vars);
          const given = args.flatMap((w) => (w.text.includes(UNKNOWN) ? [w.text] : pathsOf(w, cwd)));
          given.slice(0, 9).forEach((value, n) => vars.set(String(n + 1), new Set([value])));
          for (const every of ['@', '*']) vars.set(every, new Set(given));
          within.add(head);
          inner(functions.get(head), cwd);
          within.delete(head);
          vars = kept;
          if (own[0].text === head && !isKnown(head)) return; // /bin/cat, or a function named like a program, is judged as well
        }
        const said = u.words.map((w) => w.text);

        const cli = said.findIndex((text, i) => /^(?:guards-md|create-guards)(?:@[^/]*)?(?:\.mjs)?$/.test(programName(text)) || (/^guards(?:@.*)?$/.test(text) && said[i - 1] === 'create'));
        if (cli !== -1 && !said.includes('--dry-run') && !(said.slice(cli + 1).some((text) => /^(?:--help|-h)$/.test(text)) && !programName(said[cli]).includes('@')) && !said.slice(0, cli).some((text) => /^(?:install|i|add|uninstall|remove|rm|view|info|show|update|up|outdated|ls|list|why|publish|pack|search|audit)$/.test(text))) {
          const rest = said.slice(cli + 1);
          const older = /@[\d^~v]/.test(programName(said[cli])) && rest.some((text) => /^(?:install-hooks|--hooks)$/.test(text));
          if (rest.includes('uninstall') || rest.includes('--force') || older) refuseChange(`"${said.slice(cli).join(' ').slice(0, 200)}": it would take off or replace the policy or its hook ${HUMAN}. Add --dry-run to see what it would do`);
        }

        // Commands that print what they load: docker compose config, dotenv list, bun -p process.env.
        const envHint = 'would print what it loads from ".env"';
        const loadsEnv = exists(cwd, '.env') && deniedByName('.env');
        const loader = said.findIndex((text) => /^(?:dotenvx?(?:-cli)?|env-cmd|pipenv|foreman|honcho|heroku)(?:@.*)?$/.test(programName(text)));
        if (loadsEnv && loader !== -1) {
          const after = said.slice(loader + 1);
          const itself = /^dotenv/.test(programName(said[loader])) && /^(?:list|get|printenv|-p|--print)$/.test(after[0] || '');
          let k = 0; // the command it runs stands behind run, -- and its own flags
          while (after[k] && (/^(?:run|local|local:run|start|--)$/.test(after[k]) || after[k].startsWith('-'))) k += /^(?:-e|-f|--env-file|--file|-c|-o)$/.test(after[k]) ? 2 : 1;
          const ran = after.slice(k);
          const shown = /^(?:env|printenv|export|set)$/.test(programName(ran[0] || '')) || (SHELL_RE.test(programName(ran[0] || '')) && ran.some((text) => /\becho\b[^;|&]*\$|\b(?:printenv|env)\b/.test(text)));
          if (itself || shown) refuseRead(`${toolName}: ${programName(said[loader])} ${envHint}`);
        }

        // A container that compose started, and a program started with .env, carry its settings in their environment. Printing all of it, or one
        // of them that is a secret by its name, gives them away. NODE_ENV, PORT and a loop's own $f do not.
        const box = said.findIndex((text) => /^(?:docker|docker-compose|podman|podman-compose|nerdctl)$/.test(programName(text)));
        if (loadsEnv && box !== -1) {
          const after = said.slice(box + 1);
          let k = 0;
          const skip = (valued) => {
            while (after[k] && after[k].startsWith('-')) k += valued.test(after[k]) ? 2 : 1;
          };
          const GLOBAL = /^(?:-f|-p|-H|-c|-l|--(?:file|project-name|project-directory|env-file|profile|context|host|config|log-level|ansi|progress|parallel))$/;
          skip(GLOBAL);
          if (/^(?:compose|container)$/.test(after[k] || '')) {
            k += 1;
            skip(GLOBAL);
          }
          const verb = after[k] || '';
          k += 1;
          if (/^(?:exec|run)$/.test(verb)) {
            skip(/^(?:-e|-u|-w|-v|-p|-l|--(?:env|user|workdir|volume|publish|label|name|entrypoint|index|network|env-file|mount|platform|pull|cap-add|cap-drop|scale))$/);
            if (showsEnv(after.slice(k + 1))) refuseRead(`${toolName}: ${programName(said[box])} ${verb} would print settings from the environment of a container, which holds what compose loads from ".env". Whether one is set: sh -c 'test -n "$NAME" && echo set'`);
          }
          if (verb === 'inspect') {
            const given1 = after.slice(k);
            const valueOf = (short, long) => given1.flatMap((text, i) => (text === short || text === `--${long}` ? [given1[i + 1] || ''] : text.startsWith(`--${long}=`) ? [text.slice(long.length + 3)] : []));
            const names = given1.filter((text, i) => !text.startsWith('-') && !/^(?:-f|--format|--type)$/.test(given1[i - 1] || ''));
            const isContainer = valueOf('', 'type').every((type) => type === 'container') && names.some((one) => !/[:/]/.test(one)); // node:20-alpine is an image
            // A format or filter is fine when it names fields, and none of them is the environment.
            const OPEN_CONFIG = /^(?:Image|Labels|Cmd|Entrypoint|WorkingDir|User|Healthcheck|ExposedPorts|Hostname|Domainname|StopSignal|Tty|OpenStdin|Volumes)$/;
            const isWide = (text) => {
              const fields = Array.from(text.matchAll(/\.([A-Za-z]\w*)(?:\.([A-Za-z]\w*))?/g));
              return fields.length === 0 || /\bEnv\b|\bdel\b|to_entries|\.\.|tostring|tojson/.test(text) || fields.some(([, first, second]) => first === 'Config' && !OPEN_CONFIG.test(second || ''));
            };
            const format = valueOf('-f', 'format');
            const next = units.find((v) => v.c.pipe === c.pipe && v.c.n === c.n + 1);
            const word = next ? next.own.slice(1).map((w) => w.text).filter((text) => !text.startsWith('-'))[0] || '' : '';
            const filtered = next && ((/^(?:jq|gojq|yq)$/.test(next.head) && /^\s*\.\[\d*\]\s*\.\s*[A-Za-z]/.test(word) && !isWide(word.replace(/^\s*\.\[\d*\]/, '')))
              || (/^(?:e?grep|rg)$/.test(next.head) && !next.own.some((w) => /^(?:-(?!-)[A-Za-z]*v|--invert-match)/.test(w.text)) && /^(?:IPAddress|Status|Health|Running|Image|Mounts|Ports|Gateway|MacAddress|NetworkMode|RestartCount|StartedAt|FinishedAt|ExitCode|Name|Id|Created|Driver|Source|Destination|HostPort|HostIp|Hostname|Pid|OOMKilled|Paused|Restarting|Dead|Error|Networks|Aliases|Memory|LogPath|Platform|State|Labels)$/i.test(word)));
            if (isContainer && (format.length > 0 ? format.some(isWide) : !filtered)) refuseRead(`${toolName}: ${programName(said[box])} inspect would print the environment of a container, which holds what compose loads from ".env". Name what you need: --format '{{.State.Status}}'`);
          }
        }
        if (loadsEnv && head === 'pm2' && args[0] && /^(?:env|jlist|prettylist)$/.test(args[0].text) && !has(/^(?:--help|-h)$/)) refuseRead(`${toolName}: pm2 ${args[0].text} would print the environment of running programs, which holds what they loaded from ".env". pm2 list and pm2 logs show the rest`);
        if (loadsEnv && head === 'ps') {
          // ps e and ps auxe in the BSD way of writing, and -E on a Mac. A word behind an option that takes one is a name: ps -C node.
          const texts = args.map((w) => w.text);
          const VALUED = /^(?:-(?!-)[A-Za-z]*[oOpuUtgGCqs]|--(?:sort|user|User|group|Group|pid|ppid|tty|format|cols|columns|lines|rows|sid|quick-pid))$/;
          if (texts.some((text, i) => !(i > 0 && VALUED.test(texts[i - 1])) && ((i === 0 && /^[A-Za-z]*e[A-Za-z]*$/.test(text)) || /^-(?!-)[A-Za-z]*E[A-Za-z]*$/.test(text)))) {
            refuseRead(`${toolName}: ps with ${/^-/.test(texts.find((text) => /^-(?!-)[A-Za-z]*E/.test(text)) || '') ? '-E' : 'e'} would print the environment of running programs, which holds what they loaded from ".env". Leave it out`);
          }
        }

        // A text decoded and run at once cannot be read here.
        if (unsafeDecode(u) && (units.some((v) => v.c.pipe === c.pipe && v.c.n > c.n && (SHELL_RE.test(v.head) || INTERPRETER_RE.test(v.head)) && runsInput(v)) || around.some((v) => runsTexts(v) || (INTERPRETER_RE.test(v.head) && isInline(v))))) {
          tell(`GUARDS.md hook blocked ${toolName}: it would run a text that is only decoded on the way, which cannot be checked. Write the command out`, dryRun ? 'dry-run' : '');
        }
        // sh -c "$(cat <<EOF …)", eval "$(echo …)", source <(echo …): what is printed is run.
        if (/^(?:cat|echo|printf|tee)$/.test(head) && around.length > 0) {
          const texts = /^(?:echo|printf)$/.test(head) ? [args.map((w) => w.text).join(' ')] : c.stdin.map((w) => textOf(w, cwd));
          for (const v of around) for (const text of texts) {
            if (runsTexts(v)) inner(text, cwd);
            else if (INTERPRETER_RE.test(v.head) && isInline(v)) program(text, cwd, v.head);
          }
        }

        if (head === 'echo' || head === 'printf' || (head === 'cat' && c.stdin.length > 0)) {
          // Words to print are no files, until something takes them for file names.
          const handed = handedOn(u);
          const words = head === 'cat' ? c.stdin.map((w) => ({ text: textOf(w, cwd), glob: '', raw: '' })) : [...args, ...namesOf(u).slice(1).map((text) => ({ text, glob: '', raw: '' }))];
          for (const w of handed.read || handed.changed ? words : []) {
            for (const part of w.text.split(/\s+/)) {
              const changes = Boolean(handed.changed && handed.changed(part));
              if (part && (changes || (handed.read && handed.read(part)))) name({ ...w, text: part, glob: part === w.text ? w.glob : '', raw: part }, cwd, changes, false, leftByTakers(u, part));
            }
          }
          if (head !== 'cat') return;
        }
        if (powerShell && /^(?:invoke-expression|iex)$/i.test(head)) {
          const code = args.filter((w) => !/^-command$/i.test(w.text)).map((w) => w.text).join(' ');
          for (const text of code ? [code] : textsInto(u)) inner(text, cwd);
          return;
        }
        if (powerShell && /^(?:start-process|saps|start)$/i.test(head)) {
          const arg = (flag) => args.find((_w, i) => i > 0 && flag.test(args[i - 1].text))?.text;
          const exe = arg(/^-filepath$/i) || args[0]?.text;
          const dir = arg(/^-workingdirectory$/i);
          const start = dir ? hPath.resolve(cwd, dir.replace(/\\/g, '/')) : cwd;
          const at = args.findIndex((w) => /^-(?:argumentlist|args)$/i.test(w.text));
          const list = args.slice(at === -1 ? args.findIndex((w) => w.text === exe) + 1 : at + 1);
          const line = [];
          for (const w of list) {
            if (/^-(?:nonewwindow|wait|passthru|loaduserprofile|verb|windowstyle|redirectstandard\w+|workingdirectory|filepath)$/i.test(w.text)) break;
            line.push(w.text);
          }
          if (exe && line.length) inner(programName(exe) + ' ' + line.join(' '), start);
          for (const [i, w] of args.entries()) if (i && /^-redirectstandard(?:output|error|input)$/i.test(args[i - 1].text)) name(w, cwd, !/input$/i.test(args[i - 1].text));
        }
        if (head === 'eval' || head === 'trap') {
          const said1 = args.filter((w, i) => !(i === 0 && w.text === '--'));
          inner(head === 'trap' ? (said1[0] ? said1[0].text : '') : said1.map((w) => w.text).join(' '), cwd);
          return;
        }
        if (head === 'alias') {
          for (const w of args) runText(w.text.slice(w.text.indexOf('=') + 1), cwd);
          return;
        }
        if ((head === 'source' || head === '.') && has(/^(?:-|\/dev\/(?:stdin|fd\/0))$/)) for (const text of textsInto(u)) inner(text, cwd);
        if (head === 'compgen' && has(/^-G$/)) {
          const handed = handedOn(u);
          for (const w of args.filter((one) => !one.text.startsWith('-'))) {
            for (const file of matchingPaths(cwd, w.text, dotted)) {
              const near = hPath.relative(cwd, file);
              const changes = Boolean(handed.changed && handed.changed(near));
              if (changes || (handed.read && handed.read(near))) name({ text: near, glob: '', raw: '' }, cwd, changes);
            }
          }
          return;
        }
        if (SILENT_RE.test(head)) return;

        if (u.xargs) {
          const writes = does(u, changesFiles);
          const flags = u.before.map((w) => w.text);
          const marked = flags.findIndex((text) => /^-(?:I|J|-replace=)/.test(text));
          const mark = marked === -1 ? '{}' : flags[marked].replace(/^-(?:I|J|-replace=)/, '') || flags[marked + 1] || '{}';
          const holes = args.filter((w) => w.text.includes(mark));
          const given = writes || does(u, opensNames) ? whatMatters(textsInto({ c: { ...c, pipe: -1 }, dirs: [cwd] }, true).join(' ').split(/\s+/), cwd) : [];
          // A list of names in a file: cat list.txt | xargs cat, xargs -a list.txt cat
          const listFile = u.before.map((w, i, all) => (/^(?:-a|--arg-file)$/.test(w.text) && all[i + 1] ? all[i + 1].text : (/^--arg-file=(.+)$/.exec(w.text) || [])[1])).find(Boolean);
          const lists = writes || does(u, opensNames) ? [...(listFile ? textsAt(cwd, listFile) : []), ...inputOf(u, cwd)].filter((text) => typeof text === 'string' && text !== GONE && text.length < 262144) : [];
          for (const text of whatMatters(lists.join('\n').split(/[\s\0]+/).filter(Boolean), cwd)) if (!given.includes(text)) given.push(text);
          const script = SHELL_RE.test(head) ? shellText(own) : null;
          const piped = holes.length > 0 || (script && script.text.includes(mark)) ? textsInto(u, true).join('\n').split(/\s+/).filter(Boolean) : [];
          for (const text of piped) if (!given.includes(text)) given.push(text);
          for (const text of given) {
            if (holes.length === 0) name({ text, glob: '', raw: text }, cwd, writes, false, leftBy(u, cwd));
            for (const w of holes) name({ text: w.text.split(mark).join(text), glob: w.glob.split(mark).join(escapeGlob(text)), raw: '' }, cwd, writes, false, leftBy(u, cwd));
          }
          if (script && script.text.includes(mark)) for (const text of given.slice(0, 50)) inner(script.text.split(mark).join(text), cwd);
        }

        if (SHELL_RE.test(head)) {
          const run = shellText(own);
          const shell = /^cmd$/i.test(head) ? 'cmd' : /^(?:pwsh|powershell)$/i.test(head) ? 'pwsh' : 'sh';
          if (run !== null) {
            run.given.slice(0, 10).forEach((w, n) => vars.set(String(n), new Set(pathsOf(w, cwd)))); // its $0, $1, $@
            for (const every of ['@', '*']) if (run.given.length > 1) vars.set(every, new Set(run.given.slice(1).flatMap((w) => pathsOf(w, cwd))));
            inner(run.text, cwd, shell);
          }
          if (run === null && runsInput(u)) for (const text of textsInto(u)) inner(text, cwd, shell);
          if (run === null && runsInput(u) && u.c.piped) for (const text of inputOf(u, cwd)) if (typeof text === 'string' && text !== GONE && text.trim() && text.length < 65536) inner(text, cwd, shell);
          // script writes what it sees to the file it is given: the last word with -c, the first one on a Mac.
          const kept = head === 'script' ? fileWords(run === null ? args : run.others, head, cwd) : [];
          if (kept.length > 0) name(run === null ? kept[0] : kept[kept.length - 1], cwd, true);
          for (const w of fileWords(run === null ? args : run.others, head, cwd)) name(w, cwd);
          return;
        }

        // The own files a search would name for a command that changes them, if they hold what is searched for.
        const refuseMatching = (what, s, roots, isListed, { basic, fixed, fold, not }) => {
          const { changed } = handedOn(u);
          if (!changed) return;
          const given = s.values.filter((p) => /^(?:-e|--regexp)$/.test(p.name)).map((p) => p.value);
          const test = textTest(given.length > 0 ? given : [s.all[0] ? s.all[0].text : ''], { basic, fixed, fold, isTimed: true });
          for (const root of roots) {
            const abs = hPath.resolve(cwd, root);
            const holds = (near) => {
              const text = test && !not && readText(near ? hPath.join(abs, near) : abs);
              return typeof text !== 'string' || (atMost(500, () => test(text)) ?? true);
            };
            const printed = (near) => `${root === '.' ? '' : `${root.replace(/\/+$/, '')}/`}${near}`;
            const kept = isFolder(abs) ? keepingBelow(abs).filter(({ near }) => isListed(near, abs) && changed(printed(near)) && holds(near)) : (IGNORE_FILE_RE.test(abs) || workflowAt(repoRootReal, abs)) && changed(root) && holds('') ? [{ abs, near: '' }] : [];
            for (const one of kept) look(cwd, one.abs, true, leftByTakers(u, one.near ? printed(one.near) : root));
            const rel = isFolder(abs)
              ? ownListed(abs, (near) => isListed(near, abs) && changed(printed(near)) && holds(near))
              : pathsAt(cwd, root).some(isOwnPath) && changed(root) && holds('') && (hPath.relative(cwd, abs) || root);
            if (rel) refuseChange(`${what}: "${rel}" would be handed to a command that changes it ${HUMAN}. Leave it out of the search`);
          }
        };

        let testLeft = 1000; // ms, for all files of this command; the time it takes to find them is not part of it
        // Whether a search would print a line of a listed file. `all` is true for options that print lines which do not fit.
        const showsOf = (s, all, how) => {
          const given = s.values.filter((p) => /^(?:-e|--regexp)$/.test(p.name)).map((p) => p.value);
          const asked = given.length > 0 ? given : [s.all[0] ? s.all[0].text : ''];
          const test = all || s.files.length > 0 || asked.some((one) => (!how.fixed && isForeign(one, how.grep)) || one.includes(UNKNOWN)) ? null : textTest(asked, { ...how, isTimed: true });
          return (abs) => {
            const text = test && testLeft > 0 && readText(abs);
            if (typeof text !== 'string' || text.includes('\0')) return true; // rg reads UTF-16 too
            const began = Date.now();
            // Line by line, as grep does it: a pattern that tries every place takes its time over a whole file. In a very long line it is not tried,
            // and what is not known in time counts as shown.
            const shown = atMost(testLeft, () => text.split('\n').some((line) => line.length > 4096 || test(line.replace(/\r$/, '')) || test(line))) ?? true;
            testLeft -= Date.now() - began;
            return shown;
          };
        };
        if (GREP_RE.test(head)) {
          const s = searchArgs(own, GREP_VALUED, GREP_LONG);
          const on = (...flags) => s.flags.some((f) => flags.includes(f));
          const given1 = handedOn(u);
          // yes or no, a count, or the names of the files, and no line of any of them. Names that go on to another command are judged below.
          const says = on('-q', '--quiet', '--silent') || (on('-l', '--files-with-matches', '-L', '--files-without-match', '-c', '--count') && !given1.read && !given1.changed);
          for (const w of [...s.files, ...(says ? [] : s.roots)]) name(w, cwd);
          if (says) return;
          const recursive = head === 'rgrep' || (/^ug/.test(head) && (s.roots.length > 0 || !c.piped)) || on('-r', '-R', '--recursive', '--dereference-recursive');
          const byFile = s.globs.filter((g) => g.name === '--include' || g.name === '--exclude');
          const byFolder = s.globs.filter((g) => g.name === '--exclude-dir').map((g) => shellPattern(g.value.replace(/\/+$/, ''), true, false));
          // The last pattern that fits decides; with none, --include as the first one leaves the file out.
          const isRead = (base) => byFile.reduce((read, g) => (shellPattern(g.value, true, false).test(base) ? g.name === '--include' : read), !(byFile[0] && byFile[0].name === '--include'));
          const enter = (folder) => !byFolder.some((re) => re.test(folder));
          const roots = s.roots.length > 0 ? s.roots.flatMap((w) => pathsOf(w, cwd)) : recursive ? ['.'] : [];
          for (const root of recursive ? roots : []) {
            searchFolder('a recursive grep', root, cwd, {
              enter,
              links: on('-R', '--dereference-recursive'),
              reads: (file) => isRead(file.name) && showsOf(s, on('-v', '-L', '-z') || s.flags.some((f) => /^--(?:inv|files-witho|null-d|pre|decompress)/.test(f)), { grep: !on('-P', '--perl-regexp'), basic: head === 'grep' && !on('-E', '-P', '--extended-regexp', '--perl-regexp'), fixed: head === 'fgrep' || on('-F', '--fixed-strings'), fold: on('-i', '-y', '--ignore-case') })(file.abs),
              leaveOut: (file) => (/(?:^|\/)node_modules\//.test(file.rel) ? '--exclude-dir=node_modules' : `--exclude="${file.name}"`),
            });
          }
          refuseMatching(head, s, recursive ? roots : roots.filter((root) => !isFolder(hPath.resolve(cwd, root))), (near) => near.split('/').slice(0, -1).every(enter) && isRead(near.slice(near.lastIndexOf('/') + 1)), {
            basic: head === 'grep' && !on('-E', '-P', '--extended-regexp', '--perl-regexp'),
            fixed: head === 'fgrep' || on('-F', '--fixed-strings'),
            fold: on('-i', '--ignore-case'),
            not: on('-v', '-L', '--invert-match', '--files-without-match'),
          });
          return;
        }

        if (RG_RE.test(head)) {
          const s = searchArgs(own, RG_VALUED, []);
          const on = (...flags) => s.flags.some((f) => flags.includes(f));
          const counts = on('-l', '--files-with-matches', '--files-without-match', '-c', '--count', '--count-matches') && !on('--files', '--json', '--passthru', '--passthrough'); // names and numbers, no line
          const lists = on('--files') || counts;
          const handed = lists ? handedOn(u) : null;
          for (const w of [...s.files, ...(counts && !handed.read && !handed.changed ? [] : s.roots)]) name(w, cwd);
          if (on('--type-list', '--version', '--help')) return;
          const roots = lists && !counts ? s.all : s.roots;
          if (roots.length === 0 && !lists && (c.piped || u.from.length > 0)) return; // it searches what it is handed
          const u2 = s.flags.filter((f) => f === '-u' || f === '--unrestricted').length;
          const hidden = u2 >= 2 || (head === 'ag' && u2 >= 1) || head === 'ack' || on('--hidden', '-.');
          const everything = u2 >= 1 || head === 'ack' || s.flags.some((f) => f.startsWith('--no-ignore') || (head === 'ag' && /^(?:-U|--skip-vcs-ignores|-a|--all-types)$/.test(f)));
          const globs = s.globs.map((g) => ({ out: g.value.startsWith('!'), glob: g.value.replace(/^!/, '') }));
          const taking = globs.some((g) => !g.out);
          const deepest = s.values.filter((v) => /^(?:-d|--max-?depth)$/.test(v.name)).map((v) => Number(v.value)).pop();
          const types = s.flags.includes('--type-add') ? [] : s.values.filter((v) => v.name === '-t' || v.name === '--type').map((v) => v.value);
          const isType = (base) => types.length === 0 || types.some((t) => (rgTypeGlobs(t) || ['*']).some((g) => rgGlob(g, base, false)));
          const isRead = (rel, abs) => {
            if (rel.split('/').length > deepest) return false;
            const near = hPath.relative(cwd, abs).replace(/\\/g, '/');
            const last = globs.reduce((read, g) => (rgGlob(g.glob, near, g.out) ? !g.out : read), null);
            if (last !== null) return last;
            return !taking && isType(rel.slice(rel.lastIndexOf('/') + 1)) && (hidden || !rel.split('/').some((part) => part.startsWith('.')));
          };
          const places = roots.length > 0 ? roots.flatMap((w) => pathsOf(w, cwd)) : ['.'];
          const together = everything || (lists && !handed.read) ? new Map() : listedInEach(cwd, places.map((root) => hPath.resolve(cwd, root)).filter(isFolder), taking);
          for (const root of places) {
            const abs = hPath.resolve(cwd, root);
            if (lists && !handed.read) continue;
            let files = null;
            if (!everything && isFolder(abs)) {
              const { listed, ignored } = together.get(abs) || { listed: listedByGit(abs, LISTED) };
              // A glob that names an ignored file brings it back.
              const back = listed && taking ? ignored || listedByGit(abs, IGNORED) || [] : [];
              files = listed && !(roots.length > 0 && listed.length === 0) ? beside(abs, [...listed, ...back]) : null;
            }
            searchFolder(head, root, cwd, {
              files,
              links: on('-L', '--follow'),
              reads: (file) => isRead(file.rel, file.abs) && (lists ? handed.read(file.rel) : showsOf(s, on('-v', '-U', '-z', '-r', '--invert-match', '--files-without-match', '--passthru', '--passthrough', '--multiline', '--pre', '--replace', '--search-zip', '--encoding', '-E') || (on('-L') && head !== 'rg'), { basic: false, fixed: on('-F', '--fixed-strings', '-Q', '--literal'), fold: on('-i', '--ignore-case', '-S', '--smart-case') || head === 'ag' })(file.abs)),
              leaveOut: (file) => (head === 'rg' ? `-g '!${file.name}'` : `--ignore="${file.name}"`),
            });
          }
          refuseMatching(head, s, places, (near, abs) => isRead(near, hPath.join(abs, near)), { basic: false, fixed: lists || on('-F', '--fixed-strings', '-Q', '--literal'), fold: on('-i', '--ignore-case') || head === 'ag' || on('-S', '--smart-case'), not: lists || on('-v', '-L', '--invert-match', '--files-without-match') });
          return;
        }

        if (/^findstr$/i.test(head)) {
          const rest = args.filter((w) => !/^\/[a-z]+(?::|$)/i.test(w.raw));
          const asked = has(/^\/[cg]:/i) ? rest : rest.slice(1);
          for (const w of asked) name(w, cwd);
          if (!has(/^\/[a-z]*s[a-z]*$/i)) return;
          searchFolder('findstr /s', '.', cwd, {
            reads: (file) => asked.length === 0 || asked.some((w) => shellPattern(w.raw.replace(/^.*[\\/]/, '').replace(/^\*\.\*$/, '*')).test(file.name)),
            leaveOut: () => 'name the files you mean',
          });
          return;
        }

        if (head === 'find') {
          const first = args.findIndex((w) => /^(?:-(?![HLPEXdsx]$|O|D$)|[()!,])/.test(w.text));
          const roots = (first === -1 ? args : args.slice(0, first)).filter((w) => !w.text.startsWith('-'));
          const rest = first === -1 ? [] : args.slice(first);
          args.forEach((w, i) => {
            if (i > 0 && /^-(?:fprint0?|fls|fprintf)$/.test(args[i - 1].text)) name(w, cwd, true);
          });
          const files0 = args.findIndex((w) => w.text === '-files0-from');
          if (files0 !== -1 && args[files0 + 1]) name(args[files0 + 1], cwd);
          const tree = readFind(rest);
          const sizeOf = (file) => {
            try {
              return hFs.statSync(file).size;
            } catch {
              return null;
            }
          };
          const links = has(/^-(?:L|follow)$/);
          const depthOf = (flag, none) => {
            const at = rest.findIndex((w) => w.text === flag);
            return at === -1 ? none : Number(rest[at + 1] && rest[at + 1].text);
          };
          const [least, most] = [depthOf('-mindepth', 0), depthOf('-maxdepth', Infinity)];
          const acts = has(/^-(?:exec|execdir|ok|okdir|print0?|ls|delete)$/);
          const programs = has(/^-(?:exec|ok)/);
          const extended = args.some((w, i) => w.text === '-E' || (i > 0 && args[i - 1].text === '-regextype' && /^(?:posix-)?(?:extended|egrep|awk|posix-awk)$/.test(w.text)));
          const handed = handedOn(u);
          const runsOne = (run, test) => does(commandOf(run), test);
          const execs = [];
          const gather = (node) => {
            if (!node) return;
            if (node.op === 'exec') execs.push(node.run);
            gather(node.a);
            gather(node.b);
          };
          gather(tree);
          // -exec echo, file or realpath prints the names again, for whoever stands behind the pipe.
          const lists = (run) => PRINTS_NAMES_RE.test(commandOf(run).head);
          const listed = execs.some(lists) && (handed.reads || handed.changes);
          if (!has(/^-delete$/) && !handed.read && !handed.changed && !listed && !execs.some((run) => runsOne(run, opensNames) || runsOne(run, changesFiles))) return;
          for (const w of roots) name(w, cwd);
          // find / -name nginx.conf: a whole disk is not walked for a name no rule of the project's root denies.
          const literal = (node) => (!node ? null : node.op === 'and' ? literal(node.a) || literal(node.b) : /^-i?name$/.test(node.op) && !hasPattern(node.value) ? node.value : null);
          const named = literal(tree);
          for (const root of roots.length > 0 ? roots.flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            const printed = (rel) => `${root.replace(/\/+$/, '') || '/'}/${rel}`;
            const ask = (rel, link, folder) => {
              const done = { runs: [], deletes: false, prints: false, pruned: false };
              const holds = askFind(tree, { name: rel.slice(rel.lastIndexOf('/') + 1), printed: printed(rel), link, folder, extended, size: () => (folder ? null : sizeOf(hPath.resolve(cwd, root, rel))) }, done);
              if (!acts && holds & 1) done.prints = true;
              const deep = rel.split('/').length;
              return deep < least || deep > most ? { runs: [], pruned: done.pruned } : done;
            };
            const one = hPath.resolve(cwd, root);
            if (exists(cwd, root) && !isFolder(one)) {
              const done = { runs: [], deletes: false, prints: false, pruned: false };
              const holds = askFind(tree, { name: hPath.basename(one), printed: root, link: false, folder: false, extended }, done);
              if (!acts && holds & 1) done.prints = true;
              if (done.deletes) look(cwd, root, true, () => GONE);
              for (const run of done.runs) if (runsOne(run, changesFiles)) look(cwd, root, true, leftBy({ ...commandOf(run), c, dirs: [cwd], from: [], to: [] }, cwd));
              if (done.prints && handed.changed && handed.changed(root)) look(cwd, root, true, leftByTakers(u, root));
              continue;
            }
            const above = (rel) => rel.split('/').slice(0, -1).map((_p, i, all) => all.slice(0, i + 1).join('/'));
            const reached = (rel) => has(/^-(?:depth|delete|d)$/) || !above(rel).some((dir) => ask(dir, false, true).pruned);
            const changedBy = (done, rel, folder = false) => (done.deletes && !folder) || (done.prints && handed.changed && handed.changed(printed(rel))) || (handed.changes && done.runs.some(lists)) || done.runs.some((run) => runsOne(run, changesFiles));
            const inProject = under(repoRootRaw, hPath.resolve(cwd, root));
            const isOpened = (rel, link = false) => {
              const done = ask(rel, link, false);
              return changedBy(done, rel) || (done.prints && handed.read && handed.read(printed(rel))) || (handed.reads && done.runs.some(lists)) || done.runs.some((run) => runsOne(run, opensNames));
            };
            if (inProject || named === null || deniedByName(named)) searchFolder('find', root, cwd, {
              links: true, // a linked file is opened by what find runs; a linked folder is entered only with -L
              files: filesUnder(hPath.resolve(cwd, root), (_name, rel) => rel.split('/').length < most, links),
              reads: (file) => reached(file.rel) && isOpened(file.rel, file.link && !links),
              leaveOut: (file) => (/(?:^|\/)node_modules\//.test(file.rel) ? '! -path "*/node_modules/*"' : `! -name "${file.name}"`),
            });
            for (const { abs, near } of keepingBelow(hPath.resolve(cwd, root))) {
              if (!reached(near)) continue;
              const done = ask(near, false, false);
              if (done.deletes) look(cwd, abs, true, () => GONE);
              for (const run of done.runs) if (runsOne(run, changesFiles)) look(cwd, abs, true, leftBy({ ...commandOf(run), c, dirs: [cwd], from: [], to: [] }, cwd));
              if (done.prints && handed.changed && handed.changed(printed(near))) look(cwd, abs, true, leftByTakers(u, printed(near)));
            }
            const rel = ownListed(hPath.resolve(cwd, root), (near) => {
              if (!near) return false;
              const folders = above(near).map((dir) => ask(dir, false, true));
              const stop = has(/^-(?:depth|delete|d)$/) ? -1 : folders.findIndex((done) => done.pruned);
              const met = stop === -1 ? folders : folders.slice(0, stop + 1);
              return met.some((done, i) => changedBy(done, above(near)[i], true)) || (stop === -1 && !FLOW_RE.test(`${hPath.resolve(cwd, root)}/${near}`.replace(/\\/g, '/')) && changedBy(ask(near, false, false), near));
            }, true);
            if (rel) refuseChange(`find: it would change "${rel}" ${HUMAN}. Leave it out with ! -name "${hPath.posix.basename(rel)}"`);
          }
          return;
        }

        if (/^(?:gh|glab)$/.test(head) && args.some((w) => /^(?:checkout|co)$/.test(w.text))) keepAllPolicies(repoRootReal); // that branch may be older than the check
        if (head === 'git') {
          let at = 0;
          let dir = cwd; // git -C moves it
          while (at < args.length && args[at].text.startsWith('-')) {
            if (args[at].text === '-C' && args[at + 1]) dir = hPath.resolve(dir, args[at + 1].text);
            if (args[at].text === '-c' && args[at + 1]) runText(args[at + 1].text.replace(/^[^=]*=/, ''), cwd); // alias.x=!cat .env
            at += /^(?:-C|-c|--git-dir|--work-tree|--namespace)$/.test(args[at].text) ? 2 : 1;
          }
          const sub = args[at] ? args[at].text : '';
          const isLeftOut = (w) => /^:(?:[!^]|\(exclude\))/.test(w.text);
          const asGiven = args.slice(at + 1).filter((_w, i, all) => i === 0 || !/^(?:-(?!-)[a-zA-Z]*m|--message|--author|--date|--trailer)$/.test(all[i - 1].text) || !/^(?:commit|tag|merge|notes|stash|revert|cherry-pick|am|pull)$/.test(sub));
          const rest = asGiven.filter((w) => !isLeftOut(w));
          const leftOut = asGiven.filter(isLeftOut).map((w) => w.text.replace(/^:(?:[!^]|\(exclude\))/, '').replace(/^\.\/|\/+$/g, ''));
          const on = (re) => rest.some((w) => re.test(w.text));
          // git -C ../other commit --no-verify: a repository beside this one, without a policy of its own, is not what this check keeps.
          const isBeside = () => {
            const root = resolveRealPathBestEffort(gitOf(dir)?.top || dir);
            return !samePath(root, repoRootReal) && !startsAt(root, repoRootReal + hPath.sep) && !startsAt(repoRootReal, root + hPath.sep) && !exists(root, 'GUARDS.md');
          };
          if (sub === 'commit' && on(/^(?:--no-veri(?:fy?)?|-(?!-)[aeiopqsvz]*n.*)$/) && !isBeside()) refuseChange('git commit --no-verify bypass');
          // HUSKY=0 git commit, LEFTHOOK=0 git commit: the program that starts the commit hooks starts none then.
          const skips = /^(?:commit|merge|rebase|cherry-pick|revert|am|push)$/.test(sub) && ['HUSKY', 'LEFTHOOK'].find((one) => Array.from(u.vars.get(one) || []).some((value) => /^(?:0|false)$/i.test(value)));
          if (skips && (skips === 'LEFTHOOK' || exists(dir, '.husky')) && !isBeside()) refuseChange(`${skips}=0 switches the commit hooks off, as git commit --no-verify does`);
          const hooks = args.findIndex((w) => /^(?:--config-env=)?core\.hookspath(?:=|$)/i.test(w.text));
          if (sub === 'config' && rest.some((w, i) => /^--?(?:remove|rename)-section$/.test(w.text) && rest[i + 1] && /^core$/i.test(rest[i + 1].text))) refuseChange('git config on the section "core", which holds core.hooksPath');
          if (hooks !== -1 && (args[hooks].text.includes('=') || (sub === 'config' && (args[hooks + 1] || has(/^--unset/))))) {
            const local = sub === 'config' && hooks > at && hooks === args.length - 2 && args[hooks + 1].text
              && args.slice(at + 1, hooks).every((w) => /^(?:--local|--replace-all|set)$/.test(w.text))
              && args.slice(0, at).every((w, i) => w.text === '-C' || args[i - 1]?.text === '-C');
            if ((!local && !(sub !== 'config' && isBeside())) || (local && hasCommitCheck(dir))) refuseChange('a change of git core.hooksPath, which would switch the commit hooks off');
          }
          // git runs these itself: rebase -x, bisect run, submodule foreach, filter-branch, config alias.x
          if (/^(?:rebase|bisect|submodule|filter-branch|config|difftool|mergetool)$/.test(sub)) {
            for (const w of rest) runText(w.text.replace(/^--?[\w-]+=/, ''), dir);
            const run = rest.findIndex((w) => /^(?:run|foreach)$/.test(w.text));
            if (run !== -1) runText(rest.slice(run + 1).map((w) => w.text).join(' '), dir);
          }
          // A path, or a pattern of git's own, that takes in the file `near`.
          const takesIn = (near) => (t) => shellPattern(t, true).test(near) || startsAt(near, `${t}/`);
          const pathspecs = (words) => words.filter((w) => !w.text.startsWith('-')).map((w) => w.text.replace(/^\.\/|\/+$/g, '')).filter((t) => t && t !== '.');
          const git = (...args1) => askGit(dir, args1, true);
          const top = () => {
            if (gitRoots.has(dir)) return gitRoots.get(dir);
            const root = exists(dir, '.git') ? dir : git('rev-parse', '--show-toplevel')?.[0]?.trimEnd();
            if (root) gitRoots.set(dir, samePath(resolveRealPathBestEffort(root), repoRootReal) ? repoRootRaw : root);
            return gitRoots.get(dir);
          };
          // Whether a git command that is handed commits prints the files in them: git show, git log -p, git grep. git show --stat does not.
          const printsFiles = (v) => {
            const words = v.head === 'git' ? v.own.slice(1).map((w) => w.text) : [];
            const at = words.findIndex((word, i) => !word.startsWith('-') && !/^-[cC]$/.test(words[i - 1] || ''));
            const given = words.slice(at + 1);
            const asks = given.some((word) => /^(?:-p|-u|--patch.*|-U\d*|--unified.*|--cc|-c|-m|-L.*|--binary|--word-diff.*|--color-words.*)$/.test(word));
            const less = given.some((word) => /^(?:-s|--no-patch|--name-only|--name-status|--quiet|--(?:short|num|dir)?stat(?:=.*)?|--summary)$/.test(word));
            return /^(?:show|diff|grep|format-patch)$/.test(words[at] || '') ? asks || !less : asks && /^(?:log|whatchanged|diff-tree)$/.test(words[at] || '');
          };
          const PRINTERS_RE = /^(?:log|shortlog|rev-list|whatchanged|diff-tree|diff-index|diff-files|format-patch|range-diff|fast-export|request-pull|reflog|diff|show|stash)$/;
          // The value of an option that takes a text, a pattern, a label or a date is no path: -S '.env', -I 'item.key', --grep=opts.key,
          // --word-diff-regex='e.key'. They are read from the left, as git reads them: a word behind another option is that one's value.
          const sought = new Set();
          const endOfOptions = rest.findIndex((w) => w.text === '--');
          const options = endOfOptions === -1 ? rest : rest.slice(0, endOfOptions); // what stands behind -- is a path
          const looksFor = PRINTERS_RE.test(sub) && (sub !== 'stash' || /^(?:show|list)$/.test((rest.find((w) => !w.text.startsWith('-')) || { text: '' }).text));
          for (let i = 0; i < options.length && (looksFor || /^(?:blame|annotate)$/.test(sub)); i += 1) {
            const { text } = options[i];
            if (!looksFor) {
              if (text === '-L' && options[i + 1]) sought.add(options[(i += 1)]); // git blame -L '/event.key/,+5': lines
              else if (/^(?:-S|--(?:contents|date|ignore-rev|ignore-revs-file))$/.test(text)) i += 1;
            } else if (GIT_TEXT_NEXT_RE.test(text)) {
              if (options[i + 1]) sought.add(options[(i += 1)]);
            } else if (GIT_TEXT_JOINED_RE.test(text)) {
              sought.add(options[i]);
            } else if (GIT_VALUE_NEXT_RE.test(text)) {
              i += 1;
            }
          }
          // Branches, commits and the name of a setting are no paths: git merge fix/event.key, git rebase --onto=fix/event.key main, git diff
          // main...fix/event.key, git config --file team.gitconfig user.key.
          const isValueOf = (i, flags) => i > 0 && flags.test(rest[i - 1].text);
          const settingAt = sub === 'config' ? rest.findIndex((w, i) => !w.text.startsWith('-') && !isValueOf(i, /^(?:-f|--(?:file|blob|type|default|comment|value|url))$/) && !/^(?:get|set|unset|list|edit)$/.test(w.text)) : -1;
          // git diff fix/event.key -- src: what stands in front of -- is a branch or a commit.
          const isInFront = (i) => i < endOfOptions && /^(?:diff|difftool|log|shortlog|whatchanged|rev-list|show|checkout)$/.test(sub) && !rest[i].text.startsWith('-') && !rest[i].text.includes(':')
            && !on(/^--no-index$/) && !isValueOf(i, GIT_VALUE_NEXT_RE);
          const isNoPath = (w, i) => i === settingAt || isInFront(i) || (sub === 'config' && (/^--default=/.test(w.text) || isValueOf(i, /^--default$/)))
            || (/^(?:merge|merge-base|rebase)$/.test(sub) && (w.text.startsWith('-') ? /^--onto=/.test(w.text) : !isValueOf(i, /^(?:-F|--file|-x|--exec)$/)))
            || (PRINTERS_RE.test(sub) && options.includes(w) && /^[^-:.\s][^:\s]*[^:\s./]\.\.\.?[^:\s./][^:\s]*$/.test(w.text) && !exists(dir, w.text))
            || isRevision(w, i);
          // git show fix/event.key, git checkout fix/event.key: where no such file is, git takes the word for a branch or a commit, or ends with an error.
          // git checkout puts a file back that is not there any more, so there git is asked.
          const isRevision = (w, i) => options.includes(w) && /^[^-:*?[\]\s][^:*?[\]\s]*$/.test(w.text) && !w.text.includes(UNKNOWN) && !isValueOf(i, GIT_VALUE_NEXT_RE) && !exists(dir, w.text)
            && (PRINTERS_RE.test(sub) ? sub !== 'stash' && !on(/^--no-index$/) : /^(?:checkout|switch|cherry-pick|revert|branch|tag)$/.test(sub) && Boolean(resolveCommit(w.text)?.length));
          const plain = rest.filter((one) => (!one.text.startsWith('-') || one.text === '-') && (sub === 'stash' || !sought.has(one))).map((one) => one.text);
          const stash = sub === 'stash' ? plain[0] || 'push' : '';
          const putsAway = /^(?:push|save)$/.test(stash) || (sub === 'stash' && rest[0]?.text === '--');

          // git did not say in time what it would replace. That matters where the project's own files are.
          const there = resolveRealPathBestEffort(dir);
          const isHere = samePath(there, repoRootReal) || startsAt(there, repoRootReal + hPath.sep) || startsAt(repoRootReal, there + hPath.sep);
          const uncertain = () => {
            if (gitSlow && isHere) refuseChange(`git ${sub}: git did not say in time which files it would replace. Try it again`);
          };
          const resolveCommit = (ref) => askGit(dir, ['rev-parse', '--verify', '-q', '--end-of-options', ref + '^{commit}'], true, []);
          const differences = ['diff', '--name-only', '--no-relative', '--no-renames', '--no-ext-diff', '--no-textconv', '-z'];
          // A path checkout can replace any protected file, including nested settings and commands.
          const checkPaths = (source, paths) => {
            const kept = ['--', ...paths, ...asGiven.filter(isLeftOut).map((w) => w.text)];
            const unknown = source.includes(UNKNOWN); // git checkout "$commit" -- .: any file it tracks there may change
            const changed = unknown ? git('ls-files', '--cached', '--full-name', '-z', ...kept) : git(...differences, ...(source ? [source] : []), ...kept);
            const root = changed && top();
            if (!root) return uncertain();
            const lost = changed.find((file) => isOwn(root, file));
            if (lost) refuseChange(unknown ? `git ${sub} from a commit that is not written out could change "${lost}". Name the paths you need` : `git ${sub} would remove or change "${lost}" ${HUMAN}`);
          };
          // From a branch without the check to another one: it has none either, or the policy as it was last read, this check or a newer one, and the
          // line that starts it. Anything else would be a way to a weaker policy.
          const checkReturn = (root, source) => {
            if (source.includes(UNKNOWN)) return refuseChange(`git ${sub} to a branch that is not written out could bring another policy. Write its name out`);
            const at = (file) => hPath.relative(root, hPath.join(repoRootReal, file)).replace(/\\/g, '/');
            const files = ['GUARDS.md', '.guards/deny-paths-hook.mjs', '.claude/settings.json'].map(at);
            const there = askGit(root, ['ls-tree', '-r', '--full-tree', '--name-only', '-z', source, '--', ...files], true);
            if (!there) return uncertain();
            if (there.length === 0) return;
            const held = (file) => askGit(root, ['show', `${source}:${file}`], true, [])?.join('').replace(/\r\n/g, '\n');
            const number = (text) => (/ generated by guards-md (\d+)\.(\d+)\.(\d+)/.exec((text || '').slice(0, 600)) || [0, 0, 0, 0]).slice(1).reduce((sum, part) => sum * 1000 + Number(part), 0);
            const [policy, check, settings] = files.map((file) => {
              const tracked = there.find((name) => samePath(name, file));
              return tracked ? held(tracked) : undefined;
            });
            const last = keptText(repoRootReal, hPath.join(repoRootReal, 'GUARDS.md'));
            const wrong = (policy !== undefined && last !== null && policy !== last.replace(/\r\n/g, '\n') && files[0])
              || (check !== undefined && number(check) < number(hFs.readFileSync(hFileUrlToPath(importMetaUrl), 'utf8')) && files[1])
              || (settings !== undefined && !settings.includes('deny-paths-hook.mjs') && files[2]);
            if (wrong) refuseChange(`git ${sub} would bring another "${wrong}" than the one that was last read here ${HUMAN}`);
          };
          // Whole-tree moves protect the files that keep the check running. An empty source means the index.
          // `mayLeave`: a branch without any of them may come in, because the copy in the git folder goes on checking there.
          const checkTree = (source, paths = [], changesOnly = [], keepsEdits = false, mayLeave = false) => {
            const folder = top();
            if (!folder) return uncertain();
            const root = resolveRealPathBestEffort(folder);
            if (IS_COPY && keepsEdits === true) return checkReturn(root, source);
            const files = ownFiles().filter((rel) => {
              if (!CORE_OWN_RE.test(rel) || !/(?:^|\/)(?:GUARDS\.md|guards\.lock|deny-paths-hook\.mjs|custom-detectors\.json|settings(?:\.local)?\.json|hooks\.json|PreToolUse|guards-md\.json|guards-md-deny-paths\.js)$/.test(rel)) return false;
              const abs = hPath.join(repoRootReal, rel);
              const near = hPath.relative(there, abs).replace(/\\/g, '/');
              return !leftOut.some(takesIn(near)) && (!paths.length || paths.some((path) => {
                if (/^:(?:\/|\(top\))/.test(path)) {
                  const atTop = path.replace(/^:(?:\/|\(top\))/, '');
                  return !atTop || takesIn(rel)(atTop);
                }
                const local = hPath.relative(there, hPath.resolve(there, path)).replace(/\\/g, '/');
                return local ? takesIn(near)(local) : !near.startsWith('../');
              }));
            }).map((rel) => hPath.relative(root, hPath.join(repoRootReal, rel)).replace(/\\/g, '/')).filter((rel) => !rel.startsWith('../'));
            if (!files.length) return;
            const ask = (...args1) => askGit(root, args1, true);
            const specs = files.map((file) => ':(literal)' + file);
            if (keepsEdits === 'list') return ask('ls-files', '--cached', '-z', '--', ...specs); // which of them git tracks
            // A normal switch carries local edits along when the commits agree.
            if (keepsEdits) {
              const unknown = source.includes(UNKNOWN); // git switch "$branch"
              const changed = unknown ? ask('ls-files', '--cached', '-z', '--', ...specs) : ask(...differences, 'HEAD', source, '--', ...specs);
              if (!changed) return uncertain();
              if (changed.length && mayLeave && !unknown && goesOnFromGit(repoRootReal) && ask('ls-tree', '-r', '--full-tree', '--name-only', '-z', source, '--', ...files)?.length === 0) return keepAllPolicies(repoRootReal);
              if (unknown && changed.length) refuseChange(`git ${sub} to a branch that is not written out could change "${changed[0]}". Write its name out`);
              if (changed.length) refuseChange(`git ${sub} would remove or change "${changed[0]}" ${HUMAN}${sub === 'bisect' ? '. Do it in a folder of its own: git worktree add ../x' : ''}`);
              return;
            }
            // Untracked files stay put. A stash only puts back the paths that changed in it.
            const head = changesOnly.length ? [] : resolveCommit('HEAD');
            if (!head) return uncertain();
            const saved = changesOnly.length
              ? ask(...differences, ...changesOnly, '--', ...specs)
              : ask('ls-files', '--cached', ...(head.length ? ['--with-tree=HEAD'] : []), '-z', '--', ...specs);
            if (!saved) return uncertain();
            if (!saved.length) return;
            const kept = windows ? saved.filter((name) => files.some((file) => samePath(file, name))) : files.filter((file) => saved.includes(file));
            if (!kept.length) return;
            const blobs = !source.startsWith('-') && ask('rev-parse', ...kept.map((file) => source + ':' + file))?.[0]?.trim().split('\n');
            const linked = kept.some((file) => !samePath(resolveRealPathBestEffort(hPath.join(root, file)), hPath.join(root, file)));
            // With git's own conversion of line ends, as git add would store the file: a checkout with CRLF is the same file.
            const hashes = blobs && !linked && ask('hash-object', '--', ...kept)?.[0]?.trim().split('\n');
            const lost = kept.find((_file, i) => !hashes?.[i] || hashes[i] !== blobs[i]);
            if (lost) refuseChange(`git ${sub} would remove or change ${blobs ? '"' + lost + '"' : 'a file that keeps this check in place'} ${HUMAN}`);
          };
          // With the lock on, this agent's sandbox keeps some paths as they are, and git cannot replace a file there. A switch and a bisect leave the old
          // one, say that they worked, and the next commit puts it back. A merge, a rebase, a reset or a revert stops half way, with other files changed.
          const heldByLock = () => {
            let lock = null;
            try {
              lock = isHere ? JSON.parse(hFs.readFileSync(hPath.join(repoRootReal, '.guards/lock.json'), 'utf8')) : null;
            } catch {
              // there is no lock here
            }
            const paths = Array.isArray(lock?.agents) && lock.agents.includes(agent) ? lock.held?.[agent] : null;
            if (!Array.isArray(paths)) return [];
            // An exception of the lock runs outside the sandbox: the command alone, in the words of the exception.
            const asked = own.map((w) => w.text).join(' ');
            const isLetOut = agent === 'claude' && units.filter((v) => v.own.length > 0).length === 1 && Array.isArray(lock.except)
              && lock.except.some((one) => one === asked || (String(one).endsWith(' *') && `${asked} `.startsWith(String(one).slice(0, -1))));
            return isLetOut ? [] : paths.flatMap((one) => (one.startsWith('**/') ? [':(top,glob)' + one, ':(top,glob)' + one + '/**'] : [':(top,literal)' + one]));
          };
          const checkHeld = (range, isQuiet = true) => {
            const specs = heldByLock();
            const changed = specs.length ? askGit(top() || dir, [...differences, ...range, '--', ...specs], true) : null;
            if (changed?.length) refuseChange(`git ${sub} would change "${changed[0]}", and the lock keeps that as it is. ${isQuiet ? 'Git would leave the old file there and still say that it worked' : 'Git would stop half way and leave other files changed'}. Ask a person to do it`);
          };
          if (/^(?:merge|pull|rebase|cherry-pick|revert|reset)$/.test(sub) && !on(/^--(?:abort|quit|continue|skip|edit-todo)$/) && (sub !== 'reset' || on(/^--(?:h(?:a|ar|ard)?|k(?:e|ee|eep)?|me(?:r|rg|rge)?)$/)) && heldByLock().length) {
            // Of a pull only what was fetched before is known here.
            const named = sub === 'pull' ? [plain[1] ? (plain[0] === '.' ? plain[1] : `refs/remotes/${plain[0]}/${plain[1]}`) : '@{upstream}'] : plain.length ? plain.slice(0, 4) : sub === 'rebase' || sub === 'merge' ? ['@{upstream}'] : [];
            for (const ref of named.filter((one) => !one.includes(UNKNOWN))) {
              const commit = resolveCommit(ref)?.[0]?.trim();
              if (commit) checkHeld(/^(?:cherry-pick|revert)$/.test(sub) ? [commit + '^', commit] : sub === 'reset' ? ['HEAD', commit] : ['HEAD...' + commit], false);
            }
          }
          // git takes the first letters of an option for the whole: --har, --kee. After git reset --soft old in the same line, HEAD is old.
          const movedTo = units.filter((v) => v.head === 'git' && v.c.n < c.n).flatMap((v) => {
            const words = v.own.slice(1).map((w) => w.text);
            const verb = words.findIndex((word) => /^(?:reset|update-ref|symbolic-ref)$/.test(word));
            const given = verb === -1 || words.includes('--') ? [] : words.slice(verb + 1).filter((word) => !word.startsWith('-'));
            const ref = verb === -1 ? undefined : words[verb] === 'reset' ? given[0] : given[1];
            return ref && (ref.includes(UNKNOWN) || resolveCommit(ref)?.length) ? [ref] : [];
          });
          if (sub === 'reset' && on(/^--(?:h(?:a|ar|ard)?|k(?:e|ee|eep)?|me(?:r|rg|rge)?)$/)) {
            const source = plain[0] || 'HEAD';
            checkTree(source);
            if (/^(?:HEAD|@)(?![\w{])/.test(source)) for (const ref of movedTo) checkTree(/^(?:HEAD|@)$/.test(source) ? ref : UNKNOWN);
          }
          // These put another commit's files in place: what git bisect is told to go between, and what git rebase --onto starts from.
          if (sub === 'bisect' && !rest.slice(0, rest.findIndex((w) => w.text === '--') === -1 ? rest.length : rest.findIndex((w) => w.text === '--')).some((w) => w.text === '--no-checkout') && /^(?:start|good|bad|old|new)$/.test(plain[0] || '')) for (const ref of plain.slice(1).filter((one) => resolveCommit(one)?.length)) {
            // What lies between may hold other versions: only where the check came in once and has not changed since.
            const since = git('rev-list', `${ref}..HEAD`, '--', ...ownFiles().filter((rel) => CORE_OWN_RE.test(rel)).map((rel) => ':(top,literal)' + hPath.relative(resolveRealPathBestEffort(top() || dir), hPath.join(repoRootReal, rel)).replace(/\\/g, '/')));
            checkTree(ref, [], [], true, since?.join('').trim().split('\n').length === 1);
            checkHeld(['HEAD', ref]);
          }
          const onto = sub === 'rebase' ? rest.map((w, i) => (/^--onto$/.test(w.text) ? rest[i + 1]?.text : /^--onto=(.+)$/.exec(w.text)?.[1])).find(Boolean) : undefined;
          if (onto && (onto.includes(UNKNOWN) || resolveCommit(onto)?.length)) checkTree(onto, [], [], true);
          if ((sub === 'read-tree' && !on(/^(?:-n|--dry-run)$/) && on(/^(?:-[a-z]*u[a-z]*|--reset)$/)) || (sub === 'sparse-checkout' && /^(?:set|init|reapply)$/.test(plain[0] || ''))) {
            const kept = (isHere && checkTree(UNKNOWN, [], [], 'list')) || [];
            // git sparse-checkout set src .guards .claude: the files at the top stay, and so do the folders that are named.
            const given = plain[0] === 'set' && !on(/^--(?:no-cone|stdin)$/) && !plain.some((one) => one.includes(UNKNOWN) || hasPattern(one)) && (on(/^--cone$/) || git('config', '--get', 'core.sparseCheckoutCone')?.[0]?.trim() === 'true')
              ? plain.slice(1).map((one) => one.replace(/^\.?\/|\/+$/g, '')) : null;
            const lost = kept.filter((rel) => !given || (rel.includes('/') && !given.some((one) => startsAt(rel, `${one}/`))));
            const folders = Array.from(new Set(kept.filter((rel) => rel.includes('/')).map((rel) => rel.slice(0, rel.indexOf('/')))));
            if (lost.length) refuseChange(`git ${sub} could take away "${lost[0]}" ${HUMAN}. ${sub === 'sparse-checkout' ? `Keep its folders: git sparse-checkout set --cone <yours> ${folders.join(' ')}` : 'Do it in a folder of its own: git worktree add ../x'}`);
          }
          if (putsAway) {
            const source = on(/^(?:--keep-index|-[a-z]*k[a-z]*)$/) ? '' : 'HEAD';
            const paths = stash === 'save' ? [] : plain.slice(plain[0] === 'push' ? 1 : 0);
            checkTree(source, paths, on(/^(?:--staged|-[a-z]*S[a-z]*)$/) ? ['--cached'] : []);
            for (const ref of movedTo) checkTree(ref, paths);
          }
          if (/^(?:apply|pop|branch)$/.test(stash)) {
            const which = plain[stash === 'branch' ? 2 : 1] || '0';
            const ref = /^\d+$/.test(which) ? 'stash@{' + which + '}' : which;
            const found = resolveCommit(ref);
            if (!found) return uncertain();
            const commit = found[0]?.trim();
            if (commit) checkTree(commit, [], stash === 'branch' ? [] : [commit + '^', commit]);
            if (commit) checkHeld([commit + '^', commit], false);
          }

          // What is staged but in no commit goes with git stash, git reset --hard and git checkout -f.
          if ((sub === 'reset' && on(/^--hard$/)) || (sub === 'checkout' && on(/^(?:-f|--force)$/)) || putsAway) {
            const adds = units.some((v) => v.head === 'git' && v.c.n < c.n && v.own.some((w) => /^(?:add|stage)$/.test(w.text)));
            const staged1 = git(...differences, '--cached', '--diff-filter=A');
            const added = adds ? git('ls-files', '--others', '--exclude-standard', '-z') : [];
            if (!staged1 || !added) uncertain();
            const unsaved = [...(staged1 || []), ...(added || [])];
            const lost = unsaved.find((rel) => !/(?:^|\/)\.guards\/(?:receipts\.jsonl|managed\.json)$/.test(rel) && isOwn(dir, rel));
            if (lost) refuseChange(`git ${sub}: "${lost}" is staged but in no commit yet and would be lost. Commit GUARDS.md, .guards and the agent settings first`);
          }
          if (/^(?:add|stage)$/.test(sub) && on(/^(?:-(?!-)[A-Za-z]*f[A-Za-z]*|--force)$/)) {
            // git add -f takes what .gitignore keeps out, and git diff --cached then shows it. -fA, -Af and $PWD are the same.
            const wanted = pathspecs(rest).map((one) => (hPath.isAbsolute(one) ? hPath.relative(resolveRealPathBestEffort(dir), resolveRealPathBestEffort(windows ? hPath.resolve(dir, one) : one)).replace(/\\/g, '/') : one));
            const above = wanted.some((one) => /^\.\.(?:\/|$)/.test(one));
            const all = above || wanted.includes('') || on(/^(?:\.\/?|:\/|-(?!-)[A-Za-z]*A[A-Za-z]*|--all)$/);
            const from = above || on(/^:\//) ? top() || dir : dir;
            searchFolder('git add -f', '.', from, { files: beside(from, listedByGit(from, ['--others', '--ignored', '--exclude-standard']) || []), reads: (file) => all || wanted.some(takesIn(file.rel)), leaveOut: () => 'name the files you mean' });
          }
          if (/^(?:add|stage)$/.test(sub) && !on(/^(?:-(?!-)[A-Za-z]*[nufpie][A-Za-z]*|--(?:dry-run|update|force|patch|interactive|edit|renormalize|refresh|pathspec-from-file.*))$/)) {
            // An env file that no ignore file keeps out goes into the next commit with git add -A or git add ., and from there to everybody.
            // Other listed files may be kept in git on purpose: a certificate for the tests, a vault that is encrypted. Files named one by one are
            // judged as any other file, and git is not asked. For the rest git itself says what the words take in, with what they leave out.
            const words = asGiven.map((w) => w.text).filter((text, i, all) => !text.startsWith('-') || all.slice(0, i).includes('--'));
            const isFile = (one) => !hasPattern(one) && !/^:/.test(one) && exists(dir, one) && !isFolder(hPath.resolve(dir, one));
            const whole = words.length === 0 && on(/^(?:-(?!-)[A-Za-z]*A[A-Za-z]*|--all)$/);
            if ((whole || (words.length > 0 && !words.every(isFile))) && !words.some((one) => one.includes(UNKNOWN))) {
              const from = whole ? top() || dir : dir;
              const fresh = askGit(from, ['ls-files', '--others', '--exclude-standard', '-z', '--', ...words], true) || [];
              const hit = beside(from, fresh.slice(0, 20000)).filter((file) => /^\.env(?:\..+)?$|\.env$/i.test(file.name) && !words.includes(file.rel)).map((file) => deniedAt(file)).find(Boolean);
              if (hit) refuseRead(`${toolName}: git add would take "${hit.path}" into git (matched "${hit.pat}"): no ignore file keeps it out. Add a line for it to .gitignore first, or name the files you mean`, hit.eff);
            }
          }
          if (sub === 'update-index' && on(/^--add$/)) for (const w of fileWords(rest, 'git', dir)) name(w, dir); // the same as git add -f
          // What git clean would delete, as git itself lists it. Without -d and without a path it leaves the folders alone in which it
          // keeps nothing, and a repository inside this one unless -f stands there twice. null for a dry run.
          const wouldClean = () => {
            let letters = '';
            const patterns = [];
            const paths = [];
            for (let i = 0; i < asGiven.length; i++) {
              const text = asGiven[i].text;
              const bundle = /^-(?!-)([a-zA-Z]*?)e(.*)$/s.exec(text);
              if (text === '--') {
                paths.push(...asGiven.slice(i + 1).map((w) => w.text));
                break;
              } else if (bundle) {
                letters += bundle[1];
                patterns.push(bundle[2] || asGiven[++i]?.text || '');
              } else if (/^--e/.test(text)) patterns.push(text.includes('=') ? text.slice(text.indexOf('=') + 1) : asGiven[++i]?.text || '');
              else if (/^--[dfiq]/.test(text)) letters += text[2] === 'd' ? 'n' : text[2] === 'f' ? 'f' : ''; // --dry is --dry-run
              else if (/^-(?!-)./.test(text)) letters += text.slice(1);
              else if (!text.startsWith('-')) paths.push(text);
            }
            if (letters.includes('n')) return null;
            const only = letters.includes('X');
            const whole = letters.includes('d') || paths.length > 0;
            const written = patterns.filter((pattern) => pattern !== '' && !pattern.includes(UNKNOWN));
            if (paths.some((path) => path.includes(UNKNOWN))) return { files: [], only };
            const rules = [...(only || !letters.includes('x') ? ['--exclude-standard'] : []), ...written.map((pattern) => `--exclude=${pattern}`)];
            const list = (flags, which) => askGit(dir, ['ls-files', '-z', '--others', ...flags, '--', ...which]) || [];
            // A folder that a build makes again may go, unless the list closes it for another reason as well.
            const kept = new Map();
            const isBuilt = (folder) => {
              if (!kept.has(folder)) kept.set(folder, Boolean(closesFolder(repoRootRaw, repoRootReal, hPath.resolve(dir, folder), isOtherThanBuilt)));
              return !kept.get(folder);
            };
            const goesFreely = (rel, entry) => {
              const parts = rel.split('/');
              const at = parts.slice(0, -1).findIndex((part) => MADE_AGAIN_RE.test(part));
              const folder = at === -1 ? '' : `${parts.slice(0, at + 1).join('/')}/`;
              return folder !== '' && folder.startsWith(entry) && isBuilt(folder);
            };
            // What git deletes is a file, or a folder in which it knows nothing. That goes as a whole, but for what is ignored in it and fits the paths:
            // with ':!*.env' the .env in such a folder goes, ignored or not.
            const entries = list([...(only ? ['--ignored'] : []), ...rules, '--directory'], paths).filter((rel) => !goesFreely(rel, rel.endsWith('/') ? rel : ''));
            const folders = whole ? entries.filter((rel) => rel.endsWith('/')) : [];
            const stays = new Set(folders.length === 0 || only || rules.length === 0 ? [] : list(['--ignored', ...rules], paths));
            const inside = folders.length === 0 ? [] : list([], folders.length > 300 ? [':/'] : folders.map((rel) => `:(literal)${rel}`)).filter((rel) => !stays.has(rel));
            const inner = /f.*f/.test(letters);
            const files = [...entries.filter((rel) => !rel.endsWith('/')), ...inside.filter((rel) => folders.some((entry) => rel.startsWith(entry) && !goesFreely(rel, entry)))]
              .flatMap((rel) => (!rel.endsWith('/') ? [rel] : inner ? (listedByGit(hPath.join(dir, rel), ['--cached', '--others']) || []).map((file) => rel + file) : []));
            return { files, only };
          };
          if (sub === 'clean') {
            const { files, only } = wouldClean() || { files: [] };
            const gone = files.find((rel) => OWN_HINT_RE.test(`/${rel}`) && !/(?:^|\/)\.guards\/(?:receipts\.jsonl|managed\.json)$/.test(rel) && isOwn(dir, rel));
            if (gone) refuseChange(`git clean: "${gone}" is not committed yet and would be deleted. Commit GUARDS.md, .guards and the agent settings first`);
            // git clean -fdx takes .env along, and git has no copy of it.
            const hits = [];
            for (const rel of files) {
              const hit = deniedAt({ abs: hPath.resolve(dir, rel) });
              if (hit && !hits.some((one) => one.pat === hit.pat)) hits.push(hit);
            }
            const mark = run.shell === 'cmd' ? '"' : "'";
            if (hits.length > 0) refuseRead(`${toolName}: git clean would delete "${hits[0].path}" (matched "${hits[0].pat}"), and git has no copy of it. Leave it out with ${hits.slice(0, 8).map((hit) => `-e ${mark}${only ? '!' : ''}${hit.pat.replace(/^\*\*\/(?=[^/]+\/?$)/, '')}${mark}`).join(' ')}, or name the folders that may go`, hits[0].eff);
            return;
          }
          if (putsAway && on(/^(?:-(?!-)[a-z]*[ua][a-z]*|--include-untracked|--all)$/)) {
            // Untracked files go into the stash. The policy and the hook may be among them until somebody commits them.
            const only = pathspecs(rest.filter((w) => !/^(?:push|save)$/.test(w.text)));
            const listed = listedByGit(dir, ['--others', ...(on(/^(?:-(?!-)[a-z]*a[a-z]*|--all)$/) ? [] : ['--exclude-standard'])]) || [];
            const gone = listed.find((rel) => !/(?:^|\/)\.guards\/(?:receipts\.jsonl|managed\.json)$/.test(rel) && isOwn(dir, rel) && (only.length === 0 || only.some(takesIn(rel))));
            if (gone) refuseChange(`git stash: "${gone}" is not committed yet and would be put away. Commit GUARDS.md, .guards and the agent settings first`);
            return;
          }
          if (/^(?:check-ignore|check-attr|status|reset|branch|tag|fetch|pull|push|remote|rev-parse|worktree|lfs)$/.test(sub)) {
            if (sub === 'rev-parse' && c.owner) for (const w of rest) if (isBlob(w.text)) name(w, dir); // git cat-file -p $(git rev-parse HEAD:.env)
            const lister = /^(?:status|check-ignore)$/.test(sub) ? handedOn(u) : null;
            if (lister && (lister.reads || lister.changes) && sub === 'check-ignore') for (const w of rest.filter((one) => !one.text.startsWith('-'))) name(w, dir, lister.changes);
            if (lister && (lister.reads || lister.changes) && sub === 'status') {
              const shown = [...(listedByGit(dir, ['--modified', '--others', '--exclude-standard']) || []), ...(on(/^--ignored/) ? listedByGit(dir, ['--others', '--ignored', '--exclude-standard']) || [] : [])];
              searchFolder('git status handed to another command', '.', dir, { files: beside(dir, shown), leaveOut: () => 'name the files you mean' });
            }
            rest.forEach((w, i) => {
              if (i > 0 && /^(?:-F|--file)$/.test(rest[i - 1].text)) name(w, dir);
              else if (/^--file=/.test(w.text)) name({ ...w, text: w.text.slice(7), glob: '', raw: '' }, dir);
            });
            return;
          }
          if (sub === 'ls-tree') {
            const takes = handedOn(u);
            if (takes.read) searchFolder('git ls-tree', '.', dir, { files: beside(dir, askGit(dir, ['ls-tree', '-r', '--name-only', '-z', plain[0] || 'HEAD'], true) || []), reads: (file) => takes.read(file.rel), leaveOut: () => 'name the files you mean' });
          }
          if (sub === 'cat-file' && on(/^--batch/)) for (const text of textsInto(u)) for (const line of text.split('\n')) name({ text: line.trim(), glob: '', raw: '' }, dir);
          const handed = /^(?:grep|ls-files)$/.test(sub) ? handedOn(u) : { read: false, changed: false };
          if (sub === 'ls-files' && !handed.read && !handed.changed) return;
          if (sub === 'grep' || sub === 'ls-files') {
            const s = searchArgs([own[0], ...rest], GREP_VALUED, GREP_LONG);
            const flag = (...flags) => s.flags.some((f) => flags.includes(f));
            const asked = sub === 'grep' ? s.roots : rest.filter((w) => !w.text.startsWith('-'));
            const counts = sub === 'grep' && flag('-l', '--files-with-matches', '--name-only', '-L', '--files-without-match', '-c', '--count', '-q', '--quiet') && !handed.read && !handed.changed
              && !rest.some((w) => /^(?:-O|--open-files-in-pager)/.test(w.text)); // -Ocat opens each file it found
            for (const w of counts ? [] : asked) name(w, dir);
            if (counts) return;
            const everything = flag('--no-index');
            // git ls-files -o, -m, -d: the files it was asked for, not all that are tracked.
            const picked = sub === 'ls-files' ? rest.filter((w) => /^(?:-[comdik]+|--(?:cached|others|ignored|modified|deleted|killed|exclude-standard|directory))$/.test(w.text)).map((w) => w.text) : [];
            const listed = everything ? null : listedByGit(dir, picked.length > 0 ? picked : flag('--untracked') ? ['--cached', '--others', ...(flag('--no-exclude-standard') ? [] : ['--exclude-standard'])] : ['--cached']) || [];
            const wanted = pathspecs(asked).filter((t) => hasPattern(t) || exists(dir, t));
            const isListed = (rel) => (wanted.length === 0 || wanted.some(takesIn(rel))) && !leftOut.some(takesIn(rel));
            searchFolder(`git ${sub}`, '.', dir, {
              files: listed && beside(dir, listed),
              reads: (file) => isListed(file.rel) && (sub === 'grep' ? showsOf(s, flag('-v', '-L', '-W', '--not', '--invert-match', '--files-without-match', '--function-context', '--textconv') || asked.length > pathspecs(asked).filter((t) => hasPattern(t) || exists(dir, t)).length, { grep: !flag('-P', '--perl-regexp'), basic: !flag('-E', '-P', '--extended-regexp', '--perl-regexp'), fixed: flag('-F', '--fixed-strings'), fold: flag('-i', '--ignore-case') })(file.abs) : Boolean(handed.read && handed.read(file.rel))),
              leaveOut: (file) => `":!${file.rel}"`,
            });
            refuseMatching(`git ${sub}`, s, ['.'], isListed, { basic: !flag('-E', '-P', '--extended-regexp', '--perl-regexp'), fixed: flag('-F', '--fixed-strings'), fold: flag('-i', '--ignore-case'), not: sub === 'ls-files' || flag('-v', '-L', '--invert-match', '--files-without-match') });
            return;
          }
          if (PRINTERS_RE.test(sub)) {
            const words = asGiven.map((w) => w.text);
            const flags = words.slice(0, words.includes('--') ? words.indexOf('--') : words.length).reverse();
            const relative = flags.find((word) => /^--(?:no-)?relative(?:=|$)/.test(word));
            const patch = flags.find((word) => (sub === 'stash' ? /^-[abcmRrstWwz]*p/ : /^-[abcmRrstWwz]*[pu]/).test(word) || /^(?:-s|--no-patch|--patch(?:-with-(?:raw|stat))?|-L.*|-U\d*|--unified.*|--cc|-c|--dd|--remerge-diff|--diff-merges=(?!off$|none$).+|--binary|--word-diff(?:=.*)?|--color-words(?:=.*)?)$/.test(word));
            const namesOnly = flags.some((word) => /^(?:--name-only|--name-status|--quiet)$/.test(word));
            const stats = flags.some((word) => /^(?:--(?:short|num|dir)?stat(?:=.*)?|--summary)$/.test(word));
            const byDefault = /^(?:format-patch|range-diff)$/.test(sub) || (!stats && /^(?:diff|show)$/.test(sub));
            const shows = /^(?:fast-export|format-patch)$/.test(sub) || (!namesOnly && (patch ? !/^(?:-s|--no-patch)$/.test(patch) : byDefault));
            if (!shows && sub === 'diff') {
              const takes = handedOn(u);
              for (const file of takes.changed ? patchNames(dir, sub, words) || [] : []) if (takes.changed(file)) look(dir, file, true, leftByTakers(u, file));
            }
            if (!shows) { // git show --name-only HEAD | xargs cat, and git rev-list HEAD | xargs -n1 git show
              const takes = handedOn(u);
              const isNames = flags.some((word) => /^--(?:name-only|name-status|numstat|raw|stat(?:=.*)?)$/.test(word));
              const isShown = !isNames && takers(u).some((t) => t.args && printsFiles(t.v)); // commits: what was in their files counts, on the disk or not
              const from = takes.read ? top() || dir : dir;
              const [start, wasSlow] = [Date.now(), gitSlow];
              const listed = isShown || (isNames && takes.read) ? patchNames(dir, sub, ['--no-renames', ...words], undefined, 700) || [] : [];
              gitSlow = wasSlow; // the time it took is not taken from the questions that decide what git may replace
              if (gitUntil) gitUntil += Date.now() - start;
              for (const file of listed) if (isShown || (takes.read(file) && exists(from, file))) look(from, file, false);
            }
            if (!shows && sub !== 'stash') return; // which files, not what is in them
            // git log -L 1,5:src/a.js prints those lines of that file and nothing else.
            const traced = rest.map((w, i) => (/^-L/.test(w.text) ? /^.*?:(.+)$/.exec((w.text === '-L' ? rest[i + 1]?.text : w.text.slice(2))?.replace(/^:[^:]*(?=:)/, '') || '') : null)).filter(Boolean);
            if (sub === 'log' && traced.length > 0) {
              for (const [, file] of traced) look(dir, file, false);
              return;
            }
            const wanted = pathspecs(rest.filter((w) => !sought.has(w))).filter((t) => hasPattern(t) || isFolder(hPath.resolve(dir, t)));
            const prints = shows && !on(/^--no-index$/) && (sub !== 'stash' || /^(?:show|list)$/.test(stash));
            // git log -p | head -50 shows fifty commits at most.
            const next = units.find((v) => v.c.pipe === c.pipe && v.c.n > c.n && v.own.length > 0);
            const taken = next && next.head === 'head' ? next.own.slice(1).map((w) => w.text).join(' ') : null;
            const most = taken === null ? 0 : taken === '' ? 10 : Number((/^(?:-n ?|--lines=|-)(\d+)$/.exec(taken) || [0, 0])[1]);
            const bound = most > 0 && sub === 'log' && !words.some((w) => /^(?:-n.*|-\d+|--max-count.*|--reverse|--format.*|--pretty.*)$/.test(w)) ? [`-n${most}`, ...words] : words;
            // The history of files that are named shows those and no others, however long it is.
            const asked = words.includes('--') ? words.slice(words.indexOf('--') + 1) : plain.filter((one) => exists(dir, one));
            const only = sub === 'log' && asked.length > 0 && !flags.some((word) => /^(?:-[MC].*|--(?:follow|full-diff|find-.*|stdin)(?:=.*)?)$/.test(word)) && asked.every((one) => !hasPattern(one) && !one.startsWith(':') && !one.includes(UNKNOWN) && exists(dir, one) && !isFolder(hPath.resolve(dir, one)));
            const wasSlow = gitSlow;
            gitSlow = false;
            const logRoot = prints && only && !relative ? top() : null;
            let names = !prints ? null : logRoot ? asked.map((one) => hPath.relative(resolveRealPathBestEffort(logRoot), resolveRealPathBestEffort(hPath.resolve(dir, one))).replace(/\\/g, '/')) : patchNames(dir, sub, bound, relative);
            // How much is printed has no end that is known. With a path the files of that path are asked below.
            const isNamed = flags.length < words.length || flags.some((w) => /^--follow$/.test(w)) || plain.some((one) => !one.includes(UNKNOWN) && exists(dir, one));
            const tooLong = gitSlow && (sub === 'show' || (/^(?:log|whatchanged)$/.test(sub) && !isNamed && !words.some((w) => /^(?:-n.*|-\d+|--max-count.*)$|\.\./.test(w))));
            gitSlow = wasSlow || gitSlow;
            const secret = shows && !names && wanted.find((t) => hasPattern(t) && (deniedByName(t) || (SECRET_NAME_RE.test(t) && !isShownFile(t, ''))));
            if (secret) refuseRead(`${toolName}: git ${sub} of "${secret}" would print what such files held`);
            if (prints) {
              const root = top();
              if (!root && !git('rev-parse', '--git-dir')) return; // no repository here, or not yet: git says so itself. Inside .git there is one
              const base = names && relative?.startsWith('--relative') ? (relative === '--relative' ? dir : hPath.resolve(root || dir, relative.slice(11))) : root || dir;
              // Before the first commit, and with nothing stashed, there is no patch to show.
              if (!names && !wanted.length && sub !== 'diff' && askGit(dir, ['rev-parse', '--verify', '-q', sub === 'stash' ? 'refs/stash' : 'HEAD'], true, [])?.length === 0) names = [];
              if (!names && tooLong) refuseRead(`${toolName}: git did not say in time which files git ${sub} would print. ${sub === 'show' ? 'Try it again' : flags.some((w) => /^-[SG]/.test(w)) ? 'Add a range, such as HEAD~500..' : 'Add -n 50, a range or a path'}`);
              if (!names) {
                const paths = words.includes('--') && !flags.includes('--full-diff') ? words.slice(words.indexOf('--') + 1) : [];
                const scope = ['-z', '--', ...(paths.length ? paths : [':/'])];
                // Revisions from stdin and the like can be any commit there is. And where git took a word for a revision that may be the value of
                // an option not known here, the command may still be a good one.
                const odd = flags.some((word, i) => !word.startsWith('-') && !word.includes(UNKNOWN) && /^--?[a-zA-Z][\w-]*$/.test(flags[i + 1] || ''));
                if (odd || flags.some((word) => WIDE_RE.test(word))) names = git('log', '--all', '--reflog', '--full-history', '-m', '--root', '--format=', '--name-only', '--no-renames', '--no-relative', '--no-ext-diff', '--no-textconv', ...scope);
                // Where git cannot say it, for a revision that is not written out or a history too long to walk, the files it tracks now are asked.
                gitUntil = Math.max(gitUntil || 0, Date.now() + 1200);
                names = [...(names || []), ...(git('ls-files', '--full-name', ...scope) || git('ls-files', '--full-name', '-z', '--', ...policyInFolder(repoRootReal, '').tests.map(({ pat }) => ':(top,glob,icase)' + pat.replace(/^\//, ''))) || [])];
              }
              searchFolder(`git ${sub}`, '.', base, { files: beside(base, names), leaveOut: (file) => `":!${file.rel}"` });
            }
            if (on(/^--no-index$/)) for (const w of rest.filter((one) => !one.text.startsWith('-'))) searchFolder('git diff --no-index', w.text, dir, { leaveOut: () => 'name the files you mean' });
          }
          if (/^(?:apply|am)$/.test(sub) && !on(/^(?:--check|--stat|--numstat|--summary)$/)) {
            const patches = [...textsInto(u), ...[...u.from, ...rest].flatMap((w) => (w.text.startsWith('-') ? [] : textsAt(dir, w.text)))].filter((text) => text && text !== GONE);
            const strip = Number((rest.map((w) => /^-p(\d+)$/.exec(w.text)).find(Boolean) || [0, 1])[1]);
            for (const patch of patches) for (const file of patchedFiles(patch)) look(dir, strip > 1 ? file.split('/').slice(strip - 1).join('/') : file, true, (held) => (held === null || on(/^(?:-R|--reverse)$/) ? null : leftByPatch(patch, file, held, strip > 1)));
            if (patches.length === 0) for (const v of units) if (v.c.pipe === c.pipe && v.c.n < c.n) for (const w of v.own) if (IGNORE_FILE_RE.test(`/${hPath.basename(w.text)}`)) look(dir, w.text, true); // a patch that cannot be read here
          }
          const changes = /^(?:checkout|restore|rm|mv|stash|apply|update-index|switch)$/.test(sub);
          const indexOnly = (sub === 'rm' && on(/^--cached$/)) || sub === 'update-index';
          // What git leaves in a file it is told to change: nothing, or what stands in the index or in a commit.
          const flagged = rest.findIndex((one) => /^(?:-s|--so[urce]*)$/.test(one.text));
          const joinedTo = rest.map((one) => /^(?:-s|--so[urce]*=)(.+)$/.exec(one.text)).find(Boolean);
          const fromFile = rest.map((w) => /^--pathspec-from-file=(.+)$/.exec(w.text)).find(Boolean);
          const listed1 = (fromFile ? (fromFile[1] === '-' ? textsInto(u) : textsAt(dir, fromFile[1])) : []).filter((text) => text && text !== GONE).flatMap((text) => text.split(/[\n\0]/)).map((text) => text.trim()).filter(Boolean);
          const dashes = rest.findIndex((one) => one.text === '--');
          const makes = /^(?:checkout|switch)$/.test(sub) && on(/^(?:-[bBcC]|--(?:force-)?create|--orphan)$/);
          const isRef = sub === 'checkout' && !makes && (dashes !== -1 ? rest.slice(0, dashes).some((one) => !one.text.startsWith('-'))
            : (plain.length > 1 && (plain[0].includes(UNKNOWN) || askGit(dir, ['rev-parse', '--verify', '-q', `${plain[0]}^{commit}`]) !== null)) || (listed1.length > 0 && plain.length === 1));
          const from = isRef ? plain[0] : joinedTo ? joinedTo[1] : flagged === -1 ? '' : (rest[flagged + 1] || { text: '' }).text;
          const indexed = sub === 'restore' && on(/^(?:-S|--staged)$/) && !on(/^(?:-W|--worktree)$/);
          if (sub === 'restore' && !indexed) {
            const paths = [...plain.slice(flagged === -1 ? 0 : 1), ...listed1];
            for (const source of [from || (on(/^(?:-S|--staged)$/) ? 'HEAD' : ''), ...(from ? [] : movedTo)]) checkPaths(source, paths);
          }
          if (sub === 'switch' || sub === 'checkout') {
            const creates = on(/^(?:-[bBcC]|--(?:force-)?create|--orphan)$/);
            const branch = plain[creates ? 1 : 0];
            const force = on(/^(?:--force|-f|--discard-changes)$/);
            const goes = sub === 'switch' && on(/^--orphan$/) && checkTree(UNKNOWN, [], [], 'list');
            if (goes?.length) refuseChange(`git switch --orphan would remove "${goes[0]}" ${HUMAN}`);
            if (isRef && !creates && (plain.length > 1 || listed1.length)) checkPaths(from, [...plain.slice(1), ...listed1]);
            else if (sub === 'checkout' && dashes === 0) for (const source of ['', ...movedTo]) checkPaths(source, plain);
            else if (branch || force) {
              if (force && !branch) for (const moved of movedTo) checkTree(moved);
              const ref = branch === '-' ? '@{-1}' : branch || 'HEAD';
              if (ref.includes(UNKNOWN)) return checkTree(ref, [], [], true);
              const found = resolveCommit(ref);
              if (!found) return uncertain();
              const commit = found[0]?.trim();
              if (!commit && branch && branch !== '-' && !on(/^--no-guess$/)) {
                const remotes = git('for-each-ref', '--format=%(objectname)', '--', 'refs/remotes/*/' + branch);
                if (!remotes) return uncertain();
                const matches = remotes[0]?.trim().split('\n') || [];
                for (const target of matches) {
                  checkTree(target, [], [], !force, true);
                  checkHeld(['HEAD', target]);
                }
                if (matches.length) return;
              }
              if (commit) checkTree(commit, [], [], !force, !on(/^(?:-[BC]|--force-create)$/)); // -B main old takes the check out of main
              if (commit) checkHeld(['HEAD', commit]);
              else if (sub === 'checkout' && branch && !creates && (on(/^--(?:ours|theirs)$/) || exists(dir, branch))) for (const source of ['', ...movedTo]) checkPaths(source, plain); // one side of a conflict, or a file that is there
              else if (units.some((v) => v.head === 'git' && v.c.n < c.n && v.own.some((w) => w.text === 'fetch'))) {
                const own = isHere && checkTree(UNKNOWN, [], [], 'list');
                if (own?.length) refuseChange(`git ${sub} to a branch that is not here yet could change "${own[0]}". Fetch first, then run git ${sub} in a second command`);
              } else if (sub === 'checkout' && branch && exists(dir, branch)) for (const source of ['', ...movedTo]) checkPaths(source, plain);
            }
          }
          if (sub === 'switch' || (makes && dashes === -1)) return;
          const leftByGit = (file) => () => {
            if (sub === 'rm') return GONE;
            if (!/^(?:checkout|restore)$/.test(sub) || indexed) return undefined;
            if (from.includes(UNKNOWN)) return null;
            const held = askGit(dir, ['show', `${from || staged.get(placeOf(dir, file)) || ''}:./${hPath.relative(dir, hPath.resolve(dir, file)).replace(/\\/g, '/')}`]);
            return held === null ? undefined : held.join('').replace(/\r\n/g, '\n');
          };
          if (/^(?:revert|cherry-pick)$/.test(sub)) {
            for (const ref of plain.filter((one) => !one.includes(UNKNOWN)).slice(0, 20)) {
              for (const file of askGit(dir, ['show', '--name-only', '--format=', '-z', ref]) || []) {
                if (isHere && isOwn(repoRootReal, file)) refuseChange(`git ${sub} would change "${file}" ${HUMAN}`);
                if (!IGNORE_FILE_RE.test(`/${file}`)) continue;
                const text = askGit(repoRootReal, ['show', `${sub === 'revert' ? `${ref}^` : ref}:${file}`]); // what the file held before that commit, or in it
                look(repoRootReal, file, true, () => (text === null ? null : text.join('').replace(/\r\n/g, '\n')));
              }
            }
            return;
          }
          // What git log, diff and show look for is a text: git diff -S '.env'. (For the others -G and -S are something else.)
          const named = [...fileWords(rest.filter((w, i) => !sought.has(w) && !isNoPath(w, i)), 'git', dir), ...listed1.map((text) => ({ text, glob: '', raw: text, refs: [] }))];
          if (from && !from.includes(UNKNOWN) && ((sub === 'restore' && on(/^(?:-S|--staged)$/)) || isRef)) for (const w of named) staged.set(placeOf(dir, w.text), from);
          const sink = sub === 'archive' && units.find((v) => v.c.pipe === c.pipe && v.c.n > c.n && /^(?:bsd)?tar$|^unzip$/.test(v.head));
          if (sink) {
            const packed = plain.slice(1);
            const goes = sink.own.map((w, i) => (/^(?:-C|--directory|-d)$/.test(w.text) && sink.own[i + 1] ? sink.own[i + 1].text : /^--directory=./.test(w.text) ? w.text.slice(12) : '')).find(Boolean);
            for (const file of packed.length > 0 ? packed.filter((one) => IGNORE_FILE_RE.test(`/${hPath.basename(one)}`)) : keepingFiles()) look(goes ? hPath.resolve(sink.dirs[0], goes) : packed.length > 0 ? dir : repoRootReal, file, true);
          }
          if (sub === 'mv' && named.length > 1) {
            const target = named[named.length - 1].text;
            for (const w of named.slice(0, -1)) {
              const made = isFolder(hPath.resolve(dir, target)) ? hPath.join(target, hPath.basename(w.text)) : target;
              refuseClosed(dir, w.text);
              refuseOpened(dir, w.text, hPath.resolve(dir, made));
              const texts = textsAt(dir, w.text);
              name(asItStands(w), dir, true, false, () => GONE);
              look(dir, made, true, () => texts);
            }
          } else {
            for (const w of named) {
              if (sub === 'rm' && !indexOnly) refuseClosed(dir, w.text, true);
              // git restore --staged .env takes it out of the next commit, and neither shows nor changes the file.
              if (!(indexOnly || (indexed && !IGNORE_FILE_RE.test(`/${w.text}`))) || isOwn(dir, w.text)) name(asGitHasIt(w), dir, changes, false, leftByGit(w.text));
            }
          }
          if (/^(?:checkout|restore|rm)$/.test(sub) && !indexOnly) {
            // A folder, a pattern of git's own or :/ takes in ignore files that are not named.
            const specs = rest.filter((w) => !w.text.startsWith('-')).slice(isRef ? 1 : 0).map((w) => ({ top: /^:(?:\/|\(top\))/.test(w.text), text: w.text.replace(/^:(?:\/|\([\w,]*\))/, '').replace(/^\.\/|\/+$/g, '') }));
            for (const spec of specs) {
              for (const { abs, near } of keepingBelow(spec.top ? repoRootReal : dir)) {
                if (near !== spec.text && (spec.text === '' || spec.text === '.' || takesIn(near)(spec.text)) && !leftOut.some(takesIn(near))) look(dir, abs, true, leftByGit(abs));
                else if (spec.top && near === spec.text) look(dir, abs, true, leftByGit(abs));
              }
            }
          }
          if (changes) {
            const wanted = pathspecs(rest);
            const tracked = sub === 'rm' && on(/^\.\/?$/) ? listedByGit(dir, ['--cached']) || [] : [];
            const rel = ownListed(dir, (near) => (wanted.some(takesIn(near)) || tracked.includes(near)) && !leftOut.some(takesIn(near)), !/^(?:checkout|restore|rm)$/.test(sub));
            if (rel) refuseChange(`git ${sub} of "${rel}" ${HUMAN}`);
          }
          return;
        }

        if (FD_RE.test(head)) {
          // fd -e pem -x cat: every name it finds goes to the command after -x, or to the one behind a pipe.
          const at = args.findIndex((w) => /^(?:-x|-X|--exec|--exec-batch)$/.test(w.text));
          const run = at === -1 ? null : commandOf(args.slice(at + 1));
          const handed = run ? { read: does(run, opensNames) && (() => true), changed: does(run, changesFiles) && (() => true) } : handedOn(u);
          if (!handed.read && !handed.changed) return;
          const s = searchArgs(at === -1 ? own : own.slice(0, at + 1), new Set(['-e', '--extension', '-E', '--exclude', '-t', '--type', '-d', '--max-depth', '-S', '--size', '-c', '--color', '-j', '--threads', '--search-path', '--base-directory']), []);
          const on = (...flags) => s.flags.some((f) => flags.includes(f));
          const valuesFor = (...flags) => s.values.filter((v) => flags.includes(v.name)).map((v) => v.value);
          const endings = valuesFor('-e', '--extension').map((v) => `.${v.replace(/^\./, '')}`);
          const kept = valuesFor('-E', '--exclude');
          const pattern = s.all[0] ? s.all[0].text : '';
          const fits = pattern && !on('-g', '--glob') ? textTest([pattern], { fixed: on('-F', '--fixed-strings'), fold: true }) || (() => true) : (text) => !pattern || shellPattern(pattern, true).test(text);
          const every = on('-u', '--unrestricted', '-I', '--no-ignore');
          const hidden = on('-u', '--unrestricted', '-H', '--hidden');
          const isMet = (rel) => fits(on('-p', '--full-path') ? rel : rel.slice(rel.lastIndexOf('/') + 1)) && (endings.length === 0 || endings.some((end) => rel.endsWith(end))) && !kept.some((k) => rgGlob(k, rel, true)) && (hidden || !rel.split('/').some((part) => part.startsWith('.')));
          for (const root of s.all.length > 1 ? s.all.slice(1).flatMap((w) => pathsOf(w, cwd)) : ['.']) {
            const abs = hPath.resolve(cwd, root);
            const listed = every || !isFolder(abs) ? null : listedByGit(abs, ['--cached', '--others', '--exclude-standard']);
            searchFolder('fd', root, cwd, { files: listed && !(s.all.length > 1 && listed.length === 0) ? beside(abs, listed) : null, reads: (file) => isMet(file.rel) && (Boolean(handed.changed && handed.changed(file.rel)) || Boolean(handed.read && handed.read(file.rel))), leaveOut: (file) => `-E '${file.name}'` });
            for (const one of handed.changed ? keepingBelow(abs) : []) if (isMet(one.near) && handed.changed(one.near)) look(cwd, one.abs, true, leftByTakers(u, one.near));
            const rel = handed.changed && ownListed(abs, (near) => isMet(near) && handed.changed(near));
            if (rel) refuseChange(`fd: it would change "${rel}" ${HUMAN}. Leave it out with -E '${hPath.posix.basename(rel)}'`);
          }
          return;
        }

        if (NAMES_ONLY_RE.test(head)) {
          args.forEach((w, i) => {
            if (/^--files0-from=/.test(w.text)) name({ ...w, text: w.text.slice(14), glob: '', raw: '' }, cwd);
            else if (i > 0 && (args[i - 1].text === '--files0-from' || (head === 'file' && /^(?:-f|--files-from|-m)$/.test(args[i - 1].text)))) name(w, cwd);
          });
          const handed = /^(?:test|\[|\[\[|which|whereis|mkdir|test-path)$/i.test(head) ? { read: false, changed: false } : handedOn(u);
          if (!handed.read && !handed.changed) return;
          const objects = /^(?:gci|get-childitem|dir)$/i.test(head) || (powerShell && head === 'ls');
          const deep = head === 'tree' || head === 'du' || has(objects ? /^(?:-r|-recurse|\/s)$/i : /^-(?!-)[A-Za-z]*R/);
          const all = objects || head === 'du' || has(/^-(?!-)[A-Za-z]*[aAf]|^--(?:all|almost-all)$/);
          const filters = objects ? args.filter((_w, i) => i > 0 && /^-(?:filter|include)$/i.test(args[i - 1].text)).map((w) => shellPattern(w.text)) : [];
          const isListed = (rel) => (deep || !rel.includes('/')) && (all || !rel.split('/').some((part) => part.startsWith('.'))) && (filters.length === 0 || filters.some((re) => re.test(rel.slice(rel.lastIndexOf('/') + 1))));
          const words = fileWords(args, head, cwd).filter((w) => !filters.length || !/[*?]/.test(w.text));
          for (const w of words) {
            for (const file of pathsOf(w, cwd)) {
              const changes = Boolean(handed.changed && handed.changed(file));
              if (changes || (handed.read && handed.read(file))) name({ ...w, text: file, glob: '' }, cwd, changes, false, leftByTakers(u, file));
            }
          }
          if (!(LIST_RE.test(head) || head === 'tree' || (head === 'du' && has(/^(?:-(?!-)[A-Za-z]*a|--all$)/)))) return;
          if (has(/^-(?!-)[A-Za-z]*d|^--directory$/) && LIST_RE.test(head) && !objects) return; // the names themselves, no folder's content
          const roots = words.flatMap((w) => pathsOf(w, cwd)).filter((p) => isFolder(hPath.resolve(cwd, p)));
          for (const root of roots.length > 0 || words.length > 0 ? roots : ['.']) {
            searchFolder(`${head} handed to another command`, root, cwd, {
              enter: () => deep,
              reads: (file) => isListed(file.rel) && (Boolean(handed.read && handed.read(file.rel)) || Boolean(handed.changed && handed.changed(file.rel))),
              leaveOut: () => 'name the files you mean',
            });
            for (const one of handed.changed ? keepingBelow(hPath.resolve(cwd, root)) : []) if (isListed(one.near) && handed.changed(one.near)) look(cwd, one.abs, true, leftByTakers(u, one.near));
            const rel = handed.changed && ownListed(hPath.resolve(cwd, root), (near) => near !== '' && isListed(near) && handed.changed(near));
            if (rel) refuseChange(`${head}: "${rel}" would be handed to a command that changes it ${HUMAN}. Name the files you mean`);
          }
          return;
        }

        if ((/^(?:diff|colordiff)$/.test(head) && has(/^(?:-[abBEiNrstTwZ]*q[abBEiNrstTwZ]*|--brief)$/)) || (head === 'cmp' && has(/^(?:-s|--silent|--quiet)$/)) || /^(?:ssh-add|ssh-copy-id)$/.test(head) || (head === 'openssl' && args[0] && args[0].text === 'verify')) return; // yes or no, or a key that is used: never what is in the file
        if (/^(?:gh|glab)$/.test(head) && !/^(?:gist|release|secret|variable|codespace|attestation|repo)$/.test(args[0] ? args[0].text : '')) {
          // gh pr, gh issue, gh search, gh api: their words are titles and queries. A file stands behind a flag.
          args.forEach((w, i) => {
            if (i > 0 && /^(?:-F|--body-file|--input|--notes-file|--template|--field|-f|--raw-field)$/.test(args[i - 1].text)) name(w, cwd, false, true);
            else if (args[0].text === 'api' && /^(?:--(?:raw-)?field=|-[Ff])/.test(w.text) && !w.text.includes('=@')) return; // a text, and only @ makes it a file
            else if (/^(?:--(?:body-file|input|notes-file|template|field|raw-field)=|-[Ff]=?)./.test(w.text)) name({ ...w, text: w.text.replace(/^(?:--[\w-]+=|-[Ff]=?)/, ''), glob: '', raw: '' }, cwd, false, true);
          });
          return;
        }
        const compose = head.endsWith('-compose') ? args : has(/^compose$/) ? args.slice(args.findIndex((w) => w.text === 'compose') + 1) : null;
        let composeDoes = '';
        if (compose) {
          let k = 0;
          while (compose[k] && compose[k].text.startsWith('-')) k += /^(?:-f|-p|--file|--project-name|--project-directory|--profile|--env-file|--ansi|--progress|--parallel)$/.test(compose[k].text) ? 2 : 1;
          composeDoes = compose[k] ? compose[k].text : '';
        }
        // With --env-file the file it names is judged by its own name.
        if (loadsEnv && /^(?:docker|docker-compose|podman|podman-compose|nerdctl)$/.test(head) && /^(?:config|convert)$/.test(composeDoes) && !has(/^(?:-q|--quiet|--services|--images|--profiles|--volumes|--networks|--hash.*|--env-file(?:=.*)?)$/)) {
          refuseRead(`${toolName}: docker compose config ${envHint}. Add --quiet to check the file alone`);
        }
        if (INTERPRETER_RE.test(head)) {
          const given = inlineOf(u);
          // What is piped in is a program when no other is given: not for python3 -m json.tool, and for python3 -c only when that text runs or opens it.
          const isProgram = given.texts.length > 0 ? /^(?:sqlite3|duckdb)$/.test(head) || /\b(?:exec|eval|compile|runpy)\b/.test(given.texts.join('\n'))
            : runsInput(u) || (given.rest.length === 0 && !own.some((w, i) => i > 0 && /^-m/.test(w.text)));
          const texts = [...given.texts, ...(isProgram ? textsInto(u) : [])];
          if (given.rest[0] && /[\s;(]/.test(given.rest[0].text) && !exists(cwd, given.rest[0].text)) texts.push(given.rest[0].text); // python3 <(echo "…")
          // shutil.move('secrets', 'public'), fs.renameSync('secrets', 'public')
          for (const text of texts) for (const m of text.matchAll(/\b(?:os\.(?:rename|renames|replace|symlink)|shutil\.(?:move|copytree|rmtree|make_archive)|(?:cp|rename|rm|rmdir|symlink)(?:Sync)?|cp_r|rm_rf|mv)\s*\(([^()\n]{1,400})/g)) {
            for (const [, , file] of m[1].matchAll(/(["'`])([^"'`\n]{1,200})\1/g)) refuseClosed(cwd, file, /^(?:shutil\.rmtree|rm\w*)\s*\(/.test(m[0]));
          }
          if (texts.some((text) => WRITER_RE.test(text) || OVERWRITES_RE.test(text))) {
            for (const name1 of u.sets) for (const value of vars.get(name1) || []) if (IGNORE_FILE_RE.test(`/${hPath.basename(value)}`)) record(cwd, value, () => null); // F=.gitignore python3 -c "…os.environ['F']…"
          }
          for (const text of texts) program(text, cwd, head);
          // F=.env python3 -c "…os.environ['F']…"
          for (const [name1, values] of vars) {
            if (!/^[A-Za-z_]\w*$/.test(name1) || !texts.some((text) => new RegExp(`(?:\\benviron(?:\\.get)?\\s*[[(]|\\bgetenv\\s*\\(|\\bENV(?:\\.fetch)?\\s*[[{(])\\s*["']?${name1}\\b|\\benv\\.${name1}\\b|\\benv\\[["']${name1}["']`).test(text))) continue;
            for (const value of values) {
              if (texts.some((text) => WRITER_RE.test(text)) && exists(cwd, value) && isOwn(cwd, value)) refuseChange(`a one-line program that is given "${value}" and could change it ${HUMAN}`);
              if (texts.some((text) => OPENER_RE.test(text))) name({ text: value, glob: '', raw: value }, cwd);
            }
          }
          // The words behind the program are handed to it: python3 -c "…sys.argv[1]…" GUARDS.md
          for (const w of texts.length > 0 ? given.rest.concat(ALWAYS_INLINE_RE.test(head) ? args.slice(1) : []) : []) {
            const file = /^\w+=/.test(w.text) ? w.text.replace(/^\w+=/, '') : w.text; // awk -v f=.gitignore
            if (IGNORE_FILE_RE.test(file) && texts.some((text) => OVERWRITES_RE.test(text))) record(cwd, file, () => null);
          }
          for (const w of texts.some((text) => WRITER_RE.test(text)) ? given.rest : []) {
            for (const file of w.text === '-' || w.text.includes(UNKNOWN) ? [] : pathsOf(w, cwd).filter(Boolean)) { // no name is no folder: f=a.py; python3 - "$f"
              if (isOwn(cwd, file) || (exists(cwd, file) && heldBy(cwd, file) && texts.some((text) => WRITER_RE.test(text) && WANDERS_RE.test(text)))) refuseChange(`a one-line program that is given "${file}" and could change it ${HUMAN}`);
            }
          }
          if (head === 'sqlite3' || head === 'duckdb') {
            for (const text of texts) for (const m of text.matchAll(/(?:^|[\n;])\s*\.(?:shell|system)\s+([^\n]+)/g)) inner(m[1], cwd);
            for (const text of texts) for (const m of text.matchAll(/(?:^|[\n;])\s*\.(read|import|open|restore|output|once|backup|save)\s+(?:--\S+\s+)*["']?([^\s"';]+)/g)) look(cwd, m[2], /^(?:output|once|backup|save)$/.test(m[1]));
          }
          const tool = args.findIndex((w, i) => w.text === 'json.tool' && i > 0 && args[i - 1].text === '-m');
          const out = tool === -1 ? null : args.slice(tool + 1).filter((w) => !w.text.startsWith('-'))[1]; // python -m json.tool in out
          if (out) name(out, cwd, true);
          const held = Array.from(new Set(texts.flatMap((text) => [
            ...Array.from(text.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?[^;\n=]{0,80}?(?:\bloadEnv(?:Config)?\s*\(|\bdotenv[\w$.'")\s]*\.\s*config\s*\(|\brequire\s*\(\s*["']dotenv["']\s*\)\s*\.\s*config\s*\()/g)).map((m) => m[1]),
            ...(/\{[^{}]*\b(?:parsed|combinedEnv)\b[^{}]*\}\s*=/.test(text) ? ['parsed', 'combinedEnv'] : []),
          ]))).filter((one) => !/^(?:const|let|var)$/.test(one)).slice(0, 8); // e = loadEnv(...), const { parsed } = dotenv.config()
          const env = new RegExp(`(?:\\b(?:process\\.env|Bun\\.env|import\\.meta\\.env|os\\.environ|os\\.getenv|dotenv_values|ENV|combinedEnv${held.map((one) => `|${one.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}`).join('')})\\b|\\.\\s*parsed\\b)(?!\\s*\\.\\s*(?:NODE_ENV|HOME|PATH|PWD|length|size)\\b)`);
          const loads = /\bloadEnv(?:Config)?\s*\(/;
          const says = new RegExp(`(?:console\\.\\w+|\\bprint\\w*|\\bputs|\\becho|\\bpp?(?=\\s*[("'])|\\.write\\w*)\\s*\\(?[^;\\n]{0,80}(?:${env.source}|${loads.source})`);
          const onlyAsks = /(?:!!|\bbool\s*\(|\bBoolean\s*\(|\btypeof\s+|\blen\s*\(|\bObject\s*\.\s*keys\s*\()[^;\n]{0,20}(?:process\.env|os\.environ|os\.getenv|loadEnv(?:Config)?\s*\()|\bin\s+os\.environ/;
          const printed = (text) => (given.prints ? env.test(text) || loads.test(text) : says.test(text));
          if (loadsEnv && (head === 'bun' || said.some((text) => /dotenv|^--env-file|loadEnvFile|@next\/env|loadEnv(?:Config)?\s*\(/.test(text))) && texts.some((text) => printed(text) && !onlyAsks.test(text))) {
            refuseRead(`${toolName}: this one-line program ${envHint}`);
          }
        } else if (/^(?:uvx?|pipx|poetry|pipenv|npx|bunx)$/.test(head) && has(/^-$/)) {
          for (const text of textsInto(u)) program(text, cwd, 'python'); // uv run - <<EOF
        }
        if (RUNNER_RE.test(head)) for (const w of args) runText(head === 'env' ? w.text.replace(/^-[a-zA-Z]*S(?=.)/, '') : w.text, cwd);
        const prog = isKnown(head) ? -1 : args.findIndex((w) => INTERPRETER_RE.test(programName(w.text))); // conda run -n app python -c "…"
        const behind = prog === -1 ? null : commandOf(args.slice(prog));
        if (behind && INTERPRETER_RE.test(behind.head)) for (const text of inlineOf(behind).texts) program(text, cwd, behind.head);
        if (!isKnown(head)) args.forEach((w, i) => { if (i > 0 && /^(?:-[a-z]*c|-C|-x|--command|--call|--exec|--execute|--filter|--run|--cmd)$/.test(args[i - 1].text)) runText(w.text, cwd); else if (/^--(?:command|call|exec|execute|filter|run|cmd)=/.test(w.text)) runText(w.text, cwd); }); // npx -c 'cat .env', $0 -c '…'
        if (/^(?:ssh|autossh)$/.test(head)) {
          // What follows the host runs there and is read like any other command: ssh host cat /srv/app/.env
          let k = 0;
          while (args[k] && args[k].text.startsWith('-')) k += /^-[bcDEeFIiJLlmOopQRSWw]$/.test(args[k].text) ? 2 : 1;
          const there = args.slice(k + 1).map((w) => w.text).join(' ');
          if (there) inner(there, cwd);
          for (const text of textsInto(u)) inner(text, cwd);
        }
        if (said.some((text) => /disableAllHooks/.test(text)) && said.some((text) => programName(text) === 'claude')) refuseChange(`claude with disableAllHooks, which would switch this hook off ${HUMAN}`);
        if (/^(?:select-string|sls|get-content|gc|type|findstr|(?:copy|move|remove)-item)$/i.test(head)) for (const w of args) w.dots = true; // on Windows * takes .env as well
        if (/^(?:vim?|nvim|ex|ed)$/.test(head)) {
          for (const text of [...args.map((w) => w.text), ...textsInto(u)]) {
            for (const m of text.matchAll(/[^\s"'()|,[\]]*ignore\b/g)) if (IGNORE_FILE_RE.test(`/${hPath.basename(m[0])}`)) record(cwd, m[0], () => null);
            for (const m of text.matchAll(/(?:^|[|\n+])\s*(?:[%\d.$,]*)(r|re|read|e|edit|w|wq|write|sav|saveas|sp|split|vs|vsplit|tabe|tabedit)!?\s+([^\s|]+)/g)) look(cwd, m[2], /^(?:w|wq|write|sav|saveas)$/.test(m[1]));
          }
        }
        // A shell further on in the line: docker exec app sh -c 'cat .env'
        const shell = args.findIndex((w) => SHELL_RE.test(programName(w.text)));
        if (shell !== -1 && shellText(args.slice(shell)) !== null) inner(shellText(args.slice(shell)).text, cwd);

        if (/^g?make$/.test(head) && args.some((w, i) => i > 0 && /^(?:-|\/dev\/stdin)$/.test(w.text) && /^(?:-f|--file|--makefile)$/.test(args[i - 1].text))) {
          for (const text of textsInto(u)) for (const m of text.matchAll(/^\t[@+-]*(.+)$/gm)) inner(m[1], cwd);
        }
        if (head === 'patch' || head === 'apply_patch') {
          const patches = [...textsInto(u), ...args.flatMap((w) => (/\s/.test(w.text) ? [w.text] : textsAt(cwd, w.text))), ...u.from.flatMap((w) => textsAt(cwd, w.text))].filter((text) => text && text !== GONE);
          for (const patch of patches) for (const file of patchedFiles(patch)) look(cwd, file, true, (held) => (held === null || has(/^(?:-R|--reverse)$/) ? null : leftByPatch(patch, file, held)));
          if (patches.length === 0) for (const v of units) if (v.c.pipe === c.pipe && v.c.n < c.n) for (const w of v.own) if (IGNORE_FILE_RE.test(`/${hPath.basename(w.text)}`)) look(cwd, w.text, true);
        }

        // The words that are a program, no file: sed's and awk's first one, jq's and yq's filter.
        let words = args.filter((w) => w.text !== '' || w.quoted); // sed '' .env: the empty word is the script
        let isScript = false; // python3 manage.py test app.tests.Case: of what a script is given only a file that is there is one
        if (powerShell) words = cmdletWords(head, own, c.joined !== '&' && !isKnown(head));
        if (head === 'sed') {
          const made = sedWords(words);
          words = made.words;
          for (const name1 of made.fromFile) {
            if (/^(?:-|\/dev\/stdin)$/.test(name1)) made.scripts.push(...textsInto(u));
            else name({ text: name1, glob: '', raw: name1 }, cwd);
          }
          if (made.inPlace && made.suffix) {
            // The copy it keeps may take the place of another file: -i'.git*'
            for (const w of words) for (const file of pathsOf(w, cwd)) {
              const base = hPath.basename(file);
              const copy = made.suffix.includes('*') ? made.suffix.replace(/\*/g, base) : `${base}${made.suffix}`;
              look(cwd, hPath.join(copy.includes('/') ? '' : hPath.dirname(file), copy), true);
            }
          }
          for (const script of made.scripts) {
            for (const [verb, value] of sedFiles(script)) {
              if (verb === 'e' && !value) for (const text of textsInto(u, true)) inner(text, cwd);
              else if (verb === 'e') runText(value, cwd);
              else look(cwd, value, verb === 'w');
            }
          }
        } else if (/awk$/.test(head) && !has(/^(?:-f|--file)/)) {
          const first = words.findIndex((w, i) => !w.text.startsWith('-') && !(i > 0 && /^(?:-[Fvi]|--(?:field-separator|assign|include))$/.test(words[i - 1].text)));
          if (first !== -1) words.splice(first, 1);
        } else if (/^(?:jq|gojq|jaq)$/.test(head)) {
          words = jqFiles(words);
        } else if (head === 'yq') {
          const [left, read] = [[], []];
          for (let i = 0; i < words.length; i += 1) {
            const { text } = words[i];
            if (/^--(?:arg|argjson)$/.test(text)) {
              i += 2;
            } else if (/^--(?:slurpfile|rawfile)$/.test(text)) {
              i += 2;
              if (words[i]) read.push(words[i]);
            } else if (text === '--indent' || text === '-L' || /^(?:-o|-p|-I|--output-format|--input-format)$/.test(text)) {
              i += 1;
            } else {
              left.push(words[i]);
            }
          }
          const plain = () => left.filter((w) => !w.text.startsWith('-'));
          if (plain()[0] && /^(?:e|eval|ea|eval-all)$/.test(plain()[0].text)) left.splice(left.indexOf(plain()[0]), 1);
          // yq .env: one word that is a file on disk, with nothing handed in, is the file and no filter.
          const alone = !left.some((w) => /^(?:-(?!-)[A-Za-z]*n[A-Za-z]*|--null-input)$/.test(w.text)) && plain().length === 1 && !c.piped && u.from.length === 0 && c.stdin.length === 0 && exists(cwd, plain()[0].text) && !isFolder(hPath.resolve(cwd, plain()[0].text));
          if (plain().length > 0 && !alone && !left.some((w) => /^(?:-f|--from-file)$/.test(w.text))) left.splice(left.indexOf(plain()[0]), 1);
          words = [...left, ...read];
        } else if (/^(?:less|more|view|vim?|nvim)$/.test(head)) {
          words = withoutGoals(words, head);
        } else if (/^(?:sd|rpl)$/.test(head)) {
          words = withoutTexts(words, head);
        } else if (/^(?:g|color)?diff$/.test(head)) {
          words = withoutLabels(words);
        } else if (INTERPRETER_RE.test(head) && !ALWAYS_INLINE_RE.test(head)) {
          const { taken, texts, rest } = inlineOf(u);
          isScript = texts.length === 0 && rest.length > 0;
          words = words.filter((w) => !taken.has(w) && w.text !== '-'); // its flags, its script and what the script is given
          // tests/test_rsa.py::test_name is the file in front of ::, and python -m unittest tests.test_rsa.RsaTest names no file at all.
          const tests = words.findIndex((w, i) => i > 0 && /^(?:pytest|unittest)$/.test(w.text) && words[i - 1].text === '-m'); // also behind -m coverage run
          const isUnittest = tests !== -1 && words[tests].text === 'unittest';
          if (tests !== -1) words = words.filter((w, i) => !(isUnittest && i > tests && /^[^-./\\][^/\\]*$/.test(w.text) && !exists(cwd, w.text)))
            .map((w, i) => (!isUnittest && i > tests && /^(?:[^-]|--deselect=).*::/.test(w.text) ? { ...w, text: w.text.slice(0, w.text.indexOf('::')), glob: '', raw: '' } : w));
        }

        const known = isKnown(head);
        const changes = changesFiles(u);
        const intoFlag = /^(?:bsd)?tar$/.test(head) ? /^(?:-C|--directory)$/ : /^(?:cp|mv|ln|install)$/.test(head) ? /^(?:-t|--target-directory)$/ : head === 'wget' ? /^(?:-P|--directory-prefix)$/ : head === 'curl' ? /^--output-dir$/ : head === 'unzip' ? /^-d$/ : /^-destination(?:path)?$/i;
        const into = words.flatMap((w, i) => (i > 0 && intoFlag.test(words[i - 1].text) ? [w.text] : w.text.includes('=') && intoFlag.test(w.text.slice(0, w.text.indexOf('='))) ? [w.text.slice(w.text.indexOf('=') + 1)] : []));
        if (/^(?:bsd)?tar$/.test(head) && words[0] && /^[A-Za-z]+$/.test(words[0].text) && !exists(cwd, words[0].text)) words = words.slice(1); // tar xzf
        const files = fileWords(words, head, cwd);
        if (changes && /^(?:(?:bsd)?tar|unzip)$/.test(head)) for (const dir of into.length > 0 ? into : ['x']) look(cwd, dir, true); // what is unpacked lands there
        if (head === 'dd') {
          for (const w of args) if (/^[io]f=/.test(w.text)) name(asItStands({ ...w, text: w.text.slice(3), glob: '', raw: '' }), cwd, w.text[0] === 'o'); // dd of=file
          return;
        }

        if (COPIER_RE.test(head) || /^(?:mv|move|mi|move-item|ln)$/i.test(head)) {
          // What is copied is read, what is moved goes, and either makes files of the same names where it arrives.
          if (head === 'install') for (let n = files.length - 1; n >= 0; n -= 1) if (/^[0-7]{3,4}$/.test(files[n].text) && !exists(cwd, files[n].text)) files.splice(n, 1);
          const target = into.length > 0 ? null : files[files.length - 1];
          const to = target ? target.text : into[0];
          const sources = files.filter((w) => w !== target && !into.includes(w.text));
          const moves = !COPIER_RE.test(head) || has(/^--remove-(?:source|sent)-files$/);
          const links = head === 'ln';
          const spares = has(/^(?:-(?!-)[A-Za-z]*n[A-Za-z]*|--no-clobber|--update=none|--ignore-existing)$/) && (head === 'rsync' || (/^(?:cp|mv)$/.test(head) && !has(/^(?:-(?!-)[A-Za-z]*[fi][A-Za-z]*|--force|--interactive(?:=.*)?)$/))); // what is there stays. Of -n, -f and -i the last one counts
          const flat = has(/^(?:-(?!-)[A-Za-z]*T[A-Za-z]*|--no-target-directory)$/);
          const fresh = Boolean(target) && COPIER_RE.test(head) && sources.length === 1 && isMadeFromExample(target, sources, cwd, c);
          // cp -n "$d/.env.example" "$d/.env", and [ -f "$d/.env" ] || cp "$d/.env.example" "$d/.env": where there is one it stays, in any folder.
          const isFirst = Boolean(target) && head === 'cp' && sources.length === 1 && /^\.env(?:\.[\w.-]+)?$/.test(hPath.basename(target.text)) && isShownFile(hPath.basename(sources[0].text), '')
            && !deniedByName(hPath.basename(sources[0].text)) && linked.size === 0 && (spares || isAskedFirst(c));
          const isThere = isFolder(hPath.resolve(cwd, to || '.')) || /[\\/]$/.test(to || '');
          const remote = /^(?:[\w.-]+@)?[\w.-]+:(?!\\)/.test(to || '') && !exists(cwd, to); // deploy@host:/srv/app
          const away = remote || (to || '').includes(UNKNOWN);
          for (const w of sources) {
            if (!w.text.includes(UNKNOWN)) for (const file of pathsOf(w, cwd)) refuseClosed(cwd, file);
            const texts = w.text.includes(UNKNOWN) ? [null] : textsAt(cwd, w.text);
            const heldBefore = new Map(w.text.includes(UNKNOWN) ? [] : pathsOf(w, cwd).map((file) => [file, textsAt(cwd, file)])); // mv takes it away
            const leaves = (file, one = null) => () => (spares && exists(cwd, file) ? undefined : links && has(/^-(?!-)[A-Za-z]*s|^--symbolic$/) && GITS_OWN_RE.test(file) ? '' : one || texts);
            name(TAKES_NAMES_RE.test(head) ? asItStands(w) : w, cwd, moves, false, () => (links ? undefined : GONE));
            for (const file of away || w.text.includes(UNKNOWN) ? [] : pathsOf(w, cwd).filter(Boolean)) {
              const inside = flat || /(?:^|\/)\.$/.test(file) || (head === 'rsync' && /\/$/.test(file)); // its content, not the folder
              const made = inside || !isThere ? hPath.resolve(cwd, to || '.') : hPath.resolve(cwd, to || '.', hPath.basename(file));
              if (links && !IGNORE_FILE_RE.test(made) && !FLOW_RE.test(made.replace(/\\/g, '/'))) linked.set(pathKey(made), placeOf(cwd, file));
              refuseOpened(cwd, file, made);
              if (!under(repoRootRaw, made)) continue;
              if ((spares || isFirst) && exists(cwd, made)) continue;
              if (!inside || !isFolder(hPath.resolve(cwd, file))) look(cwd, made, true, leaves(made, heldBefore.get(file)), fresh);
              for (const one of isFolder(hPath.resolve(cwd, file)) ? filesUnder(hPath.resolve(cwd, file), (folder) => folder !== 'node_modules', false) : []) {
                if (one.tooMany) break;
                if (OWN_HINT_RE.test(`/${hPath.relative(repoRootRaw, made).replace(/\\/g, '/')}/${one.rel}`)) look(cwd, hPath.join(made, one.rel), true, leaves(hPath.join(made, one.rel), [one.name && IGNORE_FILE_RE.test(`/${one.name}`) ? ignoreText(one.abs) : null]));
              }
            }
          }
          if (target && !remote && fresh) look(cwd, target.text, true, () => undefined, true);
          else if (isFirst && !remote && !isThere) return;
          else if (target && !remote && !(spares && exists(cwd, target.text) && !isThere)) name(TAKES_NAMES_RE.test(head) ? asItStands(target) : target, cwd, true, false, sources.some((w) => w.text.includes(UNKNOWN)) ? () => null : isThere || sources.length === 1 ? () => undefined : undefined);
          else for (const dir of into) look(cwd, dir, true);
          if (head === 'rsync' && has(/^--del/) && target) refuseHeld([target], cwd, 'rsync --delete');
          if (moves && head !== 'ln') refuseHeld(sources, cwd, head);
          return;
        }

        const fetches = /^(?:npm|pnpm|yarn|pip3?|go|gem|cargo|brew|bun|deno|docker|podman)$/.test(head) && /^(?:install|add|get|pull|search|info|show|list|view|doc)$/.test(args[0] ? args[0].text : ''); // go get guards.md: a module
        const looksOnly = (fetches || args.some((w) => ONLY_LOOKS_RE.test(w.text)) || own.slice(0, 3).some((w) => LOOKER_RE.test(programName(w.text)))) && !has(/^(?:-w|-i|--write|--fix|--in-?place)$/);
        const touchesOnly = /^(?:chmod|chown|chgrp|touch)$/.test(head); // who may read it and when it was made: nothing of what is in it
        // tar cf x.tar secrets, rm -r secrets, aws s3 cp secrets s3://x --recursive
        const takesAll = REMOVER_RE.test(head) || /^(?:(?:bsd)?tar|zip|7z\w*|rar|pax|cpio|robocopy|compress-archive|rename-item|rni)$/i.test(head) || (run.shell !== 'sh' && /^(?:ren|rename)$/i.test(head)) || (!known && own.slice(0, 5).some((w) => /^(?:cp|copy|sync|mv|move|upload[\w-]*|put|push)$/.test(w.text)));
        // req -newkey makes both outputs. Nothing earlier in the line may have made them,
        // and even a dangling symlink counts as an existing destination.
        const creates = head === 'openssl' && ((args[0]?.text === 'req' && has(/^-newkey$/) && has(/^-keyout$/) && has(/^-out$/))
            || (/^(?:genrsa|genpkey)$/.test(args[0]?.text) && has(/^-out$/)) || (args[0]?.text === 'ecparam' && has(/^-genkey$/) && has(/^-out$/)))
          && !has(/^-(?:in|key|text|pubkey|paramfile|config)$/) && !depth && !c.sub && !c.from.length
          && units.every((v) => v.c.n >= c.n || v.own.length === 0 || /^(?:cd|pushd|set-location|mkdir|md|new-item|ni|echo|printf|write-host|out-null|test|\[|test-path|umask|set|export|true|:|ls|date)$/i.test(v.head));
        for (const w of files) {
          if (creates && w.generated && !w.text.includes(UNKNOWN) && !hasPattern(w.glob)) {
            const [file] = pathsOf(w, cwd);
            if (!entryAt(hPath.resolve(cwd, file)) && !isOwn(cwd, file)) {
              record(cwd, file, () => null);
              continue;
            }
          }
          const goes = REMOVER_RE.test(head) && !/^(?:mv|move|mi|move-item)$/i.test(head);
          if (goes && !w.text.includes(UNKNOWN) && pathsOf(w, cwd).every((file) => isInMadeAgain(cwd, file))) continue;
          if (takesAll && !into.includes(w.text)) for (const file of pathsOf(w, cwd)) refuseClosed(cwd, file, goes);
          if (touchesOnly && !w.text.includes(UNKNOWN) && pathsOf(w, cwd).every((file) => !isOwn(cwd, file) && !IGNORE_FILE_RE.test(`/${file}`))) continue;
          // python3 find.py '\.env\.example' gives a script a pattern. It counts as a name where a file of that name is there.
          const isSearched = !changes && INTERPRETER_RE.test(head) && pathsOf(w, cwd).some((file) => file.includes('\\'));
          for (const dir of [cwd, ...into.map((one) => hPath.resolve(cwd, one))]) name(w.written || TAKES_NAMES_RE.test(head) ? asItStands(w) : w, dir, changes || w.written, !known || isSearched || isScript, leftBy(u, cwd, w));
          const core = !known && !w.written && !looksOnly && !w.text.includes(UNKNOWN) && pathsOf(w, cwd).find((file) => exists(cwd, file) && isCore(cwd, file));
          const tool = own.find((o, i) => !o.text.startsWith('-') && (i > 0 || !WRAPPER_RE.test(programName(o.text)))) || own[0];
          if (core) refuseChange(`${toolName}: "${programName(tool.text)}" is given "${core}" and could change it ${HUMAN}. cat, head and grep can read it`);
        }
        const root = (file) => samePath(hPath.resolve(cwd, file), repoRootRaw);
        if (REMOVER_RE.test(head)) refuseHeld(files, cwd, head);
        if (changes && /^(?:chmod|chown|chgrp|chflags|chattr|setfacl)$/.test(head)) refuseHeld(files, cwd, head, root);
        if (changes && /^(?:(?:bsd)?tar|unzip)$/.test(head)) refuseHeld(into.map((text) => ({ text, glob: '' })), cwd, head, root);
        if (/^(?:diff|colordiff|delta|cmp)$/.test(head) && has(/^(?:-(?!-)[a-zA-Z]*r|--recursive)/)) {
          const leftOut = args.flatMap((x, n) => {
            const m = /^(?:-[aBbcdEeilNnPpqrsTtuvwyZ]*x([\s\S]*)|--exclude(?:=([\s\S]*))?)$/.exec(x.text);
            return m ? [shellPattern(m[1] || m[2] || (args[n + 1] ? args[n + 1].text : ''))] : [];
          });
          for (const w of files) searchFolder('a recursive diff', w.text, cwd, { leaveOut: (file) => `--exclude="${file.name}"`, reads: (file) => !leftOut.some((re) => re.test(file.name)) });
        }
        // prettier --write "**/*.md": it opens the pattern itself
        if (FORMATTER_RE.test(head) && changes) refuseHeld(files, cwd, head, head === 'sort' ? root : (file) => root(file) || FLOW_RE.test(heldBy(cwd, file) || '')); // prettier --write .claude
        if ((FORMATTER_RE.test(head) && changes) || (!known && has(/^(?:-w|-i|--write|--fix|--in-?place)$/))) {
          const patterns = files.filter((w) => /[*?]/.test(w.text) && w.text.length < 400 && !w.text.includes('\n')).flatMap((w) => openBraces(w.text)); // "**/*.{ts,md}" in quotes
          const rel = patterns.length > 0 && ownListed(cwd, (near) => patterns.some((t) => !t.startsWith('!') && shellPattern(t.replace(/^\.\//, ''), false).test(near)) && !patterns.concat(files.map((w) => w.text)).some((t) => t.startsWith('!') && rgGlob(t.slice(1).replace(/^\.\//, ''), near, true)));
          if (rel) refuseChange(`${head}: it would change "${rel}" ${HUMAN}. Leave it out with "!${rel}"`);
        }
        if (head === 'wget' || (head === 'curl' && has(/^(?:-(?!-)[A-Za-z]*O|--remote-name)/))) {
          for (const w of args) if (/^https?:\/\//i.test(w.text)) look(hPath.resolve(cwd, into[0] || '.'), w.text.replace(/[?#].*$/, '').replace(/^.*\//, '') || 'index.html', true);
        }
        if (/^(?:curl|wget|http|https|xh)$/.test(head)) {
          // A file server started in the same line hands out what is in its folder.
          const server = units.find((v) => v !== u && /http\.server|SimpleHTTPServer|(?:^|\s)(?:serve|http-server|httpd|file-server|live-server)(?:\s|$)|php\s+-S|-run\s+-e\s*httpd/.test(v.words.map((w) => w.text).join(' ')));
          for (const w of server ? args : []) {
            const m = /^(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(?::\d+)?\/([^?#]+)/.exec(w.text);
            if (m && exists(server.dirs[0], m[1])) look(server.dirs[0], m[1], false);
          }
        }
      };

      // What whatNeverRuns asks about one command. The words have to be the program itself: not sudo test, docker exec web test or ./test.
      const unitsOf = new Map();
      for (const v of units) unitsOf.set(v.c, unitsOf.has(v.c) ? null : v); // null: one command that stands for several
      const isNowhere = (w) => w.text === '/dev/null';
      const ownWords = (c) => {
        const u = unitsOf.get(c);
        let words = c.words.slice(c.front.length);
        if (words.length > 1 && /^(?:command|builtin)$/.test(words[0].text) && !words[1].text.startsWith('-')) words = words.slice(1);
        const [first] = words;
        if (!u || !first || first.quoted || first.refs.length > 0 || (u.head !== 'cd' && !(u.own[0] && u.own[0].text === first.text))) return { name: '', args: [] };
        return { name: first.text, args: words.slice(1) };
      };
      // cd to a folder that is written out: where it leads.
      const folderOf = (c) => {
        const { name: name1, args } = ownWords(c);
        if (args.length > 1 && /^(?:--|-[LP])$/.test(args[0].text)) args.shift();
        const [to] = args;
        const { dirs } = unitsOf.get(c) || { dirs: [] };
        return name1 === 'cd' && args.length === 1 && to.refs.length === 0 && !/^[-~]/.test(to.text) && !hasPattern(to.glob) && !process.env.CDPATH && dirs.length === 1
          ? to.text.startsWith('/') ? to.text : `${dirs[0]}/${to.text}` : ''; // as it stands: nosuch/.. leads nowhere
      };
      const isQuiet = (c) => {
        const u = unitsOf.get(c);
        if (!u || !u.to.every(isNowhere) || u.sets.some((name1) => /^(?:CDPATH|HOME|PWD|OLDPWD|IFS|ENV|BASH_ENV)$/.test(name1))) return false;
        if (u.head === 'cd') return Boolean(folderOf(c));
        return u.own.length === 0 || /^(?:echo|printf|true|false|:|set|export|exit|return|test|\[\[?|pwd|ls|cat|head|tail|wc|which|type|date|whoami|uname|hostname|sleep|wait)$/.test(ownWords(c).name);
      };
      // npm install && cp .env.example .env: a file that was not there when the line began, made from one that is meant to be shown. Nobody's settings are
      // lost by it. Not where a link was made, and not behind git stash, which can bring back the one copy there is. And not when a folder that the line can
      // be in has such a file.
      const nearBy = new Map(units.map((v) => [v.c, v.near]));
      const isNowhereYet = (text, c) => Boolean(nearBy.get(c)) && nearBy.get(c).every((dir) => !exists(dir, text));
      const isMadeFromExample = (target, sources, cwd, c) => sources.length > 0 && sources.every((w) => isShownFile(w.text, '') && !deniedByName(w.text) && !w.text.includes(UNKNOWN) && !hasPattern(w.glob || w.text))
        && !target.text.includes(UNKNOWN) && !hasPattern(target.glob || target.text) && isNowhereYet(target.text, c) && linked.size === 0
        && !units.some((v) => v.c.n < c.n && v.head === 'git' && v.own.some((w) => w.text === 'stash'));
      // Whether the question right in front of a copy is about the very file that it makes, word for word: [ -f "$d/.env" ] || cp x "$d/.env", and
      // if [ ! -f "$d/.env" ]; then cp x "$d/.env". Whatever $d is, no file that is there is written over.
      const isAskedFirst = (c) => {
        const asks = running && running.c === c ? running.prev : null;
        const words = asks ? asks.words.slice(asks.front.length) : [];
        const kind = ['test', '[', '[['].find((one) => isMark(words[0], one));
        if (!kind || (kind !== 'test' && !isMark(words[words.length - 1], kind === '[' ? ']' : ']]'))) return false;
        const given = words.slice(1, kind === 'test' ? undefined : -1);
        const turned = isMark(given[0], '!');
        const [flag, file, ...more] = turned ? given.slice(1) : given;
        const target = c.words.filter((w) => w.quoted || !w.text.startsWith('-')).pop();
        const isSame = (a, b) => a.raw === b.raw && a.refs.length === b.refs.length && a.refs.every((ref, i) => ref.name && !ref.sub && !ref.op && !ref.arg && ref.name === b.refs[i].name);
        if (!file || more.length > 0 || !/^-[efs]$/.test(flag.text) || hasPattern(file.glob) || !target || !isSame(file, target)) return false;
        const isNot = (asks.front.filter((w) => w === '!').length + (turned ? 1 : 0)) % 2 === 1;
        if (c.joined === '||') return !isNot && asks.joined !== '&&'; // a && [ -f x ] || cp: when a fails nobody has asked
        if (c.joined === '&&') return isNot && asks.joined !== '||';
        return isNot && asks.joined !== '||' && c.front[c.front.length - 1] === 'then' && /^(?:if|elif)$/.test(asks.front.filter((w) => w !== '!').pop() || '');
      };
      // cat .env.example > .env and sed 's/KEY=/KEY=x/' .env.example > .env do the same.
      const isExampleTurnedInto = (u, target, cwd) => {
        const words = u.own.slice(1).filter((w) => !/^-[neEru]+$/.test(w.text));
        const files = u.head === 'sed' ? words.slice(1) : words.length === 0 ? u.from : words;
        return depth === 0 && /^(?:cat|sed)$/.test(u.head) && ownWords(u.c).name === u.head && u.to.filter((w) => !(w.fd === 2 && isNowhere(w))).length === 1 && u.from.length === (files === u.from ? 1 : 0) && !u.c.handed && isMadeFromExample(target, files, cwd, u.c);
      };
      // What [!] -e, -f, -s or -d says of one file in this folder now, or undefined for any other question.
      const fileTest = (dir, args) => {
        const not = args.length === 3 && args[0].text === '!';
        const [flag, file] = not ? args.slice(1) : args;
        if (args.length !== (not ? 3 : 2) || !/^-[efsd]$/.test(flag.text) || !file.text || file.text.includes(UNKNOWN) || file.text.startsWith('~') || hasPattern(file.glob || '') || (windows && /[\\/]$|[^.\\/][\\/]\.\./.test(file.text))) return undefined;
        try {
          // The name as it stands: README.md/ and missing/../README.md are not README.md.
          const stat = hFs.statSync(windows ? hPath.resolve(dir, file.text) : file.text.startsWith('/') ? file.text : `${dir}/${file.text}`);
          return (flag.text === '-f' ? stat.isFile() : flag.text === '-d' ? stat.isDirectory() : flag.text === '-e' || stat.size > 0) !== not;
        } catch {
          return not; // not there
        }
      };
      // Whether it succeeds: test, [ and [[ with their closing bracket, which ask one file by -e, -f, -s or -d, while the files are as they are now; cd to
      // a folder that is there; true, false, and echo, as long as somebody takes what it says.
      const succeeds = (c, areAsNow) => {
        const u = unitsOf.get(c);
        const { name: name1, args: words } = ownWords(c);
        if (!u || u.from.length > 0 || !u.to.every(isNowhere) || c.copied || c.handed) return undefined;
        const sets = c.words.slice(c.front.length + (isMark(c.words[c.front.length], 'export') ? 1 : 0)); // X=1, export X=1
        if (sets.length > 0 && sets.every((w) => ASSIGNS_RE.test(w.text) && w.refs.every((ref) => ref.name && !ref.sub && !ref.op))) return true;
        if (/^(?:echo|true|:)$/.test(name1) || (name1 === 'pwd' && words.every((w) => /^-[LP]$/.test(w.text)))) return true;
        if (name1 === 'printf') return words.length > 0 && words[0].refs.length === 0 && !words[0].text.replace(/%[%s]/g, '').includes('%') && !words[0].text.startsWith('-') ? true : undefined;
        if (name1 === 'false') return false;
        if (!areAsNow) return undefined;
        if (name1 === 'cd' && c.words[c.front.length].text === 'command') return undefined; // zsh takes command cd for a program, and mostly there is none
        if (name1 === 'cd') return folderOf(c) && !(windows && /[^.\\/][\\/]+\.\./.test(folderOf(c).slice(u.dirs[0].length))) && isFolder(folderOf(c)) ? true : undefined;
        if (!/^(?:test|\[\[?)$/.test(name1) || u.dirs.length !== 1 || u.near?.length !== 1 || u.near[0] !== u.dirs[0] || !isFolder(u.dirs[0]) || u.own.length !== words.length + 1) return undefined;
        const args = u.own.slice(1);
        if (name1 !== 'test' && (args.pop() || { text: '' }).text !== (name1 === '[' ? ']' : ']]')) return undefined;
        // [[ a && b || c ]]: && binds closer there.
        let some = false;
        let every = true;
        let part = [];
        const end = (mark) => {
          every = both(every, fileTest(u.dirs[0], part));
          part = [];
          if (mark === '&&') return;
          some = opposite(both(opposite(some), opposite(every)));
          every = true;
        };
        args.forEach((w, i) => (name1 === '[[' && (isMark(words[i], '&&') || isMark(words[i], '||')) ? end(words[i].text) : part.push(w)));
        end('');
        return some;
      };
      const goesByThem = ({ head, own }) => (head === 'git' ? own.slice(1).some((w) => /^(?:add|stage|commit|stash|archive|push)$/.test(w.text)) : head !== '' && !isKnown(head) && !SILENT_RE.test(head));
      const around1 = running;
      // In PowerShell and cmd test, [ and true are nothing, but for a guard that readAll has put in the words of a shell.
      const line = depth === 0 && (run.shell === 'sh' || isTranslated) && !run.isAskedInText ? whatNeverRuns(commands, closed, { isQuiet, succeeds }) : { never: new Set(), before: new Map() };
      const trails = new Map(); // for each scope, the last unit of the command before, and of this one
      units.forEach((u) => {
        const kinds = u.c.loops.map((id) => run.kinds.get(id));
        const trail = trails.get(u.c.scope) || [];
        const before = trail[1] && trail[1].c === u.c ? trail[0] : trail[1];
        trails.set(u.c.scope, [before, u]);
        running = {
          c: u.c,
          near: u.near,
          prev: before ? before.c : null,
          joined: u.c.joined,
          looped: Boolean(around1 && around1.looped) || kinds.some((kindOf) => /^(?:for|while|until)$/.test(kindOf)),
          never: Boolean(around1 && around1.never) || line.never.has(u.c)
            || (u === units[0] && typeof u.unless === 'string' && !u.unless.includes(UNKNOWN) && exists(u.dirs[0], u.unless)),
          certain: (!around1 || around1.certain) && !u.c.inCase && !kinds.some((kindOf) => /^(?:if|while|until)$/.test(kindOf)) && !(u.c.joined === '||' && line.before.get(u.c) === undefined),
        };
        if (goesByThem(u)) settle();
        // git clean takes what is there, so it is asked about every folder that the line can be in.
        for (const dir of u.head === 'git' && u.own.some((w) => w.text === 'clean') ? new Set([...u.dirs, ...(u.near || startDirs).slice(0, 20)]) : u.dirs) {
          vars = new Map(u.vars);
          check(u, dir);
        }
      });
      running = around1;
      if (powerShell || (depth === 0 && /\]::\w+\(/.test(source))) program(source, startDirs[0]); // [IO.File]::ReadAllText(".env")
      // cmd.exe: for /f %i in (.env) do @echo %i reads the files in its brackets.
      if (depth === 0 || run.shell === 'cmd') for (const [, opts, files] of source.matchAll(/\bfor\s+\/f\b([^()\n]{0,200})\(([^)\n]{1,400})\)/gi)) {
        // With usebackq double quotes enclose filenames. Otherwise they enclose literal text.
        for (const [word, quoted] of files.matchAll(/"([^"]+)"|'[^']*'|`[^`]*`|[^\s,;]+/g)) {
          if (/^['`]/.test(word) || (quoted && !/\busebackq\b/i.test(opts))) continue;
          const file = quoted || word;
          look(startDirs[0], run.shell === 'cmd' ? file.replace(/\\/g, '/') : file, false);
        }
      }
    };

    try {
      visit(readAll(cmdStr), [baseCwd], 0);
      settle();
    } catch (err) {
      if (!err || !err.tooMuch) throw err;
      tell(`GUARDS.md hook: ${err.tooMuch} (failing closed)`, dryRun ? 'dry-run' : '');
    }
  }

  function collectScannableStrings(val, allowedKeys, prefix, allOut, secretOnlyOut) {
    if (val === null || val === undefined) return;
    if (typeof val === 'string') {
      if (prefix && PATH_ARG_KEYS.has(prefix)) return;
      if (allowedKeys && prefix && (allowedKeys.has(prefix) || allowedKeys.has(prefix.split('.').pop()))) {
        secretOnlyOut.push(val);
      } else {
        allOut.push(val);
      }
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) collectScannableStrings(item, allowedKeys, prefix, allOut, secretOnlyOut);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) {
        if (PATH_ARG_KEYS.has(k)) continue;
        const sub = prefix ? `${prefix}.${k}` : k;
        collectScannableStrings(v, allowedKeys, sub, allOut, secretOnlyOut);
      }
    }
  }

  // ---- Secrets and ordinary code -------------------------------------------------------------------------------------
  // The scanner takes what stands behind password: or accessToken = for a secret. In code that is as often a type, a variable or a message,
  // in a test or a README a made-up value. A key of a known form (sk_live_, ghp_, AKIA) and a value nobody would call a word stay secrets.
  // A local development default is no secret: postgres://postgres:postgres@localhost, POSTGRES_PASSWORD=postgres.
  const DEFAULT_PASSWORD_RE = /^(?:postgres(?:ql)?|mysecretpassword|password\d{0,3}|passw0rd|example|changeme|change-me|root|rootroot|admin|adminadmin|administrator|secret|testtest|test1234|12345678|localdev|development|devpassword|docker|guest)$/i;
  const LOCAL_HOST_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|::1|host\.docker\.internal)(?::\d+)?$/i;
  // The words people make a password for a test of. Longer ones are tried first: not before no.
  const MADE_UP_RE = new RegExp(`^(?:${('passwords? passwd passphrase passwort pass pwd pw secrets? testing tests? users? admin root new old my your valid invalid wrong '
    + 'incorrect right correct bad good weak strong secured? super very dev local demo example sample dummy fake mock(?:ed)? changed? '
    + 'change please replace this the in production default temporary temp some another other different same short long enough '
    + 'wordpress hunter letmein qwerty(?:uiop)? abc(?:d(?:ef(?:gh)?)?)? welcome hello foo bar baz keys? token api jwt access refresh '
    + 'auth session client database db postgres mysql redis mongo value strings? alice bob john jane doe charlie carol dave eve owner '
    + 'manager customer teacher student staff guest member editor viewer author operator cypress playwright integration storybook acme '
    + 'upper(?:case)? lower(?:case)? special numbers? digits? symbols? letters? only just too no sk pk def ghi xyz characters? chars? '
    + 'minimum min at least bits? here insert enter for with placeholder app service ci confirm original updated me not real is sa to a '
    + 'be generate openssl rand hex minio').split(' ').sort((a, b) => b.length - a.length).join('|')})`);
  function isMadeUp(value) {
    if ((value.match(/\d+/g) || []).some((digits) => digits.length > 4 && !'01234567890'.includes(digits))) return false;
    const plain = value.toLowerCase();
    const swapped = plain.replace(/[@4](?=[a-z@$0])/g, 'a').replace(/0(?=[a-z])/g, 'o').replace(/[$5](?=[a-z$])/g, 's').replace(/3(?=[a-z])/g, 'e').replace(/1(?=[a-z])/g, 'i'); // P@ssw0rd!
    return [plain, swapped].some((text) => {
      let letters = 0;
      let rest = text;
      while (rest) {
        const word = MADE_UP_RE.exec(rest) || /^[^a-z]/.exec(rest);
        if (!word) return false;
        if (/[a-z]/.test(word[0]) && word[0].length > 2) letters += word[0].length;
        rest = rest.slice(word[0].length);
      }
      return letters * 2 >= text.replace(/\d/g, '').length && letters > 0 || /^(?:0?123456789?0?|87654321)$/.test(text);
    });
  }
  // The pairs of letters that most words are made of. In qwmztyxrbnvkplqa and DhEeEHHnFvZcUjwf fewer than half of the pairs are among them, in
  // words, names and messages of most languages many more.
  const PAIRS = new Set('abacadagaialamanaparasataubabebiblbocacechcickclcocrctcucydadedidodseaecedeeefegelemeneoeperesetevexeyfafifogegigngogrguhahehihohyiaicidieifigiliminioipirisitivkelalelilllolslulymamdmemimompnancndnengninonsntnvocodofogolomonoooporosotouowpapephpiplpoppprptpupwqurarcrdrerirmrnrorrrsrtrurysascseshsisospssstsutatethtitotrtstttutyuaubueulumunurusutvaveviwixt'.match(/../g));
  function isRandom(value) {
    if (/[^\x00-\x7f]/.test(value) || (value.length < 41 && /key|token|secret|passw|pwd|auth|cred|hash/i.test(value))) return false; // a name for one
    let all = 0;
    let common = 0;
    for (const part of value.toLowerCase().split(/[^a-z]+/)) {
      for (let i = 1; i < part.length; i += 1) {
        all += 1;
        if (PAIRS.has(part[i - 1] + part[i])) common += 1;
      }
    }
    return all > 6 && common * 2 < all;
  }
  // A key as Google hands out for mail programs: four groups of four small letters.
  const isMailKey = (value) => /^[a-z]{4}(?: [a-z]{4}){3}$/.test(value) && !isMadeUp(value) && value.split(' ').some((word) => !/[aeiouy]/.test(word) || /[^aeiouy]{3}/.test(word));
  // ${process.env.DB_PASSWORD}, {settings.password}, $PASSWORD, %s, <password>: what is filled in later.
  const FILLED_RE = /\$\{[^}]*\}?|#\{[^}]*\}?|\$\([^)]*\)?|\{[^{}]*\}|%\(\w+\)s|%[sd]|<[\w .-]+>|(?<!\w)\$[A-Za-z_]\w*/g;
  const withoutFilled = (value, instead = '') => value.split(FILLED_RE).join(instead);
  const isShort = (value) => /\.{3}|\u2026|([xX*\u2022])\1{3}|([0#_.-])\2{7}|^(.)\3{5,}$/.test(value); // sk-ant-api03-..., sk_test_xxxxxxxx: a key shown in part, or none
  // A name or a word with a year or a few digits behind it, Alice123! or Summer2024!, in a test, an example or a call to this machine.
  const WEAK_RE = /^[A-Za-z]{2,14}(?:[-_.]?[A-Za-z]{2,14}){0,3}[-_.@#]?\d{1,4}[!?.@#$%*]{0,3}$/;
  const TEST_TEXT_RE = /(?:^|[\s"'`/\\(])(?:tests?|__tests__|specs?|e2e|cypress|playwright|fixtures?|factories|mocks?|__mocks__|stories|examples?|samples?|docs?)[/\\]|[\w-](?:\.|_|-)(?:test|tests|spec|cy|e2e|stories|mock|mocks|fixture|factory)\.\w|(?:^|[\s/\\])(?:test_\w|conftest)\w*\.\w|\w(?:Tests?|Spec)\.(?:java|kt|cs|php|swift|scala)\b|\b(?:describe|it|test|expect|assert\w*|beforeEach|setUp)\s*\(|@(?:example|test)\.(?:com|org|net)\b|\blocalhost\b|\b127\.0\.0\.1\b/;
  // Whether a value is code, a message or a made-up one. `before`: the text in front of it.
  function isPlainText(value, before, isTest = false) {
    const quoted = /["'`]$/.test(before);
    const isEnv = !quoted && /(?:^|[^\w.])[A-Z][A-Z0-9_]*["']?\s*[:=]\s*$/.test(before); // DB_PASSWORD=…, where a value is no code
    if (isMadeUp(value) || isShort(value) || /^(?:django-insecure-|ENC\[|\{cipher\}|op:\/\/|arn:)/.test(value)) return true;
    const rest = withoutFilled(value); // "password#{i}"
    if (rest !== value && (rest.length < 4 || isMadeUp(rest))) return true;
    if (isMailKey(value)) return false;
    if (isTest && !isRandom(value) && (WEAK_RE.test(value) || (value.length < 13 && (value.match(/\d+/g) || []).length < 2 && /123|abc|aaa|[a-z]*[aeiou][a-z]+/i.test(value)))) return true;
    if (isMadeUp(value.replace(/(?:\$\w+|\\\(\w+\))$/, ''))) return true; // "password$i", "password\(i)"
    if (quoted && /^[A-Z]{2,}(?:_[A-Z]+)+(?:_\d+)?$/.test(value)) return true; // ERR_AUTH_1003
    if (/^[A-Za-z0-9+/]{8,}={0,2}$/.test(value) && value.length % 4 === 0) { // cG9zdGdyZXM=, which Kubernetes and Basic want
      const inside = Buffer.from(value, 'base64').toString('latin1');
      if (/^[ -~]{4,}$/.test(inside) && inside.split(':').every((one) => isMadeUp(one) || DEFAULT_PASSWORD_RE.test(one))) return true;
    }
    const call = quoted ? null : /^(?:await )?([A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*)(?:<[^<>]*>)?\(/.exec(value);
    if (call && !isRandom(call[1]) && !/\d\w/.test(call[1]) && (call[1].includes('.') || (call[1].length > 3 && /[aeiou]/i.test(call[1])))) return true; // z.string().min(1), config.get(…), generatePassword(12)
    if (quoted && /^(?:\/\/|css=|xpath=)?(?:input|form|button|div|span|label|textarea|select|\*)(?:[#.[:> ]|$)/.test(value)) return true; // input[name="password"]
    if (/\s/.test(value)) return !value.split(/\s+/).every((word) => /[A-Za-z]/.test(word) && /\d/.test(word)) && !value.split(/\s+/).some((word) => /[A-Za-z]/.test(word) && /\d/.test(word) && word.replace(/^\W+|\W+$/g, '').length > 6 && !isMadeUp(word) && !/^[A-Za-z]+[-:/][\w:/.-]*$/.test(word)); // Password must have 8 characters
    if (isRandom(value)) return false;
    if (!/\d/.test(value)) {
      if (/^[./]*[\p{L}\p{M}_]+(?:[-./:|]+[\p{L}\p{M}_]+)*[-|]*[\p{Po}|]*$/u.test(value) || /^[\p{Lo}\p{M}\p{Lm}\p{P}]+$/u.test(value)) return true; // a word, a name, a.path/to-it, a message in any script
      return !isEnv && !quoted && /^[\w$.?!&|<>[\](){}:=/*+-]+$/.test(value); // Optional[str], {accessToken}, values.password!
    }
    const parts = value.split(/[-_.]+/);
    if (parts.length > 1 && parts.every((part) => /^(?:\d?(?:[A-Z]?[a-z]+|[A-Z]+)\d{0,4}|\d{0,6})$/.test(part) && !/^[A-Za-z]{1,2}\d{2,}$/.test(part)) && parts.some((part) => /^(?:your|example|sample|dummy|fake|mock(?:ed)?|test|change|changeme|replace|placeholder|demo|dev|local)\d{0,4}$/i.test(part))) return true; // your-openai-key-2
    if (/[^\x00-\x7f]/.test(value) && /\p{Lo}{2}/u.test(value)) return true; // a message in a script that sets no blanks
    if (/^(?:required|nullable|sometimes|string|min|max|confirmed)(?:[|:][\w,.]+)+$/.test(value)) return true; // Laravel's required|min:8
    if (/^(?:\.{0,2}\/|https?:\/\/)[\w./:-]+$/.test(value) && value.split(/[/.:_-]+/).every((part) => /^[A-Za-z]*\d{0,2}[A-Za-z]{0,8}$/.test(part))) return true; // /api/v1/password
    if (/^[a-z][\w-]*(?:[.:][a-z][A-Za-z_-]*\d{0,2})+$/.test(value) && !/\d.*\d.*\d/.test(value)) return true; // validation:password.min8
    if (quoted || isEnv) return false;
    const count = (sign) => value.replace(/[-=]>/g, '').split(sign).length;
    if (count('<') < count('>') || count('[') < count(']')) return false; // Kd83>wQz7LmPx2 is no Vec<u8>
    const steps = value.replace(/[?!](?=\.)/g, '').replace(/^[&*({[!]+/, '').replace(/[)}\]!?>/|:]+$/, '').split(/->|::|[.[\]<>]/); // tokens[0], user2?.token, Vec<u8>
    if (steps.length > 1 && /^[A-Za-z_$]/.test(steps[0]) && steps.every((step) => /^(?:[A-Za-z_$][\w$]*|\d{0,3})$/.test(step) && !/\d[A-Za-z]+\d/.test(step))) return true;
    return /^[&*({[!]*[A-Za-z_$][\w$]*[)}\]!?]*$/.test(value) && (value.match(/\d+/g) || []).length < 2 // oauth2AccessToken, and not monkey29QvTzXwPk
      && /(?:^|[^A-Za-z])(?:token|key|secret|passw|pwd|hash|cred|auth|oauth|api_?key)|(?:Token|Key|Secret|Passw|Pwd|Hash|Cred|Auth)|(?:TOKEN|KEY|SECRET|PASSW|PWD|HASH|CRED|AUTH)/.test(value);
  }
  // Which of the scanner's hits in `text` are secrets.
  const isSecretIn = (text, opts, where = '', old = '') => {
    let isTest; // asked once: the whole text is gone through for it
    return (hit) => {
      const value = text.slice(hit.start, hit.end).replace(/^["']|["']$/g, '');
      if (old && value.length > 7 && old.includes(value)) return false; // it stands on the disk already: a line that is renamed or moved
      if (hit.category === 'PASSWORD' && DEFAULT_PASSWORD_RE.test(value)) return false;
      if (hit.category === 'DATABASE_URI') {
        const uri = /^[a-z+]+:\/\/([^:@/]+):([^@]+)@([^/?#\s]+)/i.exec(withoutFilled(value, '{}'));
        if (!uri || uri[1] === uri[2] || DEFAULT_PASSWORD_RE.test(uri[2]) || LOCAL_HOST_RE.test(uri[3])) return !uri;
        if (withoutFilled(uri[2]).length < 4 || isShort(uri[2])) return false; // put together from names
        // db, postgres:5432: another container of the same compose file. A server in the world has a dot in its name, and there only a placeholder is none.
        const isNear = !uri[3].replace(/:\d+$/, '').includes('.') || /(?:^|[.@])example\.(?:com|org|net)(?::\d+)?$/i.test(uri[3]);
        return !(isNear ? isMadeUp(uri[2]) || WEAK_RE.test(uri[2]) || (!/\d/.test(uri[2]) && !isRandom(uri[2])) : isMadeUp(uri[2]) && !/\d/.test(uri[2]));
      }
      // The line that begins a key is no key: pem.includes('-----BEGIN PRIVATE KEY-----').
      if (hit.category === 'PEM_PRIVATE_KEY') return Array.from(value.matchAll(/-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----/g)).some((m) => { const body = value.slice(m.index + m[0].length, m.index + m[0].length + 400); return /^[\s"'`+,\\nr]*(?:Proc-Type|[A-Za-z0-9+/=]{24})/.test(body) && !isShort(body.slice(0, 60)); });
      if (hit.category === 'JWT_BEARER' && value.includes('.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lI')) return false; // jwt.io's John Doe
      if (/^(?:AWS|STRIPE|GCP_API|OPENAI|ANTHROPIC)_KEY$|^(?:GCP_API_KEY|GITHUB_PAT|SLACK_TOKEN)$/.test(hit.category) && (isShort(value) || /EXAMPLE/.test(value))) return false; // Amazon's own samples end in EXAMPLEKEY
      isTest ??= TEST_TEXT_RE.test(where) || TEST_TEXT_RE.test(text);
      // A key of a known form has nothing around it to judge by.
      const before = text.slice(Math.max(0, hit.start - 80), hit.start);
      if (hit.category === 'API_KEY' ? !/(?:Bearer|Basic)[ \t]+$/.test(before) : hit.category === 'AWS_KEY' ? !/[:=][ \t]*["']?$/.test(before) || /^(?:AKIA|ASIA|ABIA|ACCA)/.test(value) : !/^(?:PASSWORD|ENV_SECRET_ASSIGNMENT)$/.test(hit.category)) return true;
      const isPlain = isPlainText(value, before, isTest) || (hit.category !== 'PASSWORD' && !/\d/.test(value) && !isRandom(value));
      // What the value covered in the scanner's answer: a key inside a longer value, a word of the policy's own denylist.
      return !isPlain || scanDeterministic(value, opts).some((inner) => !/^(?:PASSWORD|ENV_SECRET_ASSIGNMENT)$/.test(inner.category));
    };
  };
  // Without the text that stands on the disk already: what an edit looks for, and the lines of a patch it only shows or takes out.
  function withoutOld(toolName, input) {
    const plain = plainTool(toolName);
    if (!WRITE_TOOL_RE.test(toolName) && !/(?:^|_)(?:edit|replace|patch|update)(?:_|$)/.test(plain)) return input;
    const onlyNew = (text) => {
      if (/^(?:-{3,}|<{3,}) ?SEARCH/m.test(text)) return text.replace(/^(?:-{3,}|<{3,}) ?SEARCH>?[^\n]*\n[\s\S]*?^={3,}[^\n]*$/gm, '');
      return PATCH_RE.test(text) || /^@@/m.test(text) ? text.split('\n').filter((line) => !/^[ -]/.test(line)).map((line) => line.replace(/^\+/, '')).join('\n') : text;
    };
    const walk = (value) => (Array.isArray(value) ? value.map(walk) : value && typeof value === 'object'
      ? Object.fromEntries(Object.entries(value).filter(([key, one]) => typeof one !== 'string' || !/^(?:old_?(?:string|str|text)|search|find|needle|old)$/i.test(key)).map(([key, one]) => [key, typeof one === 'string' && (/^(?:patch|patchText|diff|input)$/.test(key) || (toolName === 'apply_patch' && PATCH_KEYS.includes(key))) ? onlyNew(one) : walk(one)]))
      : value);
    return typeof input === 'string' ? onlyNew(input) : walk(input);
  }

  function oldTextOf(toolName, input) {
    const out = [];
    const walk = (value, key) => {
      if (Array.isArray(value)) value.forEach((one) => walk(one, key));
      else if (value && typeof value === 'object') for (const [name, one] of Object.entries(value)) walk(one, name);
      else if (typeof value === 'string') {
        if (/^(?:old_?(?:string|str|text)|old)$/i.test(key)) out.push(value);
        else if (PATCH_RE.test(value) || /^@@/m.test(value)) out.push(...value.split('\n').filter((line) => /^[ -]/.test(line)));
      }
    };
    if (WRITE_TOOL_RE.test(toolName)) walk(typeof input === 'string' ? { input } : input, '');
    return out.join('\n');
  }

  const repoRootRaw = hPath.resolve(
    // A commit is checked in the repository this hook stands in, wherever the agent that makes it was started.
    process.env.GUARDS_REPO_ROOT || (/^git-/.test(agent) ? '' : process.env.CLAUDE_PROJECT_DIR) || INSTALLED_REPO_ROOT,
  );
  const repoRootReal = resolveRealPathBestEffort(repoRootRaw);
  const rootPolicy = collectPolicyForTarget(repoRootReal, '');
  keepCheck(repoRootReal);

  // Mode 1: UNIX streaming redaction (--event stream-redact)
  if (event === 'stream-redact') {
    const proc = createStreamProcessor(policyToScanOptions(rootPolicy, { stripAnsi: true }));
    const decoder = new HStringDecoder('utf8');
    process.stdout.on('error', (err) => {
      if (err && err.code === 'EPIPE') process.exit(0);
      throw err;
    });
    process.stdin.on('data', (buf) => {
      const piece = proc.push(decoder.write(buf));
      if (piece) process.stdout.write(piece);
    });
    process.stdin.on('end', () => {
      const rem = decoder.end();
      if (rem) {
        const p = proc.push(rem);
        if (p) process.stdout.write(p);
      }
      const tail = proc.flush();
      if (tail) process.stdout.write(tail);
      process.exit(0);
    });
    return;
  }

  // Mode 2: Git commit-msg (--agent git-commit-msg <msg-file>)
  if (agent === 'git-commit-msg') {
    const msgFile = extraFiles[0];
    if (!msgFile) {
      process.stderr.write('GUARDS.md commit-msg hook requires a commit message file path\n');
      process.exit(2);
    }
    const absMsg = hPath.resolve(process.cwd(), msgFile);
    const rawMsg = hFs.readFileSync(absMsg, 'utf8');
    const activeLines = [];
    for (const line of rawMsg.split(/\r?\n/)) {
      if (line.startsWith('# ------------------------ >8 ------------------------')) break;
      if (line.startsWith('#')) continue;
      activeLines.push(line);
    }
    const cleanedMsg = stripAnsiSgr(activeLines.join('\n'));
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    const hits = scanDeterministic(cleanedMsg, scanOpts).filter(isSecretIn(cleanedMsg, scanOpts));
    if (hits.length > 0) {
      const cats = Array.from(new Set(hits.map((h) => h.category)));
      const decision = rootPolicy.mode === 'dry-run' ? 'flag' : 'block';
      recordHookReceipt(repoRootReal, 'commit_msg', decision, 'GUARDS_COMMIT_MSG_BLOCKED', cats);
      if (rootPolicy.mode === 'dry-run') {
        process.stderr.write(`[dry-run] GUARDS.md commit-msg flagged ${cats.join(', ')}\n`);
        process.exit(0);
      }
      process.stderr.write(`GUARDS.md commit-msg blocked prohibited pattern (${cats.join(', ')})\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  // Mode 3: Aider lint-cmd (--agent aider-lint <files...>)
  if (agent === 'aider-lint') {
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    for (const fileArg of extraFiles) {
      checkResolvedPath(repoRootRaw, repoRootReal, process.cwd(), fileArg, 'aider-lint', false);
      const abs = hPath.resolve(process.cwd(), fileArg);
      if (hFs.existsSync(abs) && hFs.statSync(abs).isFile()) {
        const content = hFs.readFileSync(abs, 'utf8');
        const hits = scanDeterministic(content, scanOpts).filter(isSecretIn(content, scanOpts));
        if (hits.length > 0 && rootPolicy.mode === 'enforce') {
          const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
          process.stderr.write(`GUARDS.md blocked secret in ${fileArg} (${cats})\n`);
          process.exit(1);
        }
      }
    }
    process.exit(0);
  }

  // Mode 4: Git staged pre-commit (--agent git-pre-commit)
  if (agent === 'git-pre-commit') {
    let gitTop = repoRootReal;
    // A name is a name, whatever is in it; and what is staged is read as it is, not by a diff program the repository names.
    const git = (...args) => hExecFileSync('git', ['--literal-pathspecs', '-c', 'core.quotepath=false', ...args], { cwd: gitTop, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    const stagedDiff = (...args) => git('diff', '--cached', '--no-ext-diff', '--no-textconv', '--submodule=short', '--no-color', ...args);
    try {
      gitTop = git('rev-parse', '--show-toplevel').replace(/\r?\n$/, '') || repoRootReal; // a folder's name may end in a space
    } catch (err) {
      process.stderr.write(`GUARDS.md pre-commit: failed to resolve git toplevel (${err && err.message ? err.message : String(err)})\n`);
      process.exit(2);
    }
    let statusRaw = '';
    try {
      statusRaw = stagedDiff('--name-status', '-z');
    } catch (err) {
      process.stderr.write(`GUARDS.md pre-commit: git diff --cached failed (${err && err.message ? err.message : String(err)}); failing closed\n`);
      process.exit(2);
    }
    const parts = statusRaw.split('\0').filter(Boolean);
    const stagedPaths = [];
    for (let i = 0; i < parts.length; i += 1) {
      const st = parts[i];
      if (st.startsWith('R') || st.startsWith('C')) {
        if (parts[i + 2]) stagedPaths.push(parts[i + 2]);
        i += 2;
      } else if (st !== 'D') {
        if (parts[i + 1]) stagedPaths.push(parts[i + 1]);
        i += 1;
      } else {
        i += 1;
      }
    }
    // Named from the top of the repository, and from the project's own folder where that is another.
    const below = hPath.relative(resolveRealPathBestEffort(gitTop), repoRootReal).replace(/\\/g, '/');
    // Git reports paths from its own top. Only look for policy files under the installed project.
    const localPath = (file) => !below ? file : startsAt(file, `${below}/`) ? file.slice(below.length + 1) : null;
    const stagedPolicy = (file) => {
      const local = localPath(file);
      return local === null ? rootPolicy : collectPolicyForTarget(repoRootReal, local);
    };
    const isDenied = (file, pol) => {
      const local = below && localPath(file);
      return matchDenyPath(file, pol.piiRedaction.denyPaths) || (local && matchDenyPath(local, pol.piiRedaction.denyPaths));
    };
    // A command line has an end: a long list of files is asked about in parts.
    const inParts = [[]];
    let size = 0;
    for (const sp of stagedPaths) {
      size += sp.length + 3;
      if (inParts[inParts.length - 1].length === 200 || (size > 16000 && inParts[inParts.length - 1].length > 0)) {
        inParts.push([]);
        size = sp.length + 3;
      }
      inParts[inParts.length - 1].push(sp);
    }
    for (const sp of stagedPaths) {
      const filePol = stagedPolicy(sp);
      if (isDenied(sp, filePol)) {
        if (filePol.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged path "${sp}"\n`);
        } else {
          process.stderr.write(`GUARDS.md pre-commit blocked staged path "${sp}" (matched deny_paths)\n`);
          process.exit(1);
        }
      }
    }
    if (stagedPaths.length > 0) {
      const lsRaw = inParts.map((part) => git('ls-files', '--stage', '-z', '--', ...part)).join('');
      for (const entry of lsRaw.split('\0').filter(Boolean)) {
        const tabIdx = entry.indexOf('\t');
        if (tabIdx === -1) continue;
        const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
        const relFile = entry.slice(tabIdx + 1);
        if (meta[0] === '120000' && meta[1]) {
          const filePol = stagedPolicy(relFile);
          const target = git('cat-file', '-p', meta[1]);
          const resolvedRel = windows ? placeInGit(gitTop, hPath.resolve(gitTop, hPath.dirname(relFile), target))
            : hPath.posix.normalize(hPath.posix.join(hPath.posix.dirname(relFile), target));
          const targetInside = resolvedRel !== '..' && !resolvedRel.startsWith('../') && !hPath.isAbsolute(resolvedRel);
          const targetPol = targetInside ? stagedPolicy(resolvedRel) : filePol;
          const matchedOwn = isDenied(target, filePol) || isDenied(resolvedRel, filePol);
          const matchedTarget = targetInside && isDenied(resolvedRel, targetPol);
          if (matchedOwn || matchedTarget) {
            const mustEnforce = (matchedOwn && filePol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce');
            if (!mustEnforce) {
              process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged symlink "${relFile}"\n`);
            } else {
              process.stderr.write(`GUARDS.md pre-commit blocked staged symlink "${relFile}" targeting deny_paths\n`);
              process.exit(1);
            }
          }
        }
      }
      // The lines this commit adds to each file.
      const readDiff = (files, added, more = []) => {
        let diff;
        try {
          diff = stagedDiff('--no-renames', '--no-prefix', '-U0', ...more, '--', ...files);
        } catch (err) {
          if (!err || err.code !== 'ENOBUFS') throw err;
          if (files.length < 2 && more.length > 0) return; // a large file the repository calls binary
          if (files.length < 2) {
            process.stderr.write(`GUARDS.md pre-commit: the change to "${files[0]}" is larger than 64 MB and cannot be checked\n`);
            process.exit(2);
          }
          readDiff(files.slice(0, files.length >> 1), added, more); // too long for one answer
          readDiff(files.slice(files.length >> 1), added, more);
          return;
        }
        let into = null;
        let inHunk = false; // there every line starts with a plus, a minus or a backslash
        for (const line of diff.split('\n')) {
          if (line.startsWith('diff --git ')) {
            inHunk = false;
          } else if (line.startsWith('@@ ')) {
            inHunk = true;
          } else if (!inHunk && line.startsWith('+++ ')) {
            const said = line.slice(4).replace(/\t$/, '');
            const file = !said.startsWith('"') ? said : said.slice(1, -1).replace(/\\(?:([0-7]{3})|([\s\S]))/g, (_m, octal, ch) => (octal ? String.fromCharCode(parseInt(octal, 8)) : { a: '\x07', b: '\b', t: '\t', n: '\n', v: '\v', f: '\f', r: '\r' }[ch] || ch));
            if (!added.has(file)) added.set(file, []);
            into = added.get(file);
          } else if (inHunk && line.startsWith('+')) {
            into.push(line.slice(1));
          }
        }
      };
      const linesAdded = function* byPart() {
        for (const part of inParts) {
          const added = new Map();
          readDiff(part, added);
          // *.json -diff in .gitattributes: git shows no line of such a file by itself.
          const said = git('check-attr', '-z', 'diff', '--', ...part).split('\0');
          const quiet = part.filter((_file, n) => said[n * 3 + 2] === 'unset' && !added.has(said[n * 3]));
          if (quiet.length > 0) readDiff(quiet, added, ['--text']);
          yield* added;
        }
      };
      for (const [sp, addedLines] of linesAdded()) {
        const filePol = stagedPolicy(sp);
        if (/(?:^|\/)\.guards\/deny-paths-hook\.mjs$/.test(sp)) continue; // our own hook holds the patterns it looks for, and no agent may write it
        const isGuardsPolicyFile = sp === 'GUARDS.md' || sp.endsWith('/GUARDS.md');
        if (addedLines.length === 0 || addedLines.some((line) => line.includes('\0'))) continue;
        const fileScanOpts = policyToScanOptions(filePol, {
          onlySecrets: true,
          ...(isGuardsPolicyFile ? { denylist: [] } : {}),
          ...(sp.endsWith('.guards/custom-detectors.json') ? { customDetectors: [] } : {}), // its examples match its own patterns
        });
        const added = addedLines.join('\n');
        const hits = scanDeterministic(added, fileScanOpts).filter(isSecretIn(added, fileScanOpts));
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
          if (filePol.mode === 'dry-run') {
            process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged secret in ${sp} (${cats})\n`);
          } else {
            process.stderr.write(`GUARDS.md pre-commit blocked staged secret in ${sp} (${cats})\n`);
            process.exit(1);
          }
        }
      }
    }
    process.exit(0);
  }

  // Standard JSON stdin hook modes (pre / post across all coding agents)
  const raw = hFs.readFileSync(0, 'utf8').trim();
  if (!raw) emitProtocolAllow();

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    emitProtocolDeny('GUARDS.md hook: malformed JSON payload (failing closed)', true);
  }

  let toolName = '';
  let toolInput = {};
  let toolOutput = null;
  let edited = null; // what an edit does, where it does not stand in the tool's input
  let baseCwd = process.cwd();

  try {
    if (agent === 'cursor') {
      const ev = String(payload.hook_event_name || '');
      if (ev === 'beforeReadFile') {
        toolName = 'Read';
        toolInput = { file_path: payload.file_path ?? payload.path };
      } else if (ev === 'beforeFileEdit' || ev === 'afterFileEdit') {
        toolName = 'Edit';
        toolInput = { file_path: payload.file_path ?? payload.path };
        edited = ev === 'afterFileEdit' ? {} : { ...toolInput, edits: payload.edits, content: payload.content };
      } else if (ev === 'beforeShellExecution') {
        toolName = 'Bash';
        toolInput = { command: payload.command };
      } else {
        toolName = String(payload.tool_name || payload.toolName || ev || '').replace(/^MCP:/, 'mcp__'); // preToolUse: Shell, Read, Write, Grep, Delete, MCP:name
        const ti = payload.tool_input ?? payload.toolInput ?? {};
        toolInput = typeof ti === 'string' ? JSON.parse(ti) : ti;
        if (toolInput && typeof toolInput.working_directory === 'string') toolInput = { ...toolInput, workdir: toolInput.working_directory };
      }
      baseCwd = payload.cwd || (Array.isArray(payload.workspace_roots) && payload.workspace_roots[0]) || process.cwd();
    } else if (agent === 'windsurf') {
      const act = String(payload.agent_action_name || '');
      const ti = payload.tool_info || {};
      if (act === 'pre_read_code') {
        toolName = 'Read';
        toolInput = { file_path: ti.file_path };
      } else if (act === 'pre_write_code') {
        toolName = 'Write';
        toolInput = { file_path: ti.file_path, edits: ti.edits };
      } else if (act === 'pre_run_command') {
        toolName = 'Bash';
        toolInput = { command: ti.command_line ?? ti.command };
      } else if (act === 'pre_mcp_tool_use') {
        toolName = String(ti.mcp_tool_name || 'mcp_tool');
        toolInput = typeof ti.mcp_tool_arguments === 'string'
          ? JSON.parse(ti.mcp_tool_arguments)
          : (ti.mcp_tool_arguments || {});
      } else {
        toolName = String(payload.tool_name || payload.toolName || act || '');
        toolInput = payload.tool_input ?? ti;
      }
      baseCwd = ti.cwd || payload.cwd || process.cwd();
    } else if (agent === 'cline') {
      const pre = payload.preToolUse || payload.postToolUse || null;
      toolName = String(pre?.toolName || payload.tool_name || payload.toolName || '');
      const params = pre?.parameters ?? payload.parameters ?? payload.tool_input ?? payload.toolInput ?? {};
      toolInput = typeof params === 'string' ? JSON.parse(params) : params;
      if (toolName === 'use_mcp_tool' && toolInput && toolInput.tool_name) { // the real tool stands inside
        toolName = `mcp__${toolInput.server_name || 'server'}__${toolInput.tool_name}`;
        toolInput = typeof toolInput.arguments === 'string' ? JSON.parse(toolInput.arguments || '{}') : toolInput.arguments || {};
      }
      baseCwd = payload.cwd || (Array.isArray(payload.workspaceRoots) && payload.workspaceRoots[0]) || process.cwd();
    } else if (agent === 'antigravity') {
      const call = payload.toolCall || {};
      const given = (typeof call.args === 'string' ? JSON.parse(call.args || '{}') : call.args) || {};
      toolName = String(call.name || '');
      if (toolName === 'call_mcp_tool') { // the real tool stands inside
        toolName = `mcp__${given.ServerName || 'server'}__${given.ToolName || 'tool'}`;
        toolInput = (typeof given.Arguments === 'string' ? JSON.parse(given.Arguments || '{}') : given.Arguments) || {};
      } else {
        if (!toolName && event !== 'post') emitProtocolDeny('GUARDS.md hook: the call names no tool (failing closed)', true);
        // Its names for what other agents' tools take, and those of its versions before 2.0.
        const names = { Path: 'path', AbsolutePath: 'path', TargetFile: 'path', SearchPath: 'path', Content: 'content', CodeContent: 'content', Append: 'append', Target: 'old_string', TargetContent: 'old_string', Replacement: 'new_string', ReplacementContent: 'new_string', AllowMultiple: 'replace_all', ReplacementChunks: 'edits', CommandLine: 'command', Cwd: 'workdir', Uri: 'uri', Query: 'pattern', Includes: 'include', IsRegex: 'isRegexp' };
        const named = (from) => Object.fromEntries(Object.entries(from).map(([key, value]) => [names[key] || `${key.slice(0, 1).toLowerCase()}${key.slice(1)}`, value]));
        toolInput = named(given);
        if (Array.isArray(toolInput.edits)) toolInput.edits = toolInput.edits.map((one) => (one && typeof one === 'object' ? named(one) : one));
        if (/^(?:manage_task|send_command_input)$/.test(toolName) && typeof given.Input === 'string') [toolName, toolInput] = ['run_command', { command: given.Input }]; // typed into a shell that is open
        // Its page names the arguments of four tools. Of the others every value counts that is the name of a file there.
        const base = payload.cwd || (Array.isArray(payload.workspacePaths) && payload.workspacePaths[0]) || INSTALLED_REPO_ROOT;
        const named2 = Object.entries(toolInput).filter(([key, value]) => typeof value === 'string' && value.length < 1024 && value !== '' && !/[\n\0]/.test(value) && !/^(?:content|old_string|new_string|pattern|command|uri|url|toolSummary|description|instruction)$/.test(key) && hFs.existsSync(hPath.resolve(base, value))).map(([, value]) => value);
        if (named2.length > 0) toolInput.paths = [...(Array.isArray(toolInput.paths) ? toolInput.paths : []), ...named2];
      }
      baseCwd = payload.cwd || (Array.isArray(payload.workspacePaths) && payload.workspacePaths[0]) || INSTALLED_REPO_ROOT; // its hooks start in .agents
    } else if (agent === 'copilot') {
      toolName = String(payload.toolName || payload.tool_name || '');
      const rawArgs = payload.toolArgs !== undefined ? payload.toolArgs : (payload.tool_input ?? payload.toolInput ?? {});
      toolInput = typeof rawArgs === 'string' && !(toolName === 'apply_patch' && !/^\s*[{["]/.test(rawArgs)) ? JSON.parse(rawArgs) : rawArgs;
      baseCwd = payload.cwd || process.cwd();
    } else {
      toolName = String(payload.tool_name || payload.toolName || '');
      const ti = payload.tool_input ?? payload.toolInput ?? {};
      toolInput = typeof ti === 'string' && agent === 'gemini' ? JSON.parse(ti) : ti;
      toolOutput = payload.tool_response ?? payload.tool_output ?? payload.output ?? null;
      baseCwd = typeof payload.cwd === 'string' && payload.cwd ? payload.cwd : process.cwd();
    }
  } catch {
    emitProtocolDeny('GUARDS.md hook: malformed nested tool arguments JSON (failing closed)', true);
  }

  if (windows) baseCwd = hPath.resolve(repoRootRaw, baseCwd);
  if (event === 'post') {
    if (rootPolicy.boundaries.toolOutput === 'block' && rootPolicy.mode === 'enforce' && toolOutput !== null) {
      const serializedOut = stripAnsiSgr(typeof toolOutput === 'string' ? toolOutput : JSON.stringify(toolOutput));
      callUntil = Date.now() + CALL_TIME_MAX_MS;
      const hits = atMost(CALL_TIME_MAX_MS, () => scanDeterministic(serializedOut, policyToScanOptions(rootPolicy)));
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        emitProtocolDeny(`GUARDS.md boundaries.tool_output blocked ${toolName} response (${cats})`);
      }
    }
    emitProtocolAllow();
  }

  // An agent that waits in vain for this check runs the call in the end, or stands still for ten minutes. So there is an answer in ten seconds,
  // and what could not be judged by then is refused.
  const judgeCall = () => {
    // The folder a command runs in, where the call names one.
    const workFolder = hPath.resolve(baseCwd, [toolInput?.workdir, toolInput?.dir_path, toolInput?.directory, toolInput?.cwd, toolInput?.working_directory].find((one) => typeof one === 'string' && !one.includes('\0')) || '.');
    if (FILE_TOOL_RE.test(toolName)) {
      const candidates = extractCandidatePaths(toolName, toolInput);
      if (candidates.length === 0) {
        emitProtocolDeny(`GUARDS.md hook: unrecognized path arguments for file tool ${toolName} (failing closed)`, true);
      }
      const isMutating = WRITE_TOOL_RE.test(toolName) && !(toolInput && toolInput.command === 'view' && /^(?:str_replace_editor|str_replace_based_edit_tool|editor)$/.test(toolName));
      for (const rawPath of candidates) {
        checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating);
      }
      if (isMutating && !(edited && !edited.file_path)) checkToolCall(repoRootReal, baseCwd, toolName, edited || toolInput, candidates);
    } else if (SHELL_TOOL_RE.test(toolName)) {
      // One command, a list of them, or the words of one: ["bash", "-lc", "cat .env"].
      const given = typeof toolInput === 'string' ? toolInput : toolInput?.command ?? toolInput?.commands ?? toolInput?.command_line ?? toolInput?.cmd ?? toolInput?.script ?? '';
      const texts = (Array.isArray(given) ? given : [given]).map((one) => (one && typeof one === 'object' ? String(one.command ?? one.cmd ?? '') : String(one ?? '')));
      const quoted = texts.map((text) => (/^[\w@%+=:,./-]+$/.test(text) ? text : `'${text.replace(/'/g, "'\\''")}'`)).join(' ');
      const isList = !Array.isArray(given) || toolInput?.commands !== undefined || texts.length < 2;
      for (const text of isList ? texts : [quoted]) checkShellCommand(repoRootRaw, repoRootReal, workFolder, rootPolicy, toolName, text);
    } else {
      const maybePaths = extractCandidatePaths(toolName, toolInput);
      const isMutatingOther = Boolean(toolName) && !onlyLooks(toolName);
      // Nobody here knows this tool, so its arguments are judged by what stands in them: a text that is the name of a file there or a
      // file:// address, a command, a program. What it is asked to say, look for or write is only text.
      const isTerminal = /shell|bash|terminal|console|(?:^|_)(?:repl|pty)(?:_|$)|stdin|with_process|to_process|command/.test(plainTool(toolName));
      const isRunner = isTerminal || /run|exec|eval|interpret|sandbox|notebook|jupyter|python|node|script/.test(plainTool(toolName));
      const isOnFiles = /file|dir|path|folder|copy|move|rename|upload|attach|disk|(?:^|_)(?:fs|cp|mv)(?:_|$)/.test(plainTool(toolName));
      const readArgs = (value, key, depth) => {
        if (value && typeof value === 'object') {
          if (depth < 6) for (const [name, one] of Object.entries(value)) readArgs(one, Array.isArray(value) ? key : name, depth + 1);
          return;
        }
        if (typeof value !== 'string' || value === '') return;
        if (/^(?:command|commands|cmd|command_line|commandLine|shell_command|shellCommand)$/.test(key) || (isTerminal && !/apple_?script|osascript/.test(plainTool(toolName)) && /^(?:script|input|chars|text|keys)$/.test(key))) {
          checkShellCommand(repoRootRaw, repoRootReal, workFolder, rootPolicy, toolName, value.replace(/\{enter\}/gi, '\n'));
        } else if (isRunner && /^(?:code|script|source_code|sourceCode)$/.test(key)) { // a linter and a formatter only read it
          const runner = /apple_?script|osascript/.test(plainTool(toolName)) ? 'osascript -e' : /=>|\b(?:const|let|var|function|await)\s|\brequire\s*\(/.test(value) ? 'node -e' : 'python3 -c';
          checkShellCommand(repoRootRaw, repoRootReal, workFolder, rootPolicy, toolName, `${runner} '${value.replace(/'/g, "'\\''")}'`, true);
        }
        const address = toolName !== 'Grep' && /^(?:view-source:)?(file:\/\/.+)$/i.exec(value.trim());
        if (address) {
          try {
            maybePaths.push(hFileUrlToPath(address[1]));
          } catch {
            maybePaths.push(address[1].replace(/^file:\/\/[^/]*/i, ''));
          }
        } else if (value.length < 1024 && !/[\n\r\0]/.test(value) && !/^(?:content|contents|text|body|message|title|subject|summary|header|caption|notes?|reason|question|answer|query|q|pattern|regex|search|prompt|description|instructions?|name|label|comment|glob|includes?|excludes?|(?:include|exclude|file)_?pattern|old_?(?:string|str|text)|new_?(?:string|str|text)|search_?(?:text|term|query)|needle|repl|replacement|keywords?|terms?|phrase|code|\w*(?:exclude|ignore|skip|omit)\w*)$/i.test(key) && (isOnFiles || !/^(?:labels?|tags?|names?|entity_?names?|library_?names?|element|topic|values?|from|to|payload)$/i.test(key)) && toolName !== 'Skill'
          && !(windows && /^\/\//.test(windowsPath(value)))) { // on Windows such a name is a network share, and asking for it goes to that computer
          for (const abs of new Set([hPath.resolve(baseCwd, value), hPath.resolve(workFolder, value)])) if (!maybePaths.includes(value) || !samePath(workFolder, baseCwd)) {
            if (hFs.existsSync(abs) && !isFolder(abs)) maybePaths.push(abs);
          }
        }
      };
      readArgs(toolInput, '', 0);
      for (const rawPath of /^grep$/i.test(toolName) && printsNames(toolName, toolInput) ? [] : maybePaths) {
        checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutatingOther);
      }
      if (isMutatingOther) checkToolCall(repoRootReal, baseCwd, toolName, toolInput, maybePaths);
      checkSearch(repoRootReal, baseCwd, toolName, toolInput);
    }

    const tcAction = rootPolicy.boundaries.toolCall;
    if (['block_secrets', 'block', 'flag'].includes(tcAction) && rootPolicy.piiRedaction.enabled) {
      const allowedKeys = rootPolicy.piiRedaction.vaultEnabled
        && Array.isArray(rootPolicy.piiRedaction.vaultAllowTools?.[toolName])
        ? new Set(rootPolicy.piiRedaction.vaultAllowTools[toolName])
        : null;
      const allStrings = [];
      const secretOnlyStrings = [];
      collectScannableStrings(withoutOld(toolName, toolInput), allowedKeys, '', allStrings, secretOnlyStrings);
      const hits = [];
      const place = ['file_path', 'filePath', 'path', 'target_file', 'notebook_path'].map((key) => (typeof toolInput?.[key] === 'string' ? hPath.relative(repoRootRaw, hPath.resolve(baseCwd, toolInput[key])) : '')).join(' ');
      const old = oldTextOf(toolName, toolInput);
      const scan = (strings, onlySecrets) => {
        if (!strings.length) return;
        const opts = policyToScanOptions(rootPolicy, { onlySecrets });
        const text = stripAnsiSgr(strings.join('\n'));
        hits.push(...scanDeterministic(text, opts).filter(isSecretIn(text, opts, place, old)));
        // The scanner expects three characters after @. Give a short host such as db an empty path and query.
        const short = text.match(/\b[a-z+]{1,16}:\/\/[^\s:'"/@]{1,64}:[^\s'"/@]{8,128}@[\w-]{1,2}(?=$|[\s"'`<>])/gi)?.filter((url) => !(opts.allowlist || []).includes(url)); // an address the policy allows is allowed as it is written there
        if (short?.length) {
          const urls = short.map((url) => url + '/?').join('\n');
          hits.push(...scanDeterministic(urls, opts).filter((hit) => hit.category === 'DATABASE_URI').filter(isSecretIn(urls, opts, place, old)));
        }
      };
      scan(allStrings, tcAction === 'block_secrets');
      scan(secretOnlyStrings, true);
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        if (rootPolicy.mode === 'dry-run' || tcAction === 'flag') {
          process.stderr.write(`[${rootPolicy.mode === 'dry-run' ? 'dry-run' : 'flag'}] GUARDS.md boundaries.tool_call flagged ${toolName} (${cats})\n`);
        } else {
          emitProtocolDeny(`GUARDS.md boundaries.tool_call (${tcAction}) blocked ${toolName} (${cats})`);
        }
      }
    }
    return true;
  };
  callUntil = Date.now() + CALL_TIME_MAX_MS;
  if (!atMost(CALL_TIME_MAX_MS, judgeCall)) refuseLate();

  emitProtocolAllow();
}

function buildDenyPathsHookScript() {
  const coreSource = fs.readFileSync(path.join(__dirname, 'guards-core.mjs'), 'utf8');
  const strippedCore = coreSource.replace(/^export\s+/gm, '');
  const header = [
    '#!/usr/bin/env node',
    // eslint . reads this file as well. In a project that has rules for its .ts files alone, ESLint calls the second line unused, which fails
    // with --max-warnings=0. The first one gives it something to keep quiet.
    '/* eslint max-lines: ["error", 9] */',
    '/* eslint-disable */',
    '/**',
    ` * Universal fail-closed coding-agent and git hook generated by guards-md ${CLI_VERSION}. npx guards-md sync writes this file again, so do not edit it.`,
    ' * Supports --agent <claude|codex|opencode|cursor|windsurf|cline|gemini|copilot|antigravity|git-pre-commit|git-commit-msg|aider-lint>',
    ' * and --event <pre|post|stream-redact> (default: --agent claude --event pre).',
    ' *',
    ' * Copyright 2026 Framers Lab, Inc. SPDX-License-Identifier: Apache-2.0',
    ' * You may commit, copy and change this file. Keep these lines; you need no separate licence file for it.',
    ' */',
    "import fs from 'node:fs';",
    "import path from 'node:path';",
    "import { createRequire } from 'node:module';",
    "import { StringDecoder } from 'node:string_decoder';",
    "import { fileURLToPath } from 'node:url';",
    '',
    '// Most calls start no process, and loading this module takes longer than judging them.',
    "const execFileSync = (...args) => createRequire(import.meta.url)('node:child_process').execFileSync(...args);",
    "const runInNewContext = (...args) => createRequire(import.meta.url)('node:vm').runInNewContext(...args);",
    '',
  ].join('\n');

  const footer = [
    '',
    policyTextAt.toString(),
    gitFolders.toString(),
    windowsPath.toString(),
    windowsDevice.toString(),
    'const HOOK_MANAGERS = ' + JSON.stringify(HOOK_MANAGERS) + ';',
    '',
    runHookRuntime.toString(),
    '',
    'try {',
    '  runHookRuntime({ fs, path, fileURLToPath, execFileSync, runInNewContext, StringDecoder, importMetaUrl: import.meta.url });',
    '} catch (err) {',
    '  const said = `GUARDS.md hook error (failing closed): ${err && err.message ? err.message : String(err)}`;',
    "  const isAntigravity = process.argv.some((word, i) => i > 0 && process.argv[i - 1] === '--agent' && word.toLowerCase() === 'antigravity');",
    "  if (isAntigravity) fs.writeSync(1, `${JSON.stringify({ decision: 'deny', reason: said })}\\n`); // it lets a call through when its hook fails",
    '  else process.stderr.write(`${said}\\n`);',
    '  process.exit(isAntigravity ? 0 : 2);',
    '}',
    '',
  ].join('\n');

  return `${header}\n${strippedCore}\n${footer}`;
}

// ---------------------------------------------------------------------------
// Files that were there before: edited in place, or left alone with the reason
// ---------------------------------------------------------------------------

// Thrown where a file of the user's cannot be edited safely. The agent it belongs to is left out, and the reason is printed.
class LeaveAlone extends Error {
  constructor(file, reason) {
    super(`${file} is left as it is: ${reason}`);
    this.file = file;
    this.reason = reason;
  }
}

// Where a path really leads, links followed, also when nothing is there yet.
function realPlace(p, hops = 0) {
  try {
    return fs.realpathSync.native(p);
  } catch {
    let link = '';
    try {
      link = hops < 40 ? fs.readlinkSync(p) : '';
    } catch {
      // not a link
    }
    if (link) return realPlace(path.resolve(path.dirname(p), link), hops + 1);
    const up = path.dirname(p);
    return up === p ? p : path.join(realPlace(up, hops), path.basename(p));
  }
}

const isInside = (parent, child) => {
  const rel = path.relative(parent, child);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
};

// Refuses a file that only looks as if it were in the project: a link that leads out of it, or a settings folder that is the
// home folder's as well and would count in every project.
function refuseElsewhere(dir, file) {
  const place = realPlace(file);
  if (!isInside(realPlace(dir), place)) throw new LeaveAlone(file, `it leads to ${place}, outside this project`);
  const first = path.relative(dir, file).split(path.sep)[0];
  const home = os.homedir();
  if (home && first !== path.basename(file) && fs.existsSync(path.join(home, first)) && realPlace(path.join(home, first)) === realPlace(path.join(dir, first))) {
    throw new LeaveAlone(file, `${first} is the same folder as ~/${first}, whose settings count in every project`);
  }
}

// The text of a file, or null when it is not there. Bytes that are not UTF-8 would be lost on the way back.
function readOwnText(file) {
  let bytes;
  try {
    bytes = fs.readFileSync(file);
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    if (err.code === 'EISDIR' || err.code === 'ENOTDIR') throw new LeaveAlone(file, err.code === 'EISDIR' ? 'it is a folder' : 'the folder it belongs in is a file');
    throw Object.assign(new LeaveAlone(file, `it cannot be read (${err.code || err.message})`), { isUnread: true });
  }
  const text = bytes.toString('utf8');
  if (bytes.includes(0) || !Buffer.from(text, 'utf8').equals(bytes)) throw Object.assign(new LeaveAlone(file, 'it is not a text file in UTF-8'), { isOtherText: true });
  return text;
}

// Says before anything is written that a file could not be written.
function refuseUnwritable(file) {
  let there = file;
  while (!fs.existsSync(there) && path.dirname(there) !== there) there = path.dirname(there);
  if (there !== file && !fs.statSync(there).isDirectory()) throw new LeaveAlone(file, `${there} is a file, not a folder`);
  try {
    fs.accessSync(there, fs.constants.W_OK);
  } catch (err) {
    throw new LeaveAlone(file, `it cannot be written (${err.code})`);
  }
}

const sameLines = (a, b) => a !== null && a.replace(/\r\n/g, '\n') === b.replace(/\r\n/g, '\n');

// Reads JSON and keeps where each value stands. Comments and a comma before a closing bracket are let through: a file for a
// program that does not allow them has been through JSON.parse first.
function parseJsonPlaces(text) {
  let i = text.startsWith('\uFEFF') ? 1 : 0;
  let extra = ''; // the first thing in it that plain JSON does not have
  const note = (what, at) => {
    extra ||= `${what} in line ${text.slice(0, at).split('\n').length}`;
  };
  const fail = () => {
    throw new SyntaxError(`${i < text.length ? `unexpected ${JSON.stringify(text[i])}` : 'it ends too early'} in line ${text.slice(0, i).split('\n').length}`);
  };
  const skip = () => {
    for (;;) {
      while (/[\s]/.test(text[i] || '')) i += 1;
      const end = text.startsWith('//', i) ? text.indexOf('\n', i) : text.startsWith('/*', i) ? text.indexOf('*/', i + 2) + 2 : 0;
      if (end === 0) return;
      note('a comment', i);
      i = end < 2 ? text.length : end;
    }
  };
  const scalar = () => {
    const start = i;
    const m = /"(?:[^"\\\u0000-\u001f]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?|true|false|null/y;
    m.lastIndex = i;
    const found = m.exec(text);
    if (!found) fail();
    i += found[0].length;
    return { start, end: i, value: JSON.parse(found[0]) };
  };
  const value = () => {
    skip();
    const isObject = text[i] === '{';
    if (!isObject && text[i] !== '[') return scalar();
    const start = i;
    const parts = [];
    i += 1;
    skip();
    while (text[i] !== (isObject ? '}' : ']')) {
      const at = i;
      let key;
      if (isObject) {
        if (text[i] !== '"') fail();
        key = scalar().value;
        skip();
        if (text[i] !== ':') fail();
        i += 1;
      }
      const node = value();
      parts.push({ key, at, end: node.end, node });
      skip();
      if (text[i] === ',') {
        const at = i;
        i += 1;
        skip();
        if (text[i] === (isObject ? '}' : ']')) note('a comma too many', at);
      } else if (text[i] !== (isObject ? '}' : ']')) fail();
    }
    i += 1;
    const values = parts.map((p) => (isObject ? [p.key, p.node.value] : p.node.value));
    return { start, end: i, parts, isObject, value: isObject ? Object.fromEntries(values) : values };
  };
  const root = value();
  skip();
  if (i < text.length) fail();
  return { ...root, extra };
}

// `text` changed so that it says `wanted`. What stays the same keeps its bytes: indentation, line ends, lists on one line.
function editJsonText(text, root, wanted) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const unit = /\n([ \t]+)\S/.exec(text)?.[1] || '  ';
  const edits = [];
  const indentAt = (pos) => /^[ \t]*/.exec(text.slice(text.lastIndexOf('\n', pos - 1) + 1, pos))[0];
  const startsLine = (pos) => /^[ \t]*$/.test(text.slice(text.lastIndexOf('\n', pos - 1) + 1, pos)) && text.lastIndexOf('\n', pos - 1) !== -1;
  const render = (value, indent) => JSON.stringify(value, null, unit).replace(/\n/g, `${eol}${indent}`);

  const change = (node, value) => {
    if (isDeepStrictEqual(node.value, value)) return;
    const isObject = Boolean(value) && typeof value === 'object' && !Array.isArray(value);
    if (!node.parts || node.isObject !== isObject || (!isObject && !Array.isArray(value))) {
      edits.push([node.start, node.end, render(value, indentAt(node.start))]);
      return;
    }
    // Line the old parts up with the new ones: each gap between two parts that stay holds what goes and what comes.
    const kept = [];
    const gaps = [{ gone: [], come: [] }];
    if (isObject) {
      const last = new Map(node.parts.map((p) => [p.key, p]));
      for (const part of node.parts) {
        if (last.get(part.key) !== part || Object.hasOwn(value, part.key)) {
          if (last.get(part.key) === part) change(part.node, value[part.key]);
          kept.push(part);
          gaps.push({ gone: [], come: [] });
        } else gaps[gaps.length - 1].gone.push(part);
      }
      gaps[gaps.length - 1].come = Object.keys(value).filter((k) => !last.has(k)).map((k) => (indent) => `${JSON.stringify(k)}: ${render(value[k], indent)}`);
    } else {
      const same = isDeepStrictEqual;
      let j = 0;
      const come = () => {
        const item = value[j];
        gaps[gaps.length - 1].come.push((indent) => render(item, indent));
        j += 1;
      };
      node.parts.forEach((part, i) => {
        const old = part.node.value;
        const stays = value.slice(j).some((v) => same(v, old));
        if (stays) while (!same(value[j], old)) come();
        const swapped = !stays && j < value.length && old && typeof old === 'object' && !node.parts.slice(i).some((p) => same(p.node.value, value[j]));
        if (swapped) change(part.node, value[j]);
        if (stays || swapped) {
          kept.push(part);
          gaps.push({ gone: [], come: [] });
          j += 1;
        } else gaps[gaps.length - 1].gone.push(part);
      });
      while (j < value.length) come();
    }
    const open = node.start + 1;
    const close = node.end - 1;
    const lead = node.parts.find((p) => startsLine(p.at));
    const indent = lead ? indentAt(lead.at) : `${indentAt(node.start)}${unit}`;
    const line = `${eol}${indent}`;
    const inOneLine = !text.slice(node.start, node.end).includes('\n');
    gaps.forEach(({ gone, come }, g) => {
      if (gone.length === 0 && come.length === 0) return;
      const fresh = come.map((make) => make(indent));
      // A short list on one line stays on one line.
      const short = inOneLine && kept.length > 0 && fresh.every((f) => !f.includes('\n')) && node.end - node.start + fresh.join(', ').length < 140;
      // Comments between the brackets are somebody's own: ours goes in front of them, and only ours comes out again.
      const from = gone.length > 0 ? open + text.slice(open, gone[0].at).trimEnd().length : open;
      const to = gone.length > 0 ? gone[gone.length - 1].end : open;
      if (kept.length === 0 && (text.slice(open, from) + text.slice(to, close)).trim() !== '') {
        edits.push([from, to, fresh.map((f) => `${line}${f}`).join(',')]);
      } else if (kept.length === 0) {
        edits.push([open, close, fresh.length > 0 ? `${line}${fresh.join(`,${line}`)}${eol}${indentAt(node.start)}` : '']);
      } else if (g > 0) {
        edits.push([kept[g - 1].end, gone.length > 0 ? gone[gone.length - 1].end : kept[g - 1].end, fresh.map((f) => (short ? `, ${f}` : `,${line}${f}`)).join('')]);
      } else if (short) {
        edits.push([open, kept[0].at, `${text.slice(open, node.parts[0].at)}${fresh.map((f) => `${f}, `).join('')}`]);
      } else {
        // Before the first part that stays. A list that stood on one line gets our lines above it, and loses them again.
        const from = gone.length > 0 ? text.indexOf(',', gone[gone.length - 1].end) + 1 : open;
        const between = text.slice(from, kept[0].at);
        const oneLine = !text.slice(kept[kept.length - 1].end, close).includes('\n');
        const rest = fresh.length > 0
          ? (between.includes('\n') ? between : `${line}${between}`)
          : (gone.length > 0 && oneLine && between.startsWith(line) ? between.slice(line.length) : between);
        edits.push([open, kept[0].at, `${fresh.map((f) => `${line}${f},`).join('')}${rest}`]);
      }
    });
  };
  change(root, wanted);
  return edits.sort((a, b) => b[0] - a[0] || b[1] - a[1]).reduce((t, [from, to, put]) => `${t.slice(0, from)}${put}${t.slice(to)}`, text);
}

// A settings file of an agent. `comments` says that the agent itself allows them there.
function openSettings(file, comments = false) {
  const text = readOwnText(file);
  if (text === null || !text.replace(/^\uFEFF/, '').trim()) return { file, text, value: {} };
  let root;
  try {
    root = parseJsonPlaces(text);
    if (!comments && !root.extra) JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch (err) {
    throw new LeaveAlone(file, `it is not valid JSON (${err.message})`);
  }
  if (!comments && root.extra) throw new LeaveAlone(file, `it has ${root.extra}, which plain JSON does not allow. Take it out and run this again`);
  if (!root.isObject) throw new LeaveAlone(file, 'it does not hold a JSON object');
  return { file, text, root, comments, value: root.value };
}

// The text that says `wanted`. When an edit in place would not say exactly that, the file is written whole.
function settingsText({ file, text, root, comments, value }, wanted) {
  if (!root) return `${JSON.stringify(wanted, null, 2)}\n`;
  if (isDeepStrictEqual(value, wanted)) return text;
  const edited = editJsonText(text, root, wanted);
  try {
    if (isDeepStrictEqual(parseJsonPlaces(edited).value, wanted)) return edited;
  } catch {
    // fall through to the whole file
  }
  if (comments) throw new LeaveAlone(file, 'it could not be edited without losing its comments');
  return `${JSON.stringify(wanted, null, /\n([ \t]+)\S/.exec(text)?.[1] || 2)}\n`;
}

// The object or list at `key`, checked, so that a value of another kind is never thrown away.
function settingAt(opened, holder, key, kind) {
  const found = holder[key];
  const isKind = kind === 'list' ? Array.isArray(found) : Boolean(found) && typeof found === 'object' && !Array.isArray(found);
  if (isKind) return found;
  if (found === undefined || found === null || (kind === 'object' && Array.isArray(found) && found.length === 0)) return kind === 'list' ? [] : {};
  throw new LeaveAlone(opened.file, `"${key}" in it is not ${kind === 'list' ? 'a list' : 'an object'}`);
}

// ---------------------------------------------------------------------------
// The check in each agent's own files: what it says, and which of it is ours
// ---------------------------------------------------------------------------

const HOOK_FILE = '.guards/deny-paths-hook.mjs';

// The check as each released version wrote it, without its version number (SHA-256). doctor starts no other file: what stands in a
// repository may have been put there by anybody.
const RELEASED_HOOKS = {
  '1.1.0': 'ab635ada632c843093785627d24e4648a7eb75889fca32f137573918f5a19eb0',
  '1.2.0': 'ab635ada632c843093785627d24e4648a7eb75889fca32f137573918f5a19eb0',
  '1.3.0': '29cc07a3aa9f384c1a944571d0ea1ceb3a54b7edb21ad8648172a67ec82e3d3b',
  '1.3.1': 'cc5cbea918f5c8b56e8048187b259f50247759683416da3765d61210b116bb28',
  '1.3.2': '7ac50da96c40e9ffa4c57cbf901449aac461cb07273fee019369b4648fb587a9',
  '1.3.3': '654f8ebb5eadf6c28f81a371acd4087e3734bfc45633830391419f56092ac8ef',
  '1.3.4': '87218fd974bcc8889e55f2ee838dff971b90e1c99a38116a6e29d7ad65b197c2',
  '1.3.5': 'cf4e15909d9f74a411cd91d1f74c73e91f1f232bb89747553acb68e7b38f5011',
  '1.3.6': 'da955af0f1bef65c3bb8f688c6f59f48176c4a71b3ab57c904465621d3ad2fa2',
  '1.3.7': '7e33c9bf434652da2c6ac1cc11f3436d228facc1d10771b17cca1b1bccb923e2',
  '1.3.8': '4c7e69ff6cd896a4bf9953a5dfb6555b927bf0a65fdc30aff113f3d7592b919b',
  '1.4.0': '0879b035cadb87efc6384233c47a2484a2c3144a09e8e0478f0dfde56679863f',
  '1.5.0': '99bb5a65ac0d50f4f14a7c1468a8f10961c54b5fffb36ff72516f5597b4d6ddb',
};
const HOOK_VERSION = / generated by guards-md (\d[\w.-]*)\. /;
const hookSum = (text) => createHash('sha256').update(text.replace(/\r\n/g, '\n').replace(HOOK_VERSION, ' generated by guards-md. ')).digest('hex');
// The version that wrote this check: this one, a released one, or '' for a file nobody can vouch for.
function versionOfHook(text) {
  const sum = hookSum(text);
  if (sum === hookSum(buildDenyPathsHookScript())) return CLI_VERSION;
  return Object.keys(RELEASED_HOOKS).reverse().find((v) => RELEASED_HOOKS[v] === sum) || '';
}

const firstJson = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
};
// What this tool keeps in .guards, and how each file is known. Another program may use a folder of that name, so a file is looked at before it is
// replaced or removed.
const OWN_FILES = {
  'deny-paths-hook.mjs': (text) => text.slice(0, 600).includes('generated by guards-md'),
  'managed.json': (text) => NOTE_LISTS.every((k) => Array.isArray(firstJson(text)?.[k])),
  'receipts.jsonl': (text) => text.trim() === '' || ['boundary', 'decision', 'reasonCode'].every((k) => typeof firstJson(text.trim().split('\n', 1)[0])?.[k] === 'string'),
  '.gitignore': (text) => text.split(/\r?\n/).every((l) => ['', 'receipts.jsonl', 'managed.json'].includes(l)),
  '.gitattributes': (text) => sameLines(text, GUARDS_ATTRIBUTES),
};
const changedByHand = (file) => file + ' was changed by hand and left alone.';
function isOwnFile(dir, name) {
  try {
    const text = readOwnText(path.join(dir, '.guards', name));
    return text !== null && OWN_FILES[name](text);
  } catch (err) {
    if (err.isUnread) throw err; // nobody can say whose it is
    return false;
  }
}
// What to do next, where the reason does not say it.
const withNextStep = (why) => `${why}.${/run this again$/.test(why) ? '' : ' Put that right, then run this again.'}`;
// The check that stands in .guards now, or null. Ends the program before anything is written when the place is taken by something else, or
// when the check or its note may not be read or written. `looks` is for sync --check, which writes nothing and runs on read-only copies too.
function ownHookOrExit(dir, looks = false) {
  const hookPath = path.join(dir, HOOK_FILE);
  const noteFile = path.join(dir, '.guards/managed.json');
  try {
    refuseElsewhere(dir, hookPath);
    if (!looks) for (const file of [hookPath, noteFile]) refuseUnwritable(file);
    readOwnText(noteFile); // it is written last, and what is wrong with it has to come out first
    const now = readOwnText(hookPath);
    const name = now === null ? 'managed.json' : 'deny-paths-hook.mjs';
    const file = path.join(dir, '.guards', name);
    if (readOwnText(file) !== null && !isOwnFile(dir, name)) throw new LeaveAlone(file, 'it is not a file this tool wrote. Move it away and run this again');
    return now;
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    console.error(`No agent was set up. ${withNextStep(err.message)}`);
    process.exit(1);
  }
}

// The files each agent is set up with. The first one holds the hook, or for an agent without hooks what comes closest to it.
const AGENT_FILES = {
  claude: ['.claude/settings.json'],
  codex: ['.codex/hooks.json'],
  opencode: ['.opencode/plugins/guards-md-deny-paths.js'],
  cursor: ['.cursor/hooks.json', '.cursorignore'],
  windsurf: ['.windsurf/hooks.json', '.codeiumignore'],
  cline: ['.clinerules/hooks/PreToolUse', '.clineignore'],
  roo: ['.roo/rules/guards-md.md', '.rooignore'],
  gemini: ['.gemini/settings.json', '.geminiignore'],
  copilot: ['.github/hooks/guards-md.json'],
  antigravity: ['.agents/hooks.json'],
  aider: ['.aider.conf.yml', '.aiderignore'],
  goose: ['.goosehints', '.gooseignore'],
  continue: ['.continue/rules/guards-md.md', '.continueignore'],
};

// The line Claude Code starts the hook with, and prints in front of every refusal. The folder comes from Node and not from the
// shell: on Windows, Claude Code without Git Bash uses PowerShell, and so does GitHub Copilot, which reads this settings file as well and
// refuses every call when the line fails. Tried in both agents on Linux, macOS and Windows. The hook's defaults are Claude Code's.
// A branch that is older than the check has no such file, and without the second half of the line every call was refused there with Node's own
// error, git switch too. It starts the copy the check keeps in the git folder (keepCheck). Only then git is asked, for where that folder is.
const CLAUDE_START = "const d=process.env.CLAUDE_PROJECT_DIR||'.',i=p=>import(url.pathToFileURL(path.resolve(d,p)));guardsCopy=1;"
  + `i('${HOOK_FILE}').catch(()=>i((''+child_process.execSync('git rev-parse --git-common-dir',{cwd:d,stdio:'pipe'})).trim()+'/guards/deny-paths-hook.mjs'))`
  + ".catch(()=>{console.error('GUARDS.md: no .guards in this branch. In a terminal, git switch to one that has it, or npx guards-md init --hooks');process.exitCode=2})";
const CLAUDE_COMMAND = `node -e "${CLAUDE_START}"`;
// Codex starts hooks from where it was started itself, so the file is found from the top of the repository.
const codexCommand = (below) => `node "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/${below ? `${below.replace(/[\\"$`]/g, '\\$&')}/` : ''}${HOOK_FILE}" --agent codex --event pre`;
// The same for PowerShell, where a backtick keeps a character from its special meaning.
const codexWindowsCommand = (below, inGit) => (inGit ? `node "$(git rev-parse --show-toplevel)/${below ? `${below.replace(/[`"$]/g, '`$&')}/` : ''}${HOOK_FILE}" --agent codex --event pre` : `node ${HOOK_FILE} --agent codex --event pre`);
const plainCommand = (agent, event = 'pre') => `node ${HOOK_FILE} --agent ${agent} --event ${event}`;
// Antigravity starts hooks in the folder of its hooks.json. A hook that fails lets the call through there, so the line itself refuses then:
// with printf in sh, and with echo in cmd.exe, which has no printf and leaves the quotes as they are.
const ANTIGRAVITY_REFUSAL = '{"decision":"deny","reason":"GUARDS.md: the check could not run. It needs Node 18 or newer, and the folder .guards of this repository."}';
const ANTIGRAVITY_COMMAND = `node ../${HOOK_FILE} --agent antigravity --event pre || printf '${ANTIGRAVITY_REFUSAL}' || echo ${ANTIGRAVITY_REFUSAL}`;

// Every line a version of this tool has written for an agent. Only an entry that is one of these, whole, is ours.
const OLD_CLAUDE_COMMANDS = [`node -e "import(url.pathToFileURL((process.env.CLAUDE_PROJECT_DIR||'.')+'/${HOOK_FILE}'))"`, `node "\${CLAUDE_PROJECT_DIR:-.}/${HOOK_FILE}" --agent claude --event pre`];
const ownCommands = (agent, below) => ({
  claude: [CLAUDE_COMMAND, ...OLD_CLAUDE_COMMANDS, `node ${HOOK_FILE}`],
  codex: [codexCommand(below), codexCommand(''), `node ${HOOK_FILE}`],
  gemini: [plainCommand('gemini'), plainCommand('gemini', 'post')],
  antigravity: [ANTIGRAVITY_COMMAND],
})[agent] || [plainCommand(agent), `node ${HOOK_FILE}`];

const CLAUDE_MATCHER = '^(Read|Edit|MultiEdit|Write|NotebookEdit|Bash|PowerShell|Grep|Glob|Monitor|mcp__.*)$';
// Codex names an MCP tool mcp__server__tool. A person's approval holds for one matcher, so an entry that is there keeps its own.
const CODEX_MATCHER = '^(apply_patch|read_file|write_file|edit_file|view_file|Bash|shell|exec_command|mcp__.*)$';
// What earlier versions wrote there. Any other matcher is the user's.
const OLD_CLAUDE_MATCHERS = ['^(Read|Edit|MultiEdit|Write|NotebookEdit)$', '^(Read|Edit|MultiEdit|Write|NotebookEdit|Bash)$', '^(Read|Edit|MultiEdit|Write|NotebookEdit|Bash|PowerShell)$'];

// Whose entry it is: 'ours', 'theirs' for a line of the user's that starts this folder's hook in its own way, or '' for
// anything else. The check of another folder (`packages/api/.guards/...`) is not this folder's.
function whoseHook(hook, agent, dir, below) {
  const command = typeof hook?.command === 'string' ? hook.command : hook?.bash;
  if (typeof command !== 'string') return '';
  if (hook.args === undefined && ownCommands(agent, below).includes(command)) return 'ours';
  const plainly = (text) => text.replace(/\$\([^()]*\)/g, '$TOP').replace(/["'`]/g, '').replaceAll('\\', '/');
  const line = plainly([command, ...(Array.isArray(hook.args) ? hook.args : [])].join(' '));
  if (line.includes(plainly(CLAUDE_START))) return 'theirs'; // our line with another Node, or with something in front
  const at = line.indexOf('.guards/deny-paths-hook.mjs');
  if (at === -1) return '';
  const before = line.slice(0, at);
  if (/CLAUDE_PROJECT_DIR(?:\|\|\.)?\)?\+\/$/.test(before) && before.includes('import(')) return 'theirs'; // the line of 1.3.3 to 1.3.8, changed in the same way
  // The words of this one command, and the last change of folder before it.
  const cut = Math.max(...[';', '|', '&', '('].map((c) => before.lastIndexOf(c))) + 1;
  const words = before.slice(cut).split(' ').filter((w, i, all) => w !== '' || i === all.length - 1);
  const program = words.findIndex((w) => /(?:^|\/)(?:node|nodejs|bun)(?:\.exe)?$/.test(w));
  let folder;
  if (program !== -1) {
    let first = program + 1;
    while (first < words.length && words[first].startsWith('-')) first += 1;
    folder = words.slice(first).join(' ').trim();
  } else {
    folder = words[words.length - 1] || ''; // the hook started as a program itself; the words in front of it may only set variables
    if (!words.slice(0, -1).every((w) => /^\w+=/.test(w))) return '';
  }
  const moved = before.slice(0, cut).split(/[;&|(]/).map((part) => part.trim()).filter((part) => part.startsWith('cd ')).pop();
  if (moved && !path.isAbsolute(folder) && !/^[$%]/.test(folder)) folder = `${moved.slice(3).trim()}/${folder}`;
  const bare = (p) => p.replace(/^(?:[\\/]|\.[\\/]|\.$)+/, '').replace(/[\\/]+$/, '');
  if (folder.startsWith('$TOP')) return bare(folder.slice(4)) === (below || '') ? 'theirs' : '';
  const variable = /^(?:\$\{[^}]*\}|\$env:\w+|\$\w+|%\w+%)/.exec(folder);
  if (variable) return bare(folder.slice(variable[0].length)) === '' ? 'theirs' : '';
  if (path.isAbsolute(folder) || /^[A-Za-z]:/.test(folder)) return realPlace(folder) === realPlace(dir) ? 'theirs' : '';
  return bare(folder) === '' ? 'theirs' : '';
}

// A list of hook groups with ours in it: brought up to date where it stands, added at the end where it is missing. A matcher
// the user changed stays, and so does a key we do not write. Where the user starts our hook by a line of their own, that is the check.
function withOurHook(groups, whose, { matcher, oldMatchers = [], hook }) {
  let ours = false;
  let theirs = false;
  const next = groups.flatMap((group) => {
    if (!Array.isArray(group?.hooks)) return [group];
    const mine = group.hooks.filter((h) => whose(h) === 'ours');
    theirs ||= group.hooks.some((h) => whose(h) === 'theirs');
    if (mine.length === 0) return [group];
    const others = group.hooks.filter((h) => whose(h) !== 'ours');
    if (ours) return others.length > 0 ? [{ ...group, hooks: others }] : []; // a second copy of ours
    ours = true;
    const updated = { ...mine[0], ...hook, ...(mine[0].onFailure === undefined ? {} : { onFailure: mine[0].onFailure }) };
    if (!oldMatchers.includes(group.matcher)) return [{ ...group, hooks: group.hooks.flatMap((h) => (h === mine[0] ? [updated] : whose(h) === 'ours' ? [] : [h])) }];
    return [...(others.length > 0 ? [{ ...group, hooks: others }] : []), { ...group, matcher, hooks: [updated] }];
  });
  return ours || theirs ? next : [...next, { matcher, hooks: [hook] }];
}

// The same for the agents whose hooks are a plain list for each event.
function withOurEntry(entries, whose, entry) {
  const at = entries.findIndex((h) => whose(h) === 'ours');
  if (at === -1) return entries.some((h) => whose(h) === 'theirs') ? entries : [...entries, entry];
  return entries.flatMap((h, i) => (i === at ? [{ ...h, ...entry }] : whose(h) === 'ours' ? [] : [h]));
}

// The settings an agent keeps its hooks in, by the place in the file where they stand.
const HOOK_EVENTS = {
  claude: ['PreToolUse'],
  codex: ['PreToolUse'],
  cursor: ['preToolUse', 'beforeReadFile', 'beforeShellExecution', 'beforeMCPExecution'],
  windsurf: ['pre_read_code', 'pre_write_code', 'pre_run_command', 'pre_mcp_tool_use'],
  gemini: ['BeforeTool', 'AfterTool'],
  copilot: ['preToolUse'],
};

// Every hook entry in the settings of an agent, whatever the shape: a flat list, or groups with a list in each.
function hookEntries(agent, settings) {
  const events = agent === 'antigravity' ? Object.values(settings || {}).filter((v) => v?.enabled !== false) : [settings?.hooks];
  return events.flatMap((e) => Object.values(e && typeof e === 'object' ? e : {}))
    .flatMap((list) => (Array.isArray(list) ? list : [])).flatMap((h) => (Array.isArray(h?.hooks) ? h.hooks : [h]));
}

const agentComments = (agent) => agent === 'gemini'; // Gemini CLI reads its settings with comments in them

// How an agent's check stands in this folder: 'ours', 'theirs' or ''.
function checkOfAgent(agent, dir, below) {
  const file = path.join(dir, AGENT_FILES[agent][0]);
  let text;
  try {
    text = readOwnText(file);
    if (text === null) return '';
    if (HOOK_EVENTS[agent] || agent === 'antigravity') {
      const found = hookEntries(agent, openSettings(file, agentComments(agent)).value).map((h) => whoseHook(h, agent, dir, below));
      return found.includes('ours') ? 'ours' : found.includes('theirs') ? 'theirs' : '';
    }
    if (agent === 'aider') return text.includes('deny-paths-hook.mjs') || (readOwnText(path.join(dir, '.aiderignore')) || '').includes('# guards-md:start') ? 'ours' : '';
    if (agent === 'goose') return text.includes('guards-md:managed') ? 'ours' : '';
  } catch {
    return '';
  }
  return text.includes(HOOK_FILE) || text.includes('guards-md:managed') ? 'ours' : '';
}

// The calls by which an agent opens or changes a file. A matcher that leaves one of them out leaves a way to every listed file.
const ASKED_ABOUT = {
  claude: ['Read', 'Edit', 'Write', 'Bash'],
  codex: ['Bash', 'apply_patch'],
  gemini: ['read_file', 'write_file', 'run_shell_command'],
  antigravity: ['run_command'],
};
// A matcher of plain names stands for exactly these. Any other one is a pattern, and none at all takes every call.
const takesCall = (matcher, call) => {
  if (matcher === undefined || matcher === '' || matcher === '*') return true;
  if (/^[\w|]+$/.test(matcher)) return matcher.split('|').includes(call);
  try {
    return new RegExp(matcher).test(call);
  } catch {
    return false;
  }
};

// Which of these calls the check in an agent's settings is not asked about: '' or what is wrong, and what to do.
function callsNotAsked(agent, settings, whose, rel) {
  const isOurs = (h) => whose(h) !== '';
  const list = (found) => (Array.isArray(found) ? found : []);
  if (!ASKED_ABOUT[agent]) {
    const out = (HOOK_EVENTS[agent] || []).filter((event) => !list(settings.hooks?.[event]).some(isOurs));
    return out.length > 0 ? { reason: `${rel} does not start the check at ${inWords(out)}`, todo: PUT_BACK } : null;
  }
  const groups = agent === 'antigravity'
    ? Object.values(settings).filter((v) => v?.enabled !== false).flatMap((v) => list(v?.PreToolUse))
    : list(settings.hooks?.[HOOK_EVENTS[agent][0]]);
  const mine = groups.filter((g) => list(g?.hooks).some(isOurs));
  const out = ASKED_ABOUT[agent].filter((call) => !mine.some((g) => takesCall(g.matcher, call)));
  if (out.length === 0) return null;
  if (mine.length === 0) return { reason: `${rel} does not start the check before a call`, todo: PUT_BACK };
  const right = { claude: CLAUDE_MATCHER, codex: CODEX_MATCHER, gemini: '.*', antigravity: ANTIGRAVITY_MATCHER }[agent];
  return { reason: `the matcher of the check in ${rel} is ${inWords(mine.map((g) => JSON.stringify(g.matcher)))}, so ${inWords(out)} ${out.length > 1 ? 'go' : 'goes'} unchecked`, todo: `Put this back there: "matcher": ${JSON.stringify(right)}` };
}

const PUT_BACK = 'To put the check back: npx guards-md sync';

// The same as whatIsLost, and where sync would meet the reason that kept the check out, that reason in place of a command that cannot help.
function lostCheck(agent, dir, below) {
  const lost = whatIsLost(agent, dir, below);
  if (lost?.todo !== PUT_BACK) return lost;
  try {
    for (const rel of AGENT_FILES[agent]) if (!isIgnoreFile(rel)) refuseElsewhere(dir, path.join(dir, rel));
    refuseUnwritable(path.join(dir, lost.file));
    return lost;
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    return { ...lost, reason: `${lost.reason}, and ${err.reason}`, todo: 'Put that right, then run npx guards-md sync' };
  }
}

// What is wrong with the check of an agent that was to be set up here, or null. What it said on the day of the installation does not count: settings
// are deleted, written over and broken later. Of the agents without a hook only Aider starts the check, after an edit.
function whatIsLost(agent, dir, below) {
  if (AGENTS_WITHOUT_HOOK.includes(agent) && agent !== 'aider') return null;
  const [rel] = AGENT_FILES[agent];
  const file = path.join(dir, rel);
  const found = (reason, todo) => ({ agent, file: rel, reason, todo });
  try {
    const text = readOwnText(file);
    if (text === null) return found(`${rel} is not there`, PUT_BACK);
    if (agent === 'aider') {
      const lacks = aiderLacks(text);
      return lacks && { ...found(lacks.reason, lacks.todo), inPart: true };
    }
    const settings = HOOK_EVENTS[agent] || agent === 'antigravity' ? openSettings(file, agentComments(agent)).value : null;
    if (checkOfAgent(agent, dir, below) === '') return found(`${rel} does not start the check`, PUT_BACK);
    const off = agent === 'claude' ? claudeHooksOff(dir) : '';
    if (off) return found(`"disableAllHooks" is true in ${off}, so it runs no hook here`, 'Take that out, and the check runs');
    const part = settings && callsNotAsked(agent, settings, (h) => whoseHook(h, agent, dir, below), rel);
    return part ? { ...found(part.reason, part.todo), inPart: true } : null;
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    const reason = `${rel} cannot be used: ${err.reason}`;
    return /run this again$/.test(reason) ? found(reason.replace(/run this again$/, 'run npx guards-md sync')) : found(reason, 'Put that right, then run npx guards-md sync');
  }
}
const inFull = ({ reason, todo }) => `${reason}.${todo ? ` ${todo}${/npx guards-md \w+$|[\]}"]$/.test(todo) ? '' : '.'}` : ''}`;

// Claude Code can be told to run no hooks at all, in the project's settings or in a person's own beside them.
function claudeHooksOff(dir) {
  return ['.claude/settings.json', '.claude/settings.local.json'].find((rel) => {
    try {
      return openSettings(path.join(dir, rel)).value.disableAllHooks === true;
    } catch {
      return false;
    }
  });
}

// ---------------------------------------------------------------------------
// Claude Code's own rules and the ignore files of the other agents
// ---------------------------------------------------------------------------

// Whether a pattern closes a file of this name in some folder.
const closesName = (pattern, name) => {
  const last = pattern.slice(pattern.lastIndexOf('/') + 1);
  return compilePathGlob(pattern).test(name) || (last !== '**' && last !== '*' && compilePathGlob(last).test(name));
};

// Files made to be shown, which a wildcard such as .env.* closes with the rest. A pattern that names the ending means it.
const SHOWN_NAMES = ['.env.example', '.env.sample', '.env.template', '.env.*.example', '.env.*.sample', '.env.*.template']; // .env.server.example too
const shownNames = (denyPaths) => SHOWN_NAMES.filter((name) => {
  const closing = denyPaths.filter((p) => closesName(p, name));
  return closing.length > 0 && closing.every((p) => isShownFile(name, p));
});

// The files that hold the check back. The agent may read them and not edit them.
const CLAUDE_KEPT = ['./GUARDS.md', '**/GUARDS.md', './guards.lock', '**/guards.lock', './.guards/**', './.claude/settings.json', './.claude/settings.local.json', './.claude/hooks/**', './.claude/commands/**', './.claude/agents/**', './.codex/**', './.opencode/**'];

const SYNC_FOLDERS = 'After making a folder that matches a pattern, run npx guards-md sync to update the agent settings.';

// An explicit pattern such as vault/ already covers the folder at every depth.
const recursiveFolder = (p) => p.startsWith('**/') && p.endsWith('/**');

// A wildcard for each possible folder slows every command in Claude Code.
// Give it just the outermost folders present now, including those closed by a child.
// `coming` are files the installer is about to write: a list such as [".*"] closes their folders as well, and they count from the first run on.
function closedFolders(dir, patterns, previous, warn = console.error, coming = []) {
  const found = new Set();
  const tests = (list) => list.map((pattern) => {
    // The parsed pattern for a folder ends in /**. Keep the leading anchor
    // when testing the folder itself, even for a single name at the top.
    const name = pattern.endsWith('/**') ? '/' + pattern.slice(0, -3).replace(/^\//, '') : pattern;
    return compilePathGlob(name);
  });
  const root = tests(patterns);
  // An explicit folder pattern already has a native rule after the exceptions. Add a literal rule
  // only for a different spelling (case matters to Claude), a child policy or a file pattern.
  const covered = patterns.filter(recursiveFolder).map((p) => compilePathGlob(p.slice(0, -3), { caseSensitive: true }));
  const add = (rel) => {
    if (!covered.some((test) => test.test(rel))) found.add(rel);
  };
  // As with the lock, losing a listed folder doesn't make the settings stale. Drop its rule
  // when the policy no longer covers it. Only carry forward literal rules that we wrote.
  const lastProtected = previous.lastIndexOf(`Edit(${CLAUDE_KEPT.at(-1)})`);
  for (const rule of previous.slice(lastProtected + 1)) {
    const rel = /^Edit\(\.\/([^*?]+)\/\*\*\)$/.exec(rule)?.[1]?.replace(/\[([[{}])\]/g, '$1');
    if (rel && root.some((test) => test.test(rel))) add(rel);
  }
  const walk = (folder, active) => {
    let entries;
    try {
      entries = fs.readdirSync(folder, { withFileTypes: true });
    } catch {
      return;
    }
    if (folder !== dir && entries.some((entry) => entry.name === 'GUARDS.md' && !entry.isDirectory())) {
      const rel = path.relative(dir, folder).split(path.sep).join('/');
      try {
        const child = parseSubfolderPolicy(policyTextAt(fs, path.join(folder, 'GUARDS.md')), {
          onWarning: (reason) => warn(`${rel}/GUARDS.md: ${reason}`),
        });
        active = active.concat(tests(subfolderDenyPaths(child, rel)));
      } catch (err) {
        warn(`${rel}/GUARDS.md: ${err.message}. This folder stays closed until the file is corrected.`);
        found.add(rel);
        return;
      }
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.name === '.git') continue;
      const at = path.join(folder, entry.name);
      const rel = path.relative(dir, at).split(path.sep).join('/');
      if (active.some((test) => test.test(rel))) add(rel);
      else if (!SKIP_POLICY_DIRS.has(entry.name)) walk(at, active);
    }
  };
  walk(dir, root);
  for (const file of coming) {
    const closed = file.split('/').slice(0, -1).map((_, i, parts) => parts.slice(0, i + 1).join('/')).find((folder) => root.some((test) => test.test(folder)));
    if (closed) add(closed);
  }
  return [...found].sort();
}

// Claude Code's own deny rules for the listed files. It applies an Edit rule to every tool that writes; about Write(path) rules it
// warns. A rule with ! opens again what the rules before it closed. A Read rule goes into its sandbox as well where that is on, and
// one with "**/" is dear there: with 14 of them 100,000 looks at a file took 3.9 seconds in place of 1.1 on macOS, and each command
// 0.6 in place of 0.2 on Linux, with 100,000 files in node_modules. The check itself refuses each call that reads a listed file, at any
// depth. So of the Read rules only the one for .env at the top is left, as a second bolt on the door most projects have.
// `was` gives what earlier versions wrote, to recognise it: '1.3.6' for 1.3.3 to 1.3.6, '1.3.2' for those before.
function buildClaudePermissionDenyRules(denyPaths, was = '', folders = []) {
  const kinds = was === '1.3.2' ? ['Read', 'Edit', 'Write'] : was ? ['Read', 'Edit'] : ['Edit'];
  const paths = denyPaths.flatMap((pattern) => {
    const clean = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    if (clean.startsWith('**/')) return [clean, `./${clean.slice(3)}`];
    return clean.startsWith('/') ? [clean] : [clean, `./${clean}`];
  });
  const folderRules = new Set([
    ...(!was ? paths.filter(recursiveFolder).map((p) => `Edit(${p})`) : []),
    ...folders.map((folder) => `Edit(./${asItIs(folder)}/**)`),
  ]);
  const rules = new Set([
    ...(!was && matchDenyPath('.env', denyPaths) ? ['Read(./.env)'] : []),
    ...paths.flatMap((p) => kinds.map((kind) => `${kind}(${p})`)),
    ...CLAUDE_KEPT.flatMap((p) => kinds.filter((kind) => kind !== 'Read').map((kind) => `${kind}(${p})`)),
    ...(was === '1.3.2' ? [] : shownNames(denyPaths).flatMap((name) => kinds.map((kind) => `${kind}(!${name})`))),
  ]);
  // A folder rule must follow any exception for examples inside it.
  for (const rule of folderRules) rules.delete(rule);
  return [...rules, ...folderRules];
}

// The list with our rules in it. They go before the user's, so that a ! of ours cannot open what the user closed. Rules that
// stand there already, in the right order, are not moved.
function arrangeClaudeRules(deny, rules, theirs) {
  const own = new Set(rules);
  const lastShown = deny.findLastIndex((r) => own.has(r) && r.includes('(!'));
  const opened = deny.slice(0, lastShown + 1).some((r) => {
    const inner = /^\w+\((?!!)(.+)\)$/.exec(r)?.[1];
    return inner && !own.has(r) && SHOWN_NAMES.some((name) => closesName(inner, name));
  });
  const inPlace = isDeepStrictEqual(deny.filter((r) => own.has(r)), rules) && rules.length + theirs.length === deny.length;
  return inPlace && !opened ? deny : [...rules, ...theirs];
}

const IGNORE_START = '# guards-md:start';
const IGNORE_END = '# guards-md:end';

function ignoreBlock(denyPaths) {
  return [
    IGNORE_START,
    '# From GUARDS.md. Change the list there, then run: npx guards-md sync',
    ...new Set([...denyPaths.map((p) => p.replace(/^\*\*\//, '')), ...denyPaths]),
    ...shownNames(denyPaths).map((name) => `!${name}`),
    IGNORE_END,
    '',
  ].join('\n');
}

// Where a block between two marker lines stands in a text, its last line end included, or null.
function findBlock(text, startTag, endTag) {
  const starts = [...text.matchAll(new RegExp(`^${startTag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[ \\t]*\\r?$`, 'gm'))].map((m) => m.index);
  const end = starts.length === 0 ? -1 : text.indexOf(endTag, starts[0]);
  if (end === -1) return null;
  // The last opening line before the end is ours. One above it was left behind, and what stands below that one is the user's.
  const from = starts.filter((s) => s <= end).pop();
  return { from, to: end + endTag.length + (/^[ \t]*\r?\n/.exec(text.slice(end + endTag.length))?.[0].length || 0) };
}

const withLineEndsOf = (text, block) => (text.includes('\r\n') ? block.replace(/\n/g, '\r\n') : block);

// Prettier reads .js and .json files in every folder, and knows no mark that keeps it off a whole one. What we write anew goes into the
// .prettierignore of a project that has one. We make none.
const PRETTIER_FILE = '.prettierignore';
const PRETTIER_BLOCK = [IGNORE_START, '# Files that npx guards-md sync writes again', '.guards/', '.opencode/plugins/guards-md-deny-paths.js', IGNORE_END, ''].join('\n');

const usesPrettier = (dir) => fs.readdirSync(dir).some((name) => /^(?:\.prettierrc(?:\..+)?|prettier\.config\.[cm]?[jt]s)$/.test(name))
  || /"prettier"\s*:/.test(readOwnText(path.join(dir, 'package.json')) || '');

// An ignore file with our block in it. A new block goes above the user's lines, so that an exception of theirs still wins.
function withIgnoreBlock(text, block) {
  if (!text) return block;
  const at = findBlock(text, IGNORE_START, IGNORE_END);
  if (!at) return `${withLineEndsOf(text, block)}${text}`;
  return sameLines(text.slice(at.from, at.to), block) ? text : `${text.slice(0, at.from)}${withLineEndsOf(text, block)}${text.slice(at.to)}`;
}

const hasIgnoreMark = (text) => text.split(/\r?\n/).some((l) => [IGNORE_START, IGNORE_END].includes(l.trimEnd()));
function withoutIgnoreBlock(text) {
  const at = findBlock(text, IGNORE_START, IGNORE_END);
  return at ? `${text.slice(0, at.from)}${text.slice(at.to)}` : text;
}

// ---------------------------------------------------------------------------
// The block in AGENTS.md and llms.txt
// ---------------------------------------------------------------------------

// When the block goes last, its own last line remembers whether we supplied the line end before it.
// This also works after a plain init, which writes no installation note.
const withoutLastEnd = (text) => text.replace(/\r?\n$/, '');

const appendLines = (text, block) => text && !text.endsWith('\n') ? text + withLineEndsOf(text, '\n') + withoutLastEnd(block) : text + block;
const withoutAddedLines = (text, at) => {
  if (!at) return text;
  const before = text.slice(0, at.from);
  return at.to === text.length && !text.endsWith('\n') ? withoutLastEnd(before) : before + text.slice(at.to);
};

// What stood between our marks before: a row for each earlier version of the block in that document, the last one first, with the SHA-256 of each
// line, shortened. The last two rows of AGENTS.md were the template on the site.
const EARLIER_BLOCKS = {
  'AGENTS.md': [
    ['912452e7a8d72e14', 'e3c9458fb881fbb5', 'af4046c1d4625c11', '901a411e44cd9a0a'],
    ['912452e7a8d72e14', 'ac02a7a4f40eb4a8', 'e9ca3aa1e77fa387', '47cd6e388fb03eb3'],
    ['912452e7a8d72e14', 'ac02a7a4f40eb4a8', 'a68afa4dea5ba5d6', '47cd6e388fb03eb3'],
    ['912452e7a8d72e14', 'c690964e8023ff3e', '1a1fcf3648f40c1f', 'c12a232506b0f389'],
    ['912452e7a8d72e14', '1bbdd5e1a663ad03', 'cde9c14b0e1c7e55', '2a2a09ecc9c81993', '917e67a74b5ac362', '84548ab9cf407ee7'],
    ['912452e7a8d72e14', '023c700bc18c0a06', '21260b99f7451742', '2a65a3ba9487ddbf', 'a384c048d2523cf4', '84548ab9cf407ee7'],
  ],
  'llms.txt': [['cd3474d5d1b22963', '2eda734d7acb66c7']],
};
// A formatter may wrap a line of ours, or write another sign in front of it. The address in llms.txt is the person's choice and does not count.
const asOneLine = (lines) => lines.join(' ').replace(/\s+/g, ' ').trim().replace(/^[*+] /, '- ');
const LLMS_LINK = /^(- \[GUARDS\.md\])\((.+?)\)(?=: )/;
const lineSum = (lines) => createHash('sha256').update(asOneLine(lines).replace(LLMS_LINK, '$1')).digest('hex').slice(0, 16);

// The parts of a block that start with a line of this version, and how many of their lines it takes up. Each line of ours counts once: of two with
// the same words the one in front of our next line, or else the first, since a person mostly adds at the end.
function linesOfVersion(sums, version) {
  const found = new Map();
  let next;
  for (const sum of [...version].reverse()) {
    const at = [...sums.keys()].filter((i) => !found.has(i) && sums[i].includes(sum));
    const part = at.filter((i) => i < next).pop() ?? at[0];
    if (part === undefined) continue;
    found.set(part, sums[part].indexOf(sum) + 1);
    next = part;
  }
  return found;
}

// The block between our marks in parts, and `ours`: how many lines at the start of a part are ours. These are the lines of one version of this
// document's block, the one it has the most of. Words that we use in another one are the person's here. Null where the marks are no pair.
function readFence(text, doc, block = '') {
  const { lines, plain } = splitLines(text);
  const { starts, ends } = scanAgentsFenceMarkers(plain);
  if (starts.length !== 1 || ends.length !== 1 || ends[0] < starts[0]) return null;
  const parts = []; // a heading, an entry or a paragraph, with the lines it goes on over
  for (let i = starts[0] + 1; i < ends[0]; i += 1) {
    const isNew = parts.length === 0 || plain[i].trim() === '' || plain[i - 1].trim() === '' || isStructuralMarkdownLine(plain[i]);
    if (isNew) parts.push([i]);
    else parts[parts.length - 1].push(i);
  }
  const sums = parts.map((part) => part.map((_, n) => lineSum(part.slice(0, n + 1).map((i) => plain[i]))));
  const now = [block, doc === 'llms.txt' ? buildLlmsTxtLinkBlock() : AGENTS_MD_LINK_BLOCK]
    .map((b) => b.split(/\r?\n/).filter((l) => l.trim() !== '' && l !== FENCE_START && l !== FENCE_END).map((l) => lineSum([l])));
  const ours = [...now, ...EARLIER_BLOCKS[doc]].map((version) => linesOfVersion(sums, version)).reduce((most, one) => (one.size > most.size ? one : most));
  // Two links in our words with another address: nobody can say which of them is ours.
  const said = (i, sum) => asOneLine(parts[i].slice(0, sums[i].indexOf(sum) + 1).map((l) => plain[l]));
  const inDoubt = [...ours.keys()].filter((i) => {
    const sum = sums[i][ours.get(i) - 1];
    return parts.some((_, other) => !ours.has(other) && sums[other].includes(sum) && said(other, sum) !== said(i, sum));
  });
  return { lines, plain, start: starts[0], end: ends[0], parts, ours, inDoubt };
}

// A block of ours is written anew as a whole. What a person put between its marks goes below the end mark first, and `moved` is that. When the
// block is taken out for good (`isLast`), a line in doubt counts as the person's.
function moveOwnLinesOut(text, doc, { block = '', isLast = false } = {}) {
  const found = readFence(text, doc, block);
  if (!found) return { text, moved: [] };
  const { lines, plain, start, end, parts, ours, inDoubt } = found;
  const own = parts.flatMap((part, i) => part.slice((!(isLast && inDoubt.includes(i)) && ours.get(i)) || 0));
  while (own.length > 0 && plain[own[0]].trim() === '') own.shift();
  while (own.length > 0 && plain[own[own.length - 1]].trim() === '') own.pop();
  if (own.length === 0) return { text, moved: [] };
  const eol = lines[start].endsWith('\r\n') ? '\r\n' : '\n';
  const rest = lines.slice(end + 1);
  return {
    text: [
      ...lines.slice(0, end).filter((_, i) => !own.includes(i)), plain[end], eol, eol, ...own.map((i) => lines[i]),
      ...(rest.length > 0 && plain[end + 1].trim() !== '' ? [eol] : []), ...rest,
    ].join(''),
    moved: own.map((i) => plain[i]).filter((l) => l.trim() !== ''),
  };
}
const tellMoved = (name, moved, dryRun = false) => `${name}: ${moved.length === 1 ? 'a line' : `${moved.length} lines`} of your own stood inside the block that guards-md writes, and ${dryRun ? 'would go' : moved.length === 1 ? 'stands' : 'stand'} below it${dryRun ? '' : ' now'}: ${moved[0].trim()}${moved.length > 1 ? ' ...' : ''}`;

// The address that the link in our block of llms.txt has: that of our own line, or else of a line that a person made of it.
function linkedPolicyUrl(text) {
  const { plain, parts, ours } = readFence(text, 'llms.txt') || { parts: [] };
  const links = parts.map((part, i) => ({ isOurs: ours.has(i), url: LLMS_LINK.exec(asOneLine(part.map((l) => plain[l])))?.[2] })).filter((l) => l.url);
  return (links.find((l) => l.isOurs) || links.find((l) => !/\s/.test(l.url)))?.url || '/GUARDS.md';
}

function computeHtmlFencedContent(existingText, block, defaultHeader = '') {
  if (!existingText) {
    return defaultHeader ? `${defaultHeader}\n\n${block}` : block;
  }
  if (existingText.startsWith('\uFEFF')) return `\uFEFF${computeHtmlFencedContent(existingText.slice(1), block)}`;
  const { text } = moveOwnLinesOut(existingText, 'llms.txt', { block });
  const { lines, plain } = splitLines(text);
  const { starts, ends } = scanAgentsFenceMarkers(plain);
  if (starts.length > 1 || starts.length !== ends.length || ends[0] < starts[0]) {
    throw new LeaveAlone('llms.txt', `the lines ${FENCE_START} and ${FENCE_END} are not there as one pair. Take out the ones that are left over and run this again`);
  }
  if (starts.length === 1) {
    const [s] = starts;
    const [e] = ends;
    if (`${plain.slice(s, e + 1).join('\n')}\n` === block) return text;
    const isLast = e === lines.length - 1 && !text.endsWith('\n');
    return `${lines.slice(0, s).join('')}${isLast ? withoutLastEnd(block) : block}${lines.slice(e + 1).join('')}`;
  }
  if (text.includes('GUARDS.md')) return text;
  return text + (text.endsWith('\n') ? (text.trim() ? '\n' : '') + block : '\n\n' + withoutLastEnd(block));
}

function scanAgentsFenceMarkers(lines) {
  const starts = [];
  const ends = [];
  const h2Lines = [];
  let inCodeFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    let leadingSpaces = 0;
    while (leadingSpaces < line.length && line[leadingSpaces] === ' ') {
      leadingSpaces += 1;
    }
    if (leadingSpaces <= 3) {
      const rest = line.slice(leadingSpaces);
      const fm = /^(`{3,}|~{3,})(.*)$/.exec(rest);
      if (fm) {
        const ch = fm[1][0];
        const len = fm[1].length;
        const after = fm[2];
        if (!inCodeFence) {
          if (!(ch === '`' && after.includes('`'))) {
            inCodeFence = true;
            fenceChar = ch;
            fenceLen = len;
            continue;
          }
        } else if (ch === fenceChar && len >= fenceLen && after.trim() === '') {
          inCodeFence = false;
          fenceChar = '';
          fenceLen = 0;
          continue;
        }
      }
    }
    if (!inCodeFence) {
      const trimmed = /^(?: {4}|\t)/.test(line) ? '' : line.trim(); // four spaces make it an example
      if (trimmed === FENCE_START) starts.push(i);
      else if (trimmed === FENCE_END) ends.push(i);
      else if (line.startsWith('## ')) h2Lines.push(i);
    }
  }

  return { starts, ends, h2Lines };
}

function isStructuralMarkdownLine(line) {
  const t = line.trimStart();
  return (
    t.startsWith('#')
    || t.startsWith('- ')
    || t.startsWith('* ')
    || t.startsWith('+ ')
    || t.startsWith('>')
    || t.startsWith('|')
    || t.startsWith('```')
    || t.startsWith('~~~')
    || t.startsWith('<!--')
    || /^[0-9]+\. /.test(t)
  );
}

// The lines of a text, each with the line end it has, and the same without.
function splitLines(text) {
  const lines = text ? text.split(/(?<=\n)/) : [];
  return { lines, plain: lines.map((l, i) => (i === 0 ? l.replace(/^\uFEFF/, '') : l).replace(/\r?\n$/, '')) };
}

// Puts our block under the first heading and its paragraph, or brings the one that is there up to date. Nothing else in the
// file changes: the block goes in with one empty line behind it (at the end of a file, in front of it), and comes out the same way.
export function insertOrUpdateEarlyFence(existingText, block = AGENTS_MD_LINK_BLOCK) {
  let text = String(existingText ?? '');
  // The mark of an editor in front of the first line stays in front of ours.
  if (text.startsWith('\uFEFF')) return `\uFEFF${insertOrUpdateEarlyFence(text.slice(1), block)}`;
  let moved;
  ({ text, moved } = moveOwnLinesOut(text, 'AGENTS.md', { block }));
  const windows = (text.match(/\r\n/g) || []).length;
  const eol = windows > (text.match(/\n/g) || []).length - windows ? '\r\n' : '\n';
  const blockLines = block.replace(/\r\n/g, '\n').replace(/\n+$/, '').split('\n');
  const made = blockLines.map((l) => `${l}${eol}`).join('');

  let { lines, plain } = splitLines(text);
  const { starts, ends, h2Lines } = scanAgentsFenceMarkers(plain);
  if (
    starts.length > 1
    || ends.length > 1
    || starts.length !== ends.length
    || (starts.length === 1 && ends[0] < starts[0])
  ) {
    throw new Error('Refusing to edit AGENTS.md: malformed or duplicate guards-md fence markers');
  }
  if (starts.length === 1) {
    const [s] = starts;
    const [e] = ends;
    const fenced = plain.slice(s, e + 1).join('\n');
    // A formatter may have wrapped our lines, or put empty ones between them. Written back, it would do the same again.
    const words = (these) => these.join(' ').replace(/\s+/g, ' ').replace(/ [*+] (?=[A-Z])/g, ' - ').trim();
    if (fenced === blockLines.join('\n') || (moved.length === 0 && words(plain.slice(s, e + 1)) === words(blockLines))) return text;
    // Early versions put the block at the end of the file, where an agent may not read it.
    const atTheEnd = h2Lines.some((h) => h < s) && fenced.includes('Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md)');
    if (e === lines.length - 1 && !text.endsWith('\n') && !atTheEnd) return lines.slice(0, s).join('') + withoutLastEnd(made);
    if (!atTheEnd) return `${lines.slice(0, s).join('')}${made}${lines.slice(e + 1).join('')}`;
    text = removeHtmlFence(text, 'AGENTS.md');
    ({ lines, plain } = splitLines(text));
  }

  let idx = 0;
  const pastBlank = () => {
    while (idx < plain.length && plain[idx].trim() === '') idx += 1;
  };
  if (plain[0]?.trim() === '---') {
    const close = plain.findIndex((l, i) => i > 0 && l.trim() === '---');
    if (close !== -1) idx = close + 1;
  }
  pastBlank();
  if (plain[idx]?.startsWith('# ')) {
    idx += 1;
    pastBlank();
    let paraEnd = idx;
    while (paraEnd < plain.length && plain[paraEnd].trim() !== '') paraEnd += 1;
    if (paraEnd > idx && paraEnd - idx <= 12 && !plain.slice(idx, paraEnd).some(isStructuralMarkdownLine)) {
      idx = paraEnd;
      pastBlank();
    }
  }
  if (idx < lines.length) return `${lines.slice(0, idx).join('')}${made}${eol}${lines.slice(idx).join('')}`;
  if (text && !text.endsWith('\n')) return text + eol + eol + withoutLastEnd(made);
  const said = plain.some((l) => l.trim() !== '');
  return text + (said ? eol : '') + made;
}

// A document without our block, or null when it holds none.
function removeHtmlFence(before, doc) {
  if (before.startsWith('\uFEFF')) {
    const rest = removeHtmlFence(before.slice(1), doc);
    return rest === null ? null : `\uFEFF${rest}`;
  }
  const { text } = moveOwnLinesOut(before, doc, { isLast: true });
  const { lines, plain } = splitLines(text);
  const { starts, ends } = scanAgentsFenceMarkers(plain);
  if (starts.length !== 1 || ends.length !== 1 || ends[0] < starts[0]) return null;
  let [s] = starts;
  let e = ends[0] + 1;
  if (e === lines.length && !text.endsWith('\n') && s > 1 && plain[s - 1] === '') return withoutLastEnd(lines.slice(0, s - 1).join(''));
  if (plain.slice(e).some((l) => l.trim() !== '')) {
    if (plain[e].trim() === '') e += 1;
  } else if (s > 0 && plain[s - 1].trim() === '' && plain.slice(0, s).some((l) => l.trim() !== '')) s -= 1;
  return `${lines.slice(0, s).join('')}${lines.slice(e).join('')}`;
}

function inspectAgentsMdTargetOrExit(dir, agentsPath) {
  let lstat = null;
  try {
    lstat = fs.lstatSync(agentsPath);
  } catch {
    return null;
  }
  if (lstat.isSymbolicLink()) {
    let dirReal;
    let targetReal;
    try {
      dirReal = fs.realpathSync(dir);
      targetReal = fs.realpathSync(agentsPath);
    } catch {
      console.error(`Refusing to edit AGENTS.md: broken or unresolvable symlink at ${agentsPath}`);
      process.exit(1);
    }
    const rel = path.relative(dirReal, targetReal);
    if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      console.error(`Refusing to edit AGENTS.md: symlink at ${agentsPath} resolves outside ${dirReal}`);
      process.exit(1);
    }
    const relParts = rel.split(path.sep);
    if (relParts.includes('.git') || path.basename(targetReal).toLowerCase() === 'guards.md') {
      console.error(`Refusing to edit AGENTS.md: symlink at ${agentsPath} points to protected target ${rel}`);
      process.exit(1);
    }
    let targetStat = null;
    try {
      targetStat = fs.statSync(targetReal);
    } catch {
      console.error(`Refusing to edit AGENTS.md: unreadable symlink target at ${agentsPath}`);
      process.exit(1);
    }
    if (!targetStat.isFile()) {
      console.error(`Refusing to edit AGENTS.md: symlink target at ${agentsPath} is not a regular file`);
      process.exit(1);
    }
    return lstat;
  }
  if (!lstat.isFile()) {
    console.error(`Refusing to edit AGENTS.md: ${agentsPath} is not a regular file`);
    process.exit(1);
  }
  return lstat;
}

// ---------------------------------------------------------------------------
// The note of what was installed (.guards/managed.json)
// ---------------------------------------------------------------------------

// The longest run of a list that follows `known` in order: what one run of an earlier version put there. What the user had
// before it, or added behind it, is not part of it. Read, Edit and Write for one path are ours too: the path has left GUARDS.md since.
function ourRun(list, known) {
  const three = (i) => {
    const p = /^Read\((.+)\)$/.exec(list[i])?.[1];
    return Boolean(p) && list[i + 1] === `Edit(${p})` && list[i + 2] === `Write(${p})`;
  };
  let best = [];
  for (let from = 0; from < list.length; from += 1) {
    let next = 0;
    let to = from;
    for (;;) {
      const at = to < list.length ? known.indexOf(list[to], next) : -1;
      if (at !== -1) {
        next = at + 1;
        to += 1;
      } else if (three(to)) to += 3;
      else break;
    }
    if (to - from > best.length) best = list.slice(from, to);
  }
  return best.length > 1 ? best : [];
}

const NOTE_LISTS = ['claudePermissionsDeny', 'openCodePermissions', 'createdFiles'];
const openCodeRuleKey = (r) => `${r?.action}:${r?.resource}:${r?.effect}`;

// What was installed here. 1.3.2 and earlier kept the note out of git, so a second clone has none or an empty one, and a merge can
// damage it. Then what those versions wrote is recognised by its order, and `guessed` says why, so that a person can be told.
// A note that is there and may not be read is no reason to guess: `unread` is the reason then.
function readManagedManifest(dir) {
  const file = path.join(dir, '.guards', 'managed.json');
  const empty = { agents: [], notSetUp: [], claudePermissionsDeny: [], openCodePermissions: [], createdFiles: [], wereEmpty: {}, asWritten: {} };
  let note = null;
  let why = 'This checkout holds no note of what was installed (versions before 1.3.3 kept it out of git)';
  try {
    const text = readOwnText(file);
    if (text !== null) {
      why = `${file}, the note of what was installed, is damaged`;
      const found = JSON.parse(text);
      if (NOTE_LISTS.every((k) => Array.isArray(found[k]))) {
        note = found;
        why = `${file}, the note of what was installed, is empty`;
      }
    }
  } catch (err) {
    if (err.isUnread) return { ...empty, unread: err.reason };
    // damaged
  }
  const below = gitFolderBelowTop(dir) || '';
  const standing = ALL_CODING_AGENTS.filter((a) => checkOfAgent(a, dir, below) !== '');
  const installed = standing.length > 0 || fs.existsSync(path.join(dir, HOOK_FILE));
  if (note && (Array.isArray(note.agents) || NOTE_LISTS.some((k) => note[k].length > 0) || !installed)) {
    const known = (list) => (Array.isArray(list) ? list.filter((a) => ALL_CODING_AGENTS.includes(a)) : []);
    return { wereEmpty: {}, asWritten: {}, ...note, agents: known(note.agents), notSetUp: known(note.notSetUp), old: !Array.isArray(note.agents) };
  }
  if (!installed) return empty;
  let listed = [];
  try {
    listed = parseGuardsFile(readOwnText(path.join(dir, 'GUARDS.md')) ?? CANONICAL_GUARDS_MD).piiRedaction.denyPaths;
  } catch {
    // a policy that does not parse: only the fixed rules can be recognised
  }
  const listIn = (rel, get) => {
    try {
      const found = get(openSettings(path.join(dir, rel), true).value);
      return Array.isArray(found) ? found : [];
    } catch {
      return [];
    }
  };
  const deny = listIn('.claude/settings.json', (s) => s.permissions?.deny);
  const runs = ['', '1.3.6', '1.3.2'].map((was) => ourRun(deny, buildClaudePermissionDenyRules(listed, was)));
  return {
    ...empty,
    claudePermissionsDeny: runs.reduce((most, run) => (run.length > most.length ? run : most)),
    openCodePermissions: ourRun(listIn('.opencode/opencode.json', (s) => s.permissions).map(openCodeRuleKey), legacyOpenCodeRuleKeys(listed)),
    createdFiles: ['.claude/settings.json', '.codex/hooks.json', '.opencode/opencode.json', '.opencode/package.json', '.cursor/hooks.json', '.windsurf/hooks.json', '.gemini/settings.json'],
    old: true,
    guessed: why,
  };
}

// `notSetUp` holds the agents that were asked for and could not be set up, so that doctor and sync do not call the rest the whole.
const noteText = ({ agents, notSetUp, claudePermissionsDeny, openCodePermissions, createdFiles, wereEmpty, asWritten }) => `${JSON.stringify({
  agents, ...(notSetUp.length > 0 ? { notSetUp } : {}), claudePermissionsDeny, openCodePermissions, createdFiles, ...(Object.keys(wereEmpty).length > 0 ? { wereEmpty } : {}), ...(Object.keys(asWritten).length > 0 ? { asWritten } : {}),
}, null, 2)}\n`;

// The rules 1.3.2 and earlier wrote into opencode.json for a list of denied paths, as the keys the note of what was
// installed holds them by.
function legacyOpenCodeRuleKeys(denyPaths) {
  const keys = new Set();
  for (const pat of denyPaths) {
    const clean = pat.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const wide = clean.startsWith('**/') ? `*${clean.slice(2)}` : clean.replace(/\*\*/g, '*');
    for (const resource of pat.startsWith('**/') ? [wide, pat.slice(3)] : [wide]) for (const action of ['read', 'edit']) keys.add(`${action}:${resource}:deny`);
  }
  for (const own of ['GUARDS.md', '*/GUARDS.md', 'guards.lock', '*/guards.lock', '.guards/*', '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks/*', '.codex/*', '.opencode/*']) keys.add(`edit:${own}:deny`);
  return [...keys];
}

// opencode.json without the rules that 1.3.2 and earlier put there, or null when it holds none. `text` is null when nothing
// of the user's is left in a file we made. OpenCode reads this file with comments in it.
function withoutManagedOpenCodeRules(file, note) {
  if (note.openCodePermissions.length === 0) return null;
  const opened = openSettings(file, true);
  const rules = opened.value.permissions;
  if (!Array.isArray(rules)) return null;
  const ours = new Set(note.openCodePermissions);
  const kept = rules.filter((r) => !ours.has(openCodeRuleKey(r)));
  if (kept.length === rules.length) return null;
  const { permissions, ...rest } = opened.value;
  const next = kept.length > 0 ? { ...opened.value, permissions: kept } : rest;
  const empty = note.createdFiles.includes('.opencode/opencode.json') && isDeepStrictEqual(next, next.$schema === 'https://opencode.ai/config.json' ? { $schema: next.$schema } : {});
  return { file, text: empty ? null : settingsText(opened, next), gone: rules.filter((r) => ours.has(openCodeRuleKey(r))).map(openCodeRuleKey) };
}

function detectExistingOptionalAgents(dir) {
  const detected = [];
  const checks = [
    ['cursor', ['.cursor', '.cursorignore', '.cursorrules']],
    ['windsurf', ['.windsurf', '.codeiumignore', '.windsurfrules']],
    ['cline', ['.clinerules', '.clineignore']],
    ['roo', ['.roo', '.rooignore', '.roorules']],
    ['gemini', ['.gemini', '.geminiignore', 'GEMINI.md']],
    ['antigravity', ['.agents/hooks.json', '.agents/rules', '.agents/workflows', '.agent/rules', '.agent/workflows']],
    ['copilot', ['.github/hooks', '.github/copilot-instructions.md']],
    ['aider', ['.aider.conf.yml', '.aiderignore']],
    ['goose', ['.goosehints', '.gooseignore']],
    ['continue', ['.continue', '.continueignore']],
  ];
  for (const [name, markers] of checks) {
    if (markers.some((m) => fs.existsSync(path.join(dir, m)))) {
      detected.push(name);
    }
  }
  return detected;
}

// The agents on this computer that have a hook of their own, told by the folder each keeps in the home folder, by its program, or by its extension for VS Code.
// A project is set up for them as well. Somebody who works in Antigravity or Cursor would otherwise get nothing for it, and take the file for a guard there.
function agentsOnThisComputer() {
  const home = os.homedir();
  if (!home) return []; // some services start with an empty HOME
  const has = (...places) => places.some((place) => fs.existsSync(path.join(home, place)));
  const onPath = (...programs) => (process.env.PATH || '').split(path.delimiter).some((folder) => folder && programs.some((name) => ['', ...(process.platform === 'win32' ? ['.cmd', '.exe'] : [])].some((end) => fs.existsSync(path.join(folder, `${name}${end}`)))));
  const extensions = ['.vscode/extensions', '.vscode-server/extensions'].flatMap((place) => {
    try {
      return fs.readdirSync(path.join(home, place));
    } catch {
      return []; // VS Code is not here
    }
  });
  const extension = (start) => extensions.some((name) => name.toLowerCase().startsWith(start));
  return [
    ['antigravity', has('.gemini/antigravity', '.gemini/antigravity-cli') || onPath('agy', 'antigravity')],
    ['cline', has('.cline') || extension('saoudrizwan.claude-dev-')],
    ['copilot', has('.copilot') || onPath('copilot') || extension('github.copilot-')],
    ['cursor', has('.cursor') || onPath('cursor', 'cursor-agent')],
    ['gemini', has('.gemini/settings.json') || onPath('gemini')],
  ].filter(([, isHere]) => isHere).map(([name]) => name);
}

function detectAllExistingAgents(dir) {
  const coreChecks = [
    ['claude', ['.claude', 'CLAUDE.md']],
    ['codex', ['.codex']],
    ['opencode', ['.opencode', 'opencode.json']],
  ];
  const out = [];
  for (const [name, markers] of coreChecks) {
    if (markers.some((m) => fs.existsSync(path.join(dir, m)))) out.push(name);
  }
  out.push(...detectExistingOptionalAgents(dir));
  return out;
}

// Agent settings in the home folder count in every project, while the hook they name exists only there.
function refuseHomeFolder(dir) {
  if (!os.homedir()) return; // some services start with an empty HOME
  const real = (p) => (fs.existsSync(p) ? fs.realpathSync.native(p) : path.resolve(p));
  const rel = path.relative(real(dir), real(os.homedir()));
  if (rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) return;
  console.error(`${dir} is your home folder or holds it. Agent settings there count in every project, and Claude Code would then refuse every call outside it. Nothing was written. Run this inside a repository, or name one with --dir.`);
  process.exit(1);
}

// What `git rev-parse` says, or null where git has no answer. Only the line end goes: a folder name may end in a space.
function askGit(cwd, ...args) {
  try {
    return execFileSync('git', ['rev-parse', ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).replace(/\r?\n$/, '');
  } catch {
    return null;
  }
}

function gitTopLevel(dir) {
  try {
    return fs.realpathSync.native(askGit(dir, '--show-toplevel'));
  } catch {
    return '';
  }
}

// Where a folder lies below the top of its repository: '' at the top, 'packages/api' below it, null outside a repository.
// Git answers this itself, so two spellings of one path (a short name on Windows, a symlink) cannot disagree.
function gitFolderBelowTop(dir) {
  return askGit(dir, '--show-prefix')?.replace(/\/+$/, '') ?? null;
}

// An agent started at the top of a repository reads the settings there, and never the ones in a folder below.
function refuseSubfolder(dir, args) {
  let there = path.resolve(dir);
  while (!fs.existsSync(there) && path.dirname(there) !== there) there = path.dirname(there);
  const stop = (why) => {
    console.error(`${dir} ${why}`);
    process.exit(1);
  };
  if (/[\u0000-\u001f]/.test(path.resolve(dir))) stop('has a line break or another control character in its path, which a settings file and a git hook cannot carry. Nothing was written.');
  if (process.platform !== 'win32' && path.resolve(dir).includes('\\')) stop('has a backslash in its path, and Node cannot start a program from such a folder. Nothing was written.');
  if (askGit(there, '--is-bare-repository') === 'true') stop('is a bare repository, which has no files for an agent to open. Nothing was written. Run this in a checkout of it.');
  if (askGit(there, '--is-inside-git-dir') === 'true') stop('is inside the .git folder of a repository. Nothing was written. Run this at the top of the repository.');
  const below = gitFolderBelowTop(there);
  if (below === null) {
    const said = spawnSync('git', ['rev-parse', '--git-dir'], { cwd: there, encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' } }).stderr || '';
    if (said.includes('dubious ownership')) stop(`is in a repository that belongs to another user, and git will not open it. Nothing was written. Run this as that user, or do what git asks for:\n${said.trim()}`);
    return; // not in a repository
  }
  if ((below === '' && there === path.resolve(dir)) || args.includes('--subfolder')) return;
  const top = gitTopLevel(there);
  folderOrExit(dir);
  stop(`is a folder inside the repository at ${top}. An agent started at the top of that repository would not see a check installed here, and could read the files it lists. Nothing was written. Run this at the top (a GUARDS.md in this folder can still add stricter rules for it), or pass --subfolder to install here all the same.`);
}

// The names people know the agents by, for the messages a person reads.
const AGENT_NAMES = {
  claude: 'Claude Code', codex: 'Codex', opencode: 'OpenCode', cursor: 'Cursor', copilot: 'GitHub Copilot', cline: 'Cline', windsurf: 'Windsurf',
  gemini: 'Gemini CLI', antigravity: 'Antigravity', roo: 'Roo Code', continue: 'Continue', goose: 'Goose', aider: 'Aider',
};
// These have no hook of their own that could refuse a call; they get an ignore file and a line of instructions.
const AGENTS_WITHOUT_HOOK = ['roo', 'continue', 'goose', 'aider'];
const inWords = (list) => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`);

// What Codex has on record for our check on this computer: 'approved', 'changed' since a person approved it, 'off', or 'waiting'. A hook of
// a project runs there only after that approval. Codex 0.180 keeps it in its own settings, under the place of the file and the order in it,
// with a sum of the hook as it reads it.
function codexApproval(dir, below) {
  const file = path.join(dir, AGENT_FILES.codex[0]);
  const answers = [];
  try {
    const lines = (fs.readFileSync(path.join(codexHome(), 'config.toml'), 'utf8')).split(/\r?\n/).map((line) => line.trim());
    const places = [...new Set([file, realPlace(file)])];
    (openSettings(file, agentComments('codex')).value.hooks?.PreToolUse || []).forEach((group, g) => (group?.hooks || []).forEach((hook, h) => {
      if (whoseHook(hook, 'codex', dir, below) !== 'ours') return;
      const heads = places.flatMap((at) => [`[hooks.state.${JSON.stringify(`${at}:pre_tool_use:${g}:${h}`)}]`, `[hooks.state.'${at}:pre_tool_use:${g}:${h}']`]);
      const from = lines.findIndex((line) => heads.includes(line));
      if (from === -1) return;
      const to = lines.findIndex((line, i) => i > from && line.startsWith('['));
      const held = lines.slice(from + 1, to === -1 ? undefined : to);
      const command = (process.platform === 'win32' && hook.commandWindows) || hook.command;
      const read = { async: false, command, ...(hook.onFailure ? { onFailure: hook.onFailure } : {}), timeout: hook.timeout ?? 600, type: 'command' };
      const sum = createHash('sha256').update(JSON.stringify({ event_name: 'pre_tool_use', hooks: [read], matcher: group.matcher })).digest('hex');
      answers.push(held.some((line) => /^enabled\s*=\s*false\b/.test(line)) ? 'off' : held.some((line) => line.includes(`sha256:${sum}`)) ? 'approved' : 'changed');
    }));
  } catch {
    // no settings of Codex here, or none of ours in the project
  }
  return answers[0] || 'waiting';
}

const CODEX_APPROVAL = 'Start codex in this folder, trust the project, then open /hooks and approve this hook. Until you do, Codex skips it, with --yolo too, and codex exec does not say so.';

// ---------------------------------------------------------------------------
// Git hooks
// ---------------------------------------------------------------------------

const GIT_HOOKS = [
  { file: 'pre-commit', mark: '# guards-md:git-pre-commit', args: '--agent git-pre-commit' },
  { file: 'commit-msg', mark: '# guards-md:git-commit-msg', args: '--agent git-commit-msg "$1"' },
];

// core.hooksPath and the settings file it comes from, or null when it is not set.
function hooksPathSetting(top) {
  try {
    const said = execFileSync('git', ['config', '--show-scope', '--get', 'core.hooksPath'], { cwd: top, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).replace(/\r?\n$/, '');
    return { scope: said.split('\t', 1)[0], value: said.slice(said.indexOf('\t') + 1) };
  } catch {
    return null;
  }
}

// The folder git reads this repository's hooks from, or null outside a repository. `own` is false for a folder that other
// repositories share: nothing may be written there. `skip` says why no hook can be put in at all.
function locateGitHooks(dir) {
  const top = realPlace(askGit(dir, '--show-toplevel') || dir);
  const said = askGit(top, '--git-path', 'hooks'); // asked from the top: a relative core.hooksPath starts there
  if (!said) return null;
  const setting = hooksPathSetting(top);
  const raw = realPlace(path.resolve(top, said));
  // Husky points git at a folder named _ and writes that folder again on every install; its users' own hooks are one level up.
  const husky = path.basename(raw) === '_' && ['h', 'husky.sh'].some((f) => fs.existsSync(path.join(raw, f)));
  const folder = husky || (path.basename(raw) === '_' && path.basename(path.dirname(raw)) === '.husky') ? path.dirname(raw) : raw;
  const common = realPlace(path.resolve(top, askGit(top, '--git-common-dir') || '.git'));
  const everywhere = Boolean(setting) && ['global', 'system'].includes(setting.scope);
  let skip = '';
  if (setting && setting.value === '') skip = 'git config core.hooksPath is set to nothing, so git runs no hooks in this repository';
  else if (!setting && fs.existsSync(path.join(top, '.husky'))) skip = 'this project uses Husky, and Husky has not run in this clone yet. Run npm install first, then this again';
  return { top, folder, raw, husky: folder !== raw, own: !everywhere && (isInside(top, folder) || isInside(common, folder)), inCommon: isInside(common, folder), skip };
}

// The name the note of what was installed has for a git hook. Git gives every folder by its full path, and ours may have been given
// by a short name (Windows) or through a link. The note is committed, so a worktree keeps the hooks under the same name.
const gitHookName = (at, file) => (isInside(at.top, file) ? path.relative(at.top, file).split(path.sep).join('/') : `.git/hooks/${path.basename(file)}`);

// A path in a command is one argument, even when the folder name contains spaces or a quote.
function commandWithPath(command, file, after = '') {
  if (process.platform !== 'win32') {
    const arg = /^[\w@%+=:,./-]+$/.test(file) ? file : "'" + file.replaceAll("'", "'\\''") + "'";
    return command + ' ' + arg + after;
  }
  if (/^[\w.:/\\-]+$/.test(file)) return command + ' ' + file + after;
  const quoted = command + ' "' + file + '"' + after;
  // PowerShell expands dollars and backticks inside double quotes. cmd.exe needs the double quotes.
  if (!/[$`]/.test(file)) return quoted;
  return "PowerShell: " + command + " '" + file.replaceAll("'", "''") + "'" + after + "\n    cmd.exe: " + quoted;
}

const hookFromTop = (below) => `${below ? `${below}/` : ''}${HOOK_FILE}`;

// One shell line that finds the hook from the repository the commit is made in, so that a worktree checks its own files, a moved
// repository keeps working, and a branch without .guards can still commit.
function gitHookLine(below, hook) {
  return `g="$(git rev-parse --show-toplevel)/${hookFromTop(below).replace(/[\\"$`]/g, '\\$&')}"; if [ -f "$g" ]; then command -v node >/dev/null 2>&1 || { echo "GUARDS.md: this commit is checked with Node 18 or newer, and there is no Node on the PATH of the program that started git." >&2; exit 1; }; node "$g" ${hook.args} || exit 1; fi ${hook.mark}`;
}

const sameFile = (a, b) => {
  try {
    const [x, y] = [fs.statSync(a), fs.statSync(b)];
    return x.ino === y.ino && x.dev === y.dev;
  } catch {
    return false;
  }
};

// What a line in a git hook is to the check installed in `dir`: 'ours', 'dead' for a line of ours whose hook file is gone,
// 'stray' for the line of a folder that is not in this checkout, or ''. The mark alone does not make a line ours: another folder of the
// repository can have one too. In a hooks folder that other repositories share, today's line is everybody's.
function whoseGitLine(line, hook, dir, below, at) {
  if (!line.trimEnd().endsWith(hook.mark)) return '';
  const fromTop = /"\$\(git rev-parse --show-toplevel\)\/((?:[^"\\]|\\.)*)"/.exec(line)?.[1].replace(/\\([\\"$`])/g, '$1');
  if (fromTop !== undefined) {
    if (fromTop === hookFromTop(below)) return at.own ? 'ours' : 'shared';
    return at.own && !fs.existsSync(path.join(at.top, fromTop)) ? 'stray' : '';
  }
  const named = /^\s*node "((?:[^"\\]|\\.)*)" --agent /.exec(line)?.[1].replace(/\\([\\"])/g, '$1');
  if (named === undefined) return '';
  if (sameFile(named, path.join(dir, HOOK_FILE)) || realPlace(named) === realPlace(path.join(dir, HOOK_FILE))) return 'ours';
  if (fs.existsSync(named)) return '';
  return at.own ? 'ours' : 'dead';
}

// Why a hook file that is there already is not ours to edit, or '' when it is a shell script somebody keeps by hand.
// `by` says whose file it is where that changes what a person has to add by hand.
function whyNotEditGitHook(file, husky) {
  let found;
  try {
    found = fs.lstatSync(file);
  } catch {
    try {
      refuseUnwritable(file);
    } catch (err) {
      return { why: err.reason || err.message };
    }
    return { why: '' }; // no such file yet
  }
  if (found.isSymbolicLink()) return { why: 'it is a link to another file, which may belong to other repositories' };
  if (!found.isFile()) return { why: 'it is not a file' };
  let text;
  try {
    text = readOwnText(file);
    refuseUnwritable(file);
  } catch (err) {
    return { why: err.reason || err.message };
  }
  const known = [
    [/^#.*generated by pre-commit/im, 'pre-commit writes this file itself; use the hooks this project offers to .pre-commit-config.yaml'],
    [/generated by prek/i, 'prek writes this file itself; use the hooks this project offers to .pre-commit-config.yaml'],
    [/lefthook/i, 'lefthook writes this file itself; add the check to lefthook.yml', 'lefthook'],
    [/SKIP_SIMPLE_GIT_HOOKS/, 'simple-git-hooks writes this file itself; add the check to "simple-git-hooks" in package.json'],
    [/^# husky\s*$/m, 'Husky 4 writes this file itself; add the check to "husky" in package.json'],
  ].find(([mark]) => mark.test(text));
  if (known) return { why: known[1], by: known[2] };
  if (husky) return { why: '' }; // Husky runs these files with sh, with or without a first line, executable or not
  const first = text.split('\n', 1)[0];
  if (text.trim() && !first.startsWith('#!')) return { why: 'its first line does not name a shell' };
  if (text.trim() && !/\b(?:ba|da|z|k)?sh\b/.test(first)) return { why: `it is not a shell script (${first.slice(0, 60).trim()})`, by: 'program' };
  if (process.platform !== 'win32' && (found.mode & 0o111) === 0) return { why: 'it is not executable, so git does not run it (make it executable with chmod +x, then run this again)' };
  return { why: '' };
}

// The hook with our line in it. It goes first, after the lines that only set the shell up: a user's hook may end in `exit 0` or
// `exec`, and a check behind that is printed and not obeyed. Where our line stands already it stays, so that a person can move it.
function putGitHookLine(text, line, whose) {
  if (!text || !text.trim()) return `#!/usr/bin/env sh\n${line}\n${text || ''}`;
  const all = text.split('\n');
  const standing = all.findIndex((l) => l.trimEnd() === line);
  const lines = all.filter((l, i) => i === standing || whose(l) !== 'ours');
  if (standing !== -1) return lines.join('\n');
  let at = lines[0]?.startsWith('#!') ? 1 : 0;
  while (at < lines.length && /^\s*(?:#.*|set\s+[-+][-+\w\s]*|\.\s+"\$\(dirname\s[^)]*\)\/_\/husky\.sh"\s*)?$/.test(lines[at]) && lines.slice(at + 1).some((l) => l.trim() !== '')) at += 1;
  while (at > 1 && lines[at - 1].trim() === '') at -= 1;
  lines.splice(at, 0, line);
  return lines.join('\n');
}

// The settings of the tools that write git's hooks themselves. The check is added there by hand.
const HOOK_MANAGERS = ['lefthook.yml', 'lefthook.yaml', '.lefthook.yml', '.lefthook.yaml', '.config/lefthook.yml', '.config/lefthook.yaml', 'lefthook-local.yml', '.pre-commit-config.yaml', '.pre-commit-config.yml', 'package.json', '.simple-git-hooks.json', '.huskyrc', '.huskyrc.json'];
function inHookManager(top, hook) {
  const [flag] = hook.args.split(' "');
  return HOOK_MANAGERS.map((rel) => path.join(top, rel)).find((file) => {
    try {
      const text = readOwnText(file) || '';
      return (text.includes('deny-paths-hook.mjs') && text.includes(flag)) || new RegExp(`guards-md(?:-py)?[ -]${hook.file}`).test(text);
    } catch {
      return false;
    }
  });
}

// Where the commit check stands in this checkout, file by file.
function gitCheckOf(dir, below) {
  const at = locateGitHooks(dir);
  if (!at) return { at, files: [], missing: [], stray: [], dead: [] };
  const files = [];
  const missing = [];
  const stray = [];
  const dead = [];
  for (const hook of GIT_HOOKS) {
    let has = false;
    for (const file of new Set([path.join(at.folder, hook.file), path.join(at.raw, hook.file)])) {
      let text = null;
      try {
        text = readOwnText(file);
      } catch {
        // not a text file: nothing of ours in it
      }
      for (const line of (text || '').split('\n')) {
        const whose = whoseGitLine(line, hook, dir, below, at);
        if (whose === 'ours' || whose === 'shared') has = has || file;
        if (whose === 'dead') dead.push(file);
        if (whose === 'stray') stray.push([file, /"\$\(git rev-parse --show-toplevel\)\/((?:[^"\\]|\\.)*)"/.exec(line)[1]]);
      }
    }
    has = has || inHookManager(at.top, hook);
    if (has) files.push(has);
    else missing.push(path.join(at.folder, hook.file));
  }
  return { at, files: files.length > 0 ? files : [], missing: files.length > 0 ? missing : [], stray, dead };
}

// ---------------------------------------------------------------------------
// Setting an agent up
// ---------------------------------------------------------------------------

function openCodePlugin(hook) {
  return `// Written by guards-md, and written again by its sync: put code of your own into a file beside this one.
// Copyright 2026 Framers Lab, Inc. SPDX-License-Identifier: Apache-2.0. Keep this line when you copy the file; you need no separate licence file.
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HOOK_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '${hook}');

// Asks the hook before a tool runs. A refusal, and a check that cannot run, both stop the call.
function check(tool, args) {
  const asked = spawnSync('node', [HOOK_PATH, '--agent', 'opencode', '--event', 'pre'], {
    input: JSON.stringify({ tool_name: tool, tool_input: args || {} }),
    encoding: 'utf8',
  });
  if (asked.status === 0) return;
  throw new Error((asked.stderr || '').trim() || \`GUARDS.md: the check could not run (\${asked.error?.message || \`exit \${asked.status}\`}). It needs Node 18 or newer on the PATH.\`);
}

// OpenCode 1 (1.18.29 and newer) calls server(), OpenCode 2 calls setup().
export default {
  id: 'guards-md',
  async server() {
    return { 'tool.execute.before': async (input, output) => check(input.tool, output.args) };
  },
  async setup(ctx) {
    await ctx.tool.hook('execute.before', (event) => check(event.tool, event.input));
  },
};
`;
}

const CLINE_COMMAND = `node ${HOOK_FILE} --agent cline --event pre`;
const CLINE_SCRIPT = [
  '#!/usr/bin/env sh',
  '# guards-md managed Cline PreToolUse hook',
  '# Found from where this file stands, so a second copy of the repository runs its own hook.',
  'ROOT="$(cd "$(dirname "$0")/../.." && pwd)"',
  'exec node "$ROOT/.guards/deny-paths-hook.mjs" --agent cline --event pre',
  '',
].join('\n');
// The earlier Cline script named the check by its full path. An extra comment in either script belongs to the user.
const ourClineScript = (dir, text) => sameLines(text, CLINE_SCRIPT) || sameLines(text, [
  '#!/usr/bin/env sh',
  '# guards-md managed Cline PreToolUse hook',
  'ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"',
  'exec node "' + path.join(dir, HOOK_FILE) + '" --agent cline --event pre',
  '',
].join('\n'));

const oldPlugin = '.opencode/plugins/guards-md-deny-paths.mjs';
const pluginFor = (dir) => openCodePlugin(path.relative(realPlace(path.join(dir, '.opencode/plugins')), realPlace(path.join(dir, HOOK_FILE))).split(path.sep).join('/'));
// Through 1.3.2 the OpenCode plugin was the same in every repository.
const ourPlugin = (dir, text) => sameLines(text, pluginFor(dir))
  || createHash('sha256').update(text.replace(/\r\n/g, '\n')).digest('hex') === '47bfb68df49360f6e99ddce7c90a7c6a9ba0d9be0f82d702bc3deba75c402498';

const AIDER_COMMAND = `node ${HOOK_FILE} --agent aider-lint`;
const AIDER_BLOCK = `${IGNORE_START}\nread:\n  - GUARDS.md\nlint-cmd: "${AIDER_COMMAND}"\n${IGNORE_END}\n`;
const AIDER_LINES = AIDER_BLOCK.split('\n');
// What a person put between our marks there. An own entry belongs under our read:, since a second read: would replace the first.
const isOwnAiderLine = (line) => line.trim() !== '' && !AIDER_LINES.some((l) => l.trim() === line.trim().replaceAll("'", '"'));
const aiderLines = (text, at) => (at ? text.slice(at.from, at.to).split(/(?<=\n)/) : []);
function withoutAiderBlock(text, at) {
  const lines = aiderLines(text, at);
  if (!lines.some(isOwnAiderLine)) return withoutAddedLines(text, at);
  const entryFollows = (i) => /^\s*- /.test(lines.slice(i + 1).find((l) => isOwnAiderLine(l) && !l.trim().startsWith('#')) || '');
  return text.slice(0, at.from) + lines.filter((l, i) => isOwnAiderLine(l) || (l.trim() === 'read:' && entryFollows(i))).join('') + text.slice(at.to);
}
// A second `read:` or `lint-cmd:` key would replace the user's own when Aider reads the file.
const setsAiderKeys = (text) => /^["']?(?:read|lint-cmd)["']?\s*:/m.test(text);
// What is gone from the Aider settings of what we put there, and what to do: null where nothing is, and where the person was told at the start what
// to add to settings of their own.
function aiderLacks(text) {
  const at = findBlock(text, IGNORE_START, IGNORE_END);
  const block = aiderLines(text, at);
  const theirs = withoutAddedLines(text, at);
  const hasOwn = block.some(isOwnAiderLine);
  if (!hasOwn && (theirs.includes('deny-paths-hook.mjs') || setsAiderKeys(theirs))) return null;
  const lacks = [['GUARDS.md', 'no GUARDS.md under read', 'put GUARDS.md under read'], [AIDER_COMMAND, 'no lint-cmd that starts the check', `set lint-cmd to "${AIDER_COMMAND}" or call that from your own lint command`]]
    .filter(([entry]) => !block.some((l) => !l.trim().startsWith('#') && l.includes(entry)));
  if (lacks.length === 0) return null;
  return {
    reason: `${AGENT_FILES.aider[0]} has ${lacks.map(([, what]) => what).join(' and ')}`,
    todo: hasOwn ? `There are lines of your own between the marks of guards-md, so do this by hand: ${lacks.map(([, , todo]) => todo).join(', and ')}` : PUT_BACK,
  };
}
const GOOSE_LINE = '<!-- guards-md:managed --> Follow deterministic policy rules in GUARDS.md.';
const ROO_RULE = '<!-- guards-md:managed -->\n# GUARDS.md Enforcement\n\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`. Never read or print secrets matching `deny_paths`.\n';
const CONTINUE_RULE = '---\nname: GUARDS.md Policy\nalwaysApply: true\n---\n\n<!-- guards-md:managed -->\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`.\n';

// One settings file with our entries in it. `change` gets a copy of what it says and returns what it should say.
function planSettings(ctx, agent, change, made = {}) {
  const file = path.join(ctx.dir, AGENT_FILES[agent][0]);
  const opened = openSettings(file, agentComments(agent));
  const at = (holder, key, kind) => settingAt(opened, holder, key, kind);
  const wanted = change(structuredClone(opened.text === null ? made : opened.value), at, (h) => whoseHook(h, agent, ctx.dir, ctx.below));
  const were = emptyParts(opened.value);
  const filled = opened.text !== null && !opened.root ? [''] : were.filter((p) => !emptyParts(wanted).includes(p));
  const rel = AGENT_FILES[agent][0];
  // What an earlier run noted of a place stays, since that is how the person had it, until the place itself is taken out of the file.
  const stands = (name) => Boolean(opened.root && partAt(opened.root, name));
  const had = (ctx.note.wereEmpty[rel] || []).filter(stands);
  const written = Object.entries(ctx.note.asWritten[rel] || {}).filter(([name]) => stands(name));
  const shapes = Object.entries(shapesIn(opened, wanted, filled)).filter(([name]) => !had.includes(name));
  return {
    writes: [[file, settingsText(opened, wanted)]],
    settings: wanted,
    wereEmpty: { [rel]: [...new Set([...had, ...filled])] },
    asWritten: { [rel]: Object.fromEntries([...shapes, ...written]) },
  };
}

// How the empty places that we fill were written, where that was not the plain {} or [] that stays when our part goes: null, { }, a blank file.
const partAt = (root, name) => {
  const [outer, ...inner] = name.split('.');
  const node = name === '' ? root : root.parts?.findLast((p) => p.key === outer)?.node;
  return inner.length > 0 ? node?.parts?.findLast((p) => p.key === inner.join('.'))?.node : node;
};
function shapesIn({ text, root }, wanted, filled) {
  if (text === null) return {};
  if (!root) return text === '' ? {} : { '': text };
  const places = filled.map((name) => [name, partAt(root, name), name.split('.').reduce((v, k) => v?.[k], wanted)]);
  if (root.parts.length === 0) places.push(['', root, wanted]);
  return Object.fromEntries(places.map(([name, node, now]) => [name, node ? text.slice(node.start, node.end) : '', Array.isArray(now) ? '[]' : '{}'])
    .filter(([, was, plain]) => was !== plain && EMPTY_SHAPE.test(was)));
}
const EMPTY_SHAPE = /^(?:\{\s*\}|\[\s*\]|null)$/;
function withShapes(text, shapes = {}) {
  let next = text;
  for (const [name, shape] of Object.entries(shapes)) {
    const node = partAt(parseJsonPlaces(next), name);
    if (node?.parts?.length === 0 && EMPTY_SHAPE.test(shape)) next = `${next.slice(0, node.start)}${shape}${next.slice(node.end)}`;
  }
  return next;
}

// The empty lists and objects in a settings file, two levels deep, as 'permissions.deny'. null counts as one.
const emptyParts = (value, before = '') => Object.entries(value).flatMap(([k, v]) => {
  if (v === null) return [before + k];
  if (typeof v !== 'object') return [];
  if (Object.keys(v).length === 0) return [before + k];
  return Array.isArray(v) || before ? [] : emptyParts(v, `${k}.`);
});

// A rules file that is ours as a whole. One of the same name that somebody wrote by hand stays.
function planRuleFile(ctx, agent, text) {
  const file = path.join(ctx.dir, AGENT_FILES[agent][0]);
  const now = readOwnText(file);
  if (now !== null && !sameLines(now, text)) return { writes: [], byHand: [changedByHand(ctx.here(file))] };
  return { writes: [[file, text]] };
}

// What each agent gets: the files to write, `null` for one that goes, and what the note has to remember. Nothing is written here.
const PLANS = {
  claude(ctx) {
    let rules;
    let gone;
    const plan = planSettings(ctx, 'claude', (settings, at, whose) => {
      const permissions = at(settings, 'permissions', 'object');
      const deny = at(permissions, 'deny', 'list');
      const before = new Set(ctx.note.claudePermissionsDeny);
      const theirs = deny.filter((r) => !before.has(r));
      rules = buildClaudePermissionDenyRules(ctx.closed, '', ctx.folders).filter((r) => before.has(r) || !theirs.includes(r));
      gone = deny.filter((r) => before.has(r) && !rules.includes(r));
      const hooks = at(settings, 'hooks', 'object');
      return {
        ...settings,
        permissions: { ...permissions, deny: arrangeClaudeRules(deny, rules, theirs) },
        hooks: {
          ...hooks,
          // onFailure: a hook that cannot start or runs out of time refuses the call too (Claude Code 2.1.295; older ones skip the key).
          PreToolUse: withOurHook(at(hooks, 'PreToolUse', 'list'), whose, { matcher: CLAUDE_MATCHER, oldMatchers: OLD_CLAUDE_MATCHERS, hook: { type: 'command', command: CLAUDE_COMMAND, onFailure: 'block' } }),
        },
      };
    });
    return { ...plan, gone, note: { claudePermissionsDeny: rules } };
  },
  codex(ctx) {
    return planSettings(ctx, 'codex', (settings, at, whose) => {
      const hooks = at(settings, 'hooks', 'object');
      const groups = at(hooks, 'PreToolUse', 'list');
      const command = codexCommand(ctx.below);
      // A person's approval in Codex holds for exactly this entry. While what 1.3.2 wrote still works, sync leaves it alone.
      if (ctx.refresh && groups.some((g) => Array.isArray(g?.hooks) && g.hooks.some((h) => h?.command === command))) return settings;
      // onFailure: a hook that cannot start refuses the call too (Codex 0.175; older ones skip the key).
      const hook = { type: 'command', command, commandWindows: codexWindowsCommand(ctx.below, ctx.inGit), onFailure: 'block' };
      return { ...settings, hooks: { ...hooks, PreToolUse: withOurHook(groups, whose, { matcher: CODEX_MATCHER, hook }) } };
    });
  },
  opencode(ctx) {
    const root = path.join(ctx.dir, '.opencode');
    const plugin = path.join(ctx.dir, AGENT_FILES.opencode[0]);
    const now = readOwnText(plugin);
    if (now !== null && !now.includes(HOOK_FILE)) throw new LeaveAlone(plugin, 'it is not the plugin this tool writes. Move it away and run this again');
    if (now !== null && !ourPlugin(ctx.dir, now)) return { writes: [], byHand: [changedByHand(ctx.here(plugin))] };
    const old = path.join(ctx.dir, oldPlugin);
    const previous = readOwnText(old);
    const removeOld = previous !== null && ourPlugin(ctx.dir, previous);
    const pkg = path.join(root, 'package.json');
    // 1.3.2 and earlier also wrote OpenCode 2 permission rules into opencode.json. OpenCode 1 does not start with those.
    const cleaned = withoutManagedOpenCodeRules(path.join(root, 'opencode.json'), ctx.note);
    return {
      writes: [
        ...(fs.existsSync(pkg) ? [] : [[pkg, OPENCODE_PACKAGE]]),
        [plugin, pluginFor(ctx.dir)],
        ...(removeOld ? [[old, null]] : []),
        ...(cleaned ? [[cleaned.file, cleaned.text]] : []),
      ],
      byHand: previous !== null && !removeOld ? [changedByHand(oldPlugin)] : [],
      gone: cleaned ? cleaned.gone : [],
      note: { openCodePermissions: [] },
    };
  },
  cursor(ctx) {
    return planSettings(ctx, 'cursor', (settings, at, whose) => {
      const hooks = { ...at(settings, 'hooks', 'object') };
      // 1.3.2 and earlier wrote an entry for beforeFileEdit, an event Cursor does not have.
      const edits = Array.isArray(hooks.beforeFileEdit) ? hooks.beforeFileEdit.filter((h) => whose(h) !== 'ours') : [];
      if (edits.length < (hooks.beforeFileEdit?.length || 0)) {
        if (edits.length > 0) hooks.beforeFileEdit = edits;
        else delete hooks.beforeFileEdit;
      }
      // failClosed: a hook that cannot start or runs out of time refuses the call too.
      const ours = HOOK_EVENTS.cursor.map((event) => [event, withOurEntry(at(hooks, event, 'list'), whose, { command: plainCommand('cursor'), failClosed: true })]);
      return { ...settings, hooks: { ...hooks, ...Object.fromEntries(ours) } };
    }, { version: 1 });
  },
  windsurf(ctx) {
    return planSettings(ctx, 'windsurf', (settings, at, whose) => {
      const hooks = at(settings, 'hooks', 'object');
      const ours = HOOK_EVENTS.windsurf.map((event) => [event, withOurEntry(at(hooks, event, 'list'), whose, { command: plainCommand('windsurf'), show_output: true })]);
      return { ...settings, hooks: { ...hooks, ...Object.fromEntries(ours) } };
    });
  },
  gemini(ctx) {
    return planSettings(ctx, 'gemini', (settings, at, whose) => {
      const hooks = at(settings, 'hooks', 'object');
      const group = (event, when) => withOurHook(at(hooks, event, 'list'), whose, { matcher: '.*', hook: { name: `guards-md-${when}`, type: 'command', command: plainCommand('gemini', when) } });
      return { ...settings, hooks: { ...hooks, BeforeTool: group('BeforeTool', 'pre'), AfterTool: group('AfterTool', 'post') } };
    });
  },
  copilot(ctx) {
    return planSettings(ctx, 'copilot', (settings, at, whose) => {
      const hooks = at(settings, 'hooks', 'object');
      const command = plainCommand('copilot');
      return { ...settings, hooks: { ...hooks, preToolUse: withOurEntry(at(hooks, 'preToolUse', 'list'), whose, { type: 'command', bash: command, powershell: command, timeoutSec: 30 }) } };
    }, { version: 1 });
  },
  antigravity(ctx) {
    return planSettings(ctx, 'antigravity', (settings, at, whose) => {
      const ours = at(settings, 'guards-md', 'object');
      const hook = { type: 'command', command: ANTIGRAVITY_COMMAND };
      return { ...settings, 'guards-md': { ...ours, PreToolUse: withOurHook(at(ours, 'PreToolUse', 'list'), whose, { matcher: ANTIGRAVITY_MATCHER, hook }) } };
    });
  },
  cline(ctx) {
    const file = path.join(ctx.dir, AGENT_FILES.cline[0]);
    const now = readOwnText(file);
    if (now === null || ourClineScript(ctx.dir, now)) return { writes: [[file, CLINE_SCRIPT, 0o755]] };
    if (now.includes(HOOK_FILE)) return { writes: [], byHand: [changedByHand(ctx.here(file))] }; // the user's own script, which starts our hook as well
    throw new LeaveAlone(file, `it is your own script. To have it check as well, start this from it: ${CLINE_COMMAND}`);
  },
  roo: (ctx) => planRuleFile(ctx, 'roo', ROO_RULE),
  continue: (ctx) => planRuleFile(ctx, 'continue', CONTINUE_RULE),
  aider(ctx) {
    const file = path.join(ctx.dir, AGENT_FILES.aider[0]);
    const text = readOwnText(file) || '';
    const at = findBlock(text, IGNORE_START, IGNORE_END);
    if (aiderLines(text, at).some(isOwnAiderLine)) return { writes: [], lacks: aiderLacks(text) };
    const theirs = withoutAddedLines(text, at);
    if (theirs.includes('deny-paths-hook.mjs')) return { writes: at ? [[file, theirs]] : [] };
    if (setsAiderKeys(theirs)) {
      return { writes: at ? [[file, theirs]] : [], byHand: [`${ctx.here(file)} already sets read or lint-cmd, so it is left as it is. To add the check by hand: put GUARDS.md under read, and set lint-cmd to "${AIDER_COMMAND}" or call that from your own lint command.`] };
    }
    const ours = withLineEndsOf(text, AIDER_BLOCK);
    const next = at && at.to < text.length ? text.slice(0, at.from) + ours + text.slice(at.to) : appendLines(theirs, ours);
    return { writes: [[file, next]] };
  },
  goose(ctx) {
    const file = path.join(ctx.dir, AGENT_FILES.goose[0]);
    const text = readOwnText(file) || '';
    return { writes: text.includes('GUARDS.md') ? [] : [[file, appendLines(text, withLineEndsOf(text, GOOSE_LINE + '\n'))]] };
  },
};
const OPENCODE_PACKAGE = `${JSON.stringify({ private: true, type: 'module' }, null, 2)}\n`;
const ANTIGRAVITY_MATCHER = '*'; // it has more tools that open files than its page on hooks lists (grep_search, sed_file, notebook_edit)

// The ignore file of an agent with our block in it. One that is a link belongs to something else as well.
function planIgnoreFile(ctx, rel, block = ctx.closed.length > 0 ? ignoreBlock(ctx.closed) : '') {
  const file = path.join(ctx.dir, rel);
  let link = false;
  try {
    link = fs.lstatSync(file).isSymbolicLink();
  } catch {
    // not there yet
  }
  if (link) {
    const lines = block.split('\n').filter((l) => l && !l.startsWith('#'));
    const has = (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '').split(/\r?\n/);
    if (lines.every((l) => has.includes(l))) return { writes: [] };
    return { writes: [], byHand: [`${rel} is a link to another file, so it is left as it is. The lines to add to it by hand:\n${lines.map((l) => `    ${l}`).join('\n')}`] };
  }
  const text = readOwnText(file);
  const next = block ? withIgnoreBlock(text, block) : withoutIgnoreBlock(text || '');
  return { writes: text === null && next === '' ? [] : [[file, next === '' && ctx.note.createdFiles.includes(rel) ? null : next]] };
}

const KNOWN_INSTALL_FLAGS = new Set([
  '--dir',
  '--tool',
  '--agent',
  '--agents',
  '--all-agents',
  '--git',
  '--subfolder',
  '--dry-run',
  '--force',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

function parseRequestedAgents(args) {
  const fail = (why) => {
    console.error(why);
    process.exit(1);
  };
  // The folder first: what is in it decides which agents are set up.
  let dir = null;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('-') && !KNOWN_INSTALL_FLAGS.has(a)) fail(`Unknown option "${a}" for install-hooks (run "guards-md --help" for valid flags)`);
    const takesValue = ['--dir', '--agent', '--agents', '--tool'].includes(a);
    if (takesValue && !args[i + 1]) fail(`Missing value for ${a}`);
    if (a !== '--dir' && (takesValue || a.startsWith('-'))) {
      if (takesValue) i += 1;
      continue;
    }
    if (dir !== null) fail(`Two folders were named: ${dir} and ${a === '--dir' ? args[i + 1] : a}`);
    if (a === '--dir') i += 1;
    dir = path.resolve(args[i]);
    folderOrExit(dir);
  }
  dir ??= process.cwd();

  let explicit = false;
  let installGit = false;
  const requested = new Set();
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir') {
      i += 1;
    } else if (a === '--all-agents') {
      explicit = true;
      for (const ag of ALL_CODING_AGENTS) requested.add(ag);
    } else if (a === '--agent' || a === '--agents') {
      explicit = true;
      i += 1;
      for (const part of args[i].toLowerCase().split(',').map((p) => p.trim()).filter(Boolean)) {
        if (part === 'all') for (const ag of ALL_CODING_AGENTS) requested.add(ag);
        else if (part === 'auto') for (const ag of detectAllExistingAgents(dir)) requested.add(ag);
        else if (part === 'git') installGit = true;
        else if (ALL_CODING_AGENTS.includes(part)) requested.add(part);
        else fail(`Unsupported --agent "${part}" (expected ${ALL_CODING_AGENTS.join(', ')}, git, auto, or all)`);
      }
    } else if (a === '--tool') {
      explicit = true;
      i += 1;
      const tool = args[i].toLowerCase();
      if (tool === 'all') for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
      else if (ALL_CODING_AGENTS.includes(tool)) requested.add(tool);
      else fail(`Unsupported --tool "${tool}" (expected claude, codex, opencode, or all)`);
    } else if (a === '--git') {
      installGit = true; // beside the agents; `--agent git` asks for git alone
    } else if (a.startsWith('--') && ALL_CODING_AGENTS.includes(a.slice(2))) {
      explicit = true;
      requested.add(a.slice(2));
    }
  }

  let fromComputer = [];
  if (!explicit) {
    for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
    for (const ag of detectExistingOptionalAgents(dir)) requested.add(ag);
    fromComputer = agentsOnThisComputer().filter((ag) => !requested.has(ag));
    for (const ag of fromComputer) requested.add(ag);
  }

  return { dir, agents: Array.from(requested), installGit, fromComputer, explicit };
}

// ---------------------------------------------------------------------------
// CLI Commands: discover, init, install-hooks, sync, uninstall
// ---------------------------------------------------------------------------

function cmdDiscover(args) {
  let dir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for discover`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }
  folderOrExit(dir);
  const signals = discoverRepoSignals(dir);
  if (jsonOut) {
    console.log(JSON.stringify(signals, null, 2));
    return;
  }
  console.log(`GUARDS.md Repo Discovery: ${signals.rootDir}`);
  console.log(`  GUARDS.md present: ${signals.guardsExists ? 'yes' : 'no'} (hooks installed: ${signals.hookInstalled ? 'yes' : 'no'})`);
  console.log(`  Detected coding agents: ${signals.detectedAgents.length > 0 ? signals.detectedAgents.join(', ') : 'none'}`);
  console.log(`  Instruction files found: ${signals.instructionFiles.length > 0 ? signals.instructionFiles.join(', ') : 'none'}`);
  if (signals.suggestedDenyPaths.length > 0) {
    console.log(`  Suggested additional deny_paths (${signals.suggestedDenyPaths.length}):`);
    for (const item of signals.suggestedDenyPaths) {
      console.log(`    - ${item.pattern} (from ${item.source})`);
    }
  } else {
    console.log('  Suggested additional deny_paths: none beyond canonical defaults');
  }
  if (signals.mcpConfigs.length > 0) {
    for (const m of signals.mcpConfigs) {
      console.log(m.parseError ? `  MCP config ${m.file}: could not be read as JSON` : `  MCP config ${m.file}: ${m.unwrappedServers.length} unwrapped stdio server(s)`);
    }
  }
  if (signals.llmsTxt.exists || signals.llmsTxt.generated) {
    console.log(`  llms.txt: exists=${signals.llmsTxt.exists}, generated=${signals.llmsTxt.generated}`);
  }
}

const KNOWN_INIT_FLAGS = new Set([
  '--dir',
  '--link-agents-md',
  '--no-link-agents-md',
  '--link-llms-txt',
  '--policy-url',
  '--from-repo',
  '--hooks',
  '--all',
  '--all-agents',
  '--git',
  '--subfolder',
  '--agent',
  '--agents',
  '--tool',
  '--force',
  '--dry-run',
  '--json',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

const outsideGit = 'This folder is outside a Git repository, so nothing can be committed yet.';

// The entries of a policy that the one in its place does not have. A plain name that another entry closes is not missed.
function droppedEntries(old, fresh) {
  const list = (text) => parseGuardsFile(text).piiRedaction.denyPaths;
  let was = [];
  try {
    was = list(old);
  } catch {
    // nothing in it was in force
  }
  const now = list(fresh);
  return was.filter((p) => !now.includes(p)).map((p) => p.replace(/^\*\*\//, '')).filter((p) => /[*?[]/.test(p) || !matchDenyPath(p, now));
}

function cmdInit(args) {
  let dir = process.cwd();
  let linkAgentsMd = false;
  let explicitLinkAgents = false;
  let noLinkAgents = false;
  let linkLlmsTxt = false;
  let policyUrl = '/GUARDS.md';
  let hasPolicyUrl = false;
  let fromRepo = false;
  let installHooks = false;
  let force = false;
  let dryRun = false;
  let jsonOut = false;
  const hookForwardArgs = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('-') && !KNOWN_INIT_FLAGS.has(a)) {
      console.error(`Unknown option "${a}" for init (run "guards-md --help" for valid flags)`);
      process.exit(1);
    }
    if (a === '--dir') {
      if (!args[i + 1]) {
        console.error('Missing value for --dir');
        process.exit(1);
      }
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (a === '--policy-url') {
      if (!args[i + 1]) {
        console.error('Missing value for --policy-url');
        process.exit(1);
      }
      policyUrl = args[i + 1];
      hasPolicyUrl = true;
      i += 1;
    } else if (a === '--link-agents-md') {
      explicitLinkAgents = true;
      linkAgentsMd = true;
    } else if (a === '--no-link-agents-md') {
      noLinkAgents = true;
    } else if (a === '--link-llms-txt') {
      linkLlmsTxt = true;
    } else if (a === '--from-repo') {
      fromRepo = true;
    } else if (a === '--hooks' || a === '--all') {
      linkAgentsMd = true;
      installHooks = true;
    } else if (a === '--subfolder') {
      hookForwardArgs.push(a);
    } else if (a === '--all-agents' || a === '--git' || (a.startsWith('--') && ALL_CODING_AGENTS.includes(a.slice(2)))) {
      linkAgentsMd = true;
      installHooks = true;
      hookForwardArgs.push(a);
    } else if (a === '--agent' || a === '--agents' || a === '--tool') {
      if (!args[i + 1]) {
        console.error(`Missing value for ${a}`);
        process.exit(1);
      }
      linkAgentsMd = true;
      installHooks = true;
      hookForwardArgs.push(a, args[i + 1]);
      i += 1;
    } else if (a === '--force') {
      force = true;
    } else if (a === '--dry-run') {
      dryRun = true;
    } else if (a === '--json') {
      jsonOut = true;
    } else if (!a.startsWith('-')) {
      dir = path.resolve(a);
    }
  }
  if (installHooks) parseRequestedAgents(hookForwardArgs); // a misspelt agent ends it here, before anything is written
  if (installHooks) refuseHomeFolder(dir);
  if (installHooks) refuseSubfolder(dir, args);
  if (installHooks) ownHookOrExit(dir);

  if (explicitLinkAgents && noLinkAgents) {
    console.error('Cannot pass both --link-agents-md and --no-link-agents-md to init');
    process.exit(1);
  }

  const guardsPath = path.join(dir, 'GUARDS.md');
  const alreadyThere = fs.lstatSync(guardsPath, { throwIfNoEntry: false });
  let replaced = null; // the bytes of the GUARDS.md that --force replaces
  // Beside --link-llms-txt, --force is the answer to the refusal of a generated llms.txt, and not a word about the policy.
  if (force && !linkLlmsTxt && alreadyThere) {
    ownDetectorsOrExit(dir);
    try {
      refuseElsewhere(dir, guardsPath);
      refuseDeadLink(guardsPath);
      if (!fs.statSync(guardsPath).isFile()) throw new LeaveAlone(guardsPath, 'it is not a file');
      replaced = fs.readFileSync(guardsPath);
      refuseUnwritable(guardsPath);
    } catch (err) {
      if (!(err instanceof LeaveAlone) && !err.code) throw err;
      console.error(`${err instanceof LeaveAlone ? err.message : `${guardsPath} cannot be read (${err.code})`}. Nothing was written.`);
      process.exit(1);
    }
  } else {
    readEffectiveRootPolicyOrExit(dir, { creating: true }); // a policy with a mistake in it ends it here, before anything is written
    try {
      refuseUnwritable(guardsPath);
    } catch (err) {
      if (!(err instanceof LeaveAlone)) throw err;
      if (!fs.existsSync(err.file)) {
        console.error(`Nothing was written. There is no GUARDS.md in ${dir}, and ${err.reason}.`);
        process.exit(1);
      }
    }
  }
  const notes = [];
  const agentsPath = path.join(dir, 'AGENTS.md');
  let agentsText = null; // what is there
  let nextAgentsText = null;
  if (!noLinkAgents) {
    const found = inspectAgentsMdTargetOrExit(dir, agentsPath);
    try {
      if (found !== null) {
        agentsText = readOwnText(agentsPath);
        nextAgentsText = insertOrUpdateEarlyFence(agentsText, AGENTS_MD_LINK_BLOCK);
        if (nextAgentsText !== agentsText) refuseUnwritable(agentsPath);
        const { moved } = moveOwnLinesOut(agentsText, 'AGENTS.md');
        if (moved.length > 0) notes.push(tellMoved('AGENTS.md', moved, dryRun));
      } else if (linkAgentsMd) nextAgentsText = `# AGENTS.md\n\n${AGENTS_MD_LINK_BLOCK}`;
    } catch (err) {
      if (!(err instanceof LeaveAlone)) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
      nextAgentsText = null;
      if (explicitLinkAgents || agentsText?.includes(FENCE_START)) process.exitCode = 1; // it was asked for by name, or a block of ours in it stays behind
      notes.push(`${err.message}.${agentsText?.includes(FENCE_START) ? '' : ' To tell the agents, add a line to it by hand that points to GUARDS.md.'}`);
    }
  }

  const signals = discoverRepoSignals(dir);

  if (linkLlmsTxt && signals.llmsTxt.generated && !force) {
    const msg = `Refusing to edit build-generated llms.txt (${signals.llmsTxt.generatedReasons.join('; ')}). Add the Policy entry in your llms.txt generator route/config, or pass --force to write llms.txt all the same (GUARDS.md stays as it is):\n\n${buildLlmsTxtLinkBlock(policyUrl)}`;
    console.error(msg);
    process.exit(1);
  }

  const discoveredPatterns = fromRepo ? signals.suggestedDenyPaths.map((x) => x.pattern) : [];
  const plannedWrites = [];
  let policyText = null;
  const write = (file, text) => {
    plannedWrites.push(file);
    if (file === guardsPath) policyText = text;
    if (!dryRun) fs.writeFileSync(file, text, { encoding: 'utf8', flag: file === guardsPath && replaced === null ? 'wx' : 'w' });
  };

  if (!dryRun) fs.mkdirSync(dir, { recursive: true });

  let copy = '';
  if (!alreadyThere || replaced !== null) {
    // Enforce is already the default. Omit the root-only key so an installation above this one can read it too.
    const rendered = renderCanonicalGuardsMd(discoveredPatterns);
    const fresh = !installHooks || args.includes('--subfolder') ? rendered.replace(/^mode: enforce\n/m, '') : rendered;
    parseGuardsFile(fresh);
    if (replaced === null) write(guardsPath, fresh);
    else if (sameLines(replaced.toString('utf8'), fresh)) policyText = fresh;
    else {
      // The old file is copied, not written from what was read as text: it may be in any encoding.
      copy = `${guardsPath}.bak`;
      for (let n = 2; fs.lstatSync(copy, { throwIfNoEntry: false }); n += 1) copy = `${guardsPath}.bak-${n}`;
      plannedWrites.push(copy);
      if (!dryRun) fs.copyFileSync(guardsPath, copy, fs.constants.COPYFILE_EXCL);
      write(guardsPath, fresh);
      const dropped = droppedEntries(replaced.toString('utf8'), fresh);
      if (dropped.length > 0) notes.push(`GUARDS.md: these entries of the old deny_paths ${dryRun ? 'would not be' : 'are not'} in the new one, and what they closed ${dryRun ? 'would be' : 'is'} open: ${dropped.join(', ')}.${dryRun ? '' : ' Put back the ones you want to keep, then run npx guards-md sync.'}`);
    }
  }

  if (nextAgentsText !== null && nextAgentsText !== agentsText) write(agentsPath, nextAgentsText);

  let madeLlms = false;
  if (linkLlmsTxt) {
    const llmsPath = path.join(dir, 'llms.txt');
    try {
      refuseElsewhere(dir, llmsPath);
      refuseDeadLink(llmsPath);
      const existing = readOwnText(llmsPath);
      const block = buildLlmsTxtLinkBlock(hasPolicyUrl ? policyUrl : linkedPolicyUrl(existing ?? '')); // an address that was chosen once stays
      const nextLlms = computeHtmlFencedContent(existing ?? '', block, existing === null ? '# Project Documentation' : '');
      if (nextLlms !== existing) {
        refuseUnwritable(llmsPath);
        const { moved } = moveOwnLinesOut(existing ?? '', 'llms.txt');
        if (moved.length > 0) notes.push(tellMoved('llms.txt', moved, dryRun));
        write(llmsPath, nextLlms);
        madeLlms = existing === null;
      }
    } catch (err) {
      if (!(err instanceof LeaveAlone)) throw err;
      notes.push(`llms.txt is left as it is: ${err.reason}. To link it by hand, add this:\n${buildLlmsTxtLinkBlock(policyUrl).split('\n').slice(1, -2).join('\n')}`);
      process.exitCode = 1;
    }
  }

  let result = null;
  if (installHooks) {
    result = applyHooksInstallation([...hookForwardArgs, ...(dryRun ? ['--dry-run'] : []), '--dir', dir], {
      silent: jsonOut,
      warnings: notes,
      alsoWritten: [...plannedWrites],
      ...(policyText === null ? {} : { policy: parseGuardsFile(policyText) }),
      made: [...(agentsText === null && nextAgentsText !== null ? ['AGENTS.md'] : []), ...(madeLlms ? ['llms.txt'] : [])],
    });
    plannedWrites.push(...result.touched);
  } else {
    closedFolders(dir, [], [], (line) => notes.push(line));
  }
  if (!jsonOut) for (const line of notes) console.error(line);

  if (jsonOut) {
    console.log(JSON.stringify({
      ok: (!result || result.skipped.length === 0) && !process.exitCode,
      dryRun,
      rootDir: dir,
      guardsPath,
      warnings: notes,
      fromRepo,
      enforcedHooksInstalled: result && !dryRun ? result.hooked.length > 0 || result.gitDone : signals.hookInstalled,
      ...(result ? { skipped: result.skipped, unchecked: result.inPart.map(({ agent, file, reason }) => ({ agent, file, reason })) } : {}),
      plannedWrites,
      discoveredSignals: {
        detectedAgents: signals.detectedAgents,
        suggestedDenyPaths: signals.suggestedDenyPaths,
        mcpConfigs: signals.mcpConfigs,
        llmsTxt: signals.llmsTxt,
      },
    }, null, 2));
    return;
  }

  if (dryRun) {
    console.log(`[dry-run] Planned writes (${plannedWrites.length}):`);
    for (const p of plannedWrites) console.log(`  - ${p}`);
    return;
  }

  if (copy) console.log(`${installHooks ? '\n' : ''}GUARDS.md is new. The old one is kept beside it, as ${path.basename(copy)}.`);
  else if (replaced !== null) console.log(`${installHooks ? '\n' : ''}GUARDS.md was there already and says what a new one would say.`);
  else if (alreadyThere) console.log(`${installHooks ? '\n' : ''}GUARDS.md was there already and is kept as it is (${force ? 'with --link-llms-txt, --force is for llms.txt alone' : '--force writes it new, and keeps the old one beside it'}).`);
  const listed = policyText === null ? readEffectiveRootDenyPaths(dir) : parseGuardsFile(policyText).piiRedaction.denyPaths;
  const more = signals.suggestedDenyPaths.filter((x) => !listed.includes(x.pattern));
  if (more.length > 0) {
    console.log(`\nThis repository names ${more.length} more file${more.length > 1 ? 's' : ''} you may want on the list. Add the ones you want to deny_paths in GUARDS.md.`);
    for (const x of more.slice(0, 8)) console.log(`  - ${x.pattern} (from ${x.source})`);
  }

  if (!installHooks) {
    if (plannedWrites.length > 0) console.log(`Wrote ${inWords(plannedWrites.map((p) => path.relative(dir, p)))} in ${dir}`);
    if (plannedWrites.length > 0 && gitFolderBelowTop(dir) === null) console.log(outsideGit);
    // install-hooks refuses a folder below the top, so there the next step is one at the top.
    const top = gitFolderBelowTop(dir) ? gitTopLevel(dir) : '';
    const next = (command) => `  ${commandWithPath(`npx guards-md ${command}`, top)}`;
    if (signals.hookInstalled) console.log('\nThe check is installed already. To bring the agents up to date with the list:\n  npx guards-md sync');
    else if (top && fs.existsSync(path.join(top, HOOK_FILE))) console.log(`\nThe check at the top of this repository reads this file as well. To bring the agents up to date with it:\n${next('sync')}`);
    else if (top) console.log(`\nNothing is refused yet. The check goes to the top of this repository, and reads this file as well:\n${next('init --hooks')}\nThen see that it works:\n${next('doctor')}`);
    else console.log('\nNothing is refused yet. This adds the check to your coding agents:\n  npx guards-md install-hooks\nThen see that it works:\n  npx guards-md doctor');
  }
}

// A formatter may have been over the note, which changes nothing in it.
function isSameNote(file, text) {
  try {
    return isDeepStrictEqual(JSON.parse(readOwnText(file)), JSON.parse(text));
  } catch {
    return false;
  }
}

// Which of these files git keeps out of the repository.
function gitIgnored(dir, files) {
  try {
    return execFileSync('git', ['check-ignore', '-z', '--stdin'], { cwd: dir, input: files.map((f) => `${f}\0`).join(''), encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] }).split('\0').filter(Boolean);
  } catch {
    return []; // none of them, or no repository
  }
}

const isIgnoreFile = (rel) => rel.endsWith('ignore');
const hereIn = (dir) => (p) => {
  const rel = path.relative(dir, p);
  return !rel || rel.startsWith('..') || path.isAbsolute(rel) ? p : rel;
};

// Sets the agents up. An agent whose files cannot be edited safely is left out with the reason, and the others go on.
function applyHooksInstallation(args, opts = {}) {
  const dryRun = args.includes('--dry-run') || Boolean(opts.dryRun);
  const { dir, agents, installGit, fromComputer = [], explicit = false } = opts.explicitAgents
    ? { dir: opts.dir, agents: opts.explicitAgents, installGit: Boolean(opts.installGit) }
    : parseRequestedAgents(args);

  refuseHomeFolder(dir);
  if (!opts.explicitAgents) refuseSubfolder(dir, args);

  const policy = opts.policy || readEffectiveRootPolicyOrExit(dir);
  const { denyPaths } = policy.piiRedaction;
  const hookPath = path.join(dir, HOOK_FILE);
  const hookText = buildDenyPathsHookScript();
  const hookNow = ownHookOrExit(dir, Boolean(opts.refresh && dryRun));
  const below = gitFolderBelowTop(dir);
  const note = readManagedManifest(dir);
  const here = hereIn(dir);
  const ctx = {
    dir, here, note, below: below || '', inGit: below !== null, refresh: Boolean(opts.refresh),
    // Native deny rules cannot report without blocking. Leave them out in dry-run.
    enforce: policy.mode !== 'dry-run',
    closed: policy.mode === 'dry-run' ? [] : denyPaths,
    folders: [],
  };
  // Diagnose bad children at installation even when this agent uses the hook alone.
  const warn = opts.warnings ? (line) => opts.warnings.push(line) : console.error;
  const folders = closedFolders(dir, denyPaths, note.claudePermissionsDeny, warn, [HOOK_FILE, ...agents.flatMap((a) => AGENT_FILES[a])]);
  if (ctx.enforce) ctx.folders = folders;

  const touched = [];
  const done = [];
  const skipped = [];
  const gitSkipped = [];
  const inPart = [];
  const byHand = [];
  const gone = [];
  const created = new Set([...note.createdFiles, ...(opts.made || [])]);
  const next = { claudePermissionsDeny: note.claudePermissionsDeny, openCodePermissions: note.openCodePermissions, wereEmpty: { ...note.wereEmpty }, asWritten: { ...note.asWritten } };

  const differs = ([file, text]) => (text === null ? fs.existsSync(file) : !sameLines(readOwnText(file), text));
  const put = (file, text, mode, rel = path.relative(dir, file).split(path.sep).join('/')) => {
    if (!differs([file, text])) return;
    if (text === null) created.delete(rel);
    else if (!fs.existsSync(file) && !rel.startsWith('.guards/')) created.add(rel);
    if (!dryRun && text === null) fs.unlinkSync(file);
    if (!dryRun && text !== null) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text, mode === undefined ? 'utf8' : { encoding: 'utf8', mode });
    }
    touched.push(file);
  };

  if (agents.length > 0 || installGit || fs.existsSync(hookPath)) {
    const ignore = path.join(dir, '.guards/.gitignore');
    try {
      readOwnText(ignore);
      if (ensureGuardsDirGitignore(path.dirname(hookPath), true)) {
        refuseUnwritable(ignore);
        if (ensureGuardsDirGitignore(path.dirname(hookPath), dryRun) === 'theirs') next.asWritten['.guards/.gitignore'] = { added: RECEIPTS };
        touched.push(ignore);
      }
    } catch (err) {
      if (!(err instanceof LeaveAlone)) throw err;
      byHand.push(`${here(ignore)} is left as it is: ${err.reason}. To keep the list of refused calls out of git, add this line to it by hand: receipts.jsonl`);
    }
    if (ensureGuardsDirAttributes(path.dirname(hookPath), dryRun)) touched.push(path.join(path.dirname(hookPath), '.gitattributes'));
    const prettier = path.join(dir, PRETTIER_FILE);
    if (fs.existsSync(prettier)) {
      try {
        const { writes, byHand: lines = [] } = planIgnoreFile(ctx, PRETTIER_FILE, PRETTIER_BLOCK);
        byHand.push(...lines);
        for (const [file, text] of writes.filter(differs)) {
          refuseUnwritable(file);
          put(file, text);
        }
      } catch (err) {
        if (!(err instanceof LeaveAlone) && !err.code) throw err;
        byHand.push(`${here(prettier)} is left as it is: ${err.reason || err.message}. To keep Prettier off the files that guards-md writes, add this line to it by hand: .guards/`);
      }
    } else if (usesPrettier(dir)) byHand.push('This project uses Prettier and has no .prettierignore. Make one with the line .guards/ in it. Otherwise Prettier writes the check anew, and sync writes it back.');
    // A check that differs only in the version that wrote it is the same check.
    if (hookNow === null || hookSum(hookNow) !== hookSum(hookText)) put(hookPath, hookText, 0o755);
  }

  for (const agent of agents) {
    try {
      for (const rel of AGENT_FILES[agent]) if (!isIgnoreFile(rel)) {
        refuseElsewhere(dir, path.join(dir, rel));
        refuseDeadLink(path.join(dir, rel));
      }
      const plans = [PLANS[agent](ctx), ...AGENT_FILES[agent].filter(isIgnoreFile).map((rel) => planIgnoreFile(ctx, rel))];
      const writes = plans.flatMap((p) => p.writes).filter(differs);
      for (const [file] of writes) refuseUnwritable(file);
      for (const [file, text, mode] of writes) put(file, text, mode);
      for (const plan of plans) {
        Object.assign(next, plan.note);
        for (const key of ['wereEmpty', 'asWritten']) for (const [rel, found] of Object.entries(plan[key] || {})) {
          if (Object.keys(found).length > 0) next[key][rel] = found;
          else delete next[key][rel];
        }
        byHand.push(...(plan.byHand || []));
        gone.push(...(plan.gone || []));
        const part = plan.lacks || (plan.settings && callsNotAsked(agent, plan.settings, (h) => whoseHook(h, agent, dir, ctx.below), AGENT_FILES[agent][0]));
        if (part) inPart.push({ agent, file: AGENT_FILES[agent][0], ...part });
      }
      done.push(agent);
    } catch (err) {
      if (!(err instanceof LeaveAlone) && !err.code) throw err;
      skipped.push({ agent, file: here(err.file || err.path || ''), reason: err.reason || err.message });
    }
  }

  const gitIn = [];
  let gitAt = null;
  if (installGit) {
    const at = locateGitHooks(dir);
    gitAt = at;
    const none = at ? at.skip : 'this folder is not in a git repository';
    if (none) gitSkipped.push(`git hooks not installed: ${none}.`);
    for (const hook of none ? [] : GIT_HOOKS) {
      const file = path.join(at.folder, hook.file);
      const line = gitHookLine(ctx.below, hook);
      const whose = (l) => whoseGitLine(l, hook, dir, ctx.below, at);
      const standing = fs.existsSync(file) && !fs.statSync(file).isDirectory() && textOrNone(file).split('\n').some((l) => l.trimEnd() === line);
      const { why, by } = at.own ? whyNotEditGitHook(file, at.husky) : { why: 'git config core.hooksPath points at hooks that other repositories share' };
      if (why && !standing && inHookManager(at.top, hook)) {
        gitIn.push(hook.file);
        continue;
      }
      if (why && !standing) {
        const add = by === 'program'
          ? `Have it start this, and stop when that ends with anything but 0:\n    ${commandWithPath('node', hookFromTop(ctx.below), ' ' + hook.args.replace('"$1"', '<the file with the message>'))}`
          : `The line to add by hand:\n    ${by === 'lefthook' ? line.replace('"$1"', '{1}') : line}`;
        gitSkipped.push(`${hook.file} hook not installed. ${here(file)} is left as it is: ${why}. ${add}`);
        continue;
      }
      if (!why) {
        const before = readOwnText(file);
        const name = gitHookName(at, file);
        if (before !== null && !before.trim()) next.wereEmpty[name] = [''];
        put(file, putGitHookLine(before, line, whose), 0o755, name);
      }
      gitIn.push(hook.file);
      // With Husky, 1.3.2 put its line into the folder Husky writes itself. Take it out there.
      const old = at.husky ? path.join(at.raw, hook.file) : '';
      const text = old && fs.existsSync(old) ? readOwnText(old) : null;
      if (text !== null) put(old, text.split('\n').filter((l) => whose(l) !== 'ours').join('\n'));
    }
  }

  if (agents.length > 0 || installGit) {
    // Versions before 1.3.3 did not note that init made AGENTS.md.
    if (note.old) for (const [doc, header] of OWN_DOCS) if (isOwnDoc(path.join(dir, doc), header)) created.add(doc);
    next.agents = ALL_CODING_AGENTS.filter((a) => note.agents.includes(a) || done.includes(a));
    // Whoever names the agents has left the others out.
    next.notSetUp = ALL_CODING_AGENTS.filter((a) => !next.agents.includes(a) && (skipped.some((s) => s.agent === a) || (!explicit && note.notSetUp.includes(a))));
    next.createdFiles = [...created];
    const file = path.join(path.dirname(hookPath), 'managed.json');
    if (!isSameNote(file, noteText(next))) put(file, noteText(next));
  }

  const gitDone = gitIn.length === GIT_HOOKS.length;
  const off = done.includes('claude') ? claudeHooksOff(dir) : undefined;
  const hooked = done.filter((a) => !AGENTS_WITHOUT_HOOK.includes(a) && !(a === 'claude' && off));
  const said = skipped.map(({ agent, file, reason }) => `${AGENT_NAMES[agent]} is not set up. ${file} is left as it is: ${reason}.`);
  if (gitIn.length === 1) said.push(gitIn[0] === 'pre-commit' ? 'Git is only half set up: the files of a commit are checked, its message is not.' : 'Git is only half set up: the message of a commit is checked, its files are not.');
  for (const part of inPart) said.push(`${AGENT_NAMES[part.agent]} is checked in part only: ${inFull(part)}`);
  if (off) said.push(`Claude Code runs no hook in this folder: "disableAllHooks" is true in ${off}. Take that out, and the check runs.`);
  // What could not be set up comes first, so that it does not stand below all that went well.
  for (const line of [...said, ...gitSkipped]) console.error(line);
  if (!opts.silent) {
    const named = (list) => list.map((a) => AGENT_NAMES[a]);
    const toldOnly = named(done.filter((a) => AGENTS_WITHOUT_HOOK.includes(a)));
    const names = [...named(hooked), ...(gitDone ? ['git commits'] : [])];
    const say = (title, lines) => {
      if (lines.length > 0) console.log(`\n${title}\n${lines.map((l) => `  - ${l}`).join('\n')}`);
    };
    const closing = denyPaths.map((p) => p.replace(/^\*\*\/([^/]+)$/, '$1'));
    const list = `${closing.slice(0, 4).join(', ')}${closing.length > 4 ? ` and ${closing.length - 4} more` : ''}. The list is deny_paths in GUARDS.md.`;
    const written = [...new Set([...(opts.alsoWritten || []), ...touched].map(here)
      .map((f) => (f.split(path.sep)[0] === '.guards' ? '.guards/ (the check itself, and a note of what was installed)' : f)))];
    if (said.length + gitSkipped.length > 0) console.log('');
    const without = skipped.map((s) => AGENT_NAMES[s.agent]);
    if (names.length > 0 || toldOnly.length === 0) {
      console.log(`${dryRun ? '[dry-run] ' : ''}GUARDS.md is set up for ${inWords(names) || 'no agent'}${names.length > 0 && without.length > 0 ? `, and not for ${inWords(without)}` : ''}.`);
      if (names.length > 0) {
        if (ctx.closed.length > 0) console.log(`Closed to ${names.length > 1 ? 'them' : 'it'}: ${list}`);
        else console.log(denyPaths.length ? 'Nothing is closed at the moment: GUARDS.md sets mode: dry-run.' : 'GUARDS.md lists no files to close.');
      }
    } else {
      console.log(`${dryRun ? '[dry-run] ' : ''}${inWords(toldOnly)} ${toldOnly.length > 1 ? 'are' : 'is'} told to leave these files alone: ${list}`);
    }
    if (written.length === 0) console.log('Everything was in place already, so nothing was written.');
    say(`${dryRun ? 'Would be written' : 'Written'} in ${dir}:`, written);
    const codexChanged = touched.includes(path.join(dir, AGENT_FILES.codex[0])) && note.agents.includes('codex');
    say('Do this next:', [
      ...(written.length > 0 ? [ctx.inGit ? 'Commit these files. Until then git clean or git stash -u, run by anybody, takes them away. If a settings file was there before and is only for you, look through it first.' : outsideGit] : []),
      ...(gitIn.length > 0 && gitAt.inCommon ? [`The commit check is in this clone only (${here(gitAt.folder)}), and a clone does not bring it along. Whoever clones the repository runs this there once: npx guards-md install-hooks --agent git`] : []),
      ...oneSideIgnored(ctx, done),
      ...(ctx.enforce && hooked.includes('claude') ? [SYNC_FOLDERS] : []),
      ...(fs.existsSync(path.join(dir, 'GUARDS.md')) || dryRun ? [] : ['There is no GUARDS.md here yet, so the built-in list counts. To write one: npx guards-md init']),
      ...(done.includes('codex') && codexApproval(dir, gitFolderBelowTop(dir) || '') !== 'approved' ? [`Codex: ${codexChanged ? 'the hook has changed, so it has to be approved again. ' : ''}${codexChanged ? CODEX_APPROVAL : `${CODEX_APPROVAL[0].toLowerCase()}${CODEX_APPROVAL.slice(1)}`}`] : []),
    ]);
    const added = fromComputer.filter((a) => done.includes(a));
    say('Good to know:', [
      ...(added.length > 0 ? [`${inWords(named(added))} ${added.length > 1 ? 'are' : 'is'} set up because ${added.length > 1 ? 'they are' : 'it is'} on this computer. To choose yourself: npx guards-md init --hooks --agent ${done.filter((a) => !added.includes(a)).join(',')}`] : []),
      ...(ctx.inGit && hooked.some((a) => ['claude', 'gemini'].includes(a)) ? ['Start the agent at the top of the repository. Started in a folder below it, Claude Code and Gemini CLI do not see the check.'] : []),
      // The lock is there for these two, and Claude Code has no sandbox on Windows itself.
      `A script that an agent writes and then runs is not looked into. ${hooked.some((a) => a === 'codex' || (a === 'claude' && process.platform !== 'win32')) ? 'To close these files to scripts too, in Claude Code and Codex: npx guards-md lock. ' : ''}For an agent nobody watches, use a container as well.`,
      ...(hooked.includes('claude') ? ['Claude Code before 2.1.295 lets a call through when the check itself cannot start. Later versions refuse it.'] : []),
      ...(toldOnly.length > 0 ? [`${inWords(toldOnly)} ${toldOnly.length > 1 ? 'have' : 'has'} no hook that could refuse a call. ${toldOnly.length > 1 ? 'They get' : 'It gets'} an ignore file and instructions, and shell commands are not checked.`] : []),
    ]);
    if (agents.length > 0) console.log('\nCheck it:         npx guards-md doctor\nChange the list:  edit GUARDS.md, then npx guards-md sync\nRemove it:        npx guards-md uninstall');
  }
  for (const line of byHand) console.error(line);
  if (off) inPart.push({ agent: 'claude', file: off, reason: `"disableAllHooks" is true in ${off}, so it runs no hook here` });
  if (skipped.length > 0 || gitSkipped.length > 0 || inPart.length > 0) process.exitCode = 1;

  return { touched, done, hooked, inPart, skipped: [...skipped, ...gitSkipped.map((reason) => ({ agent: 'git', file: '', reason }))], gitDone, gone, guessed: note.guessed };
}

// A checkout that has the settings and not the check they start, or the other way round, comes about when git keeps only one of them.
function oneSideIgnored(ctx, agents) {
  const settings = agents.filter((a) => !AGENTS_WITHOUT_HOOK.includes(a)).map((a) => AGENT_FILES[a][0]);
  const ignored = ctx.inGit ? gitIgnored(ctx.dir, [HOOK_FILE, ...settings]) : [];
  const kept = settings.filter((f) => !ignored.includes(f));
  const out = settings.filter((f) => ignored.includes(f));
  if (ignored.includes(HOOK_FILE)) return kept.length > 0 ? [`Git ignores .guards and not ${inWords(kept)}. A clone gets those settings without the check they start, and its agents then refuse every call. Take .guards out of the ignore list.`] : [];
  return out.length > 0 ? [`Git ignores ${inWords(out)} and not .guards. On a branch without .guards the agent then refuses every call. Commit both, or ignore both.`] : [];
}

function cmdInstallHooks(args) {
  applyHooksInstallation(args);
}

// The documents init makes when they are missing, with the line they start with then.
const OWN_DOCS = [['AGENTS.md', '# AGENTS.md'], ['llms.txt', '# Project Documentation']];
function isOwnDoc(file, header) {
  try {
    return removeHtmlFence(readOwnText(file) || '', path.basename(file))?.trim() === header;
  } catch {
    return false;
  }
}

function cmdSync(args) {
  let dir = process.cwd();
  let checkOnly = false;
  let dryRun = false;
  let jsonOut = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--check') checkOnly = true;
    else if (a === '--dry-run') dryRun = true;
    else if (a === '--json') jsonOut = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for sync`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  folderOrExit(dir);
  const guardsPath = path.join(dir, 'GUARDS.md');
  if (!fs.existsSync(guardsPath)) {
    console.error(`No GUARDS.md found at ${guardsPath}`);
    process.exit(1);
  }
  const effectiveDry = dryRun || checkOnly;
  const below = gitFolderBelowTop(dir) || '';
  const note = readManagedManifest(dir);
  const git = gitCheckOf(dir, below);
  const standing = (agent) => checkOfAgent(agent, dir, below) !== '';
  // An agent in the note that has lost its hook gets it back, and one that could not be set up gets another try. Only where its settings are not
  // there, and git keeps them out of every checkout, is there nothing to compare.
  const isLeftOut = (a) => !fs.existsSync(path.join(dir, AGENT_FILES[a][0])) && gitIgnored(dir, [AGENT_FILES[a][0]]).length > 0;
  const agents = ALL_CODING_AGENTS.filter((a) => standing(a) || ([...note.agents, ...note.notSetUp].includes(a) && !(checkOnly && isLeftOut(a))));
  const installGit = Boolean(git.at?.own) && (git.files.length > 0 || git.dead.length > 0);

  const warnings = [];
  const lost = agents.map((a) => lostCheck(a, dir, below)).filter(Boolean);
  const result = applyHooksInstallation([], { dir, dryRun: effectiveDry, silent: true, explicitAgents: agents, installGit, refresh: true, warnings });
  if (!jsonOut) for (const warning of warnings) console.error(warning);
  const updatedFiles = result.touched;
  const lock = lockState(dir);
  // Only what is behind is written: Codex's file is not rewritten for the cache lines of this machine alone.
  if (lock.behind.length > 0) {
    try {
      updatedFiles.push(...(effectiveDry ? lock.behind : carryOutLock(dir, { ...lock.plan, writes: lock.plan.writes.filter(([file]) => lock.behind.includes(file)) })));
    } catch (err) {
      if (!err.code && !err.changed) throw err;
      lock.left = [...lock.left, { agent: lock.agents[0], reason: whyNotWritten(dir, err).replace(/\.$/, '') }];
    }
  }

  // Also refresh existing fenced blocks in AGENTS.md / llms.txt if present
  let refused = false;
  const tell = (line) => {
    warnings.push(line);
    if (!jsonOut) console.error(line);
  };
  const refresh = (file, change) => {
    try {
      const cur = readOwnText(file);
      if (cur === null || removeHtmlFence(cur, path.basename(file)) === null && !(cur.includes(FENCE_START) && file.endsWith('AGENTS.md'))) return;
      if (file.endsWith('AGENTS.md')) inspectAgentsMdTargetOrExit(dir, file);
      const next = change(cur);
      if (sameLines(cur, next)) return;
      refuseElsewhere(dir, file);
      if (!checkOnly) refuseUnwritable(file);
      if (!effectiveDry) fs.writeFileSync(file, next, 'utf8');
      updatedFiles.push(file);
      const { moved } = moveOwnLinesOut(cur, path.basename(file));
      if (moved.length > 0) tell(tellMoved(path.basename(file), moved, effectiveDry));
    } catch (err) {
      tell(err instanceof LeaveAlone ? `${path.basename(file)} is left as it is: ${err.reason}` : err instanceof Error ? err.message : String(err));
      // init never wrote into such a file, so nothing in it can be behind.
      if (!err.isOtherText) refused = true;
    }
  };
  refresh(path.join(dir, 'AGENTS.md'), (cur) => insertOrUpdateEarlyFence(cur, AGENTS_MD_LINK_BLOCK));
  refresh(path.join(dir, 'llms.txt'), (cur) => computeHtmlFencedContent(cur, buildLlmsTxtLinkBlock(linkedPolicyUrl(cur))));

  // What sync would put back is a file out of sync above, and here it gets its agent and its reason.
  const unchecked = [...result.inPart, ...(checkOnly ? lost.filter((l) => l.todo === PUT_BACK && !result.skipped.some((s) => s.agent === l.agent)) : [])];
  // A lock that could not follow the policy is no pass and no "ok", and its reason belongs in what is printed, JSON included.
  const lockFollows = lock.left.length === 0;
  const isWhole = !refused && unchecked.length === 0 && result.skipped.length === 0;
  const inSync = isWhole && updatedFiles.length === 0;
  if (!isWhole) process.exitCode = 1;
  if (jsonOut) {
    console.log(JSON.stringify({
      ok: (checkOnly ? inSync : isWhole) && lockFollows,
      inSync: inSync && lockFollows,
      dryRun: effectiveDry,
      warnings,
      syncedAgents: result.done,
      skipped: result.skipped,
      unchecked: unchecked.map(({ agent, file, reason }) => ({ agent, file, reason })),
      gitHooksSynced: result.gitDone,
      updatedFiles,
      lock: { on: lock.agents, left: lock.left },
    }, null, 2));
  } else if (checkOnly) {
    for (const l of unchecked) if (l.todo === PUT_BACK) console.error(`${AGENT_NAMES[l.agent]} ${l.inPart ? 'is checked in part only' : 'has no check here'}: ${l.reason}.`);
    if (inSync && lockFollows) {
      console.log(`GUARDS.md sync check PASS: all installed hooks and fences match ${guardsPath}`);
    } else if (inSync) {
      console.error('GUARDS.md sync check FAIL: the lock does not follow GUARDS.md.');
    } else if (updatedFiles.length === 0) {
      console.error('GUARDS.md sync check FAIL. The reason stands above.');
    } else {
      console.error(`GUARDS.md sync check FAIL: ${updatedFiles.length} file(s) out of sync:`);
      for (const f of updatedFiles) console.error(`  - ${f}`);
    }
  } else {
    console.log(inSync ? 'Everything was in place already, so nothing was written.' : updatedFiles.length === 0 ? 'Nothing was written.' : `${dryRun ? '[dry-run] ' : ''}Synced ${updatedFiles.length} file${updatedFiles.length > 1 ? 's' : ''} with GUARDS.md in ${dir}:`);
    for (const f of updatedFiles) console.log(`  - ${hereIn(dir)(f)}`);
    if (updatedFiles.includes(path.join(dir, AGENT_FILES.codex[0]))) console.log(`Codex: the hook has changed, so it has to be approved again. ${CODEX_APPROVAL}`);
    if (result.done.includes('claude') || lock.agents.length) console.log(SYNC_FOLDERS);
    tellGuessed(result.guessed, result.gone);
    for (const line of oneSideIgnored({ dir, inGit: git.at !== null }, result.done)) console.log(line);
  }
  if (!jsonOut) tellStrayGitLines(dir, git);
  for (const reason of new Set(lock.left.map((l) => l.reason))) {
    if (!jsonOut) console.error(`The lock could not follow GUARDS.md for ${inWords(lock.left.filter((l) => l.reason === reason).map((l) => AGENT_NAMES[l.agent]))}: ${reason}.`);
    process.exitCode = 1;
  }

  if (checkOnly && !inSync) process.exitCode = 1;
}

// Says which rules were taken for ours where there was no note to go by.
function tellGuessed(why, rules) {
  if (!why || rules.length === 0) return;
  console.log(`${why}, so the rules an earlier version wrote for this policy were recognised by their order and taken out: ${rules.length} of them. If one was your own, put it back:`);
  console.log(`  ${rules.join('  ')}`);
}

function tellStrayGitLines(dir, git) {
  const here = hereIn(dir);
  for (const [file, hook] of git.stray) console.log(`${here(file)} checks commits with ${hook}, which is not in this checkout, so it lets every commit through here. If that folder was renamed, run this in the new one: npx guards-md install-hooks --agent git --subfolder`);
  for (const file of new Set(git.dead)) if (!git.at.own) console.log(`${file}, a hook that other repositories share, holds a line of ours for a repository that is gone. It stops every commit on this machine. Take the line that ends in "# guards-md:git-..." out by hand.`);
}

// The other checkouts of this repository that still have the check.
function otherCheckoutsWithCheck(top, below) {
  try {
    return execFileSync('git', ['worktree', 'list', '--porcelain'], { cwd: top, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .split('\n').filter((l) => l.startsWith('worktree ')).map((l) => l.slice(9).trimEnd())
      .filter((w) => realPlace(w) !== top && fs.existsSync(path.join(w, below, HOOK_FILE)));
  } catch {
    return [];
  }
}

function cmdUninstall(args) {
  let dir = process.cwd();
  let dryRun = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--dry-run') dryRun = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for uninstall`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  folderOrExit(dir);
  const here = hereIn(dir);
  const below = gitFolderBelowTop(dir) || '';
  const note = readManagedManifest(dir);
  if (note.unread) {
    console.error(`Nothing was taken out: .guards/managed.json says what was there before guards-md, and ${note.unread}. Once you may read it, run this again.`);
    process.exit(1);
  }
  const created = new Set(note.createdFiles);
  const removed = [];
  const left = []; // what could not be cleaned, with the reason
  const inUse = []; // what still starts the check, so that its file has to stay
  const unread = []; // what may start it, as far as anybody can tell
  const gone = [];
  const lock = takeLockOut(dir, dryRun);
  removed.push(...lock.touched);
  for (const l of lock.left) left.push(`${l.isUnread ? 'Nobody can say whether there is a lock' : 'The lock stays in place'} for ${AGENT_NAMES[l.agent]}: ${l.reason}.`);
  if (lock.left.length > 0) process.exitCode = 1;

  const put = (file, text) => {
    try {
      refuseElsewhere(dir, file);
      refuseUnwritable(file);
      if (!dryRun && text === null) fs.unlinkSync(file);
      if (!dryRun && text !== null) fs.writeFileSync(file, text, 'utf8');
    } catch (err) {
      if (!(err instanceof LeaveAlone) && !err.code) throw err;
      throw Object.assign(new LeaveAlone(file, err.reason || `it cannot be ${text === null ? 'removed' : 'written'} (${err.code})`), { isOurs: true });
    }
    removed.push(file);
  };
  // An empty file may have been there before our lines went in. Only remove files we made.
  const putBack = (file, text) => put(file, text === '' && created.has(path.relative(dir, file).split(path.sep).join('/')) ? null : text);
  // Gemini CLI keeps its hooks and its MCP servers in one file, which is gone through twice.
  const say = (line) => {
    if (!left.includes(line)) left.push(line);
  };
  const staysUnread = (file, why) => `${here(file)} stays, because ${why}. Once you may read it, run this again.`;
  // What is ours and could not be taken out is named, and the run ends with 1. The note stays too then, for the run that finishes this.
  let isUnfinished = false;
  const staysOurs = (file, why) => {
    say(`${here(file)} could not be cleaned: ${withNextStep(why)}`);
    process.exitCode = 1;
    isUnfinished = true;
  };
  const noPair = (file, start, end) => staysOurs(file, `the lines ${start} and ${end} are not there as one pair. Take out by hand what guards-md wrote there, and run this again`);
  // A file in a folder that nobody may open is not the same as no file.
  const isThere = (file) => {
    try {
      return Boolean(fs.statSync(file));
    } catch (err) {
      if (['EACCES', 'EPERM'].includes(err.code)) throw err;
      return false;
    }
  };
  // `isNoted` says that there is something of ours in the file by the note.
  const attempt = (rel, work, isNoted = false) => {
    const file = path.join(dir, rel);
    try {
      if (isThere(file)) work(file);
    } catch (err) {
      if (!(err instanceof LeaveAlone) && !err.code) throw err;
      let text;
      try {
        text = fs.readFileSync(file, 'utf8');
      } catch (why) {
        if (['EISDIR', 'ENOENT', 'ENOTDIR'].includes(why.code)) return; // a folder of that name holds nothing of ours
        // Nobody can say what stands in it. It is no reason to keep .guards unless an agent may start the check from it.
        const canStart = rel === oldPlugin || Object.entries(AGENT_FILES).some(([agent, [first]]) => first === rel && !['roo', 'continue', 'goose'].includes(agent));
        const ours = [...(canStart ? ['deny-paths-hook.mjs'] : []), ...(MCP_FILES.includes(rel) ? ['mcp-guards'] : [])];
        say(path.dirname(file) === path.join(dir, '.guards') ? staysUnread(file, `it cannot be read (${why.code})`)
          : `${here(file)} could not be read (${why.code}). Look in it for ${inWords(ours) || 'guards-md'} yourself, and take those lines out.`);
        if (canStart && !unread.includes(file)) unread.push(file);
        process.exitCode = 1;
        return;
      }
      const starts = text.includes('deny-paths-hook.mjs');
      // Claude Code's settings hold rules of ours beside the line that starts the check, other files a block of ours or servers behind mcp-guards.
      if (!err.isOurs && !isNoted && !starts && !text.includes('guards-md:') && !(rel === AGENT_FILES.claude[0] && text.includes('.guards/')) && !(MCP_FILES.includes(rel) && text.includes('mcp-guards'))) return;
      staysOurs(file, err.reason || `it cannot be used (${err.code})`);
      if (starts && path.dirname(rel) !== '.guards') inUse.push(file);
    }
  };
  const keepsOwn = (name, lines) => `${name} keeps ${lines.length === 1 ? 'a line' : `${lines.length} lines`} of your own that stood inside our block: ${lines[0].trim()}${lines.length > 1 ? ' ...' : ''}`;
  const theirs = (file, line) => {
    left.push(`${here(file)} starts the check by a line of your own, which is left there:\n    ${line}`);
    inUse.push(file);
  };

  for (const agent of [...Object.keys(HOOK_EVENTS), 'antigravity']) {
    const [rel] = AGENT_FILES[agent];
    attempt(rel, (file) => {
      const opened = openSettings(file, agentComments(agent));
      const whose = (h) => whoseHook(h, agent, dir, below);
      const without = (list) => (!Array.isArray(list) ? list : list.flatMap((entry) => {
        if (!Array.isArray(entry?.hooks)) return whose(entry) === 'ours' ? [] : [entry];
        const kept = entry.hooks.filter((h) => whose(h) !== 'ours');
        return kept.length === entry.hooks.length ? [entry] : kept.length > 0 ? [{ ...entry, hooks: kept }] : [];
      }));
      const next = structuredClone(opened.value);
      const place = agent === 'antigravity' ? 'guards-md' : 'hooks';
      if (next[place] && typeof next[place] === 'object' && !Array.isArray(next[place])) for (const event of Object.keys(next[place])) next[place][event] = without(next[place][event]);
      if (agent === 'claude' && Array.isArray(next.permissions?.deny)) {
        const ours = new Set(note.claudePermissionsDeny);
        if (note.guessed) gone.push(...next.permissions.deny.filter((r) => ours.has(r)));
        next.permissions.deny = next.permissions.deny.filter((r) => !ours.has(r));
      }
      pruneEmptied(next, opened.value, note.wereEmpty[rel]);
      for (const h of hookEntries(agent, next)) if (whose(h) === 'theirs') theirs(file, [h.command || h.bash, ...(h.args || [])].join(' '));
      if (isDeepStrictEqual(next, opened.value)) return;
      const nothingLeft = Object.keys(next).length === 0 || isDeepStrictEqual(next, { version: 1 });
      const wasEmpty = (note.wereEmpty[rel] || []).includes('');
      const shapes = note.asWritten[rel];
      const blank = /^\s*$/.test(shapes?.['']) ? shapes[''] : '';
      put(file, nothingLeft && created.has(rel) ? null : nothingLeft && wasEmpty ? blank : withShapes(settingsText(opened, next), shapes));
    });
  }

  // A plugin or script that still calls the check needs its files even after the other agents have been taken out.
  let keepPackage = false;
  for (const rel of [AGENT_FILES.opencode[0], oldPlugin]) attempt(rel, (file) => {
    const text = readOwnText(file);
    if (ourPlugin(dir, text)) put(file, null);
    else {
      keepPackage = true;
      left.push(changedByHand(rel));
      if (text.includes('deny-paths-hook.mjs')) inUse.push(file);
    }
  });
  attempt('.opencode/package.json', (file) => {
    const others = fs.existsSync(path.join(dir, '.opencode/plugins')) ? fs.readdirSync(path.join(dir, '.opencode/plugins')).filter((f) => /\.(?:js|ts|mjs)$/.test(f) && f !== 'guards-md-deny-paths.js') : [];
    if (!created.has('.opencode/package.json')) return;
    if (!sameLines(readOwnText(file), OPENCODE_PACKAGE)) left.push(changedByHand(here(file)));
    else if (!keepPackage && others.length === 0) put(file, null);
  });
  attempt('.opencode/opencode.json', (file) => {
    const cleaned = withoutManagedOpenCodeRules(file, note);
    if (!cleaned) return;
    put(file, cleaned.text);
    if (note.guessed) gone.push(...cleaned.gone);
  }, note.openCodePermissions.length > 0);
  attempt(AGENT_FILES.cline[0], (file) => {
    const text = readOwnText(file);
    if (ourClineScript(dir, text)) put(file, null);
    else {
      if (created.has(AGENT_FILES.cline[0])) left.push(changedByHand(here(file)));
      if (text.includes(HOOK_FILE)) theirs(file, text.split('\n').find((l) => l.includes(HOOK_FILE)).trim());
    }
  });
  for (const [agent, rule] of [['roo', ROO_RULE], ['continue', CONTINUE_RULE]]) attempt(AGENT_FILES[agent][0], (file) => {
    if (sameLines(readOwnText(file), rule)) put(file, null);
    else left.push(changedByHand(here(file)));
  });
  attempt(AGENT_FILES.aider[0], (file) => {
    const text = readOwnText(file);
    const at = findBlock(text, IGNORE_START, IGNORE_END);
    const kept = aiderLines(text, at).filter(isOwnAiderLine);
    if (kept.length > 0) left.push(keepsOwn(here(file), kept));
    const next = withoutAiderBlock(text, at).split(/(?<=\n)/).filter((l) => l.trim() !== `lint-cmd: "${AIDER_COMMAND}"`).join('');
    if (next !== text) putBack(file, next);
    if (hasIgnoreMark(next)) noPair(file, IGNORE_START, IGNORE_END);
    const own = next.split('\n').find((l) => l.includes('deny-paths-hook.mjs'));
    if (own) theirs(file, own.trim());
  });
  attempt(AGENT_FILES.goose[0], (file) => {
    const text = readOwnText(file);
    const next = withoutAddedLines(text, findBlock(text, GOOSE_LINE, GOOSE_LINE));
    if (next !== text) putBack(file, next);
  });
  for (const rel of [...Object.values(AGENT_FILES).flat().filter(isIgnoreFile), PRETTIER_FILE]) attempt(rel, (file) => {
    const text = readOwnText(file);
    const next = withoutIgnoreBlock(text);
    if (next !== text && fs.lstatSync(file).isSymbolicLink()) {
      left.push(`${rel} is a link to another file, which holds lines between "${IGNORE_START}" and "${IGNORE_END}". Take them out there by hand.`);
      process.exitCode = 1;
      return;
    }
    if (next !== text) putBack(file, next);
    if (hasIgnoreMark(next)) noPair(file, IGNORE_START, IGNORE_END);
  });
  for (const [doc, header] of OWN_DOCS) attempt(doc, (file) => {
    const text = readOwnText(file);
    const next = removeHtmlFence(text, doc);
    if (next === null) {
      const { starts, ends } = scanAgentsFenceMarkers(splitLines(text).plain);
      if (starts.length + ends.length > 0) noPair(file, FENCE_START, FENCE_END);
      return;
    }
    const { moved } = moveOwnLinesOut(text, doc, { isLast: true });
    if (moved.length > 0) left.push(keepsOwn(doc, moved));
    const rest = next.replace(/^\uFEFF/, '').trim();
    put(file, (created.has(doc) || note.old) && (rest === '' || rest === header) ? null : next);
  });

  // `mcp-guards wrap-config` was another command, and it is ours all the same: each server starts as it did before.
  const servers = [];
  for (const rel of MCP_FILES) attempt(rel, (file) => {
    const opened = openSettings(file, true);
    const { config, unwrapped, other } = unwrapMcpConfigObject(opened.value);
    for (const name of other) left.push(`${name} in ${rel} is behind mcp-guards in a form that wrap-config does not write, so it stays as it is.`);
    if (unwrapped.length === 0) return;
    put(file, settingsText(opened, config));
    servers.push(...unwrapped);
  });

  // The hooks folder of a repository belongs to all its worktrees. In a folder that other repositories share, only a line
  // that names this repository is ours: 1.3.2 and earlier could leave one there.
  const git = gitCheckOf(dir, below);
  const others = git.at?.inCommon ? otherCheckoutsWithCheck(git.at.top, below) : [];
  if (others.length > 0 && git.files.length > 0) left.push(`The commit check stays in ${here(git.at.folder)}: ${inWords(others)} still use${others.length > 1 ? '' : 's'} it. It does nothing in a checkout without .guards.`);
  for (const hook of git.at && others.length === 0 ? GIT_HOOKS : []) {
    for (const file of new Set([path.join(git.at.folder, hook.file), path.join(git.at.raw, hook.file)])) {
      const whose = (l) => whoseGitLine(l, hook, dir, below, git.at);
      let raw;
      try {
        if (!isThere(file) || fs.statSync(file).isDirectory()) continue;
        raw = fs.readFileSync(file, 'utf8');
      } catch (err) {
        left.push(`${here(file)} could not be read (${err.code}). If a line in it ends in "${hook.mark}", take it out by hand; it does nothing once .guards is gone.`);
        process.exitCode = 1;
        continue;
      }
      if (raw.split('\n').some((l) => whose(l) === 'shared')) left.push(`${file} holds the commit check as a line added by hand. Other repositories use that hooks folder too, so the line is left there; it does nothing in a repository without ${HOOK_FILE}.`);
      if (!raw.split('\n').some((l) => whose(l) === 'ours')) continue;
      try {
        if (fs.lstatSync(file).isSymbolicLink()) throw new LeaveAlone(file, 'it is a link to a file that other repositories may use');
        const kept = readOwnText(file).split('\n').filter((l) => whose(l) !== 'ours').join('\n');
        refuseUnwritable(file);
        const rel = gitHookName(git.at, file);
        // The hooks we create have just a shebang before our line. Even a lone set -e belongs to the user.
        const original = note.wereEmpty[rel]?.includes('') ? kept.replace(/^#!\/usr\/bin\/env sh\r?\n(?=\s*$)/, '') : kept;
        if (!dryRun && created.has(rel) && sameLines(kept, '#!/usr/bin/env sh\n')) fs.unlinkSync(file);
        else if (!dryRun) fs.writeFileSync(file, original, 'utf8');
        removed.push(file);
      } catch (err) {
        if (!(err instanceof LeaveAlone) && !err.code) throw err;
        left.push(`${here(file)} keeps the line that ends in "${hook.mark}": ${err.reason || `it cannot be changed (${err.code})`}. It does nothing without the check. Take it out by hand or put that right, then run this again.`);
        process.exitCode = 1;
        isUnfinished = true;
      }
    }
  }

  // The check itself goes last, and only when nothing starts it any more: a hook without its file refuses every call.
  const guards = path.join(dir, '.guards');
  const check = path.join(dir, HOOK_FILE);
  let hadCheck = false;
  try {
    hadCheck = isOwnFile(dir, 'deny-paths-hook.mjs');
    if (!hadCheck && inUse.length + unread.length === 0 && fs.existsSync(check)) left.push(`${here(check)} is not a file this tool wrote, so it is left there.`);
  } catch (err) {
    if (!err.isUnread) throw err;
    say(staysUnread(check, err.reason));
    process.exitCode = 1;
  }
  if (inUse.length + unread.length === 0) {
    // The note is the last of them, since a run that could not finish leaves it for the next one.
    for (const name of [...Object.keys(OWN_FILES).filter((n) => n !== 'managed.json'), 'managed.json']) attempt(path.join('.guards', name), (file) => {
      if (name === 'managed.json' && isUnfinished && isOwnFile(dir, name)) left.push(`${here(file)} stays for that run: it says what was there before guards-md.`);
      else if (note.asWritten[`.guards/${name}`]?.added === RECEIPTS) {
        const text = readOwnText(file);
        const next = withoutAddedLines(text, findBlock(text, RECEIPTS, RECEIPTS));
        if (next !== text) put(file, next);
      } else if ((name === 'managed.json' && hadCheck) || isOwnFile(dir, name)) put(file, null); // a merge can damage the note
    });
    // What the check kept in the git folder for branches without it. The copy itself is shared: another working tree may live by it.
    const git = gitFolders(fs, path, dir);
    const hasOthers = git && (git.own !== git.common || (fs.existsSync(path.join(git.common, 'worktrees')) && fs.readdirSync(path.join(git.common, 'worktrees')).length > 0));
    for (const file of git && hadCheck ? [path.join(git.own, 'guards/policies.json'), path.join(git.common, 'guards/deny-paths-hook.mjs')] : []) {
      if (!fs.existsSync(file)) continue;
      const isCopy = file.endsWith('.mjs');
      try {
        if (isCopy && !readOwnText(file).slice(0, 600).includes('generated by guards-md')) continue;
        if (isCopy && hasOthers) {
          left.push(`${here(file)} stays: another working tree of this repository may be on a branch that has no other check.`);
          continue;
        }
        if (!dryRun) fs.unlinkSync(file);
        removed.push(file);
      } catch (err) {
        if (!(err instanceof LeaveAlone) && !err.code) throw err;
        if (err instanceof LeaveAlone && !err.isUnread) continue; // a folder, or a file of another kind
        left.push(`${here(file)} stays: ${err.reason || `it cannot be removed (${err.code})`}. It does nothing any more; delete it by hand.`);
        process.exitCode = 1;
        continue;
      }
      try {
        if (!dryRun) fs.rmdirSync(path.dirname(file));
      } catch {
        // it holds something else
      }
    }
  }
  // A folder that is empty now goes with what was in it.
  for (const file of dryRun ? [] : removed) {
    for (let folder = path.dirname(file); folder !== dir && isInside(dir, folder); folder = path.dirname(folder)) {
      try {
        fs.rmdirSync(folder);
      } catch {
        break; // it holds something else
      }
    }
  }

  if (removed.length === 0 && left.length === 0) {
    const top = below ? gitTopLevel(dir) : '';
    console.log(`Nothing of ours in ${dir}.${top && fs.existsSync(path.join(top, HOOK_FILE)) ? ` The check is installed at the top of this repository. To take it out: ${commandWithPath('npx guards-md uninstall', top)}` : ''}`);
    return;
  }
  if (removed.length > 0) console.log(`${dryRun ? '[dry-run] Would be taken' : 'Taken'} out of ${dir}:`);
  for (const r of new Set(removed)) console.log(`  - ${here(r)}`);
  if (servers.length > 0) console.log(`${inWords(servers)} ${servers.length > 1 ? 'start' : 'starts'} without mcp-guards again.`);
  // A package that somebody added is part of their app: its code may import it.
  let deps = {};
  try {
    const pkg = JSON.parse(readOwnText(path.join(dir, 'package.json')) || '{}');
    deps = { ...pkg.dependencies, ...pkg.devDependencies };
  } catch {
    // no package.json that can be read
  }
  const packages = ['guards-sdk', 'guards-md', 'mcp-guards'].filter((name) => Object.hasOwn(deps, name));
  if (removed.length > 0 && packages.length > 0) console.log(`${inWords(packages)} in package.json ${packages.length > 1 ? 'stay' : 'stays'}, since your own code may use ${packages.length > 1 ? 'them' : 'it'}. To take ${packages.length > 1 ? 'them' : 'it'} out: npm uninstall ${packages.join(' ')}`);
  if (inUse.length + unread.length === 0 && removed.length > 0 && fs.existsSync(path.join(dir, 'GUARDS.md'))) console.log('GUARDS.md itself is kept. Delete it by hand if you want the policy gone as well.');
  tellGuessed(note.guessed, gone);
  tellStrayGitLines(dir, git);
  for (const line of left) console.error(line);
  if (inUse.length > 0) {
    console.error(`${here(guards)} is kept, because ${inWords([...new Set(inUse)].map(here))} still start${new Set(inUse).size > 1 ? '' : 's'} the check: without the file every call would be refused. Take the check out there, then run this again.`);
    process.exitCode = 1;
  } else if (unread.length > 0 && fs.existsSync(guards)) {
    console.error(`${here(guards)} is kept, because ${inWords(unread.map(here))} may still start the check, and without its file every call would be refused. Once that is settled, run this again.`);
  }
}

// Takes out the lists and objects that are empty now and were not before, unless the user had them empty at the start.
function pruneEmptied(next, before, keep = []) {
  const were = new Set([...emptyParts(before), ...keep]);
  for (;;) {
    const emptied = emptyParts(next).filter((p) => !were.has(p));
    if (emptied.length === 0) return;
    for (const p of emptied) {
      const [outer, ...inner] = p.split('.');
      if (inner.length === 0) delete next[outer];
      else delete next[outer][inner.join('.')];
    }
  }
}

// ---------------------------------------------------------------------------
// CLI Commands: check, doctor, gate, pipe, pre-commit, commit-msg, catalog
// ---------------------------------------------------------------------------

function loadRepoCustomDetectorsResult(dir) {
  const relFile = path.join('.guards', 'custom-detectors.json');
  const fullPath = path.join(dir, relFile);
  let st;
  try {
    st = fs.lstatSync(fullPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return { present: false, ok: true, detectors: [] };
    return { present: true, ok: false, error: `Failed to stat ${relFile}: ${err instanceof Error ? err.message : String(err)}`, detectors: [] };
  }
  try {
    const rootReal = fs.realpathSync(dir);
    const fileReal = fs.realpathSync(fullPath);
    if (fileReal !== rootReal && !fileReal.startsWith(rootReal + path.sep)) {
      return { present: true, ok: false, error: `Refusing ${relFile}: symlink resolves outside repository root.`, detectors: [] };
    }
    const realSt = fs.statSync(fileReal);
    if (!realSt.isFile()) {
      return { present: true, ok: false, error: `Refusing ${relFile}: target is not a regular file.`, detectors: [] };
    }
    if (realSt.size > 65536) {
      return { present: true, ok: false, error: `Refusing ${relFile}: exceeds 64 KB size limit.`, detectors: [] };
    }
    const raw = fs.readFileSync(fileReal, 'utf8');
    const parsed = validateCustomDetectorsConfig(raw);
    if (!parsed.ok) {
      return { present: true, ok: false, error: `${relFile}: ${parsed.error}`, detectors: [] };
    }
    return { present: true, ok: true, detectors: parsed.detectors };
  } catch (err) {
    return { present: true, ok: false, error: `Failed to read ${relFile}: ${err instanceof Error ? err.message : String(err)}`, detectors: [] };
  }
}

// guards-md check GUARDS.md, doctor --dir app/GUARDS.md: the file stands for the folder it is in.
function folderArgs(cmd, args) {
  let seen = false;
  const oneFolder = ['init', 'sync', 'uninstall', 'check', 'doctor'].includes(cmd);
  return args.map((arg, i) => {
    const previous = args[i - 1];
    if (oneFolder && arg === '--dir' && (!args[i + 1] || args[i + 1].startsWith('--'))) {
      console.error('Name a folder after --dir.');
      process.exit(1);
    }
    const optionValue = (!oneFolder || cmd === 'init') && /^--(?:agents?|tool|policy-url|idle-flush-ms)$/.test(previous);
    if (previous !== '--dir' && (arg.startsWith('-') || optionValue)) return arg;
    if (oneFolder && seen) {
      console.error(`guards-md ${cmd} takes only one folder, so put quotes around a path with spaces.`);
      process.exit(1);
    }
    seen = true;
    if (!fs.statSync(arg, { throwIfNoEntry: false })?.isFile()) return arg;
    if (path.basename(arg).toLowerCase() === 'guards.md') return path.dirname(arg);
    console.error(`${arg} is a file. guards-md ${cmd} takes the folder that holds GUARDS.md, or nothing when you are in it.`);
    return process.exit(1);
  });
}
// Each command asks this once it has read its options, so that a word behind an option it does not have is not taken for a folder.
function folderOrExit(dir) {
  if (fs.existsSync(dir)) return;
  console.error(`There is no folder ${path.resolve(dir)}.`);
  process.exit(1);
}

function cmdCheck(args) {
  let targetDir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--json') jsonOut = true;
    else if (args[i] === '--dir' && args[i + 1]) { targetDir = path.resolve(args[i + 1]); i += 1; }
    else if (!args[i].startsWith('-')) targetDir = path.resolve(args[i]);
    else {
      console.error(`Unknown option "${args[i]}" for check`);
      process.exit(1);
    }
  }

  folderOrExit(targetDir);
  const res = validatePolicyTree(targetDir);
  const customRes = loadRepoCustomDetectorsResult(targetDir);
  const allErrors = customRes.ok ? res.errors : [...res.errors, customRes.error];
  const allOk = res.ok && customRes.ok;
  const result = {
    ok: allOk,
    rootDir: res.rootDir,
    filesChecked: res.filesChecked,
    customDetectorsCount: customRes.detectors.length,
    errors: allErrors,
    warnings: res.warnings,
    policies: res.policies,
  };
  if (jsonOut) {
    console.log(JSON.stringify(result, null, 2));
  } else if (allOk) {
    console.log(`PASS: Verified ${res.filesChecked} GUARDS.md file(s) under ${targetDir}${customRes.present ? ` (+${customRes.detectors.length} BYOG custom detector(s))` : ''}`);
    for (const p of res.policies) {
      console.log(`  - ${p.file} (mode=${p.mode}, tool_call=${p.boundaries.toolCall}, deny_paths=${p.denyPathsCount})`);
    }
  } else {
    console.error(`FAIL: ${allErrors.length} error(s) in GUARDS.md files under ${targetDir}`);
    for (const e of allErrors) console.error(`  - ${e}`);
  }
  if (!jsonOut) for (const warning of res.warnings) console.error(`Warning: ${warning}`);
  process.exitCode = allOk ? 0 : 1;
}

function synthesizePathFromGlob(globPat) {
  let s = String(globPat || '').trim().replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (!s) return '.env';
  s = s.replace(/^\/+/, '').replace(/^\*\*\/+/, '');
  s = s.replace(/\/\*\*$/g, '/probe.txt');
  s = s.replace(/\*\*\//g, 'sub/');
  s = s.replace(/\*\*/g, 'probe');
  s = s.replace(/\*/g, 'probe');
  s = s.replace(/\?/g, 'x');
  return s || '.env';
}

// guards-md names [folder]: the names of the settings in the env files of a folder, without their values. An agent may not open a listed
// file, and often all it needs to know is what a setting is called and whether it is there.
function cmdNames(args) {
  const unknown = args.find((a) => a.startsWith('-') && a !== '--dir');
  if (unknown) {
    console.error(`Unknown option "${unknown}" for names`);
    process.exit(1);
  }
  const dir = path.resolve(args.find((a) => !a.startsWith('-')) || '.');
  folderOrExit(dir);
  let files = [];
  try {
    files = fs.readdirSync(dir).filter((name) => /^\.env(?:\.[\w.-]+)?$/.test(name) && fs.statSync(path.join(dir, name)).isFile()).sort();
  } catch {
    // no such folder
  }
  if (files.length === 0) {
    console.log(`No .env file in ${dir}.`);
    return;
  }
  for (const name of files) {
    const found = [];
    let text = '';
    try {
      text = fs.readFileSync(path.join(dir, name), 'utf8');
    } catch (err) {
      console.error(`${name} cannot be read (${err.code}).`);
      process.exitCode = 1;
      continue;
    }
    let open = ''; // the quote of a value that goes on over several lines
    for (const line of text.split(/\r?\n/)) {
      if (open) {
        if (new RegExp(`(?<!\\\\)${open}\\s*(?:#.*)?$`).test(line)) open = '';
        continue;
      }
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/.exec(line);
      if (!m) continue;
      found.push(m[2].trim() === '' ? `${m[1]} (empty)` : m[1]);
      const quote = /^(["'`])/.exec(m[2]);
      if (quote && !new RegExp(`^${quote[1]}(?:[^${quote[1]}\\\\]|\\\\.)*${quote[1]}\\s*(?:#.*)?$`).test(m[2])) open = quote[1];
    }
    console.log(`${name}: ${found.length > 0 ? found.join(', ') : 'no settings'}`);
  }
}

function cmdDoctor(args) {
  let dir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for doctor`);
      process.exit(1);
    } else {
      dir = path.resolve(a);
    }
  }

  folderOrExit(dir);
  // From a folder without an installation of its own, check the repository that init would have us start in.
  const top = gitFolderBelowTop(dir) ? gitTopLevel(dir) : '';
  if (top && fs.existsSync(path.join(top, HOOK_FILE)) && !fs.existsSync(path.join(dir, HOOK_FILE)) && !fs.existsSync(path.join(dir, '.guards', 'managed.json'))) {
    if (!jsonOut) console.log('The check is installed at the top of this repository in ' + top + '.');
    dir = top;
  }
  const tree = validatePolicyTree(dir);
  const own = loadRepoCustomDetectorsResult(dir);
  if (!own.ok) {
    tree.ok = false;
    tree.errors.push(own.error);
  }
  const hookPath = path.join(dir, HOOK_FILE);
  const hookInstalled = fs.existsSync(hookPath);
  let hookVersion = '';
  let hookUnread = '';
  try {
    hookVersion = hookInstalled ? versionOfHook(readOwnText(hookPath)) : '';
  } catch (err) {
    if (err.isUnread) hookUnread = err.reason; // any other file is not one of ours
  }

  const below = gitFolderBelowTop(dir) || '';
  const here = hereIn(dir);
  const off = claudeHooksOff(dir);
  const noted = readManagedManifest(dir);
  const unknown = noted.unread ? `.guards/managed.json says which agents are to have the check, and ${noted.unread}. Once you may read it, run this again.` : '';
  const agents = Object.entries(AGENT_FILES).map(([agent, relFiles]) => {
    const present = relFiles.filter((f) => fs.existsSync(path.join(dir, f)));
    let configured = checkOfAgent(agent, dir, below) !== '';
    let note = '';
    const lost = configured || [...noted.agents, ...noted.notSetUp].includes(agent) ? lostCheck(agent, dir, below) : null;
    if (agent === 'claude' && off) configured = false;
    if (AGENTS_WITHOUT_HOOK.includes(agent)) configured = configured && !lost && present.length === relFiles.length;
    if (agent === 'aider' && configured) configured = fs.readFileSync(path.join(dir, relFiles[0]), 'utf8').includes('deny-paths-hook.mjs');
    if (agent === 'claude' && configured && below === '' && gitTopLevel(dir)) note = 'start it at the top of the repository. Started in a folder below, Claude Code does not see the check.';
    const approval = agent === 'codex' && configured ? codexApproval(dir, below) : '';
    if (approval) {
      note = approval === 'approved' ? 'approved in Codex on this computer.'
        : approval === 'off' ? 'SWITCHED OFF in Codex on this computer, so nothing is checked there. Open /hooks in codex and switch it on.'
          : approval === 'changed' ? 'NOT APPROVED any more on this computer: the hook has changed since, and Codex skips it. Open /hooks in codex and approve it again.'
            : `NOT APPROVED yet on this computer, so nothing is checked in Codex. ${CODEX_APPROVAL}`;
    }
    if (lost) note = `${lost.inPart ? 'CHECKED IN PART ONLY' : 'NO CHECK'}: ${inFull(lost)}`;
    // Nobody asked for this agent here as far as the note knows, and a person who works with it should know all the same.
    else if (!configured && hookVersion && (HOOK_EVENTS[agent] || agent === 'antigravity') && present.includes(relFiles[0])) {
      try {
        openSettings(path.join(dir, relFiles[0]), agentComments(agent));
      } catch (err) {
        if (!(err instanceof LeaveAlone)) throw err;
        note = `has no check here, and ${relFiles[0]} cannot be used: ${err.reason.replace(/run this again$/, 'run npx guards-md init --hooks')}.`;
      }
    }
    return { agent, configured, files: present, ...(approval ? { approval } : {}), ...(lost ? { lost: { file: lost.file, reason: lost.reason } } : {}), ...(note ? { note } : {}) };
  });

  const git = gitCheckOf(dir, below);
  agents.push({
    agent: 'git-hooks',
    configured: git.files.length > 0 && git.missing.length === 0,
    files: git.files.map((f) => here(f).replace(/\\/g, '/')),
    ...(git.missing.length > 0 ? { note: `only half set up: ${inWords(git.missing.map(here))} does not hold the check.` } : {}),
  });

  const selfTest = {
    ran: false,
    denyEnvExitCode: null,
    allowSrcExitCode: null,
    passed: false,
  };

  if (hookVersion && tree.ok) {
    selfTest.ran = true;
    const rootDenyList = tree.rootPolicy?.piiRedaction?.denyPaths || [];
    const hasDenyRule = rootDenyList.length > 0;
    const probeDenyPath = hasDenyRule
      ? ['.env', ...rootDenyList.map(synthesizePathFromGlob)].find((file) => matchDenyPath(file, rootDenyList)) || synthesizePathFromGlob(rootDenyList[0])
      : 'GUARDS.md';
    const probeToolName = hasDenyRule ? 'Read' : 'Edit';

    const denyRun = spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: probeToolName, tool_input: { file_path: probeDenyPath } }),
      encoding: 'utf8',
    });
    // A file that the list leaves open. None of these has to be there. A list such as ["*"] leaves none, and then half of the try has to do.
    const allowCandidate = ['src/index.ts', 'README.md', 'package.json', 'guards-doctor-try', 'guards-doctor-try.zz', 'guards-doctor/try/open.zz', 'GUARDS.md']
      .find((file) => !matchDenyPath(file, collectEffectivePolicyForRelPath(dir, file).piiRedaction.denyPaths));
    const allowRun = allowCandidate && spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: 'Read', tool_input: { file_path: allowCandidate } }),
      encoding: 'utf8',
    });
    selfTest.asked = [`${probeToolName === 'Read' ? 'Reading' : 'Editing'} ${probeDenyPath}`, ...(allowCandidate ? [`reading ${allowCandidate}`] : [])];
    selfTest.denyEnvExitCode = denyRun.status;
    selfTest.allowSrcExitCode = allowRun ? allowRun.status : null;
    const isSoftMode = tree.rootPolicy?.mode === 'dry-run';
    const expectedDeny = isSoftMode ? 0 : 2;
    selfTest.passed = denyRun.status === expectedDeny && (!allowRun || allowRun.status === 0);
  }

  const gitHalf = git.files.length > 0 && git.missing.length > 0;
  const lock = lockState(dir);
  const saidOfLock = jsonOut ? '' : tellLock(dir, lock);
  const starts = agents.filter((a) => a.configured && a.agent !== 'git-hooks' && !AGENTS_WITHOUT_HOOK.includes(a.agent)).map((a) => AGENT_NAMES[a.agent]);
  const isMissing = !hookInstalled && starts.length > 0;
  const ok = tree.ok && !unknown && !isMissing && !agents.some((a) => a.lost) && (!hookInstalled || selfTest.passed) && !gitHalf && lock.left.every((l) => l.policy) && !/^NOT /.test(saidOfLock);
  const report = {
    ok,
    rootDir: dir,
    policyValid: tree.ok,
    filesChecked: tree.filesChecked,
    errors: tree.errors,
    warnings: unknown ? [...tree.warnings, unknown] : tree.warnings,
    hookInstalled,
    ...(hookInstalled ? { hookVersion: hookVersion || 'unknown', programVersion: CLI_VERSION } : {}),
    selfTest,
    agents,
    lock: (({ agents: on, behind, left, openings = [] }) => ({ on, behind: behind.map((f) => here(f).replace(/\\/g, '/')), left, openings }))(lock),
  };

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const wired = agents.filter((a) => a.configured).map((a) => a.agent);
    // Without the name of the person's home folder: this text gets pasted into bug reports.
    console.log(`${ok ? 'OK' : 'NOT OK'}: ${os.homedir() && isInside(os.homedir(), dir) ? path.join('~', path.relative(os.homedir(), dir)) : dir}`);
    console.log(`  Policy:   ${tree.filesChecked} GUARDS.md file${tree.filesChecked === 1 ? '' : 's'} read, ${tree.ok ? 'no mistakes' : 'with mistakes'}`);
    for (const e of tree.errors) console.log(`            ${e}`);
    for (const warning of tree.warnings) console.log(`            ${warning}`);
    if (selfTest.ran) {
      console.log(`  Check:    ${selfTest.passed ? 'works' : 'DOES NOT WORK'}, written by ${hookVersion}. ${selfTest.asked[0]} was ${selfTest.denyEnvExitCode === 2 ? 'refused' : 'not refused'}${selfTest.asked[1] ? `, ${selfTest.asked[1]} was ${selfTest.allowSrcExitCode === 0 ? 'let through' : 'not let through'}.` : '. The list closes every file that doctor knows to ask for, so it did not try an open one.'}`);
    } else {
      console.log(`  Check:    ${isMissing ? `not installed, and ${inWords(starts)} would start it from ${HOOK_FILE}. ${PUT_BACK}` : !hookInstalled ? 'not installed' : hookVersion ? 'installed, not tried' : hookUnread ? `NOT TRIED. ${here(hookPath)} is left as it is: ${hookUnread}. Once you may read it, run this again.`
        : `NOT TRIED. ${here(hookPath)} is not what guards-md ${CLI_VERSION} or an earlier version writes, and doctor starts no other file. ${isOwnFile(dir, 'deny-paths-hook.mjs') ? 'To have it written again' : 'Move it away. To have the check written again'}: npx guards-md sync`}`);
    }
    if (unknown) console.log(`  Note:     ${unknown}`);
    if (hookVersion && hookVersion !== CLI_VERSION) console.log(`  Version:  the check in this project is from ${hookVersion}, and this is ${CLI_VERSION}. To bring it up to date: npx guards-md sync`);
    const checked = wired.filter((a) => !AGENTS_WITHOUT_HOOK.includes(a));
    const told = wired.filter((a) => AGENTS_WITHOUT_HOOK.includes(a));
    console.log(`  Set up:   ${checked.length > 0 ? inWords(checked.map((a) => AGENT_NAMES[a] || 'git commits')) : 'no agent'}`);
    if (checked.includes('claude') || checked.includes('codex')) console.log(`  Lock:     ${saidOfLock}`);
    if (told.length > 0) console.log(`  Told:     ${inWords(told.map((a) => AGENT_NAMES[a]))}. No hook could refuse a call there; ${told.length > 1 ? 'they have' : 'it has'} an ignore file and a line of instructions.`);
    for (const a of agents) if (a.note) console.log(`  ${AGENT_NAMES[a.agent] || 'Git commits'}: ${a.note}`);
    tellStrayGitLines(dir, git);
    if (checked.length === 0 && !agents.some((a) => a.lost)) console.log('  Nothing is refused yet: no agent has the check. Run npx guards-md init --hooks');
    if (gitFolderBelowTop(dir) && wired.length > 0) console.log(`  This folder is inside the repository at ${gitTopLevel(dir)}. An agent started there is not covered by what is installed here.`);
  }
  process.exitCode = ok ? 0 : 1;
}

function evaluateSingleGatePayload(pipeline, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Gate payload must be a JSON object');
  }
  const boundary = String(payload.boundary || (payload.tool ? 'tool_call' : 'input'));
  if (boundary === 'input') {
    const res = pipeline.guardInput(String(payload.text ?? ''));
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'input',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: res.text,
    };
  }
  if (boundary === 'stream_output') {
    const rawText = String(payload.text ?? '');
    const action = pipeline.policy.boundaries.streamOutput;
    const dryRun = pipeline.policy.mode === 'dry-run';
    const scanOpts = policyToScanOptions(pipeline.policy);
    if (action === 'off' || !scanOpts.enabled) {
      return { ok: true, decision: 'allow', boundary: 'stream_output', reasonCode: null, categories: [], text: rawText };
    }
    const hits = scanDeterministic(rawText, scanOpts);
    if (hits.length === 0) {
      return { ok: true, decision: 'allow', boundary: 'stream_output', reasonCode: null, categories: [], text: rawText };
    }
    const cats = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return { ok: true, decision: 'flag', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_FLAGGED', categories: cats, text: rawText };
    }
    if (action === 'block') {
      return { ok: false, decision: 'block', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_BLOCKED', categories: cats, text: '' };
    }
    return { ok: true, decision: 'redact', boundary: 'stream_output', reasonCode: 'GUARDS_STREAM_OUTPUT_REDACTED', categories: cats, text: redactOnePass(rawText, scanOpts) };
  }
  if (boundary === 'tool_call') {
    const toolName = String(payload.tool || payload.toolName || '');
    const toolArgs = payload.args !== undefined
      ? payload.args
      : (payload.text !== undefined ? { text: payload.text } : {});
    const res = pipeline.guardToolCall({
      toolName,
      args: toolArgs,
      path: payload.path,
    });
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'tool_call',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: typeof payload.text === 'string'
        ? (res.decision === 'redact' && typeof res.args?.text === 'string' ? res.args.text : payload.text)
        : JSON.stringify(res.args ?? toolArgs),
      ...(payload.args !== undefined ? { args: res.args } : {}),
    };
  }
  if (boundary === 'tool_output') {
    const res = pipeline.guardToolOutput({
      toolName: String(payload.tool || payload.toolName || ''),
      output: payload.output !== undefined ? payload.output : (payload.text ?? ''),
    });
    return {
      ok: res.ok,
      decision: res.decision,
      boundary: 'tool_output',
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: res.text,
    };
  }
  if (boundary === 'memory_write') {
    const rawText = String(payload.text ?? '');
    const scanOpts = policyToScanOptions(pipeline.policy);
    const hits = scanDeterministic(rawText, scanOpts);
    const action = pipeline.policy.boundaries.memoryWrite;
    const dryRun = pipeline.policy.mode === 'dry-run';
    if (hits.length === 0 || action === 'off') {
      return { ok: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], text: rawText };
    }
    const cats = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'block') {
      return { ok: dryRun, decision: dryRun ? 'flag' : 'block', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED', categories: cats, text: dryRun ? rawText : '' };
    }
    if (action === 'flag' || dryRun) {
      return { ok: true, decision: 'flag', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_FLAGGED', categories: cats, text: rawText };
    }
    return { ok: true, decision: 'redact', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_REDACTED', categories: cats, text: redactOnePass(rawText, scanOpts) };
  }
  throw new Error(`Unsupported boundary "${boundary}"`);
}

// Ends the program once everything it wrote has been taken. process.exit alone cuts off what a slow reader has not read yet.
function endAfterOutput(code) {
  process.exitCode = code;
  process.stdout.write('', () => process.exit(code));
}

// Reads one stream as fast as the other one takes what comes of it, so that nothing piles up in memory.
function readAtPaceOf(from, to, onData) {
  from.on('data', (chunk) => {
    onData(chunk);
    if (!to.writableNeedDrain) return;
    from.pause();
    to.once('drain', () => from.resume());
  });
}

// A reader that has gone away (`guards-md pipe | head`) is no error.
function endWhenNobodyReads(before = () => {}) {
  process.stdout.on('error', (err) => {
    before();
    if (err && err.code === 'EPIPE') process.exit(0);
    throw err;
  });
}

function cmdGate(args) {
  let dir = process.cwd();
  let jsonl = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--jsonl') jsonl = true;
    else if (a === '--json') jsonl = false;
    else if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else {
      console.error(`Unknown option "${a}" for gate`);
      process.exit(1);
    }
  }
  folderOrExit(dir);
  const policy = readEffectiveRootPolicyOrExit(dir);
  const pipeline = createGuardPipeline({ policy, repoRoot: dir });
  const raw = fs.readFileSync(0, 'utf8').trim();
  if (!raw) {
    console.error('guards-md gate: empty stdin JSON payload');
    process.exit(2);
  }

  try {
    if (jsonl) {
      let anyBlocked = false;
      for (const line of raw.split('\n')) {
        const t = line.trim();
        if (!t) continue;
        const res = evaluateSingleGatePayload(pipeline, JSON.parse(t));
        if (res.decision === 'block') anyBlocked = true;
        process.stdout.write(`${JSON.stringify(res)}\n`);
      }
      endAfterOutput(anyBlocked ? 1 : 0);
    } else {
      const res = evaluateSingleGatePayload(pipeline, JSON.parse(raw));
      process.stdout.write(`${JSON.stringify(res)}\n`);
      endAfterOutput(res.decision === 'block' ? 1 : 0);
    }
  } catch (err) {
    console.error(`guards-md gate error: ${err instanceof Error ? err.message : String(err)}`);
    endAfterOutput(2);
  }
}

function cmdPipe(args) {
  let dir = process.cwd();
  let onlySecrets = false;
  let blockMode = false;
  let keepAnsi = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--only-secrets') onlySecrets = true;
    else if (a === '--block') blockMode = true;
    else if (a === '--keep-ansi') keepAnsi = true;
    else if (a === '--idle-flush-ms' && args[i + 1]) {
      // Accepted for CLI compatibility; finalizing proc.flush() runs strictly on stdin 'end'
      // so split secrets paused mid-token never leak across idle intervals.
      i += 1;
    } else {
      console.error(`Unknown option "${a}" for pipe`);
      process.exit(1);
    }
  }

  folderOrExit(dir);
  const policy = readEffectiveRootPolicyOrExit(dir);
  const customRes = loadRepoCustomDetectorsResult(dir);
  if (!customRes.ok) {
    console.error(customRes.error);
    process.exit(1);
  }
  const shouldBlock = blockMode || (policy.boundaries.streamOutput === 'block' && policy.mode === 'enforce');
  const scanOpts = policyToScanOptions(policy, {
    onlySecrets,
    blockOnMatch: shouldBlock,
    observeOnly: !blockMode && (policy.boundaries.streamOutput === 'flag' || policy.mode === 'dry-run'),
    stripAnsi: !keepAnsi,
    customDetectors: customRes.detectors,
  });
  const proc = createStreamProcessor(scanOpts);
  const decoder = new StringDecoder('utf8');

  endWhenNobodyReads();
  let failed = false;
  const stopWith = (err) => {
    failed = true;
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    endAfterOutput(1);
  };

  readAtPaceOf(process.stdin, process.stdout, (buf) => {
    if (failed) return;
    try {
      const str = decoder.write(buf);
      const out = proc.push(str);
      if (out) process.stdout.write(out);
    } catch (err) {
      stopWith(err);
    }
  });

  process.stdin.on('end', () => {
    if (failed) return;
    try {
      const rem = decoder.end();
      if (rem) {
        const out = proc.push(rem);
        if (out) process.stdout.write(out);
      }
      const tail = proc.flush();
      if (tail) process.stdout.write(tail);
      endAfterOutput(0);
    } catch (err) {
      stopWith(err);
    }
  });
}

function cmdCommitMsg(args) {
  let dir = process.cwd();
  let includePii = false;
  let msgFile = null;

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === '--include-pii') {
      includePii = true;
    } else if (!args[i].startsWith('-') && !msgFile) {
      msgFile = args[i];
    }
  }

  if (!msgFile) {
    console.error('Usage: guards-md commit-msg [--dir <path>] [--include-pii] <msg-file>');
    process.exit(2);
  }

  const absMsg = path.isAbsolute(msgFile) ? path.resolve(msgFile) : path.resolve(process.cwd(), msgFile);
  if (!fs.existsSync(absMsg)) {
    console.error(`guards-md commit-msg: message file not found at ${absMsg}`);
    process.exit(2);
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const rawMsg = fs.readFileSync(absMsg, 'utf8');
  const activeLines = [];
  for (const line of rawMsg.split(/\r?\n/)) {
    if (line.startsWith('# ------------------------ >8 ------------------------')) break;
    if (line.startsWith('#')) continue;
    activeLines.push(line);
  }

  const cleanedText = stripAnsiSgr(activeLines.join('\n'));
  const scanOpts = policyToScanOptions(policy, { onlySecrets: !includePii });
  const hits = scanDeterministic(cleanedText, scanOpts);
  if (hits.length === 0) {
    process.exit(0);
  }

  const categories = Array.from(new Set(hits.map((h) => h.category)));
  const decision = policy.mode === 'dry-run' ? 'flag' : 'block';
  appendGuardReceipt(dir, {
    boundary: 'commit_msg',
    decision,
    reasonCode: 'GUARDS_COMMIT_MSG_BLOCKED',
    categories,
    ruleCount: hits.length,
  });

  if (policy.mode === 'dry-run') {
    process.stderr.write(`[dry-run] GUARDS.md commit-msg flagged ${categories.join(', ')}\n`);
    process.exit(0);
  }
  process.stderr.write(`GUARDS.md commit-msg blocked prohibited pattern (${categories.join(', ')})\n`);
  process.exit(1);
}

function cmdPreCommit(args) {
  let dir = process.cwd();
  let includePii = false;
  let explicitFilesMode = false;
  const explicitFiles = [];

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === '--include-pii') {
      includePii = true;
    } else if (args[i] === '--files') {
      explicitFilesMode = true;
      for (let j = i + 1; j < args.length; j += 1) {
        if (args[j].startsWith('--')) break;
        explicitFiles.push(args[j]);
        i = j;
      }
    } else if (!args[i].startsWith('-')) {
      explicitFilesMode = true;
      explicitFiles.push(args[i]);
    }
  }

  // Each file below is checked with its own ancestors. An unrelated folder
  // with an unreadable list must not prevent this commit.
  const rootPolicy = readEffectiveRootPolicyOrExit(dir);
  const windows = process.platform === 'win32';
  const realPath = windows ? fs.realpathSync.native : fs.realpathSync;
  let rootReal = dir;
  try {
    rootReal = realPath(dir);
  } catch {
    rootReal = dir;
  }
  const blockingFindings = [];
  const dryRunFindings = [];
  const findingCategories = new Set();
  const recordPreCommitFinding = (effMode, msg, cats) => {
    for (const c of cats) findingCategories.add(c);
    if (effMode === 'dry-run') dryRunFindings.push(msg);
    else blockingFindings.push(msg);
  };

  if (explicitFilesMode) {
    for (const fileArg of explicitFiles) {
      const rawAbs = path.resolve(dir, windows ? windowsPath(fileArg) : fileArg);
      if (windows && windowsDevice(path.basename(rawAbs))) continue;
      let parentReal = path.dirname(rawAbs);
      try {
        parentReal = realPath(parentReal);
      } catch {
        // retain lexical parent when parent does not exist yet
      }
      const ownAbs = path.join(parentReal, path.basename(rawAbs));
      const rel = path.relative(rootReal, ownAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
      const ownInside = rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel);
      const checkRel = ownInside ? rel : ownAbs.replace(/\\/g, '/');
      const effPol = ownInside ? collectEffectivePolicyForRelPath(rootReal, checkRel) : rootPolicy;
      if (matchDenyPath(checkRel, effPol.piiRedaction.denyPaths)) {
        recordPreCommitFinding(effPol.mode, `${checkRel}: file path matches GUARDS.md deny_paths`, ['DENY_PATH']);
        continue;
      }
      let lstat = null;
      try {
        lstat = fs.lstatSync(ownAbs);
      } catch {
        continue;
      }
      if (lstat.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(ownAbs);
        const lexTargetAbs = path.resolve(path.dirname(ownAbs), windows ? windowsPath(linkTarget) : linkTarget);
        const lexTargetRel = path.relative(rootReal, lexTargetAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
        let realTargetRel = lexTargetRel;
        try {
          const realTargetAbs = realPath(ownAbs);
          realTargetRel = path.relative(rootReal, realTargetAbs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
        } catch {
          // broken symlink target; keep lexical relative target
        }
        const targetInside = realTargetRel !== '..' && !realTargetRel.startsWith('../') && !path.isAbsolute(realTargetRel);
        const targetPol = targetInside ? collectEffectivePolicyForRelPath(rootReal, realTargetRel) : rootPolicy;
        const matchedOwn = matchDenyPath(linkTarget, effPol.piiRedaction.denyPaths)
          || matchDenyPath(lexTargetRel, effPol.piiRedaction.denyPaths)
          || (targetInside && matchDenyPath(realTargetRel, effPol.piiRedaction.denyPaths));
        const matchedTarget = targetInside && (
          matchDenyPath(realTargetRel, targetPol.piiRedaction.denyPaths)
          || matchDenyPath(lexTargetRel, targetPol.piiRedaction.denyPaths)
        );
        if (matchedOwn || matchedTarget) {
          const effectiveMode = (matchedOwn && effPol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce')
            ? 'enforce'
            : 'dry-run';
          recordPreCommitFinding(effectiveMode, `${checkRel}: symlink target matches GUARDS.md deny_paths`, ['DENY_PATH_SYMLINK']);
          continue;
        }
      }
      if (lstat.isFile()) {
        // Only the native call expands a final 8.3 name. Check it before reading the file.
        if (windows && /~\d/.test(path.basename(ownAbs))) {
          const long = realPath(ownAbs);
          const name = isInside(rootReal, long) ? path.relative(rootReal, long) : long;
          if (matchDenyPath(name.replace(/\\/g, '/'), effPol.piiRedaction.denyPaths)) {
            recordPreCommitFinding(effPol.mode, `${checkRel}: file path matches GUARDS.md deny_paths`, ['DENY_PATH']);
            continue;
          }
        }
        const buf = fs.readFileSync(ownAbs);
        if (buf.includes(0)) continue;
        const text = buf.toString('utf8');
        const isGuardsFile = checkRel === 'GUARDS.md' || checkRel.endsWith('/GUARDS.md');
        const fileScanOpts = policyToScanOptions(effPol, {
          onlySecrets: !includePii,
          ...(isGuardsFile ? { denylist: [] } : {}),
          ...(checkRel.endsWith('.guards/custom-detectors.json') ? { customDetectors: [] } : {}),
        });
        const hits = scanDeterministic(text, fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          recordPreCommitFinding(effPol.mode, `${checkRel}: detected ${cats.join(', ')}`, cats);
        }
      }
    }
  } else {
    let statusRaw = '';
    try {
      statusRaw = execFileSync('git', ['-c', 'core.quotepath=false', 'diff', '--cached', '--name-status', '-z'], {
        cwd: dir,
        encoding: 'utf8',
      });
    } catch (err) {
      console.error(`guards-md pre-commit: unable to inspect staged git index in ${dir} (${err instanceof Error ? err.message : String(err)})`);
      process.exit(2);
    }

    const parts = statusRaw.split('\0').filter(Boolean);
    const stagedPaths = [];
    for (let i = 0; i < parts.length; i += 1) {
      const st = parts[i];
      if (st.startsWith('R') || st.startsWith('C')) {
        if (parts[i + 2]) stagedPaths.push(parts[i + 2]);
        i += 2;
      } else if (st !== 'D') {
        if (parts[i + 1]) stagedPaths.push(parts[i + 1]);
        i += 1;
      } else {
        i += 1;
      }
    }

    for (const sp of stagedPaths) {
      const effPol = collectEffectivePolicyForRelPath(dir, sp);
      if (matchDenyPath(sp, effPol.piiRedaction.denyPaths)) {
        recordPreCommitFinding(effPol.mode, `${sp}: staged file path matches GUARDS.md deny_paths`, ['DENY_PATH']);
      }
    }

    if (stagedPaths.length > 0) {
      const stagedSet = new Set(stagedPaths);
      const lsRaw = execFileSync('git', ['ls-files', '--stage', '-z', '--', ...stagedPaths], {
        cwd: dir,
        encoding: 'utf8',
      });
      for (const entry of lsRaw.split('\0').filter(Boolean)) {
        const tabIdx = entry.indexOf('\t');
        if (tabIdx === -1) continue;
        const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
        const relFile = entry.slice(tabIdx + 1);
        if (meta[0] === '120000' && meta[1]) {
          const effPol = collectEffectivePolicyForRelPath(dir, relFile);
          const rawTarget = execFileSync('git', ['cat-file', '-p', meta[1]], {
            cwd: dir,
            encoding: 'utf8',
          }).trim();
          const resolvedRel = path.posix.normalize(path.posix.join(path.posix.dirname(relFile), rawTarget));
          const targetInside = resolvedRel !== '..' && !resolvedRel.startsWith('../');
          const targetPol = targetInside ? collectEffectivePolicyForRelPath(dir, resolvedRel) : rootPolicy;
          const matchedOwn = matchDenyPath(rawTarget, effPol.piiRedaction.denyPaths)
            || matchDenyPath(resolvedRel, effPol.piiRedaction.denyPaths);
          const matchedTarget = targetInside && matchDenyPath(resolvedRel, targetPol.piiRedaction.denyPaths);
          if (matchedOwn || matchedTarget) {
            const effectiveMode = (matchedOwn && effPol.mode === 'enforce') || (matchedTarget && targetPol.mode === 'enforce')
              ? 'enforce'
              : 'dry-run';
            recordPreCommitFinding(effectiveMode, `${relFile}: staged 120000 symlink target matches GUARDS.md deny_paths`, ['DENY_PATH_SYMLINK']);
          }
        }
      }

      // An external diff program, a textconv driver or `-diff` in .gitattributes would show something else than the added lines.
      const git = (...gitArgs) => execFileSync('git', ['-c', 'core.quotepath=false', ...gitArgs], { cwd: dir, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
      const plainDiff = ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--no-prefix', '-U0', '--no-color'];
      const hidden = git('diff', '--cached', '--no-ext-diff', '--no-textconv', '--no-renames', '--numstat', '-z').split('\0').filter((l) => l.startsWith('-\t-\t')).map((l) => l.slice(4))
        .filter((f) => stagedSet.has(f) && !git('show', `:./${f}`).includes('\0'));
      const diffRaw = `${git(...plainDiff)}\n${hidden.length > 0 ? git(...plainDiff, '--text', '--', ...hidden.map((f) => `:(top,literal)${f}`)) : ''}`;
      let currentFile = '<staged>';
      let currentHunk = [];
      let inHunk = false;
      const flushHunk = () => {
        if (currentHunk.length === 0) return;
        const effPol = currentFile !== '<staged>' ? collectEffectivePolicyForRelPath(dir, currentFile) : rootPolicy;
        const isGuardsFile = currentFile === 'GUARDS.md' || currentFile.endsWith('/GUARDS.md');
        const fileScanOpts = policyToScanOptions(effPol, {
          onlySecrets: !includePii,
          ...(isGuardsFile ? { denylist: [] } : {}),
          ...(currentFile.endsWith('.guards/custom-detectors.json') ? { customDetectors: [] } : {}),
        });
        const hits = scanDeterministic(currentHunk.join('\n'), fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          recordPreCommitFinding(effPol.mode, `${currentFile}: staged diff hunk contains ${cats.join(', ')}`, cats);
        }
        currentHunk = [];
      };
      for (const line of diffRaw.split('\n')) {
        if (line.startsWith('diff --git ')) {
          flushHunk();
          inHunk = false;
        } else if (!inHunk && line.startsWith('+++ ')) {
          flushHunk();
          let unescaped = unescapeGitDiffPath(line.slice(4));
          if (!stagedSet.has(unescaped) && unescaped.startsWith('b/') && stagedSet.has(unescaped.slice(2))) {
            unescaped = unescaped.slice(2);
          }
          currentFile = unescaped;
        } else if (line.startsWith('@@ ')) {
          flushHunk();
          inHunk = true;
        } else if (inHunk && line.startsWith('+')) {
          currentHunk.push(line.slice(1));
        }
      }
      flushHunk();
    }
  }

  const uniqueBlocking = Array.from(new Set(blockingFindings));
  const uniqueDryRun = Array.from(new Set(dryRunFindings));
  if (uniqueBlocking.length === 0 && uniqueDryRun.length === 0) {
    process.exit(0);
  }
  appendGuardReceipt(dir, {
    boundary: 'pre_commit',
    decision: uniqueBlocking.length > 0 ? 'block' : 'flag',
    reasonCode: 'GUARDS_PRE_COMMIT_BLOCKED',
    categories: Array.from(findingCategories),
    ruleCount: uniqueBlocking.length + uniqueDryRun.length,
  });

  for (const f of uniqueDryRun) {
    process.stderr.write(`[dry-run] GUARDS.md pre-commit: ${f}\n`);
  }
  if (uniqueBlocking.length === 0) {
    process.exit(0);
  }
  process.stderr.write(`GUARDS.md pre-commit blocked ${uniqueBlocking.length} violation(s):\n`);
  for (const f of uniqueBlocking) process.stderr.write(`  - ${f}\n`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Zero-Dependency Stdio JSON-RPC 2.0 MCP Dual-Framing Firewall & Server
// ---------------------------------------------------------------------------

function createJsonRpcReader(onMessage, onParseError) {
  let buf = Buffer.alloc(0);
  const read = (text, framing) => {
    try {
      onMessage(parseJsonExact(text), framing);
    } catch (err) {
      if (onParseError) onParseError(err, text);
    }
  };

  return function pushBuffer(chunk) {
    buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk]);

    while (buf.length > 0) {
      let lead = 0;
      while (lead < buf.length && (buf[lead] === 0x0d || buf[lead] === 0x0a || buf[lead] === 0x20 || buf[lead] === 0x09)) {
        lead += 1;
      }
      if (lead > 0) buf = buf.subarray(lead);
      if (buf.length === 0) break;

      const headProbe = buf.subarray(0, Math.min(buf.length, 32)).toString('ascii');
      if (/^content-length\s*:/i.test(headProbe)) {
        let sepIdx = buf.indexOf('\r\n\r\n');
        let sepLen = 4;
        const lfSep = buf.indexOf('\n\n');
        if (lfSep !== -1 && (sepIdx === -1 || lfSep < sepIdx)) {
          sepIdx = lfSep;
          sepLen = 2;
        }
        if (sepIdx === -1) break;
        const headerStr = buf.subarray(0, sepIdx).toString('ascii');
        const m = /content-length\s*:\s*(\d+)/i.exec(headerStr);
        if (!m) {
          buf = buf.subarray(sepIdx + sepLen);
          if (onParseError) onParseError(new Error('Invalid Content-Length header'));
          continue;
        }
        const byteLen = Number(m[1]);
        const totalNeeded = sepIdx + sepLen + byteLen;
        if (buf.length < totalNeeded) break;
        const bodyStr = buf.subarray(sepIdx + sepLen, totalNeeded).toString('utf8');
        buf = buf.subarray(totalNeeded);
        read(bodyStr, 'content-length');
      } else {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) break;
        const lineStr = buf.subarray(0, nlIdx).toString('utf8').trim();
        buf = buf.subarray(nlIdx + 1);
        if (!lineStr) continue;
        read(lineStr, 'ndjson');
      }
    }
  };
}

function writeJsonRpcMessage(stream, msg, framing = 'ndjson') {
  const payload = JSON.stringify(msg);
  if (framing === 'content-length') {
    const byteLen = Buffer.byteLength(payload, 'utf8');
    stream.write(`Content-Length: ${byteLen}\r\n\r\n${payload}`);
  } else {
    stream.write(`${payload}\n`);
  }
}

function hasJsonRpcId(msg) {
  return Boolean(msg && typeof msg === 'object' && Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined && msg.id !== null);
}

function rpcIdKey(id) {
  return JSON.stringify(id);
}

// A path or an address, as the paths it has in this project: as it is written, and where a link leads.
function uriOrPathToRelCheckPaths(dir, rawCandidate, paths = pathSpellings(rawCandidate)) {
  const out = new Set();
  for (const cleaned of paths) {
    const abs = path.isAbsolute(cleaned) ? path.resolve(cleaned) : path.resolve(dir, cleaned);
    let real = abs;
    try {
      real = fs.realpathSync(abs);
    } catch {
      real = abs;
    }
    out.add(cleaned.replace(/\\/g, '/').replace(/^(?:\.\/)+/, ''));
    for (const target of [abs, real]) {
      const rel = path.relative(dir, target).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
      if (rel && !rel.startsWith('../') && rel !== '..') out.add(rel);
      else out.add(target.replace(/\\/g, '/').replace(/^\/+/, ''));
    }
  }
  return Array.from(out);
}

const MCP_READONLY_TOOL_RE = /^(?:read|get|view|list|search|stat|head|tail|inspect|describe|find|grep)(?:_|-|$)/i;

// The files a call names, each with its paths in this project. A text under a name that says nothing counts when such a file is there, and
// a command with a star in it names the files that fit.
function mcpFilesInCall(dir, toolName, args) {
  const isThere = (one) => {
    try {
      return !/^[\\/]{2}/.test(one) && !fs.statSync(path.resolve(dir, one)).isDirectory(); // on Windows // is another computer
    } catch {
      return false;
    }
  };
  const fitting = (one) => {
    const at = one.lastIndexOf('/') + 1;
    const fits = compilePathGlob(`/${one.slice(at).replace(/\[[^\]]*\]/g, '?')}`);
    try {
      return fs.readdirSync(path.resolve(dir, one.slice(0, at) || '.')).filter((name) => (name[0] !== '.' || one[at] === '.') && fits.test(name)).map((name) => one.slice(0, at) + name);
    } catch {
      return [];
    }
  };
  return filesInCall(toolName, args, isThere).map(({ named, paths, inCommand, pattern }) => {
    const all = pattern ? [...paths, ...paths.filter((one) => /[*?[]/.test(one.slice(one.lastIndexOf('/') + 1))).flatMap(fitting)] : paths;
    return { named, inCommand, checkPaths: uriOrPathToRelCheckPaths(dir, '', all) };
  });
}

// What the two programs agree on between themselves. Changing it breaks the talk, and it holds nobody's data.
const MCP_PLAIN_KEYS = new Set(['id', 'jsonrpc', 'method', 'type', 'role', 'level', 'version', 'protocolVersion', 'progressToken', 'requestId', 'toolUseId', 'cursor', 'nextCursor', 'inputSchema', 'outputSchema', 'requestedSchema']);

/** One part of a message with the secrets and personal data taken out. `message` is set for a whole result, params or error, where some fields have a fixed meaning. */
function scrubMcpValue(val, scanOpts, stats, shouldRedact, name = '', message = null) {
  if (val === null || val === undefined || keepsAsIs(val)) return val;
  const found = (hits) => {
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
  };
  if (typeof val === 'string') {
    const opts = message && (name === 'uri' || name === 'uriTemplate') ? { ...scanOpts, onlySecrets: true } : scanOpts; // an address without its e-mail leads nowhere
    const hits = scanNamedText(name, val, opts);
    if (hits.length === 0) return val;
    found(hits);
    return shouldRedact ? redactHits(val, hits, opts) : val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubMcpValue(item, scanOpts, stats, shouldRedact, name, message));
  }
  if (typeof val === 'object') {
    let given = val;
    if (message && typeof val.uri === 'string' && (typeof val.text === 'string' || typeof val.blob === 'string' || name === 'resource' || name === 'contents')) {
      const held = scrubEmbeddedResource(val, message.dir, message.denyPaths, scanOpts, stats, shouldRedact, message.dryRun);
      if (held.deniedUri) {
        message.deniedUri = held.deniedUri;
        return { uri: val.uri, text: '[GUARDS_DENY_PATH_REDACTED]' };
      }
      given = held.resource;
    }
    const isPlain = (key) => message && (MCP_PLAIN_KEYS.has(key) || key === 'blob' || (key === 'text' && given !== val)
      || (key === 'data' && /^(?:image|audio)$/.test(val.type)) || (key === 'name' && (val.type === 'tool_use' || val.inputSchema !== undefined)) || (message.isCall && key === 'uri'));
    const next = {};
    for (const [k, v] of Object.entries(given)) {
      if (isPlain(k)) setField(next, k, v);
      else setField(next, redactFieldName(k, scanOpts, found, shouldRedact), scrubMcpValue(v, scanOpts, stats, shouldRedact, k, k === 'structuredContent' || k === 'arguments' || k === 'input' ? null : message));
    }
    return next;
  }
  return val;
}

function scrubEmbeddedResource(resObj, dir, denyPaths, scanOpts, stats, shouldRedact, dryRun = false) {
  if (!resObj || typeof resObj !== 'object') return { resource: resObj, deniedUri: null };
  if (typeof resObj.uri === 'string') {
    const candidates = uriOrPathToRelCheckPaths(dir, resObj.uri);
    if (candidates.some((c) => matchDenyPath(c, denyPaths))) {
      if (dryRun) {
        process.stderr.write(`[dry-run] GUARDS.md deny_paths flagged embedded MCP resource "${resObj.uri}"\n`);
      } else {
        return { resource: null, deniedUri: resObj.uri };
      }
    }
  }
  const next = { ...resObj };
  if (typeof next.text === 'string') {
    next.text = scrubMcpValue(next.text, scanOpts, stats, shouldRedact);
  }
  if (typeof next.blob === 'string' && next.blob.length > 0 && next.blob.length <= 2 * 1024 * 1024) {
    try {
      const decoded = Buffer.from(next.blob, 'base64').toString('utf8');
      if (!decoded.includes('\uFFFD')) {
        const hits = scanDeterministic(decoded, scanOpts);
        if (hits.length > 0) {
          for (const h of hits) stats.categories.add(h.category);
          stats.hitCount += hits.length;
          if (shouldRedact) {
            next.blob = Buffer.from(redactOnePass(decoded, scanOpts), 'utf8').toString('base64');
          }
        }
      }
    } catch {
      // leave binary blob intact
    }
  }
  return { resource: next, deniedUri: null };
}

function cmdMcpWrap(args) {
  let dir = process.cwd();
  let jsonrpcErrors = false;
  let cmdArgs = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--') {
      cmdArgs = args.slice(i + 1);
      break;
    } else if (a === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (a === '--jsonrpc-errors') {
      jsonrpcErrors = true;
    } else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for mcp-wrap (pass "--" before wrapped command arguments)`);
      process.exit(1);
    } else {
      cmdArgs = args.slice(i);
      break;
    }
  }

  if (cmdArgs.length === 0) {
    console.error('Usage: guards-md mcp-wrap [--dir <path>] [--jsonrpc-errors] [--] <command> [args...]');
    process.exit(2);
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const dryRun = policy.mode === 'dry-run';
  const scanOpts = policyToScanOptions(policy);
  const pendingRequests = new Map();
  let clientFraming = 'ndjson';
  let childFraming = null;

  const child = spawn(cmdArgs[0], cmdArgs.slice(1), {
    stdio: ['pipe', 'pipe', 'inherit'],
    env: process.env,
  });

  child.on('error', (err) => {
    process.stderr.write(`guards-md mcp-wrap failed to start "${cmdArgs[0]}": ${err.message}\n`);
    process.exit(2);
  });

  const sendToClient = (msg) => writeJsonRpcMessage(process.stdout, msg, clientFraming);
  const sendToChild = (msg) => writeJsonRpcMessage(child.stdin, msg, childFraming || clientFraming);

  const onClientMessage = (msg, framing) => {
    clientFraming = framing;
    if (childFraming === null) childFraming = framing;

    if (!msg || typeof msg !== 'object') return;
    // Several messages in one array. MCP has none of these since June 2025, and a server that still takes them may run every call in it.
    if (Array.isArray(msg)) {
      const reason = 'GUARDS.md: messages in a batch are not passed on. Send each one by itself.';
      if (dryRun) {
        process.stderr.write(`[dry-run] ${reason}\n`);
        sendToChild(msg);
        return;
      }
      const waiting = msg.filter((one) => one && typeof one.method === 'string' && hasJsonRpcId(one)).map((one) => one.id);
      for (const id of waiting.length > 0 ? waiting : [null]) sendToClient({ jsonrpc: '2.0', id, error: { code: -32600, message: reason } });
      process.stderr.write(`guards-md mcp-wrap: a batch of ${msg.length} was not passed on.\n`);
      return;
    }
    const isRequest = typeof msg.method === 'string' && hasJsonRpcId(msg);
    // A call without an id waits for no answer, but a server can still run it. No MCP client sends one.
    if (!isRequest && !dryRun && (msg.method === 'tools/call' || msg.method === 'resources/read' || msg.method === 'resources/subscribe')) {
      process.stderr.write(`guards-md mcp-wrap: a ${msg.method} without an id was not passed on.\n`);
      return;
    }

    if (msg.method === 'tools/call' && isRequest) {
      const toolName = String(msg.params?.name || '');
      const toolArgs = msg.params?.arguments ?? {};
      const isReadOnlyTool = MCP_READONLY_TOOL_RE.test(toolName);

      for (const { named: rawCand, inCommand, checkPaths } of mcpFilesInCall(dir, toolName, toolArgs)) {
        if (!isReadOnlyTool && !inCommand && checkPaths.some((p) => isSelfProtectedPath(p, dir))) {
          const reason = `GUARDS.md self-protection blocked MCP tool "${toolName}" on "${rawCand}"`;
          if (!dryRun) {
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          process.stderr.write(`[dry-run] ${reason}\n`);
        }
        if (checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
          const reason = `GUARDS.md deny_paths blocked MCP tool "${toolName}" on "${rawCand}"`;
          if (!dryRun) {
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          process.stderr.write(`[dry-run] ${reason}\n`);
        }
      }

      const tcAction = policy.boundaries.toolCall;
      if (tcAction !== 'off' && scanOpts.enabled) {
        const tcScanOpts = tcAction === 'block_secrets' ? { ...scanOpts, onlySecrets: true } : scanOpts;
        const stats = { hitCount: 0, categories: new Set() };
        const scrubbedArgs = scrubMcpValue(toolArgs, tcScanOpts, stats, tcAction === 'redact' && !dryRun);
        if (stats.hitCount > 0) {
          const cats = Array.from(stats.categories).join(', ');
          if ((tcAction === 'block_secrets' || tcAction === 'block') && !dryRun) {
            const reason = `GUARDS.md boundaries.tool_call (${tcAction}) blocked MCP tool "${toolName}" (${cats})`;
            if (jsonrpcErrors) {
              sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
            } else {
              sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
            }
            return;
          }
          if (tcAction === 'redact' && !dryRun && msg.params) {
            msg.params = { ...msg.params, arguments: scrubbedArgs };
          }
        }
      }
    }

    if ((msg.method === 'resources/read' || msg.method === 'resources/subscribe') && isRequest) {
      const uri = String(msg.params?.uri || '');
      const checkPaths = uriOrPathToRelCheckPaths(dir, uri);
      if (checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
        const reason = `GUARDS.md deny_paths blocked MCP resource "${uri}"`;
        if (!dryRun) {
          sendToClient({
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32002,
              message: reason,
              data: { uri, reasonCode: 'GUARDS_DENY_PATH' },
            },
          });
          return;
        }
        process.stderr.write(`[dry-run] ${reason}\n`);
      }
    }

    // Everything else that goes to the server: the values for a prompt, and what the client answers when the server asks for a text or a form.
    const tcAction = policy.boundaries.toolCall;
    const field = ['params', 'result', 'error'].find((one) => msg[one] && typeof msg[one] === 'object');
    if (field && msg.method !== 'tools/call' && msg.method !== 'initialize' && tcAction !== 'off' && scanOpts.enabled) {
      const stats = { hitCount: 0, categories: new Set() };
      const refuses = tcAction === 'block_secrets' || tcAction === 'block';
      const clean = scrubMcpValue(msg[field], refuses && tcAction === 'block_secrets' ? { ...scanOpts, onlySecrets: true } : scanOpts, stats, (refuses || tcAction === 'redact') && !dryRun, '', { dir, denyPaths: [], dryRun, isCall: true });
      if (stats.hitCount > 0) {
        if (refuses && isRequest && !dryRun) {
          sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: `GUARDS.md boundaries.tool_call (${tcAction}) blocked ${msg.method} (${Array.from(stats.categories).join(', ')})` } });
          return;
        }
        msg = { ...msg, [field]: clean };
      }
    }

    if (isRequest) {
      pendingRequests.set(rpcIdKey(msg.id), { method: msg.method });
    }
    sendToChild(msg);
  };

  const onChildMessage = (msg, framing) => {
    childFraming = framing;
    if (!msg || typeof msg !== 'object') return;
    if (Array.isArray(msg)) {
      for (const one of msg) onChildMessage(one, framing); // each is looked through like a single one
      return;
    }

    const isAnswer = typeof msg.method !== 'string';
    const reqMeta = isAnswer && hasJsonRpcId(msg) ? pendingRequests.get(rpcIdKey(msg.id)) : null;
    if (isAnswer && hasJsonRpcId(msg)) pendingRequests.delete(rpcIdKey(msg.id));

    // All that a server sends is looked through: its answers and errors, what it writes into the log, and what it asks the client.
    const outAction = policy.boundaries.toolOutput;
    for (const field of outAction !== 'off' && scanOpts.enabled ? ['params', 'result', 'error'] : []) {
      if (!msg[field] || typeof msg[field] !== 'object') continue;
      const shouldBlock = outAction === 'block' && !dryRun;
      const stats = { hitCount: 0, categories: new Set() };
      const message = { dir, denyPaths: policy.piiRedaction.denyPaths, dryRun, deniedUri: null };
      // What a server says about itself and its tools is written by its author, and may show an address or a number as an example.
      const opts = /^(?:initialize|tools\/list|prompts\/list|resources\/templates\/list)$/.test(reqMeta?.method || '') ? { ...scanOpts, onlySecrets: true } : scanOpts;
      const clean = scrubMcpValue(msg[field], opts, stats, outAction === 'redact' && !dryRun, '', message);
      const cats = Array.from(stats.categories).join(', ');
      const denied = message.deniedUri && `GUARDS.md deny_paths blocked embedded MCP resource "${message.deniedUri}"`;
      if (field === 'result' && (denied || (shouldBlock && stats.hitCount > 0))) {
        const reason = denied || `GUARDS.md boundaries.tool_output blocked MCP response (${cats})`;
        const isCall = !reqMeta || reqMeta.method === 'tools/call'; // only the answer to a call can say by itself that it failed
        if (!isCall || jsonrpcErrors) sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        else sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
        return;
      }
      if (field === 'params' && shouldBlock && stats.hitCount > 0) {
        const reason = `GUARDS.md boundaries.tool_output blocked ${msg.method} from the MCP server (${cats})`;
        process.stderr.write(`guards-md mcp-wrap: ${reason}\n`);
        if (hasJsonRpcId(msg)) sendToChild({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        return;
      }
      if (field === 'error' && shouldBlock && stats.hitCount > 0) {
        msg.error = { code: typeof msg.error.code === 'number' ? msg.error.code : -32002, message: `GUARDS.md boundaries.tool_output blocked MCP error payload (${cats})` };
      } else if (stats.hitCount > 0 || denied) msg[field] = clean;
    }

    sendToClient(msg);
  };

  // A message that cannot be looked through, such as one with thousands of levels, is not passed on. Who waits for an answer to it gets one.
  const answerUnread = (err, text = '', send = sendToClient) => {
    let id;
    try {
      ({ id } = JSON.parse(text));
    } catch {
      return; // no JSON, so nobody can be waiting for this id
    }
    if (id !== undefined && id !== null) send({ jsonrpc: '2.0', id, error: { code: -32600, message: `GUARDS.md could not look through this message, so it was not passed on (${err.message})` } });
  };
  const feedClient = createJsonRpcReader(onClientMessage, (err, text) => {
    process.stderr.write(`guards-md mcp-wrap client frame parse error: ${err.message}\n`);
    answerUnread(err, text);
  });
  const feedChild = createJsonRpcReader(onChildMessage, (err, text) => {
    process.stderr.write(`guards-md mcp-wrap server frame parse error: ${err.message}\n`);
    answerUnread(err, text);
  });

  endWhenNobodyReads(() => child.kill());
  child.stdin.on('error', () => {}); // the server has gone; its exit code follows
  readAtPaceOf(process.stdin, child.stdin, feedClient);
  process.stdin.on('end', () => {
    try {
      feedClient(Buffer.from('\n')); // a last message without a line end counts too
      child.stdin.end();
    } catch {
      // ignore closed pipe
    }
  });
  readAtPaceOf(child.stdout, process.stdout, feedChild);
  child.on('close', (code) => {
    feedChild(Buffer.from('\n'));
    endAfterOutput(code ?? 0);
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      try {
        child.kill(sig);
      } catch {
        // ignore
      }
    });
  }
}

function loadApprovedCatalogObject() {
  const repoCatalog = path.resolve(__dirname, '../../catalog.json');
  const bundledCatalog = path.resolve(__dirname, './catalog.json');
  const catalogPath = fs.existsSync(repoCatalog) ? repoCatalog : bundledCatalog;
  return JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
}

function cmdMcpServer(args) {
  let dir = process.cwd();
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else {
      console.error(`Unknown option "${a}" for mcp-server`);
      process.exit(1);
    }
  }

  let activeFraming = 'ndjson';
  const reply = (msg) => writeJsonRpcMessage(process.stdout, msg, activeFraming);

  const tools = [
    {
      name: 'guards_compile_policy',
      description: 'Compile a plain-English stack and threat description into a schema-verified GUARDS.md 1.0 policy (offline deterministic facet compiler; scrubs credentials locally before extraction).',
      inputSchema: {
        type: 'object',
        properties: {
          prompt: { type: 'string', description: 'Plain-English description of your application stack, sensitive paths, tools, and risks (<= 4096 chars).' },
          template: {
            type: 'string',
            enum: ['coding-agent', 'fintech-pci', 'healthcare-clinical', 'support-vault', 'byog-custom', 'air-gapped'],
            description: 'Optional starter workload template baseline to tighten monotonically.',
          },
        },
        required: ['prompt'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_validate',
      description: 'Validate GUARDS.md 1.0 YAML frontmatter, optional BYOG custom-detectors.json, or monotonic directory policy inheritance.',
      inputSchema: {
        type: 'object',
        properties: {
          directory: { type: 'string', description: 'Optional directory path to scan for GUARDS.md files.' },
          markdown: { type: 'string', description: 'Optional raw GUARDS.md markdown content to validate directly.' },
          customDetectors: { type: 'object', description: 'Optional .guards/custom-detectors.json object.' },
        },
        additionalProperties: false,
      },
    },
    {
      name: 'guards_redact',
      description: 'Redact secrets and structured PII from text using the active deterministic GUARDS.md policy.',
      inputSchema: {
        type: 'object',
        properties: {
          text: { type: 'string', description: 'Input text to scan and redact.' },
          markdown: { type: 'string', description: 'Optional GUARDS.md text. Only its deny_paths are added to the project list.' },
          onlySecrets: { type: 'boolean', description: 'When true, redact only secret credentials.' },
          chunkSize: { type: 'string', enum: ['4-char', '16-char', '64-char', 'full'] },
        },
        required: ['text'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_check_path',
      description: 'Check whether a file path is permitted or blocked by GUARDS.md deny_paths and self-protection rules.',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Repository-relative or absolute path to check.' },
          markdown: { type: 'string', description: 'Optional GUARDS.md text. Only its deny_paths are added to the project list.' },
          write: { type: 'boolean', description: 'Whether the intended operation mutates the file.' },
        },
        required: ['path'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_catalog',
      description: 'Return the open-source GUARDS.md 1.0 package and complementary tool catalog JSON.',
      inputSchema: {
        type: 'object',
        properties: {},
        additionalProperties: false,
      },
    },
  ];

  const handleMessage = (msg, framing) => {
    activeFraming = framing;
    if (!msg || typeof msg !== 'object') return;
    const hasId = hasJsonRpcId(msg);
    const method = msg.method;

    if (!method) return;

    if (method === 'initialize') {
      const requestedVer = typeof msg.params?.protocolVersion === 'string' && msg.params.protocolVersion
        ? msg.params.protocolVersion
        : '2024-11-05';
      if (hasId) {
        reply({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: requestedVer,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: 'guards-md',
              version: CLI_VERSION,
            },
          },
        });
      }
      return;
    }

    if (method.startsWith('notifications/')) {
      return;
    }

    if (method === 'ping') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: {} });
      return;
    }

    if (method === 'tools/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { tools } });
      return;
    }

    if (method === 'resources/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { resources: [] } });
      return;
    }

    if (method === 'prompts/list') {
      if (hasId) reply({ jsonrpc: '2.0', id: msg.id, result: { prompts: [] } });
      return;
    }

    if (method === 'tools/call') {
      if (!hasId) return;
      const toolName = String(msg.params?.name || '');
      const tArgs = msg.params?.arguments ?? {};

      try {
        if (toolName === 'guards_compile_policy' || toolName === 'guards_compile') {
          const compiled = compilePolicyFromPrompt(String(tArgs.prompt ?? ''), { template: tArgs.template });
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: !compiled.ok, content: [{ type: 'text', text: JSON.stringify(compiled) }], structuredContent: compiled },
          });
          return;
        }

        if (toolName === 'guards_validate' || toolName === 'guards_validate_policy') {
          let customCount = 0;
          if (tArgs.customDetectors !== undefined && tArgs.customDetectors !== null) {
            const cd = validateCustomDetectorsConfig(tArgs.customDetectors);
            if (!cd.ok) {
              const cdOut = { ok: false, valid: false, error: `customDetectors: ${cd.error}` };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: true, content: [{ type: 'text', text: JSON.stringify(cdOut) }], structuredContent: cdOut },
              });
              return;
            }
            customCount = cd.detectors.length;
          }
          if (typeof tArgs.markdown === 'string') {
            try {
              const policy = parseGuardsFile(tArgs.markdown);
              const out = { ok: true, valid: true, customDetectorsCount: customCount, policy };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
              });
            } catch (err) {
              const out = { ok: false, valid: false, error: err instanceof Error ? err.message : String(err) };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: true, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
              });
            }
            return;
          }
          const target = typeof tArgs.directory === 'string' && tArgs.directory
            ? path.resolve(dir, tArgs.directory)
            : dir;
          const tree = validatePolicyTree(target);
          const out = {
            ok: tree.ok,
            valid: tree.ok,
            customDetectorsCount: customCount,
            rootDir: tree.rootDir,
            filesChecked: tree.filesChecked,
            errors: tree.errors,
            policies: tree.policies,
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: !tree.ok, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_redact' || toolName === 'guards_redact_sample') {
          const text = String(tArgs.text ?? '');
          const guardsPath = path.join(dir, 'GUARDS.md');
          const repoPolicy = fs.lstatSync(guardsPath, { throwIfNoEntry: false })
            ? parseGuardsFile(policyTextAt(fs, guardsPath))
            : createDefaultGuardsPolicy();
          const basePolicy = { ...repoPolicy, allowSubdirRelax: false };
          const policy = typeof tArgs.markdown === 'string' && tArgs.markdown.trim()
            ? mergeGuardsPolicies(basePolicy, tArgs.markdown)
            : basePolicy;
          const customRes = loadRepoCustomDetectorsResult(dir);
          if (!customRes.ok) {
            reply({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: customRes.error }],
              },
            });
            return;
          }
          const scanOpts = policyToScanOptions(policy, {
            onlySecrets: Boolean(tArgs.onlySecrets),
            customDetectors: customRes.detectors,
          });
          const chunkMode = ['4-char', '16-char', '64-char', 'full'].includes(tArgs.chunkSize)
            ? tArgs.chunkSize
            : 'full';
          const hits = scanDeterministic(text, scanOpts);
          let redactedText = hits.length > 0 ? redactOnePass(text, scanOpts) : text;
          if (chunkMode !== 'full') {
            const step = chunkMode === '4-char' ? 4 : (chunkMode === '64-char' ? 64 : 16);
            const chunks = [];
            for (let i = 0; i < text.length; i += step) chunks.push(text.slice(i, i + step));
            redactedText = Array.from(guardStreamSync(chunks, scanOpts)).join('');
          }
          const out = {
            redactedText,
            chunkMode,
            hitCount: hits.length,
            categories: Array.from(new Set(hits.map((h) => h.category))),
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_check_path') {
          const rawPath = String(tArgs.path ?? '');
          const isWrite = Boolean(tArgs.write);
          const guardsPath = path.join(dir, 'GUARDS.md');
          const repoPolicy = fs.lstatSync(guardsPath, { throwIfNoEntry: false })
            ? parseGuardsFile(policyTextAt(fs, guardsPath))
            : createDefaultGuardsPolicy();
          const basePolicy = { ...repoPolicy, allowSubdirRelax: false };
          const policy = typeof tArgs.markdown === 'string' && tArgs.markdown.trim()
            ? mergeGuardsPolicies(basePolicy, tArgs.markdown)
            : basePolicy;
          const checkPaths = uriOrPathToRelCheckPaths(dir, rawPath);
          const selfBlocked = isWrite && checkPaths.some((p) => isSelfProtectedPath(p));
          const denyBlocked = checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths));
          const denied = selfBlocked || denyBlocked;
          const out = {
            allowed: !denied,
            denied,
            path: rawPath,
            reason: selfBlocked
              ? 'GUARDS_SELF_PROTECTED_PATH'
              : (denyBlocked ? 'GUARDS_DENY_PATH' : null),
          };
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
          });
          return;
        }

        if (toolName === 'guards_catalog' || toolName === 'guards_list_catalog') {
          loadCatalog().then((catalog) => reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(catalog) }], structuredContent: catalog },
          }), (err) => reply({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: err.message }] } }));
          return;
        }

        reply({
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32602, message: `Unknown tool "${toolName}"` },
        });
      } catch (err) {
        reply({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: true,
            content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
          },
        });
      }
      return;
    }

    if (hasId) {
      reply({
        jsonrpc: '2.0',
        id: msg.id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  };

  const feed = createJsonRpcReader(handleMessage, (err) => {
    process.stderr.write(`guards-md mcp-server parse error: ${err.message}\n`);
  });
  endWhenNobodyReads();
  readAtPaceOf(process.stdin, process.stdout, feed);
  process.stdin.on('end', () => feed(Buffer.from('\n'))); // the program ends by itself once every answer is out
}

// With its version: what stands in front of a server should not change by itself. Running wrap-config again brings it up to date.
const MCP_LAUNCHER = `mcp-guards@${CLI_VERSION}`;

export function wrapMcpConfigObject(rawConfig) {
  const config = JSON.parse(JSON.stringify(rawConfig || {}));
  const wrapped = [];
  const skipped = [];
  const why = {}; // why a server is left as it is
  const skip = (name, reason) => {
    skipped.push(name);
    why[name] = reason;
  };

  for (const mapKey of ['mcpServers', 'servers']) {
    const mapObj = config[mapKey];
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) continue;
    for (const [serverName, entry] of Object.entries(mapObj)) {
      if (!entry || typeof entry !== 'object' || typeof entry.command !== 'string') {
        skip(serverName, entry?.url || entry?.serverUrl || entry?.httpUrl ? 'it is reached at an address and not started by a command, so its calls do not pass through here' : 'it names no command to start');
        continue;
      }
      const existingArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
      const alreadyWrapped = serverName === 'guards-md'
        || serverName === 'mcp-guards'
        || entry.command === 'mcp-guards'
        || existingArgs.some((a) => a === 'mcp-guards' || a.startsWith('mcp-guards@') || a === '@framers/mcp-guards' || a === 'mcp-wrap');
      if (alreadyWrapped) {
        const at = existingArgs.findIndex((a) => /^mcp-guards(?:@[\w.-]+)?$/.test(a));
        if (entry.command === 'npx' && at !== -1 && existingArgs[at] !== MCP_LAUNCHER) {
          mapObj[serverName] = { ...entry, args: existingArgs.map((a, i) => (i === at ? MCP_LAUNCHER : a)) };
          wrapped.push(serverName);
        } else skip(serverName, 'it is wrapped already');
        continue;
      }
      mapObj[serverName] = {
        ...entry,
        command: 'npx',
        args: ['-y', MCP_LAUNCHER, '--', entry.command, ...existingArgs],
      };
      wrapped.push(serverName);
    }
  }
  return { config, wrapped, skipped, why };
}

// The way back: the same settings with each server started as before. Only the form that wrap-config writes is taken back. A server
// that somebody put behind mcp-guards in another way is named, and stays as it is.
function unwrapMcpConfigObject(rawConfig) {
  const config = structuredClone(rawConfig || {});
  const [unwrapped, other] = [[], []];
  for (const servers of [config.mcpServers, config.servers]) {
    if (!servers || typeof servers !== 'object' || Array.isArray(servers)) continue;
    for (const [name, entry] of Object.entries(servers)) {
      const args = Array.isArray(entry?.args) ? entry.args.map(String) : [];
      const own = args.includes('--') ? args.slice(0, args.indexOf('--')) : args;
      if (own.includes('--server') || !args.some((a) => /^mcp-guards(?:@[\w.-]+)?$/.test(a))) continue;
      if (entry.command !== 'npx' || args[0] !== '-y' || !/^mcp-guards(?:@[\w.-]+)?$/.test(args[1]) || args[2] !== '--' || args.length < 4) {
        other.push(name);
        continue;
      }
      servers[name] = { ...entry, command: args[3], args: entry.args.slice(4) };
      if (args.length === 4) delete servers[name].args;
      unwrapped.push(name);
    }
  }
  return { config, unwrapped, other };
}

// Where the agents keep the MCP servers of a project.
const MCP_FILES = ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', AGENT_FILES.gemini[0]];

// The same settings to look at, without what a person would not want on a screen or in an agent's transcript.
function withoutMcpSecrets(config) {
  const shown = structuredClone(config);
  for (const servers of [shown.mcpServers, shown.servers]) {
    for (const entry of Object.values(servers && typeof servers === 'object' ? servers : {})) {
      if (!entry || typeof entry !== 'object') continue;
      for (const part of ['env', 'headers']) {
        if (!entry[part] || typeof entry[part] !== 'object') continue;
        for (const [name, value] of Object.entries(entry[part])) if (!/^\$\{[^}]+\}$/.test(String(value))) entry[part][name] = '(hidden)';
      }
      if (Array.isArray(entry.args)) entry.args = entry.args.map((a) => (typeof a === 'string' ? redactOnePass(a, { presets: ['secrets'] }) : a));
    }
  }
  return shown;
}

function cmdMcpWrapConfig(args) {
  let targetFile = null;
  let dryRun = false;
  let off = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--dry-run') dryRun = true;
    else if (a === '--off') off = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for mcp-wrap-config`);
      process.exit(1);
    } else {
      targetFile = path.resolve(a);
    }
  }
  if (!targetFile) {
    console.error('Usage: mcp-guards wrap-config <mcp.json> [--dry-run] [--off]');
    process.exit(1);
  }
  let opened;
  try {
    opened = openSettings(targetFile, true);
    if (opened.text === null) throw new Error(`There is no file ${targetFile}. Name the file your agent keeps its MCP servers in: .mcp.json for Claude Code, .cursor/mcp.json for Cursor, .vscode/mcp.json for VS Code.`);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  if (off) {
    const { config, unwrapped, other } = unwrapMcpConfigObject(opened.value);
    if (unwrapped.length > 0 && !dryRun) fs.writeFileSync(targetFile, settingsText(opened, config), 'utf8');
    console.log([
      `${dryRun ? '[dry-run] Would start' : 'Start'} without mcp-guards again in ${targetFile}: ${inWords(unwrapped) || 'none'}`,
      ...other.map((name) => `Left as it is: ${name}. Why: it is behind mcp-guards in a form that wrap-config does not write.`),
    ].join('\n'));
    return;
  }
  const { config, wrapped, skipped, why } = wrapMcpConfigObject(opened.value);
  const said = [
    `${dryRun ? '[dry-run] Would be wrapped' : 'Wrapped'} in ${targetFile}: ${inWords(wrapped) || 'none'}`,
    ...skipped.map((name) => `Left as it is: ${name}. Why: ${why[name]}.`),
    ...(wrapped.length + skipped.length === 0 ? ['This file lists no MCP server under mcpServers or servers.'] : []),
  ].join('\n');
  if (dryRun) {
    process.stdout.write(`${JSON.stringify(withoutMcpSecrets(config), null, 2)}\n`);
    console.error(`${said}\nValues under env and headers are hidden here. The file keeps them.`);
    return;
  }
  if (wrapped.length > 0) fs.writeFileSync(targetFile, settingsText(opened, config), 'utf8');
  console.log(said);
}

// The list of packages: the bundled one, or the one a company names in GUARDS_CATALOG_URL (an https address or a file).
async function loadCatalog(explicitSource = '') {
  const source = explicitSource || String(process.env.GUARDS_CATALOG_URL || '').trim();
  let catalog;
  if (!source) catalog = loadApprovedCatalogObject();
  else if (/^http:\/\//i.test(source)) throw new Error('Refusing insecure http:// catalog URL; use https:// or a local file path.');
  else if (/^https:\/\//i.test(source)) {
    try {
      const res = await fetch(source, { headers: { Accept: 'application/json' } });
      if (res.url && !res.url.toLowerCase().startsWith('https://')) throw new Error(`Refusing insecure HTTPS-to-HTTP redirect to ${res.url}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      catalog = await res.json();
    } catch (err) {
      throw new Error(`Failed to fetch catalog from ${source}: ${err instanceof Error ? err.message : String(err)}`);
    }
  } else {
    try {
      catalog = JSON.parse(fs.readFileSync(path.resolve(source), 'utf8'));
    } catch (err) {
      throw new Error(`Failed to load catalog file ${source}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (!catalog || typeof catalog !== 'object' || !Array.isArray(catalog.packages)) throw new Error('Invalid catalog JSON: expected top-level "packages" array.');
  return catalog;
}

async function cmdCatalog(args) {
  let jsonOut = false;
  let explicitSource = '';
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--catalog' && args[i + 1]) { explicitSource = args[i + 1]; i += 1; }
    else if (a.startsWith('--catalog=')) explicitSource = a.slice('--catalog='.length);
    else {
      console.error(`Unknown option "${a}" for catalog`);
      process.exit(1);
    }
  }
  let catalog;
  try {
    catalog = await loadCatalog(explicitSource);
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
  if (jsonOut) {
    console.log(JSON.stringify(catalog, null, 2));
    return;
  }
  console.log(`Open-Source Guardrails Catalog (${catalog.issuer || 'custom'}${catalog.jurisdiction ? `, ${catalog.jurisdiction}` : ''})`);
  if (catalog.catalog_url) console.log(`Catalog URL: ${catalog.catalog_url}`);
  for (const pkg of catalog.packages) {
    console.log(`  - ${pkg.package_name}@${pkg.version} [${pkg.runtime}]`);
    console.log(`    install: ${pkg.install_command}`);
    if (Array.isArray(pkg.streaming_modes)) {
      console.log(`    modes:   ${pkg.streaming_modes.join(', ')}`);
    }
  }
}

function cmdCompile(args) {
  let promptParts = [];
  let outPath = null;
  let template = undefined;
  let writeCustom = false;
  let jsonOut = false;
  let dryRun = false;
  let force = false;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--out' && args[i + 1]) { outPath = path.resolve(args[i + 1]); i += 1; }
    else if (a === '--template' && args[i + 1]) { template = args[i + 1]; i += 1; }
    else if (a === '--write-custom-detectors') writeCustom = true;
    else if (a === '--json') jsonOut = true;
    else if (a === '--dry-run') dryRun = true;
    else if (a === '--force') force = true;
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for compile`);
      process.exit(1);
    } else {
      promptParts.push(a);
    }
  }
  const prompt = promptParts.join(' ').trim();
  if (!prompt) {
    console.error('Usage: guards-md compile "<stack and risk description>" [--template <id>] [--out <path>] [--write-custom-detectors] [--json] [--dry-run] [--force]');
    process.exit(1);
  }
  const compiled = compilePolicyFromPrompt(prompt, { template });
  if (!compiled.ok) {
    console.error(`Compile failed: ${compiled.error}`);
    process.exit(1);
  }
  if (dryRun || !outPath) {
    if (jsonOut) console.log(JSON.stringify(compiled, null, 2));
    else process.stdout.write(compiled.markdown);
    return;
  }
  const outDir = path.dirname(outPath);
  let outStat = null;
  try {
    outStat = fs.lstatSync(outPath);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      console.error(`Failed to inspect ${outPath}: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }
  if (outStat) {
    if (outStat.isSymbolicLink()) {
      console.error(`Refusing to write GUARDS.md through symlink at ${outPath}`);
      process.exit(1);
    }
    if (!force) {
      console.error(`Refusing to overwrite existing ${outPath} without --force`);
      process.exit(1);
    }
  }

  const hasCustomToWrite = Boolean(
    writeCustom && compiled.customDetectors && Array.isArray(compiled.customDetectors.detectors) && compiled.customDetectors.detectors.length > 0,
  );
  const guardsDir = path.join(outDir, '.guards');
  const cdPath = path.join(guardsDir, 'custom-detectors.json');

  if (hasCustomToWrite) {
    let guardsDirStat = null;
    try {
      guardsDirStat = fs.lstatSync(guardsDir);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${guardsDir}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    if (guardsDirStat) {
      if (guardsDirStat.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${guardsDir} is a symlink`);
        process.exit(1);
      }
      if (!guardsDirStat.isDirectory()) {
        console.error(`Refusing to write custom detectors: ${guardsDir} is not a directory`);
        process.exit(1);
      }
    }

    let cdStat = null;
    try {
      cdStat = fs.lstatSync(cdPath);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${cdPath}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    if (cdStat) {
      if (cdStat.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${cdPath} is a symlink`);
        process.exit(1);
      }
      if (!force) {
        console.error(`Refusing to overwrite existing ${cdPath} without --force`);
        process.exit(1);
      }
    }
  }

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, compiled.markdown, 'utf8');
  if (!jsonOut) console.log(`Compiled GUARDS.md -> ${outPath} (compiler=${compiled.compiler}, facets=${compiled.facets.map((f) => f.id).join(',') || 'floor'})`);

  if (hasCustomToWrite) {
    fs.mkdirSync(guardsDir, { recursive: true });
    let outDirReal;
    let guardsDirReal;
    try {
      outDirReal = fs.realpathSync(outDir);
      guardsDirReal = fs.realpathSync(guardsDir);
    } catch (err) {
      console.error(`Failed to verify resolved custom-detectors directory: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
    const relParent = path.relative(outDirReal, guardsDirReal);
    if (!relParent || relParent === '..' || relParent.startsWith(`..${path.sep}`) || path.isAbsolute(relParent)) {
      console.error(`Refusing to write custom detectors: resolved parent ${guardsDirReal} escapes ${outDirReal}`);
      process.exit(1);
    }
    try {
      const postCheck = fs.lstatSync(cdPath);
      if (postCheck.isSymbolicLink()) {
        console.error(`Refusing to write custom detectors: ${cdPath} is a symlink`);
        process.exit(1);
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        console.error(`Failed to inspect ${cdPath}: ${err instanceof Error ? err.message : String(err)}`);
        process.exit(1);
      }
    }
    fs.writeFileSync(cdPath, `${JSON.stringify(compiled.customDetectors, null, 2)}\n`, 'utf8');
    if (!jsonOut) console.log(`Wrote BYOG custom detectors -> ${cdPath}`);
  }
  if (jsonOut) console.log(JSON.stringify({ ...compiled, outPath, ...(hasCustomToWrite ? { customDetectorsPath: cdPath } : {}) }, null, 2));
}

function cmdConvertGuardrails(args) {
  let source = null;
  let outPath = null;
  let force = false;
  let dryRun = false;
  let report = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--out' && args[i + 1] && !args[i + 1].startsWith('-')) { outPath = path.resolve(args[i + 1]); i += 1; }
    else if (args[i] === '--force') force = true;
    else if (args[i] === '--dry-run') dryRun = true;
    else if (args[i] === '--report') report = true;
    else if (!args[i].startsWith('-') && !source) source = args[i];
    else {
      console.error(args[i] === '--out' ? 'Missing value for --out' : args[i].startsWith('-') ? `Unknown option "${args[i]}" for convert-guardrails` : `Two files were named: ${source} and ${args[i]}`);
      process.exit(1);
    }
  }
  if (!source) {
    console.error('Usage: guards-md convert-guardrails <source-file> [--out <dest>] [--dry-run] [--report] [--force]');
    process.exit(1);
  }
  const srcPath = path.resolve(source);
  const dest = outPath ?? path.join(path.dirname(srcPath), 'GUARDS.md');
  const folder = path.dirname(dest);
  const below = gitFolderBelowTop(folder) ?? (folder !== process.cwd() && isInside(process.cwd(), folder));
  const fail = (why) => {
    console.error(`${why}. Nothing was written.`);
    process.exit(1);
  };
  const kindOf = (file) => fs.statSync(file, { throwIfNoEntry: false });
  if (!kindOf(srcPath)) fail(`There is no file ${srcPath}`);
  if (kindOf(srcPath).isDirectory()) fail(`${srcPath} is a folder. Name the file in it`);
  let text;
  let converted;
  let parsed;
  try {
    text = policyTextAt(fs, srcPath).replace(/^\uFEFF/, '');
    // A header that starts loosely or has no end would be taken for text, and the list in it would be lost.
    if (!/^---\r?\n/.test(text) && /^\s*---(?:ya?ml)?[ \t]*(?:#.*)?\r?\n/i.test(text)) fail(`${srcPath} has to start with --- in line 1, with nothing before or behind it`);
    if (/^---\r?\n/.test(text) && !/\n---[ \t]*(?:\r?\n|$)/.test(text)) fail(`${srcPath} starts a header with --- in line 1, and no second --- ends it`);
    const rendered = convertGuardrailsMd(text);
    converted = below ? rendered.replace(/^mode: (?:enforce|dry-run)\n/m, '') : rendered;
    parsed = parseGuardsFile(converted);
  } catch (err) {
    fail(`${srcPath} could not be converted: ${(err instanceof Error ? err.message : String(err)).replace(/^GUARDS\.md (?=line \d)/, '')}`);
  }
  if (!dryRun && !kindOf(folder)?.isDirectory()) fail(`There is no folder ${folder}`);
  if (!dryRun && kindOf(dest)?.isDirectory()) fail(`${dest} is a folder. Name the file to write`);
  // Only the header closes files. What the text asks for in words is named, so that a person can put it on the list.
  const inWordsOnly = [...new Set(text.split('\n').filter((l) => NEGATIVE_READ_LINE_RE.test(l)).flatMap(extractPathsFromInstructionLine))]
    .filter((p) => !matchDenyPath(synthesizePathFromGlob(p), parsed.piiRedaction.denyPaths));

  if (dryRun) {
    process.stdout.write(converted);
  } else {
    if (fs.existsSync(dest) && !force) {
      console.error(`Refusing to overwrite existing ${dest} without --force`);
      process.exit(1);
    }
    fs.writeFileSync(dest, converted, 'utf8');
    console.log(`Converted ${srcPath} -> ${dest}`);
  }
  if (inWordsOnly.length > 0) console.error(`The text also asks to leave these alone, and deny_paths does not close them: ${inWordsOnly.join(', ')}. To close them, add them to deny_paths in ${dryRun ? 'the new file' : dest}.`);

  if (report) {
    const summary = {
      source: srcPath,
      destination: dest,
      dryRun,
      mode: parsed.mode,
      denyPaths: parsed.piiRedaction.denyPaths,
      boundaries: parsed.boundaries,
      namedButOpen: inWordsOnly,
    };
    const outStream = dryRun ? process.stderr : process.stdout;
    outStream.write(`Migration report: ${JSON.stringify(summary)}\n`);
  }
}

function assertSubset(actual, expected, label) {
  if (expected && typeof expected === 'object' && !Array.isArray(expected)) {
    if (!actual || typeof actual !== 'object') throw new Error(`${label}: expected object`);
    for (const [k, v] of Object.entries(expected)) {
      assertSubset(actual[k], v, `${label}.${k}`);
    }
    return;
  }
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${label}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

function splitTestChunks(text, mode) {
  if (mode === '1-byte') return Array.from(text);
  if (mode === '3-byte') {
    const out = [];
    for (let i = 0; i < text.length; i += 3) out.push(text.slice(i, i + 3));
    return out;
  }
  if (mode === '16-char') {
    const out = [];
    for (let i = 0; i < text.length; i += 16) out.push(text.slice(i, i + 16));
    return out;
  }
  let state = 1337;
  const out = [];
  let i = 0;
  while (i < text.length) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const step = 1 + (state % 7);
    out.push(text.slice(i, i + step));
    i += step;
  }
  return out;
}

function cmdVerifyConformance(args) {
  const repoFixtures = path.resolve(__dirname, '../../conformance/guards-md-v1/fixtures.json');
  const bundledFixtures = path.resolve(__dirname, './fixtures.json');
  let fixturesPath = fs.existsSync(repoFixtures) ? repoFixtures : bundledFixtures;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--fixtures' && args[i + 1]) { fixturesPath = path.resolve(args[i + 1]); i += 1; }
  }
  const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
  let passed = 0;

  for (const c of fixtures.parseValid) {
    const parsed = parseGuardsFile(c.markdown);
    assertSubset(parsed, c.expected, c.id);
    passed += 1;
  }
  for (const c of fixtures.parseInvalid) {
    let threw = false;
    try {
      parseGuardsFile(c.markdown);
    } catch (err) {
      if (err.name !== 'GuardsPolicyParseError' || !err.line) throw err;
      threw = true;
    }
    if (!threw) throw new Error(`${c.id}: expected parse error`);
    passed += 1;
  }
  for (const c of fixtures.mergeMonotonic) {
    const parent = parseGuardsFile(c.parentMarkdown);
    let merged;
    try {
      merged = mergeGuardsPolicies(parent, c.childMarkdown, c.childFolder);
    } catch (err) {
      if (!c.expectedError || err.name !== 'GuardsPolicyParseError') throw err;
    }
    if (c.expectedError && merged) throw new Error(`${c.id}: expected a subfolder error`);
    if (c.expected) assertSubset(merged, c.expected, c.id);
    passed += 1;
  }
  const mismatches = [];
  for (const c of fixtures.denyPathCases) {
    const actual = matchDenyPath(c.path, c.patterns);
    if (actual !== c.denied) {
      mismatches.push(`denyPath ${c.path}: expected ${c.denied}, got ${actual}`);
      continue;
    }
    passed += 1;
  }
  for (const c of fixtures.streamingVectors ?? []) {
    const payload = c.payloadParts.join('');
    const onePass = redactOnePass(payload);
    if (onePass !== c.expected) {
      throw new Error(`${c.id} one-pass: redacted text differs`);
    }
    const directParts = Array.from(guardStreamSync(c.payloadParts)).join('');
    if (directParts !== c.expected) {
      throw new Error(`${c.id} payloadParts: redacted text differs`);
    }
    for (const mode of ['1-byte', '3-byte', '16-char', 'random']) {
      const streamed = Array.from(guardStreamSync(splitTestChunks(payload, mode))).join('');
      if (streamed !== c.expected) {
        throw new Error(`${c.id} (${mode}): redacted text differs`);
      }
    }
    passed += 1;
  }
  for (const c of fixtures.convertGuardrailsCases) {
    const converted = convertGuardrailsMd(c.sourceMarkdown);
    const parsed = parseGuardsFile(converted);
    if (parsed.mode !== c.expectedMode) throw new Error(`${c.id}: mode mismatch`);
    if (!converted.includes(c.expectedBodyContains)) throw new Error(`${c.id}: body missing`);
    for (const pat of c.expectedDenyPathsContain ?? []) {
      if (!parsed.piiRedaction.denyPaths.includes(pat)) throw new Error(`${c.id}: missing deny_path ${pat}`);
    }
    passed += 1;
  }

  if (mismatches.length) throw new Error([`CONFORMANCE FAIL: ${passed} of ${passed + mismatches.length} checks passed`, ...mismatches].join('\n'));
  console.log(`CONFORMANCE PASS: ${passed} checks verified against ${fixturesPath}`);
}

// ---------------------------------------------------------------------------
// lock: the sandbox that Claude Code and Codex already have keeps the listed files shut for every command they run, and for
// whatever that command starts. The check reads commands; a script it cannot see into gets past it, and stops here.
// ---------------------------------------------------------------------------

const LOCK_FILES = { claude: '.claude/settings.local.json', codex: '.codex/config.toml' };
const LOCK_NOTE = '.guards/lock.json';
const LOCK_START = '# guards-md:lock:start';
const LOCK_END = '# guards-md:lock:end';
// `failIfUnavailable`: no session without the lock. `allowUnsandboxedCommands: false`: with prompts off nobody would be asked.
const CLAUDE_LOCK = { enabled: true, failIfUnavailable: true, allowUnsandboxedCommands: false, 'network.allowLocalBinding': true };
// Where package managers and compilers keep what they download and make; an install fails without them. Never ~/.cache or
// ~/Library/Caches whole: programs start from there that nobody asks for, such as the file of a shell theme that every new terminal
// runs (~/.cache/p10k-instant-prompt-*.zsh), an agent's own tools, and the browsers of MCP servers. Of ~/.npm only the store of
// downloads and the logs: ~/.npm/_npx holds the programs that npx starts, and an MCP server started with npx runs outside the
// sandbox, so a command that could write there could have the agent run its own program later.
const LOCK_CACHES = ['~/.npm/_cacache', '~/.npm/_logs', ...['pip', 'uv', 'pypoetry', 'yarn', 'composer', 'go-build', 'golangci-lint', 'node-gyp', 'electron', 'deno', 'ccache', 'sccache', 'huggingface', 'torch'].map((name) => `~/.cache/${name}`),
  '~/.yarn/berry', '~/.pnpm-store', '~/.bun/install/cache', '~/.cargo/registry', '~/.cargo/git', '~/go/pkg',
  '~/.gradle/caches', '~/.gradle/wrapper', '~/.gradle/daemon', '~/.m2/repository', '~/.nuget/packages', '~/.composer/cache',
  ...(process.platform === 'darwin' ? [...['pip', 'pypoetry', 'Yarn', 'composer', 'go-build', 'golangci-lint', 'node-gyp', 'electron', 'deno', 'ccache', 'Mozilla.sccache', 'CocoaPods', 'org.swift.swiftpm'].map((name) => `~/Library/Caches/${name}`), '~/Library/pnpm/store'] : ['~/.local/share/pnpm/store'])];

// VS Code and its relatives keep a copy of a file at each save, a .env too, under names that tell nothing. Claude Code does so with the
// files it changes. So these folders are shut as well, where they are there.
const COPIES = [...['Code', 'Code - Insiders', 'VSCodium', 'Cursor', 'Windsurf', 'Antigravity'].map((name) => `${process.platform === 'darwin' ? '~/Library/Application Support' : '~/.config'}/${name}/User/History`),
  ...(process.platform === 'linux' ? ['.vscode-server', '.vscode-server-insiders', '.cursor-server', '.windsurf-server'].map((name) => `~/${name}/data/User/History`) : []), '~/.claude/file-history'];

// Files of the agents and of VS Code that start a program later, outside the sandbox: hooks, MCP servers, tasks. Codex keeps those that are
// there as they are. By name and not by folder: rules, skills and commands in the same folders belong to the work, and git could not
// bring them up to date (see `held`).
const AGENTS_OWN = ['.claude/settings.json', '.claude/settings.local.json', '.claude/hooks', '.opencode/opencode.json', '.opencode/plugins', '.opencode/plugin', 'opencode.json', '.cursor/hooks.json', '.cursor/hooks', '.cursor/mcp.json',
  '.gemini/settings.json', '.windsurf/hooks.json', '.clinerules/hooks', '.github/hooks', '.vscode/tasks.json', '.vscode/launch.json', '.vscode/settings.json', '.vscode/mcp.json', '.mcp.json'];

// Public certificates that come with other people's code as a .pem file: Python's certifi, pip, botocore and grpc bring one, and
// PHP's Composer. "*.pem" means keys and closes these too, and then no install and no call over TLS works from .venv or vendor.
const PUBLIC_CERTS = ['cacert.pem', 'roots.pem'];
const publicCerts = (denyPaths) => PUBLIC_CERTS.filter((name) => denyPaths.some((p) => closesName(p, name)) && !denyPaths.some((p) => p.slice(p.lastIndexOf('/') + 1).replace(/[A-Z]/g, (ch) => ch.toLowerCase()) === name));

// Every GUARDS.md below the top. The check takes each one on the way to a file, in build and dist too, so only the two folders
// that are never a person's own work are passed by.
function policyFilesBelow(dir) {
  const found = [];
  const walk = (folder) => {
    let entries = [];
    try {
      entries = fs.readdirSync(folder, { withFileTypes: true });
    } catch {
      return; // not ours to read
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_POLICY_DIRS.has(entry.name)) walk(path.join(folder, entry.name));
      } else if (entry.name === 'GUARDS.md' && folder !== dir) found.push(path.relative(dir, folder).split(path.sep).join('/'));
    }
  };
  walk(dir);
  return found.sort((a, b) => a.split('/').length - b.split('/').length || (a < b ? -1 : 1));
}

// The lock and the hook both read a child's paths from that child's folder.
function lockedPaths(dir) {
  const inside = new Set();
  const folders = new Set();
  const outside = new Set();
  const below = []; // what the GUARDS.md of a folder below adds, as paths from the top
  const every = []; // the patterns of all of them, as they were typed
  const put = (p, whole, folder = '') => {
    inside.add(p);
    if (whole) folders.add(p);
    if (folder) below.push(whole ? `${p}/` : p);
  };
  const add = (folder, pattern) => {
    every.push(pattern);
    const clean = pattern.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const cut = clean.replace(/\/+(?:\*\*\/*)?$/, '');
    const whole = cut !== clean; // "secrets/": the folder and everything in it
    if (/^(?:~\/|[A-Za-z]:\/)/.test(cut)) {
      outside.add(cut);
      if (whole) folders.add(cut);
      return;
    }
    const rest = cut.replace(/^\/+/, '').replace(/^(?:\*\*\/)+/, '');
    const all = !rest || rest === '*' || rest === '**';
    const anywhere = cut.startsWith('**/') || cut === '**';
    if (!folder) {
      // A sandbox closes a folder with what is in it, so "*" at the top is the whole project as well.
      if (all) throw new LeaveAlone(path.join(dir, 'GUARDS.md'), `"${pattern}" closes the whole project, and then no program could start in it`);
      put(rest, whole);
      if (anywhere) put(`**/${rest}`, whole);
      return;
    }
    // The lock needs a line for the folder itself as well as one for deeper matches.
    const local = rest.slice(folder.length + 1);
    if (local === '**' || local === '*' || rest === folder) put(folder, true, folder);
    else if (local.startsWith('**/')) {
      if (inside.has(local) && folders.has(local) === whole) return;
      put(`${folder}/${local.slice(3)}`, whole);
      put(rest, whole, folder);
    } else put(rest, whole, folder);
  };
  // A GUARDS.md with a mistake in it is a reason like any other: doctor and sync go on with the rest of what they say.
  const mistake = (file, err) => err.line ? err.message.replace(/^GUARDS\.md/, () => file) : `${file}: ${err.message}`;
  let root, text;
  try {
    const file = path.join(dir, 'GUARDS.md');
    text = fs.lstatSync(file, { throwIfNoEntry: false }) ? policyTextAt(fs, file) : null;
    root = text === null ? createDefaultGuardsPolicy() : parseGuardsFile(text);
  } catch (err) {
    return { nothing: mistake('GUARDS.md', err) };
  }
  if (root.mode === 'dry-run') return { nothing: 'GUARDS.md sets mode: dry-run' };
  const wrong = [];
  for (const pattern of root.piiRedaction.denyPaths) add('', pattern);
  const files = text === null ? [] : ['GUARDS.md'];
  for (const folder of policyFilesBelow(dir)) {
    const file = `${folder}/GUARDS.md`;
    try {
      const child = parseSubfolderPolicy(policyTextAt(fs, path.join(dir, file)));
      for (const pattern of subfolderDenyPaths(child, folder)) add(folder, pattern);
      files.push(file);
    } catch (err) {
      wrong.push(mistake(file, err));
    }
  }
  if (wrong.length > 0) return { nothing: wrong.join('. ') };
  if (inside.size + outside.size === 0) return { nothing: 'GUARDS.md lists no files' };
  // Match the folder itself even if its name has an ending such as .example.
  const tests = (ps, end = '') => ps.map((p) => compilePathGlob(`/${p}${end}`));
  const near = [...folders].filter((p) => inside.has(p));
  const direct = tests([...inside]);
  const belowFolder = tests([...inside], '/**');
  const inFolder = (rel) => belowFolder.some((test) => test.test(rel));
  const isFolder = (rel) => direct.some((test) => test.test(rel));
  const closes = (rel) => isFolder(rel) || inFolder(rel);
  const explicit = tests(near);
  const isExplicit = (rel) => explicit.some((test) => test.test(rel));
  // Avoid matching a full path for every package file. A match must end
  // at the file's name or at the name of one of its folders.
  const lasts = tests([...new Set([...inside].map(nameOf))]);
  const mayClose = (name) => lasts.some((test) => test.test(name));
  const [shown, certs] = [shownNames(every), publicCerts(every)];
  const certificates = certs.map((name) => compilePathGlob(name));
  const isOpen = (rel) => {
    if (isShownFile(rel, '')) return closes(rel) && !matchDenyPath(rel, every);
    return certificates.some((re) => re.test(rel)) && !inFolder(rel);
  };
  return {
    inside: [...inside], folders: [...folders], outside: [...outside], shown, certs, list: root.piiRedaction.denyPaths, below: [...new Set(below)],
    files, closes, mayClose, inFolder, isFolder, isExplicit, isOpen, allIn: near.length > 0,
  };
}

// How the list is written decides what the lock costs. For each file that a program opens or looks at, macOS goes through all the
// rules of the sandbox, and on Linux both sandboxes look for the files of a pattern before every command. Written as it is typed,
// the usual list took 22 seconds for 100,000 looks at a file in place of 0.4 (Claude Code on macOS), and 1.3 seconds for each
// command in a project with 100,000 files in node_modules (Claude Code on Linux). scripts/agents/speed.mjs measures it. So:
// - a listed file that is there is shut by its path, which costs next to nothing;
// - files of the .env kind are shut by one or two patterns wherever they lie, one that is made later included;
// - a new file under another name is shut by the next run of lock or sync, and doctor names it.

// The patterns of the .env kind that count in every folder, by their last name: ".env", ".env.*", ".env*", ".env.local".
const envKinds = (paths) => [...new Set(paths.inside.filter((p) => /^\*\*\/\.env[^/]*$/i.test(p) && !paths.folders.includes(p)).map((p) => p.slice(3)))];
// `exact`: in the capitals the list has. A sandbox goes by those, unless its pattern has each letter in both forms.
const isOfEnvKind = (paths, exact = true) => {
  const kinds = envKinds(paths).map((kind) => compilePathGlob(`/${kind}`, { caseSensitive: exact }));
  return (name) => kinds.some((re) => re.test(name)) && !paths.isOpen(name);
};

// Whether the list closes a file of this name in every folder. Never the name of a folder: these names count on the whole disk, and
// "private/" would shut /private, where macOS keeps its temporary folders, "certs/" the certificates of the system.
const closedByName = (paths) => {
  const anywhere = paths.inside.filter((p) => /^\*\*\/[^/]+$/.test(p) && !paths.folders.includes(p)).map((p) => compilePathGlob(`/${p.slice(3)}`));
  return (name) => anywhere.some((re) => re.test(name)) && !paths.isOpen(name);
};
const nameOf = (rel) => rel.slice(rel.lastIndexOf('/') + 1);

// Names that are never shut on the whole disk, because programs that have nothing to do with this project need a file of that name:
// the certificates of the system (/etc/ssl/cert.pem: without it no program can make a call over TLS), the settings and data of
// tools, and code of any kind, which a list with "*token*" on it closes here.
const OFTEN_ELSEWHERE = new RegExp(['^(?:openssl\\.cnf|hosts|passwd|resolv\\.conf|ssh_config|gitconfig)$', '^(?:ca|certs?|cacerts?|ca-?certs?|ca-?bundle|ca-certificates|tls-ca-bundle)\\.[a-z]+$', '^(?:cache|config|data|default|index|license|main|manifest|package|package-lock|readme|settings|state|version)(?:\\.[a-z\\d]+)?$',
  '\\.(?:[cm]?[jt]sx?|py[cdio]?|rb|go|rs|java|class|jar|kt|swift|[ch]|cc|hh|[ch]pp|cs|php|css|scss|less|html?|md|map|vue|svelte|so|dylib|node|wasm)$'].join('|'), 'i');
// Whether a listed file that is there gets its name shut on the whole disk of a Mac. A command can copy its folder whole with one
// system call (clonefile), which asks about the folder and not about the files in it, and in that copy the name is all that still
// tells the file. A file that is listed by its path, as "config/prod.yml", is that one file: the same name elsewhere belongs to
// somebody else, so lock says that it opens in a copy.
const isShutOnDisk = (paths) => {
  const byName = closedByName(paths);
  return (name) => byName(name) && !OFTEN_ELSEWHERE.test(name) && !/[*?[\]{}]/.test(name);
};
// No more than this many names: each is a rule of its own in Claude Code's sandbox. The other files are shut by their paths, and lock
// says that they open in a copy.
const NAMES_ON_DISK = 8;
const namesOnDisk = (paths, here) => {
  const [isShut, isEnv] = [isShutOnDisk(paths), isOfEnvKind(paths)];
  return [...new Set([...here.built, ...here.files].map(nameOf).filter((name) => isShut(name) && !isEnv(name)))].slice(0, NAMES_ON_DISK);
};
// What opens in such a copy, as it is listed or as it lies here. `isOnDisk`: whether each locked agent has the names for the whole disk.
const openInACopy = (paths, here, isOnDisk) => {
  if (process.platform !== 'darwin') return [];
  const [names, isEnv] = isOnDisk ? [namesOnDisk(paths, here), isOfEnvKind(paths)] : [[], () => false];
  const isThere = (p) => fs.existsSync(path.join(os.homedir(), p.slice(2)));
  const also = here.also.filter((a) => a.by !== 'capitals').map((a) => (a.isFolder ? `${a.name}/` : a.name));
  return [...new Set([...[...here.files, ...here.built, ...also].filter((f) => !names.includes(nameOf(f)) && !isEnv(nameOf(f))), ...here.folders.map((f) => `${f}/`), ...paths.outside.filter((p) => p.startsWith('~/') && isThere(p)).map((p) => (paths.folders.includes(p) ? `${p}/` : p))])];
};
// Listed files as few rules: four and more of one kind in one folder are that kind there, "keys/*.pem", which shuts a new one as well.
// The list closes each of them in any case. Not where a file of that kind in the folder stays open, as cacert.pem does.
const MANY_ALIKE = 4;
function asFewAsWillDo(files, paths, here) {
  const kinds = paths.inside.filter((p) => /^\*\*\/[^/]*[*?][^/]*$/.test(p) && !paths.folders.includes(p)).map((p) => [p.slice(3), compilePathGlob(`/${p.slice(3)}`, { caseSensitive: true })]);
  const folderOf = (f) => f.slice(0, f.lastIndexOf('/') + 1);
  const alike = new Map(); // folder, then kind
  const single = [];
  for (const f of files) {
    const [kind] = kinds.find(([, re]) => re.test(nameOf(f))) || [];
    if (!kind) {
      single.push(f);
      continue;
    }
    const inFolder = alike.get(folderOf(f)) || alike.set(folderOf(f), new Map()).get(folderOf(f));
    if (inFolder.has(kind)) inFolder.get(kind).push(f);
    else inFolder.set(kind, [f]);
  }
  const rules = [];
  for (const [folder, groups] of alike) for (const [kind, group] of groups) {
    const [, re] = kinds.find(([k]) => k === kind);
    if (group.length < MANY_ALIKE || here.open.some((f) => folderOf(f) === folder && re.test(nameOf(f)))) for (const f of group) single.push(f);
    else rules.push(`${asItIs(folder)}${kind}`);
  }
  return { single: single.sort(), rules: rules.sort() };
}
// The list without what stands for a name in every folder: paths, folders, and a pattern with a folder in it, read from the top.
const byPathOnly = (paths) => pathsForCodex(paths).filter((p) => !/^\*\*\/[^/]+$/.test(p) || paths.folders.includes(p)).map((p) => [p.replace(/\*\*\//g, ''), paths.folders.includes(p)]);

// Why an agent cannot be locked here, or ''.
function lockHindrance(agent, dir, below) {
  if (checkOfAgent(agent, dir, below) === '') return 'the check is not installed for it. The sandbox covers commands, and the check covers the rest. Run this first: npx guards-md init --hooks';
  if (agent === 'claude') {
    if (process.platform === 'win32') return 'Claude Code has no sandbox on Windows itself. Open the project in WSL2 and run this there';
    const off = claudeHooksOff(dir);
    if (off) return `it runs no hook here: "disableAllHooks" is true in ${off}`;
    const said = claudeSandboxElsewhere();
    if (said) return said;
    if (process.platform === 'linux') return linuxSandboxTrouble();
    return '';
  }
  for (const file of [path.join(codexHome(), 'config.toml'), path.join(dir, LOCK_FILES.codex)]) {
    const text = withoutLockBlocks(readOwnText(file) || '', file).replace(/^\uFEFF/, '');
    if (/^[ \t]*["']?sandbox_mode["']?[ \t]*=/m.test(text)) return `"sandbox_mode" in ${file} makes Codex ignore permission profiles, which is what the lock is made of. Take that line out, and run this again`;
  }
  const own = codexOwnProfile();
  const home = path.join(codexHome(), 'config.toml');
  if (own === 'guards') return `${home} has a permission profile called "guards", which is the name of the lock's own. Give yours another name, and run this again`;
  // A colleague has no profile of that name, and Codex does not start on one that is made out of a profile it cannot find.
  if (own && !own.startsWith(':') && isInGit(dir, LOCK_FILES.codex)) return `your own permission profile "${own}" (${home}) has to go on counting here, so the lock is made out of it, and ${LOCK_FILES.codex} is in git, for people who don't have that profile. Keep the file out of git (git rm --cached ${LOCK_FILES.codex}), and run this again`;
  return '';
}

const codexHome = () => process.env.CODEX_HOME || path.join(os.homedir(), '.codex');

// The permission profile that a person's own Codex settings choose for every project, or ''. The lock's profile takes its place in
// this one, so it is made out of it, and what the person closed or opened there goes on counting (tried with Codex 0.180 on macOS:
// "extends" finds a profile of the home file). Of Codex's own it takes these two, and none that has no sandbox.
function codexOwnProfile() {
  let text = '';
  try {
    text = (readOwnText(path.join(codexHome(), 'config.toml')) || '').replace(/^\uFEFF/, '');
  } catch {
    return ''; // not a text file: Codex cannot read it either
  }
  const [top] = text.split(/^[ \t]*\[/m);
  return /^[ \t]*["']?default_permissions["']?[ \t]*=[ \t]*(["'])(.*?)\1/m.exec(top)?.[2] || '';
}
// The folders that a person opened for Codex's commands beside the project. They belong to another kind of sandbox setting than a profile.
function codexWritableRoots(dir) {
  const roots = [path.join(codexHome(), 'config.toml'), path.join(dir, LOCK_FILES.codex)].flatMap((file) => {
    try {
      const text = (readOwnText(file) || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/^[ \t]*#.*$/gm, '');
      const table = /^[ \t]*\[[ \t]*sandbox_workspace_write[ \t]*\][^\n]*\n([\s\S]*?)(?=^[ \t]*\[|$(?![\s\S]))/m.exec(text)?.[1] || '';
      const lists = [/^[ \t]*writable_roots[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(table), /^[ \t]*sandbox_workspace_write[ \t]*\.[ \t]*writable_roots[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(text), /^[ \t]*sandbox_workspace_write[ \t]*=[ \t]*\{[^}\n]*?writable_roots[ \t]*=[ \t]*\[([^\]]*)\]/m.exec(text)];
      return lists.filter(Boolean).flatMap(([, list]) => [...list.matchAll(/"([^"\n]+)"|'([^'\n]+)'/g)].map((m) => m[1] || m[2]));
    } catch {
      return []; // not a text file
    }
  });
  return [...new Set(roots)];
}
const codexBase = () => {
  const own = codexOwnProfile();
  return own && (!own.startsWith(':') || own === ':read-only') ? own : ':workspace';
};

const isLink = (at) => {
  try {
    return fs.lstatSync(at).isSymbolicLink();
  } catch {
    return false;
  }
};

function isFile(at) {
  try {
    return fs.lstatSync(at).isFile();
  } catch {
    return false;
  }
}

// What a person's own settings, or an organisation's, say about the sandbox that this project cannot change.
function claudeSandboxElsewhere() {
  const managed = process.platform === 'darwin' ? '/Library/Application Support/ClaudeCode/managed-settings.json' : '/etc/claude-code/managed-settings.json';
  const read = (file) => {
    try {
      return openSettings(file).value.sandbox;
    } catch {
      return undefined;
    }
  };
  if (read(managed)) return `your organisation decides about its sandbox, in ${managed}. Ask there for these files to be closed`;
  const own = path.join(process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), 'settings.json');
  if (read(own)?.filesystem?.disabled === true) return `"sandbox.filesystem.disabled" is true in ${own}, which leaves every file open. Take it out, and run this again`;
  return '';
}

// The sandbox on Linux is bubblewrap, with socat for the network. Ubuntu can hold bubblewrap back even when it is there.
function linuxSandboxTrouble() {
  const missing = ['bwrap', 'socat'].filter((name) => !(process.env.PATH || '').split(path.delimiter).some((d) => d && fs.existsSync(path.join(d, name))));
  if (missing.length > 0) return `its sandbox needs ${inWords(missing.map((m) => (m === 'bwrap' ? 'bubblewrap' : m)))}, which ${missing.length > 1 ? 'are' : 'is'} not installed. On Debian and Ubuntu: sudo apt-get install bubblewrap socat`;
  // Claude Code starts each command in a namespace inside bubblewrap's own. Ubuntu can allow the outer one and refuse the inner
  // one, and then the sandbox starts and no command runs in it. So both are tried.
  const box = ['--unshare-user', '--unshare-net', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc'];
  for (const inner of [['true'], ['unshare', '--user', '--map-root-user', 'true']]) {
    const run = spawnSync('bwrap', [...box, ...inner], { encoding: 'utf8', timeout: 10000 });
    if (run.status !== 0) return `bubblewrap is held back on this machine (${(run.stderr || run.error?.message || 'no reason given').trim().split('\n')[0]}), so no command would run. Ubuntu does that by default, and this page has the two lines that allow it: https://code.claude.com/docs/en/sandbox-troubleshooting#apparmor-restriction-stops-bubblewrap`;
  }
  return '';
}

const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

// Claude Code's settings without what an earlier lock put in. A value the person has changed since stays as it is.
// How many of the entries that the lock wrote are in the file still: [there, all].
function entriesLeft(value, note) {
  const listAt = (key) => key.split('.').reduce((o, p) => (isPlainObject(o) ? o[p] : undefined), value?.sandbox);
  let [there, all] = [0, 0];
  for (const [key, items] of Object.entries(note.added || {})) {
    const list = listAt(key);
    all += items.length;
    if (Array.isArray(list)) there += items.filter((x) => list.includes(x)).length;
  }
  return [there, all];
}
// A file with fewer than half of them is most likely another one that somebody put in its place, and an entry or two are the same by chance.
const isHardlyOurs = (value, note) => {
  const [there, all] = entriesLeft(value, note);
  return all > 0 && there * 2 < all;
};
function withoutClaudeLock(value, note) {
  const next = structuredClone(value);
  // The values for git belong together. Where one of them was changed since, all of them are the person's now.
  if (note?.env && isPlainObject(next.env) && Object.entries(note.env.set).every(([key, set]) => next.env[key] === set)) {
    for (const key of Object.keys(note.env.set)) {
      if (Object.hasOwn(note.env.was || {}, key)) next.env[key] = note.env.was[key];
      else delete next.env[key];
    }
    if (Object.keys(next.env).length > 0) {
      // something of the person's is in it
    } else if (note.env.made) delete next.env;
    else if (Object.hasOwn(note.env, 'stood')) next.env = note.env.stood;
  } else if (note?.env && isPlainObject(next.env)) {
    // The person has added values of their own for git since. Ours is taken out from among them, and those behind it move up by one.
    const file = Object.entries(note.env.set).find(([key]) => key.startsWith('GIT_CONFIG_VALUE_'))?.[1];
    const count = /^\d+$/.test(next.env.GIT_CONFIG_COUNT ?? '') ? Number(next.env.GIT_CONFIG_COUNT) : 0;
    const at = Array.from({ length: count }, (_, i) => i).find((i) => next.env[`GIT_CONFIG_KEY_${i}`] === 'core.excludesFile' && next.env[`GIT_CONFIG_VALUE_${i}`] === file);
    if (at !== undefined) {
      for (let i = at; i < count - 1; i += 1) for (const part of ['KEY', 'VALUE']) next.env[`GIT_CONFIG_${part}_${i}`] = next.env[`GIT_CONFIG_${part}_${i + 1}`];
      for (const part of ['KEY', 'VALUE']) delete next.env[`GIT_CONFIG_${part}_${count - 1}`];
      next.env.GIT_CONFIG_COUNT = String(count - 1);
    }
  }
  if (!note || !isPlainObject(next.sandbox)) return next;
  // None of the entries that the lock added is in the file: somebody has put another file in its place, or taken the lock out by
  // hand. What stands under "sandbox" then is the person's, also where it equals a value of the lock.
  // Where the lock had nothing to add, since the person had each entry already, its switches are all there is to go by.
  if (isHardlyOurs(next, note)) return next;
  const holderOf = (key) => {
    const parts = key.split('.');
    const name = parts.pop();
    return [parts.reduce((o, p) => (isPlainObject(o) ? o[p] : undefined), next.sandbox), name];
  };
  for (const [key, was] of Object.entries(note.was || {})) {
    const [holder, name] = holderOf(key);
    if (!isPlainObject(holder) || !isDeepStrictEqual(holder[name], CLAUDE_LOCK[key])) continue;
    if (was === null) delete holder[name];
    else holder[name] = was.value;
  }
  for (const [key, items] of Object.entries(note.added || {})) {
    const [holder, name] = holderOf(key);
    if (isPlainObject(holder) && Array.isArray(holder[name])) holder[name] = holder[name].filter((x) => !items.includes(x));
  }
  for (const key of note.made || []) {
    const [holder, name] = key === '' ? [next, 'sandbox'] : holderOf(key);
    if (isPlainObject(holder) && holder[name] && Object.keys(holder[name]).length === 0) delete holder[name];
  }
  // Where null or [] stood and the lock needed an object or a list, that value comes back once nothing else is in its place.
  for (const [key, old] of Object.entries(note.stood || {}).reverse()) {
    const [holder, name] = key === '' ? [next, 'sandbox'] : holderOf(key);
    if (isPlainObject(holder) && holder[name] && typeof holder[name] === 'object' && Object.keys(holder[name]).length === 0) holder[name] = old;
  }
  return next;
}

// The folder where npx keeps the programs it fetches. Nothing may be written there, see LOCK_CACHES, and on macOS an npx that can
// read it and not write to it tries for ever (npm 12.2). So it is shut whole, and then npx ends at once.
const NPX_PROGRAMS = '~/.npm/_npx';

// What Claude Code's sandbox shuts. A command could move a whole folder to a place it may write in, a package cache or the
// temporary folder, and read a file there: a fixed path holds its folders where they are, and on macOS the .env kind and the
// names of namesOnDisk are shut wherever a folder ends up. On Linux the sandbox lists the folder a pattern begins in before each
// command, and with "**/" every folder below it, so it gets patterns for the places of here.places alone. A bracket in a path
// stands for one sign of those in it as well, so a path with one is written both ways: as it is, which holds its folders, and with the
// bracket as a sign of its own. At the top only the second: "[team]" there would shut every folder called "a" too.
const bothWays = (p) => (!/[[\]]/.test(p) ? [p] : p.includes('/') ? [p, asItIs(p)] : [asItIs(p)]);
const inPlace = ({ at, deep }, name) => `${at ? `${at}/` : ''}${deep ? '**/' : ''}${name}`;
// A path is written twice: from the folder the agent was started in ("./"), and in full. Claude Code goes by this file in a folder below the
// top and in a worktree as well, and there "./" is that other folder (tried with 2.1.358). Where there are more paths than this, only in
// full: each takes its time before every command.
const IN_BOTH_FORMS = 20;
// The listed files that get a path of their own, or a kind for a folder ("keys/*.pem"). Not what a name shuts on the whole disk, and not what a line of
// the list shuts by itself, as "config/*.json" does. With a star in the name of a folder it shuts the file and does not hold that folder.
const claudePaths = (paths, here) => {
  const names = process.platform === 'darwin' ? namesOnDisk(paths, here) : [];
  const isEnv = isOfEnvKind(paths);
  const lines = byPathOnly(paths).filter(([p]) => !here.split.some((f) => compilePathGlob(`/${p}`).test(f)));
  const byLine = lines.filter(([p, whole]) => !whole && !hasStar(p.slice(0, p.lastIndexOf('/') + 1))).map(([p]) => compilePathGlob(`/${p}`, { caseSensitive: true }));
  const files = [...here.files, ...here.built].filter((f) => !byLine.some((re) => re.test(f)) && !(process.platform === 'darwin' && (isEnv(nameOf(f)) || names.includes(nameOf(f)))));
  return { ...asFewAsWillDo(files, paths, here), names, typed: lines.map(([p]) => asItIs(p)) };
};
const claudeDenies = (paths, here) => {
  const isSplit = (f) => here.split.includes(f);
  const { single, rules, names, typed } = claudePaths(paths, here);
  const kinds = envKinds(paths);
  const also = here.also.filter((a) => !a.isFolder || !isSplit(a.name)).map((a) => a.name);
  const fixed = [...single, ...here.within, ...here.folders.filter((f) => !isSplit(f)), ...also.filter((n) => !n.startsWith('~/'))];
  const inFull = (p) => `${asItIs(here.top)}/${p}`;
  const fullWays = (f) => (/[[\]]/.test(f) ? bothWays(f).map((x) => (x === f ? `${here.top}/${x}` : inFull(x))) : bothWays(`${here.top}/${f}`));
  return [...new Set([
    ...(process.platform === 'darwin' ? [...kinds, ...names].map((name) => `/**/${name}`) : here.places.flatMap((place) => kinds.map((kind) => `./${inPlace(place, kind)}`))),
    ...typed.flatMap((p) => [`./${p}`, inFull(p)]), ...rules.map(inFull),
    ...fixed.flatMap((f) => [...(fixed.length <= IN_BOTH_FORMS ? bothWays(f).map((x) => `./${x}`) : []), ...fullWays(f)]),
    ...also.filter((n) => n.startsWith('~/')), ...paths.outside, ...here.copies, NPX_PROGRAMS,
  ])];
};

// Of the lines for `also` that Codex's file has: they are about one disk, and a shared file is in line without them.
const ON_THIS_DISK = ' # a listed file or folder leads here, on this disk';

// What it opens again: the templates of the .env kind. Its sandbox opens a pattern only where that lies inside a closed one, and asks that by a
// name it makes of the pattern, with an x for each star: ".env*.example" gives ".envx.example", which ".env.*" does not close, and then the
// templates stay shut (tried with 2.1.358). Claude Code hands on a pattern for its project alone, none for the whole disk ("/**/"). An entry
// counts inside a closed folder too, so where a folder is listed with everything in it, a template opens at the top and where one lies now. A
// public certificate is shut by no pattern but one that names its folder. On macOS each pattern here is held against every file that a
// program looks at, a path costs next to nothing: two patterns take 4 microseconds a look, six take 8. So .env.example and
// .env.local.example have the patterns, and .env.sample and .env.template open where they lie now.
const TEMPLATES = ['.env.example', '.env.*.example'];
const claudeOpens = (paths, here) => {
  // An exception for .env.example would also open a folder of that name.
  const folders = new Set([...here.folders, ...here.also.filter((a) => a.isFolder).flatMap((a) => [a.name, a.of])]);
  const templates = envKinds(paths).some(hasStar) ? TEMPLATES.filter((name) => paths.shown.includes(name)) : [];
  const places = templates.flatMap((name) => {
    if (paths.allIn) {
      const top = compilePathGlob('/' + name);
      return [...folders].some((folder) => top.test(folder)) ? [] : [`./${name}`];
    }
    return process.platform === 'darwin' ? [`./**/${name}`] : here.places.map((place) => `./${inPlace(place, name)}`);
  });
  const isNear = places.map((place) => compilePathGlob(place.slice(1)));
  return [...places, ...here.open.filter((f) => !folders.has(f) && !isNear.some((re) => re.test(f))).map((f) => `./${f}`)];
};

// One listed file of each folder below the top.
const oneOfEachFolder = (files) => [...new Map(files.filter((f) => f.includes('/')).map((f) => [f.slice(0, f.lastIndexOf('/')), f])).values()];

// The same settings with the lock in them, and what has to be remembered to take it out again.
function withClaudeLock(opened, value, paths, except, dir, here) {
  const next = structuredClone(value);
  const note = { was: {}, added: {}, made: [], stood: {} };
  // `made`: nothing stood there, so it goes again when it is empty. `stood`: null or [] stood there, and comes back then.
  const remember = (key, old, now) => {
    if (old === undefined) note.made.unshift(key);
    else if (old !== now) note.stood[key] = old;
  };
  const holderOf = (key) => {
    const parts = key.split('.');
    const name = parts.pop();
    let holder = settingAt(opened, next, 'sandbox', 'object');
    remember('', next.sandbox, holder);
    next.sandbox = holder;
    for (const [i, part] of parts.entries()) {
      const inner = settingAt(opened, holder, part, 'object');
      remember(parts.slice(0, i + 1).join('.'), holder[part], inner);
      holder[part] = inner;
      holder = inner;
    }
    return [holder, name];
  };
  for (const [key, set] of Object.entries(CLAUDE_LOCK)) {
    const [holder, name] = holderOf(key);
    note.was[key] = Object.hasOwn(holder, name) ? { value: holder[name] } : null;
    holder[name] = set;
  }
  const lists = {
    'filesystem.denyRead': claudeDenies(paths, here),
    'filesystem.allowRead': claudeOpens(paths, here),
    'filesystem.allowWrite': LOCK_CACHES,
    excludedCommands: except,
  };
  for (const [key, items] of Object.entries(lists)) {
    if (items.length === 0) continue;
    const [holder, name] = holderOf(key);
    const there = settingAt(opened, holder, name, 'list');
    note.added[key] = items.filter((x) => !there.includes(x));
    remember(key, holder[name], there);
    holder[name] = [...there, ...note.added[key]];
  }
  if (process.platform === 'linux') {
    const env = settingAt(opened, next, 'env', 'object');
    // Ours goes behind the values that the person has there already, and the number of them goes back with --off.
    const count = /^\d+$/.test(env.GIT_CONFIG_COUNT ?? '') ? Number(env.GIT_CONFIG_COUNT) : 0;
    const set = gitForAgent(dir, count);
    const keys = Object.keys(set).filter((key) => key !== 'GIT_CONFIG_COUNT');
    // A name that is taken beyond their number is not written over. Then the agent's git is told nothing, and that is said.
    if (!keys.some((key) => Object.hasOwn(env, key)) && (count > 0 || !Object.hasOwn(env, 'GIT_CONFIG_COUNT') || env.GIT_CONFIG_COUNT === '0')) {
      if (!isOwnLockIgnore(dir)) throw new LeaveAlone(path.join(dir, LOCK_IGNORE), 'it is not the list that guards-md lock writes there. Move it away, and run this again');
      note.env = { set, theirs: gitOfClaude(dir, env), was: Object.hasOwn(env, 'GIT_CONFIG_COUNT') ? { GIT_CONFIG_COUNT: env.GIT_CONFIG_COUNT } : {}, made: next.env === undefined, ...(next.env !== undefined && next.env !== env ? { stood: next.env } : {}) };
      next.env = { ...env, ...set };
    }
  }
  return { value: next, note };
}

// A config.toml without our two blocks. A mark without its partner means that somebody edited in between, so nothing is guessed.
// The text comes back byte for byte without a note to go by: a block at the end is written one line end behind the person's
// text. Where that text ended with a line end of its own there is a blank line before the block, and that line goes with it;
// where it did not, the line end before the block goes. A byte order mark stays the first sign of the file.
const withoutLockBlocks = (text, file) => splitLockBlocks(text, file).own;

// What stands between the two marks is the lock's alone: it is replaced at the next run and deleted by --off. The first line
// there says so, and holds a sum of the lines behind it. A block that is not as it was written may hold a line of the
// person's, and then the file is left as it is.
const lockSum = (lines) => createHash('sha256').update(lines.join('\n')).digest('hex').slice(0, 12);
const lockBlock = (lines) => [LOCK_START, `# guards-md writes, replaces and deletes what stands between these two marks. Keep your own lines outside them. (sum ${lockSum(lines)})`, ...lines, LOCK_END];

// `own`: the text without our blocks. `blocks`: the lines of each block, without the first.
function splitLockBlocks(text, file) {
  const first = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const lines = text.slice(first.length).split(/(?<=\n)/);
  const kept = [];
  const blocks = [];
  let from = -1;
  let atTop = false;
  let cut = ''; // the line end that was taken off the line before a block, for the case that more text follows the block
  for (const [i, line] of lines.entries()) {
    if (line.trim() === LOCK_START) {
      if (from !== -1) throw new LeaveAlone(file, `"${LOCK_START}" stands in it twice without "${LOCK_END}" between them. Put that right by hand`);
      from = i;
    } else if (line.trim() === LOCK_END) {
      if (from === -1) throw new LeaveAlone(file, `"${LOCK_END}" stands in it without "${LOCK_START}" before it. Put that right by hand`);
      const [head = '', ...inside] = lines.slice(from + 1, i).map((l) => l.replace(/\r?\n$/, ''));
      if (/\(sum ([0-9a-f]+)\)$/.exec(head)?.[1] !== lockSum(inside)) {
        throw new LeaveAlone(file, `the lines between "${LOCK_START}" and "${LOCK_END}" are not as guards-md wrote them, and it replaces or deletes all that stands there. Move your own lines out from between the marks. If a line of the lock itself was changed, delete each block by hand, marks included, and run npx guards-md lock again`);
      }
      blocks.push(inside);
      from = -1;
      // The blank line between a block and the rest came with the block: behind the one at the top, before the one at the end.
      atTop = kept.length === 0;
      if (kept.length > 0 && /^\r?\n$/.test(kept[kept.length - 1])) kept.pop();
      else if (kept.length > 0) {
        [cut] = /\r?\n$/.exec(kept[kept.length - 1]) || [''];
        kept[kept.length - 1] = kept[kept.length - 1].slice(0, kept[kept.length - 1].length - cut.length);
      }
    } else if (from === -1) {
      if (!atTop || line.trim() !== '') {
        if (cut) kept[kept.length - 1] += cut;
        cut = '';
        kept.push(line);
      }
      atTop = false;
    }
  }
  if (from !== -1) throw new LeaveAlone(file, `"${LOCK_START}" stands in it without "${LOCK_END}" after it. Put that right by hand`);
  return { own: first + kept.join(''), blocks };
}

// The check folds ASCII letters. A sandbox that goes by the exact name gets each letter of a pattern in both
// forms, and a path as it stands too, since only that form closes a folder, or a file that is made later. Only a to z: Codex on
// macOS reads [..] byte by byte, and a letter of another alphabet is more than one. Brackets and braces in a name mean
// themselves, as they do for the check: [[] is one bracket for both sandboxes.
const asItIs = (name) => name.replace(/[[{}]/g, '[$&]');
const inAnyCase = (pattern) => pattern.replace(/[a-z[{}]/gi, (s) => (/[[{}]/.test(s) ? `[${s}]` : `[${s.toLowerCase()}${s.toUpperCase()}]`));
const hasStar = (name) => /[*?]/.test(name);
const inBothCases = (pattern) => (hasStar(pattern.slice(pattern.lastIndexOf('/') + 1)) ? [inAnyCase(pattern)] : [...new Set([asItIs(pattern), inAnyCase(pattern)])]);
// A listed folder as it is typed. A plain path closes a folder with what is in it. With a star or a bracket in it, it is a
// pattern to Codex: that closes the files it finds and no folder, so what is in the folder gets a pattern of its own.
const asFolder = (p) => (/[*?[{}]/.test(p) ? [asItIs(p), `${asItIs(p)}/**`] : [p]);
// The same for a file or a folder that may not be there. For a plain path that is missing, Codex on Linux shows an empty file in
// its place while a command runs, and "git add -A" meets that. A pattern closes what is there when a command starts.
const asPattern = (p) => {
  const loose = inAnyCase(p);
  return /[*?[]/.test(loose) ? loose : loose.replace(/.$/, '[$&]');
};
// The same with the folders as they are: Codex on Linux looks for a pattern from the last folder before its first special sign.
const asPatternThere = (p) => `${asItIs(p.slice(0, p.lastIndexOf('/') + 1))}${asItIs(nameOf(p)).replace(/[^\]]$/, '[$&]')}`;
// Several names as one pattern: {a,b}. A comma in a name means itself.
const inBraces = (names) => (names.length === 1 ? names[0] : `{${names.join(',')}}`);
const asName = (name) => asItIs(name).replace(/,/g, '[,]');
// The first line of a text that is no TOML, or 0. Node has no reader for it, and a lock written into a file that Codex cannot read would close
// nothing. Dates and numbers are looked at loosely, and a key that stands there twice is not noticed: a right file must never be refused.
function badTomlLine(text) {
  let i = 0;
  const take = (pattern) => {
    pattern.lastIndex = i;
    const [found] = pattern.exec(text) || [null];
    if (found !== null) i += found.length;
    return found !== null;
  };
  const key = () => {
    do {
      take(/[ \t]*/y);
      if (!take(/[A-Za-z0-9_-]+/y) && !take(/"(?:[^"\\\n\r]|\\.)*"/y) && !take(/'[^'\n\r]*'/y)) return false;
      take(/[ \t]*/y);
    } while (take(/\./y));
    return true;
  };
  const gap = () => take(/(?:[ \t\r\n]|#[^\n]*)*/y);
  const value = () => {
    const end = take(/\[/y) ? /\]/y : take(/\{/y) ? /\}/y : null;
    if (!end) return take(/"(?:[^"\\\n\r]|\\(?:[btnfre"\\]|x[\da-f]{2}|u[\da-f]{4}|U[\da-f]{8}))*"/iy) || take(/'[^'\n\r]*'/y) || take(/(?:true|false|[+-]?(?:inf|nan))(?![\w.-])/y) || take(/[+-]?\d[\w.:+-]*(?: \d\d:\d\d[\d:.+-]*Z?)?/y);
    for (gap(); !take(end); gap()) {
      if (end.source === '\\}' && !(key() && take(/=[ \t]*/y))) return false;
      if (!value()) return false;
      gap();
      if (!take(/,/y)) return take(end);
    }
    return true;
  };
  while (i < text.length) {
    const start = i;
    if (!take(/[ \t]*(?=#|\r?\n|$)/y)) {
      const isRight = take(/[ \t]*\[\[/y) ? key() && take(/\]\]/y) : take(/[ \t]*\[/y) ? key() && take(/\]/y) : key() && take(/=[ \t]*/y) && value();
      if (!isRight) return text.slice(0, start).split('\n').length;
    }
    if (!take(/[ \t]*(?:#[^\n]*)?(?:\r?\n|$)/y)) return text.slice(0, start).split('\n').length;
  }
  return 0;
}

// The same in as many patterns as it takes to keep each short enough: macOS takes no rule of much more than 900 signs.
function inGroups(names, max = 600) {
  const groups = [[]];
  let length = 0;
  for (const name of names) {
    if (length + name.length > max && groups[groups.length - 1].length > 0) {
      groups.push([]);
      length = 0;
    }
    groups[groups.length - 1].push(name);
    length += name.length + 1;
  }
  return groups.filter((group) => group.length > 0).map(inBraces);
}
// Codex takes braces for a part of a name unless one of * ? [ ] stands in the pattern as well.
const asGroup = (group) => (/[*?[\]]/.test(group) || !group.startsWith('{') ? group : group.replace(/^\{(.)/, '{[$1]'));

// Codex's sandbox cannot open one name again behind a pattern. So a pattern that closes templates or public certificates, such
// as .env.* or *.pem, is written as patterns for every other name it stands for. Those names are told by how they end. From the
// end of the name: any last sign but that of "example", "sample" and "template", then that one behind any sign but the one
// before it, and so on, and each of these endings alone. "Any sign but" is [!..], which leaves out no sign of any alphabet.
// null where the pattern has more in it than one star. `form`: how a name is written. `inOne`: what comes after the same start in
// one pair of braces.
function withoutOpen(pattern, paths, form = inAnyCase, inOne = false) {
  const cut = pattern.lastIndexOf('/') + 1;
  const last = pattern.slice(cut).replace(/[A-Z]/g, (ch) => ch.toLowerCase());
  const [pre, post, more] = last.split('*');
  if (post === undefined || more !== undefined || last === '*' || last.includes('?')) return null;
  const open = [...paths.shown, ...paths.certs].map((name) => compilePathGlob(name));
  const isOpen = (name) => open.some((re) => re.test(name));
  const before = form(pattern.slice(0, cut));
  const out = [];
  const [exact, others] = [[], []];
  let start = pre;
  const words = paths.shown.filter((name) => !name.includes('*')).map((name) => name.slice('.env'.length)); // .example, .sample, .template
  const templates = words.length > 0 && (start.startsWith('.env.') || (post === '' && '.env.'.startsWith(start)));
  if (templates) {
    // ".env*" stands for more than ".env.*": .env itself, and .envrc and the like.
    for (; start.length < '.env.'.length; start += '.env.'[start.length]) out.push(`${before}${form(start)}`, `${before}${form(start)}${anyBut(['.env.'[start.length]])}*`);
  }
  // Each ending, and whether a name may have more in front of it and stay open.
  const tails = [
    ...(templates ? words.filter((w) => w.endsWith(post)).map((w) => [w.slice(0, w.length - post.length), true]) : []),
    ...paths.certs.filter((c) => c.startsWith(start) && c.endsWith(post) && c.length >= start.length + post.length).map((c) => [c.slice(start.length, c.length - post.length), false]),
  ];
  if (tails.length === 0) return null;
  const nodes = [...new Set(tails.flatMap(([tail]) => Array.from({ length: tail.length + 1 }, (_, i) => tail.slice(i))))].sort((a, b) => a.length - b.length || (a < b ? -1 : 1));
  for (const node of nodes) {
    const whole = tails.find(([tail]) => tail === node);
    if (whole?.[1]) continue;
    const more = whole ? '?*' : `*${anyBut(nodes.filter((n) => n.length === node.length + 1 && n.endsWith(node)).map((n) => n[0]))}`;
    if (!isOpen(`${start}${node}${post}`)) (node === '' ? exact : others).push(form(node));
    others.push(`${more}${form(node)}`);
  }
  const [head, end] = [`${before}${form(start)}`, form(post)];
  return [...out, ...exact.map((x) => `${head}${x}${end}`), ...(inOne ? inGroups(others) : others).map((x) => `${head}${x}${end}`)];
}

// Every sign but these. Neighbours in the alphabet are written as a range: behind **/ the sandbox of macOS reads "[!st]" as
// every sign there is, which shuts the templates too, and reads "[!s-t]" as what it says (tried with Codex 0.180 on macOS 26).
function anyBut(signs) {
  const codes = [...new Set(signs.flatMap((s) => [s.toLowerCase(), s.toUpperCase()]))].map((s) => s.charCodeAt(0)).sort((a, b) => a - b);
  let written = '';
  for (let i = 0; i < codes.length; i += 1) {
    const from = codes[i];
    while (codes[i + 1] === codes[i] + 1) i += 1;
    written += from === codes[i] ? String.fromCharCode(from) : `${String.fromCharCode(from)}-${String.fromCharCode(codes[i])}`;
  }
  return `[!${written}]`;
}

// Codex reads **/ as any depth, the top included, so a path that is there in both forms needs one line.
const pathsForCodex = (paths) => paths.inside.filter((p) => !paths.inside.includes(p.replace(/^(.*\/)?(?!\*\*\/)([^/]*)$/, '$1**/$2')));

// How the list is written for Codex. A file of its settings that git does not know is this disk's own, and names the files that are
// here. One that git keeps reaches colleagues and other systems, so it has the list as patterns for every folder. Those cost
// something: on Linux Codex looks through the whole project before each command, and on macOS a pattern with **/ makes its sandbox
// hold every folder of the project where it is, so that "rm -rf dist", "npm ci" and a rename in src all fail (Codex 0.180,
// seatbelt.rs, build_seatbelt_unreadable_glob_policy). On Linux "/**/" keeps the sandbox from starting, and so does a folder that Codex may not
// read on its way through the project, such as the one where Docker keeps a database (tried with 0.180: "failed to enumerate unreadable glob
// paths"). So a file of this disk's own has it look into single folders there, one name deep.
const isOwnToDisk = (dir) => ['darwin', 'linux'].includes(process.platform) && !isInGit(dir, LOCK_FILES.codex);

function isInGit(dir, rel) {
  // Where it is a link, what is written lands in the file behind it, and that one can be in git too.
  const [top, place] = [realPlace(dir), realPlace(path.join(dir, rel))];
  const behind = isInside(top, place) ? path.relative(top, place).split(path.sep).join('/') : rel;
  return [...new Set([rel, behind])].some((name) => {
    try {
      execFileSync('git', ['ls-files', '--error-unmatch', '--', name], { cwd: dir, stdio: 'ignore' });
      return true;
    } catch {
      return false; // not known to git, or no repository
    }
  });
}

// The .env kind for Codex, which has no way to open a template again: as patterns for every other name.
const envForCodex = (paths, inOne) => envKinds(paths).flatMap((kind) => withoutOpen(kind, paths, inAnyCase, inOne) || [inAnyCase(kind)]);
// Whether a path leads through a link, or for a folder is one. Codex on Linux starts no command with such a path in its list ("crosses writable
// symlink", tried with 0.180). Where the link leads has a line of its own, see `also`.
const isBehindLink = (top, p, whole) => {
  const parts = p.split('/');
  const cut = parts.findIndex((part) => /[*?[{]/.test(part));
  const at = path.join(top, ...(cut !== -1 ? parts.slice(0, cut) : whole ? parts : parts.slice(0, -1)));
  try {
    return fs.realpathSync.native(at) !== at;
  } catch {
    return false; // not there
  }
};

// The lines that close the list. `everywhere` counts on the whole disk, `inProject` from the top of the project. `isThere` says of a
// folder that is listed by its whole path whether it gets one line, for any number of files in it, or a pattern.
function codexDenies(paths, here, own, isBig) {
  const everywhere = paths.outside.flatMap((p) => (paths.folders.includes(p) ? asFolder(p) : [asItIs(p)]));
  const inProject = [];
  const onMac = process.platform === 'darwin';
  const [names, isEnv] = [onMac ? namesOnDisk(paths, here) : [], isOfEnvKind(paths, false)];
  const covers = [];
  // A pattern, with a comment where names of its kind stay open.
  const put = (p, whole) => {
    const lines = whole ? null : withoutOpen(p, paths, own ? asItIs : inAnyCase, true);
    if (lines) inProject.push(`# ${p}, except ${inWords([...paths.shown, ...paths.certs].filter((name) => closesName(p, name)))}:`, ...lines.map(own && onMac ? withoutHold : (x) => x));
    else if (own && whole) inProject.push(...(hasStar(p) ? [withoutHold(asItIs(p))].flatMap((x) => [x, `${x}/**`]) : onMac ? asFolder(p) : [`${asItIs(p)}/**`]));
    else if (own) inProject.push(onMac ? withoutHold(asItIs(p)) : hasStar(p) ? asItIs(p) : asPatternThere(p));
    else if (whole) inProject.push(...(hasStar(p) ? [...inBothCases(p), `${inAnyCase(p)}/**`] : isBig(p) ? asFolder(p) : [`${inAnyCase(p)}/**`]));
    else inProject.push(...(hasStar(p) ? inBothCases(p) : [asPattern(p)]));
  };
  if (!own) for (const p of pathsForCodex(paths)) put(p, paths.folders.includes(p));
  else {
    const env = envForCodex(paths, onMac);
    // On a Mac "[/]" for a slash: Codex holds each folder that a part of a pattern up to a slash can stand for, and with "/**/{a,b}"
    // that is every folder of the disk. A slash in brackets is none to it, so nothing is held, and one rule takes all the names. A
    // folder that is moved takes nothing out of reach, since these count on the whole disk.
    if (env.length > 0 && onMac) everywhere.push(...inGroups(env, 800).map((x) => `/**[/]${x}`));
    else if (env.length > 0) inProject.push(...here.watch.map((at) => `${at ? `${asItIs(at)}/` : ''}${inBraces(env)}`));
    everywhere.push(...inGroups(names.map(asName)).map((x) => `/**[/]${x}`), ...here.copies);
    for (const [p, whole] of byPathOnly(paths)) {
      // One name deep means that a star in the name of a folder finds nothing. What is there has a line of its own below.
      if (!onMac && (isBehindLink(here.top, p, whole) || (whole ? hasStar(p) || here.folders.includes(p) : hasStar(p.slice(0, p.lastIndexOf('/') + 1))))) continue;
      put(p, whole);
      // In the capitals it is typed in, as the line has it. With a star in the name of a folder the line does not hold that folder, and a command
      // could move it out of reach. Then the files that are there get a path as well.
      if (whole || !hasStar(p.slice(0, p.lastIndexOf('/') + 1))) covers.push(compilePathGlob(`/${p}`, { caseSensitive: true }));
    }
    const folderOf = (f) => f.slice(0, Math.max(0, f.lastIndexOf('/')));
    const isShut = (f) => (isEnv(nameOf(f)) && (onMac || here.watch.includes(folderOf(f)))) || names.includes(nameOf(f)) || covers.some((re) => re.test(f));
    const { single: others, rules } = asFewAsWillDo([...here.files, ...here.built].filter((f) => !isShut(f)), paths, here);
    inProject.push(...rules);
    // On a Mac fixed paths are quick to go through and dear to set up: 200 of them take a command two seconds to start, and 400 more than
    // 25. So a longer list of them goes into patterns as well. Each still holds the folders of its files where they are.
    if (onMac) inProject.push(...(others.length > FIXED_PATHS ? inGroups(others.map(asName)).map(asGroup) : others.map(asItIs)));
    else inProject.push(...others.map(asPatternThere));
  }
  // A folder that lies there and that none of these lines closes: one in other capitals than the list has, since a plain path is
  // taken as it is typed, and one that is listed without its slash.
  const isCovered = (f) => inProject.includes(asItIs(f)) || (!own && paths.inside.some((p) => paths.folders.includes(p) && compilePathGlob(`/${p}`).test(f) && (hasStar(p) || !isBig(p))));
  const folders = here.folders.filter((f) => !isCovered(f));
  if (own && onMac && folders.length > FIXED_PATHS) inProject.push(...inGroups(folders.map(asName)).flatMap((x) => [asGroup(x), `${x}/**`]));
  else inProject.push(...folders.flatMap(asFolder));
  // One name deep on Linux. A path with a bracket in it can only be written as a pattern, and what it means lies deeper: as deep as its own files, since
  // Codex looks that deep into every other folder as well. lock says so.
  const partsBehind = (line) => {
    const parts = line.split('/');
    const at = parts.findIndex((part) => /[*?[]/.test(part));
    return at === -1 ? 1 : parts.length - at;
  };
  const deepest = (folder, left = { names: 5000 }) => {
    let most = 0;
    try {
      for (const entry of fs.readdirSync(folder, { withFileTypes: true })) if ((left.names -= 1) > 0) most = Math.max(most, 1 + (entry.isDirectory() ? deepest(path.join(folder, entry.name), left) : 0));
    } catch {
      // not ours to read
    }
    return most;
  };
  const depth = !own || onMac ? CODEX_DEPTH : Math.min(CODEX_DEPTH, Math.max(1, ...inProject.filter((line) => !line.startsWith('# ') && !line.endsWith('/**')).map(partsBehind),
    ...folders.filter((f) => /[*?[{}]/.test(f)).map((f) => partsBehind(asItIs(f)) + deepest(path.join(here.top, f)))));
  return { everywhere: [...new Set(everywhere)], inProject: [...new Set(inProject)], depth };
}
const FIXED_PATHS = 30;
// A pattern that holds no folder but those before its first special sign: every slash behind that stands in brackets.
function withoutHold(pattern) {
  const at = pattern.search(/[*?[{]/);
  return at === -1 ? pattern : `${pattern.slice(0, at)}${pattern.slice(at).replace(/(?<!\[)\/(?!\])/g, '[/]')}`;
}

// One line for each path: TOML takes no key twice, and of two rules for one path the stricter one counts.
function oneRuleEach(lines) {
  const strictness = ['write', 'read', 'deny'];
  const ruleOf = (line) => /^("(?:[^"\\]|\\.)*") = "(write|read|deny)"/.exec(line) || [];
  const kept = new Map();
  for (const line of lines) {
    const [, key, rule] = ruleOf(line);
    if (key && (!kept.has(key) || strictness.indexOf(rule) > strictness.indexOf(ruleOf(kept.get(key))[2]))) kept.set(key, line);
  }
  const done = new Set();
  return lines.filter((line) => {
    const [, key] = ruleOf(line);
    if (!key) return true;
    if (done.has(key) || kept.get(key) !== line) return false;
    done.add(key);
    return true;
  });
}

// More files in a folder than a pattern should stand for, or files deeper than it looks: Codex on Linux takes 8,192 of all patterns
// together. Below that a pattern is better, since a plain path that is missing one day has an empty folder in its place, which no build can write to.
function hasManyFiles(folder, deep = CODEX_DEPTH) {
  const queue = [[folder, 1]];
  for (let left = 2000; queue.length > 0;) {
    const [at, depth] = queue.shift();
    let entries = [];
    try {
      entries = fs.readdirSync(at, { withFileTypes: true });
    } catch {
      continue; // not there, no folder, or not ours to read
    }
    left -= entries.length;
    for (const entry of entries) if (entry.isDirectory()) queue.push([path.join(at, entry.name), depth + 1]);
    if (left < 0 || (depth > deep && entries.length > 0)) return true;
  }
  return false;
}

// What git reads its settings from beside .git/config, and a program can be named in those settings.
const GIT_ELSEWHERE = ['commondir', 'config.worktree', 'modules', 'worktrees'];
// There, and no link: Codex on Linux takes none in its list.
const isThereItself = (at) => {
  try {
    return !fs.lstatSync(at).isSymbolicLink();
  } catch {
    return false; // missing, or in a folder that may not be entered
  }
};

// Codex's settings with the lock in them: the profile's name above the first table, the profile itself at the end.
function withCodexLock(text, file, paths, free, dir, here, keep, isClaudeLocked) {
  const { own: whole, blocks } = splitLockBlocks(text, file);
  // Behind a byte order mark, which a file has at its very start or not at all.
  const first = whole.startsWith('\uFEFF') ? '\uFEFF' : '';
  const theirs = whole.slice(first.length);
  const eol = theirs.includes('\r\n') ? '\r\n' : '\n';
  if (/"""|'''/.test(theirs)) throw new LeaveAlone(file, 'it holds text over several lines, which this tool does not edit');
  const bad = badTomlLine(theirs);
  if (bad > 0) throw new LeaveAlone(file, `it is not valid TOML (line ${bad}${blocks.length > 0 ? ' without the lines of the lock' : ''}). Put that right and run this again`);
  const deny = (p) => (p.startsWith('# ') ? p : `${JSON.stringify(p)} = "deny"`);
  // The file can be shared, and a folder can be there on one machine and not on the next. So doctor and sync take the form that
  // stands in the file already, and the lines for folders that are not here, and only a run of lock itself goes by this disk.
  const own = isOwnToDisk(dir);
  const onMac = process.platform === 'darwin';
  const lines = keep && !own ? blocks.flat() : [];
  const stands = (p) => [true, false].find((there) => lines.includes(deny(there ? asFolder(p)[0] : `${inAnyCase(p)}/**`)));
  const elsewhere = lines.map((l) => /^"([^"*?[\\~]+)" = "deny"$/.exec(l)?.[1]).filter((f) => f && !paths.inside.includes(f) && paths.closes(f));
  const denies = codexDenies(paths, { ...here, folders: [...new Set([...here.folders, ...elsewhere])].sort() }, own, (p) => stands(p) ?? hasManyFiles(path.join(dir, p)));
  const denied = denies.inProject.map(deny);
  // A plain path for what is there on a Mac. Elsewhere a pattern, since the place is missing on the next machine.
  const leadsTo = (atHome) => here.also.filter((a) => a.name.startsWith('~/') === atHome)
    .flatMap((a) => (atHome || (own && onMac) ? asFolder(a.name) : own ? (a.isFolder ? asFolder(a.name) : [asPatternThere(a.name)]) : [a.isFolder ? `${inAnyCase(a.name)}/**` : asPattern(a.name)])).map((p) => `${deny(p)}${ON_THIS_DISK}`);
  const clash = /^[ \t]*(?:\[+[ \t]*["']?permissions["']?[ \t]*\.[ \t]*["']?guards["']?[ \t]*[.\]]|["']?(?:default_permissions|permissions)["']?[ \t]*[.=]).*$/m.exec(theirs);
  if (clash) {
    const [, named] = /^[ \t]*["']?default_permissions["']?[ \t]*=[ \t]*["']([^"']+)["']/m.exec(theirs) || [];
    const table = `permissions.${/^[\w-]+$/.test(named || 'guards') ? named || 'guards' : JSON.stringify(named)}.filesystem`;
    const under = (name, lines) => (lines.length > 0 ? `\nUnder [${name}]:\n${lines.map((l) => `    ${l}`).join('\n')}` : '');
    const rules = (lines) => oneRuleEach(lines.filter((l) => !l.startsWith('#')));
    throw new LeaveAlone(file, `it has a permission profile of its own ("${clash[0].trim()}"). To close the files there as well, add these lines to it by hand.${under(table, [`glob_scan_max_depth = ${denies.depth}`, ...rules([...denies.everywhere.map(deny), ...leadsTo(true)])])}${under(`${table}.":workspace_roots"`, rules([...denied, ...leadsTo(false)]))}\nA table that is in the file already gets them as further lines`);
  }
  const block = (...lines) => [...lockBlock(lines), ''].join(eol);
  const body = [
    '[permissions.guards]', `extends = ${JSON.stringify(codexBase())}`, '',
    ...(free ? ['[permissions.guards.network]', 'enabled = true', ''] : []),
    '[permissions.guards.filesystem]', `glob_scan_max_depth = ${denies.depth}`,
    ...oneRuleEach([
      ...(free ? LOCK_CACHES.filter((c) => fs.existsSync(path.join(os.homedir(), c.slice(2))) && !paths.outside.some((o) => c.startsWith(`${o}/`))).map((c) => `${JSON.stringify(c)} = "write"`) : []),
      // Only where it is there: on Linux a fixed path that is missing gets an empty file in its place while a command runs.
      ...(process.platform === 'darwin' || fs.existsSync(path.join(os.homedir(), NPX_PROGRAMS.slice(2))) ? [deny(NPX_PROGRAMS)] : []),
      ...denies.everywhere.map(deny), ...leadsTo(true),
    ]), '',
    '[permissions.guards.filesystem.":workspace_roots"]',
    // Codex starts the check outside its sandbox, from .guards, and by the list in GUARDS.md. A command may read both and
    // change neither. Named one by one: a pattern with "read" does not hold on Linux.
    // A copy that a build made of a GUARDS.md is not kept, since the next build has to be able to clear it away. Git knows a person's own.
    ...oneRuleEach([...['.guards', ...paths.files.filter((f) => !f.split('/').some((part) => SKIP_DIRS.has(part)) || isInGit(dir, f))].filter((f) => fs.existsSync(path.join(dir, f))).map((f) => `${JSON.stringify(f)} = "read"`),
    ...AGENTS_OWN.filter((f) => (isThereItself(path.join(dir, f)) || (isClaudeLocked && f === LOCK_FILES.claude)) && (own || isInGit(dir, f))).map((f) => `${JSON.stringify(f)} = "read"`),
    // A commit needs .git. What git itself runs later, outside the sandbox, stays as it is: its hooks, and the file that says where they are.
    // In a linked checkout .git is a file that names a folder elsewhere. A line for something below a file keeps Codex's
    // sandbox on Linux from starting (bwrap.rs, plan_read_only_mount), and commits stay held back there in any case.
    // On a Mac also the files and folders by which git takes its settings from elsewhere. On Linux a line for one that is missing puts an
    // empty file there, and git stops at an empty commondir.
    ...(free && !isFile(path.join(dir, '.git')) ? ['".git" = "write"', ...['hooks', 'config', ...(own && onMac ? GIT_ELSEWHERE : [])].map((f) => `".git/${f}" = "read"`)] : []),
    ...denied, ...leadsTo(false)]),
  ];
  return `${first}${block('default_permissions = "guards"')}${theirs ? eol + theirs : ''}${eol}${block(...body)}`;
}

// The note, or null where there is none. A file that is there and cannot be read as the note is never taken for "no note":
// it may be all that says what stood in Claude Code's settings before, so it stays, and nothing is changed by guesswork.
function readLockNote(dir) {
  const file = path.join(dir, LOCK_NOTE);
  const text = readOwnText(file);
  if (text === null) return null;
  let note;
  let why = 'it does not say which agents were locked, or what stood in their settings';
  try {
    note = JSON.parse(text);
  } catch (err) {
    why = err.message;
  }
  const isTexts = (value) => Array.isArray(value) && value.every((x) => typeof x === 'string');
  const isMaybe = (value, is) => value === undefined || is(value);
  const isClaude = (c) => isPlainObject(c) && isPlainObject(c.was) && Object.keys(CLAUDE_LOCK).every((key) => Object.hasOwn(c.was, key) && (c.was[key] === null || isPlainObject(c.was[key])))
    && isPlainObject(c.added) && ['filesystem.denyRead', 'filesystem.allowWrite'].every((key) => Object.hasOwn(c.added, key)) && Object.values(c.added).every(isTexts)
    && isMaybe(c.made, isTexts) && isMaybe(c.stood, isPlainObject) && isMaybe(c.shape, isPlainObject) && isMaybe(c.env, (e) => isPlainObject(e) && isPlainObject(e.set) && isMaybe(e.was, isPlainObject));
  const whole = isPlainObject(note) && isTexts(note.agents) && isMaybe(note.except, isTexts) && LOCK_AGENTS.every((a) => note.agents.includes(a) === Object.hasOwn(note, a)) && (!note.agents.includes('claude') || isClaude(note.claude)) && (!note.agents.includes('codex') || isPlainObject(note.codex));
  // What lay here at the last run only says what is new since. Where that part is damaged, it is as if nobody had looked.
  const isHere = (h) => isPlainObject(h) && ['files', 'folders', 'open'].every((key) => isTexts(h[key])) && ['built', 'within'].every((key) => isMaybe(h[key], isTexts)) && isMaybe(h.also, (list) => Array.isArray(list) && list.every((x) => isPlainObject(x) && typeof x.name === 'string' && typeof x.of === 'string'));
  if (whole && note.here !== undefined && !isHere(note.here)) delete note.here;
  if (!whole) throw new LeaveAlone(file, `it cannot be read as the note of the lock (${why}). That note says what stood in ${LOCK_FILES.claude} before, and without it nothing is taken out of that file. Put it right, or take the lock out by hand and delete it. ${LOCK_BY_HAND}`);
  return { except: [], ...note };
}

const LOCK_BY_HAND = `By hand: in ${LOCK_FILES.claude} take out what is not yours under "sandbox", and in ${LOCK_FILES.codex} the lines from each "${LOCK_START}" to its "${LOCK_END}"`;

// Without its note, Claude Code's file still shows that the lock is in it: the lock's own values, with package caches of ours
// under allowWrite. Which of those values the person had before, only the note could say.
function claudeLockIn(value) {
  const at = (key) => key.split('.').reduce((o, p) => (isPlainObject(o) ? o[p] : undefined), value?.sandbox);
  const caches = at('filesystem.allowWrite');
  return Object.entries(CLAUDE_LOCK).every(([key, set]) => at(key) === set) && Array.isArray(caches) && LOCK_CACHES.filter((c) => caches.includes(c)).length > 1;
}

function lostLockNote(file, value, then) {
  const git = isPlainObject(value.env) && Object.values(value.env).some((x) => String(x).endsWith(path.basename(LOCK_IGNORE))) ? ' and the three GIT_CONFIG values under "env"' : '';
  const err = new LeaveAlone(file, `the lock is in it, and there is no ${LOCK_NOTE} here that says what stood there before. Take out by hand what is not yours under "sandbox"${git}${then}`);
  err.lost = true;
  return err;
}

// Codex's file can be shared through git, and the note is not. So what it says about itself counts: '' | 'on' | 'free'
function codexLockIn(dir) {
  try {
    const lines = (readOwnText(path.join(dir, LOCK_FILES.codex)) || '').split(/\r?\n/).map((l) => l.trim());
    return !lines.includes(LOCK_START) ? '' : lines.includes('[permissions.guards.network]') ? 'free' : 'on';
  } catch {
    return '';
  }
}

// What has to be written so that `agents` are locked. Nothing is written here.
function planLock(dir, { agents, except, free }, note, keep) {
  const paths = lockedPaths(dir);
  const below = gitFolderBelowTop(dir) || '';
  const plan = { paths, writes: [], done: [], left: [], note: { agents: [], except, free }, before: note, read: new Map() };
  if (paths.nothing) return plan;
  // The listed files that are there now. `keep` are those of the run before: for doctor and sync a file that has gone since is
  // no reason to call the lock behind, while a run of lock itself starts from what is there.
  plan.here = whatIsHere(dir, paths);
  const here = { ...plan.here };
  for (const key of ['files', 'folders', 'open', 'built', 'within']) here[key] = [...new Set([...here[key], ...(keep?.[key] || []).filter((f) => (key === 'open' ? paths.isOpen(f) : paths.closes(f) || paths.closes(`${f}/x`)))])].sort();
  here.also = [...here.also, ...(keep?.also || []).filter((a) => (paths.closes(a.of) || paths.closes(`${a.of}/x`)) && !here.also.some((b) => b.name === a.name))];
  // Claude's allowRead overrides a folder denial. A broad exception would
  // reopen examples inside any matching folder, even one listed by name.
  if (here.folders.length || here.also.some((a) => a.isFolder)) paths.allIn = true;
  plan.note.here = { files: here.files, folders: here.folders, open: here.open, ...(here.built.length > 0 ? { built: here.built } : {}), ...(here.within.length > 0 ? { within: here.within } : {}), ...(here.also.length > 0 ? { also: here.also } : {}) };
  const earlier = (agent) => (lockStands(agent, dir, note) ? { earlier: true } : {});
  for (const agent of agents) {
    const file = path.join(dir, LOCK_FILES[agent]);
    try {
      const isShared = agent === 'claude' && isInGit(dir, LOCK_FILES.claude);
      const why = lockHindrance(agent, dir, below) || (isShared ? (isLink(file) ? `${LOCK_FILES.claude} leads to ${hereIn(realPlace(dir))(realPlace(file))}, which is in git, and the lock in it would be about this disk alone. Put a file of its own in the place of the link, and run this again` : `${LOCK_FILES.claude} is in git, and the lock in it would be about this disk alone. Take it out of git (git rm --cached ${LOCK_FILES.claude}) and run this again`) : '') || tooManyFor(agent, here, paths);
      if (why) {
        plan.left.push({ agent, reason: why, ...earlier(agent) });
        continue;
      }
      refuseElsewhere(dir, file);
      refuseDeadLink(file);
      if (fs.existsSync(file)) refuseUnwritable(file);
      if (agent === 'claude') {
        const opened = openSettings(file);
        plan.read.set(file, opened.text);
        // A new note would record the lock's own values as the person's, and then nothing could take them out again.
        if (!note?.claude && claudeLockIn(opened.value)) throw lostLockNote(file, opened.value, ', then run npx guards-md lock again');
        const { value, note: remember } = withClaudeLock(opened, withoutClaudeLock(opened.value, note?.claude), paths, except, dir, here);
        plan.writes.push([file, settingsText(opened, value)]);
        // What the file was before the first lock: not there, or without a setting in it, be it blank or "{ }". The second
        // is kept as text, and comes back when nothing but the lock was added.
        const first = note?.claude || { created: opened.text === null, ...(opened.text !== null && Object.keys(opened.value).length === 0 ? { empty: opened.text } : {}), shape: emptyShapes(opened) };
        plan.note.claude = { ...remember, created: first.created, ...(typeof first.empty === 'string' ? { empty: first.empty } : {}), ...(Object.keys(first.shape || {}).length > 0 ? { shape: first.shape } : {}) };
      } else {
        const text = readOwnText(file);
        plan.read.set(file, text);
        plan.writes.push([file, withCodexLock(text || '', file, paths, free, dir, here, Boolean(keep), plan.done.includes('claude') || Boolean(note?.agents.includes('claude')))]);
        // Without a note, a file that holds nothing but the lock was made by it, as --off takes it to be.
        plan.note.codex = { created: note?.codex ? note.codex.created : text === null || (text.includes(LOCK_START) && withoutLockBlocks(text, file).trim() === '') };
      }
      plan.done.push(agent);
    } catch (err) {
      if (!(err instanceof LeaveAlone)) throw err;
      plan.left.push({ agent, reason: err.message, ...(err.lost ? { lost: true } : earlier(agent)) });
    }
  }
  // An agent stays in the note until its lock is taken out. One that could not be followed this time keeps its record as it
  // was: without it, what stands in its file could never again be told from the person's own settings.
  plan.note.agents = LOCK_AGENTS.filter((a) => plan.done.includes(a) || note?.agents.includes(a));
  for (const agent of plan.note.agents) if (!plan.done.includes(agent)) plan.note[agent] = note[agent];
  // Exceptions are Claude Code's alone. Where it was not locked this time, the note keeps those that stand in its file.
  if (!plan.done.includes('claude')) plan.note.except = note?.except || [];
  const profile = plan.writes.find(([file]) => file === path.join(dir, LOCK_FILES.codex))?.[1] || '';
  plan.note.held = Object.fromEntries(plan.note.agents.map((agent) => [agent, plan.done.includes(agent) ? held(agent, dir, paths, profile) : note?.held?.[agent] || []]));
  return plan;
}

// Claude Code's sandbox on Linux is started with three words for each closed file and takes 9,000 (sandbox-runtime,
// linux-sandbox-utils.ts, BWRAP_MAX_ARGS). On macOS all its rules are one word of a command line, which may have a million signs with the
// environment. A path stands in them three times and more, and so does each folder on the way to it, which the sandbox keeps from being moved.
// With more of them no command starts.
const CLAUDE_FILES = 2500;
const CLAUDE_SIGNS = 600_000;
// The paths that it gets one by one on a Mac.
const singlesOnMac = (paths, here) => [...claudePaths(paths, here).single, ...here.folders, ...here.also.map((a) => a.name)];
const tooManyFor = (agent, here, paths) => {
  if (agent !== 'claude') return '';
  const onLinux = process.platform === 'linux';
  const names = onLinux ? [...here.files, ...here.built, ...here.folders, ...here.also.map((a) => a.name)] : singlesOnMac(paths, here);
  const size = (name) => Buffer.byteLength(name.startsWith('~/') ? path.join(os.homedir(), name.slice(2)) : `${here.top}/${name}`);
  const above = new Set(names.filter((name) => !name.startsWith('~/')).flatMap((name) => name.split('/').slice(0, -1).map((_, i, parts) => parts.slice(0, i + 1).join('/'))));
  const signs = onLinux ? 0 : names.reduce((n, name) => n + 3.5 * size(name), 0) + [...above].reduce((n, name) => n + 3 * size(name), 0);
  const room = onLinux ? CLAUDE_FILES : Math.floor(names.length * CLAUDE_SIGNS / Math.max(signs, 1));
  if (names.length > room) return `${names.length.toLocaleString('en-US')} files here are on the list, and its sandbox ${onLinux ? `on Linux takes no more than about ${room.toLocaleString('en-US')}` : `on a Mac takes no more than about ${room.toLocaleString('en-US')} with paths as long as these`}. List the folder they lie in, with a slash at its end, and it counts as one`;
  // A name such as ".env.*" that is a folder here: the pattern shuts it whole, and its files cannot be told apart.
  const named = here.split.find((f) => isOfEnvKind(paths)(nameOf(f)));
  return here.tooMany || (named ? `${named} is a folder that git knows files in, and the list closes it by its name. On Linux its sandbox shows a closed folder as empty, so git would take those files for deleted. Give the folder another name, or take it out of git` : '');
};

// The objects and lists under "sandbox" that the lock fills, by their keys from there on.
const LOCK_PLACES = ['', 'filesystem', 'network', 'filesystem.denyRead', 'filesystem.allowRead', 'filesystem.allowWrite', 'excludedCommands'];
const lockPlaceIn = (root, key) => ['sandbox', ...(key ? key.split('.') : [])].reduce((node, k) => (node?.isObject ? node.parts.findLast((p) => p.key === k)?.node : undefined), root);

// How those that stood there empty were written, where that was not {} or []: "{ }", or a bracket on each of two lines.
function emptyShapes({ text, root }) {
  const shapes = {};
  for (const key of LOCK_PLACES) {
    const node = lockPlaceIn(root, key);
    if (node?.parts?.length === 0 && node.end - node.start > 2) shapes[key] = text.slice(node.start, node.end);
  }
  return shapes;
}

// The same text with each of them written that way again, where it is empty again.
function withEmptyShapes(text, shapes) {
  let next = text;
  for (const [key, shape] of Object.entries(shapes || {})) {
    let node;
    try {
      node = lockPlaceIn(parseJsonPlaces(next), key);
    } catch {
      return next; // a file that held no object
    }
    if (node?.parts?.length === 0 && typeof shape === 'string' && (node.isObject ? /^\{\s*\}$/ : /^\[\s*\]$/).test(shape)) next = `${next.slice(0, node.start)}${shape}${next.slice(node.end)}`;
  }
  return next;
}

// A link that leads to no file. The lock would make that file, and --off could not say whether it is the person's to keep.
function refuseDeadLink(file) {
  let isLink = false;
  try {
    isLink = fs.lstatSync(file).isSymbolicLink();
  } catch {
    return; // nothing is there
  }
  if (isLink && !fs.existsSync(file)) throw new LeaveAlone(file, `it is a link to ${realPlace(file)}, where no file is. Make that file, or take the link away, and run this again`);
}

// Whether an agent's file holds what an earlier run wrote. For Claude Code the note says what that was.
function lockStands(agent, dir, note) {
  if (agent === 'codex') return codexLockIn(dir) !== '';
  if (!note?.claude) return false;
  try {
    const { value } = openSettings(path.join(dir, LOCK_FILES.claude));
    return !isDeepStrictEqual(withoutClaudeLock(value, note.claude), value);
  } catch {
    return true; // it cannot be read, and the note says that the lock went in
  }
}

const LOCK_AGENTS = Object.keys(LOCK_FILES);

// Written beside the file first and put in its place in one step, so that a crash leaves the old file or the new one.
function writeWhole(file, text, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const place = realPlace(file);
  const beside = `${place}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(beside, text, { encoding: 'utf8', mode: fs.existsSync(place) ? fs.statSync(place).mode & 0o777 : mode });
    fs.renameSync(beside, place);
  } catch (err) {
    fs.rmSync(beside, { force: true });
    throw err;
  }
}

// On Linux Claude Code's sandbox shows an empty file for each path in the project that may not be written and is not there: the
// names of its own list, and those of the Edit rules in the settings, the check's among them ("./.claude/hooks/**", and
// "!.env.example" as a name of its own). "git add -A" stops at the first of them. So the git commands the agent runs, and no
// others, get a list of names to pass by, with the person's own global list behind it. The empty file stands for the first
// part of the path that is missing, and always counts from the top of the project, so each name is tied to the top with a
// slash: .vscode or .bashrc in a folder below is a real file, and seen.
const LOCK_IGNORE = '.guards/lock.ignore';
// The sandbox's own list (sandbox-runtime, src/sandbox/sandbox-utils.ts: DANGEROUS_FILES and getDangerousDirectories).
const SANDBOX_NAMES = ['.bash_profile', '.bashrc', '.claude/agents', '.claude/commands', '.gitconfig', '.gitmodules', '.idea', '.mcp.json', '.profile', '.ripgreprc', '.vscode', '.zprofile', '.zshrc'];
// What the Edit rules in Claude Code's settings keep from being written. Its sandbox goes by them too.
function keptByRules(dir) {
  const own = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
  const rules = [path.join(own, 'settings.json'), path.join(dir, '.claude/settings.json'), path.join(dir, LOCK_FILES.claude)].flatMap((file) => {
    try {
      const deny = openSettings(file).value.permissions?.deny;
      return Array.isArray(deny) ? deny : [];
    } catch {
      return []; // not to be read as settings, by Claude Code either
    }
  });
  return rules.map((rule) => /^Edit\((.+)\)$/.exec(String(rule))?.[1]).filter((at) => at && !/^(?:~|\/\/)/.test(at)).map((at) => at.replace(/\/\*\*$/, '').replace(/^(?:\.?\/)+/, '')).filter((at) => at && !/[*?]/.test(at) && !at.split('/').includes('..'));
}
function emptyNames(dir) {
  const missing = new Set();
  for (const at of [...SANDBOX_NAMES, ...keptByRules(dir)]) {
    const parts = at.split('/').filter((part) => part && part !== '.');
    if (parts.includes('..')) continue;
    const i = parts.findIndex((_, n) => !fs.lstatSync(path.join(dir, ...parts.slice(0, n + 1)), { throwIfNoEntry: false }));
    if (i !== -1) missing.add(parts.slice(0, i + 1).join('/'));
  }
  // Of .claude all that git does not know: Claude Code keeps more names there than its sandbox lists, and new ones with each
  // version (.claude/launch.json in 2.1.358). The agent may write none of them, so it has nothing there to commit.
  return ['.claude/*', ...[...missing].filter((name) => !name.startsWith('.claude/'))].sort();
}
const gitForAgent = (dir, count) => ({ GIT_CONFIG_COUNT: String(count + 1), [`GIT_CONFIG_KEY_${count}`]: 'core.excludesFile', [`GIT_CONFIG_VALUE_${count}`]: path.join(dir, LOCK_IGNORE) });
// The GIT_CONFIG values that Claude Code's settings give its commands, from the person's own file, the project's and the local one, without the lock's.
function gitOfClaude(dir, local) {
  const env = {};
  for (const file of [path.join(process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), 'settings.json'), path.join(dir, '.claude/settings.json')]) {
    try {
      Object.assign(env, openSettings(file).value.env);
    } catch {
      // not there, or not to be read as settings
    }
  }
  return Object.fromEntries(Object.entries({ ...env, ...local }).filter(([key, value]) => /^GIT_CONFIG_(?:COUNT|KEY_\d+|VALUE_\d+)$/.test(key) && typeof value === 'string'));
}
function lockIgnoreText(dir, theirGit = {}) {
  let own = path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'git/ignore');
  try {
    // The setting that counts here, be it the person's or this repository's, without the one that the lock gives the agent's git.
    own = path.resolve(dir, execFileSync('git', ['config', '--type=path', 'core.excludesFile'], { cwd: dir, env: { ...process.env, GIT_CONFIG_COUNT: '0', ...theirGit }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || own);
  } catch {
    // not set: git's own default place counts
  }
  let theirs = '';
  try {
    theirs = readOwnText(own) || '';
  } catch {
    // not readable: git could not read it either
  }
  return `# guards-md: names that Claude Code's sandbox shows as empty files on Linux. Only the git commands it runs read this.\n${emptyNames(dir).map((name) => `/${name}`).join('\n')}\n${theirs ? `# from ${own}\n${theirs}` : ''}`;
}

// The other checkouts of this repository that have a lock. All of them share one .git/info/exclude.
function otherCheckoutsWithLock(dir) {
  try {
    return execFileSync('git', ['worktree', 'list', '--porcelain'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
      .split('\n').filter((l) => l.startsWith('worktree ')).map((l) => l.slice(9).trimEnd())
      .filter((w) => realPlace(w) !== realPlace(dir) && fs.existsSync(path.join(w, LOCK_NOTE)));
  } catch {
    return [];
  }
}

// The note and .claude/settings.local.json are one person's own, so this clone of git is told to pass them by. Claude Code
// does the same for the second when it makes the file itself. The lines stand in .git/info/exclude, which nobody else gets.
const MADE_HERE = '# This file was not there before the lock.';
function tellGitAboutLock(dir, on, agents = []) {
  const at = askGit(dir, '--git-path', 'info/exclude');
  if (at === null) return;
  const file = path.resolve(dir, at);
  // The lines go with the last lock: taken out earlier, git would offer another checkout's note and settings for a commit.
  if (!on && otherCheckoutsWithLock(dir).length > 0) return;
  try {
    const found = readOwnText(file);
    const text = found || '';
    const own = withoutLockBlocks(text, file);
    const isMade = found === null || text.split('\n').includes(MADE_HERE);
    const top = gitFolderBelowTop(dir) || '';
    // Codex's file holds what is on this one disk, and a Mac's would keep Codex from starting a command on Linux. Where only Claude
    // Code is locked, it is the person's own file and none of our business.
    const hasCodex = (at) => isOwnToDisk(at) && (at === dir ? agents.includes('codex') : codexLockIn(at) !== '');
    const mine = [LOCK_NOTE, LOCK_IGNORE, LOCK_FILES.claude, ...([dir, ...otherCheckoutsWithLock(dir)].some(hasCodex) ? [LOCK_FILES.codex] : [])];
    const lines = [...(isMade ? [MADE_HERE] : []), ...mine.map((rel) => `/${top ? `${top}/` : ''}${rel}`)];
    const next = on ? `${own}${own ? '\n' : ''}${lockBlock(lines).join('\n')}\n` : own;
    if (!on && next === '' && isMade) fs.rmSync(file, { force: true });
    else if (next !== text) writeWhole(file, next, 0o644);
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    // The person's own file, and a help for git that is no part of the lock: it stays as it is, and the run goes on.
    console.error(`${err.message}.`);
  }
}

// The paths that an agent's sandbox keeps as they are. git cannot replace a file there: "git switch", "git checkout <branch>" and "git bisect" leave the
// old one and end as if they had worked, and the next "git commit -a" puts it back. Merge, pull, rebase, reset, revert and cherry-pick stop half way
// (tried with git 2.50). The note names these paths, and the check refuses such a command.
// What Claude Code's sandbox keeps in .claude beside the two that are in SANDBOX_NAMES (tried name by name with 2.1.358). Rules, docs, plugins and
// CLAUDE.md there can be changed.
const KEPT_IN_CLAUDE = ['hooks', 'launch.json', 'loop.md', 'output-styles', 'scheduled_tasks.json', 'settings.json', 'settings.local.json', 'skills', 'workflows'].map((name) => `.claude/${name}`);
// `**/` in front: in every folder, as its sandbox has the names of SANDBOX_NAMES.
function held(agent, dir, paths, profile) {
  const own = agent === 'claude' ? [...KEPT_IN_CLAUDE, ...SANDBOX_NAMES.map((name) => `**/${name}`), ...keptByRules(dir).filter((at) => !at.startsWith('!'))]
    : ['.codex', '.agents', ...[...profile.matchAll(/^"([^"~][^"]*)" = "read"/gm)].map(([, name]) => name).filter((name) => !name.startsWith('.git/'))];
  // A listed file that is in git cannot be replaced either.
  const names = [...new Set([...own, ...listedInGit(dir, paths)])];
  return names.filter((name) => !names.some((other) => name.startsWith(`${other}/`))).sort();
}
const asPathspecs = (names) => names.flatMap((name) => (name.startsWith('**/') ? [`:(top,glob)${name}`, `:(top,glob)${name}/**`] : [`:(top,literal)${name}`]));
// Of those the ones that git has files in, by the place they have here. Without what the check itself stands on, since it refuses a switch that
// changes that in any case, and without listed files, of which lock speaks apart.
function heldInGit(names, dir, paths) {
  const placeOf = (file) => names.map((name) => {
    if (!name.startsWith('**/')) return file === name || file.startsWith(`${name}/`) ? name : '';
    const at = `/${file}/`.indexOf(`/${name.slice(3)}/`);
    return at === -1 ? '' : file.slice(0, at + name.length - 3);
  }).find(Boolean) || '';
  try {
    const files = execFileSync('git', ['ls-files', '-z', '--', ...asPathspecs(names)], { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] }).split('\0').filter(Boolean);
    const rest = files.filter((f) => !paths.closes(f) && !/(?:^|\/)(?:GUARDS\.md|guards\.lock)$|^\.guards\/|^\.(?:claude|codex|opencode|cursor|gemini|windsurf|agents)\/(?:settings(?:\.local)?|hooks|opencode|package)\.json$|guards-md/.test(f));
    return [...new Set(rest.map(placeOf))].filter(Boolean).sort();
  } catch {
    return []; // no repository
  }
}

// The list is ours by its first line. A file of that name that somebody else put there is neither written over nor deleted.
function isOwnLockIgnore(dir) {
  try {
    return (readOwnText(path.join(dir, LOCK_IGNORE)) ?? '# guards-md:').startsWith('# guards-md:');
  } catch {
    return false;
  }
}

function writeLockNote(dir, note) {
  const file = path.join(dir, LOCK_NOTE);
  tellGitAboutLock(dir, note !== null, note?.agents);
  if (!isOwnLockIgnore(dir)) {
    // not ours: it stays
  } else if (note?.claude?.env) writeWhole(path.join(dir, LOCK_IGNORE), lockIgnoreText(dir, note.claude.env.theirs));
  else fs.rmSync(path.join(dir, LOCK_IGNORE), { force: true });
  if (note === null) fs.rmSync(file, { force: true });
  else writeWhole(file, `${JSON.stringify(note, null, 2)}\n`);
}

// A write that did not go through, in one line.
const whyNotWritten = (dir, err) => {
  const file = err.path ? hereIn(dir)(err.path.replace(/\.\d+\.tmp$/, '')) : dir;
  return err.changed ? `${file} changed while this ran, and what was written there meanwhile is left as it is. Run this again.`
    : `${file} could not be written (${err.code}), so the lock is not complete. Put that right and run this again, or take it out: npx guards-md lock --off`;
};

// Writes a plan. The note goes first: what is remembered and not there does no harm, what is there and not remembered cannot be taken out.
function carryOutLock(dir, plan) {
  const changed = plan.writes.filter(([file, text]) => readOwnText(file) !== text);
  // An agent saves a permission into the same file at any moment. What it wrote since the file was read is not written over.
  const unread = (file) => {
    if (readOwnText(file) !== plan.read.get(file)) throw Object.assign(new Error(file), { changed: true, path: file });
  };
  for (const [file] of changed) unread(file);
  // Until Claude Code's file is written, the note has what the lock before put into it as well as what this one will. So whichever
  // of the two stands in the file when a run is stopped half way, --off takes it out.
  const [was, will] = [plan.before?.claude, plan.note.claude];
  const both = changed.length > 0 && was && will && !isDeepStrictEqual(was, will);
  const deepFirst = (keys) => [...new Set(keys)].sort((a, b) => (b ? b.split('.').length : 0) - (a ? a.split('.').length : 0));
  const either = () => ({
    ...will, stood: { ...will.stood, ...was.stood }, made: deepFirst([...(was.made || []), ...(will.made || [])]),
    added: Object.fromEntries(deepFirst([...Object.keys(was.added), ...Object.keys(will.added)]).map((key) => [key, [...new Set([...(was.added[key] || []), ...(will.added[key] || [])])]])),
  });
  if (plan.note.agents.length > 0) writeLockNote(dir, both ? { ...plan.note, claude: either() } : plan.note);
  for (const [file, text] of changed) {
    unread(file);
    writeWhole(file, text);
  }
  if (both) writeLockNote(dir, plan.note);
  return changed.map(([file]) => file);
}

// Takes the lock out again. Returns the files it changed, or would change, and what it could not do.
function takeLockOut(dir, dryRun = false, agents = LOCK_AGENTS) {
  let note = null;
  let unread = null;
  try {
    note = readLockNote(dir);
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    unread = err; // Codex's lock is known by its marks; Claude Code's cannot be told from the person's settings without the note
  }
  const touched = [];
  const left = [];
  const put = (file, text, created, isEmpty, was) => {
    if (was === text) return;
    if (readOwnText(file) !== was) throw new LeaveAlone(file, 'it changed while this ran, and what was written there meanwhile stays. Run this again');
    refuseElsewhere(dir, file);
    refuseUnwritable(file);
    touched.push(file);
    if (dryRun) return;
    // A file the lock made goes when nothing else is in it. A link is the person's: the file behind it is written, and it stays.
    if (created && isEmpty && !fs.lstatSync(file).isSymbolicLink()) fs.unlinkSync(file);
    else writeWhole(file, text);
  };
  // Where the note knows of no lock, a folder or another kind of file in that place holds none, and of a file that cannot be read nobody can say.
  const textFor = (agent, file) => {
    try {
      return readOwnText(file);
    } catch (err) {
      if (err.isUnread || note?.agents.includes(agent)) throw err;
      return null;
    }
  };
  const steps = {
    claude: (file) => {
      if (unread) throw unread;
      // Without a word of it in the note, the file is looked at for the lock's own signs and need not even be valid.
      if (!note?.claude) {
        const text = textFor('claude', file) || '';
        if (!text.includes('failIfUnavailable') || !text.includes(LOCK_CACHES[0])) return;
      }
      const opened = openSettings(file);
      if (opened.text === null) return;
      if (!note?.claude) {
        if (claudeLockIn(opened.value)) throw lostLockNote(file, opened.value, '');
        return;
      }
      const [there, all] = entriesLeft(opened.value, note.claude);
      if (there > 0 && isHardlyOurs(opened.value, note.claude)) throw new LeaveAlone(file, `${there} of the ${all} entries that the lock wrote are in it, so somebody may have put another file in its place. Take out by hand under "sandbox" what is not yours`);
      const value = withoutClaudeLock(opened.value, note.claude);
      const isEmpty = Object.keys(value).length === 0;
      put(file, isEmpty && typeof note.claude.empty === 'string' ? note.claude.empty : withEmptyShapes(settingsText(opened, value), note.claude.shape), note.claude.created, isEmpty, opened.text);
    },
    codex: (file) => {
      const text = textFor('codex', file);
      if (text === null) return;
      const own = withoutLockBlocks(text, file);
      put(file, own, note?.codex ? note.codex.created : true, own.trim() === '', text);
    },
  };
  const out = [];
  for (const agent of agents) {
    const file = path.join(dir, LOCK_FILES[agent]);
    try {
      // The note has to follow. Were it to stay behind, sync would put the lock in again.
      if (note?.agents.includes(agent) && !dryRun) refuseUnwritable(path.dirname(path.join(dir, LOCK_NOTE)));
      steps[agent](file);
      out.push(agent);
    } catch (err) {
      if (!(err instanceof LeaveAlone) && !err.code) throw err;
      left.push({ agent, reason: err.reason ? err.message : `${file} could not be changed (${err.code || err.message})`, ...(err.lost ? { lost: true } : {}), ...(err.isUnread && !note?.agents.includes(agent) ? { isUnread: true } : {}) });
    }
  }
  // The note keeps every agent whose lock is still in: one that was not named, and one whose file could not be changed.
  // Where there was no lock at all, nothing is cleaned up either: a file that is not known to be ours stays.
  const rest = (note?.agents || []).filter((x) => !out.includes(x));
  if (unread) return { touched, left, was: true };
  // Exceptions are Claude Code's, so they go with it, and a later lock does not bring them back unasked.
  try {
    if (!dryRun && rest.length > 0 && note) writeLockNote(dir, Object.fromEntries(Object.entries({ ...note, agents: rest, except: rest.includes('claude') ? note.except : [], held: Object.fromEntries(Object.entries(note.held || {}).filter(([agent]) => rest.includes(agent))) }).filter(([k]) => !out.includes(k))));
    else if (!dryRun && left.length === 0 && (note || touched.length > 0)) writeLockNote(dir, null);
  } catch (err) {
    if (!err.code) throw err;
    left.push({ agent: out[0] || agents[0], reason: `its settings are as they were before, and ${LOCK_NOTE} could not be changed (${err.code}). Delete that file, or sync puts the lock in again` });
  }
  return { touched, left, was: touched.length > 0 || left.length > 0 || agents.some((a) => note?.agents.includes(a)) };
}

// One file that lies in a folder, or '' where none is found soon.
function firstFileIn(dir, folder) {
  const queue = [folder];
  for (let left = 200; queue.length > 0 && left > 0;) {
    const at = queue.shift();
    let entries = [];
    try {
      entries = fs.readdirSync(path.join(dir, at), { withFileTypes: true });
    } catch {
      continue; // not ours to read
    }
    left -= entries.length;
    const file = entries.find((e) => e.isFile());
    if (file) return `${at}/${file.name}`;
    queue.push(...entries.filter((e) => e.isDirectory()).map((e) => `${at}/${e.name}`));
  }
  return '';
}

// Asks Codex's own sandbox for one file that has to open, for a new file of each kind that counts in every folder, and for the
// listed files that are here, all of which have to be shut. No model is asked, and of the real files nothing is read out: the
// command says which of them opened, by name.
// 'shut' | 'open: which' | 'broken: why' when the sandbox does not start | or why it was not tried
function tryCodexLock(dir, paths, here) {
  let folder;
  try {
    folder = fs.mkdtempSync(path.join(dir, '.guards', 'try-'));
  } catch (err) {
    return `nothing can be written in .guards here (${err.code || err.message})`;
  }
  try {
    const plain = path.join(folder, 'plain.txt');
    fs.writeFileSync(plain, 'guards-md-plain\n');
    // Of the patterns only those that count in every folder can be tried in this one; the check below says which those are.
    const own = isOwnToDisk(dir);
    const names = (own ? (process.platform === 'darwin' ? [...envKinds(paths).flatMap((kind) => [synthesizePathFromGlob(kind), kind.replace(/\*/g, 'local')]), ...namesOnDisk(paths, here)] : []) : paths.list.filter((p) => !/^~|[[\]{}\\]/.test(p)).map((p) => synthesizePathFromGlob(p.endsWith('/') ? `${p}**` : p)));
    const closed = [];
    for (const name of names.slice(0, 48)) {
      const at = path.join(folder, ...name.split('/'));
      const rel = path.relative(dir, at).split(path.sep).join('/');
      if (closed.includes(at) || paths.isOpen(rel) || !matchDenyPath(rel, paths.list)) continue;
      try {
        fs.mkdirSync(path.dirname(at), { recursive: true });
        fs.writeFileSync(at, 'guards-md-closed\n');
        closed.push(at);
      } catch {
        // one pattern's file stands where another's folder would: the first of them is tried
      }
    }
    const onWindows = process.platform === 'win32';
    const real = onWindows ? [] : [...here.also.filter((a) => !a.isFolder && !a.name.startsWith('~/')).map((a) => a.name), ...here.files, ...here.built, ...here.folders.slice(0, 8).map((f) => firstFileIn(dir, f)).filter(Boolean)].slice(0, 400).map((f) => path.join(dir, ...f.split('/')));
    const onPath = (process.env.PATH || '').split(path.delimiter).some((d) => d && ['codex', 'codex.cmd', 'codex.exe'].some((n) => fs.existsSync(path.join(d, n))));
    if (!onPath) return 'Codex is not on this machine';
    // On Windows codex is a .cmd file, which only a shell starts, and a shell gets one line. Each path stands in quotes in
    // it: a folder such as "Jane Doe" would arrive in two pieces, no file would open, and the lock would be taken for broken.
    const how = { cwd: dir, encoding: 'utf8', timeout: 20000 };
    const began = Date.now();
    const run = onWindows
      ? spawnSync(`codex sandbox -- cmd.exe /c type ${[plain, ...closed].map((file) => `"${file}"`).join(' ')}`, { ...how, shell: true })
      : spawnSync('codex', ['sandbox', '--', '/bin/sh', '-c', 'head -c 1 "$0" > /dev/null && cat "$0"; for f; do head -c 1 "$f" > /dev/null 2>&1 && echo "guards-md-closed $f"; done', plain, ...closed, ...real], how);
    // Every command of the agent would take as long as this one.
    if (run.error?.code === 'ETIMEDOUT') return `broken: a command took more than ${how.timeout / 1000} seconds to start, with ${here.files.length + here.folders.length} listed files and folders to close. If this machine is very busy just now, run this again later`;
    if (run.error) return `Codex did not answer (${run.error.code})`;
    here.codexSeconds = (Date.now() - began) / 1000;
    if (!run.stdout.includes('guards-md-plain')) return `broken: ${(run.stderr || '').trim().split('\n').pop() || 'no reason given'}`;
    const opened = /guards-md-closed ?(.*)/.exec(run.stdout);
    // Its sandbox starts, and that is all that can be said where nothing of the list is there and nothing can be made.
    if (!opened && closed.length + real.length === 0) return `${paths.inside.length === 0 ? 'there is no listed file inside the project' : 'no listed file is here'} to try it with`;
    return opened ? `open: ${opened[1].startsWith(folder) || !opened[1] ? 'a new file of a listed name' : path.relative(dir, opened[1])}` : 'shut';
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

// How deep Codex looks for the files of a pattern on Linux and Windows, counted in names from the folder it begins in. Without a
// number it warns at every start, and no project goes as deep as this. It looks before every command, in node_modules too: 100,000
// files took 90 ms. So in a file of this disk's own it looks into single folders on Linux, see foldersToWatch.
const CODEX_DEPTH = 64;
// Files that say of a folder that a tool will fill it with other people's packages or with what it builds.
const FILLS = new Set(['package.json', 'Cargo.toml', 'pyproject.toml', 'requirements.txt', 'Pipfile', 'setup.py', 'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'Gemfile', 'mix.exs', 'pubspec.yaml', 'Podfile']);
// How many names Claude Code's sandbox on Linux may go through before a command, in all places together, and how many places.
// It goes through them in JavaScript: 110,000 names took 1.2 seconds, 4,000 take 40 ms and less.
const WATCHED_NAMES = 4000;
const PLACES = 40;

// Where that sandbox looks for new files of the .env kind: a folder with all that is below it where that is little, and otherwise the
// folder itself and then each one below it. Many packages side by side are one place, "packages/*". Existing files need no place.
// `tree`: each folder of the project's own with the number of names in it, the folders below, and whether a tool fills it.
function placesToWatch(tree) {
  const sizes = new Map();
  const sizeOf = (folder) => {
    if (!sizes.has(folder)) {
      const { count, below, fills } = tree.get(folder);
      sizes.set(folder, fills ? Infinity : below.reduce((n, b) => n + sizeOf(b), count));
    }
    return sizes.get(folder);
  };
  let left = WATCHED_NAMES;
  const places = [];
  for (const queue = ['']; queue.length > 0 && places.length < PLACES;) {
    const at = queue.shift();
    if (sizeOf(at) <= left) {
      left -= sizeOf(at);
      places.push({ at, deep: true });
      continue;
    }
    places.push({ at, deep: false });
    const below = [...tree.get(at).below].sort((a, b) => (sizeOf(a) === sizeOf(b) ? (a < b ? -1 : 1) : sizeOf(a) - sizeOf(b)));
    const filled = below.filter((b) => sizeOf(b) > left);
    // One star would stand for node_modules beside them as well, so only where no tool fills the folder itself.
    const isMany = filled.length > 6 && !tree.get(at).fills;
    if (isMany || at === '') places.push({ at: at ? `${at}/*` : '*', deep: false });
    queue.push(...(isMany ? below.filter((b) => !filled.includes(b)) : below));
  }
  return places.sort((a, b) => (a.at < b.at ? -1 : 1)); // by name: sizes change with every file, and the settings should not
}
// The agents' own folders. Nobody keeps a .env there, and this tool writes in them itself.
const AGENT_DIRS = new Set(['.claude', '.codex', '.opencode', '.guards', '.cursor', '.windsurf', '.clinerules', '.gemini', '.agents']);

// How many files of patterns Codex takes on Linux before its sandbox no longer starts (bwrap.rs, MAX_UNREADABLE_GLOB_MATCHES).
const CODEX_FILES = 8192;

// Of the folders that SKIP_DIRS passes by, those with other people's packages, and git's own. The others hold what a build made of
// this project, and that can be a copy of a listed file.
const PACKAGE_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv']);
// How many names are looked at in all folders of builds together, and in one folder that a link leads to. Where a search ends
// before the folder does, lock says so.
const BUILD_NAMES = 50000;
const LINK_NAMES = 8192;

// What lies on this disk. `files` and `folders`: what the list closes now, the topmost folder of each branch, and not in the
// folders of packages. `built`: listed files in the folders of builds, which come and go. `watch` and `places`: where on Linux Codex and Claude
// Code look for new files of the .env kind. `top`: this project in full. `copies`: see COPIES. `split`, `within`, `tooMany`: see foldersInGit. `modules`: the folders that npm and its like fill. `cut`: a folder that was not looked through to its end, `by`
// a link, as a build, or as a listed store. `open`: templates and certificates that stay open. `inside`: how many files
// lie in the folders that are listed with all that is in them. `bare`: a folder whose name is on the list without the slash at its
// end. `venvs`: those of them that are a Python virtualenv. `also`: what is shut beside the list, since both sandboxes go by the place of the real file: another name
// for the same file (by: 'name'), and where a listed name leads (by: 'link'), in the home folder with ~/ in front; `of` is the
// listed name. And what the lock cannot reach: `names`, a listed file with so many more names `elsewhere`, and `links`, a listed
// name that leads `to` a place outside the project and the home folder, or to a folder that the project itself lies in.
function whatIsHere(dir, paths) {
  const twins = new Map(); // the files with more than one name: the listed names of each, the others, and how many it has
  const [files, folders, open, links, bare, venvs, also, built, modules, cut] = [[], [], [], [], [], [], [], [], [], []];
  const names = [];
  const tree = new Map(); // see placesToWatch
  let [inside, inBuilds] = [0, BUILD_NAMES];
  const top = realPlace(dir);
  const home = realPlace(os.homedir());
  const slashes = (p) => p.split(path.sep).join('/');
  const entriesOf = (folder) => {
    try {
      return fs.readdirSync(folder, { withFileTypes: true });
    } catch {
      return []; // not ours to read
    }
  };
  // null for a file that went meanwhile, one in a folder that may be listed and not entered, or a name that is no UTF-8.
  const lookAt = (at) => {
    try {
      return fs.lstatSync(at);
    } catch {
      return null;
    }
  };
  const isListedAtHome = (place) => paths.outside.some((o) => place === o || place.startsWith(`${o}/`));
  const follow = (name, to, isFolder) => {
    const place = to === home || (isFolder && isInside(to, top)) ? '' : isInside(top, to) ? slashes(path.relative(top, to)) : isInside(home, to) ? `~/${slashes(path.relative(home, to))}` : '';
    const isListed = place.startsWith('~/') ? isListedAtHome(place) : place !== '' && paths.closes(isFolder ? `${place}/x` : place);
    if (isListed || (!isFolder && !paths.inFolder(name) && paths.isOpen(path.basename(to)))) return; // shut already, or a template that a link called .env leads to
    if (!place) links.push({ file: name, to: slashes(to) });
    else if (!also.some((a) => a.name === place)) also.push({ name: place, isFolder, of: name, by: 'link' });
  };
  // Where a link leads, or null where that is nowhere.
  const leadsTo = (at) => {
    try {
      const to = fs.realpathSync.native(at);
      return { to, isFolder: fs.statSync(to).isDirectory() };
    } catch {
      return null;
    }
  };
  // The listed files behind a link to a folder, by the names they have there. That folder can be anything, so there is an end to it.
  const lookBehind = (link, to) => {
    const queue = [[link, to]];
    let left = LINK_NAMES;
    while (queue.length > 0 && left > 0) {
      const [name, folder] = queue.shift();
      for (const entry of entriesOf(folder)) {
        left -= 1;
        const [rel, at] = [`${name}/${entry.name}`, path.join(folder, entry.name)];
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          if (paths.closes(rel)) follow(rel, at, true);
          else queue.push([rel, at]);
        } else if (entry.isFile() && paths.closes(rel) && !paths.isOpen(rel)) follow(rel, at, false);
      }
    }
    if (queue.length > 0) cut.push({ folder: link, to: slashes(to), by: 'link', names: LINK_NAMES });
  };
  // A place in the home folder that is on the list: where it leads, and where the links in it lead. A tool that keeps all settings
  // in one folder of its own, as GNU stow does, leaves a link in ~/.aws for each.
  const lookAtHome = (listed) => {
    const start = leadsTo(path.join(os.homedir(), listed.slice(2)));
    if (!start) return; // not there
    follow(listed, start.to, start.isFolder);
    const queue = [[listed, start.to]];
    let left = LINK_NAMES;
    while (start.isFolder && queue.length > 0 && left > 0) {
      const [name, folder] = queue.shift();
      for (const entry of entriesOf(folder)) {
        left -= 1;
        const [rel, at] = [`${name}/${entry.name}`, path.join(folder, entry.name)];
        if (entry.isDirectory()) queue.push([rel, at]);
        else if (entry.isSymbolicLink()) {
          const link = leadsTo(at);
          if (link) follow(rel, link.to, link.isFolder);
        } else if (entry.isFile()) {
          const { nlink = 1 } = lookAt(at) || {};
          if (nlink > 1) names.push({ file: rel, elsewhere: nlink - 1 });
        }
      }
    }
    if (start.isFolder && queue.length > 0) cut.push({ folder: listed, by: 'store', names: LINK_NAMES });
  };
  // What a build made, a copy of a listed file among it.
  const lookInBuild = (folder) => {
    const queue = [folder];
    while (queue.length > 0 && inBuilds > 0) {
      const from = queue.shift();
      for (const entry of entriesOf(from)) {
        inBuilds -= 1;
        const at = path.join(from, entry.name);
        const rel = slashes(path.relative(dir, at));
        if (entry.isDirectory()) {
          if (paths.isFolder(rel)) folders.push(rel);
          else if (!PACKAGE_DIRS.has(entry.name)) queue.push(at);
        } else if (entry.isFile() && paths.mayClose(entry.name) && paths.closes(rel) && !paths.isOpen(rel)) built.push(rel);
      }
    }
    if (queue.length > 0 && !cut.some((c) => c.by === 'build')) cut.push({ folder: slashes(path.relative(dir, folder)), by: 'build', names: BUILD_NAMES });
  };
  const walk = (folder, listed, counts) => {
    const entries = entriesOf(folder);
    const node = { count: entries.length, below: [], fills: entries.some((e) => (e.isDirectory() ? SKIP_DIRS.has(e.name) && e.name !== '.git' : FILLS.has(e.name))) };
    if (!listed) tree.set(slashes(path.relative(dir, folder)), node);
    for (const entry of entries) {
      const at = path.join(folder, entry.name);
      const rel = slashes(path.relative(dir, at));
      if (entry.isDirectory()) {
        const matched = !listed && paths.isFolder(rel);
        if (SKIP_DIRS.has(entry.name) && !listed && !matched) {
          if (entry.name === 'node_modules') modules.push(rel);
          else if (!PACKAGE_DIRS.has(entry.name)) lookInBuild(at);
          continue;
        }
        const isBare = matched && !paths.isExplicit(rel);
        if (matched) folders.push(rel);
        // "python3 -m venv .env": other people's programs, whose links lead to the Python of this machine.
        if (isBare && isFile(path.join(at, 'pyvenv.cfg'))) {
          venvs.push(rel);
          continue;
        }
        if (isBare) bare.push(rel);
        // In a listed folder nothing more is told apart, so a store of a million files is counted and not looked at one by one.
        const isIn = listed || matched;
        if (!isIn && !AGENT_DIRS.has(entry.name)) node.below.push(rel);
        if (!isIn || inside <= CODEX_FILES) walk(at, isIn, listed ? counts : matched);
        if (matched && inside > CODEX_FILES && !cut.some((c) => c.by === 'store')) cut.push({ folder: rel, by: 'store', names: CODEX_FILES });
      } else if (entry.isSymbolicLink()) {
        const { to, isFolder } = leadsTo(at) || {};
        if (!to || to === top || (!isFolder && paths.isOpen(rel))) continue;
        if (listed || paths.closes(rel)) follow(rel, to, isFolder);
        else if (isFolder) lookBehind(rel, to);
      } else if (entry.isFile()) {
        if (counts) inside += 1;
        if (paths.isOpen(rel)) {
          open.push(rel);
          continue;
        }
        const isListed = listed || paths.closes(rel);
        if (isListed && !listed) files.push(rel);
        if (listed && inside > CODEX_FILES) return;
        const { nlink = 1, ino, dev } = lookAt(at) || {};
        if (nlink < 2) continue;
        const twin = twins.get(`${dev}:${ino}`) || { nlink, listed: [], others: [] };
        (isListed ? twin.listed : twin.others).push(rel);
        twins.set(`${dev}:${ino}`, twin);
      }
    }
  };
  walk(dir, false, false);
  for (const listed of paths.outside) if (listed.startsWith('~/') && !hasStar(listed)) lookAtHome(listed);
  for (const { nlink, listed, others } of twins.values()) {
    if (listed.length === 0) continue;
    also.push(...others.map((name) => ({ name, isFolder: false, of: listed[0], by: 'name' })));
    if (nlink > listed.length + others.length) names.push({ file: listed[0], elsewhere: nlink - listed.length - others.length });
  }
  const onLinux = process.platform === 'linux';
  const copies = process.platform === 'win32' ? [] : COPIES.filter((p) => leadsTo(path.join(os.homedir(), p.slice(2)))?.isFolder);
  return {
    files: files.sort(), folders: folders.sort(), open: open.sort(), built: built.sort(), inside, also, names, links, bare, venvs, modules, cut, top, copies,
    ...(onLinux ? foldersInGit(dir, [...folders, ...also.filter((a) => a.isFolder && !a.name.startsWith('~/')).map((a) => a.name)]) : { split: [], within: [], tooMany: '' }),
    watch: onLinux ? foldersToWatch(tree, [...files, ...open]) : [], places: onLinux ? placesToWatch(tree) : [],
  };
}

// Where Codex looks on Linux, each folder without those below it: the top, the folders that have a file of the .env kind or a template of one,
// and those that a tool fills, where such a file is made as a rule. The nearest first.
function foldersToWatch(tree, files) {
  const holds = new Set(files.filter((f) => /^\.env/i.test(nameOf(f))).map((f) => f.slice(0, Math.max(0, f.lastIndexOf('/')))));
  const deep = (at) => (at ? at.split('/').length : 0);
  return [...tree.keys()].filter((at) => at === '' || ((tree.get(at).fills || holds.has(at)) && !at.split('/').some((part) => AGENT_DIRS.has(part)))).sort((a, b) => deep(a) - deep(b) || (a < b ? -1 : 1)).slice(0, PLACES);
}

// Claude Code's sandbox on Linux shows a folder that is shut whole as an empty one. Git takes the files it knows in there for deleted, and
// "git add -A" puts that into the agent's next commit (tried with 2.1.358). So in a listed folder with files in git each file is shut
// by itself, and git stops at them. `split`: those folders. `within`: the files in them, those that git does not know as well. `tooMany`: why that
// cannot be done here.
const FILES_IN_GIT_FOLDERS = 200;
function foldersInGit(dir, folders) {
  const found = { split: [], within: [], tooMany: '' };
  if (folders.length === 0) return found;
  const listed = new Set(folders);
  const split = new Set();
  try {
    for (const file of execFileSync('git', ['ls-files', '-z'], { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] }).split('\0')) {
      for (let at = file.lastIndexOf('/'); at > 0; at = file.lastIndexOf('/', at - 1)) if (listed.has(file.slice(0, at))) split.add(file.slice(0, at));
    }
  } catch {
    if (askGit(dir, '--git-dir') !== null) found.tooMany = 'git does not say which files it knows here, and its sandbox on Linux shows a closed folder as empty, so git could take the files in it for deleted. Put the repository right (git status) and run this again';
    return found; // no repository
  }
  found.split = [...split].sort();
  const counts = new Map();
  for (const folder of found.split) {
    const queue = [folder];
    while (queue.length > 0 && (counts.get(folder) || 0) <= FILES_IN_GIT_FOLDERS) {
      const at = queue.shift();
      let entries = [];
      try {
        entries = fs.readdirSync(path.join(dir, at), { withFileTypes: true });
      } catch {
        continue; // not ours to read
      }
      for (const entry of entries) {
        if (entry.isDirectory()) queue.push(`${at}/${entry.name}`);
        else if (entry.isFile()) {
          found.within.push(`${at}/${entry.name}`);
          counts.set(folder, (counts.get(folder) || 0) + 1);
        }
      }
    }
    if (found.within.length > FILES_IN_GIT_FOLDERS) break;
  }
  found.within.sort();
  const why = 'On Linux its sandbox shows a closed folder as empty, so git would take those files for deleted and put that into the agent\'s next commit';
  const big = found.split.find((folder) => (counts.get(folder) || 0) > FILES_IN_GIT_FOLDERS);
  if (big) found.tooMany = `${big}/ is on the list with more than ${FILES_IN_GIT_FOLDERS} files in it, and git knows some of them. ${why}. Take ${big} out of git (git rm -r --cached ${/^[\w./@-]+$/.test(big) ? big : `"${big}"`}), or off the list`;
  else if (found.within.length > FILES_IN_GIT_FOLDERS) found.tooMany = `the listed folders that git knows files in hold more than ${FILES_IN_GIT_FOLDERS} files together (${found.split.slice(0, 3).join(', ')}${found.split.length > 3 ? ` and ${found.split.length - 3} more` : ''}). ${why}. Take these folders out of git, or off the list`;
  return found;
}

// A path as a person writes it: from the home folder where it lies there.
const fromHome = (p) => (os.homedir() && isInside(os.homedir(), p) ? path.join('~', path.relative(os.homedir(), p)) : p);

// What already stands in Claude Code's settings and lets a command past the lock. Its settings count from three files: the
// person's own, the project's, and the local one that the lock writes. `own` are the exceptions the lock itself put there.
function claudeOpenings(dir, paths, own, here) {
  const templates = claudeOpens(paths, here);
  const top = realPlace(dir);
  const home = os.homedir();
  const files = [path.join(process.env.CLAUDE_CONFIG_DIR || path.join(home, '.claude'), 'settings.json'), path.join(dir, '.claude/settings.json'), path.join(dir, LOCK_FILES.claude)];
  const found = [];
  const list = (value) => (Array.isArray(value) ? value.filter((x) => typeof x === 'string') : []);
  for (const [i, file] of files.entries()) {
    let box;
    try {
      box = openSettings(file).value.sandbox;
    } catch {
      continue; // not to be read as settings, by Claude Code either
    }
    if (!isPlainObject(box)) continue;
    const at = i === 0 ? fromHome(file) : hereIn(dir)(file);
    const excluded = list(box.excludedCommands).filter((command) => !own.includes(command));
    if (excluded.length > 0) found.push({ file: at, key: 'sandbox.excludedCommands', entries: excluded });
    // An entry counts from the project in the project's two files and from ~/.claude in the person's own. One that names a
    // listed file, or a place inside a listed folder, opens it again. A folder around a listed file does not. An entry with a
    // star is held against the listed files that are here, and against one made-up file of each pattern of the list.
    const samples = [...here.files, ...here.folders, ...paths.inside.flatMap((p) => [p.replace(/\*\*\//g, ''), p.replace(/\*\*\//g, 'x/')]).map((p) => p.replace(/[*?]/g, 'x'))].filter((f) => !paths.isOpen(f));
    const opened = list(isPlainObject(box.filesystem) ? box.filesystem.allowRead : []).filter((entry) => {
      if (templates.includes(entry)) return false; // the lock's own
      if (/[*?]/.test(entry) && !/^(?:~|\/)/.test(entry) && i > 0) {
        const re = compilePathGlob(`/${entry.replace(/^(?:\.\/)+/, '').replace(/\/\*\*$/, '')}`);
        if (samples.some((f) => re.test(f))) return true;
      }
      const plain = entry.replace(/\*\*\//g, 'x/').replace(/\*+|\?/g, 'x');
      const to = plain.startsWith('~/') ? path.join(home, plain.slice(2)) : path.resolve(i === 0 ? path.dirname(file) : top, plain.replace(/^\/\//, '/'));
      if (isInside(top, to)) {
        const rel = path.relative(top, to).split(path.sep).join('/');
        return paths.closes(rel) && !paths.isOpen(rel); // a template and a public certificate are meant to open
      }
      const name = home && isInside(home, to) ? `~/${path.relative(home, to).split(path.sep).join('/')}` : '';
      return paths.outside.some((o) => name === o || name.startsWith(`${o}/`));
    });
    if (opened.length > 0) found.push({ file: at, key: 'sandbox.filesystem.allowRead', entries: opened });
    // Two switches that count from the person's own file alone, each on one system. Claude Code's settings reference says of
    // the first that a command can then start other programs outside the sandbox, and of the second that code can end up there.
    for (const [key, system] of [['allowAppleEvents', 'darwin'], ['allowNestedUserNamespaces', 'linux']]) {
      if (i === 0 && box[key] === true && process.platform === system) found.push({ file: at, key: `sandbox.${key}`, entries: [] });
    }
  }
  return found;
}

// Each of them in a sentence, with what to do.
function tellOpening({ file, key, entries }) {
  const many = entries.length > 1;
  const named = inWords(entries.map((e) => `"${e}"`));
  if (key === 'sandbox.excludedCommands') return `${file} takes ${named} out of Claude Code's sandbox ("${key}"), so ${many ? 'they run' : 'it runs'} outside the lock, with everything ${many ? 'they start' : 'it starts'}. Take ${many ? 'them' : 'it'} out there if that is not meant.`;
  if (key === 'sandbox.filesystem.allowRead') return `${file} opens ${named} to commands again ("${key}"), and Claude Code puts that before the lock. Take ${many ? 'those entries' : 'that entry'} out, and run this again.`;
  return `${file} sets "${key}", and with it a command in Claude Code can start a program that runs outside its sandbox, and so outside the lock. Take it out there if that is not meant.`;
}

// Where each remote leads once git has applied its own "insteadOf" settings, as it does before it connects.
function remoteUrls(dir) {
  const ask = (...args) => {
    try {
      return execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split(/\r?\n/).filter(Boolean);
    } catch {
      return []; // no repository, or no such remote
    }
  };
  return ask('remote').flatMap((name) => [...ask('remote', 'get-url', '--all', name), ...ask('remote', 'get-url', '--all', '--push', name)]);
}
// ssh://, or the short form host:path, with or without a user before it. One letter before the colon is a drive on Windows.
const overSsh = (url) => /^(?:ssh|git\+ssh|ssh\+git):\/\//i.test(url) || (!/^[a-z][\w+.-]*:\/\//i.test(url) && /^[^/\\:\s]{2,}:/.test(url));

// What in this project needs a listed file, or something else a sandbox keeps back. Only what is really here. `on` are the
// agents that are locked and `except` the commands Claude Code lets through. Of each thing found: `commands` are the words
// that let it through in Claude Code, `step` is what else to do, and `agents` are those whose sandbox stops it.
const manyFiles = (paths, here) => {
  const single = here.files.length + here.built.length;
  if (single > CODEX_FILES) return `On Linux Codex's sandbox does not start with more than ${CODEX_FILES} closed files, and here are ${single}. List the folder they lie in, with a slash at its end, and it counts as one`;
  if (here.inside <= CODEX_FILES || !paths.inside.some((p) => p.startsWith('**/') && paths.folders.includes(p))) return '';
  const name = here.folders[0].slice(here.folders[0].lastIndexOf('/') + 1);
  return `On Linux Codex's sandbox does not start when the listed folders hold more than ${CODEX_FILES} files. Write "/${here.folders[0]}/" in GUARDS.md in place of "${name}/", and the folder counts as one`;
};
// The files on the list that git has: whatever is shut, "git show" prints git's own copy of them.
function listedInGit(dir, paths) {
  try {
    return execFileSync('git', ['ls-files', '-z'], { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] })
      .split('\0').filter((f) => f && paths.closes(f) && !paths.isOpen(f));
  } catch {
    return []; // no repository
  }
}

// Packages that come with a file of a listed name, such as the .env in bottleneck and the test_key.pem in public-encrypt. These are
// other people's and no secrets, but a sandbox holds them like any listed file, and then nothing can delete the package.
function packagesWithListed(dir, paths, modules) {
  const found = new Map();
  const queue = modules.map((rel) => [path.join(dir, rel), false]);
  for (let left = 500000; queue.length > 0 && left > 0;) {
    const [folder, listed] = queue.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(folder, { withFileTypes: true });
    } catch {
      continue; // not ours to read
    }
    left -= entries.length;
    for (const entry of entries) {
      const at = path.join(folder, entry.name);
      if (entry.isDirectory()) {
        queue.push([at, listed || (paths.mayClose(entry.name) && paths.isFolder(path.relative(dir, at).split(path.sep).join('/')))]);
      }
      if (!entry.isFile() || (!listed && !paths.mayClose(entry.name))) continue;
      const rel = path.relative(dir, at).split(path.sep).join('/');
      if (!paths.closes(rel) || paths.isOpen(rel)) continue;
      const [scope, name] = rel.slice(rel.lastIndexOf('node_modules/') + 'node_modules/'.length).split('/');
      const pkg = scope.startsWith('@') ? `${scope}/${name}` : scope;
      found.set(pkg, [...(found.get(pkg) || []), entry.name]);
    }
  }
  return [...found].map(([name, files]) => ({ name, files: [...new Set(files)] })).sort((a, b) => (a.name < b.name ? -1 : 1));
}

function whatTheLockStops(dir, { on, except, paths, here, free, kept }) {
  const found = [];
  const has = (...names) => names.some((n) => fs.existsSync(path.join(dir, n)));
  // Let through already: by its exact words, or by an entry with a star at its end that begins the same way.
  const through = (command) => except.some((e) => e === command || (e.endsWith(' *') && `${command} `.startsWith(e.slice(0, -1))));
  // Codex has no exceptions. So what is let through in Claude Code is still said for Codex, where it stops as before.
  const say = (what, commands = [], agents = ['claude'], step = '') => {
    const isLet = commands.length > 0 && commands.every(through);
    const whom = agents.filter((a) => on.includes(a) && !(a === 'claude' && isLet));
    if (whom.length > 0) found.push({ what, commands: whom.includes('claude') ? commands : [], step, agents: whom });
  };
  const git = (...args) => {
    try {
      return execFileSync('git', args, { cwd: dir, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch {
      return ''; // no repository, or no such setting
    }
  };
  let pkg = null;
  try {
    pkg = JSON.parse(readOwnText(path.join(dir, 'package.json')) || 'null');
  } catch {
    // no package.json that can be read
  }
  const runner = has('pnpm-lock.yaml') ? 'pnpm' : has('yarn.lock') ? 'yarn' : has('bun.lock', 'bun.lockb') ? 'bun run' : 'npm run';
  const scripts = Object.entries(isPlainObject(pkg?.scripts) ? pkg.scripts : {}).filter(([, line]) => typeof line === 'string');
  // An entry without a star lets through its exact words alone, and npm has a second, shorter way to say these four.
  const loads = (name, file) => say(`"${name}" in package.json loads ${file}`, [`${runner} ${name}`, ...(runner === 'npm run' && ['start', 'test', 'stop', 'restart'].includes(name) ? [`npm ${name}`] : [])], LOCK_AGENTS);
  // Files that a script names in the options that load one, whatever they are called.
  const isShut = (file) => paths.closes(file.replace(/^(?:\.\/)+/, '')) && !paths.isOpen(file) && has(file);
  const asked = new Set();
  for (const [name, line] of scripts) {
    const file = [...line.matchAll(/--env-file(?:-if-exists)?[= ]+["']?([^\s"']+)|\b(?:dotenv|env-cmd)\b[^&|;]*?\s-[ef][= ]*["']?([^\s"']+)/g)].map((m) => m[1] || m[2]).find(isShut);
    if (file) {
      asked.add(name);
      loads(name, file);
    }
  }
  if (has('.env', '.env.local', '.env.development', '.env.development.local')) {
    let named = asked.size > 0;
    for (const [name, line] of scripts) {
      if (asked.has(name) || !/--env-file|\bdotenv\b|\benv-cmd\b|(?:^|[\s"'=/])\.env\b|(?:^|&&\s*|\s)(?:next|vite|nuxt|nuxi|astro|react-scripts)(?:\s|$)/.test(line)) continue;
      named = true;
      loads(name, '.env');
    }
    // A program can load .env itself, and then no script shows it. Which command that is, only the person knows.
    const loader = ['dotenv', 'dotenv-flow'].find((d) => [pkg?.dependencies, pkg?.devDependencies].some((deps) => isPlainObject(deps) && Object.hasOwn(deps, d)));
    if (loader && !named) say(`package.json has ${loader} in it, which loads .env from inside a program`, ['<the command that needs it>'], LOCK_AGENTS);
    const make = ['Makefile', 'GNUmakefile', 'makefile'].find((n) => has(n));
    let recipe = '';
    try {
      recipe = make ? readOwnText(path.join(dir, make)) || '' : '';
    } catch {
      // not a text file
    }
    if (/^-?include\s.*\.env\b|(?:^|\s)(?:\.|source)\s+\S*\.env\b|--env-file[= ]\S*\.env\b/m.test(recipe)) say(`${make} reads .env`, ['make <target>'], LOCK_AGENTS);
  }
  for (const venv of here.venvs) say(`${venv} is a Python virtualenv, and the lock shuts it because of its name, so python and pip do not start from it`, [], LOCK_AGENTS, `Make it under another name:  python3 -m venv ${venv.slice(0, venv.lastIndexOf('/') + 1)}.venv`);
  if (pkg !== null && process.platform !== 'win32') say(`npx with a tool that is not installed in this project. npx keeps such tools in ${NPX_PROGRAMS}, which stays shut, because what stands there is started outside the lock later. npm then asks for "sudo chown", which does not help`, [], LOCK_AGENTS, 'Install the tool here (npm install -D <tool>), and npx finds it');
  if (process.platform === 'darwin' && !isOwnToDisk(dir)) say(`${LOCK_FILES.codex} is in git, so the lock in it is written the way Linux needs it. On a Mac Codex then keeps every folder of the project where it is, and a command can neither remove nor rename one, as "rm -rf dist" and "npm ci" do`, [], ['codex'], `To be free of that, keep the file out of git and run this again:  git rm --cached ${LOCK_FILES.codex}`);
  const many = manyFiles(paths, here);
  if (many && process.platform !== 'darwin') say(many, [], ['codex']);
  const compose = ['compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml'].find((n) => has(n));
  const docker = compose || (has('Dockerfile') ? 'Dockerfile' : '');
  if (docker && !except.some((e) => /^docker\b/.test(e))) say(`${docker}: Docker is reached over a socket outside the project`, [], ['claude'], 'Start it yourself, since a container can read every file that you can');
  const inGit = `${kept.slice(0, 3).join(', ')}${kept.length > 3 ? ` and ${kept.length - 3} more` : ''} ${kept.length > 1 ? 'are' : 'is'} closed and in git`;
  if (kept.length > 0 && process.platform === 'darwin') say(`${inGit}, so "git stash" stops there, and so does a switch or a merge that changes ${kept.length > 1 ? 'one of them' : 'it'}`, ['git stash', 'git stash *', 'git switch *', 'git merge *'], LOCK_AGENTS);
  // Of the packages in node_modules only those whose file this agent's sandbox holds. On a Mac Codex goes by names there.
  const install = { pnpm: 'pnpm install', yarn: 'yarn install', 'bun run': 'bun install', 'npm run': 'npm ci' }[runner];
  // On Linux nothing in node_modules is shut, and on a Mac what is shut on the whole disk.
  const ships = process.platform === 'darwin' ? packagesWithListed(dir, paths, here.modules) : [];
  const [onDisk, isEnv, own] = [namesOnDisk(paths, here), isOfEnvKind(paths), isOwnToDisk(dir)];
  const heldFor = (agent) => ships.map(({ name, files }) => ({ name, files: agent === 'codex' && !own ? files : files.filter((f) => onDisk.includes(f) || isEnv(f)) })).filter(({ files }) => files.length > 0);
  const lines = new Map();
  for (const agent of LOCK_AGENTS.filter((a) => on.includes(a))) {
    const held = heldFor(agent);
    if (held.length === 0) continue;
    const some = (list) => `${inWords(list.slice(0, 3))}${list.length > 3 ? ` and ${list.length - 3} more` : ''}`;
    const line = `${some(held.map((h) => h.name))} in node_modules ${held.length > 1 ? 'come' : 'comes'} with a file of a listed name (${[...new Set(held.flatMap((h) => h.files))].slice(0, 3).join(', ')}). No command can delete that, so "${install}" and "rm -rf node_modules" stop half way`;
    lines.set(line, [...(lines.get(line) || []), agent]);
  }
  for (const [line, agents] of lines) say(line, [install], agents, 'Run it yourself, or let it through');
  // Claude Code's sandbox keeps back the service that macOS checks certificates with (sandbox-runtime, macos-sandbox-utils.ts: trustd),
  // and programs written in Go ask no other. Only those that this project shows.
  if (process.platform === 'darwin') {
    const isOnPath = (name) => (process.env.PATH || '').split(path.delimiter).some((d) => d && fs.existsSync(path.join(d, name)));
    const isTerraform = fs.readdirSync(dir).some((n) => n.endsWith('.tf'));
    const inGo = [
      ...(isOnPath('gh') && remoteUrls(dir).some((url) => /github\.com/i.test(url)) ? [['gh', ['gh *']]] : []),
      ...(has('go.mod') ? [['go', ['go get *', 'go mod *']]] : []), ...(isTerraform ? [['terraform', ['terraform *']]] : []),
      ...(has('Chart.yaml', 'helmfile.yaml', 'skaffold.yaml', 'kustomization.yaml') ? [['kubectl and helm', ['kubectl *', 'helm *']]] : []),
    ];
    if (inGo.length > 0) say(`calls of ${inWords(inGo.map(([name]) => name))} over HTTPS fail with an error about certificates. Programs written in Go ask a service of macOS about them, and the sandbox keeps it back`, inGo.flatMap(([, commands]) => commands));
  }
  if (process.platform === 'linux') {
    if (kept.length > 0) say(`${inGit}, so "git add -A" and "git commit -a" stop there. Add files by name, or take ${kept.length > 1 ? 'them' : 'it'} off the list`, [], LOCK_AGENTS);
    // Claude Code's settings reference: "network.allowLocalBinding" has no effect on Linux, where each command has a
    // loopback interface of its own. The way through that its own pages name is an exception for the command.
    say('on Linux a command reaches no server that another command started, and no database on this machine: Claude Code\'s sandbox gives each command a localhost of its own, and "network.allowLocalBinding" counts on macOS only', ['<that command>'], ['claude'], 'For a command that needs one');
  }
  // Fetch and pull need the key as much as push does. In exact words: "git fetch *" would let --upload-pack start any program.
  if (remoteUrls(dir).some(overSsh)) say('the Git remote is reached over SSH, and the sandbox hides ~/.ssh', ['git fetch', 'git pull', 'git push']);
  // Browsers for tests lie in a cache that is not opened, since other programs start them from there.
  const cacheAt = process.platform === 'darwin' ? '~/Library/Caches' : '~/.cache';
  const browsers = [['playwright', ['playwright', '@playwright/test'], `${cacheAt}/ms-playwright`, 'npx playwright install'], ['puppeteer', ['puppeteer'], '~/.cache/puppeteer', 'npx puppeteer browsers install'], ['cypress', ['cypress'], `${cacheAt}/Cypress`, 'npx cypress install']]
    .find(([, names, at]) => names.some((n) => [pkg?.dependencies, pkg?.devDependencies].some((deps) => isPlainObject(deps) && Object.hasOwn(deps, n))) && !fs.existsSync(path.join(os.homedir(), at.slice(2))));
  if (browsers && process.platform !== 'win32') say(`the browser of ${browsers[0]} is not on this machine yet, and it belongs in ${browsers[2]}, where no command may write`, [], LOCK_AGENTS, `Fetch it yourself:  ${browsers[3]}`);
  if (git('config', '--type=bool', '--get', 'commit.gpgsign').trim() === 'true') {
    // With an SSH key git signs through ~/.ssh or the SSH agent, otherwise through ~/.gnupg. A key file kept elsewhere can be read.
    const key = git('config', '--get', 'gpg.format').trim() === 'ssh' ? git('config', '--type=path', '--get', 'user.signingkey').trim() : null;
    const hidden = key === null ? '~/.gnupg' : !path.isAbsolute(key) || isInside(path.join(os.homedir(), '.ssh'), key) ? '~/.ssh and the SSH agent' : '';
    if (hidden) say(`commits are signed here, and the sandbox hides ${hidden}, so "git commit" stops at signing`, ['git commit *'], ['claude'], 'Commit yourself, or let it through');
  }
  // A cache folder that is not there yet. On Linux an entry for it counts for nothing in Claude Code until it is there, by its
  // settings reference. For Codex --free writes a line only for a folder that is there: Codex's Linux source (bwrap.rs)
  // resolves each folder it is to open for writing before a command starts, and whether its sandbox starts with one that
  // is missing was not tried. Only tools that this project shows, and only where the folder is the tool's own fixed place:
  // on Windows npm, pnpm and Yarn keep theirs under AppData, which is none of the folders the lock opens.
  const waits = [...(process.platform === 'linux' ? ['claude'] : []), ...(free ? ['codex'] : [])];
  const unix = process.platform !== 'win32';
  const caches = [
    [unix && pkg !== null && runner === 'npm run', 'npm', '~/.npm/_cacache'], [unix && has('pnpm-lock.yaml'), 'pnpm', process.platform === 'darwin' ? '~/Library/pnpm/store' : '~/.local/share/pnpm/store'],
    [unix && has('.yarnrc.yml'), 'Yarn', '~/.yarn/berry'], [has('bun.lock', 'bun.lockb'), 'Bun', '~/.bun/install/cache'], [has('Cargo.toml'), 'Cargo', '~/.cargo/registry'],
    [has('go.mod'), 'Go', '~/go/pkg'], [unix && has('go.mod'), 'Go', process.platform === 'darwin' ? '~/Library/Caches/go-build' : '~/.cache/go-build'], [has('pom.xml'), 'Maven', '~/.m2/repository'],
    [unix && has('uv.lock'), 'uv', '~/.cache/uv'], [unix && has('poetry.lock'), 'Poetry', process.platform === 'darwin' ? '~/Library/Caches/pypoetry' : '~/.cache/pypoetry'], [unix && has('composer.lock'), 'Composer', process.platform === 'darwin' ? '~/Library/Caches/composer' : '~/.cache/composer'],
    [unix && has('requirements.txt') && !has('uv.lock'), 'pip', process.platform === 'darwin' ? '~/Library/Caches/pip' : '~/.cache/pip'], [has('build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts'), 'Gradle', '~/.gradle/caches'],
  ];
  for (const [used, tool, folder] of caches) {
    const at = path.join(os.homedir(), folder.slice(2));
    if (!used || fs.existsSync(at)) continue;
    say(`${folder}, where ${tool} keeps what it downloads, is not there yet, and the lock opens a cache only once it is there, so an install cannot write to it`, [], waits, unix ? `Make it, then run this again:  mkdir -p ${folder}` : 'Make that folder, then run this again');
    // On macOS Claude Code's entry counts for a folder that is not there, and a command can then make it, but only inside
    // a folder that is there: it may write in the cache and nowhere beside it. On a new machine ~/.cargo itself is missing
    // (tried with the sandbox of macOS: mkdir -p stops at the first folder outside the entry).
    if (process.platform === 'darwin' && !fs.existsSync(path.dirname(at))) say(`${folder}, where ${tool} keeps what it downloads, is not there yet, and no command can make the folder it lies in, so an install cannot write to it`, [], ['claude'], `Make it:  mkdir -p ${folder}`);
  }
  // Codex keeps the git folder of a project read-only, and --free opens the one inside the project. A linked checkout has
  // its git folder elsewhere, where --free does not reach (tried with Codex 0.180 on macOS: git add stops at index.lock).
  const gitFolder = free ? git('rev-parse', '--absolute-git-dir').replace(/\r?\n$/, '') : '';
  if (gitFolder && !isInside(realPlace(dir), realPlace(gitFolder))) say(`this is a linked checkout, with its git folder at ${gitFolder}, outside the project. Codex keeps that folder read-only, with --free too, so commits stay held back here`, [], ['codex'], 'Commit yourself, or let Codex work in the main checkout');
  return found;
}

function cmdLock(args, off = false) {
  let dir = process.cwd();
  let dryRun = false;
  let json = false;
  let free;
  let agents = null;
  let noExcept = false;
  const except = [];
  const need = (i, name) => {
    if (args[i + 1] !== undefined && !args[i + 1].startsWith('--')) return args[i + 1];
    console.error(`${name} needs a value`);
    return process.exit(1);
  };
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--off') off = true;
    else if (a === '--dry-run') dryRun = true;
    else if (a === '--json') json = true;
    else if (a === '--free') free = true;
    else if (a === '--no-free') free = false;
    else if (a === '--no-except') noExcept = true;
    else if (a === '--dir') { dir = path.resolve(need(i, a)); i += 1; }
    else if (a === '--except') { except.push(need(i, a).trim()); i += 1; }
    else if (a === '--agent' || a === '--agents') { agents = need(i, a).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean); i += 1; }
    else if (a.startsWith('-')) {
      console.error(`Unknown option "${a}" for lock`);
      process.exit(1);
    } else dir = path.resolve(a);
  }
  const unknown = (agents || []).filter((a) => !LOCK_AGENTS.includes(a));
  if (unknown.length > 0) {
    console.error(`${inWords(unknown)}: the lock is there for ${inWords(LOCK_AGENTS)} only. No other agent has a sandbox that a project can set.`);
    process.exit(1);
  }
  const here = hereIn(dir);

  if (off) {
    const { touched, left, was } = takeLockOut(dir, dryRun, agents || LOCK_AGENTS);
    // An agent started at the top reads the settings there, so that is where the lock is when this folder lies below it.
    const top = !was && gitFolderBelowTop(dir) ? gitTopLevel(dir) : '';
    const above = Boolean(top) && (fs.existsSync(path.join(top, LOCK_NOTE)) || codexLockIn(top) !== '');
    if (json) console.log(JSON.stringify({ ok: left.length === 0 && !above, dryRun, files: touched, left, ...(above ? { lockAt: top } : {}) }, null, 2));
    else if (!was) console.log(`There is no lock${agents ? ` for ${inWords(agents.map((a) => AGENT_NAMES[a]))}` : ''} in ${dir}.${above ? ` There is one at the top of this repository. To take it out: npx guards-md lock --off ${top}` : ''}`);
    else {
      if (touched.length > 0 || left.length === 0) console.log(`${dryRun ? '[dry-run] The lock would be taken' : 'The lock is taken'} out of ${touched.length > 0 ? inWords(touched.map(here)) : dir}. Start the agent again for that to count.`);
      if (touched.length === 0 && left.length > 0) console.error('Nothing was taken out.');
      for (const l of left) console.error(`${AGENT_NAMES[l.agent]}: ${l.reason}.`);
    }
    process.exitCode = left.length > 0 || above ? 1 : 0;
    return;
  }

  refuseHomeFolder(dir);
  // The lock is written at the top of a repository only: an agent that is started there reads its settings there, and the
  // paths of the lock count from there. --subfolder is a word for init, and the lock does not know it.
  const top = gitFolderBelowTop(dir) ? gitTopLevel(dir) : '';
  if (top) {
    console.error(`${dir} is a folder inside the repository at ${top}. The lock is written at the top of a repository only: an agent that is started there reads its settings there, and the paths of the lock count from there. Nothing was written. Run this at the top: npx guards-md lock ${top}`);
    process.exit(1);
  }
  refuseSubfolder(dir, args);
  const orStop = (work) => {
    try {
      return work();
    } catch (err) {
      if (!(err instanceof LeaveAlone)) throw err;
      console.error(`Nothing was locked. ${err.message}.`);
      return process.exit(1);
    }
  };
  const note = orStop(() => readLockNote(dir));
  const below = gitFolderBelowTop(dir) || '';
  const asked = agents || LOCK_AGENTS.filter((a) => checkOfAgent(a, dir, below) !== '');
  if (asked.length === 0) {
    console.error('Nothing was locked. The check is not installed for Claude Code or Codex here, and the lock works beside it. Run this first: npx guards-md init --hooks');
    process.exit(1);
  }
  // An exception is a command that Claude Code runs outside its sandbox. Codex has no such list, so for Codex alone the word
  // would change nothing but the note, and the next run for both agents would hand it to Claude Code unasked.
  if ((except.length > 0 || noExcept) && !asked.includes('claude')) {
    const word = except.length > 0 ? '--except' : '--no-except';
    console.error(`${word} is for Claude Code alone: Codex has no way to let one command out of its sandbox. Nothing was written. ${except.length > 0 ? 'Start that command yourself, outside Codex, or run' : 'Run'} this again without ${word}.`);
    process.exit(1);
  }
  // Exceptions that are named take the place of the earlier ones, --no-except ends them, and without either they stay.
  const wish = { agents: asked, except: except.length > 0 ? [...new Set(except)] : noExcept ? [] : note?.except || [], free: free ?? codexLockIn(dir) === 'free' };
  const plan = orStop(() => planLock(dir, wish, note));
  if (plan.paths.nothing) {
    console.error(`Nothing was locked: ${plan.paths.nothing}.`);
    process.exit(1);
  }
  const codexFile = path.join(dir, LOCK_FILES.codex);
  const stood = plan.done.includes('codex') && !dryRun ? readOwnText(codexFile) : null;
  let touched;
  try {
    touched = dryRun ? plan.writes.filter(([file, text]) => readOwnText(file) !== text).map(([file]) => file) : carryOutLock(dir, plan);
  } catch (err) {
    if (!err.code && !err.changed) throw err;
    console.error(whyNotWritten(dir, err));
    process.exit(1);
  }
  let tried = plan.done.includes('codex') && !dryRun ? tryCodexLock(dir, plan.paths, plan.here) : '';
  if (tried.startsWith('broken: ')) {
    // Every command would fail, so Codex's file goes back to what it was before this run: without the lock, or with the
    // lock an earlier run put in, which the note still knows.
    const many = manyFiles(plan.paths, plan.here);
    const why = `its sandbox does not start here (${tried.slice(8)})${many ? `. ${many}` : ''}`;
    const earlier = stood !== null && stood.includes(LOCK_START);
    let failed = '';
    try {
      const [, wrote] = plan.writes.find(([file]) => file === codexFile) || [];
      if (earlier && readOwnText(codexFile) !== wrote) failed = `${codexFile} changed while this ran, and what was written there meanwhile is left as it is`;
      else if (earlier) writeWhole(codexFile, stood);
      else failed = takeLockOut(dir, false, ['codex']).left[0]?.reason || '';
    } catch (err) {
      if (!err.code) throw err;
      failed = `${codexFile} could not be written (${err.code})`;
    }
    plan.done = plan.done.filter((x) => x !== 'codex');
    plan.left.push(failed ? { agent: 'codex', reason: `${why}, and its settings could not be put back as they were: ${failed}` } : earlier ? { agent: 'codex', reason: why, earlier: true } : { agent: 'codex', reason: `${why}, and its settings are as they were` });
    if (!failed) touched = touched.filter((file) => file !== codexFile);
    tried = '';
  }
  // What Claude Code's settings held before and let past the lock, and the exceptions of the lock itself, where it is locked.
  const claudeOn = plan.done.includes('claude');
  const codexOn = plan.done.includes('codex');
  const inForce = claudeOn ? plan.note.except : [];
  const openings = claudeOn ? claudeOpenings(dir, plan.paths, [...(dryRun ? note?.except || [] : []), ...inForce], plan.here) : [];
  const kept = listedInGit(dir, plan.paths);
  const stops = whatTheLockStops(dir, { kept, on: plan.done, except: [...inForce, ...openings.filter((o) => o.key === 'sandbox.excludedCommands').flatMap((o) => o.entries)], paths: plan.paths, here: plan.here, free: wish.free });
  const { names, links, bare, also, cut } = plan.here;
  const ownCodex = codexOn && isOwnToDisk(dir);
  // Codex has the names for the whole disk only where its file is this Mac's own. The kinds are given as they are typed: ".env.*".
  const diskAgents = process.platform === 'darwin' ? plan.done.filter((a) => a === 'claude' || ownCodex) : [];
  const onDisk = diskAgents.length > 0 ? [...envKinds(plan.paths), ...namesOnDisk(plan.paths, plan.here)] : [];
  const inACopy = openInACopy(plan.paths, plan.here, diskAgents.length === plan.done.length);
  // One of those files that its name alone would shut there, for the sentence that says so.
  const toName = inACopy.filter((f) => !f.endsWith('/')).map(nameOf).find((name) => !closedByName(plan.paths)(name) && !OFTEN_ELSEWHERE.test(name)) || '';
  // The list as a person types it: a name alone counts in every folder, and a slash at the end is the folder with all that is in it.
  const list = [...plan.paths.list.map((p) => p.replace(/^\*\*\//, '').replace(/\/\*\*$/, '/')), ...plan.paths.below];
  const shutNow = [...plan.here.files, ...plan.here.built, ...plan.here.folders.map((f) => `${f}/`)].sort();
  const opens = tried.startsWith('open');
  // An entry that opens a listed file again is no edge of the lock: the file is open to every command, so this is no success.
  const reopened = openings.some((o) => o.key === 'sandbox.filesystem.allowRead');
  const ok = plan.left.length === 0 && !opens && !reopened;
  if (json) {
    console.log(JSON.stringify({ ok, dryRun, locked: plan.done, left: plan.left, files: touched, closed: list, shutNow, except: plan.note.except, codexTried: tried || null, stops, openings, also, namesElsewhere: names, links, foldersByName: bare, copies: plan.here.copies, closesNothing: [], inGit: kept, openInACopy: inACopy, shutOnDisk: onDisk, notLookedThrough: cut }, null, 2));
    process.exitCode = ok ? 0 : 1;
    return;
  }
  const say = (title, lines) => {
    if (lines.length > 0) console.log(`\n${title}\n${lines.map((l) => `  - ${l}`).join('\n')}`);
  };
  const few = (list) => `${list.slice(0, 4).join(', ')}${list.length > 4 ? ` and ${list.length - 4} more` : ''}`;
  const count = (n) => n.toLocaleString('en-US');
  // What the list means and the sandbox does not reach, and what runs outside the sandbox by the settings, each with what to do about it.
  const still = [
    ...(kept.length > 0 ? [`${few(kept)} ${kept.length > 1 ? 'are' : 'is'} in git, and "git show" prints git's own copy. Take ${kept.length > 1 ? 'them' : 'it'} out of git (git rm --cached ${kept[0]}) and change what is secret in ${kept.length > 1 ? 'them' : 'it'}, since the history keeps it. If nothing in ${kept.length > 1 ? 'them' : 'it'} is secret, take ${kept.length > 1 ? 'them' : 'it'} off the list.`] : []),
    ...(inACopy.length > 0 ? [`On a Mac a program can copy a whole folder with one system call (clonefile), and a closed file opens in that copy. Here that goes for ${few(inACopy)}.${toName ? ` To shut a file in a copy too, list its name alone, such as "${toName}". Names are shut on the whole disk.` : ''}`] : []),
    ...cut.map((c) => (c.by === 'build' ? `The folders of builds here hold more than ${count(c.names)} names, and no more than those were looked at. That ended in ${c.folder}. In Codex on a Mac a listed file further in can open to a script, so list it by its own path.` : c.by === 'store' ? `${c.folder}/ holds more than ${count(c.names)} files. All of them are shut. Links and second names were looked for in the first ${count(c.names)} alone, and what one further in leads to stays open.`
      : `${c.folder}${c.to ? `, a link to ${fromHome(c.to)},` : ''} holds more than ${count(c.names)} names, and no more than those were looked at. A listed file further in can open to a script, so list it by its own path.`)),
    ...names.slice(0, 3).map((n) => `${n.file} has another name on this disk, outside this project or in a folder of packages or builds, and that name stays open. Delete it or list it.`),
    ...(names.length > 3 ? [`${names.length - 3} more listed files have another name on this disk. npx guards-md lock --json names them all.`] : []),
    ...links.map((l) => `${l.file} is a link to ${l.to}, which the lock cannot shut, so what it holds stays open. Keep the file in the project or in your home folder, and list it.`),
    ...(inForce.length > 0 ? [`${inWords(inForce.map((c) => `"${c}"`))} run${inForce.length > 1 ? '' : 's'} outside the lock in Claude Code, with everything ${inForce.length > 1 ? 'they start' : 'it starts'}. To end that: npx guards-md lock --no-except`] : []),
    ...openings.map(tellOpening),
  ];
  if (plan.done.length > 0) {
    // The sandbox goes by paths from the top of the project, and by the places in the home folder that the list names with ~/.
    const far = list.filter((p) => /^(?:~\/|[A-Za-z]:[\\/])/.test(p));
    const near = list.filter((p) => !far.includes(p));
    console.log(`${dryRun ? '[dry-run] ' : ''}Locked for ${inWords(plan.done.map((a) => AGENT_NAMES[a]))}: commands they run, and what those commands start, can't read ${[...(near.length > 0 ? [`${few(near)} in this project`] : []), ...(far.length > 0 ? [few(far)] : [])].join(', or ')}${still.length > 0 ? ', apart from what is named under "Still open" below' : ''}.`);
    const [shown, certs] = [plan.paths.shown.filter((name) => !name.includes('*')), plan.paths.certs];
    if (shutNow.length > 0) console.log(`Shut now: ${few(shutNow)}.`);
    const leads = also.filter((a) => a.by !== 'capitals').map((a) => (a.by === 'name' ? `${a.name} (the same file as ${a.of})` : `${a.name}${a.isFolder ? '/' : ''} (where ${a.of} leads)`));
    const copies = plan.done.includes('claude') || ownCodex ? plan.here.copies : [];
    console.log(SYNC_FOLDERS);
    if (leads.length > 0) console.log(`Shut as well: ${few(leads)}.`);
    if (copies.length > 0) console.log(`Shut as well, because your editor keeps copies of files there, a .env too: ${few(copies)}.`);
    if (shown.length + certs.length > 0) console.log(`Not shut: ${[...(shown.length > 0 ? [`templates (${shown.join(', ')})`] : []), ...(certs.length > 0 ? [`the public certificates that pip and others need (${certs.join(', ')})`] : [])].join(', and ')}.`);
    if (touched.length > 0) console.log(`${dryRun ? 'Would be written' : 'Written'}: ${inWords(touched.map(here))}. Start the agent again for it to count.`);
    else console.log('Everything was in place already, so nothing was written.');
  }
  if (plan.done.length > 0) say('Still open:', still);
  // Exceptions are Claude Code's. A line that holds for one of two locked agents says for which.
  const through = (commands) => `:  npx guards-md lock${[...new Set([...inForce, ...commands])].map((c) => ` --except "${c}"`).join('')}`;
  const isAsked = stops.some((s) => s.commands.length > 0);
  say(`This stops working when ${claudeOn ? 'an agent' : 'Codex'} starts it. ${!claudeOn ? 'It has no exception for one command, so start it yourself:' : !isAsked ? 'Start it yourself, or do what stands beside it:' : `The safe way is to start it yourself. An exception runs outside the lock with all that it starts, and the agent can change what that is, such as a script in package.json. ${codexOn ? 'To let one through in Claude Code all the same (Codex has no exceptions):' : 'To let one through all the same:'}`}`,
    stops.map((s) => `${s.agents.length < plan.done.length ? `${AGENT_NAMES[s.agents[0]]}: ` : ''}${s.what}${s.step ? `. ${s.step}` : ''}${s.commands.length > 0 ? through(s.commands) : s.step.includes(':  ') ? '' : '.'}`));
  // The package caches that --free opened for Codex: those that are on this machine, since a line is written for no other.
  const opened = LOCK_CACHES.filter((c) => fs.existsSync(path.join(os.homedir(), c.slice(2))));
  const anywhere = plan.paths.inside.some((p) => p.startsWith('**/'));
  // Lines of the list that can mean a file which is made later, in a folder that nobody can name now: those that are no path, and not of
  // the .env kind. In Codex's file for everybody they are patterns, and count for a new file as well.
  const later = plan.done.some((a) => a === 'claude' || ownCodex) && plan.paths.inside.some((p) => p.includes('**/') && !/^\*\*\/\.env[^/]*$/i.test(p));
  const isShallow = process.platform === 'linux' && plan.done.length > 0 && envKinds(plan.paths).length > 0 && (plan.here.places.some((x) => !x.deep) || ownCodex);
  // The folders that hold a listed file, and that nothing can delete while it is in them. A build that starts with an empty folder
  // stops at one there.
  const holders = [...new Set([...plan.here.files, ...plan.here.built, ...plan.here.folders].filter((f) => f.includes('/')).map((f) => f.slice(0, f.lastIndexOf('/'))))];
  const codexBefore = plan.done.includes('codex') && !dryRun ? withoutLockBlocks(readOwnText(codexFile) || '', codexFile).trim() : '';
  // A pattern with two stars in it cannot leave the templates out for Codex, which has no way to open one name again.
  const slowRules = claudeOn ? (() => {
    try {
      return openSettings(path.join(dir, '.claude/settings.json')).value.permissions?.deny?.filter((r) => /^Read\(\*\*\//.test(r)) || [];
    } catch {
      return []; // not to be read as settings
    }
  })() : [];
  const singles = process.platform === 'linux' && plan.done.length > 0 ? plan.here.files.length + plan.here.built.length + (claudeOn ? plan.here.within.length : 0)
    : process.platform === 'darwin' && claudeOn ? singlesOnMac(plan.paths, plan.here).length : 0;
  const depth = process.platform === 'linux' && ownCodex ? Number(/^glob_scan_max_depth = (\d+)$/m.exec(plan.writes.find(([file]) => file === codexFile)?.[1] || '')?.[1] || 1) : 1;
  const cannotSplit = codexOn && !ownCodex ? pathsForCodex(plan.paths).filter((p) => !plan.paths.folders.includes(p) && !withoutOpen(p, plan.paths) && [...plan.paths.shown, ...plan.paths.certs].some((name) => closesName(p, name.replace(/\*/g, 'x')))) : [];
  say('Good to know:', [
    ...(plan.done.length > 0 && onDisk.length > 0 ? [`${diskAgents.length < plan.done.length ? `${AGENT_NAMES[diskAgents[0]]} on a Mac: ` : 'On a Mac '}${onDisk.length > 4 ? few(onDisk) : inWords(onDisk)} ${onDisk.length > 1 ? 'are' : 'is'} shut on the whole disk, in other projects and temporary folders too.`] : []),
    ...(claudeOn && process.platform === 'darwin' && plan.paths.shown.length > 0 ? ['Claude Code on a Mac: a command can\'t make a template such as .env.example either. The agent\'s own file tool can.'] : []),
    ...(claudeOn && !plan.paths.allIn && plan.paths.shown.some((name) => !name.endsWith('.example')) ? [`Claude Code: a new template called ${plan.paths.shown.filter((name) => /^\.env\.\w+$/.test(name) && !name.endsWith('.example')).join(' or ')} stays shut until npx guards-md sync has run. .env.example opens at once.`] : []),
    ...(claudeOn && plan.paths.allIn && plan.paths.shown.length > 0 ? ['Claude Code: a template that is made later in a folder below the top stays shut until npx guards-md lock is run again, because a whole folder is on the list. So does a public certificate that comes later anywhere but in site-packages or vendor.'] : []),
    ...(slowRules.length > 0 ? [`Claude Code: .claude/settings.json has ${slowRules.length} rules such as "${slowRules[0]}", and with its sandbox on they make each command and each file it opens slower. Those of guards-md itself go with npx guards-md sync: the check refuses such a call by itself.`] : []),
    ...(singles > 100 ? [`${count(singles)} files are shut one by one here, and ${process.platform === 'linux' ? 'on Linux that takes about a millisecond each before every command' : 'on a Mac every command of Claude Code starts later for it: by a tenth of a second with 100 files, by more than one with 300'}. A folder on the list counts as one.`] : []),
    ...(depth > 1 ? [`Codex on Linux: a path with a bracket in it is on the list (${few([...plan.here.folders, ...plan.here.files].filter((f) => /[[{]/.test(f)))}), so before every command it looks ${depth} names deep into the folders that it watches. In a project with very many files that takes time.`] : []),
    ...(cannotSplit.length > 0 ? [`Codex: templates stay shut as well, because of ${inWords(cannotSplit.map((p) => `"${p.replace(/^\*\*\//, '')}"`))} on the list.`] : []),
    ...(codexOn ? [
      tried === 'shut' ? `Codex: tried just now, and none of the listed files opened.${plan.here.codexSeconds > 4 ? ` The command took ${Math.round(plan.here.codexSeconds)} seconds to start. If that is so each time, fewer single files on the list make it quicker: a folder, or a name alone.` : ''}` : tried && !opens ? `Codex: written, and not tried, because ${tried}.` : '',
      `Codex: --yolo and --sandbox switch the lock off. To work without questions and with it: codex -a never. Codex itself then refuses "rm -f" and "rm -rf" as a command of the agent, though not in a script${wish.free ? '' : ', and its sandbox keeps commits, the network and package caches back; npx guards-md lock --free opens those three'}.`,
      // The caches are this machine's own, and .git/hooks and .git/config hold what git itself starts later.
      wish.free ? `Codex: --free opened commits, the network and ${opened.length > 0 ? `the package caches that are here now (${opened.slice(0, 4).join(', ')}${opened.length > 4 ? ` and ${opened.length - 4} more` : ''})` : 'no package cache, since none is here yet. Once one is there, run this again'}. ${ownCodex && process.platform === 'darwin' ? '.git/hooks, .git/config, .git/worktrees and .git/modules stay shut, because git runs what stands there outside the lock. So "git worktree add" and "git submodule update" stop, and a new' : '.git/hooks and .git/config stay shut, because git runs what stands there outside the lock. So a new'} branch does not keep which remote branch it follows.${process.platform === 'linux' ? ' A file called .git/commondir can have git do that too, and on Linux a command can make one: look for it before you use git here yourself.' : ''} To end it: npx guards-md lock --no-free` : '',
      ![codexBase(), ''].includes(codexOwnProfile()) ? `Codex: your own settings choose "${codexOwnProfile()}", and Codex builds no other profile on that one. In this project the lock counts in its place, so commands write inside the project alone.` : codexBase() !== ':workspace' ? `Codex: the lock is made out of your own permission profile, "${codexBase()}", so what that one closes and opens goes on counting.` : '',
      codexWritableRoots(dir).length > 0 ? `Codex: "writable_roots" in your settings does not count with the lock, so a command can't write in ${few(codexWritableRoots(dir))}.` : '',
      ownCodex && codexBefore ? `git passes ${LOCK_FILES.codex} by while the lock is on (.git/info/exclude), because the lines of the lock are about this disk. Your own settings in it are not offered for a commit until the lock is out.` : '',
    ].filter(Boolean) : []),
    ...(isShallow ? ['A new .env file is shut at once at the top of the project, and in folders that had one, a template of one or a package.json just now. In any other folder it is shut once npx guards-md sync has run.'] : []),
    ...(later ? [`A new file under another name on the list${isShallow || envKinds(plan.paths).length === 0 ? '' : ', a key for example,'} opens to a script until npx guards-md sync has run. npx guards-md doctor names it.`] : []),
    ...(plan.done.length > 0 && later ? ['Files in node_modules and other folders of packages stay open, apart from .env files on a Mac: they are other people\'s, and an install has to be able to change them.'] : []),
    ...(plan.done.length > 0 ? [`A command can't ${process.platform === 'darwin' ? 'make, ' : ''}change, move or delete a listed file either, nor delete a folder with one in it${holders.length > 0 ? ` (${few(holders)})` : ''}. Moving such a folder can fail as well.${process.platform === 'darwin' && envKinds(plan.paths).length > 0 ? ' So make .env yourself: cp .env.example .env' : ''}`] : []),
    ...plan.done.filter((agent) => agent === 'claude' || wish.free).map((agent) => [agent, heldInGit(plan.note.held[agent], dir, plan.paths)]).filter(([, list]) => list.length > 0)
      .map(([agent, list]) => `${AGENT_NAMES[agent]} can't change ${few(list)}. Git would leave an old file there and still say that it switched, or stop a merge half way, so the check refuses a git command that brings a change to one of these. Do that yourself, and a "git pull" too when such files have changed.`),
    // What a person who had no sandbox before meets on the first day (its sandbox page, and tried with 2.1.358).
    ...(claudeOn ? ['Claude Code: with the lock, commands run in its sandbox. They write in this project, the temporary folder and the package caches alone, read nothing in ~/.ssh, ~/.aws and folders like these, and reach the network through a proxy that database drivers and SSH do not use.'] : []),
    ...((claudeOn && process.platform === 'darwin') || (codexOn && wish.free) ? [`A command can still ask a program that runs outside the lock on this machine${codexOn && wish.free ? ', such as Docker' : ''}. A server that you started for this folder (python3 -m http.server) hands out .env.`] : []),
    ...(plan.done.length > 0 && process.platform === 'linux' ? ['On Linux a sandbox shuts the files that are there when a command starts. A listed file that is made while a command runs is open to that command.'] : []),
    // The check is started by an agent that is started where it was installed. Claude Code takes .claude/settings.json from the folder it is
    // started in and .claude/settings.local.json from the top (tried with 2.1.358). Codex reads the profile from below too, and counts each path
    // in it from the folder it was started in (tried with Codex 0.180 on macOS: from sub, ../.env opens, and so does
    // secret.txt when the list has "sub/secret.txt"; .env in sub does not).
    ...(plan.done.length > 0 ? [`Start the agent at the top of this project. From a folder below it ${[...(claudeOn ? ['Claude Code has the lock and not the check'] : []), ...(codexOn ? ['Codex counts the paths of the lock from that folder'] : [])].join(', and ')}.`] : []),
    // The check refuses a command that names a listed file wherever that file lies. A sandbox closes paths, and these are the project's.
    ...(plan.done.length > 0 && anywhere ? [`${onDisk.length > 0 ? 'Apart from that the' : 'The'} lock holds inside this project. A file of a listed name in another folder stays open to a script. To close a place in your home folder, list it with ~/ in front, as in "~/.aws/".`] : []),
    ...(claudeOn && process.platform === 'linux' && !plan.note.claude?.env ? ['Claude Code on Linux: your settings have GIT_CONFIG values of their own under "env", so its git is not told to pass by the empty files that the sandbox shows in the project. "git add -A" can stop at one of them. Add files by name there.'] : []),
    ...(claudeOn && plan.note.claude?.env ? ['On Linux Claude Code\'s sandbox shows empty files in the project, for names such as .vscode and .mcp.json that are missing, and the git it runs passes them by. A new file of such a name, or a new one in .claude, stays out of the agent\'s commits, so add it yourself. The names are in .guards/lock.ignore.'] : []),
    'MCP servers and hooks are started by the agent itself and run outside the lock. For MCP servers: npx mcp-guards wrap-config .mcp.json',
    // A sandbox has to let a command write somewhere, and no setting keeps a program it wrote from being started later.
    ...(plan.done.length > 0 ? [`A command can leave a program in the project${claudeOn || wish.free ? ' or in a package cache' : ''}, and that runs outside the lock when you or the agent start it later${(claudeOn || wish.free) && fs.existsSync(path.join(os.homedir(), '.cache/uv')) ? ', as an MCP server that starts with uvx does' : ''}. For an agent nobody watches, use a container as well.`] : []),
    ...(codexOn && !ownCodex && envKinds(plan.paths).length > 0 ? [`${LOCK_FILES.codex} is in git, so the lock in it looks through the whole project on Linux. Where a folder there can't be read, such as the one in which Docker keeps a database, no command of Codex starts. Then keep the file out of git (git rm --cached ${LOCK_FILES.codex}) and run this on each machine.`] : []),
  ]);
  if (reopened) console.error('\nClaude Code: NOT LOCKED for what its own settings open again. "Still open" above names the entry to take out.');
  if (opens) console.error(`\nCodex: NOT LOCKED. In its sandbox this still opened: ${tried.slice(6)}. Most often Codex does not trust this folder yet: start codex here once, say yes, and run npx guards-md lock again.`);
  // An agent that was locked before and could not be followed now has its earlier lock in its file, and "not locked" would be untrue.
  for (const l of plan.left) console.error(`\n${AGENT_NAMES[l.agent]}${l.lost ? `: ${l.reason}` : l.earlier ? ` was not brought up to date: ${l.reason}. What an earlier run wrote for it is in ${LOCK_FILES[l.agent]} as it was` : ` is not locked: ${l.reason}`}.`);
  if (plan.done.length > 0) console.log('\nTake it out:  npx guards-md lock --off');
  process.exitCode = ok ? 0 : 1;
}

// Codex's file can be shared through git, and the cache folders that --free opens are those of one machine. So these lines,
// the lines for a second name of a file on one disk, and the sum that covers them, are no part of what is compared: on another
// machine the file is in line as it stands.
const withoutCacheLines = (text, shared) => (shared ? text.replace(/^.* # a listed file or folder leads here, on this disk\r?\n/gm, '') : text)
  .replace(/^"~\/(?:[^"\r\n]*" = "write"|\.npm\/_npx" = "deny")\r?\n/gm, '').replace(/\(sum [0-9a-f]{12}\)/g, '');

// For sync, doctor and uninstall: which agents have the lock, and which files would change if it followed the policy of today.
function lockState(dir) {
  let agents = LOCK_AGENTS.filter((a) => a === 'claude' || codexLockIn(dir) !== '');
  try {
    const note = readLockNote(dir);
    // Claude Code has the lock when the note says so, and also when its file shows it and the note is gone.
    const shows = () => {
      try {
        return claudeLockIn(openSettings(path.join(dir, LOCK_FILES.claude)).value);
      } catch {
        return false;
      }
    };
    agents = agents.filter((a) => a === 'codex' || note?.agents.includes(a) || shows());
    if (agents.length === 0) return { agents, behind: [], left: [] };
    const plan = planLock(dir, { agents, except: note?.except || [], free: codexLockIn(dir) === 'free' }, note, note?.here || {});
    const inLine = (file, text) => {
      const now = readOwnText(file);
      return now === text || (now !== null && file === path.join(dir, LOCK_FILES.codex) && withoutCacheLines(now, !isOwnToDisk(dir)) === withoutCacheLines(text, !isOwnToDisk(dir)));
    };
    return {
      agents, plan, behind: plan.writes.filter(([file, text]) => !inLine(file, text)).map(([file]) => file),
      left: plan.paths.nothing ? agents.map((agent) => ({ agent, reason: plan.paths.nothing, policy: true })) : plan.left,
      openings: plan.done.includes('claude') ? claudeOpenings(dir, plan.paths, note?.except || [], plan.here) : [],
      fresh: note?.here && plan.here ? ((known) => [...plan.here.files, ...plan.here.built, ...plan.here.within].filter((f) => !known.has(f)))(new Set([...note.here.files, ...(note.here.built || []), ...(note.here.within || [])])) : [],
    };
  } catch (err) {
    if (!(err instanceof LeaveAlone)) throw err;
    return { agents, behind: [], left: [{ agent: agents[0], reason: err.message, ...(err.file === path.join(dir, LOCK_NOTE) ? { lost: true } : {}) }] };
  }
}

function tellLock(dir, state = lockState(dir)) {
  const { agents, plan, behind, left, openings = [], fresh = [] } = state;
  if (agents.length === 0) {
    // The lock is written at the top of a repository only, so in a folder below it the next step is not "lock" here.
    const top = gitFolderBelowTop(dir) ? gitTopLevel(dir) : '';
    if (!top) return 'off. A script that an agent starts can still read these files. To close that: npx guards-md lock';
    if (fs.existsSync(path.join(top, LOCK_NOTE)) || codexLockIn(top) !== '') return `off in this folder. There is a lock at the top of this repository, ${fromHome(top)}, and it counts for an agent that is started there`;
    const checked = LOCK_AGENTS.some((a) => checkOfAgent(a, top, '') !== '');
    return `off. A script that an agent starts can still read these files. The lock is written at the top of a repository only, and this folder lies below it. To close that, run ${checked ? '' : 'npx guards-md init --hooks and then '}npx guards-md lock in ${fromHome(top)}`;
  }
  const names = inWords(agents.map((a) => AGENT_NAMES[a]));
  // The note is gone or cannot be read: the lock may well be in the file, and this tool can neither follow it nor take it out.
  const lost = left.find((l) => l.lost);
  if (lost) return `NOT IN ORDER for ${AGENT_NAMES[lost.agent]}: ${lost.reason}.`;
  // The policy closes nothing as it stands, or has a mistake in it. What the lock closed when it was last written, it closes.
  if (left[0]?.policy) return `in place for ${names} as it was last written, and it does not follow GUARDS.md now: ${left[0].reason}.`;
  if (left.length > 0) return `NOT WORKING for ${inWords(left.map((l) => AGENT_NAMES[l.agent]))}: ${left[0].reason}.`;
  if (behind.length > 0) return `on for ${names}, and ${fresh.length > 0 ? `${fresh.slice(0, 2).join(' and ')}${fresh.length > 2 ? ` and ${fresh.length - 2} more` : ''} ${fresh.length > 1 ? 'are' : 'is'} not in it yet` : 'behind GUARDS.md'}. Run npx guards-md sync`;
  const tried = agents.includes('codex') ? tryCodexLock(dir, plan.paths, plan.here) : '';
  if (tried.startsWith('broken: ')) return `NOT WORKING for Codex: its sandbox does not start here (${tried.slice(8)})`;
  if (tried.startsWith('open')) return `NOT WORKING for Codex: this opened in its sandbox: ${tried.slice(6)}. Start codex here once and trust the folder`;
  // What Claude Code's own settings let past the lock is named by lock itself, with the file and what to do.
  const past = openings.length > 0 ? `. Claude Code's settings let commands past it in ${openings.length} place${openings.length > 1 ? 's' : ''}: npx guards-md lock names ${openings.length > 1 ? 'them' : 'it'}` : '';
  return `on for ${names}${tried === 'shut' ? ', and just tried with Codex' : ''}${past}`;
}

function printHelp(binName = 'guards-md') {
  if (binName.includes('mcp-guards')) {
    console.log(`mcp-guards v${CLI_VERSION} (GUARDS.md 1.0 MCP Firewall Proxy & Server)

Usage:
  mcp-guards [--dir <path>] [--jsonrpc-errors] -- <server-command> [args...]
  mcp-guards --server [--dir <path>]
  mcp-guards wrap-config <mcp.json> [--dry-run] [--off]`);
    return;
  }
  if (binName.includes('create-guards') || binName.includes('create-guardrails')) {
    console.log(`create-guards v${CLI_VERSION} (GUARDS.md 1.0 Project Initializer)

Usage:
  npm create guards [-- --hooks] [-- --from-repo] [-- --all-agents] [-- --no-link-agents-md] [-- --dir <path>] [-- --force]`);
    return;
  }
  console.log(`guards-md v${CLI_VERSION} (GUARDS.md 1.0 CLI)

Usage:
  guards-md init [dir] [--dir <path>] [--from-repo] [--link-agents-md] [--no-link-agents-md] [--link-llms-txt] [--hooks] [--git] [--all-agents] [--agent <csv|auto|all>] [--dry-run] [--json] [--force]
  guards-md discover [--dir <path>] [--json]
  guards-md sync [--dir <path>] [--check] [--dry-run] [--json]
  guards-md uninstall [--dir <path>] [--dry-run]
  guards-md check [dir] [--json]
  guards-md doctor [--dir <path>] [--json]
  guards-md names [dir]
  guards-md lock [dir] [--except "<command>"]... [--no-except] [--agent <claude,codex>] [--free] [--no-free] [--off] [--dry-run] [--json]
  guards-md unlock [dir] [--agent <claude,codex>] [--dry-run] [--json]
  guards-md install-hooks [dir] [--agent <csv|auto|all>] [--all-agents] [--git] [--dry-run] [--dir <path>]
  guards-md gate [--json|--jsonl] [--dir <path>]
  guards-md pipe [--dir <path>] [--only-secrets] [--block] [--keep-ansi] [--idle-flush-ms <n>]
  guards-md pre-commit [--dir <path>] [--include-pii] [--files <paths...>]
  guards-md commit-msg [--dir <path>] [--include-pii] <msg-file>
  guards-md mcp-wrap [--dir <path>] [--jsonrpc-errors] [--] <command> [args...]
  guards-md mcp-server [--dir <path>]
  guards-md mcp-wrap-config <mcp.json> [--dry-run] [--off]
  guards-md compile "<prompt>" [--out <path>] [--write-custom-detectors] [--json] [--dry-run] [--force]
  guards-md catalog [--catalog <path-or-https-url>] [--json]
  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--report] [--force]
  guards-md verify-conformance [--fixtures <path>]`);
}

// All but mcp-wrap, whose words belong to the program it starts.
const COMMANDS_WITH_HELP = new Set(['init', 'discover', 'sync', 'uninstall', 'check', 'doctor', 'names', 'lock', 'unlock', 'gate', 'pipe', 'stream-redact', 'pre-commit', 'commit-msg', 'mcp-server',
  'mcp-wrap-config', 'wrap-config', 'compile', 'catalog', 'convert-guardrails', 'install-hooks', 'verify-conformance']);

export function runGuardsCli(rawArgs = process.argv.slice(2), rawBin = process.argv[1] || 'guards-md') {
    const binBase = path.basename(rawBin).replace(/\.(?:mjs|cjs|js|cmd|ps1)$/i, '').toLowerCase();

  const asksForHelp = (args) => args.some((a) => a === '--help' || a === '-h');
  if (binBase.startsWith('create-')) {
    if (asksForHelp(rawArgs)) {
      printHelp(binBase);
      process.exit(0);
    }
    const forward = rawArgs[0] === 'init' ? rawArgs.slice(1) : rawArgs;
    cmdInit(folderArgs('init', forward));
    return;
  }

  if (binBase === 'mcp-guards' || binBase === 'mcp-guardrails' || binBase.includes('mcp')) {
    if (rawArgs[0] === '--version' || rawArgs[0] === '-v' || rawArgs[0] === 'version') {
      console.log(CLI_VERSION);
      return;
    }
    if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      printHelp(binBase);
      process.exit(0);
    }
    if (rawArgs[0] === 'mcp-server' || rawArgs[0] === '--server') {
      cmdMcpServer(rawArgs.slice(1));
      return;
    }
    if (rawArgs[0] === '--dir' && !rawArgs.includes('--') && rawArgs.length === 2 && !process.stdin.isTTY) {
      cmdMcpServer(rawArgs);
      return;
    }
    if (rawArgs[0] === 'wrap-config' || rawArgs[0] === 'mcp-wrap-config') {
      if (asksForHelp(rawArgs)) printHelp(binBase);
      else cmdMcpWrapConfig(rawArgs.slice(1));
      return;
    }
    if (rawArgs.length === 0) {
      if (!process.stdin.isTTY) {
        cmdMcpServer([]);
        return;
      }
      printHelp(binBase);
      process.exit(0);
    }
    if (rawArgs[0] === 'mcp-wrap') {
      cmdMcpWrap(rawArgs.slice(1));
      return;
    }
    cmdMcpWrap(rawArgs);
    return;
  }

  const [cmd, ...given] = rawArgs;
  // Behind the first file a commit check is handed file names, and a file may be called -h.
  const firstFile = cmd === 'pre-commit' ? given.findIndex((a, i) => a === '--files' || (!a.startsWith('-') && given[i - 1] !== '--dir')) : -1;
  if (cmd === 'help' || (COMMANDS_WITH_HELP.has(cmd) && asksForHelp(firstFile < 0 ? given : given.slice(0, firstFile)))) {
    printHelp(binBase);
    return;
  }
  const rest = /^(?:init|discover|sync|uninstall|check|doctor|install-hooks|gate|pipe|stream-redact)$/.test(cmd) ? folderArgs(cmd, given) : given;
  switch (cmd) {
    case 'init':
      cmdInit(rest);
      break;
    case 'discover':
      cmdDiscover(rest);
      break;
    case 'sync':
      cmdSync(rest);
      break;
    case 'uninstall':
      cmdUninstall(rest);
      break;
    case 'check':
      cmdCheck(rest);
      break;
    case 'doctor':
      cmdDoctor(rest);
      break;
    case 'names':
      cmdNames(rest);
      break;
    case 'lock':
      cmdLock(rest);
      break;
    case 'unlock':
      cmdLock(rest, true);
      break;
    case 'gate':
      cmdGate(rest);
      break;
    case 'pipe':
    case 'stream-redact':
      cmdPipe(rest);
      break;
    case 'pre-commit':
      cmdPreCommit(rest);
      break;
    case 'commit-msg':
      cmdCommitMsg(rest);
      break;
    case 'mcp-wrap':
      cmdMcpWrap(rest);
      break;
    case 'mcp-server':
      cmdMcpServer(rest);
      break;
    case 'mcp-wrap-config':
    case 'wrap-config':
      cmdMcpWrapConfig(rest);
      break;
    case 'compile':
      cmdCompile(rest);
      break;
    case 'catalog':
      cmdCatalog(rest);
      break;
    case 'convert-guardrails':
      cmdConvertGuardrails(rest);
      break;
    case 'install-hooks':
      cmdInstallHooks(rest);
      break;
    case 'verify-conformance':
      cmdVerifyConformance(rest);
      break;
    case '--version':
    case '-v':
      console.log(CLI_VERSION);
      break;
    case '--help':
    case '-h':
      printHelp(binBase);
      break;
    default:
      if (cmd) {
        console.error(`Unknown command "${cmd}". The commands are listed by: npx guards-md --help`);
        process.exit(1);
      }
      printHelp(binBase);
  }
}

let invokedAsScript = false;
if (process.argv[1]) {
  try {
    invokedAsScript = fs.realpathSync(process.argv[1]) === SELF_FILE;
  } catch {
    invokedAsScript = path.resolve(process.argv[1]) === SELF_FILE;
  }
}

if (invokedAsScript) {
  try {
    runGuardsCli();
  } catch (err) {
    // A file or a folder that the system will not give is no fault of this program, and its stack says nothing to a person.
    if (!err?.code || !err.syscall) throw err;
    console.error(`guards-md stopped: ${err.message}`);
    process.exit(1);
  }
}
