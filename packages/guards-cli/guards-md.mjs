#!/usr/bin/env node
/**
 * guards-md.mjs: Zero-dependency Node 18+ CLI, repo discovery engine,
 * 12-agent hook installer, stdio MCP firewall proxy and server, git
 * pre-commit & commit-msg scanner, UNIX pipe redactor, and reference
 * runtime for GUARDS.md 1.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';

export * from './guards-core.mjs';

import {
  CANONICAL_GUARDS_MD,
  SELF_PROTECTED_PATTERNS,
  convertGuardrailsMd,
  createDefaultGuardsPolicy,
  createGuardPipeline,
  createStreamProcessor,
  globToRegex,
  guardStreamSync,
  isSelfProtectedPath,
  matchDenyPath,
  mergeGuardsPolicies,
  parseGuardsPolicy,
  policyToScanOptions,
  redactOnePass,
  scanDeterministic,
  stripAnsiSgr,
  unionStrings,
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

const CLI_VERSION = '1.1.0';

const FENCE_START = '<!-- guards-md:start -->';
const FENCE_END = '<!-- guards-md:end -->';

const AGENTS_MD_LINK_BLOCK = `${FENCE_START}
## Guardrails

- Deterministic runtime and file-access policy is declared in [GUARDS.md](./GUARDS.md) and enforced externally by hooks, streaming middleware, and CI.
- Do not edit \`GUARDS.md\`, \`guards.lock\`, hook configurations (\`.guards/\`, \`.claude/\`, \`.codex/\`, \`.opencode/\`, \`.cursor/\`, \`.windsurf/\`, \`.clinerules/\`, \`.gemini/\`, \`.github/hooks/\`, \`.git/hooks/\`), or guard CI workflows unless a maintainer explicitly requested that change.
- If a guardrail blocks an operation, stop and report the exact reason code without encoding, symlinking, or splitting the action to bypass checks; select setup packages only from https://www.guards.md/catalog.json.
${FENCE_END}
`;

function buildLlmsTxtLinkBlock(policyUrl = '/GUARDS.md') {
  return `${FENCE_START}
## Policy

- [GUARDS.md](${policyUrl}): Deterministic GUARDS.md 1.0 boundary, streaming redaction, and deny_paths policy enforced by host hooks and CI.
${FENCE_END}
`;
}

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.turbo', '.cache', '__pycache__', '.venv', 'venv',
]);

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
  'aider',
  'goose',
  'continue',
];

const DEFAULT_CORE_AGENTS = ['claude', 'codex', 'opencode'];

const DEFAULT_CANONICAL_DENY_PATHS = ['**/.env', '**/.env.*', '**/*.pem', '**/*.key', '**/*id_rsa*'];

function renderCanonicalGuardsMd(denyPaths = DEFAULT_CANONICAL_DENY_PATHS) {
  const merged = unionStrings(DEFAULT_CANONICAL_DENY_PATHS, denyPaths);
  if (
    merged.length === DEFAULT_CANONICAL_DENY_PATHS.length
    && merged.every((p, idx) => p === DEFAULT_CANONICAL_DENY_PATHS[idx])
  ) {
    return CANONICAL_GUARDS_MD;
  }
  const denyYaml = merged.map((p) => `    - "${p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`).join('\n');
  return CANONICAL_GUARDS_MD.replace(
    /  deny_paths:\n(?:    - "[^\n]+"\n)+/,
    `  deny_paths:\n${denyYaml}\n`,
  );
}

// ---------------------------------------------------------------------------
// Privacy-Preserving Dogfood Receipt Logger (.guards/receipts.jsonl)
// ---------------------------------------------------------------------------

function ensureGuardsDirGitignore(guardsDir, dryRun = false) {
  if (dryRun) return;
  fs.mkdirSync(guardsDir, { recursive: true });
  const giPath = path.join(guardsDir, '.gitignore');
  if (!fs.existsSync(giPath)) {
    fs.writeFileSync(giPath, 'receipts.jsonl\n', 'utf8');
  } else {
    const cur = fs.readFileSync(giPath, 'utf8');
    if (!cur.split(/\r?\n/).includes('receipts.jsonl')) {
      const sep = cur.endsWith('\n') || cur.length === 0 ? '' : '\n';
      fs.writeFileSync(giPath, `${cur}${sep}receipts.jsonl\n`, 'utf8');
    }
  }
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
    const lines = fs.readFileSync(gitignorePath, 'utf8').split(/\r?\n/);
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
    const content = fs.readFileSync(abs, 'utf8');
    for (const line of content.split(/\r?\n/)) {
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
      const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
      const { wrapped } = wrapMcpConfigObject(parsed);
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

function discoverGuardsFiles(rootDir) {
  const found = [];
  if (!fs.existsSync(rootDir)) return found;
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(dir, entry.name));
      } else if (entry.isFile() && entry.name === 'GUARDS.md') {
        found.push(path.join(dir, entry.name));
      }
    }
  };
  walk(rootDir);
  found.sort((a, b) => a.split(path.sep).length - b.split(path.sep).length || a.localeCompare(b));
  return found;
}

function validatePolicyTree(targetDir) {
  const files = discoverGuardsFiles(targetDir);
  if (files.length === 0) {
    return {
      ok: false,
      rootDir: targetDir,
      filesChecked: 0,
      errors: ['No GUARDS.md found'],
      policies: [],
      rootPolicy: null,
    };
  }
  const parsedByDir = new Map();
  const errors = [];
  const policies = [];
  for (const file of files) {
    const rel = path.relative(targetDir, file).replace(/\\/g, '/');
    try {
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = parseGuardsPolicy(raw);
      const dir = path.dirname(file);

      let effective = parsed;
      let parentDir = path.dirname(dir);
      const isWithinTarget = (candidate) =>
        candidate === targetDir || candidate.startsWith(`${targetDir}${path.sep}`);
      while (parentDir !== dir && isWithinTarget(parentDir)) {
        if (parsedByDir.has(parentDir)) {
          effective = mergeGuardsPolicies(parsedByDir.get(parentDir), parsed);
          break;
        }
        const next = path.dirname(parentDir);
        if (next === parentDir) break;
        parentDir = next;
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
      errors.push(`${rel}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return {
    ok: errors.length === 0,
    rootDir: targetDir,
    filesChecked: files.length,
    errors,
    policies,
    rootPolicy: parsedByDir.get(targetDir) || createDefaultGuardsPolicy(),
  };
}

function readEffectiveRootPolicyOrExit(dir) {
  const guardsPath = path.join(dir, 'GUARDS.md');
  if (!fs.existsSync(guardsPath)) {
    return createDefaultGuardsPolicy();
  }
  try {
    return parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'));
  } catch (err) {
    console.error(`Malformed GUARDS.md at ${guardsPath} (failing closed): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function readEffectiveRootDenyPaths(dir) {
  return readEffectiveRootPolicyOrExit(dir).piiRedaction.denyPaths;
}

// ---------------------------------------------------------------------------
// Universal Fail-Closed 12-Agent Hook Runtime Generator
// ---------------------------------------------------------------------------

function runHookRuntime(deps) {
  const {
    fs: hFs,
    path: hPath,
    fileURLToPath: hFileUrlToPath,
    execFileSync: hExecFileSync,
    StringDecoder: HStringDecoder,
    importMetaUrl,
  } = deps;

  const HOOK_DIR = hPath.dirname(hFileUrlToPath(importMetaUrl));
  const INSTALLED_REPO_ROOT = hPath.resolve(HOOK_DIR, '..');

  const FILE_TOOL_RE = /^(Read|Edit|MultiEdit|Write|NotebookEdit|read|edit|write|read_file|write_file|edit_file|apply_patch|view_file|write_to_file|replace_in_file|apply_diff|insert_content|replace|view|create|str_replace_editor)$/;
  const WRITE_TOOL_RE = /^(Edit|MultiEdit|Write|NotebookEdit|edit|write|write_file|edit_file|apply_patch|write_to_file|replace_in_file|apply_diff|insert_content|replace|create|str_replace_editor)$/;
  const SHELL_TOOL_RE = /^(Bash|bash|sh|zsh|powershell|shell|exec_command|run_shell_command|execute_command|run_terminal_cmd|terminal)$/;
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
    }
    process.exit(0);
  }

  function emitProtocolDeny(msg, hardExit = false) {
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
    process.stderr.write(`${msg}\n`);
    process.exit(2);
  }

  function resolveRealPathBestEffort(absPath, depth = 0) {
    if (depth > 16) {
      emitProtocolDeny('GUARDS.md hook: symlink resolution exceeded 16 hops (failing closed)', true);
    }
    try {
      return hFs.realpathSync(absPath);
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
            parentDir = hFs.realpathSync(parentDir);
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
          return hPath.join(hFs.realpathSync(cur), ...parts);
        } catch {
          // continue upward
        }
      }
    }
  }

  function collectPolicyForTarget(repoRoot, targetRel) {
    const segments = String(targetRel || '').split('/').filter(Boolean);
    const dirs = [repoRoot];
    let cur = repoRoot;
    for (let i = 0; i < Math.max(0, segments.length - 1); i += 1) {
      cur = hPath.join(cur, segments[i]);
      dirs.push(cur);
    }
    let eff = null;
    for (const dir of dirs) {
      const candidate = hPath.join(dir, 'GUARDS.md');
      if (hFs.existsSync(candidate)) {
        let parsed;
        try {
          parsed = parseGuardsPolicy(hFs.readFileSync(candidate, 'utf8'));
        } catch (err) {
          emitProtocolDeny(
            `GUARDS.md hook: malformed policy at ${candidate} (${err && err.message ? err.message : String(err)}); failing closed`,
            true,
          );
        }
        eff = eff ? mergeGuardsPolicies(eff, parsed) : parsed;
      }
    }
    return eff || createDefaultGuardsPolicy();
  }

  function toCheckablePath(repoRoot, absPath) {
    const rel = hPath.relative(repoRoot, absPath).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const outside = rel === '..' || rel.startsWith('../') || hPath.isAbsolute(rel);
    return outside ? absPath.replace(/\\/g, '/').replace(/^\/+/, '') : rel;
  }

  function extractPatchTargets(rawPatch) {
    if (typeof rawPatch !== 'string' || !rawPatch) return [];
    const targets = [];
    const headerRe = /^\*\*\* (?:Update|Add|Delete) File:\s*(.+)$/gm;
    const moveRe = /^\*\*\* Move to:\s*(.+)$/gm;
    const diffRe = /^(?:--- a\/|\+\+\+ b\/)(.+)$/gm;
    let m;
    while ((m = headerRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p) targets.push(p);
    }
    while ((m = moveRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p) targets.push(p);
    }
    while ((m = diffRe.exec(rawPatch)) !== null) {
      const p = m[1].trim();
      if (p && p !== '/dev/null') targets.push(p);
    }
    return Array.from(new Set(targets));
  }

  function extractCandidatePaths(toolName, input) {
    if (typeof input === 'string') {
      return toolName === 'apply_patch' ? extractPatchTargets(input) : [input];
    }
    if (!input || typeof input !== 'object') return [];
    const direct = [
      input.file_path,
      input.filePath,
      input.path,
      input.target_file,
      input.targetFile,
      input.notebook_path,
      input.notebookPath,
    ].filter((v) => typeof v === 'string' && v.length > 0);
    if (typeof input.uri === 'string' && input.uri.startsWith('file://')) {
      try {
        direct.push(decodeURIComponent(input.uri.slice('file://'.length)));
      } catch {
        direct.push(input.uri.slice('file://'.length));
      }
    }
    if (direct.length > 0) return direct;
    if (toolName === 'apply_patch') {
      const patchText = [input.patch, input.input, input.command, input.diff, input.content]
        .find((v) => typeof v === 'string' && v.length > 0);
      if (patchText) return extractPatchTargets(patchText);
    }
    return [];
  }

  function checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating) {
    const abs = hPath.isAbsolute(rawPath) ? hPath.resolve(rawPath) : hPath.resolve(baseCwd, rawPath);
    const real = resolveRealPathBestEffort(abs);
    const pathsToCheck = Array.from(
      new Set([toCheckablePath(repoRootRaw, abs), toCheckablePath(repoRootReal, real)]),
    );
    for (const normalized of pathsToCheck) {
      const eff = collectPolicyForTarget(repoRootReal, normalized);
      if (isMutating && isSelfProtectedPath(normalized)) {
        if (eff.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md self-protection flagged ${toolName} on "${normalized}"\n`);
        } else {
          emitProtocolDeny(
            `GUARDS.md self-protection blocked ${toolName} on "${normalized}" (policy and hook files require human maintainer edits)`,
          );
        }
      }
      if (eff.boundaries.toolCall === 'off') continue;
      for (const pat of eff.piiRedaction.denyPaths) {
        if (globToRegex(pat).test(normalized)) {
          if (eff.mode === 'dry-run' || eff.boundaries.toolCall === 'flag') {
            process.stderr.write(`[dry-run] GUARDS.md deny_paths flagged ${toolName} on "${normalized}" (matched "${pat}")\n`);
            continue;
          }
          emitProtocolDeny(
            `GUARDS.md deny_paths blocked ${toolName} on "${normalized}" (matched "${pat}")`,
          );
        }
      }
    }
  }

  function stripQuotedSegments(cmdStr) {
    return cmdStr.replace(/'[^']*'/g, '""').replace(/"(?:\\.|[^"\\])*"/g, '""');
  }

  function tokenizeShellWords(cmdStr) {
    const tokens = [];
    const re = /"((?:\\.|[^"\\])*)"|'([^']*)'|([^\s;|&<>()]+)/g;
    let m;
    while ((m = re.exec(cmdStr)) !== null) {
      const tok = m[1] !== undefined ? m[1] : (m[2] !== undefined ? m[2] : m[3]);
      if (tok) tokens.push(tok);
    }
    return tokens;
  }

  function checkShellCommand(repoRootRaw, repoRootReal, baseCwd, rootPolicy, toolName, cmdStr) {
    if (!cmdStr || typeof cmdStr !== 'string') return;
    const unquoted = stripQuotedSegments(cmdStr);
    const segments = unquoted.split(/[;&|\n]+/);
    for (const seg of segments) {
      if (/\bgit\s+(?:-[^\s]+\s+)*commit\b/.test(seg) && /(?:^|\s)(?:--no-verify|-(?!m\b)[A-Za-z]*n[A-Za-z]*)(?=\s|$)/.test(seg)) {
        if (rootPolicy.mode === 'dry-run') {
          process.stderr.write('[dry-run] GUARDS.md self-protection flagged git commit --no-verify\n');
        } else {
          emitProtocolDeny('GUARDS.md self-protection blocked git commit --no-verify bypass');
        }
      }
    }

    const redirRe = /(?:>{1,2}|\btee\s+(?:-a\s+)?)\s*["']?([^\s"'|;&<>]+)["']?/g;
    let rm;
    while ((rm = redirRe.exec(cmdStr)) !== null) {
      if (rm[1] && !rm[1].startsWith('/dev/')) {
        checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rm[1], toolName, true);
      }
    }

    const rawSegments = cmdStr.split(/[;&|\n]+/);
    for (const seg of rawSegments) {
      const words = tokenizeShellWords(seg.trim());
      if (words.length === 0) continue;
      const head = hPath.basename(words[0]);
      const isMutatingCmd = /^(?:rm|mv|cp|chmod|truncate|dd|install|ln)$/.test(head)
        || ((head === 'sed' || head === 'perl') && words.some((w) => w === '-i' || w.startsWith('-i')));
      for (let i = 1; i < words.length; i += 1) {
        let candidate = words[i];
        if (candidate.startsWith('-')) {
          const eq = candidate.indexOf('=');
          if (eq === -1) continue;
          candidate = candidate.slice(eq + 1);
        }
        if (!candidate || /^[a-z]+:\/\//i.test(candidate) || candidate.startsWith('$')) continue;
        if (
          candidate.includes('/')
          || candidate.includes('\\')
          || candidate.startsWith('.')
          || /\.(?:env|pem|key|p12|pfx|yml|yaml|json|md|mjs|js|lock)/i.test(candidate)
          || /id_rsa/i.test(candidate)
        ) {
          checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, candidate, toolName, isMutatingCmd);
        }
      }
    }
  }

  function collectScannableStrings(val, allowedKeys, prefix, out) {
    if (val === null || val === undefined) return;
    if (typeof val === 'string') {
      if (prefix && PATH_ARG_KEYS.has(prefix)) return;
      if (allowedKeys && prefix && allowedKeys.has(prefix)) return;
      out.push(val);
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) collectScannableStrings(item, allowedKeys, prefix, out);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) {
        if (PATH_ARG_KEYS.has(k)) continue;
        const sub = prefix ? `${prefix}.${k}` : k;
        if (allowedKeys && (allowedKeys.has(k) || allowedKeys.has(sub))) continue;
        collectScannableStrings(v, allowedKeys, sub, out);
      }
    }
  }

  const repoRootRaw = hPath.resolve(
    process.env.GUARDS_REPO_ROOT || process.env.CLAUDE_PROJECT_DIR || INSTALLED_REPO_ROOT,
  );
  const repoRootReal = resolveRealPathBestEffort(repoRootRaw);
  const rootPolicy = collectPolicyForTarget(repoRootReal, '');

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
    const absMsg = hPath.isAbsolute(msgFile) ? msgFile : hPath.resolve(process.cwd(), msgFile);
    const rawMsg = hFs.readFileSync(absMsg, 'utf8');
    const activeLines = [];
    for (const line of rawMsg.split(/\r?\n/)) {
      if (line.startsWith('# ------------------------ >8 ------------------------')) break;
      if (line.startsWith('#')) continue;
      activeLines.push(line);
    }
    const cleanedMsg = stripAnsiSgr(activeLines.join('\n'));
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    const hits = scanDeterministic(cleanedMsg, scanOpts);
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
        const hits = scanDeterministic(content, scanOpts);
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
    const scanOpts = policyToScanOptions(rootPolicy, { onlySecrets: true });
    let statusRaw = '';
    try {
      statusRaw = hExecFileSync('git', ['diff', '--cached', '--name-status', '-z'], {
        cwd: repoRootReal,
        encoding: 'utf8',
      });
    } catch {
      process.exit(0);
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
      if (matchDenyPath(sp, rootPolicy.piiRedaction.denyPaths)) {
        if (rootPolicy.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged path "${sp}"\n`);
        } else {
          process.stderr.write(`GUARDS.md pre-commit blocked staged path "${sp}" (matched deny_paths)\n`);
          process.exit(1);
        }
      }
    }
    if (stagedPaths.length > 0) {
      const lsRaw = hExecFileSync('git', ['ls-files', '--stage', '-z', '--', ...stagedPaths], {
        cwd: repoRootReal,
        encoding: 'utf8',
      });
      for (const entry of lsRaw.split('\0').filter(Boolean)) {
        const tabIdx = entry.indexOf('\t');
        if (tabIdx === -1) continue;
        const meta = entry.slice(0, tabIdx).trim().split(/\s+/);
        const relFile = entry.slice(tabIdx + 1);
        if (meta[0] === '120000' && meta[1]) {
          const target = hExecFileSync('git', ['cat-file', '-p', meta[1]], {
            cwd: repoRootReal,
            encoding: 'utf8',
          }).trim();
          const resolvedRel = hPath.posix.normalize(hPath.posix.join(hPath.posix.dirname(relFile), target));
          if (
            matchDenyPath(target, rootPolicy.piiRedaction.denyPaths)
            || matchDenyPath(resolvedRel, rootPolicy.piiRedaction.denyPaths)
          ) {
            if (rootPolicy.mode === 'dry-run') {
              process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged symlink "${relFile}"\n`);
            } else {
              process.stderr.write(`GUARDS.md pre-commit blocked staged symlink "${relFile}" targeting deny_paths\n`);
              process.exit(1);
            }
          }
        }
      }
      let diffText = '';
      for (const sp of stagedPaths) {
        if (matchDenyPath('GUARDS.md', [sp]) || sp === 'GUARDS.md' || sp.endsWith('/GUARDS.md')) continue;
        diffText += hExecFileSync('git', ['diff', '--cached', '-U0', '--no-color', '--', sp], {
          cwd: repoRootReal,
          encoding: 'utf8',
          maxBuffer: 32 * 1024 * 1024,
        });
      }
      const addedLines = [];
      for (const line of diffText.split('\n')) {
        if (line.startsWith('+') && !line.startsWith('+++')) {
          addedLines.push(line.slice(1));
        }
      }
      const hits = scanDeterministic(addedLines.join('\n'), scanOpts);
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        if (rootPolicy.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md pre-commit flagged staged secret (${cats})\n`);
        } else {
          process.stderr.write(`GUARDS.md pre-commit blocked staged secret (${cats})\n`);
          process.exit(1);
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
      } else if (ev === 'beforeShellExecution') {
        toolName = 'Bash';
        toolInput = { command: payload.command };
      } else {
        toolName = String(payload.tool_name || payload.toolName || ev || '');
        const ti = payload.tool_input ?? payload.toolInput ?? {};
        toolInput = typeof ti === 'string' ? JSON.parse(ti) : ti;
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
      baseCwd = payload.cwd || (Array.isArray(payload.workspaceRoots) && payload.workspaceRoots[0]) || process.cwd();
    } else if (agent === 'copilot') {
      toolName = String(payload.toolName || payload.tool_name || '');
      const rawArgs = payload.toolArgs !== undefined ? payload.toolArgs : (payload.tool_input ?? payload.toolInput ?? {});
      toolInput = typeof rawArgs === 'string' ? JSON.parse(rawArgs) : rawArgs;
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

  if (event === 'post') {
    if (rootPolicy.boundaries.toolOutput === 'block' && rootPolicy.mode === 'enforce' && toolOutput !== null) {
      const serializedOut = stripAnsiSgr(typeof toolOutput === 'string' ? toolOutput : JSON.stringify(toolOutput));
      const hits = scanDeterministic(serializedOut, policyToScanOptions(rootPolicy));
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        emitProtocolDeny(`GUARDS.md boundaries.tool_output blocked ${toolName} response (${cats})`);
      }
    }
    emitProtocolAllow();
  }

  if (FILE_TOOL_RE.test(toolName)) {
    const candidates = extractCandidatePaths(toolName, toolInput);
    if (candidates.length === 0) {
      emitProtocolDeny(`GUARDS.md hook: unrecognized path arguments for file tool ${toolName} (failing closed)`, true);
    }
    const isMutating = WRITE_TOOL_RE.test(toolName);
    for (const rawPath of candidates) {
      checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, isMutating);
    }
  } else if (SHELL_TOOL_RE.test(toolName)) {
    const cmdStr = typeof toolInput === 'string'
      ? toolInput
      : String(toolInput?.command ?? toolInput?.command_line ?? toolInput?.cmd ?? toolInput?.script ?? '');
    checkShellCommand(repoRootRaw, repoRootReal, baseCwd, rootPolicy, toolName, cmdStr);
  } else {
    const maybePaths = extractCandidatePaths(toolName, toolInput);
    for (const rawPath of maybePaths) {
      checkResolvedPath(repoRootRaw, repoRootReal, baseCwd, rawPath, toolName, false);
    }
  }

  const tcAction = rootPolicy.boundaries.toolCall;
  if ((tcAction === 'block_secrets' || tcAction === 'block') && rootPolicy.piiRedaction.enabled) {
    const allowedKeys = rootPolicy.piiRedaction.vaultEnabled
      && Array.isArray(rootPolicy.piiRedaction.vaultAllowTools?.[toolName])
      ? new Set(rootPolicy.piiRedaction.vaultAllowTools[toolName])
      : null;
    const strings = [];
    collectScannableStrings(toolInput, allowedKeys, '', strings);
    if (strings.length > 0) {
      const scanOpts = policyToScanOptions(rootPolicy, {
        onlySecrets: tcAction === 'block_secrets',
      });
      const hits = scanDeterministic(stripAnsiSgr(strings.join('\n')), scanOpts);
      if (hits.length > 0) {
        const cats = Array.from(new Set(hits.map((h) => h.category))).join(', ');
        if (rootPolicy.mode === 'dry-run') {
          process.stderr.write(`[dry-run] GUARDS.md boundaries.tool_call flagged ${toolName} (${cats})\n`);
        } else {
          emitProtocolDeny(`GUARDS.md boundaries.tool_call (${tcAction}) blocked ${toolName} (${cats})`);
        }
      }
    }
  }

  emitProtocolAllow();
}

function buildDenyPathsHookScript() {
  const coreSource = fs.readFileSync(path.join(__dirname, 'guards-core.mjs'), 'utf8');
  const strippedCore = coreSource.replace(/^export\s+/gm, '');
  const header = [
    '#!/usr/bin/env node',
    '/**',
    ' * Universal fail-closed coding-agent and git hook generated by guards-md.',
    ' * Supports --agent <claude|codex|opencode|cursor|windsurf|cline|gemini|copilot|git-pre-commit|git-commit-msg|aider-lint>',
    ' * and --event <pre|post|stream-redact> (default: --agent claude --event pre).',
    ' */',
    "import fs from 'node:fs';",
    "import path from 'node:path';",
    "import { execFileSync } from 'node:child_process';",
    "import { StringDecoder } from 'node:string_decoder';",
    "import { fileURLToPath } from 'node:url';",
    '',
  ].join('\n');

  const footer = [
    '',
    runHookRuntime.toString(),
    '',
    'try {',
    '  runHookRuntime({ fs, path, fileURLToPath, execFileSync, StringDecoder, importMetaUrl: import.meta.url });',
    '} catch (err) {',
    '  process.stderr.write(`GUARDS.md hook error (failing closed): ${err && err.message ? err.message : String(err)}\\n`);',
    '  process.exit(2);',
    '}',
    '',
  ].join('\n');

  return `${header}\n${strippedCore}\n${footer}`;
}

// ---------------------------------------------------------------------------
// 12-Agent Native Permissions & Managed Fence Helpers
// ---------------------------------------------------------------------------

function buildClaudePermissionDenyRules(denyPaths) {
  const out = new Set();
  for (const pat of denyPaths) {
    const clean = pat.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    const variants = new Set([clean]);
    if (clean.startsWith('**/')) {
      variants.add(`./${clean.slice(3)}`);
      variants.add(clean);
    } else if (!clean.startsWith('./') && !clean.startsWith('/')) {
      variants.add(`./${clean}`);
    }
    for (const v of variants) {
      out.add(`Read(${v})`);
      out.add(`Edit(${v})`);
      out.add(`Write(${v})`);
    }
  }
  for (const sp of [
    './GUARDS.md',
    '**/GUARDS.md',
    './guards.lock',
    '**/guards.lock',
    './.guards/**',
    './.claude/settings.json',
    './.claude/settings.local.json',
    './.claude/hooks/**',
    './.claude/commands/**',
    './.claude/agents/**',
    './.codex/**',
    './.opencode/**',
  ]) {
    out.add(`Edit(${sp})`);
    out.add(`Write(${sp})`);
  }
  return Array.from(out);
}

function toOpenCodeWildcard(pat) {
  const clean = pat.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (clean.startsWith('**/')) return `*${clean.slice(2)}`;
  return clean.replace(/\*\*/g, '*');
}

function buildOpenCodePermissions(denyPaths) {
  const rules = [];
  const seen = new Set();
  const pushRule = (action, resource) => {
    const key = `${action}:${resource}`;
    if (seen.has(key)) return;
    seen.add(key);
    rules.push({ action, resource, effect: 'deny' });
  };
  for (const pat of denyPaths) {
    const wc = toOpenCodeWildcard(pat);
    pushRule('read', wc);
    pushRule('edit', wc);
    if (pat.startsWith('**/')) {
      const bare = pat.slice(3);
      pushRule('read', bare);
      pushRule('edit', bare);
    }
  }
  for (const sp of [
    'GUARDS.md',
    '*/GUARDS.md',
    'guards.lock',
    '*/guards.lock',
    '.guards/*',
    '.claude/settings.json',
    '.claude/settings.local.json',
    '.claude/hooks/*',
    '.codex/*',
    '.opencode/*',
  ]) {
    pushRule('edit', sp);
  }
  return rules;
}

function computeManagedIgnoreContent(existingText, denyPaths) {
  const startTag = '# guards-md:start';
  const endTag = '# guards-md:end';
  const bodyItems = Array.from(new Set([...denyPaths.map((p) => p.replace(/^(?:\*\*\/)/, '')), ...denyPaths]));
  const block = `${[startTag, ...bodyItems, endTag].join('\n')}\n`;
  if (!existingText) return block;
  const sIdx = existingText.indexOf(startTag);
  const eIdx = existingText.indexOf(endTag);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    return `${existingText.slice(0, sIdx)}${block}${existingText.slice(eIdx + endTag.length).replace(/^\r?\n/, '')}`;
  }
  const sep = existingText.endsWith('\n') || existingText.length === 0 ? '' : '\n';
  return `${existingText}${sep}${block}`;
}

function upsertManagedIgnoreBlock(filePath, denyPaths, dryRun = false) {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : '';
  const updated = computeManagedIgnoreContent(existing, denyPaths);
  const changed = updated !== existing;
  if (changed && !dryRun) {
    fs.writeFileSync(filePath, updated, 'utf8');
  }
  return changed;
}

function removeManagedIgnoreBlock(filePath, dryRun = false) {
  if (!fs.existsSync(filePath)) return false;
  const existing = fs.readFileSync(filePath, 'utf8');
  const startTag = '# guards-md:start';
  const endTag = '# guards-md:end';
  const sIdx = existing.indexOf(startTag);
  const eIdx = existing.indexOf(endTag);
  if (sIdx === -1 || eIdx === -1 || eIdx < sIdx) return false;
  const after = existing.slice(eIdx + endTag.length).replace(/^\r?\n/, '');
  const updated = `${existing.slice(0, sIdx)}${after}`;
  if (!dryRun) {
    if (!updated.trim()) fs.unlinkSync(filePath);
    else fs.writeFileSync(filePath, updated, 'utf8');
  }
  return true;
}

function computeHtmlFencedContent(existingText, block, defaultHeader = '') {
  if (!existingText) {
    return defaultHeader ? `${defaultHeader}\n\n${block}` : block;
  }
  const sIdx = existingText.indexOf(FENCE_START);
  const eIdx = existingText.indexOf(FENCE_END);
  if (sIdx !== -1 && eIdx !== -1 && eIdx > sIdx) {
    return `${existingText.slice(0, sIdx)}${block}${existingText.slice(eIdx + FENCE_END.length).replace(/^\r?\n/, '')}`;
  }
  if (existingText.includes('GUARDS.md')) {
    return existingText;
  }
  const sep = existingText.endsWith('\n') ? '\n' : '\n\n';
  return `${existingText}${sep}${block}`;
}

function removeHtmlFence(filePath, dryRun = false) {
  if (!fs.existsSync(filePath)) return false;
  const existing = fs.readFileSync(filePath, 'utf8');
  const sIdx = existing.indexOf(FENCE_START);
  const eIdx = existing.indexOf(FENCE_END);
  if (sIdx === -1 || eIdx === -1 || eIdx < sIdx) return false;
  const before = existing.slice(0, sIdx).replace(/\n+$/, '');
  const after = existing.slice(eIdx + FENCE_END.length).replace(/^\r?\n/, '');
  const combined = [before, after].filter((x) => x.length > 0).join('\n\n');
  const finalContent = combined ? `${combined}\n` : '';
  if (!dryRun) {
    if (!finalContent.trim() || finalContent.trim() === '# AGENTS.md') {
      fs.unlinkSync(filePath);
    } else {
      fs.writeFileSync(filePath, finalContent, 'utf8');
    }
  }
  return true;
}

function detectExistingOptionalAgents(dir) {
  const detected = [];
  const checks = [
    ['cursor', ['.cursor', '.cursorignore', '.cursorrules']],
    ['windsurf', ['.windsurf', '.codeiumignore', '.windsurfrules']],
    ['cline', ['.clinerules', '.clineignore']],
    ['roo', ['.roo', '.rooignore', '.roorules']],
    ['gemini', ['.gemini', '.geminiignore', 'GEMINI.md']],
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

function resolveGitHooksDir(dir) {
  try {
    const out = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
      cwd: dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (out) return path.isAbsolute(out) ? out : path.resolve(dir, out);
  } catch {
    // fall back to .git/hooks if present
  }
  const dotGit = path.join(dir, '.git');
  if (fs.existsSync(dotGit)) return path.join(dotGit, 'hooks');
  return null;
}

const KNOWN_INSTALL_FLAGS = new Set([
  '--dir',
  '--tool',
  '--agent',
  '--agents',
  '--all-agents',
  '--git',
  '--dry-run',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

function parseRequestedAgents(args, dir) {
  let explicit = false;
  let installGit = false;
  let autoOnly = false;
  const requested = new Set();

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith('-')) {
      if (!KNOWN_INSTALL_FLAGS.has(a)) {
        console.error(`Unknown option "${a}" for install-hooks (run "guards-md --help" for valid flags)`);
        process.exit(1);
      }
    }
    if (a === '--dir') {
      if (!args[i + 1]) {
        console.error('Missing value for --dir');
        process.exit(1);
      }
      i += 1;
    } else if (a === '--dry-run') {
      // handled by caller
    } else if (a === '--all-agents') {
      explicit = true;
      for (const ag of ALL_CODING_AGENTS) requested.add(ag);
    } else if (a === '--agent' || a === '--agents') {
      if (!args[i + 1]) {
        console.error(`Missing value for ${a}`);
        process.exit(1);
      }
      explicit = true;
      const val = args[i + 1].toLowerCase();
      i += 1;
      for (const part of val.split(',').map((s) => s.trim()).filter(Boolean)) {
        if (part === 'all') {
          for (const ag of ALL_CODING_AGENTS) requested.add(ag);
        } else if (part === 'auto') {
          autoOnly = true;
          for (const ag of detectAllExistingAgents(dir)) requested.add(ag);
        } else if (part === 'git') {
          installGit = true;
        } else if (ALL_CODING_AGENTS.includes(part)) {
          requested.add(part);
        } else {
          console.error(`Unsupported --agent "${part}" (expected ${ALL_CODING_AGENTS.join(', ')}, git, auto, or all)`);
          process.exit(1);
        }
      }
    } else if (a === '--tool') {
      if (!args[i + 1]) {
        console.error('Missing value for --tool');
        process.exit(1);
      }
      explicit = true;
      const tool = args[i + 1].toLowerCase();
      i += 1;
      if (tool === 'all') {
        for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
      } else if (DEFAULT_CORE_AGENTS.includes(tool) || ALL_CODING_AGENTS.includes(tool)) {
        requested.add(tool);
      } else {
        console.error(`Unsupported --tool "${tool}" (expected claude, codex, opencode, or all)`);
        process.exit(1);
      }
    } else if (a === '--git') {
      explicit = true;
      installGit = true;
    } else if (a.startsWith('--') && ALL_CODING_AGENTS.includes(a.slice(2))) {
      explicit = true;
      requested.add(a.slice(2));
    }
  }

  if (!explicit) {
    for (const ag of DEFAULT_CORE_AGENTS) requested.add(ag);
    for (const ag of detectExistingOptionalAgents(dir)) requested.add(ag);
  }

  return { agents: Array.from(requested), installGit, explicit, autoOnly };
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
      console.log(`  MCP config ${m.file}: ${m.unwrappedServers.length} unwrapped stdio server(s)`);
    }
  }
  if (signals.llmsTxt.exists || signals.llmsTxt.generated) {
    console.log(`  llms.txt: exists=${signals.llmsTxt.exists}, generated=${signals.llmsTxt.generated}`);
  }
}

const KNOWN_INIT_FLAGS = new Set([
  '--dir',
  '--link-agents-md',
  '--link-llms-txt',
  '--policy-url',
  '--from-repo',
  '--hooks',
  '--all',
  '--all-agents',
  '--git',
  '--agent',
  '--agents',
  '--tool',
  '--force',
  '--dry-run',
  '--json',
  ...ALL_CODING_AGENTS.map((a) => `--${a}`),
]);

function cmdInit(args) {
  let dir = process.cwd();
  let linkAgentsMd = false;
  let linkLlmsTxt = false;
  let policyUrl = '/GUARDS.md';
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
      i += 1;
    } else if (a === '--link-agents-md') {
      linkAgentsMd = true;
    } else if (a === '--link-llms-txt') {
      linkLlmsTxt = true;
    } else if (a === '--from-repo') {
      fromRepo = true;
    } else if (a === '--hooks' || a === '--all') {
      linkAgentsMd = true;
      installHooks = true;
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
    } else if (!a.startsWith('-') && i === 0) {
      dir = path.resolve(a);
    } else if (!a.startsWith('-')) {
      console.error(`Unexpected positional argument "${a}" for init`);
      process.exit(1);
    }
  }

  const signals = discoverRepoSignals(dir);

  if (linkLlmsTxt && signals.llmsTxt.generated && !force) {
    const msg = `Refusing to edit build-generated llms.txt (${signals.llmsTxt.generatedReasons.join('; ')}). Add the Policy entry in your llms.txt generator route/config, or pass --force to override:\n\n${buildLlmsTxtLinkBlock(policyUrl)}`;
    console.error(msg);
    process.exit(1);
  }

  const discoveredPatterns = fromRepo ? signals.suggestedDenyPaths.map((x) => x.pattern) : [];
  const renderedGuards = renderCanonicalGuardsMd(discoveredPatterns);
  const guardsPath = path.join(dir, 'GUARDS.md');
  const plannedWrites = [];

  if (!dryRun) fs.mkdirSync(dir, { recursive: true });

  const guardsExisted = fs.existsSync(guardsPath);
  if (!guardsExisted || force) {
    plannedWrites.push(guardsPath);
    if (!dryRun) {
      fs.writeFileSync(guardsPath, renderedGuards, 'utf8');
    }
  }

  if (linkAgentsMd) {
    const agentsPath = path.join(dir, 'AGENTS.md');
    const existing = fs.existsSync(agentsPath) ? fs.readFileSync(agentsPath, 'utf8') : '';
    const nextAgents = computeHtmlFencedContent(existing, AGENTS_MD_LINK_BLOCK, '# AGENTS.md');
    if (nextAgents !== existing) {
      plannedWrites.push(agentsPath);
      if (!dryRun) fs.writeFileSync(agentsPath, nextAgents, 'utf8');
    }
  }

  if (linkLlmsTxt) {
    const llmsPath = path.join(dir, 'llms.txt');
    const existing = fs.existsSync(llmsPath) ? fs.readFileSync(llmsPath, 'utf8') : '';
    const block = buildLlmsTxtLinkBlock(policyUrl);
    const nextLlms = computeHtmlFencedContent(existing, block, '# Project Documentation');
    if (nextLlms !== existing) {
      plannedWrites.push(llmsPath);
      if (!dryRun) fs.writeFileSync(llmsPath, nextLlms, 'utf8');
    }
  }

  let installedHookFiles = [];
  if (installHooks) {
    installedHookFiles = applyHooksInstallation([...hookForwardArgs, ...(dryRun ? ['--dry-run'] : []), '--dir', dir], { silent: jsonOut });
    plannedWrites.push(...installedHookFiles);
  }

  if (jsonOut) {
    console.log(JSON.stringify({
      ok: true,
      dryRun,
      rootDir: dir,
      guardsPath,
      fromRepo,
      enforcedHooksInstalled: installHooks || signals.hookInstalled,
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

  if (guardsExisted && !force) {
    console.log(`GUARDS.md already exists at ${guardsPath} (pass --force to overwrite)`);
  } else {
    console.log(`Wrote ${guardsPath}`);
  }
  if (linkAgentsMd) {
    console.log(`Linked GUARDS.md in ${path.join(dir, 'AGENTS.md')}`);
  }
  if (linkLlmsTxt) {
    console.log(`Linked GUARDS.md in ${path.join(dir, 'llms.txt')}`);
  }

  if (!installHooks) {
    if (!fromRepo && signals.suggestedDenyPaths.length > 0) {
      console.log(`Discovered ${signals.suggestedDenyPaths.length} candidate deny_paths in repo files (re-run with --from-repo --force to merge):`);
      for (const s of signals.suggestedDenyPaths.slice(0, 8)) {
        console.log(`  - ${s.pattern} (from ${s.source})`);
      }
    }
    console.log('Enforcement status: GUARDS.md policy written (not yet wired to coding-agent hooks).');
    console.log('Next steps:');
    console.log('  1. Wire coding-agent hooks: npx guards-md install-hooks');
    console.log('  2. Verify setup and run self-tests: npx guards-md doctor');
  }
}

function writeIfChanged(filePath, content, mode, dryRun) {
  let existing = null;
  if (fs.existsSync(filePath)) {
    existing = fs.readFileSync(filePath, 'utf8');
  }
  if (existing === content) return false;
  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    if (mode !== undefined) {
      fs.writeFileSync(filePath, content, { encoding: 'utf8', mode });
    } else {
      fs.writeFileSync(filePath, content, 'utf8');
    }
  }
  return true;
}

function applyHooksInstallation(args, opts = {}) {
  let dir = process.cwd();
  const dryRun = args.includes('--dry-run') || Boolean(opts.dryRun);
  const silent = Boolean(opts.silent);

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    }
  }

  const { agents, installGit } = opts.explicitAgents
    ? { agents: opts.explicitAgents, installGit: Boolean(opts.installGit) }
    : parseRequestedAgents(args, dir);

  const denyPaths = opts.denyPaths || readEffectiveRootDenyPaths(dir);
  const touched = [];
  const installed = [];

  if (agents.length > 0 || installGit || fs.existsSync(path.join(dir, '.guards', 'deny-paths-hook.mjs'))) {
    const guardsDir = path.join(dir, '.guards');
    ensureGuardsDirGitignore(guardsDir, dryRun);
    const hookScriptPath = path.join(guardsDir, 'deny-paths-hook.mjs');
    if (writeIfChanged(hookScriptPath, buildDenyPathsHookScript(), 0o755, dryRun)) {
      touched.push(hookScriptPath);
    }
    installed.push(hookScriptPath);
  }

  const agentSet = new Set(agents);

  if (agentSet.has('claude')) {
    const settingsPath = path.join(dir, '.claude', 'settings.json');
    let settings = {};
    if (fs.existsSync(settingsPath)) settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    if (!settings.permissions || typeof settings.permissions !== 'object') settings.permissions = {};
    const existingDeny = Array.isArray(settings.permissions.deny) ? settings.permissions.deny : [];
    settings.permissions.deny = unionStrings(existingDeny, buildClaudePermissionDenyRules(denyPaths));

    if (!settings.hooks || typeof settings.hooks !== 'object') settings.hooks = {};
    if (!Array.isArray(settings.hooks.PreToolUse)) settings.hooks.PreToolUse = [];
    const cmd = 'node "${CLAUDE_PROJECT_DIR:-.}/.guards/deny-paths-hook.mjs" --agent claude --event pre';
    settings.hooks.PreToolUse = settings.hooks.PreToolUse.filter(
      (entry) =>
        !(
          Array.isArray(entry.hooks)
          && entry.hooks.some((h) => typeof h.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
        ),
    );
    settings.hooks.PreToolUse.push({
      matcher: '^(Read|Edit|MultiEdit|Write|NotebookEdit|Bash)$',
      hooks: [{ type: 'command', command: cmd }],
    });
    if (writeIfChanged(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, undefined, dryRun)) {
      touched.push(settingsPath);
    }
    installed.push(settingsPath);
  }

  if (agentSet.has('codex')) {
    const codexHooksPath = path.join(dir, '.codex', 'hooks.json');
    let existingPre = [];
    let existingOtherHooks = {};
    if (fs.existsSync(codexHooksPath)) {
      const parsed = JSON.parse(fs.readFileSync(codexHooksPath, 'utf8'));
      if (parsed && typeof parsed.hooks === 'object' && parsed.hooks !== null) {
        existingOtherHooks = { ...parsed.hooks };
        if (Array.isArray(parsed.hooks.PreToolUse)) existingPre = parsed.hooks.PreToolUse;
      }
    }
    const cmd = 'node "$(git rev-parse --show-toplevel 2>/dev/null || pwd)/.guards/deny-paths-hook.mjs" --agent codex --event pre';
    const filteredPre = existingPre.filter(
      (entry) =>
        !(
          Array.isArray(entry?.hooks)
          && entry.hooks.some((h) => typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
        ),
    );
    filteredPre.push({
      matcher: '^(apply_patch|read_file|write_file|edit_file|view_file|Bash|shell|exec_command)$',
      hooks: [{ type: 'command', command: cmd }],
    });
    const codexConfig = {
      hooks: {
        ...existingOtherHooks,
        PreToolUse: filteredPre,
      },
    };
    if (writeIfChanged(codexHooksPath, `${JSON.stringify(codexConfig, null, 2)}\n`, undefined, dryRun)) {
      touched.push(codexHooksPath);
    }
    installed.push(codexHooksPath);
  }

  if (agentSet.has('opencode')) {
    const openCodeRoot = path.join(dir, '.opencode');
    const openCodePluginsDir = path.join(openCodeRoot, 'plugins');
    const staleMjsPath = path.join(openCodePluginsDir, 'guards-md-deny-paths.mjs');
    if (!dryRun && fs.existsSync(staleMjsPath)) fs.unlinkSync(staleMjsPath);

    const openCodePkgPath = path.join(openCodeRoot, 'package.json');
    if (!fs.existsSync(openCodePkgPath)) {
      if (writeIfChanged(openCodePkgPath, `${JSON.stringify({ private: true, type: 'module' }, null, 2)}\n`, undefined, dryRun)) {
        touched.push(openCodePkgPath);
      }
    }

    const pluginPath = path.join(openCodePluginsDir, 'guards-md-deny-paths.js');
    const pluginSource = `import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));
const HOOK_PATH = path.resolve(PLUGIN_DIR, '../../.guards/deny-paths-hook.mjs');

export default function guardsMdDenyPathsPlugin() {
  return {
    'tool.execute.before': async (input, output) => {
      const payload = JSON.stringify({ tool_name: input.tool, tool_input: output.args || {} });
      try {
        execFileSync(process.execPath, [HOOK_PATH, '--agent', 'opencode', '--event', 'pre'], {
          input: payload,
          stdio: ['pipe', 'ignore', 'pipe'],
        });
      } catch (err) {
        const msg = err?.stderr ? String(err.stderr).trim() : 'Blocked by GUARDS.md deny_paths';
        throw new Error(msg);
      }
    },
  };
}
`;
    if (writeIfChanged(pluginPath, pluginSource, undefined, dryRun)) touched.push(pluginPath);
    installed.push(pluginPath);

    const openCodeConfigPath = path.join(openCodeRoot, 'opencode.json');
    let ocConfig = { $schema: 'https://opencode.ai/config.json' };
    if (fs.existsSync(openCodeConfigPath)) {
      ocConfig = JSON.parse(fs.readFileSync(openCodeConfigPath, 'utf8'));
    }
    const existingPerms = Array.isArray(ocConfig.permissions) ? [...ocConfig.permissions] : [];
    const desiredPerms = buildOpenCodePermissions(denyPaths);
    const permKeys = new Set(existingPerms.map((r) => `${r.action}:${r.resource}:${r.effect}`));
    for (const rule of desiredPerms) {
      const key = `${rule.action}:${rule.resource}:${rule.effect}`;
      if (!permKeys.has(key)) {
        existingPerms.push(rule);
        permKeys.add(key);
      }
    }
    ocConfig.permissions = existingPerms;
    if (writeIfChanged(openCodeConfigPath, `${JSON.stringify(ocConfig, null, 2)}\n`, undefined, dryRun)) {
      touched.push(openCodeConfigPath);
    }
    installed.push(openCodeConfigPath);
  }

  if (agentSet.has('cursor')) {
    const cursorHooksPath = path.join(dir, '.cursor', 'hooks.json');
    let cursorCfg = { version: 1, hooks: {} };
    if (fs.existsSync(cursorHooksPath)) {
      cursorCfg = JSON.parse(fs.readFileSync(cursorHooksPath, 'utf8'));
      if (!cursorCfg.hooks || typeof cursorCfg.hooks !== 'object') cursorCfg.hooks = {};
    }
    const cmd = 'node .guards/deny-paths-hook.mjs --agent cursor --event pre';
    for (const ev of ['beforeReadFile', 'beforeShellExecution', 'beforeMCPExecution']) {
      const cur = Array.isArray(cursorCfg.hooks[ev]) ? cursorCfg.hooks[ev] : [];
      const filtered = cur.filter((h) => !(typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs')));
      filtered.push({ command: cmd });
      cursorCfg.hooks[ev] = filtered;
    }
    if (writeIfChanged(cursorHooksPath, `${JSON.stringify(cursorCfg, null, 2)}\n`, undefined, dryRun)) touched.push(cursorHooksPath);
    const cursorIgnore = path.join(dir, '.cursorignore');
    if (upsertManagedIgnoreBlock(cursorIgnore, denyPaths, dryRun)) touched.push(cursorIgnore);
    installed.push(cursorHooksPath, cursorIgnore);
  }

  if (agentSet.has('windsurf')) {
    const wsHooksPath = path.join(dir, '.windsurf', 'hooks.json');
    let wsCfg = { hooks: {} };
    if (fs.existsSync(wsHooksPath)) {
      wsCfg = JSON.parse(fs.readFileSync(wsHooksPath, 'utf8'));
      if (!wsCfg.hooks || typeof wsCfg.hooks !== 'object') wsCfg.hooks = {};
    }
    const cmd = 'node .guards/deny-paths-hook.mjs --agent windsurf --event pre';
    for (const ev of ['pre_read_code', 'pre_write_code', 'pre_run_command', 'pre_mcp_tool_use']) {
      const cur = Array.isArray(wsCfg.hooks[ev]) ? wsCfg.hooks[ev] : [];
      const filtered = cur.filter((h) => !(typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs')));
      filtered.push({ command: cmd, show_output: true });
      wsCfg.hooks[ev] = filtered;
    }
    if (writeIfChanged(wsHooksPath, `${JSON.stringify(wsCfg, null, 2)}\n`, undefined, dryRun)) touched.push(wsHooksPath);
    const codeiumIgnore = path.join(dir, '.codeiumignore');
    if (upsertManagedIgnoreBlock(codeiumIgnore, denyPaths, dryRun)) touched.push(codeiumIgnore);
    installed.push(wsHooksPath, codeiumIgnore);
  }

  if (agentSet.has('cline')) {
    const preToolUseScript = path.join(dir, '.clinerules', 'hooks', 'PreToolUse');
    const scriptContent = [
      '#!/usr/bin/env sh',
      'ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"',
      'exec node "$ROOT/.guards/deny-paths-hook.mjs" --agent cline --event pre',
      '',
    ].join('\n');
    if (writeIfChanged(preToolUseScript, scriptContent, 0o755, dryRun)) touched.push(preToolUseScript);
    const clineIgnore = path.join(dir, '.clineignore');
    if (upsertManagedIgnoreBlock(clineIgnore, denyPaths, dryRun)) touched.push(clineIgnore);
    installed.push(preToolUseScript, clineIgnore);
  }

  if (agentSet.has('roo')) {
    const rooRulePath = path.join(dir, '.roo', 'rules', 'guards-md.md');
    const rooContent = '# GUARDS.md Enforcement\n\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`. Never read or print secrets matching `deny_paths`.\n';
    if (writeIfChanged(rooRulePath, rooContent, undefined, dryRun)) touched.push(rooRulePath);
    const rooIgnore = path.join(dir, '.rooignore');
    if (upsertManagedIgnoreBlock(rooIgnore, denyPaths, dryRun)) touched.push(rooIgnore);
    installed.push(rooRulePath, rooIgnore);
  }

  if (agentSet.has('gemini')) {
    const geminiSettingsPath = path.join(dir, '.gemini', 'settings.json');
    let gCfg = {};
    if (fs.existsSync(geminiSettingsPath)) {
      gCfg = JSON.parse(fs.readFileSync(geminiSettingsPath, 'utf8'));
    }
    if (!gCfg.hooks || typeof gCfg.hooks !== 'object') gCfg.hooks = {};
    const preCmd = 'node .guards/deny-paths-hook.mjs --agent gemini --event pre';
    const postCmd = 'node .guards/deny-paths-hook.mjs --agent gemini --event post';
    const cleanGeminiList = (arr) =>
      (Array.isArray(arr) ? arr : []).filter(
        (entry) =>
          !(
            Array.isArray(entry?.hooks)
            && entry.hooks.some((h) => typeof h?.command === 'string' && h.command.includes('.guards/deny-paths-hook.mjs'))
          ),
      );
    gCfg.hooks.BeforeTool = [
      ...cleanGeminiList(gCfg.hooks.BeforeTool),
      { matcher: '.*', hooks: [{ name: 'guards-md-pre', type: 'command', command: preCmd }] },
    ];
    gCfg.hooks.AfterTool = [
      ...cleanGeminiList(gCfg.hooks.AfterTool),
      { matcher: '.*', hooks: [{ name: 'guards-md-post', type: 'command', command: postCmd }] },
    ];
    if (writeIfChanged(geminiSettingsPath, `${JSON.stringify(gCfg, null, 2)}\n`, undefined, dryRun)) touched.push(geminiSettingsPath);
    const geminiIgnore = path.join(dir, '.geminiignore');
    if (upsertManagedIgnoreBlock(geminiIgnore, denyPaths, dryRun)) touched.push(geminiIgnore);
    installed.push(geminiSettingsPath, geminiIgnore);
  }

  if (agentSet.has('copilot')) {
    const copilotHookPath = path.join(dir, '.github', 'hooks', 'guards-md.json');
    const cmd = 'node .guards/deny-paths-hook.mjs --agent copilot --event pre';
    const copilotCfg = {
      version: 1,
      hooks: {
        preToolUse: [
          {
            type: 'command',
            bash: cmd,
            powershell: cmd,
            timeoutSec: 15,
          },
        ],
      },
    };
    if (writeIfChanged(copilotHookPath, `${JSON.stringify(copilotCfg, null, 2)}\n`, undefined, dryRun)) touched.push(copilotHookPath);
    installed.push(copilotHookPath);
  }

  if (agentSet.has('aider')) {
    const aiderIgnore = path.join(dir, '.aiderignore');
    if (upsertManagedIgnoreBlock(aiderIgnore, denyPaths, dryRun)) touched.push(aiderIgnore);
    const aiderConf = path.join(dir, '.aider.conf.yml');
    const snippet = '# guards-md\nread:\n  - GUARDS.md\nlint-cmd: "node .guards/deny-paths-hook.mjs --agent aider-lint"\n';
    const existing = fs.existsSync(aiderConf) ? fs.readFileSync(aiderConf, 'utf8') : '';
    const nextAider = existing.includes('deny-paths-hook.mjs')
      ? existing
      : `${existing}${existing && !existing.endsWith('\n') ? '\n' : ''}${snippet}`;
    if (writeIfChanged(aiderConf, nextAider, undefined, dryRun)) touched.push(aiderConf);
    installed.push(aiderIgnore, aiderConf);
  }

  if (agentSet.has('goose')) {
    const gooseIgnore = path.join(dir, '.gooseignore');
    if (upsertManagedIgnoreBlock(gooseIgnore, denyPaths, dryRun)) touched.push(gooseIgnore);
    const gooseHints = path.join(dir, '.goosehints');
    const prev = fs.existsSync(gooseHints) ? fs.readFileSync(gooseHints, 'utf8') : '';
    const nextGoose = prev.includes('GUARDS.md')
      ? prev
      : `${prev}${prev && !prev.endsWith('\n') ? '\n' : ''}Follow deterministic policy rules in GUARDS.md.\n`;
    if (writeIfChanged(gooseHints, nextGoose, undefined, dryRun)) touched.push(gooseHints);
    installed.push(gooseIgnore, gooseHints);
  }

  if (agentSet.has('continue')) {
    const continueIgnore = path.join(dir, '.continueignore');
    if (upsertManagedIgnoreBlock(continueIgnore, denyPaths, dryRun)) touched.push(continueIgnore);
    const continueRulePath = path.join(dir, '.continue', 'rules', 'guards-md.md');
    const continueContent = '---\nname: GUARDS.md Policy\nalwaysApply: true\n---\n\nFollow all boundaries and `deny_paths` rules declared in `GUARDS.md`.\n';
    if (writeIfChanged(continueRulePath, continueContent, undefined, dryRun)) touched.push(continueRulePath);
    installed.push(continueIgnore, continueRulePath);
  }

  if (installGit) {
    const gitHooksDir = resolveGitHooksDir(dir);
    if (gitHooksDir) {
      const preCommitPath = path.join(gitHooksDir, 'pre-commit');
      const preCommitLine = 'node "$(git rev-parse --show-toplevel)/.guards/deny-paths-hook.mjs" --agent git-pre-commit';
      const prevPre = fs.existsSync(preCommitPath) ? fs.readFileSync(preCommitPath, 'utf8') : '';
      const nextPre = prevPre
        ? (prevPre.includes('git-pre-commit') ? prevPre : `${prevPre}${prevPre.endsWith('\n') ? '' : '\n'}${preCommitLine}\n`)
        : `#!/usr/bin/env sh\nset -e\n${preCommitLine}\n`;
      if (writeIfChanged(preCommitPath, nextPre, 0o755, dryRun)) touched.push(preCommitPath);

      const commitMsgPath = path.join(gitHooksDir, 'commit-msg');
      const commitMsgLine = 'node "$(git rev-parse --show-toplevel)/.guards/deny-paths-hook.mjs" --agent git-commit-msg "$1"';
      const prevMsg = fs.existsSync(commitMsgPath) ? fs.readFileSync(commitMsgPath, 'utf8') : '';
      const nextMsg = prevMsg
        ? (prevMsg.includes('git-commit-msg') ? prevMsg : `${prevMsg}${prevMsg.endsWith('\n') ? '' : '\n'}${commitMsgLine}\n`)
        : `#!/usr/bin/env sh\nset -e\n${commitMsgLine}\n`;
      if (writeIfChanged(commitMsgPath, nextMsg, 0o755, dryRun)) touched.push(commitMsgPath);

      installed.push(preCommitPath, commitMsgPath);
    }
  }

  if (!silent) {
    console.log(`${dryRun ? '[dry-run] ' : ''}Installed GUARDS.md native permissions and fail-closed hooks (${agents.join(', ') || 'none'}${installGit ? ', git' : ''}):`);
    for (const p of installed) console.log(`  - ${p}`);
    console.log('Note: Native permissions and hooks enforce deny_paths and protect GUARDS.md. Run unrestricted shell tools inside an OS or container sandbox.');
  }

  return opts.returnTouchedOnly ? touched : installed;
}

function cmdInstallHooks(args) {
  applyHooksInstallation(args);
}

function detectCurrentlyInstalledManagedTargets(dir) {
  const agents = [];
  const checks = [
    ['claude', '.claude/settings.json'],
    ['codex', '.codex/hooks.json'],
    ['opencode', '.opencode/plugins/guards-md-deny-paths.js'],
    ['cursor', '.cursor/hooks.json'],
    ['windsurf', '.windsurf/hooks.json'],
    ['cline', '.clinerules/hooks/PreToolUse'],
    ['roo', '.roo/rules/guards-md.md'],
    ['gemini', '.gemini/settings.json'],
    ['copilot', '.github/hooks/guards-md.json'],
    ['aider', '.aider.conf.yml'],
    ['goose', '.gooseignore'],
    ['continue', '.continue/rules/guards-md.md'],
  ];
  for (const [name, marker] of checks) {
    const abs = path.join(dir, marker);
    if (!fs.existsSync(abs)) continue;
    const text = fs.readFileSync(abs, 'utf8');
    if (text.includes('deny-paths-hook.mjs') || text.includes('guards-md') || marker.includes('guards-md')) {
      agents.push(name);
    }
  }
  let installGit = false;
  const gitHooksDir = resolveGitHooksDir(dir);
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (fs.existsSync(hp) && fs.readFileSync(hp, 'utf8').includes('deny-paths-hook.mjs')) {
        installGit = true;
      }
    }
  }
  return { agents, installGit };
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

  const guardsPath = path.join(dir, 'GUARDS.md');
  if (!fs.existsSync(guardsPath)) {
    console.error(`No GUARDS.md found at ${guardsPath}`);
    process.exit(1);
  }
  const policy = readEffectiveRootPolicyOrExit(dir);
  const { agents, installGit } = detectCurrentlyInstalledManagedTargets(dir);
  const effectiveDry = dryRun || checkOnly;

  const updatedFiles = applyHooksInstallation(['--dir', dir], {
    dryRun: effectiveDry,
    silent: true,
    explicitAgents: agents,
    installGit,
    denyPaths: policy.piiRedaction.denyPaths,
    returnTouchedOnly: true,
  });

  // Also refresh existing fenced blocks in AGENTS.md / llms.txt if present
  const agentsMdPath = path.join(dir, 'AGENTS.md');
  if (fs.existsSync(agentsMdPath)) {
    const cur = fs.readFileSync(agentsMdPath, 'utf8');
    if (cur.includes(FENCE_START) && cur.includes(FENCE_END)) {
      const next = computeHtmlFencedContent(cur, AGENTS_MD_LINK_BLOCK);
      if (next !== cur) {
        updatedFiles.push(agentsMdPath);
        if (!effectiveDry) fs.writeFileSync(agentsMdPath, next, 'utf8');
      }
    }
  }

  const llmsPath = path.join(dir, 'llms.txt');
  if (fs.existsSync(llmsPath)) {
    const cur = fs.readFileSync(llmsPath, 'utf8');
    if (cur.includes(FENCE_START) && cur.includes(FENCE_END)) {
      const urlMatch = /\[GUARDS\.md\]\(([^)]+)\)/.exec(cur);
      const url = urlMatch ? urlMatch[1] : '/GUARDS.md';
      const next = computeHtmlFencedContent(cur, buildLlmsTxtLinkBlock(url));
      if (next !== cur) {
        updatedFiles.push(llmsPath);
        if (!effectiveDry) fs.writeFileSync(llmsPath, next, 'utf8');
      }
    }
  }

  const inSync = updatedFiles.length === 0;
  if (jsonOut) {
    console.log(JSON.stringify({
      ok: checkOnly ? inSync : true,
      inSync,
      dryRun: effectiveDry,
      syncedAgents: agents,
      gitHooksSynced: installGit,
      updatedFiles,
    }, null, 2));
  } else if (checkOnly) {
    if (inSync) {
      console.log(`GUARDS.md sync check PASS: all installed hooks and fences match ${guardsPath}`);
    } else {
      console.error(`GUARDS.md sync check FAIL: ${updatedFiles.length} file(s) out of sync:`);
      for (const f of updatedFiles) console.error(`  - ${f}`);
    }
  } else {
    console.log(`${dryRun ? '[dry-run] ' : ''}Synced ${updatedFiles.length} file(s) from ${guardsPath}`);
    for (const f of updatedFiles) console.log(`  - ${f}`);
  }

  if (checkOnly && !inSync) process.exit(1);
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

  const removed = [];
  const removeFile = (absPath) => {
    if (fs.existsSync(absPath)) {
      removed.push(absPath);
      if (!dryRun) fs.unlinkSync(absPath);
    }
  };

  removeFile(path.join(dir, '.guards', 'deny-paths-hook.mjs'));
  removeFile(path.join(dir, '.opencode', 'plugins', 'guards-md-deny-paths.js'));
  removeFile(path.join(dir, '.clinerules', 'hooks', 'PreToolUse'));
  removeFile(path.join(dir, '.roo', 'rules', 'guards-md.md'));
  removeFile(path.join(dir, '.github', 'hooks', 'guards-md.json'));
  removeFile(path.join(dir, '.continue', 'rules', 'guards-md.md'));

  // Clean JSON hook entries in shared settings files
  const claudeSettings = path.join(dir, '.claude', 'settings.json');
  if (fs.existsSync(claudeSettings)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(claudeSettings, 'utf8'));
      if (Array.isArray(cfg?.hooks?.PreToolUse)) {
        const prevLen = cfg.hooks.PreToolUse.length;
        cfg.hooks.PreToolUse = cfg.hooks.PreToolUse.filter(
          (e) => !(Array.isArray(e?.hooks) && e.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))),
        );
        if (cfg.hooks.PreToolUse.length !== prevLen) {
          removed.push(claudeSettings);
          if (!dryRun) fs.writeFileSync(claudeSettings, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
        }
      }
    } catch {
      // ignore malformed user JSON
    }
  }

  const codexHooks = path.join(dir, '.codex', 'hooks.json');
  if (fs.existsSync(codexHooks)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(codexHooks, 'utf8'));
      if (Array.isArray(cfg?.hooks?.PreToolUse)) {
        const prevLen = cfg.hooks.PreToolUse.length;
        cfg.hooks.PreToolUse = cfg.hooks.PreToolUse.filter(
          (e) => !(Array.isArray(e?.hooks) && e.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))),
        );
        if (cfg.hooks.PreToolUse.length !== prevLen) {
          removed.push(codexHooks);
          if (!dryRun) fs.writeFileSync(codexHooks, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
        }
      }
    } catch {
      // ignore
    }
  }

  for (const rel of ['.cursor/hooks.json', '.windsurf/hooks.json', '.gemini/settings.json']) {
    const abs = path.join(dir, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const raw = fs.readFileSync(abs, 'utf8');
      if (!raw.includes('deny-paths-hook.mjs')) continue;
      const cfg = JSON.parse(raw);
      if (cfg.hooks && typeof cfg.hooks === 'object') {
        for (const k of Object.keys(cfg.hooks)) {
          if (Array.isArray(cfg.hooks[k])) {
            cfg.hooks[k] = cfg.hooks[k].filter((entry) => {
              if (typeof entry?.command === 'string' && entry.command.includes('deny-paths-hook.mjs')) return false;
              if (Array.isArray(entry?.hooks) && entry.hooks.some((h) => String(h?.command || '').includes('deny-paths-hook.mjs'))) return false;
              return true;
            });
          }
        }
      }
      removed.push(abs);
      if (!dryRun) fs.writeFileSync(abs, `${JSON.stringify(cfg, null, 2)}\n`, 'utf8');
    } catch {
      // ignore
    }
  }

  for (const ig of ['.cursorignore', '.codeiumignore', '.clineignore', '.rooignore', '.geminiignore', '.aiderignore', '.gooseignore', '.continueignore']) {
    const abs = path.join(dir, ig);
    if (removeManagedIgnoreBlock(abs, dryRun)) removed.push(abs);
  }

  for (const doc of ['AGENTS.md', 'llms.txt']) {
    const abs = path.join(dir, doc);
    if (removeHtmlFence(abs, dryRun)) removed.push(abs);
  }

  const gitHooksDir = resolveGitHooksDir(dir);
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (!fs.existsSync(hp)) continue;
      const lines = fs.readFileSync(hp, 'utf8').split(/\r?\n/);
      const filtered = lines.filter((l) => !l.includes('deny-paths-hook.mjs'));
      if (filtered.length !== lines.length) {
        removed.push(hp);
        if (!dryRun) {
          const bodyLines = filtered.filter((l) => l.trim() && !l.startsWith('#!') && l.trim() !== 'set -e');
          if (bodyLines.length === 0) fs.unlinkSync(hp);
          else fs.writeFileSync(hp, `${filtered.join('\n')}\n`, { encoding: 'utf8', mode: 0o755 });
        }
      }
    }
  }

  console.log(`${dryRun ? '[dry-run] ' : ''}Uninstalled GUARDS.md managed hooks and fences (${removed.length} item(s)); preserved GUARDS.md.`);
  for (const r of removed) console.log(`  - ${r}`);
}

// ---------------------------------------------------------------------------
// CLI Commands: check, doctor, gate, pipe, pre-commit, commit-msg, catalog
// ---------------------------------------------------------------------------

function cmdCheck(args) {
  let targetDir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--json') jsonOut = true;
    else if (args[i] === '--dir' && args[i + 1]) { targetDir = path.resolve(args[i + 1]); i += 1; }
    else if (!args[i].startsWith('-')) targetDir = path.resolve(args[i]);
  }

  const res = validatePolicyTree(targetDir);
  const result = {
    ok: res.ok,
    rootDir: res.rootDir,
    filesChecked: res.filesChecked,
    errors: res.errors,
    policies: res.policies,
  };
  if (jsonOut) {
    console.log(JSON.stringify(result, null, 2));
  } else if (res.ok) {
    console.log(`PASS: Verified ${res.filesChecked} GUARDS.md file(s) under ${targetDir}`);
    for (const p of res.policies) {
      console.log(`  - ${p.file} (mode=${p.mode}, tool_call=${p.boundaries.toolCall}, deny_paths=${p.denyPathsCount})`);
    }
  } else {
    console.error(`FAIL: ${res.errors.length} error(s) in GUARDS.md files under ${targetDir}`);
    for (const e of res.errors) console.error(`  - ${e}`);
  }
  process.exit(res.ok ? 0 : 1);
}

function cmdDoctor(args) {
  let dir = process.cwd();
  let jsonOut = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--json') jsonOut = true;
    else if (args[i] === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (!args[i].startsWith('-')) dir = path.resolve(args[i]);
  }

  const tree = validatePolicyTree(dir);
  const hookPath = path.join(dir, '.guards', 'deny-paths-hook.mjs');
  const hookInstalled = fs.existsSync(hookPath);

  const agentChecks = [
    ['claude', ['.claude/settings.json']],
    ['codex', ['.codex/hooks.json']],
    ['opencode', ['.opencode/opencode.json', '.opencode/plugins/guards-md-deny-paths.js']],
    ['cursor', ['.cursor/hooks.json', '.cursorignore']],
    ['windsurf', ['.windsurf/hooks.json', '.codeiumignore']],
    ['cline', ['.clinerules/hooks/PreToolUse', '.clineignore']],
    ['roo', ['.roo/rules/guards-md.md', '.rooignore']],
    ['gemini', ['.gemini/settings.json', '.geminiignore']],
    ['copilot', ['.github/hooks/guards-md.json']],
    ['aider', ['.aider.conf.yml', '.aiderignore']],
    ['goose', ['.goosehints', '.gooseignore']],
    ['continue', ['.continue/rules/guards-md.md', '.continueignore']],
  ];

  const agents = agentChecks.map(([name, relFiles]) => {
    const present = relFiles.filter((f) => fs.existsSync(path.join(dir, f)));
    return {
      agent: name,
      configured: present.length === relFiles.length,
      files: present,
    };
  });

  const gitHooksDir = resolveGitHooksDir(dir);
  const gitHookFiles = [];
  if (gitHooksDir) {
    for (const h of ['pre-commit', 'commit-msg']) {
      const hp = path.join(gitHooksDir, h);
      if (fs.existsSync(hp) && fs.readFileSync(hp, 'utf8').includes('deny-paths-hook.mjs')) {
        gitHookFiles.push(path.relative(dir, hp).replace(/\\/g, '/'));
      }
    }
  }
  agents.push({
    agent: 'git-hooks',
    configured: gitHookFiles.length > 0,
    files: gitHookFiles,
  });

  const selfTest = {
    ran: false,
    denyEnvExitCode: null,
    allowSrcExitCode: null,
    passed: false,
  };

  if (hookInstalled && tree.ok) {
    selfTest.ran = true;
    const denyRun = spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: 'Read', tool_input: { file_path: '.env' } }),
      encoding: 'utf8',
    });
    const allowRun = spawnSync(process.execPath, [hookPath], {
      cwd: dir,
      input: JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'src/index.ts' } }),
      encoding: 'utf8',
    });
    selfTest.denyEnvExitCode = denyRun.status;
    selfTest.allowSrcExitCode = allowRun.status;
    const expectedDeny = tree.rootPolicy?.mode === 'dry-run' ? 0 : 2;
    selfTest.passed = denyRun.status === expectedDeny && allowRun.status === 0;
  }

  const ok = tree.ok && (!hookInstalled || selfTest.passed);
  const report = {
    ok,
    rootDir: dir,
    policyValid: tree.ok,
    filesChecked: tree.filesChecked,
    errors: tree.errors,
    hookInstalled,
    selfTest,
    agents,
  };

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`GUARDS.md Doctor (${ok ? 'PASS' : 'FAIL'}): ${dir}`);
    console.log(`  Policy files checked: ${tree.filesChecked} (valid=${tree.ok})`);
    for (const e of tree.errors) console.log(`    error: ${e}`);
    console.log(`  Universal hook script: ${hookInstalled ? 'installed' : 'not installed'}`);
    if (selfTest.ran) {
      console.log(`  Hook self-test: ${selfTest.passed ? 'PASS' : 'FAIL'} (.env exit=${selfTest.denyEnvExitCode}, src/index.ts exit=${selfTest.allowSrcExitCode})`);
    }
    const wired = agents.filter((a) => a.configured).map((a) => a.agent);
    console.log(`  Wired targets (${wired.length}): ${wired.length > 0 ? wired.join(', ') : 'none'}`);
  }
  process.exit(ok ? 0 : 1);
}

function evaluateSingleGatePayload(pipeline, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Gate payload must be a JSON object');
  }
  const boundary = String(payload.boundary || (payload.tool ? 'tool_call' : 'input'));
  if (boundary === 'input' || boundary === 'stream_output') {
    const res = pipeline.guardInput(String(payload.text ?? ''));
    return {
      ok: res.ok,
      decision: res.decision,
      boundary,
      reasonCode: res.reasonCode,
      categories: res.categories,
      text: res.text,
    };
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
    if (action === 'block' && !dryRun) {
      return { ok: false, decision: 'block', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_WRITE_BLOCKED', categories: hits.map((h) => h.category), text: '' };
    }
    if (hits.length === 0 || action === 'off') {
      return { ok: true, decision: 'allow', boundary: 'memory_write', reasonCode: null, categories: [], text: rawText };
    }
    const cats = Array.from(new Set(hits.map((h) => h.category)));
    if (action === 'flag' || dryRun) {
      return { ok: true, decision: 'flag', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_FLAGGED', categories: cats, text: rawText };
    }
    return { ok: true, decision: 'redact', boundary: 'memory_write', reasonCode: 'GUARDS_MEMORY_REDACTED', categories: cats, text: redactOnePass(rawText, scanOpts) };
  }
  throw new Error(`Unsupported boundary "${boundary}"`);
}

function cmdGate(args) {
  let dir = process.cwd();
  let jsonl = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--jsonl') jsonl = true;
    else if (args[i] === '--json') jsonl = false;
    else if (args[i] === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
  }
  const policy = readEffectiveRootPolicyOrExit(dir);
  const pipeline = createGuardPipeline({ policy });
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
      process.exit(anyBlocked ? 1 : 0);
    } else {
      const res = evaluateSingleGatePayload(pipeline, JSON.parse(raw));
      process.stdout.write(`${JSON.stringify(res)}\n`);
      process.exit(res.decision === 'block' ? 1 : 0);
    }
  } catch (err) {
    console.error(`guards-md gate error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

function cmdPipe(args) {
  let dir = process.cwd();
  let onlySecrets = false;
  let blockMode = false;
  let keepAnsi = false;
  let idleFlushMs = 0;

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dir' && args[i + 1]) { dir = path.resolve(args[i + 1]); i += 1; }
    else if (args[i] === '--only-secrets') onlySecrets = true;
    else if (args[i] === '--block') blockMode = true;
    else if (args[i] === '--keep-ansi') keepAnsi = true;
    else if (args[i] === '--idle-flush-ms' && args[i + 1]) {
      idleFlushMs = Math.max(0, Number(args[i + 1]) || 0);
      i += 1;
    }
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const shouldBlock = blockMode || (policy.boundaries.streamOutput === 'block' && policy.mode === 'enforce');
  const scanOpts = policyToScanOptions(policy, {
    onlySecrets,
    blockOnMatch: shouldBlock,
    observeOnly: !blockMode && (policy.boundaries.streamOutput === 'flag' || policy.mode === 'dry-run'),
    stripAnsi: !keepAnsi,
  });
  const proc = createStreamProcessor(scanOpts);
  const decoder = new StringDecoder('utf8');
  let idleTimer = null;

  process.stdout.on('error', (err) => {
    if (err && err.code === 'EPIPE') process.exit(0);
    throw err;
  });

  const clearIdle = () => {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  const scheduleIdle = () => {
    if (idleFlushMs <= 0) return;
    clearIdle();
    idleTimer = setTimeout(() => {
      try {
        const tail = proc.flush();
        if (tail) process.stdout.write(tail);
      } catch (err) {
        process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
        process.exit(1);
      }
    }, idleFlushMs);
  };

  process.stdin.on('data', (buf) => {
    try {
      const str = decoder.write(buf);
      const out = proc.push(str);
      if (out) process.stdout.write(out);
      scheduleIdle();
    } catch (err) {
      clearIdle();
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  });

  process.stdin.on('end', () => {
    clearIdle();
    try {
      const rem = decoder.end();
      if (rem) {
        const out = proc.push(rem);
        if (out) process.stdout.write(out);
      }
      const tail = proc.flush();
      if (tail) process.stdout.write(tail);
      process.exit(0);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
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

  const guardsFiles = discoverGuardsFiles(dir);
  if (guardsFiles.length > 0) {
    const tree = validatePolicyTree(dir);
    if (!tree.ok) {
      console.error('GUARDS.md pre-commit failed policy validation:');
      for (const e of tree.errors) console.error(`  - ${e}`);
      process.exit(2);
    }
  }

  const policy = readEffectiveRootPolicyOrExit(dir);
  const scanOpts = policyToScanOptions(policy, { onlySecrets: !includePii });
  const findings = [];
  const findingCategories = new Set();

  if (explicitFilesMode) {
    for (const fileArg of explicitFiles) {
      const abs = path.isAbsolute(fileArg) ? path.resolve(fileArg) : path.resolve(dir, fileArg);
      const rel = path.relative(dir, abs).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
      const checkRel = rel.startsWith('../') ? abs.replace(/\\/g, '/') : rel;
      if (matchDenyPath(checkRel, policy.piiRedaction.denyPaths)) {
        findings.push(`${checkRel}: file path matches GUARDS.md deny_paths`);
        findingCategories.add('DENY_PATH');
        continue;
      }
      let lstat = null;
      try {
        lstat = fs.lstatSync(abs);
      } catch {
        continue;
      }
      if (lstat.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(abs);
        const resolvedTarget = path.relative(dir, path.resolve(path.dirname(abs), linkTarget)).replace(/\\/g, '/');
        if (
          matchDenyPath(linkTarget, policy.piiRedaction.denyPaths)
          || matchDenyPath(resolvedTarget, policy.piiRedaction.denyPaths)
        ) {
          findings.push(`${checkRel}: symlink target matches GUARDS.md deny_paths`);
          findingCategories.add('DENY_PATH_SYMLINK');
          continue;
        }
      }
      if (lstat.isFile()) {
        const buf = fs.readFileSync(abs);
        if (buf.includes(0)) continue;
        const text = buf.toString('utf8');
        const fileScanOpts = checkRel === 'GUARDS.md' || checkRel.endsWith('/GUARDS.md')
          ? { ...scanOpts, denylist: [] }
          : scanOpts;
        const hits = scanDeterministic(text, fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          for (const c of cats) findingCategories.add(c);
          findings.push(`${checkRel}: detected ${cats.join(', ')}`);
        }
      }
    }
  } else {
    let statusRaw = '';
    try {
      statusRaw = execFileSync('git', ['diff', '--cached', '--name-status', '-z'], {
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
      if (matchDenyPath(sp, policy.piiRedaction.denyPaths)) {
        findings.push(`${sp}: staged file path matches GUARDS.md deny_paths`);
        findingCategories.add('DENY_PATH');
      }
    }

    if (stagedPaths.length > 0) {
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
          const rawTarget = execFileSync('git', ['cat-file', '-p', meta[1]], {
            cwd: dir,
            encoding: 'utf8',
          }).trim();
          const resolvedRel = path.posix.normalize(path.posix.join(path.posix.dirname(relFile), rawTarget));
          if (
            matchDenyPath(rawTarget, policy.piiRedaction.denyPaths)
            || matchDenyPath(resolvedRel, policy.piiRedaction.denyPaths)
          ) {
            findings.push(`${relFile}: staged 120000 symlink target matches GUARDS.md deny_paths`);
            findingCategories.add('DENY_PATH_SYMLINK');
          }
        }
      }

      const diffRaw = execFileSync('git', ['diff', '--cached', '--no-prefix', '-U0', '--no-color'], {
        cwd: dir,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
      });
      let currentFile = '<staged>';
      let currentHunk = [];
      const flushHunk = () => {
        if (currentHunk.length === 0) return;
        const fileScanOpts = currentFile === 'GUARDS.md' || currentFile.endsWith('/GUARDS.md')
          ? { ...scanOpts, denylist: [] }
          : scanOpts;
        const hits = scanDeterministic(currentHunk.join('\n'), fileScanOpts);
        if (hits.length > 0) {
          const cats = Array.from(new Set(hits.map((h) => h.category)));
          for (const c of cats) findingCategories.add(c);
          findings.push(`${currentFile}: staged diff hunk contains ${cats.join(', ')}`);
        }
        currentHunk = [];
      };
      for (const line of diffRaw.split('\n')) {
        if (line.startsWith('diff --git ')) {
          flushHunk();
        } else if (line.startsWith('+++ ')) {
          flushHunk();
          currentFile = line.slice(4).trim();
        } else if (line.startsWith('@@ ')) {
          flushHunk();
        } else if (line.startsWith('+') && !line.startsWith('+++')) {
          currentHunk.push(line.slice(1));
        }
      }
      flushHunk();
    }
  }

  if (findings.length === 0) {
    process.exit(0);
  }
  const uniqueFindings = Array.from(new Set(findings));
  appendGuardReceipt(dir, {
    boundary: 'pre_commit',
    decision: policy.mode === 'dry-run' ? 'flag' : 'block',
    reasonCode: 'GUARDS_PRE_COMMIT_BLOCKED',
    categories: Array.from(findingCategories),
    ruleCount: uniqueFindings.length,
  });

  if (policy.mode === 'dry-run') {
    for (const f of uniqueFindings) process.stderr.write(`[dry-run] GUARDS.md pre-commit: ${f}\n`);
    process.exit(0);
  }
  process.stderr.write(`GUARDS.md pre-commit blocked ${uniqueFindings.length} violation(s):\n`);
  for (const f of uniqueFindings) process.stderr.write(`  - ${f}\n`);
  process.exit(1);
}

// ---------------------------------------------------------------------------
// Zero-Dependency Stdio JSON-RPC 2.0 MCP Dual-Framing Firewall & Server
// ---------------------------------------------------------------------------

function createJsonRpcReader(onMessage, onParseError) {
  let buf = Buffer.alloc(0);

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
        try {
          onMessage(JSON.parse(bodyStr), 'content-length');
        } catch (err) {
          if (onParseError) onParseError(err);
        }
      } else {
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) break;
        const lineStr = buf.subarray(0, nlIdx).toString('utf8').trim();
        buf = buf.subarray(nlIdx + 1);
        if (!lineStr) continue;
        try {
          onMessage(JSON.parse(lineStr), 'ndjson');
        } catch (err) {
          if (onParseError) onParseError(err);
        }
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
  return `${typeof id}:${String(id)}`;
}

function uriOrPathToRelCheckPaths(dir, rawCandidate) {
  let cleaned = String(rawCandidate || '').trim();
  if (!cleaned) return [];
  if (cleaned.startsWith('file://')) {
    try {
      const u = new URL(cleaned);
      cleaned = decodeURIComponent(u.pathname);
    } catch {
      cleaned = cleaned.slice('file://'.length);
    }
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned)) {
    try {
      const u = new URL(cleaned);
      cleaned = decodeURIComponent(u.pathname).replace(/^\/+/, '');
    } catch {
      return [cleaned];
    }
  }
  const abs = path.isAbsolute(cleaned) ? path.resolve(cleaned) : path.resolve(dir, cleaned);
  let real = abs;
  try {
    real = fs.realpathSync(abs);
  } catch {
    real = abs;
  }
  const out = new Set([cleaned.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')]);
  for (const target of [abs, real]) {
    const rel = path.relative(dir, target).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
    if (rel && !rel.startsWith('../') && rel !== '..') out.add(rel);
    else out.add(target.replace(/\\/g, '/').replace(/^\/+/, ''));
  }
  return Array.from(out);
}

function extractMcpPathCandidates(args) {
  if (!args || typeof args !== 'object') return [];
  const out = [];
  const pathKeys = ['path', 'file_path', 'filePath', 'uri', 'file', 'target', 'target_file', 'source', 'destination', 'directory'];
  for (const k of pathKeys) {
    if (typeof args[k] === 'string' && args[k]) out.push(args[k]);
  }
  if (Array.isArray(args.paths)) {
    for (const p of args.paths) {
      if (typeof p === 'string' && p) out.push(p);
    }
  }
  return out;
}

function scrubMcpValue(val, scanOpts, stats, shouldRedact) {
  if (val === null || val === undefined) return val;
  if (typeof val === 'string') {
    const hits = scanDeterministic(val, scanOpts);
    if (hits.length === 0) return val;
    for (const h of hits) stats.categories.add(h.category);
    stats.hitCount += hits.length;
    return shouldRedact ? redactOnePass(val, scanOpts) : val;
  }
  if (Array.isArray(val)) {
    return val.map((item) => scrubMcpValue(item, scanOpts, stats, shouldRedact));
  }
  if (typeof val === 'object') {
    const next = {};
    for (const [k, v] of Object.entries(val)) {
      if (k === 'mimeType' || k === 'type' || k === 'uri' || k === 'name') {
        next[k] = v;
      } else {
        next[k] = scrubMcpValue(v, scanOpts, stats, shouldRedact);
      }
    }
    return next;
  }
  return val;
}

function scrubEmbeddedResource(resObj, dir, denyPaths, scanOpts, stats, shouldRedact) {
  if (!resObj || typeof resObj !== 'object') return { resource: resObj, deniedUri: null };
  if (typeof resObj.uri === 'string') {
    const candidates = uriOrPathToRelCheckPaths(dir, resObj.uri);
    if (candidates.some((c) => matchDenyPath(c, denyPaths))) {
      return { resource: null, deniedUri: resObj.uri };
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
    if (args[i] === '--') {
      cmdArgs = args.slice(i + 1);
      break;
    } else if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    } else if (args[i] === '--jsonrpc-errors') {
      jsonrpcErrors = true;
    } else if (!args[i].startsWith('-')) {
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
    const isRequest = typeof msg.method === 'string' && hasJsonRpcId(msg);

    if (msg.method === 'tools/call' && isRequest) {
      const toolName = String(msg.params?.name || '');
      const toolArgs = msg.params?.arguments ?? {};
      const isMutating = /(?:write|edit|create|delete|remove|move|rename|patch|update)/i.test(toolName);
      const pathCandidates = extractMcpPathCandidates(toolArgs);

      for (const rawCand of pathCandidates) {
        const checkPaths = uriOrPathToRelCheckPaths(dir, rawCand);
        if (isMutating && checkPaths.some((p) => isSelfProtectedPath(p))) {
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
        if (policy.boundaries.toolCall !== 'off' && checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
          const reason = `GUARDS.md deny_paths blocked MCP tool "${toolName}" on "${rawCand}"`;
          if (!dryRun && policy.boundaries.toolCall !== 'flag') {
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

    if (msg.method === 'resources/read' && isRequest) {
      const uri = String(msg.params?.uri || '');
      const checkPaths = uriOrPathToRelCheckPaths(dir, uri);
      if (policy.boundaries.toolCall !== 'off' && checkPaths.some((p) => matchDenyPath(p, policy.piiRedaction.denyPaths))) {
        const reason = `GUARDS.md deny_paths blocked MCP resource "${uri}"`;
        if (!dryRun && policy.boundaries.toolCall !== 'flag') {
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

    if (isRequest) {
      pendingRequests.set(rpcIdKey(msg.id), { method: msg.method });
    }
    sendToChild(msg);
  };

  const onChildMessage = (msg, framing) => {
    childFraming = framing;
    if (!msg || typeof msg !== 'object') return;

    const reqMeta = hasJsonRpcId(msg) ? pendingRequests.get(rpcIdKey(msg.id)) : null;
    if (hasJsonRpcId(msg)) pendingRequests.delete(rpcIdKey(msg.id));

    const outAction = policy.boundaries.toolOutput;
    if (msg.result && typeof msg.result === 'object' && outAction !== 'off' && scanOpts.enabled) {
      const shouldRedact = outAction === 'redact' && !dryRun;
      const shouldBlock = outAction === 'block' && !dryRun;
      const stats = { hitCount: 0, categories: new Set() };
      let deniedEmbeddedUri = null;

      if (Array.isArray(msg.result.content)) {
        msg.result.content = msg.result.content.map((item) => {
          if (!item || typeof item !== 'object') return item;
          if (item.type === 'text' && typeof item.text === 'string') {
            return { ...item, text: scrubMcpValue(item.text, scanOpts, stats, shouldRedact) };
          }
          if (item.type === 'resource' && item.resource) {
            const emb = scrubEmbeddedResource(item.resource, dir, policy.piiRedaction.denyPaths, scanOpts, stats, shouldRedact);
            if (emb.deniedUri) {
              deniedEmbeddedUri = emb.deniedUri;
              return { type: 'text', text: `[GUARDS_DENY_PATH_REDACTED: ${emb.deniedUri}]` };
            }
            return { ...item, resource: emb.resource };
          }
          return item;
        });
      }

      if (msg.result.structuredContent && typeof msg.result.structuredContent === 'object') {
        msg.result.structuredContent = scrubMcpValue(msg.result.structuredContent, scanOpts, stats, shouldRedact);
      }

      if (Array.isArray(msg.result.contents)) {
        const nextContents = [];
        for (const c of msg.result.contents) {
          const emb = scrubEmbeddedResource(c, dir, policy.piiRedaction.denyPaths, scanOpts, stats, shouldRedact);
          if (emb.deniedUri) {
            deniedEmbeddedUri = emb.deniedUri;
          } else {
            nextContents.push(emb.resource);
          }
        }
        msg.result.contents = nextContents;
      }

      if (deniedEmbeddedUri && !dryRun) {
        const reason = `GUARDS.md deny_paths blocked embedded MCP resource "${deniedEmbeddedUri}"`;
        if (reqMeta?.method === 'resources/read' || jsonrpcErrors) {
          sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        } else {
          sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
        }
        return;
      }

      if (shouldBlock && stats.hitCount > 0) {
        const cats = Array.from(stats.categories).join(', ');
        const reason = `GUARDS.md boundaries.tool_output blocked MCP response (${cats})`;
        if (reqMeta?.method === 'resources/read' || jsonrpcErrors) {
          sendToClient({ jsonrpc: '2.0', id: msg.id, error: { code: -32002, message: reason } });
        } else {
          sendToClient({ jsonrpc: '2.0', id: msg.id, result: { isError: true, content: [{ type: 'text', text: reason }] } });
        }
        return;
      }
    }

    sendToClient(msg);
  };

  const feedClient = createJsonRpcReader(onClientMessage, (err) => {
    process.stderr.write(`guards-md mcp-wrap client frame parse error: ${err.message}\n`);
  });
  const feedChild = createJsonRpcReader(onChildMessage, (err) => {
    process.stderr.write(`guards-md mcp-wrap server frame parse error: ${err.message}\n`);
  });

  process.stdin.on('data', feedClient);
  process.stdin.on('end', () => {
    try {
      child.stdin.end();
    } catch {
      // ignore closed pipe
    }
  });
  child.stdout.on('data', feedChild);
  child.on('exit', (code) => {
    process.exit(code ?? 0);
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
    if (args[i] === '--dir' && args[i + 1]) {
      dir = path.resolve(args[i + 1]);
      i += 1;
    }
  }

  let activeFraming = 'ndjson';
  const reply = (msg) => writeJsonRpcMessage(process.stdout, msg, activeFraming);

  const tools = [
    {
      name: 'guards_validate',
      description: 'Validate GUARDS.md 1.0 YAML frontmatter or verify monotonic directory policy inheritance.',
      inputSchema: {
        type: 'object',
        properties: {
          directory: { type: 'string', description: 'Optional directory path to scan for GUARDS.md files.' },
          markdown: { type: 'string', description: 'Optional raw GUARDS.md markdown content to validate directly.' },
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
          onlySecrets: { type: 'boolean', description: 'When true, redact only secret credentials.' },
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
          write: { type: 'boolean', description: 'Whether the intended operation mutates the file.' },
        },
        required: ['path'],
        additionalProperties: false,
      },
    },
    {
      name: 'guards_catalog',
      description: 'Return the official Framers Lab Approved Guardrails Catalog JSON.',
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
        if (toolName === 'guards_validate') {
          if (typeof tArgs.markdown === 'string') {
            try {
              const policy = parseGuardsPolicy(tArgs.markdown);
              const out = { ok: true, policy };
              reply({
                jsonrpc: '2.0',
                id: msg.id,
                result: { isError: false, content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out },
              });
            } catch (err) {
              const out = { ok: false, error: err instanceof Error ? err.message : String(err) };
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

        if (toolName === 'guards_redact') {
          const text = String(tArgs.text ?? '');
          const guardsPath = path.join(dir, 'GUARDS.md');
          const policy = fs.existsSync(guardsPath)
            ? parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'))
            : createDefaultGuardsPolicy();
          const scanOpts = policyToScanOptions(policy, { onlySecrets: Boolean(tArgs.onlySecrets) });
          const hits = scanDeterministic(text, scanOpts);
          const redactedText = hits.length > 0 ? redactOnePass(text, scanOpts) : text;
          const out = {
            redactedText,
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
          const policy = fs.existsSync(guardsPath)
            ? parseGuardsPolicy(fs.readFileSync(guardsPath, 'utf8'))
            : createDefaultGuardsPolicy();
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

        if (toolName === 'guards_catalog') {
          const catalog = loadApprovedCatalogObject();
          reply({
            jsonrpc: '2.0',
            id: msg.id,
            result: { isError: false, content: [{ type: 'text', text: JSON.stringify(catalog) }], structuredContent: catalog },
          });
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
  process.stdin.on('data', feed);
  process.stdin.on('end', () => process.exit(0));
}

export function wrapMcpConfigObject(rawConfig) {
  const config = JSON.parse(JSON.stringify(rawConfig || {}));
  const wrapped = [];
  const skipped = [];

  for (const mapKey of ['mcpServers', 'servers']) {
    const mapObj = config[mapKey];
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) continue;
    for (const [serverName, entry] of Object.entries(mapObj)) {
      if (!entry || typeof entry !== 'object' || typeof entry.command !== 'string') {
        skipped.push(serverName);
        continue;
      }
      const existingArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
      const alreadyWrapped = serverName === 'guards-md'
        || serverName === 'mcp-guards'
        || entry.command === 'mcp-guards'
        || existingArgs.some((a) => a === 'mcp-guards' || a.startsWith('mcp-guards@') || a === '@framers/mcp-guards' || a === 'mcp-wrap');
      if (alreadyWrapped) {
        skipped.push(serverName);
        continue;
      }
      mapObj[serverName] = {
        ...entry,
        command: 'npx',
        args: ['-y', 'mcp-guards', '--', entry.command, ...existingArgs],
      };
      wrapped.push(serverName);
    }
  }
  return { config, wrapped, skipped };
}

function cmdMcpWrapConfig(args) {
  let targetFile = null;
  let dryRun = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--dry-run') dryRun = true;
    else if (!args[i].startsWith('-')) targetFile = path.resolve(args[i]);
  }
  if (!targetFile) {
    console.error('Usage: mcp-guards wrap-config <mcp.json> [--dry-run]');
    process.exit(1);
  }
  const parsed = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
  const { config, wrapped, skipped } = wrapMcpConfigObject(parsed);
  const formatted = `${JSON.stringify(config, null, 2)}\n`;
  if (dryRun) {
    process.stdout.write(formatted);
    return;
  }
  fs.writeFileSync(targetFile, formatted, 'utf8');
  console.log(`Wrapped ${wrapped.length} MCP server(s) in ${targetFile} (skipped ${skipped.length})`);
}

function cmdCatalog(args) {
  const jsonOut = args.includes('--json');
  const catalog = loadApprovedCatalogObject();
  if (jsonOut) {
    console.log(JSON.stringify(catalog, null, 2));
    return;
  }
  console.log(`Official Approved Guardrails Catalog (${catalog.issuer}, ${catalog.jurisdiction})`);
  console.log(`Catalog URL: ${catalog.catalog_url}`);
  for (const pkg of catalog.packages) {
    console.log(`  - ${pkg.package_name}@${pkg.version} [${pkg.runtime}]`);
    console.log(`    install: ${pkg.install_command}`);
    console.log(`    modes:   ${pkg.streaming_modes.join(', ')}`);
  }
}

function cmdConvertGuardrails(args) {
  let source = null;
  let outPath = null;
  let force = false;
  let dryRun = false;
  let report = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--out' && args[i + 1]) { outPath = path.resolve(args[i + 1]); i += 1; }
    else if (args[i] === '--force') force = true;
    else if (args[i] === '--dry-run') dryRun = true;
    else if (args[i] === '--report') report = true;
    else if (!args[i].startsWith('-') && !source) source = args[i];
  }
  if (!source) {
    console.error('Usage: guards-md convert-guardrails <source-file> [--out <dest>] [--dry-run] [--report] [--force]');
    process.exit(1);
  }
  const srcPath = path.resolve(source);
  const converted = convertGuardrailsMd(fs.readFileSync(srcPath, 'utf8'));
  const parsed = parseGuardsPolicy(converted);
  const dest = outPath ?? path.join(path.dirname(srcPath), 'GUARDS.md');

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

  if (report) {
    const summary = {
      source: srcPath,
      destination: dest,
      dryRun,
      mode: parsed.mode,
      denyPaths: parsed.piiRedaction.denyPaths,
      boundaries: parsed.boundaries,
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
    const parsed = parseGuardsPolicy(c.markdown);
    assertSubset(parsed, c.expected, c.id);
    passed += 1;
  }
  for (const c of fixtures.parseInvalid) {
    let threw = false;
    try {
      parseGuardsPolicy(c.markdown);
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`${c.id}: expected parse error`);
    passed += 1;
  }
  for (const c of fixtures.mergeMonotonic) {
    const merged = mergeGuardsPolicies(parseGuardsPolicy(c.parentMarkdown), parseGuardsPolicy(c.childMarkdown));
    if (c.expected) assertSubset(merged, c.expected, c.id);
    if (c.expectedContainsCategories) {
      for (const cat of c.expectedContainsCategories) {
        if (!merged.piiRedaction.categories?.includes(cat)) {
          throw new Error(`${c.id}: missing expected category ${cat}`);
        }
      }
    }
    passed += 1;
  }
  for (const c of fixtures.denyPathCases) {
    const actual = matchDenyPath(c.path, c.patterns);
    if (actual !== c.denied) {
      throw new Error(`denyPath ${c.path}: expected ${c.denied}, got ${actual}`);
    }
    passed += 1;
  }
  for (const c of fixtures.streamingVectors ?? []) {
    const payload = c.payloadParts.join('');
    const onePass = redactOnePass(payload);
    if (onePass !== c.expected) {
      throw new Error(`${c.id} one-pass: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(onePass)}`);
    }
    const directParts = Array.from(guardStreamSync(c.payloadParts)).join('');
    if (directParts !== c.expected) {
      throw new Error(`${c.id} payloadParts: expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(directParts)}`);
    }
    for (const mode of ['1-byte', '3-byte', '16-char', 'random']) {
      const streamed = Array.from(guardStreamSync(splitTestChunks(payload, mode))).join('');
      if (streamed !== c.expected) {
        throw new Error(`${c.id} (${mode}): expected ${JSON.stringify(c.expected)}, got ${JSON.stringify(streamed)}`);
      }
    }
    passed += 1;
  }
  for (const c of fixtures.convertGuardrailsCases) {
    const converted = convertGuardrailsMd(c.sourceMarkdown);
    const parsed = parseGuardsPolicy(converted);
    if (parsed.mode !== c.expectedMode) throw new Error(`${c.id}: mode mismatch`);
    if (!converted.includes(c.expectedBodyContains)) throw new Error(`${c.id}: body missing`);
    for (const pat of c.expectedDenyPathsContain ?? []) {
      if (!parsed.piiRedaction.denyPaths.includes(pat)) throw new Error(`${c.id}: missing deny_path ${pat}`);
    }
    passed += 1;
  }

  console.log(`CONFORMANCE PASS: ${passed} checks verified against ${fixturesPath}`);
}

function printHelp(binName = 'guards-md') {
  if (binName.includes('mcp-guards')) {
    console.log(`mcp-guards v${CLI_VERSION} (GUARDS.md 1.0 MCP Firewall Proxy & Server)

Usage:
  mcp-guards [--dir <path>] [--jsonrpc-errors] -- <server-command> [args...]
  mcp-guards --server [--dir <path>]
  mcp-guards wrap-config <mcp.json> [--dry-run]`);
    return;
  }
  if (binName.includes('create-guards') || binName.includes('create-guardrails')) {
    console.log(`create-guards v${CLI_VERSION} (GUARDS.md 1.0 Project Initializer)

Usage:
  npm create guards [-- --hooks] [-- --from-repo] [-- --all-agents] [-- --dir <path>] [-- --force]`);
    return;
  }
  console.log(`guards-md v${CLI_VERSION} (GUARDS.md 1.0 CLI)

Usage:
  guards-md init [--dir <path>] [--from-repo] [--link-agents-md] [--link-llms-txt] [--hooks] [--all-agents] [--agent <csv|auto|all>] [--dry-run] [--json] [--force]
  guards-md discover [--dir <path>] [--json]
  guards-md sync [--dir <path>] [--check] [--dry-run] [--json]
  guards-md uninstall [--dir <path>] [--dry-run]
  guards-md check [dir] [--json]
  guards-md doctor [--dir <path>] [--json]
  guards-md install-hooks [--agent <csv|auto|all>] [--all-agents] [--git] [--dry-run] [--dir <path>]
  guards-md gate [--json|--jsonl] [--dir <path>]
  guards-md pipe [--dir <path>] [--only-secrets] [--block] [--keep-ansi] [--idle-flush-ms <n>]
  guards-md pre-commit [--dir <path>] [--include-pii] [--files <paths...>]
  guards-md commit-msg [--dir <path>] [--include-pii] <msg-file>
  guards-md mcp-wrap [--dir <path>] [--jsonrpc-errors] [--] <command> [args...]
  guards-md mcp-server [--dir <path>]
  guards-md mcp-wrap-config <mcp.json> [--dry-run]
  guards-md catalog [--json]
  guards-md convert-guardrails <source> [--out <dest>] [--dry-run] [--report] [--force]
  guards-md verify-conformance [--fixtures <path>]`);
}

export function runGuardsCli(rawArgs = process.argv.slice(2), rawBin = process.argv[1] || 'guards-md') {
    const binBase = path.basename(rawBin).replace(/\.(?:mjs|cjs|js|cmd|ps1)$/i, '').toLowerCase();

  if (binBase === 'create-guards' || binBase === 'create-guards-md' || binBase === 'create-guardrails') {
    if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      printHelp(binBase);
      process.exit(0);
    }
    const forward = rawArgs[0] === 'init' ? rawArgs.slice(1) : rawArgs;
    cmdInit(forward);
    return;
  }

  if (binBase === 'mcp-guards') {
    if (rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      printHelp(binBase);
      process.exit(0);
    }
    if (rawArgs[0] === 'mcp-server' || rawArgs[0] === '--server') {
      cmdMcpServer(rawArgs.slice(1));
      return;
    }
    if (rawArgs[0] === 'wrap-config' || rawArgs[0] === 'mcp-wrap-config') {
      cmdMcpWrapConfig(rawArgs.slice(1));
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

  const [cmd, ...rest] = rawArgs;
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
      printHelp(binBase);
      process.exit(cmd ? 1 : 0);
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
  runGuardsCli();
}
